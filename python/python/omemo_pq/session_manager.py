# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""High-level PQ OMEMO2 session API aligned with omemo_dr.OMEMOSessionManager."""

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict

from omemo_pq import _native
from omemo_pq.const import ML_KEM_1024_TAG, NS_OMEMO_PQ, OMEMOTrust
from omemo_pq.exceptions import (
    DecryptionFailed,
    InvalidBundle,
    KeyExchangeMessage,
    MessageNotForDevice,
    NoDevicesFound,
    PqAuthFailed,
    SelfMessage,
)
from omemo_pq.observable import Observable
from omemo_pq.payload import (
    build_sce_xml,
    check_sce_affixes,
    check_sce_time,
    decrypt_sce_payload,
    encrypt_sce_payload,
    new_message_key,
    parse_sce_body,
    parse_sce_metadata_xml,
    sce_is_empty_envelope,
)
from omemo_pq.store import PQStore
from omemo_pq.structs import (
    OMEMOPQBundle,
    OMEMOPQConfig,
    OMEMOPQMessage,
    PqAuthSignature,
    PreKey,
)

log = logging.getLogger(__name__)

class OMEMOPQSessionManager(Observable):
    def __init__(
        self,
        our_address: str,
        storage: PQStore,
        config: OMEMOPQConfig | None = None,
        log_context: str | None = None,
    ) -> None:
        Observable.__init__(self)
        self._log = logging.LoggerAdapter(log, {"context": log_context or our_address})
        self._our_address = our_address
        self._storage = storage
        self._config = config or OMEMOPQConfig()
        self._device_store: dict[str, set[int]] = defaultdict(set)
        self._group_member_store: dict[str, set[str]] = defaultdict(set)
        self._lock = threading.RLock()
        self._last_sce_metadata: str = ""

        if storage.needs_init():
            self._log.info("Generating PQ OMEMO2 keys")
            self._our_device_id = self._generate_keys()
        else:
            self._our_device_id = storage.get_our_device_id()

        self._engine = _native.ProtocolEngine(
            our_address,
            device_id=self._our_device_id,
            identity_public=storage.get_identity_public(),
            identity_private=storage.get_identity_private(),
            pq_public=storage.get_pq_public(),
            pq_keypair=storage.get_pq_keypair(),
            registration_id=self._our_device_id,
        )
        self._hydrate_engine_keys()
        self.add_device(self._our_address, self._our_device_id)
        for address, device in storage.get_active_device_tuples():
            self.add_device(address, device)
            session = storage.load_session(address, device)
            if session is not None:
                self._engine.import_session(address, device, session)

        self._log.info("Our PQ device id: %s", self._our_device_id)

    def _hydrate_engine_keys(self) -> None:
        for _id, _pub, record in self._storage.load_pending_pre_keys():
            self._engine.store_pre_key(record)
        spk_id = self._storage.get_current_signed_pre_key_id()
        _pub, _sig, record = self._storage.load_signed_pre_key(spk_id)
        self._engine.store_signed_pre_key(record)
        for _id, _pub, _sig, record in self._storage.load_pending_kem_pre_keys():
            self._engine.store_kem_pre_key(record)
        _kid, _kpub, _ksig, krecord = self._storage.load_kem_signed_pre_key()
        self._engine.store_kem_pre_key(krecord)

    def _generate_keys(self) -> int:
        ik_pub, ik_priv = _native.generate_identity_key_pair()
        pq_pub, pq_kp = _native.generate_pq_identity_key_pair()
        tmp = _native.ProtocolEngine("tmp")
        device_id = tmp.our_device_id()
        self._storage.set_our_identity(device_id, ik_pub, ik_priv, pq_pub, pq_kp)

        spk_id, spk_pub, spk_sig, spk_rec = _native.generate_signed_pre_key(1, ik_priv)
        self._storage.store_signed_pre_key(
            spk_id, spk_pub, spk_sig, spk_rec, int(time.time())
        )

        kem_id, kem_pub, kem_sig, kem_rec = _native.generate_kem_pre_key(1, ik_priv)
        assert kem_pub[0] == ML_KEM_1024_TAG
        self._storage.store_kem_pre_key(
            kem_id, kem_pub, kem_sig, kem_rec, last_resort=True
        )

        self._generate_pre_keys(self._config.default_prekey_amount)
        self._generate_kem_pre_keys(self._config.default_kem_prekey_amount)
        return device_id

    def _generate_pre_keys(self, count: int) -> None:
        start = (self._storage.get_current_pre_key_id() or 0) + 1
        for i in range(count):
            pk_id, pub, rec = _native.generate_pre_key(start + i)
            self._storage.store_pre_key(pk_id, pub, rec)

    def _generate_kem_pre_keys(self, count: int) -> None:
        ik_priv = self._storage.get_identity_private()
        start = (self._storage.get_current_kem_pre_key_id() or 1) + 1
        for i in range(count):
            kid, pub, sig, rec = _native.generate_kem_pre_key(start + i, ik_priv)
            if pub[0] != ML_KEM_1024_TAG:
                raise RuntimeError("non-ML-KEM-1024 key generated")
            self._storage.store_kem_pre_key(kid, pub, sig, rec, last_resort=False)

    def get_our_device(self) -> int:
        return self._our_device_id

    @property
    def last_sce_metadata(self) -> str:
        """Non-body SCE <content> children from the last successful decrypt."""
        return self._last_sce_metadata

    def get_our_identity(self) -> tuple[int, bytes]:
        return self._our_device_id, self._storage.get_identity_public()

    def get_our_fingerprint(self, *, formatted: bool = False) -> str:
        fp = _native.classical_fingerprint(self._storage.get_identity_public())
        return fp  # formatting left to UI

    def get_our_hybrid_fingerprint(self) -> str:
        return _native.hybrid_fingerprint(
            self._storage.get_identity_public(), self._storage.get_pq_public()
        )

    def get_bundle(self, namespace: str = NS_OMEMO_PQ) -> OMEMOPQBundle:
        with self._lock:
            self._check_pre_key_count()
            self._check_kem_pre_key_count()
            self._cycle_signed_pre_key()
            self._storage.purge_non_mlkem1024_keys()

            otpks: list[PreKey] = [
                {"key": pub, "id": pk_id, "sig": None}
                for pk_id, pub, _rec in self._storage.load_pending_pre_keys()
            ]
            ik = self._storage.get_identity_public()
            pq_ik = self._storage.get_pq_public()
            spk_id = self._storage.get_current_signed_pre_key_id()
            spk_pub, spk_sig, _spk_rec = self._storage.load_signed_pre_key(spk_id)
            kem_id, kem_pub, kem_sig, _krem = self._storage.load_kem_signed_pre_key()
            kem_otpks: list[PreKey] = [
                {"key": pub, "id": kid, "sig": sig}
                for kid, pub, sig, _rec in self._storage.load_pending_kem_pre_keys()
            ]

            one_time = [(p["id"], p["key"]) for p in kem_otpks]
            kem_binding = bytes(
                _native.compute_kem_binding(kem_id, kem_pub, one_time)
            )
            transcript = bytes(
                _native.compute_bundle_transcript(
                    ik, pq_ik, spk_id, spk_pub, kem_binding
                )
            )
            pq_sig = bytes(_native.pq_identity_sign(self._storage.get_pq_keypair(), transcript))
            ik_sig = bytes(
                _native.classical_sign(self._storage.get_identity_private(), transcript)
            )

            return OMEMOPQBundle(
                device_id=self._our_device_id,
                ik=ik,
                spk={"key": spk_pub, "id": spk_id, "sig": None},
                spk_signature=spk_sig,
                otpks=otpks,
                kem_spk={"key": kem_pub, "id": kem_id, "sig": kem_sig},
                kem_spk_signature=kem_sig,
                kem_otpks=kem_otpks,
                pq_ik=pq_ik,
                pq_sig=pq_sig,
                ik_sig=ik_sig,
                namespace=namespace,
            )

    def build_session(self, address: str, bundle: OMEMOPQBundle) -> None:
        with self._lock:
            if not bundle.kem_spk["key"] or bundle.kem_spk["key"][0] != ML_KEM_1024_TAG:
                raise InvalidBundle("missing or non-ML-KEM-1024 kem-spk")
            if not bundle.pq_ik or not bundle.pq_sig or not bundle.ik_sig:
                raise InvalidBundle("missing hybrid identity signatures")
            for k in bundle.kem_otpks:
                if k["key"][0] != ML_KEM_1024_TAG:
                    raise InvalidBundle("non-ML-KEM-1024 one-time KEM key")

            one_time = [(p["id"], p["key"]) for p in bundle.kem_otpks]
            kem_binding = bytes(
                _native.compute_kem_binding(
                    bundle.kem_spk["id"], bundle.kem_spk["key"], one_time
                )
            )
            if not _native.verify_bundle_transcript(
                bundle.ik,
                bundle.pq_ik,
                bundle.pq_sig,
                bundle.ik_sig,
                bundle.spk["id"],
                bundle.spk["key"],
                kem_binding,
            ):
                raise InvalidBundle("bundle transcript verification failed")

            pinned = self._storage.pin_pq_identity_if_absent(
                address, bundle.ik, bundle.pq_ik
            )
            if pinned is not None and pinned != bundle.pq_ik:
                raise InvalidBundle("pq-ik does not match pin")

            otpk = bundle.pick_prekey()
            kem = bundle.pick_kem_prekey()
            if kem["key"][0] != ML_KEM_1024_TAG:
                raise InvalidBundle("selected KEM key not ML-KEM-1024")

            self._engine.process_bundle(
                address,
                bundle.device_id,
                bundle.ik,
                bundle.spk["id"],
                bundle.spk["key"],
                bundle.spk_signature,
                otpk["id"] if otpk else None,
                otpk["key"] if otpk else None,
                kem["id"],
                kem["key"],
                kem["sig"] or bundle.kem_spk_signature,
                bundle.pq_ik,
                bundle.pq_sig,
                bundle.ik_sig,
                kem_binding,
            )
            self._persist_session(address, bundle.device_id)
            self._storage.save_identity(address, bundle.ik)
            self.add_device(address, bundle.device_id)

    def _persist_session(self, address: str, device_id: int) -> None:
        exported = self._engine.export_session(address, device_id)
        if exported is not None:
            self._storage.store_session(address, device_id, bytes(exported))

    def encrypt(
        self,
        address: str,
        plaintext: str,
        *,
        groupchat: bool = False,
        extra_content: str = "",
    ) -> OMEMOPQMessage | None:
        with self._lock:
            try:
                devices = self._get_devices_for_enc(address, groupchat=groupchat)
            except NoDevicesFound:
                self._log.warning("No devices for encryption: %s", address)
                return None

            mk = new_message_key()
            body = plaintext if plaintext else None
            sce = build_sce_xml(
                body, self._our_address, address, extra_content=extra_content
            )
            enc = encrypt_sce_payload(
                sce, mk, self._our_address, address, self._our_device_id
            )

            keys: dict[str, dict[int, tuple[bytes, bool]]] = defaultdict(dict)
            kex_entries: list[tuple[str, int, bytes]] = []

            for addr, device in devices:
                try:
                    ct, is_prekey = self._engine.encrypt(addr, device, mk)
                    ct_b = bytes(ct)
                    keys[addr][device] = (ct_b, is_prekey)
                    if is_prekey:
                        kex_entries.append((addr, device, ct_b))
                    self._persist_session(addr, device)
                except Exception:
                    self._log.exception("encrypt failed for %s:%s", addr, device)

            if not keys:
                return None

            pq_auth = None
            if kex_entries:
                pq_ik = self._storage.get_pq_public()
                transcript = bytes(
                    _native.compute_kex_auth_transcript(
                        self._our_address,
                        self._our_device_id,
                        self._storage.get_identity_public(),
                        pq_ik,
                        kex_entries,
                    )
                )
                pq_auth = PqAuthSignature(
                    pq_ik=pq_ik,
                    pq_sig=bytes(
                        _native.pq_identity_sign(
                            self._storage.get_pq_keypair(), transcript
                        )
                    ),
                    ik_sig=bytes(
                        _native.classical_sign(
                            self._storage.get_identity_private(), transcript
                        )
                    ),
                )

            flat = {d: v for block in keys.values() for d, v in block.items()}
            return OMEMOPQMessage(
                sid=self._our_device_id,
                keys=dict(keys),
                payload=enc.ciphertext,
                commit=enc.commit,
                pq_auth=pq_auth,
                flat_keys=flat,
            )

    def encrypt_key_transport(
        self, address: str, devices: list[int], *, empty_sce: bool = True
    ) -> OMEMOPQMessage | None:
        """Key-transport / heal / heartbeat. empty_sce=True emits empty SCE payload."""
        with self._lock:
            mk = new_message_key()
            keys: dict[str, dict[int, tuple[bytes, bool]]] = defaultdict(dict)
            kex_entries: list[tuple[str, int, bytes]] = []
            for device in devices:
                try:
                    ct, is_prekey = self._engine.encrypt(address, device, mk)
                    ct_b = bytes(ct)
                    keys[address][device] = (ct_b, is_prekey)
                    if is_prekey:
                        kex_entries.append((address, device, ct_b))
                    self._persist_session(address, device)
                except Exception:
                    self._log.exception("key-transport failed %s:%s", address, device)
            if not keys[address]:
                return None

            payload = None
            commit = None
            if empty_sce:
                sce = build_sce_xml(None, self._our_address, address)
                enc = encrypt_sce_payload(
                    sce, mk, self._our_address, address, self._our_device_id
                )
                payload = enc.ciphertext
                commit = enc.commit

            pq_auth = None
            if kex_entries:
                pq_ik = self._storage.get_pq_public()
                transcript = bytes(
                    _native.compute_kex_auth_transcript(
                        self._our_address,
                        self._our_device_id,
                        self._storage.get_identity_public(),
                        pq_ik,
                        kex_entries,
                    )
                )
                pq_auth = PqAuthSignature(
                    pq_ik=pq_ik,
                    pq_sig=bytes(
                        _native.pq_identity_sign(
                            self._storage.get_pq_keypair(), transcript
                        )
                    ),
                    ik_sig=bytes(
                        _native.classical_sign(
                            self._storage.get_identity_private(), transcript
                        )
                    ),
                )
            return OMEMOPQMessage(
                sid=self._our_device_id,
                keys=dict(keys),
                payload=payload,
                commit=commit,
                pq_auth=pq_auth,
                flat_keys=dict(keys[address]),
            )

    def decrypt_message(
        self,
        omemo_message: OMEMOPQMessage,
        address: str,
        *,
        stanza_time: float | None = None,
        sce_to: str | None = None,
    ) -> tuple[str, str, OMEMOTrust]:
        """Decrypt a PQ OMEMO2 message.

        ``address`` is the sender bare JID (session / SCE ``<from>``).
        ``sce_to`` is the SCE/AEAD recipient bare JID: own bare JID for 1:1,
        room bare JID for MUC (monocles / proto-XEP). Defaults to our address.
        """
        with self._lock:
            if omemo_message.sid == self._our_device_id:
                raise SelfMessage

            to_jid = sce_to if sce_to is not None else self._our_address

            our_keys: dict[int, tuple[bytes, bool]] | None = None
            own = self._our_address.lower()
            for jid, block in omemo_message.keys.items():
                if jid.lower() == own:
                    our_keys = block
                    break
            if our_keys is None:
                our_keys = omemo_message.flat_keys
            if self._our_device_id not in our_keys:
                if self._our_device_id not in omemo_message.flat_keys:
                    raise MessageNotForDevice
                encrypted_key, prekey = omemo_message.flat_keys[self._our_device_id]
            else:
                encrypted_key, prekey = our_keys[self._our_device_id]

            if prekey:
                if omemo_message.pq_auth is None:
                    raise PqAuthFailed("missing pq-auth on kex message")
                entries: list[tuple[str, int, bytes]] = []
                for jid, block in omemo_message.keys.items():
                    for rid, (data, is_pk) in block.items():
                        if is_pk:
                            entries.append((jid, rid, data))
                if not entries and omemo_message.flat_keys:
                    for rid, (data, is_pk) in omemo_message.flat_keys.items():
                        if is_pk:
                            entries.append((address, rid, data))
                sender_ik = bytes(_native.extract_prekey_identity(encrypted_key))
                pq_ik = omemo_message.pq_auth.pq_ik
                if not pq_ik:
                    raise PqAuthFailed("missing pq-ik in pq-auth")
                if not _native.verify_kex_auth(
                    address,
                    omemo_message.sid,
                    sender_ik,
                    pq_ik,
                    omemo_message.pq_auth.pq_sig,
                    omemo_message.pq_auth.ik_sig,
                    entries,
                ):
                    raise PqAuthFailed("pq-auth verification failed")
                pinned = self._storage.pin_pq_identity_if_absent(
                    address, sender_ik, pq_ik
                )
                if pinned is not None and pinned != pq_ik:
                    raise PqAuthFailed("pq-ik does not match existing pin")
                self._storage.save_identity(address, sender_ik)

            try:
                mk = bytes(
                    self._engine.decrypt(
                        address, omemo_message.sid, encrypted_key, prekey
                    )
                )
                self._persist_session(address, omemo_message.sid)
            except Exception as error:
                self._log.warning("decrypt failed: %s", error)
                raise DecryptionFailed from error

            self.add_device(address, omemo_message.sid)

            if omemo_message.payload is None:
                raise KeyExchangeMessage

            if omemo_message.commit is None:
                raise DecryptionFailed

            try:
                sce = decrypt_sce_payload(
                    omemo_message.payload,
                    mk,
                    omemo_message.commit,
                    address,
                    to_jid,
                    omemo_message.sid,
                )
            except Exception as error:
                self._log.warning("payload decrypt failed: %s", error)
                raise DecryptionFailed from error

            if not check_sce_affixes(
                sce, expected_from=address, expected_to=to_jid
            ):
                self._log.warning(
                    "SCE affix check failed for %s (to=%s)", address, to_jid
                )
                raise DecryptionFailed
            if not check_sce_time(sce, stanza_time):
                raise DecryptionFailed

            if sce_is_empty_envelope(sce):
                raise KeyExchangeMessage

            body = parse_sce_body(sce)
            metadata_xml = parse_sce_metadata_xml(sce)
            if body is None:
                body = ""

            fp = _native.classical_fingerprint(
                self._storage.get_identity_infos(address)[0].public_key
                if self._storage.get_identity_infos(address)
                else b""
            )
            trust = OMEMOTrust.UNDECIDED
            infos = self._storage.get_identity_infos(address)
            for info in infos:
                if info.device_id == omemo_message.sid:
                    fp = info.classical_fingerprint
                    trust = info.trust
                    self._storage.set_identity_last_seen(address, info.public_key)
                    break

            if prekey:
                self._notify("republish-bundle", self.get_bundle(NS_OMEMO_PQ))

            if metadata_xml:
                self._last_sce_metadata = metadata_xml
            else:
                self._last_sce_metadata = ""

            return body, fp, trust

    def verify_pq_auth(
        self,
        sender_jid: str,
        sender_device_id: int,
        sender_ik: bytes,
        sender_pq_ik: bytes,
        pq_auth: PqAuthSignature,
        kex_entries: list[tuple[str, int, bytes]],
    ) -> bool:
        return bool(
            _native.verify_kex_auth(
                sender_jid,
                sender_device_id,
                sender_ik,
                sender_pq_ik,
                pq_auth.pq_sig,
                pq_auth.ik_sig,
                kex_entries,
            )
        )

    def set_trust(self, address: str, identity_key: bytes, trust: OMEMOTrust) -> None:
        self._storage.set_trust(address, identity_key, trust)

    def get_identity_infos(
        self,
        address: str,
        *,
        only_active: bool = False,
        trust: list[OMEMOTrust] | OMEMOTrust | None = None,
    ) -> list:
        if address in self._group_member_store:
            members = list(self.get_group_members(address))
            infos = self._storage.get_identity_infos(members)
        else:
            infos = self._storage.get_identity_infos(address)
        if only_active:
            infos = [i for i in infos if i.active]
        if trust is not None:
            if not isinstance(trust, list):
                trust = [trust]
            infos = [i for i in infos if i.trust in trust]
        return infos

    def delete_session(
        self, address: str, device_id: int, *, delete_identity: bool
    ) -> None:
        with self._lock:
            if delete_identity:
                infos = self._storage.get_identity_infos(address)
                for info in infos:
                    if info.device_id == device_id:
                        self._storage.delete_identity(address, info.public_key)
                        break
                self.remove_device(address, device_id)
            self._engine.delete_session(address, device_id)
            self._storage.delete_session(address, device_id)

    def get_devices_without_sessions(self, address: str) -> list[int]:
        known = self.get_devices(address, without_self=True)
        return [
            d
            for d in known
            if not self._storage.contains_session(address, d)
        ]

    def update_devicelist(self, address: str, devicelist: list[int]) -> None:
        capped = list(devicelist)[: self._config.max_devices_per_jid]
        for device in list(capped):
            if device == self.get_our_device():
                continue
            count = self._storage.get_unacknowledged_count(address, device)
            if count > self._config.unacknowledged_count:
                capped.remove(device)
        self._device_store[address] = set(capped)
        self._storage.set_active_state(address, capped)

    def add_device(self, address: str, device: int) -> None:
        self._device_store[address].add(device)

    def remove_device(self, address: str, device: int) -> None:
        self._device_store[address].discard(device)
        self._storage.set_inactive(address, device)

    def get_devices(self, address: str, without_self: bool = False) -> set[int]:
        devices = set(self._device_store[address])
        if without_self:
            devices.discard(self.get_our_device())
        return devices

    def set_group_members(self, group_address: str, group_members: set[str]) -> None:
        self._group_member_store[group_address] = set(group_members)

    def get_group_members(
        self, group_address: str, without_self: bool = True
    ) -> set[str]:
        members = set(self._group_member_store[group_address])
        if without_self:
            members.discard(self._our_address)
        return members

    def clear_group_members(self, group_address: str) -> None:
        self._group_member_store[group_address] = set()

    def add_group_member(self, group_address: str, address: str) -> None:
        self._group_member_store[group_address].add(address)

    def remove_group_member(self, group_address: str, address: str) -> None:
        self._group_member_store[group_address].discard(address)

    def is_our_device_published(self) -> bool:
        return self.get_our_device() in self.get_devices(self._our_address)

    def destroy(self) -> None:
        self._unregister_signals()

    def _get_devices_for_enc(
        self, address: str, *, groupchat: bool
    ) -> set[tuple[str, int]]:
        devices: list[tuple[str, int]] = []
        if groupchat:
            for member in self._group_member_store[address]:
                for d in self.get_devices(member):
                    if self._storage.is_trusted(member, d):
                        devices.append((member, d))
        else:
            for d in self.get_devices(address):
                if self._storage.is_trusted(address, d):
                    devices.append((address, d))
        for d in self.get_devices(self._our_address, without_self=True):
            if self._storage.is_trusted(self._our_address, d):
                devices.append((self._our_address, d))
        if not devices:
            raise NoDevicesFound
        return set(devices)

    def _check_pre_key_count(self) -> None:
        count = self._storage.get_pre_key_count()
        if count < self._config.min_prekey_amount:
            missing = self._config.default_prekey_amount - count
            self._generate_pre_keys(missing)
            self._hydrate_engine_keys()

    def _check_kem_pre_key_count(self) -> None:
        count = self._storage.get_kem_pre_key_count()
        if count < self._config.min_kem_prekey_amount:
            missing = self._config.default_kem_prekey_amount - count
            self._generate_kem_pre_keys(missing)
            self._hydrate_engine_keys()

    def _cycle_signed_pre_key(self) -> None:
        now = int(time.time())
        spk_id = self._storage.get_current_signed_pre_key_id()
        ts = self._storage.get_signed_pre_key_timestamp(spk_id)
        if ts < now - self._config.spk_cycle_seconds:
            ik_priv = self._storage.get_identity_private()
            new_id = spk_id + 1
            _id, pub, sig, rec = _native.generate_signed_pre_key(new_id, ik_priv)
            self._storage.store_signed_pre_key(_id, pub, sig, rec, now)
            kem_id = self._storage.load_kem_signed_pre_key()[0] + 1
            kid, kpub, ksig, krec = _native.generate_kem_pre_key(kem_id, ik_priv)
            self._storage.store_kem_pre_key(
                kid, kpub, ksig, krec, last_resort=True
            )
            self._engine.store_signed_pre_key(rec)
            self._engine.store_kem_pre_key(krec)
        self._storage.remove_old_signed_pre_keys(
            now - self._config.spk_archive_seconds
        )
