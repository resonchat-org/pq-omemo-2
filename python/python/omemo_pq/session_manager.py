# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""High-level PQ OMEMO2 session API aligned with omemo_dr.OMEMOSessionManager."""

from __future__ import annotations

import logging
import secrets
import threading
import time
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from omemo_pq import _native, session_remote_identity
from omemo_pq.const import MAX_KEY_CANDIDATES, ML_KEM_1024_TAG, OMEMOTrust
from omemo_pq.exceptions import (
    BrokenSession,
    DecryptionFailed,
    DuplicateMessage,
    InvalidBundle,
    KeyExchangeMessage,
    MessageNotForDevice,
    PqAuthFailed,
    PqIdentityChanged,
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
    parse_sce_envelope,
    sce_is_empty_envelope,
)
from omemo_pq.store import PQStore
from omemo_pq.structs import (
    DecryptedMessage,
    OMEMOPQBundle,
    OMEMOPQConfig,
    OMEMOPQMessage,
    PqAuthSignature,
    PreKey,
)

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class _PendingIdentity:
    address: str
    device: int
    identity_key: bytes
    pq_ik: bytes
    replaced: bool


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
        # (address, device) -> sender ratchet key we last sent a heartbeat for.
        self._heartbeat_ratchet_keys: dict[tuple[str, int], bytes] = {}
        # (address, device) -> ratchet key of the kex chain we already completed.
        self._completed_ratchet_keys: dict[tuple[str, int], bytes] = {}

        new_identity = storage.needs_init()
        if new_identity:
            self._log.info("Generating PQ OMEMO2 keys")
            self._our_device_id = self._generate_identity()
        else:
            self._our_device_id = storage.get_our_device_id()
        purged = storage.purge_non_mlkem1024_keys()
        if purged:
            self._log.info("Purged %s non-ML-KEM-1024 KEM keys", purged)
            storage.prune_last_resort_by_missing_keys()

        # The identity can already be on disk if first-time setup was interrupted.
        if not storage.get_current_signed_pre_key_id():
            self._generate_signed_pre_key(1, int(time.time()))
        try:
            storage.load_kem_signed_pre_key()
        except KeyError:
            self._generate_last_resort_kem_key()
        if new_identity:
            self._generate_pre_keys(self._config.default_prekey_amount)
            self._generate_kem_pre_keys(self._config.default_kem_prekey_amount)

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
        self._add_device(self._our_address, self._our_device_id)
        for address, device in storage.get_active_device_tuples():
            self._add_device(address, device)
            session = storage.load_session(address, device)
            if session is not None:
                self._engine.import_session(address, device, session)

        self._log.info("Our PQ device id: %s", self._our_device_id)

    def _hydrate_engine_keys(self) -> None:
        # Superseded signed / last-resort keys stay usable for handshakes still
        # in flight against an older bundle.
        for _id, _pub, record in self._storage.load_pending_pre_keys():
            self._engine.store_pre_key(record)
        for record in self._storage.load_signed_pre_key_records():
            self._engine.store_signed_pre_key(record)
        for _id, _pub, _sig, record in self._storage.load_pending_kem_pre_keys():
            self._engine.store_kem_pre_key(record)
        for record in self._storage.load_last_resort_kem_records():
            self._engine.store_kem_pre_key(record)
        for kem_id, spk_id, base_key in self._storage.load_last_resort_uses():
            self._engine.mark_kem_base_key_seen(kem_id, spk_id, base_key)

    def _generate_identity(self) -> int:
        ik_pub, ik_priv = _native.generate_identity_key_pair()
        pq_pub, pq_kp = _native.generate_pq_identity_key_pair()
        device_id = secrets.randbelow(0x7FFF_FFFF) + 1
        self._storage.set_our_identity(device_id, ik_pub, ik_priv, pq_pub, pq_kp)
        return device_id

    def _generate_signed_pre_key(self, key_id: int, timestamp: int) -> bytes:
        ik_priv = self._storage.get_identity_private()
        key_id, public, sig, record = _native.generate_signed_pre_key(key_id, ik_priv)
        self._storage.store_signed_pre_key(key_id, public, sig, record, timestamp)
        return record

    def _generate_last_resort_kem_key(self) -> bytes:
        ik_priv = self._storage.get_identity_private()
        ((kem_id, kem_pub, kem_sig, kem_rec),) = _native.generate_kem_pre_keys(
            self._storage.allocate_kem_pre_key_ids(1), 1, ik_priv
        )
        self._storage.store_kem_pre_key(
            kem_id, kem_pub, kem_sig, kem_rec, last_resort=True
        )
        return kem_rec

    def _generate_pre_keys(self, count: int) -> None:
        if count <= 0:
            return
        start = self._storage.allocate_pre_key_ids(count)
        for pk_id, pub, rec in _native.generate_pre_keys(start, count):
            self._storage.store_pre_key(pk_id, pub, rec)

    def _generate_kem_pre_keys(self, count: int) -> None:
        if count <= 0:
            return
        ik_priv = self._storage.get_identity_private()
        start = self._storage.allocate_kem_pre_key_ids(count)
        for kid, pub, sig, rec in _native.generate_kem_pre_keys(start, count, ik_priv):
            self._storage.store_kem_pre_key(kid, pub, sig, rec, last_resort=False)

    def get_our_device(self) -> int:
        return self._our_device_id

    def get_our_identity(self) -> tuple[int, bytes]:
        return self._our_device_id, self._storage.get_identity_public()

    def get_our_fingerprint(self) -> str:
        return _native.classical_fingerprint(self._storage.get_identity_public())

    def get_our_hybrid_fingerprint(self) -> str:
        return _native.hybrid_fingerprint(
            self._storage.get_identity_public(), self._storage.get_pq_public()
        )

    def get_bundle(self) -> OMEMOPQBundle:
        with self._lock:
            self._check_pre_key_count()
            self._check_kem_pre_key_count()
            self._cycle_signed_pre_key()

            otpks: list[PreKey] = [
                {"key": pub, "id": pk_id, "sig": None}
                for pk_id, pub, _rec in self._storage.load_pending_pre_keys()
            ]
            ik = self._storage.get_identity_public()
            pq_ik = self._storage.get_pq_public()
            spk_id = self._storage.get_current_signed_pre_key_id()
            spk_pub, spk_sig, _spk_record = self._storage.load_signed_pre_key(spk_id)
            kem_id, kem_pub, kem_sig, _kem_record = self._storage.load_kem_signed_pre_key()
            kem_otpks: list[PreKey] = [
                {"key": pub, "id": kid, "sig": sig}
                for kid, pub, sig, _rec in self._storage.load_pending_kem_pre_keys()
            ]

            one_time = [(p["id"], p["key"]) for p in kem_otpks]
            kem_binding = bytes(_native.compute_kem_binding(kem_id, kem_pub, one_time))
            transcript = bytes(
                _native.compute_bundle_transcript(
                    ik, pq_ik, spk_id, spk_pub, kem_binding
                )
            )
            pq_sig, ik_sig = self._sign_transcript(transcript)

            return OMEMOPQBundle(
                device_id=self._our_device_id,
                ik=ik,
                spk={"key": spk_pub, "id": spk_id, "sig": None},
                spk_signature=spk_sig,
                otpks=otpks,
                kem_spk={"key": kem_pub, "id": kem_id, "sig": kem_sig},
                kem_otpks=kem_otpks,
                pq_ik=pq_ik,
                pq_sig=pq_sig,
                ik_sig=ik_sig,
            )

    def build_session(self, address: str, bundle: OMEMOPQBundle) -> None:
        with self._lock:
            kem_binding = self._bundle_kem_binding(bundle)
            try:
                identity = self._check_identity(
                    address, bundle.device_id, bundle.ik, bundle.pq_ik
                )
            except (InvalidBundle, PqIdentityChanged):
                # Report an identity conflict only after authenticating the bundle.
                self._verify_bundle_transcript(bundle, kem_binding)
                raise

            otpk = bundle.pick_prekey()
            kem = bundle.pick_kem_prekey()
            kem_signature = kem["sig"]
            if not kem_signature:
                raise InvalidBundle("missing KEM prekey signature")
            self._load_session_if_needed(address, bundle.device_id)
            try:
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
                    kem_signature,
                    bundle.pq_ik,
                    bundle.pq_sig,
                    bundle.ik_sig,
                    kem_binding,
                )
            except (RuntimeError, ValueError, OverflowError) as error:
                raise InvalidBundle(str(error)) from error
            self._commit_identity(identity)
            self._persist_session(address, bundle.device_id)
            self._add_device(address, bundle.device_id)

    def verify_hybrid_fingerprint(
        self, address: str, bundle: OMEMOPQBundle, hybrid: str
    ) -> bool:
        """Out-of-band check of a scanned ``omemo-pq-hfp-`` value (§10.1).

        The only path allowed to replace a pq-ik pin: the user authenticated
        the hybrid fingerprint, which commits to the post-quantum key.
        """
        with self._lock:
            self._verify_bundle_transcript(bundle, self._bundle_kem_binding(bundle))
            if _native.hybrid_fingerprint(bundle.ik, bundle.pq_ik) != hybrid.lower():
                return False
            self._storage.replace_pq_identity_pin(address, bundle.ik, bundle.pq_ik)
            self._storage.set_trust(address, bundle.ik, OMEMOTrust.VERIFIED)
            return True

    def _check_identity(
        self, address: str, device: int, identity_key: bytes, pq_ik: bytes
    ) -> _PendingIdentity:
        """Refuse a key before libsignal sees it; nothing is stored yet.

        The writes happen in :meth:`_commit_identity` once the session was
        actually established (monocles saves identities from inside libsignal),
        so a forged bundle or kex leaves no trace.
        """
        if identity_key == self._storage.get_identity_public():
            # Our own key on someone else's device would inherit VERIFIED.
            raise InvalidBundle("remote device presents our own identity key")
        pinned = self._storage.get_pinned_pq_identity(address, identity_key)
        if pinned is not None and pinned != pq_ik:
            raise PqIdentityChanged("pq-ik does not match existing pin")
        record = self._storage.load_session(address, device)
        previous = session_remote_identity(record) if record is not None else None
        # A key that replaces the one an existing session pins starts UNDECIDED
        # even under blind trust (monocles isReplacingPinnedIdentity).
        replaced = (
            previous is not None
            and bytes(previous) != identity_key
            and self._storage.get_trust_for_identity(address, identity_key) is None
        )
        return _PendingIdentity(address, device, identity_key, pq_ik, replaced)

    def _commit_identity(self, identity: _PendingIdentity) -> None:
        # _check_identity already refused a pin mismatch under the same lock.
        self._storage.pin_pq_identity_if_absent(
            identity.address, identity.identity_key, identity.pq_ik
        )
        self._storage.save_identity(identity.address, identity.identity_key)
        if identity.replaced:
            self._log.warning(
                "Identity key of %s:%s changed", identity.address, identity.device
            )
            self._storage.set_trust(
                identity.address, identity.identity_key, OMEMOTrust.UNDECIDED
            )

    @staticmethod
    def _bundle_kem_binding(bundle: OMEMOPQBundle) -> bytes:
        """Check required hybrid fields and compute the v4 KEM binding."""
        if not bundle.kem_spk["key"] or bundle.kem_spk["key"][0] != ML_KEM_1024_TAG:
            raise InvalidBundle("missing or non-ML-KEM-1024 kem-spk")
        if not bundle.pq_ik or not bundle.pq_sig or not bundle.ik_sig:
            raise InvalidBundle("missing hybrid identity signatures")
        for k in bundle.kem_otpks:
            if not k["key"] or k["key"][0] != ML_KEM_1024_TAG:
                raise InvalidBundle("non-ML-KEM-1024 one-time KEM key")

        one_time = [(p["id"], p["key"]) for p in bundle.kem_otpks]
        return _native.compute_kem_binding(
            bundle.kem_spk["id"], bundle.kem_spk["key"], one_time
        )

    @staticmethod
    def _verify_bundle_transcript(bundle: OMEMOPQBundle, kem_binding: bytes) -> None:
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

    def _persist_session(self, address: str, device_id: int) -> None:
        exported = self._engine.export_session(address, device_id)
        if exported is not None:
            self._storage.store_session(address, device_id, bytes(exported))

    def _load_session_if_needed(self, address: str, device_id: int) -> None:
        if self._engine.has_session(address, device_id):
            return
        record = self._storage.load_session(address, device_id)
        if record is not None:
            self._engine.import_session(address, device_id, record)

    def encrypt(
        self,
        address: str,
        plaintext: str,
        *,
        groupchat: bool = False,
        extra_content: str = "",
        sce_to: str | None = None,
    ) -> OMEMOPQMessage | None:
        """``sce_to`` is the SCE/AEAD recipient when it differs from the
        keyed ``address``: the room bare JID for a MUC private message.
        """
        to_jid = sce_to if sce_to is not None else address
        with self._lock:
            devices = self._get_devices_for_enc(address, groupchat=groupchat)
            mk = new_message_key()
            keys = self._encrypt_key_for_devices(mk, devices)
            if not self._has_remote_recipient(address, keys, groupchat=groupchat):
                self._log.warning("No remote device key for %s; not sending", address)
                return None

            sce = build_sce_xml(
                plaintext or None,
                self._our_address,
                to_jid,
                extra_content=extra_content,
            )
            enc = encrypt_sce_payload(
                sce, mk, self._our_address, to_jid, self._our_device_id
            )
            return self._make_message(keys, enc.ciphertext, enc.commit)

    def encrypt_key_transport(
        self, address: str, devices: list[int]
    ) -> OMEMOPQMessage | None:
        """Heal / heartbeat / session completion: empty SCE envelope (§4.10)."""
        with self._lock:
            mk = new_message_key()
            keys = self._encrypt_key_for_devices(
                mk, [(address, device) for device in devices]
            )
            if not keys:
                return None
            sce = build_sce_xml(None, self._our_address, address)
            enc = encrypt_sce_payload(
                sce, mk, self._our_address, address, self._our_device_id
            )
            return self._make_message(keys, enc.ciphertext, enc.commit)

    def _encrypt_key_for_devices(
        self, mk: bytes, devices: Iterable[tuple[str, int]]
    ) -> dict[str, dict[int, tuple[bytes, bool]]]:
        keys: dict[str, dict[int, tuple[bytes, bool]]] = defaultdict(dict)
        for addr, device in devices:
            try:
                self._load_session_if_needed(addr, device)
                ct, is_prekey = self._engine.encrypt(addr, device, mk)
            except Exception:
                self._log.exception("encrypt failed for %s:%s", addr, device)
                continue
            keys[addr][device] = (bytes(ct), is_prekey)
            self._persist_session(addr, device)
        return dict(keys)

    def _has_remote_recipient(
        self,
        address: str,
        keys: dict[str, dict[int, tuple[bytes, bool]]],
        *,
        groupchat: bool,
    ) -> bool:
        """§4.6.9: a message keyed only to our own devices must not be sent."""
        own = self._our_address.lower()
        if any(addr.lower() != own for addr in keys):
            return True
        if groupchat:
            return (
                address in self._group_member_store
                and not self.get_group_members(address)
            )
        return address.lower() == own

    def _make_message(
        self,
        keys: dict[str, dict[int, tuple[bytes, bool]]],
        payload: bytes,
        commit: bytes,
    ) -> OMEMOPQMessage:
        # Device iteration can interleave owners. Sign the grouped wire order.
        entries = [
            (jid, rid, key, kex)
            for jid, block in keys.items()
            for rid, (key, kex) in block.items()
        ]
        kex_entries = [(jid, rid, key) for jid, rid, key, kex in entries if kex]
        return OMEMOPQMessage(
            sid=self._our_device_id,
            keys=keys,
            payload=payload,
            commit=commit,
            pq_auth=self._sign_kex_auth(kex_entries) if kex_entries else None,
            entries=entries,
        )

    def _sign_kex_auth(
        self, kex_entries: list[tuple[str, int, bytes]]
    ) -> PqAuthSignature:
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
        pq_sig, ik_sig = self._sign_transcript(transcript)
        return PqAuthSignature(pq_ik=pq_ik, pq_sig=pq_sig, ik_sig=ik_sig)

    def _sign_transcript(self, transcript: bytes) -> tuple[bytes, bytes]:
        pq_sig = _native.pq_identity_sign(self._storage.get_pq_keypair(), transcript)
        ik_sig = _native.classical_sign(self._storage.get_identity_private(), transcript)
        return bytes(pq_sig), bytes(ik_sig)

    def decrypt_message(
        self,
        omemo_message: OMEMOPQMessage,
        address: str,
        *,
        stanza_time: float | None = None,
        sce_to: str | None = None,
    ) -> DecryptedMessage:
        """Decrypt a PQ OMEMO2 message.

        ``address`` is the sender bare JID (session / SCE ``<from>``).
        ``sce_to`` is the SCE/AEAD recipient bare JID: own bare JID for 1:1,
        room bare JID for MUC (monocles / proto-XEP). Defaults to our address.
        """
        with self._lock:
            if (
                omemo_message.sid == self._our_device_id
                and address.lower() == self._our_address.lower()
            ):
                raise SelfMessage

            # Session completion also carries a committed, encrypted SCE envelope.
            if omemo_message.payload is None and omemo_message.commit is None:
                # Nothing to display or acknowledge. Never process a header alone.
                raise KeyExchangeMessage
            if omemo_message.payload is None or omemo_message.commit is None:
                raise DecryptionFailed("missing PQ payload or commitment")
            if len(omemo_message.payload) < 16 or len(omemo_message.commit) != 64:
                raise DecryptionFailed("invalid PQ payload or commitment length")

            to_jid = sce_to if sce_to is not None else self._our_address
            candidates = self._select_our_keys(omemo_message)
            any_kex = any(kex for _key, kex in candidates)
            identity = None
            if any_kex:
                identity = self._verify_kex_auth(omemo_message, address, candidates)
                if identity is None:
                    # No KEX candidate could be parsed. A ratchet key can still work.
                    candidates = [(key, kex) for key, kex in candidates if not kex]
                    if not candidates:
                        raise DecryptionFailed("no parsable kex key")
                    any_kex = False

            try:
                self._load_session_if_needed(address, omemo_message.sid)
                mk, encrypted_key, prekey = self._decrypt_first(
                    address, omemo_message.sid, candidates
                )
            except _native.DuplicatedMessageError as error:
                raise DuplicateMessage from error
            except _native.SessionBrokenError as error:
                self._log.warning("decrypt failed: %s", error)
                # monocles: only a ratchet message on a lost/corrupt session
                # is healable; a failed kex is just a failed message.
                if any_kex:
                    raise DecryptionFailed from error
                raise BrokenSession from error
            except Exception as error:
                self._log.warning("decrypt failed: %s", error)
                raise DecryptionFailed from error
            finally:
                if any_kex:
                    self._persist_consumed_keys()
            # A kex identity only counts if a kex key is what decrypted.
            if identity is not None and prekey:
                self._commit_identity(identity)
            self._persist_session(address, omemo_message.sid)
            self._add_device(address, omemo_message.sid)

            if len(mk) != 32:
                raise DecryptionFailed("PQ message key must be 32 bytes")

            try:
                sce_xml = decrypt_sce_payload(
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
            try:
                sce = parse_sce_envelope(sce_xml)
            except ValueError as error:
                self._log.warning("%s", error)
                raise DecryptionFailed from error

            if not check_sce_affixes(sce, expected_from=address, expected_to=to_jid):
                self._log.warning(
                    "SCE affix check failed for %s (to=%s)", address, to_jid
                )
                raise DecryptionFailed
            if not check_sce_time(sce, stanza_time):
                raise DecryptionFailed

            reply_with_key_transport = self._needs_key_transport_reply(
                address, omemo_message.sid, encrypted_key, prekey
            )
            if sce_is_empty_envelope(sce):
                raise KeyExchangeMessage(
                    reply_with_key_transport=reply_with_key_transport
                )

            fingerprint, trust = self._lookup_sender_trust(address, omemo_message.sid)
            return DecryptedMessage(
                body=sce.body or "",
                metadata_xml=sce.metadata_xml,
                fingerprint=fingerprint,
                trust=trust,
                reply_with_key_transport=reply_with_key_transport,
            )

    def _select_our_keys(
        self, omemo_message: OMEMOPQMessage
    ) -> list[tuple[bytes, bool]]:
        """§4.6.4: our device's keys from our own JID's <keys> block only, in
        document order and at most MAX_KEY_CANDIDATES (monocles capCandidates).
        """
        own = self._our_address.lower()
        candidates = []
        count = 0
        # Only cap selection. Verification still covers every KEX in wire order.
        for jid, rid, key, kex in self._message_entries(omemo_message):
            if jid.partition("/")[0].lower() != own:
                continue
            count += 1
            if count > min(128, self._config.max_devices_per_jid):
                break
            if rid == self._our_device_id:
                candidates.append((key, kex))
                if len(candidates) == MAX_KEY_CANDIDATES:
                    break
        if not candidates:
            raise MessageNotForDevice
        return candidates

    @staticmethod
    def _message_entries(
        omemo_message: OMEMOPQMessage,
    ) -> list[tuple[str, int, bytes, bool]]:
        if omemo_message.entries:
            return omemo_message.entries
        return [
            (jid, rid, key, kex)
            for jid, block in omemo_message.keys.items()
            for rid, (key, kex) in block.items()
        ]

    def _decrypt_first(
        self, address: str, device: int, candidates: list[tuple[bytes, bool]]
    ) -> tuple[bytes, bytes, bool]:
        """Trial-decrypt the candidates; libsignal commits state only on success."""
        error: Exception | None = None
        for key, kex in candidates:
            try:
                return bytes(self._engine.decrypt(address, device, key, kex)), key, kex
            except Exception as candidate_error:
                error = candidate_error
        assert error is not None
        raise error

    def _verify_kex_auth(
        self,
        omemo_message: OMEMOPQMessage,
        address: str,
        candidates: list[tuple[bytes, bool]],
    ) -> _PendingIdentity | None:
        try:
            return self._verify_kex_auth_inner(omemo_message, address, candidates)
        except (PqAuthFailed, DecryptionFailed):
            raise
        except Exception as error:
            # Malformed kex key / pq-auth material from the native layer.
            raise DecryptionFailed(f"invalid kex: {error}") from error

    def _verify_kex_auth_inner(
        self,
        omemo_message: OMEMOPQMessage,
        address: str,
        candidates: list[tuple[bytes, bool]],
    ) -> _PendingIdentity | None:
        """monocles verifyHandshake: every kex candidate for us must name the
        same identity key, and pq-auth must sign all kex keys as written.
        """
        sender_ik = None
        for key, kex in candidates:
            if not kex:
                continue
            try:
                ik = bytes(_native.extract_prekey_identity(key))
            except Exception as error:
                # The session cipher cannot process it either.
                self._log.info("skip malformed kex key: %s", error)
                continue
            if sender_ik is not None and ik != sender_ik:
                raise PqAuthFailed("kex keys for this device name different identities")
            sender_ik = ik
        if sender_ik is None:
            return None
        if omemo_message.pq_auth is None:
            raise PqAuthFailed("missing pq-auth on kex message")
        entries = [
            (jid.partition("/")[0], rid, key)
            for jid, rid, key, kex in self._message_entries(omemo_message)
            if kex
        ]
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
        try:
            return self._check_identity(address, omemo_message.sid, sender_ik, pq_ik)
        except InvalidBundle as error:
            raise DecryptionFailed(str(error)) from error

    def _needs_key_transport_reply(
        self, address: str, device: int, encrypted_key: bytes, prekey: bool
    ) -> bool:
        """Session completion after a kex, or XEP-0384 heartbeat (§4.10).

        Only towards devices we already trust and encrypt to.
        """
        if not self._storage.is_trusted(address, device):
            return False
        ratchet_key, counter = _native.ratchet_position(encrypted_key, prekey)
        ratchet_key = bytes(ratchet_key)
        if prekey:
            # The peer resends kex messages on one chain until it hears back;
            # complete that session once, not once per message.
            seen = self._completed_ratchet_keys
        elif counter >= self._config.heartbeat_counter:
            seen = self._heartbeat_ratchet_keys
        else:
            return False
        if seen.get((address, device)) == ratchet_key:
            return False
        seen[(address, device)] = ratchet_key
        return True

    def _persist_consumed_keys(self) -> None:
        """Mirror what libsignal consumed into the store (monocles flushPreKeys).

        One-time EC/KEM keys are deleted; a last-resort KEM use is recorded so
        its replay is refused after a restart. Republish only when the
        published key set actually changed.
        """
        pre_keys, kem_uses = self._engine.drain_consumed_keys()
        changed = False
        for pre_key_id in pre_keys:
            self._storage.remove_pre_key(pre_key_id)
            changed = True
        for kem_id, spk_id, base_key in kem_uses:
            if self._storage.is_last_resort_kem_pre_key(kem_id):
                self._storage.mark_last_resort_used(kem_id, spk_id, bytes(base_key))
                continue
            self._storage.remove_kem_pre_key(kem_id)
            self._engine.remove_kem_pre_key(kem_id)
            changed = True
        if changed:
            # The caller can coalesce notifications and build one current bundle.
            self._notify("republish-bundle")

    def _lookup_sender_trust(self, address: str, device: int) -> tuple[str, OMEMOTrust]:
        infos = self._storage.get_identity_infos(address)
        for info in infos:
            if info.device_id == device:
                self._storage.set_identity_last_seen(address, info.public_key)
                return info.classical_fingerprint, info.trust
        record = self._storage.load_session(address, device)
        identity_key = session_remote_identity(record) if record is not None else None
        if identity_key is None:
            return "", OMEMOTrust.UNDECIDED
        identity_key = bytes(identity_key)
        trust = self._storage.get_trust_for_identity(address, identity_key)
        return (
            _native.classical_fingerprint(identity_key),
            OMEMOTrust.UNDECIDED if trust is None else trust,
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
                self._remove_device(address, device_id)
            self._engine.delete_session(address, device_id)
            self._storage.delete_session(address, device_id)

    def get_devices_without_sessions(self, address: str) -> list[int]:
        known = self.get_devices(address, without_self=True)
        return [d for d in known if not self._storage.contains_session(address, d)]

    def update_devicelist(self, address: str, devicelist: list[int]) -> None:
        capped = list(devicelist)[: self._config.max_devices_per_jid]
        for device in list(capped):
            if (
                address.lower() == self._our_address.lower()
                and device == self.get_our_device()
            ):
                continue
            count = self._storage.get_unacknowledged_count(address, device)
            if count > self._config.unacknowledged_count:
                capped.remove(device)
        self._device_store[address] = set(capped)
        self._storage.set_active_state(address, capped)

    def _add_device(self, address: str, device: int) -> None:
        self._device_store[address].add(device)

    def _remove_device(self, address: str, device: int) -> None:
        self._device_store[address].discard(device)
        self._storage.set_inactive(address, device)

    def get_devices(self, address: str, without_self: bool = False) -> set[int]:
        devices = set(self._device_store[address])
        # Device numbers are scoped to the owner, including our own number.
        if without_self and address.lower() == self._our_address.lower():
            devices.discard(self.get_our_device())
        return devices

    def set_group_members(self, group_address: str, group_members: set[str]) -> None:
        self._group_member_store[group_address] = set(group_members)

    def get_group_members(
        self, group_address: str, without_self: bool = True
    ) -> set[str]:
        members = set(self._group_member_store.get(group_address, ()))
        if without_self:
            members.discard(self._our_address)
        return members

    def destroy(self) -> None:
        self._unregister_signals()

    def _get_devices_for_enc(
        self, address: str, *, groupchat: bool
    ) -> set[tuple[str, int]]:
        devices: list[tuple[str, int]] = []
        if groupchat:
            # Own devices are added below; never key our own sending device.
            for member in self.get_group_members(address):
                for d in self.get_devices(member):
                    if self._storage.is_trusted(member, d):
                        devices.append((member, d))
        else:
            for d in self.get_devices(address, without_self=True):
                if self._storage.is_trusted(address, d):
                    devices.append((address, d))
        for d in self.get_devices(self._our_address, without_self=True):
            if self._storage.is_trusted(self._our_address, d):
                devices.append((self._our_address, d))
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
        # A stamp in the future (clock jump) counts as due, like monocles.
        if ts > now or ts < now - self._config.spk_cycle_seconds:
            self._engine.store_signed_pre_key(
                self._generate_signed_pre_key(spk_id + 1, now)
            )
            self._engine.store_kem_pre_key(self._generate_last_resort_kem_key())
        cutoff = now - self._config.spk_archive_seconds
        for key_id in self._storage.remove_old_signed_pre_keys(cutoff):
            self._engine.remove_signed_pre_key(key_id)
        for key_id in self._storage.remove_old_last_resort_kem_keys(cutoff):
            self._engine.remove_kem_pre_key(key_id)
        self._storage.prune_last_resort_by_missing_keys()
