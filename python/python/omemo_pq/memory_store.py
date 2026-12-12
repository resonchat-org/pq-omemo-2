# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""In-memory PQStore for tests."""

from __future__ import annotations

import time

from omemo_pq import classical_fingerprint, hybrid_fingerprint, session_remote_identity
from omemo_pq.const import ML_KEM_1024_TAG, OMEMOTrust
from omemo_pq.store import PQStore
from omemo_pq.structs import IdentityInfo


class InMemoryPQStore(PQStore):
    def __init__(self) -> None:
        self._device_id: int | None = None
        self._ik_pub: bytes | None = None
        self._ik_priv: bytes | None = None
        self._pq_pub: bytes | None = None
        self._pq_kp: bytes | None = None
        self._identities: dict[tuple[str, bytes], dict] = {}
        self._pins: dict[tuple[str, bytes], bytes] = {}
        self._prekeys: dict[int, tuple[bytes, bytes]] = {}
        self._signed: dict[int, tuple[bytes, bytes, bytes, int]] = {}
        self._current_spk = 0
        self._kem: dict[int, tuple[bytes, bytes, bytes, bool]] = {}
        self._kem_created: dict[int, int] = {}
        self._current_kem_spk = 0
        self._next_pre_key_id = 1
        self._next_kem_id = 1
        self._sessions: dict[tuple[str, int], bytes] = {}
        self._active: dict[str, set[int]] = {}
        self._last_resort: set[tuple[int, int, bytes]] = set()
        self._unacked: dict[tuple[str, int], int] = {}

    def needs_init(self) -> bool:
        return self._device_id is None

    def set_our_identity(
        self,
        device_id: int,
        identity_public: bytes,
        identity_private: bytes,
        pq_public: bytes,
        pq_keypair: bytes,
    ) -> None:
        self._device_id = device_id
        self._ik_pub = identity_public
        self._ik_priv = identity_private
        self._pq_pub = pq_public
        self._pq_kp = pq_keypair

    def get_our_device_id(self) -> int:
        assert self._device_id is not None
        return self._device_id

    def get_identity_public(self) -> bytes:
        assert self._ik_pub is not None
        return self._ik_pub

    def get_identity_private(self) -> bytes:
        assert self._ik_priv is not None
        return self._ik_priv

    def get_pq_public(self) -> bytes:
        assert self._pq_pub is not None
        return self._pq_pub

    def get_pq_keypair(self) -> bytes:
        assert self._pq_kp is not None
        return self._pq_kp

    def save_identity(self, recipient_id: str, identity_key: bytes) -> None:
        key = (recipient_id, identity_key)
        if key not in self._identities:
            self._identities[key] = {
                "trust": OMEMOTrust.UNDECIDED,
                "active": True,
                "device_id": 0,
                "last_seen": None,
                "pq": None,
            }

    def delete_identity(self, recipient_id: str, identity_key: bytes) -> None:
        self._identities.pop((recipient_id, identity_key), None)
        self._pins.pop((recipient_id, identity_key), None)

    def set_trust(
        self, recipient_id: str, identity_key: bytes, trust: OMEMOTrust
    ) -> None:
        self.save_identity(recipient_id, identity_key)
        self._identities[(recipient_id, identity_key)]["trust"] = trust

    def get_trust_for_identity(
        self, recipient_id: str, identity_key: bytes
    ) -> OMEMOTrust | None:
        row = self._identities.get((recipient_id, identity_key))
        return None if row is None else row["trust"]

    def is_trusted(self, recipient_id: str, device_id: int) -> bool:
        record = self._sessions.get((recipient_id, device_id))
        if record is None:
            return False
        identity_key = session_remote_identity(record)
        if identity_key is None:
            return False
        return self.get_trust_for_identity(recipient_id, bytes(identity_key)) in (
            OMEMOTrust.VERIFIED,
            OMEMOTrust.BLIND,
        )

    def set_identity_last_seen(self, recipient_id: str, identity_key: bytes) -> None:
        self.save_identity(recipient_id, identity_key)
        self._identities[(recipient_id, identity_key)]["last_seen"] = time.time()

    def get_identity_infos(self, recipient_ids: str | list[str]) -> list[IdentityInfo]:
        if isinstance(recipient_ids, str):
            recipient_ids = [recipient_ids]
        sessions_by_ik: dict[bytes, tuple[str, int]] = {}
        for (addr, device_id), record in self._sessions.items():
            if addr not in recipient_ids:
                continue
            rik = session_remote_identity(record)
            if rik is not None:
                sessions_by_ik[bytes(rik)] = (addr, device_id)
        out: list[IdentityInfo] = []
        for (addr, ik), row in self._identities.items():
            if addr not in recipient_ids:
                continue
            session = sessions_by_ik.get(ik)
            if session is None:
                continue
            _saddr, device_id = session
            pq = self._pins.get((addr, ik))
            out.append(
                IdentityInfo(
                    active=row["active"],
                    address=addr,
                    device_id=device_id,
                    label=None,
                    last_seen=row["last_seen"],
                    public_key=ik,
                    pq_public_key=pq,
                    trust=row["trust"],
                    classical_fingerprint=classical_fingerprint(ik),
                    hybrid_fingerprint=(hybrid_fingerprint(ik, pq) if pq else None),
                )
            )
        return out

    def pin_pq_identity_if_absent(
        self, recipient_id: str, identity_key: bytes, pq_identity: bytes
    ) -> bytes:
        key = (recipient_id, identity_key)
        if key in self._pins:
            return self._pins[key]
        self._pins[key] = pq_identity
        return pq_identity

    def get_pinned_pq_identity(
        self, recipient_id: str, identity_key: bytes
    ) -> bytes | None:
        return self._pins.get((recipient_id, identity_key))

    def replace_pq_identity_pin(
        self, recipient_id: str, identity_key: bytes, pq_identity: bytes
    ) -> None:
        self._pins[(recipient_id, identity_key)] = pq_identity

    def get_pre_key_count(self) -> int:
        return len(self._prekeys)

    def load_pending_pre_keys(self) -> list[tuple[int, bytes, bytes]]:
        return [(i, pub, rec) for i, (pub, rec) in self._prekeys.items()]

    def allocate_pre_key_ids(self, count: int) -> int:
        start = self._next_pre_key_id
        self._next_pre_key_id += count
        return start

    def store_pre_key(self, pre_key_id: int, public: bytes, record: bytes) -> None:
        self._prekeys[pre_key_id] = (public, record)

    def remove_pre_key(self, pre_key_id: int) -> None:
        self._prekeys.pop(pre_key_id, None)

    def load_signed_pre_key(self, signed_pre_key_id: int) -> tuple[bytes, bytes, bytes]:
        pub, sig, rec, _ts = self._signed[signed_pre_key_id]
        return pub, sig, rec

    def store_signed_pre_key(
        self,
        signed_pre_key_id: int,
        public: bytes,
        signature: bytes,
        record: bytes,
        timestamp: int,
    ) -> None:
        self._signed[signed_pre_key_id] = (public, signature, record, timestamp)
        self._current_spk = signed_pre_key_id

    def get_current_signed_pre_key_id(self) -> int:
        return self._current_spk

    def get_signed_pre_key_timestamp(self, signed_pre_key_id: int) -> int:
        return self._signed[signed_pre_key_id][3]

    def remove_old_signed_pre_keys(self, older_than: int) -> list[int]:
        expired = [
            sid
            for sid, (_, _, _, timestamp) in self._signed.items()
            if sid != self._current_spk and timestamp < older_than
        ]
        for sid in expired:
            del self._signed[sid]
        return expired

    def load_signed_pre_key_records(self) -> list[bytes]:
        return [rec for _pub, _sig, rec, _ts in self._signed.values()]

    def get_kem_pre_key_count(self) -> int:
        return sum(1 for _k, v in self._kem.items() if not v[3])

    def load_pending_kem_pre_keys(self) -> list[tuple[int, bytes, bytes, bytes]]:
        return [
            (i, pub, sig, rec)
            for i, (pub, sig, rec, last) in self._kem.items()
            if not last
        ]

    def allocate_kem_pre_key_ids(self, count: int) -> int:
        start = self._next_kem_id
        self._next_kem_id += count
        return start

    def store_kem_pre_key(
        self,
        kem_id: int,
        public: bytes,
        signature: bytes,
        record: bytes,
        *,
        last_resort: bool,
    ) -> None:
        self._kem[kem_id] = (public, signature, record, last_resort)
        self._kem_created[kem_id] = int(time.time())
        if last_resort:
            self._current_kem_spk = kem_id

    def load_kem_signed_pre_key(self) -> tuple[int, bytes, bytes, bytes]:
        pub, sig, rec, _ = self._kem[self._current_kem_spk]
        return self._current_kem_spk, pub, sig, rec

    def load_last_resort_kem_records(self) -> list[bytes]:
        return [rec for _pub, _sig, rec, last in self._kem.values() if last]

    def is_last_resort_kem_pre_key(self, kem_id: int) -> bool:
        entry = self._kem.get(kem_id)
        return entry is not None and entry[3]

    def remove_old_last_resort_kem_keys(self, older_than: int) -> list[int]:
        expired = [
            kid
            for kid, (_, _, _, last) in self._kem.items()
            if last
            and kid != self._current_kem_spk
            and self._kem_created[kid] < older_than
        ]
        for kid in expired:
            self.remove_kem_pre_key(kid)
        return expired

    def remove_kem_pre_key(self, kem_id: int) -> None:
        self._kem.pop(kem_id, None)
        self._kem_created.pop(kem_id, None)

    def purge_non_mlkem1024_keys(self) -> int:
        removed = 0
        for kid in list(self._kem):
            if self._kem[kid][0][:1] != bytes([ML_KEM_1024_TAG]):
                self.remove_kem_pre_key(kid)
                removed += 1
        return removed

    def mark_last_resort_used(self, kem_id: int, spk_id: int, base_key: bytes) -> bool:
        tup = (kem_id, spk_id, base_key)
        if tup in self._last_resort:
            return False
        self._last_resort.add(tup)
        return True

    def load_last_resort_uses(self) -> list[tuple[int, int, bytes]]:
        return list(self._last_resort)

    def prune_last_resort_by_missing_keys(self) -> None:
        alive = set(self._kem)
        self._last_resort = {t for t in self._last_resort if t[0] in alive}

    def load_session(self, recipient_id: str, device_id: int) -> bytes | None:
        return self._sessions.get((recipient_id, device_id))

    def store_session(self, recipient_id: str, device_id: int, record: bytes) -> None:
        self._sessions[(recipient_id, device_id)] = record
        self._active.setdefault(recipient_id, set()).add(device_id)
        ik = session_remote_identity(record)
        if ik is not None:
            row = self._identities.get((recipient_id, bytes(ik)))
            if row is not None:
                row["device_id"] = device_id

    def contains_session(self, recipient_id: str, device_id: int) -> bool:
        return (recipient_id, device_id) in self._sessions

    def delete_session(self, recipient_id: str, device_id: int) -> None:
        self._sessions.pop((recipient_id, device_id), None)

    def get_unacknowledged_count(self, recipient_id: str, device_id: int) -> int:
        return self._unacked.get((recipient_id, device_id), 0)

    def get_active_device_tuples(self) -> list[tuple[str, int]]:
        return [(a, d) for a, ds in self._active.items() for d in ds]

    def set_active_state(self, address: str, devicelist: list[int]) -> None:
        self._active[address] = set(devicelist)

    def set_inactive(self, address: str, device_id: int) -> None:
        self._active.get(address, set()).discard(device_id)
