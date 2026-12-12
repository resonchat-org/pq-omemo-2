# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import abc

from omemo_pq.const import OMEMOTrust
from omemo_pq.structs import IdentityInfo


class PQStore(abc.ABC):
    """Persistence interface for PQ OMEMO2 (parallel to omemo_dr.state.store.Store)."""

    # --- local identity ---

    @abc.abstractmethod
    def needs_init(self) -> bool: ...

    @abc.abstractmethod
    def set_our_identity(
        self,
        device_id: int,
        identity_public: bytes,
        identity_private: bytes,
        pq_public: bytes,
        pq_keypair: bytes,
    ) -> None: ...

    @abc.abstractmethod
    def get_our_device_id(self) -> int: ...

    @abc.abstractmethod
    def get_identity_public(self) -> bytes: ...

    @abc.abstractmethod
    def get_identity_private(self) -> bytes: ...

    @abc.abstractmethod
    def get_pq_public(self) -> bytes: ...

    @abc.abstractmethod
    def get_pq_keypair(self) -> bytes: ...

    # --- remote identities / trust / pins ---

    @abc.abstractmethod
    def save_identity(self, recipient_id: str, identity_key: bytes) -> None: ...

    @abc.abstractmethod
    def delete_identity(self, recipient_id: str, identity_key: bytes) -> None: ...

    @abc.abstractmethod
    def set_trust(
        self, recipient_id: str, identity_key: bytes, trust: OMEMOTrust
    ) -> None: ...

    @abc.abstractmethod
    def get_trust_for_identity(
        self, recipient_id: str, identity_key: bytes
    ) -> OMEMOTrust | None: ...

    @abc.abstractmethod
    def is_trusted(self, recipient_id: str, device_id: int) -> bool: ...

    @abc.abstractmethod
    def set_identity_last_seen(
        self, recipient_id: str, identity_key: bytes
    ) -> None: ...

    @abc.abstractmethod
    def get_identity_infos(
        self, recipient_ids: str | list[str]
    ) -> list[IdentityInfo]: ...

    @abc.abstractmethod
    def pin_pq_identity_if_absent(
        self, recipient_id: str, identity_key: bytes, pq_identity: bytes
    ) -> bytes:
        """Pin ``pq_identity`` unless a pin exists; returns the pin in effect."""

    @abc.abstractmethod
    def get_pinned_pq_identity(
        self, recipient_id: str, identity_key: bytes
    ) -> bytes | None: ...

    @abc.abstractmethod
    def replace_pq_identity_pin(
        self, recipient_id: str, identity_key: bytes, pq_identity: bytes
    ) -> None: ...

    # --- EC prekeys ---

    @abc.abstractmethod
    def get_pre_key_count(self) -> int: ...

    @abc.abstractmethod
    def load_pending_pre_keys(self) -> list[tuple[int, bytes, bytes]]:
        """list of (id, public, record)."""

    @abc.abstractmethod
    def allocate_pre_key_ids(self, count: int) -> int:
        """Reserve ``count`` never-used ids; returns the first."""

    @abc.abstractmethod
    def store_pre_key(self, pre_key_id: int, public: bytes, record: bytes) -> None: ...

    @abc.abstractmethod
    def remove_pre_key(self, pre_key_id: int) -> None: ...

    # --- signed prekey ---

    @abc.abstractmethod
    def load_signed_pre_key(self, signed_pre_key_id: int) -> tuple[bytes, bytes, bytes]:
        """(public, signature, record)."""

    @abc.abstractmethod
    def store_signed_pre_key(
        self,
        signed_pre_key_id: int,
        public: bytes,
        signature: bytes,
        record: bytes,
        timestamp: int,
    ) -> None: ...

    @abc.abstractmethod
    def get_current_signed_pre_key_id(self) -> int: ...

    @abc.abstractmethod
    def get_signed_pre_key_timestamp(self, signed_pre_key_id: int) -> int: ...

    @abc.abstractmethod
    def remove_old_signed_pre_keys(self, older_than: int) -> list[int]:
        """Remove and return the IDs of expired signed prekeys."""

    @abc.abstractmethod
    def load_signed_pre_key_records(self) -> list[bytes]:
        """Every retained signed prekey (current and superseded)."""

    # --- KEM prekeys ---

    @abc.abstractmethod
    def get_kem_pre_key_count(self) -> int: ...

    @abc.abstractmethod
    def load_pending_kem_pre_keys(self) -> list[tuple[int, bytes, bytes, bytes]]:
        """(id, public, signature, record) one-time only."""

    @abc.abstractmethod
    def allocate_kem_pre_key_ids(self, count: int) -> int:
        """Reserve ``count`` never-used KEM ids (one-time and last-resort share them)."""

    @abc.abstractmethod
    def store_kem_pre_key(
        self,
        kem_id: int,
        public: bytes,
        signature: bytes,
        record: bytes,
        *,
        last_resort: bool,
    ) -> None: ...

    @abc.abstractmethod
    def load_kem_signed_pre_key(self) -> tuple[int, bytes, bytes, bytes]:
        """Current last-resort (id, public, signature, record)."""

    @abc.abstractmethod
    def load_last_resort_kem_records(self) -> list[bytes]:
        """Every retained last-resort KEM key (current and superseded)."""

    @abc.abstractmethod
    def is_last_resort_kem_pre_key(self, kem_id: int) -> bool: ...

    @abc.abstractmethod
    def remove_old_last_resort_kem_keys(self, older_than: int) -> list[int]:
        """Remove and return the IDs of expired last-resort KEM keys."""

    @abc.abstractmethod
    def remove_kem_pre_key(self, kem_id: int) -> None: ...

    @abc.abstractmethod
    def purge_non_mlkem1024_keys(self) -> int: ...

    # --- last-resort replay ---

    @abc.abstractmethod
    def mark_last_resort_used(self, kem_id: int, spk_id: int, base_key: bytes) -> bool:
        """Return False if duplicate (replay)."""

    @abc.abstractmethod
    def load_last_resort_uses(self) -> list[tuple[int, int, bytes]]:
        """(kem_id, spk_id, base_key) of every recorded last-resort use."""

    @abc.abstractmethod
    def prune_last_resort_by_missing_keys(self) -> None: ...

    # --- sessions ---

    @abc.abstractmethod
    def load_session(self, recipient_id: str, device_id: int) -> bytes | None: ...

    @abc.abstractmethod
    def store_session(
        self, recipient_id: str, device_id: int, record: bytes
    ) -> None: ...

    @abc.abstractmethod
    def contains_session(self, recipient_id: str, device_id: int) -> bool: ...

    @abc.abstractmethod
    def delete_session(self, recipient_id: str, device_id: int) -> None: ...

    @abc.abstractmethod
    def get_unacknowledged_count(self, recipient_id: str, device_id: int) -> int: ...

    @abc.abstractmethod
    def get_active_device_tuples(self) -> list[tuple[str, int]]: ...

    @abc.abstractmethod
    def set_active_state(self, address: str, devicelist: list[int]) -> None: ...

    @abc.abstractmethod
    def set_inactive(self, address: str, device_id: int) -> None: ...
