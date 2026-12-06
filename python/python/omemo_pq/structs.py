# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import TypedDict

from omemo_pq.const import OMEMOTrust


class PreKey(TypedDict):
    key: bytes
    id: int
    sig: bytes | None


@dataclass
class OMEMOPQConfig:
    default_prekey_amount: int = 100
    min_prekey_amount: int = 80
    default_kem_prekey_amount: int = 32
    min_kem_prekey_amount: int = 24
    spk_archive_seconds: int = 86400 * 90
    spk_cycle_seconds: int = 86400 * 30
    unacknowledged_count: int = 2000
    heartbeat_counter: int = 53
    max_devices_per_jid: int = 128


@dataclass
class IdentityInfo:
    active: bool
    address: str
    device_id: int
    label: str | None
    last_seen: float | None
    public_key: bytes
    pq_public_key: bytes | None
    trust: OMEMOTrust
    classical_fingerprint: str
    hybrid_fingerprint: str | None


@dataclass
class OMEMOPQBundle:
    device_id: int
    ik: bytes
    spk: PreKey
    spk_signature: bytes
    otpks: list[PreKey]
    kem_spk: PreKey
    kem_spk_signature: bytes
    kem_otpks: list[PreKey]
    pq_ik: bytes
    pq_sig: bytes
    ik_sig: bytes
    namespace: str
    rev: int = 4

    def pick_prekey(self) -> PreKey | None:
        if not self.otpks:
            return None
        return random.SystemRandom().choice(self.otpks)

    def pick_kem_prekey(self) -> PreKey:
        if self.kem_otpks:
            return random.SystemRandom().choice(self.kem_otpks)
        return self.kem_spk


@dataclass
class PqAuthSignature:
    pq_ik: bytes
    pq_sig: bytes
    ik_sig: bytes


@dataclass
class DecryptedMessage:
    body: str
    # Non-body SCE <content> children, to be re-injected onto the outer stanza.
    metadata_xml: str
    fingerprint: str
    trust: OMEMOTrust
    # Send an empty message back: session completion after a kex, or the
    # XEP-0384 heartbeat (proto §4.10).
    reply_with_empty: bool = False


@dataclass
class OMEMOPQMessage:
    sid: int
    keys: dict[str, dict[int, tuple[bytes, bool]]]  # jid -> rid -> (key, prekey)
    payload: bytes | None
    commit: bytes | None = None
    pq_auth: PqAuthSignature | None = None
    # Every <key> as written (jid, rid, key, kex): one device may hold several
    # keys, and pq-auth covers all kex ones, not just one per device.
    entries: list[tuple[str, int, bytes, bool]] = field(default_factory=list)
