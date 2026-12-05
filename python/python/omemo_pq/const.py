# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from enum import IntEnum

NS_OMEMO_PQ = "urn:monocles:omemo-pq:1"
NS_OMEMO_PQ_DEVICES = f"{NS_OMEMO_PQ}:devices"
NS_OMEMO_PQ_BUNDLES = f"{NS_OMEMO_PQ}:bundles"
NS_SCE = "urn:xmpp:sce:1"

PAYLOAD_CUSTOMIZATION = b"monocles:omemo2:payload:v3"
COMMITMENT_CUSTOMIZATION = b"monocles:omemo2:key-commitment:v3"
HYBRID_FP_LABEL = b"monocles:omemo2:ik:v2"

ML_KEM_1024_TAG = 0x0A
HEARTBEAT_COUNTER_THRESHOLD = 53
MAX_DEVICES_PER_JID = 128
MAX_KEY_CANDIDATES = 8
DEFAULT_KEM_PREKEY_AMOUNT = 32
MIN_KEM_PREKEY_AMOUNT = 24
TIME_SKEW_SECONDS = 7 * 24 * 3600


class OMEMOTrust(IntEnum):
    UNTRUSTED = 0
    UNDECIDED = 1
    VERIFIED = 2
    BLIND = 3
