# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from enum import IntEnum

NS_SCE = "urn:xmpp:sce:1"

ML_KEM_1024_TAG = 0x0A
# Trial decryptions one stanza may cost (monocles MAX_KEY_CANDIDATES).
MAX_KEY_CANDIDATES = 8
TIME_SKEW_SECONDS = 7 * 24 * 3600


class OMEMOTrust(IntEnum):
    UNTRUSTED = 0
    UNDECIDED = 1
    VERIFIED = 2
    BLIND = 3
