# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""PQ OMEMO2 crypto library (monocles profile), parallel to omemo-dr."""

from __future__ import annotations

from omemo_pq._native import (  # type: ignore[attr-defined]
    classical_fingerprint,
    hybrid_fingerprint,
    session_remote_identity,
)
from omemo_pq.const import OMEMOTrust
from omemo_pq.session_manager import OMEMOPQSessionManager
from omemo_pq.structs import (
    OMEMOPQBundle,
    OMEMOPQConfig,
    OMEMOPQMessage,
    PreKey,
)

__version__ = "0.1.0"

__all__ = [
    "OMEMOPQBundle",
    "OMEMOPQConfig",
    "OMEMOPQMessage",
    "OMEMOPQSessionManager",
    "OMEMOTrust",
    "PreKey",
    "classical_fingerprint",
    "hybrid_fingerprint",
    "session_remote_identity",
    "__version__",
]
