# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""PQ OMEMO2 crypto library (monocles profile), parallel to omemo-dr."""

from __future__ import annotations

from omemo_pq._native import (  # type: ignore[attr-defined]
    ML_KEM_1024_TAG,
    NS_OMEMO_PQ,
    PQ_IDENTITY_PUBLIC_KEY_LEN,
    PQ_IDENTITY_SECRET_KEY_LEN,
    PQ_IDENTITY_SIGNATURE_LEN,
    PQ_IK_SIGNATURE_LEN,
    PQ_KEM_BINDING_LEN,
    ProtocolEngine,
    classical_fingerprint,
    classical_sign,
    classical_verify,
    compute_bundle_transcript,
    compute_kem_binding,
    compute_kex_auth_transcript,
    extract_prekey_identity,
    session_remote_identity,
    generate_identity_key_pair,
    generate_kem_pre_key,
    generate_pq_identity_key_pair,
    generate_pre_key,
    generate_signed_pre_key,
    hybrid_fingerprint,
    is_ml_kem_1024_public_key,
    pq_identity_sign,
    pq_identity_verify,
    verify_bundle_transcript,
    verify_kex_auth,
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
    "ML_KEM_1024_TAG",
    "NS_OMEMO_PQ",
    "OMEMOPQBundle",
    "OMEMOPQConfig",
    "OMEMOPQMessage",
    "OMEMOPQSessionManager",
    "OMEMOTrust",
    "PQ_IDENTITY_PUBLIC_KEY_LEN",
    "PQ_IDENTITY_SECRET_KEY_LEN",
    "PQ_IDENTITY_SIGNATURE_LEN",
    "PQ_IK_SIGNATURE_LEN",
    "PQ_KEM_BINDING_LEN",
    "PreKey",
    "ProtocolEngine",
    "classical_fingerprint",
    "classical_sign",
    "classical_verify",
    "compute_bundle_transcript",
    "compute_kem_binding",
    "compute_kex_auth_transcript",
    "extract_prekey_identity",
    "session_remote_identity",
    "generate_identity_key_pair",
    "generate_kem_pre_key",
    "generate_pq_identity_key_pair",
    "generate_pre_key",
    "generate_signed_pre_key",
    "hybrid_fingerprint",
    "is_ml_kem_1024_public_key",
    "pq_identity_sign",
    "pq_identity_verify",
    "verify_bundle_transcript",
    "verify_kex_auth",
    "__version__",
]
