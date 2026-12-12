// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! PyO3 bindings for monocles PQ-OMEMO2 (libsignal protocol crate).

mod auth;
mod engine;
mod fingerprint;
mod keys;
mod payload;
mod util;

#[pyo3::pymodule]
mod _native {
    #[pymodule_export]
    use super::{
        auth::{
            compute_bundle_transcript, compute_kem_binding, compute_kex_auth_transcript,
            verify_bundle_transcript, verify_kex_auth,
        },
        engine::{ProtocolEngine, ratchet_position},
        fingerprint::{
            classical_fingerprint, extract_prekey_identity, hybrid_fingerprint,
            session_remote_identity,
        },
        keys::{
            classical_sign, generate_identity_key_pair, generate_kem_pre_keys,
            generate_pq_identity_key_pair, generate_pre_keys, generate_signed_pre_key,
            pq_identity_sign,
        },
        payload::{decrypt_sce_payload, encrypt_sce_payload},
        util::{DuplicatedMessageError, SessionBrokenError},
    };
}
