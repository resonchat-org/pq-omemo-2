// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! PyO3 bindings for monocles PQ-OMEMO2 (libsignal protocol crate).
//!
//! Module layout:
//! - [`util`] — shared error / async helpers
//! - [`keys`] — key generation and signatures
//! - [`auth`] — bundle / KEM / KEX transcripts
//! - [`fingerprint`] — fingerprints and identity extraction
//! - [`engine`] — Double Ratchet / PQXDH session engine
//! - [`payload`] — SCE KMAC + AES-GCM

mod auth;
mod engine;
mod fingerprint;
mod keys;
mod payload;
mod util;

use auth::{
    compute_bundle_transcript, compute_kem_binding, compute_kex_auth_transcript,
    verify_bundle_transcript, verify_kex_auth,
};
use engine::{ProtocolEngine, ratchet_position};
use fingerprint::{
    classical_fingerprint, extract_prekey_identity, hybrid_fingerprint, session_remote_identity,
};
use keys::{
    classical_sign, generate_identity_key_pair, generate_kem_pre_keys,
    generate_pq_identity_key_pair, generate_pre_keys, generate_signed_pre_key, pq_identity_sign,
};
use payload::{decrypt_sce_payload, encrypt_sce_payload};
use pyo3::prelude::*;
use util::{DuplicatedMessageError, SessionBrokenError};

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(generate_identity_key_pair, m)?)?;
    m.add_function(wrap_pyfunction!(generate_pq_identity_key_pair, m)?)?;
    m.add_function(wrap_pyfunction!(pq_identity_sign, m)?)?;
    m.add_function(wrap_pyfunction!(classical_sign, m)?)?;
    m.add_function(wrap_pyfunction!(generate_pre_keys, m)?)?;
    m.add_function(wrap_pyfunction!(generate_signed_pre_key, m)?)?;
    m.add_function(wrap_pyfunction!(generate_kem_pre_keys, m)?)?;
    m.add_function(wrap_pyfunction!(compute_kem_binding, m)?)?;
    m.add_function(wrap_pyfunction!(compute_bundle_transcript, m)?)?;
    m.add_function(wrap_pyfunction!(verify_bundle_transcript, m)?)?;
    m.add_function(wrap_pyfunction!(compute_kex_auth_transcript, m)?)?;
    m.add_function(wrap_pyfunction!(verify_kex_auth, m)?)?;
    m.add_function(wrap_pyfunction!(hybrid_fingerprint, m)?)?;
    m.add_function(wrap_pyfunction!(classical_fingerprint, m)?)?;
    m.add_function(wrap_pyfunction!(extract_prekey_identity, m)?)?;
    m.add_function(wrap_pyfunction!(session_remote_identity, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_sce_payload, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_sce_payload, m)?)?;
    m.add_function(wrap_pyfunction!(ratchet_position, m)?)?;
    m.add_class::<ProtocolEngine>()?;
    m.add(
        "DuplicatedMessageError",
        m.py().get_type::<DuplicatedMessageError>(),
    )?;
    m.add(
        "SessionBrokenError",
        m.py().get_type::<SessionBrokenError>(),
    )?;
    Ok(())
}
