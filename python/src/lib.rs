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

use libsignal_protocol::{
    PQ_IDENTITY_PUBLIC_KEY_LEN, PQ_IDENTITY_SECRET_KEY_LEN, PQ_IDENTITY_SIGNATURE_LEN,
    PQ_IK_SIGNATURE_LEN, PQ_KEM_BINDING_LEN,
};
use pyo3::prelude::*;

use auth::{
    compute_bundle_transcript, compute_kem_binding, compute_kex_auth_transcript,
    verify_bundle_transcript, verify_kex_auth,
};
use engine::{ratchet_position, ProtocolEngine};
use util::{DuplicatedMessageError, SessionBrokenError};
use fingerprint::{
    classical_fingerprint, extract_prekey_identity, hybrid_fingerprint, session_remote_identity,
};
use keys::{
    classical_sign, classical_verify, generate_identity_key_pair, generate_kem_pre_key,
    generate_pq_identity_key_pair, generate_pre_key, generate_signed_pre_key,
    is_ml_kem_1024_public_key, pq_identity_sign, pq_identity_verify,
};
use payload::{
    context_binding, decrypt_sce_payload, encrypt_sce_payload, key_commitment, kmac256,
};

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(generate_identity_key_pair, m)?)?;
    m.add_function(wrap_pyfunction!(generate_pq_identity_key_pair, m)?)?;
    m.add_function(wrap_pyfunction!(pq_identity_sign, m)?)?;
    m.add_function(wrap_pyfunction!(pq_identity_verify, m)?)?;
    m.add_function(wrap_pyfunction!(classical_sign, m)?)?;
    m.add_function(wrap_pyfunction!(classical_verify, m)?)?;
    m.add_function(wrap_pyfunction!(generate_pre_key, m)?)?;
    m.add_function(wrap_pyfunction!(generate_signed_pre_key, m)?)?;
    m.add_function(wrap_pyfunction!(generate_kem_pre_key, m)?)?;
    m.add_function(wrap_pyfunction!(is_ml_kem_1024_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(compute_kem_binding, m)?)?;
    m.add_function(wrap_pyfunction!(compute_bundle_transcript, m)?)?;
    m.add_function(wrap_pyfunction!(verify_bundle_transcript, m)?)?;
    m.add_function(wrap_pyfunction!(compute_kex_auth_transcript, m)?)?;
    m.add_function(wrap_pyfunction!(verify_kex_auth, m)?)?;
    m.add_function(wrap_pyfunction!(hybrid_fingerprint, m)?)?;
    m.add_function(wrap_pyfunction!(classical_fingerprint, m)?)?;
    m.add_function(wrap_pyfunction!(extract_prekey_identity, m)?)?;
    m.add_function(wrap_pyfunction!(session_remote_identity, m)?)?;
    m.add_function(wrap_pyfunction!(kmac256, m)?)?;
    m.add_function(wrap_pyfunction!(context_binding, m)?)?;
    m.add_function(wrap_pyfunction!(key_commitment, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_sce_payload, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_sce_payload, m)?)?;
    m.add_function(wrap_pyfunction!(ratchet_position, m)?)?;
    m.add_class::<ProtocolEngine>()?;
    m.add("DuplicatedMessageError", m.py().get_type::<DuplicatedMessageError>())?;
    m.add("SessionBrokenError", m.py().get_type::<SessionBrokenError>())?;
    m.add("PQ_IDENTITY_PUBLIC_KEY_LEN", PQ_IDENTITY_PUBLIC_KEY_LEN)?;
    m.add("PQ_IDENTITY_SECRET_KEY_LEN", PQ_IDENTITY_SECRET_KEY_LEN)?;
    m.add("PQ_IDENTITY_SIGNATURE_LEN", PQ_IDENTITY_SIGNATURE_LEN)?;
    m.add("PQ_IK_SIGNATURE_LEN", PQ_IK_SIGNATURE_LEN)?;
    m.add("PQ_KEM_BINDING_LEN", PQ_KEM_BINDING_LEN)?;
    m.add("ML_KEM_1024_TAG", 0x0Au8)?;
    m.add("NS_OMEMO_PQ", "urn:monocles:omemo-pq:1")?;
    Ok(())
}
