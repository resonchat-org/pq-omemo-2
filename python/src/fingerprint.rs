// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! Classical / hybrid fingerprints and identity extraction helpers.

use libsignal_protocol::{PreKeySignalMessage, SessionRecord};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sha3::{Digest, Sha3_512};

use crate::util::py_err;

#[pyfunction]
pub(crate) fn hybrid_fingerprint(identity_key: &[u8], pq_identity_key: &[u8]) -> String {
    let mut h = Sha3_512::new();
    h.update(b"monocles:omemo2:ik:v2");
    h.update(&(identity_key.len() as u32).to_be_bytes());
    h.update(identity_key);
    h.update(&(pq_identity_key.len() as u32).to_be_bytes());
    h.update(pq_identity_key);
    hex::encode(h.finalize())
}

#[pyfunction]
pub(crate) fn classical_fingerprint(identity_key: &[u8]) -> String {
    let body = if identity_key.first() == Some(&0x05) && identity_key.len() == 33 {
        &identity_key[1..]
    } else {
        identity_key
    };
    hex::encode(body)
}

#[pyfunction]
/// Extract the classical identity key embedded in a PreKeySignalMessage
/// without mutating session state. Used to verify `<pq-auth>` before process.
pub(crate) fn extract_prekey_identity<'py>(
    py: Python<'py>,
    ciphertext: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let msg = PreKeySignalMessage::try_from(ciphertext).map_err(py_err)?;
    Ok(PyBytes::new(py, &msg.identity_key().serialize()))
}

#[pyfunction]
/// Remote classical IK from a serialized SessionRecord (omemo-dr-style trust lookup).
pub(crate) fn session_remote_identity<'py>(
    py: Python<'py>,
    record: &[u8],
) -> PyResult<Option<Bound<'py, PyBytes>>> {
    let session = SessionRecord::deserialize(record).map_err(py_err)?;
    match session.remote_identity_key_bytes().map_err(py_err)? {
        Some(ik) => Ok(Some(PyBytes::new(py, &ik))),
        None => Ok(None),
    }
}
