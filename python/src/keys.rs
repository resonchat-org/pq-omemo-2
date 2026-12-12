// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! Identity / PQ / pre-key generation and classical / PQ signatures.

use std::time::SystemTime;

use libsignal_omemo_bridge::keys;
use libsignal_protocol::{IdentityKeyPair, PqIdentityKeyPair, PrivateKey};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rand::TryRngCore as _;
use rand::rngs::OsRng;

use crate::util::py_err;

#[pyfunction]
pub(crate) fn generate_identity_key_pair(py: Python<'_>) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let mut rng = OsRng.unwrap_err();
    let pair = IdentityKeyPair::generate(&mut rng);
    Ok((
        PyBytes::new(py, &pair.identity_key().serialize()).into(),
        PyBytes::new(py, &pair.private_key().serialize()).into(),
    ))
}

#[pyfunction]
pub(crate) fn generate_pq_identity_key_pair(
    py: Python<'_>,
) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let mut rng = OsRng.unwrap_err();
    let pair = PqIdentityKeyPair::generate(&mut rng);
    Ok((
        PyBytes::new(py, &pair.public_key().serialize()).into(),
        PyBytes::new(py, &pair.serialize()).into(),
    ))
}

#[pyfunction]
pub(crate) fn pq_identity_sign<'py>(
    py: Python<'py>,
    key_pair_serialized: &[u8],
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let pair = PqIdentityKeyPair::deserialize(key_pair_serialized).map_err(py_err)?;
    let mut rng = OsRng.unwrap_err();
    let sig = pair.sign(message, &mut rng).map_err(py_err)?;
    Ok(PyBytes::new(py, &sig.serialize()))
}

#[pyfunction]
pub(crate) fn classical_sign<'py>(
    py: Python<'py>,
    private_key: &[u8],
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sk = PrivateKey::deserialize(private_key).map_err(py_err)?;
    let mut rng = OsRng.unwrap_err();
    let sig = sk.calculate_signature(message, &mut rng).map_err(py_err)?;
    Ok(PyBytes::new(py, &sig))
}

type GeneratedPreKey = (u32, Py<PyBytes>, Py<PyBytes>);
type GeneratedSignedPreKey = (u32, Py<PyBytes>, Py<PyBytes>, Py<PyBytes>);

fn allocated_ids(start_id: u32, count: u32) -> PyResult<impl Iterator<Item = u32>> {
    if start_id.checked_add(count.saturating_sub(1)).is_none() {
        return Err(PyValueError::new_err("pre-key id range out of bounds"));
    }
    Ok((0..count).map(move |offset| start_id + offset))
}

fn identity_key_pair_from_private(private: &[u8]) -> PyResult<Vec<u8>> {
    let key = PrivateKey::deserialize(private).map_err(py_err)?;
    Ok(IdentityKeyPair::try_from(key)
        .map_err(py_err)?
        .serialize()
        .into_vec())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[pyfunction]
pub(crate) fn generate_pre_keys(
    py: Python<'_>,
    start_id: u32,
    count: u32,
) -> PyResult<Vec<GeneratedPreKey>> {
    Ok(
        keys::generate_pre_keys_for_ids(allocated_ids(start_id, count)?)
            .map_err(|e| PyValueError::new_err(e.message))?
            .into_iter()
            .map(|(k, record)| {
                (
                    k.id,
                    PyBytes::new(py, &k.public_key).into(),
                    PyBytes::new(py, &record).into(),
                )
            })
            .collect(),
    )
}

fn signed_pre_key_tuple(
    py: Python<'_>,
    id: u32,
    key: &[u8],
    signature: &[u8],
    record: &[u8],
) -> GeneratedSignedPreKey {
    (
        id,
        PyBytes::new(py, key).into(),
        PyBytes::new(py, signature).into(),
        PyBytes::new(py, record).into(),
    )
}

#[pyfunction]
pub(crate) fn generate_signed_pre_key(
    py: Python<'_>,
    signed_pre_key_id: u32,
    identity_private: &[u8],
) -> PyResult<GeneratedSignedPreKey> {
    let (k, record) = keys::generate_signed_pre_key(
        signed_pre_key_id,
        now_ms(),
        identity_key_pair_from_private(identity_private)?,
    )
    .map_err(py_err)?;
    Ok(signed_pre_key_tuple(
        py,
        k.id,
        &k.public_key,
        &k.signature,
        &record,
    ))
}

#[pyfunction]
pub(crate) fn generate_kem_pre_keys(
    py: Python<'_>,
    start_id: u32,
    count: u32,
    identity_private: &[u8],
) -> PyResult<Vec<GeneratedSignedPreKey>> {
    Ok(keys::generate_kem_pre_keys_for_ids(
        allocated_ids(start_id, count)?,
        now_ms(),
        identity_key_pair_from_private(identity_private)?,
    )
    .map_err(|e| PyValueError::new_err(e.message))?
    .into_iter()
    .map(|(k, record)| signed_pre_key_tuple(py, k.id, &k.public_key, &k.signature, &record))
    .collect())
}
