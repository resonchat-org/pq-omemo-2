// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! Identity / PQ / pre-key generation and classical / PQ signatures.

use std::time::SystemTime;

use libsignal_protocol::{
    GenericSignedPreKey, IdentityKeyPair, KeyPair, KyberPreKeyId, KyberPreKeyRecord,
    PqIdentityKeyPair, PreKeyId, PreKeyRecord, PrivateKey, SignedPreKeyId, SignedPreKeyRecord,
    Timestamp, kem,
};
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

fn checked_ids(start_id: u32, count: u32) -> PyResult<impl Iterator<Item = u32>> {
    if start_id.checked_add(count.saturating_sub(1)).is_none() {
        return Err(PyValueError::new_err("pre-key id range out of bounds"));
    }
    Ok((0..count).map(move |offset| start_id + offset))
}

#[pyfunction]
pub(crate) fn generate_pre_keys(
    py: Python<'_>,
    start_id: u32,
    count: u32,
) -> PyResult<Vec<GeneratedPreKey>> {
    let mut rng = OsRng.unwrap_err();
    checked_ids(start_id, count)?
        .map(|id| {
            let pair = KeyPair::generate(&mut rng);
            let record = PreKeyRecord::new(PreKeyId::from(id), &pair);
            Ok((
                id,
                PyBytes::new(py, &pair.public_key.serialize()).into(),
                PyBytes::new(py, &record.serialize().map_err(py_err)?).into(),
            ))
        })
        .collect()
}

#[pyfunction]
pub(crate) fn generate_signed_pre_key(
    py: Python<'_>,
    signed_pre_key_id: u32,
    identity_private: &[u8],
) -> PyResult<GeneratedSignedPreKey> {
    let mut rng = OsRng.unwrap_err();
    let sk = PrivateKey::deserialize(identity_private).map_err(py_err)?;
    let kp = KeyPair::generate(&mut rng);
    let signature = sk
        .calculate_signature(&kp.public_key.serialize(), &mut rng)
        .map_err(py_err)?;
    let timestamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let record = SignedPreKeyRecord::new(
        SignedPreKeyId::from(signed_pre_key_id),
        Timestamp::from_epoch_millis(timestamp),
        &kp,
        &signature,
    );
    Ok((
        signed_pre_key_id,
        PyBytes::new(py, &kp.public_key.serialize()).into(),
        PyBytes::new(py, &signature).into(),
        PyBytes::new(py, &record.serialize().map_err(py_err)?).into(),
    ))
}

#[pyfunction]
pub(crate) fn generate_kem_pre_keys(
    py: Python<'_>,
    start_id: u32,
    count: u32,
    identity_private: &[u8],
) -> PyResult<Vec<GeneratedSignedPreKey>> {
    let sk = PrivateKey::deserialize(identity_private).map_err(py_err)?;
    checked_ids(start_id, count)?
        .map(|id| {
            let record =
                KyberPreKeyRecord::generate(kem::KeyType::MLKEM1024, KyberPreKeyId::from(id), &sk)
                    .map_err(py_err)?;
            let public = record.public_key().map_err(py_err)?.serialize();
            let signature = record.signature().map_err(py_err)?;
            Ok((
                id,
                PyBytes::new(py, &public).into(),
                PyBytes::new(py, &signature).into(),
                PyBytes::new(py, &record.serialize().map_err(py_err)?).into(),
            ))
        })
        .collect()
}
