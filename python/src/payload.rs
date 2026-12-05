// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! SCE payload crypto: KMAC256 key derivation + AES-256-GCM.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sha3_kmac::Kmac256;
use subtle::ConstantTimeEq;

use crate::util::py_err;

const PAYLOAD_CUSTOMIZATION: &[u8] = b"monocles:omemo2:payload:v3";
const COMMITMENT_CUSTOMIZATION: &[u8] = b"monocles:omemo2:key-commitment:v3";

fn kmac256_raw(
    key: &[u8],
    data: &[u8],
    customization: &[u8],
    out_len: usize,
) -> PyResult<Vec<u8>> {
    let mut mac = Kmac256::new(key, customization)
        .map_err(|_| PyValueError::new_err("KMAC256 key must be at least 32 bytes"))?;
    mac.update(data);
    let mut out = vec![0u8; out_len];
    mac.finalize_into(&mut out);
    Ok(out)
}

fn context_binding_raw(from_jid: &str, to_jid: &str, sid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + from_jid.len() + to_jid.len());
    out.extend_from_slice(b"OMEMO2\x00");
    out.extend_from_slice(from_jid.as_bytes());
    out.push(0);
    out.extend_from_slice(to_jid.as_bytes());
    out.push(0);
    out.extend_from_slice(&sid.to_be_bytes());
    out
}

fn derive_payload_keys_raw(
    message_key: &[u8],
    binding: &[u8],
) -> PyResult<([u8; 32], [u8; 12])> {
    let derived = kmac256_raw(message_key, binding, PAYLOAD_CUSTOMIZATION, 44)?;
    let mut aes_key = [0u8; 32];
    let mut iv = [0u8; 12];
    aes_key.copy_from_slice(&derived[..32]);
    iv.copy_from_slice(&derived[32..44]);
    Ok((aes_key, iv))
}

fn key_commitment_raw(message_key: &[u8], binding: &[u8]) -> PyResult<Vec<u8>> {
    kmac256_raw(message_key, binding, COMMITMENT_CUSTOMIZATION, 64)
}

#[pyfunction]
pub(crate) fn kmac256<'py>(
    py: Python<'py>,
    key: &[u8],
    data: &[u8],
    customization: &[u8],
    output_len: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    if output_len == 0 || output_len > 256 {
        return Err(PyValueError::new_err("invalid KMAC output length"));
    }
    let out = kmac256_raw(key, data, customization, output_len)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
pub(crate) fn context_binding<'py>(
    py: Python<'py>,
    from_jid: &str,
    to_jid: &str,
    sid: u32,
) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &context_binding_raw(from_jid, to_jid, sid))
}

#[pyfunction]
pub(crate) fn key_commitment<'py>(
    py: Python<'py>,
    message_key: &[u8],
    binding: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    Ok(PyBytes::new(py, &key_commitment_raw(message_key, binding)?))
}

#[pyfunction]
pub(crate) fn encrypt_sce_payload<'py>(
    py: Python<'py>,
    sce_xml: &[u8],
    message_key: &[u8],
    from_jid: &str,
    to_jid: &str,
    sid: u32,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let binding = context_binding_raw(from_jid, to_jid, sid);
    let (aes_key, iv) = derive_payload_keys_raw(message_key, &binding)?;
    let commit = key_commitment_raw(message_key, &binding)?;
    let cipher = Aes256Gcm::new_from_slice(&aes_key).map_err(py_err)?;
    let nonce = aes_gcm::Nonce::from_slice(&iv);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: sce_xml,
                aad: &binding,
            },
        )
        .map_err(|_| PyRuntimeError::new_err("AES-GCM encrypt failed"))?;
    Ok((PyBytes::new(py, &ciphertext), PyBytes::new(py, &commit)))
}

#[pyfunction]
pub(crate) fn decrypt_sce_payload<'py>(
    py: Python<'py>,
    ciphertext: &[u8],
    message_key: &[u8],
    commit: &[u8],
    from_jid: &str,
    to_jid: &str,
    sid: u32,
) -> PyResult<Bound<'py, PyBytes>> {
    let binding = context_binding_raw(from_jid, to_jid, sid);
    let expected = key_commitment_raw(message_key, &binding)?;
    if expected.len() != commit.len() || !bool::from(expected.ct_eq(commit)) {
        return Err(PyValueError::new_err("key commitment mismatch"));
    }
    let (aes_key, iv) = derive_payload_keys_raw(message_key, &binding)?;
    let cipher = Aes256Gcm::new_from_slice(&aes_key).map_err(py_err)?;
    let nonce = aes_gcm::Nonce::from_slice(&iv);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &binding,
            },
        )
        .map_err(|_| PyValueError::new_err("AES-GCM decrypt failed"))?;
    Ok(PyBytes::new(py, &plaintext))
}
