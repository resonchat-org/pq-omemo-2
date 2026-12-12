// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! Bundle / KEM-binding / KEX authentication transcripts.

use libsignal_protocol::{
    IdentityKey, KexAuthEntry, KyberPreKeyId, PqIdentityKey, PqSignature, PublicKey,
    SignedPreKeyId, pq_bundle_transcript, pq_bundle_verify, pq_kem_binding, pq_kex_auth_transcript,
    pq_kex_auth_verify,
};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::PyBytes;

use crate::util::py_err;

#[pyfunction]
pub(crate) fn compute_kem_binding<'py>(
    py: Python<'py>,
    kem_spk_id: u32,
    kem_spk_public: &[u8],
    one_time: Vec<(u32, PyBackedBytes)>,
) -> Bound<'py, PyBytes> {
    let entries: Vec<_> = one_time
        .iter()
        .map(|(id, public)| (KyberPreKeyId::from(*id), public.as_ref()))
        .collect();
    let digest = pq_kem_binding(KyberPreKeyId::from(kem_spk_id), kem_spk_public, &entries);
    PyBytes::new(py, &digest)
}

#[pyfunction]
pub(crate) fn compute_bundle_transcript<'py>(
    py: Python<'py>,
    identity_key: &[u8],
    pq_identity_key: &[u8],
    signed_pre_key_id: u32,
    signed_pre_key_public: &[u8],
    kem_binding: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let ik = IdentityKey::decode(identity_key).map_err(py_err)?;
    let pq = PqIdentityKey::deserialize(pq_identity_key).map_err(py_err)?;
    let spk = PublicKey::deserialize(signed_pre_key_public).map_err(py_err)?;
    let t = pq_bundle_transcript(
        &ik,
        &pq,
        SignedPreKeyId::from(signed_pre_key_id),
        &spk,
        kem_binding,
    );
    Ok(PyBytes::new(py, &t))
}

#[pyfunction]
pub(crate) fn verify_bundle_transcript(
    identity_key: &[u8],
    pq_identity_key: &[u8],
    pq_signature: &[u8],
    ik_signature: &[u8],
    signed_pre_key_id: u32,
    signed_pre_key_public: &[u8],
    kem_binding: &[u8],
) -> PyResult<bool> {
    let ik = IdentityKey::decode(identity_key).map_err(py_err)?;
    let pq = PqIdentityKey::deserialize(pq_identity_key).map_err(py_err)?;
    let pq_sig = PqSignature::deserialize(pq_signature).map_err(py_err)?;
    let spk = PublicKey::deserialize(signed_pre_key_public).map_err(py_err)?;
    Ok(pq_bundle_verify(
        &ik,
        &pq,
        &pq_sig,
        ik_signature,
        SignedPreKeyId::from(signed_pre_key_id),
        &spk,
        kem_binding,
    ))
}

type KexAuthKey = (String, u32, PyBackedBytes);

fn kex_entries(keys: &[KexAuthKey]) -> Vec<KexAuthEntry<'_>> {
    keys.iter()
        .map(|(jid, device_id, message)| KexAuthEntry {
            recipient_jid: jid,
            recipient_device_id: *device_id,
            prekey_message: message.as_ref(),
        })
        .collect()
}

#[pyfunction]
pub(crate) fn compute_kex_auth_transcript<'py>(
    py: Python<'py>,
    sender_jid: &str,
    sender_device_id: u32,
    sender_identity_key: &[u8],
    sender_pq_identity_key: &[u8],
    entries: Vec<KexAuthKey>,
) -> PyResult<Bound<'py, PyBytes>> {
    let ik = IdentityKey::decode(sender_identity_key).map_err(py_err)?;
    let pq = PqIdentityKey::deserialize(sender_pq_identity_key).map_err(py_err)?;
    let kex = kex_entries(&entries);
    Ok(PyBytes::new(
        py,
        &pq_kex_auth_transcript(sender_jid, sender_device_id, &ik, &pq, &kex),
    ))
}

#[pyfunction]
pub(crate) fn verify_kex_auth(
    sender_jid: &str,
    sender_device_id: u32,
    sender_identity_key: &[u8],
    sender_pq_identity_key: &[u8],
    pq_signature: &[u8],
    ik_signature: &[u8],
    entries: Vec<KexAuthKey>,
) -> PyResult<bool> {
    let ik = IdentityKey::decode(sender_identity_key).map_err(py_err)?;
    let kex = kex_entries(&entries);
    Ok(pq_kex_auth_verify(
        sender_jid,
        sender_device_id,
        &ik,
        sender_pq_identity_key,
        pq_signature,
        ik_signature,
        &kex,
    ))
}
