// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! SCE payload crypto: KMAC256 key derivation + AES-256-GCM.

use libsignal_omemo_bridge::payload;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::util::py_err;

#[pyfunction]
pub(crate) fn encrypt_sce_payload<'py>(
    py: Python<'py>,
    sce_xml: &[u8],
    message_key: &[u8],
    from_jid: &str,
    to_jid: &str,
    sid: u32,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let sealed = payload::encrypt_sce_payload(
        sce_xml.to_vec(),
        message_key.to_vec(),
        from_jid.into(),
        to_jid.into(),
        sid,
    )
    .map_err(py_err)?;
    Ok((
        PyBytes::new(py, &sealed.payload),
        PyBytes::new(py, &sealed.commit),
    ))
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
    let clear = payload::decrypt_sce_payload(
        ciphertext.to_vec(),
        message_key.to_vec(),
        commit.to_vec(),
        from_jid.into(),
        to_jid.into(),
        sid,
    )
    .map_err(|e| PyValueError::new_err(e.message))?;
    Ok(PyBytes::new(py, &clear))
}
