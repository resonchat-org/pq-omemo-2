// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! Shared PyO3 / async helpers.

use futures::executor::block_on;
use libsignal_protocol::{ProtocolAddress, SignalProtocolError};
use pyo3::create_exception;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;

create_exception!(_native, DuplicatedMessageError, PyRuntimeError);
create_exception!(_native, SessionBrokenError, PyRuntimeError);

pub(crate) fn py_err(e: impl std::fmt::Display) -> PyErr {
    PyRuntimeError::new_err(e.to_string())
}

pub(crate) fn addr(name: &str, device_id: u32) -> PyResult<ProtocolAddress> {
    let device = device_id
        .try_into()
        .map_err(|_| PyValueError::new_err("device_id must be non-zero"))?;
    Ok(ProtocolAddress::new(name.to_owned(), device))
}

pub(crate) fn block<T>(
    fut: impl std::future::Future<Output = Result<T, libsignal_protocol::SignalProtocolError>>,
) -> PyResult<T> {
    block_on(fut).map_err(|e| match e {
        SignalProtocolError::DuplicatedMessage(..) => {
            DuplicatedMessageError::new_err(e.to_string())
        }
        SignalProtocolError::SessionNotFound(..) | SignalProtocolError::InvalidMessage(..) => {
            SessionBrokenError::new_err(e.to_string())
        }
        _ => py_err(e),
    })
}
