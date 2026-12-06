// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! The bridged API, one module per concern (laid out like the Python
//! binding's `keys` / `auth` / `fingerprint` / `payload` / `engine`).

pub mod auth;
pub mod error;
pub mod fingerprint;
pub mod keys;
pub mod payload;
pub mod session;
