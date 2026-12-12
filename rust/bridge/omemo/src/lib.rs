// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! Stateless PQ-OMEMO2 operations shared by language bindings. All session
//! changes are returned to the caller for atomic persistence after authentication.

pub mod auth;
pub mod error;
pub mod fingerprint;
pub mod keys;
pub mod payload;
pub mod session;
mod stores;
