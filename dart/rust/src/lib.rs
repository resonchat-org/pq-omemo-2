// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! Dart (flutter_rust_bridge) layer of `omemo_pq` over the pq-omemo-2
//! `libsignal-protocol` crate.
//!
//! The bridge is stateless: every call receives the serialized records it
//! needs and returns the records it changed. Persistence, trust and pinning
//! live on the Dart side (mirroring monocles' `SQLiteAxolotlStore`). Rust
//! owns everything that is cryptographic or costly: key generation, the
//! session cipher, transcripts and signatures, fingerprints and the payload
//! AEAD.

mod frb_generated;
mod stores;

pub mod api;
