// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! Hybrid fingerprint (proto-XEP §4.9.3). The classical fingerprint is plain
//! hex of the 33-byte identity key and stays on the Dart side.

use flutter_rust_bridge::frb;
use libsignal_protocol::PQ_IDENTITY_PUBLIC_KEY_LEN;
use sha3::{Digest, Sha3_512};

use super::error::{OmemoPqError, OmemoPqResult};
use super::keys::identity_key;

const HYBRID_FINGERPRINT_LABEL: &[u8] = b"monocles:omemo2:ik:v2";

/// SHA3-512 over the label and the length-prefixed classical
/// (`IdentityKey.serialize()`, 33 bytes) and ML-DSA-87 keys, lowercase hex.
/// `identity_key` may be the 32-byte raw or the 33-byte serialized form.
#[frb(sync)]
pub fn hybrid_fingerprint(
    identity_key: Vec<u8>,
    pq_identity_key: Vec<u8>,
) -> OmemoPqResult<String> {
    let ik = self::identity_key(&identity_key)?.serialize();
    if pq_identity_key.len() != PQ_IDENTITY_PUBLIC_KEY_LEN {
        return Err(OmemoPqError::invalid_argument(format!(
            "ML-DSA-87 public key must be {PQ_IDENTITY_PUBLIC_KEY_LEN} bytes"
        )));
    }
    let mut h = Sha3_512::new();
    h.update(HYBRID_FINGERPRINT_LABEL);
    h.update((ik.len() as u32).to_be_bytes());
    h.update(&ik);
    h.update((pq_identity_key.len() as u32).to_be_bytes());
    h.update(&pq_identity_key);
    Ok(hex::encode(h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answer_shared_with_monocles() {
        let mut ik = vec![0x11u8; 33];
        ik[0] = 0x05;
        let pq_ik = vec![0x22u8; PQ_IDENTITY_PUBLIC_KEY_LEN];
        let fp = hybrid_fingerprint(ik.clone(), pq_ik.clone()).unwrap();
        assert_eq!(
            fp,
            "6b6ea370b7cbc0078f992487b235ab384a7f272b232e508a2d27da9b42f1def7\
             f2def0daffbdfd91a33065c1e383473a1eacce6e5709833d286c5e399e19c77a"
        );
        assert_eq!(
            hybrid_fingerprint(ik[1..].to_vec(), pq_ik.clone()).unwrap(),
            fp
        );
        assert_ne!(
            hybrid_fingerprint(ik.clone(), vec![0x23; PQ_IDENTITY_PUBLIC_KEY_LEN]).unwrap(),
            fp
        );
        assert!(hybrid_fingerprint(ik.clone(), pq_ik[1..].to_vec()).is_err());
        let mut wrong_prefix = ik;
        wrong_prefix[0] = 0x06;
        assert!(hybrid_fingerprint(wrong_prefix, pq_ik).is_err());
    }
}
