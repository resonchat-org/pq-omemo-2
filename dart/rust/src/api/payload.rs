// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! monocles `XmppOmemo2Message` payload crypto: a KMAC256-derived AES-256-GCM
//! key and IV bound to the context, plus a 64-byte KMAC256 key commitment
//! that is checked (in constant time) before the key is used.
//!
//! KMAC256 is built on the cSHAKE256 of `sha3` and AES-GCM is
//! `signal-crypto`'s, both already in the protocol crate's tree.

use flutter_rust_bridge::frb;
use sha3::digest::{ExtendableOutput, Update};
use sha3::{CShake256, CShake256Core};
use signal_crypto::{Aes256GcmDecryption, Aes256GcmEncryption};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::error::{OmemoPqError, OmemoPqErrorKind, OmemoPqResult};

const MESSAGE_KEY_LEN: usize = 32;
const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
const COMMIT_LEN: usize = 64;
const PAYLOAD_CUSTOMIZATION: &[u8] = b"monocles:omemo2:payload:v3";
const COMMIT_CUSTOMIZATION: &[u8] = b"monocles:omemo2:key-commitment:v3";
const KMAC_RATE: usize = 136;

pub struct SealedPayload {
    /// AES-256-GCM ciphertext with the 16-byte tag appended.
    pub payload: Vec<u8>,
    /// 64-byte key commitment (`<commit>`).
    pub commit: Vec<u8>,
}

fn left_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let mut out = vec![(8 - skip) as u8];
    out.extend_from_slice(&bytes[skip..]);
    out
}

fn right_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let mut out = bytes[skip..].to_vec();
    out.push((8 - skip) as u8);
    out
}

/// NIST SP 800-185 KMAC256 with an `out_len`-byte output.
pub(crate) fn kmac256(key: &[u8], data: &[u8], customization: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = CShake256::from_core(CShake256Core::new_with_function_name(
        b"KMAC",
        customization,
    ));
    let mut padded_key = Zeroizing::new(left_encode(KMAC_RATE as u64));
    padded_key.extend_from_slice(&left_encode(key.len() as u64 * 8));
    padded_key.extend_from_slice(key);
    let fill = padded_key.len().next_multiple_of(KMAC_RATE);
    padded_key.resize(fill, 0);
    h.update(&padded_key);
    h.update(data);
    h.update(&right_encode(out_len as u64 * 8));
    let mut out = vec![0u8; out_len];
    h.finalize_xof_into(&mut out);
    out
}

/// `computeContextBinding`: `"OMEMO2" ‖ 0 ‖ from ‖ 0 ‖ to ‖ 0 ‖ int32be(sid)`.
/// The caller passes normalized bare JIDs; an absent JID is an empty string.
pub(crate) fn context_binding(from_jid: &str, to_jid: &str, sid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + from_jid.len() + to_jid.len());
    out.extend_from_slice(b"OMEMO2\0");
    out.extend_from_slice(from_jid.as_bytes());
    out.push(0);
    out.extend_from_slice(to_jid.as_bytes());
    out.push(0);
    out.extend_from_slice(&sid.to_be_bytes());
    out
}

fn key_commitment(message_key: &[u8], binding: &[u8]) -> Vec<u8> {
    kmac256(message_key, binding, COMMIT_CUSTOMIZATION, COMMIT_LEN)
}

/// 32-byte AES key ‖ 12-byte IV.
fn payload_keys(message_key: &[u8], binding: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(kmac256(
        message_key,
        binding,
        PAYLOAD_CUSTOMIZATION,
        MESSAGE_KEY_LEN + IV_LEN,
    ))
}

fn check_message_key(message_key: &[u8]) -> OmemoPqResult<()> {
    if message_key.len() != MESSAGE_KEY_LEN {
        return Err(OmemoPqError::invalid_argument(format!(
            "OMEMO2 message key must be {MESSAGE_KEY_LEN} bytes, got {}",
            message_key.len()
        )));
    }
    Ok(())
}

fn authentication_failure(message: &str) -> OmemoPqError {
    OmemoPqError::new(OmemoPqErrorKind::PayloadAuthentication, message)
}

/// Encrypt an SCE envelope under `message_key` for the given context.
#[frb(sync)]
pub fn encrypt_sce_payload(
    sce_xml: Vec<u8>,
    message_key: Vec<u8>,
    from_jid: String,
    to_jid: String,
    sid: u32,
) -> OmemoPqResult<SealedPayload> {
    let message_key = Zeroizing::new(message_key);
    check_message_key(&message_key)?;
    let binding = context_binding(&from_jid, &to_jid, sid);
    let keys = payload_keys(&message_key, &binding);
    let mut gcm =
        Aes256GcmEncryption::new(&keys[..MESSAGE_KEY_LEN], &keys[MESSAGE_KEY_LEN..], &binding)
            .map_err(|e| OmemoPqError::invalid_argument(e.to_string()))?;
    let mut payload = sce_xml;
    gcm.encrypt(&mut payload);
    payload.extend_from_slice(&gcm.compute_tag());
    Ok(SealedPayload {
        payload,
        commit: key_commitment(&message_key, &binding),
    })
}

/// Check the key commitment, then decrypt and authenticate the payload.
#[frb(sync)]
pub fn decrypt_sce_payload(
    payload: Vec<u8>,
    message_key: Vec<u8>,
    commit: Vec<u8>,
    from_jid: String,
    to_jid: String,
    sid: u32,
) -> OmemoPqResult<Vec<u8>> {
    let message_key = Zeroizing::new(message_key);
    check_message_key(&message_key)?;
    let binding = context_binding(&from_jid, &to_jid, sid);
    let expected = key_commitment(&message_key, &binding);
    if commit.len() != COMMIT_LEN || !bool::from(expected.ct_eq(&commit)) {
        return Err(authentication_failure("OMEMO2 key commitment mismatch"));
    }
    if payload.len() < TAG_LEN {
        return Err(authentication_failure("OMEMO2 payload too short"));
    }
    let keys = payload_keys(&message_key, &binding);
    let mut gcm =
        Aes256GcmDecryption::new(&keys[..MESSAGE_KEY_LEN], &keys[MESSAGE_KEY_LEN..], &binding)
            .map_err(|e| OmemoPqError::invalid_argument(e.to_string()))?;
    let split = payload.len() - TAG_LEN;
    let mut clear = Zeroizing::new(payload[..split].to_vec());
    gcm.decrypt(&mut clear);
    gcm.verify_tag(&payload[split..])
        .map_err(|_| authentication_failure("OMEMO2 payload authentication failed"))?;
    Ok(std::mem::take(&mut *clear))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(from: u8, to_inclusive: u8) -> Vec<u8> {
        (from..=to_inclusive).collect()
    }

    const ALICE: &str = "alice@example.com";
    const BOB: &str = "bob@example.com";

    #[test]
    fn kmac256_nist_sp800_185_samples_4_to_6() {
        let key = range(0x40, 0x5F);
        let data = range(0x00, 0xC7);
        let k = |d: &[u8], s: &[u8]| hex::encode(kmac256(&key, d, s, 64));
        assert_eq!(
            k(&range(0, 3), b"My Tagged Application"),
            "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7\
             f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
        );
        assert_eq!(
            k(&data, b""),
            "75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691\
             589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69"
        );
        assert_eq!(
            k(&data, b"My Tagged Application"),
            "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d9\
             70fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965"
        );
    }

    #[test]
    fn kmac256_long_key_spans_several_pad_blocks() {
        let short = kmac256(&[1u8; 135], b"x", b"", 32);
        let long = kmac256(&[1u8; 300], b"x", b"", 32);
        assert_ne!(short, long);
        assert_eq!(long, kmac256(&[1u8; 300], b"x", b"", 32));
        // The requested length is part of the input, not a truncation.
        assert_ne!(kmac256(&[1u8; 135], b"x", b"", 64)[..32], short[..]);
    }

    #[test]
    fn context_binding_layout() {
        let mut want = b"OMEMO2\0alice@example.com\0bob@example.com\0".to_vec();
        want.extend_from_slice(&[0, 0, 0, 42]);
        assert_eq!(context_binding(ALICE, BOB, 42), want);
        assert_eq!(context_binding("", "", 1), b"OMEMO2\0\0\0\0\0\0\x01");
        assert_eq!(
            context_binding("", "", 0x8000_0001)[9..],
            [0x80, 0, 0, 1],
            "sid is written as the 32-bit two's complement Java int"
        );
    }

    #[test]
    fn known_answers_shared_with_monocles() {
        let key = [7u8; 32];
        let binding = context_binding(ALICE, BOB, 42);
        assert_eq!(
            hex::encode(key_commitment(&key, &binding)),
            "e04e685382db88563a43d2a5d55218bf917b5b57989b377636d88cf7f479bfc5\
             31b5a1a87a4eeef2909d8510a27f0b83e9f183361686ad5a3b00194794bde224"
        );
        let derived = payload_keys(&key, &binding);
        assert_eq!(
            hex::encode(&derived[..32]),
            "91d133b399016d8ed75e9e585ecdcd7ffb1c95b9b364e188784ccbab610d97e7"
        );
        assert_eq!(hex::encode(&derived[32..]), "058b5c01dd3d1eac0e564269");
    }

    #[test]
    fn sealed_payload_known_answer() {
        let sealed =
            encrypt_sce_payload(b"hello".to_vec(), vec![7; 32], ALICE.into(), BOB.into(), 42)
                .unwrap();
        assert_eq!(hex::encode(&sealed.payload), SEALED_HELLO);
    }

    /// Cross-checked against the earlier pure-Dart KMAC + package:cryptography
    /// AES-GCM implementation.
    const SEALED_HELLO: &str = "4de01b057532bad86e87ffe41dacfdf6eb7bde5213";

    fn seal(plaintext: &[u8]) -> SealedPayload {
        encrypt_sce_payload(plaintext.to_vec(), vec![9; 32], ALICE.into(), BOB.into(), 7).unwrap()
    }

    fn open(s: &SealedPayload, from: &str, to: &str, sid: u32) -> OmemoPqResult<Vec<u8>> {
        decrypt_sce_payload(
            s.payload.clone(),
            vec![9; 32],
            s.commit.clone(),
            from.into(),
            to.into(),
            sid,
        )
    }

    fn kind(r: OmemoPqResult<Vec<u8>>) -> OmemoPqErrorKind {
        r.unwrap_err().kind
    }

    #[test]
    fn round_trip_including_empty_and_block_sized() {
        for len in [0usize, 1, 15, 16, 17, 4096] {
            let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let s = seal(&plain);
            assert_eq!(s.payload.len(), len + TAG_LEN);
            assert_eq!(s.commit.len(), COMMIT_LEN);
            assert_eq!(open(&s, ALICE, BOB, 7).unwrap(), plain);
        }
    }

    #[test]
    fn every_binding_field_is_authenticated() {
        let s = seal(b"hi");
        let auth = OmemoPqErrorKind::PayloadAuthentication;
        assert_eq!(kind(open(&s, "eve@example.com", BOB, 7)), auth);
        assert_eq!(kind(open(&s, ALICE, "eve@example.com", 7)), auth);
        assert_eq!(kind(open(&s, ALICE, BOB, 8)), auth);
        assert_eq!(kind(open(&s, BOB, ALICE, 7)), auth);
        assert_eq!(kind(open(&s, "", BOB, 7)), auth);
    }

    #[test]
    fn tampering_is_refused() {
        let auth = OmemoPqErrorKind::PayloadAuthentication;
        let s = seal(b"hello world");
        for i in [0, s.payload.len() - 1] {
            let mut t = SealedPayload {
                payload: s.payload.clone(),
                commit: s.commit.clone(),
            };
            t.payload[i] ^= 1;
            assert_eq!(kind(open(&t, ALICE, BOB, 7)), auth, "payload byte {i}");
        }
        let mut t = SealedPayload {
            payload: s.payload.clone(),
            commit: s.commit.clone(),
        };
        t.commit[63] ^= 1;
        assert_eq!(kind(open(&t, ALICE, BOB, 7)), auth);
        t.commit = s.commit[..63].to_vec();
        assert_eq!(kind(open(&t, ALICE, BOB, 7)), auth);
        t.commit = vec![];
        assert_eq!(kind(open(&t, ALICE, BOB, 7)), auth);
        let short = SealedPayload {
            payload: s.payload[..TAG_LEN - 1].to_vec(),
            commit: s.commit.clone(),
        };
        assert_eq!(kind(open(&short, ALICE, BOB, 7)), auth);
    }

    #[test]
    fn wrong_key_is_refused_and_bad_lengths_are_argument_errors() {
        let s = seal(b"x");
        let wrong = decrypt_sce_payload(
            s.payload.clone(),
            vec![8; 32],
            s.commit.clone(),
            ALICE.into(),
            BOB.into(),
            7,
        );
        assert_eq!(kind(wrong), OmemoPqErrorKind::PayloadAuthentication);
        let short_key = decrypt_sce_payload(
            s.payload,
            vec![9; 31],
            s.commit,
            ALICE.into(),
            BOB.into(),
            7,
        );
        assert_eq!(kind(short_key), OmemoPqErrorKind::InvalidArgument);
        assert!(encrypt_sce_payload(vec![], vec![0; 33], ALICE.into(), BOB.into(), 1).is_err());
    }
}
