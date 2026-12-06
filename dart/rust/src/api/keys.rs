// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! Key material: the classical (Curve25519 / XEdDSA) and post-quantum
//! (ML-DSA-87) identities and the pre-key records a bundle publishes. Records
//! cross the bridge in their libsignal protobuf serialization, public keys in
//! their libsignal serialization (33-byte `05 ‖ x` for Curve25519, 1569-byte
//! `0A ‖ pk` for ML-KEM-1024).

use flutter_rust_bridge::frb;
use libsignal_protocol::{
    GenericSignedPreKey, IdentityKey, IdentityKeyPair, KeyPair, KyberPreKeyId, KyberPreKeyRecord,
    PqIdentityKey, PqIdentityKeyPair, PqSignature, PreKeyId, PreKeyRecord, PublicKey,
    SignedPreKeyId, SignedPreKeyRecord, Timestamp, kem,
};

use super::error::{OmemoPqError, OmemoPqResult};

pub struct IdentityKeyPairData {
    /// libsignal `IdentityKeyPair` serialization (keep secret).
    pub key_pair: Vec<u8>,
    /// `IdentityKey.serialize()`: 33 bytes, `05` prefix.
    pub public_key: Vec<u8>,
}

pub struct PqIdentityKeyPairData {
    /// FIPS 204 `sk ‖ vk` (keep secret).
    pub key_pair: Vec<u8>,
    /// ML-DSA-87 verification key, 2592 bytes.
    pub public_key: Vec<u8>,
}

pub struct PreKeyInfo {
    pub id: u32,
    /// 33-byte serialized public key.
    pub public_key: Vec<u8>,
}

pub struct SignedPreKeyInfo {
    pub id: u32,
    pub timestamp_ms: i64,
    /// 33-byte serialized public key.
    pub public_key: Vec<u8>,
    /// XEdDSA of the identity key over `public_key`.
    pub signature: Vec<u8>,
}

pub struct KemPreKeyInfo {
    pub id: u32,
    pub timestamp_ms: i64,
    /// Tagged ML-KEM-1024 public key (1569 bytes, leading 0x0A).
    pub public_key: Vec<u8>,
    /// XEdDSA of the identity key over `public_key`.
    pub signature: Vec<u8>,
}

pub(crate) fn identity_key_pair(serialized: &[u8]) -> OmemoPqResult<IdentityKeyPair> {
    IdentityKeyPair::try_from(serialized).map_err(OmemoPqError::from)
}

/// Accepts the 33-byte libsignal form or the raw 32-byte Curve25519 key the
/// OMEMO2 bundle carries (monocles `IqParser.decodeOmemo2EcPublicKey`).
pub(crate) fn ec_public_key(bytes: &[u8]) -> OmemoPqResult<PublicKey> {
    match bytes.len() {
        32 => PublicKey::from_djb_public_key_bytes(bytes).map_err(OmemoPqError::signal),
        33 if bytes[0] == 0x05 => PublicKey::deserialize(bytes).map_err(OmemoPqError::signal),
        n => Err(OmemoPqError::invalid_argument(format!(
            "EC public key must be 32 bytes or 33 bytes with a 0x05 prefix, got {n}"
        ))),
    }
}

pub(crate) fn identity_key(bytes: &[u8]) -> OmemoPqResult<IdentityKey> {
    Ok(IdentityKey::new(ec_public_key(bytes)?))
}

fn timestamp(ms: i64) -> Timestamp {
    Timestamp::from_epoch_millis(ms.max(0) as u64)
}

fn identity_data(pair: &IdentityKeyPair) -> IdentityKeyPairData {
    IdentityKeyPairData {
        key_pair: pair.serialize().into_vec(),
        public_key: pair.identity_key().serialize().into_vec(),
    }
}

fn xeddsa(identity: &IdentityKeyPair, message: &[u8]) -> OmemoPqResult<Box<[u8]>> {
    identity
        .private_key()
        .calculate_signature(message, &mut rand::rng())
        .map_err(OmemoPqError::signal)
}

// ------------------------------------------------------------------ identities

pub async fn generate_identity_key_pair() -> IdentityKeyPairData {
    identity_data(&IdentityKeyPair::generate(&mut rand::rng()))
}

#[frb(sync)]
pub fn identity_key_pair_public(key_pair: Vec<u8>) -> OmemoPqResult<Vec<u8>> {
    Ok(identity_key_pair(&key_pair)?
        .identity_key()
        .serialize()
        .into_vec())
}

pub async fn generate_pq_identity_key_pair() -> PqIdentityKeyPairData {
    let pair = PqIdentityKeyPair::generate(&mut rand::rng());
    PqIdentityKeyPairData {
        key_pair: pair.serialize().into_vec(),
        public_key: pair.public_key().serialize().into_vec(),
    }
}

#[frb(sync)]
pub fn pq_identity_key_pair_public(key_pair: Vec<u8>) -> OmemoPqResult<Vec<u8>> {
    Ok(PqIdentityKeyPair::deserialize(&key_pair)?
        .public_key()
        .serialize()
        .into_vec())
}

/// ML-DSA-87 signature under the FIPS 204 context `monocles:omemo2:pqid:v1`.
pub async fn pq_identity_sign(key_pair: Vec<u8>, message: Vec<u8>) -> OmemoPqResult<Vec<u8>> {
    let pair = PqIdentityKeyPair::deserialize(&key_pair)?;
    Ok(pair
        .sign(&message, &mut rand::rng())?
        .serialize()
        .into_vec())
}

pub async fn pq_identity_verify(public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> bool {
    let (Ok(key), Ok(sig)) = (
        PqIdentityKey::deserialize(&public_key),
        PqSignature::deserialize(&signature),
    ) else {
        return false;
    };
    key.verify(&message, &sig)
}

// -------------------------------------------------------------------- pre-keys

fn checked_ids(start_id: u32, count: u32) -> OmemoPqResult<std::ops::Range<u32>> {
    let end = start_id
        .checked_add(count)
        .filter(|_| start_id > 0)
        .ok_or_else(|| OmemoPqError::invalid_argument("pre-key id range out of bounds"))?;
    Ok(start_id..end)
}

/// One-time EC pre-keys with consecutive ids `start_id ..< start_id + count`.
pub async fn generate_pre_keys(
    start_id: u32,
    count: u32,
) -> OmemoPqResult<Vec<(PreKeyInfo, Vec<u8>)>> {
    let mut csprng = rand::rng();
    checked_ids(start_id, count)?
        .map(|id| {
            let pair = KeyPair::generate(&mut csprng);
            let record = PreKeyRecord::new(PreKeyId::from(id), &pair).serialize()?;
            let info = PreKeyInfo {
                id,
                public_key: pair.public_key.serialize().into_vec(),
            };
            Ok((info, record))
        })
        .collect()
}

#[frb(sync)]
pub fn pre_key_info(record: Vec<u8>) -> OmemoPqResult<PreKeyInfo> {
    let record = PreKeyRecord::deserialize(&record)?;
    Ok(PreKeyInfo {
        id: record.id()?.into(),
        public_key: record.public_key()?.serialize().into_vec(),
    })
}

/// EC signed pre-key; signed with the identity key's XEdDSA over the 33-byte
/// serialized public key.
pub async fn generate_signed_pre_key(
    id: u32,
    timestamp_ms: i64,
    identity_key_pair: Vec<u8>,
) -> OmemoPqResult<(SignedPreKeyInfo, Vec<u8>)> {
    let identity = self::identity_key_pair(&identity_key_pair)?;
    let pair = KeyPair::generate(&mut rand::rng());
    let public_key = pair.public_key.serialize();
    let signature = xeddsa(&identity, &public_key)?;
    let record = SignedPreKeyRecord::new(
        SignedPreKeyId::from(id),
        timestamp(timestamp_ms),
        &pair,
        &signature,
    )
    .serialize()?;
    let info = SignedPreKeyInfo {
        id,
        timestamp_ms: timestamp_ms.max(0),
        public_key: public_key.into_vec(),
        signature: signature.into_vec(),
    };
    Ok((info, record))
}

#[frb(sync)]
pub fn signed_pre_key_info(record: Vec<u8>) -> OmemoPqResult<SignedPreKeyInfo> {
    let record = SignedPreKeyRecord::deserialize(&record)?;
    Ok(SignedPreKeyInfo {
        id: record.id()?.into(),
        timestamp_ms: record.timestamp()?.epoch_millis() as i64,
        public_key: record.public_key()?.serialize().into_vec(),
        signature: record.signature()?,
    })
}

/// ML-KEM-1024 pre-keys (one-time, or a single last-resort `kem-spk`) with
/// consecutive ids, each signed with the identity key's XEdDSA over its
/// tagged public key (monocles `IqGenerator.publishOmemo2Bundles`).
pub async fn generate_kem_pre_keys(
    start_id: u32,
    count: u32,
    timestamp_ms: i64,
    identity_key_pair: Vec<u8>,
) -> OmemoPqResult<Vec<(KemPreKeyInfo, Vec<u8>)>> {
    let identity = self::identity_key_pair(&identity_key_pair)?;
    let mut csprng = rand::rng();
    checked_ids(start_id, count)?
        .map(|id| {
            let pair = kem::KeyPair::generate(kem::KeyType::MLKEM1024, &mut csprng);
            let public_key = pair.public_key.serialize();
            let signature = xeddsa(&identity, &public_key)?;
            let record = KyberPreKeyRecord::new(
                KyberPreKeyId::from(id),
                timestamp(timestamp_ms),
                &pair,
                &signature,
            )
            .serialize()?;
            let info = KemPreKeyInfo {
                id,
                timestamp_ms: timestamp_ms.max(0),
                public_key: public_key.into_vec(),
                signature: signature.into_vec(),
            };
            Ok((info, record))
        })
        .collect()
}

#[frb(sync)]
pub fn kem_pre_key_info(record: Vec<u8>) -> OmemoPqResult<KemPreKeyInfo> {
    let record = KyberPreKeyRecord::deserialize(&record)?;
    Ok(KemPreKeyInfo {
        id: record.id()?.into(),
        timestamp_ms: record.timestamp()?.epoch_millis() as i64,
        public_key: record.public_key()?.serialize().into_vec(),
        signature: record.signature()?,
    })
}

#[cfg(test)]
mod tests {
    use libsignal_protocol::PQ_IDENTITY_PUBLIC_KEY_LEN;

    use super::*;

    #[test]
    fn batches_have_consecutive_ids_and_matching_info() {
        futures::executor::block_on(async {
            let ikp = generate_identity_key_pair().await;
            let pre_keys = generate_pre_keys(7, 3).await.unwrap();
            assert_eq!(
                pre_keys.iter().map(|(i, _)| i.id).collect::<Vec<_>>(),
                [7, 8, 9]
            );
            for (info, record) in &pre_keys {
                let parsed = pre_key_info(record.clone()).unwrap();
                assert_eq!((parsed.id, &parsed.public_key), (info.id, &info.public_key));
            }
            let kem = generate_kem_pre_keys(1, 2, 1234, ikp.key_pair.clone())
                .await
                .unwrap();
            let identity = ec_public_key(&ikp.public_key).unwrap();
            for (info, record) in &kem {
                let parsed = kem_pre_key_info(record.clone()).unwrap();
                assert_eq!(parsed.public_key, info.public_key);
                assert_eq!(parsed.signature, info.signature);
                assert_eq!(parsed.timestamp_ms, 1234);
                assert_eq!(info.public_key.len(), 1569);
                assert_eq!(info.public_key[0], 0x0A);
                assert!(identity.verify_signature(&info.public_key, &info.signature));
            }
            let (spk, record) = generate_signed_pre_key(3, 99, ikp.key_pair).await.unwrap();
            let parsed = signed_pre_key_info(record).unwrap();
            assert_eq!((parsed.id, parsed.timestamp_ms), (3, 99));
            assert!(identity.verify_signature(&spk.public_key, &spk.signature));
        })
    }

    #[test]
    fn id_ranges_are_checked() {
        futures::executor::block_on(async {
            assert!(generate_pre_keys(0, 1).await.is_err());
            assert!(generate_pre_keys(u32::MAX, 2).await.is_err());
            assert!(generate_pre_keys(5, 0).await.unwrap().is_empty());
        })
    }

    #[test]
    fn identity_pairs_expose_their_public_halves() {
        futures::executor::block_on(async {
            let ikp = generate_identity_key_pair().await;
            assert_eq!(
                identity_key_pair_public(ikp.key_pair).unwrap(),
                ikp.public_key
            );
            let pq = generate_pq_identity_key_pair().await;
            assert_eq!(pq.public_key.len(), PQ_IDENTITY_PUBLIC_KEY_LEN);
            assert_eq!(
                pq_identity_key_pair_public(pq.key_pair).unwrap(),
                pq.public_key
            );
        })
    }

    #[test]
    fn pq_identity_signatures_bind_key_and_message() {
        futures::executor::block_on(async {
            let a = generate_pq_identity_key_pair().await;
            let b = generate_pq_identity_key_pair().await;
            let sig = pq_identity_sign(a.key_pair, b"m".to_vec()).await.unwrap();
            assert!(!pq_identity_verify(b.public_key, b"m".to_vec(), sig.clone()).await);
            assert!(pq_identity_verify(a.public_key.clone(), b"m".to_vec(), sig.clone()).await);
            assert!(!pq_identity_verify(a.public_key, b"n".to_vec(), sig).await);
        })
    }
}
