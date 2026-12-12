// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! monocles PQ-OMEMO2 authentication: the KEM binding, the v4 bundle
//! transcript (`pq-sig` / `ik-sig`) and the key-exchange authentication
//! (`<pq-auth>`). Each transcript is signed by both identities.

use flutter_rust_bridge::frb;
use libsignal_protocol::{
    IdentityKeyPair, KexAuthEntry, KyberPreKeyId, PQ_KEM_BINDING_LEN, PqIdentityKey,
    PqIdentityKeyPair, PqSignature, SignedPreKeyId, pq_bundle_transcript, pq_bundle_verify,
    pq_kem_binding, pq_kex_auth_transcript, pq_kex_auth_verify,
};

use super::error::{OmemoPqError, OmemoPqResult};
use super::keys::{ec_public_key, identity_key, identity_key_pair, sign_xeddsa};

pub struct KemPreKeyPublic {
    pub id: u32,
    /// Tagged ML-KEM-1024 public key as published (1569 bytes).
    pub public_key: Vec<u8>,
}

pub struct KexAuthKey {
    /// Recipient JID exactly as written in `<keys jid>` (bare).
    pub recipient_jid: String,
    pub recipient_device_id: u32,
    /// The serialized PreKey message carried in `<key kex="true">`.
    pub prekey_message: Vec<u8>,
}

pub struct DualSignature {
    /// ML-DSA-87 signature (`pq-sig`).
    pub pq_signature: Vec<u8>,
    /// XEdDSA signature of the classical identity (`ik-sig`).
    pub ik_signature: Vec<u8>,
}

fn sign_both(
    identity: &IdentityKeyPair,
    pq: &PqIdentityKeyPair,
    transcript: &[u8],
) -> OmemoPqResult<DualSignature> {
    let mut csprng = rand::rng();
    Ok(DualSignature {
        pq_signature: pq.sign(transcript, &mut csprng)?.serialize().into_vec(),
        ik_signature: sign_xeddsa(identity, transcript)?.into_vec(),
    })
}

/// `pq_kem_binding`: digest over `kem-spk` and the one-time KEM pre-keys in
/// document order (`monocles:omemo2:kem-binding:v2`).
#[frb(sync)]
pub fn compute_kem_binding(
    kem_signed_pre_key_id: u32,
    kem_signed_pre_key_public: Vec<u8>,
    one_time: Vec<KemPreKeyPublic>,
) -> Vec<u8> {
    let entries: Vec<(KyberPreKeyId, &[u8])> = one_time
        .iter()
        .map(|k| (KyberPreKeyId::from(k.id), k.public_key.as_slice()))
        .collect();
    pq_kem_binding(
        KyberPreKeyId::from(kem_signed_pre_key_id),
        &kem_signed_pre_key_public,
        &entries,
    )
    .to_vec()
}

/// Sign our bundle's v4 transcript with both identities.
pub async fn sign_bundle(
    identity_key_pair: Vec<u8>,
    pq_identity_key_pair: Vec<u8>,
    signed_pre_key_id: u32,
    signed_pre_key_public: Vec<u8>,
    kem_binding: Vec<u8>,
) -> OmemoPqResult<DualSignature> {
    if kem_binding.len() != PQ_KEM_BINDING_LEN {
        return Err(OmemoPqError::invalid_argument(
            "kem binding must be 64 bytes",
        ));
    }
    let identity = self::identity_key_pair(&identity_key_pair)?;
    let pq = PqIdentityKeyPair::deserialize(&pq_identity_key_pair)?;
    let transcript = pq_bundle_transcript(
        identity.identity_key(),
        &pq.public_key(),
        SignedPreKeyId::from(signed_pre_key_id),
        &ec_public_key(&signed_pre_key_public)?,
        &kem_binding,
    );
    sign_both(&identity, &pq, &transcript)
}

/// monocles `PqBundle.verify`: both signatures over the v4 transcript.
pub async fn verify_bundle(
    identity_key: Vec<u8>,
    pq_identity_key: Vec<u8>,
    signature: DualSignature,
    signed_pre_key_id: u32,
    signed_pre_key_public: Vec<u8>,
    kem_binding: Vec<u8>,
) -> bool {
    let (Ok(ik), Ok(pq_ik), Ok(pq_sig), Ok(spk)) = (
        self::identity_key(&identity_key),
        PqIdentityKey::deserialize(&pq_identity_key),
        PqSignature::deserialize(&signature.pq_signature),
        ec_public_key(&signed_pre_key_public),
    ) else {
        return false;
    };
    pq_bundle_verify(
        &ik,
        &pq_ik,
        &pq_sig,
        &signature.ik_signature,
        SignedPreKeyId::from(signed_pre_key_id),
        &spk,
        &kem_binding,
    )
}

fn kex_entries(keys: &[KexAuthKey]) -> Vec<KexAuthEntry<'_>> {
    keys.iter()
        .map(|e| KexAuthEntry {
            recipient_jid: &e.recipient_jid,
            recipient_device_id: e.recipient_device_id,
            prekey_message: &e.prekey_message,
        })
        .collect()
}

/// monocles `PqAuthSigner`: sign the kex-auth transcript over every pre-key
/// message of the stanza with both identities.
pub async fn sign_kex_auth(
    sender_jid: String,
    sender_device_id: u32,
    identity_key_pair: Vec<u8>,
    pq_identity_key_pair: Vec<u8>,
    keys: Vec<KexAuthKey>,
) -> OmemoPqResult<DualSignature> {
    let identity = self::identity_key_pair(&identity_key_pair)?;
    let pq = PqIdentityKeyPair::deserialize(&pq_identity_key_pair)?;
    let transcript = pq_kex_auth_transcript(
        &sender_jid,
        sender_device_id,
        identity.identity_key(),
        &pq.public_key(),
        &kex_entries(&keys),
    );
    sign_both(&identity, &pq, &transcript)
}

/// monocles `PqAuth.verify` (libsignal `pq_kex_auth_verify`).
pub async fn verify_kex_auth(
    sender_jid: String,
    sender_device_id: u32,
    sender_identity_key: Vec<u8>,
    sender_pq_identity_key: Vec<u8>,
    signature: DualSignature,
    keys: Vec<KexAuthKey>,
) -> bool {
    let Ok(ik) = identity_key(&sender_identity_key) else {
        return false;
    };
    pq_kex_auth_verify(
        &sender_jid,
        sender_device_id,
        &ik,
        &sender_pq_identity_key,
        &signature.pq_signature,
        &signature.ik_signature,
        &kex_entries(&keys),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::keys::{
        generate_identity_key_pair, generate_kem_pre_keys, generate_pq_identity_key_pair,
        generate_signed_pre_key, identity_key_pair_public, pq_identity_key_pair_public,
    };

    fn flip(mut v: Vec<u8>, i: usize) -> Vec<u8> {
        v[i] ^= 1;
        v
    }

    #[test]
    fn kem_binding_depends_on_every_key_and_the_order() {
        futures::executor::block_on(async {
            let ikp = generate_identity_key_pair().await;
            let kem = generate_kem_pre_keys(1, 3, 0, ikp).await.unwrap();
            let one_time = |order: &[usize]| {
                order
                    .iter()
                    .map(|&i| KemPreKeyPublic {
                        id: kem[i].0.id,
                        public_key: kem[i].0.public_key.clone(),
                    })
                    .collect::<Vec<_>>()
            };
            let spk = kem[0].0.public_key.clone();
            let base = compute_kem_binding(1, spk.clone(), one_time(&[1, 2]));
            assert_eq!(base.len(), PQ_KEM_BINDING_LEN);
            assert_eq!(base, compute_kem_binding(1, spk.clone(), one_time(&[1, 2])));
            assert_ne!(base, compute_kem_binding(1, spk.clone(), one_time(&[2, 1])));
            assert_ne!(base, compute_kem_binding(1, spk.clone(), one_time(&[1])));
            assert_ne!(base, compute_kem_binding(9, spk.clone(), one_time(&[1, 2])));
            assert_ne!(
                base,
                compute_kem_binding(1, flip(spk, 100), one_time(&[1, 2]))
            );
        })
    }

    #[test]
    fn bundle_signature_covers_each_field() {
        futures::executor::block_on(async {
            let ikp = generate_identity_key_pair().await;
            let pq = generate_pq_identity_key_pair().await;
            let identity_key = identity_key_pair_public(ikp.clone()).unwrap();
            let pq_identity_key = pq_identity_key_pair_public(pq.clone()).unwrap();
            let (spk, _) = generate_signed_pre_key(4, 0, ikp.clone()).await.unwrap();
            let binding = vec![5u8; PQ_KEM_BINDING_LEN];
            let sig = sign_bundle(
                ikp.clone(),
                pq.clone(),
                4,
                spk.public_key.clone(),
                binding.clone(),
            )
            .await
            .unwrap();
            let verify =
                |ik: &[u8], pq_ik: &[u8], sig: DualSignature, id: u32, spk: &[u8], b: &[u8]| {
                    verify_bundle(
                        ik.to_vec(),
                        pq_ik.to_vec(),
                        sig,
                        id,
                        spk.to_vec(),
                        b.to_vec(),
                    )
                };
            let s = || DualSignature {
                pq_signature: sig.pq_signature.clone(),
                ik_signature: sig.ik_signature.clone(),
            };
            let (ik, pk, sp) = (&identity_key, &pq_identity_key, &spk.public_key);
            assert!(verify(ik, pk, s(), 4, sp, &binding).await);
            // The raw 32-byte key form verifies the same.
            assert!(verify(&ik[1..], pk, s(), 4, &sp[1..], &binding).await);
            assert!(!verify(ik, pk, s(), 5, sp, &binding).await);
            assert!(!verify(ik, pk, s(), 4, sp, &flip(binding.clone(), 0)).await);
            assert!(!verify(ik, pk, s(), 4, &flip(sp.clone(), 3), &binding).await);
            assert!(!verify(ik, &flip(pk.clone(), 7), s(), 4, sp, &binding).await);
            let other = identity_key_pair_public(generate_identity_key_pair().await).unwrap();
            assert!(!verify(&other, pk, s(), 4, sp, &binding).await);
            let mut bad = s();
            bad.ik_signature = flip(bad.ik_signature, 0);
            assert!(!verify(ik, pk, bad, 4, sp, &binding).await);
            let mut bad = s();
            bad.pq_signature = flip(bad.pq_signature, 0);
            assert!(!verify(ik, pk, bad, 4, sp, &binding).await);
            assert!(
                sign_bundle(ikp, pq, 4, spk.public_key, vec![0; 3])
                    .await
                    .is_err()
            );
        })
    }

    #[test]
    fn kex_auth_binds_sender_and_every_key() {
        futures::executor::block_on(async {
            let ikp = generate_identity_key_pair().await;
            let pq = generate_pq_identity_key_pair().await;
            let identity_key = identity_key_pair_public(ikp.clone()).unwrap();
            let pq_identity_key = pq_identity_key_pair_public(pq.clone()).unwrap();
            let keys = || {
                vec![
                    KexAuthKey {
                        recipient_jid: "bob@example.com".into(),
                        recipient_device_id: 7,
                        prekey_message: vec![1, 2, 3],
                    },
                    KexAuthKey {
                        recipient_jid: "alice@example.com".into(),
                        recipient_device_id: 9,
                        prekey_message: vec![4, 5],
                    },
                ]
            };
            let sig = sign_kex_auth("alice@example.com".into(), 1, ikp, pq, keys())
                .await
                .unwrap();
            let check = |jid: &str, sid: u32, keys: Vec<KexAuthKey>| {
                verify_kex_auth(
                    jid.into(),
                    sid,
                    identity_key.clone(),
                    pq_identity_key.clone(),
                    DualSignature {
                        pq_signature: sig.pq_signature.clone(),
                        ik_signature: sig.ik_signature.clone(),
                    },
                    keys,
                )
            };
            assert!(check("alice@example.com", 1, keys()).await);
            assert!(!check("eve@example.com", 1, keys()).await);
            assert!(!check("alice@example.com", 2, keys()).await);
            let mut k = keys();
            k.pop();
            assert!(!check("alice@example.com", 1, k).await);
            let mut k = keys();
            k[0].prekey_message[0] ^= 1;
            assert!(!check("alice@example.com", 1, k).await);
            let mut k = keys();
            k[1].recipient_device_id = 10;
            assert!(!check("alice@example.com", 1, k).await);
            // The transcript sorts its entries: the order a sender wrote the keys
            // in is not signed.
            let mut k = keys();
            k.swap(0, 1);
            assert!(check("alice@example.com", 1, k).await);
        })
    }
}
