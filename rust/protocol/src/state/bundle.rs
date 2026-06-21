//
// Copyright 2020 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use std::clone::Clone;

use crate::state::{PreKeyId, SignedPreKeyId};
use crate::{
    DeviceId, IdentityKey, KyberPreKeyId, PqIdentityKey, PqSignature, PublicKey, Result,
    SignalProtocolError, kem,
};

/// Domain-separation prefix for the monocles PQ-OMEMO2 hybrid-identity transcript
/// (the message the device's ML-DSA-87 identity key signs / a verifier checks).
const PQ_BUNDLE_TRANSCRIPT_LABEL: &[u8] = b"monocles:omemo2:pq-bundle:v1";

/// Build the canonical transcript bound by a bundle's post-quantum identity
/// signature. It commits the post-quantum identity key to the device's classical
/// [`IdentityKey`] and its EC signed pre-key, so that an attacker who cannot
/// forge an ML-DSA-87 signature can neither swap in a different classical
/// identity nor substitute the signed pre-key under a trusted (pinned) PQ
/// identity. One-time and Kyber pre-keys are bootstrapped from this signed
/// material via the existing Ed25519 signatures and the PQXDH agreement, which
/// binds them to the same identity, so they need not appear here (and indeed a
/// single served bundle only carries the per-recipient selection, not the whole
/// published set). Fields are length-prefixed and ordered to be unambiguous.
pub fn pq_bundle_transcript(
    identity_key: &IdentityKey,
    pq_identity_key: &PqIdentityKey,
    signed_pre_key_id: SignedPreKeyId,
    signed_pre_key_public: &PublicKey,
) -> Vec<u8> {
    fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    let ik = identity_key.serialize();
    let pq_ik = pq_identity_key.serialize();
    let spk = signed_pre_key_public.serialize();
    let mut out = Vec::with_capacity(
        PQ_BUNDLE_TRANSCRIPT_LABEL.len() + ik.len() + pq_ik.len() + spk.len() + 32,
    );
    out.extend_from_slice(PQ_BUNDLE_TRANSCRIPT_LABEL);
    push_field(&mut out, &ik);
    push_field(&mut out, &pq_ik);
    out.extend_from_slice(&u32::from(signed_pre_key_id).to_be_bytes());
    push_field(&mut out, &spk);
    out
}

#[derive(Clone)]
struct SignedPreKey {
    id: SignedPreKeyId,
    public_key: PublicKey,
    signature: Vec<u8>,
}

impl SignedPreKey {
    fn new(id: SignedPreKeyId, public_key: PublicKey, signature: Vec<u8>) -> Self {
        Self {
            id,
            public_key,
            signature,
        }
    }
}

#[derive(Clone)]
struct KyberPreKey {
    id: KyberPreKeyId,
    public_key: kem::PublicKey,
    signature: Vec<u8>,
}

impl KyberPreKey {
    fn new(id: KyberPreKeyId, public_key: kem::PublicKey, signature: Vec<u8>) -> Self {
        Self {
            id,
            public_key,
            signature,
        }
    }
}

// Represents the raw contents of the pre-key bundle without any notion of required/optional
// fields.
// Can be used as a "builder" for PreKeyBundle, in which case all the validation will happen in
// PreKeyBundle::new.
pub struct PreKeyBundleContent {
    pub registration_id: Option<u32>,
    pub device_id: Option<DeviceId>,
    pub pre_key_id: Option<PreKeyId>,
    pub pre_key_public: Option<PublicKey>,
    pub signed_pre_key_id: Option<SignedPreKeyId>,
    pub signed_pre_key_public: Option<PublicKey>,
    pub signed_pre_key_signature: Option<Vec<u8>>,
    pub identity_key: Option<IdentityKey>,
    pub kyber_pre_key_id: Option<KyberPreKeyId>,
    pub kyber_pre_key_public: Option<kem::PublicKey>,
    pub kyber_pre_key_signature: Option<Vec<u8>>,
    // Optional monocles PQ-OMEMO2 hybrid identity (ML-DSA-87): the post-quantum
    // identity public key and its signature over pq_bundle_transcript(...).
    pub pq_identity_key: Option<PqIdentityKey>,
    pub pq_signature: Option<PqSignature>,
}

impl From<PreKeyBundle> for PreKeyBundleContent {
    fn from(bundle: PreKeyBundle) -> Self {
        let (pq_identity_key, pq_signature) = match bundle.pq_identity {
            Some((key, sig)) => (Some(key), Some(sig)),
            None => (None, None),
        };
        Self {
            registration_id: Some(bundle.registration_id),
            device_id: Some(bundle.device_id),
            pre_key_id: bundle.pre_key_id,
            pre_key_public: bundle.pre_key_public,
            signed_pre_key_id: Some(bundle.ec_signed_pre_key.id),
            signed_pre_key_public: Some(bundle.ec_signed_pre_key.public_key),
            signed_pre_key_signature: Some(bundle.ec_signed_pre_key.signature),
            identity_key: Some(bundle.identity_key),
            kyber_pre_key_id: Some(bundle.kyber_pre_key.id),
            kyber_pre_key_public: Some(bundle.kyber_pre_key.public_key),
            kyber_pre_key_signature: Some(bundle.kyber_pre_key.signature),
            pq_identity_key,
            pq_signature,
        }
    }
}

impl TryFrom<PreKeyBundleContent> for PreKeyBundle {
    type Error = SignalProtocolError;

    fn try_from(content: PreKeyBundleContent) -> Result<Self> {
        let bundle = PreKeyBundle::new(
            content.registration_id.ok_or_else(|| {
                SignalProtocolError::InvalidArgument("registration_id is required".to_string())
            })?,
            content.device_id.ok_or_else(|| {
                SignalProtocolError::InvalidArgument("device_id is required".to_string())
            })?,
            content
                .pre_key_id
                .and_then(|id| content.pre_key_public.map(|public| (id, public))),
            content.signed_pre_key_id.ok_or_else(|| {
                SignalProtocolError::InvalidArgument("signed_pre_key_id is required".to_string())
            })?,
            content.signed_pre_key_public.ok_or_else(|| {
                SignalProtocolError::InvalidArgument(
                    "signed_pre_key_public is required".to_string(),
                )
            })?,
            content.signed_pre_key_signature.ok_or_else(|| {
                SignalProtocolError::InvalidArgument(
                    "signed_pre_key_signature is required".to_string(),
                )
            })?,
            content.kyber_pre_key_id.ok_or_else(|| {
                SignalProtocolError::InvalidArgument("kyber_pre_key_id is required".to_string())
            })?,
            content.kyber_pre_key_public.ok_or_else(|| {
                SignalProtocolError::InvalidArgument("kyber_pre_key_public is required".to_string())
            })?,
            content.kyber_pre_key_signature.ok_or_else(|| {
                SignalProtocolError::InvalidArgument(
                    "kyber_pre_key_signature is required".to_string(),
                )
            })?,
            content.identity_key.ok_or_else(|| {
                SignalProtocolError::InvalidArgument("identity_key is required".to_string())
            })?,
        )?;
        // Re-attach the optional PQ identity if both parts are present.
        match (content.pq_identity_key, content.pq_signature) {
            (Some(key), Some(sig)) => Ok(bundle.with_pq_identity(key, sig)),
            _ => Ok(bundle),
        }
    }
}

#[derive(Clone)]
pub struct PreKeyBundle {
    registration_id: u32,
    device_id: DeviceId,
    pre_key_id: Option<PreKeyId>,
    pre_key_public: Option<PublicKey>,
    ec_signed_pre_key: SignedPreKey,
    identity_key: IdentityKey,
    kyber_pre_key: KyberPreKey,
    // Optional monocles PQ-OMEMO2 hybrid identity: (ML-DSA-87 public key, its
    // signature over `pq_bundle_transcript`). When present, session
    // establishment additionally requires this post-quantum signature to verify
    // (see `process_prekey_bundle`).
    pq_identity: Option<(PqIdentityKey, PqSignature)>,
}

impl PreKeyBundle {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        registration_id: u32,
        device_id: DeviceId,
        pre_key: Option<(PreKeyId, PublicKey)>,
        signed_pre_key_id: SignedPreKeyId,
        signed_pre_key_public: PublicKey,
        signed_pre_key_signature: Vec<u8>,
        kyber_pre_key_id: KyberPreKeyId,
        kyber_pre_key_public: kem::PublicKey,
        kyber_pre_key_signature: Vec<u8>,
        identity_key: IdentityKey,
    ) -> Result<Self> {
        let (pre_key_id, pre_key_public) = match pre_key {
            None => (None, None),
            Some((id, key)) => (Some(id), Some(key)),
        };

        let ec_signed_pre_key = SignedPreKey::new(
            signed_pre_key_id,
            signed_pre_key_public,
            signed_pre_key_signature,
        );

        let kyber_pre_key = KyberPreKey::new(
            kyber_pre_key_id,
            kyber_pre_key_public,
            kyber_pre_key_signature,
        );

        Ok(Self {
            registration_id,
            device_id,
            pre_key_id,
            pre_key_public,
            ec_signed_pre_key,
            identity_key,
            kyber_pre_key,
            pq_identity: None,
        })
    }

    /// Attach a monocles PQ-OMEMO2 hybrid identity (ML-DSA-87 public key and its
    /// signature over [`pq_bundle_transcript`]) to this bundle. When present,
    /// [`crate::process_prekey_bundle`] additionally verifies it and aborts on
    /// failure.
    pub fn with_pq_identity(
        mut self,
        pq_identity_key: PqIdentityKey,
        pq_signature: PqSignature,
    ) -> Self {
        self.pq_identity = Some((pq_identity_key, pq_signature));
        self
    }

    /// The bundle's post-quantum identity key and signature, if present.
    pub fn pq_identity(&self) -> Option<(&PqIdentityKey, &PqSignature)> {
        self.pq_identity.as_ref().map(|(key, sig)| (key, sig))
    }

    /// The serialized ML-DSA-87 identity public key, if present (for bridging).
    pub fn pq_identity_key(&self) -> Result<Option<Box<[u8]>>> {
        Ok(self.pq_identity.as_ref().map(|(key, _)| key.serialize()))
    }

    /// The serialized ML-DSA-87 bundle signature, if present (for bridging).
    pub fn pq_signature(&self) -> Result<Option<Box<[u8]>>> {
        Ok(self.pq_identity.as_ref().map(|(_, sig)| sig.serialize()))
    }

    pub fn registration_id(&self) -> Result<u32> {
        Ok(self.registration_id)
    }

    pub fn device_id(&self) -> Result<DeviceId> {
        Ok(self.device_id)
    }

    pub fn pre_key_id(&self) -> Result<Option<PreKeyId>> {
        Ok(self.pre_key_id)
    }

    pub fn pre_key_public(&self) -> Result<Option<PublicKey>> {
        Ok(self.pre_key_public)
    }

    pub fn signed_pre_key_id(&self) -> Result<SignedPreKeyId> {
        Ok(self.ec_signed_pre_key.id)
    }

    pub fn signed_pre_key_public(&self) -> Result<PublicKey> {
        Ok(self.ec_signed_pre_key.public_key)
    }

    pub fn signed_pre_key_signature(&self) -> Result<&[u8]> {
        Ok(self.ec_signed_pre_key.signature.as_ref())
    }

    pub fn identity_key(&self) -> Result<&IdentityKey> {
        Ok(&self.identity_key)
    }

    pub fn kyber_pre_key_id(&self) -> Result<KyberPreKeyId> {
        Ok(self.kyber_pre_key.id)
    }

    pub fn kyber_pre_key_public(&self) -> Result<&kem::PublicKey> {
        Ok(&self.kyber_pre_key.public_key)
    }

    pub fn kyber_pre_key_signature(&self) -> Result<&[u8]> {
        Ok(&self.kyber_pre_key.signature)
    }

    pub fn modify<F>(self, modify: F) -> Result<Self>
    where
        F: FnOnce(&mut PreKeyBundleContent),
    {
        let mut content = self.into();
        modify(&mut content);
        content.try_into()
    }
}

#[cfg(test)]
mod tests {
    use rand::TryRngCore as _;
    use rand::rngs::OsRng;

    use super::*;
    use crate::{IdentityKeyPair, KeyPair, PqIdentityKeyPair};

    fn sample_bundle<R: rand::Rng + rand::CryptoRng>(
        identity: &IdentityKeyPair,
        signed_pre_key_pair: &KeyPair,
        signed_pre_key_id: u32,
        rng: &mut R,
    ) -> PreKeyBundle {
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, rng);
        let device_id: DeviceId = rng.random();
        PreKeyBundle::new(
            1,
            device_id,
            None,
            signed_pre_key_id.into(),
            signed_pre_key_pair.public_key,
            vec![0u8; 64], // EC spk signature: unused by the PQ path under test
            1u32.into(),
            kyber.public_key.clone(),
            vec![0u8; 64], // kyber signature: unused by the PQ path under test
            *identity.identity_key(),
        )
        .expect("bundle")
    }

    // Mirrors the verification performed in `process_prekey_bundle`: recompute the
    // transcript from the bundle and check the ML-DSA-87 signature.
    fn pq_verify(bundle: &PreKeyBundle) -> bool {
        match bundle.pq_identity() {
            None => false,
            Some((pq_key, pq_sig)) => {
                let transcript = pq_bundle_transcript(
                    bundle.identity_key().unwrap(),
                    pq_key,
                    bundle.signed_pre_key_id().unwrap(),
                    &bundle.signed_pre_key_public().unwrap(),
                );
                pq_key.verify(&transcript, pq_sig)
            }
        }
    }

    #[test]
    fn pq_identity_bundle_roundtrip_verifies() {
        let mut rng = OsRng.unwrap_err();
        let identity = IdentityKeyPair::generate(&mut rng);
        let spk = KeyPair::generate(&mut rng);
        let pq = PqIdentityKeyPair::generate(&mut rng);

        let transcript =
            pq_bundle_transcript(identity.identity_key(), &pq.public_key(), 7u32.into(), &spk.public_key);
        let pq_sig = pq.sign(&transcript, &mut rng).expect("sign");

        let plain = sample_bundle(&identity, &spk, 7, &mut rng);
        assert!(plain.pq_identity().is_none());
        let bundle = plain.with_pq_identity(pq.public_key(), pq_sig);
        assert!(bundle.pq_identity().is_some());
        assert!(pq_verify(&bundle), "valid PQ identity bundle must verify");
    }

    #[test]
    fn pq_identity_rejects_substituted_signed_pre_key() {
        let mut rng = OsRng.unwrap_err();
        let identity = IdentityKeyPair::generate(&mut rng);
        let spk = KeyPair::generate(&mut rng);
        let pq = PqIdentityKeyPair::generate(&mut rng);

        // Sign a transcript for the genuine signed pre-key...
        let transcript =
            pq_bundle_transcript(identity.identity_key(), &pq.public_key(), 7u32.into(), &spk.public_key);
        let pq_sig = pq.sign(&transcript, &mut rng).expect("sign");

        // ...but ship a bundle whose signed pre-key was swapped by an attacker.
        let attacker_spk = KeyPair::generate(&mut rng);
        let tampered = sample_bundle(&identity, &attacker_spk, 7, &mut rng)
            .with_pq_identity(pq.public_key(), pq_sig);
        assert!(
            !pq_verify(&tampered),
            "swapped signed pre-key must fail PQ verification"
        );
    }

    #[test]
    fn pq_identity_survives_content_roundtrip() {
        let mut rng = OsRng.unwrap_err();
        let identity = IdentityKeyPair::generate(&mut rng);
        let spk = KeyPair::generate(&mut rng);
        let pq = PqIdentityKeyPair::generate(&mut rng);
        let transcript =
            pq_bundle_transcript(identity.identity_key(), &pq.public_key(), 7u32.into(), &spk.public_key);
        let pq_sig = pq.sign(&transcript, &mut rng).expect("sign");
        let bundle = sample_bundle(&identity, &spk, 7, &mut rng)
            .with_pq_identity(pq.public_key(), pq_sig);

        // PreKeyBundle -> PreKeyBundleContent -> PreKeyBundle (the `modify` path)
        // must preserve the PQ identity.
        let round = bundle.modify(|_| {}).expect("roundtrip");
        assert!(round.pq_identity().is_some());
        assert!(pq_verify(&round));
    }
}
