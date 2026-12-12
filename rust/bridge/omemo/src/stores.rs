// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! One-shot in-memory stores backing a single bridge call. Callers pass the
//! records a call may touch; these stores hand them to libsignal and record
//! every write so the call can return it.

use std::collections::HashMap;

use async_trait::async_trait;
use libsignal_protocol::{
    Direction, GenericSignedPreKey, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore,
    KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore,
    ProtocolAddress, PublicKey, SessionRecord, SessionStore, SignalProtocolError, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore, kem,
};

type Result<T> = std::result::Result<T, SignalProtocolError>;

/// monocles `SQLiteAxolotlStore` identity semantics, reduced to what
/// libsignal asks during a call: every remote identity is accepted except
/// our own key (`isTrustedIdentity`); `getIdentity` answers from the
/// session record and any update made in this call.
pub(crate) struct CallIdentityStore {
    pub identity: IdentityKeyPair,
    pub registration_id: u32,
    pub session_identity: Option<IdentityKey>,
}

#[async_trait(?Send)]
impl IdentityKeyStore for CallIdentityStore {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
        Ok(self.identity)
    }

    async fn get_local_registration_id(&self) -> Result<u32> {
        Ok(self.registration_id)
    }

    async fn save_identity(
        &mut self,
        _address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange> {
        let replaced = self
            .session_identity
            .replace(*identity)
            .is_some_and(|existing| existing != *identity);
        Ok(if replaced {
            IdentityChange::ReplacedExisting
        } else {
            IdentityChange::NewOrUnchanged
        })
    }

    async fn is_trusted_identity(
        &self,
        _address: &ProtocolAddress,
        identity: &IdentityKey,
        _direction: Direction,
    ) -> Result<bool> {
        Ok(identity != self.identity.identity_key())
    }

    async fn get_identity(&self, _address: &ProtocolAddress) -> Result<Option<IdentityKey>> {
        Ok(self.session_identity)
    }
}

pub(crate) struct CallSessionStore {
    pub record: Option<SessionRecord>,
}

#[async_trait(?Send)]
impl SessionStore for CallSessionStore {
    async fn load_session(&self, _address: &ProtocolAddress) -> Result<Option<SessionRecord>> {
        Ok(self.record.clone())
    }

    async fn store_session(
        &mut self,
        _address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<()> {
        self.record = Some(record.clone());
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct CallPreKeyStore {
    pub records: HashMap<u32, PreKeyRecord>,
    pub consumed_pre_key_id: Option<u32>,
}

#[async_trait(?Send)]
impl PreKeyStore for CallPreKeyStore {
    async fn get_pre_key(&self, prekey_id: PreKeyId) -> Result<PreKeyRecord> {
        self.records
            .get(&u32::from(prekey_id))
            .cloned()
            .ok_or(SignalProtocolError::InvalidPreKeyId)
    }

    async fn save_pre_key(&mut self, prekey_id: PreKeyId, record: &PreKeyRecord) -> Result<()> {
        self.records.insert(prekey_id.into(), record.clone());
        Ok(())
    }

    async fn remove_pre_key(&mut self, prekey_id: PreKeyId) -> Result<()> {
        let id = prekey_id.into();
        if self.records.remove(&id).is_some() {
            self.consumed_pre_key_id = Some(id);
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct CallSignedPreKeyStore {
    pub records: HashMap<u32, SignedPreKeyRecord>,
}

#[async_trait(?Send)]
impl SignedPreKeyStore for CallSignedPreKeyStore {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> Result<SignedPreKeyRecord> {
        self.records
            .get(&u32::from(id))
            .cloned()
            .ok_or(SignalProtocolError::InvalidSignedPreKeyId)
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Result<()> {
        self.records.insert(id.into(), record.clone());
        Ok(())
    }
}

type KemPreKeyUseRecord = (u32, u32, Vec<u8>);

#[derive(Default)]
pub(crate) struct CallKemPreKeyStore {
    pub records: HashMap<u32, KyberPreKeyRecord>,
    /// Last-resort uses already seen, as (KEM id, signed pre-key id, base key).
    pub last_resort_uses: Vec<KemPreKeyUseRecord>,
    pub used: Option<KemPreKeyUseRecord>,
}

#[async_trait(?Send)]
impl KyberPreKeyStore for CallKemPreKeyStore {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> Result<KyberPreKeyRecord> {
        let record = self
            .records
            .get(&u32::from(id))
            .ok_or(SignalProtocolError::InvalidKyberPreKeyId)?;
        let public_key = record.public_key()?;
        if public_key.key_type() != kem::KeyType::MLKEM1024 {
            return Err(SignalProtocolError::BadKEMKeyType(
                public_key.serialize()[0],
            ));
        }
        Ok(record.clone())
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<()> {
        self.records.insert(id.into(), record.clone());
        Ok(())
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        ec_prekey_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Result<()> {
        let usage = (
            kyber_prekey_id.into(),
            ec_prekey_id.into(),
            base_key.serialize().into_vec(),
        );
        if self.last_resort_uses.contains(&usage) {
            return Err(SignalProtocolError::ApplicationCallbackError(
                "mark_kyber_pre_key_used",
                Box::new(ReusedBaseKey),
            ));
        }
        self.used = Some(usage);
        Ok(())
    }
}

/// Raised from the KEM store when a last-resort pre-key is presented
/// again with the same (signed pre-key, base key) pair — monocles
/// `ReusedBaseKeyException`.
#[derive(Debug)]
pub(crate) struct ReusedBaseKey;

impl std::fmt::Display for ReusedBaseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("last-resort KEM pre-key reused with the same base key")
    }
}

impl std::error::Error for ReusedBaseKey {}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;
    use libsignal_protocol::{KeyPair, Timestamp};

    use super::*;

    #[test]
    fn consumed_ec_key_cannot_be_loaded_again_in_the_same_call() {
        block_on(async {
            let mut store = CallPreKeyStore::default();
            let id = PreKeyId::from(1);
            let record = PreKeyRecord::new(id, &KeyPair::generate(&mut rand::rng()));
            store.save_pre_key(id, &record).await.unwrap();
            store.remove_pre_key(id).await.unwrap();
            assert!(matches!(
                store.get_pre_key(id).await,
                Err(SignalProtocolError::InvalidPreKeyId)
            ));
            assert_eq!(store.consumed_pre_key_id, Some(1));
        });
    }

    #[test]
    fn only_ml_kem_1024_can_be_loaded_for_pq_omemo2() {
        block_on(async {
            let mut store = CallKemPreKeyStore::default();
            for (id, key_type) in [(1, kem::KeyType::Kyber1024), (2, kem::KeyType::MLKEM1024)] {
                let id = KyberPreKeyId::from(id);
                let pair = kem::KeyPair::generate(key_type, &mut rand::rng());
                let record =
                    KyberPreKeyRecord::new(id, Timestamp::from_epoch_millis(1), &pair, &[]);
                store.save_kyber_pre_key(id, &record).await.unwrap();
            }
            assert!(matches!(
                store.get_kyber_pre_key(1.into()).await,
                Err(SignalProtocolError::BadKEMKeyType(_))
            ));
            assert!(store.get_kyber_pre_key(2.into()).await.is_ok());
        });
    }
}
