// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! One-shot in-memory stores backing a single bridge call. Dart passes the
//! records a call may touch; these stores hand them to libsignal and record
//! every write so the call can return it.

use std::collections::HashMap;

use async_trait::async_trait;
use libsignal_protocol::{
    Direction, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore, KyberPreKeyId,
    KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress,
    PublicKey, SessionRecord, SessionStore, SignalProtocolError, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore,
};

type Result<T> = std::result::Result<T, SignalProtocolError>;

/// monocles `SQLiteAxolotlStore` identity semantics, reduced to what
/// libsignal asks during a call: every remote identity is accepted except
/// our own key (`isTrustedIdentity`); `getIdentity` answers from the
/// session record; `saveIdentity` is recorded and applied by the caller.
pub(crate) struct CallIdentityStore {
    pub identity: IdentityKeyPair,
    pub registration_id: u32,
    pub session_identity: Option<IdentityKey>,
    pub saved: Option<IdentityKey>,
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
            .is_some_and(|existing| existing != *identity);
        self.saved = Some(*identity);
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
    pub stored: bool,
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
        self.stored = true;
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct CallPreKeyStore {
    pub records: HashMap<u32, PreKeyRecord>,
    pub removed: Vec<u32>,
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
        self.removed.push(prekey_id.into());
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

pub(crate) struct KyberUse {
    pub kyber_pre_key_id: u32,
    pub signed_pre_key_id: u32,
    pub base_key: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct CallKyberPreKeyStore {
    pub records: HashMap<u32, KyberPreKeyRecord>,
    /// Last-resort uses already seen, as (kyber id, signed pre-key id, base key).
    pub seen_last_resort: Vec<(u32, u32, Vec<u8>)>,
    pub used: Option<KyberUse>,
}

#[async_trait(?Send)]
impl KyberPreKeyStore for CallKyberPreKeyStore {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> Result<KyberPreKeyRecord> {
        self.records
            .get(&u32::from(id))
            .cloned()
            .ok_or(SignalProtocolError::InvalidKyberPreKeyId)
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
        let kid = u32::from(kyber_prekey_id);
        let sid = u32::from(ec_prekey_id);
        let base = base_key.serialize().into_vec();
        if self
            .seen_last_resort
            .iter()
            .any(|(k, s, b)| *k == kid && *s == sid && *b == base)
        {
            return Err(SignalProtocolError::ApplicationCallbackError(
                "mark_kyber_pre_key_used",
                Box::new(ReusedBaseKey),
            ));
        }
        self.used = Some(KyberUse {
            kyber_pre_key_id: kid,
            signed_pre_key_id: sid,
            base_key: base,
        });
        Ok(())
    }
}

pub(crate) fn block_on<F: std::future::Future>(f: F) -> F::Output {
    futures::executor::block_on(f)
}
/// Raised from the Kyber store when a last-resort KEM pre-key is presented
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
