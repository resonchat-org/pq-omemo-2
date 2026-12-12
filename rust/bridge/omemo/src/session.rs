// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! PQXDH session establishment and the triple-ratchet session cipher.
//!
//! Addresses are the real OMEMO2 addresses: `(bare JID, device id)` on both
//! sides, as monocles builds its `SignalProtocolAddress`.

use std::time::{Duration, SystemTime};

use futures::executor::block_on;
use libsignal_protocol::{
    CiphertextMessage, DeviceId, GenericSignedPreKey, IdentityKey, KyberPreKeyId,
    KyberPreKeyRecord, PqIdentityKey, PqSignature, PreKeyBundle, PreKeyId, PreKeyRecord,
    PreKeySignalMessage, ProtocolAddress, SessionRecord, SessionUsabilityRequirements,
    SignalMessage, SignedPreKeyId, SignedPreKeyRecord, kem, message_decrypt_prekey,
    message_decrypt_signal, message_encrypt, process_prekey_bundle,
};

use super::error::{OmemoPqError, OmemoPqResult};
use super::keys::{ec_public_key, identity_key, identity_key_pair};
use crate::stores::{
    CallIdentityStore, CallKemPreKeyStore, CallPreKeyStore, CallSessionStore, CallSignedPreKeyStore,
};

/// The local device.
pub struct LocalIdentity {
    /// libsignal `IdentityKeyPair` serialization of the OMEMO2 identity.
    pub identity_key_pair: Vec<u8>,
    /// Own bare JID.
    pub jid: String,
    pub device_id: u32,
}

/// A fetched, parsed OMEMO2 bundle reduced to the keys the initiator uses
/// (one EC one-time pre-key and one KEM pre-key, chosen by the caller), plus
/// the PQ identity fields. The PQ identity is mandatory: monocles refuses a
/// bundle without `pq-ik`, `pq-sig` or `ik-sig`.
pub struct PreKeyBundleData {
    pub pre_key_id: Option<u32>,
    pub pre_key_public: Option<Vec<u8>>,
    pub signed_pre_key_id: u32,
    pub signed_pre_key_public: Vec<u8>,
    pub signed_pre_key_signature: Vec<u8>,
    pub kem_pre_key_id: u32,
    pub kem_pre_key_public: Vec<u8>,
    pub kem_pre_key_signature: Vec<u8>,
    pub identity_key: Vec<u8>,
    pub pq_identity_key: Vec<u8>,
    pub pq_signature: Vec<u8>,
    pub ik_signature: Vec<u8>,
    /// `pq_kem_binding` recomputed from the bundle as fetched.
    pub kem_binding: Vec<u8>,
}

impl PreKeyBundleData {
    /// PEP has no registration id. Preserve the caller's local convention.
    pub fn into_bundle(
        self,
        device_id: DeviceId,
        registration_id: u32,
    ) -> OmemoPqResult<PreKeyBundle> {
        let pre_key = match (self.pre_key_id, self.pre_key_public.as_deref()) {
            (Some(id), Some(public)) => Some((PreKeyId::from(id), ec_public_key(public)?)),
            (None, None) => None,
            _ => {
                return Err(OmemoPqError::invalid_argument(
                    "pre-key id and public key must be given together",
                ));
            }
        };
        let kyber_public = kem::PublicKey::deserialize(&self.kem_pre_key_public)?;
        if kyber_public.key_type() != kem::KeyType::MLKEM1024 {
            return Err(OmemoPqError::new(
                super::error::OmemoPqErrorKind::InvalidKey,
                "KEM pre-key is not ML-KEM-1024",
            ));
        }
        Ok(PreKeyBundle::new(
            registration_id,
            device_id,
            pre_key,
            SignedPreKeyId::from(self.signed_pre_key_id),
            ec_public_key(&self.signed_pre_key_public)?,
            self.signed_pre_key_signature,
            KyberPreKeyId::from(self.kem_pre_key_id),
            kyber_public,
            self.kem_pre_key_signature,
            identity_key(&self.identity_key)?,
        )?
        .with_pq_identity(
            PqIdentityKey::deserialize(&self.pq_identity_key)?,
            PqSignature::deserialize(&self.pq_signature)?,
            self.ik_signature,
            self.kem_binding,
        ))
    }
}

pub struct EncryptResult {
    /// True for a PreKey message (`kex="true"`).
    pub prekey: bool,
    pub ciphertext: Vec<u8>,
    pub session: Vec<u8>,
}

pub struct SignalDecryptResult {
    pub plaintext: Vec<u8>,
    pub session: Vec<u8>,
    /// Remote identity key of the session that decrypted (33 bytes).
    pub remote_identity_key: Vec<u8>,
    pub counter: u32,
    pub ratchet_key: Vec<u8>,
}

/// A last-resort KEM pre-key use, monocles `(kemId, spkId, baseKey)`.
pub struct KemPreKeyUse {
    pub kem_pre_key_id: u32,
    pub signed_pre_key_id: u32,
    pub base_key: Vec<u8>,
}

pub struct PreKeyDecryptInput {
    pub session: Option<Vec<u8>>,
    pub ciphertext: Vec<u8>,
    pub signed_pre_key: Option<Vec<u8>>,
    pub pre_key: Option<Vec<u8>>,
    pub kem_pre_key: Option<Vec<u8>>,
    /// Last-resort uses already consumed; a repeat is refused as
    /// `ReusedBaseKey`.
    pub last_resort_uses: Vec<KemPreKeyUse>,
}

pub struct PreKeyDecryptResult {
    pub plaintext: Vec<u8>,
    pub session: Vec<u8>,
    pub remote_identity_key: Vec<u8>,
    /// EC one-time pre-key consumed by a newly established session.
    pub consumed_pre_key_id: Option<u32>,
    /// KEM pre-key consumed by a newly established session.
    pub kem_pre_key_use: Option<KemPreKeyUse>,
}

pub struct PreKeyMessageInfo {
    pub pre_key_id: Option<u32>,
    pub signed_pre_key_id: u32,
    pub kem_pre_key_id: Option<u32>,
    pub base_key: Vec<u8>,
    /// Sender identity key, 33 bytes.
    pub identity_key: Vec<u8>,
}

pub struct SessionInfo {
    pub remote_identity_key: Option<Vec<u8>>,
    /// Session can encrypt now (has a non-stale sender chain).
    pub usable: bool,
}

fn address(jid: &str, device_id: u32) -> OmemoPqResult<ProtocolAddress> {
    let id = DeviceId::new(device_id)
        .map_err(|_| OmemoPqError::invalid_argument(format!("invalid device id {device_id}")))?;
    Ok(ProtocolAddress::new(jid.to_owned(), id))
}

fn time(ms: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(ms.max(0) as u64)
}

fn load_session(bytes: Option<&[u8]>) -> OmemoPqResult<Option<SessionRecord>> {
    bytes
        .map(SessionRecord::deserialize)
        .transpose()
        .map_err(OmemoPqError::from)
}

fn remote_identity(record: &SessionRecord) -> OmemoPqResult<Option<IdentityKey>> {
    match record.remote_identity_key_bytes()? {
        Some(bytes) => Ok(Some(IdentityKey::decode(&bytes)?)),
        None => Ok(None),
    }
}

fn identity_store(
    local: &LocalIdentity,
    session: Option<&SessionRecord>,
) -> OmemoPqResult<CallIdentityStore> {
    Ok(CallIdentityStore {
        identity: identity_key_pair(&local.identity_key_pair)?,
        registration_id: local.device_id,
        session_identity: match session {
            Some(record) => remote_identity(record)?,
            None => None,
        },
    })
}

/// monocles `buildSessionFromOmemo2PEP` → `SessionBuilder.process`: verifies
/// the EC and KEM pre-key signatures and both v4 transcript signatures, then
/// runs PQXDH and returns the new session record.
pub fn session_process_bundle(
    local: LocalIdentity,
    remote_jid: String,
    remote_device_id: u32,
    session: Option<Vec<u8>>,
    bundle: PreKeyBundleData,
    now_ms: i64,
) -> OmemoPqResult<Vec<u8>> {
    let remote = address(&remote_jid, remote_device_id)?;
    let local_address = address(&local.jid, local.device_id)?;
    let existing = load_session(session.as_deref())?;
    let mut identities = identity_store(&local, existing.as_ref())?;
    let mut sessions = CallSessionStore { record: existing };

    let prekey_bundle = bundle.into_bundle(remote.device_id(), 0)?;

    block_on(process_prekey_bundle(
        &remote,
        &local_address,
        &mut sessions,
        &mut identities,
        &prekey_bundle,
        time(now_ms),
        &mut rand::rng(),
    ))?;
    let record = sessions
        .record
        .ok_or_else(|| OmemoPqError::invalid_argument("no session stored"))?;
    Ok(record.serialize()?)
}

/// monocles `XmppAxolotlSession.processSending`.
pub fn session_encrypt(
    local: LocalIdentity,
    remote_jid: String,
    remote_device_id: u32,
    session: Vec<u8>,
    plaintext: Vec<u8>,
    now_ms: i64,
) -> OmemoPqResult<EncryptResult> {
    let remote = address(&remote_jid, remote_device_id)?;
    let local_address = address(&local.jid, local.device_id)?;
    let existing = SessionRecord::deserialize(&session)?;
    let mut identities = identity_store(&local, Some(&existing))?;
    let mut sessions = CallSessionStore {
        record: Some(existing),
    };
    let message = block_on(message_encrypt(
        &plaintext,
        &remote,
        &local_address,
        &mut sessions,
        &mut identities,
        time(now_ms),
        &mut rand::rng(),
    ))?;
    let record = sessions
        .record
        .ok_or_else(|| OmemoPqError::invalid_argument("no session stored"))?;
    let (prekey, ciphertext) = match message {
        CiphertextMessage::PreKeySignalMessage(m) => (true, m.serialized().to_vec()),
        CiphertextMessage::SignalMessage(m) => (false, m.serialized().to_vec()),
        _ => {
            return Err(OmemoPqError::invalid_argument(
                "unexpected ciphertext message type",
            ));
        }
    };
    Ok(EncryptResult {
        prekey,
        ciphertext,
        session: record.serialize()?,
    })
}

pub fn session_decrypt_signal(
    local: LocalIdentity,
    remote_jid: String,
    remote_device_id: u32,
    session: Vec<u8>,
    ciphertext: Vec<u8>,
) -> OmemoPqResult<SignalDecryptResult> {
    let remote = address(&remote_jid, remote_device_id)?;
    let local_address = address(&local.jid, local.device_id)?;
    let message = SignalMessage::try_from(ciphertext.as_slice())?;
    let counter = message.counter();
    let ratchet_key = message.sender_ratchet_key().serialize().into_vec();
    let existing = SessionRecord::deserialize(&session)?;
    let mut identities = identity_store(&local, Some(&existing))?;
    let mut sessions = CallSessionStore {
        record: Some(existing),
    };
    let plaintext = block_on(message_decrypt_signal(
        &message,
        &remote,
        &local_address,
        &mut sessions,
        &mut identities,
        &mut rand::rng(),
    ))?;
    let record = sessions
        .record
        .ok_or_else(|| OmemoPqError::invalid_argument("no session stored"))?;
    let remote_identity_key = remote_identity(&record)?
        .ok_or_else(|| OmemoPqError::invalid_argument("session has no remote identity"))?
        .serialize()
        .into_vec();
    Ok(SignalDecryptResult {
        plaintext,
        session: record.serialize()?,
        remote_identity_key,
        counter,
        ratchet_key,
    })
}

/// monocles `XmppAxolotlSession.processReceiving` for a PreKey message. The
/// caller passes exactly the records the message references (see
/// `parse_prekey_message`); a missing one surfaces as the matching
/// `Invalid*PreKeyId` error.
pub fn session_decrypt_prekey(
    local: LocalIdentity,
    remote_jid: String,
    remote_device_id: u32,
    input: PreKeyDecryptInput,
) -> OmemoPqResult<PreKeyDecryptResult> {
    let remote = address(&remote_jid, remote_device_id)?;
    let local_address = address(&local.jid, local.device_id)?;
    let message = PreKeySignalMessage::try_from(input.ciphertext.as_slice())?;
    let existing = load_session(input.session.as_deref())?;
    let mut identities = identity_store(&local, existing.as_ref())?;
    let mut sessions = CallSessionStore { record: existing };

    let mut pre_keys = CallPreKeyStore::default();
    if let Some(bytes) = input.pre_key.as_deref() {
        let record = PreKeyRecord::deserialize(bytes)?;
        pre_keys.records.insert(record.id()?.into(), record);
    }
    let mut signed = CallSignedPreKeyStore::default();
    if let Some(bytes) = input.signed_pre_key.as_deref() {
        let record = SignedPreKeyRecord::deserialize(bytes)?;
        signed.records.insert(record.id()?.into(), record);
    }
    let mut kem_pre_keys = CallKemPreKeyStore {
        last_resort_uses: input
            .last_resort_uses
            .into_iter()
            .map(|u| (u.kem_pre_key_id, u.signed_pre_key_id, u.base_key))
            .collect(),
        ..Default::default()
    };
    if let Some(bytes) = input.kem_pre_key.as_deref() {
        let record = KyberPreKeyRecord::deserialize(bytes)?;
        kem_pre_keys.records.insert(record.id()?.into(), record);
    }

    let plaintext = block_on(message_decrypt_prekey(
        &message,
        &remote,
        &local_address,
        &mut sessions,
        &mut identities,
        &mut pre_keys,
        &signed,
        &mut kem_pre_keys,
        &mut rand::rng(),
    ))?;
    let record = sessions
        .record
        .ok_or_else(|| OmemoPqError::invalid_argument("no session stored"))?;
    Ok(PreKeyDecryptResult {
        plaintext,
        session: record.serialize()?,
        remote_identity_key: message.identity_key().serialize().into_vec(),
        consumed_pre_key_id: pre_keys.consumed_pre_key_id,
        kem_pre_key_use: kem_pre_keys
            .used
            .map(
                |(kem_pre_key_id, signed_pre_key_id, base_key)| KemPreKeyUse {
                    kem_pre_key_id,
                    signed_pre_key_id,
                    base_key,
                },
            ),
    })
}

pub fn parse_prekey_message(ciphertext: Vec<u8>) -> OmemoPqResult<PreKeyMessageInfo> {
    let message = PreKeySignalMessage::try_from(ciphertext.as_slice())?;
    Ok(PreKeyMessageInfo {
        pre_key_id: message.pre_key_id().map(u32::from),
        signed_pre_key_id: message.signed_pre_key_id().into(),
        kem_pre_key_id: message.kyber_pre_key_id().map(u32::from),
        base_key: message.base_key().serialize().into_vec(),
        identity_key: message.identity_key().serialize().into_vec(),
    })
}

pub fn session_info(session: Vec<u8>, now_ms: i64) -> OmemoPqResult<SessionInfo> {
    let record = SessionRecord::deserialize(&session)?;
    Ok(SessionInfo {
        remote_identity_key: if record.session_version().is_ok() {
            record.remote_identity_key_bytes()?
        } else {
            None
        },
        usable: record
            .has_usable_sender_chain(time(now_ms), SessionUsabilityRequirements::NotStale)?,
    })
}
