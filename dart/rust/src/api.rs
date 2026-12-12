// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Rust async entry points keep FRB on its async executor. On Web these run
// locally without requiring a worker pool or shared WebAssembly memory.
use libsignal_omemo_bridge::auth::{DualSignature, KexAuthKey};
use libsignal_omemo_bridge::error::OmemoPqResult;
use libsignal_omemo_bridge::keys::{KemPreKeyInfo, PreKeyInfo, SignedPreKeyInfo};
use libsignal_omemo_bridge::session::{
    EncryptResult, LocalIdentity, PreKeyBundleData, PreKeyDecryptInput, PreKeyDecryptResult,
    SignalDecryptResult,
};
use libsignal_omemo_bridge::{auth, keys, session};

pub async fn sign_bundle(
    identity_key_pair: Vec<u8>,
    pq_identity_key_pair: Vec<u8>,
    signed_pre_key_id: u32,
    signed_pre_key_public: Vec<u8>,
    kem_binding: Vec<u8>,
) -> OmemoPqResult<DualSignature> {
    auth::sign_bundle(
        identity_key_pair,
        pq_identity_key_pair,
        signed_pre_key_id,
        signed_pre_key_public,
        kem_binding,
    )
}

pub async fn sign_kex_auth(
    sender_jid: String,
    sender_device_id: u32,
    identity_key_pair: Vec<u8>,
    pq_identity_key_pair: Vec<u8>,
    keys: Vec<KexAuthKey>,
) -> OmemoPqResult<DualSignature> {
    auth::sign_kex_auth(
        sender_jid,
        sender_device_id,
        identity_key_pair,
        pq_identity_key_pair,
        keys,
    )
}

pub async fn verify_bundle(
    identity_key: Vec<u8>,
    pq_identity_key: Vec<u8>,
    signature: DualSignature,
    signed_pre_key_id: u32,
    signed_pre_key_public: Vec<u8>,
    kem_binding: Vec<u8>,
) -> bool {
    auth::verify_bundle(
        identity_key,
        pq_identity_key,
        signature,
        signed_pre_key_id,
        signed_pre_key_public,
        kem_binding,
    )
}

pub async fn verify_kex_auth(
    sender_jid: String,
    sender_device_id: u32,
    sender_identity_key: Vec<u8>,
    sender_pq_identity_key: Vec<u8>,
    signature: DualSignature,
    keys: Vec<KexAuthKey>,
) -> bool {
    auth::verify_kex_auth(
        sender_jid,
        sender_device_id,
        sender_identity_key,
        sender_pq_identity_key,
        signature,
        keys,
    )
}

pub async fn generate_identity_key_pair() -> Vec<u8> {
    keys::generate_identity_key_pair()
}

pub async fn generate_kem_pre_keys(
    start_id: u32,
    count: u32,
    timestamp_ms: i64,
    identity_key_pair: Vec<u8>,
) -> OmemoPqResult<Vec<(KemPreKeyInfo, Vec<u8>)>> {
    keys::generate_kem_pre_keys(start_id, count, timestamp_ms, identity_key_pair)
}

pub async fn generate_pq_identity_key_pair() -> Vec<u8> {
    keys::generate_pq_identity_key_pair()
}

pub async fn generate_pre_keys(
    start_id: u32,
    count: u32,
) -> OmemoPqResult<Vec<(PreKeyInfo, Vec<u8>)>> {
    keys::generate_pre_keys(start_id, count)
}

pub async fn generate_signed_pre_key(
    id: u32,
    timestamp_ms: i64,
    identity_key_pair: Vec<u8>,
) -> OmemoPqResult<(SignedPreKeyInfo, Vec<u8>)> {
    keys::generate_signed_pre_key(id, timestamp_ms, identity_key_pair)
}

pub async fn session_decrypt_prekey(
    local: LocalIdentity,
    remote_jid: String,
    remote_device_id: u32,
    input: PreKeyDecryptInput,
) -> OmemoPqResult<PreKeyDecryptResult> {
    session::session_decrypt_prekey(local, remote_jid, remote_device_id, input)
}

pub async fn session_decrypt_signal(
    local: LocalIdentity,
    remote_jid: String,
    remote_device_id: u32,
    session: Vec<u8>,
    ciphertext: Vec<u8>,
) -> OmemoPqResult<SignalDecryptResult> {
    session::session_decrypt_signal(local, remote_jid, remote_device_id, session, ciphertext)
}

pub async fn session_encrypt(
    local: LocalIdentity,
    remote_jid: String,
    remote_device_id: u32,
    session: Vec<u8>,
    plaintext: Vec<u8>,
    now_ms: i64,
) -> OmemoPqResult<EncryptResult> {
    session::session_encrypt(
        local,
        remote_jid,
        remote_device_id,
        session,
        plaintext,
        now_ms,
    )
}

pub async fn session_process_bundle(
    local: LocalIdentity,
    remote_jid: String,
    remote_device_id: u32,
    session: Option<Vec<u8>>,
    bundle: PreKeyBundleData,
    now_ms: i64,
) -> OmemoPqResult<Vec<u8>> {
    session::session_process_bundle(local, remote_jid, remote_device_id, session, bundle, now_ms)
}
