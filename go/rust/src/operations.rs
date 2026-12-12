// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! CBOR carries raw byte strings across the private, versioned ABI.
//! Keep addresses and all mutable records explicit so a failed operation
//! cannot partially advance the caller's store.
use ciborium::Value;
use libsignal_omemo_bridge::auth::{self, DualSignature, KemPreKeyPublic, KexAuthKey};
use libsignal_omemo_bridge::error::{OmemoPqError, OmemoPqErrorKind, OmemoPqResult};
use libsignal_omemo_bridge::session::{self, LocalIdentity, PreKeyBundleData, PreKeyDecryptInput};
use libsignal_omemo_bridge::{fingerprint, keys, payload};
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

struct ByteString(Vec<u8>);

impl<'de> Deserialize<'de> for ByteString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::Bytes(data) => Ok(ByteString(data)),
            _ => Err(serde::de::Error::custom("expected bytes")),
        }
    }
}

fn optional<T: Into<Value>>(val: Option<T>) -> Value {
    val.map(Into::into).unwrap_or(Value::Null)
}

#[derive(Deserialize)]
struct BundleKey {
    id: u32,
    public: ByteString,
    signature: Option<ByteString>,
}

#[derive(Deserialize)]
struct BundleTranscript {
    signed: BundleKey,
    kem: BundleKey,
    one_time: Option<Vec<BundleKey>>,
}

impl BundleTranscript {
    fn binding(self) -> (BundleKey, Vec<u8>) {
        let keys = self
            .one_time
            .unwrap_or_default()
            .into_iter()
            .map(|k| KemPreKeyPublic {
                id: k.id,
                public_key: k.public.0,
            })
            .collect();
        let digest = auth::compute_kem_binding(self.kem.id, self.kem.public.0, keys);
        (self.signed, digest)
    }
}

#[derive(Deserialize)]
struct Signatures {
    pq: ByteString,
    ik: ByteString,
}

impl From<Signatures> for DualSignature {
    fn from(s: Signatures) -> Self {
        Self {
            pq_signature: s.pq.0,
            ik_signature: s.ik.0,
        }
    }
}

fn signatures(s: DualSignature) -> Value {
    fields!("pq": s.pq_signature, "ik": s.ik_signature)
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
struct Address {
    jid: String,
    id: u32,
}

type Kex = Vec<(String, u32, ByteString)>;

fn entries(keys: Kex) -> Vec<KexAuthKey> {
    keys.into_iter()
        .map(|(recipient_jid, recipient_device_id, data)| KexAuthKey {
            recipient_jid,
            recipient_device_id,
            prekey_message: data.0,
        })
        .collect()
}

#[derive(Deserialize)]
struct Peer {
    local: Address,
    key: ByteString,
    remote: Address,
    session: Option<ByteString>,
}

impl Peer {
    fn split(self) -> (LocalIdentity, Address, Option<Vec<u8>>) {
        let local = LocalIdentity {
            identity_key_pair: self.key.0,
            jid: self.local.jid,
            device_id: self.local.id,
        };
        (local, self.remote, self.session.map(|record| record.0))
    }
}

#[derive(Deserialize)]
struct PreKeys {
    signed: Option<ByteString>,
    ec: Option<ByteString>,
    kem: Option<ByteString>,
    uses: Option<Vec<(u32, u32, ByteString)>>,
}

#[derive(Deserialize)]
enum Call {
    Identity(),
    Public(ByteString, ByteString),
    Hybrid(ByteString, ByteString),
    Identities(Vec<(ByteString, Option<ByteString>)>),
    Generate(String, u32, u32, i64, ByteString),
    SignBundle(ByteString, ByteString, BundleTranscript),
    VerifyBundle(ByteString, ByteString, Signatures, BundleTranscript),
    Build(
        Peer,
        ByteString,
        ByteString,
        Signatures,
        BundleTranscript,
        Option<BundleKey>,
        BundleKey,
        i64,
    ),
    VerifyAuth(Address, Option<(ByteString, Signatures)>, Kex, Vec<usize>),
    Info(Vec<(ByteString, Option<ByteString>)>, i64),
    Send(
        Address,
        ByteString,
        ByteString,
        Vec<(Address, ByteString)>,
        String,
        ByteString,
        i64,
    ),
    Receive(
        Peer,
        ByteString,
        Option<PreKeys>,
        String,
        ByteString,
        ByteString,
    ),
}

fn public_identity(classical: &[u8], pq: &[u8]) -> OmemoPqResult<Value> {
    Ok(fields!(
        "Classical": keys::identity_key_pair_public(classical)?,
        "PQ": keys::pq_identity_key_pair_public(pq)?,
    ))
}

pub fn run(input: &[u8]) -> OmemoPqResult<Value> {
    let call = ciborium::from_reader(input)
        .map_err(|_| OmemoPqError::invalid_argument("invalid Go bridge request"))?;
    use Call::*;
    let result = match call {
        Identity() => {
            let ik = keys::generate_identity_key_pair();
            let pq = keys::generate_pq_identity_key_pair();
            fields!(
                "Public": public_identity(&ik, &pq)?,
                "Secret": fields!("Classical": ik, "PQ": pq),
            )
        }
        Public(ik, pq) => public_identity(&ik.0, &pq.0)?,
        Hybrid(ik, pq) => Value::from(fingerprint::hybrid_fingerprint(&ik.0, &pq.0)?),
        Identities(records) => {
            let mut hybrids = Vec::with_capacity(records.len());
            for (ik, pq) in records {
                let fingerprint = pq
                    .map(|p| fingerprint::hybrid_fingerprint(&ik.0, &p.0))
                    .transpose()?;
                hybrids.push(optional(fingerprint));
            }
            Value::Array(hybrids)
        }
        Generate(kind, start, count, ms, ik) => {
            if !(1..=1024).contains(&count) {
                return Err(OmemoPqError::invalid_argument("invalid key count"));
            }
            let mut records = Vec::with_capacity(count as usize);
            match kind.as_str() {
                "ec" => {
                    for (k, record) in keys::generate_pre_keys(start, count)? {
                        records.push(fields!(
                            "id": k.id,
                            "public": k.public_key,
                            "record": record,
                        ));
                    }
                }
                "signed" if count == 1 => {
                    let (k, record) = keys::generate_signed_pre_key(start, ms, ik.0)?;
                    records.push(fields!(
                        "id": k.id,
                        "public": k.public_key,
                        "signature": k.signature,
                        "record": record,
                    ));
                }
                "kem" => {
                    for (k, record) in keys::generate_kem_pre_keys(start, count, ms, ik.0)? {
                        records.push(fields!(
                            "id": k.id,
                            "public": k.public_key,
                            "signature": k.signature,
                            "record": record,
                        ));
                    }
                }
                _ => return Err(OmemoPqError::invalid_argument("invalid key type")),
            }
            Value::Array(records)
        }
        SignBundle(ik, pq, transcript) => {
            let (spk, binding) = transcript.binding();
            signatures(auth::sign_bundle(
                ik.0,
                pq.0,
                spk.id,
                spk.public.0,
                binding,
            )?)
        }
        VerifyBundle(ik, pq, sig, transcript) => {
            let (spk, binding) = transcript.binding();
            let hybrid = fingerprint::hybrid_fingerprint(&ik.0, &pq.0)?;
            if !auth::verify_bundle(ik.0, pq.0, sig.into(), spk.id, spk.public.0, binding) {
                return Err(OmemoPqError::new(
                    OmemoPqErrorKind::SignatureValidationFailed,
                    "invalid bundle signatures",
                ));
            }
            Value::from(hybrid)
        }
        Build(peer, ik, pq, sig, transcript, ec, kem, ms) => {
            let (local, remote, record) = peer.split();
            let (spk, binding) = transcript.binding();
            let bundle = PreKeyBundleData {
                pre_key_id: ec.as_ref().map(|k| k.id),
                pre_key_public: ec.map(|k| k.public.0),
                signed_pre_key_id: spk.id,
                signed_pre_key_public: spk.public.0,
                signed_pre_key_signature: spk.signature.map_or_else(Vec::new, |s| s.0),
                kem_pre_key_id: kem.id,
                kem_pre_key_public: kem.public.0,
                kem_pre_key_signature: kem.signature.map_or_else(Vec::new, |s| s.0),
                identity_key: ik.0,
                pq_identity_key: pq.0,
                pq_signature: sig.pq.0,
                ik_signature: sig.ik.0,
                kem_binding: binding,
            };
            Value::from(session::session_process_bundle(
                local, remote.jid, remote.id, record, bundle, ms,
            )?)
        }
        VerifyAuth(Address { jid, id }, proof, keys, indices) => {
            // Inspect only local candidates but authenticate the whole stanza.
            let mut sender = None;
            let mut candidates = Vec::with_capacity(indices.len());
            for index in indices {
                let key = keys
                    .get(index)
                    .ok_or_else(|| OmemoPqError::invalid_argument("invalid candidate"))?;
                let Ok(v) = session::parse_prekey_message(key.2.0.clone()) else {
                    // Leave the bytes in the signed transcript, but never try to decrypt them.
                    candidates.push(Value::Null);
                    continue;
                };
                if sender.as_ref().is_some_and(|ik| ik != &v.identity_key) {
                    return Err(OmemoPqError::new(
                        OmemoPqErrorKind::SignatureValidationFailed,
                        "mixed KEX identities",
                    ));
                }
                sender = Some(v.identity_key.clone());
                candidates.push(fields!(
                    "Identity": v.identity_key,
                    "Signed": v.signed_pre_key_id,
                    "EC": optional(v.pre_key_id),
                    "KEM": optional(v.kem_pre_key_id),
                ));
            }
            if let Some(ik) = sender {
                if !proof.is_some_and(|(pq, sig)| {
                    auth::verify_kex_auth(jid, id, ik, pq.0, sig.into(), entries(keys))
                }) {
                    return Err(OmemoPqError::new(
                        OmemoPqErrorKind::SignatureValidationFailed,
                        "invalid or missing pq-auth",
                    ));
                }
            }
            Value::Array(candidates)
        }
        Info(records, ms) => {
            let mut infos = Vec::with_capacity(records.len());
            for (record, pin) in records {
                let info = session::session_info(record.0, ms)?;
                let ik = info
                    .remote_identity_key
                    .ok_or_else(|| OmemoPqError::invalid_argument("missing session identity"))?;
                let hybrid = pin
                    .map(|p| fingerprint::hybrid_fingerprint(&ik, &p.0))
                    .transpose()?;
                infos.push(fields!(
                    "Identity": ik,
                    "Usable": info.usable,
                    "Hybrid": optional(hybrid),
                ));
            }
            Value::Array(infos)
        }
        Send(Address { jid, id }, ik, pq, targets, to, plain, ms) => {
            let key = Zeroizing::new(rand::random::<[u8; 32]>());
            let sealed = payload::encrypt_sce_payload(plain.0, key.to_vec(), jid.clone(), to, id)?;
            let mut messages = Vec::with_capacity(targets.len());
            let mut kex = Vec::new();
            for (
                Address {
                    jid: remote,
                    id: device,
                },
                record,
            ) in targets
            {
                let local = LocalIdentity {
                    jid: jid.clone(),
                    device_id: id,
                    identity_key_pair: ik.0.clone(),
                };
                let v = match session::session_encrypt(
                    local,
                    remote.clone(),
                    device,
                    record.0,
                    key.to_vec(),
                    ms,
                ) {
                    Ok(v) => v,
                    Err(e) if e.kind == OmemoPqErrorKind::SessionNotFound => {
                        // Keep the output aligned with targets. Go decides whether
                        // the remaining devices cover every required recipient.
                        messages.push(Value::Null);
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                if v.prekey {
                    kex.push(KexAuthKey {
                        recipient_jid: remote,
                        recipient_device_id: device,
                        prekey_message: v.ciphertext.clone(),
                    });
                }
                messages.push(fields!(
                    "Session": v.session,
                    "Data": v.ciphertext,
                    "KEX": v.prekey,
                ));
            }
            let signature = if kex.is_empty() {
                None
            } else {
                Some(signatures(auth::sign_kex_auth(jid, id, ik.0, pq.0, kex)?))
            };
            fields!(
                "Payload": sealed.payload,
                "Commit": sealed.commit,
                "Messages": messages,
                "Signature": optional(signature),
            )
        }
        Receive(peer, data, keys, to, ciphertext, commit) => {
            let (local, Address { jid: from, id }, record) = peer.split();
            let (key, mut response) = if let Some(keys) = keys {
                let input = PreKeyDecryptInput {
                    session: record,
                    ciphertext: data.0,
                    signed_pre_key: keys.signed.map(|b| b.0),
                    pre_key: keys.ec.map(|b| b.0),
                    kem_pre_key: keys.kem.map(|b| b.0),
                    last_resort_uses: keys
                        .uses
                        .unwrap_or_default()
                        .into_iter()
                        .map(
                            |(kem_pre_key_id, signed_pre_key_id, key)| session::KemPreKeyUse {
                                kem_pre_key_id,
                                signed_pre_key_id,
                                base_key: key.0,
                            },
                        )
                        .collect(),
                };
                let v = session::session_decrypt_prekey(local, from.clone(), id, input)?;
                let used = v.kem_pre_key_use.map(|u| {
                    fields!(
                        "KEM": u.kem_pre_key_id,
                        "Signed": u.signed_pre_key_id,
                        "Base": u.base_key,
                    )
                });
                (
                    v.plaintext,
                    fields!(
                        "Session": v.session,
                        "Identity": v.remote_identity_key,
                        "Consumed": optional(v.consumed_pre_key_id),
                        "Use": optional(used),
                    ),
                )
            } else {
                let record = record.ok_or_else(|| {
                    OmemoPqError::new(OmemoPqErrorKind::SessionNotFound, "missing session")
                })?;
                let v = session::session_decrypt_signal(local, from.clone(), id, record, data.0)?;
                (
                    v.plaintext,
                    fields!(
                        "Session": v.session,
                        "Identity": v.remote_identity_key,
                        "Counter": v.counter,
                        "Ratchet": v.ratchet_key,
                    ),
                )
            };
            let clear = Zeroizing::new(payload::decrypt_sce_payload(
                ciphertext.0,
                key,
                commit.0,
                from,
                to,
                id,
            )?);
            response
                .as_map_mut()
                .unwrap()
                .push(("Plain".into(), Value::from(clear.as_slice())));
            response
        }
    };
    Ok(result)
}
