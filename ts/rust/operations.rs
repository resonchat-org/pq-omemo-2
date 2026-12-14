// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! Keep addresses and all mutable records explicit so a failed operation
//! cannot partially advance the caller's store.
use std::panic::catch_unwind;

use libsignal_omemo_bridge::auth::{self, DualSignature, KemPreKeyPublic, KexAuthKey};
use libsignal_omemo_bridge::error::{OmemoPqError, OmemoPqErrorKind, OmemoPqResult};
use libsignal_omemo_bridge::session::{self, LocalIdentity, PreKeyBundleData, PreKeyDecryptInput};
use libsignal_omemo_bridge::{fingerprint, keys, payload};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

// Serde otherwise maps Vec<u8> to a JS array of numbers.
struct ByteString(Vec<u8>);

impl Serialize for ByteString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for ByteString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Bytes;
        impl serde::de::Visitor<'_> for Bytes {
            type Value = ByteString;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a byte string")
            }

            fn visit_bytes<E>(self, bytes: &[u8]) -> Result<ByteString, E> {
                Ok(ByteString(bytes.to_vec()))
            }

            fn visit_byte_buf<E>(self, bytes: Vec<u8>) -> Result<ByteString, E> {
                Ok(ByteString(bytes))
            }
        }
        d.deserialize_byte_buf(Bytes)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct IdentityKeys {
    classical: ByteString,
    #[serde(rename = "PQ")]
    pq: ByteString,
}

#[derive(Serialize)]
struct GeneratedKey {
    id: u32,
    public: ByteString,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<ByteString>,
    record: ByteString,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Candidate {
    identity: ByteString,
    signed: u32,
    #[serde(rename = "EC")]
    ec: Option<u32>,
    #[serde(rename = "KEM")]
    kem: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct SessionInfo {
    identity: ByteString,
    usable: bool,
    hybrid: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct WrappedKey {
    session: ByteString,
    data: ByteString,
    #[serde(rename = "KEX")]
    kex: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct KeyUse {
    #[serde(rename = "KEM")]
    kem: u32,
    signed: u32,
    base: ByteString,
}

// Both bridges copy the bytes into JS. Wipe the Rust plaintext after serialization.
struct Plaintext(Zeroizing<Vec<u8>>);

impl Serialize for Plaintext {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

#[derive(Serialize)]
#[serde(untagged, rename_all_fields = "PascalCase")]
enum Output {
    Identity {
        public: IdentityKeys,
        secret: IdentityKeys,
    },
    Public(IdentityKeys),
    Hybrid(String),
    Identities(Vec<Option<String>>),
    Keys(Vec<GeneratedKey>),
    Signatures(Signatures),
    Session(ByteString),
    Candidates(Vec<Option<Candidate>>),
    Info(Vec<SessionInfo>),
    Sent {
        payload: ByteString,
        commit: ByteString,
        messages: Vec<Option<WrappedKey>>,
        signature: Option<Signatures>,
    },
    PreKey {
        session: ByteString,
        identity: ByteString,
        plain: Plaintext,
        consumed: Option<u32>,
        #[serde(rename = "Use")]
        key_use: Option<KeyUse>,
    },
    Signal {
        session: ByteString,
        identity: ByteString,
        plain: Plaintext,
        counter: u32,
        ratchet: ByteString,
    },
}

#[derive(Serialize)]
#[serde(untagged, rename_all_fields = "PascalCase")]
enum Reply {
    Success { value: Output },
    Failure { kind: String },
}

pub(super) fn dispatch(request: Request) -> impl Serialize {
    match catch_unwind(|| run(request)) {
        Ok(Ok(value)) => Reply::Success { value },
        Ok(Err(e)) => Reply::Failure {
            kind: format!("{:?}", e.kind),
        },
        Err(_) => Reply::Failure {
            kind: "InvalidState".into(),
        },
    }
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

#[derive(Deserialize, Serialize)]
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

fn signatures(s: DualSignature) -> Signatures {
    Signatures {
        pq: ByteString(s.pq_signature),
        ik: ByteString(s.ik_signature),
    }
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

fn public_identity(classical: &[u8], pq: &[u8]) -> OmemoPqResult<IdentityKeys> {
    Ok(IdentityKeys {
        classical: ByteString(keys::identity_key_pair_public(classical)?),
        pq: ByteString(keys::pq_identity_key_pair_public(pq)?),
    })
}

#[derive(Deserialize)]
#[serde(transparent)]
pub(super) struct Request(Call);

fn run(Request(call): Request) -> OmemoPqResult<Output> {
    use Call::*;
    let result = match call {
        Identity() => {
            let ik = keys::generate_identity_key_pair();
            let pq = keys::generate_pq_identity_key_pair();
            Output::Identity {
                public: public_identity(&ik, &pq)?,
                secret: IdentityKeys {
                    classical: ByteString(ik),
                    pq: ByteString(pq),
                },
            }
        }
        Public(ik, pq) => Output::Public(public_identity(&ik.0, &pq.0)?),
        Hybrid(ik, pq) => Output::Hybrid(fingerprint::hybrid_fingerprint(&ik.0, &pq.0)?),
        Identities(records) => {
            let mut hybrids = Vec::with_capacity(records.len());
            for (ik, pq) in records {
                let fingerprint = pq
                    .map(|p| fingerprint::hybrid_fingerprint(&ik.0, &p.0))
                    .transpose()?;
                hybrids.push(fingerprint);
            }
            Output::Identities(hybrids)
        }
        Generate(kind, start, count, ms, ik) => {
            if !(1..=1024).contains(&count) {
                return Err(OmemoPqError::invalid_argument("invalid key count"));
            }
            let mut records = Vec::with_capacity(count as usize);
            match kind.as_str() {
                "ec" => {
                    for (k, record) in keys::generate_pre_keys(start, count)? {
                        records.push(GeneratedKey {
                            id: k.id,
                            public: ByteString(k.public_key),
                            signature: None,
                            record: ByteString(record),
                        });
                    }
                }
                "signed" if count == 1 => {
                    let (k, record) = keys::generate_signed_pre_key(start, ms, ik.0)?;
                    records.push(GeneratedKey {
                        id: k.id,
                        public: ByteString(k.public_key),
                        signature: Some(ByteString(k.signature)),
                        record: ByteString(record),
                    });
                }
                "kem" => {
                    for (k, record) in keys::generate_kem_pre_keys(start, count, ms, ik.0)? {
                        records.push(GeneratedKey {
                            id: k.id,
                            public: ByteString(k.public_key),
                            signature: Some(ByteString(k.signature)),
                            record: ByteString(record),
                        });
                    }
                }
                _ => return Err(OmemoPqError::invalid_argument("invalid key type")),
            }
            Output::Keys(records)
        }
        SignBundle(ik, pq, transcript) => {
            let (spk, binding) = transcript.binding();
            Output::Signatures(signatures(auth::sign_bundle(
                ik.0,
                pq.0,
                spk.id,
                spk.public.0,
                binding,
            )?))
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
            Output::Hybrid(hybrid)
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
            Output::Session(ByteString(session::session_process_bundle(
                local, remote.jid, remote.id, record, bundle, ms,
            )?))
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
                    candidates.push(None);
                    continue;
                };
                if sender.as_ref().is_some_and(|ik| ik != &v.identity_key) {
                    return Err(OmemoPqError::new(
                        OmemoPqErrorKind::SignatureValidationFailed,
                        "mixed KEX identities",
                    ));
                }
                sender = Some(v.identity_key.clone());
                candidates.push(Some(Candidate {
                    identity: ByteString(v.identity_key),
                    signed: v.signed_pre_key_id,
                    ec: v.pre_key_id,
                    kem: v.kem_pre_key_id,
                }));
            }
            if let Some(ik) = sender
                && !proof.is_some_and(|(pq, sig)| {
                    auth::verify_kex_auth(jid, id, ik, pq.0, sig.into(), entries(keys))
                })
            {
                return Err(OmemoPqError::new(
                    OmemoPqErrorKind::SignatureValidationFailed,
                    "invalid or missing pq-auth",
                ));
            }
            Output::Candidates(candidates)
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
                infos.push(SessionInfo {
                    identity: ByteString(ik),
                    usable: info.usable,
                    hybrid,
                });
            }
            Output::Info(infos)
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
                        // Keep the output aligned with targets. The caller decides whether
                        // the remaining devices cover every required recipient.
                        messages.push(None);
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
                messages.push(Some(WrappedKey {
                    session: ByteString(v.session),
                    data: ByteString(v.ciphertext),
                    kex: v.prekey,
                }));
            }
            let signature = if kex.is_empty() {
                None
            } else {
                Some(signatures(auth::sign_kex_auth(jid, id, ik.0, pq.0, kex)?))
            };
            Output::Sent {
                payload: ByteString(sealed.payload),
                commit: ByteString(sealed.commit),
                messages,
                signature,
            }
        }
        Receive(peer, data, keys, to, ciphertext, commit) => {
            let (local, remote, record) = peer.split();
            let id = remote.id;
            let from = remote.jid.clone();
            let open = |key| {
                payload::decrypt_sce_payload(ciphertext.0, key, commit.0, from, to, id)
                    .map(|bytes| Plaintext(Zeroizing::new(bytes)))
            };
            if let Some(keys) = keys {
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
                let v = session::session_decrypt_prekey(local, remote.jid, id, input)?;
                Output::PreKey {
                    session: ByteString(v.session),
                    identity: ByteString(v.remote_identity_key),
                    plain: open(v.plaintext)?,
                    consumed: v.consumed_pre_key_id,
                    key_use: v.kem_pre_key_use.map(|u| KeyUse {
                        kem: u.kem_pre_key_id,
                        signed: u.signed_pre_key_id,
                        base: ByteString(u.base_key),
                    }),
                }
            } else {
                let record = record.ok_or_else(|| {
                    OmemoPqError::new(OmemoPqErrorKind::SessionNotFound, "missing session")
                })?;
                let v = session::session_decrypt_signal(local, remote.jid, id, record, data.0)?;
                Output::Signal {
                    session: ByteString(v.session),
                    identity: ByteString(v.remote_identity_key),
                    plain: open(v.plaintext)?,
                    counter: v.counter,
                    ratchet: ByteString(v.ratchet_key),
                }
            }
        }
    };
    Ok(result)
}
