// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! Double-ratchet / PQXDH session engine (`ProtocolEngine`).

use std::time::SystemTime;

use libsignal_protocol::{
    CiphertextMessageType, GenericSignedPreKey, IdentityKey, IdentityKeyPair, IdentityKeyStore,
    InMemSignalProtocolStore, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PqIdentityKey,
    PqIdentityKeyPair, PqSignature, PreKeyBundle, PreKeyId, PreKeyRecord, PreKeySignalMessage,
    PreKeyStore, PrivateKey, PublicKey, SessionRecord, SessionStore, SignalMessage, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore, kem, message_decrypt_prekey, message_decrypt_signal,
    message_encrypt, process_prekey_bundle,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rand::TryRngCore as _;
use rand::rngs::OsRng;

use crate::util::{addr, block, py_err};

fn random_device_id() -> u32 {
    let mut rng = OsRng.unwrap_err();
    loop {
        let v: u32 = rng.try_next_u32().unwrap_or(1) & 0x7FFF_FFFF;
        if v != 0 {
            return v;
        }
    }
}

/// Sender ratchet key and chain counter of a received ratchet message
/// (XEP-0384 heartbeat rule: reply once per ratchet key at counter >= 53).
#[pyfunction]
pub(crate) fn ratchet_position<'py>(
    py: Python<'py>,
    ciphertext: &[u8],
    is_prekey: bool,
) -> PyResult<(Bound<'py, PyBytes>, u32)> {
    let (ratchet_key, counter) = if is_prekey {
        let msg = PreKeySignalMessage::try_from(ciphertext).map_err(py_err)?;
        let inner = msg.message();
        (inner.sender_ratchet_key().serialize(), inner.counter())
    } else {
        let msg = SignalMessage::try_from(ciphertext).map_err(py_err)?;
        (msg.sender_ratchet_key().serialize(), msg.counter())
    };
    Ok((PyBytes::new(py, &ratchet_key), counter))
}

#[pyclass]
pub(crate) struct ProtocolEngine {
    store: InMemSignalProtocolStore,
    our_name: String,
    our_device_id: u32,
    pq_public: Vec<u8>,
    pq_keypair: Vec<u8>,
}

#[pymethods]
impl ProtocolEngine {
    #[new]
    #[pyo3(signature = (our_name, device_id=None, identity_public=None, identity_private=None, pq_public=None, pq_keypair=None, registration_id=None))]
    fn new(
        our_name: String,
        device_id: Option<u32>,
        identity_public: Option<Vec<u8>>,
        identity_private: Option<Vec<u8>>,
        pq_public: Option<Vec<u8>>,
        pq_keypair: Option<Vec<u8>>,
        registration_id: Option<u32>,
    ) -> PyResult<Self> {
        let mut rng = OsRng.unwrap_err();
        let (ik_pair, pq_pub, pq_kp) =
            match (identity_public, identity_private, pq_public, pq_keypair) {
                (Some(pub_b), Some(priv_b), Some(pq_p), Some(pq_k)) => {
                    let public = IdentityKey::decode(&pub_b).map_err(py_err)?;
                    let private = PrivateKey::deserialize(&priv_b).map_err(py_err)?;
                    (IdentityKeyPair::new(public, private), pq_p, pq_k)
                }
                (None, None, None, None) => {
                    let pair = IdentityKeyPair::generate(&mut rng);
                    let pq = PqIdentityKeyPair::generate(&mut rng);
                    (
                        pair,
                        pq.public_key().serialize().into_vec(),
                        pq.serialize().into_vec(),
                    )
                }
                _ => {
                    return Err(PyValueError::new_err(
                        "provide all identity/pq key material or none",
                    ));
                }
            };
        let device = device_id.unwrap_or_else(random_device_id);
        let reg = registration_id.unwrap_or(device);
        let mut store = InMemSignalProtocolStore::new(ik_pair, reg).map_err(py_err)?;
        store.identity_store.trust_all_identities();
        Ok(Self {
            store,
            our_name,
            our_device_id: device,
            pq_public: pq_pub,
            pq_keypair: pq_kp,
        })
    }

    fn our_device_id(&self) -> u32 {
        self.our_device_id
    }

    fn identity_public<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let pair = block(self.store.get_identity_key_pair())?;
        Ok(PyBytes::new(py, &pair.identity_key().serialize()))
    }

    fn identity_private<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let pair = block(self.store.get_identity_key_pair())?;
        Ok(PyBytes::new(py, &pair.private_key().serialize()))
    }

    fn pq_public<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.pq_public)
    }

    fn pq_keypair<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.pq_keypair)
    }

    fn store_pre_key(&mut self, record: &[u8]) -> PyResult<()> {
        let rec = PreKeyRecord::deserialize(record).map_err(py_err)?;
        let id = rec.id().map_err(py_err)?;
        block(self.store.save_pre_key(id, &rec))
    }

    fn store_signed_pre_key(&mut self, record: &[u8]) -> PyResult<()> {
        let rec = SignedPreKeyRecord::deserialize(record).map_err(py_err)?;
        let id = rec.id().map_err(py_err)?;
        block(self.store.save_signed_pre_key(id, &rec))
    }

    fn store_kem_pre_key(&mut self, record: &[u8]) -> PyResult<()> {
        let rec = KyberPreKeyRecord::deserialize(record).map_err(py_err)?;
        let id = rec.id().map_err(py_err)?;
        block(self.store.save_kyber_pre_key(id, &rec))
    }

    fn remove_pre_key(&mut self, pre_key_id: u32) -> PyResult<()> {
        block(self.store.remove_pre_key(PreKeyId::from(pre_key_id)))
    }

    fn remove_signed_pre_key(&mut self, signed_pre_key_id: u32) {
        self.store
            .signed_pre_key_store
            .remove_signed_pre_key(SignedPreKeyId::from(signed_pre_key_id));
    }

    fn remove_kem_pre_key(&mut self, kem_pre_key_id: u32) {
        self.store
            .kyber_pre_key_store
            .remove_kyber_pre_key(KyberPreKeyId::from(kem_pre_key_id));
    }

    /// Restore a persisted last-resort KEM use so its replay stays refused.
    fn mark_kem_base_key_seen(
        &mut self,
        kem_pre_key_id: u32,
        signed_pre_key_id: u32,
        base_key: &[u8],
    ) -> PyResult<()> {
        let base_key = PublicKey::deserialize(base_key).map_err(py_err)?;
        self.store.kyber_pre_key_store.mark_base_key_seen(
            KyberPreKeyId::from(kem_pre_key_id),
            SignedPreKeyId::from(signed_pre_key_id),
            base_key,
        );
        Ok(())
    }

    /// Keys the protocol consumed since the last call:
    /// (one-time EC prekey ids, [(kem id, signed prekey id, base key)]).
    #[allow(clippy::type_complexity)]
    fn drain_consumed_keys<'py>(
        &mut self,
        py: Python<'py>,
    ) -> (Vec<u32>, Vec<(u32, u32, Bound<'py, PyBytes>)>) {
        let pre_keys = self
            .store
            .pre_key_store
            .drain_consumed()
            .into_iter()
            .map(u32::from)
            .collect();
        let kem = self
            .store
            .kyber_pre_key_store
            .drain_used()
            .into_iter()
            .map(|(kem_id, spk_id, base_key)| {
                (
                    u32::from(kem_id),
                    u32::from(spk_id),
                    PyBytes::new(py, &base_key.serialize()),
                )
            })
            .collect();
        (pre_keys, kem)
    }

    #[pyo3(signature = (
        remote_name, remote_device_id, identity_key,
        signed_pre_key_id, signed_pre_key_public, signed_pre_key_signature,
        pre_key_id, pre_key_public,
        kem_pre_key_id, kem_pre_key_public, kem_pre_key_signature,
        pq_identity_key, pq_signature, ik_signature, kem_binding,
    ))]
    fn process_bundle(
        &mut self,
        remote_name: &str,
        remote_device_id: u32,
        identity_key: &[u8],
        signed_pre_key_id: u32,
        signed_pre_key_public: &[u8],
        signed_pre_key_signature: &[u8],
        pre_key_id: Option<u32>,
        pre_key_public: Option<&[u8]>,
        kem_pre_key_id: u32,
        kem_pre_key_public: &[u8],
        kem_pre_key_signature: &[u8],
        pq_identity_key: &[u8],
        pq_signature: &[u8],
        ik_signature: &[u8],
        kem_binding: &[u8],
    ) -> PyResult<()> {
        if kem_pre_key_public.first() != Some(&0x0A) {
            return Err(PyValueError::new_err(
                "KEM public key must be ML-KEM-1024 (tag 0x0A)",
            ));
        }
        let remote = addr(remote_name, remote_device_id)?;
        let local = addr(&self.our_name, self.our_device_id)?;
        let ik = IdentityKey::decode(identity_key).map_err(py_err)?;
        let spk_pub = PublicKey::deserialize(signed_pre_key_public).map_err(py_err)?;
        let kem_pub = kem::PublicKey::deserialize(kem_pre_key_public).map_err(py_err)?;

        let pre_key = match (pre_key_id, pre_key_public) {
            (Some(id), Some(pk)) => Some((
                PreKeyId::from(id),
                PublicKey::deserialize(pk).map_err(py_err)?,
            )),
            (None, None) => None,
            _ => {
                return Err(PyValueError::new_err(
                    "pre_key_id and pre_key_public must both be set or both omitted",
                ));
            }
        };

        let bundle = PreKeyBundle::new(
            1,
            remote.device_id(),
            pre_key,
            SignedPreKeyId::from(signed_pre_key_id),
            spk_pub,
            signed_pre_key_signature.to_vec(),
            KyberPreKeyId::from(kem_pre_key_id),
            kem_pub,
            kem_pre_key_signature.to_vec(),
            ik,
        )
        .map_err(py_err)?
        .with_pq_identity(
            PqIdentityKey::deserialize(pq_identity_key).map_err(py_err)?,
            PqSignature::deserialize(pq_signature).map_err(py_err)?,
            ik_signature.to_vec(),
            kem_binding.to_vec(),
        );

        let mut rng = OsRng.unwrap_err();
        block(process_prekey_bundle(
            &remote,
            &local,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &bundle,
            SystemTime::now(),
            &mut rng,
        ))
    }

    fn encrypt(
        &mut self,
        remote_name: &str,
        remote_device_id: u32,
        plaintext: &[u8],
    ) -> PyResult<(Py<PyBytes>, bool)> {
        let remote = addr(remote_name, remote_device_id)?;
        let local = addr(&self.our_name, self.our_device_id)?;
        let mut rng = OsRng.unwrap_err();
        let msg = block(message_encrypt(
            plaintext,
            &remote,
            &local,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            SystemTime::now(),
            &mut rng,
        ))?;
        let is_prekey = msg.message_type() == CiphertextMessageType::PreKey;
        let bytes = msg.serialize().to_vec();
        Python::with_gil(|py| Ok((PyBytes::new(py, &bytes).into(), is_prekey)))
    }

    fn decrypt(
        &mut self,
        remote_name: &str,
        remote_device_id: u32,
        ciphertext: &[u8],
        is_prekey: bool,
    ) -> PyResult<Py<PyBytes>> {
        let remote = addr(remote_name, remote_device_id)?;
        let local = addr(&self.our_name, self.our_device_id)?;
        let mut rng = OsRng.unwrap_err();
        let plaintext = if is_prekey {
            let msg = PreKeySignalMessage::try_from(ciphertext).map_err(py_err)?;
            block(message_decrypt_prekey(
                &msg,
                &remote,
                &local,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                &mut self.store.pre_key_store,
                &self.store.signed_pre_key_store,
                &mut self.store.kyber_pre_key_store,
                &mut rng,
            ))?
        } else {
            let msg = SignalMessage::try_from(ciphertext).map_err(py_err)?;
            block(message_decrypt_signal(
                &msg,
                &remote,
                &local,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                &mut rng,
            ))?
        };
        Python::with_gil(|py| Ok(PyBytes::new(py, &plaintext).into()))
    }

    fn has_session(&self, remote_name: &str, remote_device_id: u32) -> PyResult<bool> {
        let remote = addr(remote_name, remote_device_id)?;
        Ok(self.store.session_store.contains_session(&remote))
    }

    fn export_session<'py>(
        &self,
        py: Python<'py>,
        remote_name: &str,
        remote_device_id: u32,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let remote = addr(remote_name, remote_device_id)?;
        match block(self.store.session_store.load_session(&remote))? {
            Some(s) => Ok(Some(PyBytes::new(py, &s.serialize().map_err(py_err)?))),
            None => Ok(None),
        }
    }

    fn import_session(
        &mut self,
        remote_name: &str,
        remote_device_id: u32,
        record: &[u8],
    ) -> PyResult<()> {
        let remote = addr(remote_name, remote_device_id)?;
        let session = SessionRecord::deserialize(record).map_err(py_err)?;
        block(self.store.session_store.store_session(&remote, &session))
    }

    fn delete_session(&mut self, remote_name: &str, remote_device_id: u32) -> PyResult<()> {
        let remote = addr(remote_name, remote_device_id)?;
        self.store.session_store.delete_session(&remote);
        Ok(())
    }
}
