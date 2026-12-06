// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

use libsignal_protocol::SignalProtocolError;

/// Coarse classification of a failure, for Dart-side dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OmemoPqErrorKind {
    InvalidArgument,
    InvalidKey,
    InvalidMessage,
    DuplicatedMessage,
    SessionNotFound,
    UntrustedIdentity,
    InvalidPreKeyId,
    InvalidSignedPreKeyId,
    InvalidKyberPreKeyId,
    SignatureValidationFailed,
    ReusedBaseKey,
    LegacyCiphertextVersion,
    InvalidState,
    /// Payload key commitment mismatch or AES-GCM authentication failure.
    PayloadAuthentication,
}

#[derive(Debug, Clone)]
pub struct OmemoPqError {
    pub kind: OmemoPqErrorKind,
    pub message: String,
}

impl OmemoPqError {
    pub(crate) fn new(kind: OmemoPqErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(crate) fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(OmemoPqErrorKind::InvalidArgument, message)
    }

    /// For errors that only convert into [`SignalProtocolError`] (curve and
    /// KEM errors).
    pub(crate) fn signal(e: impl Into<SignalProtocolError>) -> Self {
        e.into().into()
    }
}

impl std::fmt::Display for OmemoPqError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for OmemoPqError {}

impl From<SignalProtocolError> for OmemoPqError {
    fn from(e: SignalProtocolError) -> Self {
        use OmemoPqErrorKind as K;
        use SignalProtocolError as E;
        let kind = match &e {
            E::InvalidArgument(_) | E::InvalidProtocolAddress { .. } => K::InvalidArgument,
            E::NoKeyTypeIdentifier
            | E::BadKeyType(_)
            | E::BadKeyLength(..)
            | E::BadKEMKeyType(_)
            | E::WrongKEMKeyType(..)
            | E::BadKEMKeyLength(..)
            | E::BadKEMPublicKey(_)
            | E::InvalidKeyAgreement => K::InvalidKey,
            E::SignatureValidationFailed => K::SignatureValidationFailed,
            E::UntrustedIdentity(_) => K::UntrustedIdentity,
            E::InvalidPreKeyId => K::InvalidPreKeyId,
            E::InvalidSignedPreKeyId => K::InvalidSignedPreKeyId,
            E::InvalidKyberPreKeyId => K::InvalidKyberPreKeyId,
            E::SessionNotFound(_) => K::SessionNotFound,
            E::DuplicatedMessage(..) => K::DuplicatedMessage,
            E::LegacyCiphertextVersion(_) => K::LegacyCiphertextVersion,
            E::InvalidState(..) | E::InvalidSessionStructure(_) => K::InvalidState,
            E::ApplicationCallbackError(_, inner)
                if (inner.as_ref() as &(dyn std::error::Error + 'static))
                    .downcast_ref::<crate::stores::ReusedBaseKey>()
                    .is_some() =>
            {
                K::ReusedBaseKey
            }
            _ => K::InvalidMessage,
        };
        Self {
            kind,
            message: e.to_string(),
        }
    }
}

pub type OmemoPqResult<T> = Result<T, OmemoPqError>;
