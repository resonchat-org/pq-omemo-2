// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Exception hierarchy mirroring monocles: `CryptoFailedException`,
// `NotEncryptedForThisDeviceException`, `BrokenSessionException`,
// `XmppOmemo2Message.HandshakeAuthenticationException`,
// `XmppOmemo2Message.PqIdentityChangedException`.

/// Any OMEMO2 crypto failure (monocles `CryptoFailedException`).
class Omemo2CryptoException implements Exception {
  const Omemo2CryptoException(this.message, [this.cause]);

  final String message;
  final Object? cause;

  /// libsignal refused a counter it already consumed: a redelivered copy.
  bool get isDuplicate => false;

  @override
  String toString() =>
      '$runtimeType: $message${cause == null ? '' : ' ($cause)'}';
}

/// No `<key>` for this device under our own `<keys jid>`.
class Omemo2NotEncryptedForThisDeviceException extends Omemo2CryptoException {
  const Omemo2NotEncryptedForThisDeviceException()
    : super('message not encrypted for this device');
}

/// A session needs healing after a Whisper failure or a missing pre-key
/// (monocles `BrokenSessionException`).
class Omemo2BrokenSessionException extends Omemo2CryptoException {
  const Omemo2BrokenSessionException(this.jid, this.deviceId, [Object? cause])
    : super('broken OMEMO2 session', cause);

  final String jid;
  final int deviceId;
}

/// The message key was already consumed (libsignal `DuplicatedMessage`).
class Omemo2DuplicateMessageException extends Omemo2CryptoException {
  const Omemo2DuplicateMessageException([Object? cause])
    : super('duplicate message', cause);

  @override
  bool get isDuplicate => true;
}

/// `<pq-auth>` missing or invalid on a pre-key message (proto-XEP §4.9.7).
class Omemo2HandshakeAuthenticationException extends Omemo2CryptoException {
  const Omemo2HandshakeAuthenticationException(super.message);
}

/// The peer's ML-DSA identity differs from the one pinned for its
/// (JID, classical identity). Only out-of-band hybrid verification may
/// replace the pin.
class Omemo2PqIdentityChangedException
    extends Omemo2HandshakeAuthenticationException {
  Omemo2PqIdentityChangedException(this.jid, this.classicalFingerprint)
    : super(
        'post-quantum identity of $jid changed for classical identity '
        '$classicalFingerprint — refusing',
      );

  final String jid;
  final String classicalFingerprint;
}

/// A fetched bundle was refused (missing PQ identity, bad signature, wrong
/// KEM algorithm, PQ key conflicting with the pin, …).
class Omemo2BundleRefusedException extends Omemo2CryptoException {
  const Omemo2BundleRefusedException(super.message);
}

/// No eligible recipient device could be added to an encrypted message.
class Omemo2NoRecipientException extends Omemo2CryptoException {
  const Omemo2NoRecipientException(super.message);
}
