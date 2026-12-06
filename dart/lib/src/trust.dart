// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// monocles `FingerprintStatus` and the `SQLiteAxolotlStore.saveIdentity`
// trust policy. Trust is keyed on (bare JID, classical fingerprint).

/// `FingerprintStatus.Trust`.
enum Omemo2Trust {
  compromised,
  undecided,
  untrusted,
  trusted,
  verified,
  verifiedX509,
}

/// `FingerprintStatus`: a trust level plus the active flag (the device is in
/// the owner's current device list / has been used recently).
class Omemo2FingerprintStatus {
  const Omemo2FingerprintStatus(
    this.trust, {
    required this.active,
    this.lastActivation,
  });

  const Omemo2FingerprintStatus.activeUndecided({this.lastActivation})
    : trust = Omemo2Trust.undecided,
      active = true;

  const Omemo2FingerprintStatus.activeTrusted({this.lastActivation})
    : trust = Omemo2Trust.trusted,
      active = true;

  const Omemo2FingerprintStatus.activeVerified({bool x509 = false})
    : trust = x509 ? Omemo2Trust.verifiedX509 : Omemo2Trust.verified,
      active = true,
      lastActivation = null;

  final Omemo2Trust trust;
  final bool active;

  /// Set when the status became active; null means "do not overwrite".
  final DateTime? lastActivation;

  bool get isTrusted => trust == Omemo2Trust.trusted || isVerified;
  bool get isTrustedAndActive => active && isTrusted;
  bool get isUnverified => trust == Omemo2Trust.trusted;
  bool get isVerified =>
      trust == Omemo2Trust.verified || trust == Omemo2Trust.verifiedX509;
  bool get isCompromised => trust == Omemo2Trust.compromised;

  Omemo2FingerprintStatus toActive({DateTime? now}) => Omemo2FingerprintStatus(
    trust,
    active: true,
    lastActivation: active ? null : (now ?? DateTime.now()),
  );

  Omemo2FingerprintStatus toInactive() =>
      Omemo2FingerprintStatus(trust, active: false);

  Omemo2FingerprintStatus toVerified() =>
      Omemo2FingerprintStatus(Omemo2Trust.verified, active: active);

  Omemo2FingerprintStatus toUntrusted() =>
      Omemo2FingerprintStatus(Omemo2Trust.untrusted, active: active);

  @override
  bool operator ==(Object other) =>
      other is Omemo2FingerprintStatus &&
      other.trust == trust &&
      other.active == active;

  @override
  int get hashCode => Object.hash(trust, active);

  @override
  String toString() =>
      'Omemo2FingerprintStatus(${trust.name}, active: $active)';
}

/// Persistent identity/trust table (monocles `identities`), scoped to the
/// owning bare JID because identity keys are public.
abstract interface class Omemo2TrustStore {
  /// `getFingerprintStatus(name, fingerprint)`; null when never seen.
  Future<Omemo2FingerprintStatus?> getFingerprintStatus(
    String name,
    String fingerprint,
  );

  /// `setFingerprintTrust`: change the status of a known fingerprint.
  Future<void> setFingerprintStatus(
    String name,
    String fingerprint,
    Omemo2FingerprintStatus status,
  );

  /// `storeIdentityKey`: record the identity key of (name, deviceId) with
  /// [status]; afterwards [hasIdentityKey] is true for it.
  Future<void> storeIdentityKey(
    String name,
    int deviceId,
    String fingerprint,
    Omemo2FingerprintStatus status,
  );

  /// Whether the identity key itself has been stored for (name, fingerprint)
  /// — false for a row pre-verified from a scanned URI only
  /// (`loadIdentityKeys(name).contains(key)`).
  Future<bool> hasIdentityKey(String name, String fingerprint);

  /// `hasVerifiedKeys(name)`: any VERIFIED/VERIFIED_X509 key for [name],
  /// across both OMEMO stacks.
  Future<bool> hasVerifiedKeys(String name);

  /// The blind-trust-before-verification preference (monocles default: on).
  Future<bool> blindTrustBeforeVerification();
}

/// `SQLiteAxolotlStore.saveIdentity` for an identity key libsignal accepted
/// for (name, deviceId).
///
/// [pinnedIdentityFingerprint] is the classical fingerprint the existing
/// session for exactly this device pins (`isReplacingPinnedIdentity`), or
/// null without a session. Returns the status now stored.
Future<Omemo2FingerprintStatus> omemo2SaveIdentity(
  Omemo2TrustStore store, {
  required String name,
  required int deviceId,
  required String fingerprint,
  String? pinnedIdentityFingerprint,
  DateTime? now,
}) async {
  final current = await store.getFingerprintStatus(name, fingerprint);
  if (current != null && await store.hasIdentityKey(name, fingerprint)) {
    return current;
  }
  final Omemo2FingerprintStatus status;
  if (current == null) {
    final at = now ?? DateTime.now();
    if (pinnedIdentityFingerprint != null &&
        pinnedIdentityFingerprint != fingerprint) {
      // A replaced key is not a new device: blind trust does not cover it.
      status = Omemo2FingerprintStatus.activeUndecided(lastActivation: at);
    } else if (await store.blindTrustBeforeVerification() &&
        !await store.hasVerifiedKeys(name)) {
      status = Omemo2FingerprintStatus.activeTrusted(lastActivation: at);
    } else {
      status = Omemo2FingerprintStatus.activeUndecided(lastActivation: at);
    }
  } else {
    // A pre-verified row (fingerprint from a scanned URI, key not yet seen).
    status = current.toActive(now: now);
  }
  await store.storeIdentityKey(name, deviceId, fingerprint, status);
  return status;
}

/// `XmppAxolotlSession.getTrust`: a session without a stored status counts
/// as active-undecided.
Future<Omemo2FingerprintStatus> omemo2SessionTrust(
  Omemo2TrustStore store,
  String name,
  String? fingerprint,
) async {
  if (fingerprint == null) {
    return const Omemo2FingerprintStatus.activeUndecided();
  }
  return await store.getFingerprintStatus(name, fingerprint) ??
      const Omemo2FingerprintStatus.activeUndecided();
}
