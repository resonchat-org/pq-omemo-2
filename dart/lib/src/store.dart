// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Persistence the application provides to [Omemo2Manager]. Everything is
// keyed on normalized bare JIDs.

import 'dart:typed_data';

import 'package:omemo_pq/src/device.dart';
import 'package:omemo_pq/src/trust.dart';

/// Session records (`omemo2_sessions`).
abstract interface class Omemo2SessionStore {
  Future<Uint8List?> loadSession(String jid, int deviceId);

  /// Persist the session and, when supplied, the consumed pre-key state in
  /// one write. If the write fails, the previous state must remain readable.
  Future<void> storeSession(
    String jid,
    int deviceId,
    Uint8List record, {
    Omemo2DeviceState? deviceState,
  });
  Future<void> deleteSession(String jid, int deviceId);

  /// `getSubDeviceSessions(jid)`.
  Future<List<int>> sessionDeviceIds(String jid);
}

/// Post-quantum identity pins, keyed on (bare JID, classical fingerprint)
/// (`DatabaseBackend.getPinnedOmemo2PqIdentity` /
/// `pinOmemo2PqIdentityIfAbsent`).
abstract interface class Omemo2PqPinStore {
  Future<Uint8List?> pinnedPqIdentity(String name, String ikFingerprint);

  /// Atomically pin [key] unless something is pinned; returns the key pinned
  /// afterwards.
  Future<Uint8List> pinIfAbsent(
    String name,
    String ikFingerprint,
    Uint8List key,
  );

  /// Replace a pin. Only for an out-of-band verified hybrid fingerprint.
  Future<void> replacePin(String name, String ikFingerprint, Uint8List key);
}

/// Own device state persistence.
abstract interface class Omemo2DeviceStateStore {
  Future<Omemo2DeviceState?> loadDeviceState();
  Future<void> storeDeviceState(Omemo2DeviceState state);
}

/// Everything [Omemo2Manager] needs.
abstract interface class Omemo2Store
    implements
        Omemo2SessionStore,
        Omemo2PqPinStore,
        Omemo2DeviceStateStore,
        Omemo2TrustStore {}

/// Volatile [Omemo2Store] for tests and tools.
class InMemoryOmemo2Store implements Omemo2Store {
  InMemoryOmemo2Store({this.blindTrust = true});

  bool blindTrust;
  Omemo2DeviceState? deviceState;
  final Map<(String, int), Uint8List> sessions = {};
  final Map<(String, String), Uint8List> pins = {};
  final Map<(String, String), Omemo2FingerprintStatus> statuses = {};
  final Set<(String, String)> identityKeys = {};

  @override
  Future<Uint8List?> loadSession(String jid, int deviceId) async =>
      sessions[(jid, deviceId)];

  @override
  Future<void> storeSession(
    String jid,
    int deviceId,
    Uint8List record, {
    Omemo2DeviceState? deviceState,
  }) async {
    sessions[(jid, deviceId)] = record;
    if (deviceState != null) this.deviceState = deviceState;
  }

  @override
  Future<void> deleteSession(String jid, int deviceId) async {
    sessions.remove((jid, deviceId));
  }

  @override
  Future<List<int>> sessionDeviceIds(String jid) async => [
    for (final k in sessions.keys)
      if (k.$1 == jid) k.$2,
  ];

  @override
  Future<Uint8List?> pinnedPqIdentity(
    String name,
    String ikFingerprint,
  ) async => pins[(name, ikFingerprint)];

  @override
  Future<Uint8List> pinIfAbsent(
    String name,
    String ikFingerprint,
    Uint8List key,
  ) async => pins.putIfAbsent((name, ikFingerprint), () => key);

  @override
  Future<void> replacePin(
    String name,
    String ikFingerprint,
    Uint8List key,
  ) async {
    pins[(name, ikFingerprint)] = key;
  }

  @override
  Future<Omemo2DeviceState?> loadDeviceState() async => deviceState;

  @override
  Future<void> storeDeviceState(Omemo2DeviceState state) async {
    deviceState = state;
  }

  @override
  Future<Omemo2FingerprintStatus?> getFingerprintStatus(
    String name,
    String fingerprint,
  ) async => statuses[(name, fingerprint)];

  @override
  Future<void> setFingerprintStatus(
    String name,
    String fingerprint,
    Omemo2FingerprintStatus status,
  ) async {
    statuses[(name, fingerprint)] = status;
  }

  @override
  Future<void> storeIdentityKey(
    String name,
    int deviceId,
    String fingerprint,
    Omemo2FingerprintStatus status,
  ) async {
    statuses[(name, fingerprint)] = status;
    identityKeys.add((name, fingerprint));
  }

  @override
  Future<bool> hasIdentityKey(String name, String fingerprint) async =>
      identityKeys.contains((name, fingerprint));

  @override
  Future<bool> hasVerifiedKeys(String name) async =>
      statuses.entries.any((e) => e.key.$1 == name && e.value.isVerified);

  @override
  Future<bool> blindTrustBeforeVerification() async => blindTrust;
}
