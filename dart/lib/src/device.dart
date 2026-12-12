// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Own OMEMO2 device key material and its pre-key lifecycle (monocles
// `SQLiteAxolotlStore` + `AxolotlService.publishBundlesIfNeeded` /
// `publishOmemo2BundlesIfNeeded` / `pruneStaleKyberPreKeys`).

import 'dart:collection';
import 'dart:math';
import 'dart:typed_data';

import 'package:omemo_pq/src/bytes.dart';
import 'package:omemo_pq/src/base64.dart';
import 'package:omemo_pq/src/bundle.dart';
import 'package:omemo_pq/src/constants.dart';
import 'package:omemo_pq/src/fingerprint.dart';
import 'package:omemo_pq/src/int64.dart';
import 'package:omemo_pq/src/rust/api.dart' as bridge;
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/auth.dart'
    as auth;
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/error.dart';
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/keys.dart'
    as keys;
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/session.dart'
    as session;

/// A stored ML-KEM pre-key record.
class Omemo2KemRecord {
  const Omemo2KemRecord({required this.record, required this.lastResort});

  /// libsignal `KyberPreKeyRecord` serialization.
  final Uint8List record;

  /// True for the signed last-resort `kem-spk`.
  final bool lastResort;
}

/// A consumed last-resort use (`kyber_last_resort_sessions`).
class Omemo2LastResortUse {
  const Omemo2LastResortUse(
    this.kemPreKeyId,
    this.signedPreKeyId,
    this.baseKey,
  );

  final int kemPreKeyId;
  final int signedPreKeyId;
  final Uint8List baseKey;
}

// Parsed metadata per record object: records are immutable, and parsing one
// is a bridge call.
final _preKeyInfo = Expando<keys.PreKeyInfo>();
final _signedPreKeyInfo = Expando<keys.SignedPreKeyInfo>();
final _kemPreKeyInfo = Expando<keys.KemPreKeyInfo>();

keys.PreKeyInfo _preKey(Uint8List record) =>
    _preKeyInfo[record] ??= keys.preKeyInfo(record: record);

keys.SignedPreKeyInfo _signedPreKey(Uint8List record) =>
    _signedPreKeyInfo[record] ??= keys.signedPreKeyInfo(record: record);

keys.KemPreKeyInfo _kemPreKey(Uint8List record) =>
    _kemPreKeyInfo[record] ??= keys.kemPreKeyInfo(record: record);

/// Own device state. Mutated by [Omemo2Manager]; persist with [toJson].
class Omemo2DeviceState {
  Omemo2DeviceState({
    required this.jid,
    required this.deviceId,
    required this.identityKeyPair,
    required this.pqIdentityKeyPair,
    SplayTreeMap<int, Uint8List>? signedPreKeys,
    SplayTreeMap<int, Uint8List>? preKeys,
    SplayTreeMap<int, Omemo2KemRecord>? kemPreKeys,
    this.currentPreKeyId = 0,
    this.currentKemPreKeyId = 0,
    Set<int>? publishedKemPreKeyIds,
    List<Omemo2LastResortUse>? lastResortUses,
  }) : signedPreKeys = signedPreKeys ?? SplayTreeMap(),
       preKeys = preKeys ?? SplayTreeMap(),
       kemPreKeys = kemPreKeys ?? SplayTreeMap(),
       publishedKemPreKeyIds = publishedKemPreKeyIds ?? {},
       lastResortUses = lastResortUses ?? [];

  static const int formatVersion = 1;

  /// Own bare JID.
  final String jid;
  final int deviceId;

  /// libsignal `IdentityKeyPair` serialization (separate from any legacy
  /// OMEMO identity).
  final Uint8List identityKeyPair;

  /// ML-DSA-87 `sk ‖ vk`.
  final Uint8List pqIdentityKeyPair;

  /// EC signed pre-keys by id; nothing deletes them (in-flight handshakes
  /// against a superseded bundle must still complete).
  final SplayTreeMap<int, Uint8List> signedPreKeys;

  /// One-time EC pre-keys by id.
  final SplayTreeMap<int, Uint8List> preKeys;

  /// ML-KEM pre-keys (one-time and last-resort) by id; one id space.
  final SplayTreeMap<int, Omemo2KemRecord> kemPreKeys;

  int currentPreKeyId;
  int currentKemPreKeyId;

  /// One-time KEM pre-key ids of the last publish (`publishedKemPreKeyIds`).
  final Set<int> publishedKemPreKeyIds;

  final List<Omemo2LastResortUse> lastResortUses;

  Uint8List? _identityKey;
  Uint8List? _pqIdentityKey;

  /// 33-byte classical identity public key.
  Uint8List get identityKey =>
      _identityKey ??= keys.identityKeyPairPublic(keyPair: identityKeyPair);

  /// ML-DSA-87 public key.
  Uint8List get pqIdentityKey => _pqIdentityKey ??= keys
      .pqIdentityKeyPairPublic(keyPair: pqIdentityKeyPair);

  /// `getOwnFingerprint`: hex of the 33-byte identity key.
  String get fingerprint => omemo2ClassicalFingerprint(identityKey);

  /// `getOwnHybridFingerprint`.
  String get hybridFingerprint =>
      omemo2HybridFingerprint(identityKey, pqIdentityKey);

  session.LocalIdentity get local => session.LocalIdentity(
    identityKeyPair: identityKeyPair,
    jid: jid,
    deviceId: deviceId,
  );

  /// A fresh device: new identity, ML-DSA identity, no pre-keys yet (they
  /// are created by the first bundle publish).
  static Future<Omemo2DeviceState> generate({
    required String jid,
    int? deviceId,
    Random? random,
  }) async {
    final ikp = await bridge.generateIdentityKeyPair();
    final pqid = await bridge.generatePqIdentityKeyPair();
    return Omemo2DeviceState(
      jid: jid,
      deviceId: deviceId ?? omemo2RandomDeviceId(random),
      identityKeyPair: ikp,
      pqIdentityKeyPair: pqid,
    );
  }

  // ---------------------------------------------------------------- pre-keys

  Future<int> _generateSignedPreKey(DateTime now) async {
    final id = signedPreKeys.length + 1;
    final (info, record) = await bridge.generateSignedPreKey(
      id: id,
      timestampMs: omemo2EpochMs(now),
      identityKeyPair: identityKeyPair,
    );
    _signedPreKeyInfo[record] = info;
    signedPreKeys[id] = record;
    return id;
  }

  /// Generates [count] one-time EC pre-keys after [currentPreKeyId].
  Future<List<int>> _generatePreKeys(int count) async {
    final generated = await bridge.generatePreKeys(
      startId: currentPreKeyId + 1,
      count: count,
    );
    for (final (info, record) in generated) {
      _preKeyInfo[record] = info;
      preKeys[info.id] = record;
    }
    currentPreKeyId += count;
    return [for (final (info, _) in generated) info.id];
  }

  /// Generates [count] ML-KEM pre-keys after [currentKemPreKeyId].
  Future<List<int>> _generateKemPreKeys(
    int count,
    DateTime now, {
    required bool lastResort,
  }) async {
    final generated = await bridge.generateKemPreKeys(
      startId: currentKemPreKeyId + 1,
      count: count,
      timestampMs: omemo2EpochMs(now),
      identityKeyPair: identityKeyPair,
    );
    for (final (info, record) in generated) {
      _kemPreKeyInfo[record] = info;
      kemPreKeys[info.id] = Omemo2KemRecord(
        record: record,
        lastResort: lastResort,
      );
    }
    currentKemPreKeyId += count;
    return [for (final (info, _) in generated) info.id];
  }

  /// `getCurrentKemSignedPreKey`: the last-resort key with the highest id
  /// (`loadLatestKyberLastResortPreKey`), or null when none exists, it is not
  /// ML-KEM-1024, or it is past rotation.
  ({int id, keys.KemPreKeyInfo info})? currentKemSignedPreKey(DateTime now) {
    final id = kemPreKeys.keys.lastWhere(
      (id) => kemPreKeys[id]!.lastResort,
      orElse: () => 0,
    );
    if (id == 0) return null;
    final latest = (id: id, info: _kemPreKey(kemPreKeys[id]!.record));
    if (!omemo2IsMlKem1024PublicKey(latest.info.publicKey)) return null;
    final age = now.millisecondsSinceEpoch - omemo2Int(latest.info.timestampMs);
    if (age < 0 || age > omemo2KemSpkRotation.inMilliseconds) return null;
    return latest;
  }

  /// One-time KEM pre-keys still held, newest first (`loadKyberOneTimePreKeys`).
  List<int> _oneTimeKemIdsNewestFirst() => [
    for (final e in kemPreKeys.entries.toList().reversed)
      if (!e.value.lastResort) e.key,
  ];

  /// `replenishKyberPreKeysIfNeeded`: true when fewer than
  /// [omemo2MinKemPreKeys] published one-time KEM pre-keys are unconsumed.
  bool get kemPreKeysLow {
    final int live;
    if (publishedKemPreKeyIds.isEmpty) {
      live = kemPreKeys.values.where((r) => !r.lastResort).length;
    } else {
      live = publishedKemPreKeyIds.where(kemPreKeys.containsKey).length;
    }
    return live < omemo2MinKemPreKeys;
  }

  /// `publishBundlesIfNeeded` reconciliation against our bundle as found on
  /// the server ([published], null when absent or unparseable). Returns the
  /// bundle to publish, or null when the published one is current.
  Future<Omemo2Bundle?> reconcileBundle(
    Omemo2Bundle? published, {
    bool force = false,
    DateTime? now,
  }) async {
    final at = now ?? DateTime.now();
    final flush = published == null;
    var changed = force;

    if (flush || !bytesEqual(published.identityKey, identityKey)) {
      changed = true;
    }

    // Signed pre-key.
    int spkId;
    final existing = flush ? null : signedPreKeys[published.signedPreKeyId];
    if (existing == null) {
      spkId = await _generateSignedPreKey(at);
      changed = true;
    } else {
      final info = _signedPreKey(existing);
      spkId = published!.signedPreKeyId;
      final age = at.millisecondsSinceEpoch - omemo2Int(info.timestampMs);
      if (!bytesEqual(info.publicKey, published.signedPreKey) ||
          !bytesEqual(info.signature, published.signedPreKeySignature) ||
          age < 0 ||
          age > omemo2SignedPreKeyRotation.inMilliseconds) {
        spkId = await _generateSignedPreKey(at);
        changed = true;
      }
    }

    // One-time EC pre-keys: keep what is published and still held.
    final kept = <int>[];
    if (!flush) {
      for (final e in published.preKeys.entries) {
        final record = preKeys[e.key];
        if (record == null) continue;
        if (bytesEqual(_preKey(record).publicKey, e.value)) kept.add(e.key);
      }
    }
    final shortfall = omemo2NumPreKeysToPublish - kept.length;
    if (shortfall > 0) {
      kept.addAll(await _generatePreKeys(shortfall));
      changed = true;
    }

    // KEM material.
    final currentKemSpk = currentKemSignedPreKey(at);
    if (currentKemSpk == null) {
      changed = true;
    } else if (flush ||
        published.kemSignedPreKeyId != currentKemSpk.id ||
        !bytesEqual(published.kemSignedPreKey, currentKemSpk.info.publicKey) ||
        !bytesEqual(
          published.kemSignedPreKeySignature,
          currentKemSpk.info.signature,
        )) {
      changed = true;
    }
    if (!flush) {
      publishedKemPreKeyIds
        ..clear()
        ..addAll(published.kemPreKeys.map((k) => k.id));
      if (published.kemPreKeys.length > omemo2NumKemPreKeysToPublish) {
        changed = true;
      }
      final live = <int>{};
      for (final key in published.kemPreKeys) {
        final record = kemPreKeys[key.id];
        if (record == null) continue; // May have already been consumed.
        final info = _kemPreKey(record.record);
        if (record.lastResort ||
            !bytesEqual(key.publicKey, info.publicKey) ||
            !bytesEqual(key.signature, info.signature) ||
            !live.add(key.id)) {
          changed = true;
        }
      }
      final publishedPq = published.pqIdentity;
      if (live.length < omemo2MinKemPreKeys ||
          publishedPq == null ||
          !bytesEqual(publishedPq.pqIdentityKey, pqIdentityKey) ||
          (!changed && !await published.verifyPqIdentity())) {
        changed = true;
      }
    }
    if (!kemPreKeys.values.any((r) => !r.lastResort)) changed = true;

    if (!changed) return null;
    return _buildPublishBundle(spkId, kept, at);
  }

  /// `publishOmemo2BundlesIfNeeded` + `publishOmemo2Bundle`.
  Future<Omemo2Bundle> _buildPublishBundle(
    int spkId,
    List<int> preKeyIds,
    DateTime now,
  ) async {
    var kemSpk = currentKemSignedPreKey(now);
    if (kemSpk == null) {
      final [id] = await _generateKemPreKeys(1, now, lastResort: true);
      kemSpk = (id: id, info: _kemPreKey(kemPreKeys[id]!.record));
    }

    final oneTime = _oneTimeKemIdsNewestFirst()
        .take(omemo2NumKemPreKeysToPublish)
        .toList();
    final shortfall = omemo2NumKemPreKeysToPublish - oneTime.length;
    if (shortfall > 0) {
      oneTime.addAll(
        await _generateKemPreKeys(shortfall, now, lastResort: false),
      );
    }
    publishedKemPreKeyIds
      ..clear()
      ..addAll(oneTime);
    _pruneStaleKemPreKeys(oneTime.toSet()..add(kemSpk.id), now);

    final spkInfo = _signedPreKey(signedPreKeys[spkId]!);
    final published = [
      for (final id in oneTime)
        if (_kemPreKey(kemPreKeys[id]!.record) case final info)
          Omemo2KemPreKey(
            id: id,
            publicKey: info.publicKey,
            signature: info.signature,
          ),
    ];
    final binding = auth.computeKemBinding(
      kemSignedPreKeyId: kemSpk.id,
      kemSignedPreKeyPublic: kemSpk.info.publicKey,
      oneTime: [
        for (final k in published)
          auth.KemPreKeyPublic(id: k.id, publicKey: k.publicKey),
      ],
    );
    final sigs = await bridge.signBundle(
      identityKeyPair: identityKeyPair,
      pqIdentityKeyPair: pqIdentityKeyPair,
      signedPreKeyId: spkId,
      signedPreKeyPublic: spkInfo.publicKey,
      kemBinding: binding,
    );
    return Omemo2Bundle(
      signedPreKeyId: spkId,
      signedPreKey: spkInfo.publicKey,
      signedPreKeySignature: spkInfo.signature,
      identityKey: identityKey,
      preKeys: LinkedHashMap.fromEntries(
        preKeyIds.map((id) => MapEntry(id, _preKey(preKeys[id]!).publicKey)),
      ),
      kemSignedPreKeyId: kemSpk.id,
      kemSignedPreKey: kemSpk.info.publicKey,
      kemSignedPreKeySignature: kemSpk.info.signature,
      kemPreKeys: published,
      pqIdentity: Omemo2PqIdentity(
        pqIdentityKey: pqIdentityKey,
        pqSignature: sigs.pqSignature,
        ikSignature: sigs.ikSignature,
      ),
    );
  }

  /// `pruneStaleKyberPreKeys` + `pruneOrphanedKyberLastResortSessions`.
  void _pruneStaleKemPreKeys(Set<int> keep, DateTime now) {
    final cutoff =
        now.millisecondsSinceEpoch - omemo2KemPreKeyMaxAge.inMilliseconds;
    kemPreKeys.removeWhere(
      (id, r) =>
          !keep.contains(id) &&
          omemo2Int(_kemPreKey(r.record).timestampMs) < cutoff,
    );
    lastResortUses.removeWhere((u) => !kemPreKeys.containsKey(u.kemPreKeyId));
  }

  // ------------------------------------------------------------ persistence

  Map<String, Object?> toJson() => {
    'v': formatVersion,
    'jid': jid,
    'deviceId': deviceId,
    'identityKeyPair': omemo2B64Encode(identityKeyPair),
    'pqIdentityKeyPair': omemo2B64Encode(pqIdentityKeyPair),
    'signedPreKeys': {
      for (final e in signedPreKeys.entries)
        '${e.key}': omemo2B64Encode(e.value),
    },
    'preKeys': {
      for (final e in preKeys.entries) '${e.key}': omemo2B64Encode(e.value),
    },
    'kemPreKeys': {
      for (final e in kemPreKeys.entries)
        '${e.key}': {
          'record': omemo2B64Encode(e.value.record),
          'lastResort': e.value.lastResort,
        },
    },
    'currentPreKeyId': currentPreKeyId,
    'currentKemPreKeyId': currentKemPreKeyId,
    'publishedKemPreKeyIds': publishedKemPreKeyIds.toList(),
    'lastResortUses': [
      for (final u in lastResortUses)
        {
          'kem': u.kemPreKeyId,
          'spk': u.signedPreKeyId,
          'base': omemo2B64Encode(u.baseKey),
        },
    ],
  };

  static Omemo2DeviceState fromJson(Map<String, Object?> json) {
    if (json['v'] != formatVersion) {
      throw FormatException('unsupported OMEMO2 device state ${json['v']}');
    }
    SplayTreeMap<int, Uint8List> recordMap(Object? raw) => SplayTreeMap.of({
      for (final e in (raw as Map).entries)
        int.parse(e.key as String): omemo2B64Decode(e.value as String),
    });
    final kemPreKeys = SplayTreeMap<int, Omemo2KemRecord>();
    final discardedKemIds = <int>{};
    for (final entry in (json['kemPreKeys'] as Map).entries) {
      final id = int.parse(entry.key as String);
      discardedKemIds.add(id);
      final fields = entry.value as Map;
      final record = omemo2B64DecodeOrNull(fields['record'] as String);
      if (record == null) continue;
      try {
        final info = _kemPreKey(record);
        if (info.id != id || !omemo2IsMlKem1024PublicKey(info.publicKey)) {
          continue;
        }
      } on OmemoPqError {
        continue;
      }
      kemPreKeys[id] = Omemo2KemRecord(
        record: record,
        lastResort: fields['lastResort'] as bool,
      );
      discardedKemIds.remove(id);
    }
    return Omemo2DeviceState(
      jid: json['jid'] as String,
      deviceId: json['deviceId'] as int,
      identityKeyPair: omemo2B64Decode(json['identityKeyPair'] as String),
      pqIdentityKeyPair: omemo2B64Decode(json['pqIdentityKeyPair'] as String),
      signedPreKeys: recordMap(json['signedPreKeys']),
      preKeys: recordMap(json['preKeys']),
      kemPreKeys: kemPreKeys,
      currentPreKeyId: json['currentPreKeyId'] as int,
      currentKemPreKeyId: json['currentKemPreKeyId'] as int,
      publishedKemPreKeyIds: {
        for (final id in (json['publishedKemPreKeyIds'] as List).cast<int>())
          if (!discardedKemIds.contains(id)) id,
      },
      lastResortUses: [
        for (final use in (json['lastResortUses'] as List).cast<Map>())
          if (kemPreKeys[use['kem']]?.lastResort == true)
            Omemo2LastResortUse(
              use['kem'] as int,
              use['spk'] as int,
              omemo2B64Decode(use['base'] as String),
            ),
      ],
    );
  }
}

/// `SQLiteAxolotlStore` device id: uniform in [1, 2^31 - 1].
int omemo2RandomDeviceId([Random? random]) =>
    1 + (random ?? Random.secure()).nextInt(0x7FFFFFFE);
