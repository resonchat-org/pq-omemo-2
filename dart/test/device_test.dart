// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Own device state: the pre-key lifecycle of monocles
// `publishBundlesIfNeeded` and persistence.

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:xml/xml.dart';

import 'package:omemo_pq/omemo_pq.dart';
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/keys.dart'
    as keys;

import 'support.dart';

void main() {
  setUpAll(OmemoPq.init);

  final t0 = DateTime.utc(2026, 1, 1);
  const day = Duration(days: 1);

  late Omemo2DeviceState device;
  late Omemo2Bundle published;

  /// Reconcile at [at] against the current server copy; adopt the result.
  Future<Omemo2Bundle?> reconcile(DateTime at) async {
    final next = await device.reconcileBundle(published, now: at);
    if (next != null) published = reparseBundle(next);
    return next;
  }

  setUp(() async {
    device = await Omemo2DeviceState.generate(jid: 'alice@example.com');
    published = reparseBundle((await device.reconcileBundle(null, now: t0))!);
  });

  group('first publish', () {
    test('creates the full key stock and a signed bundle', () async {
      expect(device.signedPreKeys.keys, [1]);
      expect(device.preKeys, hasLength(omemo2NumPreKeysToPublish));
      expect(device.currentPreKeyId, omemo2NumPreKeysToPublish);
      final lastResort = device.kemPreKeys.values.where((r) => r.lastResort);
      expect(lastResort, hasLength(1));
      expect(device.kemPreKeys.length, omemo2NumKemPreKeysToPublish + 1);
      expect(
        device.publishedKemPreKeyIds,
        published.kemPreKeys.map((k) => k.id).toSet(),
      );
      expect(device.kemPreKeysLow, isFalse);
      expect(await published.verifyPqIdentity(), isTrue);
    });

    test('published keys are the stored keys', () {
      for (final e in published.preKeys.entries) {
        expect(
          keys.preKeyInfo(record: device.preKeys[e.key]!).publicKey,
          e.value,
        );
      }
      for (final k in published.kemPreKeys) {
        final info = keys.kemPreKeyInfo(
          record: device.kemPreKeys[k.id]!.record,
        );
        expect(info.publicKey, k.publicKey);
        expect(info.signature, k.signature);
      }
      final spk = keys.signedPreKeyInfo(record: device.signedPreKeys[1]!);
      expect(spk.publicKey, published.signedPreKey);
      expect(spk.timestampMs, t0.millisecondsSinceEpoch);
    });
  });

  test('a current server copy needs no publish', () async {
    expect(await reconcile(t0.add(day)), isNull);
  });

  for (final element in ['pq-ik', 'pq-sig', 'kem-spks', 'kem-prekeys']) {
    test('republishes when the server copy has damaged $element', () async {
      final xml = published.toXml();
      final part = xml.childElements.singleWhere(
        (e) => e.name.local == element,
      );
      if (element == 'pq-ik') {
        part.remove();
      } else if (element == 'kem-prekeys') {
        final key = part.childElements.first;
        key.setAttribute('sig', 'AAAA');
      } else {
        final text = part.innerText;
        part.children
          ..clear()
          ..add(
            XmlText('${text.startsWith('A') ? 'B' : 'A'}${text.substring(1)}'),
          );
      }
      final next = await device.reconcileBundle(
        Omemo2Bundle.fromXml(xml)!,
        now: t0,
      );
      expect(next, isNotNull);
      expect(await next!.verifyPqIdentity(), isTrue);
      expect(next.kemSignedPreKeySignature, published.kemSignedPreKeySignature);
      expect(
        {for (final key in next.kemPreKeys) key.id: key.signature},
        {for (final key in published.kemPreKeys) key.id: key.signature},
      );
      expect(next.preKeys.keys, published.preKeys.keys);
    });
  }

  test('force republishes the same keys', () async {
    final next = await device.reconcileBundle(published, force: true, now: t0);
    expect(next, isNotNull);
    expect(next!.preKeys.keys, published.preKeys.keys);
    expect(next.signedPreKeyId, published.signedPreKeyId);
  });

  test('a consumed EC pre-key is replaced with a fresh id', () async {
    final consumed = published.preKeys.keys.first;
    device.preKeys.remove(consumed);
    final next = (await reconcile(t0))!;
    expect(next.preKeys, hasLength(omemo2NumPreKeysToPublish));
    expect(next.preKeys.keys, isNot(contains(consumed)));
    expect(next.preKeys.keys, contains(omemo2NumPreKeysToPublish + 1));
  });

  // Like monocles, an extra unknown key alone does not trigger a publish;
  // whenever one happens, only keys we hold are carried over.
  test('foreign keys in the server copy are never republished', () async {
    final foreign = Map.of(published.preKeys)..[9999] = published.signedPreKey;
    final tampered = Omemo2Bundle(
      signedPreKeyId: published.signedPreKeyId,
      signedPreKey: published.signedPreKey,
      signedPreKeySignature: published.signedPreKeySignature,
      identityKey: published.identityKey,
      preKeys: foreign,
      kemSignedPreKeyId: published.kemSignedPreKeyId,
      kemSignedPreKey: published.kemSignedPreKey,
      kemSignedPreKeySignature: published.kemSignedPreKeySignature,
      kemPreKeys: published.kemPreKeys,
      pqIdentity: published.pqIdentity,
    );
    final next = (await device.reconcileBundle(
      tampered,
      force: true,
      now: t0,
    ))!;
    expect(next.preKeys.keys, isNot(contains(9999)));
    expect(next.preKeys.keys.toSet(), published.preKeys.keys.toSet());
  });

  test(
    'the signed pre-key rotates after 30 days and the old one stays',
    () async {
      expect(await reconcile(t0.add(omemo2SignedPreKeyRotation)), isNull);
      final next = (await reconcile(t0.add(omemo2SignedPreKeyRotation + day)))!;
      expect(next.signedPreKeyId, 2);
      expect(device.signedPreKeys.keys, [1, 2]);
      expect(await next.verifyPqIdentity(), isTrue);
    },
  );

  test('the kem-spk rotates after 30 days; superseded ones age out', () async {
    final first = published.kemSignedPreKeyId;
    final second = (await reconcile(t0.add(omemo2KemSpkRotation + day)))!;
    expect(second.kemSignedPreKeyId, isNot(first));
    expect(device.kemPreKeys.containsKey(first), isTrue);

    // Past the maximum age the superseded kem-spk and its last-resort uses go.
    device.lastResortUses.add(Omemo2LastResortUse(first, 1, Uint8List(33)));
    await reconcile(t0.add(omemo2KemPreKeyMaxAge + day));
    expect(device.kemPreKeys.containsKey(first), isFalse);
    expect(device.lastResortUses, isEmpty);
    expect(
      device.currentKemSignedPreKey(t0.add(omemo2KemPreKeyMaxAge + day)),
      isNotNull,
    );
  });

  test(
    'KEM stock: low below 3/4 of the published keys, then replenished',
    () async {
      final ids = published.kemPreKeys.map((k) => k.id).toList();
      final keep = omemo2MinKemPreKeys;
      for (final id in ids.skip(keep)) {
        device.kemPreKeys.remove(id);
      }
      expect(device.kemPreKeysLow, isFalse);
      device.kemPreKeys.remove(ids.first);
      expect(device.kemPreKeysLow, isTrue);
      final next = (await reconcile(t0))!;
      expect(next.kemPreKeys, hasLength(omemo2NumKemPreKeysToPublish));
      expect(device.kemPreKeysLow, isFalse);
    },
  );

  test('a clock moved backwards forces fresh signed keys once', () async {
    final before = published.kemSignedPreKeyId;
    final next = (await reconcile(t0.subtract(day)))!;
    expect(next.signedPreKeyId, 2);
    expect(next.kemSignedPreKeyId, isNot(before));
    // The newest kem-spk is the highest id (monocles), not the latest stamp:
    // otherwise the future-dated one keeps winning and every reconcile mints
    // another key until the clock catches up.
    expect(await reconcile(t0.subtract(day)), isNull);
  });

  group('persistence', () {
    test(
      'discards legacy KEM pre-keys and their replay history on restore',
      () async {
        final id = published.kemSignedPreKeyId;
        final publicKey = published.kemSignedPreKey;
        final legacyRecord = Uint8List.fromList(device.kemPreKeys[id]!.record);
        final offset =
            Iterable<int>.generate(
              legacyRecord.length - publicKey.length + 1,
            ).firstWhere(
              (offset) => publicKey.indexed.every(
                (entry) => legacyRecord[offset + entry.$1] == entry.$2,
              ),
            );
        legacyRecord[offset] =
            0x08; // Round-3 Kyber public key in the old record.
        device.kemPreKeys[id] = Omemo2KemRecord(
          record: legacyRecord,
          lastResort: true,
        );
        device.lastResortUses.add(
          Omemo2LastResortUse(id, 1, Uint8List(33)..[0] = 5),
        );

        final restored = Omemo2DeviceState.fromJson(
          roundTripJson(device.toJson()),
        );
        expect(restored.kemPreKeys, isNot(contains(id)));
        expect(restored.lastResortUses, isEmpty);
        expect(restored.currentKemPreKeyId, device.currentKemPreKeyId);
        final next = (await restored.reconcileBundle(published, now: t0))!;
        expect(next.kemSignedPreKeyId, greaterThan(device.currentKemPreKeyId));
        expect(await next.verifyPqIdentity(), isTrue);
      },
    );

    test('JSON round trip keeps keys, counters and last-resort uses', () async {
      device.lastResortUses.add(
        Omemo2LastResortUse(
          published.kemSignedPreKeyId,
          1,
          Uint8List(33)..[0] = 5,
        ),
      );
      final back = Omemo2DeviceState.fromJson(roundTripJson(device.toJson()));
      expect(back.fingerprint, device.fingerprint);
      expect(back.hybridFingerprint, device.hybridFingerprint);
      expect(back.preKeys.keys, device.preKeys.keys);
      expect(back.kemPreKeys.keys, device.kemPreKeys.keys);
      expect(
        back.kemPreKeys.values.map((r) => r.lastResort),
        device.kemPreKeys.values.map((r) => r.lastResort),
      );
      expect(back.currentPreKeyId, device.currentPreKeyId);
      expect(back.currentKemPreKeyId, device.currentKemPreKeyId);
      expect(back.publishedKemPreKeyIds, device.publishedKemPreKeyIds);
      expect(back.lastResortUses.single.baseKey[0], 5);
      // The restored state reconciles to the same server copy.
      expect(await back.reconcileBundle(published, now: t0), isNull);
    });

    test('refuses another format version', () {
      final json = device.toJson()..['v'] = Omemo2DeviceState.formatVersion + 1;
      expect(() => Omemo2DeviceState.fromJson(json), throwsFormatException);
    });
  });

  test('device ids are in [1, 2^31 - 1]', () {
    for (var i = 0; i < 1000; i++) {
      final id = omemo2RandomDeviceId();
      expect(id, inInclusiveRange(1, 0x7FFFFFFF));
    }
  });
}
