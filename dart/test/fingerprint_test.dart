// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Fingerprints: classical (trust key), hybrid (display), and the XEP-0147
// URI parameters, against monocles `CryptoHelper` / `XmppUri`.

import 'dart:typed_data';

import 'package:test/test.dart';

import 'package:omemo_pq/omemo_pq.dart';

void main() {
  setUpAll(OmemoPq.init);

  final ik = Uint8List(33)
    ..fillRange(1, 33, 0x11)
    ..[0] = 0x05;
  final pqIk = Uint8List(2592)..fillRange(0, 2592, 0x22);
  const hybridKat =
      '6b6ea370b7cbc0078f992487b235ab384a7f272b232e508a2d27da9b42f1def7'
      'f2def0daffbdfd91a33065c1e383473a1eacce6e5709833d286c5e399e19c77a';

  group('classical', () {
    test('is hex of the 05-prefixed key, from either key form', () {
      final fp = '05${'11' * 32}';
      expect(omemo2ClassicalFingerprint(ik), fp);
      expect(omemo2ClassicalFingerprint(ik.sublist(1)), fp);
    });

    test('hex helpers round trip and reject odd lengths', () {
      expect(omemo2HexToBytes(omemo2Hex(ik)), ik);
      expect(omemo2HexToBytes('0a 0B'), [10, 11]);
      expect(() => omemo2HexToBytes('abc'), throwsFormatException);
    });
  });

  group('hybrid', () {
    test('known answer shared with monocles, from either key form', () {
      expect(omemo2HybridFingerprint(ik, pqIk), hybridKat);
      expect(omemo2HybridFingerprint(ik.sublist(1), pqIk), hybridKat);
    });

    test('a wrong-length PQ key is an error, not a fingerprint', () {
      expect(
        () => omemo2HybridFingerprint(ik, pqIk.sublist(1)),
        throwsA(isA<OmemoPqError>()),
      );
    });

    test('for a pin: null without one or for a malformed classical value', () {
      final classical = omemo2ClassicalFingerprint(ik);
      expect(omemo2HybridFingerprintFor(classical, pqIk), hybridKat);
      expect(omemo2HybridFingerprintFor(classical, null), isNull);
      expect(omemo2HybridFingerprintFor('zz', pqIk), isNull);
      expect(omemo2DisplayFingerprint(classical, null), classical);
      expect(omemo2DisplayFingerprint(classical, pqIk), hybridKat);
    });
  });

  test('prettify groups by 8 from 40 characters on', () {
    expect(
      omemo2PrettifyFingerprint('0123456789abcdef0123456789abcdef01234567'),
      '01234567 89abcdef 01234567 89abcdef 01234567',
    );
    expect(omemo2PrettifyFingerprint('short'), 'short');
    expect(omemo2PrettifyFingerprint(null), '');
  });

  group('URI', () {
    final classical = 'ab' * 32;
    final hybrid = 'c' * 128;

    test('builds sid and hybrid parameters', () {
      final uri = omemo2FingerprintUri('xmpp:alice@example.com', [
        Omemo2UriFingerprint(
          type: Omemo2UriFingerprintType.omemo,
          fingerprint: classical,
          deviceId: 7,
          hybrid: hybrid,
        ),
        Omemo2UriFingerprint(
          type: Omemo2UriFingerprintType.omemoPq,
          fingerprint: classical,
          deviceId: 8,
        ),
      ]);
      expect(
        uri,
        'xmpp:alice@example.com?omemo-sid-7=$classical;'
        'omemo-pq-hfp-7=$hybrid;omemo-pq-sid-8=$classical',
      );
    });

    test('parse keeps valid entries and attaches hybrids', () {
      final parsed = omemo2ParseUriFingerprints({
        'omemo-sid-7': classical,
        'omemo-pq-hfp-7': hybrid,
        'omemo-sid-8': 'zz',
        'omemo-sid-9': classical.substring(2),
        'omemo-sid-x': classical,
      });
      expect(parsed, hasLength(1));
      expect(parsed.single.deviceId, 7);
      expect(parsed.single.hybrid, hybrid);
      expect(parsed.single.classicalFingerprint, '05$classical');
    });

    test('values are case-insensitive; hybrids must be 128 hex chars', () {
      final parsed = omemo2ParseUriFingerprints({
        'omemo-sid-7': classical.toUpperCase(),
        'omemo-pq-hfp-7': 'c' * 127,
      });
      expect(parsed.single.fingerprint, classical);
      expect(parsed.single.hybrid, isNull);
    });

    test('a pq-sid entry owns the hybrid of its device id', () {
      final parsed = omemo2ParseUriFingerprints({
        'omemo-sid-7': classical,
        'omemo-pq-sid-7': classical,
        'omemo-pq-hfp-7': hybrid,
      });
      final byType = {for (final f in parsed) f.type: f};
      expect(byType[Omemo2UriFingerprintType.omemo]!.hybrid, isNull);
      expect(byType[Omemo2UriFingerprintType.omemoPq]!.hybrid, hybrid);
    });

    test('a bare omemo parameter has device id 0 and no hybrid', () {
      final parsed = omemo2ParseUriFingerprints({
        'omemo': classical,
        'omemo-pq-hfp-0': hybrid,
      });
      expect(parsed.single.deviceId, 0);
      expect(parsed.single.hybrid, isNull);
    });

    test('at most 64 fingerprints are taken', () {
      final parsed = omemo2ParseUriFingerprints({
        for (var i = 1; i <= 70; i++) 'omemo-sid-$i': classical,
      });
      expect(parsed, hasLength(64));
    });
  });
}
