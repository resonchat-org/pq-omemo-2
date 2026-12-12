// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// The Dart payload wrapper: context normalization, error mapping and key
// hygiene. KMAC and AES-GCM themselves are covered by the Rust unit tests.

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';

import 'package:omemo_pq/omemo_pq.dart';
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/error.dart';
import 'package:omemo_pq/src/payload.dart';

const _alice = 'alice@example.com';
const _bob = 'bob@example.com';

Uint8List _key(int fill) => Uint8List(32)..fillRange(0, 32, fill);

void main() {
  setUpAll(OmemoPq.init);

  test('opens the payload monocles seals for a known key', () {
    final clear = omemo2DecryptPayload(
      messageKey: _key(7),
      from: _alice,
      to: _bob,
      sid: 42,
      payload: omemo2HexToBytes('4de01b057532bad86e87ffe41dacfdf6eb7bde5213'),
      commit: omemo2HexToBytes(
        'e04e685382db88563a43d2a5d55218bf917b5b57989b377636d88cf7f479bfc5'
        '31b5a1a87a4eeef2909d8510a27f0b83e9f183361686ad5a3b00194794bde224',
      ),
    );
    expect(utf8.decode(clear), 'hello');
  });

  test('binds bare JIDs: resources and case of the input do not matter', () {
    final sealed = omemo2EncryptPayload(
      messageKey: _key(1),
      from: 'Alice@Example.com/phone',
      to: '$_bob/desk',
      sid: 3,
      plaintext: utf8.encode('x'),
    );
    final clear = omemo2DecryptPayload(
      messageKey: _key(1),
      from: _alice,
      to: _bob,
      sid: 3,
      payload: sealed.payload,
      commit: sealed.commit,
    );
    expect(utf8.decode(clear), 'x');
  });

  test('an absent JID is bound as an empty segment, distinct from any JID', () {
    final sealed = omemo2EncryptPayload(
      messageKey: _key(1),
      from: _alice,
      to: null,
      sid: 3,
      plaintext: utf8.encode('x'),
    );
    expect(
      omemo2DecryptPayload(
        messageKey: _key(1),
        from: _alice,
        to: null,
        sid: 3,
        payload: sealed.payload,
        commit: sealed.commit,
      ),
      utf8.encode('x'),
    );
    expect(
      () => omemo2DecryptPayload(
        messageKey: _key(1),
        from: _alice,
        to: _bob,
        sid: 3,
        payload: sealed.payload,
        commit: sealed.commit,
      ),
      throwsA(isA<Omemo2CryptoException>()),
    );
  });

  test('failures surface as Omemo2CryptoException with the Rust cause', () {
    final sealed = omemo2EncryptPayload(
      messageKey: _key(2),
      from: _alice,
      to: _bob,
      sid: 1,
      plaintext: utf8.encode('x'),
    );
    Object? caught;
    try {
      omemo2DecryptPayload(
        messageKey: _key(2),
        from: _alice,
        to: _bob,
        sid: 2,
        payload: sealed.payload,
        commit: sealed.commit,
      );
    } catch (e) {
      caught = e;
    }
    expect(caught, isA<Omemo2CryptoException>());
    final cause = (caught! as Omemo2CryptoException).cause;
    expect(cause, isA<OmemoPqError>());
    expect(
      (cause! as OmemoPqError).kind,
      OmemoPqErrorKind.payloadAuthentication,
    );
  });

  test('a missing commitment is refused and the key is still zeroed', () {
    final key = _key(3);
    final sealed = omemo2EncryptPayload(
      messageKey: key,
      from: _alice,
      to: _bob,
      sid: 1,
      plaintext: utf8.encode('x'),
    );
    expect(
      () => omemo2DecryptPayload(
        messageKey: key,
        from: _alice,
        to: _bob,
        sid: 1,
        payload: sealed.payload,
        commit: null,
      ),
      throwsA(isA<Omemo2CryptoException>()),
    );
    expect(key, everyElement(0));
  });

  test('decrypting zeroes the message key on success too', () {
    final sealed = omemo2EncryptPayload(
      messageKey: _key(4),
      from: _alice,
      to: _bob,
      sid: 1,
      plaintext: utf8.encode('x'),
    );
    final key = _key(4);
    omemo2DecryptPayload(
      messageKey: key,
      from: _alice,
      to: _bob,
      sid: 1,
      payload: sealed.payload,
      commit: sealed.commit,
    );
    expect(key, everyElement(0));
  });

  test('message keys are 32 random bytes from the given source', () {
    final a = omemo2GenerateMessageKey(Random(1));
    expect(a, hasLength(32));
    expect(omemo2GenerateMessageKey(Random(1)), a);
    expect(omemo2GenerateMessageKey(Random(2)), isNot(a));
  });
}
