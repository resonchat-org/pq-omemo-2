// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// SCE envelopes (XEP-0420) as monocles builds and verifies them.

import 'dart:convert';

import 'package:test/test.dart';

import 'package:omemo_pq/omemo_pq.dart';
import 'package:omemo_pq/src/sce.dart';

void main() {
  final now = DateTime.utc(2026, 7, 7, 8, 25, 36);

  Omemo2SceContent parse(
    String envelope, {
    String from = 'alice@example.com',
    String? to = 'bob@example.com',
    DateTime? stamp,
  }) => omemo2ParseSceContent(
    utf8.encode(envelope),
    expectedFrom: from,
    expectedTo: to,
    stanzaTimestamp: stamp ?? now,
    now: now,
  );

  Matcher refused = throwsA(isA<Omemo2CryptoException>());

  group('build', () {
    test('envelope shape matches monocles buildSceEnvelope', () {
      final env = omemo2BuildSceEnvelope(
        from: 'Alice@example.com/phone',
        to: 'room@muc.example.com',
        body: 'a < b & "c"',
        extraContent: [
          omemo2Element(
            'reply',
            xmlns: 'urn:xmpp:reply:0',
            attributes: {'id': 'x1', 'to': 'bob@example.com'},
          ),
        ],
        now: now,
      );
      final unpadded = env.replaceFirst(RegExp(r'<rpad>[^<]*</rpad>'), '');
      expect(
        unpadded,
        '<envelope xmlns="urn:xmpp:sce:1"><content>'
        '<body xmlns="jabber:client">a &lt; b &amp; &quot;c&quot;</body>'
        '<reply xmlns="urn:xmpp:reply:0" id="x1" to="bob@example.com"/>'
        '</content><time stamp="2026-07-07T08:25:36Z"/>'
        '<from jid="alice@example.com"/><to jid="room@muc.example.com"/>'
        '</envelope>',
      );
      expect(
        utf8.encode(env).length,
        omemo2PaddedEnvelopeLength(
          utf8.encode(unpadded).length + '<rpad></rpad>'.length,
        ),
      );
    });

    test('empty envelope writes a self-closed content', () {
      final env = omemo2BuildSceEnvelope(
        from: 'alice@example.com',
        to: 'bob@example.com',
        now: now,
      );
      expect(env, startsWith('<envelope xmlns="urn:xmpp:sce:1"><content/>'));
      expect(parse(env).isEmpty, isTrue);
    });

    test('padded length is exact for multi-byte bodies', () {
      for (final body in ['é' * 300, '日本' * 1000, '🙂' * 77]) {
        final env = omemo2BuildSceEnvelope(
          from: 'alice@example.com',
          to: 'bob@example.com',
          body: body,
          now: now,
        );
        final unpadded = env.replaceFirst(RegExp(r'<rpad>[^<]*</rpad>'), '');
        expect(
          utf8.encode(env).length,
          omemo2PaddedEnvelopeLength(
            utf8.encode(unpadded).length + '<rpad></rpad>'.length,
          ),
          reason: body.substring(0, 2),
        );
        expect(parse(env).body, body);
      }
    });

    test('Padmé size classes', () {
      const table = {
        0: 256,
        1: 256,
        255: 256,
        256: 512,
        1000: 1024,
        4095: 4096,
        4096: 4352,
        4097: 4352,
        5000: 5120,
        10000: 10240,
        65536: 67584,
        100000: 100352,
        1000000: 1015808,
      };
      table.forEach((n, padded) {
        expect(omemo2PaddedEnvelopeLength(n), padded, reason: 'length $n');
      });
    });
  });

  group('parse', () {
    final env = omemo2BuildSceEnvelope(
      from: 'alice@example.com',
      to: 'bob@example.com',
      body: 'hi',
      extraContent: [
        omemo2Element('store', xmlns: 'urn:xmpp:hints'),
        omemo2Element(
          'origin-id',
          xmlns: 'urn:xmpp:sid:0',
          attributes: {'id': 'o'},
        ),
        omemo2Element(
          'encryption',
          xmlns: 'urn:xmpp:eme:0',
          attributes: {'namespace': omemo2Xmlns},
        ),
        omemo2Element('thread', xmlns: 'jabber:client', text: 't1'),
      ],
      now: now,
    );

    test('verifies affixes and drops server-processed elements', () {
      final parsed = parse(
        env,
        from: 'alice@example.com/x',
        to: 'Bob@example.com',
      );
      expect(parsed.body, 'hi');
      expect(parsed.elements.map((e) => e.name.local), ['body', 'thread']);
    });

    test('refuses a wrong or missing affix', () {
      expect(() => parse(env, from: 'eve@example.com'), refused);
      expect(() => parse(env, to: 'eve@example.com'), refused);
      expect(() => parse(env, to: null), refused);
    });

    test('time must agree with the stanza and not be in the future', () {
      const skew = omemo2SceMaxTimeSkew;
      expect(parse(env, stamp: now.add(skew)).body, 'hi');
      expect(
        () => parse(env, stamp: now.add(skew + const Duration(seconds: 1))),
        refused,
      );
      expect(
        () => omemo2ParseSceContent(
          utf8.encode(env),
          expectedFrom: 'alice@example.com',
          expectedTo: 'bob@example.com',
          now: now.subtract(skew + const Duration(seconds: 1)),
        ),
        refused,
      );
    });

    test('requires <to> and <time>', () {
      final noTo = omemo2BuildSceEnvelope(
        from: 'alice@example.com',
        to: null,
        body: 'x',
        now: now,
      );
      expect(() => parse(noTo), refused);
      final noTime = env.replaceFirst(RegExp(r'<time [^>]*/>'), '');
      expect(() => parse(noTime), refused);
    });

    test('refuses non-envelopes and garbage', () {
      expect(() => parse('<message/>'), refused);
      expect(() => parse('not xml'), refused);
      expect(
        () => omemo2ParseSceContent(
          [0xff, 0xfe],
          expectedFrom: 'alice@example.com',
          expectedTo: 'bob@example.com',
        ),
        refused,
      );
    });
  });

  test('timestamps need a zone and XEP-0082 form', () {
    expect(
      omemo2ParseSceTimestamp('2026-07-07T08:25:36.119813030+00:00'),
      isNotNull,
    );
    expect(omemo2ParseSceTimestamp('2026-07-07T08:25:36Z'), now);
    expect(omemo2ParseSceTimestamp('2026-07-07T10:25:36+02:00'), now);
    expect(omemo2ParseSceTimestamp('2026-07-07T08:25:36'), isNull);
    expect(omemo2ParseSceTimestamp('2026-07-07'), isNull);
    expect(omemo2ParseSceTimestamp('2026-07-07 08:25:36Z'), isNull);
  });
}
