// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// The `<encrypted>` wire format and the monocles XML serializer.

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:xml/xml.dart';

import 'package:omemo_pq/omemo_pq.dart';
import 'package:omemo_pq/src/constants.dart' show omemo2MaxKeysPerBlock;

Omemo2EncryptedMessage? _parse(String xml) =>
    Omemo2EncryptedMessage.fromXml(XmlDocument.parse(xml).rootElement);

Uint8List _bytes(int n, int fill) => Uint8List(n)..fillRange(0, n, fill);

void main() {
  test('round trips keys, kex flags, pq-auth, payload and commit', () {
    final m =
        Omemo2EncryptedMessage(
            sid: 9,
            payload: _bytes(20, 1),
            commit: _bytes(64, 2),
          )
          ..addKey(
            'Bob@Example.com/phone',
            Omemo2Key(rid: 1, data: _bytes(5, 3), kex: true),
          )
          ..addKey(
            'bob@example.com',
            Omemo2Key(rid: 2, data: _bytes(5, 4), kex: false),
          )
          ..addKey(
            'alice@example.com',
            Omemo2Key(rid: 3, data: _bytes(5, 5), kex: false),
          );
    m.pqAuth = Omemo2PqAuth(
      pqIdentityKey: _bytes(2592, 6),
      pqSignature: _bytes(4627, 7),
      ikSignature: _bytes(64, 8),
    );
    final back = _parse(omemo2SerializeElement(m.toXml()))!;
    expect(back.sid, 9);
    expect(back.payload, m.payload);
    expect(back.commit, m.commit);
    expect(back.keysByJid.keys, ['bob@example.com', 'alice@example.com']);
    final bob = back.keysByJid['bob@example.com']!;
    expect([for (final k in bob) (k.rid, k.kex)], [(1, true), (2, false)]);
    expect(back.pqAuth!.pqIdentityKey, m.pqAuth!.pqIdentityKey);
    expect(back.pqAuth!.pqSignature, m.pqAuth!.pqSignature);
    expect(back.kexEntries().single.jid, 'bob@example.com');
    expect(m.kexEntries().single.rid, 1);
  });

  test('adding a key drops a stale pq-auth', () {
    final m = Omemo2EncryptedMessage(sid: 1)
      ..pqAuth = Omemo2PqAuth(
        pqIdentityKey: _bytes(1, 0),
        pqSignature: _bytes(1, 0),
        ikSignature: _bytes(1, 0),
      )
      ..addKey(
        'bob@example.com',
        Omemo2Key(rid: 1, data: _bytes(1, 0), kex: false),
      );
    expect(m.pqAuth, isNull);
  });

  test('caps keys per block and keeps kex entries verbatim', () {
    final header = StringBuffer(
      '<encrypted xmlns="$omemo2Xmlns"><header sid="1">',
    );
    header.write('<keys jid="Bob@Example.com/res">');
    for (var i = 0; i < 300; i++) {
      header.write('<key rid="${i + 1}" kex="true">AAAA</key>');
    }
    header.write('</keys></header><payload>AAAA</payload></encrypted>');
    final m = _parse(header.toString())!;
    expect(m.keysByJid['bob@example.com'], hasLength(omemo2MaxKeysPerBlock));
    expect(m.kexEntries(), hasLength(300));
    expect(m.kexEntries().first.jid, 'Bob@Example.com');
    expect(m.commit, isNull);
  });

  test('the transcript and key parser agree on kex="true"', () {
    final m = _parse(
      '<encrypted xmlns="$omemo2Xmlns"><header sid="1">'
      '<keys jid="bob@example.com">'
      '<key rid="1" kex="TRUE">AAAA</key><key rid="2" kex="true">AAAA</key>'
      '</keys></header></encrypted>',
    )!;
    expect(m.keysByJid['bob@example.com']!.map((k) => k.kex), [false, true]);
    expect(m.kexEntries().map((e) => e.rid), [2]);
  });

  test('refuses a missing or non-positive sid and bad base64', () {
    for (final xml in [
      '<encrypted xmlns="$omemo2Xmlns"><header sid="0"/></encrypted>',
      '<encrypted xmlns="$omemo2Xmlns"><header/></encrypted>',
      '<encrypted xmlns="$omemo2Xmlns"></encrypted>',
      '<encrypted xmlns="$omemo2Xmlns"><header sid="1"/>'
          '<payload>!!</payload></encrypted>',
      '<encrypted xmlns="$omemo2Xmlns"><header sid="1"/>'
          '<payload>AAAA</payload><commit>!!</commit></encrypted>',
    ]) {
      expect(_parse(xml), isNull, reason: xml);
    }
  });

  test('skips unusable keys and blocks without a JID', () {
    final m = _parse(
      '<encrypted xmlns="$omemo2Xmlns"><header sid="1">'
      '<keys><key rid="1">AAAA</key></keys>'
      '<keys jid=""><key rid="1">AAAA</key></keys>'
      '<keys jid="bob@example.com"><key rid="x">AAAA</key>'
      '<key rid="4294967299" kex="true">AAAA</key>'
      '<key rid="2">!!</key><key rid="3">AAAA</key></keys>'
      '</header></encrypted>',
    )!;
    expect(m.keysByJid.keys, ['bob@example.com']);
    expect(m.keysByJid['bob@example.com']!.single.rid, 3);
    expect(m.kexEntries(), isEmpty);
    expect(m.hasPayload, isFalse);
  });

  test('accepts a decimal u32 sender ID within the OMEMO namespace', () {
    expect(
      _parse(
        '<encrypted xmlns="$omemo2Xmlns"><header sid="4294967295"/></encrypted>',
      )?.sid,
      0xffffffff,
    );
    for (final invalid in ['4294967296', '0x1']) {
      expect(
        _parse(
          '<encrypted xmlns="$omemo2Xmlns"><header sid="$invalid"/></encrypted>',
        ),
        isNull,
      );
    }
    expect(
      _parse(
        '<encrypted xmlns="urn:xmpp:omemo:2"><header sid="1"/></encrypted>',
      ),
      isNull,
    );
  });

  test('a malformed pq-auth is absent, not partially parsed', () {
    final m = _parse(
      '<encrypted xmlns="$omemo2Xmlns"><header sid="1">'
      '<pq-auth><pq-ik type="ML-DSA-65">AAAA</pq-ik>'
      '<pq-sig>AAAA</pq-sig><ik-sig>AAAA</ik-sig></pq-auth>'
      '</header></encrypted>',
    )!;
    expect(m.pqAuth, isNull);
  });

  group('serializer', () {
    String ser(String text) =>
        omemo2SerializeElement(omemo2Element('b', text: text));

    test('escapes like XmlHelper.appendEncodedEntities', () {
      expect(ser("it's > ok"), "<b>it's > ok</b>");
      expect(ser("it's <"), '<b>it&apos;s &lt;</b>');
      expect(ser('bell\u0007'), '<b>bell</b>');
      expect(ser(''), '<b></b>');
    });

    test('drops comments and keeps namespaces', () {
      final parsed = XmlDocument.parse(
        '<a xmlns="x"><b/><!-- c --></a>',
      ).rootElement;
      expect(omemo2SerializeElement(parsed), '<a xmlns="x"><b/></a>');
    });
  });
}
