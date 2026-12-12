// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Bundle and device list wire format, and what the bundle signatures cover.

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:xml/xml.dart';

import 'package:omemo_pq/omemo_pq.dart';
import 'support.dart';

Omemo2Bundle? _parse(String xml) =>
    Omemo2Bundle.fromXml(XmlDocument.parse(xml).rootElement);

Uint8List _flip(Uint8List b, [int i = 0]) => Uint8List.fromList(b)..[i] ^= 1;

Omemo2Bundle _copy(
  Omemo2Bundle b, {
  int? signedPreKeyId,
  Uint8List? signedPreKey,
  Uint8List? identityKey,
  int? kemSignedPreKeyId,
  Uint8List? kemSignedPreKey,
  List<Omemo2KemPreKey>? kemPreKeys,
  Map<int, Uint8List>? preKeys,
  Omemo2PqIdentity? pqIdentity,
}) => Omemo2Bundle(
  signedPreKeyId: signedPreKeyId ?? b.signedPreKeyId,
  signedPreKey: signedPreKey ?? b.signedPreKey,
  signedPreKeySignature: b.signedPreKeySignature,
  identityKey: identityKey ?? b.identityKey,
  preKeys: preKeys ?? b.preKeys,
  kemSignedPreKeyId: kemSignedPreKeyId ?? b.kemSignedPreKeyId,
  kemSignedPreKey: kemSignedPreKey ?? b.kemSignedPreKey,
  kemSignedPreKeySignature: b.kemSignedPreKeySignature,
  kemPreKeys: kemPreKeys ?? b.kemPreKeys,
  pqIdentity: pqIdentity ?? b.pqIdentity,
);

void main() {
  setUpAll(OmemoPq.init);

  late Omemo2Bundle bundle;
  late String xml;

  setUpAll(() async {
    final device = await Omemo2DeviceState.generate(jid: 'bob@example.com');
    bundle = (await device.reconcileBundle(null))!;
    xml = omemo2SerializeElement(bundle.toXml());
  });

  test('published shape matches monocles rev 4', () {
    final el = bundle.toXml();
    expect(el.getAttribute('rev'), '4');
    expect(el.getAttribute('device'), isNull);
    expect(base64.decode(el.getElement('ik')!.innerText), hasLength(32));
    expect(base64.decode(el.getElement('spk')!.innerText), hasLength(32));
    expect(bundle.preKeys, hasLength(omemo2NumPreKeysToPublish));
    expect(bundle.kemPreKeys, hasLength(omemo2NumKemPreKeysToPublish));
    expect(
      bundle.kemPreKeys.map((k) => k.id).toSet(),
      hasLength(omemo2NumKemPreKeysToPublish),
    );
    expect(
      bundle.kemPreKeys.map((k) => k.id),
      isNot(contains(bundle.kemSignedPreKeyId)),
    );
  });

  test('XML round trip keeps every field and the signatures', () async {
    final back = reparseBundle(bundle);
    expect(back.signedPreKeyId, bundle.signedPreKeyId);
    expect(back.signedPreKey, bundle.signedPreKey);
    expect(back.identityKey, bundle.identityKey);
    expect(back.preKeys.keys, bundle.preKeys.keys);
    expect(back.kemSignedPreKeyId, bundle.kemSignedPreKeyId);
    expect(
      back.kemPreKeys.map((k) => k.id),
      bundle.kemPreKeys.map((k) => k.id),
    );
    expect(back.kemBinding(), bundle.kemBinding());
    expect(await back.verifyPqIdentity(), isTrue);
  });

  group('signatures cover', () {
    final cases = <String, Omemo2Bundle Function(Omemo2Bundle)>{
      'the signed pre-key id': (b) =>
          _copy(b, signedPreKeyId: b.signedPreKeyId + 1),
      'the signed pre-key': (b) =>
          _copy(b, signedPreKey: _flip(b.signedPreKey, 5)),
      'the identity key': (b) => _copy(b, identityKey: _flip(b.identityKey, 5)),
      'the kem-spk id': (b) =>
          _copy(b, kemSignedPreKeyId: b.kemSignedPreKeyId + 1000),
      'the kem-spk': (b) =>
          _copy(b, kemSignedPreKey: _flip(b.kemSignedPreKey, 100)),
      'the one-time KEM key set': (b) =>
          _copy(b, kemPreKeys: b.kemPreKeys.sublist(1)),
      'the one-time KEM key order': (b) =>
          _copy(b, kemPreKeys: b.kemPreKeys.reversed.toList()),
      'the PQ identity key': (b) => _copy(
        b,
        pqIdentity: Omemo2PqIdentity(
          pqIdentityKey: _flip(b.pqIdentity!.pqIdentityKey, 9),
          pqSignature: b.pqIdentity!.pqSignature,
          ikSignature: b.pqIdentity!.ikSignature,
        ),
      ),
      'pq-sig': (b) => _copy(
        b,
        pqIdentity: Omemo2PqIdentity(
          pqIdentityKey: b.pqIdentity!.pqIdentityKey,
          pqSignature: _flip(b.pqIdentity!.pqSignature),
          ikSignature: b.pqIdentity!.ikSignature,
        ),
      ),
      'ik-sig': (b) => _copy(
        b,
        pqIdentity: Omemo2PqIdentity(
          pqIdentityKey: b.pqIdentity!.pqIdentityKey,
          pqSignature: b.pqIdentity!.pqSignature,
          ikSignature: _flip(b.pqIdentity!.ikSignature),
        ),
      ),
    };
    cases.forEach((name, forge) {
      test(name, () async {
        expect(await forge(bundle).verifyPqIdentity(), isFalse);
      });
    });

    test(
      'but not the EC one-time pre-keys (signed per key by nobody)',
      () async {
        final fewer = _copy(
          bundle,
          preKeys: Map.fromEntries(bundle.preKeys.entries.skip(1)),
        );
        expect(await fewer.verifyPqIdentity(), isTrue);
      },
    );
  });

  group('parse refuses', () {
    String edit(String from, String to) {
      expect(xml, contains(from));
      return xml.replaceFirst(from, to);
    }

    test('another namespace or element', () {
      expect(_parse(edit(omemo2Xmlns, 'urn:xmpp:omemo:2')), isNull);
      expect(_parse('<devices xmlns="$omemo2Xmlns"/>'), isNull);
    });

    test('a missing ik, spk or spks', () {
      for (final el in ['ik', 'spks']) {
        expect(
          _parse(xml.replaceFirst(RegExp('<$el>[^<]*</$el>'), '')),
          isNull,
          reason: el,
        );
      }
      expect(
        _parse(xml.replaceFirst(RegExp('<spk [^>]*>[^<]*</spk>'), '')),
        isNull,
      );
    });

    test('a kem-spk of another algorithm or encoding', () {
      expect(
        _parse(edit('<kem-spk id=', '<kem-spk type="Kyber1024" id=')),
        isNull,
      );
      final kemSpk = base64.encode(bundle.kemSignedPreKey);
      final kyber = base64.encode(
        Uint8List.fromList([0x08, ...bundle.kemSignedPreKey.sublist(1)]),
      );
      expect(_parse(edit(kemSpk, kyber)), isNull);
    });

    test('a signed pre-key ID outside the wire range', () {
      expect(
        _parse(
          xml.replaceFirst(RegExp(r'<spk id="[0-9]+"'), '<spk id="4294967296"'),
        ),
        isNull,
      );
      expect(
        _parse(
          xml.replaceFirst(RegExp(r'<kem-spk id="[0-9]+"'), '<kem-spk id="-1"'),
        ),
        isNull,
      );
    });
  });

  test('unusable one-time keys are skipped, the bundle kept', () {
    final first = bundle.kemPreKeys.first;
    final firstB64 = base64.encode(first.publicKey);
    final kyber = base64.encode(
      Uint8List.fromList([0x08, ...first.publicKey.sublist(1)]),
    );
    final back = _parse(xml.replaceFirst(firstB64, kyber))!;
    expect(back.kemPreKeys.map((k) => k.id), isNot(contains(first.id)));
    expect(back.kemPreKeys, hasLength(bundle.kemPreKeys.length - 1));
  });

  test('a PQ identity of the wrong size is dropped, never half-parsed', () {
    final pqIk = base64.encode(bundle.pqIdentity!.pqIdentityKey);
    final short = base64.encode(bundle.pqIdentity!.pqIdentityKey.sublist(1));
    final back = _parse(xml.replaceFirst(pqIk, short))!;
    expect(back.pqIdentity, isNull);
    expect(
      _parse(
        xml.replaceFirst('type="ML-DSA-87"', 'type="ML-DSA-65"'),
      )!.pqIdentity,
      isNull,
    );
  });

  group('device list', () {
    test('round trips in order', () {
      final el = omemo2DeviceListToXml([3, 1, 2]);
      expect(
        omemo2SerializeElement(el),
        '<devices xmlns="$omemo2Xmlns"><device id="3"/><device id="1"/>'
        '<device id="2"/></devices>',
      );
      expect(omemo2DeviceListFromXml(el), {3, 1, 2});
    });

    test('drops invalid ids and caps the count', () {
      final el = XmlDocument.parse(
        '<devices><device id="0"/><device id="-1"/><device id="x"/>'
        '<device/><other id="5"/><device id="4294967297"/>'
        '<device id="0x2"/><device id="7"/></devices>',
      ).rootElement;
      expect(omemo2DeviceListFromXml(el), {7});
      expect(omemo2DeviceListFromXml(null), isEmpty);
      final many = omemo2DeviceListToXml([for (var i = 1; i <= 200; i++) i]);
      expect(omemo2DeviceListFromXml(many), hasLength(omemo2MaxDevicesPerJid));
    });
  });
}
