// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// OMEMO2 bundle and device list wire format: monocles
// `IqGenerator.publishOmemo2Bundles` / `publishOmemo2DeviceIds` and
// `IqParser.omemo2Bundle` / `omemo2PreKeyPublics` / `omemo2KemPreKeys` /
// `omemo2PqIdentity` / `omemo2DeviceIds`.

import 'dart:typed_data';

import 'package:xml/xml.dart';

import 'package:omemo_pq/src/base64.dart';
import 'package:omemo_pq/src/constants.dart';
import 'package:omemo_pq/src/rust/api.dart' as bridge;
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/auth.dart'
    as rust;
import 'package:omemo_pq/src/wire_id.dart';
import 'package:omemo_pq/src/xml_writer.dart';

/// `decodeOmemo2EcPublicKey`: raw 32-byte Curve25519 keys, or 33 bytes
/// with the 0x05 type prefix. Returns the 33-byte serialized form.
Uint8List? omemo2DecodeEcPublicKey(List<int> bytes) {
  if (bytes.length == 32) return Uint8List.fromList([0x05, ...bytes]);
  if (bytes.length == 33 && bytes[0] == 0x05) return Uint8List.fromList(bytes);
  return null;
}

/// The 32 raw bytes monocles publishes (`getPublicKeyBytes()`).
Uint8List omemo2RawEcPublicKey(List<int> serialized) => Uint8List.fromList(
  serialized.length == 33 ? serialized.sublist(1) : serialized,
);

/// `CryptoHelper.isMlKem1024PublicKey`.
bool omemo2IsMlKem1024PublicKey(List<int> serialized) =>
    serialized.length == 1569 && serialized[0] == omemo2MlKem1024Tag;

/// A one-time ML-KEM pre-key as published (`<kem-pk id sig>`).
class Omemo2KemPreKey {
  const Omemo2KemPreKey({
    required this.id,
    required this.publicKey,
    required this.signature,
  });

  final int id;

  /// libsignal serialization: 0x0A ‖ ML-KEM-1024 encapsulation key.
  final Uint8List publicKey;

  /// XEdDSA of the identity key over [publicKey]; empty when absent.
  final Uint8List signature;
}

/// `IqParser.PqIdentity`: the hybrid identity carried by a bundle.
class Omemo2PqIdentity {
  const Omemo2PqIdentity({
    required this.pqIdentityKey,
    required this.pqSignature,
    required this.ikSignature,
  });

  /// ML-DSA-87 public key (2592 bytes).
  final Uint8List pqIdentityKey;

  /// ML-DSA-87 signature over the v4 transcript (4627 bytes).
  final Uint8List pqSignature;

  /// Classical XEdDSA signature over the same transcript (64 bytes).
  final Uint8List ikSignature;
}

/// One device's OMEMO2 bundle.
class Omemo2Bundle {
  const Omemo2Bundle({
    required this.signedPreKeyId,
    required this.signedPreKey,
    required this.signedPreKeySignature,
    required this.identityKey,
    required this.preKeys,
    required this.kemSignedPreKeyId,
    required this.kemSignedPreKey,
    required this.kemSignedPreKeySignature,
    required this.kemPreKeys,
    required this.pqIdentity,
  });

  final int signedPreKeyId;

  /// 33-byte serialized EC signed pre-key.
  final Uint8List signedPreKey;
  final Uint8List signedPreKeySignature;

  /// 33-byte serialized classical identity key.
  final Uint8List identityKey;

  /// One-time EC pre-keys (33-byte serialized), in document order.
  final Map<int, Uint8List> preKeys;

  final int kemSignedPreKeyId;

  /// Tagged ML-KEM-1024 last-resort key.
  final Uint8List kemSignedPreKey;
  final Uint8List kemSignedPreKeySignature;

  /// One-time ML-KEM pre-keys in document order (the KEM binding hashes
  /// this order).
  final List<Omemo2KemPreKey> kemPreKeys;

  /// Null when the bundle carries no usable hybrid identity; such a bundle
  /// is refused for session building (never downgrade).
  final Omemo2PqIdentity? pqIdentity;

  /// `computeOmemo2KemBindingFromWire`.
  Uint8List kemBinding() => rust.computeKemBinding(
    kemSignedPreKeyId: kemSignedPreKeyId,
    kemSignedPreKeyPublic: kemSignedPreKey,
    oneTime: [
      for (final k in kemPreKeys)
        rust.KemPreKeyPublic(id: k.id, publicKey: k.publicKey),
    ],
  );

  /// `PqBundle.verify` over this bundle's v4 transcript. False when there is
  /// no PQ identity.
  Future<bool> verifyPqIdentity() async {
    final pq = pqIdentity;
    if (pq == null) return false;
    try {
      return await bridge.verifyBundle(
        identityKey: identityKey,
        pqIdentityKey: pq.pqIdentityKey,
        signature: rust.DualSignature(
          pqSignature: pq.pqSignature,
          ikSignature: pq.ikSignature,
        ),
        signedPreKeyId: signedPreKeyId,
        signedPreKeyPublic: signedPreKey,
        kemBinding: kemBinding(),
      );
    } catch (_) {
      return false;
    }
  }

  /// `IqGenerator.publishOmemo2Bundles`: the `<bundle/>` item payload.
  XmlElement toXml() => omemo2Element(
    'bundle',
    xmlns: omemo2Xmlns,
    attributes: {'rev': omemo2BundleRevision},
    children: [
      omemo2Element(
        'spk',
        attributes: {'id': '$signedPreKeyId'},
        text: omemo2B64Encode(omemo2RawEcPublicKey(signedPreKey)),
      ),
      omemo2Element('spks', text: omemo2B64Encode(signedPreKeySignature)),
      omemo2Element(
        'ik',
        text: omemo2B64Encode(omemo2RawEcPublicKey(identityKey)),
      ),
      omemo2Element(
        'prekeys',
        children: [
          for (final e in preKeys.entries)
            omemo2Element(
              'pk',
              attributes: {'id': '${e.key}'},
              text: omemo2B64Encode(omemo2RawEcPublicKey(e.value)),
            ),
        ],
      ),
      omemo2Element(
        'kem-spk',
        attributes: {'id': '$kemSignedPreKeyId'},
        text: omemo2B64Encode(kemSignedPreKey),
      ),
      omemo2Element(
        'kem-spks',
        text: omemo2B64Encode(kemSignedPreKeySignature),
      ),
      if (kemPreKeys.isNotEmpty)
        omemo2Element(
          'kem-prekeys',
          children: [
            for (final k in kemPreKeys)
              omemo2Element(
                'kem-pk',
                attributes: {
                  'id': '${k.id}',
                  'sig': omemo2B64Encode(k.signature),
                },
                text: omemo2B64Encode(k.publicKey),
              ),
          ],
        ),
      if (pqIdentity case final pq?) ...[
        omemo2Element(
          'pq-ik',
          attributes: {'type': omemo2PqIdentityAlgorithm},
          text: omemo2B64Encode(pq.pqIdentityKey),
        ),
        omemo2Element('pq-sig', text: omemo2B64Encode(pq.pqSignature)),
        omemo2Element('ik-sig', text: omemo2B64Encode(pq.ikSignature)),
      ],
    ],
  );

  /// Parse a fetched `<bundle xmlns="urn:monocles:omemo-pq:1">`. Returns null
  /// where `IqParser.omemo2Bundle` does: missing/invalid spk, spks or ik, or
  /// no usable ML-KEM-1024 `<kem-spk>`. Unusable one-time keys are skipped;
  /// an unusable PQ identity leaves [pqIdentity] null.
  static Omemo2Bundle? fromXml(XmlElement bundle) {
    if (bundle.name.local != 'bundle' ||
        (bundle.namespaceUri != null && bundle.namespaceUri != omemo2Xmlns)) {
      return null;
    }
    final spkEl = omemo2FindChild(bundle, 'spk');
    if (spkEl == null) return null;
    final spkId = parsePreKeyId(spkEl.getAttribute('id'));
    if (spkId == null) return null;
    final spk = omemo2DecodeEcPublicKey(
      omemo2B64DecodeOrNull(spkEl.innerText) ?? const [],
    );
    if (spk == null) return null;
    final spks = omemo2B64DecodeOrNull(omemo2FindChildContent(bundle, 'spks'));
    if (spks == null) return null;
    final ik = omemo2DecodeEcPublicKey(
      omemo2B64DecodeOrNull(omemo2FindChildContent(bundle, 'ik')) ?? const [],
    );
    if (ik == null) return null;

    final kemSpkEl = omemo2FindChild(bundle, 'kem-spk');
    final kemSpks = omemo2FindChildContent(bundle, 'kem-spks');
    if (kemSpkEl == null ||
        kemSpks == null ||
        !_hasFixedAlgorithm(kemSpkEl, omemo2KemAlgorithm)) {
      return null;
    }
    final kemSpk = omemo2B64DecodeOrNull(kemSpkEl.innerText);
    final kemSpkSig = omemo2B64DecodeOrNull(kemSpks);
    if (kemSpk == null ||
        kemSpkSig == null ||
        !omemo2IsMlKem1024PublicKey(kemSpk)) {
      return null;
    }
    final kemSpkId = parsePreKeyId(kemSpkEl.getAttribute('id') ?? '0');
    if (kemSpkId == null) return null;

    final preKeys = <int, Uint8List>{};
    final prekeysEl = omemo2FindChild(bundle, 'prekeys');
    if (prekeysEl != null) {
      for (final pk in prekeysEl.childElements) {
        if (pk.name.qualified != 'pk') continue;
        final id = parsePreKeyId(pk.getAttribute('id'));
        if (id == null) continue;
        final key = omemo2DecodeEcPublicKey(
          omemo2B64DecodeOrNull(pk.innerText) ?? const [],
        );
        if (key != null) preKeys[id] = key;
      }
    }

    final kemPreKeys = <Omemo2KemPreKey>[];
    final kemPrekeysEl = omemo2FindChild(bundle, 'kem-prekeys');
    if (kemPrekeysEl != null) {
      for (final k in kemPrekeysEl.childElements) {
        if (k.name.qualified != 'kem-pk') continue;
        if (!_hasFixedAlgorithm(k, omemo2KemAlgorithm)) continue;
        final id = parsePreKeyId(k.getAttribute('id'));
        if (id == null) continue;
        final sigAttr = k.getAttribute('sig');
        final Uint8List sig;
        if (sigAttr == null) {
          sig = Uint8List(0);
        } else {
          final decoded = omemo2B64DecodeOrNull(sigAttr);
          if (decoded == null) continue;
          sig = decoded;
        }
        final pub = omemo2B64DecodeOrNull(k.innerText);
        if (pub == null || !omemo2IsMlKem1024PublicKey(pub)) continue;
        kemPreKeys.add(Omemo2KemPreKey(id: id, publicKey: pub, signature: sig));
      }
    }

    return Omemo2Bundle(
      signedPreKeyId: spkId,
      signedPreKey: spk,
      signedPreKeySignature: spks,
      identityKey: ik,
      preKeys: preKeys,
      kemSignedPreKeyId: kemSpkId,
      kemSignedPreKey: kemSpk,
      kemSignedPreKeySignature: kemSpkSig,
      kemPreKeys: kemPreKeys,
      pqIdentity: _parsePqIdentity(bundle),
    );
  }
}

Omemo2PqIdentity? _parsePqIdentity(XmlElement bundle) {
  final pqIkEl = omemo2FindChild(bundle, 'pq-ik');
  if (pqIkEl == null ||
      !_hasFixedAlgorithm(pqIkEl, omemo2PqIdentityAlgorithm)) {
    return null;
  }
  final pqSig = omemo2FindChildContent(bundle, 'pq-sig');
  final ikSig = omemo2FindChildContent(bundle, 'ik-sig');
  if (pqSig == null || ikSig == null) return null;
  final pqIk = omemo2B64DecodeOrNull(pqIkEl.innerText);
  final pqSigBytes = omemo2B64DecodeOrNull(pqSig);
  final ikSigBytes = omemo2B64DecodeOrNull(ikSig);
  if (pqIk == null ||
      pqSigBytes == null ||
      ikSigBytes == null ||
      pqIk.length != omemo2PqIdentityKeyLength ||
      pqSigBytes.length != omemo2PqSignatureLength ||
      ikSigBytes.length != omemo2IkSignatureLength) {
    return null;
  }
  return Omemo2PqIdentity(
    pqIdentityKey: pqIk,
    pqSignature: pqSigBytes,
    ikSignature: ikSigBytes,
  );
}

/// `IqParser.hasFixedAlgorithm`: `type` absent or naming the fixed one.
bool _hasFixedAlgorithm(XmlElement el, String algorithm) {
  final type = el.getAttribute('type');
  return type == null || type == algorithm;
}

/// `IqGenerator.publishOmemo2DeviceIds`: `<devices>` for item `current`.
XmlElement omemo2DeviceListToXml(Iterable<int> deviceIds) => omemo2Element(
  'devices',
  xmlns: omemo2Xmlns,
  children: [
    for (final id in deviceIds)
      omemo2Element('device', attributes: {'id': '$id'}),
  ],
);

/// `IqParser.omemo2DeviceIds`: positive ids, at most
/// [omemo2MaxDevicesPerJid], invalid entries skipped.
Set<int> omemo2DeviceListFromXml(XmlElement? devices) {
  final ids = <int>{};
  if (devices == null) return ids;
  for (final device in devices.childElements) {
    if (device.name.qualified != 'device') continue;
    if (ids.length >= omemo2MaxDevicesPerJid) break;
    final id = parseDeviceId(device.getAttribute('id'));
    if (id != null) ids.add(id);
  }
  return ids;
}
