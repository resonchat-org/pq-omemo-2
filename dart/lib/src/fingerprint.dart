// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// monocles fingerprints: the classical fingerprint (trust key, URI value)
// and the display-only hybrid fingerprint committing to the ML-DSA-87 key.

import 'dart:typed_data';

import 'package:omemo_pq/src/rust/api/fingerprint.dart' as rust;

/// `CryptoHelper.bytesToHex`.
String omemo2Hex(List<int> bytes) {
  final sb = StringBuffer();
  for (final b in bytes) {
    sb.write((b & 0xff).toRadixString(16).padLeft(2, '0'));
  }
  return sb.toString();
}

/// `CryptoHelper.hexToBytes`.
Uint8List omemo2HexToBytes(String hex) {
  final clean = hex.replaceAll(RegExp(r'\s'), '');
  if (clean.length.isOdd) throw FormatException('odd-length hex', hex);
  final out = Uint8List(clean.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(clean.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return out;
}

/// The classical fingerprint monocles keys trust and pins on:
/// hex of `IdentityKey.serialize()` (`05` ‖ 32 bytes, 66 hex chars).
///
/// Accepts the raw 32-byte key as published in `<ik>` too.
String omemo2ClassicalFingerprint(List<int> identityKey) {
  if (identityKey.length == 32) return '05${omemo2Hex(identityKey)}';
  return omemo2Hex(identityKey);
}

/// `CryptoHelper.hybridOmemo2Fingerprint`: SHA3-512 over
/// `"monocles:omemo2:ik:v2" ‖ len32 ‖ ik(33) ‖ len32 ‖ pq_ik`, as hex
/// (128 chars). Display only.
String omemo2HybridFingerprint(
  List<int> identityKey,
  List<int> pqIdentityKey,
) => rust.hybridFingerprint(
  identityKey: identityKey,
  pqIdentityKey: pqIdentityKey,
);

/// `AxolotlService.hybridFingerprintFor`: the hybrid fingerprint for a
/// classical fingerprint and its pinned PQ key, or null when nothing is
/// pinned (the UI then shows the classical fingerprint).
String? omemo2HybridFingerprintFor(
  String classicalFingerprint,
  List<int>? pinnedPqIdentity,
) {
  if (pinnedPqIdentity == null) return null;
  try {
    return omemo2HybridFingerprint(
      omemo2HexToBytes(classicalFingerprint),
      pinnedPqIdentity,
    );
  } catch (_) {
    return null;
  }
}

/// The fingerprint a key list shows: hybrid when a PQ key is pinned,
/// classical otherwise.
String omemo2DisplayFingerprint(
  String classicalFingerprint,
  List<int>? pinnedPqIdentity,
) =>
    omemo2HybridFingerprintFor(classicalFingerprint, pinnedPqIdentity) ??
    classicalFingerprint;

/// `CryptoHelper.prettifyFingerprint`: a space after every 8 characters
/// (strings shorter than 40 characters are returned unchanged).
String omemo2PrettifyFingerprint(String? fingerprint) {
  if (fingerprint == null) return '';
  if (fingerprint.length < 40) return fingerprint;
  final sb = StringBuffer();
  for (var i = 0; i < fingerprint.length; i++) {
    if (i > 0 && i % 8 == 0) sb.write(' ');
    sb.write(fingerprint[i]);
  }
  return sb.toString();
}

/// XEP-0147 / monocles `XmppUri` fingerprint parameters.
const String omemo2UriParam = 'omemo-sid-';
const String omemo2PqUriParam = 'omemo-pq-sid-';
const String omemo2PqHybridUriParam = 'omemo-pq-hfp-';

/// The `XmppUri.FingerprintType` of a URI fingerprint.
enum Omemo2UriFingerprintType { omemo, omemoPq }

/// One fingerprint in an `xmpp:` URI. [fingerprint] is the classical key
/// without the `05` prefix; [hybrid] the device's hybrid fingerprint.
class Omemo2UriFingerprint {
  const Omemo2UriFingerprint({
    required this.type,
    required this.fingerprint,
    required this.deviceId,
    this.hybrid,
  });

  final Omemo2UriFingerprintType type;
  final String fingerprint;
  final int deviceId;
  final String? hybrid;

  /// The classical fingerprint as trust is keyed (`05`-prefixed).
  String get classicalFingerprint => '05$fingerprint';
}

/// `XmppUri.getFingerprintUri` restricted to OMEMO fingerprints.
String omemo2FingerprintUri(
  String base,
  List<Omemo2UriFingerprint> fingerprints, {
  String separator = ';',
}) {
  final sb = StringBuffer(base)..write('?');
  for (var i = 0; i < fingerprints.length; i++) {
    final f = fingerprints[i];
    sb
      ..write(
        f.type == Omemo2UriFingerprintType.omemoPq
            ? omemo2PqUriParam
            : omemo2UriParam,
      )
      ..write(f.deviceId)
      ..write('=')
      ..write(f.fingerprint);
    if (f.hybrid != null) {
      sb
        ..write(separator)
        ..write(omemo2PqHybridUriParam)
        ..write(f.deviceId)
        ..write('=')
        ..write(f.hybrid);
    }
    if (i != fingerprints.length - 1) sb.write(separator);
  }
  return sb.toString();
}

const int _maxUriFingerprints = 64;
final RegExp _lowerHex = RegExp(r'^[0-9a-f]+$');

/// `XmppUri.parseFingerprints` restricted to OMEMO fingerprints.
List<Omemo2UriFingerprint> omemo2ParseUriFingerprints(
  Map<String, String> parameters,
) {
  int deviceIdOf(String suffix) {
    final id = int.tryParse(suffix);
    return id == null || id < 0 ? -1 : id;
  }

  final hybrids = <int, String>{};
  for (final p in parameters.entries) {
    if (!p.key.startsWith(omemo2PqHybridUriParam)) continue;
    final id = deviceIdOf(p.key.substring(omemo2PqHybridUriParam.length));
    final value = p.value.toLowerCase();
    if (id > 0 &&
        value.length == 128 &&
        _lowerHex.hasMatch(value) &&
        hybrids.length < _maxUriFingerprints) {
      hybrids[id] = value;
    }
  }
  final pqIds = <int>{
    for (final k in parameters.keys)
      if (k.startsWith(omemo2PqUriParam))
        deviceIdOf(k.substring(omemo2PqUriParam.length)),
  };
  final out = <Omemo2UriFingerprint>[];
  for (final p in parameters.entries) {
    final key = p.key;
    final value = p.value.toLowerCase();
    final Omemo2UriFingerprintType type;
    final int id;
    if (key.startsWith(omemo2PqHybridUriParam)) {
      continue;
    } else if (key.startsWith(omemo2PqUriParam)) {
      type = Omemo2UriFingerprintType.omemoPq;
      id = deviceIdOf(key.substring(omemo2PqUriParam.length));
    } else if (key.startsWith(omemo2UriParam)) {
      type = Omemo2UriFingerprintType.omemo;
      id = deviceIdOf(key.substring(omemo2UriParam.length));
    } else if (key == 'omemo') {
      type = Omemo2UriFingerprintType.omemo;
      id = 0;
    } else {
      continue;
    }
    if (id < 0 || value.length != 64 || !_lowerHex.hasMatch(value)) continue;
    if (out.length >= _maxUriFingerprints) break;
    final ownsHybrid =
        type == Omemo2UriFingerprintType.omemoPq ||
        (type == Omemo2UriFingerprintType.omemo &&
            id > 0 &&
            !pqIds.contains(id));
    out.add(
      Omemo2UriFingerprint(
        type: type,
        fingerprint: value,
        deviceId: id,
        hybrid: ownsHybrid ? hybrids[id] : null,
      ),
    );
  }
  return out;
}
