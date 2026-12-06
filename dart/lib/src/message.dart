// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// `<encrypted xmlns="urn:monocles:omemo-pq:1">` as monocles
// `XmppOmemo2Message.toElement` writes it and its parsing constructor reads
// it.

import 'dart:typed_data';

import 'package:xml/xml.dart';

import 'package:omemo_pq/src/base64.dart';
import 'package:omemo_pq/src/constants.dart';
import 'package:omemo_pq/src/jid.dart';
import 'package:omemo_pq/src/xml_writer.dart';

/// One wrapped message key (`<key rid kex>`).
class Omemo2Key {
  const Omemo2Key({required this.rid, required this.data, required this.kex});

  final int rid;
  final Uint8List data;

  /// True for a PreKey message (`kex="true"`).
  final bool kex;
}

/// A `<key kex="true">` as the `<pq-auth>` transcript covers it.
class Omemo2KexEntry {
  const Omemo2KexEntry(this.jid, this.rid, this.data);

  /// The `<keys jid>` value with only a resource stripped.
  final String jid;
  final int rid;
  final Uint8List data;
}

/// `PqAuthSignature`: the content of `<pq-auth>`.
class Omemo2PqAuth {
  const Omemo2PqAuth({
    required this.pqIdentityKey,
    required this.pqSignature,
    required this.ikSignature,
  });

  final Uint8List pqIdentityKey;
  final Uint8List pqSignature;
  final Uint8List ikSignature;
}

/// A parsed or outgoing OMEMO2 `<encrypted>` element.
class Omemo2EncryptedMessage {
  Omemo2EncryptedMessage({
    required this.sid,
    Map<String, List<Omemo2Key>>? keysByJid,
    this.payload,
    this.commit,
    this.pqAuth,
    List<Omemo2KexEntry>? receivedKexEntries,
  }) : keysByJid = keysByJid ?? {},
       receivedKexEntries = receivedKexEntries ?? const [];

  /// Sender device id.
  final int sid;

  /// Wrapped keys per normalized bare JID.
  final Map<String, List<Omemo2Key>> keysByJid;

  final Uint8List? payload;
  final Uint8List? commit;
  Omemo2PqAuth? pqAuth;

  /// Every `<key kex="true">` of a parsed header exactly as written
  /// (no normalisation, no merging, no cap). Empty on outgoing messages.
  final List<Omemo2KexEntry> receivedKexEntries;

  bool get hasPayload => payload != null;

  /// Kex entries of an outgoing message, with the JID as [toXml] writes it.
  List<Omemo2KexEntry> kexEntries() => [
    for (final e in keysByJid.entries)
      for (final k in e.value)
        if (k.kex) Omemo2KexEntry(e.key, k.rid, k.data),
  ];

  /// Add a wrapped key for [jid]; invalidates any `<pq-auth>`.
  void addKey(String jid, Omemo2Key key) {
    keysByJid.putIfAbsent(omemo2BareJid(jid), () => []).add(key);
    pqAuth = null;
  }

  XmlElement toXml() => omemo2Element(
    'encrypted',
    xmlns: omemo2Xmlns,
    children: [
      omemo2Element(
        'header',
        attributes: {'sid': '$sid'},
        children: [
          if (pqAuth case final auth?)
            omemo2Element(
              'pq-auth',
              children: [
                omemo2Element(
                  'pq-ik',
                  attributes: {'type': omemo2PqIdentityAlgorithm},
                  text: omemo2B64Encode(auth.pqIdentityKey),
                ),
                omemo2Element(
                  'pq-sig',
                  text: omemo2B64Encode(auth.pqSignature),
                ),
                omemo2Element(
                  'ik-sig',
                  text: omemo2B64Encode(auth.ikSignature),
                ),
              ],
            ),
          for (final e in keysByJid.entries)
            omemo2Element(
              'keys',
              attributes: {'jid': e.key},
              children: [
                for (final k in e.value)
                  omemo2Element(
                    'key',
                    attributes: {'rid': '${k.rid}', if (k.kex) 'kex': 'true'},
                    text: omemo2B64Encode(k.data),
                  ),
              ],
            ),
        ],
      ),
      if (payload case final p?)
        omemo2Element('payload', text: omemo2B64Encode(p)),
      if (commit case final c?)
        omemo2Element('commit', text: omemo2B64Encode(c)),
    ],
  );

  /// `XmppOmemo2Message.fromElement`: null when the header or a positive
  /// `sid` is missing, or payload/commit are not base64.
  static Omemo2EncryptedMessage? fromXml(XmlElement encrypted) {
    final header = omemo2FindChild(encrypted, 'header');
    if (header == null) return null;
    final sid = int.tryParse(header.getAttribute('sid') ?? '');
    if (sid == null || sid <= 0) return null;

    final keysByJid = <String, List<Omemo2Key>>{};
    final kexEntries = <Omemo2KexEntry>[];
    for (final keysEl in header.childElements) {
      if (keysEl.name.qualified != 'keys') continue;
      final jidAttr = keysEl.getAttribute('jid');
      if (jidAttr == null) continue;
      _recordKexEntries(keysEl, jidAttr, kexEntries);
      if (jidAttr.isEmpty) continue;
      final jid = omemo2BareJid(jidAttr);
      final keys = <Omemo2Key>[];
      for (final keyEl in keysEl.childElements) {
        if (keyEl.name.qualified != 'key') continue;
        if (keys.length >= omemo2MaxKeysPerBlock) break;
        final rid = int.tryParse(keyEl.getAttribute('rid') ?? '');
        if (rid == null) continue;
        final data = omemo2B64DecodeOrNull(keyEl.innerText.trim());
        if (data == null) continue;
        final kex = keyEl.getAttribute('kex')?.toLowerCase() == 'true';
        keys.add(Omemo2Key(rid: rid, data: data, kex: kex));
      }
      if (keys.isNotEmpty) keysByJid[jid] = keys;
    }

    Uint8List? payload;
    final payloadEl = omemo2FindChild(encrypted, 'payload');
    if (payloadEl != null) {
      payload = omemo2B64DecodeOrNull(payloadEl.innerText.trim());
      if (payload == null) return null;
    }
    Uint8List? commit;
    final commitEl = omemo2FindChild(encrypted, 'commit');
    if (commitEl != null) {
      commit = omemo2B64DecodeOrNull(commitEl.innerText.trim());
      if (commit == null) return null;
    }

    return Omemo2EncryptedMessage(
      sid: sid,
      keysByJid: keysByJid,
      payload: payload,
      commit: commit,
      pqAuth: _parsePqAuth(omemo2FindChild(header, 'pq-auth')),
      receivedKexEntries: kexEntries,
    );
  }

  static void _recordKexEntries(
    XmlElement keysEl,
    String jidAttr,
    List<Omemo2KexEntry> out,
  ) {
    final slash = jidAttr.indexOf('/');
    final bare = slash < 0 ? jidAttr : jidAttr.substring(0, slash);
    for (final keyEl in keysEl.childElements) {
      if (keyEl.name.qualified != 'key' ||
          keyEl.getAttribute('kex') != 'true') {
        continue;
      }
      final rid = int.tryParse(keyEl.getAttribute('rid') ?? '');
      if (rid == null) continue;
      final data = omemo2B64DecodeOrNull(keyEl.innerText.trim());
      if (data == null) continue;
      out.add(Omemo2KexEntry(bare, rid, data));
    }
  }
}

/// `parsePqAuth`: null when absent or malformed.
Omemo2PqAuth? _parsePqAuth(XmlElement? el) {
  if (el == null) return null;
  final pqIkEl = omemo2FindChild(el, 'pq-ik');
  if (pqIkEl == null) return null;
  final type = pqIkEl.getAttribute('type');
  if (type != null && type != omemo2PqIdentityAlgorithm) return null;
  final pqIk = omemo2B64DecodeOrNull(pqIkEl.innerText.trim());
  final pqSig = omemo2B64DecodeOrNull(
    omemo2FindChildContent(el, 'pq-sig')?.trim(),
  );
  final ikSig = omemo2B64DecodeOrNull(
    omemo2FindChildContent(el, 'ik-sig')?.trim(),
  );
  if (pqIk == null || pqSig == null || ikSig == null) return null;
  if (pqIk.length != omemo2PqIdentityKeyLength ||
      pqSig.length != omemo2PqSignatureLength ||
      ikSig.length != omemo2IkSignatureLength) {
    return null;
  }
  return Omemo2PqAuth(
    pqIdentityKey: pqIk,
    pqSignature: pqSig,
    ikSignature: ikSig,
  );
}
