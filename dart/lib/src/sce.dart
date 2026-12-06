// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// XEP-0420 envelope exactly as monocles `XmppOmemo2Message.buildSceEnvelope`
// writes it and `parseSceContent` checks it.

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:xml/xml.dart';

import 'package:omemo_pq/src/constants.dart';
import 'package:omemo_pq/src/errors.dart';
import 'package:omemo_pq/src/jid.dart';
import 'package:omemo_pq/src/xml_writer.dart';

const String _jabberClient = 'jabber:client';
const int _rpadElementOverhead = '<rpad></rpad>'.length;
const int _padBucket = 256;
const String _rpadAlphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/// Build the serialized SCE envelope.
///
/// [body] is only emitted when non-empty. [extraContent] goes into
/// `<content>` after the body, in order; give each element an explicit
/// `xmlns` (see [omemo2Element]). [to] is omitted when null.
String omemo2BuildSceEnvelope({
  required String from,
  required String? to,
  String? body,
  List<XmlElement> extraContent = const [],
  DateTime? now,
  Random? random,
}) {
  final content = XmlElement(XmlName('content'));
  if (body != null && body.isNotEmpty) {
    content.children.add(
      omemo2Element('body', xmlns: _jabberClient, text: body),
    );
  }
  for (final el in extraContent) {
    content.children.add(el.hasParent ? el.copy() : el);
  }
  final envelope = omemo2Element(
    'envelope',
    xmlns: sceXmlns,
    children: [
      content,
      omemo2Element(
        'time',
        attributes: {'stamp': omemo2SceTimestamp(now ?? DateTime.now())},
      ),
      omemo2Element('from', attributes: {'jid': omemo2BareJid(from)}),
      if (to != null)
        omemo2Element('to', attributes: {'jid': omemo2BareJid(to)}),
    ],
  );
  final unpadded =
      utf8.encode(omemo2SerializeElement(envelope)).length +
      _rpadElementOverhead;
  final target = omemo2PaddedEnvelopeLength(unpadded);
  envelope.children.add(
    omemo2Element(
      'rpad',
      text: _generateRpad(target - unpadded, random ?? Random.secure()),
    ),
  );
  return omemo2SerializeElement(envelope);
}

/// `currentIsoTimestamp`: `yyyy-MM-dd'T'HH:mm:ss'Z'` in UTC.
String omemo2SceTimestamp(DateTime time) {
  final t = time.toUtc();
  String two(int v) => v.toString().padLeft(2, '0');
  return '${t.year.toString().padLeft(4, '0')}-${two(t.month)}-${two(t.day)}'
      'T${two(t.hour)}:${two(t.minute)}:${two(t.second)}Z';
}

/// `paddedEnvelopeLength`: Padmé(unpadded + 1) rounded up to 256 bytes.
int omemo2PaddedEnvelopeLength(int unpadded) {
  final x = unpadded + 1;
  final e = x.bitLength - 1;
  final s = e.bitLength;
  final mask = (1 << (e - s)) - 1;
  final padme = (x + mask) & ~mask;
  return ((padme + _padBucket - 1) ~/ _padBucket) * _padBucket;
}

String _generateRpad(int length, Random random) {
  final sb = StringBuffer();
  for (var i = 0; i < length; i++) {
    sb.write(_rpadAlphabet[random.nextInt(_rpadAlphabet.length)]);
  }
  return sb.toString();
}

/// Decrypted, verified SCE content (monocles `DecryptedSce`).
class Omemo2SceContent {
  const Omemo2SceContent({required this.body, required this.elements});

  /// Text of the `<body>` inside `<content>`, or null when there is none.
  final String? body;

  /// Every `<content>` child except server-processed elements, including
  /// `<body>`, in document order.
  final List<XmlElement> elements;

  /// No body and no other content: a heartbeat / session-completion message.
  bool get isEmpty => body == null && elements.isEmpty;
}

/// `parseSceContent`.
///
/// [expectedFrom] is the sender's bare JID. [expectedTo] is the room bare JID
/// in a MUC, our own bare JID for an incoming 1:1 message, and the
/// counterpart's bare JID for a carbon of our own message.
/// [stanzaTimestamp] is the delay/MAM stamp (or receive time); null means now.
Omemo2SceContent omemo2ParseSceContent(
  List<int> plaintext, {
  required String expectedFrom,
  required String? expectedTo,
  DateTime? stanzaTimestamp,
  DateTime? now,
}) {
  final XmlElement envelope;
  try {
    final root = XmlDocument.parse(utf8.decode(plaintext)).rootElement;
    if (root.name.local != 'envelope') {
      throw const Omemo2CryptoException('no SCE <envelope> found in plaintext');
    }
    envelope = root;
  } on Omemo2CryptoException {
    rethrow;
  } catch (e) {
    throw Omemo2CryptoException('failed to parse SCE envelope', e);
  }
  final content = omemo2FindChild(envelope, 'content');
  if (content == null) {
    throw const Omemo2CryptoException('SCE envelope missing <content>');
  }

  final fromEl = omemo2FindChild(envelope, 'from');
  if (fromEl == null) {
    throw const Omemo2CryptoException('SCE envelope missing <from>');
  }
  final fromJid = fromEl.getAttribute('jid');
  if (fromJid == null) {
    throw const Omemo2CryptoException('SCE <from> missing jid attribute');
  }
  if (!omemo2SameBareJid(fromJid, expectedFrom)) {
    throw Omemo2CryptoException(
      'SCE <from> mismatch: expected ${omemo2BareJid(expectedFrom)} '
      'got ${omemo2BareJid(fromJid)}',
    );
  }

  final toEl = omemo2FindChild(envelope, 'to');
  if (toEl == null) {
    throw const Omemo2CryptoException('SCE envelope missing <to>');
  }
  final toJid = toEl.getAttribute('jid');
  if (toJid == null) {
    throw const Omemo2CryptoException('SCE <to> missing jid attribute');
  }
  if (expectedTo == null) {
    throw const Omemo2CryptoException('no expected <to> JID for verification');
  }
  if (!omemo2SameBareJid(toJid, expectedTo)) {
    throw Omemo2CryptoException(
      'SCE <to> mismatch: expected ${omemo2BareJid(expectedTo)} '
      'got ${omemo2BareJid(toJid)}',
    );
  }

  final timeEl = omemo2FindChild(envelope, 'time');
  if (timeEl == null) {
    throw const Omemo2CryptoException('SCE envelope missing required <time>');
  }
  final stamp = timeEl.getAttribute('stamp');
  if (stamp == null) {
    throw const Omemo2CryptoException('SCE <time> missing stamp attribute');
  }
  final ts = omemo2ParseSceTimestamp(stamp);
  if (ts == null) {
    throw Omemo2CryptoException('SCE <time> unparseable stamp: $stamp');
  }
  final nowMs = (now ?? DateTime.now()).millisecondsSinceEpoch;
  final tsMs = ts.millisecondsSinceEpoch;
  final skew = omemo2SceMaxTimeSkew.inMilliseconds;
  if (tsMs - nowMs > skew) {
    throw Omemo2CryptoException('SCE <time> too far in the future: $stamp');
  }
  final reference = stanzaTimestamp?.millisecondsSinceEpoch ?? nowMs;
  if ((tsMs - reference).abs() > skew) {
    throw Omemo2CryptoException(
      'SCE <time> ($stamp) inconsistent with stanza sending time — '
      'possible replay',
    );
  }

  String? body;
  final elements = <XmlElement>[];
  for (final child in content.childElements) {
    if (_isServerProcessedElement(child)) continue;
    final copy = child.copy();
    elements.add(copy);
    if (child.name.qualified == 'body') body = child.innerText;
  }
  return Omemo2SceContent(body: body, elements: elements);
}

/// `parseIsoTimestamp`: an XEP-0082 DateTime with mandatory zone.
DateTime? omemo2ParseSceTimestamp(String stamp) {
  if (stamp.length < 20 || stamp[10] != 'T') return null;
  final zoned =
      stamp.endsWith('Z') ||
      stamp.lastIndexOf('+') > 18 ||
      stamp.lastIndexOf('-') > 18;
  if (!zoned) return null;
  if (!_xep0082.hasMatch(stamp)) return null;
  try {
    return DateTime.parse(stamp);
  } on FormatException {
    return null;
  }
}

final RegExp _xep0082 = RegExp(
  r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$',
);

/// XEP-0420 server-processed elements, matched on the explicit `xmlns` like
/// monocles `isServerProcessedElement`.
bool _isServerProcessedElement(XmlElement el) {
  final ns = omemo2ExplicitNamespace(el);
  final name = el.name.qualified;
  if (ns == hintsXmlns) return true;
  if (ns == 'urn:xmpp:sid:0' && (name == 'stanza-id' || name == 'origin-id')) {
    return true;
  }
  if (ns == 'http://jabber.org/protocol/address') return true;
  return ns == 'urn:xmpp:eme:0' && name == 'encryption';
}

/// UTF-8 bytes of an envelope built by [omemo2BuildSceEnvelope].
Uint8List omemo2SceBytes(String envelope) => utf8.encode(envelope);
