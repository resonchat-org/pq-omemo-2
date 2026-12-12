// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// monocles `XmppOmemo2Message` payload crypto. KMAC256, AES-256-GCM and the
// key commitment run in Rust (`encrypt_sce_payload` / `decrypt_sce_payload`,
// as in the Python binding); this file normalizes the context and maps
// errors.

import 'dart:math';
import 'dart:typed_data';

import 'package:omemo_pq/src/errors.dart';
import 'package:omemo_pq/src/jid.dart';
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/error.dart';
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/payload.dart'
    as rust;

const int omemo2MessageKeyLength = 32;

/// Fresh random 32-byte message key.
Uint8List omemo2GenerateMessageKey([Random? random]) {
  final rng = random ?? Random.secure();
  return Uint8List.fromList(
    List<int>.generate(omemo2MessageKeyLength, (_) => rng.nextInt(256)),
  );
}

/// The context binding segment of a JID: its bare form, or empty when absent.
String _bindingJid(String? jid) => jid == null ? '' : omemo2BareJid(jid);

/// Encrypt [plaintext] (the SCE envelope) bound to `(from, to, sid)`.
rust.SealedPayload omemo2EncryptPayload({
  required List<int> messageKey,
  required String? from,
  required String? to,
  required int sid,
  required List<int> plaintext,
}) {
  try {
    return rust.encryptScePayload(
      sceXml: plaintext,
      messageKey: messageKey,
      fromJid: _bindingJid(from),
      toJid: _bindingJid(to),
      sid: sid,
    );
  } on OmemoPqError catch (e) {
    throw Omemo2CryptoException('could not encrypt OMEMO2 payload', e);
  }
}

/// `decryptPayload` up to (not including) SCE parsing: the commitment is
/// checked before the key is used. Zeroes [messageKey].
Uint8List omemo2DecryptPayload({
  required Uint8List messageKey,
  required String? from,
  required String? to,
  required int sid,
  required List<int> payload,
  required List<int>? commit,
}) {
  try {
    if (commit == null) {
      throw const Omemo2CryptoException(
        'OMEMO2 payload is missing its key commitment',
      );
    }
    return rust.decryptScePayload(
      payload: payload,
      messageKey: messageKey,
      commit: commit,
      fromJid: _bindingJid(from),
      toJid: _bindingJid(to),
      sid: sid,
    );
  } on OmemoPqError catch (e) {
    throw Omemo2CryptoException(e.message, e);
  } finally {
    messageKey.fillRange(0, messageKey.length, 0);
  }
}
