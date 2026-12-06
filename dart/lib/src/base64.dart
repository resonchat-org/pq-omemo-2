// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import 'dart:convert';
import 'dart:typed_data';

/// Android `Base64.decode(…, DEFAULT)` as monocles uses it on the wire:
/// whitespace ignored, padding optional.
Uint8List omemo2B64Decode(String text) {
  var s = text.replaceAll(RegExp(r'\s+'), '');
  final rem = s.length % 4;
  if (rem == 2) {
    s = '$s==';
  } else if (rem == 3) {
    s = '$s=';
  }
  return base64.decode(s);
}

/// Like [omemo2B64Decode], null on malformed input.
Uint8List? omemo2B64DecodeOrNull(String? text) {
  if (text == null) return null;
  try {
    return omemo2B64Decode(text);
  } on FormatException {
    return null;
  }
}

/// `Base64.NO_WRAP` encoding.
String omemo2B64Encode(List<int> bytes) => base64.encode(bytes);
