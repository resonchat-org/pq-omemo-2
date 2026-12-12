// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

final _decimal = RegExp(r'^[0-9]+$');

/// Device IDs are nonzero unsigned 32-bit integers.
int? parseDeviceId(String? value) {
  final id = _parseUint32(value);
  return id == 0 ? null : id;
}

/// The serialized pre-key ID is an unsigned 32-bit integer.
int? parsePreKeyId(String? value) => _parseUint32(value);

int? _parseUint32(String? value) {
  if (value == null || !_decimal.hasMatch(value)) return null;
  final id = int.tryParse(value, radix: 10);
  return id != null && id >= 0 && id <= 0xffffffff ? id : null;
}
