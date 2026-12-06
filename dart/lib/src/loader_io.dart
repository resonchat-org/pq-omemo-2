// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import 'dart:io';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';

import 'package:omemo_pq/src/rust/frb_generated.dart';

Future<ExternalLibrary> loadOmemoPqLibrary(String? customPath) async {
  if (customPath != null) return ExternalLibrary.open(customPath);
  final name = _libraryName();
  final candidates = <String>[
    ?Platform.environment['OMEMO_PQ_LIBRARY'],
    '.dart_tool/lib/$name',
    _besideExecutable(name),
    'build/native_assets/${Platform.operatingSystem}/$name',
    'rust/target/release/$name',
  ];
  for (final path in candidates) {
    if (path.isEmpty) continue;
    final file = File(path);
    if (!file.existsSync()) continue;
    try {
      return ExternalLibrary.open(file.absolute.path);
    } catch (_) {
      // Wrong architecture or corrupt: keep probing.
    }
  }
  return loadExternalLibrary(RustLib.kDefaultExternalLibraryLoaderConfig);
}

String _besideExecutable(String name) {
  try {
    final dir = File(Platform.resolvedExecutable).parent.path;
    return '$dir/../lib/$name';
  } catch (_) {
    return '';
  }
}

String _libraryName() {
  if (Platform.isWindows) return 'omemo_pq_frb.dll';
  if (Platform.isMacOS || Platform.isIOS) return 'libomemo_pq_frb.dylib';
  return 'libomemo_pq_frb.so';
}
