// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import 'package:omemo_pq/src/loader_io.dart'
    if (dart.library.js_interop) 'package:omemo_pq/src/loader_web.dart';
import 'package:omemo_pq/src/rust/frb_generated.dart';

/// Loads the native `omemo_pq_frb` library once per isolate.
class OmemoPq {
  OmemoPq._();

  static bool _initialized = false;
  static Future<void>? _pending;

  static bool get isInitialized => _initialized;

  /// Initialize the bridge. Safe to call repeatedly.
  ///
  /// [libraryPath] overrides discovery. Otherwise the library is probed where
  /// the build hook installs it (`dart test`, `flutter test`, AOT bundles), at
  /// the `OMEMO_PQ_LIBRARY` environment variable, and finally via the
  /// flutter_rust_bridge default loader (mobile app bundles). On the web the
  /// wasm module is loaded from `pkg/` (dart2js and dart2wasm alike) and
  /// [libraryPath] is not supported.
  static Future<void> init({String? libraryPath}) {
    if (_initialized) return Future.value();
    return _pending ??= () async {
      try {
        await RustLib.init(
          externalLibrary: await loadOmemoPqLibrary(libraryPath),
        );
        _initialized = true;
      } finally {
        _pending = null;
      }
    }();
  }
}
