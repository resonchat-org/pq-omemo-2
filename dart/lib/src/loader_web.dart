// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import 'dart:async';
import 'dart:js_interop';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';

import 'package:omemo_pq/src/rust/frb_generated.dart';

/// The wasm module the build hook copied into the app's `web/pkg/`.
Future<ExternalLibrary> loadOmemoPqLibrary(String? customPath) async {
  if (customPath != null) {
    throw UnsupportedError(
      'omemo_pq loads its wasm module from pkg/ on the web',
    );
  }
  const config = RustLib.kDefaultExternalLibraryLoaderConfig;
  final script = '${config.webPrefix ?? ''}${config.stem}.js';
  // The bridge only listens for the script's load event. A browser policy
  // that blocks the script can otherwise leave app startup pending.
  return Future<ExternalLibrary>.sync(() async {
    await _ensureServed(script);
    return loadExternalLibrary(config);
  }).timeout(
    const Duration(seconds: 45),
    onTimeout: () =>
        throw TimeoutException('Timed out loading OMEMO2 from $script'),
  );
}

/// flutter_rust_bridge loads the module through a `<script>` tag and waits for
/// its `load` event with no error path or timeout, so a missing module (a 404,
/// or a dev server's HTML page) would hang `OmemoPq.init` silently. Only a
/// definite answer throws; a failed `fetch` (e.g. a CSP) leaves the script tag
/// to try.
Future<void> _ensureServed(String url) async {
  final _Response response;
  try {
    response = await _fetch(url.toJS).toDart;
  } catch (_) {
    return;
  }
  final contentType = response.headers.get('content-type'.toJS)?.toDart;
  if (response.ok && !(contentType ?? '').contains('text/html')) return;
  throw StateError(
    '$url is not served (HTTP ${response.status}, '
    '${contentType ?? 'no content type'}): the omemo_pq build hook copies the '
    'wasm module into web/pkg/ during `flutter build web` / `flutter run`.',
  );
}

@JS('fetch')
external JSPromise<_Response> _fetch(JSString url);

extension type _Response._(JSObject _) implements JSObject {
  external bool get ok;
  external int get status;
  external _Headers get headers;
}

extension type _Headers._(JSObject _) implements JSObject {
  external JSString? get(JSString name);
}
