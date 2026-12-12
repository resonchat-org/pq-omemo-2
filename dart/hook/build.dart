// Builds the omemo_pq_frb native library from source with cargo and
// registers it as a bundled code asset. There are no prebuilt binaries: the
// crate depends on the pq-omemo-2 protocol crates by path.
//
// Web builds have no code assets: the crate is built for wasm32 with wasm-pack
// and the module is copied into the app's `web/pkg/`, where
// flutter_rust_bridge's web loader expects it (as libsignal_dart does).
//
// Requirements: rustup/cargo (the pq-omemo-2 `rust-toolchain` is honoured),
// protoc, and for cross targets the matching `rustup target add`. Android
// builds take the NDK clang the Flutter toolchain hands the hook. Web builds
// need wasm-pack and the wasm32-unknown-unknown target
// (`scripts/setup_rust.sh --web` in the app repository).

import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';

const _package = 'omemo_pq';
const _assetName = 'omemo_pq';
const _crate = 'omemo_pq_frb';

void main(List<String> args) async {
  await build(args, (input, output) async {
    final root = input.packageRoot;
    final skip = root.resolve('.skip_omemo_pq_hook');
    if (File.fromUri(skip).existsSync()) {
      output.dependencies.add(skip);
      return;
    }
    final crateDir = root.resolve('rust/');
    _addSourceDependencies(output, root, crateDir);
    if (!input.config.buildCodeAssets) {
      await _buildWeb(input, crateDir);
      return;
    }

    final code = input.config.code;
    final os = code.targetOS;
    final triple = _rustTriple(
      os,
      code.targetArchitecture,
      os == OS.iOS ? code.iOS.targetSdk : null,
    );
    final targetDir = Directory.fromUri(crateDir.resolve('target/'));

    final env = _cargoEnv();
    if (os == OS.android) {
      env.addAll(_androidEnv(triple, code));
    } else if (os == OS.macOS || os == OS.iOS) {
      env.addAll(await _appleEnv(code));
    }

    final result = await Process.run(
      'cargo',
      [
        'build',
        '--release',
        '--locked',
        '--target',
        triple,
        '--target-dir',
        targetDir.path,
      ],
      workingDirectory: crateDir.toFilePath(),
      environment: env,
      includeParentEnvironment: true,
    );
    if (result.exitCode != 0) {
      throw BuildError(
        message:
            'cargo build for $triple failed (exit ${result.exitCode}).\n'
            '${result.stdout}\n${result.stderr}',
      );
    }

    final lib = crateDir.resolve(
      'target/$triple/release/${os.dylibFileName(_crate)}',
    );
    if (!File.fromUri(lib).existsSync()) {
      throw BuildError(
        message: 'cargo produced no library at ${lib.toFilePath()}',
      );
    }
    output.assets.code.add(
      CodeAsset(
        package: _package,
        name: _assetName,
        linkMode: DynamicLoadingBundled(),
        file: lib,
      ),
    );
  });
}

void _addSourceDependencies(BuildOutputBuilder output, Uri root, Uri crateDir) {
  final workspace = root.resolve('../');
  output.dependencies.addAll([
    workspace.resolve('Cargo.toml'),
    workspace.resolve('rust-toolchain'),
    crateDir.resolve('.cargo/config.toml'),
    crateDir.resolve('Cargo.lock'),
    workspace.resolve('rust/protocol/build.rs'),
  ]);
  for (final crate in [
    crateDir,
    for (final name in ['protocol', 'crypto', 'core', 'debug', 'bridge/omemo'])
      workspace.resolve('rust/$name/'),
  ]) {
    final source = crate.resolve('src/');
    output.dependencies
      ..add(crate.resolve('Cargo.toml'))
      ..add(source)
      ..addAll(
        Directory.fromUri(source)
            .listSync(recursive: true, followLinks: false)
            .map((entry) => entry.uri),
      );
  }
}

Map<String, String> _cargoEnv() => {
  'PATH': _pathWithCargo(),
  'HOME': ?Platform.environment['HOME'],
  'RUSTUP_HOME': ?Platform.environment['RUSTUP_HOME'],
  'CARGO_HOME': ?Platform.environment['CARGO_HOME'],
  'PROTOC': ?Platform.environment['PROTOC'],
};

/// Files flutter_rust_bridge loads from `pkg/` (`kDefaultExternalLibraryLoaderConfig`).
const _wasmFiles = ['$_crate.js', '${_crate}_bg.wasm'];

Future<void> _buildWeb(BuildInput input, Uri crateDir) async {
  final appRoot = _findAppRoot(input.outputDirectoryShared);
  if (appRoot == null) {
    // ignore: avoid_print
    print(
      'omemo_pq: no app with a web/ directory depending on $_package above '
      '${input.outputDirectoryShared.toFilePath()}; skipping the wasm build',
    );
    return;
  }
  final outDir = crateDir.resolve('target/wasm32/');
  final result = await Process.run(
    'wasm-pack',
    [
      'build',
      '--target',
      'no-modules',
      '--release',
      '--out-dir',
      Directory.fromUri(outDir).path,
      '--out-name',
      _crate,
      '--no-typescript',
      '--',
      '--locked',
    ],
    workingDirectory: crateDir.toFilePath(),
    environment: _cargoEnv(),
    includeParentEnvironment: true,
  );
  if (result.exitCode != 0) {
    throw BuildError(
      message:
          'wasm-pack build failed (exit ${result.exitCode}). It needs '
          'wasm-pack and the wasm32-unknown-unknown target.\n'
          '${result.stdout}\n${result.stderr}',
    );
  }
  final pkg = Directory.fromUri(appRoot.resolve('web/pkg/'))
    ..createSync(recursive: true);
  // Not registered as dependencies: hooks_runner treats a dependency written
  // during the hook run as stale, so every build would rerun wasm-pack and
  // restart flutter's web build. A wiped web/pkg/ needs a source change or
  // `flutter clean` to be refilled.
  for (final name in _wasmFiles) {
    File.fromUri(outDir.resolve(name)).copySync('${pkg.path}/$name');
  }
}

/// The app being built: the nearest ancestor of the hook's shared output
/// directory (inside the app's `.dart_tool/`) with a `web/` directory and a
/// pubspec naming this package.
Uri? _findAppRoot(Uri sharedOutputDir) {
  var dir = Directory.fromUri(sharedOutputDir);
  for (var i = 0; i < 12; i++) {
    final parent = dir.parent;
    if (parent.path == dir.path) break;
    dir = parent;
    final pubspec = File('${dir.path}/pubspec.yaml');
    if (pubspec.existsSync() &&
        Directory('${dir.path}/web').existsSync() &&
        RegExp(
          '^\\s+$_package\\s*:',
          multiLine: true,
        ).hasMatch(pubspec.readAsStringSync())) {
      return dir.uri;
    }
  }
  return null;
}

String _pathWithCargo() {
  final path = Platform.environment['PATH'] ?? '';
  final home =
      Platform.environment['HOME'] ?? Platform.environment['USERPROFILE'];
  if (home == null) return path;
  final sep = Platform.isWindows ? ';' : ':';
  return '$home/.cargo/bin$sep$path';
}

String _rustTriple(OS os, Architecture arch, IOSSdk? iosSdk) {
  if (os == OS.android) {
    if (arch == Architecture.arm64) return 'aarch64-linux-android';
    if (arch == Architecture.arm) return 'armv7-linux-androideabi';
    if (arch == Architecture.x64) return 'x86_64-linux-android';
    if (arch == Architecture.ia32) return 'i686-linux-android';
  } else if (os == OS.linux) {
    if (arch == Architecture.x64) return 'x86_64-unknown-linux-gnu';
    if (arch == Architecture.arm64) return 'aarch64-unknown-linux-gnu';
  } else if (os == OS.macOS) {
    if (arch == Architecture.arm64) return 'aarch64-apple-darwin';
    if (arch == Architecture.x64) return 'x86_64-apple-darwin';
  } else if (os == OS.iOS) {
    final simulator = iosSdk == IOSSdk.iPhoneSimulator;
    if (arch == Architecture.arm64) {
      return simulator ? 'aarch64-apple-ios-sim' : 'aarch64-apple-ios';
    }
    if (arch == Architecture.x64) return 'x86_64-apple-ios';
  } else if (os == OS.windows) {
    if (arch == Architecture.x64) return 'x86_64-pc-windows-msvc';
    if (arch == Architecture.arm64) return 'aarch64-pc-windows-msvc';
  }
  throw BuildError(message: 'unsupported target $os-$arch');
}

/// The hook runner passes no Xcode variables, so cc-rs would compile C deps
/// without an SDK (no system headers) and for the SDK's own version as the
/// deployment target. Pin both to what Flutter builds the app for.
Future<Map<String, String>> _appleEnv(CodeConfig code) async {
  final String sdk;
  final String targetVar;
  final int version;
  if (code.targetOS == OS.macOS) {
    sdk = 'macosx';
    targetVar = 'MACOSX_DEPLOYMENT_TARGET';
    // deploymentVersion only exists from code_assets 2.0; apps still resolve
    // 1.x, where targetVersion is the only field.
    // ignore: deprecated_member_use
    version = code.macOS.targetVersion;
  } else {
    sdk = code.iOS.targetSdk == IOSSdk.iPhoneSimulator
        ? 'iphonesimulator'
        : 'iphoneos';
    targetVar = 'IPHONEOS_DEPLOYMENT_TARGET';
    // ignore: deprecated_member_use
    version = code.iOS.targetVersion;
  }
  final result = await Process.run('xcrun', ['--sdk', sdk, '--show-sdk-path']);
  if (result.exitCode != 0) {
    throw BuildError(
      message: 'xcrun --sdk $sdk --show-sdk-path failed: ${result.stderr}',
    );
  }
  return {'SDKROOT': (result.stdout as String).trim(), targetVar: '$version.0'};
}

Map<String, String> _androidEnv(String triple, CodeConfig code) {
  final compiler = code.cCompiler;
  if (compiler == null) {
    throw BuildError(message: 'no Android NDK compiler configured for $triple');
  }
  final api = code.android.targetNdkApi;
  final clangTarget = switch (triple) {
    'armv7-linux-androideabi' => 'armv7a-linux-androideabi$api',
    _ => '$triple$api',
  };
  final upper = triple.toUpperCase().replaceAll('-', '_');
  final lower = triple.replaceAll('-', '_');
  final clang = compiler.compiler.toFilePath();
  return {
    'CARGO_TARGET_${upper}_LINKER': clang,
    'CARGO_TARGET_${upper}_RUSTFLAGS':
        '-C link-arg=--target=$clangTarget '
        '-C link-arg=-Wl,-z,max-page-size=16384',
    'CC_$lower': clang,
    'CFLAGS_$lower': '--target=$clangTarget',
    'AR_$lower': compiler.archiver.toFilePath(),
  };
}
