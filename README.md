# Overview

libsignal contains platform-agnostic APIs used by the official Signal clients and servers, exposed
as a Java, Swift, or TypeScript library. The underlying implementations are written in Rust:

- libsignal-protocol: Implements the Signal protocol, including the [Double Ratchet algorithm][]. A
  replacement for [libsignal-protocol-java][] and [libsignal-metadata-java][].
- signal-crypto: Cryptographic primitives such as AES-GCM. We use [RustCrypto][]'s where we can
  but sometimes have differing needs.
- device-transfer: Support logic for Signal's device-to-device transfer feature.
- attest: Functionality for remote attestation of [SGX enclaves][] and server-side [HSMs][].
- zkgroup: Functionality for [zero-knowledge groups][] and related features available in Signal.
- zkcredential: An abstraction for the sort of zero-knowledge credentials used by zkgroup, based on the paper "[The Signal Private Group System][]" by Chase, Perrin, and Zaverucha.
- poksho: Utilities for implementing zero-knowledge proofs (such as those used by zkgroup); stands for "proof-of-knowledge, stateful-hash-object".
- account-keys: Functionality for consistently using [PINs][] as passwords in Signal's Secure Value Recovery system, as well as other account-wide key operations.
- usernames: Functionality for username generation, hashing, and proofs.
- media: Utilities for manipulating media.

This repository is used by the Signal client apps ([Android][], [iOS][], and [Desktop][]) as well as
server-side. Use outside of Signal is unsupported. In particular, the products of this repository
are the Java, Swift, and TypeScript libraries that wrap the underlying Rust implementations. All
APIs and implementations are subject to change without notice, as are the JNI, C, and Node add-on
"bridge" layers. However, backwards-incompatible changes to the Java, Swift, TypeScript, and
non-bridge Rust APIs will be reflected in the version number on a best-effort basis, including
increases to the minimum supported tools versions.

# monocles fork: PQ OMEMO2 hybrid identity

This is the [monocles](https://monocles.eu) fork of libsignal
([pq-omemo-2](https://codeberg.org/monocles/pq-omemo-2)), used by the monocles chat clients to
implement post-quantum OMEMO (OMEMO-PQXDH). On top of upstream's PQXDH + SPQR — which make the
session *confidentiality* and post-compromise security post-quantum — this fork adds a **hybrid
post-quantum identity** so that the *authentication* of session establishment is post-quantum too.
A device's identity is the classical Curve25519/Ed25519 `IdentityKey` **plus** an ML-DSA-87
(FIPS 204, NIST category 5) identity key; forging a published bundle therefore requires breaking
*both* Ed25519 and ML-DSA-87. See the proto-XEP `docs/proto-xep-omemo-pqxdh.md` in the monocles
chat repository (§4.9) for the wire format and security rationale.

Changes relative to upstream libsignal:

- **`libsignal-protocol::pqid`** (`rust/protocol/src/pqid.rs`): a new module wrapping
  [`libcrux-ml-dsa`][] for ML-DSA-87 key generation, signing and verification, with FIPS-204
  domain separation (`PqIdentityKeyPair`, `PqIdentityKey`, `PqSignature`). Exported from the crate
  root.
- **`PreKeyBundle`** (`rust/protocol/src/state/bundle.rs`): an optional post-quantum identity —
  `with_pq_identity` / `pq_identity` — and a canonical `pq_bundle_transcript(ik, pq_ik, spk_id,
  spk)` that binds the post-quantum identity key to the classical identity key and the EC signed
  pre-key.
- **`process_prekey_bundle`** (`rust/protocol/src/session.rs`): when a bundle carries a
  post-quantum identity, the ML-DSA-87 signature over the transcript MUST also verify, otherwise
  session establishment is aborted — alongside the existing classical signature checks.
- **Bridge + Java/Kotlin** (`rust/bridge/shared/src/protocol.rs`,
  `java/shared/java/org/signal/libsignal/protocol/pqid/`): `bridge_fn`s for the above
  (`PqIdentityKeyPair_Generate`, `PqIdentityKeyPair_GetPublicKey`, `PqIdentity_Sign`,
  `PqIdentity_Verify`, `PqBundle_Transcript`, `PreKeyBundle_WithPqIdentity`) and thin Java wrappers
  (`PqIdentityKeyPair`, `PqIdentityKey`, `PqBundle`, plus `PreKeyBundle.withPqIdentity`).
- **`DeviceId`** (`rust/core/src/address.rs`): widened from Signal's 1..=127 to any non-zero
  `u32`, because an address's device ID is the OMEMO device ID (31-bit on the wire and as a Java
  `int`). Only zero is rejected. `ProtocolAddressTest` checks this rule, not upstream's.

Application-layer concerns — publishing/parsing the `<pq-ik>`/`<pq-sig>` bundle elements, pinning
the post-quantum key to the classical identity, the never-downgrade policy, and the hybrid
fingerprint shown to users — live in the monocles chat client, not in this library.

The fork is based on upstream v0.94.1. Later upstream changes are taken selectively (the
networking, zkgroup, message-backup and Swift/Node parts are not used by monocles):

- protocol fixes, from upstream up to v0.104.0: stricter checking of pre-key messages that
  change the identity key (`08b7ba684`, with `c230281d7` for its error type), no MAC logging on
  decryption failure (`0dc09edf8`), the KEM `KeyType` regression guard (`6733123fc`) and the HPKE
  invalid-input tests (`4fc7b2217`);
- dependency security updates: `libcrux-ml-kem`/`libcrux-ml-dsa` 0.0.10 (fixed
  `libcrux-secrets` constant-time select on aarch64, RUSTSEC-2026-0212, and `libcrux-sha3`,
  RUSTSEC-2026-0207/-0208), SPQR v1.6.0, `hpke-rs` 0.7 (with upstream's provider adaptation from
  `44a6dd8fc`), and patch updates of `rustls`, `h2`, `crossbeam-epoch`, `anyhow` and `memmap2`.
  Upstream's RustCrypto major-version migration was not taken at that point (it was taken in
  the v0.108.0..v0.109.0 review below).
- review of upstream v0.104.0..v0.106.2: no protocol or crypto fix applies to the parts monocles
  uses. The dependency security updates are taken as in upstream's `fc90b90fa` and `1738ead8a`:
  `ctutils` 0.4.8 (constant-time masks, RUSTSEC-2026-0385, reached through SPQR's `hkdf`/`hmac`),
  `rustls` 0.23.46 (RUSTSEC-2026-0346..0349), `rustls-webpki` 0.103.16 (RUSTSEC-2026-0382),
  `webpki-root-certs` 1.0.11 (RUSTSEC-2026-0383), `tokio` 1.54.1 (RUSTSEC-2026-0386) and
  `libz-sys` 1.1.32 (RUSTSEC-2026-0418). Not taken: Tahini session management (`cf148c45f`, a
  session-handling redesign, not a vulnerability fix), `boring` 5.3.0 (only used by
  `device-transfer`) and the net-stack certificate distrust list (`b2a5c30f3`).
  The build plugins now match the host app: AGP 9.5.1, Kotlin Android 2.4.21.
- review of upstream v0.106.2..v0.108.0 (main at `8be00c282`):
  - a PreKey message that names the base key of a session we initiated is rejected (`a1e65d045`).
    Upstream builds this on Tahini. Here it is ported onto the existing session handling: session
    records gain upstream's `origin` field (field 16, same values) and the same
    `may_match_retransmitted_initiation` rule. Sessions created before the field existed count as
    locally initiated only while their pre-key is still pending.
  - SPQR v1.7.0 (`8be00c282`): no version downgrade after an upgrade was seen, and no empty key
    for epoch 0 once that epoch is out of scope. The wire format is unchanged and it still uses
    `libcrux-ml-kem` 0.0.10.
  - `hickory-proto` 0.26.3 (RUSTSEC-2026-0487..0491) and `rustix` 1.1.6 (RUSTSEC-2026-0486), as in
    `1af8e861e`.
  - Not taken:
    - storing the last received identity (`e96e08b2f`), which needs Tahini's handling of
      archived sessions;
    - the GroupCipher exception signatures (`2d799f7d2`), since OMEMO does not use sender keys;
    - `boring` 5.4.0, which is only used by `device-transfer`;
    - the net/SVR-B/keytrans/backup/FFI changes.
- review of upstream v0.108.0..v0.109.0 (main at `d61274700`):
  - Kyber/ML-KEM public keys with unreduced coefficients (FIPS 203 §7.2 modulus check) are
    rejected before encapsulating, for example when a pre-key bundle is processed (`8dc62b02e`).
    They fail with `BadKEMPublicKey`, which maps to `InvalidKeyException`.
  - Untrusted-identity warnings no longer log the identity key (`d61274700`). The legacy session
    cipher gets the same change.
  - Upstream's RustCrypto major-version migration is now taken (`44a6dd8fc`, `2d0165e71`,
    `2d27d155a`): `curve25519-dalek` 5.1 replaces Signal's 4.1.3 fork, plus `x25519-dalek`/
    `ed25519-dalek` 3, `sha1`/`sha2` 0.11, `hkdf`/`hmac` 0.13, `aes` 0.9, `aes-gcm-siv` 0.12, `cbc`
    0.2, `ctr` 0.10 and `chacha20poly1305` 0.11. This fork's own `sha3` moves to 0.12. The reason is
    RUSTSEC-2026-0620: `curve25519-dalek` 4.x built on nightly selects an AVX-512 backend at
    runtime, and that backend miscomputes scalar multiplication with attacker-chosen points. This
    affects x86_64 builds (Android x86_64 ABI, desktop) on CPUs with AVX-512 IFMA. Fixed-seed
    vectors (X25519, XEdDSA, fingerprints, KEM, ML-DSA, PQ transcripts, AES, full PQXDH/SPQR
    sessions, sealed sender v1/v2, sender keys) are byte-identical before and after.
  - `snow` 0.10.3 (RUSTSEC-2026-0626), `libz-sys` 1.1.33 (RUSTSEC-2026-0544) and `url` 2.5.9
    (RUSTSEC-2026-0592).
  - `acknowledgments/*` were regenerated with cargo-about 0.8.2 (`bin/regenerate_acknowledgments.sh`),
    and `about.toml` takes the dalek 5.1 license checksum from upstream `2d27d155a`.
  - Not taken: the profiles/avatars/keys/gRPC net APIs, backups validation, keytrans cleanup,
    the Node/Swift bridging work and CI changes.

[`libcrux-ml-dsa`]: https://crates.io/crates/libcrux-ml-dsa

[Double Ratchet algorithm]: https://signal.org/docs/
[libsignal-protocol-java]: https://github.com/signalapp/libsignal-protocol-java
[libsignal-metadata-java]: https://github.com/signalapp/libsignal-metadata-java
[RustCrypto]: https://github.com/RustCrypto
[Noise protocol]: http://noiseprotocol.org/
[SGX enclaves]: https://www.intel.com/content/www/us/en/architecture-and-technology/software-guard-extensions.html
[HSMs]: https://en.wikipedia.org/wiki/Hardware_security_module
[zero-knowledge groups]: https://signal.org/blog/signal-private-group-system/
[The Signal Private Group System]: https://eprint.iacr.org/2019/1416.pdf
[PINs]: https://signal.org/blog/signal-pins/
[Android]: https://github.com/signalapp/Signal-Android
[iOS]: https://github.com/signalapp/Signal-iOS
[Desktop]: https://github.com/signalapp/Signal-Desktop


# Building

### Toolchain Installation

To build anything in this repository you must have [Rust](https://rust-lang.org) installed, as well
as recent versions of Clang, libclang, [CMake](https://cmake.org), Make, protoc, Python (3.9+), and git.

#### Linux/Debian

On a Debian-like system, you can get these extra dependencies through `apt`:

```shell
$ apt-get install clang libclang-dev cmake make protobuf-compiler libprotobuf-dev python3 git
```

#### macOS

On macOS, we have a best-effort maintained script to set up the Rust toolchain you can run by:

```shell
$ bin/mac_setup.sh
```

## Rust

### First Build and Test

The build currently uses a specific version of the Rust nightly compiler, which
will be downloaded automatically by cargo. To build and test the basic protocol
libraries:

```shell
$ cargo build
...
$ cargo test
...
```

### Additional Rust Tools

The basic tools above should get you set up for most libsignal Rust development. 

Eventually, you may find that you need some additional Rust tools like `cbindgen` to modify the bridges to the 
client libraries or `taplo` for code formatting. 

You should always install any Rust tools you need that may affect the build from cargo rather than from your system
package manager (e.g. `apt` or `brew`). Package managers sometimes contain outdated versions of these tools that can break
the build with incompatibility issues (especially cbindgen).

To install the main Rust extra dependencies matching the versions we use, you can run the following commands:

```shell
$ cargo +stable install --version "$(cat .cbindgen-version)" --locked cbindgen
$ cargo +stable install --version "$(cat acknowledgments/cargo-about-version)" --locked cargo-about
$ cargo +stable install --version "$(cat .taplo-cli-version)" --locked taplo-cli
$ cargo +stable install cargo-fuzz
```

## Java/Android

### Toolchain Setup / Configuration

To build for Android you must install several additional packages including a JDK,
the Android NDK/SDK, and add the Android targets to the Rust compiler, using

```rustup target add armv7-linux-androideabi aarch64-linux-android i686-linux-android x86_64-linux-android```

Our officially supported JDK version for Android builds is JDK 17, so be sure to install e.g. OpenJDK 17, and then point JAVA_HOME to it.

You can easily do this on macOS via:

```shell
export JAVA_HOME=$(/usr/libexec/java_home -v 17)
```

On Linux, the way you do this varies by distribution. For Debian based distributions like Ubuntu, you can use:

```shell
sudo update-alternatives --config java
```

We also check-in a `.tools_version` file for use with runtime version managers.

### Building and Testing

To build the Java/Android ``jar`` and ``aar``, and run the tests:

```shell
$ cd java
$ ./gradlew test
$ ./gradlew build # if you need AAR outputs
```

You can pass `-P debugLevelLogs` to Gradle to build without filtering out debug- and verbose-level
logs from Rust, and `-P jniTypeTagging` to enable additional checks in the Rust JNI bridging code.

Alternately, a build system using Docker is available:

```shell
$ cd java
$ make
```

When exposing new APIs to Java, you will need to run `rust/bridge/jni/bin/gen_java_decl.py` in
addition to rebuilding. This requires installing the `cbindgen` Rust tool, as detailed above. 

### Use as a library

Signal publishes Java packages for its own use, under the names org.signal:libsignal-server,
org.signal:libsignal-client, and org.signal:libsignal-android. libsignal-client and libsignal-server
contain native libraries for Debian-flavored x86_64 Linux as well as Windows (x86_64) and macOS
(x86_64 and arm64). libsignal-android contains native libraries for armeabi-v7a, arm64-v8a, x86, and
x86_64 Android. These are located in a Maven repository at
https://build-artifacts.signal.org/libraries/maven/; for use from Gradle, add the following to your
`repositories` block:

```
maven {
  name = "SignalBuildArtifacts"
  // The "uri()" part is only necessary for Kotlin Gradle; Groovy Gradle accepts a bare string here.
  url = uri("https://build-artifacts.signal.org/libraries/maven/")
}
```

Older builds were published to [Maven Central](https://central.sonatype.org) instead.

When building for Android you need *both* libsignal-android and libsignal-client, but the Windows
and macOS libraries in libsignal-client won't automatically be excluded from your final app. You can
explicitly exclude them using `packaging`:

```
android {
  // ...
  packaging {
    resources {
      excludes += setOf("libsignal_jni*.dylib", "signal_jni*.dll")
    }
  }
  // ...
}
```

You can additionally exclude `libsignal_jni_testing.so` if you do not plan to use any of the APIs
intended for client testing.

### Testing a local build with Signal-Android

The Signal-Android gradle.properties file has a commented-out line to include libsignal as part of the build. Uncomment that and adjust the path; optionally, you can restrict the architectures you want to build for by adding `androidArchs=aarch64` to *libsignal's* gradle.properties. (The set of recognized architectures is in java/build_jni.sh.) If you're using an IDE, you'll need to re-import the Gradle structure at this point. When you're done, revert the changes to the Android app's gradle.properties and re-import once more.

Note that this does not import the *Rust* parts of the project into the IDE. Doing that in a multi-language IDE like IDEA is possible, but finicky; as of 2025 the most reliable way to do it is to open the Android project first, add the libsignal repo root directory as a Rust project second (only including the top-level directory), and only then make the changes to gradle.properties.


## Swift

To learn about the Swift build process see [``swift/README.md``](swift/)


## Node

You'll need Node installed to build. If you have [nvm][], you can run `nvm use` to select an
appropriate version automatically.

We use `npm` as our package manager, and a Python script to control building the Rust library, accessible as `npm run build`.

```shell
$ cd node
$ nvm use
$ npm install
$ npm run build
$ npm run tsc
$ npm run test
```

When testing changes locally, you can use `npm run build` to do an incremental rebuild of the Rust library. Alternately, `npm run build-with-debug-level-logs` will rebuild without filtering out debug- and verbose-level logs.

When exposing new APIs to Node, you will need to run `just generate-node` in
addition to rebuilding.

[nvm]: https://github.com/nvm-sh/nvm

### NPM

Signal publishes the NPM package `@signalapp/libsignal-client` for its own use, including native
libraries for Windows, macOS, and Debian-flavored Linux. Both x64 and arm64 builds are included for
all three platforms, but the arm64 builds for Windows and Linux are considered experimental, since
there are no official builds of Signal for those architectures.

### Testing a local build with Signal-Desktop

After running all the build commands above, adjust the `@signalapp/libsignal-client` dependency in the Desktop app's package.json to "link:path/to/libsignal/node" and run `pnpm install`. When you're done, revert the changes to package.json and run `pnpm install` again.


# Contributions

Signal does accept external contributions to this project. However unless the change is
simple and easily understood, for example fixing a bug or portability issue, adding a new
test, or improving performance, first open an issue to discuss your intended change as not
all changes can be accepted.

Contributions that will not be used directly by one of Signal's official client apps may still be
considered, but only if they do not pose an undue maintenance burden or conflict with the goals of
the project.

Signing a [CLA (Contributor License Agreement)](https://signal.org/cla/) is required for all contributions.

## Code Formatting and Acknowledgments

You can run the styler on the entire project by running:

```shell
just format-all
```

You can run more extensive tests as well as linters and clippy by running:

```shell
just check-pre-commit
```

When making a PR that adjusts dependencies, you'll need to regenerate our acknowledgments files. See [``acknowledgments/README.md``](acknowledgments/).

# Legal things
## Cryptography Notice

This distribution includes cryptographic software. The country in which you currently reside may have restrictions on
the import, possession, use, and/or re-export to another country, of encryption software.  BEFORE using any encryption
software, please check your country's laws, regulations and policies concerning the import, possession, or use, and
re-export of encryption software, to see if this is permitted.  See <http://www.wassenaar.org/> for more information.

The U.S. Government Department of Commerce, Bureau of Industry and Security (BIS), has classified this software as
Export Commodity Control Number (ECCN) 5D002.C.1, which includes information security software using or performing
cryptographic functions with asymmetric algorithms.  The form and manner of this distribution makes it eligible for
export under the License Exception ENC Technology Software Unrestricted (TSU) exception (see the BIS Export
Administration Regulations, Section 740.13) for both object code and source code.

## License

Copyright 2020-2026 Signal Messenger, LLC

Licensed under the GNU AGPLv3: https://www.gnu.org/licenses/agpl-3.0.html
