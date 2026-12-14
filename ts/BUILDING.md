# TypeScript binding

Run these commands in `ts/` with pnpm, Node.js 24, rustup and protoc. Install the
package dependencies first. Each build uses `ts/rust` and the shared Rust crates.

The store owns persistence. Return independent copies of structured records and
preserve nested Uint8Array values. Commit all updates and deletions atomically.

## Node.js and Bun

```sh
pnpm run build:native
pnpm test
pnpm pack
```

The native package uses Node-API and loads `native/<platform>-<arch>/omemo_pq.node`
relative to its entry point. Build a tarball on each target platform with a
compatible system C library. Installing the tarball requires no Rust toolchain.
The optional `library` override takes an absolute path to the TS bridge.

## Browser

Install wasm-pack and the pinned toolchain's `wasm32-unknown-unknown` target.
The browser package has no native dependencies. The interoperability test
also requires the native build above.

```sh
pnpm run build:wasm
pnpm run test:wasm
cd browser
pnpm pack
```

Install the resulting web tarball in the web app. Use a browser with Web Crypto
and the Uint8Array base64 and hex codecs. Initialize once per worker.

```ts
import { initWasm, Manager, MemoryStore } from '@resonchat/pq-omemo-2-web';

await initWasm();
const client = new Manager({ jid: 'alice@example.org', store: new MemoryStore() });
```

If the bundler relocates assets, serve `browser/web/bridge_bg.wasm` with MIME type
`application/wasm` and pass its URL to `initWasm`. Use a persistent store for real
devices. The in-memory example loses the device identity on reload.
