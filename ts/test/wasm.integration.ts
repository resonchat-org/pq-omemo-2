// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as nativeApi from '../index.ts';
import * as webApi from '../wasm.ts';
import { manager, send } from './support.ts';

const { initWasm, Manager, MemoryStore } = webApi;

describe('WebAssembly', () => {
  it('only adds explicit initialization to the native API', () => {
    assert.deepEqual(
      Object.keys(webApi).sort(),
      [...Object.keys(nativeApi), 'initWasm'].sort()
    );
  });

  it('initializes explicitly and exchanges messages with the native binding', async () => {
    const config = {
      jid: 'web@test',
      store: new MemoryStore(),
      trustOnFirstUse: true,
      pool: { ec: 2, kem: 2 },
    };
    assert.throws(() => new Manager(config), /WasmNotInitialized/);
    const bytes = readFileSync(
      new URL('../web/bridge_bg.wasm', import.meta.url)
    );
    await assert.rejects(initWasm(new ArrayBuffer(0)));
    await Promise.all([initWasm(bytes), initWasm(bytes)]);
    const web = new Manager(config);
    const native = manager('native@test');
    web.buildSession(native.address, native.bundle());
    assert.equal(
      native.decrypt(send(web, native, 'hello 🌍')).content.body,
      'hello 🌍'
    );
    assert.equal(
      new Manager(config).decrypt(send(native, web, 'reply')).content.body,
      'reply'
    );
    assert.equal(
      web.identities(native.address.jid)[0].classical,
      native.fingerprint().classical
    );
  });
});
