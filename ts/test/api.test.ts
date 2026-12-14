// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as api from '@resonchat/pq-omemo-2';
import { manager } from './support.ts';

describe('Public API', () => {
  it('keeps the transport codecs and native bridge internal', async () => {
    assert.deepEqual(Object.keys(api).sort(), [
      'Manager',
      'MemoryStore',
      'PQError',
      'bundlesNode',
      'canSend',
      'classicalFingerprint',
      'deviceListXML',
      'devicesNode',
      'emeName',
      'fallbackBody',
      'namespace',
      'parseDeviceList',
      'parseFingerprints',
      'uriParams',
    ]);
    for (const path of [
      'manager.ts',
      'native.ts',
      'platform.ts',
      'wire.ts',
      'web/bridge.js',
    ]) {
      await assert.rejects(import('@resonchat/pq-omemo-2/' + path));
    }
  });

  it('does not expose storage, native calls or key material to JavaScript', () => {
    const client = manager('a@test');
    for (const key of [
      'read',
      'input',
      'call',
      'invoke',
      'prekeys',
      'secret',
      'store',
      'pool',
      'tofu',
    ]) {
      assert.equal(key in client, false, key);
    }
    assert.equal(
      Reflect.set(client, 'address', { jid: 'other@test', id: 1 }),
      false
    );
    assert.equal(client.address.jid, 'a@test');
  });
});
