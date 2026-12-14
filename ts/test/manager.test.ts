// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { MemoryStore } from '../index.ts';
import { manager, pair, send } from './support.ts';

describe('Session lifecycle', () => {
  it('rejects malformed owners before writing device state', () => {
    const store = new MemoryStore();
    for (const jid of ['@test', 'a@', 'a@b@test', 'a\ud800@test']) {
      assert.throws(() => manager(jid, { store }), /InvalidAddress/);
    }
    assert.equal(store.load('local'), undefined);
  });

  it('only completes a new handshake once, even with multiple in-flight prekeys', () => {
    const store = new MemoryStore(),
      a = manager('a@test'),
      b = manager('b@test', { store });
    a.buildSession(b.address, b.bundle());
    const first = send(a, b),
      second = send(a, b);
    assert.ok(b.decrypt(first).completionDue);

    const restored = manager('b@test', { store });
    assert.deepEqual(restored.address, b.address);
    assert.throws(() => manager('wrong@test', { store }));
    const next = restored.decrypt(second);
    assert.ok(next.preKey && !next.completionDue);
    const ack = a.decrypt({
      from: 'b@test',
      xml: restored.encryptKeyTransport(a.address),
    });
    assert.equal(ack.content.body, undefined);
    assert.equal(restored.decrypt(send(a, restored)).preKey, false);
  });

  it('sends a completion to an unlisted device without opening regular sends', () => {
    const { a, b } = pair();
    b.registerDevices('a@test', []);
    assert.throws(() => send(b, a), /NoRecipient/);
    a.decrypt({ from: 'b@test', xml: b.encryptKeyTransport(a.address) });
    b.setTrust('a@test', a.fingerprint().classical, 'compromised');
    assert.throws(() => b.encryptKeyTransport(a.address));
    assert.throws(() => b.decrypt(send(a, b)));
  });

  it('requests one heartbeat per ratchet chain', () => {
    const { a, b } = pair();
    let count = 0;
    for (let i = 0; i < 60; i++)
      if (b.decrypt(send(a, b)).heartbeatDue) count++;
    assert.equal(count, 1);
  });

  it('keeps the session established during an outstanding bundle fetch', () => {
    const a = manager('a@test'),
      b = manager('b@test');
    const bundle = b.bundle();
    a.registerDevices('b@test', [b.address.id]);
    b.buildSession(a.address, a.bundle());
    a.decrypt(send(b, a));
    a.ensureSession(b.address, bundle);
    assert.equal(b.decrypt(send(a, b)).preKey, false);
  });
});
