// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { MemoryStore } from '../index.ts';
import { bundleXML, parseMessage, parseBundle } from '../wire.ts';
import { manager, send } from './support.ts';

describe('Device and prekey inventory', () => {
  it('reserves occupied IDs and reports a missing local announcement', () => {
    assert.throws(
      () => manager('a@test', { deviceId: 9, reservedDeviceIds: [9] }),
      /DeviceIDInUse/
    );
    const a = manager('a@test', { deviceId: 2 });
    assert.deepEqual(a.registerDevices('a@test', [1]), {
      needSession: [1],
      ownMissing: true,
    });
    assert.deepEqual(a.registerDevices('a@test', [1, 2]), {
      needSession: [1],
      ownMissing: false,
    });
  });

  it('retains trust when deleting a session and retries discovery after restart', () => {
    const store = new MemoryStore(),
      a = manager('a@test', { store });
    const b = manager('b@test', { deviceId: 1 }),
      c = manager('b@test', { deviceId: 2 });
    a.registerDevices('b@test', [1, 2]);
    a.buildSession(b.address, b.bundle());
    a.buildSession(c.address, c.bundle());
    a.registerDevices('b@test', [1]);
    assert.deepEqual(
      a.sessions('b@test').map((s) => s.active),
      [true, false]
    );
    a.deleteSession(b.address);
    const restored = manager('a@test', { store });
    assert.deepEqual(restored.devicesWithoutSessions('b@test'), [1]);
    assert.equal(restored.identities('b@test').length, 2);
    assert.equal(restored.sessions('b@test').length, 1);
    restored.registerDevices('b@test', [1, 2]);
    assert.equal(parseMessage(send(restored, c).xml).blocks[0].keys[0].rid, 2);
  });

  it('repairs malformed or obsolete PEP data without accepting it as a peer bundle', () => {
    const a = manager('a@test');
    const current = a.bundle();
    for (const xml of ['<broken', current.replace('rev="4"', 'rev="3"')]) {
      assert.throws(() => a.verifyBundle(xml));
      assert.equal(a.bundleToPublish(xml), current);
    }
  });

  it('ignores EC pool order, preserves signed KEM order and replenishes consumed keys', () => {
    const a = manager('a@test'),
      b = manager('b@test');
    const original = b.bundleToPublish()!;
    const keys = parseBundle(original);
    keys.ec.reverse();
    assert.equal(b.bundleToPublish(bundleXML(keys)), undefined);
    keys.one_time.reverse();
    assert.equal(b.bundleToPublish(bundleXML(keys)), original);
    assert.throws(() => a.verifyBundle(bundleXML(keys)));
    a.buildSession(b.address, original);
    assert.ok(b.decrypt(send(a, b)).republishBundle);
    const updated = b.bundleToPublish(original)!;
    const next = parseBundle(updated);
    assert.equal(next.ec.length, 3);
    assert.equal(next.one_time.length, 2);
    assert.equal(
      next.ec.filter((k) => keys.ec.some((old) => old.id === k.id)).length,
      2
    );
    assert.equal(a.verifyBundle(updated), b.fingerprint().hybrid);
  });

  it('requires opt-in from both peers for a missing one-time EC key', () => {
    const store = new MemoryStore(),
      b = manager('b@test', {
        store,
        allowMissingPreKey: true,
        pool: { ec: 0, kem: 1 },
      });
    const bundle = b.bundle();
    assert.throws(() => manager('a@test').buildSession(b.address, bundle));
    const a = manager('a@test', { allowMissingPreKey: true });
    a.buildSession(b.address, bundle);
    const input = send(a, b);
    assert.throws(() => manager('b@test', { store }).decrypt(input));
    assert.ok(b.decrypt(input).completionDue);
  });

  it('accepts delayed traffic after rotation but remembers last-resort replay after deletion', () => {
    const store = new MemoryStore(),
      options = { store, allowMissingPreKey: true, pool: { ec: 0, kem: 0 } };
    const a = manager('a@test', { allowMissingPreKey: true }),
      b = manager('b@test', options);
    const old = b.bundle();
    a.buildSession(b.address, old);
    const input = { ...send(a, b), stamp: Date.now() };
    const clock = Date.now;
    try {
      Date.now = () => input.stamp + 31 * 86400000;
      assert.notEqual(parseBundle(b.bundle()).kem.id, parseBundle(old).kem.id);
      assert.equal(b.decrypt(input).content.body, 'hello');
      b.deleteSession(a.address);
      assert.throws(
        () => manager('b@test', options).decrypt(input),
        /ReusedBaseKey/
      );
    } finally {
      Date.now = clock;
    }
  });
});

describe('Stale device discovery', () => {
  it('keeps fresh siblings usable and refuses to silently omit an entire owner', () => {
    const a = manager('a@test', { deviceId: 1 }),
      old = manager('b@test', { deviceId: 2 }),
      own = manager('a@test', { deviceId: 3 });
    for (const peer of [old, own]) a.buildSession(peer.address, peer.bundle());
    const clock = Date.now;
    try {
      const later = clock() + 31 * 86400000;
      Date.now = () => later;
      assert.deepEqual(a.devicesWithoutSessions('b@test'), [2]);
      const fresh = manager('b@test', { deviceId: 4 }),
        other = manager('c@test');
      a.buildSession(other.address, other.bundle());
      assert.throws(
        () =>
          a.encrypt({
            to: 'room@test',
            recipients: ['c@test', 'b@test'],
            content: { body: 'room' },
          }),
        /SessionNotFound/
      );
      a.buildSession(fresh.address, fresh.bundle());
      const input = send(a, fresh);
      assert.deepEqual(
        parseMessage(input.xml).blocks.map((b) => b.keys.map((k) => k.rid)),
        [[4]]
      );
      assert.equal(fresh.decrypt(input).content.body, 'hello');
    } finally {
      Date.now = clock;
    }
  });
});
