// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  MemoryStore,
  parseFingerprints,
  uriParams,
  classicalFingerprint,
} from '../index.ts';
import { manager, send } from './support.ts';

describe('Identity verification', () => {
  it('exports independent public key copies without serializing secrets', () => {
    const a = manager('a@test'),
      fp = a.fingerprint();
    const pub = a.publicIdentity();
    assert.equal(classicalFingerprint(pub.classical.slice(1)), fp.classical);
    pub.postQuantum.fill(0);
    assert.deepEqual(a.fingerprint(), fp);
    assert.ok(!JSON.stringify(a).includes('secret'));
  });

  it('prefers the explicit PQ identity in dual-mode XMPP URIs regardless of order', () => {
    const a = manager('a@test'),
      fp = a.fingerprint();
    const classic = 'omemo-sid-' + fp.deviceId + '=' + '11'.repeat(32);
    for (const params of [
      classic + ';' + uriParams(fp, true),
      uriParams(fp, true) + '&' + classic,
    ]) {
      assert.deepEqual(parseFingerprints('xmpp:a@test?' + params), [fp]);
      assert.deepEqual(
        parseFingerprints(params.replace(fp.classical.slice(2), 'bad')),
        []
      );
    }
  });

  it('limits identities and hybrid parameters independently', () => {
    const ids = Array.from({ length: 65 }, (_, i) => i + 1);
    const parts = ids
      .map((i) => 'omemo-pq-hfp-' + i + '=' + 'ab'.repeat(64))
      .concat(ids.map((i) => 'omemo-sid-' + i + '=' + 'cd'.repeat(32)));
    const parsed = parseFingerprints(parts.join(';'));
    assert.equal(parsed.length, 64);
    assert.equal(parsed[63].hybrid, 'ab'.repeat(64));
  });

  it('requires both signatures and an independent hybrid before trusting a bundle', () => {
    const a = manager('a@test', { trustOnFirstUse: false }),
      b = manager('b@test');
    const bundle = b.bundle(),
      fp = b.fingerprint();
    for (const tag of ['pq-sig', 'ik-sig']) {
      const bad = bundle.replace(
        new RegExp('<' + tag + '>(.)'),
        (_, c) => '<' + tag + '>' + (c === 'A' ? 'B' : 'A')
      );
      assert.throws(() => a.verifyHybrid('b@test', bad, fp.hybrid));
    }
    assert.throws(() => a.verifyHybrid('b@test', bundle, 'bad'));
    assert.deepEqual(a.identities('b@test'), []);
    a.verifyHybrid('b@test', bundle, fp.hybrid);
    a.buildSession(b.address, bundle);
    assert.equal(a.sessions('b@test')[0].trust, 'verified');
    a.setTrust('b@test', fp.classical, 'verifiedX509');
    a.verifyFingerprint('b@test', fp);
    a.verifyHybrid('b@test', bundle, fp.hybrid);
    assert.equal(a.sessions('b@test')[0].trust, 'verifiedX509');
  });

  it('does not extend verified trust to another device or accept a reused ID', () => {
    const a = manager('a@test'),
      b = manager('b@test', { deviceId: 1 }),
      c = manager('b@test', { deviceId: 2 });
    a.buildSession(b.address, b.bundle());
    assert.throws(() =>
      a.verifyFingerprint('b@test', {
        ...b.fingerprint(),
        hybrid: c.fingerprint().hybrid,
      })
    );
    a.verifyFingerprint('b@test', b.fingerprint());
    assert.throws(
      () => a.buildSession(b.address, c.bundle()),
      /IdentityChanged/
    );
    a.buildSession(c.address, c.bundle());
    assert.equal(a.sessions('b@test')[1].trust, 'undecided');
    a.registerDevices('b@test', [2]);
    assert.throws(() => send(a, c), /NoRecipient/);
  });

  it('repairs an absent legacy pin without replacing a key or changing trust', () => {
    const store = new MemoryStore(),
      a = manager('a@test'),
      b = manager('b@test', { store });
    a.buildSession(b.address, b.bundle());
    b.decrypt(send(a, b));
    a.decrypt(send(b, a));
    const peer = store.load('peer/a@test') as {
      identities: Record<string, { pin: Uint8Array }>;
    };
    peer.identities[a.fingerprint().classical].pin = new Uint8Array();
    store.commit(new Map([['peer/a@test', peer]]));
    assert.equal(b.identities('a@test')[0].hybrid, '');
    assert.ok(b.decrypt(send(a, b)).pqPinMissing);
    assert.throws(() => b.verifyFingerprint('a@test', a.fingerprint()));
    assert.throws(() =>
      b.reconcilePin(a.address, manager('other@test').bundle())
    );
    b.reconcilePin(a.address, a.bundle());
    assert.equal(b.decrypt(send(a, b)).pqPinMissing, false);
    assert.equal(b.sessions('a@test')[0].trust, 'trusted');
  });
});

describe('Monocles hybrid fingerprint', () => {
  it('matches the shared Rust and Go known answer', () => {
    const fp = manager('a@test').hybridFingerprint(
      Buffer.alloc(32, 0x11),
      Buffer.alloc(2592, 0x22)
    );
    assert.equal(
      fp,
      '6b6ea370b7cbc0078f992487b235ab384a7f272b232e508a2d27da9b42f1def7f2def0daffbdfd91a33065c1e383473a1eacce6e5709833d286c5e399e19c77a'
    );
  });
});
