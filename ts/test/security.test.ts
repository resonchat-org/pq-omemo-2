// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { MemoryStore } from '../index.ts';
import { messageXML, parseMessage } from '../wire.ts';
import { manager, pair, send } from './support.ts';

describe('Authentication and rollback', () => {
  it('binds a handshake to all KEX entries and the sender before consuming prekeys', () => {
    const a = manager('a@test'),
      b = manager('b@test');
    const original = b.bundle();
    a.buildSession(b.address, original);
    const input = send(a, b);
    assert.throws(
      () => b.decrypt({ ...input, from: 'other@test' }),
      /Signature/
    );
    const msg = parseMessage(input.xml);
    msg.blocks.push({ jid: 'other@test', keys: msg.blocks[0].keys });
    assert.throws(
      () => b.decrypt({ ...input, xml: messageXML(msg) }),
      /Signature/
    );
    const missing = input.xml.replace(/<pq-auth>.*?<\/pq-auth>/, '<pq-auth/>');
    assert.throws(() => b.decrypt({ ...input, xml: missing }), /Signature/);
    const tampered = parseMessage(input.xml);
    tampered.commit[0] ^= 1;
    assert.throws(() => b.decrypt({ ...input, xml: messageXML(tampered) }));
    assert.equal(b.bundle(), original);
    assert.deepEqual(b.sessions('a@test'), []);
    assert.equal(b.decrypt(input).content.body, 'hello');
    assert.throws(() => b.decrypt(input));
  });

  it('counts malformed local candidates against the cap and retains skipped keys', () => {
    const { a, b } = pair();
    const x = send(a, b, 'x'),
      y = send(a, b, 'y');
    const wrong = parseMessage(x.xml).blocks[0].keys[0];
    const junk = { rid: b.address.id, kex: true, data: Uint8Array.of(1) };
    function attempt(count: number) {
      const msg = parseMessage(y.xml);
      msg.blocks[0].keys.unshift(wrong, ...Array(count).fill(junk));
      const xml = messageXML(msg).replace('</header>', '<pq-auth/></header>');
      return b.decrypt({ ...y, xml });
    }
    assert.throws(() => attempt(7));
    assert.equal(attempt(6).content.body, 'y');
    assert.equal(b.decrypt(x).content.body, 'x');
  });

  it('commits all sending chains together and retries a failed receive commit', () => {
    const store = new MemoryStore(),
      remote = new MemoryStore();
    const a = manager('a@test', { store }),
      b = manager('b@test', { store: remote }),
      c = manager('c@test');
    for (const peer of [b, c]) a.buildSession(peer.address, peer.bundle());
    const out = {
      to: 'room@test',
      recipients: ['b@test', 'c@test'],
      content: { body: 'saved' },
    };
    const commit = store.commit;
    store.commit = (changes) => {
      assert.equal(changes.size, 2);
      throw Error('disk full');
    };
    assert.throws(() => a.encrypt(out), /disk full/);
    store.commit = commit;
    const input = { xml: a.encrypt(out), from: 'a@test', to: out.to };
    const save = remote.commit;
    remote.commit = () => {
      throw Error('disk full');
    };
    assert.throws(() => b.decrypt(input), /disk full/);
    remote.commit = save;
    assert.equal(b.decrypt(input).content.body, 'saved');
    assert.equal(c.decrypt(input).content.body, 'saved');
  });
});

describe('Mixed established and new sessions', () => {
  it('requires the handshake proof only for the local device that needs it', () => {
    const { a, b } = pair();
    const c = manager('c@test');
    a.buildSession(c.address, c.bundle());
    const to = 'room@test';
    const xml = a.encrypt({
      to,
      recipients: ['b@test', 'c@test'],
      content: { body: 'mixed' },
    });
    const input = {
      to,
      from: 'a@test',
      xml: xml.replace(/<pq-auth>.*?<\/pq-auth>/, '<pq-auth/>'),
    };
    assert.equal(b.decrypt(input).content.body, 'mixed');
    assert.throws(() => c.decrypt(input), /Signature/);
    assert.equal(c.decrypt({ ...input, xml }).content.body, 'mixed');
  });
});

describe('Receive limits', () => {
  it('ignores a bare header but rejects a partially stripped payload', () => {
    const a = manager('a@test'),
      b = manager('b@test');
    a.buildSession(b.address, b.bundle());
    const input = send(a, b);
    const stripped = input.xml.replace(/<payload>.*?<\/payload>/, '');
    assert.throws(() => b.decrypt({ ...input, xml: stripped }));
    const empty = b.decrypt({
      ...input,
      xml: stripped.replace(/<commit>.*?<\/commit>/, ''),
    });
    assert.ok(empty.noPayload && !empty.completionDue && !empty.preKey);
    assert.equal(b.decrypt(input).content.body, 'hello');
  });

  it('excludes overflow from local candidates but includes it in handshake verification', () => {
    const a = manager('a@test'),
      b = manager('b@test', { deviceId: 2 });
    a.buildSession(b.address, b.bundle());
    const input = send(a, b);
    const filler = '<key rid="42">AQ==</key>'.repeat(128);
    const late = input.xml.replace('<key rid=', filler + '<key rid=');
    assert.throws(() => b.decrypt({ ...input, xml: late }), /NotForDevice/);
    const padded = input.xml.replace('</keys>', filler + '</keys>');
    const changed = padded.replace(
      '</keys>',
      '<key rid="42" kex="true">AQ==</key></keys>'
    );
    assert.throws(() => b.decrypt({ ...input, xml: changed }), /Signature/);
    assert.equal(b.decrypt({ ...input, xml: padded }).content.body, 'hello');
  });
});
