// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { MemoryStore } from '../index.ts';
import { parseMessage } from '../wire.ts';
import { manager, send } from './support.ts';

const room = 'room@muc.example';

describe('Chat routing', () => {
  it('delivers a sent carbon to a sibling using the original destination', () => {
    const a = manager('a@test', { deviceId: 1 }),
      sibling = manager('a@test', { deviceId: 2 }),
      b = manager('b@test', { deviceId: 2 });
    a.buildSession(b.address, b.bundle());
    a.buildSession(sibling.address, sibling.bundle());
    const input = send(a, b);
    assert.equal(b.decrypt(input).content.body, 'hello');
    assert.throws(() => sibling.decrypt(input));
    assert.equal(
      sibling.decrypt({ ...input, to: b.address.jid }).content.body,
      'hello'
    );
    assert.equal(a.decrypt({ ...input, to: b.address.jid }).reflected, true);
  });

  it('persists a normalized group roster and scopes overrides to one message', () => {
    const store = new MemoryStore(),
      a = manager('a@test', { store }),
      b = manager('b@test'),
      c = manager('c@test');
    a.setGroupMembers(room, ['C@test', 'b@test/mobile', 'c@test/home']);
    for (const peer of [b, c]) a.buildSession(peer.address, peer.bundle());
    const restored = manager('a@test', { store });
    assert.deepEqual(restored.groupMembers(room), ['b@test', 'c@test']);
    const content = {
      extra: [
        '<reactions xmlns="urn:xmpp:reactions:0" id="m"><reaction>💬</reaction></reactions>',
      ],
    };
    const one = restored.encrypt({ to: room, recipients: ['c@test'], content });
    assert.deepEqual(
      parseMessage(one).blocks.map((b) => b.jid),
      ['c@test']
    );
    const xml = restored.encrypt({ to: room, content });
    for (const peer of [b, c])
      assert.deepEqual(
        peer.decrypt({ from: 'a@test', to: room, xml }).content,
        content
      );
  });

  it('requires a remote wrap for a populated roster and honors explicit overrides', () => {
    const a = manager('a@test', { deviceId: 1 }),
      b = manager('b@test'),
      own = manager('a@test', { deviceId: 2 });
    const out = { to: room, content: { body: 'room' } };
    a.buildSession(own.address, own.bundle());
    const members = ['b@test', 'missing@test'];
    a.setGroupMembers(room, members);
    assert.throws(() => a.encrypt({ ...out, allowEmpty: true }), /NoRecipient/);
    a.buildSession(b.address, b.bundle());
    assert.throws(
      () => a.encrypt({ ...out, recipients: members }),
      /NoRecipient/
    );
    const xml = a.encrypt(out);
    assert.equal(
      b.decrypt({ from: 'a@test', to: room, xml }).content.body,
      'room'
    );
  });

  it('distinguishes empty rosters, local reflections and unreachable remote owners', () => {
    const a = manager('a@test'),
      b = manager('b@test');
    const out = { to: room, content: { body: 'local' } };
    assert.equal(a.groupMembers(room), undefined);
    assert.throws(() => a.encrypt(out), /NoRecipient/);
    a.setGroupMembers(room, []);
    assert.throws(
      () => a.encrypt({ ...out, recipients: ['a@test'] }),
      /NoRecipient/
    );
    for (const to of ['a@test', room]) {
      const xml = a.encrypt({ ...out, to });
      const input = { from: 'a@test', to, xml };
      assert.equal(parseMessage(xml).blocks.length, 0);
      assert.ok(a.decrypt(input).reflected);
      assert.throws(() => b.decrypt(input), /NotForDevice/);
    }
    a.buildSession(b.address, b.bundle());
    assert.throws(
      () =>
        a.encrypt({
          ...out,
          allowEmpty: true,
          recipients: ['b@test', 'missing@test'],
        }),
      /NoRecipient/
    );
  });
});
