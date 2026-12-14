// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { deviceListXML, parseDeviceList } from '../index.ts';
import { envelope, openEnvelope, messageXML, parseMessage } from '../wire.ts';

describe('Wire format', () => {
  it('rejects ambiguous PEP and message XML', () => {
    assert.throws(() =>
      parseDeviceList(deviceListXML([1, 2]).replace('id="2"', 'id="1"'))
    );
    assert.throws(() =>
      parseDeviceList('<!DOCTYPE devices>' + deviceListXML([]))
    );
    assert.throws(() =>
      parseMessage(
        '<encrypted xmlns="urn:monocles:omemo-pq:1"><header sid="1"/><header sid="2"/></encrypted>'
      )
    );
  });

  it('rejects a message that would exceed the XML limit after base64 encoding', () => {
    assert.throws(
      () =>
        messageXML({
          sid: 1,
          blocks: [],
          payload: new Uint8Array(12 * 1024 * 1024),
          commit: new Uint8Array(64),
        }),
      /MessageTooLarge/
    );
  });

  it('never silently replaces invalid Unicode during serialization', () => {
    assert.throws(() => envelope('a@test', 'b@test', { body: 'a\ud800b' }, 0));
    assert.throws(() => envelope('a@test', 'b@test', { body: 'a\0b' }, 0));
  });

  it('preserves inherited namespaces, mixed content and metadata-only messages', () => {
    const now = Date.now();
    const data = Buffer.from(
      `<envelope xmlns="urn:xmpp:sce:1" xmlns:r="urn:xmpp:reply:0"><content xmlns:h="urn:xmpp:hints"><h:store/><r:reply>before<r:x/>after</r:reply></content><time stamp="${new Date(now).toISOString()}"/><from jid="a@test"/><to jid="b@test"/></envelope>`
    );
    const content = openEnvelope(data, 'a@test', 'b@test', now);
    assert.equal(content.body, undefined);
    assert.equal(content.extra?.length, 1);
    assert.match(content.extra![0], /xmlns:r="urn:xmpp:reply:0"/);
    assert.match(content.extra![0], /before<r:x\/>after/);
    assert.deepEqual(
      openEnvelope(
        envelope('a@test', 'b@test', content, now),
        'a@test',
        'b@test',
        now
      ),
      content
    );
  });

  it('round-trips multilingual content in padded buckets and rejects unsafe extensions', () => {
    const content = {
      body: '<hello> & 🌍',
      language: 'en',
      extra: ['<reply xmlns="urn:xmpp:reply:0" id="1"/>'],
    };
    const data = envelope('a@test', 'b@test', content, 0);
    assert.equal(data.length % 256, 0);
    assert.deepEqual(openEnvelope(data, 'a@test', 'b@test', 0), content);
    for (const raw of [
      '<x/>',
      '<x xmlns="a"/><x xmlns="b"/>',
      '<store xmlns="urn:xmpp:hints"/>',
      '<body xmlns="jabber:client">hidden</body>',
    ]) {
      assert.throws(() => envelope('a@test', 'b@test', { extra: [raw] }, 0));
    }
  });

  it('checks archived messages against trusted delay time and rejects invalid dates', () => {
    const day = 86400000,
      stamp = Date.UTC(2026, 1, 28);
    const xml = envelope('a@test', 'b@test', { body: 'past' }, stamp);
    assert.throws(() =>
      openEnvelope(xml, 'a@test', 'b@test', stamp + 10 * day)
    );
    assert.throws(() =>
      openEnvelope(xml, 'a@test', 'b@test', stamp - 10 * day, stamp)
    );
    assert.equal(
      openEnvelope(xml, 'a@test', 'b@test', stamp + 10 * day, stamp).body,
      'past'
    );
    assert.throws(() =>
      openEnvelope(
        Buffer.from(new TextDecoder().decode(xml).replace('02-28', '02-30')),
        'a@test',
        'b@test',
        stamp
      )
    );
  });
});

describe('Per-owner device limits', () => {
  it('applies the 128-key limit independently to each recipient block', () => {
    const ids = Array.from({ length: 128 }, (_, i) => i + 1);
    assert.deepEqual(parseDeviceList(deviceListXML(ids)), ids);
    assert.throws(() => deviceListXML([...ids, 129]));
    const keys = ids.map((id) => `<key rid="${id}">AA==</key>`).join('');
    const xml = `<encrypted xmlns="urn:monocles:omemo-pq:1"><header sid="1"><keys jid="b@test">${keys}</keys><keys jid="c@test">${keys}</keys></header><payload>${Buffer.alloc(16).toString('base64')}</payload><commit>${Buffer.alloc(64).toString('base64')}</commit></encrypted>`;
    assert.equal(parseMessage(xml).blocks.length, 2);
    const capped = parseMessage(
      xml.replace('</keys>', '<key rid="129">AA==</key></keys>')
    );
    assert.deepEqual(
      capped.blocks.map((b) => b.keys.length),
      [128, 128]
    );
  });
});
