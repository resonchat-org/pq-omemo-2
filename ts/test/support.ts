// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { Manager, MemoryStore, type Config } from '../index.ts';

export function manager(
  jid: string,
  options: Partial<Omit<Config, 'jid' | 'library'>> = {}
) {
  return new Manager({
    jid,
    store: new MemoryStore(),
    trustOnFirstUse: true,
    pool: { ec: 3, kem: 2 },
    ...options,
  });
}

export function send(a: Manager, b: Manager, body = 'hello') {
  return {
    from: a.address.jid,
    xml: a.encrypt({ to: b.address.jid, content: { body } }),
  };
}

export function pair() {
  const a = manager('a@test'),
    b = manager('b@test');
  a.buildSession(b.address, b.bundle());
  b.decrypt(send(a, b));
  a.decrypt({ from: b.address.jid, xml: b.encryptKeyTransport(a.address) });
  return { a, b };
}
