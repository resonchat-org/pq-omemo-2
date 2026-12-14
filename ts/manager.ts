// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { randomInt, fromHex } from './bytes.ts';
import type { Store, Changes } from './store.ts';
import { check, PQError } from './errors.ts';
import {
  bare,
  device,
  validate,
  maxDevices,
  parseMessage,
  messageXML,
  parseBundle,
  bundleXML,
  envelope,
  openEnvelope,
  type Content,
  type Key,
  type Bundle,
  type Signature,
  type Message,
  type Transcript,
} from './wire.ts';
import {
  classicalFingerprint as classical,
  type Fingerprint,
} from './fingerprint.ts';

type Bytes = Uint8Array;

export interface Address {
  jid: string;
  id: number;
}

export interface Config {
  jid: string;
  store: Store;
  deviceId?: number;
  reservedDeviceIds?: number[];
  trustOnFirstUse?: boolean;
  /** Compatibility only. KEM is still mandatory. */
  allowMissingPreKey?: boolean;
  pool?: { ec: number; kem: number };
}

const trustLevels = [
  'undecided',
  'untrusted',
  'trusted',
  'verified',
  'verifiedX509',
  'compromised',
] as const;
export type Trust = (typeof trustLevels)[number];

export const canSend = (trust: Trust) =>
  trust === 'trusted' || trust === 'verified' || trust === 'verifiedX509';

export interface Session extends Fingerprint {
  active: boolean;
  usable: boolean;
  trust: Trust;
}

export interface Outgoing {
  to: string;
  /** Override the room roster and require every named remote owner. */
  recipients?: string[];
  /** Permit a self-only audience. Named remote owners still require a session. */
  allowEmpty?: boolean;
  content: Content;
}

export interface Incoming {
  from: string;
  to?: string;
  xml: string;
  /** Trusted archive timestamp in milliseconds. Defaults to the live clock. */
  stamp?: number;
}

export interface Decrypted {
  sender: Address;
  content: Content;
  trust: Trust;
  fingerprint: string;
  /** A local echo has no authenticated content. */
  reflected: boolean;
  /** A header alone has no authenticated content and needs no reply. */
  noPayload: boolean;
  pqPinMissing: boolean;
  preKey: boolean;
  completionDue: boolean;
  heartbeatDue: boolean;
  republishBundle: boolean;
  /** Outer key-block metadata. Apply the application's own membership checks. */
  owners: string[];
}

type Keys = { Classical: Bytes; PQ: Bytes };
type Identity = { pin?: Bytes; trust: Trust };
type Peer = {
  devices: Record<number, string>;
  identities: Record<string, Identity>;
  announced?: number[];
};

type Use = { KEM: number; Signed: number; Base: Bytes };
type Inventory = {
  dirty?: boolean;
  seq: { signed: number; ec: number; kem: number };
  rotated: number;
  archive: { at: number; signed: number; kem: number }[];
  bundle: Bundle;
};

type Prekey = {
  Identity: Bytes;
  Signed: number;
  EC: number | null;
  KEM: number | null;
};

type Received = {
  Session: Bytes;
  Plain: Bytes;
  Identity: Bytes;
  Consumed?: number | null;
  Use?: Use | null;
  Counter?: number;
  Ratchet?: Bytes;
};

type Sent = {
  Payload: Bytes;
  Commit: Bytes;
  Signature?: Signature;
  Messages: ({ Session: Bytes; Data: Bytes; KEX: boolean } | null)[];
};

const day = 86400000;
const addr = (a: Address) => ({ JID: bare(a.jid), ID: device(a.id) });
const session = (a: Address) => 'session/' + bare(a.jid) + '/' + device(a.id);
const key = (kind: string, id: number) => 'key/' + kind + '/' + id;
const same = (a: Bytes, b: Bytes) =>
  a.length === b.length && a.every((value, i) => value === b[i]);
const transcript = ({ signed, kem, one_time }: Bundle): Transcript => ({
  signed,
  kem,
  one_time,
});

function activeDevices(peer: Peer) {
  return peer.announced ?? Object.keys(peer.devices).map(Number);
}

function isVerified(trust: Trust) {
  return trust === 'verified' || trust === 'verifiedX509';
}

function checkPin(p: Peer, id: number, fp: string, pin: Bytes) {
  const known = p.devices[id],
    status = p.identities[fp];
  check(!known || known === fp, 'IdentityChanged');
  check(status?.trust !== 'compromised', 'UntrustedIdentity');
  check(!status?.pin?.length || same(pin, status.pin), 'PQIdentityChanged');
}

function selectCandidates(msg: Message, local: Address) {
  const kex: [string, number, Bytes][] = [];
  const indices: number[] = [];
  const candidates: { data: Bytes; index?: number }[] = [];

  // The signature covers all KEX entries, including keys for other devices.
  for (const block of msg.blocks) {
    const addressed = bare(block.jid) === local.jid;
    for (const k of block.keys) {
      if (k.kex) kex.push([block.jid, k.rid, k.data]);
      if (!addressed || k.rid !== local.id || candidates.length >= 8) continue;
      const index = k.kex ? indices.length : undefined;
      if (k.kex) indices.push(kex.length - 1);
      candidates.push({ data: k.data, index });
    }
    for (const key of block.overflowKex ?? [])
      kex.push([block.jid, key.rid, key.data]);
  }

  return { candidates, kex, indices };
}

/** One manager per local device. The caller owns XMPP transport and durable storage. */
export abstract class BaseManager {
  readonly #address: Readonly<Address>;
  readonly #invoke: (request: Record<string, unknown[]>) => unknown;
  readonly #store: Store;
  readonly #secret: Keys;
  readonly #pub: Keys;
  readonly #tofu: boolean;
  readonly #allowMissing: boolean;
  readonly #pool: { ec: number; kem: number };

  /** @internal The entry point supplies the bridge. */
  protected constructor(
    config: Config,
    invoke: (request: Record<string, unknown[]>) => unknown
  ) {
    this.#invoke = invoke;
    this.#store = config.store;
    this.#allowMissing = config.allowMissingPreKey ?? false;
    this.#tofu = config.trustOnFirstUse ?? false;
    this.#pool = { ...(config.pool ?? { ec: 100, kem: 32 }) };
    check(
      [this.#pool.ec, this.#pool.kem].every(
        (n) => Number.isInteger(n) && n >= 0 && n <= 1024
      ) &&
        (this.#pool.ec > 0 || this.#allowMissing),
      'InvalidPool'
    );
    const jid = bare(config.jid);
    const local = this.#read<{ jid: string; id: number; secret: Keys }>(
      'local'
    );
    if (local) {
      check(
        jid === local.jid &&
          (config.deviceId === undefined || config.deviceId === local.id),
        'InvalidStore'
      );
      this.#address = Object.freeze({ jid, id: device(local.id) });
      this.#secret = local.secret;
      this.#pub = this.#call('Public', this.#secret.Classical, this.#secret.PQ);
    } else {
      const reserved = validate(config.reservedDeviceIds ?? []);
      let id = config.deviceId;
      if (id !== undefined)
        check(!reserved.includes(device(id)), 'DeviceIDInUse');
      else
        do {
          id = randomInt(1, 2 ** 31);
        } while (reserved.includes(id));
      this.#address = Object.freeze({ jid, id });
      const pair = this.#call<{ Public: Keys; Secret: Keys }>('Identity');
      this.#secret = pair.Secret;
      this.#pub = pair.Public;
      this.#store.commit(
        new Map([['local', { jid, id, secret: this.#secret }]])
      );
    }
  }

  get address(): Readonly<Address> {
    return this.#address;
  }

  #call<T>(operation: string, ...args: unknown[]): T {
    const result = this.#invoke({ [operation]: args }) as
      { Kind: string } | { Value: T };
    if ('Kind' in result) throw new PQError(result.Kind);
    check(result.Value != null, 'EmptyNativeResult');
    return result.Value;
  }

  #read<T>(k: string): T | undefined {
    const value = this.#store.load(k);
    if (value === undefined) return;
    check(value != null, 'InvalidStore');
    return value as T;
  }

  #peer(jid: string): Peer {
    return this.#read<Peer>('peer/' + jid) ?? { devices: {}, identities: {} };
  }

  #savePeer(jid: string, peer: Peer, changes: Changes = new Map()) {
    changes.set('peer/' + jid, peer);
    this.#store.commit(changes);
  }

  #input(remote: Address) {
    return {
      local: addr(this.#address),
      remote: addr(remote),
      key: this.#secret.Classical,
      session: this.#read<Bytes>(session(remote)) ?? null,
    };
  }

  #remember(p: Peer, a: Address, fp: string, pin: Bytes, changes: Changes) {
    let trust = p.identities[fp]?.trust;
    if (!trust) {
      const autoTrust =
        this.#tofu &&
        !Object.values(p.identities).some((i) => isVerified(i.trust));
      trust = autoTrust ? 'trusted' : 'undecided';
    }
    p.identities[fp] = { pin, trust };
    p.devices[a.id] = fp;
    changes.set('peer/' + a.jid, p);
  }

  publicIdentity() {
    return {
      classical: new Uint8Array(this.#pub.Classical),
      postQuantum: new Uint8Array(this.#pub.PQ),
    };
  }

  hybridFingerprint(identity: Bytes, postQuantum: Bytes) {
    return this.#call<string>('Hybrid', identity, postQuantum);
  }

  fingerprint(): Fingerprint {
    return {
      deviceId: this.#address.id,
      classical: classical(this.#pub.Classical),
      hybrid: this.hybridFingerprint(this.#pub.Classical, this.#pub.PQ),
    };
  }

  identities(owner: string) {
    const entries = Object.entries(this.#peer(bare(owner)).identities).sort(
      ([a], [b]) => a.localeCompare(b)
    );
    if (!entries.length) return [];
    const hybrids = this.#call<(string | null)[]>(
      'Identities',
      ...entries.map(([fp, i]) => [fromHex(fp), i.pin?.length ? i.pin : null])
    );
    check(hybrids.length === entries.length, 'InvalidStore');
    return entries.map(([classical, i], n) => ({
      classical,
      trust: i.trust,
      hybrid: hybrids[n] ?? '',
    }));
  }

  setTrust(owner: string, fp: string, trust: Trust) {
    const jid = bare(owner),
      p = this.#peer(jid);
    check(
      trustLevels.includes(trust) && Object.hasOwn(p.identities, fp),
      'UntrustedIdentity'
    );
    p.identities[fp].trust = trust;
    this.#savePeer(jid, p);
  }

  verifyFingerprint(owner: string, expected: Fingerprint) {
    const jid = bare(owner);
    const p = this.#peer(jid);
    const fp = p.devices[device(expected.deviceId)];
    check(fp && fp === expected.classical.toLowerCase(), 'IdentityChanged');
    const identity = p.identities[fp];
    check(identity.trust !== 'compromised', 'UntrustedIdentity');
    check(identity.pin?.length, 'PQIdentityChanged');
    check(
      this.hybridFingerprint(fromHex(fp), identity.pin) ===
        expected.hybrid.toLowerCase(),
      'PQIdentityChanged'
    );
    if (isVerified(identity.trust)) return;
    identity.trust = 'verified';
    this.#savePeer(jid, p);
  }

  verifyBundle(xml: string) {
    return this.#verifiedHybrid(parseBundle(xml));
  }

  #verifiedHybrid(b: Bundle) {
    return this.#call<string>(
      'VerifyBundle',
      b.identity,
      b.auth.identity,
      b.auth.sig,
      transcript(b)
    );
  }

  /** Only an independently verified hybrid may replace an existing PQ pin. */
  verifyHybrid(owner: string, xml: string, expected: string) {
    const jid = bare(owner),
      b = parseBundle(xml);
    check(
      this.#verifiedHybrid(b) === expected.toLowerCase(),
      'PQIdentityChanged'
    );
    const p = this.#peer(jid),
      fp = classical(b.identity),
      old = p.identities[fp];
    check(old?.trust !== 'compromised', 'UntrustedIdentity');
    const changes: Changes = new Map();
    if (old?.pin && same(old.pin, b.auth.identity)) {
      if (isVerified(old.trust)) return;
    } else {
      for (const [id, known] of Object.entries(p.devices)) {
        if (known === fp)
          this.#dropSession(p, { jid, id: Number(id) }, changes);
      }
    }
    p.identities[fp] = { trust: 'verified', pin: b.auth.identity };
    this.#savePeer(jid, p, changes);
  }

  /** Restore a missing pin without changing trust or replacing a known key. */
  reconcilePin(remote: Address, xml: string) {
    const jid = bare(remote.jid),
      p = this.#peer(jid);
    const fp = p.devices[device(remote.id)];
    check(fp, 'SessionNotFound');
    const b = parseBundle(xml);
    check(fp === classical(b.identity), 'IdentityChanged');
    this.#verifiedHybrid(b);
    checkPin(p, remote.id, fp, b.auth.identity);
    if (p.identities[fp].pin?.length) return;
    p.identities[fp].pin = b.auth.identity;
    this.#savePeer(jid, p);
  }

  bundleToPublish(published?: string) {
    const current = this.bundle();
    if (!published) return current;
    if (current === published) return;

    // Only the comparison copy from our own PEP node is replaceable.
    // A malformed remote bundle must still fail verification.
    let previous: Bundle;
    try {
      previous = parseBundle(published);
    } catch (error) {
      if (error instanceof PQError) return current;
      throw error;
    }

    // Local EC keys are generated in ascending order. KEM order is signed.
    previous.ec.sort((a, b) => a.id - b.id);
    if (current !== bundleXML(previous)) return current;
  }

  bundle() {
    const now = Date.now();
    const changes: Changes = new Map();
    const saved = this.#read<Inventory>('inventory');
    const seq = saved?.seq ?? { signed: 0, ec: 0, kem: 0 };
    const generate = (kind: keyof Inventory['seq'], count: number): Key[] => {
      if (count <= 0) return [];
      const start = seq[kind] + 1;
      check(start + count <= 2 ** 32, 'InvalidStore');
      const keys = this.#call<(Key & { record: Bytes })[]>(
        'Generate',
        kind,
        start,
        count,
        now,
        this.#secret.Classical
      );
      seq[kind] += count;
      return keys.map(({ record, ...pub }) => {
        changes.set(key(kind, pub.id), record);
        return pub;
      });
    };

    const inv: Inventory = saved ?? {
      seq,
      archive: [],
      rotated: now,
      bundle: {
        identity: this.#pub.Classical,
        ec: [],
        one_time: [],
        signed: generate('signed', 1)[0],
        kem: generate('kem', 1)[0],
        auth: {
          identity: this.#pub.PQ,
          sig: { ik: new Uint8Array(), pq: new Uint8Array() },
        },
      },
    };
    const b = inv.bundle;
    check(
      same(b.identity, this.#pub.Classical) &&
        same(b.auth.identity, this.#pub.PQ),
      'InvalidStore'
    );

    if (now < inv.rotated || now - inv.rotated >= 30 * day) {
      inv.archive.push({ at: now, signed: b.signed.id, kem: b.kem.id });
      b.signed = generate('signed', 1)[0];
      b.kem = generate('kem', 1)[0];
      inv.rotated = now;
    }
    inv.archive = inv.archive.filter((old) => {
      if (now - old.at < 90 * day) return true;
      changes.set(key('signed', old.signed), null);
      changes.set(key('kem', old.kem), null);
      changes.set(key('uses', old.kem), null);
      return false;
    });

    b.ec.push(...generate('ec', this.#pool.ec - b.ec.length));
    b.one_time.push(...generate('kem', this.#pool.kem - b.one_time.length));
    if (changes.size || inv.dirty) {
      inv.dirty = false;
      b.auth.sig = this.#call(
        'SignBundle',
        this.#secret.Classical,
        this.#secret.PQ,
        transcript(b)
      );
      changes.set('inventory', inv);
      this.#store.commit(changes);
    }
    return bundleXML(b);
  }

  // One native call per account. Only the UI needs hybrid fingerprints.
  #inspect(jid: string, p: Peer, ids: number[], hybrid = false) {
    type Info = { Usable: boolean; Identity: Bytes; Hybrid: string | null };
    const records: [Bytes, Bytes | null][] = [];
    const known: number[] = [];
    for (const id of ids) {
      const fp = p.devices[id];
      if (!fp) continue;
      const record = this.#read<Bytes>(session({ jid, id }));
      if (!record) continue;
      const pin = p.identities[fp].pin;
      records.push([record, hybrid && pin?.length ? pin : null]);
      known.push(id);
    }
    const result = new Map<number, Info>();
    if (!records.length) return result;
    const infos = this.#call<Info[]>('Info', records, Date.now());
    check(infos.length === known.length, 'InvalidStore');
    infos.forEach((info, i) => {
      const id = known[i];
      check(classical(info.Identity) === p.devices[id], 'InvalidStore');
      result.set(id, info);
    });
    return result;
  }

  #missing(jid: string, p: Peer, ids: number[]) {
    const infos = this.#inspect(jid, p, ids);
    return ids.filter(
      (id) =>
        !(jid === this.#address.jid && id === this.#address.id) &&
        !infos.get(id)?.Usable
    );
  }

  /** An empty PEP snapshot revokes all devices without deleting archived sessions. */
  registerDevices(owner: string, ids: number[]) {
    const jid = bare(owner),
      p = this.#peer(jid);
    validate(ids);
    const needSession = this.#missing(jid, p, ids);
    const previous = p.announced;
    if (
      !previous ||
      previous.length !== ids.length ||
      ids.some((id, i) => previous[i] !== id)
    ) {
      p.announced = ids;
      this.#savePeer(jid, p);
    }
    return {
      needSession,
      ownMissing: jid === this.#address.jid && !ids.includes(this.#address.id),
    };
  }

  devices(owner: string) {
    return activeDevices(this.#peer(bare(owner)));
  }

  devicesWithoutSessions(owner: string) {
    const jid = bare(owner),
      p = this.#peer(jid);
    return this.#missing(jid, p, activeDevices(p));
  }

  sessions(owner: string): Session[] {
    const jid = bare(owner),
      p = this.#peer(jid);
    const ids = Object.keys(p.devices).map(Number);
    const infos = this.#inspect(jid, p, ids, true);
    return ids.map((deviceId) => {
      const info = infos.get(deviceId);
      check(info, 'InvalidStore');
      const fp = p.devices[deviceId];
      return {
        deviceId,
        classical: fp,
        hybrid: info.Hybrid ?? '',
        usable: info.Usable,
        active: p.announced?.includes(deviceId) ?? true,
        trust: p.identities[fp].trust,
      };
    });
  }

  #dropSession(p: Peer, a: Address, changes: Changes) {
    delete p.devices[a.id];
    changes.set(session(a), null);
    changes.set('heartbeat/' + session(a), null);
  }

  deleteSession(a: Address) {
    const jid = bare(a.jid),
      p = this.#peer(jid);
    const changes: Changes = new Map();
    this.#dropSession(p, a, changes);
    this.#savePeer(jid, p, changes);
  }

  setGroupMembers(room: string, members: string[]) {
    const owners = [...new Set(members.map(bare))].sort();
    this.#store.commit(new Map([['group/' + bare(room), owners]]));
  }

  /** Undefined means a direct destination. An empty roster is still a group. */
  groupMembers(room: string) {
    return this.#read<string[]>('group/' + bare(room));
  }

  ensureSession(remote: Address, xml: string) {
    this.#establish(remote, xml, true);
  }

  buildSession(remote: Address, xml: string) {
    this.#establish(remote, xml, false);
  }

  #establish(remote: Address, xml: string, onlyIfMissing: boolean) {
    const a = { jid: bare(remote.jid), id: device(remote.id) };
    check(
      a.jid !== this.#address.jid || a.id !== this.#address.id,
      'InvalidAddress'
    );
    const p = this.#peer(a.jid);
    if (onlyIfMissing && this.#inspect(a.jid, p, [a.id]).get(a.id)?.Usable)
      return;

    const b = parseBundle(xml);
    const fp = classical(b.identity);
    checkPin(p, a.id, fp, b.auth.identity);
    check(b.ec.length || this.#allowMissing, 'InvalidPreKeyId');
    const ec = b.ec.length ? b.ec[randomInt(b.ec.length)] : null,
      kem = b.one_time.length
        ? b.one_time[randomInt(b.one_time.length)]
        : b.kem;
    const record = this.#call<Bytes>(
      'Build',
      this.#input(a),
      b.identity,
      b.auth.identity,
      b.auth.sig,
      transcript(b),
      ec,
      kem,
      Date.now()
    );
    const changes: Changes = new Map([[session(a), record]]);
    this.#remember(p, a, fp, b.auth.identity, changes);
    this.#store.commit(changes);
  }

  encrypt(out: Outgoing) {
    return this.#send(out);
  }

  encryptKeyTransport(a: Address) {
    return this.#send({ to: a.jid, content: {} }, device(a.id));
  }

  #recipients(out: Outgoing, only?: number) {
    const to = bare(out.to);
    const roster = only || out.recipients ? undefined : this.groupMembers(to);
    const recipients = only ? [to] : (out.recipients ?? roster ?? [to]);
    const allowEmpty = roster
      ? roster.length === 0
      : !only && (out.allowEmpty || to === this.#address.jid);
    const owners = new Set(recipients.map(bare));
    if (!only) owners.add(this.#address.jid);

    const targets: [ReturnType<typeof addr>, Bytes][] = [];
    const required = new Set<string>();
    for (const jid of owners) {
      const before = targets.length;
      const p = this.#peer(jid);

      const ids = only ? [only] : activeDevices(p);
      check(ids.length <= maxDevices);
      for (const id of ids.sort((a, b) => a - b)) {
        const a = { jid, id },
          status = p.identities[p.devices[id]];
        if (
          !status ||
          (jid === this.#address.jid && id === this.#address.id) ||
          status.trust === 'compromised' ||
          (!only && !canSend(status.trust))
        )
          continue;
        const record = this.#read<Bytes>(session(a));
        check(record, 'SessionNotFound');
        targets.push([addr(a), record]);
      }
      if (targets.length === before && roster) continue;
      if (jid !== this.#address.jid || only) {
        check(targets.length > before, 'NoRecipient');
        required.add(jid);
      }
    }
    check(allowEmpty || required.size, 'NoRecipient');
    return { to, targets, required, fromRoster: roster !== undefined };
  }

  #send(out: Outgoing, only?: number) {
    const { to, targets, required, fromRoster } = this.#recipients(out, only);
    const now = Date.now();
    const plain = envelope(this.#address.jid, to, out.content, now);
    let result: Sent;
    try {
      result = this.#call(
        'Send',
        addr(this.#address),
        this.#secret.Classical,
        this.#secret.PQ,
        targets,
        to,
        plain,
        now
      );
    } finally {
      plain.fill(0);
    }

    const changes: Changes = new Map();
    const msg: Message = {
      blocks: [],
      sid: this.#address.id,
      payload: result.Payload,
      commit: result.Commit,
    };
    if (result.Signature)
      msg.auth = { identity: this.#pub.PQ, sig: result.Signature };
    check(result.Messages.length === targets.length);
    result.Messages.forEach((k, i) => {
      if (!k) return;
      const { JID: jid, ID: id } = targets[i][0];
      required.delete(jid);
      if (msg.blocks.at(-1)?.jid !== jid) msg.blocks.push({ jid, keys: [] });
      msg.blocks.at(-1)!.keys.push({ rid: id, kex: k.KEX, data: k.Data });
      changes.set(session({ jid, id }), k.Session);
    });

    // A room can have unreachable members. Count actual wraps, since a
    // stale sender chain may have produced no key.
    if (required.size) {
      check(
        fromRoster && msg.blocks.some((b) => b.jid !== this.#address.jid),
        'SessionNotFound'
      );
    }

    const xml = messageXML(msg);
    if (changes.size) this.#store.commit(changes);
    return xml;
  }

  #prekeys(info: Prekey) {
    if ((info.EC == null && !this.#allowMissing) || info.KEM == null) return;
    const uses = this.#read<Use[]>(key('uses', info.KEM)) ?? [];
    const load = (kind: string, id: number) =>
      this.#read<Bytes>(key(kind, id)) ?? null;
    return {
      signed: load('signed', info.Signed),
      ec: info.EC == null ? null : load('ec', info.EC),
      kem: load('kem', info.KEM),
      uses: uses
        .filter((u) => u.Signed === info.Signed)
        .map((u) => [u.KEM, u.Signed, u.Base]),
    };
  }

  #consume(r: Received, changes: Changes) {
    if (r.Consumed == null && !r.Use) return false;
    const inv = this.#read<Inventory>('inventory');
    check(inv, 'InvalidStore');
    const b = inv.bundle;
    let changed = false;
    if (r.Consumed != null) {
      changes.set(key('ec', r.Consumed), null);
      b.ec = b.ec.filter((k) => k.id !== r.Consumed);
      changed = true;
    }
    const use = r.Use;
    if (use) {
      // Last-resort KEM keys are reusable, but each base key is single-use.
      if (use.KEM === b.kem.id || inv.archive.some((a) => a.kem === use.KEM)) {
        const k = key('uses', use.KEM);
        changes.set(k, [...(this.#read<Use[]>(k) ?? []), use]);
      } else {
        changes.set(key('kem', use.KEM), null);
        b.one_time = b.one_time.filter((k) => k.id !== use.KEM);
        changed = true;
      }
    }
    if (changed) {
      inv.dirty = true;
      changes.set('inventory', inv);
    }
    return changed;
  }

  #markHeartbeat(sender: Address, result: Received, changes: Changes) {
    if ((result.Counter ?? 0) < 53) return false;
    const ratchet = result.Ratchet;
    check(ratchet?.length === 33);
    const k = 'heartbeat/' + session(sender);
    const history = this.#read<Bytes[]>(k) ?? [];
    if (history.some((h) => same(h, ratchet))) return false;

    // Archived receiver chains can deliver late messages after a ratchet step.
    changes.set(k, [...history.slice(-255), ratchet]);
    return true;
  }

  decrypt(input: Incoming): Decrypted {
    const msg = parseMessage(input.xml),
      to = bare(input.to ?? this.#address.jid);
    const sender = { jid: bare(input.from), id: msg.sid };
    const { candidates, kex, indices } = selectCandidates(msg, this.#address);
    const reflected =
      !!msg.payload.length &&
      !candidates.length &&
      sender.id === this.#address.id &&
      sender.jid === this.#address.jid;
    if (reflected || !msg.payload.length) {
      return {
        reflected,
        noPayload: !msg.payload.length,
        sender,
        content: {},
        owners: [],
        trust: 'undecided',
        fingerprint: '',
        preKey: false,
        completionDue: false,
        heartbeatDue: false,
        republishBundle: false,
        pqPinMissing: false,
      };
    }
    check(candidates.length, 'NotForDevice');
    const p = this.#peer(sender.jid);

    const proof = msg.auth ? [msg.auth.identity, msg.auth.sig] : null;
    const infos = indices.length
      ? this.#call<(Prekey | null)[]>(
          'VerifyAuth',
          addr(sender),
          proof,
          kex,
          indices
        )
      : [];
    check(infos.length === indices.length);
    // VerifyAuth rejects mixed sender identities before we try any candidate.
    const handshake = infos.find((info) => info !== null);
    if (handshake) {
      check(msg.auth, 'SignatureValidationFailed');
      checkPin(p, sender.id, classical(handshake.Identity), msg.auth.identity);
    }

    const peer = this.#input(sender);
    let last: unknown = new PQError('InvalidMessage');
    for (const candidate of candidates) {
      const info =
        candidate.index === undefined ? null : infos[candidate.index];
      if (candidate.index !== undefined && !info) continue;
      const keys = info ? this.#prekeys(info) : null;
      if (info && !keys) {
        last = new PQError('InvalidPreKeyId');
        continue;
      }
      let r: Received, content: Content;
      try {
        r = this.#call(
          'Receive',
          peer,
          candidate.data,
          keys,
          to,
          msg.payload,
          msg.commit
        );
        try {
          content = openEnvelope(
            r.Plain,
            sender.jid,
            to,
            Date.now(),
            input.stamp
          );
        } finally {
          r.Plain.fill(0);
        }
      } catch (error) {
        last = error;
        continue;
      }

      // Only commit once both the payload and its SCE routing fields authenticate.
      const fp = classical(r.Identity),
        changes: Changes = new Map([[session(sender), r.Session]]);
      if (info) {
        check(same(info.Identity, r.Identity), 'IdentityChanged');
        this.#remember(p, sender, fp, msg.auth!.identity, changes);
      } else check(p.devices[sender.id] === fp, 'IdentityChanged');
      const trust = p.identities[fp].trust;
      check(trust !== 'compromised', 'UntrustedIdentity');

      const republishBundle = this.#consume(r, changes);
      const heartbeatDue =
        canSend(trust) &&
        (p.announced?.includes(sender.id) ?? true) &&
        this.#markHeartbeat(sender, r, changes);
      this.#store.commit(changes);
      return {
        sender,
        content,
        trust,
        fingerprint: fp,
        reflected: false,
        noPayload: false,
        pqPinMissing: !p.identities[fp].pin?.length,
        preKey: !!info,
        completionDue: !!info && (!!r.Use || r.Consumed != null),
        republishBundle,
        heartbeatDue,
        owners: msg.blocks.map((b) => bare(b.jid)),
      };
    }
    throw last;
  }
}
