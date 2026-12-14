// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { randomBytes, b64, fromBase64, byteLength, utf8 } from './bytes.ts';
import { SaxesParser } from 'saxes';
import { check, PQError } from './errors.ts';

export const namespace = 'urn:monocles:omemo-pq:1';
export const devicesNode = namespace + ':devices';
export const bundlesNode = namespace + ':bundles';
export const fallbackBody = 'This message is PQ OMEMO2 encrypted.';
export const emeName = 'PQ-OMEMO2';
export const maxDevices = 128;
const maxXmlBytes = 16 * 1024 * 1024;
const sce = 'urn:xmpp:sce:1';

export function bare(value: string) {
  check(typeof value === 'string', 'InvalidAddress');
  const jid = value.split('/', 1)[0].toLowerCase();
  // The client supplies prepared JIDs. Domain-only services are valid too.
  check(
    /^(?:[^@\s\p{Cc}\p{Cs}]+@)?[^@\s\p{Cc}\p{Cs}]+$/u.test(jid),
    'InvalidAddress'
  );
  return jid;
}

export function device(id: number) {
  check(Number.isInteger(id) && id > 0 && id <= 0xffffffff);
  return id;
}

export function validate(ids: number[]) {
  check(
    ids.length <= maxDevices && new Set(ids.map(device)).size === ids.length
  );
  return ids;
}

interface Element {
  name: string;
  ns: string;
  attrs: Record<string, string>;
  children: Element[];
  text: string;
  start: number;
  end: number;
  namespaces: Record<string, string>;
}

const esc = (s: string) =>
  s
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll('\r', '&#13;');

const repeatable = new Set(['key', 'keys', 'pk', 'kem-pk', 'device']);

function parse(xml: string, name: string | null, ns = namespace) {
  check(byteLength(xml) <= maxXmlBytes, 'MessageTooLarge');
  const parser = new SaxesParser({ xmlns: true });
  const stack: Element[] = [];
  // Standalone extensions will be nested under envelope/content on the wire.
  const depthLimit = name === null ? 30 : 32;
  let root: Element | undefined;
  parser.on('doctype', () => check(false));
  parser.on('opentag', (tag) => {
    const parent = stack.at(-1);
    check(stack.length <= depthLimit);
    const attrs = Object.create(null);
    for (const a of Object.values(tag.attributes)) attrs[a.name] = a.value;
    const el: Element = {
      name: tag.local,
      ns: tag.uri,
      attrs,
      children: [],
      text: '',
      start: xml.lastIndexOf('<', parser.position - 1),
      end: 0,
      namespaces: tag.ns,
    };
    if (ns === namespace) check(el.ns === namespace);
    if (parent) parent.children.push(el);
    else root = el;
    stack.push(el);
  });
  const text = (s: string) => {
    if (stack.length) stack.at(-1)!.text += s;
  };
  parser.on('text', text);
  parser.on('cdata', text);
  parser.on('closetag', () => {
    const el = stack.pop()!;
    el.end = parser.position;
    if (ns === namespace && el.children.length > 1) {
      const names = new Set<string>();
      for (const child of el.children) {
        if (repeatable.has(child.name)) continue;
        check(!names.has(child.name));
        names.add(child.name);
      }
    }
  });
  try {
    parser.write(xml).close();
  } catch (error) {
    if (error instanceof PQError) throw error;
    throw new PQError('InvalidMessage');
  }
  check(root && (name === null || (root.name === name && root.ns === ns)));
  return root;
}

function child(el: Element, name: string) {
  const item = el.children.find((c) => c.name === name);
  check(item);
  return item;
}

function id(el: Element, attr = 'id') {
  const raw = el.attrs[attr];
  check(/^\d+$/.test(raw));
  const value = Number(raw);
  if (value === 0 && attr === 'id' && el.name !== 'device') return 0;
  return device(value);
}

function bytes(value: string) {
  check(typeof value === 'string');
  const s = value.replace(/[ \r\n\t]/g, '');
  check(s && /^[a-zA-Z0-9+/]+={0,2}$/.test(s) && s.length % 4 !== 1);
  const data = fromBase64(s);
  const canonical = b64(data);
  check(canonical === s || canonical.replace(/=+$/, '') === s);
  return data;
}

function data(el: Element) {
  check(!el.children.length);
  return bytes(el.text);
}

function ec(el: Element) {
  const v = data(el);
  if (v.length === 32) return Uint8Array.of(5, ...v);
  check(v.length === 33 && v[0] === 5, 'InvalidBundle');
  return v;
}

export function deviceListXML(ids: number[]) {
  return `<devices xmlns="${namespace}">${validate(ids)
    .map((i) => `<device id="${i}"/>`)
    .join('')}</devices>`;
}

export function parseDeviceList(xml: string) {
  return validate(
    parse(xml, 'devices').children.map((c) => {
      check(c.name === 'device');
      return id(c);
    })
  );
}

export interface Key {
  id: number;
  public: Uint8Array;
  signature?: Uint8Array;
}

export interface Signature {
  pq: Uint8Array;
  ik: Uint8Array;
}

interface Auth {
  identity: Uint8Array;
  sig: Signature;
}

export interface Transcript {
  signed: Key;
  kem: Key;
  one_time: Key[];
}

export interface Bundle extends Transcript {
  identity: Uint8Array;
  auth: Auth;
  ec: Key[];
}

function auth(el: Element): Auth {
  const ik = child(el, 'pq-ik');
  check(!ik.attrs.type || ik.attrs.type === 'ML-DSA-87');
  const identity = data(ik),
    pq = data(child(el, 'pq-sig')),
    signature = data(child(el, 'ik-sig'));
  check(
    identity.length === 2592 && pq.length === 4627 && signature.length === 64,
    'SignatureValidationFailed'
  );
  return { identity, sig: { pq, ik: signature } };
}

function authXML(a: Auth) {
  return `<pq-ik type="ML-DSA-87">${b64(a.identity)}</pq-ik><pq-sig>${b64(a.sig.pq)}</pq-sig><ik-sig>${b64(a.sig.ik)}</ik-sig>`;
}

export function bundleXML(b: Bundle) {
  const one = b.one_time
    .map(
      (k) =>
        `<kem-pk id="${k.id}" sig="${b64(k.signature!)}">${b64(k.public)}</kem-pk>`
    )
    .join('');
  const ec = b.ec
    .map((k) => `<pk id="${k.id}">${b64(k.public.slice(1))}</pk>`)
    .join('');
  return [
    `<bundle xmlns="${namespace}" rev="4">`,
    `<spk id="${b.signed.id}">${b64(b.signed.public.slice(1))}</spk>`,
    `<spks>${b64(b.signed.signature!)}</spks>`,
    `<ik>${b64(b.identity.slice(1))}</ik>`,
    `<prekeys>${ec}</prekeys>`,
    `<kem-spk id="${b.kem.id}">${b64(b.kem.public)}</kem-spk>`,
    `<kem-spks>${b64(b.kem.signature!)}</kem-spks>`,
    one && `<kem-prekeys>${one}</kem-prekeys>`,
    authXML(b.auth),
    '</bundle>',
  ].join('');
}

export function parseBundle(xml: string): Bundle {
  const root = parse(xml, 'bundle');
  check(root.attrs.rev === '4', 'InvalidBundle');
  const signed = child(root, 'spk');
  function kemKey(el: Element, signature: Uint8Array): Key {
    const pub = data(el);
    check(
      (!el.attrs.type || el.attrs.type === 'ML-KEM-1024') &&
        pub.length === 1569 &&
        pub[0] === 10 &&
        signature.length === 64,
      'InvalidBundle'
    );
    return { id: id(el), public: pub, signature };
  }
  const kem = kemKey(child(root, 'kem-spk'), data(child(root, 'kem-spks')));
  const list = (tag: string) =>
    root.children.find((e) => e.name === tag)?.children ?? [];
  const one_time = list('kem-prekeys').map((e) => {
    check(e.name === 'kem-pk');
    return kemKey(e, bytes(e.attrs.sig));
  });
  const keys = list('prekeys').map((e) => {
    check(e.name === 'pk');
    return { id: id(e), public: ec(e) };
  });
  const signature = data(child(root, 'spks'));
  check(
    signature.length === 64 &&
      new Set(keys.map((k) => k.id)).size === keys.length &&
      new Set([kem, ...one_time].map((k) => k.id)).size === one_time.length + 1,
    'InvalidBundle'
  );
  return {
    identity: ec(child(root, 'ik')),
    auth: auth(root),
    signed: { id: id(signed), public: ec(signed), signature },
    kem,
    one_time,
    ec: keys,
  };
}

interface WrappedKey {
  rid: number;
  kex: boolean;
  data: Uint8Array;
}

export interface Message {
  sid: number;
  auth?: Auth;
  blocks: { jid: string; keys: WrappedKey[]; overflowKex?: WrappedKey[] }[];
  payload: Uint8Array;
  commit: Uint8Array;
}

export function messageXML(m: Message) {
  check(m.blocks.every((b) => !b.overflowKex?.length));
  const header = [`<encrypted xmlns="${namespace}"><header sid="${m.sid}">`];
  if (m.auth) header.push(`<pq-auth>${authXML(m.auth)}</pq-auth>`);
  for (const block of m.blocks) {
    header.push(`<keys jid="${esc(block.jid)}">`);
    for (const key of block.keys) {
      const kex = key.kex ? ' kex="true"' : '';
      header.push(`<key rid="${key.rid}"${kex}>${b64(key.data)}</key>`);
    }
    header.push('</keys>');
  }
  header.push('</header>');
  const prefix = header.join('') + '<payload>';
  const suffix = `</payload><commit>${b64(m.commit)}</commit></encrypted>`;

  // Check the encoded size before allocating the payload string or committing ratchets.
  const payloadBytes = 4 * Math.ceil(m.payload.length / 3);
  check(
    byteLength(prefix) + payloadBytes + byteLength(suffix) <= maxXmlBytes,
    'MessageTooLarge'
  );
  return prefix + b64(m.payload) + suffix;
}

export function parseMessage(xml: string): Message {
  const root = parse(xml, 'encrypted'),
    header = child(root, 'header');
  const sid = id(header, 'sid');
  const payloadEl = root.children.find((e) => e.name === 'payload');
  const commitEl = root.children.find((e) => e.name === 'commit');
  if (!payloadEl && !commitEl) {
    return {
      sid,
      blocks: [],
      payload: new Uint8Array(),
      commit: new Uint8Array(),
    };
  }
  check(payloadEl && commitEl);
  const payload = data(payloadEl),
    commit = data(commitEl);
  check(payload.length >= 16 && commit.length === 64);

  const proof = header.children.find((e) => e.name === 'pq-auth');
  // An established session can share a message with other devices' KEX
  // entries. Rust requires a valid proof for every parseable local KEX.
  let signature: Auth | undefined;
  if (proof) {
    try {
      signature = auth(proof);
    } catch (error) {
      if (!(error instanceof PQError)) throw error;
    }
  }

  const owners = new Set<string>();
  const blocks = header.children
    .filter((e) => e.name === 'keys')
    .map((e) => {
      check(e.attrs.jid);
      const jid = e.attrs.jid.split('/')[0],
        owner = bare(jid);
      check(!owners.has(owner) && e.children.length > 0);
      owners.add(owner);

      // Keep every signed KEX in wire order, even beyond the per-owner cap.
      const keys: WrappedKey[] = [];
      const overflowKex: WrappedKey[] = [];
      for (const key of e.children) {
        check(key.name === 'key');
        const kex = key.attrs.kex === 'true';
        if (keys.length >= maxDevices && !kex) continue;
        const target = keys.length < maxDevices ? keys : overflowKex;
        target.push({ rid: id(key, 'rid'), kex, data: data(key) });
      }
      return overflowKex.length ? { jid, keys, overflowKex } : { jid, keys };
    });
  return {
    sid,
    auth: signature,
    blocks,
    payload,
    commit,
  };
}

export interface Content {
  body?: string;
  language?: string;
  extra?: string[];
}

function serverElement(el: Element) {
  return (
    ['urn:xmpp:hints', 'http://jabber.org/protocol/address'].includes(el.ns) ||
    (el.ns === 'urn:xmpp:sid:0' &&
      ['origin-id', 'stanza-id'].includes(el.name)) ||
    (el.ns === 'urn:xmpp:eme:0' && el.name === 'encryption')
  );
}

export function envelope(
  from: string,
  to: string,
  content: Content,
  now: number
) {
  // Parse each extension in isolation so it cannot inherit the envelope's
  // namespace, supply a second body, or close the surrounding content.
  const extensions = (content.extra ?? []).map((raw) => {
    const xml = raw.trim();
    const el = parse(xml, null, '');
    check(el.ns && el.start === 0 && el.end === xml.length);
    check(
      !serverElement(el) && !(el.ns === 'jabber:client' && el.name === 'body')
    );
    return xml;
  });

  const lang = content.language ? ` xml:lang="${esc(content.language)}"` : '';
  const body = content.body
    ? `<body xmlns="jabber:client"${lang}>${esc(content.body)}</body>`
    : '';
  const prefix = [
    `<envelope xmlns="${sce}"><content>`,
    body,
    extensions.join(''),
    `</content><time stamp="${new Date(now).toISOString()}"/>`,
    `<from jid="${esc(from)}"/><to jid="${esc(to)}"/><rpad>`,
  ].join('');
  // Extensions have been parsed above. Check XML 1.0 characters before
  // UTF-8 encoding so invalid input cannot silently become U+FFFD.
  check(!/[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff\p{Cs}]/u.test(prefix));

  const end = '</rpad></envelope>';
  // Same Padmé rounding and 256-byte buckets as the Go binding.
  const n = byteLength(prefix) + end.length + 1;
  const exp = Math.floor(Math.log2(n));
  const step = 2 ** (exp - Math.floor(Math.log2(exp)) - 1);
  const target = Math.ceil((Math.ceil(n / step) * step) / 256) * 256;
  check(target <= maxXmlBytes, 'MessageTooLarge');
  const size = target - n + 1;
  const pad = b64(randomBytes(size)).slice(0, size);
  return utf8(prefix + pad + end);
}

function checkTime(time: string, now: number, stamp: number) {
  const ms = Date.parse(time);
  const skew = 7 * 86400000;
  check(
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(
      time
    ) &&
      // Date.parse rolls February 30 and 24:00 into the next day.
      Number(time.slice(11, 13)) < 24 &&
      Number.isFinite(ms) &&
      new Date(time.slice(0, 10) + 'T00:00:00Z').toISOString().slice(0, 10) ===
        time.slice(0, 10) &&
      ms <= now + skew &&
      Math.abs(ms - stamp) <= skew
  );
}

export function openEnvelope(
  plain: Uint8Array,
  from: string,
  to: string,
  now: number,
  stamp = now
): Content {
  const xml = new TextDecoder('utf-8', { fatal: true }).decode(plain);
  const root = parse(xml, 'envelope', sce);
  check(
    root.children.every((e) => e.ns === sce) &&
      new Set(root.children.map((e) => e.name)).size === root.children.length
  );
  check(
    bare(child(root, 'from').attrs.jid) === from &&
      bare(child(root, 'to').attrs.jid) === to
  );
  checkTime(child(root, 'time').attrs.stamp, now, stamp);

  const content = child(root, 'content'),
    extra: string[] = [];
  check(!content.text.trim());
  const result: Content = { extra };
  // Only the envelope and content can declare namespaces inherited by an
  // extension. Avoid copying their entire scope onto every descendant.
  const inherited = { ...root.namespaces, ...content.namespaces };
  let total = 0;
  for (const el of content.children) {
    check(el.ns);
    if (el.ns === 'jabber:client' && el.name === 'body') {
      check(result.body === undefined && !el.children.length);
      result.body = el.text;
      result.language = el.attrs['xml:lang'];
      continue;
    }
    if (serverElement(el)) continue;

    // Detach extensions with their inherited namespaces and mixed text intact.
    const raw = xml.slice(el.start, el.end);
    let decl = '';
    for (const [prefix, uri] of Object.entries(inherited)) {
      const attr = prefix ? 'xmlns:' + prefix : 'xmlns';
      if (!(attr in el.attrs)) decl += ' ' + attr + '="' + esc(uri) + '"';
    }
    total += byteLength(raw) + byteLength(decl);
    check(total <= maxXmlBytes, 'MessageTooLarge');
    extra.push(raw.replace(/^<[^\s/>]+/, (m) => m + decl));
  }
  return result;
}
