// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { check, PQError } from './errors.ts';

const encoder = new TextEncoder();
export const utf8 = (value: string) => encoder.encode(value);
export const byteLength = (value: string) =>
  typeof Buffer === 'undefined' ? utf8(value).length : Buffer.byteLength(value);

// TypeScript 5.9 predates the browser Uint8Array codecs. Keep the types local.
interface Encodable extends Uint8Array {
  toBase64(): string;
  toHex(): string;
}
const codecs = Uint8Array as typeof Uint8Array & {
  fromBase64(text: string): Uint8Array;
  fromHex(text: string): Uint8Array;
};

export const b64 = (value: Uint8Array) =>
  typeof Buffer === 'undefined'
    ? (value as Encodable).toBase64()
    : Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString(
        'base64'
      );

export function fromBase64(value: string) {
  if (typeof Buffer !== 'undefined') return Buffer.from(value, 'base64');
  try {
    return codecs.fromBase64(value);
  } catch {
    throw new PQError('InvalidMessage');
  }
}

export const hex = (value: Uint8Array) =>
  typeof Buffer === 'undefined'
    ? (value as Encodable).toHex()
    : Buffer.from(value).toString('hex');

export function fromHex(value: string) {
  check(/^05[0-9a-f]{64}$/i.test(value), 'InvalidIdentity');
  return typeof Buffer === 'undefined'
    ? codecs.fromHex(value)
    : Buffer.from(value, 'hex');
}

export function randomBytes(size: number) {
  const bytes = new Uint8Array(size);
  // Web Crypto limits each request to 65536 bytes.
  for (let i = 0; i < size; i += 65536)
    crypto.getRandomValues(bytes.subarray(i, i + 65536));
  return bytes;
}

export function randomInt(min: number, max?: number) {
  if (max === undefined) {
    max = min;
    min = 0;
  }
  const range = max - min;
  check(range > 0 && range <= 2 ** 32, 'InvalidRange');
  // Reject the incomplete final interval to avoid modulo bias.
  const limit = 2 ** 32 - (2 ** 32 % range);
  const word = new Uint32Array(1);
  do crypto.getRandomValues(word);
  while (word[0] >= limit);
  return min + (word[0] % range);
}
