// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { hex } from './bytes.ts';
import { check } from './errors.ts';
import { device } from './wire.ts';

export interface Fingerprint {
  deviceId: number;
  classical: string;
  hybrid: string;
}

export function classicalFingerprint(key: Uint8Array) {
  check(
    key.length === 32 || (key.length === 33 && key[0] === 5),
    'InvalidIdentity'
  );
  return '05' + hex(key.subarray(-32));
}

/** Use dual when classic OMEMO already owns omemo-sid- for this device. */
export function uriParams(fp: Fingerprint, dual = false) {
  const id = device(fp.deviceId);
  check(
    /^05[\da-f]{64}$/i.test(fp.classical) &&
      (!fp.hybrid || /^[\da-f]{128}$/i.test(fp.hybrid)),
    'InvalidFingerprint'
  );
  const prefix = dual ? 'omemo-pq-sid-' : 'omemo-sid-';
  return (
    prefix +
    id +
    '=' +
    fp.classical.slice(2) +
    (fp.hybrid ? ';omemo-pq-hfp-' + id + '=' + fp.hybrid : '')
  );
}

export function parseFingerprints(uri: string): Fingerprint[] {
  const identities = new Map<number, { key: string; explicit: boolean }>();
  const hybrids = new Map<number, string>();
  for (const pair of uri.slice(uri.indexOf('?') + 1).split(/[;&]/)) {
    const match = /^omemo-(sid|pq-sid|pq-hfp)-(\d+)(?:=(.*))?$/.exec(pair);
    if (!match) continue;
    const [, kind, raw, value = ''] = match;
    const id = Number(raw);
    if (!id || id > 0xffffffff) continue;
    if (kind === 'pq-hfp') {
      if (hybrids.size < 64 && /^[\da-f]{128}$/i.test(value))
        hybrids.set(id, value.toLowerCase());
      continue;
    }

    // Even an invalid explicit PQ entry prevents pairing its hybrid with
    // the separate classic OMEMO identity on the same device.
    const explicit = kind === 'pq-sid';
    const old = identities.get(id);
    if (old ? old.explicit || !explicit : identities.size >= 64) continue;
    const key = /^[\da-f]{64}$/i.test(value) ? '05' + value.toLowerCase() : '';
    if (key || explicit) identities.set(id, { key, explicit });
  }

  const result: Fingerprint[] = [];
  for (const [deviceId, { key }] of identities) {
    if (key)
      result.push({
        deviceId,
        classical: key,
        hybrid: hybrids.get(deviceId) ?? '',
      });
  }
  return result.sort((a, b) => a.deviceId - b.deviceId);
}
