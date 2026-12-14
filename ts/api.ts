// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Public surface shared by the Node-API and WebAssembly entry points.
export {
  canSend,
  type Address,
  type Decrypted,
  type Incoming,
  type Outgoing,
  type Session,
  type Trust,
} from './manager.ts';
export { MemoryStore, type Store } from './store.ts';
export {
  classicalFingerprint,
  uriParams,
  parseFingerprints,
  type Fingerprint,
} from './fingerprint.ts';
export { PQError } from './errors.ts';
export {
  namespace,
  devicesNode,
  bundlesNode,
  emeName,
  fallbackBody,
  deviceListXML,
  parseDeviceList,
  type Content,
} from './wire.ts';
