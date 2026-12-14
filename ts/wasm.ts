// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { BaseManager, type Config } from './manager.ts';
import { check } from './errors.ts';
import init, { invoke } from './web/bridge.js';

export * from './api.ts';
export type { Config } from './manager.ts';

let ready: Promise<void> | undefined;
let initialized = false;

/** Load once per worker. Pass bytes or a URL when the bundler relocates the asset. */
export function initWasm(
  source?: URL | string | ArrayBuffer | WebAssembly.Module
): Promise<void> {
  if (ready) return ready;
  const options = source === undefined ? undefined : { module_or_path: source };
  ready = init(options).then(
    () => {
      initialized = true;
    },
    (error) => {
      ready = undefined;
      throw error;
    }
  );
  return ready;
}

export class Manager extends BaseManager {
  constructor(config: Config) {
    check(initialized, 'WasmNotInitialized');
    super(config, invoke);
  }
}
