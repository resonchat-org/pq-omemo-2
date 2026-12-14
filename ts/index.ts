// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { BaseManager, type Config as BaseConfig } from './manager.ts';
import { native } from './native.ts';

export * from './api.ts';

export interface Config extends BaseConfig {
  /** Optional absolute override for the packaged TS native library. */
  library?: string;
}

export class Manager extends BaseManager {
  constructor(config: Config) {
    super(config, native(config.library));
  }
}
