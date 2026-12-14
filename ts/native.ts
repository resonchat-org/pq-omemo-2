// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { existsSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { createRequire } from 'node:module';
import { bundledLibrary } from './platform.ts';
import { check } from './errors.ts';

// No native code runs on import.
export function native(path = bundledLibrary) {
  if (path === bundledLibrary) check(existsSync(path), 'BundledLibraryMissing');
  check(isAbsolute(path), 'AbsolutePathRequired');
  const addon = createRequire(import.meta.url)(path);
  check(typeof addon.invoke === 'function', 'InvalidNativeLibrary');
  return addon.invoke as (request: Record<string, unknown[]>) => unknown;
}
