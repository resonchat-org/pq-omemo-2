// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, renameSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { bundledLibrary } from '../platform.ts';

// Cargo reports the actual output even when CARGO_TARGET_DIR is overridden.
const output = execFileSync(
  'cargo',
  [
    'build',
    '--locked',
    '--release',
    '--manifest-path',
    'rust/Cargo.toml',
    '--message-format=json-render-diagnostics',
  ],
  {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'inherit'],
    maxBuffer: 16 * 1024 * 1024,
  }
);
const artifact = output
  .trim()
  .split('\n')
  .map((line) => JSON.parse(line))
  .find(
    (event) =>
      event.reason === 'compiler-artifact' &&
      event.target.name === 'omemo_pq_ts' &&
      event.target.kind.includes('cdylib')
  );
const library = artifact?.filenames.find((name: string) =>
  /\.(dll|so|dylib)$/.test(name)
);
if (!library) throw new Error('Cargo did not produce the PQ shared library');

function install(destination: string) {
  mkdirSync(dirname(destination), { recursive: true });
  // Replace the file atomically. A running process may still map the old library.
  const temp = destination + '.' + process.pid;
  copyFileSync(library, temp);
  renameSync(temp, destination);
}

install(bundledLibrary);
if (process.argv.includes('--pack'))
  install(join('dist', relative(process.cwd(), bundledLibrary)));
