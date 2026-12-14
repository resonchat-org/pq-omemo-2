// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const { name, version, license, dependencies } = JSON.parse(
  readFileSync('package.json', 'utf8')
);
mkdirSync('browser/web', { recursive: true });
for (const file of ['bridge.js', 'bridge_bg.wasm']) {
  copyFileSync('web/' + file, 'browser/web/' + file);
}
writeFileSync(
  'browser/package.json',
  JSON.stringify(
    {
      name: name + '-web',
      version,
      license,
      private: true,
      type: 'module',
      exports: './wasm.js',
      files: [
        '*.js',
        '*.d.ts',
        '!bytes.d.ts',
        'web/bridge.js',
        'web/bridge_bg.wasm',
      ],
      dependencies,
    },
    null,
    2
  ) + '\n'
);
