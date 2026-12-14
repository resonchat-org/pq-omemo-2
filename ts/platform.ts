// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

import { fileURLToPath } from 'node:url';

export const bundledLibrary = fileURLToPath(
  new URL(
    `./native/${process.platform}-${process.arch}/omemo_pq.node`,
    import.meta.url
  )
);
