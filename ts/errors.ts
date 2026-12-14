// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

export class PQError extends Error {
  readonly kind: string;

  constructor(kind: string) {
    super('PQ-OMEMO2: ' + kind);
    this.kind = kind;
  }
}

export function check(value: unknown, kind = 'InvalidMessage'): asserts value {
  if (!value) throw new PQError(kind);
}
