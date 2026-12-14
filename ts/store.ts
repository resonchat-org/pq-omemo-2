// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

export interface Store {
  /** Return an independent structured clone, or undefined for a missing record. */
  load(key: string): object | undefined;
  /** Apply every change atomically. A null value deletes a record. */
  commit(changes: ReadonlyMap<string, object | null>): void;
}

function copy(record: object) {
  // Sessions and prekeys are already flat binary records.
  return record instanceof Uint8Array
    ? new Uint8Array(record)
    : structuredClone(record);
}

export class MemoryStore implements Store {
  readonly #records = new Map<string, object>();

  load(key: string) {
    const value = this.#records.get(key);
    return value && copy(value);
  }

  commit(changes: ReadonlyMap<string, object | null>) {
    const pending: Changes = new Map();
    for (const [key, value] of changes) pending.set(key, value && copy(value));
    for (const [key, value] of pending)
      if (value) this.#records.set(key, value);
      else this.#records.delete(key);
  }
}

export type Changes = Map<string, object | null>;
