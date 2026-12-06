// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

/// Runs async sections one at a time, in call order. Not reentrant: a
/// section that awaits [run] on the same lock deadlocks.
class SerialLock {
  Future<void> _tail = Future.value();

  Future<T> run<T>(Future<T> Function() section) {
    final result = _tail.then((_) => section());
    _tail = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }
}
