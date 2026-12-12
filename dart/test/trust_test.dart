// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// The `SQLiteAxolotlStore.saveIdentity` trust policy and session trust,
// independent of any crypto.

import 'package:test/test.dart';

import 'package:omemo_pq/omemo_pq.dart';
import 'package:omemo_pq/src/trust.dart'
    show omemo2SaveIdentity, omemo2SessionTrust;

const _name = 'bob@example.com';
final _fp = '05${'aa' * 32}';
final _other = '05${'bb' * 32}';

Future<Omemo2FingerprintStatus> _save(
  InMemoryOmemo2Store store, {
  String? fingerprint,
  String? pinned,
}) => omemo2SaveIdentity(
  store,
  name: _name,
  deviceId: 1,
  fingerprint: fingerprint ?? _fp,
  pinnedIdentityFingerprint: pinned,
);

void main() {
  test('a new key is trusted under blind trust before verification', () async {
    final store = InMemoryOmemo2Store();
    expect(await _save(store), const Omemo2FingerprintStatus.activeTrusted());
    expect(await store.hasIdentityKey(_name, _fp), isTrue);
  });

  test('blind trust ends once any key of the contact is verified', () async {
    final store = InMemoryOmemo2Store();
    await store.setFingerprintStatus(
      _name,
      _other,
      const Omemo2FingerprintStatus.activeVerified(),
    );
    expect(await _save(store), const Omemo2FingerprintStatus.activeUndecided());
  });

  test('a verified key of another contact does not matter', () async {
    final store = InMemoryOmemo2Store();
    await store.setFingerprintStatus(
      'carol@example.com',
      _other,
      const Omemo2FingerprintStatus.activeVerified(),
    );
    expect(await _save(store), const Omemo2FingerprintStatus.activeTrusted());
  });

  test('without blind trust a new key is undecided', () async {
    final store = InMemoryOmemo2Store(blindTrust: false);
    expect(await _save(store), const Omemo2FingerprintStatus.activeUndecided());
  });

  test('a key replacing the session pin is never blindly trusted', () async {
    final store = InMemoryOmemo2Store();
    expect(
      await _save(store, pinned: _other),
      const Omemo2FingerprintStatus.activeUndecided(),
    );
    // Re-establishing with the same key is not a replacement.
    final again = InMemoryOmemo2Store();
    expect(
      await _save(again, pinned: _fp),
      const Omemo2FingerprintStatus.activeTrusted(),
    );
  });

  test('a stored key keeps its status, including distrust', () async {
    final store = InMemoryOmemo2Store();
    await store.storeIdentityKey(
      _name,
      1,
      _fp,
      const Omemo2FingerprintStatus(Omemo2Trust.untrusted, active: false),
    );
    expect(
      await _save(store),
      const Omemo2FingerprintStatus(Omemo2Trust.untrusted, active: false),
    );
  });

  test(
    'a pre-verified fingerprint (scanned URI) becomes active verified',
    () async {
      final store = InMemoryOmemo2Store();
      await store.setFingerprintStatus(
        _name,
        _fp,
        const Omemo2FingerprintStatus(Omemo2Trust.verified, active: false),
      );
      final status = await _save(store);
      expect(status, const Omemo2FingerprintStatus.activeVerified());
      expect(status.lastActivation, isNotNull);
      expect(await store.hasIdentityKey(_name, _fp), isTrue);
    },
  );

  test('session trust defaults to active undecided', () async {
    final store = InMemoryOmemo2Store();
    expect(
      await omemo2SessionTrust(store, _name, null),
      const Omemo2FingerprintStatus.activeUndecided(),
    );
    expect(
      await omemo2SessionTrust(store, _name, _fp),
      const Omemo2FingerprintStatus.activeUndecided(),
    );
  });

  test('status predicates', () {
    const trusted = Omemo2FingerprintStatus.activeTrusted();
    expect(trusted.isTrustedAndActive, isTrue);
    expect(trusted.toInactive().isTrustedAndActive, isFalse);
    expect(trusted.toVerified().isVerified, isTrue);
    expect(trusted.toUntrusted().isTrusted, isFalse);
    const compromised = Omemo2FingerprintStatus(
      Omemo2Trust.compromised,
      active: true,
    );
    expect(compromised.isTrusted, isFalse);
    expect(compromised.isCompromised, isTrue);
    expect(
      const Omemo2FingerprintStatus(
        Omemo2Trust.undecided,
        active: true,
      ).isTrustedAndActive,
      isFalse,
    );
  });
}
