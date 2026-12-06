// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Attacks and failure paths: each test changes one thing an adversary or a
// fault controls and checks the stanza is refused without side effects.

import 'dart:typed_data';

import 'package:test/test.dart';

import 'package:omemo_pq/omemo_pq.dart';
import 'package:omemo_pq/src/rust/api/auth.dart' as auth;
import 'package:omemo_pq/src/rust/api/session.dart' as rs;
import 'support.dart';

Uint8List _flip(Uint8List b, [int i = 0]) => Uint8List.fromList(b)..[i] ^= 1;

void main() {
  setUpAll(OmemoPq.init);

  late Peer alice;
  late Peer bob;

  setUp(() async {
    alice = await Peer.create('alice@example.com');
    bob = await Peer.create('bob@example.com');
  });

  Future<Omemo2EncryptedMessage> opening() async {
    await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
    return wire(
      await alice.manager.encrypt(
        recipients: [bob.jid],
        to: bob.jid,
        body: 'x',
      ),
    );
  }

  Future<Omemo2DecryptResult> atBob(
    Omemo2EncryptedMessage m, {
    String? from,
    String? to,
  }) => bob.manager.decrypt(
    m,
    from: from ?? alice.jid,
    expectedTo: to ?? bob.jid,
  );

  Matcher throwsCrypto<T extends Omemo2CryptoException>() => throwsA(isA<T>());

  /// Nothing about Alice was stored at Bob.
  Future<void> expectUntouched() async {
    expect(await bob.manager.hasSession(alice.jid, alice.id), isFalse);
    expect(bob.store.pins, isEmpty);
    expect(bob.manager.device.preKeys, hasLength(omemo2NumPreKeysToPublish));
  }

  group('pq-auth on pre-key messages', () {
    test('missing', () async {
      final m = await opening();
      m.pqAuth = null;
      await expectLater(
        atBob(m),
        throwsCrypto<Omemo2HandshakeAuthenticationException>(),
      );
      await expectUntouched();
    });

    test('a flipped ML-DSA signature', () async {
      final m = await opening();
      final a = m.pqAuth!;
      m.pqAuth = Omemo2PqAuth(
        pqIdentityKey: a.pqIdentityKey,
        pqSignature: _flip(a.pqSignature),
        ikSignature: a.ikSignature,
      );
      await expectLater(
        atBob(m),
        throwsCrypto<Omemo2HandshakeAuthenticationException>(),
      );
      await expectUntouched();
    });

    test('a flipped classical signature', () async {
      final m = await opening();
      final a = m.pqAuth!;
      m.pqAuth = Omemo2PqAuth(
        pqIdentityKey: a.pqIdentityKey,
        pqSignature: a.pqSignature,
        ikSignature: _flip(a.ikSignature),
      );
      await expectLater(
        atBob(m),
        throwsCrypto<Omemo2HandshakeAuthenticationException>(),
      );
      await expectUntouched();
    });

    test('another PQ identity key (substitution)', () async {
      final mallory = await Peer.create('mallory@example.com');
      final m = await opening();
      final a = m.pqAuth!;
      m.pqAuth = Omemo2PqAuth(
        pqIdentityKey: mallory.manager.pqIdentityKey,
        pqSignature: a.pqSignature,
        ikSignature: a.ikSignature,
      );
      await expectLater(
        atBob(m),
        throwsCrypto<Omemo2HandshakeAuthenticationException>(),
      );
      await expectUntouched();
    });

    test('a forwarded stanza: another sender JID', () async {
      final m = await opening();
      await expectLater(
        atBob(m, from: 'mallory@example.com'),
        throwsCrypto<Omemo2HandshakeAuthenticationException>(),
      );
      expect(bob.store.pins, isEmpty);
    });

    test('a key added after signing (header rewritten)', () async {
      final m = await opening();
      final kex = m.keysByJid[bob.jid]!.single;
      final rewritten = wire(
        Omemo2EncryptedMessage(
          sid: m.sid,
          payload: m.payload,
          commit: m.commit,
          keysByJid: {
            bob.jid: [kex],
            'carol@example.com': [Omemo2Key(rid: 5, data: kex.data, kex: true)],
          },
        )..pqAuth = m.pqAuth,
      );
      await expectLater(
        atBob(rewritten),
        throwsCrypto<Omemo2HandshakeAuthenticationException>(),
      );
      await expectUntouched();
    });

    test('a pinned PQ identity that differs', () async {
      final m = await opening();
      await bob.store.replacePin(
        alice.jid,
        alice.manager.fingerprint,
        Uint8List(omemo2PqIdentityKeyLength),
      );
      await expectLater(
        atBob(m),
        throwsCrypto<Omemo2PqIdentityChangedException>(),
      );
      expect(await bob.manager.hasSession(alice.jid, alice.id), isFalse);
    });
  });

  group('session building', () {
    test('a bundle that does not verify', () async {
      final b = bob.published!;
      final forged = Omemo2Bundle(
        signedPreKeyId: b.signedPreKeyId,
        signedPreKey: b.signedPreKey,
        signedPreKeySignature: b.signedPreKeySignature,
        identityKey: b.identityKey,
        preKeys: b.preKeys,
        kemSignedPreKeyId: b.kemSignedPreKeyId,
        kemSignedPreKey: b.kemSignedPreKey,
        kemSignedPreKeySignature: b.kemSignedPreKeySignature,
        kemPreKeys: b.kemPreKeys.sublist(1),
        pqIdentity: b.pqIdentity,
      );
      await expectLater(
        alice.manager.buildSession(bob.jid, bob.id, forged),
        throwsCrypto<Omemo2BundleRefusedException>(),
      );
      expect(alice.store.pins, isEmpty);
      expect(await alice.manager.hasSession(bob.jid, bob.id), isFalse);
    });

    test('a bundle without PQ identity (never downgrade)', () async {
      final b = bob.published!;
      final classical = Omemo2Bundle(
        signedPreKeyId: b.signedPreKeyId,
        signedPreKey: b.signedPreKey,
        signedPreKeySignature: b.signedPreKeySignature,
        identityKey: b.identityKey,
        preKeys: b.preKeys,
        kemSignedPreKeyId: b.kemSignedPreKeyId,
        kemSignedPreKey: b.kemSignedPreKey,
        kemSignedPreKeySignature: b.kemSignedPreKeySignature,
        kemPreKeys: b.kemPreKeys,
        pqIdentity: null,
      );
      await expectLater(
        alice.manager.buildSession(bob.jid, bob.id, classical),
        throwsCrypto<Omemo2BundleRefusedException>(),
      );
    });

    test('a PQ identity conflicting with the pin', () async {
      await alice.store.replacePin(
        bob.jid,
        bob.manager.fingerprint,
        Uint8List(omemo2PqIdentityKeyLength),
      );
      await expectLater(
        alice.manager.buildSession(bob.jid, bob.id, bob.published!),
        throwsCrypto<Omemo2PqIdentityChangedException>(),
      );
    });

    test('no one-time EC pre-key unless explicitly allowed', () async {
      final b = bob.published!;
      final empty = Omemo2Bundle(
        signedPreKeyId: b.signedPreKeyId,
        signedPreKey: b.signedPreKey,
        signedPreKeySignature: b.signedPreKeySignature,
        identityKey: b.identityKey,
        preKeys: const {},
        kemSignedPreKeyId: b.kemSignedPreKeyId,
        kemSignedPreKey: b.kemSignedPreKey,
        kemSignedPreKeySignature: b.kemSignedPreKeySignature,
        kemPreKeys: b.kemPreKeys,
        pqIdentity: b.pqIdentity,
      );
      await expectLater(
        alice.manager.buildSession(bob.jid, bob.id, empty),
        throwsCrypto<Omemo2BundleRefusedException>(),
      );
    });
  });

  group('key routing', () {
    test('a key for our device under another JID is not ours', () async {
      final m = await opening();
      final key = m.keysByJid[bob.jid]!.single;
      final misrouted = Omemo2EncryptedMessage(
        sid: m.sid,
        payload: m.payload,
        commit: m.commit,
        keysByJid: {
          'eve@example.com': [key],
        },
      )..pqAuth = m.pqAuth;
      await expectLater(
        atBob(misrouted),
        throwsCrypto<Omemo2NotEncryptedForThisDeviceException>(),
      );
      await expectUntouched();
    });

    test('a key for another of our devices is not ours', () async {
      final m = await opening();
      final key = m.keysByJid[bob.jid]!.single;
      final other = Omemo2EncryptedMessage(
        sid: m.sid,
        payload: m.payload,
        commit: m.commit,
        keysByJid: {
          bob.jid: [Omemo2Key(rid: bob.id + 1, data: key.data, kex: true)],
        },
      )..pqAuth = m.pqAuth;
      await expectLater(
        atBob(other),
        throwsCrypto<Omemo2NotEncryptedForThisDeviceException>(),
      );
    });
  });

  group('replay', () {
    test('the same stanza twice is a duplicate', () async {
      await atBob(await opening());
      final complete = await bob.manager.buildEmptyMessage(alice.jid, alice.id);
      await alice.manager.decrypt(
        wire(complete!),
        from: bob.jid,
        expectedTo: alice.jid,
      );
      final m = wire(
        await alice.manager.encrypt(
          recipients: [bob.jid],
          to: bob.jid,
          body: 'y',
        ),
      );
      await atBob(m);
      await expectLater(
        atBob(m),
        throwsCrypto<Omemo2DuplicateMessageException>(),
      );
    });

    test(
      'a consumed one-time pre-key stays consumed across a restart',
      () async {
        final m = await opening();
        final used = (await atBob(m)).content!.body;
        expect(used, 'x');
        // The session is lost (or an attacker replays to a reset device).
        await bob.store.deleteSession(alice.jid, alice.id);
        await bob.restart();
        await expectLater(atBob(m), throwsCrypto());
        expect(await bob.manager.hasSession(alice.jid, alice.id), isFalse);
      },
    );

    test('a last-resort KEM handshake is recorded, persisted, and a repeat '
        'refused', () async {
      // Bob re-signs his bundle without one-time KEM keys so Alice must use
      // the kem-spk.
      final b = bob.published!;
      final device = bob.manager.device;
      final binding = auth.computeKemBinding(
        kemSignedPreKeyId: b.kemSignedPreKeyId,
        kemSignedPreKeyPublic: b.kemSignedPreKey,
        oneTime: const [],
      );
      final sig = await auth.signBundle(
        identityKeyPair: device.identityKeyPair,
        pqIdentityKeyPair: device.pqIdentityKeyPair,
        signedPreKeyId: b.signedPreKeyId,
        signedPreKeyPublic: b.signedPreKey,
        kemBinding: binding,
      );
      final lastResortOnly = reparseBundle(
        Omemo2Bundle(
          signedPreKeyId: b.signedPreKeyId,
          signedPreKey: b.signedPreKey,
          signedPreKeySignature: b.signedPreKeySignature,
          identityKey: b.identityKey,
          preKeys: b.preKeys,
          kemSignedPreKeyId: b.kemSignedPreKeyId,
          kemSignedPreKey: b.kemSignedPreKey,
          kemSignedPreKeySignature: b.kemSignedPreKeySignature,
          kemPreKeys: const [],
          pqIdentity: Omemo2PqIdentity(
            identityKey: b.pqIdentity!.identityKey,
            signature: sig.pqSignature,
            ikSignature: sig.ikSignature,
          ),
        ),
      );
      await alice.manager.buildSession(bob.jid, bob.id, lastResortOnly);
      final m = wire(
        await alice.manager.encrypt(
          recipients: [bob.jid],
          to: bob.jid,
          body: 'z',
        ),
      );
      final ciphertext = m.keysByJid[bob.jid]!.single.data;
      final info = rs.parsePrekeyMessage(ciphertext: ciphertext);
      expect(info.kemPreKeyId, b.kemSignedPreKeyId);
      final ecPreKey = device.preKeys[info.preKeyId]!;

      expect((await atBob(m)).content!.body, 'z');
      expect(device.kemPreKeys.containsKey(b.kemSignedPreKeyId), isTrue);
      expect(device.lastResortUses, hasLength(1));
      await bob.restart();
      final restored = bob.manager.device;
      expect(restored.lastResortUses.single.kemPreKeyId, b.kemSignedPreKeyId);
      expect(restored.lastResortUses.single.baseKey, info.baseKey);

      // The same message against fresh state (EC pre-key restored): only
      // the recorded last-resort use stands in the way.
      Future<rs.PreKeyDecryptResult> replay(List<rs.KemPreKeyUse> seen) =>
          rs.sessionDecryptPrekey(
            local: restored.local,
            remoteJid: alice.jid,
            remoteDeviceId: alice.id,
            input: rs.PreKeyDecryptInput(
              ciphertext: ciphertext,
              signedPreKey: restored.signedPreKeys[info.signedPreKeyId],
              preKey: ecPreKey,
              kemPreKey: restored.kemPreKeys[b.kemSignedPreKeyId]!.record,
              seenLastResort: seen,
            ),
          );
      expect((await replay(const [])).kemUsed, isNotNull);
      await expectLater(
        replay([
          for (final u in restored.lastResortUses)
            rs.KemPreKeyUse(
              kemPreKeyId: u.kemPreKeyId,
              signedPreKeyId: u.signedPreKeyId,
              baseKey: u.baseKey,
            ),
        ]),
        throwsA(
          isA<OmemoPqError>().having(
            (e) => e.kind,
            'kind',
            OmemoPqErrorKind.reusedBaseKey,
          ),
        ),
      );
    });
  });

  group('payload', () {
    test('a flipped payload byte is refused', () async {
      final m = await opening();
      final tampered = Omemo2EncryptedMessage(
        sid: m.sid,
        payload: _flip(m.payload!, 3),
        commit: m.commit,
        keysByJid: m.keysByJid,
      )..pqAuth = m.pqAuth;
      await expectLater(atBob(tampered), throwsCrypto());
    });

    test('a missing commitment is refused', () async {
      final m = await opening();
      final stripped = Omemo2EncryptedMessage(
        sid: m.sid,
        payload: m.payload,
        keysByJid: m.keysByJid,
      )..pqAuth = m.pqAuth;
      await expectLater(atBob(stripped), throwsCrypto());
    });

    test('the wrong <to> (redirected from a MUC) is refused', () async {
      final m = await opening();
      await expectLater(atBob(m, to: 'room@muc.example.com'), throwsCrypto());
    });

    test('a forged sender device id is refused', () async {
      final m = await opening();
      final forged = Omemo2EncryptedMessage(
        sid: m.sid + 1,
        payload: m.payload,
        commit: m.commit,
        keysByJid: m.keysByJid,
      )..pqAuth = m.pqAuth;
      await expectLater(atBob(forged), throwsCrypto());
    });
  });

  group('trust', () {
    test('a compromised sender is not decrypted', () async {
      await atBob(await opening());
      await bob.store.setFingerprintStatus(
        alice.jid,
        alice.manager.fingerprint,
        const Omemo2FingerprintStatus(Omemo2Trust.compromised, active: true),
      );
      final m = wire(
        await alice.manager.encrypt(
          recipients: [bob.jid],
          to: bob.jid,
          body: 'y',
        ),
      );
      await expectLater(atBob(m), throwsCrypto());
    });

    test('untrusted devices get no key; nothing readable is refused', () async {
      await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
      await alice.store.setFingerprintStatus(
        bob.jid,
        bob.manager.fingerprint,
        const Omemo2FingerprintStatus(Omemo2Trust.untrusted, active: true),
      );
      await expectLater(
        alice.manager.encrypt(recipients: [bob.jid], to: bob.jid, body: 'x'),
        throwsCrypto<Omemo2NoRecipientException>(),
      );
      final empty = await alice.manager.encrypt(
        recipients: [bob.jid],
        to: bob.jid,
        body: 'x',
        acceptEmpty: true,
      );
      expect(empty.keysByJid, isEmpty);
    });

    test('session completion ignores trust but needs a session', () async {
      expect(await alice.manager.buildEmptyMessage(bob.jid, bob.id), isNull);
      await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
      await alice.store.setFingerprintStatus(
        bob.jid,
        bob.manager.fingerprint,
        const Omemo2FingerprintStatus(Omemo2Trust.untrusted, active: true),
      );
      expect(await alice.manager.buildEmptyMessage(bob.jid, bob.id), isNotNull);
    });
  });

  test(
    'a Whisper message without a session reports a broken session',
    () async {
      await atBob(await opening());
      final complete = await bob.manager.buildEmptyMessage(alice.jid, alice.id);
      await alice.manager.decrypt(
        wire(complete!),
        from: bob.jid,
        expectedTo: alice.jid,
      );
      final m = wire(
        await alice.manager.encrypt(
          recipients: [bob.jid],
          to: bob.jid,
          body: 'y',
        ),
      );
      await bob.store.deleteSession(alice.jid, alice.id);
      await expectLater(
        atBob(m),
        throwsA(
          isA<Omemo2BrokenSessionException>()
              .having((e) => e.jid, 'jid', alice.jid)
              .having((e) => e.deviceId, 'deviceId', alice.id),
        ),
      );
    },
  );

  test('a device state of another account is refused', () async {
    await expectLater(
      Omemo2Manager.open(bob.store, jid: 'mallory@example.com'),
      throwsStateError,
    );
  });
}
