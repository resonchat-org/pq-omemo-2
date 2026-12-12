// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Attacks and failure paths: each test changes one thing an adversary or a
// fault controls and checks the stanza is refused without side effects.

import 'dart:typed_data';

import 'package:test/test.dart';

import 'package:omemo_pq/omemo_pq.dart';
import 'package:omemo_pq/src/constants.dart' show omemo2PqIdentityKeyLength;
import 'package:omemo_pq/src/rust/api.dart' as bridge;
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/auth.dart'
    as auth;
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/error.dart';
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/session.dart'
    as rs;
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

  Future<Omemo2EncryptedMessage> fromAlice(String body) async => wire(
    await alice.manager.encrypt(recipients: [bob.jid], to: bob.jid, body: body),
  );

  Future<Omemo2EncryptedMessage> opening() async {
    await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
    return fromAlice('x');
  }

  Future<Omemo2DecryptResult> atBob(
    Omemo2EncryptedMessage m, {
    String? from,
    String? to,
  }) => bob.manager.decryptMessage(m, from: from ?? alice.jid, expectedTo: to);

  Future<void> establishAtBob() async {
    await atBob(await opening());
    final reply = await bob.manager.encryptKeyTransport(alice.jid, alice.id);
    await alice.manager.decryptMessage(wire(reply!), from: bob.jid);
  }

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
    for (final alterKemBinding in [true, false]) {
      test(
        alterKemBinding
            ? 'a bundle with a changed KEM binding leaves no pin or session'
            : 'an invalid signed pre-key signature leaves no pin or session',
        () async {
          final b = bob.published!;
          final forged = Omemo2Bundle(
            signedPreKeyId: b.signedPreKeyId,
            signedPreKey: b.signedPreKey,
            signedPreKeySignature: alterKemBinding
                ? b.signedPreKeySignature
                : _flip(b.signedPreKeySignature),
            identityKey: b.identityKey,
            preKeys: b.preKeys,
            kemSignedPreKeyId: b.kemSignedPreKeyId,
            kemSignedPreKey: b.kemSignedPreKey,
            kemSignedPreKeySignature: b.kemSignedPreKeySignature,
            kemPreKeys: alterKemBinding
                ? b.kemPreKeys.sublist(1)
                : b.kemPreKeys,
            pqIdentity: b.pqIdentity,
          );
          expect(await forged.verifyPqIdentity(), !alterKemBinding);
          await expectLater(
            alice.manager.buildSession(bob.jid, bob.id, forged),
            throwsCrypto<Omemo2BundleRefusedException>(),
          );
          expect(alice.store.pins, isEmpty);
          expect(await alice.manager.hasSession(bob.jid, bob.id), isFalse);
        },
      );
    }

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

    test(
      'both peers must allow handshakes without a one-time EC key',
      () async {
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

        alice.manager.allowSessionWithoutOneTimePreKey = true;
        await alice.manager.buildSession(bob.jid, bob.id, empty);
        final outgoing = await alice.manager.encrypt(
          recipients: [bob.jid],
          to: bob.jid,
          body: 'signed pre-key',
        );
        final message = wire(outgoing);
        await expectLater(atBob(message), throwsCrypto());
        await expectUntouched();

        bob.manager.allowSessionWithoutOneTimePreKey = true;
        expect((await atBob(message)).content?.body, 'signed pre-key');
        expect(
          bob.manager.device.preKeys,
          hasLength(omemo2NumPreKeysToPublish),
        );
      },
    );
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
      await establishAtBob();
      final m = await fromAlice('y');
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
        await expectLater(
          atBob(m),
          throwsA(
            isA<Omemo2BrokenSessionException>()
                .having((e) => e.jid, 'jid', alice.jid)
                .having((e) => e.deviceId, 'deviceId', alice.id),
          ),
        );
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
      final sig = await bridge.signBundle(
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
            pqIdentityKey: b.pqIdentity!.pqIdentityKey,
            pqSignature: sig.pqSignature,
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
          bridge.sessionDecryptPrekey(
            local: restored.local,
            remoteJid: alice.jid,
            remoteDeviceId: alice.id,
            input: rs.PreKeyDecryptInput(
              ciphertext: ciphertext,
              signedPreKey: restored.signedPreKeys[info.signedPreKeyId],
              preKey: ecPreKey,
              kemPreKey: restored.kemPreKeys[b.kemSignedPreKeyId]!.record,
              lastResortUses: seen,
            ),
          );
      expect((await replay(const [])).kemPreKeyUse, isNotNull);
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
    for (final (description, change) in [
      (
        'damaged payload',
        (Omemo2EncryptedMessage m) => (_flip(m.payload!), m.commit),
      ),
      (
        'short payload',
        (Omemo2EncryptedMessage m) => (Uint8List(15), m.commit),
      ),
      ('missing commitment', (Omemo2EncryptedMessage m) => (m.payload, null)),
      (
        'short commitment',
        (Omemo2EncryptedMessage m) => (m.payload, Uint8List(63)),
      ),
    ]) {
      test('a $description leaves the session untouched', () async {
        final m = await opening();
        final (payload, commit) = change(m);
        final malformed = Omemo2EncryptedMessage(
          sid: m.sid,
          payload: payload,
          commit: commit,
          keysByJid: m.keysByJid,
        )..pqAuth = m.pqAuth;
        await expectLater(atBob(malformed), throwsCrypto());
        await expectUntouched();
        expect((await atBob(m)).content?.body, 'x');
      });
    }

    test(
      'wrong SCE recipient leaves an established ratchet untouched',
      () async {
        await establishAtBob();
        final message = await fromAlice('ratchet');
        expect(message.keysByJid[bob.jid]!.single.kex, isFalse);
        final before = await bob.store.loadSession(alice.jid, alice.id);
        await expectLater(
          atBob(message, to: 'room@muc.example.com'),
          throwsCrypto(),
        );
        expect(await bob.store.loadSession(alice.jid, alice.id), before);
        expect((await atBob(message)).content?.body, 'ratchet');
      },
    );

    test(
      'tries the next wrapped key when the first opens a different payload',
      () async {
        await establishAtBob();
        final first = await fromAlice('first');
        final second = await fromAlice('second');
        second.keysByJid[bob.jid]!.insert(0, first.keysByJid[bob.jid]!.single);
        expect((await atBob(second)).content?.body, 'second');
        expect((await atBob(first)).content?.body, 'first');
      },
    );
  });

  group('trust', () {
    test('a compromised fingerprint cannot open a new session', () async {
      await bob.store.setFingerprintStatus(
        alice.jid,
        alice.manager.fingerprint,
        const Omemo2FingerprintStatus(Omemo2Trust.compromised, active: true),
      );
      await expectLater(atBob(await opening()), throwsCrypto());
      await expectUntouched();
    });

    test(
      'a compromised fingerprint cannot use an established session',
      () async {
        await establishAtBob();
        await bob.store.setFingerprintStatus(
          alice.jid,
          alice.manager.fingerprint,
          const Omemo2FingerprintStatus(Omemo2Trust.compromised, active: true),
        );
        await expectLater(atBob(await fromAlice('y')), throwsCrypto());
      },
    );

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
      expect(await alice.manager.encryptKeyTransport(bob.jid, bob.id), isNull);
      await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
      await alice.store.setFingerprintStatus(
        bob.jid,
        bob.manager.fingerprint,
        const Omemo2FingerprintStatus(Omemo2Trust.untrusted, active: true),
      );
      expect(
        await alice.manager.encryptKeyTransport(bob.jid, bob.id),
        isNotNull,
      );
    });
  });

  test(
    'a Whisper message without a session reports a broken session',
    () async {
      await atBob(await opening());
      final complete = await bob.manager.encryptKeyTransport(
        alice.jid,
        alice.id,
      );
      await alice.manager.decryptMessage(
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
