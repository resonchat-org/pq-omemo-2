// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// End-to-end PQ-OMEMO2 between managers: the flows monocles runs when
// everything is in order. Attacks and failures are in security_test.dart.

import 'package:test/test.dart';

import 'package:omemo_pq/omemo_pq.dart';
import 'package:omemo_pq/src/int64.dart';
import 'package:omemo_pq/src/rust/api.dart' as bridge;
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/session.dart'
    as rs;

import 'support.dart';

void main() {
  setUpAll(OmemoPq.init);

  late Peer alice;
  late Peer bob;

  setUp(() async {
    alice = await Peer.create('alice@example.com');
    bob = await Peer.create('bob@example.com');
  });

  Future<Omemo2EncryptedMessage> send(Peer from, Peer to, String body) async =>
      wire(
        await from.manager.encrypt(
          recipients: [to.jid],
          to: to.jid,
          body: body,
        ),
      );

  Future<Omemo2DecryptResult> receive(
    Peer at,
    Peer from,
    Omemo2EncryptedMessage m,
  ) => at.manager.decryptMessage(m, from: from.jid);

  /// Alice opens with a pre-key message and Bob completes the session.
  Future<void> establish() async {
    await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
    await receive(bob, alice, await send(alice, bob, 'hi'));
    final complete = await bob.manager.encryptKeyTransport(alice.jid, alice.id);
    await receive(alice, bob, wire(complete!));
  }

  test('full conversation with pq-auth, SCE content and pins', () async {
    await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
    expect(
      await alice.store.pinnedPqIdentity(
        bob.jid,
        omemo2ClassicalFingerprint(bob.manager.identityKey),
      ),
      bob.manager.pqIdentityKey,
    );
    // Blind trust before verification: a new contact key is trusted.
    expect(
      (await alice.manager.sessionTrust(bob.jid, bob.id)).isTrustedAndActive,
      isTrue,
    );

    final first = await alice.manager.encrypt(
      recipients: [bob.jid],
      to: bob.jid,
      body: 'hello bob',
      extraContent: [
        omemo2Element('thread', xmlns: 'jabber:client', text: 't'),
      ],
    );
    expect(first.pqAuth, isNotNull);
    expect(first.keysByJid[bob.jid]!.single.kex, isTrue);

    final r1 = await bob.manager.decryptMessage(
      first,
      from: '${alice.jid}/phone',
    );
    expect(r1.content!.body, 'hello bob');
    expect(r1.content!.elements.map((e) => e.name.local), ['body', 'thread']);
    expect(r1.preKeyMessage, isTrue);
    expect(r1.republishBundle, isTrue);
    expect(r1.pqPinMissing, isFalse);
    expect(r1.fingerprint, alice.manager.fingerprint);
    expect(
      await bob.manager.hybridFingerprintFor(
        alice.jid,
        alice.manager.fingerprint,
      ),
      alice.manager.hybridFingerprint,
    );

    // Bob completes the session; Alice's next message is a plain Whisper.
    final complete = await bob.manager.encryptKeyTransport(alice.jid, alice.id);
    final r2 = await receive(alice, bob, wire(complete!));
    expect(r2.content!.isEmpty, isTrue);
    expect(r2.preKeyMessage, isFalse);

    final second = await send(alice, bob, 'again');
    expect(second.pqAuth, isNull);
    expect(second.keysByJid[bob.jid]!.single.kex, isFalse);
    final r3 = await receive(bob, alice, second);
    expect(r3.content!.body, 'again');
    expect(r3.preKeyMessage, isFalse);
  });

  test('until the session is completed every message stays a pre-key '
      'message under the same pin', () async {
    await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
    for (var i = 0; i < 3; i++) {
      final m = await send(alice, bob, '$i');
      expect(m.keysByJid[bob.jid]!.single.kex, isTrue);
      final r = await receive(bob, alice, m);
      expect(r.content!.body, '$i');
      expect(r.preKeyMessage, isTrue);
    }
    expect(bob.store.pins, hasLength(1));
  });

  test('out-of-order delivery decrypts every message once', () async {
    await establish();
    final messages = [for (var i = 0; i < 5; i++) await send(alice, bob, '$i')];
    for (final i in [3, 0, 4, 2, 1]) {
      expect((await receive(bob, alice, messages[i])).content!.body, '$i');
    }
  });

  test('concurrent calls on one manager are serialized', () async {
    await establish();
    final sends = await Future.wait([
      for (var i = 0; i < 8; i++)
        alice.manager.encrypt(recipients: [bob.jid], to: bob.jid, body: '$i'),
    ]);
    final bodies = await Future.wait([
      for (final m in sends) receive(bob, alice, wire(m)),
    ]);
    expect(bodies.map((r) => r.content!.body), [
      for (var i = 0; i < 8; i++) '$i',
    ]);
  });

  test('device sync rebuilds a stale unacknowledged session', () async {
    final bundle = bob.published!;
    final preKey = bundle.preKeys.entries.first;
    final kem = bundle.kemPreKeys.first;
    final pq = bundle.pqIdentity!;
    final record = await bridge.sessionProcessBundle(
      local: alice.manager.device.local,
      remoteJid: bob.jid,
      remoteDeviceId: bob.id,
      bundle: rs.PreKeyBundleData(
        preKeyId: preKey.key,
        preKeyPublic: preKey.value,
        signedPreKeyId: bundle.signedPreKeyId,
        signedPreKeyPublic: bundle.signedPreKey,
        signedPreKeySignature: bundle.signedPreKeySignature,
        kemPreKeyId: kem.id,
        kemPreKeyPublic: kem.publicKey,
        kemPreKeySignature: kem.signature,
        identityKey: bundle.identityKey,
        pqIdentityKey: pq.pqIdentityKey,
        pqSignature: pq.pqSignature,
        ikSignature: pq.ikSignature,
        kemBinding: bundle.kemBinding(),
      ),
      nowMs: omemo2EpochMs(DateTime.now().subtract(const Duration(days: 31))),
    );
    await alice.store.storeSession(bob.jid, bob.id, record);

    final update = await alice.manager.registerDevices(bob.jid, {bob.id});
    expect(update.devicesNeedingSession, {bob.id});
    await alice.manager.buildSession(bob.jid, bob.id, bundle, ifNeeded: true);
    final message = await send(alice, bob, 'after expiry');
    expect((await receive(bob, alice, message)).content?.body, 'after expiry');
  });

  test('a late bundle fetch preserves an established session', () async {
    await establish();
    await alice.manager.buildSession(
      bob.jid,
      bob.id,
      bob.published!,
      ifNeeded: true,
    );

    final message = await send(alice, bob, 'still established');
    expect(message.keysByJid[bob.jid]!.single.kex, isFalse);
    expect(
      (await receive(bob, alice, message)).content?.body,
      'still established',
    );
  });

  test('a failing call does not wedge the manager', () async {
    await expectLater(
      alice.manager.encrypt(recipients: [bob.jid], to: bob.jid, body: 'x'),
      throwsA(isA<Omemo2NoRecipientException>()),
    );
    await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
    expect(
      await alice.manager.encrypt(
        recipients: [bob.jid],
        to: bob.jid,
        body: 'x',
      ),
      isNotNull,
    );
  });

  test('sessions survive a restart of both sides', () async {
    await establish();
    await alice.restart();
    await bob.restart();
    expect(
      (await receive(bob, alice, await send(alice, bob, 'a'))).content!.body,
      'a',
    );
    expect(
      (await receive(alice, bob, await send(bob, alice, 'b'))).content!.body,
      'b',
    );
  });

  test('device list (de)activates session trust', () async {
    await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
    final update = await alice.manager.registerDevices(bob.jid, {bob.id + 1});
    expect(update.devicesNeedingSession, {bob.id + 1});
    expect((await alice.manager.sessionTrust(bob.jid, bob.id)).active, isFalse);
    await expectLater(
      alice.manager.encrypt(recipients: [bob.jid], to: bob.jid, body: 'x'),
      throwsA(isA<Omemo2NoRecipientException>()),
    );
    await alice.manager.registerDevices(bob.jid, {bob.id});
    expect((await alice.manager.sessionTrust(bob.jid, bob.id)).active, isTrue);
    final own = await alice.manager.registerDevices(alice.jid, {});
    expect(own.ownDeviceMissing, isTrue);
    final ownListed = await alice.manager.registerDevices(alice.jid, {
      alice.id,
    });
    expect(ownListed.ownDeviceMissing, isFalse);
    expect(ownListed.devicesNeedingSession, isEmpty);
  });

  test(
    'removing a device does not disable another device with the same key',
    () async {
      final removedDeviceId = bob.id == 1 ? 2 : 1;
      await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
      await alice.manager.buildSession(
        bob.jid,
        removedDeviceId,
        bob.published!,
      );

      await alice.manager.registerDevices(bob.jid, {bob.id});

      final message = await send(alice, bob, 'still reachable');
      expect(message.keysByJid[bob.jid]!.map((key) => key.rid), [bob.id]);
      expect(
        (await receive(bob, alice, message)).content?.body,
        'still reachable',
      );
    },
  );

  test('MUC: <to> is the room, own other devices get keys', () async {
    final alice2 = await Peer.create('alice@example.com');
    await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
    await alice.manager.buildSession(alice2.jid, alice2.id, alice2.published!);
    const room = 'room@muc.example.com';
    final m = wire(
      await alice.manager.encrypt(
        recipients: [bob.jid],
        to: room,
        body: 'hi room',
      ),
    );
    expect(m.keysByJid.keys.toSet(), {bob.jid, alice.jid});
    final atBob = await bob.manager.decryptMessage(
      m,
      from: alice.jid,
      expectedTo: room,
    );
    expect(atBob.content!.body, 'hi room');
    final atAlice2 = await alice2.manager.decryptMessage(
      m,
      from: alice.jid,
      expectedTo: room,
    );
    expect(atAlice2.content!.body, 'hi room');
  });

  test(
    'a message to ourselves needs acceptEmpty and reaches our devices',
    () async {
      final alice2 = await Peer.create('alice@example.com');
      await alice.manager.buildSession(
        alice2.jid,
        alice2.id,
        alice2.published!,
      );
      await expectLater(
        alice.manager.encrypt(
          recipients: [alice.jid],
          to: alice.jid,
          body: 'x',
        ),
        throwsA(isA<Omemo2NoRecipientException>()),
      );
      final m = wire(
        await alice.manager.encrypt(
          recipients: [alice.jid],
          to: alice.jid,
          body: 'note',
          acceptEmpty: true,
        ),
      );
      expect(m.keysByJid[alice.jid]!.single.rid, alice2.id);
      final r = await alice2.manager.decryptMessage(
        m,
        from: alice.jid,
        expectedTo: alice.jid,
      );
      expect(r.content!.body, 'note');
    },
  );

  test('reflection of own message is recognized', () async {
    await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
    final m = await send(alice, bob, 'x');
    final r = await alice.manager.decryptMessage(
      m,
      from: alice.jid,
      expectedTo: bob.jid,
    );
    expect(r.reflected, isTrue);
    expect(r.content, isNull);
  });

  test(
    'a payload-less message is accepted without touching sessions',
    () async {
      final r = await bob.manager.decryptMessage(
        Omemo2EncryptedMessage(sid: 77),
        from: alice.jid,
        expectedTo: bob.jid,
      );
      expect(r.content, isNull);
      expect(r.senderDeviceId, 77);
    },
  );

  test(
    'heartbeat is due once the counter reaches 53, once per ratchet',
    () async {
      await establish();
      var due = 0;
      for (var i = 1; i <= 60; i++) {
        final r = await receive(bob, alice, await send(alice, bob, '$i'));
        if (r.heartbeatDue) due++;
      }
      expect(due, 1);
    },
  );

  test(
    'a missing PQ pin is reported once and filled from the bundle',
    () async {
      await establish();
      final fp = alice.manager.fingerprint;
      bob.store.pins.clear();
      final r1 = await receive(bob, alice, await send(alice, bob, '1'));
      expect(r1.pqPinMissing, isTrue);
      final r2 = await receive(bob, alice, await send(alice, bob, '2'));
      expect(r2.pqPinMissing, isFalse);
      expect(
        await bob.manager.reconcilePqPin(alice.jid, alice.id, alice.published!),
        Omemo2PinReconcileResult.pinned,
      );
      expect(
        await bob.store.pinnedPqIdentity(alice.jid, fp),
        alice.manager.pqIdentityKey,
      );
      expect(
        await bob.manager.reconcilePqPin(alice.jid, alice.id, alice.published!),
        Omemo2PinReconcileResult.alreadyPinned,
      );
    },
  );

  test('hybrid verification from a scanned URI', () async {
    await alice.manager.buildSession(bob.jid, bob.id, bob.published!);
    final fp = bob.manager.fingerprint;
    expect(
      await alice.manager.verifyHybridFingerprint(
        bob.jid,
        fp,
        bob.manager.hybridFingerprint.toUpperCase(),
      ),
      isTrue,
    );
    expect(
      await alice.manager.verifyHybridFingerprint(bob.jid, fp, 'c' * 128),
      isFalse,
    );
  });
}
