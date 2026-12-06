// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// The OMEMO2 engine: monocles `AxolotlService` (OMEMO2 parts),
// `XmppOmemo2Message` and `XmppAxolotlSession` over the pq-omemo-2 bindings.
// XMPP transport (PEP fetch/publish, stanza routing, UI) stays with the app.

import 'dart:math';
import 'dart:typed_data';

import 'package:xml/xml.dart';

import 'package:omemo_pq/src/bundle.dart';
import 'package:omemo_pq/src/constants.dart';
import 'package:omemo_pq/src/device.dart';
import 'package:omemo_pq/src/errors.dart';
import 'package:omemo_pq/src/fingerprint.dart';
import 'package:omemo_pq/src/int64.dart';
import 'package:omemo_pq/src/jid.dart';
import 'package:omemo_pq/src/lock.dart';
import 'package:omemo_pq/src/message.dart';
import 'package:omemo_pq/src/payload.dart';
import 'package:omemo_pq/src/rust/api/auth.dart' as auth;
import 'package:omemo_pq/src/rust/api/error.dart';
import 'package:omemo_pq/src/rust/api/session.dart' as rs;
import 'package:omemo_pq/src/sce.dart';
import 'package:omemo_pq/src/store.dart';
import 'package:omemo_pq/src/trust.dart';

/// `XmppOmemo2Message.VerifiedHandshake`.
class Omemo2VerifiedHandshake {
  const Omemo2VerifiedHandshake({
    required this.senderName,
    required this.ikFingerprint,
    required this.pqIdentityKey,
    required this.newlyPinned,
  });

  final String senderName;
  final String ikFingerprint;
  final Uint8List pqIdentityKey;

  /// This handshake wrote the pin (first contact): refresh key lists.
  final bool newlyPinned;
}

/// Outcome of [Omemo2Manager.decrypt].
class Omemo2DecryptResult {
  const Omemo2DecryptResult({
    required this.senderJid,
    required this.senderDeviceId,
    this.content,
    this.fingerprint,
    this.handshake,
    this.preKeyMessage = false,
    this.republishBundle = false,
    this.heartbeatDue = false,
    this.pqPinMissing = false,
    this.reflected = false,
  });

  final String senderJid;
  final int senderDeviceId;

  /// Verified SCE content; null for a payload-less message or a reflection
  /// of our own message.
  final Omemo2SceContent? content;

  /// Classical fingerprint of the sender's session.
  final String? fingerprint;

  /// Set when a pre-key message was authenticated by `<pq-auth>`.
  final Omemo2VerifiedHandshake? handshake;

  /// A pre-key message was processed: run monocles
  /// `postPreKeyMessageHandling` — republish if [republishBundle], and send
  /// [Omemo2Manager.buildEmptyMessage] when the sender is trusted or was
  /// previously responded to.
  final bool preKeyMessage;

  /// One-time pre-keys were consumed or KEM stock is low: reconcile and
  /// republish the bundle.
  final bool republishBundle;

  /// XEP-0384 heartbeat: send [Omemo2Manager.buildEmptyMessage] now.
  final bool heartbeatDue;

  /// No PQ identity is pinned for the sender yet: fetch its bundle and call
  /// [Omemo2Manager.reconcilePqPin] (once per device per run).
  final bool pqPinMissing;

  /// Our own message reflected back (not encrypted for this device).
  final bool reflected;
}

/// Raised by [Omemo2Manager.encrypt] when no recipient device could be added.
class Omemo2NoRecipientException extends Omemo2CryptoException {
  const Omemo2NoRecipientException(super.message);
}

/// Outcome of [Omemo2Manager.reconcilePqPin].
enum Omemo2PinReconcileResult { pinned, alreadyPinned, invalidBundle, conflict }

/// Device list bookkeeping result (`registerDevices`).
class Omemo2DeviceListUpdate {
  const Omemo2DeviceListUpdate({
    required this.devicesWithoutSession,
    required this.ownDeviceMissing,
  });

  /// Listed devices we hold no session for (fetch their bundles).
  final Set<int> devicesWithoutSession;

  /// Our own device is absent from our own list: republish it.
  final bool ownDeviceMissing;
}

class Omemo2Manager {
  Omemo2Manager._(
    this.store,
    this._device, {
    required this.allowSessionWithoutOneTimePreKey,
    Random? random,
  }) : _random = random ?? Random.secure();

  /// Load the device state from [store], or create a new device for [jid].
  ///
  /// [allowSessionWithoutOneTimePreKey] is monocles'
  /// `isOmemo2SessionWithoutOnetimePrekeyAllowed` preference (default off).
  static Future<Omemo2Manager> open(
    Omemo2Store store, {
    required String jid,
    int? deviceId,
    bool allowSessionWithoutOneTimePreKey = false,
    Random? random,
  }) async {
    var device = await store.loadDeviceState();
    if (device != null && !omemo2SameBareJid(device.jid, jid)) {
      throw StateError(
        'OMEMO2 device state belongs to ${device.jid}, not $jid',
      );
    }
    if (device == null) {
      device = await Omemo2DeviceState.generate(
        jid: omemo2BareJid(jid),
        deviceId: deviceId,
        random: random,
      );
      await store.storeDeviceState(device);
    }
    return Omemo2Manager._(
      store,
      device,
      allowSessionWithoutOneTimePreKey: allowSessionWithoutOneTimePreKey,
      random: random,
    );
  }

  final Omemo2Store store;
  final Omemo2DeviceState _device;
  bool allowSessionWithoutOneTimePreKey;
  final Random _random;
  final SerialLock _lock = SerialLock();

  /// Last heartbeated sender ratchet key per device (`heartbeatRatchetKeys`).
  final Map<(String, int), Uint8List> _heartbeatRatchetKeys = {};

  /// `pqPinReconcileAttempts`.
  final Set<(String, int)> _pinReconcileAttempts = {};

  Omemo2DeviceState get device => _device;
  int get deviceId => _device.deviceId;
  String get jid => _device.jid;
  Uint8List get identityKey => _device.identityKey;
  Uint8List get pqIdentityKey => _device.pqIdentityKey;
  String get fingerprint => _device.fingerprint;
  String get hybridFingerprint => _device.hybridFingerprint;

  Future<void> _persist() => store.storeDeviceState(_device);

  // ------------------------------------------------------------ publishing

  /// `publishBundlesIfNeeded`: reconcile against the bundle currently on the
  /// server ([published]; null when missing or unparseable). Returns the
  /// bundle to publish, or null when the server copy is current.
  Future<Omemo2Bundle?> bundleToPublish(
    Omemo2Bundle? published, {
    bool force = false,
  }) => _lock.run(() async {
    final bundle = await _device.reconcileBundle(published, force: force);
    await _persist();
    return bundle;
  });

  /// `replenishKyberPreKeysIfNeeded`.
  bool get kemPreKeysLow => _device.kemPreKeysLow;

  // ---------------------------------------------------------- device lists

  /// `registerDevices(jid, ids, isOmemo2 = true)`: (de)activate session
  /// trust by list membership.
  Future<Omemo2DeviceListUpdate> registerDevices(
    String owner,
    Set<int> deviceIds,
  ) => _lock.run(() async {
    final name = omemo2BareJid(owner);
    final ids = {...deviceIds};
    final me = name == jid;
    final ownMissing = me && !ids.contains(deviceId);
    if (me) ids.remove(deviceId);
    final sessionIds = (await store.sessionDeviceIds(name)).toSet();
    for (final rid in sessionIds) {
      final fp = await _sessionFingerprint(name, rid);
      if (fp == null) continue;
      final status = await store.getFingerprintStatus(name, fp);
      if (status == null) continue;
      if (ids.contains(rid)) {
        if (!status.active) {
          await store.setFingerprintStatus(name, fp, status.toActive());
        }
      } else if (status.active) {
        await store.setFingerprintStatus(name, fp, status.toInactive());
      }
    }
    return Omemo2DeviceListUpdate(
      devicesWithoutSession: ids.difference(sessionIds),
      ownDeviceMissing: ownMissing,
    );
  });

  // ---------------------------------------------------------------- trust

  /// Classical fingerprint of the session with (jid, rid), if any.
  Future<String?> sessionFingerprint(String owner, int rid) =>
      _sessionFingerprint(omemo2BareJid(owner), rid);

  Future<String?> _sessionFingerprint(String name, int rid) async {
    final record = await store.loadSession(name, rid);
    if (record == null) return null;
    final ik = _sessionInfo(record)?.remoteIdentityKey;
    return ik == null ? null : omemo2ClassicalFingerprint(ik);
  }

  /// `XmppAxolotlSession.getTrust` for (jid, rid).
  Future<Omemo2FingerprintStatus> sessionTrust(String owner, int rid) async {
    final name = omemo2BareJid(owner);
    return omemo2SessionTrust(
      store,
      name,
      await _sessionFingerprint(name, rid),
    );
  }

  Future<bool> hasSession(String owner, int rid) async =>
      await store.loadSession(omemo2BareJid(owner), rid) != null;

  rs.SessionInfo? _sessionInfo(Uint8List record) {
    try {
      return rs.sessionInfo(
        session: record,
        nowMs: omemo2EpochMs(DateTime.now()),
      );
    } catch (_) {
      return null;
    }
  }

  // ----------------------------------------------------------------- pins

  /// `hybridFingerprintFor`: null when no PQ identity is pinned.
  Future<String?> hybridFingerprintFor(
    String owner,
    String classicalFingerprint,
  ) async => omemo2HybridFingerprintFor(
    classicalFingerprint,
    await store.pinnedPqIdentity(omemo2BareJid(owner), classicalFingerprint),
  );

  /// `verifyHybridFingerprint`, local half: true when the pinned PQ identity
  /// already matches [hybrid]. Otherwise fetch the device bundle and call
  /// [acceptHybridFingerprintFromBundle].
  Future<bool> verifyHybridFingerprint(
    String owner,
    String classicalFingerprint,
    String hybrid,
  ) async =>
      await hybridFingerprintFor(owner, classicalFingerprint) ==
      hybrid.toLowerCase();

  /// `verifyHybridFingerprint`, bundle half: re-pin when [bundle] carries
  /// [classicalFingerprint], verifies, and its PQ identity matches the
  /// scanned [hybrid]. The caller then marks the key verified.
  Future<bool> acceptHybridFingerprintFromBundle(
    String owner,
    String classicalFingerprint,
    String hybrid,
    Omemo2Bundle bundle,
  ) async {
    final pqIk = await _verifiedPqIdentityFromBundle(
      bundle,
      classicalFingerprint,
    );
    if (pqIk == null) return false;
    if (omemo2HybridFingerprint(bundle.identityKey, pqIk) !=
        hybrid.toLowerCase()) {
      return false;
    }
    await store.replacePin(omemo2BareJid(owner), classicalFingerprint, pqIk);
    return true;
  }

  /// Whether [decrypt]'s `pqPinMissing` reconciliation should run for
  /// (jid, rid) — at most once per device per run.
  bool _claimPinReconcile(String name, int rid) =>
      _pinReconcileAttempts.add((name, rid));

  /// `reconcileOmemo2PqPinFromBundle`: pin-fill only, never a re-pin.
  Future<Omemo2PinReconcileResult> reconcilePqPin(
    String owner,
    int rid,
    Omemo2Bundle bundle,
  ) async {
    final name = omemo2BareJid(owner);
    final fp = await _sessionFingerprint(name, rid);
    if (fp == null) return Omemo2PinReconcileResult.invalidBundle;
    if (await store.pinnedPqIdentity(name, fp) != null) {
      return Omemo2PinReconcileResult.alreadyPinned;
    }
    final pqIk = await _verifiedPqIdentityFromBundle(bundle, fp);
    if (pqIk == null) return Omemo2PinReconcileResult.invalidBundle;
    final pinned = await store.pinIfAbsent(name, fp, pqIk);
    return _bytesEqual(pinned, pqIk)
        ? Omemo2PinReconcileResult.pinned
        : Omemo2PinReconcileResult.conflict;
  }

  /// `verifiedOmemo2PqIdentityFromBundle`.
  Future<Uint8List?> _verifiedPqIdentityFromBundle(
    Omemo2Bundle bundle,
    String expectedIkFingerprint,
  ) async {
    if (bundle.pqIdentity == null) return null;
    if (omemo2ClassicalFingerprint(bundle.identityKey) !=
        expectedIkFingerprint) {
      return null;
    }
    if (!await bundle.verifyPqIdentity()) return null;
    return bundle.pqIdentity!.identityKey;
  }

  // ------------------------------------------------------ session building

  /// `buildSessionFromOmemo2PEP` for a fetched [bundle] of (owner, rid).
  ///
  /// Throws [Omemo2BundleRefusedException] (no PQ identity, bad signature,
  /// no one-time pre-key) or [Omemo2PqIdentityChangedException].
  Future<void> buildSession(
    String owner,
    int rid,
    Omemo2Bundle bundle,
  ) => _lock.run(() async {
    final name = omemo2BareJid(owner);
    if (bundle.preKeys.isEmpty && !allowSessionWithoutOneTimePreKey) {
      throw Omemo2BundleRefusedException(
        '$name/$rid has no one-time EC pre-keys left',
      );
    }
    int? pkId;
    Uint8List? pk;
    if (bundle.preKeys.isNotEmpty) {
      final ids = bundle.preKeys.keys.toList();
      pkId = ids[_random.nextInt(ids.length)];
      pk = bundle.preKeys[pkId];
    }
    final int kemId;
    final Uint8List kemPub;
    final Uint8List kemSig;
    if (bundle.kemPreKeys.isNotEmpty) {
      final k = bundle.kemPreKeys[_random.nextInt(bundle.kemPreKeys.length)];
      kemId = k.id;
      kemPub = k.publicKey;
      kemSig = k.signature;
    } else {
      kemId = bundle.kemSignedPreKeyId;
      kemPub = bundle.kemSignedPreKey;
      kemSig = bundle.kemSignedPreKeySignature;
    }

    final peerPq = bundle.pqIdentity;
    if (peerPq == null) {
      throw Omemo2BundleRefusedException(
        '$name/$rid published no usable PQ identity (never downgrade)',
      );
    }
    final ikFp = omemo2ClassicalFingerprint(bundle.identityKey);
    final pinned = await store.pinnedPqIdentity(name, ikFp);
    if (pinned != null && !_bytesEqual(pinned, peerPq.identityKey)) {
      throw Omemo2PqIdentityChangedException(name, ikFp);
    }
    if (!await bundle.verifyPqIdentity()) {
      throw Omemo2BundleRefusedException(
        'invalid OMEMO2 bundle signature for $name/$rid',
      );
    }
    final nowPinned = await store.pinIfAbsent(name, ikFp, peerPq.identityKey);
    if (!_bytesEqual(nowPinned, peerPq.identityKey)) {
      throw Omemo2PqIdentityChangedException(name, ikFp);
    }

    final existing = await store.loadSession(name, rid);
    final previousFp = await _sessionFingerprint(name, rid);
    final Uint8List record;
    try {
      record = await rs.sessionProcessBundle(
        local: _device.local,
        remoteJid: name,
        remoteDeviceId: rid,
        session: existing,
        bundle: rs.PreKeyBundleData(
          registrationId: 0,
          deviceId: rid,
          preKeyId: pkId,
          preKeyPublic: pk,
          signedPreKeyId: bundle.signedPreKeyId,
          signedPreKeyPublic: bundle.signedPreKey,
          signedPreKeySignature: bundle.signedPreKeySignature,
          kemPreKeyId: kemId,
          kemPreKeyPublic: kemPub,
          kemPreKeySignature: kemSig,
          identityKey: bundle.identityKey,
          pqIdentityKey: peerPq.identityKey,
          pqSignature: peerPq.signature,
          ikSignature: peerPq.ikSignature,
          kemBinding: bundle.kemBinding(),
        ),
        nowMs: omemo2EpochMs(DateTime.now()),
      );
    } on OmemoPqError catch (e) {
      throw Omemo2BundleRefusedException(
        'OMEMO2 session build error for $name/$rid: ${e.message}',
      );
    }
    await store.storeSession(name, rid, record);
    await omemo2SaveIdentity(
      store,
      name: name,
      deviceId: rid,
      fingerprint: ikFp,
      pinnedIdentityFingerprint: previousFp,
    );
  });

  // ------------------------------------------------------------- encrypt

  /// `encryptOmemo2` / `encryptOmemo2ContentElements` + `buildOmemo2Header`.
  ///
  /// [recipients] are the bare JIDs whose sessions get a key (the contact,
  /// or every MUC occupant's real JID); our own other devices are always
  /// added. [to] is the SCE `<to>`: the room bare JID in a MUC, otherwise
  /// the counterpart. Only trusted-and-active sessions are added. Unless
  /// [acceptEmpty] (empty MUC, chat with ourselves), a message no remote
  /// device can read is refused with [Omemo2NoRecipientException].
  Future<Omemo2EncryptedMessage> encrypt({
    required Iterable<String> recipients,
    required String? to,
    String? body,
    List<XmlElement> extraContent = const [],
    bool acceptEmpty = false,
  }) => _lock.run(() async {
    final envelope = omemo2BuildSceEnvelope(
      from: jid,
      to: to,
      body: body,
      extraContent: extraContent,
      random: _random,
    );
    final messageKey = omemo2GenerateMessageKey(_random);
    try {
      final sealed = omemo2EncryptPayload(
        messageKey: messageKey,
        from: jid,
        to: to,
        sid: deviceId,
        plaintext: omemo2SceBytes(envelope),
      );
      final message = Omemo2EncryptedMessage(
        sid: deviceId,
        payload: sealed.payload,
        commit: sealed.commit,
      );

      final remote = <(String, int)>[];
      for (final r in {for (final r in recipients) omemo2BareJid(r)}) {
        if (r == jid) continue;
        for (final rid in await store.sessionDeviceIds(r)) {
          remote.add((r, rid));
        }
      }
      if (remote.isEmpty && !acceptEmpty) {
        throw const Omemo2NoRecipientException(
          'no OMEMO2 session for recipient',
        );
      }
      var addedRemote = false;
      for (final (name, rid) in remote) {
        // Not `addedRemote |= await ...`: dart2wasm emits invalid wasm for it.
        if (await _addDevice(message, name, rid, messageKey)) {
          addedRemote = true;
        }
      }
      for (final rid in await store.sessionDeviceIds(jid)) {
        if (rid == deviceId) continue;
        await _addDevice(message, jid, rid, messageKey);
      }
      if (!addedRemote && !acceptEmpty) {
        throw const Omemo2NoRecipientException(
          'no trusted and active OMEMO2 recipient device — refusing to send',
        );
      }
      await _signPqAuthIfNeeded(message);
      return message;
    } finally {
      messageKey.fillRange(0, messageKey.length, 0);
    }
  });

  /// `completeOmemo2Session`: an empty SCE envelope (no body, no content)
  /// encrypted only for (owner, rid), ignoring trust. Used for session
  /// completion after a pre-key message, for healing and as the XEP-0384
  /// heartbeat. Send it as `type="chat"` with a store hint and EME, without
  /// a body. Null when there is no usable session.
  Future<Omemo2EncryptedMessage?> buildEmptyMessage(String owner, int rid) =>
      _lock.run(() async {
        final name = omemo2BareJid(owner);
        final envelope = omemo2BuildSceEnvelope(
          from: jid,
          to: name,
          random: _random,
        );
        final messageKey = omemo2GenerateMessageKey(_random);
        try {
          final sealed = omemo2EncryptPayload(
            messageKey: messageKey,
            from: jid,
            to: name,
            sid: deviceId,
            plaintext: omemo2SceBytes(envelope),
          );
          final message = Omemo2EncryptedMessage(
            sid: deviceId,
            payload: sealed.payload,
            commit: sealed.commit,
          );
          if (!await _addDevice(
            message,
            name,
            rid,
            messageKey,
            ignoreTrust: true,
          )) {
            return null;
          }
          await _signPqAuthIfNeeded(message);
          return message;
        } finally {
          messageKey.fillRange(0, messageKey.length, 0);
        }
      });

  /// `addDevice` → `XmppAxolotlSession.processSending`.
  Future<bool> _addDevice(
    Omemo2EncryptedMessage message,
    String name,
    int rid,
    Uint8List messageKey, {
    bool ignoreTrust = false,
  }) async {
    final record = await store.loadSession(name, rid);
    if (record == null) return false;
    if (!ignoreTrust) {
      final status = await omemo2SessionTrust(
        store,
        name,
        await _sessionFingerprint(name, rid),
      );
      if (!status.isTrustedAndActive) return false;
    }
    try {
      final result = await rs.sessionEncrypt(
        local: _device.local,
        remoteJid: name,
        remoteDeviceId: rid,
        session: record,
        plaintext: messageKey,
        nowMs: omemo2EpochMs(DateTime.now()),
      );
      await store.storeSession(name, rid, result.session);
      message.addKey(
        name,
        Omemo2Key(rid: rid, data: result.ciphertext, kex: result.prekey),
      );
      return true;
    } on OmemoPqError {
      return false;
    }
  }

  /// `signPqAuthIfNeeded`: a header carrying any pre-key message must carry
  /// `<pq-auth>`. Failing to sign refuses the send.
  Future<void> _signPqAuthIfNeeded(Omemo2EncryptedMessage message) async {
    if (message.pqAuth != null) return;
    final kex = message.kexEntries();
    if (kex.isEmpty) return;
    try {
      final sigs = await auth.signKexAuth(
        senderJid: jid,
        senderDeviceId: deviceId,
        identityKeyPair: _device.identityKeyPair,
        pqIdentityKeyPair: _device.pqIdentityKeyPair,
        keys: [
          for (final e in kex)
            auth.KexAuthKey(
              recipientJid: e.jid,
              recipientDeviceId: e.rid,
              prekeyMessage: e.data,
            ),
        ],
      );
      message.pqAuth = Omemo2PqAuth(
        pqIdentityKey: _device.pqIdentityKey,
        pqSignature: sigs.pqSignature,
        ikSignature: sigs.ikSignature,
      );
    } on OmemoPqError catch (e) {
      throw Omemo2CryptoException('could not sign <pq-auth>', e);
    }
  }

  // ------------------------------------------------------------- decrypt

  /// `processReceivingOmemo2PayloadMessage`.
  ///
  /// [from] is the sender's (real) JID. [expectedTo] is the SCE `<to>` to
  /// require: the room bare JID in a MUC, our bare JID for an incoming 1:1
  /// message, the counterpart for a carbon of our own message.
  /// [stanzaTimestamp] is the delay/MAM stamp or receive time.
  Future<Omemo2DecryptResult> decrypt(
    Omemo2EncryptedMessage message, {
    required String from,
    required String? expectedTo,
    DateTime? stanzaTimestamp,
  }) => _lock.run(() async {
    final sender = omemo2BareJid(from);
    final sid = message.sid;
    if (!message.hasPayload) {
      return Omemo2DecryptResult(senderJid: sender, senderDeviceId: sid);
    }
    final Omemo2VerifiedHandshake? handshake;
    final _Received received;
    try {
      handshake = await _verifyHandshake(message, sender);
      received = await _extractKey(message, sender);
    } on Omemo2NotEncryptedForThisDeviceException {
      if (sender == jid && sid == deviceId) {
        return Omemo2DecryptResult(
          senderJid: sender,
          senderDeviceId: sid,
          reflected: true,
        );
      }
      rethrow;
    }

    final content = await _decryptPayload(
      message,
      received.messageKey,
      sender,
      expectedTo,
      stanzaTimestamp,
    );

    var heartbeatDue = false;
    final fp = await _sessionFingerprint(sender, sid);
    if (received.counter != null &&
        received.counter! >= omemo2HeartbeatCounterThreshold) {
      final previous = _heartbeatRatchetKeys[(sender, sid)];
      if (previous == null || !_bytesEqual(previous, received.ratchetKey!)) {
        _heartbeatRatchetKeys[(sender, sid)] = received.ratchetKey!;
        heartbeatDue = (await omemo2SessionTrust(
          store,
          sender,
          fp,
        )).isTrustedAndActive;
      }
    }
    final pinMissing =
        fp != null &&
        await store.pinnedPqIdentity(sender, fp) == null &&
        _claimPinReconcile(sender, sid);

    return Omemo2DecryptResult(
      senderJid: sender,
      senderDeviceId: sid,
      content: content,
      fingerprint: fp,
      handshake: handshake,
      preKeyMessage: received.preKey,
      republishBundle:
          received.preKey &&
          (received.consumedPreKeys || _device.kemPreKeysLow),
      heartbeatDue: heartbeatDue,
      pqPinMissing: pinMissing,
    );
  });

  /// Our device's candidates, capped (`capCandidates`).
  List<Omemo2Key>? _ownCandidates(Omemo2EncryptedMessage message) {
    final own = message.keysByJid[jid];
    if (own == null) return null;
    return own
        .where((k) => k.rid == deviceId)
        .take(omemo2MaxKeyCandidates)
        .toList();
  }

  /// `XmppOmemo2Message.verifyHandshake`.
  Future<Omemo2VerifiedHandshake?> _verifyHandshake(
    Omemo2EncryptedMessage message,
    String sender,
  ) async {
    final candidates = _ownCandidates(message);
    if (candidates == null) return null;
    Uint8List? senderIdentity;
    var ownKex = false;
    for (final k in candidates) {
      if (!k.kex) continue;
      final Uint8List ik;
      try {
        ik = rs.parsePrekeyMessage(ciphertext: k.data).identityKey;
      } catch (_) {
        continue;
      }
      ownKex = true;
      if (senderIdentity != null && !_bytesEqual(senderIdentity, ik)) {
        throw const Omemo2HandshakeAuthenticationException(
          'pre-key messages for this device name different identity keys',
        );
      }
      senderIdentity = ik;
    }
    if (!ownKex) return null;
    final pqAuth = message.pqAuth;
    if (pqAuth == null) {
      throw const Omemo2HandshakeAuthenticationException(
        'pre-key message without a valid <pq-auth> — the sender\'s client '
        'predates handshake authentication and must be updated',
      );
    }
    bool valid;
    try {
      valid = await auth.verifyKexAuth(
        senderJid: sender,
        senderDeviceId: message.sid,
        senderIdentityKey: senderIdentity!,
        senderPqIdentityKey: pqAuth.pqIdentityKey,
        signature: auth.DualSignature(
          pqSignature: pqAuth.pqSignature,
          ikSignature: pqAuth.ikSignature,
        ),
        keys: [
          for (final e in message.receivedKexEntries)
            auth.KexAuthKey(
              recipientJid: e.jid,
              recipientDeviceId: e.rid,
              prekeyMessage: e.data,
            ),
        ],
      );
    } catch (_) {
      valid = false;
    }
    if (!valid) {
      throw const Omemo2HandshakeAuthenticationException(
        'invalid <pq-auth> signature',
      );
    }
    final ikFp = omemo2ClassicalFingerprint(senderIdentity!);
    final pinned = await store.pinnedPqIdentity(sender, ikFp);
    final nowPinned =
        pinned ?? await store.pinIfAbsent(sender, ikFp, pqAuth.pqIdentityKey);
    if (!_bytesEqual(nowPinned, pqAuth.pqIdentityKey)) {
      throw Omemo2PqIdentityChangedException(sender, ikFp);
    }
    return Omemo2VerifiedHandshake(
      senderName: sender,
      ikFingerprint: ikFp,
      pqIdentityKey: pqAuth.pqIdentityKey,
      newlyPinned: pinned == null,
    );
  }

  /// `extractKey` + `XmppAxolotlSession.processReceiving`.
  Future<_Received> _extractKey(
    Omemo2EncryptedMessage message,
    String sender,
  ) async {
    final candidates = _ownCandidates(message);
    if (candidates == null || candidates.isEmpty) {
      throw const Omemo2NotEncryptedForThisDeviceException();
    }
    final sid = message.sid;
    final existing = await store.loadSession(sender, sid);
    final sessionIk = existing == null
        ? null
        : _sessionInfo(existing)?.remoteIdentityKey;
    final sessionFp = sessionIk == null
        ? null
        : omemo2ClassicalFingerprint(sessionIk);
    final status = await omemo2SessionTrust(store, sender, sessionFp);
    if (status.isCompromised) {
      throw Omemo2CryptoException(
        'not decrypting OMEMO2 message from fingerprint $sessionFp because it '
        'was marked as compromised',
      );
    }

    _Received? received;
    for (var i = 0; i < candidates.length && received == null; i++) {
      final key = candidates[i];
      final more = i < candidates.length - 1;
      try {
        received = key.kex
            ? await _processPreKey(key.data, sender, sid, existing, sessionIk)
            : await _processSignal(key.data, sender, sid, existing);
      } on Omemo2CryptoException {
        if (more) continue;
        rethrow;
      }
    }
    if (sessionFp != null && !status.active) {
      await store.setFingerprintStatus(sender, sessionFp, status.toActive());
    }
    return received!;
  }

  Future<_Received> _processPreKey(
    Uint8List data,
    String sender,
    int sid,
    Uint8List? existing,
    Uint8List? sessionIk,
  ) async {
    final rs.PreKeyMessageInfo info;
    try {
      info = rs.parsePrekeyMessage(ciphertext: data);
    } on OmemoPqError catch (e) {
      throw Omemo2CryptoException('Error decrypting SignalMessage', e);
    }
    if (info.preKeyId == null) {
      throw const Omemo2CryptoException(
        'PreKeyWhisperMessage did not contain a PreKeyId',
      );
    }
    if (sessionIk != null && !_bytesEqual(sessionIk, info.identityKey)) {
      throw const Omemo2CryptoException(
        'Received PreKeyWhisperMessage but preexisting identity key changed.',
      );
    }
    final kemId = info.kemPreKeyId;
    final rs.PreKeyDecryptResult result;
    try {
      result = await rs.sessionDecryptPrekey(
        local: _device.local,
        remoteJid: sender,
        remoteDeviceId: sid,
        input: rs.PreKeyDecryptInput(
          session: existing,
          ciphertext: data,
          signedPreKey: _device.signedPreKeys[info.signedPreKeyId],
          preKey: _device.preKeys[info.preKeyId],
          kemPreKey: kemId == null ? null : _device.kemPreKeys[kemId]?.record,
          seenLastResort: [
            for (final u in _device.lastResortUses)
              rs.KemPreKeyUse(
                kemPreKeyId: u.kemPreKeyId,
                signedPreKeyId: u.signedPreKeyId,
                baseKey: u.baseKey,
              ),
          ],
        ),
      );
    } on OmemoPqError catch (e) {
      if (e.kind == OmemoPqErrorKind.duplicatedMessage) {
        throw Omemo2DuplicateMessageException(e);
      }
      throw Omemo2CryptoException('Error decrypting SignalMessage', e);
    }
    await store.storeSession(sender, sid, result.session);
    var consumed = false;
    if (result.consumedPreKeyId case final id?) {
      consumed |= _device.preKeys.remove(id) != null;
    }
    if (result.kemUsed case final use?) {
      final record = _device.kemPreKeys[use.kemPreKeyId];
      if (record != null && record.lastResort) {
        _device.lastResortUses.add(
          Omemo2LastResortUse(use.kemPreKeyId, use.signedPreKeyId, use.baseKey),
        );
      } else if (record != null) {
        _device.kemPreKeys.remove(use.kemPreKeyId);
        consumed = true;
      }
    }
    await _persist();
    await omemo2SaveIdentity(
      store,
      name: sender,
      deviceId: sid,
      fingerprint: omemo2ClassicalFingerprint(result.remoteIdentityKey),
      pinnedIdentityFingerprint: sessionIk == null
          ? null
          : omemo2ClassicalFingerprint(sessionIk),
    );
    return _Received(
      messageKey: result.plaintext,
      preKey: true,
      consumedPreKeys: consumed,
    );
  }

  Future<_Received> _processSignal(
    Uint8List data,
    String sender,
    int sid,
    Uint8List? existing,
  ) async {
    if (existing == null) {
      throw Omemo2BrokenSessionException(sender, sid, 'no session');
    }
    final rs.SignalDecryptResult result;
    try {
      result = await rs.sessionDecryptSignal(
        local: _device.local,
        remoteJid: sender,
        remoteDeviceId: sid,
        session: existing,
        ciphertext: data,
      );
    } on OmemoPqError catch (e) {
      if (e.kind == OmemoPqErrorKind.duplicatedMessage) {
        throw Omemo2DuplicateMessageException(e);
      }
      throw Omemo2BrokenSessionException(sender, sid, e);
    }
    await store.storeSession(sender, sid, result.session);
    return _Received(
      messageKey: result.plaintext,
      counter: result.counter,
      ratchetKey: result.ratchetKey,
    );
  }

  Future<Omemo2SceContent> _decryptPayload(
    Omemo2EncryptedMessage message,
    Uint8List messageKey,
    String sender,
    String? expectedTo,
    DateTime? stanzaTimestamp,
  ) async {
    final plaintext = omemo2DecryptPayload(
      messageKey: messageKey,
      from: sender,
      to: expectedTo,
      sid: message.sid,
      payload: message.payload!,
      commit: message.commit,
    );
    try {
      return omemo2ParseSceContent(
        plaintext,
        expectedFrom: sender,
        expectedTo: expectedTo,
        stanzaTimestamp: stanzaTimestamp,
      );
    } finally {
      plaintext.fillRange(0, plaintext.length, 0);
    }
  }
}

class _Received {
  _Received({
    required this.messageKey,
    this.preKey = false,
    this.consumedPreKeys = false,
    this.counter,
    this.ratchetKey,
  });

  final Uint8List messageKey;
  final bool preKey;
  final bool consumedPreKeys;
  final int? counter;
  final Uint8List? ratchetKey;
}

bool _bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
