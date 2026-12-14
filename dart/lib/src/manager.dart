// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// The OMEMO2 engine: monocles `AxolotlService` (OMEMO2 parts),
// `XmppOmemo2Message` and `XmppAxolotlSession` over the pq-omemo-2 bindings.
// XMPP transport (PEP fetch/publish, stanza routing, UI) stays with the app.

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:xml/xml.dart';

import 'package:omemo_pq/src/bytes.dart';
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
import 'package:omemo_pq/src/rust/api.dart' as bridge;
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/auth.dart'
    as auth;
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/error.dart';
import 'package:omemo_pq/src/rust/third_party/libsignal_omemo_bridge/session.dart'
    as rs;
import 'package:omemo_pq/src/sce.dart';
import 'package:omemo_pq/src/store.dart';
import 'package:omemo_pq/src/trust.dart';

/// Outcome of [Omemo2Manager.decryptMessage].
class Omemo2DecryptResult {
  const Omemo2DecryptResult({
    required this.senderJid,
    required this.senderDeviceId,
    this.content,
    this.fingerprint,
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

  /// A pre-key message was processed: run monocles
  /// `postPreKeyMessageHandling` — republish if [republishBundle], and send
  /// [Omemo2Manager.encryptKeyTransport] when the sender is trusted or was
  /// previously responded to.
  final bool preKeyMessage;

  /// One-time pre-keys were consumed or KEM stock is low: reconcile and
  /// republish the bundle.
  final bool republishBundle;

  /// XEP-0384 heartbeat: send [Omemo2Manager.encryptKeyTransport] now.
  final bool heartbeatDue;

  /// No PQ identity is pinned for the sender yet: fetch its bundle and call
  /// [Omemo2Manager.reconcilePqPin] (once per device per run).
  final bool pqPinMissing;

  /// Our own message reflected back (not encrypted for this device).
  final bool reflected;
}

/// Outcome of [Omemo2Manager.reconcilePqPin].
enum Omemo2PinReconcileResult { pinned, alreadyPinned, invalidBundle, conflict }

/// Device list bookkeeping result (`registerDevices`).
class Omemo2DeviceListUpdate {
  const Omemo2DeviceListUpdate({
    required this.devicesNeedingSession,
    required this.ownDeviceMissing,
  });

  /// Listed devices that need a usable session (fetch their bundles).
  final Set<int> devicesNeedingSession;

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
  /// [allowSessionWithoutOneTimePreKey] allows a signed-pre-key-only
  /// handshake when sending or receiving (default off).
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

  final Map<String, Set<int>> _announcedDeviceIds = {};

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

  // ---------------------------------------------------------- device lists

  /// `registerDevices(jid, ids, isOmemo2 = true)`: (de)activate session
  /// trust by list membership and record the eligible encryption targets.
  Future<Omemo2DeviceListUpdate> registerDevices(
    String owner,
    Set<int> deviceIds,
  ) => _lock.run(() async {
    final name = omemo2BareJid(owner);
    final ids = {...deviceIds};
    final me = name == jid;
    final ownMissing = me && !ids.contains(deviceId);
    if (me) ids.remove(deviceId);
    final needingSession = {...ids};
    final fingerprintActivity = <String, bool>{};
    for (final rid in await store.sessionDeviceIds(name)) {
      final record = await store.loadSession(name, rid);
      if (record == null) continue;
      final info = _sessionInfo(record);
      if (info?.usable == true) needingSession.remove(rid);
      final identity = info?.remoteIdentityKey;
      if (identity == null) continue;
      final fingerprint = omemo2ClassicalFingerprint(identity);
      fingerprintActivity[fingerprint] =
          ids.contains(rid) || fingerprintActivity[fingerprint] == true;
    }
    for (final MapEntry(key: fp, value: active)
        in fingerprintActivity.entries) {
      final status = await store.getFingerprintStatus(name, fp);
      if (status == null || status.active == active) continue;
      await store.setFingerprintStatus(
        name,
        fp,
        active ? status.toActive() : status.toInactive(),
      );
    }
    _announcedDeviceIds[name] = ids;
    return Omemo2DeviceListUpdate(
      devicesNeedingSession: needingSession,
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

  /// Whether [decryptMessage]'s `pqPinMissing` reconciliation should run for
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
    return bytesEqual(pinned, pqIk)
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
    return bundle.pqIdentity!.pqIdentityKey;
  }

  // ------------------------------------------------------ session building

  /// `buildSessionFromOmemo2PEP` for a fetched [bundle] of (owner, rid).
  ///
  /// With [ifNeeded], retains a usable session that was built while the bundle
  /// was being fetched.
  /// Throws [Omemo2BundleRefusedException] (no PQ identity, bad signature,
  /// no one-time pre-key) or [Omemo2PqIdentityChangedException].
  Future<void> buildSession(
    String owner,
    int rid,
    Omemo2Bundle bundle, {
    bool ifNeeded = false,
  }) => _lock.run(() async {
    final name = omemo2BareJid(owner);
    final existing = await store.loadSession(name, rid);
    final existingInfo = existing == null ? null : _sessionInfo(existing);
    if (ifNeeded && existingInfo?.usable == true) return;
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
    final identityKey = Uint8List.fromList(bundle.identityKey);
    final pqIdentityKey = Uint8List.fromList(peerPq.pqIdentityKey);
    final ikFp = omemo2ClassicalFingerprint(identityKey);
    final pinned = await store.pinnedPqIdentity(name, ikFp);
    if (pinned != null && !bytesEqual(pinned, pqIdentityKey)) {
      throw Omemo2PqIdentityChangedException(name, ikFp);
    }
    final Uint8List record;
    try {
      record = await bridge.sessionProcessBundle(
        local: _device.local,
        remoteJid: name,
        remoteDeviceId: rid,
        session: existingInfo == null ? null : existing,
        bundle: rs.PreKeyBundleData(
          preKeyId: pkId,
          preKeyPublic: pk,
          signedPreKeyId: bundle.signedPreKeyId,
          signedPreKeyPublic: bundle.signedPreKey,
          signedPreKeySignature: bundle.signedPreKeySignature,
          kemPreKeyId: kemId,
          kemPreKeyPublic: kemPub,
          kemPreKeySignature: kemSig,
          identityKey: identityKey,
          pqIdentityKey: pqIdentityKey,
          pqSignature: peerPq.pqSignature,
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
    // Rust verifies the bundle while building the session in a per-call store.
    final nowPinned = await store.pinIfAbsent(name, ikFp, pqIdentityKey);
    if (!bytesEqual(nowPinned, pqIdentityKey)) {
      throw Omemo2PqIdentityChangedException(name, ikFp);
    }
    await store.storeSession(name, rid, record);
    final previousIdentity = existingInfo?.remoteIdentityKey;
    await omemo2SaveIdentity(
      store,
      name: name,
      deviceId: rid,
      fingerprint: ikFp,
      pinnedIdentityFingerprint: previousIdentity == null
          ? null
          : omemo2ClassicalFingerprint(previousIdentity),
    );
  });

  // ------------------------------------------------------------- encrypt

  Future<Iterable<int>> _recipientDeviceIds(String owner) async {
    final ids = await store.sessionDeviceIds(owner);
    final announced = _announcedDeviceIds[owner];
    return announced == null ? ids : ids.where(announced.contains);
  }

  /// `encryptOmemo2` / `encryptOmemo2ContentElements` + `buildOmemo2Header`.
  ///
  /// [recipients] are the bare JIDs whose sessions get a key (the contact,
  /// or every MUC occupant's real JID); our own other devices are always
  /// added. [to] is the SCE `<to>`: the room bare JID in a MUC, otherwise
  /// the counterpart. Only trusted-and-active sessions are added. Unless
  /// sending to ourselves or using [acceptEmpty] for an empty MUC, at least
  /// one remote device must be able to read the message.
  Future<Omemo2EncryptedMessage> encrypt({
    required Iterable<String> recipients,
    required String to,
    String? body,
    List<XmlElement> extraContent = const [],
    bool acceptEmpty = false,
  }) => _lock.run(() async {
    final messageKey = omemo2GenerateMessageKey(_random);
    try {
      final message = _encryptEnvelope(
        messageKey,
        to: to,
        body: body,
        extraContent: extraContent,
      );

      final allowEmpty = acceptEmpty || omemo2BareJid(to) == jid;
      final remote = <(String, int)>[];
      for (final r in {for (final r in recipients) omemo2BareJid(r)}) {
        if (r == jid) continue;
        for (final rid in await _recipientDeviceIds(r)) {
          remote.add((r, rid));
        }
      }
      if (remote.isEmpty && !allowEmpty) {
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
      for (final rid in await _recipientDeviceIds(jid)) {
        if (rid == deviceId) continue;
        await _addDevice(message, jid, rid, messageKey);
      }
      if (!addedRemote && !allowEmpty) {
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
  Future<Omemo2EncryptedMessage?> encryptKeyTransport(String owner, int rid) =>
      _lock.run(() async {
        final name = omemo2BareJid(owner);
        final messageKey = omemo2GenerateMessageKey(_random);
        try {
          final message = _encryptEnvelope(messageKey, to: name);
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

  Omemo2EncryptedMessage _encryptEnvelope(
    Uint8List messageKey, {
    required String to,
    String? body,
    List<XmlElement> extraContent = const [],
  }) {
    final envelope = omemo2BuildSceEnvelope(
      from: jid,
      to: to,
      body: body,
      extraContent: extraContent,
      random: _random,
    );
    final sealed = omemo2EncryptPayload(
      messageKey: messageKey,
      from: jid,
      to: to,
      sid: deviceId,
      plaintext: utf8.encode(envelope),
    );
    return Omemo2EncryptedMessage(
      sid: deviceId,
      payload: sealed.payload,
      commit: sealed.commit,
    );
  }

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
      final identity = _sessionInfo(record)?.remoteIdentityKey;
      final status = await omemo2SessionTrust(
        store,
        name,
        identity == null ? null : omemo2ClassicalFingerprint(identity),
      );
      if (!status.isTrustedAndActive) return false;
    }
    try {
      final result = await bridge.sessionEncrypt(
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
      final sigs = await bridge.signKexAuth(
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
  /// require. It defaults to our bare JID for incoming 1:1 messages. Pass the
  /// room bare JID for a MUC or the counterpart for a carbon of our message.
  /// [stanzaTimestamp] is the delay/MAM stamp or receive time.
  Future<Omemo2DecryptResult> decryptMessage(
    Omemo2EncryptedMessage message, {
    required String from,
    String? expectedTo,
    DateTime? stanzaTimestamp,
  }) => _lock.run(() async {
    final sender = omemo2BareJid(from);
    final sid = message.sid;
    if (!message.hasPayload) {
      return Omemo2DecryptResult(senderJid: sender, senderDeviceId: sid);
    }
    if (message.payload!.length < 16 || message.commit?.length != 64) {
      throw const Omemo2CryptoException(
        'invalid PQ payload or commitment length',
      );
    }
    final candidates = (message.keysByJid[jid] ?? const <Omemo2Key>[])
        .where((key) => key.rid == deviceId)
        .take(omemo2MaxKeyCandidates)
        .toList();
    if (candidates.isEmpty) {
      if (sender == jid && sid == deviceId) {
        return Omemo2DecryptResult(
          senderJid: sender,
          senderDeviceId: sid,
          reflected: true,
        );
      }
      throw const Omemo2NotEncryptedForThisDeviceException();
    }

    final handshake = await _verifyHandshake(message, sender, candidates);
    final (received, content) = await _decryptCandidates(
      message,
      sender,
      candidates,
      expectedTo ?? jid,
      stanzaTimestamp,
    );

    // Rust decrypts against per-call stores. Commit the ratchet and pre-key
    // changes only once the payload and its SCE affixes have authenticated.
    final fp = omemo2ClassicalFingerprint(received.remoteIdentityKey);
    var status = await omemo2SessionTrust(store, sender, fp);
    if (status.isCompromised) {
      throw Omemo2CryptoException(
        'not decrypting OMEMO2 message from compromised fingerprint $fp',
      );
    }
    var consumedPreKeys = false;
    if (received.preKey) {
      if (handshake == null) {
        throw const Omemo2HandshakeAuthenticationException(
          'no authenticated OMEMO2 pre-key message',
        );
      }
      final pinned = await store.pinIfAbsent(sender, fp, handshake);
      if (!bytesEqual(pinned, handshake)) {
        throw Omemo2PqIdentityChangedException(sender, fp);
      }
      consumedPreKeys = await _storePreKeySession(sender, sid, received);
      await omemo2SaveIdentity(
        store,
        name: sender,
        deviceId: sid,
        fingerprint: fp,
      );
      status = await omemo2SessionTrust(store, sender, fp);
    } else {
      await store.storeSession(sender, sid, received.session);
    }
    if (!status.active) {
      status = status.toActive();
      await store.setFingerprintStatus(sender, fp, status);
    }

    var heartbeatDue = false;
    if (received.counter != null &&
        received.counter! >= omemo2HeartbeatCounterThreshold) {
      final previous = _heartbeatRatchetKeys[(sender, sid)];
      if (previous == null || !bytesEqual(previous, received.ratchetKey!)) {
        _heartbeatRatchetKeys[(sender, sid)] = received.ratchetKey!;
        heartbeatDue = status.isTrustedAndActive;
      }
    }
    final pinMissing =
        await store.pinnedPqIdentity(sender, fp) == null &&
        _claimPinReconcile(sender, sid);

    return Omemo2DecryptResult(
      senderJid: sender,
      senderDeviceId: sid,
      content: content,
      fingerprint: fp,
      preKeyMessage: received.preKey,
      republishBundle:
          received.preKey && (consumedPreKeys || _device.kemPreKeysLow),
      heartbeatDue: heartbeatDue,
      pqPinMissing: pinMissing,
    );
  });

  /// `XmppOmemo2Message.verifyHandshake`.
  Future<Uint8List?> _verifyHandshake(
    Omemo2EncryptedMessage message,
    String sender,
    List<Omemo2Key> candidates,
  ) async {
    Uint8List? senderIdentity;
    for (final k in candidates) {
      if (!k.kex) continue;
      final Uint8List ik;
      try {
        ik = rs.parsePrekeyMessage(ciphertext: k.data).identityKey;
      } catch (_) {
        continue;
      }
      if (senderIdentity != null && !bytesEqual(senderIdentity, ik)) {
        throw const Omemo2HandshakeAuthenticationException(
          'pre-key messages for this device name different identity keys',
        );
      }
      senderIdentity = ik;
    }
    if (senderIdentity == null) return null;
    final pqAuth = message.pqAuth;
    if (pqAuth == null) {
      throw const Omemo2HandshakeAuthenticationException(
        'pre-key message without a valid <pq-auth> — the sender\'s client '
        'predates handshake authentication and must be updated',
      );
    }
    bool valid;
    try {
      valid = await bridge.verifyKexAuth(
        senderJid: sender,
        senderDeviceId: message.sid,
        senderIdentityKey: senderIdentity,
        senderPqIdentityKey: pqAuth.pqIdentityKey,
        signature: auth.DualSignature(
          pqSignature: pqAuth.pqSignature,
          ikSignature: pqAuth.ikSignature,
        ),
        keys: [
          for (final e in message.kexEntries())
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
    final ikFp = omemo2ClassicalFingerprint(senderIdentity);
    final pinned = await store.pinnedPqIdentity(sender, ikFp);
    if (pinned != null && !bytesEqual(pinned, pqAuth.pqIdentityKey)) {
      throw Omemo2PqIdentityChangedException(sender, ikFp);
    }
    return pqAuth.pqIdentityKey;
  }

  Future<(_Received, Omemo2SceContent)> _decryptCandidates(
    Omemo2EncryptedMessage message,
    String sender,
    List<Omemo2Key> candidates,
    String expectedTo,
    DateTime? stanzaTimestamp,
  ) async {
    final sid = message.sid;
    final existing = await store.loadSession(sender, sid);
    final sessionIk = existing == null
        ? null
        : _sessionInfo(existing)?.remoteIdentityKey;
    (_Received, Omemo2SceContent)? opened;
    for (var i = 0; i < candidates.length && opened == null; i++) {
      final key = candidates[i];
      final more = i < candidates.length - 1;
      try {
        final received = key.kex
            ? await _processPreKey(key.data, sender, sid, existing, sessionIk)
            : await _processSignal(key.data, sender, sid, existing);
        final content = _decryptPayload(
          message,
          received.messageKey,
          sender,
          expectedTo,
          stanzaTimestamp,
        );
        opened = (received, content);
      } on Omemo2CryptoException {
        if (more) continue;
        rethrow;
      }
    }
    return opened!;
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
    if (info.preKeyId == null && !allowSessionWithoutOneTimePreKey) {
      throw const Omemo2CryptoException(
        'PreKeyWhisperMessage did not contain a PreKeyId',
      );
    }
    if (sessionIk != null && !bytesEqual(sessionIk, info.identityKey)) {
      throw const Omemo2CryptoException(
        'Received PreKeyWhisperMessage but preexisting identity key changed.',
      );
    }
    final kemId = info.kemPreKeyId;
    final rs.PreKeyDecryptResult result;
    try {
      result = await bridge.sessionDecryptPrekey(
        local: _device.local,
        remoteJid: sender,
        remoteDeviceId: sid,
        input: rs.PreKeyDecryptInput(
          session: existing,
          ciphertext: data,
          signedPreKey: _device.signedPreKeys[info.signedPreKeyId],
          preKey: _device.preKeys[info.preKeyId],
          kemPreKey: kemId == null ? null : _device.kemPreKeys[kemId]?.record,
          lastResortUses: [
            for (final u in _device.lastResortUses)
              if (u.kemPreKeyId == kemId &&
                  u.signedPreKeyId == info.signedPreKeyId)
                rs.KemPreKeyUse(
                  kemPreKeyId: u.kemPreKeyId,
                  signedPreKeyId: u.signedPreKeyId,
                  baseKey: u.baseKey,
                ),
          ],
        ),
      );
    } on OmemoPqError catch (e) {
      switch (e.kind) {
        case OmemoPqErrorKind.duplicatedMessage:
          throw Omemo2DuplicateMessageException(e);
        case OmemoPqErrorKind.invalidPreKeyId ||
            OmemoPqErrorKind.invalidSignedPreKeyId ||
            OmemoPqErrorKind.invalidKyberPreKeyId:
          throw Omemo2BrokenSessionException(sender, sid, e);
        default:
          throw Omemo2CryptoException('Error decrypting SignalMessage', e);
      }
    }
    return _Received(
      messageKey: result.plaintext,
      session: result.session,
      remoteIdentityKey: result.remoteIdentityKey,
      preKey: true,
      consumedPreKeyId: result.consumedPreKeyId,
      kemPreKeyUse: result.kemPreKeyUse,
    );
  }

  Future<bool> _storePreKeySession(
    String sender,
    int sid,
    _Received received,
  ) async {
    final preKeyId = received.consumedPreKeyId;
    final preKey = preKeyId == null ? null : _device.preKeys.remove(preKeyId);
    final use = received.kemPreKeyUse;
    final kemRecord = use == null ? null : _device.kemPreKeys[use.kemPreKeyId];
    if (use != null && kemRecord != null) {
      if (kemRecord.lastResort) {
        _device.lastResortUses.add(
          Omemo2LastResortUse(use.kemPreKeyId, use.signedPreKeyId, use.baseKey),
        );
      } else {
        _device.kemPreKeys.remove(use.kemPreKeyId);
      }
    }
    try {
      await store.storeSession(
        sender,
        sid,
        received.session,
        deviceState: _device,
      );
    } catch (_) {
      if (preKeyId != null && preKey != null) {
        _device.preKeys[preKeyId] = preKey;
      }
      if (use != null && kemRecord != null) {
        if (kemRecord.lastResort) {
          _device.lastResortUses.removeLast();
        } else {
          _device.kemPreKeys[use.kemPreKeyId] = kemRecord;
        }
      }
      rethrow;
    }
    return preKey != null || kemRecord?.lastResort == false;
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
      result = await bridge.sessionDecryptSignal(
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
    return _Received(
      messageKey: result.plaintext,
      session: result.session,
      remoteIdentityKey: result.remoteIdentityKey,
      counter: result.counter,
      ratchetKey: result.ratchetKey,
    );
  }

  Omemo2SceContent _decryptPayload(
    Omemo2EncryptedMessage message,
    Uint8List messageKey,
    String sender,
    String expectedTo,
    DateTime? stanzaTimestamp,
  ) {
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
    required this.session,
    required this.remoteIdentityKey,
    this.preKey = false,
    this.consumedPreKeyId,
    this.kemPreKeyUse,
    this.counter,
    this.ratchetKey,
  });

  final Uint8List messageKey;
  final Uint8List session;
  final Uint8List remoteIdentityKey;
  final bool preKey;
  final int? consumedPreKeyId;
  final rs.KemPreKeyUse? kemPreKeyUse;
  final int? counter;
  final Uint8List? ratchetKey;
}
