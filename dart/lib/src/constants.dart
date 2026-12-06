// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// monocles PQ-OMEMO2 protocol constants (`urn:monocles:omemo-pq:1`).
// Source of truth: monocles chat `Namespace`, `AxolotlService`,
// `XmppOmemo2Message`, `XmppAxolotlSession`, `IqParser`, `MessageGenerator`.

/// Element namespace of `<encrypted>`, `<bundle>` and `<devices>`.
const String omemo2Xmlns = 'urn:monocles:omemo-pq:1';

/// PEP node of the device list (item id `current`).
const String omemo2DevicesNode = '$omemo2Xmlns:devices';

/// PEP node of the bundles (item id = device id).
const String omemo2BundlesNode = '$omemo2Xmlns:bundles';

/// XEP-0420 Stanza Content Encryption.
const String sceXmlns = 'urn:xmpp:sce:1';

/// XEP-0380 EME `name` monocles writes for OMEMO2 (`MessageGenerator`).
const String omemo2EmeName = 'PQ-OMEMO2';

/// Outer `<body>` of an OMEMO2 content message (`OMEMO2_FALLBACK_MESSAGE`).
const String omemo2FallbackBody = 'This message is PQ OMEMO2 encrypted.';

/// `rev` attribute of a published bundle (`OMEMO2_BUNDLE_REVISION`).
const String omemo2BundleRevision = '4';

/// The only `<pq-ik type>` / `<pq-auth><pq-ik type>` this namespace accepts.
const String omemo2PqIdentityAlgorithm = 'ML-DSA-87';

/// The only `<kem-spk>` / `<kem-pk>` `type` this namespace accepts.
const String omemo2KemAlgorithm = 'ML-KEM-1024';

/// ML-DSA-87 public key, signature, and XEdDSA signature lengths.
const int omemo2PqIdentityKeyLength = 2592;
const int omemo2PqSignatureLength = 4627;
const int omemo2IkSignatureLength = 64;

/// libsignal ML-KEM-1024 type tag; Round-3 Kyber (0x08) is refused.
const int omemo2MlKem1024Tag = 0x0A;

/// `AxolotlService.MAX_DEVICES_PER_JID` — also the per-`<keys>` cap.
const int omemo2MaxDevicesPerJid = 128;

/// `XmppOmemo2Message.MAX_KEYS_PER_BLOCK`.
const int omemo2MaxKeysPerBlock = omemo2MaxDevicesPerJid;

/// `XmppAxolotlSession.MAX_KEY_CANDIDATES`.
const int omemo2MaxKeyCandidates = 8;

/// `AxolotlService.HEARTBEAT_COUNTER_THRESHOLD`.
const int omemo2HeartbeatCounterThreshold = 53;

/// `AxolotlService.NUM_KEYS_TO_PUBLISH` — one-time EC pre-keys.
const int omemo2NumPreKeysToPublish = 100;

/// `AxolotlService.NUM_KEM_KEYS_TO_PUBLISH` — one-time KEM pre-keys.
const int omemo2NumKemPreKeysToPublish = 32;

/// `AxolotlService.MIN_KEM_PREKEYS` — republish below this live stock.
const int omemo2MinKemPreKeys = omemo2NumKemPreKeysToPublish * 3 ~/ 4;

/// `SIGNED_PREKEY_ROTATION_MS`.
const Duration omemo2SignedPreKeyRotation = Duration(days: 30);

/// `KEM_SPK_ROTATION_MS`.
const Duration omemo2KemSpkRotation = Duration(days: 30);

/// `KEM_PREKEY_MAX_AGE_MS`.
const Duration omemo2KemPreKeyMaxAge = Duration(days: 90);

/// `XmppOmemo2Message.MAX_TIME_SKEW_MS`.
const Duration omemo2SceMaxTimeSkew = Duration(days: 7);

/// XEP-0420 server-processed elements: kept on the outer stanza, dropped
/// when found inside SCE `<content>`.
const String hintsXmlns = 'urn:xmpp:hints';
