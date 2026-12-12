// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

/// monocles PQ-OMEMO2 (`urn:monocles:omemo-pq:1`) over the pq-omemo-2
/// libsignal fork.
///
/// Call [OmemoPq.init] once before anything else. [Omemo2Manager] is the
/// engine; the app supplies an [Omemo2Store] and does the XMPP transport.
library;

export 'src/bootstrap.dart';
export 'src/bundle.dart';
export 'src/constants.dart'
    hide
        omemo2HeartbeatCounterThreshold,
        omemo2IkSignatureLength,
        omemo2MaxKeyCandidates,
        omemo2MaxKeysPerBlock,
        omemo2PqIdentityKeyLength,
        omemo2PqSignatureLength;
export 'src/device.dart';
export 'src/errors.dart';
export 'src/fingerprint.dart';
export 'src/jid.dart';
export 'src/manager.dart';
export 'src/message.dart';
export 'src/sce.dart' show Omemo2SceContent;
export 'src/store.dart';
export 'src/trust.dart'
    show Omemo2FingerprintStatus, Omemo2Trust, Omemo2TrustStore;
export 'src/xml_writer.dart' show omemo2Element, omemo2SerializeElement;
