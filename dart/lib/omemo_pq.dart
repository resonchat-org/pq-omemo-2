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
export 'src/constants.dart';
export 'src/device.dart';
export 'src/errors.dart';
export 'src/fingerprint.dart';
export 'src/jid.dart';
export 'src/manager.dart';
export 'src/message.dart';
export 'src/rust/api/error.dart'
    show OmemoPqError, OmemoPqErrorKind;
export 'src/sce.dart';
export 'src/store.dart';
export 'src/trust.dart';
export 'src/xml_writer.dart'
    show omemo2Element, omemo2SerializeElement;
