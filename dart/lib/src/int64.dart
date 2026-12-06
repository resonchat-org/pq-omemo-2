// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// flutter_rust_bridge passes Rust i64 as `int` natively but as `BigInt` on the
// web; these keep the rest of the package on plain `int`.

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';

PlatformInt64 omemo2EpochMs(DateTime time) =>
    PlatformInt64Util.from(time.millisecondsSinceEpoch);

int omemo2Int(Object value) => value is BigInt ? value.toInt() : value as int;
