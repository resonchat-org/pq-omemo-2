// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

/// Bare form of [jid] as monocles' `Jid.of(…).asBareJid().toString()` writes
/// it: resource stripped, localpart and domain case-folded (jxmpp simple
/// stringprep).
String omemo2BareJid(String jid) {
  final slash = jid.indexOf('/');
  final bare = slash < 0 ? jid : jid.substring(0, slash);
  return bare.toLowerCase();
}

/// Bare-JID equality under [omemo2BareJid] normalisation.
bool omemo2SameBareJid(String a, String b) =>
    omemo2BareJid(a) == omemo2BareJid(b);
