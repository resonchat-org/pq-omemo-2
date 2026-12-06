// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Shared test harness: peers that publish through the XML wire format, and
// a stanza round trip.

import 'dart:convert';

import 'package:xml/xml.dart';

import 'package:omemo_pq/omemo_pq.dart';

class Peer {
  Peer(this.store, this.manager);

  final InMemoryOmemo2Store store;
  Omemo2Manager manager;
  Omemo2Bundle? published;

  static Future<Peer> create(String jid, {int? deviceId}) async {
    final store = InMemoryOmemo2Store();
    final manager = await Omemo2Manager.open(
      store,
      jid: jid,
      deviceId: deviceId,
    );
    final peer = Peer(store, manager);
    await peer.publish();
    return peer;
  }

  /// Publish through the XML wire format, as a PEP round trip would.
  Future<void> publish() async {
    final next = await manager.bundleToPublish(published);
    if (next != null) published = reparseBundle(next);
  }

  /// Simulate an app restart: the device state goes through its JSON form
  /// and a new manager opens the same store.
  Future<void> restart() async {
    store.deviceState = Omemo2DeviceState.fromJson(
      roundTripJson(store.deviceState!.toJson()),
    );
    manager = await Omemo2Manager.open(store, jid: manager.jid);
  }

  String get jid => manager.jid;
  int get id => manager.deviceId;
}

/// Through JSON text, as persistence stores it.
Map<String, Object?> roundTripJson(Map<String, Object?> json) =>
    jsonDecode(jsonEncode(json)) as Map<String, Object?>;

Omemo2Bundle reparseBundle(Omemo2Bundle bundle) => Omemo2Bundle.fromXml(
  XmlDocument.parse(omemo2SerializeElement(bundle.toXml())).rootElement,
)!;

/// Serialize and re-parse, as the stanza would travel.
Omemo2EncryptedMessage wire(Omemo2EncryptedMessage m) =>
    Omemo2EncryptedMessage.fromXml(
      XmlDocument.parse(omemo2SerializeElement(m.toXml())).rootElement,
    )!;
