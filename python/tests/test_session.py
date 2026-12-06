# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""Encrypt / decrypt flow, recipients and key selection."""

from __future__ import annotations

import dataclasses

import pytest
from _util import encrypt
from _util import established_pair
from _util import manager
from _util import pair
from _util import trust_all
from _util import trusted_pair
from omemo_pq import session_remote_identity
from omemo_pq.const import OMEMOTrust
from omemo_pq.exceptions import DecryptionFailed
from omemo_pq.exceptions import DuplicateMessage
from omemo_pq.exceptions import KeyExchangeMessage
from omemo_pq.exceptions import MessageNotForDevice
from omemo_pq.exceptions import SelfMessage


def test_kex_then_ratchet_messages() -> None:
    alice, bob = trusted_pair()
    first = encrypt(alice, "bob@ex", "hello pq")
    assert first.pq_auth is not None
    assert all(kex for _jid, _rid, _key, kex in first.entries)
    assert bob.decrypt_message(first, "alice@ex").body == "hello pq"
    # The receiver pins pq-ik from <pq-auth>, no bundle fetch needed.
    alice_ik = alice.get_our_identity()[1]
    assert bob._storage.get_pinned_pq_identity("alice@ex", alice_ik) is not None

    trust_all(bob, "alice@ex")
    reply = encrypt(bob, "alice@ex", "hi back")
    assert reply.pq_auth is None
    assert alice.decrypt_message(reply, "bob@ex").body == "hi back"

    follow_up = encrypt(alice, "bob@ex", "follow-up")
    assert follow_up.pq_auth is None
    assert bob.decrypt_message(follow_up, "alice@ex").body == "follow-up"


def test_metadata_travels_inside_the_envelope() -> None:
    alice, bob = established_pair()
    chatstate = '<active xmlns="http://jabber.org/protocol/chatstates"/>'
    message = encrypt(alice, "bob@ex", "", extra_content=chatstate)
    decrypted = bob.decrypt_message(message, "alice@ex")
    assert decrypted.body == ""
    assert "chatstates" in decrypted.metadata_xml


def test_empty_message_is_a_key_exchange() -> None:
    alice, bob = established_pair()
    empty = alice.encrypt_empty_message("bob@ex", [bob.get_our_device()])
    assert empty is not None
    assert empty.payload is not None and empty.commit is not None
    with pytest.raises(KeyExchangeMessage):
        bob.decrypt_message(empty, "alice@ex")


def test_duplicate_is_refused() -> None:
    alice, bob = established_pair()
    message = encrypt(alice, "bob@ex", "once")
    bob.decrypt_message(message, "alice@ex")
    with pytest.raises(DuplicateMessage):
        bob.decrypt_message(message, "alice@ex")


def test_own_message_is_reported() -> None:
    alice, _bob = established_pair()
    message = encrypt(alice, "bob@ex", "mine")
    with pytest.raises(SelfMessage):
        alice.decrypt_message(message, "alice@ex")


def test_keys_for_other_devices_or_jids_are_not_ours() -> None:
    alice, bob = established_pair()
    carol = manager("carol@ex")
    message = encrypt(alice, "bob@ex", "x")
    with pytest.raises(MessageNotForDevice):
        carol.decrypt_message(message, "alice@ex")
    # §4.6.4: our device id under another JID's <keys> is not ours.
    moved = dataclasses.replace(
        message,
        entries=[
            ("mallory@ex", rid, key, kex) for _jid, rid, key, kex in message.entries
        ],
    )
    with pytest.raises(MessageNotForDevice):
        bob.decrypt_message(moved, "alice@ex")


def test_later_key_candidate_is_tried() -> None:
    alice, bob = established_pair()
    message = encrypt(alice, "bob@ex", "second key")
    rid = bob.get_our_device()
    junk = ("bob@ex", rid, b"\x00" * 40, False)
    padded = dataclasses.replace(message, entries=[junk, *message.entries])
    assert bob.decrypt_message(padded, "alice@ex").body == "second key"


def test_muc_binds_payload_to_the_room() -> None:
    alice, bob = trusted_pair()
    room = "room@muc.ex"
    alice.set_group_members(room, {"alice@ex", "bob@ex"})
    message = encrypt(alice, room, "muc hello", groupchat=True)
    assert bob.decrypt_message(message, "alice@ex", sce_to=room).body == "muc hello"

    second = encrypt(alice, room, "again", groupchat=True)
    with pytest.raises(DecryptionFailed):
        bob.decrypt_message(second, "alice@ex")


def test_trust_follows_the_session_identity() -> None:
    alice, bob = pair()
    bundle = bob.get_bundle()
    alice.build_session("bob@ex", bundle)
    record = alice._storage.load_session("bob@ex", bundle.device_id)
    assert record is not None
    assert bytes(session_remote_identity(record)) == bundle.ik
    assert not alice._storage.is_trusted("bob@ex", bundle.device_id)
    assert alice.encrypt("bob@ex", "blocked") is None

    # A stale device_id column must not matter.
    alice._storage._identities[("bob@ex", bundle.ik)]["device_id"] = 0
    alice.set_trust("bob@ex", bundle.ik, OMEMOTrust.VERIFIED)
    assert alice._storage.is_trusted("bob@ex", bundle.device_id)
    message = encrypt(alice, "bob@ex", "after trust")
    assert bundle.device_id in message.keys["bob@ex"]


def test_own_devices_alone_are_not_a_recipient() -> None:
    alice, _bob = pair()
    other = manager("alice@ex")
    alice.build_session("alice@ex", other.get_bundle())
    trust_all(alice, "alice@ex")
    # §4.6.9: Bob has no trusted device, so only our own would be keyed.
    assert alice.encrypt("bob@ex", "x") is None
    message = encrypt(alice, "alice@ex", "note to self")
    assert other.get_our_device() in message.keys["alice@ex"]


def test_devicelist_drives_session_targets() -> None:
    alice, bob = pair()
    bob_id = bob.get_our_device()
    alice.update_devicelist("bob@ex", [bob_id, 999])
    assert set(alice.get_devices_without_sessions("bob@ex")) == {bob_id, 999}
    alice.build_session("bob@ex", bob.get_bundle())
    assert alice.get_devices_without_sessions("bob@ex") == [999]
