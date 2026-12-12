# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""Encrypt / decrypt flow, recipients and key selection."""

from __future__ import annotations

import dataclasses

import pytest
from _util import encrypt, established_pair, manager, pair, trust_all, trusted_pair
from omemo_pq import session_remote_identity
from omemo_pq.const import OMEMOTrust
from omemo_pq.exceptions import (
    DecryptionFailed,
    DuplicateMessage,
    KeyExchangeMessage,
    MessageNotForDevice,
    SelfMessage,
)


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


def test_key_transport_has_no_visible_content() -> None:
    alice, bob = established_pair()
    empty = alice.encrypt_key_transport("bob@ex", [bob.get_our_device()])
    assert empty is not None
    assert empty.payload is not None and empty.commit is not None
    with pytest.raises(KeyExchangeMessage):
        bob.decrypt_message(empty, "alice@ex")


@pytest.mark.parametrize(
    "fields",
    [{"payload": None}, {"commit": None}, {"payload": b""}, {"commit": b""}],
)
def test_incomplete_envelope_does_not_advance_session(fields: dict) -> None:
    alice, bob = established_pair()
    message = encrypt(alice, "bob@ex", "complete envelope")
    session = bob._storage.load_session("alice@ex", alice.get_our_device())
    with pytest.raises(DecryptionFailed):
        bob.decrypt_message(dataclasses.replace(message, **fields), "alice@ex")

    assert bob._storage.load_session("alice@ex", alice.get_our_device()) == session
    assert bob.decrypt_message(message, "alice@ex").body == "complete envelope"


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


@pytest.mark.parametrize("kex", [False, True])
def test_later_key_candidate_is_tried(kex: bool) -> None:
    alice, bob = established_pair()
    message = encrypt(alice, "bob@ex", "second key")
    rid = bob.get_our_device()
    junk = ("bob@ex", rid, b"\x00" * 40, kex)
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


def test_removed_device_session_can_decrypt_archive_after_restart() -> None:
    alice, bob = established_pair()
    archived = encrypt(alice, "bob@ex", "before device removal")
    bob.update_devicelist("alice@ex", [])

    bob = manager("bob@ex", bob._storage)
    assert bob.get_devices("alice@ex") == set()
    assert bob.decrypt_message(archived, "alice@ex").body == "before device removal"


def test_deleted_session_is_absent_from_native_store() -> None:
    alice, bob = established_pair()
    device = bob.get_our_device()
    assert alice._engine.has_session("bob@ex", device)

    alice.delete_session("bob@ex", device, delete_identity=False)

    assert not alice._engine.has_session("bob@ex", device)
    assert alice._engine.export_session("bob@ex", device) is None


def test_relisted_device_can_encrypt_after_restart_without_refetching_bundle() -> None:
    alice, bob = established_pair()
    alice.update_devicelist("bob@ex", [])
    alice = manager("alice@ex", alice._storage)

    alice.update_devicelist("bob@ex", [bob.get_our_device()])
    assert not alice.get_devices_without_sessions("bob@ex")
    message = encrypt(alice, "bob@ex", "after device relisting")
    assert bob.decrypt_message(message, "alice@ex").body == "after device relisting"
