# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""Pre-key lifecycle: consumption, rotation and last-resort replay."""

from __future__ import annotations

import pytest
from _util import encrypt, manager, trust_all
from omemo_pq.exceptions import DecryptionFailed
from omemo_pq.memory_store import InMemoryPQStore
from omemo_pq.structs import OMEMOPQBundle, OMEMOPQConfig


def _kex_to(bob_bundle: OMEMOPQBundle):  # noqa: ANN202
    alice = manager("alice@ex")
    alice.build_session("bob@ex", bob_bundle)
    trust_all(alice, "bob@ex")
    return encrypt(alice, "bob@ex", "x")


def _published(bundle: OMEMOPQBundle) -> tuple[set[int], set[int]]:
    return {k["id"] for k in bundle.otpks}, {k["id"] for k in bundle.kem_otpks}


def test_store_can_allocate_from_pre_key_id_zero() -> None:
    store = InMemoryPQStore()
    store._next_pre_key_id = 0
    store._next_kem_id = 0
    config = OMEMOPQConfig(
        default_prekey_amount=1,
        min_prekey_amount=1,
        default_kem_prekey_amount=0,
        min_kem_prekey_amount=0,
    )
    bob = manager("bob@ex", store, config)
    bundle = bob.get_bundle()
    assert [key["id"] for key in bundle.otpks] == [0]
    assert not bundle.kem_otpks
    assert bundle.kem_spk["id"] == 0
    assert bob.decrypt_message(_kex_to(bundle), "alice@ex").body == "x"


def test_one_time_keys_are_consumed_and_republished() -> None:
    store = InMemoryPQStore()
    bob = manager("bob@ex", store)
    changes: list[str] = []
    bob.register_signal("republish-bundle", lambda _owner, name: changes.append(name))
    before = bob.get_bundle()
    assert before.kem_spk["key"][:1] == b"\x0a"
    assert all(prekey["key"][:1] == b"\x0a" for prekey in before.kem_otpks)
    bob.decrypt_message(_kex_to(before), "alice@ex")

    assert changes == ["republish-bundle"]
    ec_before, kem_before = _published(before)
    ec_after, kem_after = _published(bob.get_bundle())
    assert len(ec_before - ec_after) == 1
    assert len(kem_before - kem_after) == 1

    restarted = manager("bob@ex", store)
    assert _published(restarted.get_bundle()) == (ec_after, kem_after)


def test_startup_replaces_purged_legacy_last_resort_key() -> None:
    store = InMemoryPQStore()
    bob = manager("bob@ex", store)
    original = bob.get_bundle()
    legacy_id = store.allocate_kem_pre_key_ids(1)
    store.remove_kem_pre_key(original.kem_spk["id"])
    store.store_kem_pre_key(legacy_id, b"\x08", b"", b"", last_resort=True)

    restarted = manager("bob@ex", store)
    replacement = restarted.get_bundle()

    assert replacement.ik == original.ik
    assert replacement.kem_spk["id"] > legacy_id
    assert replacement.kem_spk["key"][:1] == b"\x0a"


def test_one_time_key_replay_fails_after_restart() -> None:
    store = InMemoryPQStore()
    bob = manager("bob@ex", store)
    kex = _kex_to(bob.get_bundle())
    bob.decrypt_message(kex, "alice@ex")
    restarted = manager("bob@ex", store)
    restarted.delete_session("alice@ex", kex.sid, delete_identity=False)
    with pytest.raises(DecryptionFailed):
        restarted.decrypt_message(kex, "alice@ex")


def test_last_resort_replay_fails_after_restart() -> None:
    config = OMEMOPQConfig(
        default_prekey_amount=0,
        min_prekey_amount=0,
        default_kem_prekey_amount=0,
        min_kem_prekey_amount=0,
    )
    store = InMemoryPQStore()
    bob = manager("bob@ex", store, config)
    bundle = bob.get_bundle()
    assert not bundle.otpks and not bundle.kem_otpks
    kex = _kex_to(bundle)
    bob.decrypt_message(kex, "alice@ex")
    # The last-resort key stays published.
    assert bob.get_bundle().kem_spk["id"] == bundle.kem_spk["id"]

    restarted = manager("bob@ex", store, config)
    restarted.delete_session("alice@ex", kex.sid, delete_identity=False)
    with pytest.raises(DecryptionFailed):
        restarted.decrypt_message(kex, "alice@ex")


def test_rotation_allocates_fresh_ids_and_keeps_old_keys_usable() -> None:
    bob = manager("bob@ex")
    old = bob.get_bundle()
    kex = _kex_to(old)

    bob._config.spk_cycle_seconds = -1
    new = bob.get_bundle()
    assert new.spk["id"] == old.spk["id"] + 1
    used_kem_ids = {old.kem_spk["id"], *_published(old)[1]}
    assert new.kem_spk["id"] not in used_kem_ids
    assert new.kem_spk["id"] > max(used_kem_ids)

    # A handshake against the superseded bundle still completes.
    assert bob.decrypt_message(kex, "alice@ex").body == "x"


def test_expired_prekeys_are_removed_from_running_engine() -> None:
    bob = manager("bob@ex")
    old = bob.get_bundle()
    kex = _kex_to(old)
    bob._config.spk_cycle_seconds = -1
    bob._config.spk_archive_seconds = -1
    bob.get_bundle()

    with pytest.raises(DecryptionFailed):
        bob.decrypt_message(kex, "alice@ex")
