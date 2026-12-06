# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""Pre-key lifecycle: consumption, rotation and last-resort replay."""

from __future__ import annotations

import pytest
from _util import encrypt
from _util import manager
from _util import trust_all
from omemo_pq.exceptions import DecryptionFailed
from omemo_pq.memory_store import InMemoryPQStore
from omemo_pq.structs import OMEMOPQBundle
from omemo_pq.structs import OMEMOPQConfig


def _kex_to(bob_bundle: OMEMOPQBundle):  # noqa: ANN202
    alice = manager("alice@ex")
    alice.build_session("bob@ex", bob_bundle)
    trust_all(alice, "bob@ex")
    return encrypt(alice, "bob@ex", "x")


def _published(bundle: OMEMOPQBundle) -> tuple[set[int], set[int]]:
    return {k["id"] for k in bundle.otpks}, {k["id"] for k in bundle.kem_otpks}


def test_one_time_keys_are_consumed_and_republished() -> None:
    store = InMemoryPQStore()
    bob = manager("bob@ex", store)
    republished: list[OMEMOPQBundle] = []
    bob.register_signal("republish-bundle", lambda _o, _n, b: republished.append(b))
    before = bob.get_bundle()
    bob.decrypt_message(_kex_to(before), "alice@ex")

    assert len(republished) == 1
    ec_before, kem_before = _published(before)
    ec_after, kem_after = _published(republished[0])
    assert len(ec_before - ec_after) == 1
    assert len(kem_before - kem_after) == 1

    restarted = manager("bob@ex", store)
    assert _published(restarted.get_bundle()) == (ec_after, kem_after)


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
