# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""Identity checks on bundles and kex messages (pq-auth, pins, own key)."""

from __future__ import annotations

import copy
import dataclasses

import pytest
from _util import encrypt, manager, trust_all, trusted_pair
from omemo_pq import _native
from omemo_pq.const import OMEMOTrust
from omemo_pq.exceptions import InvalidBundle, PqAuthFailed, PqIdentityChanged
from omemo_pq.memory_store import InMemoryPQStore
from omemo_pq.session_manager import OMEMOPQSessionManager
from omemo_pq.structs import PqAuthSignature


class _BlindTrustStore(InMemoryPQStore):
    def save_identity(self, recipient_id: str, identity_key: bytes) -> None:
        new = (recipient_id, identity_key) not in self._identities
        super().save_identity(recipient_id, identity_key)
        if new:
            self._identities[(recipient_id, identity_key)]["trust"] = OMEMOTrust.BLIND


def _clone(
    owner: OMEMOPQSessionManager, address: str, **identity: bytes
) -> OMEMOPQSessionManager:
    """A second manager reusing ``owner``'s keys, optionally swapping some."""
    store = copy.deepcopy(owner._storage)
    for attr, value in identity.items():
        setattr(store, attr, value)
    return manager(address, store)


def _assert_no_identity(owner: OMEMOPQSessionManager, address: str, ik: bytes) -> None:
    assert owner._storage.get_trust_for_identity(address, ik) is None
    assert owner._storage.get_pinned_pq_identity(address, ik) is None


@pytest.mark.parametrize(
    "pq_auth",
    [
        None,
        PqAuthSignature(
            pq_ik=b"\x00" * 2592, pq_sig=b"\x00" * 4627, ik_sig=b"\x00" * 64
        ),
    ],
)
def test_kex_without_valid_pq_auth_is_refused(pq_auth: PqAuthSignature | None) -> None:
    alice, bob = trusted_pair()
    message = dataclasses.replace(encrypt(alice, "bob@ex", "x"), pq_auth=pq_auth)
    with pytest.raises(PqAuthFailed):
        bob.decrypt_message(message, "alice@ex")
    _assert_no_identity(bob, "alice@ex", alice.get_our_identity()[1])


def test_pq_auth_must_sign_every_kex_key() -> None:
    alice, bob = trusted_pair()
    message = encrypt(alice, "bob@ex", "x")
    other = ("carol@ex", 1, b"\x01" * 40, True)
    with pytest.raises(PqAuthFailed):
        bob.decrypt_message(
            dataclasses.replace(message, entries=[*message.entries, other]), "alice@ex"
        )


def test_kex_keys_naming_different_identities_are_refused() -> None:
    alice, bob = trusted_pair()
    mallory = manager("alice@ex")
    mallory.build_session("bob@ex", bob.get_bundle())
    trust_all(mallory, "bob@ex")
    ours = encrypt(alice, "bob@ex", "x")
    theirs = encrypt(mallory, "bob@ex", "y")
    mixed = dataclasses.replace(ours, entries=[*ours.entries, *theirs.entries])
    with pytest.raises(PqAuthFailed):
        bob.decrypt_message(mixed, "alice@ex")


def test_remote_device_with_our_identity_is_refused() -> None:
    alice, _bob = trusted_pair()
    impostor = _clone(alice, "mallory@ex")
    with pytest.raises(InvalidBundle):
        alice.build_session("mallory@ex", impostor.get_bundle())


def test_tampered_bundle_is_refused() -> None:
    alice, bob = manager("alice@ex"), manager("bob@ex")
    bundle = bob.get_bundle()
    with pytest.raises(InvalidBundle):
        alice.build_session(
            "bob@ex", dataclasses.replace(bundle, kem_otpks=bundle.kem_otpks[1:])
        )
    kyber = dict(bundle.kem_spk)
    kyber["key"] = b"\x08" + kyber["key"][1:]
    with pytest.raises(InvalidBundle):
        alice.build_session(
            "bob@ex", dataclasses.replace(bundle, kem_spk=kyber, kem_otpks=[])
        )
    _assert_no_identity(alice, "bob@ex", bundle.ik)
    assert alice._storage.load_session("bob@ex", bundle.device_id) is None


def test_replaced_identity_starts_undecided_under_blind_trust() -> None:
    alice, bob = manager("alice@ex"), manager("bob@ex", _BlindTrustStore())
    alice.build_session("bob@ex", bob.get_bundle())
    trust_all(alice, "bob@ex")
    bob.decrypt_message(encrypt(alice, "bob@ex", "x"), "alice@ex")
    old_ik = alice.get_our_identity()[1]
    assert bob._storage.get_trust_for_identity("alice@ex", old_ik) == OMEMOTrust.BLIND

    # Same device id, fresh identity.
    store = InMemoryPQStore()
    manager("alice@ex", store)
    store._device_id = alice.get_our_device()
    reinstalled = manager("alice@ex", store)
    reinstalled.build_session("bob@ex", bob.get_bundle())
    trust_all(reinstalled, "bob@ex")
    bob.decrypt_message(encrypt(reinstalled, "bob@ex", "y"), "alice@ex")
    new_ik = reinstalled.get_our_identity()[1]
    assert (
        bob._storage.get_trust_for_identity("alice@ex", new_ik) == OMEMOTrust.UNDECIDED
    )


def test_new_pq_identity_needs_the_hybrid_fingerprint() -> None:
    alice, bob = trusted_pair()
    pq_public, pq_keypair = _native.generate_pq_identity_key_pair()
    rekeyed = _clone(bob, "bob@ex", _pq_pub=bytes(pq_public), _pq_kp=bytes(pq_keypair))
    bundle = rekeyed.get_bundle()
    with pytest.raises(PqIdentityChanged):
        alice.build_session("bob@ex", bundle)
    with pytest.raises(InvalidBundle):
        alice.build_session(
            "bob@ex", dataclasses.replace(bundle, kem_otpks=bundle.kem_otpks[1:])
        )

    old_hybrid = bob.get_our_hybrid_fingerprint()
    assert not alice.verify_hybrid_fingerprint("bob@ex", bundle, old_hybrid)
    new_hybrid = rekeyed.get_our_hybrid_fingerprint()
    assert alice.verify_hybrid_fingerprint("bob@ex", bundle, new_hybrid)
    alice.build_session("bob@ex", bundle)
    assert alice._storage.get_pinned_pq_identity("bob@ex", bundle.ik) == bundle.pq_ik
