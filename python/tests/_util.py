# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""Shared fixtures for the omemo_pq tests."""

from __future__ import annotations

from omemo_pq.const import OMEMOTrust
from omemo_pq.memory_store import InMemoryPQStore
from omemo_pq.session_manager import OMEMOPQSessionManager
from omemo_pq.structs import OMEMOPQConfig
from omemo_pq.structs import OMEMOPQMessage


def manager(
    address: str,
    store: InMemoryPQStore | None = None,
    config: OMEMOPQConfig | None = None,
) -> OMEMOPQSessionManager:
    return OMEMOPQSessionManager(
        address, store or InMemoryPQStore(), config or OMEMOPQConfig(), address
    )


def trust_all(owner: OMEMOPQSessionManager, address: str) -> None:
    for info in owner.get_identity_infos(address):
        owner.set_trust(address, info.public_key, OMEMOTrust.VERIFIED)


def pair() -> tuple[OMEMOPQSessionManager, OMEMOPQSessionManager]:
    """Alice and Bob without any session."""
    return manager("alice@ex"), manager("bob@ex")


def trusted_pair() -> tuple[OMEMOPQSessionManager, OMEMOPQSessionManager]:
    """Alice has a session with Bob's device and trusts it."""
    alice, bob = pair()
    alice.build_session("bob@ex", bob.get_bundle())
    trust_all(alice, "bob@ex")
    return alice, bob


def established_pair() -> tuple[OMEMOPQSessionManager, OMEMOPQSessionManager]:
    """Both sides trust each other and the kex is completed."""
    alice, bob = trusted_pair()
    bob.decrypt_message(encrypt(alice, "bob@ex", "hi"), "alice@ex")
    trust_all(bob, "alice@ex")
    alice.decrypt_message(encrypt(bob, "alice@ex", "ack"), "bob@ex")
    return alice, bob


def encrypt(
    sender: OMEMOPQSessionManager, address: str, text: str, **kwargs: object
) -> OMEMOPQMessage:
    message = sender.encrypt(address, text, **kwargs)  # type: ignore[arg-type]
    assert message is not None
    return message
