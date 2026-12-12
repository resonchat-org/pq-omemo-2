# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""Key transport replies for session completion and heartbeat."""

from __future__ import annotations

from _util import encrypt, established_pair, trust_all, trusted_pair
from omemo_pq import _native


def test_kex_completion_once_per_chain_and_only_when_trusted() -> None:
    alice, bob = trusted_pair()
    untrusted = bob.decrypt_message(encrypt(alice, "bob@ex", "1"), "alice@ex")
    assert not untrusted.reply_with_key_transport

    trust_all(bob, "alice@ex")
    replies = [
        bob.decrypt_message(
            encrypt(alice, "bob@ex", str(i)), "alice@ex"
        ).reply_with_key_transport
        for i in range(3)
    ]
    assert replies == [True, False, False]


def test_heartbeat_once_after_53_unanswered_messages() -> None:
    alice, bob = established_pair()
    reply_counters = []
    for i in range(70):
        message = encrypt(alice, "bob@ex", str(i))
        key, kex = message.keys["bob@ex"][bob.get_our_device()]
        assert not kex
        _, counter = _native.ratchet_position(key, kex)
        if bob.decrypt_message(message, "alice@ex").reply_with_key_transport:
            reply_counters.append(counter)
    assert reply_counters == [53]
