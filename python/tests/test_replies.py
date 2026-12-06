# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""When an empty message is owed back: session completion and heartbeat."""

from __future__ import annotations

from _util import encrypt
from _util import established_pair
from _util import trust_all
from _util import trusted_pair


def test_kex_completion_once_per_chain_and_only_when_trusted() -> None:
    alice, bob = trusted_pair()
    untrusted = bob.decrypt_message(encrypt(alice, "bob@ex", "1"), "alice@ex")
    assert not untrusted.reply_with_empty

    trust_all(bob, "alice@ex")
    replies = [
        bob.decrypt_message(
            encrypt(alice, "bob@ex", str(i)), "alice@ex"
        ).reply_with_empty
        for i in range(3)
    ]
    assert replies == [True, False, False]


def test_heartbeat_once_after_53_unanswered_messages() -> None:
    alice, bob = established_pair()
    replies = [
        bob.decrypt_message(
            encrypt(alice, "bob@ex", str(i)), "alice@ex"
        ).reply_with_empty
        for i in range(70)
    ]
    assert replies.count(True) == 1
    assert replies.index(True) >= 50
