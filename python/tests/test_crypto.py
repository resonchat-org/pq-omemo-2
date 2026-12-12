# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""Fingerprints, key types, payload AEAD and padding."""

from __future__ import annotations

import pytest
from omemo_pq import classical_fingerprint, hybrid_fingerprint
from omemo_pq.payload import (
    build_sce_xml,
    decrypt_sce_payload,
    encrypt_sce_payload,
    new_message_key,
    padded_envelope_length,
)

CLASSICAL_IK = bytes([0x05] + [0x11] * 32)
HYBRID_KAT = (
    "6b6ea370b7cbc0078f992487b235ab384a7f272b232e508a2d27da9b42f1def7"
    "f2def0daffbdfd91a33065c1e383473a1eacce6e5709833d286c5e399e19c77a"
)


def test_hybrid_fingerprint_kat() -> None:
    assert hybrid_fingerprint(CLASSICAL_IK, bytes([0x22] * 2592)) == HYBRID_KAT
    assert hybrid_fingerprint(CLASSICAL_IK, bytes([0x23] * 2592)) != HYBRID_KAT


def test_classical_fingerprint_strips_type_byte() -> None:
    assert classical_fingerprint(CLASSICAL_IK) == "11" * 32


def test_payload_matches_monocles_known_answer() -> None:
    # Same inputs as XmppOmemo2MessageTest.keyCommitmentKnownAnswer and
    # payloadKeysKnownAnswer. Ciphertext derived with their AES key and IV.
    mk = bytes([7]) * 32
    sce = b"<envelope/>"
    sender, recipient = "alice@example.com", "bob@example.com"
    enc = encrypt_sce_payload(sce, mk, sender, recipient, 42)
    assert (
        enc.ciphertext.hex() == "19e0191f7fe0571dd460048afdaaaab9ac8bcadcdc1a5e4fc4375b"
    )
    assert enc.commit.hex() == (
        "e04e685382db88563a43d2a5d55218bf917b5b57989b377636d88cf7f479bfc5"
        "31b5a1a87a4eeef2909d8510a27f0b83e9f183361686ad5a3b00194794bde224"
    )
    assert (
        decrypt_sce_payload(enc.ciphertext, mk, enc.commit, sender, recipient, 42)
        == sce
    )


@pytest.mark.parametrize(
    ("from_jid", "to_jid", "sid"),
    [
        ("mallory@ex", "bob@ex", 42),
        ("alice@ex", "room@muc.ex", 42),
        ("alice@ex", "bob@ex", 43),
    ],
)
def test_payload_is_bound_to_sender_recipient_and_device(
    from_jid: str, to_jid: str, sid: int
) -> None:
    mk = new_message_key()
    sce = build_sce_xml("hi", "alice@ex", "bob@ex")
    enc = encrypt_sce_payload(sce, mk, "alice@ex", "bob@ex", 42)
    with pytest.raises(Exception):  # noqa: B017
        decrypt_sce_payload(enc.ciphertext, mk, enc.commit, from_jid, to_jid, sid)


def test_tampered_commitment_is_refused() -> None:
    mk = new_message_key()
    sce = build_sce_xml("hi", "alice@ex", "bob@ex")
    enc = encrypt_sce_payload(sce, mk, "alice@ex", "bob@ex", 42)
    bad = bytes([enc.commit[0] ^ 1]) + enc.commit[1:]
    with pytest.raises(Exception):  # noqa: B017
        decrypt_sce_payload(enc.ciphertext, mk, bad, "alice@ex", "bob@ex", 42)


def test_padding_matches_monocles() -> None:
    assert padded_envelope_length(100) == 256
    assert padded_envelope_length(255) == 256
    assert padded_envelope_length(256) == 512
    assert padded_envelope_length(300) == 512
    for n in range(1, 20000, 37):
        padded = padded_envelope_length(n)
        assert padded > n
        assert padded % 256 == 0
