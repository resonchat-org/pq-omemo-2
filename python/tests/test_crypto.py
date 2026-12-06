# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""Fingerprints, key types, payload AEAD and padding."""

from __future__ import annotations

import pytest
from omemo_pq import classical_fingerprint
from omemo_pq import hybrid_fingerprint
from omemo_pq import is_ml_kem_1024_public_key
from omemo_pq.payload import build_sce_xml
from omemo_pq.payload import context_binding
from omemo_pq.payload import decrypt_sce_payload
from omemo_pq.payload import encrypt_sce_payload
from omemo_pq.payload import key_commitment
from omemo_pq.payload import new_message_key
from omemo_pq.payload import padded_envelope_length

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


def test_ml_kem_1024_is_not_kyber() -> None:
    assert is_ml_kem_1024_public_key(bytes([0x0A]) + bytes(1568))
    assert not is_ml_kem_1024_public_key(bytes([0x08]) + bytes(1568))
    assert not is_ml_kem_1024_public_key(b"")


def test_payload_roundtrip_and_commitment() -> None:
    mk = new_message_key()
    sce = build_sce_xml("hi", "alice@ex", "bob@ex")
    enc = encrypt_sce_payload(sce, mk, "alice@ex", "bob@ex", 42)
    assert enc.commit == key_commitment(mk, context_binding("alice@ex", "bob@ex", 42))
    assert (
        decrypt_sce_payload(enc.ciphertext, mk, enc.commit, "alice@ex", "bob@ex", 42)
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
