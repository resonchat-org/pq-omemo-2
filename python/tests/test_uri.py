# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""Verification URI parameters (§10.1)."""

from __future__ import annotations

from omemo_pq.uri import build_omemo_pq_uri_params
from omemo_pq.uri import parse_omemo_pq_uri_params

FP_A = "a" * 64
FP_B = "b" * 64
HFP = "c" * 128


def test_pq_sid_wins_over_sid_and_hfp_attaches() -> None:
    entries = parse_omemo_pq_uri_params(
        [("omemo-sid-7", FP_A), ("omemo-pq-sid-7", FP_B), ("omemo-pq-hfp-7", HFP)]
    )
    assert entries == [{"device_id": 7, "fingerprint": FP_B, "hybrid_fingerprint": HFP}]


def test_hfp_without_fingerprint_is_ignored() -> None:
    assert parse_omemo_pq_uri_params([("omemo-pq-hfp-9", HFP)]) == []


def test_invalid_values_are_ignored() -> None:
    params = [
        ("omemo-sid-0", FP_A),
        ("omemo-sid-2147483648", FP_A),
        ("omemo-sid-\u00b9", FP_A),
        ("omemo-sid-3", "g" * 64),
        ("omemo-sid-4", "a" * 63),
        ("omemo-pq-hfp-5", "c" * 64),
        ("omemo-sid-5", FP_A.upper()),
    ]
    assert parse_omemo_pq_uri_params(params) == [{"device_id": 5, "fingerprint": FP_A}]


def test_build_uses_pq_sid_only_next_to_legacy_omemo() -> None:
    identities = [(7, FP_A, HFP), (8, FP_B, None)]
    assert build_omemo_pq_uri_params(identities, legacy_active=True) == [
        ("omemo-pq-sid-7", FP_A),
        ("omemo-pq-hfp-7", HFP),
        ("omemo-pq-sid-8", FP_B),
    ]
    assert build_omemo_pq_uri_params(identities, legacy_active=False)[0] == (
        "omemo-sid-7",
        FP_A,
    )


def test_build_and_parse_roundtrip() -> None:
    params = build_omemo_pq_uri_params([(7, FP_A, HFP)], legacy_active=True)
    assert parse_omemo_pq_uri_params(params) == [
        {"device_id": 7, "fingerprint": FP_A, "hybrid_fingerprint": HFP}
    ]
