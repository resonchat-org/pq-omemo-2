# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""XMPP URI fingerprint helpers for PQ OMEMO2 (omemo-sid- / omemo-pq-sid- / omemo-pq-hfp-)."""

from __future__ import annotations

OMEMO_SID_PREFIX = "omemo-sid-"
OMEMO_PQ_SID_PREFIX = "omemo-pq-sid-"
OMEMO_PQ_HFP_PREFIX = "omemo-pq-hfp-"
MAX_URI_FINGERPRINTS = 64
CLASSICAL_FP_LEN = 64
HYBRID_FP_LEN = 128


def _is_hex_lower(value: str, length: int) -> bool:
    if len(value) != length:
        return False
    return all(c in "0123456789abcdef" for c in value)


def _parse_sid(value: str) -> int | None:
    # isdigit() alone admits e.g. superscript digits that int() rejects.
    if not value.isascii() or not value.isdigit():
        return None
    sid = int(value)
    return sid if 0 < sid < 2**31 else None


def parse_omemo_pq_uri_params(
    params: list[tuple[str, str]],
) -> list[dict[str, str | int]]:
    """Parse URI query params into device fingerprint records.

    Dual-stack rule: when both ``omemo-sid-N`` and ``omemo-pq-sid-N`` exist for
    the same device id, the PQ entry takes precedence. Hybrid fingerprints
    (``omemo-pq-hfp-N``) attach to the matching device id and are the only
    values that may replace a pq-ik pin after OOB verification.
    """
    classical: dict[int, str] = {}
    pq_sid: dict[int, str] = {}
    hybrid: dict[int, str] = {}

    accepted = 0
    for key, value in params:
        if accepted >= MAX_URI_FINGERPRINTS:
            break
        value = value.strip().lower()
        for prefix, target, length in (
            (OMEMO_PQ_SID_PREFIX, pq_sid, CLASSICAL_FP_LEN),
            (OMEMO_PQ_HFP_PREFIX, hybrid, HYBRID_FP_LEN),
            (OMEMO_SID_PREFIX, classical, CLASSICAL_FP_LEN),
        ):
            if not key.startswith(prefix):
                continue
            sid = _parse_sid(key[len(prefix) :])
            if sid is not None and _is_hex_lower(value, length):
                target[sid] = value
                accepted += 1
            break

    result: list[dict[str, str | int]] = []
    for device_id in sorted(set(classical) | set(pq_sid)):
        # An omemo-pq-hfp- without a fingerprint for its device is ignored.
        entry: dict[str, str | int] = {
            "device_id": device_id,
            "fingerprint": pq_sid.get(device_id) or classical[device_id],
        }
        if device_id in hybrid:
            entry["hybrid_fingerprint"] = hybrid[device_id]
        result.append(entry)
    return result


def build_omemo_pq_uri_params(
    identities: list[tuple[int, str, str | None]],
    *,
    legacy_active: bool,
) -> list[tuple[str, str]]:
    """Build URI query params from (device_id, classical_fp, hybrid_fp|None).

    §10.1: with legacy OMEMO running, ``omemo-sid-`` belongs to the legacy
    stack and the PQ key goes under ``omemo-pq-sid-``; PQ-only clients put
    the PQ key under ``omemo-sid-``. ``omemo-pq-hfp-`` is always added.
    """
    sid_prefix = OMEMO_PQ_SID_PREFIX if legacy_active else OMEMO_SID_PREFIX
    params: list[tuple[str, str]] = []
    for device_id, classical_fp, hybrid_fp in identities[:MAX_URI_FINGERPRINTS]:
        params.append((f"{sid_prefix}{device_id}", classical_fp.lower()))
        if hybrid_fp:
            params.append((f"{OMEMO_PQ_HFP_PREFIX}{device_id}", hybrid_fp.lower()))
    return params
