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

    for key, value in params[:MAX_URI_FINGERPRINTS]:
        value = value.strip().lower()
        if key.startswith(OMEMO_PQ_SID_PREFIX):
            sid_s = key[len(OMEMO_PQ_SID_PREFIX) :]
            if not sid_s.isdigit() or not _is_hex_lower(value, CLASSICAL_FP_LEN):
                continue
            pq_sid[int(sid_s)] = value
        elif key.startswith(OMEMO_PQ_HFP_PREFIX):
            sid_s = key[len(OMEMO_PQ_HFP_PREFIX) :]
            if not sid_s.isdigit() or not _is_hex_lower(value, HYBRID_FP_LEN):
                continue
            hybrid[int(sid_s)] = value
        elif key.startswith(OMEMO_SID_PREFIX):
            sid_s = key[len(OMEMO_SID_PREFIX) :]
            if not sid_s.isdigit() or not _is_hex_lower(value, CLASSICAL_FP_LEN):
                continue
            classical[int(sid_s)] = value

    device_ids = set(classical) | set(pq_sid) | set(hybrid)
    result: list[dict[str, str | int]] = []
    for device_id in sorted(device_ids):
        fp = pq_sid.get(device_id) or classical.get(device_id)
        if fp is None and device_id not in hybrid:
            continue
        entry: dict[str, str | int] = {"device_id": device_id}
        if fp is not None:
            entry["fingerprint"] = fp
            entry["source"] = "pq-sid" if device_id in pq_sid else "sid"
        if device_id in hybrid:
            entry["hybrid_fingerprint"] = hybrid[device_id]
        if "fingerprint" not in entry and "hybrid_fingerprint" in entry:
            continue
        result.append(entry)
    return result


def build_omemo_pq_uri_params(
    identities: list[tuple[int, str, str | None]],
    *,
    include_classic_sid: bool = True,
) -> list[tuple[str, str]]:
    """Build URI query params from (device_id, classical_fp, hybrid_fp|None)."""
    params: list[tuple[str, str]] = []
    for device_id, classical_fp, hybrid_fp in identities[:MAX_URI_FINGERPRINTS]:
        fp = classical_fp.lower()
        if include_classic_sid:
            params.append((f"{OMEMO_SID_PREFIX}{device_id}", fp))
        params.append((f"{OMEMO_PQ_SID_PREFIX}{device_id}", fp))
        if hybrid_fp:
            params.append((f"{OMEMO_PQ_HFP_PREFIX}{device_id}", hybrid_fp.lower()))
    return params
