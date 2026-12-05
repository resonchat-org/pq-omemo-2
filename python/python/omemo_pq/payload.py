# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""SCE envelope helpers; payload crypto lives in ``omemo_pq._native`` (Rust)."""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from datetime import datetime
from xml.sax.saxutils import escape

from omemo_pq import _native
from omemo_pq.const import PAYLOAD_CUSTOMIZATION, TIME_SKEW_SECONDS

# Re-export native crypto (stable Python API for session_manager / tests).
kmac256 = _native.kmac256
context_binding = _native.context_binding
key_commitment = _native.key_commitment


def derive_payload_keys(message_key: bytes, binding: bytes) -> tuple[bytes, bytes]:
    derived = kmac256(message_key, binding, PAYLOAD_CUSTOMIZATION, 44)
    return derived[:32], derived[32:44]


@dataclass
class EncryptedPayload:
    ciphertext: bytes
    commit: bytes
    message_key: bytes


def encrypt_sce_payload(
    sce_xml: bytes,
    message_key: bytes,
    from_jid: str,
    to_jid: str,
    sid: int,
) -> EncryptedPayload:
    ciphertext, commit = _native.encrypt_sce_payload(
        sce_xml, message_key, from_jid, to_jid, sid & 0xFFFFFFFF
    )
    return EncryptedPayload(
        ciphertext=bytes(ciphertext),
        commit=bytes(commit),
        message_key=message_key,
    )


def decrypt_sce_payload(
    ciphertext: bytes,
    message_key: bytes,
    commit: bytes,
    from_jid: str,
    to_jid: str,
    sid: int,
) -> bytes:
    return bytes(
        _native.decrypt_sce_payload(
            ciphertext, message_key, commit, from_jid, to_jid, sid & 0xFFFFFFFF
        )
    )


def padme_size(length: int) -> int:
    if length <= 0:
        return 1
    e = length.bit_length() - 1
    s = max(e - 3, 0)
    mask = (1 << s) - 1
    return (length + mask) & ~mask if mask else length


def make_rpad(content_len: int) -> str:
    """Printable padding; receivers MUST ignore rpad content (§4.6.0)."""
    target = padme_size(max(content_len, 1))
    need = max(1, target - content_len)
    alphabet = (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    )
    raw = os.urandom(need)
    return "".join(alphabet[b % len(alphabet)] for b in raw)


def build_sce_xml(
    body: str | None,
    from_jid: str,
    to_jid: str,
    *,
    extra_content: str = "",
) -> bytes:
    """Build SCE per proto-XEP §4.6: affixes are siblings of <content>."""
    inner = ""
    if body is not None and body != "":
        inner += f'<body xmlns="jabber:client">{escape(body)}</body>'
    inner += extra_content

    content_xml = f"<content>{inner}</content>"
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    provisional = (
        '<envelope xmlns="urn:xmpp:sce:1">'
        f"{content_xml}"
        f'<time stamp="{stamp}"/>'
        f'<from jid="{escape(from_jid)}"/>'
        f'<to jid="{escape(to_jid)}"/>'
        "</envelope>"
    )
    rpad_overhead = len("<rpad></rpad>")
    unpadded = len(provisional.encode("utf-8")) + rpad_overhead
    rpad = make_rpad(unpadded)
    xml = (
        '<envelope xmlns="urn:xmpp:sce:1">'
        f"{content_xml}"
        f"<rpad>{rpad}</rpad>"
        f'<time stamp="{stamp}"/>'
        f'<from jid="{escape(from_jid)}"/>'
        f'<to jid="{escape(to_jid)}"/>'
        "</envelope>"
    )
    return xml.encode("utf-8")


def parse_sce_body(sce_xml: bytes) -> str | None:
    text = sce_xml.decode("utf-8", errors="replace")
    c0 = text.find("<content>")
    c1 = text.find("</content>")
    scope = text[c0:c1] if c0 >= 0 and c1 >= 0 else text
    m = re.search(r"<body(?:\s[^>]*)?>(.*?)</body>", scope, flags=re.DOTALL)
    if not m:
        return None
    body = m.group(1)
    return body if body != "" else None


_SCE_STRUCTURAL = frozenset({"from", "to", "rpad", "time", "body"})


def parse_sce_metadata_xml(sce_xml: bytes) -> str:
    """Return concatenated non-structural children inside SCE <content>."""
    text = sce_xml.decode("utf-8", errors="replace")
    c0 = text.find("<content>")
    c1 = text.find("</content>")
    if c0 < 0 or c1 < 0:
        return ""
    inner = text[c0 + len("<content>") : c1]
    for name in _SCE_STRUCTURAL:
        inner = re.sub(rf"<{name}\b[^>]*>.*?</{name}>", "", inner, flags=re.DOTALL)
        inner = re.sub(rf"<{name}\b[^>]*/>", "", inner)
    return inner.strip()


def sce_is_empty_envelope(sce_xml: bytes) -> bool:
    """True when SCE has no body and no conversation metadata (heal/heartbeat)."""
    return parse_sce_body(sce_xml) is None and not parse_sce_metadata_xml(sce_xml)


def check_sce_affixes(
    sce_xml: bytes,
    *,
    expected_from: str | None = None,
    expected_to: str | None = None,
) -> bool:
    """Verify required SCE affixes (proto-XEP §4.6.0 / monocles)."""
    text = sce_xml.decode("utf-8", errors="replace")
    if not re.search(r"<from\b", text) or not re.search(r"<to\b", text):
        return False
    if not re.search(r"<time\b[^>]*stamp=", text):
        return False
    if expected_from is not None:
        m = re.search(r'<from\b[^>]*jid="([^"]*)"', text)
        if m is None or m.group(1).lower() != expected_from.lower():
            return False
    if expected_to is not None:
        m = re.search(r'<to\b[^>]*jid="([^"]*)"', text)
        if m is None or m.group(1).lower() != expected_to.lower():
            return False
    return True


def check_sce_time(sce_xml: bytes, stanza_time: float | None = None) -> bool:
    m = re.search(
        r'<time[^>]*stamp="([^"]+)"', sce_xml.decode("utf-8", errors="replace")
    )
    if not m:
        return False
    try:
        stamp = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ").timestamp()
    except ValueError:
        return False
    now = stanza_time if stanza_time is not None else time.time()
    return abs(now - stamp) <= TIME_SKEW_SECONDS


def new_message_key() -> bytes:
    return os.urandom(32)
