# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""SCE envelope helpers; payload crypto lives in ``omemo_pq._native`` (Rust)."""

from __future__ import annotations

import os
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime
from xml.sax.saxutils import escape

from omemo_pq import _native
from omemo_pq.const import NS_SCE, TIME_SKEW_SECONDS

# Native binding helpers, re-exported for direct checks.
context_binding = _native.context_binding
key_commitment = _native.key_commitment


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


PAD_BUCKET = 256


def padded_envelope_length(unpadded: int) -> int:
    """Padmé over (L + 1), rounded up to 256 bytes (proto §4.6.3).

    Always at least one byte larger than ``unpadded`` so <rpad> is never empty.
    """
    x = unpadded + 1
    e = x.bit_length() - 1
    s = e.bit_length()
    mask = (1 << (e - s)) - 1
    padme = (x + mask) & ~mask
    return -(-padme // PAD_BUCKET) * PAD_BUCKET


def make_rpad(unpadded_len: int) -> str:
    """Printable padding; receivers MUST ignore rpad content (§4.6.0)."""
    need = padded_envelope_length(unpadded_len) - unpadded_len
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    raw = os.urandom(need)
    return "".join(alphabet[b % len(alphabet)] for b in raw)


# Characters XML 1.0 cannot carry; one would make the receiver's envelope
# parse fail after its ratchet already advanced.
_XML_INVALID = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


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
        body = _XML_INVALID.sub("", body)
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


NS_CLIENT = "jabber:client"
_NS_XML = "http://www.w3.org/XML/1998/namespace"
_ATTR = {'"': "&quot;"}

# §4.6.7: server-processed elements are forbidden inside <content>; a copy
# there must never reach the outer stanza handlers.
_SERVER_PROCESSED = frozenset(
    {
        "urn:xmpp:hints",
        "urn:xmpp:sid:0",
        "http://jabber.org/protocol/address",
        "urn:xmpp:eme:0",
    }
)


@dataclass
class ParsedEnvelope:
    body: str | None
    # Non-body <content> children serialized with explicit xmlns.
    metadata_xml: str
    from_jid: str | None
    to_jid: str | None
    stamp: float | None


def _split(tag: str) -> tuple[str, str]:
    if tag.startswith("{"):
        ns, local = tag[1:].split("}", 1)
        return ns, local
    return "", tag


def _client_ns(ns: str) -> str:
    # Children emitted without xmlns inherit the SCE namespace (§4.6.6).
    return NS_CLIENT if ns in ("", NS_SCE) else ns


def _serialize(el: ET.Element) -> str:
    ns, local = _split(el.tag)
    attrs = [f'xmlns="{escape(_client_ns(ns), _ATTR)}"']
    prefixes: dict[str, str] = {}
    for key, value in el.attrib.items():
        a_ns, a_local = _split(key)
        if a_ns == _NS_XML:
            attrs.append(f'xml:{a_local}="{escape(value, _ATTR)}"')
        elif a_ns:
            prefix = prefixes.setdefault(a_ns, f"a{len(prefixes)}")
            attrs.append(f'{prefix}:{a_local}="{escape(value, _ATTR)}"')
        else:
            attrs.append(f'{a_local}="{escape(value, _ATTR)}"')
    attrs += [f'xmlns:{p}="{escape(n, _ATTR)}"' for n, p in prefixes.items()]
    inner = escape(el.text or "")
    for child in el:
        inner += _serialize(child) + escape(child.tail or "")
    return f"<{local} {' '.join(attrs)}>{inner}</{local}>"


def parse_xep0082(stamp: str) -> float | None:
    """XEP-0082 date-time (fractional seconds, Z or +-hh:mm) as UTC epoch.

    Date-only or zone-less stamps are rejected, like monocles.
    """
    stamp = stamp.strip()
    if "T" not in stamp:
        return None
    try:
        parsed = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.timestamp()


def _bare(jid: str | None) -> str | None:
    if jid is None:
        return None
    return jid.split("/", 1)[0].lower()


def parse_sce_envelope(sce_xml: bytes) -> ParsedEnvelope:
    if b"<!DOCTYPE" in sce_xml or b"<!ENTITY" in sce_xml:
        raise ValueError("SCE envelope must not carry a DTD")
    try:
        root = ET.fromstring(sce_xml)
    except ET.ParseError as error:
        raise ValueError(f"malformed SCE envelope: {error}") from error
    if root.tag != f"{{{NS_SCE}}}envelope":
        raise ValueError("SCE root is not <envelope>")

    content: ET.Element | None = None
    affixes: dict[str, ET.Element] = {}
    for child in root:
        _ns, local = _split(child.tag)
        if local == "content":
            if content is not None:
                raise ValueError("SCE envelope has more than one <content>")
            content = child
        elif local in ("from", "to", "time"):
            affixes.setdefault(local, child)
    if content is None:
        raise ValueError("SCE envelope has no <content>")

    body: str | None = None
    metadata: list[str] = []
    for el in content:
        el_ns, el_local = _split(el.tag)
        if el_local == "body" and _client_ns(el_ns) == NS_CLIENT:
            if body is None:
                body = el.text or ""
            continue
        if el_ns in _SERVER_PROCESSED:
            continue
        metadata.append(_serialize(el))

    raw_stamp = affixes["time"].get("stamp") if "time" in affixes else None
    return ParsedEnvelope(
        body=body or None,
        metadata_xml="".join(metadata),
        from_jid=affixes["from"].get("jid") if "from" in affixes else None,
        to_jid=affixes["to"].get("jid") if "to" in affixes else None,
        stamp=parse_xep0082(raw_stamp) if raw_stamp else None,
    )


def sce_is_empty_envelope(envelope: ParsedEnvelope) -> bool:
    """True when SCE has no body and no conversation metadata (heal/heartbeat)."""
    return envelope.body is None and not envelope.metadata_xml


def check_sce_affixes(
    envelope: ParsedEnvelope,
    *,
    expected_from: str,
    expected_to: str,
) -> bool:
    """Verify the §4.6.1 <from>/<to> binding against bare JIDs."""
    if envelope.from_jid is None or envelope.to_jid is None:
        return False
    return (
        _bare(envelope.from_jid) == _bare(expected_from)
        and _bare(envelope.to_jid) == _bare(expected_to)
    )


def check_sce_time(envelope: ParsedEnvelope, stanza_time: float | None = None) -> bool:
    """§4.6.2: stamp within the window of the stanza's time, never far future."""
    if envelope.stamp is None:
        return False
    now = time.time()
    reference = stanza_time if stanza_time is not None else now
    if abs(reference - envelope.stamp) > TIME_SKEW_SECONDS:
        return False
    return envelope.stamp - now <= TIME_SKEW_SECONDS


def new_message_key() -> bytes:
    return os.urandom(32)
