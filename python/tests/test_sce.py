# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""SCE envelope building, parsing and the §4.6.1 / §4.6.2 checks."""

from __future__ import annotations

import pytest
from omemo_pq.payload import build_sce_xml
from omemo_pq.payload import check_sce_affixes
from omemo_pq.payload import check_sce_time
from omemo_pq.payload import parse_sce_envelope
from omemo_pq.payload import parse_xep0082
from omemo_pq.payload import sce_is_empty_envelope


def test_affixes_are_siblings_of_content() -> None:
    text = build_sce_xml("hi", "alice@ex", "bob@ex").decode()
    after_content = text[text.index("</content>") :]
    for affix in ("<rpad>", "<time ", "<from ", "<to "):
        assert affix in after_content


def test_body_roundtrip_escapes_markup() -> None:
    env = parse_sce_envelope(build_sce_xml("Tom & Jerry <3", "a@ex", "b@ex"))
    assert env.body == "Tom & Jerry <3"
    assert check_sce_time(env)


def test_body_control_characters_are_dropped() -> None:
    env = parse_sce_envelope(build_sce_xml("a\x01b\x0bc\ufffe", "a@ex", "b@ex"))
    assert env.body == "abc"


def test_empty_envelope() -> None:
    assert sce_is_empty_envelope(
        parse_sce_envelope(build_sce_xml(None, "a@ex", "b@ex"))
    )
    with_metadata = build_sce_xml(
        None,
        "a@ex",
        "b@ex",
        extra_content='<active xmlns="http://jabber.org/protocol/chatstates"/>',
    )
    assert not sce_is_empty_envelope(parse_sce_envelope(with_metadata))


RAW = (
    b'<envelope xmlns="urn:xmpp:sce:1"><content>'
    b'<body xmlns="jabber:client">hi</body>'
    b'<html xmlns="http://jabber.org/protocol/xhtml-im">'
    b'<body xmlns="http://www.w3.org/1999/xhtml">x &amp; y</body></html>'
    b'<store xmlns="urn:xmpp:hints"/>'
    b'<reactions xmlns="urn:xmpp:reactions:0" id="1"><reaction>+</reaction></reactions>'
    b"</content>"
    b'<from jid="A@ex/res"/><to jid="b@ex"/>'
    b'<time stamp="2020-01-01T00:00:00Z"/></envelope>'
)


def test_metadata_is_kept_and_server_processed_elements_dropped() -> None:
    env = parse_sce_envelope(RAW)
    assert env.body == "hi"
    assert "xhtml-im" in env.metadata_xml
    assert "x &amp; y" in env.metadata_xml
    assert 'xmlns="urn:xmpp:reactions:0"' in env.metadata_xml
    assert "urn:xmpp:hints" not in env.metadata_xml


def test_affix_check_compares_bare_jids_case_insensitively() -> None:
    env = parse_sce_envelope(RAW)
    assert check_sce_affixes(env, expected_from="a@ex", expected_to="b@ex/other")
    assert not check_sce_affixes(env, expected_from="a@ex", expected_to="room@muc.ex")
    assert not check_sce_affixes(env, expected_from="mallory@ex", expected_to="b@ex")


def test_time_window_uses_the_stanza_time() -> None:
    env = parse_sce_envelope(RAW)
    # Stale against the local clock, valid against a MAM stamp of that day.
    assert not check_sce_time(env)
    assert check_sce_time(env, stanza_time=parse_xep0082("2020-01-02T00:00:00Z"))


@pytest.mark.parametrize(
    "envelope",
    [
        b'<!DOCTYPE x [<!ENTITY a "b">]><envelope xmlns="urn:xmpp:sce:1"><content/></envelope>',
        b'<envelope xmlns="urn:xmpp:sce:1"><content/><content/></envelope>',
        b'<envelope xmlns="urn:xmpp:sce:1"/>',
        b'<other xmlns="urn:xmpp:sce:1"><content/></other>',
        b"<envelope",
    ],
)
def test_malformed_envelopes_are_refused(envelope: bytes) -> None:
    with pytest.raises(ValueError):
        parse_sce_envelope(envelope)


def test_xep0082_parsing() -> None:
    # monocles desktop: nanosecond fraction and a numeric offset.
    assert parse_xep0082("2026-07-07T08:25:36.119813030+00:00") == parse_xep0082(
        "2026-07-07T10:25:36.119813+02:00"
    )
    assert parse_xep0082("2026-07-07") is None
    assert parse_xep0082("2026-07-07T08:25:36") is None
