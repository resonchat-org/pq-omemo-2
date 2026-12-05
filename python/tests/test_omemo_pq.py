# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
"""Parity tests for omemo_pq (plan checklist Q + self-audit).

Requires installed packages:
  omemo_pq (maturin develop) and optionally nbxmpp (wire round-trip test).
"""

from __future__ import annotations

from omemo_pq import (
    ML_KEM_1024_TAG,
    classical_fingerprint,
    hybrid_fingerprint,
    is_ml_kem_1024_public_key,
)
from omemo_pq.const import OMEMOTrust
from omemo_pq.exceptions import KeyExchangeMessage, PqAuthFailed
from omemo_pq.memory_store import InMemoryPQStore
from omemo_pq.payload import (
    context_binding,
    decrypt_sce_payload,
    encrypt_sce_payload,
    key_commitment,
    new_message_key,
)
from omemo_pq.session_manager import OMEMOPQSessionManager
from omemo_pq.structs import OMEMOPQConfig, PqAuthSignature


def _raises(exc_type, fn):
    try:
        fn()
    except exc_type:
        return
    raise AssertionError(f"expected {exc_type.__name__}")


HYBRID_KAT = (
    "6b6ea370b7cbc0078f992487b235ab384a7f272b232e508a2d27da9b42f1def7"
    "f2def0daffbdfd91a33065c1e383473a1eacce6e5709833d286c5e399e19c77a"
)


def _classical_ik() -> bytes:
    return bytes([0x05] + [0x11] * 32)


def _pq_ik(fill: int = 0x22) -> bytes:
    return bytes([fill] * 2592)


def test_hybrid_fingerprint_kat() -> None:
    assert hybrid_fingerprint(_classical_ik(), _pq_ik(0x22)) == HYBRID_KAT
    assert len(HYBRID_KAT) == 128
    assert hybrid_fingerprint(_classical_ik(), _pq_ik(0x22)) != hybrid_fingerprint(
        _classical_ik(), _pq_ik(0x23)
    )


def test_mlkem_tag_0x0a_vs_0x08() -> None:
    assert ML_KEM_1024_TAG == 0x0A
    ml = bytes([0x0A]) + bytes(1568)
    kyber = bytes([0x08]) + bytes(1568)
    assert is_ml_kem_1024_public_key(ml)
    assert not is_ml_kem_1024_public_key(kyber)
    assert not is_ml_kem_1024_public_key(b"")


def test_kmac_commitment_roundtrip() -> None:
    mk = new_message_key()
    binding = context_binding("alice@ex", "bob@ex", 42)
    commit = key_commitment(mk, binding)
    assert len(commit) == 64
    from omemo_pq.payload import build_sce_xml, check_sce_affixes

    sce = build_sce_xml("hi", "alice@ex", "bob@ex")
    text = sce.decode()
    assert "<content>" in text
    # Affixes MUST be siblings of <content>, not nested inside it (§4.6)
    content_end = text.find("</content>")
    assert content_end > 0
    after = text[content_end:]
    assert "<from " in after and "<to " in after and "<time " in after
    assert check_sce_affixes(sce, expected_from="alice@ex", expected_to="bob@ex")
    enc = encrypt_sce_payload(sce, mk, "alice@ex", "bob@ex", 42)
    assert enc.commit == commit
    out = decrypt_sce_payload(enc.ciphertext, mk, enc.commit, "alice@ex", "bob@ex", 42)
    assert out == sce


def test_commit_is_encrypted_sibling() -> None:
    """Wire: <commit> under <encrypted>, not under <header> (proto-XEP §5.5.2)."""
    try:
        from nbxmpp.namespaces import Namespace
        from nbxmpp.protocol import Message
        from nbxmpp.modules.omemo_pq import (
            create_omemo_pq_message,
            _parse_omemo_pq_message,
        )
        from nbxmpp.structs import OMEMOPQAuth, OMEMOPQMessage
    except ImportError:
        print("skip test_commit_is_encrypted_sibling: nbxmpp not installed")
        return

    pq_ik = b"\x11" * 2592
    pq_sig = b"\x22" * 4627
    ik_sig = b"\x33" * 64
    commit = b"\x44" * 64
    payload = b"\x55" * 32
    key = b"\x66" * 100
    msg = OMEMOPQMessage(
        sid=42,
        keys={"bob@ex": {7: (key, True)}},
        flat_keys={7: (key, True)},
        payload=payload,
        commit=commit,
        pq_auth=OMEMOPQAuth(pq_ik=pq_ik, pq_sig=pq_sig, ik_sig=ik_sig),
    )
    stanza = Message(typ="chat", to="bob@ex")
    create_omemo_pq_message(stanza, msg, "alice@ex")
    # Round-trip via XML parse so namespaces resolve
    wire = Message(node=str(stanza))
    enc = wire.getTag("encrypted", namespace=Namespace.OMEMO_PQ) or wire.getTag(
        "encrypted"
    )
    assert enc is not None
    header = enc.getTag("header")
    assert header is not None
    assert header.getTag("commit") is None
    assert enc.getTag("commit") is not None
    assert enc.getTag("payload") is not None
    parsed = _parse_omemo_pq_message(wire)
    assert parsed.commit == commit
    assert parsed.payload == payload
    assert "kex" in str(enc)


def test_uri_parse_dual_stack_priority() -> None:
    from omemo_pq.uri import parse_omemo_pq_uri_params

    fp_a = "a" * 64
    fp_b = "b" * 64
    hfp = "c" * 128
    entries = parse_omemo_pq_uri_params(
        [
            ("omemo-sid-7", fp_a),
            ("omemo-pq-sid-7", fp_b),
            ("omemo-pq-hfp-7", hfp),
        ]
    )
    assert len(entries) == 1
    assert entries[0]["fingerprint"] == fp_b
    assert entries[0]["source"] == "pq-sid"
    assert entries[0]["hybrid_fingerprint"] == hfp

    # Orphan hybrid ignored
    assert parse_omemo_pq_uri_params([("omemo-pq-hfp-9", hfp)]) == []


def _pair() -> tuple[OMEMOPQSessionManager, OMEMOPQSessionManager]:
    alice = OMEMOPQSessionManager(
        "alice@ex", InMemoryPQStore(), OMEMOPQConfig(), "a"
    )
    bob = OMEMOPQSessionManager("bob@ex", InMemoryPQStore(), OMEMOPQConfig(), "b")
    return alice, bob


def test_session_roundtrip_kex_and_normal() -> None:
    alice, bob = _pair()
    alice.build_session("bob@ex", bob.get_bundle())
    for info in alice.get_identity_infos("bob@ex"):
        alice.set_trust("bob@ex", info.public_key, OMEMOTrust.VERIFIED)

    msg = alice.encrypt("bob@ex", "hello pq")
    assert msg is not None
    assert msg.pq_auth is not None
    assert msg.commit is not None
    assert msg.keys  # header must have recipient keys

    # Receiver pins pq-ik from <pq-auth> (no prior bundle fetch required)
    plain, _fp, _trust = bob.decrypt_message(msg, "alice@ex")
    assert plain == "hello pq"
    assert bob._storage.get_pinned_pq_identity("alice@ex", alice.get_bundle().ik) is not None

    # Bidirectional exchange promotes sessions out of prekey; follow-ups omit pq-auth
    for info in bob.get_identity_infos("alice@ex"):
        bob.set_trust("alice@ex", info.public_key, OMEMOTrust.VERIFIED)
    reply = bob.encrypt("alice@ex", "hi back")
    assert reply is not None
    assert reply.pq_auth is None
    assert alice.decrypt_message(reply, "bob@ex")[0] == "hi back"

    msg2 = alice.encrypt("bob@ex", "follow-up")
    assert msg2 is not None
    assert msg2.pq_auth is None
    plain2, _, _ = bob.decrypt_message(msg2, "alice@ex")
    assert plain2 == "follow-up"

    heal = alice.encrypt_key_transport(
        "bob@ex", [bob.get_our_device()], empty_sce=True
    )
    assert heal is not None and heal.payload and heal.commit
    _raises(KeyExchangeMessage, lambda: bob.decrypt_message(heal, "alice@ex"))


def test_pq_auth_missing_fail_closed() -> None:
    alice, bob = _pair()
    alice.build_session("bob@ex", bob.get_bundle())
    for info in alice.get_identity_infos("bob@ex"):
        alice.set_trust("bob@ex", info.public_key, OMEMOTrust.VERIFIED)
    msg = alice.encrypt("bob@ex", "x")
    assert msg is not None and msg.pq_auth is not None
    # Strip pq-auth
    broken = msg.__class__(
        sid=msg.sid,
        keys=msg.keys,
        flat_keys=msg.flat_keys,
        payload=msg.payload,
        commit=msg.commit,
        pq_auth=None,
    )
    _raises(PqAuthFailed, lambda: bob.decrypt_message(broken, "alice@ex"))


def test_pq_auth_malformed_fail_closed() -> None:
    alice, bob = _pair()
    alice.build_session("bob@ex", bob.get_bundle())
    for info in alice.get_identity_infos("bob@ex"):
        alice.set_trust("bob@ex", info.public_key, OMEMOTrust.VERIFIED)
    msg = alice.encrypt("bob@ex", "x")
    assert msg is not None and msg.pq_auth is not None
    broken = msg.__class__(
        sid=msg.sid,
        keys=msg.keys,
        flat_keys=msg.flat_keys,
        payload=msg.payload,
        commit=msg.commit,
        pq_auth=PqAuthSignature(
            pq_ik=b"\x00" * 2592, pq_sig=b"\x00" * 4627, ik_sig=b"\x00" * 64
        ),
    )
    _raises(PqAuthFailed, lambda: bob.decrypt_message(broken, "alice@ex"))


def test_classical_fingerprint_strips_05() -> None:
    ik = _classical_ik()
    assert classical_fingerprint(ik) == "11" * 32


def test_is_trusted_via_session_remote_ik() -> None:
    """Classic OMEMO parity: trust is session→IK, not identities.device_id column."""
    from omemo_pq import session_remote_identity

    alice, bob = _pair()
    bob_bundle = bob.get_bundle()
    alice.build_session("bob@ex", bob_bundle)
    device_id = bob_bundle.device_id

    # Session exists; identity still UNDECIDED → not trusted for encrypt
    assert alice._storage.contains_session("bob@ex", device_id)
    record = alice._storage.load_session("bob@ex", device_id)
    assert record is not None
    remote_ik = bytes(session_remote_identity(record))
    assert remote_ik == bob_bundle.ik
    assert not alice._storage.is_trusted("bob@ex", device_id)
    assert alice.encrypt("bob@ex", "blocked") is None

    # Corrupt device_id column (the old bug path) — trust must still follow session IK
    row = alice._storage._identities[("bob@ex", bob_bundle.ik)]
    row["device_id"] = 0
    alice.set_trust("bob@ex", bob_bundle.ik, OMEMOTrust.VERIFIED)
    assert alice._storage.is_trusted("bob@ex", device_id)

    infos = alice.get_identity_infos("bob@ex")
    assert len(infos) == 1
    assert infos[0].device_id == device_id

    msg = alice.encrypt("bob@ex", "after trust")
    assert msg is not None
    assert device_id in msg.flat_keys


def test_devicelist_drives_session_build_targets() -> None:
    """PEP device list → get_devices_without_sessions targets (bundle fetch inputs)."""
    alice, bob = _pair()
    bob_id = bob.get_our_device()
    alice.update_devicelist("bob@ex", [bob_id, 999])
    missing = alice.get_devices_without_sessions("bob@ex")
    assert bob_id in missing
    assert 999 in missing

    alice.build_session("bob@ex", bob.get_bundle())
    missing_after = alice.get_devices_without_sessions("bob@ex")
    assert bob_id not in missing_after
    assert 999 in missing_after


def test_muc_sce_to_is_room_jid() -> None:
    """MUC encrypt binds SCE/AEAD to the room; decrypt must use sce_to=room."""
    alice, bob = _pair()
    room = "room@muc.ex"
    alice.build_session("bob@ex", bob.get_bundle())
    for info in alice.get_identity_infos("bob@ex"):
        alice.set_trust("bob@ex", info.public_key, OMEMOTrust.VERIFIED)
    alice.set_group_members(room, {"alice@ex", "bob@ex"})
    alice.add_device("bob@ex", bob.get_our_device())

    msg = alice.encrypt(room, "muc hello", groupchat=True)
    assert msg is not None
    assert context_binding("alice@ex", room, msg.sid) != context_binding(
        "alice@ex", "bob@ex", msg.sid
    )
    plain, _, _ = bob.decrypt_message(msg, "alice@ex", sce_to=room)
    assert plain == "muc hello"


if __name__ == "__main__":
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("PASS", name)
            except Exception as exc:
                failed += 1
                print("FAIL", name, exc)
    raise SystemExit(failed)
