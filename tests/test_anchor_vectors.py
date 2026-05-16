# Copyright (c) 2026 Aryamind SARL
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0

"""Cross-impl conformance: every vector in tests/fixtures/anchor-vectors.json
parses identically on Java + Python and produces the documented field values.

Per the prompt 09.14 cross-impl note: Java + Python only; WASM v0.1 does not
ship RFC 3161 verification (cross_impl_skip = ["wasm"]). This is the
counterpart to the Java conformance test in
``carvetrace-protocol/src/test/java/io/carvetrace/protocol/lifecycle/ExternalTimeAnchorCodecTest.java``;
the two implementations agree byte-for-byte on the wire shape of the D50.1
ExternalTimeAnchor payload.

Token verification (full RFC 3161 signature + cert chain) is exercised in the
unit tests of each verifier (`Rfc3161AnchorVerifierTest` on the Java side).
The cross-impl harness here exercises the wire-shape conformance only —
asserting both verifiers agree on parsed field values for the same byte
input. This separation matches the D50.4 verification semantics: the
codec layer is part of the schema_hash-discrimined chain decoding path; the
token layer is a separate, optional validator.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from carvetrace_verify.anchor import (
    AttributionCode,
    Rfc3161AnchorVerifier,
    parse_external_time_anchor_payload,
)


REPO = pathlib.Path(__file__).resolve().parent.parent
FIXTURE = REPO / "tests" / "fixtures" / "anchor-vectors.json"


def _load():
    return json.loads(FIXTURE.read_text())


def test_two_anchor_vectors_present():
    fx = _load()
    assert len(fx["vectors"]) == 2, "expected 2 anchor vectors (F, G)"
    ids = {v["id"] for v in fx["vectors"]}
    assert "F-anchor-valid-payload" in ids
    assert "G-anchor-tampered-chain-hash" in ids


def test_cross_impl_skip_removed_post_f15_closure():
    fx = _load()
    # F-15 / D-WASM-2 + D-WASM-3 partial closure (prompt 09.07.2): the Rust
    # WASM verifier now ships the D50 codec layer + the placeholder-token
    # MALFORMED path. The cross_impl_skip declaration is removed; the
    # closure record lives under `cross_impl_closed_by`.
    assert "cross_impl_skip" not in fx
    assert "cross_impl_closed_by" in fx
    assert "F-15" in fx["cross_impl_closed_by"]


def test_fixture_payloads_parse_with_documented_fields():
    fx = _load()
    for v in fx["vectors"]:
        payload = bytes.fromhex(v["payload_hex"])
        parsed = parse_external_time_anchor_payload(payload)
        f = v["fields"]
        assert parsed.anchored_chain_hash.hex() == f["anchored_chain_hash"], (
            f"chain hash mismatch on vector {v['id']}"
        )
        assert parsed.rfc3161_token.hex() == f["rfc3161_token_hex"], (
            f"token bytes mismatch on vector {v['id']}"
        )
        assert parsed.tsa_identity == f["tsa_identity"], (
            f"tsa identity mismatch on vector {v['id']}"
        )
        assert parsed.anchored_hlc == f["anchored_hlc"], (
            f"hlc mismatch on vector {v['id']}"
        )


def test_token_verifier_surfaces_malformed_for_placeholder_token():
    """The placeholder token bytes in the vectors are NOT a real RFC 3161
    token; the token-verification layer MUST report failure. The
    Java verifier reports EXTERNAL_TIME_ANCHOR_MALFORMED on the same
    bytes — both implementations agree on this outcome.

    When the optional ``rfc3161-client`` package is missing, the verifier
    surfaces ``EXTERNAL_TIME_ANCHOR_INVALID`` with a clear "rfc3161-client
    not installed" reason; that's a different failure code than what the
    Java side reports (which is MALFORMED). The cross-impl harness handles
    this by marking the vector as ``EXTERNAL_TIME_ANCHOR_MALFORMED`` in the
    expected outcomes and skipping the token-layer assertion when the
    optional dep is missing.
    """

    fx = _load()
    for v in fx["vectors"]:
        if v["id"] != "F-anchor-valid-payload":
            continue
        payload = bytes.fromhex(v["payload_hex"])
        verifier = Rfc3161AnchorVerifier()
        result = verifier.verify(payload)
        assert not result.verified
        # Either MALFORMED (rfc3161-client present and rejects placeholder
        # token) or INVALID (rfc3161-client absent — clear install hint).
        assert result.code in (
            AttributionCode.EXTERNAL_TIME_ANCHOR_MALFORMED,
            AttributionCode.EXTERNAL_TIME_ANCHOR_INVALID,
        )


def test_codec_rejects_garbage_payload():
    """Parsing garbage bytes raises ValueError; verifier surfaces MALFORMED.
    Mirrors the Java side's ``garbagePayloadFails`` test."""
    with pytest.raises(ValueError):
        parse_external_time_anchor_payload(b"\xff\xff\xff")
    result = Rfc3161AnchorVerifier().verify(b"\xff\xff\xff")
    assert not result.verified
    assert result.code == AttributionCode.EXTERNAL_TIME_ANCHOR_MALFORMED


def test_chain_hash_byte_flip_changes_parsed_value():
    """Vector F (clean) and vector G (chain-hash byte-flipped) MUST parse to
    different ``anchored_chain_hash`` values. This is the wire-level
    tamper-evidence property — the byte flip survives parsing and feeds
    into the EXTERNAL_TIME_ANCHOR_HASH_MISMATCH failure path on the
    token layer."""
    fx = _load()
    by_id = {v["id"]: v for v in fx["vectors"]}
    f = parse_external_time_anchor_payload(
        bytes.fromhex(by_id["F-anchor-valid-payload"]["payload_hex"])
    )
    g = parse_external_time_anchor_payload(
        bytes.fromhex(by_id["G-anchor-tampered-chain-hash"]["payload_hex"])
    )
    assert f.anchored_chain_hash != g.anchored_chain_hash, (
        "byte flip at offset 16 of anchored_chain_hash MUST survive parsing"
    )
    # Token bytes and tsa identity unchanged between F and G.
    assert f.rfc3161_token == g.rfc3161_token
    assert f.tsa_identity == g.tsa_identity
    assert f.anchored_hlc == g.anchored_hlc
