# Copyright (c) 2026 Aryamind SARL
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Conformance test: every vector in tests/fixtures/multi-party-vectors.json
has the listed preimage_hex and expected_hash. This is the Python reference's
self-conformance check; the Java side runs the same check via
MultiPartyVectorsConformanceTest in carvetrace-protocol.

09.13 Phase 8 cross-impl harness.
"""

from __future__ import annotations

import json
import pathlib

from carvetrace_verify.canonical.preimage import (
    event_hash_multi_party,
    preimage_multi_party,
)


REPO = pathlib.Path(__file__).resolve().parent.parent
FIXTURE = REPO / "tests" / "fixtures" / "multi-party-vectors.json"


def _load():
    return json.loads(FIXTURE.read_text())


def test_six_vectors_present():
    fx = _load()
    assert len(fx["vectors"]) == 6, "expected 6 multi-party vectors (C, D, E, F, G, H)"
    ids = {v["id"] for v in fx["vectors"]}
    assert "C-required-all-2-of-2" in ids
    assert "D-threshold-3-of-5" in ids
    assert "E-tampered-multisig-cosigner-bytefllip" in ids
    assert "F-required-all-3-of-3" in ids
    assert "G-tampered-missing-additional-signer" in ids
    assert "H-tampered-extra-additional-signer" in ids


def test_F_G_H_tampered_hashes_distinct_from_F():
    """G and H are tampered derivatives of F and MUST produce distinct hashes."""
    fx = _load()
    by_id = {v["id"]: v for v in fx["vectors"]}
    f_hash = by_id["F-required-all-3-of-3"]["expected_hash"]
    g_hash = by_id["G-tampered-missing-additional-signer"]["expected_hash"]
    h_hash = by_id["H-tampered-extra-additional-signer"]["expected_hash"]
    assert g_hash != f_hash
    assert h_hash != f_hash
    assert g_hash != h_hash


def test_each_vector_preimage_and_hash_match():
    fx = _load()
    for v in fx["vectors"]:
        f = v["fields"]
        pre = preimage_multi_party(
            bytes.fromhex(f["parent_hash"]),
            int(f["hlc"]),
            bytes.fromhex(f["schema_hash"]),
            bytes.fromhex(f["producer_key_fingerprint"]),
            int(f["multi_party_indicator"]),
            [bytes.fromhex(s) for s in f["additional_signers"]],
            int(f["threshold_required"]),
            bytes.fromhex(f["payload"]),
            [bytes.fromhex(h) for h in f["intended_after"]],
        )
        assert pre.hex() == v["preimage_hex"], (
            f"preimage mismatch for vector {v['id']}"
        )
        h = event_hash_multi_party(
            bytes.fromhex(f["parent_hash"]),
            int(f["hlc"]),
            bytes.fromhex(f["schema_hash"]),
            bytes.fromhex(f["producer_key_fingerprint"]),
            int(f["multi_party_indicator"]),
            [bytes.fromhex(s) for s in f["additional_signers"]],
            int(f["threshold_required"]),
            bytes.fromhex(f["payload"]),
            [bytes.fromhex(h) for h in f["intended_after"]],
        )
        assert h.hex() == v["expected_hash"], f"hash mismatch for vector {v['id']}"


def test_tamper_changes_hash():
    """Vector E (tampered) and vector C (clean) MUST produce different hashes."""
    fx = _load()
    by_id = {v["id"]: v for v in fx["vectors"]}
    c = by_id["C-required-all-2-of-2"]
    e = by_id["E-tampered-multisig-cosigner-bytefllip"]
    assert c["expected_hash"] != e["expected_hash"], (
        "tampered vector E MUST differ from clean vector C — D49 cryptographic"
        " tamper-evidence property"
    )


def test_d43_5_byte_identity_via_indicator_zero():
    """multi_party_indicator = 0x00 MUST produce byte-identical preimage to the
    legacy single-party preimage (D43.5 byte-identity invariant)."""
    from carvetrace_verify.canonical.preimage import preimage as legacy_preimage

    parent = bytes(32)
    hlc = 1234567890123
    schema = bytes.fromhex("01" * 32)
    pkfp = bytes.fromhex("02" * 32)
    payload = b"hello"
    legacy = legacy_preimage(parent, hlc, schema, pkfp, payload, [])
    mp = preimage_multi_party(parent, hlc, schema, pkfp, 0, [], 0, payload, [])
    assert legacy == mp, "D43.5: indicator=0x00 must equal legacy preimage byte-for-byte"
