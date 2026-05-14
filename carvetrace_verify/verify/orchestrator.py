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

"""Top-level OWP verification orchestrator.

Implements the 17-step procedure from `OWP_SPECIFICATION.md` §7 with
step-name-based trace emission per :mod:`carvetrace_verify.trace`.

The orchestrator is deterministic: identical input bytes + trust set produce
identical traces. Cross-impl conformance test (Java vs Python) compares
*traces* — agreement on the first failing step ID and attribution.
"""

from __future__ import annotations

import hashlib
from typing import Iterable

from ..trace import Trace
from ..owp import parser as owp_parser
from ..owp import proof as owp_proof
from ..owp.cbor_reader import CborError
from ..owp.proto_reader import ProtoError
from . import merkle
from . import signature as sig


def verify(buf: bytes, trust_fingerprints: Iterable[str] | None = None) -> Trace:
    """Verify an `.owp` file, returning a :class:`Trace`.

    ``trust_fingerprints`` is the set of acceptable producer key fingerprints
    (lowercase hex of SHA-256(SPKI DER)). Pass ``None`` for "wildcard trust" —
    skip the trust check (step 9) and accept any well-formed producer key.
    Production callers SHOULD always pass an explicit set.

    The trace is the comparison vocabulary for cross-impl conformance. Two
    correct implementations agree on the first failing step_id + attribution.
    """
    t = Trace()

    # Step 1 — magic
    if not _step_magic(buf, t):
        return t

    # Steps 2–5 — CBOR header + payload length/hash. All four happen inside
    # parse_file(); we map exceptions back to the right step IDs.
    parsed = _step_parse_file(buf, t)
    if parsed is None:
        return t

    # Steps 6+ — protobuf decode + verification logic.
    proof = _step_parse_payload(parsed.payload, t)
    if proof is None:
        return t
    if not _step_version(proof, t):
        return t
    if not _step_producer_fingerprint(proof, t):
        return t
    if not _step_trust(proof, trust_fingerprints, t):
        return t
    if not _step_schema_hashes(proof, t):
        return t
    if not _step_chain_algorithm(proof, t):
        return t
    if not _step_anchor_path_counts(proof, t):
        return t
    if not _step_merkle_reconstruct(proof, t):
        return t
    if not _step_subject_endpoints(proof, t):
        return t
    _step_signature_verify(proof, t)
    return t


def verify_to_dict(buf: bytes, trust_fingerprints: Iterable[str] | None = None) -> dict:
    """Convenience: run :func:`verify` and return the JSON-shaped trace.

    Used by the cross-impl harness — both verifiers' outputs serialize to the
    same JSON shape, the harness diffs the dicts.
    """
    return verify(buf, trust_fingerprints).to_dict()


# -----------------------------------------------------------------------------
# Per-step helpers. Each returns True on PASS, False on FAIL (and records the
# step in the trace). Exceptions from the parser layer are caught and mapped
# to a trace step rather than propagated.
# -----------------------------------------------------------------------------


def _step_magic(buf: bytes, t: Trace) -> bool:
    if len(buf) < 4:
        return t.step("01_MAGIC_BYTES", False, "file", f"file too short: {len(buf)} bytes")
    actual = bytes(buf[:4])
    return t.step(
        "01_MAGIC_BYTES",
        actual == owp_parser.OWP_MAGIC,
        "file",
        "" if actual == owp_parser.OWP_MAGIC else f"got {actual!r}, expected {owp_parser.OWP_MAGIC!r}",
    )


def _step_parse_file(buf: bytes, t: Trace) -> owp_parser.ParsedOwp | None:
    """Run parser.parse_file and map exceptions to steps 2–5 attribution."""
    try:
        # parser.parse_file does steps 2–5 internally.
        parsed = owp_parser.parse_file(buf)
    except CborError as e:
        t.step("02_CBOR_HEADER_PARSE", False, "header", str(e))
        return None
    except owp_parser.OwpParseError as e:
        msg = str(e)
        # Map error message to the right step. The order matters because some
        # errors fire from inside parse_header (header field set) vs from
        # parse_file (length / hash).
        # Check the most specific phrases first — header.h appears in
        # several error messages (including the payload-hash one), so the
        # ordering here is meaningful.
        if msg.startswith("bad magic"):
            # Already caught by step 1; this branch shouldn't fire post step 1.
            t.step("01_MAGIC_BYTES", False, "file", msg)
        elif "payload hash mismatch" in msg:
            t.step("05_PAYLOAD_HASH", False, "header.h", msg)
        elif "payload length mismatch" in msg:
            t.step("04_PAYLOAD_LENGTH", False, "file", msg)
        elif (
            "missing required key" in msg
            or "unsupported header" in msg
            or "header.alg" in msg
            or "header.ct" in msg
            or "header.enc" in msg
            or "header.len" in msg
            or "header.h" in msg
        ):
            field = _attribute_header_error(msg)
            t.step("03_HEADER_FIELD_SET", False, field, msg)
        else:
            t.step("02_CBOR_HEADER_PARSE", False, "header", msg)
        return None
    # Steps 2–5 PASS together when parse_file returns cleanly.
    t.step("02_CBOR_HEADER_PARSE", True, "header")
    t.step("03_HEADER_FIELD_SET", True, "header")
    t.step("04_PAYLOAD_LENGTH", True, "file")
    t.step("05_PAYLOAD_HASH", True, "header.h")
    return parsed


def _attribute_header_error(msg: str) -> str:
    """Best-effort attribution for a header field error message."""
    for key in ("v", "alg", "ct", "len", "h", "enc"):
        if f"header.{key}" in msg:
            return f"header.{key}"
        if f"key '{key}'" in msg:
            return f"header.{key}"
    return "header"


def _step_parse_payload(payload: bytes, t: Trace) -> owp_proof.OndeWitnessProof | None:
    try:
        proof = owp_proof.parse_owp_payload(payload)
    except ProtoError as e:
        t.step("06_PROTOBUF_PARSE", False, "protobuf", str(e))
        return None
    t.step("06_PROTOBUF_PARSE", True, "protobuf")
    return proof


def _step_version(proof: owp_proof.OndeWitnessProof, t: Trace) -> bool:
    # Per OWP §4.1, version is packed (major << 16) | (minor << 8) | patch;
    # major is bits 16..23. v1.0.0 = 0x010000 = 65536. The "high byte" wording
    # in OWP §7 step 7 refers to the major-version byte.
    major = (proof.version >> 16) & 0xFF
    return t.step(
        "07_VERSION",
        major == 1,
        "OndeWitnessProof.version",
        f"got major={major}, expected 1",
    )


def _step_producer_fingerprint(proof: owp_proof.OndeWitnessProof, t: Trace) -> bool:
    if proof.producer is None:
        return t.step(
            "08_PRODUCER_FINGERPRINT",
            False,
            "ProducerIdentity",
            "producer field missing from envelope",
        )
    pem = proof.producer.public_key_pem
    declared = proof.producer.key_fingerprint
    if not pem:
        return t.step(
            "08_PRODUCER_FINGERPRINT",
            False,
            "ProducerIdentity.public_key_pem",
            "public_key_pem is empty",
        )
    try:
        recomputed_bytes = sig.fingerprint_spki(pem)
    except Exception as e:
        return t.step(
            "08_PRODUCER_FINGERPRINT",
            False,
            "ProducerIdentity.public_key_pem",
            f"failed to recompute fingerprint: {e}",
        )
    recomputed = recomputed_bytes.hex()
    return t.step(
        "08_PRODUCER_FINGERPRINT",
        recomputed.lower() == declared.lower(),
        "ProducerIdentity.key_fingerprint",
        ""
        if recomputed.lower() == declared.lower()
        else f"declared={declared}, recomputed={recomputed}",
    )


def _step_trust(
    proof: owp_proof.OndeWitnessProof,
    trust_fingerprints: Iterable[str] | None,
    t: Trace,
) -> bool:
    if trust_fingerprints is None:
        # Wildcard trust set — skip per OWP §7 step 9 framing.
        t.skip("09_TRUST", "ProducerIdentity", "wildcard trust set")
        return True
    fp = (proof.producer.key_fingerprint if proof.producer else "").lower()
    trust = {f.lower() for f in trust_fingerprints}
    return t.step(
        "09_TRUST",
        fp in trust,
        "ProducerIdentity.key_fingerprint",
        "" if fp in trust else f"fingerprint {fp!r} not in trust set",
    )


def _step_schema_hashes(proof: owp_proof.OndeWitnessProof, t: Trace) -> bool:
    if proof.schemas is None:
        # Per OWP §4.6, an empty schemas list with event_count > 0 is
        # advisory-only. For the cryptographic verdict, treat absent
        # schemas registry as PASS (nothing to verify).
        t.step("10_SCHEMA_HASHES", True, "SchemaRegistry", "no schemas section")
        return True
    for i, entry in enumerate(proof.schemas.schemas):
        recomputed = hashlib.sha256(entry.proto_bytes).digest()
        if recomputed != entry.hash:
            return t.step(
                "10_SCHEMA_HASHES",
                False,
                f"SchemaEntry[{i}].hash",
                f"declared={entry.hash.hex()}, recomputed={recomputed.hex()}",
            )
    return t.step("10_SCHEMA_HASHES", True, "SchemaRegistry")


def _step_chain_algorithm(proof: owp_proof.OndeWitnessProof, t: Trace) -> bool:
    if proof.chain_proof is None:
        return t.step(
            "11_CHAIN_ALGORITHM",
            False,
            "ChainProof",
            "chain_proof field missing from envelope",
        )
    return t.step(
        "11_CHAIN_ALGORITHM",
        proof.chain_proof.algorithm == "SHA256",
        "ChainProof.algorithm",
        ""
        if proof.chain_proof.algorithm == "SHA256"
        else f"got {proof.chain_proof.algorithm!r}, expected 'SHA256'",
    )


def _step_anchor_path_counts(proof: owp_proof.OndeWitnessProof, t: Trace) -> bool:
    cp = proof.chain_proof
    if cp is None:
        return False  # already caught by step 11
    n_anchors = len(cp.anchors)
    n_paths = len(cp.merkle_paths)
    expected_paths = max(0, n_anchors - 1)
    return t.step(
        "12_ANCHOR_PATH_COUNTS",
        n_paths == expected_paths,
        "ChainProof",
        ""
        if n_paths == expected_paths
        else f"len(anchors)={n_anchors}, len(merkle_paths)={n_paths}, expected {expected_paths}",
    )


def _step_merkle_reconstruct(proof: owp_proof.OndeWitnessProof, t: Trace) -> bool:
    cp = proof.chain_proof
    if cp is None:
        return False
    # Per OWP §7 step 13: reconstruct anchors[i] from merkle_paths[i-1].
    #
    # Two encoding shapes per OWP §5.2 + D43.8 (multi-segment leaf-prefix):
    #   - Empty path: SKIP (single-segment full-audit base case per
    #     SPEC_DECISIONS.md D26 / D43.5; trust signature alone). Vector A
    #     canonical shape.
    #   - Non-empty path: [32-byte leaf hash][33-byte sibling step]*. Parse
    #     leaf prefix, walk the steps, compare against anchors[i] (= the
    #     segment root for the segment whose boundary event the leaf names,
    #     per D43.2 R3 + boundary-event clarification).
    #
    # Pre-D43.8 the seed for non-empty reconstruction was anchors[i-1]
    # (interpretation 1 of finding F-2). D43.8 supersedes that: the leaf is
    # carried in the path bytes themselves, and the comparison target is
    # anchors[i]. See onde-verify v1.0.2 changelog.
    for i in range(1, len(cp.anchors)):
        path = cp.merkle_paths[i - 1]
        if path == b"":
            t.skip(
                f"13_MERKLE_RECONSTRUCT_{i}",
                f"anchors[{i}]",
                "empty path (full-audit base case; trust from signature) — D26 / D43.5",
            )
            continue
        # D43.8: at least 32 bytes (leaf prefix); remaining bytes a multiple
        # of 33 (sibling steps).
        if len(path) < 32:
            return t.step(
                f"13_MERKLE_RECONSTRUCT_{i}",
                False,
                f"anchors[{i}]",
                "path shorter than 32-byte leaf prefix (D43.8)",
            )
        step_bytes = len(path) - 32
        if step_bytes % 33 != 0:
            return t.step(
                f"13_MERKLE_RECONSTRUCT_{i}",
                False,
                f"anchors[{i}]",
                f"step bytes {step_bytes} after leaf prefix not multiple of 33 (D43.8)",
            )
        leaf = path[:32]
        steps = path[32:]
        expected = cp.anchors[i]
        try:
            ok = merkle.verify_anchor(leaf, steps, expected)
        except merkle.MerkleError as e:
            return t.step(
                f"13_MERKLE_RECONSTRUCT_{i}",
                False,
                f"anchors[{i}]",
                f"malformed path: {e}",
            )
        if not ok:
            return t.step(
                f"13_MERKLE_RECONSTRUCT_{i}",
                False,
                f"anchors[{i}]",
                "reconstructed root does not match anchor",
            )
        t.step(f"13_MERKLE_RECONSTRUCT_{i}", True, f"anchors[{i}]")
    # Aggregated PASS step for the cross-impl summary.
    t.step("13_MERKLE_RECONSTRUCT_*", True, "ChainProof.anchors")
    return True


def _step_subject_endpoints(proof: owp_proof.OndeWitnessProof, t: Trace) -> bool:
    sub = proof.subject
    cp = proof.chain_proof
    if sub is None or cp is None or not cp.anchors:
        return t.step(
            "14_SUBJECT_ENDPOINTS",
            False,
            "ProofSubject",
            "subject or chain_proof missing or anchors empty",
        )
    if sub.from_hash != cp.anchors[0]:
        return t.step(
            "14_SUBJECT_ENDPOINTS",
            False,
            "ProofSubject.from_hash",
            f"from_hash={sub.from_hash.hex()}, anchors[0]={cp.anchors[0].hex()}",
        )
    if sub.to_hash != cp.anchors[-1]:
        return t.step(
            "14_SUBJECT_ENDPOINTS",
            False,
            "ProofSubject.to_hash",
            f"to_hash={sub.to_hash.hex()}, anchors[-1]={cp.anchors[-1].hex()}",
        )
    return t.step("14_SUBJECT_ENDPOINTS", True, "ProofSubject")


def _step_signature_verify(proof: owp_proof.OndeWitnessProof, t: Trace) -> bool:
    if proof.producer is None:
        return t.step(
            "16_SIGNATURE_VERIFY",
            False,
            "ProducerIdentity",
            "producer missing — cannot verify signature",
        )
    if not proof.proof_signature:
        return t.step(
            "16_SIGNATURE_VERIFY",
            False,
            "OndeWitnessProof.proof_signature",
            "proof_signature is empty",
        )
    if not proof.signed_bytes:
        return t.step(
            "15_SIGNATURE_RECONSTRUCT",
            False,
            "OndeWitnessProof",
            "no fields 1–8 captured for signing",
        )
    t.step("15_SIGNATURE_RECONSTRUCT", True, "OndeWitnessProof")
    try:
        ok = sig.verify_ecdsa_p256_der(
            proof.producer.public_key_pem,
            proof.signed_bytes,
            proof.proof_signature,
        )
    except sig.SignatureError as e:
        return t.step(
            "16_SIGNATURE_VERIFY",
            False,
            "OndeWitnessProof.proof_signature",
            str(e),
        )
    return t.step(
        "16_SIGNATURE_VERIFY",
        ok,
        "OndeWitnessProof.proof_signature",
        "" if ok else "ECDSA verification failed",
    )
