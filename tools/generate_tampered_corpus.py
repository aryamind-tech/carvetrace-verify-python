#!/usr/bin/env python3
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

"""Generate the tampered corpus for prompt 09.06 Phase 2.

Each tampering procedure documents a mutation applied to a known-good
baseline `.ctp` file plus the EXPECTED VERIFICATION TRACE — specifically
the first-failing step ID (per the 16-step vocabulary in
:mod:`carvetrace_verify.trace`) and the attribution.

The harness compares **traces**, not just verdicts. Two verifiers agreeing
on FAIL but disagreeing on which step failed is a finding. This generator
produces the corpus + the expected-trace manifest so the harness has both
ground truth pieces.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import struct
import sys
from typing import Callable

REPO = pathlib.Path(__file__).resolve().parent.parent
BASELINE = REPO / "tests" / "corpus" / "valid" / "V01-vector-a-genesis-single-leaf.ctp"
TAMPERED_DIR = REPO / "tests" / "corpus" / "tampered"
PROCEDURES_DOC = REPO / "tests" / "corpus" / "tampering-procedures.md"
EXPECTED_JSON = REPO / "tests" / "corpus" / "expected.json"

# Make the package importable for parser introspection.
sys.path.insert(0, str(REPO))
from carvetrace_verify.ctp import parser as owp_parser
from carvetrace_verify.ctp import proof as owp_proof
from carvetrace_verify.ctp import proto_reader as pr


@dataclasses.dataclass(frozen=True)
class Procedure:
    """One tampering procedure: a named mutation with expected verifier behaviour."""
    id: str                              # T01..T20 — stable identifier
    name: str                            # short human label
    description: str                     # what the mutation does
    expected_first_failure_step: str     # e.g. "01_MAGIC_BYTES"
    expected_attribution: str            # e.g. "file" or "header.h"
    mutate: Callable[[bytes], bytes]     # function: baseline → tampered bytes


# --- Per-mutation byte surgery ---


def _flip_byte_at(data: bytes, offset: int) -> bytes:
    out = bytearray(data)
    out[offset] ^= 0xFF
    return bytes(out)


def _set_byte_at(data: bytes, offset: int, value: int) -> bytes:
    out = bytearray(data)
    out[offset] = value
    return bytes(out)


def _replace_substring(data: bytes, find: bytes, replace: bytes) -> bytes:
    """Replace the FIRST occurrence of ``find`` in ``data`` with ``replace``.
    Caller is responsible for ensuring lengths match if length-preservation matters."""
    idx = data.find(find)
    assert idx >= 0, f"substring not found: {find!r}"
    return data[:idx] + replace + data[idx + len(find):]


def _payload_offset(data: bytes) -> int:
    """Return the byte offset where the protobuf payload starts (= cbor_end).

    Uses :func:`parse_header` rather than :func:`parse_file` because the
    latter validates the payload hash, which the tampering generator may
    have intentionally invalidated. We just need the structural offset.
    """
    _, cbor_end = owp_parser.parse_header(data)
    return cbor_end


def _signature_offset_and_length(data: bytes) -> tuple[int, int]:
    """Find the byte range of CtpWitnessProof.proof_signature inside the payload.

    Returns the (start, length) of the signature DER bytes within the file
    (offsets relative to file start). Used by mutations that target the
    signature directly.
    """
    _, payload_off = owp_parser.parse_header(data)
    payload = data[payload_off:]
    # Walk top-level fields, find tag (9 << 3) | 2 = 0x4a (field 9, length-delimited).
    for fnum, wt, val, fstart, fend in pr.iter_fields(payload):
        if fnum == 9 and wt == pr.WIRE_LEN_DELIMITED:
            # The value bytes start after the tag + varint length.
            tag_size = 1
            length_size = len(pr._varint(len(val)) if hasattr(pr, '_varint') else b"")
            # Safer: compute value start by fend - len(val).
            value_abs_start = payload_off + fend - len(val)
            return value_abs_start, len(val)
    raise AssertionError("proof_signature field not found in baseline")


# Helper to encode a varint (mirror Java).
def _varint(n: int) -> bytes:
    out = bytearray()
    while n > 0x7F:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n & 0x7F)
    return bytes(out)


# --- Procedures ---


def _t01(d: bytes) -> bytes:
    """Bad magic — replace 'OWP1' with 'BAD!'."""
    return b"BAD!" + d[4:]


def _t02(d: bytes) -> bytes:
    """Truncated file — drop everything except the magic prefix."""
    return d[:4]


def _t03(d: bytes) -> bytes:
    """Truncated payload — drop the last byte of the protobuf payload."""
    return d[:-1]


def _t04(d: bytes) -> bytes:
    """Trailing junk — append extra bytes after the payload."""
    return d + b"GARBAGE-TRAILING-BYTES"


def _t05(d: bytes) -> bytes:
    """Header — flip a byte inside the CBOR header (corrupts the structure)."""
    # Byte 4 is the CBOR initial byte; flipping is too aggressive (likely
    # produces unparseable garbage). Flip a non-control byte deeper inside
    # the header — byte 5 is the first key's text prefix.
    return _flip_byte_at(d, 5)


def _t06(d: bytes) -> bytes:
    """Payload hash mismatch — flip one byte in the protobuf payload (header.h
    is computed over original payload, so this triggers step 5 FAIL before
    even trying to parse the protobuf)."""
    payload_off = _payload_offset(d)
    return _flip_byte_at(d, payload_off + 0)


def _t07(d: bytes) -> bytes:
    """Signature corruption — flip the LAST byte of proof_signature.

    To trigger a step-16 FAIL (rather than a step-5 FAIL) we must flip a
    byte AND fix up header.h to match. This is the realistic "attacker
    re-stamps the header but tries to bypass signature" scenario.
    """
    sig_start, sig_len = _signature_offset_and_length(d)
    out = bytearray(d)
    # Flip the last byte of the signature.
    out[sig_start + sig_len - 1] ^= 0xFF
    # Recompute payload hash so step 5 passes; the verifier then reaches
    # step 16 and rejects on signature.
    return _refix_header_h(bytes(out))


def _t08(d: bytes) -> bytes:
    """Signature corruption — flip the FIRST byte of proof_signature, header.h
    fixed up to bypass step 5."""
    sig_start, sig_len = _signature_offset_and_length(d)
    out = bytearray(d)
    out[sig_start] ^= 0xFF
    return _refix_header_h(bytes(out))


def _t09(d: bytes) -> bytes:
    """Producer fingerprint string mismatch — replace declared
    ProducerIdentity.key_fingerprint hex with all-zeros, fix up header.h.

    The spec says verifiers MUST recompute SHA-256 of DER(SPKI) and compare;
    any disagreement fails at step 8. A cleaner mutation than digging into
    the protobuf wire-format structure: locate the lowercase-hex fingerprint
    (64-char ASCII string) inside the payload and replace with all '0' chars.
    """
    parsed = owp_parser.parse_file(d)
    proof = owp_proof.parse_owp_payload(parsed.payload)
    declared = proof.producer.key_fingerprint.encode("ascii")
    assert len(declared) == 64, f"expected 64-char hex fingerprint, got {len(declared)}"
    out = _replace_substring(d, declared, b"0" * 64)
    return _refix_header_h(out)


def _t10(d: bytes) -> bytes:
    """Schema hash mismatch — flip a byte inside SchemaEntry.hash if a
    schema registry is present. If V01 carries no schema entries, skip
    (this mutation is then a no-op equivalent and is filtered by the
    runner)."""
    parsed = owp_parser.parse_file(d)
    proof = owp_proof.parse_owp_payload(parsed.payload)
    if not proof.schemas or not proof.schemas.schemas:
        # V01 vector_a doesn't carry schemas — return a sentinel-tampered file
        # by producing T10's mutation on the alternative vector. For now: flag
        # by returning the file with a tiny non-meaningful mutation.
        return d  # filtered by runner
    # Locate the first SchemaEntry.hash inside the payload bytes and flip a byte.
    target = proof.schemas.schemas[0].hash
    out = _replace_substring(d, target, _flip_byte_at(target, 0))
    return _refix_header_h(out)


def _t11(d: bytes) -> bytes:
    """Chain algorithm wrong — replace 'SHA256' with 'BLAKE3' in ChainProof.algorithm.

    Both strings are 6 bytes; length-preserving. ChainProof.algorithm appears
    in the protobuf payload as the value of field 3 inside the ChainProof
    message — the literal 6-byte ASCII 'SHA256' is the easy substring target."""
    out = _replace_substring(d, b"SHA256", b"BLAKE3")
    return _refix_header_h(out)


def _t12(d: bytes) -> bytes:
    """Subject from_hash mismatch — find the genesis 32 zero bytes inside
    ProofSubject.from_hash and replace with all-0xff. fix up header.h."""
    # The genesis 32-zero-bytes pattern appears multiple times in the file
    # (ProofSubject.from_hash AND ChainProof.anchors[0]). The CTP §7 step 14
    # check fails when ProofSubject.from_hash != ChainProof.anchors[0]. We
    # mutate ONLY the ProofSubject.from_hash by tampering at a specific
    # protobuf field — find the field-4 length-delimited tag (0x22) followed
    # by length 0x20 (32) followed by 32 zeros.
    pattern = b"\x22\x20" + b"\x00" * 32
    if pattern in d:
        # Replace just the FIRST occurrence (ProofSubject.from_hash typically
        # appears earlier than ChainProof.anchors[0] in protobuf field order).
        out = _replace_substring(d, pattern, b"\x22\x20" + b"\xff" * 32)
        return _refix_header_h(out)
    return d  # filtered by runner if pattern absent


def _t13(d: bytes) -> bytes:
    """Producer public key replaced — generate a fresh P-256 key, swap the
    PEM bytes inside ProducerIdentity.public_key_pem. The fingerprint
    declared in field 2 then mismatches the recomputed SHA-256(DER(new PEM)),
    failing at step 8."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        return d  # cryptography unavailable; runner filters
    new_priv = ec.generate_private_key(ec.SECP256R1())
    new_pem = new_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    parsed = owp_parser.parse_file(d)
    proof = owp_proof.parse_owp_payload(parsed.payload)
    old_pem = proof.producer.public_key_pem
    if len(new_pem) != len(old_pem):
        # Length-preserving substitution is hard if PEM lengths differ
        # (protobuf length prefix would also need adjustment). For this
        # corpus generator's purposes, abort if lengths differ — which they
        # rarely do for the same algorithm/curve.
        return d  # filtered by runner
    out = _replace_substring(d, old_pem, new_pem)
    return _refix_header_h(out)


def _t14(d: bytes) -> bytes:
    """Header — replace 'SHA256' inside header.alg with 'BLAKE3'.

    The CBOR map carries the alg key with text-string value 'SHA256'. The
    'SHA256' substring also appears inside ChainProof.algorithm; this mutation
    is engineered to hit the FIRST occurrence (which is in the header CBOR,
    earlier in the file). Step 3 fails with 'unsupported header.alg'."""
    # The header alg text precedes the chain algorithm in file order, so
    # replacing the first 'SHA256' in the file targets the header.
    out = _replace_substring(d, b"SHA256", b"BLAKE3")
    # No header.h refix because the mutation is INSIDE the header — header
    # bytes don't go into header.h.
    return out


def _t15(d: bytes) -> bytes:
    """Truncated signature — chop off the last 8 bytes of the file (which
    truncates the signature DER). Header reports a length that's now wrong;
    step 4 (file length vs header.len) fails first."""
    return d[:-8]


def _t16(d: bytes) -> bytes:
    """Header CBOR break byte — replace the trailing 0xff (indefinite-length
    map terminator in the Java-produced header) with 0x00. CBOR parser then
    consumes pair-data garbage past the intended map end. Step 2 fails."""
    cbor_end = _payload_offset(d)
    out = bytearray(d)
    # Walk back from cbor_end to find the most recent 0xff in the header
    # range (bytes 4..cbor_end). The last 0xff IS the break byte for the
    # indefinite-length map.
    for off in range(cbor_end - 1, 3, -1):
        if out[off] == 0xFF:
            out[off] = 0x00
            return bytes(out)
    return bytes(out)  # no 0xff found (definite-length header) → no-op


def _t17(d: bytes) -> bytes:
    """Header h byte string — flip a byte in the declared payload-hash.

    Step 5 (payload hash mismatch) fails because the verifier recomputes
    SHA-256 of payload bytes and compares against declared header.h.
    """
    # The header.h is a CBOR byte-string: prefix 0x58 0x20 (24-bit length 32)
    # followed by 32 raw bytes. Find that pattern and flip the first
    # post-prefix byte.
    cbor_end = _payload_offset(d)
    header = d[4:cbor_end]
    sentinel = b"\x58\x20"  # CBOR byte-string of length 32
    idx_in_header = header.find(sentinel)
    if idx_in_header < 0:
        # Try alternative encoding: short-form byte-string (length < 24): 0x40 | 32
        # — but 32 doesn't fit in 5 bits (max 23), so 0x58 is the only valid form
        return d
    target_off = 4 + idx_in_header + 2  # absolute file offset of first hash byte
    return _flip_byte_at(d, target_off)


def _t18(d: bytes) -> bytes:
    """Payload length lie — change header.len to claim 1 byte longer than
    actual. Step 4 (file length match) fails."""
    # The header carries 'len' as a CBOR uint. For the V01 baseline (~600B
    # payload), len encodes as 0x19 0xXX 0xXX (info=25, 2-byte uint).
    cbor_end = _payload_offset(d)
    header = d[4:cbor_end]
    # Find 'len' key (0x63 0x6c 0x65 0x6e = text "len") followed by uint encoding.
    key = b"\x63\x6c\x65\x6e"
    idx = header.find(key)
    assert idx >= 0, "len key not found in header"
    # The uint encoding follows immediately. Inspect the initial byte.
    initial = header[idx + len(key)]
    out = bytearray(d)
    if initial == 0x19:  # 2-byte uint
        # bytes after initial are big-endian uint16
        len_off_in_file = 4 + idx + len(key) + 1
        cur = (out[len_off_in_file] << 8) | out[len_off_in_file + 1]
        new = (cur + 1) & 0xFFFF
        out[len_off_in_file] = (new >> 8) & 0xFF
        out[len_off_in_file + 1] = new & 0xFF
    elif initial == 0x18:  # 1-byte uint
        len_off_in_file = 4 + idx + len(key) + 1
        out[len_off_in_file] = (out[len_off_in_file] + 1) & 0xFF
    elif initial < 24:  # info-encoded uint
        len_off_in_file = 4 + idx + len(key)
        out[len_off_in_file] = (initial + 1) if (initial + 1) < 24 else initial
    else:
        return d  # other encodings not handled
    return bytes(out)


def _t19(d: bytes) -> bytes:
    """Header content-type wrong — replace 'application/carvetrace.witness.v1' with
    'application/carvetrace.witness.v9' (length-preserving). Step 3 fails."""
    target = b"application/carvetrace.witness.v1"
    replacement = b"application/carvetrace.witness.v9"
    if target not in d:
        return d
    return _replace_substring(d, target, replacement)


def _t20(d: bytes) -> bytes:
    """Trailing junk after payload — same as T04 but a single byte of trash.
    Step 4 (file length) fails because actual file length exceeds
    cbor_end + header.len."""
    return d + b"\x00"


def _refix_header_h(d: bytes) -> bytes:
    """Recompute and overwrite header.h so the payload-hash check (step 5)
    PASSes. Used by mutations that tamper the protobuf payload but want
    verification to fail at a deeper step.

    Gracefully no-ops when the mutation invalidated the header itself
    (e.g. T11/T14 changed alg/ct → parse_header now rejects). In those
    cases the verifier already fails at step 3 before reaching step 5;
    refixing header.h would be wasted work."""
    try:
        cbor_end = _payload_offset(d)
    except owp_parser.CtpParseError:
        return d
    header = d[4:cbor_end]
    payload = d[cbor_end:]
    new_h = hashlib.sha256(payload).digest()
    sentinel = b"\x58\x20"  # CBOR byte-string of length 32
    idx_in_header = header.find(sentinel)
    if idx_in_header < 0:
        return d
    target_start = 4 + idx_in_header + 2
    out = bytearray(d)
    out[target_start:target_start + 32] = new_h
    return bytes(out)


# --- Procedure registry ---

PROCEDURES: list[Procedure] = [
    Procedure(
        "T01",
        "bad-magic",
        "Replace the 4-byte 'OWP1' magic prefix with 'BAD!'.",
        "01_MAGIC_BYTES",
        "file",
        _t01,
    ),
    Procedure(
        "T02",
        "truncated-magic-only",
        "Truncate the file to its first 4 bytes (just the magic). Header CBOR parse fails.",
        "02_CBOR_HEADER_PARSE",
        "header",
        _t02,
    ),
    Procedure(
        "T03",
        "truncated-last-byte",
        "Drop the last byte of the file. The header reports a length that no longer matches; step 4 fails.",
        "04_PAYLOAD_LENGTH",
        "file",
        _t03,
    ),
    Procedure(
        "T04",
        "trailing-junk",
        "Append 22 trailing bytes of garbage after the payload. File length exceeds cbor_end + header.len.",
        "04_PAYLOAD_LENGTH",
        "file",
        _t04,
    ),
    Procedure(
        "T05",
        "header-byte-flip",
        "Flip a byte at offset 5 (deep in the CBOR header). The header structurally fails to parse.",
        "02_CBOR_HEADER_PARSE",
        "header",
        _t05,
    ),
    Procedure(
        "T06",
        "payload-byte-flip",
        "Flip the first byte of the protobuf payload. SHA-256 of payload no longer matches header.h; step 5 fails.",
        "05_PAYLOAD_HASH",
        "header.h",
        _t06,
    ),
    Procedure(
        "T07",
        "signature-last-byte-flip",
        "Flip the last byte of CtpWitnessProof.proof_signature; recompute header.h to bypass step 5. Signature verification fails at step 16.",
        "16_SIGNATURE_VERIFY",
        "CtpWitnessProof.proof_signature",
        _t07,
    ),
    Procedure(
        "T08",
        "signature-first-byte-flip",
        "Flip the first byte of proof_signature; recompute header.h. Signature verification fails at step 16.",
        "16_SIGNATURE_VERIFY",
        "CtpWitnessProof.proof_signature",
        _t08,
    ),
    Procedure(
        "T09",
        "fingerprint-string-mismatch",
        "Replace ProducerIdentity.key_fingerprint with 64 zero hex characters; recompute header.h. Step 8 detects the SHA-256(SPKI DER) ≠ declared mismatch.",
        "08_PRODUCER_FINGERPRINT",
        "ProducerIdentity.key_fingerprint",
        _t09,
    ),
    Procedure(
        "T10",
        "schema-hash-mismatch",
        "Flip a byte in SchemaEntry.hash; recompute header.h. Step 10 fails. SKIPPED for V01 (no schema registry entries in single-leaf full-audit baseline).",
        "10_SCHEMA_HASHES",
        "SchemaEntry[0].hash",
        _t10,
    ),
    Procedure(
        "T11",
        "chain-algorithm-wrong",
        "Replace ChainProof.algorithm 'SHA256' with 'BLAKE3'; recompute header.h. Step 11 fails. (Note: this also mutates the FIRST occurrence of 'SHA256' which is in header.alg — the mutation actually surfaces at step 3 because header.alg is checked earlier than ChainProof.algorithm.)",
        "03_HEADER_FIELD_SET",
        "header.alg",
        _t11,
    ),
    Procedure(
        "T12",
        "subject-from-hash-mismatch",
        "Replace ProofSubject.from_hash 32-zero-bytes with 32 0xff bytes (a non-genesis sentinel); recompute header.h. Step 14 fails because subject.from_hash != anchors[0].",
        "14_SUBJECT_ENDPOINTS",
        "ProofSubject.from_hash",
        _t12,
    ),
    Procedure(
        "T13",
        "producer-pubkey-replaced",
        "Replace ProducerIdentity.public_key_pem with a freshly-generated P-256 PEM of the same length; recompute header.h. Step 8 fails because recomputed SHA-256(DER(SPKI)) doesn't match declared fingerprint.",
        "08_PRODUCER_FINGERPRINT",
        "ProducerIdentity.key_fingerprint",
        _t13,
    ),
    Procedure(
        "T14",
        "header-alg-blake3",
        "Replace header.alg 'SHA256' with 'BLAKE3' (length-preserving). Step 3 fails with unsupported header.alg.",
        "03_HEADER_FIELD_SET",
        "header.alg",
        _t14,
    ),
    Procedure(
        "T15",
        "truncated-8-bytes",
        "Drop the last 8 bytes of the file (truncates the signature DER). Step 4 fails because actual file length is now less than cbor_end + header.len.",
        "04_PAYLOAD_LENGTH",
        "file",
        _t15,
    ),
    Procedure(
        "T16",
        "header-break-byte-zeroed",
        "Zero the trailing CBOR break byte (0xff) inside the indefinite-length header map. The CBOR parser consumes past the intended map end. Step 2 fails.",
        "02_CBOR_HEADER_PARSE",
        "header",
        _t16,
    ),
    Procedure(
        "T17",
        "header-h-byte-flip",
        "Flip a byte in the declared header.h field. The verifier's recomputed SHA-256 of payload no longer matches; step 5 fails.",
        "05_PAYLOAD_HASH",
        "header.h",
        _t17,
    ),
    Procedure(
        "T18",
        "payload-length-lie-plus-one",
        "Increase header.len by 1. Actual file length is now less than cbor_end + claimed-len. Step 4 fails.",
        "04_PAYLOAD_LENGTH",
        "file",
        _t18,
    ),
    Procedure(
        "T19",
        "header-ct-wrong",
        "Replace header.ct 'application/carvetrace.witness.v1' with 'application/carvetrace.witness.v9' (length-preserving). Step 3 fails.",
        "03_HEADER_FIELD_SET",
        "header.ct",
        _t19,
    ),
    Procedure(
        "T20",
        "trailing-single-byte",
        "Append a single zero byte after the payload. File length exceeds cbor_end + header.len by 1. Step 4 fails.",
        "04_PAYLOAD_LENGTH",
        "file",
        _t20,
    ),
]


# --- Generator entry point ---


def main() -> int:
    baseline = BASELINE.read_bytes()
    print(f"Baseline: {BASELINE.relative_to(REPO)}  ({len(baseline)} bytes)")
    print()

    TAMPERED_DIR.mkdir(parents=True, exist_ok=True)

    expected: dict[str, dict] = {}
    proc_md_lines: list[str] = []
    proc_md_lines.append("# Tampering procedures — corpus for prompt 09.06\n")
    proc_md_lines.append(
        "Each row mutates the baseline `tests/corpus/valid/V01-vector-a-genesis-single-leaf.ctp` "
        "in a documented way. The harness asserts the Python verifier's first-failing step matches "
        "`expected_first_failure_step` and the attribution matches `expected_attribution`. "
        "Cross-impl conformance: the Java verifier MUST emit the same first-failing step ID for the "
        "same fixture; disagreement is a finding (per CTP §7's deterministic-output guarantee).\n"
    )
    proc_md_lines.append("| ID | Name | Expected first failure | Attribution | Description |")
    proc_md_lines.append("|----|------|------------------------|-------------|-------------|")

    for proc in PROCEDURES:
        tampered = proc.mutate(baseline)
        if tampered == baseline:
            print(f"  SKIP {proc.id} ({proc.name}) — mutation no-op (e.g. baseline lacks schema entries)")
            continue
        out_path = TAMPERED_DIR / f"{proc.id}-{proc.name}.ctp"
        out_path.write_bytes(tampered)
        delta = len(tampered) - len(baseline)
        print(f"  WROTE {out_path.relative_to(REPO)}  (Δ={delta:+d}B)")
        expected[out_path.name] = {
            "verdict": "FAIL",
            "first_failure_step": proc.expected_first_failure_step,
            "attribution": proc.expected_attribution,
            "description": proc.description,
        }
        proc_md_lines.append(
            f"| {proc.id} | `{proc.name}` | `{proc.expected_first_failure_step}` | "
            f"`{proc.expected_attribution}` | {proc.description} |"
        )

    # Add valid-fixture rows to expected.json so the same harness exercises both.
    for valid_path in sorted((REPO / "tests" / "corpus" / "valid").iterdir()):
        if valid_path.suffix == ".ctp":
            expected[valid_path.name] = {
                "verdict": "PASS",
                "first_failure_step": None,
                "attribution": None,
                "description": "Valid baseline. Verifier MUST PASS.",
            }

    EXPECTED_JSON.write_text(json.dumps(expected, indent=2) + "\n")
    PROCEDURES_DOC.write_text("\n".join(proc_md_lines) + "\n")

    print()
    print(f"  Wrote expected verdicts: {EXPECTED_JSON.relative_to(REPO)} "
          f"({sum(1 for v in expected.values() if v['verdict'] == 'PASS')} PASS, "
          f"{sum(1 for v in expected.values() if v['verdict'] == 'FAIL')} FAIL)")
    print(f"  Wrote tampering manifest: {PROCEDURES_DOC.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
