# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0
"""Parse + verify the v0.1.1 attestation envelope.

The envelope JSON shape (emitted by the Java AttestationEnvelope.toJson) :

    {
      "schema":           "carvetrace.attestation-envelope.v1",
      "canonical_report": "<base64 of deterministic-proto bytes>",
      "attestation":      "<base64 of Attestation proto bytes>"
    }

The JSON renderer wraps this envelope as the value of the
``_attestation_envelope_b64`` field at the top level of the JSON report
(``carvetrace.report.v1``-shaped) :

    {
      "canonical_report": { ...JsonFormat projection... },
      "attestation":      { ... },
      "_attestation_envelope_b64": "<base64 of the envelope JSON above>"
    }

This Python module extracts ``_attestation_envelope_b64``, decodes it,
parses the inner envelope, decodes the canonical_report + attestation
base64s, and verifies the signature.

It does NOT decode the proto messages — instead it uses a minimal hand-
rolled wire-format scanner to extract the few fields it needs (the
attestation's canonical_hash + signature + producer_key_fingerprint, and
the canonical_report's chain_root + generated_at_hlc). This avoids
requiring protoc + generated _pb2 modules in the verifier toolchain.
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import struct
from enum import Enum
from typing import Optional

# --- minimal proto3 wire-format reader ------------------------------------------------------------

# proto3 wire types : 0 = varint, 1 = i64, 2 = length-delimited, 5 = i32

def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    """Read a base-128 varint at ``pos``. Returns (value, new_pos)."""
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("truncated varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
        if shift >= 64:
            raise ValueError("varint too long")


def _scan_fields(buf: bytes) -> dict[int, list[tuple[int, object]]]:
    """Walk the wire bytes and return {field_number: [(wire_type, raw_value)...]}.

    raw_value is :
      - int  for varint (wire type 0) and i32/i64 (wire types 1/5)
      - bytes for length-delimited (wire type 2)

    Repeated fields produce multiple entries. The caller picks the field
    number(s) it cares about + interprets the raw bytes per the schema.
    """
    pos = 0
    fields: dict[int, list[tuple[int, object]]] = {}
    while pos < len(buf):
        tag, pos = _read_varint(buf, pos)
        wire_type = tag & 0x7
        field_number = tag >> 3
        if wire_type == 0:  # varint
            value, pos = _read_varint(buf, pos)
        elif wire_type == 1:  # i64 fixed
            if pos + 8 > len(buf):
                raise ValueError("truncated i64")
            value = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
        elif wire_type == 2:  # length-delimited
            length, pos = _read_varint(buf, pos)
            if pos + length > len(buf):
                raise ValueError("truncated length-delimited")
            value = buf[pos: pos + length]
            pos += length
        elif wire_type == 5:  # i32 fixed
            if pos + 4 > len(buf):
                raise ValueError("truncated i32")
            value = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
        else:
            raise ValueError(f"unsupported wire type {wire_type}")
        fields.setdefault(field_number, []).append((wire_type, value))
    return fields


# --- envelope shape -------------------------------------------------------------------------------

ENVELOPE_SCHEMA = "carvetrace.attestation-envelope.v1"


class Reason(str, Enum):
    VERIFIED = "VERIFIED"
    SCHEMA_VERSION_UNKNOWN = "SCHEMA_VERSION_UNKNOWN"
    FINGERPRINT_MISMATCH = "FINGERPRINT_MISMATCH"
    CANONICAL_HASH_MISMATCH = "CANONICAL_HASH_MISMATCH"
    SIGNATURE_INVALID = "SIGNATURE_INVALID"
    SIGNATURE_FAILURE = "SIGNATURE_FAILURE"
    MALFORMED = "MALFORMED"


@dataclasses.dataclass(frozen=True)
class AttestationVerifyResult:
    ok: bool
    reason: Reason
    detail: str = ""


def extract_envelope_from_json(json_bytes: bytes) -> tuple[bytes, bytes]:
    """Pull the canonical_report + attestation proto bytes out of a v0.1.1
    JSON-rendered report.

    Returns (canonical_report_bytes, attestation_bytes).
    """
    obj = json.loads(json_bytes.decode("utf-8"))
    if "_attestation_envelope_b64" not in obj:
        raise ValueError("JSON missing _attestation_envelope_b64 field")
    pad = lambda s: s + "=" * ((4 - len(s) % 4) % 4)
    envelope_bytes = base64.b64decode(pad(obj["_attestation_envelope_b64"]))
    envelope = json.loads(envelope_bytes.decode("utf-8"))
    if envelope.get("schema") != ENVELOPE_SCHEMA:
        raise ValueError(
            f"unknown envelope schema: {envelope.get('schema')!r} "
            f"(expected {ENVELOPE_SCHEMA!r})"
        )
    return (
        base64.b64decode(pad(envelope["canonical_report"])),
        base64.b64decode(pad(envelope["attestation"])),
    )


def verify_json_report(
    json_bytes: bytes, public_key_pem: bytes
) -> AttestationVerifyResult:
    """Verify the embedded attestation in a JSON-rendered v0.1.1 report against
    the supplied EC P-256 public key.

    Pipeline (mirrors the Java AttestationVerifier) :
      1. Extract envelope → (canonical_report bytes, attestation bytes)
      2. Scan attestation proto for canonical_hash (field 1), signature
         (field 2), producer_key_fingerprint (field 3)
      3. Recompute canonical_hash = SHA-256(canonical_report bytes) +
         compare to attestation.canonical_hash
      4. Verify producer fingerprint = SHA-256(SPKI DER of supplied key)
      5. Build signed_payload = canonical_hash || chain_root || hlc_be8
         (chain_root = canonical_report field 15 ; generated_at_hlc = field 2)
      6. ECDSA P-256 / SHA-256 verify under the supplied key
    """
    try:
        report_bytes, attestation_bytes = extract_envelope_from_json(json_bytes)
    except Exception as e:
        return AttestationVerifyResult(False, Reason.MALFORMED, str(e))

    att_fields = _scan_fields(attestation_bytes)
    if 1 not in att_fields or 2 not in att_fields or 3 not in att_fields:
        return AttestationVerifyResult(
            False, Reason.MALFORMED, "attestation missing required fields"
        )
    declared_hash = att_fields[1][0][1]  # field 1 = canonical_hash (bytes)
    signature = att_fields[2][0][1]      # field 2 = signature (bytes)
    declared_fp = att_fields[3][0][1]    # field 3 = producer_key_fingerprint (bytes)

    # Step 3 : recompute canonical_hash.
    recomputed_hash = hashlib.sha256(report_bytes).digest()
    if recomputed_hash != declared_hash:
        return AttestationVerifyResult(
            False, Reason.CANONICAL_HASH_MISMATCH,
            "recomputed SHA-256(canonical_report) does not match attestation.canonical_hash"
        )

    # Step 4 : verify producer fingerprint matches the supplied public key.
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except Exception as e:
        return AttestationVerifyResult(
            False, Reason.SIGNATURE_FAILURE,
            f"cryptography library unavailable: {e}"
        )
    pub = load_pem_public_key(public_key_pem)
    spki_der = pub.public_bytes(
        encoding=__import__("cryptography").hazmat.primitives.serialization.Encoding.DER,
        format=__import__("cryptography").hazmat.primitives.serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    computed_fp = hashlib.sha256(spki_der).digest()
    if computed_fp != bytes(declared_fp):
        return AttestationVerifyResult(
            False, Reason.FINGERPRINT_MISMATCH,
            "supplied public key fingerprint does not match attestation.producer_key_fingerprint"
        )

    # Step 5 : reconstruct chain_root + generated_at_hlc from the canonical_report bytes.
    report_fields = _scan_fields(report_bytes)
    if 15 not in report_fields:
        return AttestationVerifyResult(
            False, Reason.MALFORMED, "canonical_report missing chain_root (field 15)"
        )
    chain_root = bytes(report_fields[15][0][1])
    generated_at_hlc = report_fields.get(2, [(0, 0)])[0][1]
    signed_payload = recomputed_hash + chain_root + struct.pack(">q", int(generated_at_hlc))

    # Step 6 : ECDSA verify.
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        pub.verify(bytes(signature), signed_payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return AttestationVerifyResult(
            False, Reason.SIGNATURE_INVALID,
            "ECDSA P-256 signature does not verify under the supplied public key"
        )
    except Exception as e:
        return AttestationVerifyResult(
            False, Reason.SIGNATURE_FAILURE,
            f"ECDSA verification raised: {e}"
        )

    return AttestationVerifyResult(True, Reason.VERIFIED)
