# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0
"""Verify an Article12CoverageReport proto-binary (CARVETRACE.UI.PROD_GRADE_ESSENTIAL).

Mirrors carvetrace-verify's Article12CoverageReportVerifier byte-for-byte :
re-computes SHA-256 of (deterministic-proto minus attestation), validates
schema_version pin, ECDSA-P256 signature against signed payload =
canonical_hash || period_from_hlc(8 BE) || period_to_hlc(8 BE) ||
generated_at_hlc(8 BE).
"""
from __future__ import annotations

import dataclasses
import hashlib
import struct
from enum import Enum

from carvetrace_verify.report.envelope import _scan_fields

SCHEMA_VERSION = "carvetrace.article-12-coverage.v1"

# Article12CoverageReport field numbers (per carve_report.proto)
_FIELD_SCHEMA_VERSION = 1
_FIELD_GENERATED_AT_HLC = 2
_FIELD_PERIOD_FROM_HLC = 4
_FIELD_PERIOD_TO_HLC = 5
_FIELD_PRODUCER_KEY_FINGERPRINT = 7
_FIELD_ATTESTATION = 13


class Reason(str, Enum):
    VERIFIED = "VERIFIED"
    SCHEMA_VERSION_UNKNOWN = "SCHEMA_VERSION_UNKNOWN"
    ATTESTATION_MISSING = "ATTESTATION_MISSING"
    SIGNATURE_ALGORITHM_UNKNOWN = "SIGNATURE_ALGORITHM_UNKNOWN"
    CANONICAL_HASH_MISMATCH = "CANONICAL_HASH_MISMATCH"
    SIGNATURE_INVALID = "SIGNATURE_INVALID"
    SIGNATURE_FAILURE = "SIGNATURE_FAILURE"
    FINGERPRINT_MISMATCH = "FINGERPRINT_MISMATCH"
    MALFORMED = "MALFORMED"


@dataclasses.dataclass(frozen=True)
class Article12VerifyResult:
    ok: bool
    reason: Reason
    detail: str = ""


def _strip_attestation_bytes(report_bytes: bytes) -> bytes:
    """Recompose the report bytes WITHOUT the attestation field (the Java
    serializer clears attestation before computing canonical_hash)."""
    pos = 0
    out = bytearray()
    while pos < len(report_bytes):
        tag_start = pos
        from carvetrace_verify.report.envelope import _read_varint
        tag, pos = _read_varint(report_bytes, pos)
        wire_type = tag & 0x7
        field_number = tag >> 3
        if wire_type == 0:
            _, pos = _read_varint(report_bytes, pos)
        elif wire_type == 1:
            pos += 8
        elif wire_type == 2:
            length, pos = _read_varint(report_bytes, pos)
            pos += length
        elif wire_type == 5:
            pos += 4
        else:
            raise ValueError(f"unsupported wire type {wire_type}")
        if field_number == _FIELD_ATTESTATION:
            continue
        out.extend(report_bytes[tag_start:pos])
    return bytes(out)


def verify_article_12_coverage(
    report_bytes: bytes, public_key_pem: bytes
) -> Article12VerifyResult:
    """Verify the report against the supplied PEM-encoded EC P-256 public key."""
    try:
        fields = _scan_fields(report_bytes)
    except Exception as e:
        return Article12VerifyResult(False, Reason.MALFORMED, f"proto wire scan failed: {e}")

    if _FIELD_SCHEMA_VERSION not in fields:
        return Article12VerifyResult(
            False, Reason.MALFORMED, "report missing schema_version (field 1)"
        )
    schema = fields[_FIELD_SCHEMA_VERSION][0][1]
    if isinstance(schema, (bytes, bytearray)):
        schema = schema.decode("utf-8", "replace")
    if schema != SCHEMA_VERSION:
        return Article12VerifyResult(
            False,
            Reason.SCHEMA_VERSION_UNKNOWN,
            f"expected {SCHEMA_VERSION} got {schema}",
        )

    if _FIELD_ATTESTATION not in fields:
        return Article12VerifyResult(
            False, Reason.ATTESTATION_MISSING, "report has no Attestation (field 13)"
        )

    # Decode the inner Attestation message.
    attestation_bytes = bytes(fields[_FIELD_ATTESTATION][0][1])
    try:
        att_fields = _scan_fields(attestation_bytes)
    except Exception as e:
        return Article12VerifyResult(
            False, Reason.MALFORMED, f"attestation wire scan failed: {e}"
        )

    # Attestation field numbers : 1=canonical_hash, 2=signature, 3=producer_key_fingerprint,
    # 4=attestation_hlc, 5=signature_algorithm.
    if 1 not in att_fields or 2 not in att_fields or 5 not in att_fields:
        return Article12VerifyResult(
            False, Reason.MALFORMED, "Attestation missing canonical_hash/signature/signature_algorithm"
        )
    declared_hash = bytes(att_fields[1][0][1])
    signature = bytes(att_fields[2][0][1])
    sig_alg = att_fields[5][0][1]
    if isinstance(sig_alg, (bytes, bytearray)):
        sig_alg = sig_alg.decode("utf-8", "replace")
    if sig_alg != "ECDSA-P256-SHA256":
        return Article12VerifyResult(
            False,
            Reason.SIGNATURE_ALGORITHM_UNKNOWN,
            f"unsupported signature_algorithm '{sig_alg}'",
        )

    # Recompute canonical_hash = SHA-256(deterministic_proto(report \ attestation)).
    stripped = _strip_attestation_bytes(report_bytes)
    recomputed = hashlib.sha256(stripped).digest()
    if recomputed != declared_hash:
        return Article12VerifyResult(
            False,
            Reason.CANONICAL_HASH_MISMATCH,
            "recomputed SHA-256(report \\ attestation) != attestation.canonical_hash",
        )

    # Reconstruct signed payload = canonical_hash || period_from(8 BE) || period_to(8 BE)
    #                              || generated_at_hlc(8 BE)
    period_from = fields.get(_FIELD_PERIOD_FROM_HLC, [(0, 0)])[0][1]
    period_to = fields.get(_FIELD_PERIOD_TO_HLC, [(0, 0)])[0][1]
    generated_at = fields.get(_FIELD_GENERATED_AT_HLC, [(0, 0)])[0][1]
    signed_payload = (
        recomputed
        + struct.pack(">q", int(period_from))
        + struct.pack(">q", int(period_to))
        + struct.pack(">q", int(generated_at))
    )

    # ECDSA verify.
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except Exception as e:
        return Article12VerifyResult(
            False, Reason.SIGNATURE_FAILURE, f"cryptography library unavailable: {e}"
        )
    try:
        pub = load_pem_public_key(public_key_pem)
    except Exception as e:
        return Article12VerifyResult(
            False, Reason.SIGNATURE_FAILURE, f"could not load public key: {e}"
        )

    # Optional : fingerprint cross-check.
    if _FIELD_PRODUCER_KEY_FINGERPRINT in fields:
        declared_fp = bytes(fields[_FIELD_PRODUCER_KEY_FINGERPRINT][0][1])
        if len(declared_fp) == 32:
            from cryptography.hazmat.primitives import serialization
            spki_der = pub.public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            computed_fp = hashlib.sha256(spki_der).digest()
            if computed_fp != declared_fp:
                return Article12VerifyResult(
                    False,
                    Reason.FINGERPRINT_MISMATCH,
                    "supplied public key fingerprint != report.producer_key_fingerprint",
                )

    try:
        pub.verify(signature, signed_payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return Article12VerifyResult(
            False, Reason.SIGNATURE_INVALID, "ECDSA-P256 signature does not verify"
        )
    except Exception as e:
        return Article12VerifyResult(
            False, Reason.SIGNATURE_FAILURE, f"ECDSA verification raised: {e}"
        )

    return Article12VerifyResult(True, Reason.VERIFIED)
