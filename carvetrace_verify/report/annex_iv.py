# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0
"""Verify an AnnexIvAuditTrailSupplement proto-binary.

Mirrors Java's AnnexIvSupplementVerifier : signed payload =
canonical_hash || parent_canonical_hash (32 zero bytes when standalone)
|| generated_at_hlc(8 BE).
"""
from __future__ import annotations

import dataclasses
import hashlib
import struct
from enum import Enum

from carvetrace_verify.report.article_12_coverage import (
    Reason,
    _strip_attestation_bytes,
)
from carvetrace_verify.report.envelope import _scan_fields

SCHEMA_VERSION = "carvetrace.annex-iv-supplement.v1"

# AnnexIvAuditTrailSupplement field numbers (per annex_iv_supplement.proto)
_FIELD_SCHEMA_VERSION = 1
_FIELD_GENERATED_AT_HLC = 3
_FIELD_ATTESTATION = 23
_FIELD_PARENT_CANONICAL_HASH = 24


@dataclasses.dataclass(frozen=True)
class AnnexIvVerifyResult:
    ok: bool
    reason: Reason
    detail: str = ""


def verify_annex_iv(supplement_bytes: bytes, public_key_pem: bytes) -> AnnexIvVerifyResult:
    try:
        fields = _scan_fields(supplement_bytes)
    except Exception as e:
        return AnnexIvVerifyResult(False, Reason.MALFORMED, f"proto wire scan failed: {e}")

    schema = fields.get(_FIELD_SCHEMA_VERSION, [(0, b"")])[0][1]
    if isinstance(schema, (bytes, bytearray)):
        schema = schema.decode("utf-8", "replace")
    if schema != SCHEMA_VERSION:
        return AnnexIvVerifyResult(
            False,
            Reason.SCHEMA_VERSION_UNKNOWN,
            f"expected {SCHEMA_VERSION} got {schema}",
        )

    if _FIELD_ATTESTATION not in fields:
        return AnnexIvVerifyResult(
            False, Reason.ATTESTATION_MISSING, "supplement has no Attestation"
        )
    att_bytes = bytes(fields[_FIELD_ATTESTATION][0][1])
    att = _scan_fields(att_bytes)
    if 1 not in att or 2 not in att or 5 not in att:
        return AnnexIvVerifyResult(False, Reason.MALFORMED, "Attestation incomplete")
    declared_hash = bytes(att[1][0][1])
    signature = bytes(att[2][0][1])
    sig_alg = att[5][0][1]
    if isinstance(sig_alg, (bytes, bytearray)):
        sig_alg = sig_alg.decode("utf-8", "replace")
    if sig_alg != "ECDSA-P256-SHA256":
        return AnnexIvVerifyResult(
            False, Reason.SIGNATURE_ALGORITHM_UNKNOWN, f"unsupported sig algo '{sig_alg}'"
        )

    stripped = _strip_attestation_bytes(supplement_bytes)
    recomputed = hashlib.sha256(stripped).digest()
    if recomputed != declared_hash:
        return AnnexIvVerifyResult(
            False, Reason.CANONICAL_HASH_MISMATCH, "canonical_hash mismatch"
        )

    parent_hash = bytes(fields.get(_FIELD_PARENT_CANONICAL_HASH, [(2, b"")])[0][1])
    if len(parent_hash) != 32:
        parent_hash = b"\x00" * 32
    generated_at = fields.get(_FIELD_GENERATED_AT_HLC, [(0, 0)])[0][1]
    signed_payload = recomputed + parent_hash + struct.pack(">q", int(generated_at))

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except Exception as e:
        return AnnexIvVerifyResult(False, Reason.SIGNATURE_FAILURE, f"crypto lib unavailable: {e}")
    pub = load_pem_public_key(public_key_pem)
    try:
        pub.verify(signature, signed_payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return AnnexIvVerifyResult(False, Reason.SIGNATURE_INVALID, "ECDSA sig does not verify")
    except Exception as e:
        return AnnexIvVerifyResult(False, Reason.SIGNATURE_FAILURE, f"verify raised: {e}")
    return AnnexIvVerifyResult(True, Reason.VERIFIED)
