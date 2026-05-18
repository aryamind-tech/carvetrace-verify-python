# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0
"""Verify a RetentionProof proto-binary.

Mirrors the Java RetentionProofVerifier : the proof carries its own
attestation_signature + producer_key_fingerprint at the top level (not
wrapped in an Attestation), plus an inclusion_path of sibling-only
32-byte Merkle hashes that walk leaf_index → chain_root_at_proof.
"""
from __future__ import annotations

import dataclasses
import hashlib
import struct
from enum import Enum

from carvetrace_verify.report.envelope import _read_varint, _scan_fields

# RetentionProof field numbers (per lifecycle_event.proto)
_FIELD_PROOF_GENERATED_AT_HLC = 1
_FIELD_EVENT_HASH = 2
_FIELD_EVENT_HLC = 3
_FIELD_EVENT_TYPE = 4
_FIELD_RETAINED_FROM_HLC = 5
_FIELD_RETAINED_UNTIL_HLC = 6
_FIELD_RETENTION_DURATION = 7
_FIELD_CHAIN_ROOT_AT_PROOF = 8
_FIELD_INCLUSION_PATH = 9
_FIELD_LEAF_INDEX = 10
_FIELD_ATTESTATION_SIGNATURE = 13
_FIELD_PRODUCER_KEY_FINGERPRINT = 14


class Reason(str, Enum):
    VERIFIED = "VERIFIED"
    MALFORMED = "MALFORMED"
    SIGNATURE_INVALID = "SIGNATURE_INVALID"
    SIGNATURE_FAILURE = "SIGNATURE_FAILURE"
    FINGERPRINT_MISMATCH = "FINGERPRINT_MISMATCH"
    INCLUSION_PROOF_INVALID = "INCLUSION_PROOF_INVALID"
    BELOW_ARTICLE_12_3_MINIMUM = "BELOW_ARTICLE_12_3_MINIMUM"


@dataclasses.dataclass(frozen=True)
class RetentionProofVerifyResult:
    ok: bool
    reason: Reason
    detail: str = ""


_MIN_RETENTION_MS = 180 * 24 * 60 * 60 * 1000  # AI Act 12.3 : 180 days


def verify_retention_proof(
    proof_bytes: bytes, public_key_pem: bytes
) -> RetentionProofVerifyResult:
    try:
        fields = _scan_fields(proof_bytes)
    except Exception as e:
        return RetentionProofVerifyResult(False, Reason.MALFORMED, f"wire scan: {e}")
    required = [
        _FIELD_EVENT_HASH,
        _FIELD_CHAIN_ROOT_AT_PROOF,
        _FIELD_ATTESTATION_SIGNATURE,
        _FIELD_PRODUCER_KEY_FINGERPRINT,
    ]
    for r in required:
        if r not in fields:
            return RetentionProofVerifyResult(
                False, Reason.MALFORMED, f"missing field {r}"
            )

    event_hash = bytes(fields[_FIELD_EVENT_HASH][0][1])
    chain_root = bytes(fields[_FIELD_CHAIN_ROOT_AT_PROOF][0][1])
    signature = bytes(fields[_FIELD_ATTESTATION_SIGNATURE][0][1])
    declared_fp = bytes(fields[_FIELD_PRODUCER_KEY_FINGERPRINT][0][1])
    leaf_index = fields.get(_FIELD_LEAF_INDEX, [(0, 0)])[0][1]
    retained_from = fields.get(_FIELD_RETAINED_FROM_HLC, [(0, 0)])[0][1]
    retained_until = fields.get(_FIELD_RETAINED_UNTIL_HLC, [(0, 0)])[0][1]

    # Article 12.3 minimum-duration gate.
    if retained_from > 0 and retained_until > 0:
        if retained_until - retained_from < _MIN_RETENTION_MS:
            return RetentionProofVerifyResult(
                False,
                Reason.BELOW_ARTICLE_12_3_MINIMUM,
                f"retention duration < 180 days (from={retained_from} until={retained_until})",
            )

    # Merkle inclusion : walk leaf_index up using sibling hashes.
    inclusion_path = [bytes(v[1]) for v in fields.get(_FIELD_INCLUSION_PATH, [])]
    cur = event_hash
    idx = int(leaf_index)
    for sibling in inclusion_path:
        if idx & 1:
            cur = hashlib.sha256(sibling + cur).digest()
        else:
            cur = hashlib.sha256(cur + sibling).digest()
        idx >>= 1
    if cur != chain_root:
        return RetentionProofVerifyResult(
            False,
            Reason.INCLUSION_PROOF_INVALID,
            "Merkle inclusion path does not lead to chain_root_at_proof",
        )

    # Recompute signed payload — Java pipeline : SHA-256 of length-prefixed strings
    # + raw hash bytes + Merkle path concat. We mirror by recomputing in same order.
    event_type = fields.get(_FIELD_EVENT_TYPE, [(2, b"")])[0][1]
    if isinstance(event_type, (bytes, bytearray)):
        event_type_bytes = bytes(event_type)
    else:
        event_type_bytes = str(event_type).encode("utf-8")
    duration = fields.get(_FIELD_RETENTION_DURATION, [(2, b"")])[0][1]
    if isinstance(duration, (bytes, bytearray)):
        duration_bytes = bytes(duration)
    else:
        duration_bytes = str(duration).encode("utf-8")

    preimage = bytearray()
    preimage.extend(struct.pack(">i", len(event_type_bytes)))
    preimage.extend(event_type_bytes)
    preimage.extend(event_hash)
    preimage.extend(struct.pack(">q", int(fields.get(_FIELD_EVENT_HLC, [(0, 0)])[0][1])))
    preimage.extend(struct.pack(">i", len(duration_bytes)))
    preimage.extend(duration_bytes)
    preimage.extend(chain_root)
    for sibling in inclusion_path:
        preimage.extend(sibling)
    signed_payload = hashlib.sha256(bytes(preimage)).digest()

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except Exception as e:
        return RetentionProofVerifyResult(
            False, Reason.SIGNATURE_FAILURE, f"crypto lib unavailable: {e}"
        )
    pub = load_pem_public_key(public_key_pem)

    # Fingerprint cross-check.
    if len(declared_fp) == 32:
        from cryptography.hazmat.primitives import serialization
        spki_der = pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if hashlib.sha256(spki_der).digest() != declared_fp:
            return RetentionProofVerifyResult(
                False,
                Reason.FINGERPRINT_MISMATCH,
                "supplied public key fingerprint != proof.producer_key_fingerprint",
            )

    try:
        pub.verify(signature, signed_payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return RetentionProofVerifyResult(
            False, Reason.SIGNATURE_INVALID, "ECDSA sig does not verify"
        )
    except Exception as e:
        return RetentionProofVerifyResult(
            False, Reason.SIGNATURE_FAILURE, f"verify raised: {e}"
        )
    return RetentionProofVerifyResult(True, Reason.VERIFIED)
