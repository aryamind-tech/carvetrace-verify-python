# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0
"""Cross-impl test : the v0.1.1 Java JsonReportRenderer output is verifiable
by the Python carvetrace_verify.report.verify_json_report function.

Builds a tiny CanonicalReport manually using only proto3 wire-format helpers,
signs with the cryptography lib (ECDSA P-256 / SHA-256), wraps in the v0.1.1
envelope JSON shape, and runs the verifier. Pins both the success path and
the tampered-bytes failure path.
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct

import pytest

from carvetrace_verify.report import (
    AttestationVerifyResult,
    Reason,
    extract_envelope_from_json,
    verify_json_report,
)


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value & 0x7F)
    return bytes(out)


def _encode_tag(field_number: int, wire_type: int) -> bytes:
    return _encode_varint((field_number << 3) | wire_type)


def _encode_string(field_number: int, value: str) -> bytes:
    b = value.encode("utf-8")
    return _encode_tag(field_number, 2) + _encode_varint(len(b)) + b


def _encode_bytes(field_number: int, value: bytes) -> bytes:
    return _encode_tag(field_number, 2) + _encode_varint(len(value)) + value


def _encode_int64(field_number: int, value: int) -> bytes:
    return _encode_tag(field_number, 0) + _encode_varint(value)


def _build_minimal_canonical_report(generated_at_hlc: int, chain_root: bytes,
                                    producer_fp: bytes) -> bytes:
    """Assemble a minimal CanonicalReport proto with only the fields the
    Python verifier actually reads :
      field 1  schema_version (string)
      field 2  generated_at_hlc (int64)
      field 15 chain_root (bytes)
      field 16 producer_key_fingerprint (bytes)
    Other fields are absent — proto3 defaults apply on the Java side too.
    """
    out = b""
    out += _encode_string(1, "carvetrace.report.v1")
    out += _encode_int64(2, generated_at_hlc)
    out += _encode_bytes(15, chain_root)
    out += _encode_bytes(16, producer_fp)
    return out


def _build_attestation(canonical_hash: bytes, signature: bytes,
                       fingerprint: bytes, hlc: int) -> bytes:
    out = b""
    out += _encode_bytes(1, canonical_hash)
    out += _encode_bytes(2, signature)
    out += _encode_bytes(3, fingerprint)
    out += _encode_int64(4, hlc)
    return out


@pytest.fixture
def keypair():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key()
    pub_pem = public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_der = public.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fp = hashlib.sha256(spki_der).digest()
    return private, pub_pem, fp


def _build_signed_json(private, fp: bytes) -> bytes:
    """Build the full v0.1.1 JSON report shape (mirroring JsonReportRenderer)
    around a minimal CanonicalReport + matching Attestation."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    chain_root = b"\x42" * 32
    hlc = 1715817600000
    report_bytes = _build_minimal_canonical_report(hlc, chain_root, fp)
    canonical_hash = hashlib.sha256(report_bytes).digest()
    signed_payload = canonical_hash + chain_root + struct.pack(">q", hlc)
    signature = private.sign(signed_payload, ec.ECDSA(hashes.SHA256()))
    attestation_bytes = _build_attestation(canonical_hash, signature, fp, hlc)

    envelope = {
        "schema": "carvetrace.attestation-envelope.v1",
        "canonical_report": base64.b64encode(report_bytes).decode("ascii").rstrip("="),
        "attestation": base64.b64encode(attestation_bytes).decode("ascii").rstrip("="),
    }
    envelope_json = json.dumps(envelope).encode("utf-8")
    full = {
        "canonical_report": {"schema_version": "carvetrace.report.v1"},
        "attestation": {},
        "_attestation_envelope_b64": base64.b64encode(envelope_json).decode("ascii").rstrip("="),
    }
    return json.dumps(full).encode("utf-8")


def test_verify_signed_json_report_succeeds(keypair):
    private, pub_pem, fp = keypair
    json_bytes = _build_signed_json(private, fp)
    result = verify_json_report(json_bytes, pub_pem)
    assert isinstance(result, AttestationVerifyResult)
    assert result.ok, f"expected VERIFIED, got: {result}"
    assert result.reason == Reason.VERIFIED


def test_tampered_canonical_report_detected(keypair):
    private, pub_pem, fp = keypair
    json_bytes = _build_signed_json(private, fp)
    # Tamper with the embedded canonical_report : flip a byte in the base64.
    obj = json.loads(json_bytes.decode("utf-8"))
    env_b64 = obj["_attestation_envelope_b64"]
    pad = lambda s: s + "=" * ((4 - len(s) % 4) % 4)
    env = json.loads(base64.b64decode(pad(env_b64)).decode("utf-8"))
    rep_bytes = bytearray(base64.b64decode(pad(env["canonical_report"])))
    rep_bytes[-1] ^= 0xFF
    env["canonical_report"] = base64.b64encode(bytes(rep_bytes)).decode("ascii").rstrip("=")
    obj["_attestation_envelope_b64"] = base64.b64encode(
        json.dumps(env).encode("utf-8")).decode("ascii").rstrip("=")
    tampered = json.dumps(obj).encode("utf-8")
    result = verify_json_report(tampered, pub_pem)
    assert not result.ok
    assert result.reason == Reason.CANONICAL_HASH_MISMATCH


def test_wrong_public_key_detected(keypair):
    private, _, _ = keypair
    # Build a signed report with one fp ; verify with a DIFFERENT key.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    other = ec.generate_private_key(ec.SECP256R1())
    other_pem = other.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki = private.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fp = hashlib.sha256(spki).digest()
    json_bytes = _build_signed_json(private, fp)
    result = verify_json_report(json_bytes, other_pem)
    assert not result.ok
    assert result.reason == Reason.FINGERPRINT_MISMATCH


def test_extract_envelope_recovers_both_halves(keypair):
    private, _, fp = keypair
    json_bytes = _build_signed_json(private, fp)
    rep, att = extract_envelope_from_json(json_bytes)
    assert len(rep) > 0
    assert len(att) > 0


def test_unknown_envelope_schema_rejected(keypair):
    private, _, fp = keypair
    json_bytes = _build_signed_json(private, fp)
    obj = json.loads(json_bytes.decode("utf-8"))
    pad = lambda s: s + "=" * ((4 - len(s) % 4) % 4)
    env = json.loads(base64.b64decode(pad(obj["_attestation_envelope_b64"])).decode("utf-8"))
    env["schema"] = "carvetrace.attestation-envelope.v999"
    obj["_attestation_envelope_b64"] = base64.b64encode(
        json.dumps(env).encode("utf-8")).decode("ascii").rstrip("=")
    bad = json.dumps(obj).encode("utf-8")
    with pytest.raises(ValueError):
        extract_envelope_from_json(bad)
