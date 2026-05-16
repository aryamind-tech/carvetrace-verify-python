# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Verifier orchestrator tests — verdict shape on parse + format-2 path.

The verifier's crypto-side checks (signatures_valid, x509_chain_valid,
tsa_valid) are currently skeleton SKIPs at this layer; tests here lock in
the verdict shape and parse-error handling. Real crypto wiring is the
Slice C Phase C3 deliverable.
"""

from __future__ import annotations

from carvetrace_verify.envelope.envelope_reader import (
    CertificateChain,
    Envelope,
    Signature,
    ThresholdPolicy,
)
from carvetrace_verify.envelope.verifier import EnvelopeVerifier


def _proto_varint(n: int) -> bytes:
    out = bytearray()
    while n > 0x7F:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n & 0x7F)
    return bytes(out)


def _proto_tag(field_number: int, wire_type: int) -> bytes:
    return _proto_varint((field_number << 3) | wire_type)


def _length_delim(field_number: int, payload: bytes) -> bytes:
    return _proto_tag(field_number, 2) + _proto_varint(len(payload)) + payload


def _varint_field(field_number: int, value: int) -> bytes:
    return _proto_tag(field_number, 0) + _proto_varint(value)


def _full_valid_ctp_witness_proof() -> bytes:
    """Build a full, signed CtpWitnessProof for envelope.chain.

    The envelope verifier's chain_integrity check (mirroring Java) runs
    the full legacy orchestrator on envelope.chain. A minimal "field 1
    only" payload is rejected because ProducerIdentity is missing; we
    need a Vector-A-shaped single-leaf proof with a real signature.
    """
    import hashlib
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fp = hashlib.sha256(pub_der).hexdigest()
    leaf = hashlib.sha256(b"verifier-test-leaf").digest()
    genesis = b"\x00" * 32

    subject = b"".join([
        _length_delim(1, b"t-log"),
        _length_delim(2, b"t-producer"),
        _varint_field(3, 1),
        _length_delim(4, genesis),
        _length_delim(5, leaf),
        _varint_field(6, 100),
        _varint_field(7, 101),
    ])
    chain_proof = b"".join([
        _length_delim(1, genesis),
        _length_delim(1, leaf),
        _length_delim(2, b""),
        _length_delim(3, b"SHA256"),
    ])
    producer_ident = b"".join([
        _length_delim(1, pub_pem),
        _length_delim(2, fp.encode()),
    ])
    fields = b"".join([
        _varint_field(1, 0x010000),
        _length_delim(3, subject),
        _length_delim(4, chain_proof),
        _length_delim(5, producer_ident),
    ])
    sig = priv.sign(fields, ec.ECDSA(hashes.SHA256()))
    return fields + _length_delim(9, sig)


def _build_minimal_envelope_bytes(*, format_version: int = 2) -> bytes:
    """Build a minimal CtpEnvelope wire encoding for tests.

    Field 1 = magic (bytes)        "CTP1"
    Field 2 = format_version (uint32)
    Field 3 = chain (bytes)        a real, signed CtpWitnessProof so the
                                   chain_integrity check passes.
    """
    out = bytearray()
    out += _length_delim(1, b"CTP1")
    out += _varint_field(2, format_version)
    out += _length_delim(3, _full_valid_ctp_witness_proof())
    return bytes(out)


def test_verify_returns_failed_verdict_on_parse_error():
    v = EnvelopeVerifier().verify(b"\xff\xff\xff")
    assert v.result == "FAILED"
    assert v.checks["chain_integrity"] == "FAIL"
    assert v.failure is not None
    assert v.failure.check == "chain_integrity"
    assert v.failure.attribution == "CtpEnvelope"


def test_verify_format2_emits_six_checks():
    env_bytes = _build_minimal_envelope_bytes(format_version=2)
    v = EnvelopeVerifier().verify(env_bytes)
    expected_checks = {
        "chain_integrity",
        "merkle_inclusion",
        "schema_references",
        "signatures_valid",
        "x509_chain_valid",
        "tsa_valid",
    }
    assert set(v.checks.keys()) == expected_checks


def test_verify_format2_populates_multi_party_block_structurally():
    # Build an envelope with 2 signatures + a 2-of-2 threshold policy.
    sig1 = _length_delim(
        4,
        _length_delim(1, b"signer_a")
        + _length_delim(2, b"deadbeef")
        + _length_delim(3, b"producer")
        + _varint_field(4, 1000),
    )
    sig2 = _length_delim(
        4,
        _length_delim(1, b"signer_b")
        + _length_delim(2, b"f00dface")
        + _length_delim(3, b"auditor")
        + _varint_field(4, 1001),
    )
    threshold = _length_delim(
        5,
        _varint_field(1, 2)  # min_signers = 2
        + _length_delim(2, b"producer")
        + _length_delim(2, b"auditor"),
    )
    env_bytes = (
        _length_delim(1, b"CTP1")
        + _varint_field(2, 2)
        + _length_delim(3, _full_valid_ctp_witness_proof())
        + sig1
        + sig2
        + threshold
    )
    v = EnvelopeVerifier().verify(env_bytes)
    assert v.multi_party is not None
    assert v.multi_party.signers_count == 2
    assert v.multi_party.signers_present == ["producer", "auditor"]
    assert v.multi_party.threshold_required == 2
    assert v.multi_party.threshold_met is True
    assert v.multi_party.required_roles_present is True


def test_verify_format2_threshold_unmet_sets_threshold_met_false():
    # 1 signature but threshold_policy.min_signers = 2.
    sig = _length_delim(
        4,
        _length_delim(1, b"sig_id")
        + _length_delim(2, b"01")
        + _length_delim(3, b"producer")
        + _varint_field(4, 1),
    )
    threshold = _length_delim(5, _varint_field(1, 2))
    env_bytes = (
        _length_delim(1, b"CTP1")
        + _varint_field(2, 2)
        + _length_delim(3, _full_valid_ctp_witness_proof())
        + sig
        + threshold
    )
    v = EnvelopeVerifier().verify(env_bytes)
    assert v.multi_party.signers_count == 1
    assert v.multi_party.threshold_required == 2
    assert v.multi_party.threshold_met is False


def test_verify_format2_required_role_missing_sets_required_roles_present_false():
    # Signature in role "producer" but threshold requires "auditor" too.
    sig = _length_delim(
        4,
        _length_delim(1, b"sig_id")
        + _length_delim(2, b"01")
        + _length_delim(3, b"producer")
        + _varint_field(4, 1),
    )
    threshold = _length_delim(
        5,
        _varint_field(1, 1)
        + _length_delim(2, b"producer")
        + _length_delim(2, b"auditor"),
    )
    env_bytes = (
        _length_delim(1, b"CTP1")
        + _varint_field(2, 2)
        + _length_delim(3, _full_valid_ctp_witness_proof())
        + sig
        + threshold
    )
    v = EnvelopeVerifier().verify(env_bytes)
    assert v.multi_party.required_roles_present is False


def test_verify_format2_ai_evidence_is_omitted_from_ctp_only_verdict():
    """The .ctp envelope carries no event payloads; ai_evidence must be
    omitted entirely from the verdict JSON (not emitted as all-zeros).

    See CTP_EVIDENCE_DESIGN.md §3.1 architectural clarification.
    """
    import json as _json

    from carvetrace_verify.envelope.verifier import render_compact

    env_bytes = _build_minimal_envelope_bytes(format_version=2)
    v = EnvelopeVerifier().verify(env_bytes)
    assert v.ai_evidence is None, (
        "ai_evidence must be None for .ctp-only verification "
        "(no event-payload channel available)"
    )
    out = render_compact(v)
    parsed = _json.loads(out)
    assert "ai_evidence" not in parsed, (
        f'expected "ai_evidence" key to be absent from compact JSON, got: {out}'
    )


def test_verify_format2_tsa_present_field_reflects_token_bytes():
    """``tsa.present`` reflects whether envelope.tsa_token has bytes.

    The block is only populated when the verifier reaches check 6
    (tsa_valid), which requires checks 1-5 to PASS. We build a fully
    valid envelope with real producer cert / signature so we get past
    check 5 and reach the TSA block population.
    """
    import hashlib
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    # Generate cert + sign envelope.chain bytes.
    chain = _full_valid_ctp_witness_proof()
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "tsa-test"),
    ])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    leaf_der = cert.public_bytes(serialization.Encoding.DER)
    sig = key.sign(chain, ec.ECDSA(hashes.SHA256()))

    sig_field = _length_delim(
        4,
        _length_delim(1, b"sig-id")
        + _length_delim(2, sig)
        + _length_delim(3, b"producer")
        + _varint_field(4, 1),
    )
    signer_chain = _length_delim(6, _length_delim(1, leaf_der))

    env_with_tsa_bytes = (
        _length_delim(1, b"CTP1")
        + _varint_field(2, 2)
        + _length_delim(3, chain)
        + sig_field
        + signer_chain
        + _length_delim(7, b"junk-tsa-token-bytes")
    )
    v = EnvelopeVerifier().verify(env_with_tsa_bytes)
    # tsa_valid will FAIL (junk bytes won't parse) but the tsa block gets
    # populated with present=true since the bytes exist.
    assert v.tsa is not None
    assert v.tsa.present is True

    env_no_tsa_bytes = (
        _length_delim(1, b"CTP1")
        + _varint_field(2, 2)
        + _length_delim(3, chain)
        + sig_field
        + signer_chain
    )
    v2 = EnvelopeVerifier().verify(env_no_tsa_bytes)
    assert v2.tsa is not None
    assert v2.tsa.present is False
