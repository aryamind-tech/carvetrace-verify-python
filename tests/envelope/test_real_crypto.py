# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Real-crypto integration tests for ``EnvelopeVerifier`` (Slice C).

Builds end-to-end test envelopes using the ``cryptography`` library:

* A test CA + leaf cert
* A real ECDSA-P256 signature over a chain payload
* A `CtpEnvelope` carrying the certs + signature + chain bytes
* The verifier validates each check against the real crypto material

Trade-off vs. Java fixtures: these tests use Python-authored crypto and
don't yet cross-check against Java's `.expected.json`. The cross-impl
byte-identity diff is the explicit Slice C Phase C3 follow-up.

Documented in `SHIP_SLICE_C.md`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from carvetrace_verify.envelope.envelope_reader import (
    CertificateChain,
    Envelope,
    Signature,
    TrustModel,
)
from carvetrace_verify.envelope.envelope_writer import encode_envelope
from carvetrace_verify.envelope.verifier import EnvelopeVerifier, TrustStores


# --------------------------------------------------------------------------
# Minimal valid CtpWitnessProof bytes (for envelope.chain)
# --------------------------------------------------------------------------


def _minimal_ctp_witness_proof() -> bytes:
    """A full, signed, valid CtpWitnessProof for envelope.chain.

    The Python envelope verifier (mirroring Java) runs the full legacy
    chain-side orchestrator on envelope.chain. A bare ``version`` field
    isn't enough — the orchestrator demands ProducerIdentity,
    ProofSubject, ChainProof, and a valid proof_signature.

    This builds a Vector-A-shaped single-leaf chain proof signed with
    a fresh ECDSA-P256 key. The returned bytes are valid input for
    EnvelopeVerifier's chain_integrity / merkle_inclusion /
    schema_references checks AND can be re-signed at the envelope level
    by the producer cert. The inner key is INDEPENDENT of the envelope
    signer cert; the two signatures stack per design doc §2.
    """
    import hashlib
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    def _varint(n):
        out = bytearray()
        while n > 0x7F:
            out.append((n & 0x7F) | 0x80)
            n >>= 7
        out.append(n & 0x7F)
        return bytes(out)

    def _tag(fn, wt):
        return _varint((fn << 3) | wt)

    def _ld(fn, payload):
        return _tag(fn, 2) + _varint(len(payload)) + payload

    def _vf(fn, val):
        return _tag(fn, 0) + _varint(val)

    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fingerprint_hex = hashlib.sha256(pub_der).hexdigest()

    leaf = hashlib.sha256(b"test-leaf").digest()
    genesis = b"\x00" * 32

    subject = b"".join([
        _ld(1, b"test-log"),
        _ld(2, b"test-producer"),
        _vf(3, 1),
        _ld(4, genesis),
        _ld(5, leaf),
        _vf(6, 1000),
        _vf(7, 1001),
    ])
    chain_proof = b"".join([
        _ld(1, genesis),
        _ld(1, leaf),
        _ld(2, b""),
        _ld(3, b"SHA256"),
    ])
    producer_ident = b"".join([
        _ld(1, pub_pem),
        _ld(2, fingerprint_hex.encode("ascii")),
        _vf(3, 0),
    ])
    fields_1_to_8 = b"".join([
        _vf(1, 0x010000),
        _ld(3, subject),
        _ld(4, chain_proof),
        _ld(5, producer_ident),
    ])
    sig = priv.sign(fields_1_to_8, ec.ECDSA(hashes.SHA256()))
    return fields_1_to_8 + _ld(9, sig)


# --------------------------------------------------------------------------
# Test crypto helpers
# --------------------------------------------------------------------------


def _gen_ca():
    """Generate a fresh root CA: (private_key, cert_pem, cert)."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "TestRoot CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Aryamind Test"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "MA"),
    ])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.PEM), cert


def _gen_leaf(ca_key, ca_cert, common_name: str):
    """Generate a leaf cert under the given CA: (private_key, cert_der)."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Aryamind"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "MA"),
    ])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.DER)


def _sign_chain(producer_key, chain_bytes: bytes) -> bytes:
    """Sign chain bytes with ECDSA-P256-SHA256; library hashes internally."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    return producer_key.sign(chain_bytes, ec.ECDSA(hashes.SHA256()))


# --------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------


def test_real_signature_verifies_with_real_cert():
    ca_key, ca_pem, ca_cert = _gen_ca()
    leaf_key, leaf_der = _gen_leaf(ca_key, ca_cert, "Test Producer")
    chain = _minimal_ctp_witness_proof()
    sig_der = _sign_chain(leaf_key, chain)

    env = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=chain,
        signatures=(
            Signature(
                signer_id=b"test-producer",
                signature_value=sig_der,
                signer_role="producer",
                signed_at_hlc=1,
            ),
        ),
        threshold_policy=None,
        signer_chain=CertificateChain(certs_der=(leaf_der,)),
        tsa_token=b"",
        trust_model=TrustModel(tsa_authority_required="", x509_trust_level=""),
    )
    env_bytes = encode_envelope(env)

    # No trust roots loaded → x509_chain_valid SKIPs, but signatures_valid
    # exercises real crypto.
    verifier = EnvelopeVerifier()
    verdict = verifier.verify(env_bytes)

    assert verdict.checks["signatures_valid"] == "PASS", (
        f"signature check failed: {verdict.failure}"
    )


def test_real_signature_tampered_fails():
    ca_key, ca_pem, ca_cert = _gen_ca()
    leaf_key, leaf_der = _gen_leaf(ca_key, ca_cert, "Test Producer")
    chain = _minimal_ctp_witness_proof()
    sig_der = _sign_chain(leaf_key, chain)
    # Flip a byte in the signature.
    bad_sig = bytes([sig_der[0] ^ 0x01]) + sig_der[1:]

    env = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=chain,
        signatures=(
            Signature(
                signer_id=b"test-producer",
                signature_value=bad_sig,
                signer_role="producer",
                signed_at_hlc=1,
            ),
        ),
        threshold_policy=None,
        signer_chain=CertificateChain(certs_der=(leaf_der,)),
        tsa_token=b"",
        trust_model=TrustModel(tsa_authority_required="", x509_trust_level=""),
    )
    env_bytes = encode_envelope(env)

    verdict = EnvelopeVerifier().verify(env_bytes)
    assert verdict.result == "FAILED"
    assert verdict.checks["signatures_valid"] == "FAIL"
    assert verdict.failure is not None
    assert verdict.failure.check == "signatures_valid"
    assert "signatures[0].signature_value" in verdict.failure.attribution


def test_x509_chain_valid_passes_with_matching_trust_anchor():
    ca_key, ca_pem, ca_cert = _gen_ca()
    leaf_key, leaf_der = _gen_leaf(ca_key, ca_cert, "Test Producer")
    chain = _minimal_ctp_witness_proof()
    sig_der = _sign_chain(leaf_key, chain)

    env = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=chain,
        signatures=(
            Signature(
                signer_id=b"id",
                signature_value=sig_der,
                signer_role="producer",
                signed_at_hlc=1,
            ),
        ),
        threshold_policy=None,
        signer_chain=CertificateChain(certs_der=(leaf_der,)),
        tsa_token=b"",
        trust_model=TrustModel(tsa_authority_required="", x509_trust_level=""),
    )
    env_bytes = encode_envelope(env)

    verifier = EnvelopeVerifier(TrustStores(signer_anchors_pem=ca_pem))
    verdict = verifier.verify(env_bytes)

    assert verdict.checks["x509_chain_valid"] == "PASS"
    assert verdict.signer is not None
    assert verdict.signer.chain_valid is True
    assert "cn=Test Producer" in (verdict.signer.leaf_subject_dn or "")
    assert "cn=TestRoot CA" in (verdict.signer.chain_trust_anchor or "")


def test_x509_chain_invalid_with_no_matching_anchor():
    ca_key, ca_pem, ca_cert = _gen_ca()
    leaf_key, leaf_der = _gen_leaf(ca_key, ca_cert, "Test Producer")
    # Generate an UNRELATED CA for the trust store — leaf doesn't chain to it.
    _, unrelated_pem, _ = _gen_ca()
    chain = _minimal_ctp_witness_proof()
    sig_der = _sign_chain(leaf_key, chain)

    env = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=chain,
        signatures=(
            Signature(
                signer_id=b"id",
                signature_value=sig_der,
                signer_role="producer",
                signed_at_hlc=1,
            ),
        ),
        threshold_policy=None,
        signer_chain=CertificateChain(certs_der=(leaf_der,)),
        tsa_token=b"",
        trust_model=TrustModel(tsa_authority_required="", x509_trust_level=""),
    )
    env_bytes = encode_envelope(env)

    verifier = EnvelopeVerifier(TrustStores(signer_anchors_pem=unrelated_pem))
    verdict = verifier.verify(env_bytes)

    assert verdict.checks["x509_chain_valid"] == "FAIL"
    assert verdict.failure is not None
    assert verdict.failure.check == "x509_chain_valid"


def test_tsa_skip_when_absent_and_no_requirement():
    ca_key, ca_pem, ca_cert = _gen_ca()
    leaf_key, leaf_der = _gen_leaf(ca_key, ca_cert, "Producer")
    chain = _minimal_ctp_witness_proof()
    sig_der = _sign_chain(leaf_key, chain)

    env = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=chain,
        signatures=(
            Signature(
                signer_id=b"id",
                signature_value=sig_der,
                signer_role="producer",
                signed_at_hlc=1,
            ),
        ),
        threshold_policy=None,
        signer_chain=CertificateChain(certs_der=(leaf_der,)),
        tsa_token=b"",
        trust_model=TrustModel(tsa_authority_required="", x509_trust_level=""),
    )
    env_bytes = encode_envelope(env)
    verdict = EnvelopeVerifier(TrustStores(signer_anchors_pem=ca_pem)).verify(env_bytes)

    assert verdict.checks["tsa_valid"] == "SKIP"
    assert verdict.tsa is not None
    assert verdict.tsa.present is False
    assert verdict.tsa.verified is False


def test_tsa_required_but_absent_fails():
    ca_key, ca_pem, ca_cert = _gen_ca()
    leaf_key, leaf_der = _gen_leaf(ca_key, ca_cert, "Producer")
    chain = _minimal_ctp_witness_proof()
    sig_der = _sign_chain(leaf_key, chain)

    env = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=chain,
        signatures=(
            Signature(
                signer_id=b"id",
                signature_value=sig_der,
                signer_role="producer",
                signed_at_hlc=1,
            ),
        ),
        threshold_policy=None,
        signer_chain=CertificateChain(certs_der=(leaf_der,)),
        tsa_token=b"",
        trust_model=TrustModel(
            tsa_authority_required="rfc3161-only", x509_trust_level=""
        ),
    )
    env_bytes = encode_envelope(env)

    verdict = EnvelopeVerifier(TrustStores(signer_anchors_pem=ca_pem)).verify(env_bytes)
    assert verdict.checks["tsa_valid"] == "FAIL"
    assert verdict.failure is not None
    assert verdict.failure.check == "tsa_valid"


# --------------------------------------------------------------------------
# TSA full chain walk tests (Slice C Item 2)
# --------------------------------------------------------------------------


def _build_tsa_envelope_with_token(
    chain: bytes,
    signer_role: str = "producer",
    trust_model_tsa_required: str = "rfc3161-only",
    tsa_signing_kwargs: dict | None = None,
):
    """Build an Envelope with a real synthetic TSA token attached.

    Returns ``(envelope_bytes, tsa_ca_pem)`` for use in EnvelopeVerifier tests.
    """
    import hashlib

    from carvetrace_verify.envelope.envelope_writer import encode_envelope as _ee
    from tests.envelope._tsa_token_builder import (
        build_timestamp_token,
        build_tsa_signing_chain,
    )

    # Build the producer's signer chain.
    ca_key, ca_pem, ca_cert = _gen_ca()
    leaf_key, leaf_der = _gen_leaf(ca_key, ca_cert, "Producer")
    sig_der = _sign_chain(leaf_key, chain)

    # Build the TSA signing chain.
    kwargs = tsa_signing_kwargs or {}
    tsa_ca_key, tsa_ca_cert, tsa_ca_pem, tsa_key, tsa_cert, tsa_cert_der = (
        build_tsa_signing_chain(**kwargs)
    )

    # Build the envelope WITHOUT tsa_token first to compute the imprint.
    partial = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=chain,
        signatures=(
            Signature(
                signer_id=b"producer-id",
                signature_value=sig_der,
                signer_role=signer_role,
                signed_at_hlc=1,
            ),
        ),
        threshold_policy=None,
        signer_chain=CertificateChain(certs_der=(leaf_der,)),
        tsa_token=b"",
        trust_model=None,  # cleared per design doc §2.2
    )
    imprint_preimage = _ee(partial)
    imprint = hashlib.sha256(imprint_preimage).digest()
    token = build_timestamp_token(imprint, tsa_key, tsa_cert_der)

    # Final envelope with TSA token + trust model populated.
    full = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=chain,
        signatures=partial.signatures,
        threshold_policy=None,
        signer_chain=partial.signer_chain,
        tsa_token=token,
        trust_model=TrustModel(
            tsa_authority_required=trust_model_tsa_required, x509_trust_level=""
        ),
    )
    return _ee(full), ca_pem, tsa_ca_pem


def test_tsa_token_validates_with_matching_trust_anchor():
    """Synthetic TSA token + matching trust anchor PEM → tsa_valid PASSes."""
    env_bytes, signer_ca_pem, tsa_ca_pem = _build_tsa_envelope_with_token(
        chain=_minimal_ctp_witness_proof()
    )

    verdict = EnvelopeVerifier(
        TrustStores(signer_anchors_pem=signer_ca_pem, tsa_anchors_pem=tsa_ca_pem)
    ).verify(env_bytes)

    assert verdict.checks["tsa_valid"] == "PASS", (
        f"expected PASS, got {verdict.checks['tsa_valid']}: {verdict.failure}"
    )
    assert verdict.tsa is not None
    assert verdict.tsa.present is True
    assert verdict.tsa.verified is True
    assert verdict.tsa.timestamp_utc is not None
    assert verdict.tsa.authority_subject is not None
    assert "cn=Test TSA Signing" in verdict.tsa.authority_subject


def test_tsa_token_with_untrusted_anchor_fails():
    """Token signed by TSA CA #1, trust store has unrelated CA #2 → FAIL."""
    env_bytes, signer_ca_pem, _real_tsa_ca_pem = _build_tsa_envelope_with_token(
        chain=_minimal_ctp_witness_proof()
    )
    # Build a DIFFERENT unrelated TSA CA and pass that as the trust store.
    from tests.envelope._tsa_token_builder import build_tsa_signing_chain
    _, _, unrelated_tsa_ca_pem, _, _, _ = build_tsa_signing_chain(
        ca_common_name="Wrong TSA Root", common_name="Wrong TSA Signing"
    )

    verdict = EnvelopeVerifier(
        TrustStores(
            signer_anchors_pem=signer_ca_pem,
            tsa_anchors_pem=unrelated_tsa_ca_pem,
        )
    ).verify(env_bytes)

    assert verdict.checks["tsa_valid"] == "FAIL"
    assert verdict.failure is not None
    assert verdict.failure.check == "tsa_valid"
    assert "no trusted anchor" in verdict.failure.reason.lower() or (
        "untrusted" in verdict.failure.reason.lower()
    )


def test_tsa_token_with_expired_signing_cert_fails():
    """TSA signing cert's notAfter is in the past → tsa_valid FAILs."""
    env_bytes, signer_ca_pem, tsa_ca_pem = _build_tsa_envelope_with_token(
        chain=_minimal_ctp_witness_proof(),
        tsa_signing_kwargs={
            "cert_not_before_offset": timedelta(days=-365),
            "cert_lifetime": timedelta(days=-1),  # expired 1 day ago
        },
    )

    verdict = EnvelopeVerifier(
        TrustStores(signer_anchors_pem=signer_ca_pem, tsa_anchors_pem=tsa_ca_pem)
    ).verify(env_bytes)

    assert verdict.checks["tsa_valid"] == "FAIL"
    assert verdict.failure is not None
    assert verdict.failure.check == "tsa_valid"
    assert "not_valid_after" in verdict.failure.reason or "past" in verdict.failure.reason


# --------------------------------------------------------------------------
# Multi-signer / co-signer registry tests (Slice C Item 1)
# --------------------------------------------------------------------------


def _build_multi_signer_envelope(
    producer_key, producer_leaf_der, cosigner_key, cosigner_id: bytes, chain: bytes
):
    """Build an Envelope with one producer + one co-signer signature."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    producer_sig = producer_key.sign(chain, ec.ECDSA(hashes.SHA256()))
    cosigner_sig = cosigner_key.sign(chain, ec.ECDSA(hashes.SHA256()))

    return Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=chain,
        signatures=(
            Signature(
                signer_id=b"producer-id",
                signature_value=producer_sig,
                signer_role="producer",
                signed_at_hlc=1,
            ),
            Signature(
                signer_id=cosigner_id,
                signature_value=cosigner_sig,
                signer_role="auditor",
                signed_at_hlc=2,
            ),
        ),
        threshold_policy=None,
        signer_chain=CertificateChain(certs_der=(producer_leaf_der,)),
        tsa_token=b"",
        trust_model=TrustModel(tsa_authority_required="", x509_trust_level=""),
    )


def test_multi_signer_envelope_with_registered_cosigner_passes():
    """Both producer + auditor signatures valid; auditor key registered → PASS."""
    from carvetrace_verify.envelope.cosigner_registry import CoSignerRegistry
    from cryptography.hazmat.primitives.asymmetric import ec

    ca_key, ca_pem, ca_cert = _gen_ca()
    producer_key, producer_der = _gen_leaf(ca_key, ca_cert, "Producer")
    cosigner_key = ec.generate_private_key(ec.SECP256R1())
    cosigner_id = b"auditor-spki-fp"

    chain = _minimal_ctp_witness_proof()
    env = _build_multi_signer_envelope(
        producer_key, producer_der, cosigner_key, cosigner_id, chain
    )
    env_bytes = encode_envelope(env)

    registry = CoSignerRegistry().register(cosigner_id, cosigner_key.public_key())
    stores = TrustStores(cosigner_registry=registry)
    verdict = EnvelopeVerifier(stores).verify(env_bytes)

    assert verdict.checks["signatures_valid"] == "PASS", (
        f"expected PASS, got {verdict.checks['signatures_valid']}: {verdict.failure}"
    )


def test_multi_signer_envelope_with_flipped_cosigner_signature_fails():
    """Auditor signature byte-flipped → FAIL with attribution signatures[1].signature_value."""
    from carvetrace_verify.envelope.cosigner_registry import CoSignerRegistry
    from cryptography.hazmat.primitives.asymmetric import ec

    ca_key, ca_pem, ca_cert = _gen_ca()
    producer_key, producer_der = _gen_leaf(ca_key, ca_cert, "Producer")
    cosigner_key = ec.generate_private_key(ec.SECP256R1())
    cosigner_id = b"auditor-spki-fp"

    chain = _minimal_ctp_witness_proof()
    env = _build_multi_signer_envelope(
        producer_key, producer_der, cosigner_key, cosigner_id, chain
    )
    # Flip a byte in the co-signer signature.
    bad_cosigner_sig = bytes(
        [env.signatures[1].signature_value[0] ^ 0x01]
    ) + env.signatures[1].signature_value[1:]
    bad_signatures = (
        env.signatures[0],
        Signature(
            signer_id=env.signatures[1].signer_id,
            signature_value=bad_cosigner_sig,
            signer_role=env.signatures[1].signer_role,
            signed_at_hlc=env.signatures[1].signed_at_hlc,
        ),
    )
    env = Envelope(
        magic=env.magic,
        format_version=env.format_version,
        chain=env.chain,
        signatures=bad_signatures,
        threshold_policy=env.threshold_policy,
        signer_chain=env.signer_chain,
        tsa_token=env.tsa_token,
        trust_model=env.trust_model,
    )
    env_bytes = encode_envelope(env)

    registry = CoSignerRegistry().register(cosigner_id, cosigner_key.public_key())
    stores = TrustStores(cosigner_registry=registry)
    verdict = EnvelopeVerifier(stores).verify(env_bytes)

    assert verdict.result == "FAILED"
    assert verdict.checks["signatures_valid"] == "FAIL"
    assert verdict.failure is not None
    assert verdict.failure.check == "signatures_valid"
    assert verdict.failure.attribution == "CtpEnvelope.signatures[1].signature_value"


def test_multi_signer_envelope_with_unregistered_cosigner_fails():
    """Auditor key NOT in registry → FAIL with attribution signatures[1].signer_id."""
    from carvetrace_verify.envelope.cosigner_registry import CoSignerRegistry
    from cryptography.hazmat.primitives.asymmetric import ec

    ca_key, ca_pem, ca_cert = _gen_ca()
    producer_key, producer_der = _gen_leaf(ca_key, ca_cert, "Producer")
    cosigner_key = ec.generate_private_key(ec.SECP256R1())
    cosigner_id = b"unknown-auditor-id"

    chain = _minimal_ctp_witness_proof()
    env = _build_multi_signer_envelope(
        producer_key, producer_der, cosigner_key, cosigner_id, chain
    )
    env_bytes = encode_envelope(env)

    # Empty registry — co-signer not registered.
    registry = CoSignerRegistry()
    stores = TrustStores(cosigner_registry=registry)
    verdict = EnvelopeVerifier(stores).verify(env_bytes)

    assert verdict.result == "FAILED"
    assert verdict.checks["signatures_valid"] == "FAIL"
    assert verdict.failure is not None
    assert verdict.failure.check == "signatures_valid"
    assert verdict.failure.attribution == "CtpEnvelope.signatures[1].signer_id"


def test_multi_signer_envelope_with_no_registry_at_all_fails():
    """Co-signer present + NO registry on TrustStores → FAIL on signer_id attribution."""
    from cryptography.hazmat.primitives.asymmetric import ec

    ca_key, ca_pem, ca_cert = _gen_ca()
    producer_key, producer_der = _gen_leaf(ca_key, ca_cert, "Producer")
    cosigner_key = ec.generate_private_key(ec.SECP256R1())
    cosigner_id = b"auditor-id"

    chain = _minimal_ctp_witness_proof()
    env = _build_multi_signer_envelope(
        producer_key, producer_der, cosigner_key, cosigner_id, chain
    )
    env_bytes = encode_envelope(env)

    # Default TrustStores: cosigner_registry = None.
    verdict = EnvelopeVerifier().verify(env_bytes)
    assert verdict.checks["signatures_valid"] == "FAIL"
    assert verdict.failure is not None
    assert verdict.failure.attribution == "CtpEnvelope.signatures[1].signer_id"


def test_message_imprint_encoder_roundtrip():
    """encode_envelope produces stable bytes that re-decode to an equivalent envelope."""
    from carvetrace_verify.envelope.envelope_reader import decode_envelope

    env = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=b"hello-chain",
        signatures=(
            Signature(
                signer_id=b"abc",
                signature_value=b"\x01\x02\x03",
                signer_role="producer",
                signed_at_hlc=42,
            ),
        ),
        threshold_policy=None,
        signer_chain=None,
        tsa_token=b"original-token-bytes",
        trust_model=TrustModel(tsa_authority_required="", x509_trust_level=""),
    )

    full = encode_envelope(env)
    decoded = decode_envelope(full)
    assert decoded.magic == env.magic
    assert decoded.format_version == env.format_version
    assert decoded.chain == env.chain
    assert decoded.tsa_token == env.tsa_token

    cleared = encode_envelope(env, clear_tsa_token=True, clear_trust_model=True)
    decoded_cleared = decode_envelope(cleared)
    assert decoded_cleared.tsa_token == b""
    # The hashes must differ by exactly the tsa_token-shaped delta.
    assert cleared != full
