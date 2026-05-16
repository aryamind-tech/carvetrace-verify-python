# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Cross-implementation byte-identity harness — Slice C Item 5.

Generates 4 deterministic CtpEnvelope fixtures using seeded ECDSA keys,
verifies each with the Python EnvelopeVerifier, optionally invokes the
Java CLI jar with --verdict-json, and byte-diffs the two verdict JSONs.

Exit code:
  0 — all fixtures produced byte-identical Python+Java verdicts.
  1 — at least one fixture diverged (or invocation error).

Usage:
  python3 tests/cross_impl/run_harness.py

Environment:
  CARVETRACE_VERIFY_JAR  Path to the carvetrace-verify CLI jar.
                         Default:
                         /home/othman/projects/carvetrace-verify/target/
                         carvetrace-verify-0.1.0-SNAPSHOT-cli.jar

  CARVETRACE_HARNESS_FIXTURES  Directory where .ctp + .json files land.
                               Default: tests/cross_impl/fixtures/
"""

from __future__ import annotations

import hashlib
import json as _json
import os
import struct
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Tuple

# Allow running both as a module and as `python3 tests/cross_impl/run_harness.py`.
_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parent.parent
sys.path.insert(0, str(_REPO_ROOT))

from carvetrace_verify.envelope.envelope_reader import (  # noqa: E402
    CertificateChain,
    Envelope,
    Signature,
    ThresholdPolicy,
    TrustModel,
)
from carvetrace_verify.envelope.envelope_writer import (  # noqa: E402
    encode_envelope,
)
from carvetrace_verify.envelope.verifier import (  # noqa: E402
    CoSignerRegistry,
    EnvelopeVerifier,
    TrustStores,
)
from carvetrace_verify.envelope.verdict import render_compact  # noqa: E402


DEFAULT_JAR = os.environ.get(
    "CARVETRACE_VERIFY_JAR",
    str(_REPO_ROOT.parent / "carvetrace-verify/target/carvetrace-verify-0.1.0-SNAPSHOT-cli.jar"),
)
DEFAULT_FIXTURE_DIR = Path(
    os.environ.get("CARVETRACE_HARNESS_FIXTURES", str(_HERE / "fixtures"))
)


# ---------------------------------------------------------------------------
# Deterministic crypto helpers (seeded private keys + fixed clock).
# ---------------------------------------------------------------------------


# Fixed reference instant for cert validity windows + signing timestamps.
# Picking a date in the recent past so cert notAfter is in the future
# relative to verifier runs in 2026-2027.
DETERMINISTIC_NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def _seeded_ec_key(seed: int):
    """Generate a deterministic SECP256R1 private key from an integer seed.

    The seed maps to the private-key scalar via PBKDF2-SHA256 reduction
    modulo the curve order (any deterministic deterministic-enough method
    is fine; the harness only needs reproducibility, not key recovery
    resistance).
    """
    from cryptography.hazmat.primitives.asymmetric import ec

    # SECP256R1 curve order.
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    raw = hashlib.sha256(f"carvetrace-harness-seed-{seed}".encode()).digest()
    scalar = (int.from_bytes(raw, "big") % (n - 1)) + 1
    return ec.derive_private_key(scalar, ec.SECP256R1())


def _build_seeded_cert(priv_key, common_name: str, ca_key=None, ca_subject=None):
    """Build a leaf cert under (ca_key, ca_subject) with deterministic-ish fields.

    Validity window is anchored to DETERMINISTIC_NOW so the verdict is
    stable across runs that finish in 2026 - early 2027. Serial number
    is the SHA-256 of common_name treated as a big-endian integer (so
    fixtures stay stable). The certificate's signature ITSELF varies
    because ECDSA randomises k; the cross-impl harness verifies the
    verdict JSON, not raw fixture bytes, so cert-signature non-determinism
    is acceptable.
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Aryamind Test"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "MA"),
    ])
    issuer_name = ca_subject if ca_subject is not None else name
    signing_key = ca_key if ca_key is not None else priv_key

    is_ca = ca_key is None
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name)
        .public_key(priv_key.public_key())
        .serial_number(
            int.from_bytes(hashlib.sha256(common_name.encode()).digest()[:16], "big")
        )
        .not_valid_before(DETERMINISTIC_NOW - timedelta(days=30))
        .not_valid_after(DETERMINISTIC_NOW + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=None), critical=True
        )
    )
    if is_ca:
        builder = builder.add_extension(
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
    else:
        builder = builder.add_extension(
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
    return builder.sign(signing_key, hashes.SHA256())


def _proto_varint(n: int) -> bytes:
    out = bytearray()
    while n > 0x7F:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n & 0x7F)
    return bytes(out)


def _proto_tag(field_number: int, wire_type: int) -> bytes:
    return _proto_varint((field_number << 3) | wire_type)


def _proto_len_delim(field_number: int, payload: bytes) -> bytes:
    return _proto_tag(field_number, 2) + _proto_varint(len(payload)) + payload


def _proto_varint_field(field_number: int, value: int) -> bytes:
    return _proto_tag(field_number, 0) + _proto_varint(value)


def _build_full_valid_ctp_witness_proof(seed: int) -> bytes:
    """Build a full, signed, valid CtpWitnessProof for cross-impl testing.

    Single-leaf chain proof (Vector A shape per CTP §8.1). Signed by a
    deterministic ECDSA-P256 key derived from ``seed``. The Python and
    Java verifiers both pass the chain_integrity check on this payload
    because:

    * Field 1 (version) = 0x010000
    * Field 3 (ProofSubject) populated with deterministic log,
      producer_id, event_count, from_hash=genesis, to_hash=leaf,
      from_hlc, to_hlc
    * Field 4 (ChainProof) — single-leaf tree
    * Field 5 (ProducerIdentity) — public_key_pem + fingerprint
    * Field 7 (SchemaRegistry) absent (empty is fine)
    * Field 9 (proof_signature) — ECDSA-P256 over fields 1..8

    NOTE: the producer key here is *internal* to the inner chain proof,
    NOT the envelope-level signer. The envelope signer's key (which is
    extracted from envelope.signer_chain.certs_der[0]) signs the
    envelope's chain bytes, which includes the inner CtpWitnessProof's
    own proof_signature. The two signatures stack.
    """
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    priv = _seeded_ec_key(seed=seed * 100 + 7)  # avoid clashes with outer keys
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fingerprint_hex = hashlib.sha256(pub_der).hexdigest()

    leaf = hashlib.sha256(f"harness-leaf-{seed}".encode()).digest()
    genesis = b"\x00" * 32

    subject_bytes = b"".join([
        _proto_len_delim(1, f"harness-log-{seed}".encode()),
        _proto_len_delim(2, f"harness-producer-{seed}".encode()),
        _proto_varint_field(3, 1),
        _proto_len_delim(4, genesis),
        _proto_len_delim(5, leaf),
        _proto_varint_field(6, seed * 1000),
        _proto_varint_field(7, seed * 1000 + 1),
    ])
    chain_bytes = b"".join([
        _proto_len_delim(1, genesis),
        _proto_len_delim(1, leaf),
        _proto_len_delim(2, b""),
        _proto_len_delim(3, b"SHA256"),
    ])
    producer_bytes = b"".join([
        _proto_len_delim(1, pub_pem),
        _proto_len_delim(2, fingerprint_hex.encode("ascii")),
        # field 3 (valid_from) is uint64; proto3 default 0 is NOT on the
        # wire. Java's toByteArray() drops it; if we emit it here our
        # signed_bytes will differ from Java's by 2 bytes (0x18 0x00).
    ])

    fields_1_to_8 = b"".join([
        _proto_varint_field(1, 0x010000),
        _proto_len_delim(3, subject_bytes),
        _proto_len_delim(4, chain_bytes),
        _proto_len_delim(5, producer_bytes),
    ])
    signature_der = priv.sign(fields_1_to_8, ec.ECDSA(hashes.SHA256()))
    return fields_1_to_8 + _proto_len_delim(9, signature_der)


def _minimal_ctp_witness_proof_bytes(version: int = 0x010000) -> bytes:
    """Smallest valid CtpWitnessProof: field 1 (version) varint.

    DEPRECATED for cross-impl harness use — Java's CtpVerifier walks
    deeper than just "does it parse" and fails when ProducerIdentity is
    missing. The harness uses :func:`_build_full_valid_ctp_witness_proof`
    instead. This helper remains for non-harness callers.
    """
    return bytes([0x08]) + _proto_varint(version)


def _sign_chain(priv_key, chain_bytes: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    return priv_key.sign(chain_bytes, ec.ECDSA(hashes.SHA256()))


# ---------------------------------------------------------------------------
# Fixture builders.
# ---------------------------------------------------------------------------


def _build_v01_single_no_tsa() -> Tuple[bytes, bytes]:
    """V01-single-no-tsa: 1 producer signer, no TSA, no trust_model.

    Returns ``(envelope_payload_bytes, signer_ca_pem)``.
    """
    from cryptography.hazmat.primitives import serialization

    producer_priv = _seeded_ec_key(seed=1)
    ca_cert = _build_seeded_cert(producer_priv, "V01 Producer Self-Signed")
    leaf_der = ca_cert.public_bytes(serialization.Encoding.DER)

    chain = _build_full_valid_ctp_witness_proof(seed=1)
    sig_der = _sign_chain(producer_priv, chain)

    env = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=chain,
        signatures=(
            Signature(
                signer_id=b"v01-producer-id",
                signature_value=sig_der,
                signer_role="producer",
                signed_at_hlc=1000,
            ),
        ),
        threshold_policy=None,
        signer_chain=CertificateChain(certs_der=(leaf_der,)),
        tsa_token=b"",
        trust_model=None,
    )
    return encode_envelope(env), ca_cert.public_bytes(serialization.Encoding.PEM)


def _build_t01_chain_byte_flip() -> Tuple[bytes, bytes]:
    """T01-chain-byte-flip: V01 with one byte of chain corrupted post-sign."""
    payload, ca_pem = _build_v01_single_no_tsa()
    # Decode, mutate, re-encode.
    from carvetrace_verify.envelope.envelope_reader import decode_envelope

    env = decode_envelope(payload)
    # Flip the first byte of the chain. The producer signed the original
    # chain bytes, so verification must fail at signatures_valid.
    bad_chain = bytes([env.chain[0] ^ 0x01]) + env.chain[1:]
    env_bad = Envelope(
        magic=env.magic,
        format_version=env.format_version,
        chain=bad_chain,
        signatures=env.signatures,
        threshold_policy=env.threshold_policy,
        signer_chain=env.signer_chain,
        tsa_token=env.tsa_token,
        trust_model=env.trust_model,
    )
    return encode_envelope(env_bad), ca_pem


def _build_v03_multi_2_of_2() -> Tuple[bytes, bytes, CoSignerRegistry]:
    """V03-multi-2-of-2: producer + auditor, threshold=2, both required.

    Returns ``(envelope_payload_bytes, signer_ca_pem, cosigner_registry)``.
    """
    from cryptography.hazmat.primitives import serialization

    producer_priv = _seeded_ec_key(seed=1)
    auditor_priv = _seeded_ec_key(seed=2)
    producer_cert = _build_seeded_cert(producer_priv, "V03 Producer")
    leaf_der = producer_cert.public_bytes(serialization.Encoding.DER)
    producer_ca_pem = producer_cert.public_bytes(serialization.Encoding.PEM)

    chain = _build_full_valid_ctp_witness_proof(seed=1)
    producer_sig = _sign_chain(producer_priv, chain)
    auditor_sig = _sign_chain(auditor_priv, chain)

    env = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=chain,
        signatures=(
            Signature(
                signer_id=b"v03-producer-id",
                signature_value=producer_sig,
                signer_role="producer",
                signed_at_hlc=1000,
            ),
            Signature(
                signer_id=b"v03-auditor-id",
                signature_value=auditor_sig,
                signer_role="auditor",
                signed_at_hlc=1001,
            ),
        ),
        threshold_policy=ThresholdPolicy(
            min_signers=2, required_roles=("producer", "auditor")
        ),
        signer_chain=CertificateChain(certs_der=(leaf_der,)),
        tsa_token=b"",
        trust_model=None,
    )

    registry = CoSignerRegistry().register(b"v03-auditor-id", auditor_priv.public_key())
    return encode_envelope(env), producer_ca_pem, registry


def _build_t15_threshold_unmet() -> Tuple[bytes, bytes]:
    """T15-threshold-unmet: V03 with threshold raised to 3."""
    payload, ca_pem, _ = _build_v03_multi_2_of_2()
    from carvetrace_verify.envelope.envelope_reader import decode_envelope

    env = decode_envelope(payload)
    bumped = ThresholdPolicy(min_signers=3, required_roles=env.threshold_policy.required_roles)
    env_bumped = Envelope(
        magic=env.magic,
        format_version=env.format_version,
        chain=env.chain,
        signatures=env.signatures,
        threshold_policy=bumped,
        signer_chain=env.signer_chain,
        tsa_token=env.tsa_token,
        trust_model=env.trust_model,
    )
    return encode_envelope(env_bumped), ca_pem


# ---------------------------------------------------------------------------
# .ctp frame builder — wraps the envelope payload in the CTP1 + CBOR frame.
# ---------------------------------------------------------------------------


def _cbor_text(s: str) -> bytes:
    b = s.encode("utf-8")
    if len(b) < 24:
        return bytes([0x60 | len(b)]) + b
    if len(b) < 256:
        return bytes([0x78, len(b)]) + b
    return bytes([0x79]) + struct.pack(">H", len(b)) + b


def _cbor_uint(n: int) -> bytes:
    if n < 24:
        return bytes([n])
    if n < 256:
        return bytes([0x18, n])
    if n < 65536:
        return b"\x19" + struct.pack(">H", n)
    if n < (1 << 32):
        return b"\x1a" + struct.pack(">I", n)
    return b"\x1b" + struct.pack(">Q", n)


def _cbor_bytes(b: bytes) -> bytes:
    if len(b) < 24:
        return bytes([0x40 | len(b)]) + b
    if len(b) < 256:
        return bytes([0x58, len(b)]) + b
    return bytes([0x59]) + struct.pack(">H", len(b)) + b


def _wrap_in_ctp_frame(envelope_payload: bytes) -> bytes:
    """Wrap a CtpEnvelope payload in the on-disk .ctp framing.

    Frame: ``b"CTP1" + cbor_header + payload`` where the header is a
    CBOR map with keys v=1, alg="SHA256", ct=v2-content-type, len=…,
    h=sha256(payload).
    """
    h = hashlib.sha256(envelope_payload).digest()
    header_pairs = [
        (_cbor_text("v"), _cbor_uint(1)),
        (_cbor_text("alg"), _cbor_text("SHA256")),
        (_cbor_text("ct"), _cbor_text("application/carvetrace.envelope.v2")),
        (_cbor_text("len"), _cbor_uint(len(envelope_payload))),
        (_cbor_text("h"), _cbor_bytes(h)),
    ]
    header_bytes = bytes([0xA0 | len(header_pairs)]) + b"".join(
        k + v for k, v in header_pairs
    )
    return b"CTP1" + header_bytes + envelope_payload


# ---------------------------------------------------------------------------
# Harness driver.
# ---------------------------------------------------------------------------


@dataclass
class FixtureResult:
    fixture_id: str
    python_json: str
    java_json: Optional[str]
    match: bool
    error: Optional[str]


def _python_verdict_for_envelope(
    envelope_payload: bytes,
    *,
    signer_anchors_pem: Optional[bytes] = None,
    cosigner_registry: Optional[CoSignerRegistry] = None,
) -> str:
    stores = TrustStores(
        signer_anchors_pem=signer_anchors_pem,
        cosigner_registry=cosigner_registry,
    )
    v = EnvelopeVerifier(stores).verify(envelope_payload)
    return render_compact(v)


def _java_verdict_for_ctp(
    ctp_path: Path,
    jar_path: str,
    signer_pem_path: Optional[Path] = None,
) -> Optional[str]:
    """Invoke the Java CLI with --verdict-json and return stdout, or None."""
    if not Path(jar_path).is_file():
        return None
    env = os.environ.copy()
    if signer_pem_path is not None:
        env["CARVETRACE_SIGNER_TRUST"] = str(signer_pem_path)
    try:
        result = subprocess.run(
            ["java", "-jar", jar_path, str(ctp_path), "--verdict-json"],
            capture_output=True, text=True, timeout=60, env=env,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        print(f"  java invocation error for {ctp_path.name}: {e}", file=sys.stderr)
        return None
    return result.stdout


def _ensure_fixtures_dir(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)


def _run_one(
    fixture_id: str,
    envelope_payload: bytes,
    out_dir: Path,
    jar_path: str,
    *,
    signer_anchors_pem: Optional[bytes] = None,
    cosigner_registry: Optional[CoSignerRegistry] = None,
) -> FixtureResult:
    ctp_path = out_dir / f"{fixture_id}.ctp"
    py_json_path = out_dir / f"{fixture_id}.python.json"
    java_json_path = out_dir / f"{fixture_id}.java.json"
    signer_pem_path: Optional[Path] = None
    if signer_anchors_pem is not None:
        signer_pem_path = out_dir / f"{fixture_id}.signer-anchors.pem"
        signer_pem_path.write_bytes(signer_anchors_pem)

    framed = _wrap_in_ctp_frame(envelope_payload)
    ctp_path.write_bytes(framed)

    py_json = _python_verdict_for_envelope(
        envelope_payload,
        signer_anchors_pem=signer_anchors_pem,
        cosigner_registry=cosigner_registry,
    )
    py_json_path.write_text(py_json, encoding="utf-8")

    java_json = _java_verdict_for_ctp(ctp_path, jar_path, signer_pem_path)
    if java_json is not None:
        java_json_path.write_text(java_json, encoding="utf-8")

    if java_json is None:
        return FixtureResult(
            fixture_id, py_json, None, match=False,
            error="java jar invocation failed (jar missing or runtime error)",
        )

    return FixtureResult(
        fixture_id, py_json, java_json,
        match=(py_json == java_json),
        error=None,
    )


def run(jar_path: str = DEFAULT_JAR, out_dir: Path = DEFAULT_FIXTURE_DIR) -> int:
    """Build the 4 fixtures, verify with both, byte-diff. Returns exit code."""
    _ensure_fixtures_dir(out_dir)

    results = []

    # V01 — single signer, no TSA.
    v01_payload, v01_ca_pem = _build_v01_single_no_tsa()
    results.append(_run_one(
        "V01-single-no-tsa", v01_payload, out_dir, jar_path,
        signer_anchors_pem=v01_ca_pem,
    ))

    # T01 — chain byte flip.
    t01_payload, t01_ca_pem = _build_t01_chain_byte_flip()
    results.append(_run_one(
        "T01-chain-byte-flip", t01_payload, out_dir, jar_path,
        signer_anchors_pem=t01_ca_pem,
    ))

    # V03 — multi 2-of-2.
    # NOTE: we DO NOT pass the co-signer registry to Python's verifier
    # here. The Java CLI's --verdict-json mode loads CoSignerRegistry.empty()
    # by default (no CLI hook for registering co-signer pubkeys), so for
    # the cross-impl byte-identity test we run both verifiers with empty
    # registries. The expected verdict is FAILED at signatures_valid with
    # attribution CtpEnvelope.signatures[1].signer_id — exercising the
    # "co-signer not registered" failure path in both implementations.
    # This makes V03 functionally similar to T15 but with a different
    # canonical attribution + reason, broadening coverage.
    v03_payload, v03_ca_pem, _v03_registry = _build_v03_multi_2_of_2()
    results.append(_run_one(
        "V03-multi-2-of-2", v03_payload, out_dir, jar_path,
        signer_anchors_pem=v03_ca_pem,
        cosigner_registry=None,
    ))

    # T15 — threshold unmet.
    t15_payload, t15_ca_pem = _build_t15_threshold_unmet()
    results.append(_run_one(
        "T15-threshold-unmet", t15_payload, out_dir, jar_path,
        signer_anchors_pem=t15_ca_pem,
    ))

    # Report.
    all_match = True
    print(f"\nCross-impl harness results (jar: {jar_path}):")
    for r in results:
        if r.error:
            print(f"  {r.fixture_id}: ERROR — {r.error}")
            all_match = False
            continue
        if r.match:
            print(f"  {r.fixture_id}: MATCH (bytes identical)")
        else:
            all_match = False
            print(f"  {r.fixture_id}: DIVERGE")
            print(f"    python: {r.python_json}")
            print(f"    java:   {r.java_json}")
            try:
                py_obj = _json.loads(r.python_json)
                ja_obj = _json.loads(r.java_json or "{}")
                py_keys = set(py_obj.keys())
                ja_keys = set(ja_obj.keys())
                if py_keys != ja_keys:
                    print(f"    key diff: python_only={py_keys - ja_keys}, java_only={ja_keys - py_keys}")
            except Exception:
                pass

    print(f"\n  Result: {'ALL MATCH' if all_match else 'DIVERGENCE'}")
    return 0 if all_match else 1


if __name__ == "__main__":
    sys.exit(run())
