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

"""ECDSA P-256 signature verification — unit tests using freshly-generated keys.

The cryptographic primitive lives in ``cryptography``; these tests confirm
the wrapper round-trips correctly and rejects tampered signatures + curves
other than secp256r1.
"""

import hashlib

import pytest

# Skip the module entirely if cryptography isn't available — the orchestrator
# raises ImportError at call time with a clear message, but unit tests need
# the lib loadable to exercise the verifier path.
crypto = pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from carvetrace_verify.verify import signature as sig


def _make_p256_keypair() -> tuple[bytes, ec.EllipticCurvePrivateKey]:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pub_pem, priv


def test_round_trip_valid_signature() -> None:
    pub_pem, priv = _make_p256_keypair()
    msg = b"the quick brown fox"
    sig_der = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
    assert sig.verify_ecdsa_p256_der(pub_pem, msg, sig_der) is True


def test_tampered_message_rejected() -> None:
    pub_pem, priv = _make_p256_keypair()
    msg = b"hello"
    sig_der = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
    assert sig.verify_ecdsa_p256_der(pub_pem, b"hellp", sig_der) is False


def test_tampered_signature_rejected() -> None:
    pub_pem, priv = _make_p256_keypair()
    msg = b"hello"
    sig_der = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
    # Flip the last byte of the DER signature.
    bad = sig_der[:-1] + bytes([sig_der[-1] ^ 0x01])
    assert sig.verify_ecdsa_p256_der(pub_pem, msg, bad) is False


def test_non_p256_curve_rejected() -> None:
    p384_priv = ec.generate_private_key(ec.SECP384R1())
    pub_pem = p384_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    sig_der = p384_priv.sign(b"x", ec.ECDSA(hashes.SHA256()))
    with pytest.raises(sig.SignatureError, match="curve"):
        sig.verify_ecdsa_p256_der(pub_pem, b"x", sig_der)


def test_fingerprint_matches_manual_computation() -> None:
    """fingerprint_spki(pem) should equal SHA-256 of the DER-encoded SPKI."""
    pub_pem, _ = _make_p256_keypair()
    expected = hashlib.sha256(
        serialization.load_pem_public_key(pub_pem).public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).digest()
    assert sig.fingerprint_spki(pub_pem) == expected
