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

"""ECDSA P-256 signature verification per `CTP_SPECIFICATION.md` §5.3.

Uses the ``cryptography`` library for the EC primitive — hand-rolling ECDSA
verification is out of scope for the test artefact (the spec doesn't constrain
the algorithm beyond "ECDSA P-256 / SHA-256 / DER", and ``cryptography``
implements that exactly per RFC 3279).

The Java reference algorithm is ``SHA256withECDSA`` from JCA — bytes passed
to ``Signature.update(...)`` are the message itself, not a pre-computed hash.
This module mirrors that interface: callers pass the message bytes, this
module hashes internally.
"""

from __future__ import annotations

import hashlib

# ``cryptography`` is the only non-stdlib dependency of this module. Defer the
# import so that simply importing :mod:`carvetrace_verify` doesn't fail when the lib
# is absent — the failure surfaces at signature-verification call time with a
# clear message.
def _load_public_key(pem_or_der: bytes):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key, load_der_public_key
    # Try PEM first; fall back to DER. The CTP §4.4 ProducerIdentity field
    # ``public_key_pem`` is documented as PEM-encoded SPKI, but real-world
    # files have shipped both. Tolerate both at this verifier layer; the
    # fingerprint check (step 8) catches any actual inconsistency.
    try:
        return load_pem_public_key(pem_or_der)
    except Exception:
        return load_der_public_key(pem_or_der)


class SignatureError(ValueError):
    """Raised on signature verification failures or malformed inputs."""


def verify_ecdsa_p256_der(
    public_key_pem_or_der: bytes,
    message: bytes,
    signature_der: bytes,
) -> bool:
    """Verify an ECDSA P-256 signature in ASN.1 DER form.

    Returns True iff the signature is valid for ``message`` under the given
    public key. Returns False on any verification mismatch (NOT raise) so that
    the orchestrator can record a clean trace step rather than chasing
    exceptions.

    Raises :class:`ImportError` only if the ``cryptography`` package is not
    importable in this environment — that's a setup issue, not a verifier
    finding.
    """
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.exceptions import InvalidSignature
    except ImportError as e:
        raise ImportError(
            "the 'cryptography' package is required for ECDSA verification — "
            "install via 'apt-get install python3-cryptography' or "
            "'pip install cryptography'"
        ) from e

    try:
        pubkey = _load_public_key(public_key_pem_or_der)
    except Exception as e:
        raise SignatureError(f"failed to load public key: {e}") from e

    if not isinstance(pubkey, ec.EllipticCurvePublicKey):
        raise SignatureError("public key is not an EC public key")
    if not isinstance(pubkey.curve, ec.SECP256R1):
        raise SignatureError(f"public key curve is {pubkey.curve.name}, expected secp256r1")

    try:
        pubkey.verify(signature_der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def fingerprint_spki(public_key_pem_or_der: bytes) -> bytes:
    """SHA-256(DER-encoded SubjectPublicKeyInfo) — the producer key fingerprint.

    CTP §4.4 says ``ProducerIdentity.key_fingerprint`` is the lowercase hex of
    SHA-256 over the DER-encoded SPKI. The Java reference is
    ``KeyFingerprint.fingerprint(PublicKey)``. Used at verification step 8 to
    confirm the on-disk fingerprint string matches the embedded public key.
    """
    try:
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat,
        )
    except ImportError as e:
        raise ImportError(
            "the 'cryptography' package is required for fingerprint computation"
        ) from e

    pubkey = _load_public_key(public_key_pem_or_der)
    der = pubkey.public_bytes(
        encoding=Encoding.DER,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).digest()
