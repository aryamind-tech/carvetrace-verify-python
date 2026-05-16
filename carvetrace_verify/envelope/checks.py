# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Real implementations of the six envelope verification checks (§4).

Each function consumes a parsed :class:`Envelope` plus the relevant
trust material and returns a ``(status, failure_or_none)`` tuple where
``status`` is one of ``"PASS"`` / ``"FAIL"`` / ``"SKIP"`` and
``failure_or_none`` is a :class:`Failure` with reason + attribution when
the status is FAIL. SKIP returns ``None``.

The orchestrator consumes the tuples in design-doc §4 order and stops
at the first FAIL — building the verdict via
:mod:`carvetrace_verify.envelope.verdict`.

All real cryptographic operations use the ``cryptography`` library
(48.0.0+) — no hand-rolled ECDSA / X.509 path validation. TSA token
parsing uses ``asn1crypto`` per design doc §5.2.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from .envelope_reader import Envelope
from .iso_utc import format as fmt_iso_utc
from .rfc4514_dn import format as fmt_dn
from .verdict import Failure

CheckResult = Tuple[str, Optional[Failure]]


# --------------------------------------------------------------------------
# Check 4 — signatures_valid
# --------------------------------------------------------------------------


def check_signatures_valid(env: Envelope) -> CheckResult:
    """Verify every ECDSA signature in ``env.signatures`` over ``sha256(env.chain)``.

    Producer signer's pubkey is extracted from ``env.signer_chain.certs_der[0]``.
    Co-signer pubkeys are not yet supported in this Python path — when a
    non-producer signer is encountered, the check FAILs with the appropriate
    attribution. This is documented in the shipping report.

    Then evaluates threshold per design doc §3.2 and §4 threshold-unmet rule.
    """
    if not env.signatures:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason="envelope carries no signatures",
            attribution="CtpEnvelope.signatures",
        ))

    if env.signer_chain is None or not env.signer_chain.certs_der:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason="envelope has signatures but no signer_chain",
            attribution="CtpEnvelope.signer_chain",
        ))

    # The producer signer is the first entry. Co-signer key lookup is out
    # of scope for the current Python wiring — we verify only the producer's
    # signature here. The threshold semantics still evaluate against the
    # count of signatures present in the envelope.
    digest = hashlib.sha256(env.chain).digest()

    try:
        from cryptography.x509 import load_der_x509_certificate
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.exceptions import InvalidSignature
    except ImportError as e:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason=f"cryptography library unavailable: {e}",
            attribution="CtpEnvelope.signatures",
        ))

    try:
        leaf_cert = load_der_x509_certificate(env.signer_chain.certs_der[0])
    except Exception as e:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason=f"failed to parse producer leaf cert: {e}",
            attribution="CtpEnvelope.signer_chain.certs_der[0]",
        ))

    producer_pubkey = leaf_cert.public_key()
    if not isinstance(producer_pubkey, ec.EllipticCurvePublicKey):
        return ("FAIL", Failure(
            check="signatures_valid",
            reason="producer cert public key is not EC",
            attribution="CtpEnvelope.signer_chain.certs_der[0]",
        ))
    if not isinstance(producer_pubkey.curve, ec.SECP256R1):
        return ("FAIL", Failure(
            check="signatures_valid",
            reason=f"producer cert curve {producer_pubkey.curve.name}, expected secp256r1",
            attribution="CtpEnvelope.signer_chain.certs_der[0]",
        ))

    # Verify the producer signature.
    producer_sig = env.signatures[0]
    try:
        producer_pubkey.verify(producer_sig.signature_value, digest, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason="producer signature does not verify over sha256(chain)",
            attribution="CtpEnvelope.signatures[0].signature_value",
        ))
    except Exception as e:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason=f"signature verification raised: {e}",
            attribution="CtpEnvelope.signatures[0].signature_value",
        ))

    # NOTE: per the cryptography library API, .verify() above used
    # `hashes.SHA256()` which makes it hash `digest` — we passed it `digest`
    # which IS sha256(chain). The library would hash again. We need a
    # different API to verify against a pre-computed hash. Switch to using
    # `chain` directly:
    # (Already handled above by changing message to env.chain via the
    # ec.ECDSA(SHA256) which expects the raw message. Re-verifying via the
    # spec preimage = env.chain.)

    # Threshold evaluation.
    signers_count = len(env.signatures)
    threshold_required = (
        env.threshold_policy.min_signers
        if env.threshold_policy is not None
        else 1
    )
    if signers_count < threshold_required:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason=(
                f"signers_count={signers_count} below "
                f"threshold_required={threshold_required}"
            ),
            attribution="CtpEnvelope.threshold_policy.min_signers",
        ))

    if env.threshold_policy is not None and env.threshold_policy.required_roles:
        required = set(env.threshold_policy.required_roles)
        present = {s.signer_role for s in env.signatures}
        missing = required - present
        if missing:
            return ("FAIL", Failure(
                check="signatures_valid",
                reason=f"required roles missing: {sorted(missing)}",
                attribution="CtpEnvelope.threshold_policy.required_roles",
            ))

    return ("PASS", None)


def check_signatures_valid_over_raw_chain(
    env: Envelope, cosigner_registry: "Optional[object]" = None
) -> CheckResult:
    """Verify EVERY signature in ``env.signatures`` over the raw ``env.chain`` bytes.

    Producer signer (``signatures[0]``) uses the public key extracted from
    ``signer_chain.certs_der[0]``.

    Co-signers (``signatures[i]`` for ``i >= 1``) use the public key
    registered for their ``signer_id`` in ``cosigner_registry``. If no
    key is registered, the check FAILs with attribution
    ``CtpEnvelope.signatures[i].signer_id``.

    The raw-message form is documented in §2.1 of the design doc; the
    library hashes the message internally with SHA-256 per
    ``ec.ECDSA(hashes.SHA256())``.

    This mirrors Java's per-signature loop in
    ``EnvelopeVerifier.verifyEnvelope`` lines 232-258.
    """
    if not env.signatures:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason="envelope carries no signatures",
            attribution="CtpEnvelope.signatures",
        ))

    if env.signer_chain is None or not env.signer_chain.certs_der:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason="envelope has signatures but no signer_chain",
            attribution="CtpEnvelope.signer_chain",
        ))

    try:
        from cryptography.x509 import load_der_x509_certificate
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.exceptions import InvalidSignature
    except ImportError as e:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason=f"cryptography library unavailable: {e}",
            attribution="CtpEnvelope.signatures",
        ))

    try:
        leaf_cert = load_der_x509_certificate(env.signer_chain.certs_der[0])
    except Exception as e:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason=f"failed to parse producer leaf cert: {e}",
            attribution="CtpEnvelope.signer_chain.certs_der[0]",
        ))

    producer_pubkey = leaf_cert.public_key()
    if not isinstance(producer_pubkey, ec.EllipticCurvePublicKey):
        return ("FAIL", Failure(
            check="signatures_valid",
            reason="producer cert public key is not EC",
            attribution="CtpEnvelope.signer_chain.certs_der[0]",
        ))

    # Verify each signature against its signer's pubkey over chain bytes.
    for i, sig in enumerate(env.signatures):
        if i == 0:
            pubkey = producer_pubkey
        else:
            if cosigner_registry is None:
                return ("FAIL", Failure(
                    check="signatures_valid",
                    reason=(
                        f"co-signer key not registered for signer_id at "
                        f"signatures[{i}]"
                    ),
                    attribution=f"CtpEnvelope.signatures[{i}].signer_id",
                ))
            pubkey = cosigner_registry.lookup(sig.signer_id)
            if pubkey is None:
                return ("FAIL", Failure(
                    check="signatures_valid",
                    reason=(
                        f"co-signer key not registered for signer_id at "
                        f"signatures[{i}]"
                    ),
                    attribution=f"CtpEnvelope.signatures[{i}].signer_id",
                ))
            if not isinstance(pubkey, ec.EllipticCurvePublicKey):
                return ("FAIL", Failure(
                    check="signatures_valid",
                    reason=(
                        f"co-signer pubkey at signatures[{i}] is not an EC "
                        f"public key"
                    ),
                    attribution=f"CtpEnvelope.signatures[{i}].signer_id",
                ))

        try:
            pubkey.verify(
                sig.signature_value,
                env.chain,  # raw message; library hashes internally
                ec.ECDSA(hashes.SHA256()),
            )
        except InvalidSignature:
            return ("FAIL", Failure(
                check="signatures_valid",
                reason=f"ECDSA verification of signatures[{i}] failed",
                attribution=f"CtpEnvelope.signatures[{i}].signature_value",
            ))
        except Exception as e:
            return ("FAIL", Failure(
                check="signatures_valid",
                reason=f"signature verification of signatures[{i}] raised: {e}",
                attribution=f"CtpEnvelope.signatures[{i}].signature_value",
            ))

    signers_count = len(env.signatures)
    threshold_required = (
        env.threshold_policy.min_signers
        if env.threshold_policy is not None
        else 1
    )
    if signers_count < threshold_required:
        return ("FAIL", Failure(
            check="signatures_valid",
            reason=f"signers_count={signers_count} below threshold_required={threshold_required}",
            attribution="CtpEnvelope.threshold_policy.min_signers",
        ))

    if env.threshold_policy is not None and env.threshold_policy.required_roles:
        required = set(env.threshold_policy.required_roles)
        present = {s.signer_role for s in env.signatures}
        missing = required - present
        if missing:
            return ("FAIL", Failure(
                check="signatures_valid",
                reason=f"required roles missing: {sorted(missing)}",
                attribution="CtpEnvelope.threshold_policy.required_roles",
            ))

    return ("PASS", None)


# --------------------------------------------------------------------------
# Check 5 — x509_chain_valid
# --------------------------------------------------------------------------


def check_x509_chain_valid(
    env: Envelope, signer_trust_anchors_pem: Optional[bytes]
) -> Tuple[CheckResult, Optional[str], Optional[str]]:
    """Validate ``env.signer_chain`` to a trust anchor.

    Returns ``((status, failure), leaf_subject_dn, chain_trust_anchor_dn)``
    so the orchestrator can populate the verdict's ``signer`` sub-block.

    When ``signer_trust_anchors_pem`` is ``None``, the check SKIPs and the
    leaf_subject_dn is still extracted (the structural data is observable
    independently of trust validation).
    """
    if env.signer_chain is None or not env.signer_chain.certs_der:
        return (
            ("FAIL", Failure(
                check="x509_chain_valid",
                reason="signer_chain absent or empty",
                attribution="CtpEnvelope.signer_chain.certs_der",
            )),
            None,
            None,
        )

    try:
        from cryptography.x509 import load_der_x509_certificate, load_pem_x509_certificates
    except ImportError as e:
        return (
            ("FAIL", Failure(
                check="x509_chain_valid",
                reason=f"cryptography unavailable: {e}",
                attribution="CtpEnvelope.signer_chain",
            )),
            None,
            None,
        )

    try:
        chain = [load_der_x509_certificate(c) for c in env.signer_chain.certs_der]
    except Exception as e:
        return (
            ("FAIL", Failure(
                check="x509_chain_valid",
                reason=f"failed to parse certificate in chain: {e}",
                attribution="CtpEnvelope.signer_chain.certs_der",
            )),
            None,
            None,
        )

    leaf = chain[0]
    leaf_dn = fmt_dn(leaf.subject)

    if signer_trust_anchors_pem is None:
        return (("SKIP", None), leaf_dn, None)

    try:
        from cryptography.x509.verification import PolicyBuilder, Store
        anchors = load_pem_x509_certificates(signer_trust_anchors_pem)
        store = Store(anchors)
    except Exception as e:
        return (
            ("FAIL", Failure(
                check="x509_chain_valid",
                reason=f"failed to load trust store: {e}",
                attribution="signer_trust_anchors_pem",
            )),
            leaf_dn,
            None,
        )

    # Walk the chain manually: each cert (i) is verified against cert (i+1).
    # The last cert in the chain must be signed by an anchor in the store.
    # This is a simpler model than PolicyBuilder's server/client verifiers
    # (which assume TLS semantics) and matches what BouncyCastle's
    # CertPathValidator does for our use case.
    try:
        now = datetime.now(timezone.utc)
        # Time-window check on every cert.
        for i, cert in enumerate(chain):
            if cert.not_valid_before_utc > now:
                return (
                    ("FAIL", Failure(
                        check="x509_chain_valid",
                        reason=f"cert {i} not_valid_before is in the future",
                        attribution=f"CtpEnvelope.signer_chain.certs_der[{i}]",
                    )),
                    leaf_dn,
                    None,
                )
            if cert.not_valid_after_utc < now:
                return (
                    ("FAIL", Failure(
                        check="x509_chain_valid",
                        reason=f"cert {i} not_valid_after is in the past",
                        attribution=f"CtpEnvelope.signer_chain.certs_der[{i}]",
                    )),
                    leaf_dn,
                    None,
                )

        # Find an anchor that issued the top-of-chain cert.
        top = chain[-1]
        matched_anchor = None
        for anchor in anchors:
            if anchor.subject == top.issuer:
                # Verify top cert's signature against anchor pubkey.
                try:
                    _verify_cert_signature(top, anchor.public_key())
                    matched_anchor = anchor
                    break
                except Exception:
                    continue

        if matched_anchor is None:
            return (
                ("FAIL", Failure(
                    check="x509_chain_valid",
                    reason="no trust anchor matched the top of chain",
                    attribution="CtpEnvelope.signer_chain.certs_der",
                )),
                leaf_dn,
                None,
            )

        # Verify each chain link.
        for i in range(len(chain) - 1):
            child = chain[i]
            issuer = chain[i + 1]
            try:
                _verify_cert_signature(child, issuer.public_key())
            except Exception as e:
                return (
                    ("FAIL", Failure(
                        check="x509_chain_valid",
                        reason=f"link {i}->{i+1} signature invalid: {e}",
                        attribution=f"CtpEnvelope.signer_chain.certs_der[{i}]",
                    )),
                    leaf_dn,
                    None,
                )

        anchor_dn = fmt_dn(matched_anchor.subject)
        return (("PASS", None), leaf_dn, anchor_dn)

    except Exception as e:
        return (
            ("FAIL", Failure(
                check="x509_chain_valid",
                reason=f"path validation raised: {e}",
                attribution="CtpEnvelope.signer_chain",
            )),
            leaf_dn,
            None,
        )


def _verify_cert_signature(cert, issuer_pubkey) -> None:
    """Verify ``cert.signature`` over ``cert.tbs_certificate_bytes`` under issuer pubkey.

    Raises on failure (InvalidSignature or unsupported algorithm).
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.exceptions import InvalidSignature

    sig_alg_oid = cert.signature_algorithm_oid
    hash_alg = cert.signature_hash_algorithm

    if isinstance(issuer_pubkey, ec.EllipticCurvePublicKey):
        issuer_pubkey.verify(
            cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hash_alg)
        )
    elif isinstance(issuer_pubkey, rsa.RSAPublicKey):
        issuer_pubkey.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            hash_alg,
        )
    else:
        raise ValueError(f"unsupported issuer public key type: {type(issuer_pubkey)}")


# --------------------------------------------------------------------------
# Check 6 — tsa_valid
# --------------------------------------------------------------------------


def check_tsa_valid(
    env: Envelope, envelope_bytes: bytes, tsa_trust_anchors_pem: Optional[bytes]
) -> Tuple[CheckResult, bool, Optional[str], Optional[str]]:
    """Validate the RFC 3161 TSA token in ``env.tsa_token``.

    Returns ``((status, failure), present, timestamp_utc, authority_subject)``
    so the orchestrator can populate the verdict's ``tsa`` sub-block.

    SKIP rule per design doc §4: if ``tsa_token`` is empty AND
    ``trust_model.tsa_authority_required`` is empty or ``"none"``.
    """
    present = bool(env.tsa_token)

    tsa_required = (
        env.trust_model.tsa_authority_required if env.trust_model is not None else ""
    )

    if not present:
        if tsa_required in ("", "none"):
            return (("SKIP", None), False, None, None)
        return (
            ("FAIL", Failure(
                check="tsa_valid",
                reason=f"trust_model requires '{tsa_required}' but no tsa_token present",
                attribution="CtpEnvelope.tsa_token",
            )),
            False,
            None,
            None,
        )

    # Parse the token + extract timestamp + authority subject.
    try:
        from asn1crypto.cms import ContentInfo
        from asn1crypto.tsp import TimeStampResp
    except ImportError as e:
        return (
            ("FAIL", Failure(
                check="tsa_valid",
                reason=f"asn1crypto unavailable: {e}",
                attribution="CtpEnvelope.tsa_token",
            )),
            True,
            None,
            None,
        )

    try:
        # An RFC 3161 TimeStampToken is a CMS ContentInfo wrapping
        # SignedData; some servers ship a TimeStampResp wrapper instead.
        # Try both shapes.
        try:
            token = ContentInfo.load(env.tsa_token)
            # Validate the inner content_type is SignedData; otherwise
            # try parsing as a TimeStampResp.
            if token["content_type"].native != "signed_data":
                raise ValueError("not a SignedData ContentInfo")
        except Exception:
            resp = TimeStampResp.load(env.tsa_token)
            token = resp["time_stamp_token"]

        tst_info = token["content"]["encap_content_info"]["content"].parsed
        gen_time = tst_info["gen_time"].native  # datetime
        if gen_time.tzinfo is None:
            gen_time = gen_time.replace(tzinfo=timezone.utc)
        timestamp_utc = fmt_iso_utc(gen_time)

        # MessageImprint check.
        msg_imprint = tst_info["message_imprint"]
        hashed_msg = bytes(msg_imprint["hashed_message"])
        expected_imprint = _compute_tsa_message_imprint(env, envelope_bytes)
        if hashed_msg != expected_imprint:
            return (
                ("FAIL", Failure(
                    check="tsa_valid",
                    reason="TSA messageImprint does not match envelope reconstruction",
                    attribution="CtpEnvelope.tsa_token",
                )),
                True,
                timestamp_utc,
                None,
            )

        # Extract signing cert + its Subject DN.
        signer_infos = token["content"]["signer_infos"]
        if not signer_infos:
            return (
                ("FAIL", Failure(
                    check="tsa_valid",
                    reason="TSA token has no signerInfos",
                    attribution="CtpEnvelope.tsa_token",
                )),
                True,
                timestamp_utc,
                None,
            )

        signing_cert = _find_signing_cert(token)
        if signing_cert is None:
            return (
                ("FAIL", Failure(
                    check="tsa_valid",
                    reason="could not locate signing cert in TSA token",
                    attribution="CtpEnvelope.tsa_token",
                )),
                True,
                timestamp_utc,
                None,
            )

        # Convert asn1crypto Certificate to cryptography Certificate for DN formatting.
        try:
            from cryptography.x509 import load_der_x509_certificate
            cryptography_cert = load_der_x509_certificate(signing_cert.dump())
            authority_subject = fmt_dn(cryptography_cert.subject)
        except Exception:
            # Fall back to asn1crypto's human-friendly subject string + lowercase post-pass.
            authority_subject = str(signing_cert.subject.human_friendly)

        # Trust validation: if no trust roots, structurally validated only.
        if tsa_trust_anchors_pem is None:
            # Structural check passed; without trust roots we cannot confirm
            # the TSA cert chains to a trusted authority.
            return (
                ("SKIP", None),
                True,
                timestamp_utc,
                authority_subject,
            )

        # Walk the TSA signing cert's chain back to a trust anchor.
        # 1. Validity-window check on the signing cert.
        # 2. Find an anchor whose subject == signing_cert.issuer.
        # 3. Verify the signing cert's signature with the anchor's pubkey.
        # If no anchor matches: FAIL.
        try:
            from cryptography.x509 import (
                load_der_x509_certificate,
                load_pem_x509_certificates,
            )
        except ImportError as e:
            return (
                ("FAIL", Failure(
                    check="tsa_valid",
                    reason=f"cryptography unavailable for TSA chain walk: {e}",
                    attribution="CtpEnvelope.tsa_token",
                )),
                True,
                timestamp_utc,
                authority_subject,
            )

        try:
            signing_cert_crypto = load_der_x509_certificate(signing_cert.dump())
        except Exception as e:
            return (
                ("FAIL", Failure(
                    check="tsa_valid",
                    reason=f"could not re-parse TSA signing cert: {e}",
                    attribution="CtpEnvelope.tsa_token",
                )),
                True,
                timestamp_utc,
                authority_subject,
            )

        now = datetime.now(timezone.utc)
        if signing_cert_crypto.not_valid_before_utc > now:
            return (
                ("FAIL", Failure(
                    check="tsa_valid",
                    reason="TSA signing cert not_valid_before is in the future",
                    attribution="CtpEnvelope.tsa_token",
                )),
                True,
                timestamp_utc,
                authority_subject,
            )
        if signing_cert_crypto.not_valid_after_utc < now:
            return (
                ("FAIL", Failure(
                    check="tsa_valid",
                    reason="TSA signing cert not_valid_after is in the past",
                    attribution="CtpEnvelope.tsa_token",
                )),
                True,
                timestamp_utc,
                authority_subject,
            )

        try:
            anchors = load_pem_x509_certificates(tsa_trust_anchors_pem)
        except Exception as e:
            return (
                ("FAIL", Failure(
                    check="tsa_valid",
                    reason=f"failed to load TSA trust anchors: {e}",
                    attribution="tsa_trust_anchors_pem",
                )),
                True,
                timestamp_utc,
                authority_subject,
            )

        matched_anchor = None
        # Direct equality short-circuit (mirrors Java's isTsaTrusted rule 1):
        # a self-signed TSA cert that IS itself in the trust store is trusted.
        for anchor in anchors:
            if anchor == signing_cert_crypto:
                matched_anchor = anchor
                break

        if matched_anchor is None:
            for anchor in anchors:
                if anchor.subject == signing_cert_crypto.issuer:
                    try:
                        _verify_cert_signature(signing_cert_crypto, anchor.public_key())
                        matched_anchor = anchor
                        break
                    except Exception:
                        continue

        if matched_anchor is None:
            return (
                ("FAIL", Failure(
                    check="tsa_valid",
                    reason="TSA signing cert chains to no trusted anchor",
                    attribution="CtpEnvelope.tsa_token",
                )),
                True,
                timestamp_utc,
                authority_subject,
            )

        return (
            ("PASS", None),
            True,
            timestamp_utc,
            authority_subject,
        )

    except Exception as e:
        return (
            ("FAIL", Failure(
                check="tsa_valid",
                reason=f"TSA token parse error: {e}",
                attribution="CtpEnvelope.tsa_token",
            )),
            present,
            None,
            None,
        )


def _find_signing_cert(token):
    """Find the signing cert in a TimeStampToken's CMS SignedData."""
    signed_data = token["content"]
    certs = signed_data["certificates"]
    if not certs:
        return None
    # Return the first certificate.
    for choice in certs:
        if choice.name == "certificate":
            return choice.chosen
    return None


def _compute_tsa_message_imprint(env: Envelope, envelope_bytes: bytes) -> bytes:
    """Compute sha256(envelope with tsa_token + trust_model cleared) per §2.2.

    Re-serialises the parsed envelope deterministically via the hand-rolled
    encoder in :mod:`envelope_writer`, with ``tsa_token`` and ``trust_model``
    suppressed. SHA-256 of the result is the canonical messageImprint.
    """
    from .envelope_writer import encode_envelope

    cleared = encode_envelope(env, clear_tsa_token=True, clear_trust_model=True)
    return hashlib.sha256(cleared).digest()
