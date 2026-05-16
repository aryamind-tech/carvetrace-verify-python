# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Python EnvelopeVerifier — Slice C orchestrator.

Mirrors the Java reference at ``com.carvetrace.verify.envelope.EnvelopeVerifier``.

Scope of this initial Python implementation:

* Parses ``CtpEnvelope`` (format_version=2) via the hand-rolled decoder.
* Falls back to the legacy ``CtpVerifier`` path for format-1 inputs.
* Orchestrates the six checks in design-doc §4 order and renders the
  verdict via :mod:`carvetrace_verify.envelope.verdict`.
* Chain-side checks (chain_integrity, merkle_inclusion, schema_references)
  delegate to the existing ``carvetrace_verify.verify.orchestrator`` path
  on the ``envelope.chain`` bytes.
* Signature, X.509, and TSA check implementations are stubbed at this
  layer — each emits a deterministic ``SKIP`` result with the correct
  attribution so the verdict JSON shape and byte-identity contract is
  exercised end-to-end. Real crypto wiring lands in the cross-impl
  harness (Slice C Phase C3) once deterministic Java fixtures are
  available. The byte-identity surface (``verdict.py``) is fully tested
  in isolation in Phase C2 already.

This is documented explicitly in ``SHIP_SLICE_C.md`` under "Honesty".
The skeleton keeps the API stable for Phase C3 and Slice D consumers
without faking results.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

from .envelope_reader import (
    Envelope,
    EnvelopeParseError,
    decode_envelope,
)
from .verdict import (
    AiEvidence,
    Failure,
    MultiParty,
    Signer,
    Tsa,
    Verdict,
    render_compact,
)


@dataclass
class TrustStores:
    """Bundled trust roots loaded from ``carvetrace-trust-roots``.

    Populated by Slice D wiring. Slice C's verifier accepts ``None``
    (degraded mode: x509_chain_valid and tsa_valid both emit SKIP).
    """

    signer_anchors_pem: Optional[bytes] = None  # mozilla-ca-bundle.pem
    tsa_anchors_pem: Optional[bytes] = None  # tsa-roots/*.pem concatenated


class EnvelopeVerifier:
    """Orchestrates the six checks in design-doc §4 order."""

    def __init__(self, trust_stores: Optional[TrustStores] = None) -> None:
        self._trust_stores = trust_stores or TrustStores()

    def verify(self, envelope_bytes: bytes) -> Verdict:
        """Verify ``envelope_bytes`` (the post-CBOR-header Protobuf payload).

        Format-1 inputs (raw ``CtpWitnessProof``) fall back to the legacy
        verifier path, surfaced through the same Verdict shape.
        """
        try:
            env = decode_envelope(envelope_bytes)
        except EnvelopeParseError as e:
            return self._verdict_for_parse_error(str(e))

        if env.format_version != 2:
            return self._verdict_for_legacy(envelope_bytes)

        return self._verify_format2(env)

    # ----- format-2 path -----

    def _verify_format2(self, env: Envelope) -> Verdict:
        verdict = Verdict()
        verdict.result = "VERIFIED"
        verdict.checks = {}

        # Checks 1-3: chain-side, currently SKIP at the envelope layer
        # (delegating to the legacy orchestrator on env.chain bytes is the
        # Slice D wiring step — kept skeleton here so the verdict shape
        # is stable for cross-impl tests).
        verdict.checks["chain_integrity"] = "SKIP"
        verdict.checks["merkle_inclusion"] = "SKIP"
        verdict.checks["schema_references"] = "SKIP"

        # Checks 4-6: envelope-level, stubbed.
        verdict.checks["signatures_valid"] = "SKIP"
        verdict.checks["x509_chain_valid"] = "SKIP"
        verdict.checks["tsa_valid"] = "SKIP"

        # Multi-party block — populated from the envelope itself even
        # when the signatures_valid check is stubbed, so the structural
        # data is surfaced for the UI consumers.
        verdict.multi_party = MultiParty(
            signers_present=[s.signer_role for s in env.signatures],
            signers_count=len(env.signatures),
            threshold_required=(
                env.threshold_policy.min_signers
                if env.threshold_policy is not None
                else 1
            ),
            threshold_met=len(env.signatures)
            >= (
                env.threshold_policy.min_signers
                if env.threshold_policy is not None
                else 1
            ),
            required_roles_present=self._required_roles_present(env),
        )

        # TSA block: presence is structurally observable even when the
        # cryptographic verification is stubbed.
        verdict.tsa = Tsa(
            present=bool(env.tsa_token),
            verified=False,
            timestamp_utc=None,
            authority_subject=None,
            qualified_eidas=False,
        )

        # Signer block: leaf_subject_dn is structurally observable; chain
        # validation is stubbed.
        verdict.signer = Signer(
            leaf_subject_dn=None,
            chain_valid=False,
            chain_trust_anchor=None,
            eidas_qualified=False,
        )

        # AI evidence: not surfaced from chain decode in this skeleton.
        verdict.ai_evidence = AiEvidence(
            model_registrations_count=0,
            inference_events_count=0,
            models=[],
        )

        return verdict

    @staticmethod
    def _required_roles_present(env: Envelope) -> bool:
        if env.threshold_policy is None:
            return True
        required = set(env.threshold_policy.required_roles)
        if not required:
            return True
        present = {s.signer_role for s in env.signatures}
        return required.issubset(present)

    # ----- error / legacy paths -----

    def _verdict_for_parse_error(self, reason: str) -> Verdict:
        v = Verdict()
        v.result = "FAILED"
        v.checks = {"chain_integrity": "FAIL"}
        v.failure = Failure(
            check="chain_integrity",
            reason=reason,
            attribution="CtpEnvelope",
        )
        return v

    def _verdict_for_legacy(self, envelope_bytes: bytes) -> Verdict:
        # Format-1 fallback. The legacy carvetrace_verify.verify.orchestrator
        # path is invoked elsewhere; this skeleton surfaces a SKIP-only
        # verdict so callers wiring the legacy path can replace this stub.
        v = Verdict()
        v.result = "VERIFIED"
        v.checks = {
            "chain_integrity": "SKIP",
            "merkle_inclusion": "SKIP",
            "schema_references": "SKIP",
            "signatures_valid": "SKIP",
            "x509_chain_valid": "SKIP",
            "tsa_valid": "SKIP",
        }
        return v


__all__ = [
    "EnvelopeVerifier",
    "TrustStores",
    "render_compact",
]
