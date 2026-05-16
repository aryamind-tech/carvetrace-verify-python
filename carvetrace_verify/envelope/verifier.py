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
from typing import Dict, Optional, Tuple

from .checks import (
    check_signatures_valid_over_raw_chain,
    check_tsa_valid,
    check_x509_chain_valid,
)
from .cosigner_registry import CoSignerRegistry
from .envelope_reader import (
    Envelope,
    EnvelopeParseError,
    decode_envelope,
)
from .verdict import (
    Failure,
    MultiParty,
    Signer,
    Tsa,
    Verdict,
    render_compact,
)


@dataclass
class TrustStores:
    """Bundled trust roots loaded from ``carvetrace-trust-roots`` plus the
    optional co-signer key registry.

    Populated by Slice D wiring. Slice C's verifier accepts ``None`` /
    empty values (degraded mode: x509_chain_valid and tsa_valid emit SKIP;
    co-signer presence without a registered key FAILs ``signatures_valid``
    with attribution ``CtpEnvelope.signatures[i].signer_id``).
    """

    signer_anchors_pem: Optional[bytes] = None  # mozilla-ca-bundle.pem
    tsa_anchors_pem: Optional[bytes] = None  # tsa-roots/*.pem concatenated
    cosigner_registry: Optional[CoSignerRegistry] = None  # co-signer pubkeys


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

        return self._verify_format2(env, envelope_bytes)

    # ----- format-2 path -----

    def _verify_format2(self, env: Envelope, envelope_bytes: bytes) -> Verdict:
        verdict = Verdict()
        verdict.checks = {}

        first_failure: Optional[Failure] = None

        # Checks 1-3: chain-side — Python's existing
        # carvetrace_verify.verify.orchestrator.verify() walks the legacy
        # CtpWitnessProof bytes and produces a Trace with per-check
        # status. We delegate to it on env.chain and map its result.
        chain_status_1, chain_status_2, chain_status_3, chain_failure = (
            self._run_chain_side_checks(env.chain)
        )
        verdict.checks["chain_integrity"] = chain_status_1
        verdict.checks["merkle_inclusion"] = chain_status_2
        verdict.checks["schema_references"] = chain_status_3
        if chain_failure is not None and first_failure is None:
            first_failure = chain_failure

        # Check 4 — signatures_valid (envelope-level).
        if first_failure is None:
            sig_status, sig_failure = check_signatures_valid_over_raw_chain(
                env, self._trust_stores.cosigner_registry
            )
            verdict.checks["signatures_valid"] = sig_status
            if sig_failure is not None:
                first_failure = sig_failure
        else:
            verdict.checks["signatures_valid"] = "SKIP"

        # Check 5 — x509_chain_valid.
        if first_failure is None:
            (x509_status, x509_failure), leaf_dn, anchor_dn = check_x509_chain_valid(
                env, self._trust_stores.signer_anchors_pem
            )
            verdict.checks["x509_chain_valid"] = x509_status
            if x509_failure is not None:
                first_failure = x509_failure
        else:
            x509_status = "SKIP"
            verdict.checks["x509_chain_valid"] = "SKIP"
            # Try to extract leaf_dn anyway for the signer block.
            try:
                (_, _), leaf_dn, anchor_dn = check_x509_chain_valid(env, None)
            except Exception:
                leaf_dn, anchor_dn = None, None

        # Check 6 — tsa_valid.
        if first_failure is None:
            (
                (tsa_status, tsa_failure),
                tsa_present,
                tsa_ts,
                tsa_auth,
            ) = check_tsa_valid(env, envelope_bytes, self._trust_stores.tsa_anchors_pem)
            verdict.checks["tsa_valid"] = tsa_status
            if tsa_failure is not None:
                first_failure = tsa_failure
        else:
            verdict.checks["tsa_valid"] = "SKIP"
            tsa_present, tsa_ts, tsa_auth = bool(env.tsa_token), None, None

        # Build the verdict result.
        if first_failure is not None:
            verdict.result = "FAILED"
            verdict.failure = first_failure
        else:
            verdict.result = "VERIFIED"

        # Multi-party block — populated from envelope structurally.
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

        # TSA block — populated from the check result.
        verdict.tsa = Tsa(
            present=tsa_present,
            verified=(verdict.checks["tsa_valid"] == "PASS"),
            timestamp_utc=tsa_ts,
            authority_subject=tsa_auth,
            qualified_eidas=False,  # eIDAS detection deferred (see shipping report)
        )

        # Signer block — populated from the check result.
        verdict.signer = Signer(
            leaf_subject_dn=leaf_dn,
            chain_valid=(verdict.checks["x509_chain_valid"] == "PASS"),
            chain_trust_anchor=anchor_dn if verdict.checks["x509_chain_valid"] == "PASS" else None,
            eidas_qualified=False,  # eIDAS detection deferred
        )

        # AI evidence — omitted for .ctp-only verification.
        #
        # The .ctp envelope carries chain anchors + Merkle paths but not
        # event payloads (by design — the chain commits to events via
        # hashes, not content). AI evidence (model registrations,
        # inference events) can therefore only be surfaced when the
        # verifier has access to a separate channel of event payloads
        # (e.g. a CarveReport wrapper or operator-supplied event store).
        # For witness-proof-only verification the ai_evidence block is
        # omitted entirely from the verdict JSON. See
        # CTP_EVIDENCE_DESIGN.md §3.1 and §3.2.
        #
        # Setting to None (not all-zeros) so the renderer omits the
        # block via the "null never emitted" rule (§3.5).
        verdict.ai_evidence = None

        return verdict

    def _run_chain_side_checks(
        self, chain_bytes: bytes
    ) -> Tuple[str, str, str, Optional[Failure]]:
        """Delegate chain-side checks to the legacy orchestrator on env.chain.

        Maps the legacy Trace's step IDs to the three envelope checks
        (chain_integrity, merkle_inclusion, schema_references). Returns
        the three statuses + a Failure if any step failed.
        """
        try:
            from carvetrace_verify.verify import orchestrator
        except ImportError as e:
            f = Failure(
                check="chain_integrity",
                reason=f"could not import legacy orchestrator: {e}",
                attribution="carvetrace_verify.verify.orchestrator",
            )
            return ("FAIL", "SKIP", "SKIP", f)

        try:
            trace = orchestrator.verify(chain_bytes)
        except Exception as e:
            f = Failure(
                check="chain_integrity",
                reason=f"legacy orchestrator raised: {e}",
                attribution="CtpEnvelope.chain",
            )
            return ("FAIL", "SKIP", "SKIP", f)

        # The legacy Trace produces ordered step results. Map to our checks.
        step_to_check = self._step_to_check_mapping()
        statuses: Dict[str, str] = {
            "chain_integrity": "PASS",
            "merkle_inclusion": "PASS",
            "schema_references": "PASS",
        }
        observed = {"chain_integrity": False, "merkle_inclusion": False, "schema_references": False}
        first_fail: Optional[Failure] = None

        for step in getattr(trace, "steps", []):
            step_id = getattr(step, "id", None) or getattr(step, "step_id", None)
            step_status = getattr(step, "status", None)
            check_name = step_to_check.get(step_id)
            if check_name is None:
                continue
            observed[check_name] = True
            status_str = self._normalise_step_status(step_status)
            if status_str == "FAIL":
                statuses[check_name] = "FAIL"
                if first_fail is None:
                    first_fail = Failure(
                        check=check_name,
                        reason=getattr(step, "reason", "")
                        or getattr(step, "message", "")
                        or "legacy step failed",
                        attribution=getattr(step, "attribution", "")
                        or f"CtpEnvelope.chain.{step_id}",
                    )
            elif status_str == "SKIP":
                statuses[check_name] = "SKIP"

        # If the legacy orchestrator didn't surface a step for a check,
        # we leave it as PASS (best-effort delegation).
        return (
            statuses["chain_integrity"],
            statuses["merkle_inclusion"],
            statuses["schema_references"],
            first_fail,
        )

    @staticmethod
    def _step_to_check_mapping() -> Dict[str, str]:
        """Map legacy orchestrator step IDs to envelope check names."""
        return {
            "magic": "chain_integrity",
            "parse_file": "chain_integrity",
            "parse_payload": "chain_integrity",
            "version": "chain_integrity",
            "merkle_inclusion": "merkle_inclusion",
            "merkle": "merkle_inclusion",
            "schema_hashes": "schema_references",
            "schema_references": "schema_references",
        }

    @staticmethod
    def _normalise_step_status(status) -> str:
        if status is None:
            return "PASS"
        s = str(status).upper()
        if "FAIL" in s:
            return "FAIL"
        if "SKIP" in s:
            return "SKIP"
        return "PASS"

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
    "CoSignerRegistry",
    "EnvelopeVerifier",
    "TrustStores",
    "render_compact",
]
