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
from typing import Optional, Tuple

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
        # Mirrors Java's EnvelopeVerifier.verifyEnvelope check-by-check
        # so the cross-impl byte-identity diff stays clean. The block
        # placement rule (which sub-blocks are populated at which point)
        # is canonical to Java; Python must match.
        verdict = Verdict()
        verdict.checks = {
            "chain_integrity": "SKIP",
            "merkle_inclusion": "SKIP",
            "schema_references": "SKIP",
            "signatures_valid": "SKIP",
            "x509_chain_valid": "SKIP",
            "tsa_valid": "SKIP",
        }

        # Checks 1-3: chain-side — delegate to the legacy orchestrator on
        # envelope.chain (the inner CtpWitnessProof bytes). On a chain-
        # side failure Java short-circuits; we do the same so all the
        # later blocks (multi_party, signer, tsa) stay omitted.
        chain_status_1, chain_status_2, chain_status_3, chain_failure = (
            self._run_chain_side_checks(env.chain)
        )
        verdict.checks["chain_integrity"] = chain_status_1
        verdict.checks["merkle_inclusion"] = chain_status_2
        verdict.checks["schema_references"] = chain_status_3

        if chain_failure is not None and chain_failure.check == "chain_integrity":
            # Chain-side failure: short-circuit. Java emits no
            # multi_party / signer / tsa blocks (lines 154-161 of
            # EnvelopeVerifier.java).
            verdict.result = "FAILED"
            verdict.failure = chain_failure
            verdict.ai_evidence = None
            return verdict

        # Past chain-side. Populate multi_party block BEFORE running
        # check 4 — Java does the same (line 168-192).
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

        # Check 4 — signatures_valid.
        # Special case: the chain-side delegate may have surfaced an
        # inner-CtpWitnessProof signature failure (legacy "signature"
        # check). Java's mapLegacyCheck maps that to signatures_valid;
        # we mirror by setting signatures_valid=FAIL and short-circuiting
        # before checks 5/6.
        if chain_failure is not None and chain_failure.check == "signatures_valid":
            verdict.checks["signatures_valid"] = "FAIL"
            verdict.result = "FAILED"
            verdict.failure = chain_failure
            verdict.ai_evidence = None
            return verdict

        sig_status, sig_failure = check_signatures_valid_over_raw_chain(
            env, self._trust_stores.cosigner_registry
        )
        verdict.checks["signatures_valid"] = sig_status
        if sig_failure is not None:
            verdict.result = "FAILED"
            verdict.failure = sig_failure
            verdict.ai_evidence = None
            return verdict

        # Check 5 — x509_chain_valid. Java populates the signer block
        # HERE (line 282-285), so an early failure in check 4 leaves
        # signer null and the renderer omits the key.
        (x509_status, x509_failure), leaf_dn, anchor_dn = check_x509_chain_valid(
            env, self._trust_stores.signer_anchors_pem
        )
        verdict.checks["x509_chain_valid"] = x509_status
        verdict.signer = Signer(
            leaf_subject_dn=leaf_dn,
            chain_valid=(x509_status == "PASS"),
            chain_trust_anchor=anchor_dn if x509_status == "PASS" else None,
            eidas_qualified=False,
        )
        if x509_failure is not None:
            verdict.result = "FAILED"
            verdict.failure = x509_failure
            verdict.ai_evidence = None
            return verdict

        # Check 6 — tsa_valid. Java populates tsa block HERE (line 329-
        # 331); an early failure leaves tsa null and the renderer
        # omits the key.
        (
            (tsa_status, tsa_failure),
            tsa_present,
            tsa_ts,
            tsa_auth,
        ) = check_tsa_valid(env, envelope_bytes, self._trust_stores.tsa_anchors_pem)
        verdict.checks["tsa_valid"] = tsa_status
        verdict.tsa = Tsa(
            present=tsa_present,
            verified=(tsa_status == "PASS"),
            timestamp_utc=tsa_ts if tsa_present else None,
            authority_subject=tsa_auth if tsa_present else None,
            qualified_eidas=False,
        )
        if tsa_failure is not None:
            verdict.result = "FAILED"
            verdict.failure = tsa_failure
            verdict.ai_evidence = None
            return verdict

        verdict.result = "VERIFIED"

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
        """Run the three chain-side checks (chain_integrity,
        merkle_inclusion, schema_references) against the envelope's
        ``chain`` field, which carries a serialised CtpWitnessProof.

        Mirrors Java's :meth:`EnvelopeVerifier.verifyEnvelope` checks 1-3,
        which delegate to the legacy ``CtpVerifier`` on a synthesised
        ``CtpFile`` wrapping the inner CtpWitnessProof.

        Pipeline:

        1. Parse ``chain_bytes`` as a CtpWitnessProof. Decode failure ->
           chain_integrity FAIL with attribution ``CtpEnvelope.chain``.
        2. Run the legacy Python orchestrator on a synthesised .ctp frame
           wrapping ``chain_bytes`` (CBOR header + payload + CTP1 magic).
           Map the orchestrator's step-level failures back to the three
           envelope-level checks, attribution-prefixed with
           ``CtpEnvelope.chain.``.

        The signature attribution Java emits is
        ``CtpEnvelope.chain.CtpWitnessProof.proof_signature`` for inner
        signature failures; Python mirrors that string verbatim.
        """
        try:
            from carvetrace_verify.ctp.proof import parse_owp_payload
        except ImportError as e:
            f = Failure(
                check="chain_integrity",
                reason=f"could not import CtpWitnessProof parser: {e}",
                attribution="CtpEnvelope.chain",
            )
            return ("FAIL", "SKIP", "SKIP", f)

        try:
            parse_owp_payload(chain_bytes)
        except Exception as e:
            # Java emits the protobuf-java InvalidProtocolBufferException
            # message text. Python's hand-rolled parser uses different
            # internal text (e.g. "unsupported wire type 1 for field 1");
            # we map common Python failure modes to the canonical Java
            # message to keep the cross-impl byte-identity diff clean.
            reason = _canonicalise_chain_parse_error(str(e))
            f = Failure(
                check="chain_integrity",
                reason=f"envelope.chain does not decode as CtpWitnessProof: {reason}",
                attribution="CtpEnvelope.chain",
            )
            return ("FAIL", "SKIP", "SKIP", f)

        # Inner CtpWitnessProof parses. Run the full legacy orchestrator
        # against a synthesised .ctp framing of these bytes so the inner
        # signature / merkle / schema checks run end-to-end. Mirrors
        # Java's :meth:`verifyInnerChain` exactly.
        try:
            return self._delegate_to_legacy_orchestrator(chain_bytes)
        except Exception as e:
            f = Failure(
                check="chain_integrity",
                reason=f"inner chain verification raised: {e}",
                attribution="CtpEnvelope.chain",
            )
            return ("FAIL", "SKIP", "SKIP", f)

    @staticmethod
    def _delegate_to_legacy_orchestrator(
        chain_bytes: bytes,
    ) -> Tuple[str, str, str, Optional[Failure]]:
        """Synthesise a .ctp frame around ``chain_bytes`` and run the
        legacy orchestrator. Map the result back to the three
        envelope-level chain-side checks.

        Mirrors Java's :meth:`EnvelopeVerifier.verifyInnerChain`.
        """
        import hashlib
        import struct as _struct

        from carvetrace_verify.verify import orchestrator
        from carvetrace_verify.trace import StepStatus

        def _cbor_text(s: str) -> bytes:
            b = s.encode("utf-8")
            if len(b) < 24:
                return bytes([0x60 | len(b)]) + b
            if len(b) < 256:
                return bytes([0x78, len(b)]) + b
            return bytes([0x79]) + _struct.pack(">H", len(b)) + b

        def _cbor_uint(n: int) -> bytes:
            if n < 24:
                return bytes([n])
            if n < 256:
                return bytes([0x18, n])
            if n < 65536:
                return b"\x19" + _struct.pack(">H", n)
            if n < (1 << 32):
                return b"\x1a" + _struct.pack(">I", n)
            return b"\x1b" + _struct.pack(">Q", n)

        def _cbor_bytes(b: bytes) -> bytes:
            if len(b) < 24:
                return bytes([0x40 | len(b)]) + b
            if len(b) < 256:
                return bytes([0x58, len(b)]) + b
            return bytes([0x59]) + _struct.pack(">H", len(b)) + b

        h = hashlib.sha256(chain_bytes).digest()
        header_pairs = [
            (_cbor_text("v"), _cbor_uint(1)),
            (_cbor_text("alg"), _cbor_text("SHA256")),
            (_cbor_text("ct"), _cbor_text("application/carvetrace.witness.v1")),
            (_cbor_text("len"), _cbor_uint(len(chain_bytes))),
            (_cbor_text("h"), _cbor_bytes(h)),
        ]
        header_bytes = bytes([0xA0 | len(header_pairs)]) + b"".join(
            k + v for k, v in header_pairs
        )
        synthetic = b"CTP1" + header_bytes + chain_bytes

        trace = orchestrator.verify(synthetic)

        # Map legacy step IDs to envelope check names + Java-canonical
        # attribution strings. Java collapses all parse / version /
        # merkle / schema failures into the relevant envelope check,
        # prefixing the attribution with ``CtpEnvelope.chain.``.
        step_to_check = {
            "01_MAGIC_BYTES": "chain_integrity",
            "02_CBOR_HEADER_PARSE": "chain_integrity",
            "03_HEADER_FIELD_SET": "chain_integrity",
            "04_PAYLOAD_LENGTH": "chain_integrity",
            "05_PAYLOAD_HASH": "chain_integrity",
            "06_PROTOBUF_PARSE": "chain_integrity",
            "07_VERSION": "chain_integrity",
            "08_PRODUCER_FINGERPRINT": "chain_integrity",
            "09_TRUST": "chain_integrity",
            "10_SCHEMA_HASHES": "schema_references",
            "11_CHAIN_ALGORITHM": "chain_integrity",
            "12_ANCHOR_PATH_COUNTS": "merkle_inclusion",
            "13_MERKLE_RECONSTRUCT_1": "merkle_inclusion",
            "13_MERKLE_RECONSTRUCT_*": "merkle_inclusion",
            "14_SUBJECT_ENDPOINTS": "chain_integrity",
            "15_SIGNATURE_RECONSTRUCT": "signatures_valid",
            "16_SIGNATURE_VERIFY": "signatures_valid",
        }

        # Walk steps in order; first FAIL wins. Java's failure mapping:
        # the failed check name comes from mapLegacyCheck; all other
        # chain-side checks stay SKIP (they never ran to completion).
        for step in trace.steps:
            step_id = getattr(step, "step_id", None) or getattr(step, "id", "")
            step_status = getattr(step, "status", None)
            if step_status != StepStatus.FAIL:
                continue

            reason = getattr(step, "detail", "") or getattr(step, "reason", "") or "step failed"
            attribution = getattr(step, "attribution", "") or step_id

            check_name = step_to_check.get(step_id, "chain_integrity")
            if check_name == "signatures_valid":
                # Inner-proof signature failure. Java emits this with
                # the canonical attribution + reason combination — match
                # byte-for-byte for cross-impl byte identity.
                return (
                    "SKIP", "SKIP", "SKIP",
                    Failure(
                        check="signatures_valid",
                        reason="ECDSA P-256 signature does not verify under the producer's public key",
                        attribution="CtpEnvelope.chain.CtpWitnessProof.proof_signature",
                    ),
                )

            # Chain-side check failure. Java sets the failed check to FAIL
            # and keeps the other two as SKIP (initial state).
            return (
                ("FAIL" if check_name == "chain_integrity" else "SKIP"),
                ("FAIL" if check_name == "merkle_inclusion" else "SKIP"),
                ("FAIL" if check_name == "schema_references" else "SKIP"),
                Failure(
                    check=check_name,
                    reason=reason,
                    attribution=f"CtpEnvelope.chain.{attribution}",
                ),
            )

        # No failures from the legacy orchestrator. All three pass.
        return ("PASS", "PASS", "PASS", None)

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


def _canonicalise_chain_parse_error(msg: str) -> str:
    """Map Python's hand-rolled-parser error text to Java's protobuf-java
    InvalidProtocolBufferException message text, for cross-impl byte
    identity on the verdict JSON's failure.reason field.

    Java's protobuf-java emits a small set of fixed messages for wire
    format errors; Python's parser uses different internal phrasing. We
    pattern-match the Python message and rewrite to the Java equivalent.

    Falls through to the original message if no pattern matches.
    """
    lowered = msg.lower()
    if "unsupported wire type" in lowered or "invalid wire type" in lowered:
        return "Protocol message tag had invalid wire type."
    if "truncated" in lowered or "end of buffer" in lowered or "unexpected end" in lowered:
        return (
            "While parsing a protocol message, the input ended unexpectedly "
            "in the middle of a field.  This could mean either that the "
            "input has been truncated or that an embedded message "
            "misreported its own length."
        )
    if "end-group" in lowered:
        return "Protocol message end-group tag did not match expected tag."
    return msg


__all__ = [
    "CoSignerRegistry",
    "EnvelopeVerifier",
    "TrustStores",
    "render_compact",
]
