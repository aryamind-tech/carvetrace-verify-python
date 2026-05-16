# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Verdict POJO + JSON renderer — Python side of the cross-impl byte-identity contract.

Pairs with the Java reference at
``com.carvetrace.verify.envelope.Verdict`` and ``VerdictJsonRenderer``.

Layout mirrors the Java POJO field-for-field. Fields that are absent in
the verdict (e.g. ``tsa.timestamp_utc`` when ``tsa.present == false``)
are emitted as ``None`` in the dataclass and stripped before JSON
serialisation — the resulting JSON object simply omits them, per design
doc §3.5: "null is never emitted; the field is absent from the JSON
object".

JSON serialisation rules (§3.5):

* Field order: alphabetical at every nesting level. Achieved with
  ``json.dumps(sort_keys=True)``.
* Compact mode: ``separators=(",", ":")`` — no whitespace.
* UTF-8 encoding. No BOM. No trailing newline.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, List, Optional


@dataclass
class Failure:
    check: str
    reason: str
    attribution: str


@dataclass
class Tsa:
    present: bool = False
    verified: bool = False
    timestamp_utc: Optional[str] = None
    authority_subject: Optional[str] = None
    qualified_eidas: bool = False


@dataclass
class Signer:
    leaf_subject_dn: Optional[str] = None
    chain_valid: bool = False
    chain_trust_anchor: Optional[str] = None
    eidas_qualified: bool = False


@dataclass
class MultiParty:
    signers_present: List[str] = field(default_factory=list)
    signers_count: int = 0
    threshold_required: int = 1
    threshold_met: bool = True
    required_roles_present: bool = True


@dataclass
class AiModel:
    model_id: Optional[str] = None
    model_hash_hex: Optional[str] = None
    framework: Optional[str] = None
    registered_at_utc: Optional[str] = None


@dataclass
class AiEvidence:
    model_registrations_count: int = 0
    inference_events_count: int = 0
    models: List[AiModel] = field(default_factory=list)


@dataclass
class Verdict:
    """Top-level verdict POJO. Mirrors com.carvetrace.verify.envelope.Verdict."""

    result: str = "VERIFIED"  # "VERIFIED" | "FAILED" | "WARNINGS"
    checks: dict = field(default_factory=dict)  # insertion-ordered name -> "PASS"/"FAIL"/"SKIP"
    tsa: Optional[Tsa] = None
    signer: Optional[Signer] = None
    multi_party: Optional[MultiParty] = None
    ai_evidence: Optional[AiEvidence] = None
    failure: Optional[Failure] = None


# --------------------------------------------------------------------------
# Tree building + JSON rendering
# --------------------------------------------------------------------------


def _build_tree(v: Verdict) -> dict:
    """Build the cross-impl-canonical dict tree from a Verdict.

    Mirrors Java's VerdictJsonRenderer#buildTree byte-for-byte:
    same field omission rules, same key set, same shape.
    """
    root: dict[str, Any] = {"verdict": v.result, "checks": dict(v.checks)}

    if v.tsa is not None:
        tsa: dict[str, Any] = {
            "present": v.tsa.present,
            "verified": v.tsa.verified,
            "qualified_eidas": v.tsa.qualified_eidas,
        }
        if v.tsa.present:
            if v.tsa.timestamp_utc is not None:
                tsa["timestamp_utc"] = v.tsa.timestamp_utc
            if v.tsa.authority_subject is not None:
                tsa["authority_subject"] = v.tsa.authority_subject
        root["tsa"] = tsa

    if v.signer is not None:
        signer: dict[str, Any] = {
            "chain_valid": v.signer.chain_valid,
            "eidas_qualified": v.signer.eidas_qualified,
        }
        if v.signer.leaf_subject_dn is not None:
            signer["leaf_subject_dn"] = v.signer.leaf_subject_dn
        if v.signer.chain_valid and v.signer.chain_trust_anchor is not None:
            signer["chain_trust_anchor"] = v.signer.chain_trust_anchor
        root["signer"] = signer

    if v.multi_party is not None:
        root["multi_party"] = {
            "signers_present": list(v.multi_party.signers_present),
            "signers_count": v.multi_party.signers_count,
            "threshold_required": v.multi_party.threshold_required,
            "threshold_met": v.multi_party.threshold_met,
            "required_roles_present": v.multi_party.required_roles_present,
        }

    if v.ai_evidence is not None:
        ai: dict[str, Any] = {
            "model_registrations_count": v.ai_evidence.model_registrations_count,
            "inference_events_count": v.ai_evidence.inference_events_count,
        }
        if v.ai_evidence.models:
            mods = []
            for m in v.ai_evidence.models:
                mn: dict[str, Any] = {}
                if m.framework is not None:
                    mn["framework"] = m.framework
                if m.model_hash_hex is not None:
                    mn["model_hash_hex"] = m.model_hash_hex
                if m.model_id is not None:
                    mn["model_id"] = m.model_id
                if m.registered_at_utc is not None:
                    mn["registered_at_utc"] = m.registered_at_utc
                mods.append(mn)
            ai["models"] = mods
        root["ai_evidence"] = ai

    if v.failure is not None:
        root["failure"] = {
            "check": v.failure.check,
            "reason": v.failure.reason,
            "attribution": v.failure.attribution,
        }

    return root


def render_compact(verdict: Verdict) -> str:
    """Render the verdict to compact JSON. Cross-impl byte-identity target."""
    return json.dumps(_build_tree(verdict), sort_keys=True, separators=(",", ":"))


def render_pretty(verdict: Verdict) -> str:
    """Render the verdict to 2-space indented JSON. UI-only — NOT byte-identical."""
    return json.dumps(_build_tree(verdict), sort_keys=True, indent=2)
