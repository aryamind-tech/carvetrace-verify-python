# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Cross-impl byte-identity tests for Verdict JSON rendering.

Each ``expected`` string here must equal the Java reference renderer's
output byte-for-byte for the same verdict shape (see
``com.carvetrace.verify.envelope.VerdictJsonRendererTest``).
"""

from __future__ import annotations

from carvetrace_verify.envelope.verdict import (
    AiEvidence,
    AiModel,
    Failure,
    MultiParty,
    Signer,
    Tsa,
    Verdict,
    render_compact,
)


def test_minimal_verdict_serialises_with_alphabetical_keys():
    v = Verdict(result="VERIFIED", checks={"chain_integrity": "PASS"})
    out = render_compact(v)
    assert out == '{"checks":{"chain_integrity":"PASS"},"verdict":"VERIFIED"}'


def test_omits_optional_blocks_when_none():
    # No tsa/signer/multi_party/ai_evidence/failure — only verdict + checks.
    v = Verdict(
        result="VERIFIED",
        checks={"chain_integrity": "PASS", "merkle_inclusion": "PASS"},
    )
    out = render_compact(v)
    assert (
        out
        == '{"checks":{"chain_integrity":"PASS","merkle_inclusion":"PASS"},"verdict":"VERIFIED"}'
    )


def test_tsa_present_emits_timestamp_and_authority_subject():
    v = Verdict(
        result="VERIFIED",
        checks={"tsa_valid": "PASS"},
        tsa=Tsa(
            present=True,
            verified=True,
            timestamp_utc="2026-05-12T14:32:18Z",
            authority_subject="cn=DigiCert,o=DigiCert Inc,c=US",
            qualified_eidas=False,
        ),
    )
    out = render_compact(v)
    # Within "tsa" sub-object: alphabetically authority_subject < present <
    # qualified_eidas < timestamp_utc < verified.
    expected_tsa = (
        '"tsa":{'
        '"authority_subject":"cn=DigiCert,o=DigiCert Inc,c=US",'
        '"present":true,'
        '"qualified_eidas":false,'
        '"timestamp_utc":"2026-05-12T14:32:18Z",'
        '"verified":true'
        '}'
    )
    assert expected_tsa in out


def test_tsa_absent_omits_timestamp_and_authority_subject_keys():
    v = Verdict(
        result="VERIFIED",
        checks={"tsa_valid": "SKIP"},
        tsa=Tsa(present=False, verified=False, qualified_eidas=False),
    )
    out = render_compact(v)
    assert "timestamp_utc" not in out
    assert "authority_subject" not in out
    # The "present":false + "verified":false + "qualified_eidas":false
    # entries are still emitted.
    assert '"tsa":{"present":false,"qualified_eidas":false,"verified":false}' in out


def test_signer_chain_invalid_omits_trust_anchor():
    v = Verdict(
        result="FAILED",
        checks={"x509_chain_valid": "FAIL"},
        signer=Signer(
            leaf_subject_dn="cn=Aryamind SARL,o=Aryamind,c=MA",
            chain_valid=False,
            chain_trust_anchor=None,
            eidas_qualified=False,
        ),
        failure=Failure(
            check="x509_chain_valid",
            reason="leaf certificate expired",
            attribution="CtpEnvelope.signer_chain.certs_der[0]",
        ),
    )
    out = render_compact(v)
    assert "chain_trust_anchor" not in out


def test_multi_party_block_renders_with_alphabetical_keys():
    v = Verdict(
        result="VERIFIED",
        checks={"signatures_valid": "PASS"},
        multi_party=MultiParty(
            signers_present=["producer", "auditor"],
            signers_count=2,
            threshold_required=2,
            threshold_met=True,
            required_roles_present=True,
        ),
    )
    out = render_compact(v)
    expected = (
        '"multi_party":{'
        '"required_roles_present":true,'
        '"signers_count":2,'
        '"signers_present":["producer","auditor"],'
        '"threshold_met":true,'
        '"threshold_required":2'
        '}'
    )
    assert expected in out


def test_ai_evidence_omits_models_when_empty():
    v = Verdict(
        result="VERIFIED",
        checks={"chain_integrity": "PASS"},
        ai_evidence=AiEvidence(
            model_registrations_count=0,
            inference_events_count=0,
            models=[],
        ),
    )
    out = render_compact(v)
    assert '"ai_evidence":{"inference_events_count":0,"model_registrations_count":0}' in out
    assert '"models"' not in out


def test_ai_evidence_model_keys_alphabetical():
    v = Verdict(
        result="VERIFIED",
        checks={"chain_integrity": "PASS"},
        ai_evidence=AiEvidence(
            model_registrations_count=1,
            inference_events_count=42,
            models=[
                AiModel(
                    model_id="hr-scorer-v1.2",
                    model_hash_hex="918d0cd187a48848",
                    framework="huggingface",
                    registered_at_utc="2026-04-01T09:00:00Z",
                )
            ],
        ),
    )
    out = render_compact(v)
    expected_model = (
        '{'
        '"framework":"huggingface",'
        '"model_hash_hex":"918d0cd187a48848",'
        '"model_id":"hr-scorer-v1.2",'
        '"registered_at_utc":"2026-04-01T09:00:00Z"'
        '}'
    )
    assert expected_model in out


def test_failure_block_renders_with_alphabetical_keys():
    v = Verdict(
        result="FAILED",
        checks={"chain_integrity": "FAIL"},
        failure=Failure(
            check="chain_integrity",
            reason="parent hash mismatch at event 7",
            attribution="CtpWitnessProof.chain.events[7].parent_hash",
        ),
    )
    out = render_compact(v)
    expected = (
        '"failure":{'
        '"attribution":"CtpWitnessProof.chain.events[7].parent_hash",'
        '"check":"chain_integrity",'
        '"reason":"parent hash mismatch at event 7"'
        '}'
    )
    assert expected in out


def test_full_verdict_top_level_keys_alphabetical():
    # Verify the top-level key order is alphabetical: ai_evidence, checks,
    # multi_party, signer, tsa, verdict (no failure since result is VERIFIED).
    import json as _json

    v = Verdict(
        result="VERIFIED",
        checks={"chain_integrity": "PASS"},
        tsa=Tsa(present=False, verified=False, qualified_eidas=False),
        signer=Signer(
            leaf_subject_dn="cn=x",
            chain_valid=True,
            chain_trust_anchor="cn=root",
            eidas_qualified=False,
        ),
        multi_party=MultiParty(
            signers_present=["producer"],
            signers_count=1,
            threshold_required=1,
            threshold_met=True,
            required_roles_present=True,
        ),
        ai_evidence=AiEvidence(model_registrations_count=0, inference_events_count=0),
    )
    out = render_compact(v)
    parsed = _json.loads(out)
    keys = list(parsed.keys())
    # Round-tripping through json.loads on the rendered string preserves
    # insertion order; sort_keys=True ensures that order is alphabetical.
    assert keys == sorted(keys)
    assert keys == ["ai_evidence", "checks", "multi_party", "signer", "tsa", "verdict"]
