# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0.

"""Slice C Phase C1 — hand-crafted CtpEnvelope wire-format round-trip tests."""

from __future__ import annotations

import pytest

from carvetrace_verify.envelope.envelope_reader import (
    CertificateChain,
    Envelope,
    EnvelopeParseError,
    Signature,
    ThresholdPolicy,
    TrustModel,
    decode_envelope,
    encode_envelope,
    envelope_without_tsa_and_trust_model,
)


def _build_envelope(*, with_tsa: bool = False, with_threshold: bool = False, with_trust: bool = False) -> Envelope:
    sigs = (
        Signature(
            signer_id=b"\xde\xad\xbe\xef",
            signature_value=b"\x30\x44\x02\x20",
            signer_role="producer",
            signed_at_hlc=1700000000_000,
        ),
    )
    return Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=b"\x01\x02\x03",
        signatures=sigs,
        threshold_policy=ThresholdPolicy(min_signers=1, required_roles=("producer",))
        if with_threshold
        else None,
        signer_chain=CertificateChain(certs_der=(b"\xaa\xbb", b"\xcc\xdd")),
        tsa_token=b"\xff\xee" if with_tsa else b"",
        trust_model=TrustModel(tsa_authority_required="rfc3161-only") if with_trust else None,
    )


def test_round_trip_minimal():
    env = _build_envelope()
    decoded = decode_envelope(encode_envelope(env))
    assert decoded == env


def test_round_trip_with_tsa_and_trust_model():
    env = _build_envelope(with_tsa=True, with_trust=True, with_threshold=True)
    decoded = decode_envelope(encode_envelope(env))
    assert decoded == env


def test_round_trip_two_signatures():
    env = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=b"\x99",
        signatures=(
            Signature(signer_id=b"\x01", signature_value=b"\x02", signer_role="producer", signed_at_hlc=1),
            Signature(signer_id=b"\x03", signature_value=b"\x04", signer_role="auditor", signed_at_hlc=2),
        ),
        signer_chain=CertificateChain(certs_der=(b"\xaa",)),
    )
    decoded = decode_envelope(encode_envelope(env))
    assert decoded == env
    assert len(decoded.signatures) == 2
    assert decoded.signatures[1].signer_role == "auditor"


def test_envelope_without_tsa_and_trust_model_clears_fields():
    env = _build_envelope(with_tsa=True, with_trust=True)
    cleared = envelope_without_tsa_and_trust_model(env)
    assert cleared.tsa_token == b""
    assert cleared.trust_model is None
    # Roundtrip: encoding the cleared envelope must produce the same bytes as
    # if we had originally built it without TSA / trust_model.
    pristine = _build_envelope()
    assert encode_envelope(cleared) == encode_envelope(pristine)


def test_decode_rejects_truncated_buffer():
    # tag for field 3 (chain), wire type 2, length-prefix says 5 but we have 2 bytes
    bad = bytes([0x1A, 5, 0x01, 0x02])
    with pytest.raises(EnvelopeParseError):
        decode_envelope(bad)


def test_decode_rejects_unknown_field_number():
    # Field 99, wire type 0 (varint), value 1 — outside the schema.
    # Tag = (99 << 3) | 0 = 792, which exceeds one byte and must be encoded
    # as a multi-byte varint: 792 -> [0x98, 0x06].
    bad = bytes([0x98, 0x06, 1])
    with pytest.raises(EnvelopeParseError) as exc:
        decode_envelope(bad)
    assert "field number 99" in str(exc.value)


def test_decode_rejects_wrong_wire_type_for_chain():
    # Field 3 (chain) should be length-delimited; emit as varint to trip wire-type guard.
    bad = bytes([(3 << 3) | 0, 7])
    with pytest.raises(EnvelopeParseError):
        decode_envelope(bad)


def test_signature_dataclass_default_values():
    sig = Signature()
    assert sig.signer_id == b""
    assert sig.signer_role == ""
    assert sig.signed_at_hlc == 0


def test_threshold_policy_required_roles_preserves_order():
    tp = ThresholdPolicy(min_signers=3, required_roles=("producer", "auditor", "regulator"))
    raw = b""
    # exercise via envelope round-trip
    env = Envelope(threshold_policy=tp, signer_chain=CertificateChain(certs_der=(b"x",)))
    decoded = decode_envelope(encode_envelope(env))
    assert decoded.threshold_policy is not None
    assert decoded.threshold_policy.required_roles == ("producer", "auditor", "regulator")


def test_trust_model_present_empty_distinct_from_absent():
    # An "explicitly present" TrustModel with default strings serialises to a
    # zero-length length-delimited entry (tag 0x42, length 0). Decoder must
    # surface that as TrustModel(..., "") and not None.
    env_present_empty = Envelope(
        magic=b"CTP1",
        format_version=2,
        chain=b"x",
        trust_model=TrustModel(),  # explicitly present
    )
    decoded = decode_envelope(encode_envelope(env_present_empty))
    assert decoded.trust_model == TrustModel()
    # Whereas an absent trust_model encodes nothing for tag 8.
    env_absent = Envelope(magic=b"CTP1", format_version=2, chain=b"x", trust_model=None)
    decoded_absent = decode_envelope(encode_envelope(env_absent))
    assert decoded_absent.trust_model is None
