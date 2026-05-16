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

"""Hand-rolled proto3 decoder for ``CtpEnvelope`` (Slice C Phase C1).

Mirrors the byte-level style of :mod:`carvetrace_verify.ctp.proto_reader` /
:mod:`carvetrace_verify.ctp.proof`. We re-use ``proto_reader.iter_fields`` for
the wire-format walk and decode :class:`Envelope` and its sub-messages by hand,
field-tag by field-tag. No ``protobuf`` library is imported.

Field numbers track ``carvetrace-protocol/src/main/proto/ctp_envelope.proto``:

  CtpEnvelope:
      1 bytes   magic
      2 uint32  format_version
      3 bytes   chain
      4 repeated Signature signatures
      5 ThresholdPolicy threshold_policy
      6 CertificateChain signer_chain
      7 bytes   tsa_token
      8 TrustModel trust_model

  Signature:
      1 bytes  signer_id
      2 bytes  signature_value
      3 string signer_role
      4 uint64 signed_at_hlc

  ThresholdPolicy:
      1 uint32          min_signers
      2 repeated string required_roles

  CertificateChain:
      1 repeated bytes certs_der

  TrustModel:
      1 string tsa_authority_required
      2 string x509_trust_level

Per the design doc the Java producer emits deterministic Protobuf bytes (fields
in tag order, no unknown fields). The decoder accepts both deterministic and
non-deterministic encodings (out-of-order fields, repeated fields interleaved)
to be robust against alternative producers; unknown field numbers raise
:class:`EnvelopeParseError`.
"""

from __future__ import annotations

import dataclasses
from typing import List

from ..ctp import proto_reader as pr


class EnvelopeParseError(ValueError):
    """Raised on malformed ``CtpEnvelope`` bytes (proto wire error, unknown
    field, wire-type mismatch, etc.). Carries a descriptive message so the
    verifier's failure-attribution surface can point at the field that
    misbehaved.
    """


# ---------------------------------------------------------------------------
# Dataclasses — mirror the proto messages 1:1.
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Signature:
    """One ECDSA-P256 signature over the envelope's ``chain`` bytes."""

    signer_id: bytes = b""
    signature_value: bytes = b""
    signer_role: str = ""
    signed_at_hlc: int = 0


@dataclasses.dataclass(frozen=True)
class ThresholdPolicy:
    """K-of-N policy. ``min_signers`` is interpreted by the verifier; the
    presence of this object distinguishes "policy unset" (None outside this
    dataclass) from "policy explicitly set to default-zero values"."""

    min_signers: int = 0
    required_roles: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class CertificateChain:
    """X.509 leaf-first DER chain."""

    certs_der: tuple[bytes, ...] = ()


@dataclasses.dataclass(frozen=True)
class TrustModel:
    """Producer-declared trust expectations."""

    tsa_authority_required: str = ""
    x509_trust_level: str = ""


@dataclasses.dataclass(frozen=True)
class Envelope:
    """Top-level ``CtpEnvelope`` payload (format_version=2).

    ``has_threshold_policy`` / ``has_trust_model`` distinguish "field absent
    from wire" (None semantics) from "field present with default values"
    (object equal to default-constructed). This matters for the §4 threshold
    semantics: an absent ``threshold_policy`` means "1 signer required, no
    role constraints"; a present-but-zeroed one is a producer defect
    (verifier surfaces a FAIL).
    """

    magic: bytes = b""
    format_version: int = 0
    chain: bytes = b""
    signatures: tuple[Signature, ...] = ()
    threshold_policy: ThresholdPolicy | None = None
    signer_chain: CertificateChain = CertificateChain()
    tsa_token: bytes = b""
    trust_model: TrustModel | None = None


# ---------------------------------------------------------------------------
# Decoder — public entry point.
# ---------------------------------------------------------------------------


def decode_envelope(buf: bytes) -> Envelope:
    """Decode a serialised ``CtpEnvelope`` to an :class:`Envelope` dataclass.

    Raises :class:`EnvelopeParseError` on:
      * wire-format error (bubbled up from :class:`pr.ProtoError`)
      * unknown field number (proto3 forward-compat says strip; we reject
        because the design doc fixes the schema and the cross-impl harness
        relies on the producer emitting *exactly* fields 1..8)
      * wire-type mismatch on a known field
      * any sub-message decode error
    """
    try:
        return _decode_envelope(buf)
    except pr.ProtoError as e:
        raise EnvelopeParseError(f"CtpEnvelope wire-format error: {e}") from e


def _decode_envelope(buf: bytes) -> Envelope:
    magic = b""
    format_version = 0
    chain = b""
    signatures: List[Signature] = []
    threshold_policy: ThresholdPolicy | None = None
    signer_chain = CertificateChain()
    tsa_token = b""
    trust_model: TrustModel | None = None

    for fnum, wt, val, _, _ in pr.iter_fields(buf):
        if fnum == 1 and wt == pr.WIRE_LEN_DELIMITED:
            magic = val
        elif fnum == 2 and wt == pr.WIRE_VARINT:
            v, _ = pr.read_varint(val, 0)
            format_version = v & 0xFFFFFFFF
        elif fnum == 3 and wt == pr.WIRE_LEN_DELIMITED:
            chain = val
        elif fnum == 4 and wt == pr.WIRE_LEN_DELIMITED:
            signatures.append(_decode_signature(val))
        elif fnum == 5 and wt == pr.WIRE_LEN_DELIMITED:
            threshold_policy = _decode_threshold_policy(val)
        elif fnum == 6 and wt == pr.WIRE_LEN_DELIMITED:
            signer_chain = _decode_certificate_chain(val)
        elif fnum == 7 and wt == pr.WIRE_LEN_DELIMITED:
            tsa_token = val
        elif fnum == 8 and wt == pr.WIRE_LEN_DELIMITED:
            trust_model = _decode_trust_model(val)
        else:
            raise EnvelopeParseError(
                f"CtpEnvelope: unsupported field number {fnum} (wire_type={wt})"
            )

    return Envelope(
        magic=magic,
        format_version=format_version,
        chain=chain,
        signatures=tuple(signatures),
        threshold_policy=threshold_policy,
        signer_chain=signer_chain,
        tsa_token=tsa_token,
        trust_model=trust_model,
    )


def _decode_signature(raw: bytes) -> Signature:
    signer_id = b""
    signature_value = b""
    signer_role = ""
    signed_at_hlc = 0
    for fnum, wt, val, _, _ in pr.iter_fields(raw):
        if fnum == 1 and wt == pr.WIRE_LEN_DELIMITED:
            signer_id = val
        elif fnum == 2 and wt == pr.WIRE_LEN_DELIMITED:
            signature_value = val
        elif fnum == 3 and wt == pr.WIRE_LEN_DELIMITED:
            signer_role = pr.read_string(val)
        elif fnum == 4 and wt == pr.WIRE_VARINT:
            v, _ = pr.read_varint(val, 0)
            # uint64 — keep as-is; varint_to_int64 would wrap, which is wrong
            # for an unsigned HLC counter.
            signed_at_hlc = v
        else:
            raise EnvelopeParseError(
                f"Signature: unsupported field number {fnum} (wire_type={wt})"
            )
    return Signature(signer_id, signature_value, signer_role, signed_at_hlc)


def _decode_threshold_policy(raw: bytes) -> ThresholdPolicy:
    min_signers = 0
    required_roles: List[str] = []
    for fnum, wt, val, _, _ in pr.iter_fields(raw):
        if fnum == 1 and wt == pr.WIRE_VARINT:
            v, _ = pr.read_varint(val, 0)
            min_signers = v & 0xFFFFFFFF
        elif fnum == 2 and wt == pr.WIRE_LEN_DELIMITED:
            required_roles.append(pr.read_string(val))
        else:
            raise EnvelopeParseError(
                f"ThresholdPolicy: unsupported field number {fnum} (wire_type={wt})"
            )
    return ThresholdPolicy(min_signers=min_signers, required_roles=tuple(required_roles))


def _decode_certificate_chain(raw: bytes) -> CertificateChain:
    certs: List[bytes] = []
    for fnum, wt, val, _, _ in pr.iter_fields(raw):
        if fnum == 1 and wt == pr.WIRE_LEN_DELIMITED:
            certs.append(val)
        else:
            raise EnvelopeParseError(
                f"CertificateChain: unsupported field number {fnum} (wire_type={wt})"
            )
    return CertificateChain(certs_der=tuple(certs))


def _decode_trust_model(raw: bytes) -> TrustModel:
    tsa = ""
    x509 = ""
    for fnum, wt, val, _, _ in pr.iter_fields(raw):
        if fnum == 1 and wt == pr.WIRE_LEN_DELIMITED:
            tsa = pr.read_string(val)
        elif fnum == 2 and wt == pr.WIRE_LEN_DELIMITED:
            x509 = pr.read_string(val)
        else:
            raise EnvelopeParseError(
                f"TrustModel: unsupported field number {fnum} (wire_type={wt})"
            )
    return TrustModel(tsa_authority_required=tsa, x509_trust_level=x509)


# ---------------------------------------------------------------------------
# Encoder — deterministic proto3 serialisation. Needed to recompute the TSA
# messageImprint per design doc §2.2 (clear tsa_token + trust_model, serialise,
# SHA-256, compare to token).
# ---------------------------------------------------------------------------


def _encode_varint(value: int) -> bytes:
    """Encode an unsigned integer as a Protobuf varint."""
    if value < 0:
        # uint32/uint64 fields never have negative input; sign-extend to 10
        # bytes is reserved for int32/int64. We don't need that path for the
        # envelope fields we serialise.
        raise EnvelopeParseError(f"cannot encode negative varint {value}")
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value & 0x7F)
    return bytes(out)


def _encode_tag(field_number: int, wire_type: int) -> bytes:
    return _encode_varint((field_number << 3) | wire_type)


def _encode_len_delim(field_number: int, payload: bytes) -> bytes:
    return _encode_tag(field_number, pr.WIRE_LEN_DELIMITED) + _encode_varint(len(payload)) + payload


def _encode_varint_field(field_number: int, value: int) -> bytes:
    return _encode_tag(field_number, pr.WIRE_VARINT) + _encode_varint(value)


def _encode_signature(sig: Signature) -> bytes:
    out = bytearray()
    if sig.signer_id:
        out += _encode_len_delim(1, sig.signer_id)
    if sig.signature_value:
        out += _encode_len_delim(2, sig.signature_value)
    if sig.signer_role:
        out += _encode_len_delim(3, sig.signer_role.encode("utf-8"))
    if sig.signed_at_hlc:
        out += _encode_varint_field(4, sig.signed_at_hlc)
    return bytes(out)


def _encode_threshold_policy(tp: ThresholdPolicy) -> bytes:
    out = bytearray()
    if tp.min_signers:
        out += _encode_varint_field(1, tp.min_signers)
    for role in tp.required_roles:
        out += _encode_len_delim(2, role.encode("utf-8"))
    return bytes(out)


def _encode_certificate_chain(cc: CertificateChain) -> bytes:
    out = bytearray()
    for c in cc.certs_der:
        out += _encode_len_delim(1, c)
    return bytes(out)


def _encode_trust_model(tm: TrustModel) -> bytes:
    out = bytearray()
    if tm.tsa_authority_required:
        out += _encode_len_delim(1, tm.tsa_authority_required.encode("utf-8"))
    if tm.x509_trust_level:
        out += _encode_len_delim(2, tm.x509_trust_level.encode("utf-8"))
    return bytes(out)


def encode_envelope(env: Envelope) -> bytes:
    """Serialise an :class:`Envelope` to deterministic proto3 bytes.

    Field-order: monotonically increasing tag number, no skipped tags except
    for fields whose value is "empty" per proto3 default-value rules (empty
    bytes, zero varint, default sub-message). This matches Java's
    ``CodedOutputStream.useDeterministicSerialization()`` semantics over the
    schema in ``ctp_envelope.proto``.

    Note: a present-but-default ``threshold_policy`` / ``trust_model``
    (object instantiated but every field default) is emitted as a
    zero-length length-delimited entry. An absent (None) sub-message is not
    emitted at all. This matches the proto3 "default fields are not on the
    wire" rule for scalar fields, lifted to sub-messages for which the wire
    distinguishes "absent" from "present-empty".
    """
    out = bytearray()
    if env.magic:
        out += _encode_len_delim(1, env.magic)
    if env.format_version:
        out += _encode_varint_field(2, env.format_version)
    if env.chain:
        out += _encode_len_delim(3, env.chain)
    for sig in env.signatures:
        out += _encode_len_delim(4, _encode_signature(sig))
    if env.threshold_policy is not None:
        out += _encode_len_delim(5, _encode_threshold_policy(env.threshold_policy))
    if env.signer_chain.certs_der:
        out += _encode_len_delim(6, _encode_certificate_chain(env.signer_chain))
    if env.tsa_token:
        out += _encode_len_delim(7, env.tsa_token)
    if env.trust_model is not None:
        out += _encode_len_delim(8, _encode_trust_model(env.trust_model))
    return bytes(out)


def envelope_without_tsa_and_trust_model(env: Envelope) -> Envelope:
    """Per design doc §2.2: clear ``tsa_token`` and ``trust_model`` for TSA
    messageImprint reconstruction. The producer signs an envelope without
    these two fields, submits the hash to the TSA, then populates them in
    the final envelope — verifiers reverse the operation.

    The Java side uses ``CtpEnvelope.toBuilder().clearTsaToken().clearTrustModel()``
    which leaves ``tsa_token`` as empty bytes and ``trust_model`` as a
    default-constructed message (with optional sub-message semantics: cleared
    → field absent on the wire). To match deterministically we use
    ``trust_model=None`` so :func:`encode_envelope` omits the field entirely.
    """
    return dataclasses.replace(env, tsa_token=b"", trust_model=None)
