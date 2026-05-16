# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Hand-rolled proto3 encoder for ``CtpEnvelope`` — companion to envelope_reader.

Used only for the TSA messageImprint reconstruction path described in
design doc §2.2: clear ``tsa_token`` + ``trust_model`` from a parsed
envelope, deterministic-serialise, SHA-256 the result, compare with
the token's MessageImprint.

Emits fields in tag-number order (1..8), skipping empty/default
values per proto3 canonical-serialisation rules:

* Empty bytes / empty string → field omitted.
* Default integer (0) → field omitted.
* Empty repeated → field absent (no zero-length entry).
* Empty message (all sub-fields default) → field omitted.

This matches Java's ``CodedOutputStream.useDeterministicSerialization()``
output byte-for-byte for the envelope shape we care about.
"""

from __future__ import annotations

from .envelope_reader import (
    CertificateChain,
    Envelope,
    Signature,
    ThresholdPolicy,
    TrustModel,
)


def _varint(n: int) -> bytes:
    """Encode an unsigned integer as a proto-style varint."""
    if n < 0:
        # uint32/uint64 negative serialisation — proto3 zigzag is for sint*.
        # Treat as unsigned with two's complement extension to 64 bits.
        n &= (1 << 64) - 1
    out = bytearray()
    while n > 0x7F:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n & 0x7F)
    return bytes(out)


def _tag(field_number: int, wire_type: int) -> bytes:
    return _varint((field_number << 3) | wire_type)


def _length_delimited(field_number: int, payload: bytes) -> bytes:
    if not payload:
        return b""
    return _tag(field_number, 2) + _varint(len(payload)) + payload


def _varint_field(field_number: int, value: int) -> bytes:
    if value == 0:
        return b""
    return _tag(field_number, 0) + _varint(value)


def _string_field(field_number: int, value: str) -> bytes:
    if not value:
        return b""
    return _length_delimited(field_number, value.encode("utf-8"))


def _bytes_field(field_number: int, value: bytes) -> bytes:
    if not value:
        return b""
    return _length_delimited(field_number, value)


def encode_signature(sig: Signature) -> bytes:
    out = b""
    out += _bytes_field(1, sig.signer_id)
    out += _bytes_field(2, sig.signature_value)
    out += _string_field(3, sig.signer_role)
    out += _varint_field(4, sig.signed_at_hlc)
    return out


def encode_threshold_policy(policy: ThresholdPolicy) -> bytes:
    out = b""
    out += _varint_field(1, policy.min_signers)
    for role in policy.required_roles:
        if role:
            out += _string_field(2, role)
    return out


def encode_certificate_chain(chain: CertificateChain) -> bytes:
    out = b""
    for cert_der in chain.certs_der:
        if cert_der:
            out += _bytes_field(1, cert_der)
    return out


def encode_trust_model(tm: TrustModel) -> bytes:
    out = b""
    out += _string_field(1, tm.tsa_authority_required)
    out += _string_field(2, tm.x509_trust_level)
    return out


def _is_threshold_policy_empty(p: ThresholdPolicy) -> bool:
    return p.min_signers == 0 and not p.required_roles


def _is_certificate_chain_empty(c: CertificateChain) -> bool:
    return not c.certs_der


def _is_trust_model_empty(tm: TrustModel) -> bool:
    return not tm.tsa_authority_required and not tm.x509_trust_level


def encode_envelope(env: Envelope, clear_tsa_token: bool = False, clear_trust_model: bool = False) -> bytes:
    """Encode an ``Envelope`` to its canonical proto3 bytes.

    ``clear_tsa_token`` / ``clear_trust_model``: when ``True``, the
    corresponding field is treated as default (omitted) regardless of
    the envelope's parsed value. Used by the TSA messageImprint
    reconstruction path per design doc §2.2.
    """
    out = b""
    out += _bytes_field(1, env.magic)
    out += _varint_field(2, env.format_version)
    out += _bytes_field(3, env.chain)
    for sig in env.signatures:
        out += _length_delimited(4, encode_signature(sig))
    if env.threshold_policy is not None and not _is_threshold_policy_empty(env.threshold_policy):
        out += _length_delimited(5, encode_threshold_policy(env.threshold_policy))
    if env.signer_chain is not None and not _is_certificate_chain_empty(env.signer_chain):
        out += _length_delimited(6, encode_certificate_chain(env.signer_chain))
    if not clear_tsa_token:
        out += _bytes_field(7, env.tsa_token)
    if not clear_trust_model and env.trust_model is not None and not _is_trust_model_empty(env.trust_model):
        out += _length_delimited(8, encode_trust_model(env.trust_model))
    return out
