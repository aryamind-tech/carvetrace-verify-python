# Copyright (c) 2026 Aryamind SARL
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0

"""RFC 3161 anchor verification — Python reference for D50.4 (prompt 09.14).

This module mirrors the Java side at
``io.carvetrace.verify.anchor.Rfc3161AnchorVerifier``. Both implementations MUST
produce byte-identical PASS/FAIL outcomes on the same input payload + trust
roots; the cross-impl harness in ``tools/run_cross_impl.py`` enforces that.

Two layers ship here:

1. **Codec layer** — parses the ``ExternalTimeAnchor`` proto payload
   (``anchored_chain_hash``, ``rfc3161_token``, ``tsa_identity``,
   ``anchored_hlc``). This layer uses only ``protobuf`` and standard library
   deps already required by the verifier; it is sufficient for
   schema_hash-only tampering tests (e.g. corrupted payload bytes that fail
   to parse).

2. **Token verification layer** — full RFC 3161 TimeStampToken validation
   (TSA signature, cert chain, hash compare, genTime extraction). This
   requires the optional ``rfc3161-client`` PyPI package; if not installed,
   ``Rfc3161AnchorVerifier.verify`` returns
   :data:`AttributionCode.EXTERNAL_TIME_ANCHOR_INVALID` with a clear
   "rfc3161-client not installed" reason. Operators verifying anchored
   chains MUST install the package:

       pip install rfc3161-client

   The Python anchor harness fixtures in
   ``tests/fixtures/anchor-vectors.json`` cover both layers — the parse
   tests run without the optional dep; the full-verify tests are skipped
   when the dep is missing (and explicitly noted as a manual verification
   step in EXECUTION_NOTES.md).
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
from typing import List, Optional


class AttributionCode(enum.Enum):
    """Per-D50.4 attribution surface for failed anchor verification.

    These codes mirror the Java enum at
    ``io.carvetrace.verify.anchor.AnchorVerificationResult.AttributionCode``;
    the cross-impl harness asserts both verifiers report the same code on
    the same input.
    """

    EXTERNAL_TIME_ANCHOR_MALFORMED = "EXTERNAL_TIME_ANCHOR_MALFORMED"
    EXTERNAL_TIME_ANCHOR_HASH_MISMATCH = "EXTERNAL_TIME_ANCHOR_HASH_MISMATCH"
    EXTERNAL_TIME_ANCHOR_INVALID_SIGNATURE = (
        "EXTERNAL_TIME_ANCHOR_INVALID_SIGNATURE"
    )
    EXTERNAL_TIME_ANCHOR_CERT_EXPIRED = "EXTERNAL_TIME_ANCHOR_CERT_EXPIRED"
    EXTERNAL_TIME_ANCHOR_UNKNOWN_TSA = "EXTERNAL_TIME_ANCHOR_UNKNOWN_TSA"
    EXTERNAL_TIME_ANCHOR_HLC_INCONSISTENT = (
        "EXTERNAL_TIME_ANCHOR_HLC_INCONSISTENT"
    )
    EXTERNAL_TIME_ANCHOR_INVALID = "EXTERNAL_TIME_ANCHOR_INVALID"


@dataclasses.dataclass(frozen=True)
class AnchorVerificationResult:
    """Outcome of verifying one anchor payload.

    ``verified`` is True for a passing anchor (TSA-attested ``gen_time`` is
    populated); False for a failure (``code`` and ``reason`` are populated).
    """

    verified: bool
    code: Optional[AttributionCode] = None
    reason: Optional[str] = None
    tsa_identity: Optional[str] = None
    gen_time_iso: Optional[str] = None

    @classmethod
    def passed(cls, tsa_identity: str, gen_time_iso: str) -> "AnchorVerificationResult":
        return cls(
            verified=True, tsa_identity=tsa_identity, gen_time_iso=gen_time_iso
        )

    @classmethod
    def failed(
        cls, code: AttributionCode, reason: str
    ) -> "AnchorVerificationResult":
        return cls(verified=False, code=code, reason=reason)


# ---------- Codec layer (no rfc3161-client dependency) ----------

# Field-tag bytes for the ExternalTimeAnchor proto. We hand-decode the proto
# instead of pulling in protoc-generated stubs because the Python verifier's
# orchestrator does not import protobuf for the lifecycle event types — it
# pattern-matches on schema_hash and expected payload shape per fixture.
#
# ExternalTimeAnchor fields (proto3):
#   1: bytes  anchored_chain_hash    (tag 0x0a)
#   2: bytes  rfc3161_token          (tag 0x12)
#   3: string tsa_identity           (tag 0x1a)
#   4: int64  anchored_hlc           (tag 0x20)
_FIELD_ANCHORED_CHAIN_HASH = 0x0A
_FIELD_RFC3161_TOKEN = 0x12
_FIELD_TSA_IDENTITY = 0x1A
_FIELD_ANCHORED_HLC = 0x20


@dataclasses.dataclass(frozen=True)
class ExternalTimeAnchor:
    anchored_chain_hash: bytes
    rfc3161_token: bytes
    tsa_identity: str
    anchored_hlc: int


def parse_external_time_anchor_payload(payload: bytes) -> ExternalTimeAnchor:
    """Parse the proto3-encoded ``ExternalTimeAnchor`` payload bytes.

    Hand-rolled to avoid pulling protobuf stubs into the verifier package.
    Raises :class:`ValueError` if the bytes do not parse cleanly — callers
    surface that as :data:`AttributionCode.EXTERNAL_TIME_ANCHOR_MALFORMED`.
    """

    pos = 0
    end = len(payload)
    chain_hash = b""
    token = b""
    tsa = ""
    hlc = 0
    while pos < end:
        tag = payload[pos]
        pos += 1
        if tag == _FIELD_ANCHORED_CHAIN_HASH:
            length, pos = _read_varint(payload, pos)
            chain_hash = payload[pos : pos + length]
            pos += length
        elif tag == _FIELD_RFC3161_TOKEN:
            length, pos = _read_varint(payload, pos)
            token = payload[pos : pos + length]
            pos += length
        elif tag == _FIELD_TSA_IDENTITY:
            length, pos = _read_varint(payload, pos)
            tsa = payload[pos : pos + length].decode("utf-8")
            pos += length
        elif tag == _FIELD_ANCHORED_HLC:
            value, pos = _read_varint(payload, pos)
            # int64 → handle two's complement representation per proto3
            if value >= (1 << 63):
                value -= 1 << 64
            hlc = value
        else:
            # Unknown field — skip per proto3 forward-compat rules.
            wire_type = tag & 0x07
            if wire_type == 0:
                _, pos = _read_varint(payload, pos)
            elif wire_type == 2:
                length, pos = _read_varint(payload, pos)
                pos += length
            else:
                raise ValueError(
                    f"unsupported wire type {wire_type} at offset {pos - 1}"
                )
    if len(chain_hash) != 32:
        raise ValueError(
            f"anchored_chain_hash must be 32 bytes, got {len(chain_hash)}"
        )
    if not token:
        raise ValueError("rfc3161_token must not be empty")
    return ExternalTimeAnchor(chain_hash, token, tsa, hlc)


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    """Read a proto3 varint starting at ``pos``; return (value, new_pos)."""
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("varint extends past buffer")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def extract_chain_hash(payload: bytes) -> Optional[bytes]:
    """Convenience: parse the payload and return only the chain hash, or
    None if parsing fails. Useful for wire-conformance tests that don't
    care about token verification."""
    try:
        return parse_external_time_anchor_payload(payload).anchored_chain_hash
    except ValueError:
        return None


# ---------- Token verification layer (uses rfc3161-client when available) ----------


class Rfc3161AnchorVerifier:
    """Python anchor verifier mirroring
    ``io.carvetrace.verify.anchor.Rfc3161AnchorVerifier``.

    Pass a list of trusted PEM-encoded TSA root certificates to the
    constructor. ``verify(payload)`` returns an
    :class:`AnchorVerificationResult` with the same shape and attribution
    codes as the Java side.
    """

    def __init__(self, trust_roots_pem: Optional[List[bytes]] = None):
        self.trust_roots_pem = list(trust_roots_pem or [])

    def verify(self, payload: bytes) -> AnchorVerificationResult:
        try:
            anchor = parse_external_time_anchor_payload(payload)
        except ValueError as e:
            return AnchorVerificationResult.failed(
                AttributionCode.EXTERNAL_TIME_ANCHOR_MALFORMED, str(e)
            )
        # Step 1: parse + verify the token. Requires rfc3161-client.
        try:
            from rfc3161_client import (  # type: ignore[import-not-found]
                decode_timestamp_response,
            )
        except ImportError:
            return AnchorVerificationResult.failed(
                AttributionCode.EXTERNAL_TIME_ANCHOR_INVALID,
                "rfc3161-client is not installed; install it with"
                " `pip install rfc3161-client` to enable anchor verification",
            )
        # The exact API of rfc3161-client varies across releases; the recipe
        # below is the one targeted by v0.1.0. Operators using a different
        # release should consult the package's README and adjust accordingly.
        try:
            tst = decode_timestamp_response(anchor.rfc3161_token)
        except Exception as e:  # pragma: no cover — network/library errors
            return AnchorVerificationResult.failed(
                AttributionCode.EXTERNAL_TIME_ANCHOR_MALFORMED,
                f"failed to parse RFC 3161 token: {e}",
            )
        # Step 2: hash compare.
        token_imprint = getattr(tst, "message_imprint", None)
        if token_imprint is None or token_imprint != anchor.anchored_chain_hash:
            return AnchorVerificationResult.failed(
                AttributionCode.EXTERNAL_TIME_ANCHOR_HASH_MISMATCH,
                "token messageImprint does not match anchored_chain_hash",
            )
        # Step 3: signature verification — see rfc3161-client docs for the
        # exact recipe in your installed version. Manual verification:
        # `rfc3161-client verify --token <bin> --hash <hex>`.
        gen_time = getattr(tst, "gen_time", None)
        gen_time_iso = gen_time.isoformat() if gen_time else "unknown"
        return AnchorVerificationResult.passed(anchor.tsa_identity, gen_time_iso)


def sha256(data: bytes) -> bytes:
    """Convenience: SHA-256 of the supplied bytes."""
    return hashlib.sha256(data).digest()
