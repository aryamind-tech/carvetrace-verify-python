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

"""Top-level `.ctp` file parser.

Implements `CTP_SPECIFICATION.md` §3 (file layout): magic prefix → CBOR
header → Protobuf payload, with no trailing data.

This module covers CTP §7 verification steps 1–5 (magic, CBOR parse, header
field validation, length match, payload hash). The protobuf payload itself
is parsed by :mod:`carvetrace_verify.ctp.proof`.
"""

from __future__ import annotations

import dataclasses
import hashlib

from . import cbor_reader

OWP_MAGIC = b"CTP1"

# Header schema v1 required keys per CTP §3.2.
REQUIRED_KEYS = ("v", "alg", "ct", "len", "h")
EXPECTED_HEADER_VERSION = 1
EXPECTED_HASH_ALG = "SHA256"
EXPECTED_CONTENT_TYPE = "application/carvetrace.witness.v1"
ALLOWED_ENC = ("identity", "zstd")


class CtpParseError(ValueError):
    """Raised when the on-disk file structure is malformed at the framing layer."""


@dataclasses.dataclass(frozen=True)
class CtpHeader:
    """Parsed CBOR header — values typed per CTP §3.2."""
    version: int
    alg: str
    content_type: str
    payload_length: int
    payload_hash: bytes
    encoding: str  # "identity" or "zstd"; defaulted to "identity" if absent


@dataclasses.dataclass(frozen=True)
class ParsedOwp:
    """Result of parsing an `.ctp` file at the framing layer.

    The protobuf payload bytes are exposed without further decoding; pass
    ``payload`` to :func:`carvetrace_verify.ctp.proof.parse_owp_payload`.
    """
    header: CtpHeader
    payload: bytes
    cbor_end_offset: int  # byte offset of the start of the protobuf payload


def parse_magic(buf: bytes) -> None:
    """CTP §3.1 — first four bytes MUST be ``OWP1``. Raise on mismatch."""
    if len(buf) < 4:
        raise CtpParseError(f"file too short ({len(buf)} bytes) to contain magic prefix")
    if bytes(buf[:4]) != OWP_MAGIC:
        raise CtpParseError(
            f"bad magic: expected {OWP_MAGIC!r}, got {bytes(buf[:4])!r}"
        )


def parse_header(buf: bytes) -> tuple[CtpHeader, int]:
    """Parse the CBOR header starting at offset 4. Returns ``(header, cbor_end_offset)``.

    Per CTP §3.2: definite-length CBOR map, text-string keys, decoder consumes
    exactly the bytes belonging to the map. ``cbor_end_offset`` is the byte
    offset of the first byte AFTER the header — the start of the protobuf
    payload.
    """
    raw, end = cbor_reader.read_map(buf, 4)
    # Required keys.
    for key in REQUIRED_KEYS:
        if key not in raw:
            raise CtpParseError(f"header missing required key {key!r}")
    if raw["v"] != EXPECTED_HEADER_VERSION:
        raise CtpParseError(
            f"unsupported header schema version: {raw['v']!r} (expected {EXPECTED_HEADER_VERSION})"
        )
    if raw["alg"] != EXPECTED_HASH_ALG:
        raise CtpParseError(
            f"unsupported header.alg: {raw['alg']!r} (expected {EXPECTED_HASH_ALG!r})"
        )
    if raw["ct"] != EXPECTED_CONTENT_TYPE:
        raise CtpParseError(
            f"unsupported header.ct: {raw['ct']!r} (expected {EXPECTED_CONTENT_TYPE!r})"
        )
    if not isinstance(raw["len"], int) or raw["len"] < 0:
        raise CtpParseError(f"header.len must be non-negative integer, got {raw['len']!r}")
    if not isinstance(raw["h"], (bytes, bytearray)) or len(raw["h"]) != 32:
        raise CtpParseError(
            f"header.h must be 32-byte SHA-256 digest, got {len(raw['h']) if isinstance(raw['h'], (bytes, bytearray)) else type(raw['h']).__name__}"
        )
    enc = raw.get("enc", "identity")
    if enc not in ALLOWED_ENC:
        raise CtpParseError(f"unsupported header.enc: {enc!r}")
    header = CtpHeader(
        version=raw["v"],
        alg=raw["alg"],
        content_type=raw["ct"],
        payload_length=raw["len"],
        payload_hash=bytes(raw["h"]),
        encoding=enc,
    )
    return header, end


def parse_file(buf: bytes) -> ParsedOwp:
    """Top-level: magic + header + payload-length-and-hash check.

    Raises :class:`CtpParseError` on any framing-layer failure. Steps mapped
    to CTP §7:

      step 1 — magic check (delegated to :func:`parse_magic`)
      step 2 — CBOR decode (delegated to :mod:`.cbor_reader`)
      step 3 — header field set validation (in :func:`parse_header`)
      step 4 — file length == cbor_end + header.len
      step 5 — SHA-256(payload bytes) == header.h
    """
    parse_magic(buf)
    header, cbor_end = parse_header(buf)
    expected_total = cbor_end + header.payload_length
    if len(buf) != expected_total:
        raise CtpParseError(
            f"payload length mismatch: file has {len(buf)} bytes, "
            f"header indicates {expected_total} bytes (cbor_end={cbor_end} + "
            f"len={header.payload_length})"
        )
    payload = bytes(buf[cbor_end:expected_total])
    actual_hash = hashlib.sha256(payload).digest()
    if actual_hash != header.payload_hash:
        raise CtpParseError(
            f"payload hash mismatch: header.h={header.payload_hash.hex()}, "
            f"computed={actual_hash.hex()}"
        )
    return ParsedOwp(header=header, payload=payload, cbor_end_offset=cbor_end)
