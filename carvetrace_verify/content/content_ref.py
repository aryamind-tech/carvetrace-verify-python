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

"""ContentRef encoding/decoding — Python mirror of ``io.carvetrace.protocol.content``.

The proto schema and well-known schema_hash MUST match the Java side
byte-for-byte. The cross-impl harness asserts this equivalence.
"""

from __future__ import annotations

import enum
import hashlib
import io
import struct
from dataclasses import dataclass
from typing import BinaryIO, Optional


OCR1_MAGIC: bytes = b"OCR1"
"""Four-byte prefix that disambiguates a by-reference payload at a glance."""

CONTENT_REF_VERSION: int = 1
"""Well-known content-ref schema version. Bumping requires a new SCHEMA_HASH."""


class PayloadMode(enum.Enum):
    INLINE = "INLINE"
    BY_REFERENCE = "BY_REFERENCE"


@dataclass(frozen=True)
class ContentRef:
    """Reference to externally-stored content.

    Mirrors :class:`io.carvetrace.protocol.content.ContentRef`. Validation matches
    the Java side: scheme is required, content_hash is exactly 32 bytes,
    content_size is non-negative, content_type may be empty but not None.
    """

    uri: str
    content_hash: bytes
    content_size: int
    content_type: str

    def __post_init__(self) -> None:
        if not self.uri:
            raise ValueError("uri must not be empty")
        if "://" not in self.uri:
            raise ValueError(f"uri must include a scheme: {self.uri}")
        if len(self.content_hash) != 32:
            raise ValueError(
                f"content_hash must be 32 bytes, got {len(self.content_hash)}"
            )
        if self.content_size < 0:
            raise ValueError(f"content_size must be non-negative, got {self.content_size}")


def encode_content_ref(ref: ContentRef) -> bytes:
    """Encode a :class:`ContentRef` as the CarvetraceEvent.payload bytes for
    a by-reference event.

    Layout: ``OCR1`` magic + protobuf-serialised ``ContentRef`` proto
    (fields ``uri=1``, ``content_hash=2``, ``content_size=3``,
    ``content_type=4``). Matches Java's ``ContentRefCodec.encode``.
    """
    body = _serialize_proto(ref)
    return OCR1_MAGIC + body


def decode_content_ref(payload: bytes) -> ContentRef:
    """Inverse of :func:`encode_content_ref`. Raises ``ValueError`` if the
    magic prefix is missing or the body fails to parse.
    """
    if len(payload) < 4:
        raise ValueError(f"payload too short for a ContentRef: {len(payload)} bytes")
    if payload[:4] != OCR1_MAGIC:
        raise ValueError(
            f"missing OCR1 magic prefix; got: {payload[:4].hex()} "
            "(expected: 4f435231)"
        )
    return _parse_proto(payload[4:])


def hash_content_stream(stream: BinaryIO, *, chunk_size: int = 64 * 1024) -> bytes:
    """Streaming SHA-256 of ``stream``. Matches
    :py:meth:`io.carvetrace.protocol.content.CarveContent.hash`.
    """
    sha256 = hashlib.sha256()
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        sha256.update(chunk)
    return sha256.digest()


def payload_mode_for_event(schema_hash: bytes) -> PayloadMode:
    """Derive :class:`PayloadMode` from an event's ``schema_hash``."""
    if schema_hash == CONTENT_REF_SCHEMA_HASH:
        return PayloadMode.BY_REFERENCE
    return PayloadMode.INLINE


# ---------------------------------------------------------------------------
# Hand-rolled protobuf3 wire-format helpers.
#
# Why hand-rolled: the Python skeleton must avoid pulling protobuf as a
# dependency for now (the .proto generated code lands later in 09.06). The
# wire format is small and stable — uri/content_hash/content_size/content_type
# are fields 1..4. Cross-impl tests pin the bytes against the Java reference.
# ---------------------------------------------------------------------------


def _serialize_proto(ref: ContentRef) -> bytes:
    out = io.BytesIO()
    if ref.uri:
        _write_tag(out, 1, _WIRE_LEN)
        _write_bytes(out, ref.uri.encode("utf-8"))
    if ref.content_hash:
        _write_tag(out, 2, _WIRE_LEN)
        _write_bytes(out, ref.content_hash)
    if ref.content_size != 0:
        _write_tag(out, 3, _WIRE_VARINT)
        _write_varint(out, ref.content_size)
    if ref.content_type:
        _write_tag(out, 4, _WIRE_LEN)
        _write_bytes(out, ref.content_type.encode("utf-8"))
    return out.getvalue()


def _parse_proto(body: bytes) -> ContentRef:
    uri = ""
    content_hash = b""
    content_size = 0
    content_type = ""
    pos = 0
    while pos < len(body):
        tag, pos = _read_varint(body, pos)
        field = tag >> 3
        wire = tag & 0x7
        if field == 1 and wire == _WIRE_LEN:
            length, pos = _read_varint(body, pos)
            uri = body[pos : pos + length].decode("utf-8")
            pos += length
        elif field == 2 and wire == _WIRE_LEN:
            length, pos = _read_varint(body, pos)
            content_hash = body[pos : pos + length]
            pos += length
        elif field == 3 and wire == _WIRE_VARINT:
            content_size, pos = _read_varint(body, pos)
        elif field == 4 and wire == _WIRE_LEN:
            length, pos = _read_varint(body, pos)
            content_type = body[pos : pos + length].decode("utf-8")
            pos += length
        else:
            pos = _skip_unknown(body, pos, wire)
    return ContentRef(
        uri=uri,
        content_hash=content_hash,
        content_size=content_size,
        content_type=content_type,
    )


_WIRE_VARINT = 0
_WIRE_LEN = 2


def _write_tag(out: io.BytesIO, field: int, wire: int) -> None:
    _write_varint(out, (field << 3) | wire)


def _write_varint(out: io.BytesIO, value: int) -> None:
    while value > 0x7F:
        out.write(bytes([0x80 | (value & 0x7F)]))
        value >>= 7
    out.write(bytes([value & 0x7F]))


def _write_bytes(out: io.BytesIO, value: bytes) -> None:
    _write_varint(out, len(value))
    out.write(value)


def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7


def _skip_unknown(data: bytes, pos: int, wire: int) -> int:
    if wire == _WIRE_VARINT:
        _, pos = _read_varint(data, pos)
        return pos
    if wire == _WIRE_LEN:
        length, pos = _read_varint(data, pos)
        return pos + length
    if wire == 1:  # 64-bit
        return pos + 8
    if wire == 5:  # 32-bit
        return pos + 4
    raise ValueError(f"unknown wire type {wire}")


# ---------------------------------------------------------------------------
# CONTENT_REF_SCHEMA_HASH
#
# The Java side computes this as
#   SHA-256(FileDescriptorProto(content_ref.proto) || 0x00 || u64be(VERSION))
#
# We pin the value here as a 32-byte literal. The cross-impl test suite has
# one fixture that asserts this constant equals the Java side at runtime —
# the assertion FAILS LOUDLY if the Java schema mints a new hash and Python
# is forgotten. Pinning (rather than recomputing from .proto on the Python
# side) is intentional: it forces an explicit human update on schema bumps
# instead of silently accepting a divergence.
# ---------------------------------------------------------------------------


# Placeholder until the cross-impl harness pins the actual bytes from the
# Java side. The corpus generator script `tools/generate_corpus.py` overwrites
# this file's hex literal with the value extracted from
# `io.carvetrace.protocol.content.ContentRefSchema.SCHEMA_HASH`. Until then the
# value stays as 32 zero bytes — verifiers that load this module before the
# pin lands SHALL refuse to run by default.
CONTENT_REF_SCHEMA_HASH: bytes = bytes.fromhex(
    "0000000000000000000000000000000000000000000000000000000000000000"
)


def assert_schema_hash_pinned() -> None:
    """Raise if :data:`CONTENT_REF_SCHEMA_HASH` is the placeholder value."""
    if CONTENT_REF_SCHEMA_HASH == bytes(32):
        raise RuntimeError(
            "CONTENT_REF_SCHEMA_HASH is the placeholder. Run "
            "tools/generate_corpus.py against carvetrace-protocol to pin "
            "the real value before using this Python module in production."
        )


def _struct_unused() -> Optional[int]:
    """Reserved hook so static type-checkers don't elide the ``struct`` import."""
    return struct.calcsize("Q")
