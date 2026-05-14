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

"""Minimal Protobuf3 wire-format reader — spec-precise subset for OWP payloads.

Implements the subset of Protobuf3 wire format needed to parse
``OndeWitnessProof`` (`OWP_SPECIFICATION.md` §4):

  * Wire type 0 (varint) — used for ``int32``, ``int64``, ``uint32``,
    ``uint64``, ``bool``, ``enum``.
  * Wire type 2 (length-delimited) — used for ``string``, ``bytes``, and
    embedded messages.

Wire types 1 (fixed64), 3+4 (group; deprecated), and 5 (fixed32) are NOT
supported — the OndeWitnessProof schema doesn't use them.

This reader returns raw field bytes; typed accessors (e.g. parse a
``ProofSubject`` from its bytes) live in :mod:`carvetrace_verify.owp.proof`.

Hand-rolled rather than using ``google.protobuf`` so that the implementation
force-reads the wire format spec, matching the cross-impl verifier philosophy.
"""

from __future__ import annotations

from typing import Iterator


class ProtoError(ValueError):
    """Raised on any protobuf wire-format decoding error."""


WIRE_VARINT = 0
WIRE_LEN_DELIMITED = 2


def read_varint(buf: bytes, off: int) -> tuple[int, int]:
    """Read a Protobuf varint at ``buf[off]``. Returns ``(value, next_off)``.

    Implements the standard 7-bits-per-byte LSB-first encoding. Up to 10 bytes
    (sufficient for any uint64). Per Protobuf spec, negative int32/int64 use
    sign-extended 10-byte encoding.
    """
    value = 0
    shift = 0
    n = len(buf)
    start = off
    while True:
        if off >= n:
            raise ProtoError(f"truncated varint starting at offset {start}")
        b = buf[off]
        off += 1
        value |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return value, off
        shift += 7
        if shift >= 64:
            raise ProtoError(f"varint at offset {start} exceeds 64 bits")


def varint_to_int64(value: int) -> int:
    """Reinterpret an unsigned varint as a Java/Protobuf signed int64 (two's complement)."""
    if value >= (1 << 63):
        return value - (1 << 64)
    return value


def varint_to_int32(value: int) -> int:
    """Reinterpret an unsigned varint as a signed int32 (two's complement)."""
    # Protobuf int32 sign-extends negatives to int64 for varint encoding.
    if value >= (1 << 63):
        value -= (1 << 64)
    if value >= (1 << 31):
        value -= (1 << 32)
    elif value < -(1 << 31):
        value += (1 << 32)
    return value


def iter_fields(buf: bytes) -> Iterator[tuple[int, int, bytes, int, int]]:
    """Iterate over Protobuf fields in ``buf``.

    Yields ``(field_number, wire_type, raw_value, field_start, field_end)``
    where ``raw_value`` is:

      * For varint fields: the varint *bytes* (caller decodes with
        :func:`read_varint` if a value is needed); the typical use is
        ``(num, wt, _, _, _) = ...; value, _ = read_varint(raw_value, 0)``.
      * For length-delimited fields: the inner bytes (the field's value),
        excluding the tag and the length prefix.

    ``field_start`` is the offset of the field's tag byte; ``field_end`` is
    the byte after the field's value. Together these give the on-disk slice
    of each field — useful for §5.3 "direct byte slice covering fields 1–8"
    signature reconstruction.
    """
    off = 0
    n = len(buf)
    while off < n:
        field_start = off
        tag, off = read_varint(buf, off)
        field_number = tag >> 3
        wire_type = tag & 0x07
        if wire_type == WIRE_VARINT:
            value_start = off
            _, off = read_varint(buf, off)
            yield field_number, wire_type, bytes(buf[value_start:off]), field_start, off
        elif wire_type == WIRE_LEN_DELIMITED:
            length, off = read_varint(buf, off)
            value_end = off + length
            if value_end > n:
                raise ProtoError(
                    f"length-delimited field {field_number} extends past end of buffer"
                )
            yield field_number, wire_type, bytes(buf[off:value_end]), field_start, value_end
            off = value_end
        else:
            raise ProtoError(
                f"unsupported wire type {wire_type} for field {field_number} at offset {field_start}"
            )


def read_string(raw: bytes) -> str:
    """Decode a length-delimited Protobuf field's raw bytes as a UTF-8 string."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ProtoError(f"invalid UTF-8 in protobuf string: {e}") from e
