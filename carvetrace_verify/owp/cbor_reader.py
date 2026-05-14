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

"""Minimal CBOR map reader — spec-precise subset for OWP headers.

Implements the subset of RFC 8949 needed to parse the `.owp` CBOR header:

  * Major type 0 (unsigned int, 0..2^64-1)
  * Major type 2 (byte string)
  * Major type 3 (text string, UTF-8)
  * Major type 5 (map) — both definite-length AND indefinite-length

Per ``OWP_SPECIFICATION.md`` §3.2:

  * Producers MUST emit canonical CBOR (definite-length, keys in shortest
    form). The Java reference producer currently emits indefinite-length
    headers (finding F-3); this is a producer non-conformance issue.
  * Verifiers MUST accept any RFC 8949 valid encoding — including
    indefinite-length. Header non-canonicity is advisory; the file is still
    valid because §5.3 signature scope is the protobuf payload, not the
    header.

This reader therefore accepts both encodings; callers that want to surface
producer non-canonicity as a warning can re-encode and diff. Hand-rolled
rather than using ``cbor2`` so the implementation force-reads the spec.
"""

from __future__ import annotations

from typing import Any


class CborError(ValueError):
    """Raised on any CBOR decoding error. Generic — callers handle the trace mapping."""


# Major types per RFC 8949 §3.1.
_MT_UINT = 0
_MT_BYTES = 2
_MT_TEXT = 3
_MT_MAP = 5


def _read_initial(buf: bytes, off: int) -> tuple[int, int, int]:
    """Read a CBOR initial byte at ``buf[off]``. Returns ``(major_type, info, next_off)``."""
    if off >= len(buf):
        raise CborError(f"truncated CBOR at offset {off}")
    ib = buf[off]
    return ib >> 5, ib & 0x1F, off + 1


def _read_argument(buf: bytes, off: int, info: int) -> tuple[int, int]:
    """Read the additional-information argument that follows an initial byte.

    Returns ``(value, next_off)``. Per RFC 8949 §3:
      * info 0..23: argument is ``info`` itself, no additional bytes.
      * info 24: 1-byte uint follows.
      * info 25: 2-byte uint (big-endian) follows.
      * info 26: 4-byte uint follows.
      * info 27: 8-byte uint follows.
      * info 28..30: reserved; reject.
      * info 31: indefinite-length marker; reject (header is definite-length only).
    """
    if info < 24:
        return info, off
    if info == 24:
        if off + 1 > len(buf):
            raise CborError("truncated 1-byte CBOR argument")
        return buf[off], off + 1
    if info == 25:
        if off + 2 > len(buf):
            raise CborError("truncated 2-byte CBOR argument")
        return int.from_bytes(buf[off:off + 2], "big"), off + 2
    if info == 26:
        if off + 4 > len(buf):
            raise CborError("truncated 4-byte CBOR argument")
        return int.from_bytes(buf[off:off + 4], "big"), off + 4
    if info == 27:
        if off + 8 > len(buf):
            raise CborError("truncated 8-byte CBOR argument")
        return int.from_bytes(buf[off:off + 8], "big"), off + 8
    if info == 31:
        # Indefinite-length marker. Caller (read_map) handles this when
        # appropriate; a leaf value reaching this point is an error.
        raise CborError("indefinite-length item where definite-length expected")
    raise CborError(f"reserved CBOR info value {info}")


def read_map(buf: bytes, off: int = 0) -> tuple[dict[str, Any], int]:
    """Read a CBOR map (definite OR indefinite length) at ``buf[off]``.

    Returns ``(dict, next_off)``. Map keys are required to be text strings
    (per OWP §3.2). Values may be unsigned ints, byte strings, or text
    strings; nested maps and arrays are NOT supported in this reader because
    the OWP header schema does not use them.

    Indefinite-length maps (initial byte 0xbf) are terminated by the "break"
    byte (0xff). Per RFC 8949 §3.2.2, key-value pairs follow the initial
    byte until break.
    """
    mt, info, off = _read_initial(buf, off)
    if mt != _MT_MAP:
        raise CborError(f"expected CBOR map (major type 5), got major type {mt}")
    out: dict[str, Any] = {}
    if info == 31:
        # Indefinite-length: read pairs until the 0xff break byte.
        while True:
            if off >= len(buf):
                raise CborError("truncated indefinite-length map (no break byte)")
            if buf[off] == 0xFF:
                return out, off + 1
            key, off = _read_value(buf, off)
            if not isinstance(key, str):
                raise CborError(f"non-text-string CBOR map key: {key!r}")
            value, off = _read_value(buf, off)
            out[key] = value
    n_pairs, off = _read_argument(buf, off, info)
    for _ in range(n_pairs):
        key, off = _read_value(buf, off)
        if not isinstance(key, str):
            raise CborError(f"non-text-string CBOR map key: {key!r}")
        value, off = _read_value(buf, off)
        out[key] = value
    return out, off


def _read_value(buf: bytes, off: int) -> tuple[Any, int]:
    """Read a single CBOR value (uint, byte string, or text string). Returns
    ``(value, next_off)``. Used internally by :func:`read_map`."""
    mt, info, off = _read_initial(buf, off)
    arg, off = _read_argument(buf, off, info)
    if mt == _MT_UINT:
        return arg, off
    if mt == _MT_BYTES:
        end = off + arg
        if end > len(buf):
            raise CborError("truncated CBOR byte string")
        return bytes(buf[off:end]), end
    if mt == _MT_TEXT:
        end = off + arg
        if end > len(buf):
            raise CborError("truncated CBOR text string")
        try:
            return buf[off:end].decode("utf-8"), end
        except UnicodeDecodeError as e:
            raise CborError(f"invalid UTF-8 in CBOR text string: {e}") from e
    raise CborError(f"unsupported CBOR major type {mt} in OWP header")
