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

"""Top-level `.ctp` framing-layer parser — unit tests.

These exercise CTP §7 steps 1–5 (magic + CBOR + length + payload-hash). The
protobuf payload is a synthetic byte sequence; its content doesn't need to
parse as a valid CtpWitnessProof for these framing-layer tests.
"""

import hashlib
import struct

import pytest

from carvetrace_verify.ctp import parser as owp_parser


def _build_owp(payload: bytes, header_overrides: dict | None = None) -> bytes:
    """Construct a minimal valid OWP byte sequence.

    Manually emits CBOR for the header (definite-length map of 5 pairs:
    v, alg, ct, len, h). `header_overrides` lets tests inject malformed values
    to exercise specific failure modes.
    """
    h = hashlib.sha256(payload).digest()
    fields = {
        "v": 1,
        "alg": "SHA256",
        "ct": "application/carvetrace.witness.v1",
        "len": len(payload),
        "h": h,
    }
    if header_overrides:
        fields.update(header_overrides)

    out = bytearray()
    out += b"CTP1"

    # CBOR map header
    out += bytes([0xa0 | len(fields)])
    for key, val in fields.items():
        # text key
        kb = key.encode("utf-8")
        out += bytes([0x60 | len(kb)]) + kb
        # value
        if isinstance(val, int):
            if val < 24:
                out += bytes([val])
            elif val < 256:
                out += bytes([0x18, val])
            elif val < 65536:
                out += b"\x19" + struct.pack(">H", val)
            else:
                out += b"\x1a" + struct.pack(">I", val)
        elif isinstance(val, str):
            vb = val.encode("utf-8")
            if len(vb) < 24:
                out += bytes([0x60 | len(vb)]) + vb
            else:
                out += bytes([0x78, len(vb)]) + vb
        elif isinstance(val, (bytes, bytearray)):
            if len(val) < 24:
                out += bytes([0x40 | len(val)]) + bytes(val)
            else:
                out += bytes([0x58, len(val)]) + bytes(val)
        else:
            raise AssertionError(f"unsupported test header value type: {type(val)}")
    out += payload
    return bytes(out)


def test_parse_magic_only_rejects_short_file() -> None:
    with pytest.raises(owp_parser.CtpParseError, match="too short"):
        owp_parser.parse_magic(b"OW")


def test_parse_magic_rejects_bad_bytes() -> None:
    with pytest.raises(owp_parser.CtpParseError, match="bad magic"):
        owp_parser.parse_magic(b"BAD!stuff")


def test_parse_file_round_trip() -> None:
    payload = b"some-protobuf-bytes-here-they-do-not-need-to-parse"
    buf = _build_owp(payload)
    parsed = owp_parser.parse_file(buf)
    assert parsed.payload == payload
    assert parsed.header.version == 1
    assert parsed.header.alg == "SHA256"
    assert parsed.header.content_type == "application/carvetrace.witness.v1"
    assert parsed.header.payload_length == len(payload)
    assert parsed.header.encoding == "identity"  # default when 'enc' absent


def test_parse_file_rejects_bad_payload_hash() -> None:
    payload = b"x" * 20
    buf = bytearray(_build_owp(payload))
    # Flip a payload byte after construction so header.h no longer matches.
    buf[-1] ^= 0xFF
    with pytest.raises(owp_parser.CtpParseError, match="payload hash mismatch"):
        owp_parser.parse_file(bytes(buf))


def test_parse_file_rejects_short_payload() -> None:
    payload = b"x" * 20
    buf = _build_owp(payload)
    truncated = buf[:-1]
    with pytest.raises(owp_parser.CtpParseError, match="payload length mismatch"):
        owp_parser.parse_file(truncated)


def test_parse_file_rejects_unsupported_alg() -> None:
    payload = b"x" * 5
    buf = _build_owp(payload, header_overrides={"alg": "BLAKE3"})
    with pytest.raises(owp_parser.CtpParseError, match="header.alg"):
        owp_parser.parse_file(buf)


def test_parse_file_rejects_unsupported_content_type() -> None:
    payload = b"x" * 5
    buf = _build_owp(payload, header_overrides={"ct": "application/some-other-thing"})
    with pytest.raises(owp_parser.CtpParseError, match="header.ct"):
        owp_parser.parse_file(buf)


def test_parse_file_rejects_unknown_encoding() -> None:
    payload = b"x" * 5
    buf = _build_owp(payload, header_overrides={"enc": "lz4"})
    with pytest.raises(owp_parser.CtpParseError, match="header.enc"):
        owp_parser.parse_file(buf)
