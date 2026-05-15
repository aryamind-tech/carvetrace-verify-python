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

"""CBOR header reader — unit tests against hand-built byte sequences.

Test vectors constructed from RFC 8949 §3 / Appendix A. The verifier reads
only a subset of CBOR (uint, byte string, text string, definite-length map)
and these tests exercise that subset.
"""

import pytest

from carvetrace_verify.ctp.cbor_reader import CborError, read_map


def test_empty_map() -> None:
    # 0xa0 = major type 5 (map), additional info 0 (zero entries).
    result, end = read_map(b"\xa0")
    assert result == {}
    assert end == 1


def test_single_pair_uint_value() -> None:
    # {"v": 1} —
    # 0xa1 (map of 1 pair)
    # 0x61 (text-string of length 1) "v"
    # 0x01 (uint 1)
    buf = b"\xa1\x61\x76\x01"
    result, end = read_map(buf)
    assert result == {"v": 1}
    assert end == len(buf)


def test_owp_header_shape() -> None:
    # Mini-OWP-shaped header: { "v": 1, "alg": "SHA256", "len": 5, "h": <5 bytes>, "ct": "..." }
    # Build manually to verify reader handles real header keyset.
    parts: list[bytes] = []
    parts.append(b"\xa5")  # map of 5 pairs
    # "v": 1
    parts.append(b"\x61\x76")          # text "v"
    parts.append(b"\x01")              # uint 1
    # "alg": "SHA256"
    parts.append(b"\x63\x61\x6c\x67")  # text "alg"
    parts.append(b"\x66SHA256")        # text "SHA256" (length-6 text string)
    # "len": 5
    parts.append(b"\x63\x6c\x65\x6e")  # text "len"
    parts.append(b"\x05")              # uint 5
    # "h": 0x01 02 03 04 05
    parts.append(b"\x61\x68")          # text "h"
    parts.append(b"\x45\x01\x02\x03\x04\x05")  # byte-string of length 5
    # "ct": "x"
    parts.append(b"\x62\x63\x74")      # text "ct"
    parts.append(b"\x61\x78")          # text "x"
    buf = b"".join(parts)
    result, end = read_map(buf)
    assert result == {
        "v": 1,
        "alg": "SHA256",
        "len": 5,
        "h": b"\x01\x02\x03\x04\x05",
        "ct": "x",
    }
    assert end == len(buf)


def test_truncated_map_raises() -> None:
    with pytest.raises(CborError, match="truncated"):
        read_map(b"\xa1\x61")  # claims 1 pair, key starts but is incomplete


def test_indefinite_length_accepted() -> None:
    """CTP §3.2: verifiers MUST accept any RFC 8949 valid encoding, including
    indefinite-length. The Java producer currently emits indefinite-length
    headers (finding F-3); regardless, the verifier accepts both forms."""
    # 0xbf = indefinite-length map; immediate 0xff = break byte → empty map.
    result, end = read_map(b"\xbf\xff")
    assert result == {}
    assert end == 2


def test_indefinite_length_with_pairs() -> None:
    """Indefinite-length map with one pair: text 'v' → uint 1, then break."""
    buf = b"\xbf\x61\x76\x01\xff"
    result, end = read_map(buf)
    assert result == {"v": 1}
    assert end == len(buf)


def test_indefinite_length_truncated_rejected() -> None:
    """Indefinite-length map without trailing break byte must be rejected."""
    with pytest.raises(CborError, match="break byte"):
        read_map(b"\xbf\x61\x76\x01")  # missing 0xff break


def test_non_text_key_rejected() -> None:
    # Map with one pair: integer key 1 → uint value 1.
    # 0xa1 (map of 1) 0x01 (uint 1 as key — illegal) 0x01 (uint 1)
    with pytest.raises(CborError, match="non-text-string"):
        read_map(b"\xa1\x01\x01")


def test_2_byte_uint_argument() -> None:
    # Map with one pair: text "x" → uint 256 (encoded with info=25, 2-byte arg).
    buf = b"\xa1\x61\x78\x19\x01\x00"
    result, _ = read_map(buf)
    assert result == {"x": 256}


def test_4_byte_uint_argument() -> None:
    # Map with one pair: text "x" → uint 65536 (info=26, 4-byte arg).
    buf = b"\xa1\x61\x78\x1a\x00\x01\x00\x00"
    result, _ = read_map(buf)
    assert result == {"x": 65536}
