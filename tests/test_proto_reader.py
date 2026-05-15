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

"""Hand-rolled protobuf wire-format reader — unit tests."""

import pytest

from carvetrace_verify.ctp import proto_reader as pr


def test_varint_single_byte() -> None:
    val, off = pr.read_varint(b"\x05", 0)
    assert val == 5
    assert off == 1


def test_varint_two_bytes() -> None:
    # 300 = 0x012c → varint LSB-first 7-bit groups: low 7 bits = 0x2c, high 7 bits = 0x02
    # encoded: 0xac 0x02
    val, off = pr.read_varint(b"\xac\x02", 0)
    assert val == 300
    assert off == 2


def test_varint_large() -> None:
    # 1 << 32 = 4294967296. varint encoding: 0x80 0x80 0x80 0x80 0x10
    val, off = pr.read_varint(b"\x80\x80\x80\x80\x10", 0)
    assert val == 1 << 32
    assert off == 5


def test_varint_truncated_raises() -> None:
    with pytest.raises(pr.ProtoError, match="truncated"):
        pr.read_varint(b"\x80", 0)


def test_iter_fields_varint_field() -> None:
    # Field 1, wire-type 0 (varint), value 42.
    # tag = (1 << 3) | 0 = 0x08
    buf = b"\x08\x2a"
    fields = list(pr.iter_fields(buf))
    assert len(fields) == 1
    fnum, wt, val, fstart, fend = fields[0]
    assert fnum == 1
    assert wt == pr.WIRE_VARINT
    assert val == b"\x2a"
    assert fstart == 0
    assert fend == 2


def test_iter_fields_length_delimited() -> None:
    # Field 3, wire-type 2 (length-delimited), length 5, payload "hello".
    # tag = (3 << 3) | 2 = 0x1a
    buf = b"\x1a\x05hello"
    fields = list(pr.iter_fields(buf))
    assert len(fields) == 1
    fnum, wt, val, fstart, fend = fields[0]
    assert fnum == 3
    assert wt == pr.WIRE_LEN_DELIMITED
    assert val == b"hello"
    assert fstart == 0
    assert fend == 7  # 1 tag + 1 length + 5 payload


def test_iter_fields_multiple() -> None:
    # field 1 = varint 1; field 2 = bytes "ab"; field 3 = varint 9
    buf = b"\x08\x01\x12\x02ab\x18\x09"
    fields = list(pr.iter_fields(buf))
    assert [(f[0], f[1]) for f in fields] == [
        (1, pr.WIRE_VARINT),
        (2, pr.WIRE_LEN_DELIMITED),
        (3, pr.WIRE_VARINT),
    ]
    assert fields[1][2] == b"ab"


def test_unsupported_wire_type_rejected() -> None:
    # field 1, wire-type 1 (fixed64). Not supported by this reader.
    buf = b"\x09\x00\x00\x00\x00\x00\x00\x00\x00"
    with pytest.raises(pr.ProtoError, match="unsupported wire type"):
        list(pr.iter_fields(buf))


def test_length_delimited_truncated_rejected() -> None:
    # tag=field 1 length-delimited, length=10, but only 3 payload bytes follow.
    buf = b"\x0a\x0aabc"
    with pytest.raises(pr.ProtoError, match="extends past end"):
        list(pr.iter_fields(buf))


def test_int64_two_complement_negative() -> None:
    # Java int64 -1 is encoded as 10-byte varint with all 7-bit groups set.
    # 0xffffffffffffffff in unsigned space; reinterpret as signed int64 → -1.
    raw = b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"
    val, off = pr.read_varint(raw, 0)
    assert pr.varint_to_int64(val) == -1
    assert off == len(raw)
