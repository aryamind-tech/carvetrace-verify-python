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

"""Round-trip and structural tests for the dual payload mode primitives.

These tests do NOT assert byte-identity with the Java side — that gate
lives in the cross-impl corpus harness in ``tools/generate_corpus.py``.
The tests here cover the Python implementation's own correctness.
"""

import hashlib
import io

import pytest

from carvetrace_verify.content import (
    OCR1_MAGIC,
    ContentRef,
    PayloadMode,
    decode_content_ref,
    encode_content_ref,
    hash_content_stream,
    payload_mode_for_event,
)


def test_round_trip_preserves_all_fields() -> None:
    original = ContentRef(
        uri="s3://bucket/key/object.json",
        content_hash=b"\x42" * 32,
        content_size=12345,
        content_type="application/json",
    )
    encoded = encode_content_ref(original)
    assert encoded[:4] == OCR1_MAGIC
    assert decode_content_ref(encoded) == original


def test_decode_rejects_missing_magic() -> None:
    with pytest.raises(ValueError, match="OCR1"):
        decode_content_ref(b"\x01\x02\x03\x04\x05")


def test_decode_rejects_truncated_payload() -> None:
    with pytest.raises(ValueError, match="too short"):
        decode_content_ref(b"OC")


def test_content_ref_validates_inputs() -> None:
    with pytest.raises(ValueError, match="scheme"):
        ContentRef(
            uri="no-scheme",
            content_hash=b"\x00" * 32,
            content_size=1,
            content_type="text/plain",
        )
    with pytest.raises(ValueError, match="32 bytes"):
        ContentRef(
            uri="s3://b/k",
            content_hash=b"\x00" * 5,
            content_size=1,
            content_type="text/plain",
        )
    with pytest.raises(ValueError, match="non-negative"):
        ContentRef(
            uri="s3://b/k",
            content_hash=b"\x00" * 32,
            content_size=-1,
            content_type="text/plain",
        )


def test_hash_content_stream_matches_hashlib() -> None:
    body = b"the quick brown fox jumps over the lazy dog"
    via_helper = hash_content_stream(io.BytesIO(body))
    via_hashlib = hashlib.sha256(body).digest()
    assert via_helper == via_hashlib


def test_payload_mode_returns_inline_for_arbitrary_schema() -> None:
    arbitrary = b"\x11" * 32
    assert payload_mode_for_event(arbitrary) == PayloadMode.INLINE
