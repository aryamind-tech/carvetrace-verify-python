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

"""Phase 0 conformance gate for prompt 09.06.

Loads the golden canonical-encoding vectors committed in 09.04 and verifies
the Python ``preimage()`` reproduces them byte-for-byte. Both the preimage
bytes AND the SHA-256 hash must match exactly.

Per the prompt's Phase 0 rule: every vector must pass before any further
verifier work. A failure here means the Python implementation, the spec, or
the corpus is wrong — surface as a finding before proceeding.
"""

from __future__ import annotations

import hashlib
import json
import pathlib

import pytest

from carvetrace_verify.canonical import preimage

FIXTURES_DIR = pathlib.Path(__file__).parent / "fixtures"
VECTORS_FILE = FIXTURES_DIR / "canonical-vectors.json"


def _load_corpus() -> list[dict]:
    with VECTORS_FILE.open() as fh:
        data = json.load(fh)
    assert data["version"] == "v3.0", f"unexpected corpus version: {data['version']}"
    return data["vectors"]


@pytest.mark.parametrize("vector", _load_corpus(), ids=lambda v: v["id"])
def test_canonical_preimage_byte_exact(vector: dict) -> None:
    """The Python preimage MUST equal the corpus preimage_hex byte-for-byte."""
    fields = vector["fields"]
    actual = preimage(
        bytes.fromhex(fields["parent_hash"]),
        int(fields["hlc"]),
        bytes.fromhex(fields["schema_hash"]),
        bytes.fromhex(fields["producer_key_fingerprint"]),
        bytes.fromhex(fields["payload"]),
        [bytes.fromhex(h) for h in fields["intended_after"]],
    )
    expected_hex = vector["preimage_hex"]
    actual_hex = actual.hex()
    assert actual_hex == expected_hex, (
        f"preimage mismatch on vector {vector['id']!r}\n"
        f"  expected: {expected_hex}\n"
        f"  actual:   {actual_hex}\n"
        f"  expected len: {len(expected_hex)//2} bytes\n"
        f"  actual len:   {len(actual_hex)//2} bytes"
    )


@pytest.mark.parametrize("vector", _load_corpus(), ids=lambda v: v["id"])
def test_canonical_event_hash(vector: dict) -> None:
    """SHA-256 of the Python preimage MUST equal the corpus expected_hash."""
    fields = vector["fields"]
    p = preimage(
        bytes.fromhex(fields["parent_hash"]),
        int(fields["hlc"]),
        bytes.fromhex(fields["schema_hash"]),
        bytes.fromhex(fields["producer_key_fingerprint"]),
        bytes.fromhex(fields["payload"]),
        [bytes.fromhex(h) for h in fields["intended_after"]],
    )
    actual_hash = hashlib.sha256(p).hexdigest()
    expected_hash = vector["expected_hash"]
    assert actual_hash == expected_hash, (
        f"hash mismatch on vector {vector['id']!r}\n"
        f"  expected SHA-256: {expected_hash}\n"
        f"  actual SHA-256:   {actual_hash}"
    )
