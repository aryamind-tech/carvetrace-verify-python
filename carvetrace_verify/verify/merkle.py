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

"""Merkle reconstruction per `OWP_SPECIFICATION.md` §5.2.

A sibling-path proof is a sequence of 33-byte steps::

    +-----------+------------------+
    | pos (1 B) |  sibling (32 B)  |
    +-----------+------------------+

``pos`` is ``0x00`` (LEFT) or ``0x01`` (RIGHT). Anything else MUST be rejected.
Concatenation order is leaf-to-root: first step pairs with the leaf, last step
pairs with the level-(d-1) hash to form the root.

Special case: a path of zero bytes (single-leaf tree) means root = leaf
directly. Per OWP §8.1 (Vector A), a single-event proof has empty path bytes.
"""

from __future__ import annotations

import hashlib

POS_LEFT = 0x00
POS_RIGHT = 0x01
STEP_LEN = 33  # 1 byte position + 32 byte sibling hash


class MerkleError(ValueError):
    """Raised on malformed sibling paths."""


def reconstruct_root(leaf: bytes, path: bytes) -> bytes:
    """Reconstruct the Merkle root from a leaf and a sibling-path byte sequence.

    Single-leaf trees (path == b"") return the leaf unchanged.
    """
    if len(leaf) != 32:
        raise MerkleError(f"leaf must be 32 bytes, got {len(leaf)}")
    if len(path) % STEP_LEN != 0:
        raise MerkleError(
            f"path length {len(path)} not a multiple of {STEP_LEN}"
        )
    current = leaf
    for off in range(0, len(path), STEP_LEN):
        pos = path[off]
        sibling = path[off + 1:off + STEP_LEN]
        if pos == POS_LEFT:
            current = hashlib.sha256(sibling + current).digest()
        elif pos == POS_RIGHT:
            current = hashlib.sha256(current + sibling).digest()
        else:
            raise MerkleError(f"invalid pos byte {pos:#04x} at step offset {off}")
    return current


def verify_anchor(leaf: bytes, path: bytes, expected_root: bytes) -> bool:
    """True iff reconstructing the Merkle root from ``leaf`` + ``path`` yields ``expected_root``."""
    try:
        return reconstruct_root(leaf, path) == expected_root
    except MerkleError:
        return False
