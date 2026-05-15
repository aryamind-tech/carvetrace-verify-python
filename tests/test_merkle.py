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

"""Merkle reconstruction — unit tests against hand-built trees."""

import hashlib

import pytest

from carvetrace_verify.verify import merkle


def _hash(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def test_single_leaf_empty_path() -> None:
    """Per CTP §8.1 (Vector A): a single-leaf tree has root == leaf, empty path."""
    leaf = b"\x01" * 32
    assert merkle.reconstruct_root(leaf, b"") == leaf
    assert merkle.verify_anchor(leaf, b"", leaf) is True


def test_two_leaf_tree() -> None:
    """Two leaves: root = SHA-256(leaf0 || leaf1). For leaf0, the path is one step
    with pos=RIGHT and sibling=leaf1."""
    leaf0 = b"\x10" * 32
    leaf1 = b"\x20" * 32
    root = _hash(leaf0, leaf1)
    # Path for leaf0: one step, pos=RIGHT (sibling on the right).
    path0 = bytes([merkle.POS_RIGHT]) + leaf1
    assert merkle.reconstruct_root(leaf0, path0) == root
    # Path for leaf1: one step, pos=LEFT.
    path1 = bytes([merkle.POS_LEFT]) + leaf0
    assert merkle.reconstruct_root(leaf1, path1) == root


def test_four_leaf_tree() -> None:
    """Four leaves form a balanced tree with two levels of internal nodes."""
    a = b"\x01" * 32
    b = b"\x02" * 32
    c = b"\x03" * 32
    d = b"\x04" * 32
    ab = _hash(a, b)
    cd = _hash(c, d)
    root = _hash(ab, cd)
    # Path for leaf c: pair with d (right), then with ab (left).
    path_c = bytes([merkle.POS_RIGHT]) + d + bytes([merkle.POS_LEFT]) + ab
    assert merkle.reconstruct_root(c, path_c) == root
    # Path for leaf a: pair with b (right), then with cd (right).
    path_a = bytes([merkle.POS_RIGHT]) + b + bytes([merkle.POS_RIGHT]) + cd
    assert merkle.reconstruct_root(a, path_a) == root


def test_invalid_pos_byte_rejected() -> None:
    """Per CTP §5.2: any pos value other than 0x00 or 0x01 MUST be rejected."""
    leaf = b"\x00" * 32
    bad_path = bytes([0x02]) + b"\xaa" * 32
    with pytest.raises(merkle.MerkleError, match="invalid pos byte"):
        merkle.reconstruct_root(leaf, bad_path)


def test_path_length_must_be_multiple_of_33() -> None:
    leaf = b"\x00" * 32
    with pytest.raises(merkle.MerkleError, match="not a multiple"):
        merkle.reconstruct_root(leaf, b"\x00" * 32)  # 32 bytes != multiple of 33


def test_leaf_must_be_32_bytes() -> None:
    with pytest.raises(merkle.MerkleError, match="leaf must be 32 bytes"):
        merkle.reconstruct_root(b"short", b"")


def test_verify_anchor_returns_false_on_mismatch() -> None:
    """verify_anchor returns False (no exception) when reconstruction succeeds but root differs."""
    leaf = b"\x01" * 32
    wrong_root = b"\x99" * 32
    assert merkle.verify_anchor(leaf, b"", wrong_root) is False
