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

"""End-to-end orchestrator test.

Constructs an `.ctp` byte sequence in-memory using the same hand-rolled
encoding the verifier reads. Verifies the orchestrator emits a clean PASS
trace through all 16 verification steps. Tampers each piece in turn and
verifies the orchestrator stops at the right step with the right
attribution.

Phase 1 deliverable: this single integration test plus the per-component
unit tests confirms the verifier composes correctly. The full corpus (30+
valid + 20+ tampered files generated from the Java SDK) lands in Phase 2.
"""

import hashlib
import struct

import pytest

crypto = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from carvetrace_verify import verify
from carvetrace_verify.trace import StepStatus


# ---------- minimal protobuf-message and CBOR-header builders ----------

def _varint(n: int) -> bytes:
    out = bytearray()
    while n > 0x7F:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n & 0x7F)
    return bytes(out)


def _tag(field_number: int, wire_type: int) -> bytes:
    return _varint((field_number << 3) | wire_type)


def _len_delim(field_number: int, payload: bytes) -> bytes:
    return _tag(field_number, 2) + _varint(len(payload)) + payload


def _varint_field(field_number: int, value: int) -> bytes:
    # Two's-complement encoding for negative varints (Protobuf int64 convention).
    if value < 0:
        value &= (1 << 64) - 1
    return _tag(field_number, 0) + _varint(value)


def _cbor_text(s: str) -> bytes:
    b = s.encode("utf-8")
    if len(b) < 24:
        return bytes([0x60 | len(b)]) + b
    return bytes([0x78, len(b)]) + b


def _cbor_uint(n: int) -> bytes:
    if n < 24:
        return bytes([n])
    if n < 256:
        return bytes([0x18, n])
    if n < 65536:
        return b"\x19" + struct.pack(">H", n)
    return b"\x1a" + struct.pack(">I", n)


def _cbor_bytes(b: bytes) -> bytes:
    if len(b) < 24:
        return bytes([0x40 | len(b)]) + b
    return bytes([0x58, len(b)]) + b


# ---------- end-to-end fixture builder ----------

def _build_valid_owp() -> tuple[bytes, str]:
    """Build a minimum valid OWP file. Returns ``(file_bytes, expected_fingerprint_hex)``."""
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fingerprint_hex = hashlib.sha256(pub_der).hexdigest()

    # Single-leaf chain proof — vector A shape from CTP §8.1.
    leaf = hashlib.sha256(b"the-only-leaf").digest()
    genesis = b"\x00" * 32
    anchors = [genesis, leaf]
    # merkle_paths[0] is the path that reconstructs anchors[1] from anchors[0]
    # used as the leaf. With a single-event tree, the leaf IS the root, so the
    # path is empty bytes.
    merkle_paths = [b""]

    # ProofSubject: log="vector-a", producer_id="acme", event_count=1,
    # from_hash=genesis, to_hash=leaf, from_hlc=0, to_hlc=1.
    subject_bytes = b"".join([
        _len_delim(1, b"vector-a"),
        _len_delim(2, b"acme"),
        _varint_field(3, 1),
        _len_delim(4, genesis),
        _len_delim(5, leaf),
        _varint_field(6, 0),
        _varint_field(7, 1),
    ])
    # ChainProof: anchors=[genesis, leaf], merkle_paths=[b""], algorithm="SHA256".
    chain_bytes = b"".join([
        _len_delim(1, anchors[0]),
        _len_delim(1, anchors[1]),
        _len_delim(2, merkle_paths[0]),
        _len_delim(3, b"SHA256"),
        # field 4 (full_audit) is absent → treated as false; spec doesn't
        # require it for verification.
    ])
    # ProducerIdentity: public_key_pem + key_fingerprint (lowercase hex).
    producer_bytes = b"".join([
        _len_delim(1, pub_pem),
        _len_delim(2, fingerprint_hex.encode("ascii")),
        _varint_field(3, 0),
        # field 4 (previous_key_pem) absent.
    ])

    # Compose fields 1–8 of CtpWitnessProof:
    # field 1: version uint32 = 0x010000 (v1.0.0 packed)
    # field 3: subject (ProofSubject)
    # field 4: chain_proof (ChainProof)
    # field 5: producer (ProducerIdentity)
    # (fields 2, 6, 7, 8 are optional and skipped here)
    fields_1_to_8 = b"".join([
        _varint_field(1, 0x010000),
        _len_delim(3, subject_bytes),
        _len_delim(4, chain_bytes),
        _len_delim(5, producer_bytes),
    ])
    signature_der = priv.sign(fields_1_to_8, ec.ECDSA(hashes.SHA256()))
    payload = fields_1_to_8 + _len_delim(9, signature_der)

    # CBOR header
    h = hashlib.sha256(payload).digest()
    header_pairs = [
        (_cbor_text("v"), _cbor_uint(1)),
        (_cbor_text("alg"), _cbor_text("SHA256")),
        (_cbor_text("ct"), _cbor_text("application/carvetrace.witness.v1")),
        (_cbor_text("len"), _cbor_uint(len(payload))),
        (_cbor_text("h"), _cbor_bytes(h)),
    ]
    header_bytes = bytes([0xa0 | len(header_pairs)]) + b"".join(
        k + v for k, v in header_pairs
    )
    return b"CTP1" + header_bytes + payload, fingerprint_hex


# ---------- tests ----------


def test_end_to_end_valid_owp_passes() -> None:
    """Build an OWP file from scratch; orchestrator verdict is PASS through all 16 steps."""
    buf, _ = _build_valid_owp()
    trace = verify(buf)
    assert trace.verdict == StepStatus.PASS, "\n" + str(trace)
    step_ids = [s.step_id for s in trace.steps]
    # Spot-check that every major step ran (or was explicitly skipped).
    assert "01_MAGIC_BYTES" in step_ids
    assert "06_PROTOBUF_PARSE" in step_ids
    assert "07_VERSION" in step_ids
    assert "08_PRODUCER_FINGERPRINT" in step_ids
    assert "13_MERKLE_RECONSTRUCT_*" in step_ids
    assert "16_SIGNATURE_VERIFY" in step_ids


def test_bad_magic_fails_at_step_01() -> None:
    buf, _ = _build_valid_owp()
    bad = b"BAD!" + buf[4:]
    trace = verify(bad)
    assert trace.verdict == StepStatus.FAIL
    assert trace.first_failure.step_id == "01_MAGIC_BYTES"
    assert trace.first_failure.attribution == "file"


def test_tampered_payload_fails_at_step_05() -> None:
    """Flipping one byte in the protobuf payload is caught by the header.h check."""
    buf, _ = _build_valid_owp()
    bad = bytearray(buf)
    bad[-1] ^= 0xFF
    trace = verify(bytes(bad))
    assert trace.verdict == StepStatus.FAIL
    assert trace.first_failure.step_id == "05_PAYLOAD_HASH"
    assert trace.first_failure.attribution == "header.h"


def test_trust_set_excludes_producer() -> None:
    buf, fp = _build_valid_owp()
    trace = verify(buf, trust_fingerprints={"00" * 32})  # arbitrary not-this-fp
    assert trace.verdict == StepStatus.FAIL
    assert trace.first_failure.step_id == "09_TRUST"


def test_trust_set_includes_producer() -> None:
    buf, fp = _build_valid_owp()
    trace = verify(buf, trust_fingerprints={fp})
    assert trace.verdict == StepStatus.PASS


def test_to_dict_shape() -> None:
    """The trace's JSON shape is the cross-impl comparison vocabulary."""
    buf, _ = _build_valid_owp()
    d = verify(buf).to_dict()
    assert d["verdict"] == "PASS"
    assert d["first_failure"] is None
    assert isinstance(d["steps"], list)
    assert all("step_id" in s for s in d["steps"])
