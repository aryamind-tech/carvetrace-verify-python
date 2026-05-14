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

"""Typed accessors for ``OndeWitnessProof`` and its nested messages.

Field numbers and types from `OWP_SPECIFICATION.md` §4. Only the fields needed
by the verifier (per OWP §7's 17-step verification procedure) are exposed.
Fields not exercised by any verification step are skipped intentionally; a
future patch that adds a new verification step adds the accessor at the same
time.
"""

from __future__ import annotations

import dataclasses

from . import proto_reader as pr


@dataclasses.dataclass(frozen=True)
class ProofSubject:
    """OWP §4.2 — what range of which log this proof attests."""
    log: str
    producer_id: str
    event_count: int
    from_hash: bytes
    to_hash: bytes
    from_hlc: int
    to_hlc: int


@dataclasses.dataclass(frozen=True)
class ChainProof:
    """OWP §4.3 — Merkle anchors and sibling paths."""
    anchors: list[bytes]
    merkle_paths: list[bytes]
    algorithm: str
    full_audit: bool


@dataclasses.dataclass(frozen=True)
class ProducerIdentity:
    """OWP §4.4 — public-key material identifying the producer."""
    public_key_pem: bytes
    key_fingerprint: str
    valid_from_hlc: int
    previous_key_pem: bytes


@dataclasses.dataclass(frozen=True)
class SchemaEntry:
    """OWP §4.6 — one entry of the schema registry."""
    hash: bytes
    event_type: str
    version: int
    proto_bytes: bytes
    published_at: int


@dataclasses.dataclass(frozen=True)
class SchemaRegistry:
    """OWP §4.6 — schemas needed to interpret events covered by this proof."""
    schemas: list[SchemaEntry]
    log_head_hash: bytes


@dataclasses.dataclass(frozen=True)
class OndeWitnessProof:
    """OWP §4.1 — top-level envelope.

    The verifier needs only a subset of fields. Those left as ``None`` were
    not present in the on-disk message (Protobuf default for unset
    length-delimited fields); a verifier check that requires them treats
    absence as a failure.
    """
    version: int
    subject: ProofSubject | None
    chain_proof: ChainProof | None
    producer: ProducerIdentity | None
    schemas: SchemaRegistry | None
    proof_signature: bytes
    # Byte slice of the on-disk payload covering fields 1–8 (everything
    # except the proof_signature field). Per OWP §6.4 RECOMMENDED, this is
    # the input to signature verification — using the actual on-disk bytes
    # avoids the "drop unknown fields on re-serialize" trap.
    signed_bytes: bytes


def _parse_proof_subject(raw: bytes) -> ProofSubject:
    log = ""
    producer_id = ""
    event_count = 0
    from_hash = b""
    to_hash = b""
    from_hlc = 0
    to_hlc = 0
    for fnum, wt, val, _, _ in pr.iter_fields(raw):
        if fnum == 1 and wt == pr.WIRE_LEN_DELIMITED:
            log = pr.read_string(val)
        elif fnum == 2 and wt == pr.WIRE_LEN_DELIMITED:
            producer_id = pr.read_string(val)
        elif fnum == 3 and wt == pr.WIRE_VARINT:
            v, _ = pr.read_varint(val, 0)
            event_count = pr.varint_to_int64(v)
        elif fnum == 4 and wt == pr.WIRE_LEN_DELIMITED:
            from_hash = val
        elif fnum == 5 and wt == pr.WIRE_LEN_DELIMITED:
            to_hash = val
        elif fnum == 6 and wt == pr.WIRE_VARINT:
            v, _ = pr.read_varint(val, 0)
            from_hlc = pr.varint_to_int64(v)
        elif fnum == 7 and wt == pr.WIRE_VARINT:
            v, _ = pr.read_varint(val, 0)
            to_hlc = pr.varint_to_int64(v)
    return ProofSubject(log, producer_id, event_count, from_hash, to_hash, from_hlc, to_hlc)


def _parse_chain_proof(raw: bytes) -> ChainProof:
    anchors: list[bytes] = []
    paths: list[bytes] = []
    algorithm = ""
    full_audit = False
    for fnum, wt, val, _, _ in pr.iter_fields(raw):
        if fnum == 1 and wt == pr.WIRE_LEN_DELIMITED:
            anchors.append(val)
        elif fnum == 2 and wt == pr.WIRE_LEN_DELIMITED:
            paths.append(val)
        elif fnum == 3 and wt == pr.WIRE_LEN_DELIMITED:
            algorithm = pr.read_string(val)
        elif fnum == 4 and wt == pr.WIRE_VARINT:
            v, _ = pr.read_varint(val, 0)
            full_audit = bool(v)
        # Field 5 (causal_links) is advisory per OWP §4.3 — verifier ignores.
    return ChainProof(anchors, paths, algorithm, full_audit)


def _parse_producer_identity(raw: bytes) -> ProducerIdentity:
    pem = b""
    fingerprint = ""
    valid_from = 0
    prev = b""
    for fnum, wt, val, _, _ in pr.iter_fields(raw):
        if fnum == 1 and wt == pr.WIRE_LEN_DELIMITED:
            pem = val
        elif fnum == 2 and wt == pr.WIRE_LEN_DELIMITED:
            fingerprint = pr.read_string(val)
        elif fnum == 3 and wt == pr.WIRE_VARINT:
            v, _ = pr.read_varint(val, 0)
            valid_from = pr.varint_to_int64(v)
        elif fnum == 4 and wt == pr.WIRE_LEN_DELIMITED:
            prev = val
    return ProducerIdentity(pem, fingerprint, valid_from, prev)


def _parse_schema_entry(raw: bytes) -> SchemaEntry:
    h = b""
    et = ""
    ver = 0
    pb = b""
    pub = 0
    for fnum, wt, val, _, _ in pr.iter_fields(raw):
        if fnum == 1 and wt == pr.WIRE_LEN_DELIMITED:
            h = val
        elif fnum == 2 and wt == pr.WIRE_LEN_DELIMITED:
            et = pr.read_string(val)
        elif fnum == 3 and wt == pr.WIRE_VARINT:
            v, _ = pr.read_varint(val, 0)
            ver = v & 0xFFFFFFFF
        elif fnum == 4 and wt == pr.WIRE_LEN_DELIMITED:
            pb = val
        elif fnum == 5 and wt == pr.WIRE_VARINT:
            v, _ = pr.read_varint(val, 0)
            pub = pr.varint_to_int64(v)
    return SchemaEntry(h, et, ver, pb, pub)


def _parse_schema_registry(raw: bytes) -> SchemaRegistry:
    entries: list[SchemaEntry] = []
    log_head = b""
    for fnum, wt, val, _, _ in pr.iter_fields(raw):
        if fnum == 1 and wt == pr.WIRE_LEN_DELIMITED:
            entries.append(_parse_schema_entry(val))
        elif fnum == 2 and wt == pr.WIRE_LEN_DELIMITED:
            log_head = val
    return SchemaRegistry(entries, log_head)


def parse_owp_payload(payload: bytes) -> OndeWitnessProof:
    """Parse the protobuf payload section of an `.owp` file.

    Implements the minimum decoding the verifier needs per OWP §7 steps 6+.
    Field 9 (``proof_signature``) is captured separately, and ``signed_bytes``
    holds the on-disk byte slice covering fields 1–8 — the canonical input to
    §5.3 signature verification (RECOMMENDED approach per OWP §6.4).
    """
    version = 0
    subject: ProofSubject | None = None
    chain: ChainProof | None = None
    producer: ProducerIdentity | None = None
    schemas: SchemaRegistry | None = None
    proof_signature = b""

    # Identify the byte ranges of each field so we can later concatenate
    # fields 1–8 verbatim (not re-encoded) for signature verification.
    field_slices: list[tuple[int, int, int]] = []  # (field_number, start, end)
    for fnum, wt, val, fstart, fend in pr.iter_fields(payload):
        field_slices.append((fnum, fstart, fend))
        if fnum == 1 and wt == pr.WIRE_VARINT:
            v, _ = pr.read_varint(val, 0)
            version = v & 0xFFFFFFFF
        elif fnum == 3 and wt == pr.WIRE_LEN_DELIMITED:
            subject = _parse_proof_subject(val)
        elif fnum == 4 and wt == pr.WIRE_LEN_DELIMITED:
            chain = _parse_chain_proof(val)
        elif fnum == 5 and wt == pr.WIRE_LEN_DELIMITED:
            producer = _parse_producer_identity(val)
        elif fnum == 7 and wt == pr.WIRE_LEN_DELIMITED:
            schemas = _parse_schema_registry(val)
        elif fnum == 9 and wt == pr.WIRE_LEN_DELIMITED:
            proof_signature = val
        # Fields 2 (generated_at_hlc), 6 (verification), 8 (contract) are
        # not actively used by the verifier today — the spec treats them as
        # advisory or producer self-attestation. They still need to be
        # included in signed_bytes (below), which is why we collected slices
        # from every field rather than just the ones we care about.

    # Compose signed_bytes: concatenate the on-disk bytes of every field
    # whose number is in 1..8, preserving order. Per OWP §6.4 RECOMMENDED,
    # this avoids the re-serialize-and-drop-unknowns trap.
    signed_parts = [
        payload[start:end]
        for fnum, start, end in field_slices
        if 1 <= fnum <= 8
    ]
    signed_bytes = b"".join(signed_parts)

    return OndeWitnessProof(
        version=version,
        subject=subject,
        chain_proof=chain,
        producer=producer,
        schemas=schemas,
        proof_signature=proof_signature,
        signed_bytes=signed_bytes,
    )
