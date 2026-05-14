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

"""Step-name-based verification trace framework.

Per the user direction in 09.06 Phase 1: tampering tests compare verification
*traces* (which step PASSed, which step FAILed, attribution) — not just verdicts.
Step names are the comparison vocabulary.

Two correct implementations may reject identically with different exception
classes. Two correct implementations may also reject identically but at
different *steps* — that is a finding (the spec is not nailing down which check
should win for the tampering class).

Step names follow the OWP_SPECIFICATION.md §7 procedure:

    01_MAGIC_BYTES          — file starts with "OWP1"
    02_CBOR_HEADER_PARSE    — header CBOR map decodes
    03_HEADER_FIELD_SET     — required keys (v, alg, ct, len, h) present and valid
    04_PAYLOAD_LENGTH       — file length == cbor_end + header.len
    05_PAYLOAD_HASH         — SHA-256 of payload bytes equals header.h
    06_PROTOBUF_PARSE       — payload decodes as OndeWitnessProof
    07_VERSION              — OndeWitnessProof.version major == 1
    08_PRODUCER_FINGERPRINT — recomputed SHA-256(SPKI DER) == declared fingerprint
    09_TRUST                — fingerprint ∈ trust set
    10_SCHEMA_HASHES        — every SchemaEntry.hash matches SHA-256(proto_bytes)
    11_CHAIN_ALGORITHM      — ChainProof.algorithm == "SHA256"
    12_ANCHOR_PATH_COUNTS   — len(merkle_paths) == len(anchors) - 1
    13_MERKLE_RECONSTRUCT_i — sibling-path reconstruction matches anchors[i]
    14_SUBJECT_ENDPOINTS    — subject.from_hash/to_hash match anchors[0]/[-1]
    15_SIGNATURE_RECONSTRUCT— signed-bytes range identified
    16_SIGNATURE_VERIFY     — ECDSA-P256 signature valid

Step IDs are stable across spec revisions; spec patches that re-order steps add
new IDs rather than renaming existing ones. Comparing traces by step ID is more
robust than comparing by exception class or human-readable error message.
"""

from __future__ import annotations

import dataclasses
from enum import Enum
from typing import Any


class StepStatus(str, Enum):
    """Outcome of a single verification step."""
    PASS = "PASS"
    FAIL = "FAIL"
    SKIPPED = "SKIPPED"  # step not run because an earlier step failed


@dataclasses.dataclass(frozen=True)
class TraceStep:
    """One step in a verification trace.

    The trace is a flat ordered list of these. The first FAIL is the verdict.
    Cross-impl comparison: two verifiers conform if they emit the same FIRST
    FAILing step_id with the same attribution path.
    """
    step_id: str               # e.g. "05_PAYLOAD_HASH" — stable cross-version key
    status: StepStatus
    attribution: str           # "field name" or "anchor[3]" or "n/a" — spec §7's "smallest unit"
    detail: str = ""           # human-readable explanation; not part of comparison

    def __str__(self) -> str:
        s = f"{self.step_id} {self.status.value}"
        if self.attribution:
            s += f" @{self.attribution}"
        if self.detail:
            s += f" — {self.detail}"
        return s


class Trace:
    """Mutable accumulator for verification trace steps.

    Append-only: once a step is added, it is not modified. The verdict is
    derived from the steps: PASS iff every step PASSed; FAIL with first failing
    step_id otherwise.
    """

    def __init__(self) -> None:
        self._steps: list[TraceStep] = []
        self._stopped: bool = False

    def step(
        self,
        step_id: str,
        ok: bool,
        attribution: str = "n/a",
        detail: str = "",
    ) -> bool:
        """Record one step. Returns ``ok`` for callsite control flow.

        Once a FAIL has been recorded, subsequent ``step(...)`` calls are
        ignored (steps after a failure are SKIPPED in the trace, but the trace
        still advances cleanly without recording bogus outcomes).
        """
        if self._stopped:
            self._steps.append(TraceStep(step_id, StepStatus.SKIPPED, attribution, detail))
            return ok
        status = StepStatus.PASS if ok else StepStatus.FAIL
        self._steps.append(TraceStep(step_id, status, attribution, detail))
        if not ok:
            self._stopped = True
        return ok

    def skip(self, step_id: str, attribution: str = "n/a", detail: str = "") -> None:
        """Explicitly mark a step as skipped (e.g. step 9 when trust set is wildcard)."""
        self._steps.append(TraceStep(step_id, StepStatus.SKIPPED, attribution, detail))

    @property
    def steps(self) -> list[TraceStep]:
        return list(self._steps)

    @property
    def verdict(self) -> StepStatus:
        if any(s.status == StepStatus.FAIL for s in self._steps):
            return StepStatus.FAIL
        return StepStatus.PASS

    @property
    def first_failure(self) -> TraceStep | None:
        for s in self._steps:
            if s.status == StepStatus.FAIL:
                return s
        return None

    def to_dict(self) -> dict[str, Any]:
        """Machine-readable form for cross-impl comparison + JSON output."""
        return {
            "verdict": self.verdict.value,
            "first_failure": (
                None if self.first_failure is None else dataclasses.asdict(self.first_failure)
            ),
            "steps": [dataclasses.asdict(s) for s in self._steps],
        }

    def __str__(self) -> str:
        return "\n".join(str(s) for s in self._steps)
