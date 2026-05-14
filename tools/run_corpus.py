#!/usr/bin/env python3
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

"""Run the Python verifier against every fixture in `tests/corpus/` and
compare against `tests/corpus/expected.json`.

For each fixture:

  * Read the file, run :func:`carvetrace_verify.verify`.
  * Compare the resulting verdict (PASS/FAIL) against expected.
  * If FAIL, compare ``first_failure.step_id`` and ``first_failure.attribution``
    against expected.

Exit code is 0 only when every fixture matches expectations exactly.
Mismatches are printed with the actual vs expected step ID — that's the
load-bearing finding for cross-impl conformance per OWP §7's deterministic-
output guarantee.
"""

from __future__ import annotations

import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
CORPUS = REPO / "tests" / "corpus"
EXPECTED_FILE = CORPUS / "expected.json"

sys.path.insert(0, str(REPO))
from carvetrace_verify import verify
from carvetrace_verify.trace import StepStatus


def main() -> int:
    expected = json.loads(EXPECTED_FILE.read_text())
    print(f"Corpus: {len(expected)} fixtures expected")
    print()

    files = []
    for sub in ("valid", "tampered"):
        files.extend(sorted((CORPUS / sub).iterdir()))
    files = [f for f in files if f.suffix == ".owp"]

    matches = 0
    mismatches = 0
    missing = 0

    for fp in files:
        if fp.name not in expected:
            print(f"  MISSING-EXPECTED  {fp.name} — no row in expected.json")
            missing += 1
            continue
        exp = expected[fp.name]
        buf = fp.read_bytes()
        trace = verify(buf)
        actual_verdict = trace.verdict.value
        actual_step = trace.first_failure.step_id if trace.first_failure else None
        actual_attr = trace.first_failure.attribution if trace.first_failure else None

        match = (
            actual_verdict == exp["verdict"]
            and actual_step == exp["first_failure_step"]
            and actual_attr == exp["attribution"]
        )
        if match:
            matches += 1
            indicator = "OK"
            print(f"  {indicator}  {fp.name:55} {actual_verdict:5} "
                  f"{actual_step or '—':28} {actual_attr or '—'}")
        else:
            mismatches += 1
            indicator = "MISMATCH"
            print(f"  {indicator}  {fp.name}")
            print(f"           expected: verdict={exp['verdict']:5}  step={exp['first_failure_step']!r:30}  attr={exp['attribution']!r}")
            print(f"           actual:   verdict={actual_verdict:5}  step={actual_step!r:30}  attr={actual_attr!r}")

    print()
    print("=" * 70)
    print(f"  matches:    {matches}")
    print(f"  mismatches: {mismatches}")
    print(f"  missing:    {missing}")
    print(f"  TOTAL:      {len(files)}")
    return 0 if mismatches == 0 and missing == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
