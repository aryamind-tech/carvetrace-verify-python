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

"""Phase 3 cross-validation harness — Java verifier vs Python verifier.

Iterates every fixture in `tests/corpus/{valid,tampered}/`, runs both
verifiers, compares verdicts + axis + attribution. Any disagreement is a
finding per CTP §7's deterministic-output guarantee:

    "For a given (file bytes, trust set) input, verification produces the
    same PASS / FAIL(reason, attribution) output every time, on every
    conforming implementation, on every platform."

The two verifiers emit different granularities:

  * Python emits 16 step IDs (01_MAGIC_BYTES … 16_SIGNATURE_VERIFY) per
    :mod:`carvetrace_verify.trace`.
  * Java emits 5 axis-level check categories: ``file_format``,
    ``schema_references``, ``chain_integrity``, ``merkle_inclusion``,
    ``signature``.

The Python step IDs map onto Java axes via :data:`PY_STEP_TO_JAVA_AXIS`
below. The harness compares at the AXIS level (lossy on the Python side
but matches what the Java verifier reports). Attribution strings are
compared semantically — both implementations name the field the failure
points at (e.g. ``CtpWitnessProof.proof_signature``), even if the human
prose around the field name differs.

Outputs:

  * Console summary
  * ``tests/corpus/cross_impl_report.json`` — full per-fixture record

Exit code 0 only when every fixture's verdicts + axes + attributions
agree. Non-zero exit on any disagreement; the report tells you which
fixture and which dimension diverged.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
CORPUS = REPO / "tests" / "corpus"
REPORT = CORPUS / "cross_impl_report.json"

# Default location of the Java CLI shaded jar — built via `mvn -DskipTests
# package` in the carvetrace-verify repo. Override with the CARVETRACE_VERIFY_CLI env
# var.
DEFAULT_JAR = REPO.parent / "carvetrace-verify" / "target" / "carvetrace-verify-0.1.0-SNAPSHOT-cli.jar"

sys.path.insert(0, str(REPO))
from carvetrace_verify import verify
from carvetrace_verify.trace import StepStatus


# Python step ID → Java axis. Steps marked None are SKIPPED in the trace
# (e.g. wildcard trust set) and don't contribute to a failure axis.
#
# Java's six axis categories (per VerificationReport.Result + the CLI's
# ``checks`` map): file_format, producer_identity, schema_references,
# chain_integrity, merkle_inclusion, signature. The Python verifier emits
# 16 step IDs that map onto these six axes one-to-many.
PY_STEP_TO_JAVA_AXIS: dict[str, str | None] = {
    "01_MAGIC_BYTES":           "file_format",
    "02_CBOR_HEADER_PARSE":     "file_format",
    "03_HEADER_FIELD_SET":      "file_format",
    "04_PAYLOAD_LENGTH":        "file_format",
    "05_PAYLOAD_HASH":          "file_format",
    "06_PROTOBUF_PARSE":        "file_format",
    "07_VERSION":               "file_format",
    "08_PRODUCER_FINGERPRINT":  "producer_identity",  # Java's distinct 6th axis
    "09_TRUST":                 None,                 # SKIPPED on wildcard; Java CLI doesn't have a separate trust step
    "10_SCHEMA_HASHES":         "schema_references",
    "11_CHAIN_ALGORITHM":       "chain_integrity",
    "12_ANCHOR_PATH_COUNTS":    "chain_integrity",
    "13_MERKLE_RECONSTRUCT_*":  "merkle_inclusion",   # the aggregated step; per-i variants below
    "14_SUBJECT_ENDPOINTS":     "chain_integrity",
    "15_SIGNATURE_RECONSTRUCT": "signature",
    "16_SIGNATURE_VERIFY":      "signature",
}


# Verdict equivalence. The CTP §7 contract is a 2-state PASS/FAIL output;
# both Java and Python verifiers now report 2-state public results
# (Java's collapse landed in F-4(a)). The "ERROR" entry is retained
# defensively in case an older verifier binary surfaces — it maps to
# FAIL like FAILED. Once the Java CLI jar build is rebuilt post-F-4(a)
# the ERROR branch is dead code; harmless to keep for back-compat.
def normalize_verdict(verdict: str | None) -> str:
    if verdict == "VERIFIED" or verdict == "PASS":
        return "PASS"
    if verdict in ("FAILED", "FAIL", "ERROR"):
        return "FAIL"
    return verdict or "UNKNOWN"


def py_step_to_axis(step_id: str | None) -> str | None:
    if step_id is None:
        return None
    if step_id.startswith("13_MERKLE_RECONSTRUCT_"):
        return "merkle_inclusion"
    return PY_STEP_TO_JAVA_AXIS.get(step_id)


def normalize_attribution(attr: str | None) -> str | None:
    """Lowercase + strip the leading 'header.' prefix etc. for tolerant comparison.

    Java says ``alg``, Python says ``header.alg``. Java says ``header``,
    Python says ``header``. We normalize both to a stable form so semantic
    equivalence reads as match.
    """
    if attr is None:
        return None
    s = attr.strip().lower()
    # Strip common prefixes that differ between implementations.
    for prefix in ("header.", "carvetracewitnessproof.", "proofsubject.", "producer", "schemaentry["):
        if s.startswith(prefix):
            s = s[len(prefix):]
            break
    return s


def run_python(buf: bytes) -> dict:
    trace = verify(buf)
    fail = trace.first_failure
    return {
        "verdict": "VERIFIED" if trace.verdict == StepStatus.PASS else "FAILED",
        "step_id": fail.step_id if fail else None,
        "axis": py_step_to_axis(fail.step_id) if fail else None,
        "attribution": fail.attribution if fail else None,
    }


def run_java(jar: pathlib.Path, fixture: pathlib.Path) -> dict:
    """Invoke the Java CLI; parse its JSON output."""
    res = subprocess.run(
        ["java", "-jar", str(jar), "--json", str(fixture)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    # The CLI's exit codes per its docstring: 0 VERIFIED, 1 verification
    # failed. Non-zero with output is fine — JSON has the verdict.
    try:
        out = json.loads(res.stdout)
    except json.JSONDecodeError as e:
        return {
            "verdict": "JAVA-CLI-ERROR",
            "axis": None,
            "attribution": None,
            "raw_stdout": res.stdout[:500],
            "raw_stderr": res.stderr[:500],
            "error": str(e),
        }
    failure = out.get("failure", {}) or {}
    return {
        "verdict": out.get("result"),
        "axis": failure.get("check"),
        "attribution": failure.get("attribution"),
        "reason": failure.get("reason"),
    }


def compare(py: dict, jv: dict) -> dict:
    """Return a triplet of agreement flags: verdict / axis / attribution.

    Verdict comparison normalises to the CTP §7 2-state contract: any
    non-PASS Java verdict (FAILED, ERROR) maps to "FAIL" for comparison.
    """
    py_norm = normalize_verdict(py["verdict"])
    jv_norm = normalize_verdict(jv["verdict"])
    verdict_match = py_norm == jv_norm
    if py_norm == "PASS":
        axis_match = (py["axis"] is None and jv["axis"] is None)
        attr_match = (py["attribution"] is None and jv["attribution"] is None)
    else:
        axis_match = py["axis"] == jv["axis"]
        attr_match = (
            normalize_attribution(py["attribution"])
            == normalize_attribution(jv["attribution"])
        )
    return {
        "verdict_match": verdict_match,
        "axis_match": axis_match,
        "attribution_match": attr_match,
        "full_agreement": verdict_match and axis_match and attr_match,
    }


def main() -> int:
    jar_path = pathlib.Path(
        __import__("os").environ.get("CARVETRACE_VERIFY_CLI", str(DEFAULT_JAR))
    )
    if not jar_path.exists():
        print(f"ERROR: Java CLI jar not found at {jar_path}", file=sys.stderr)
        print("Build it with:  cd carvetrace-verify && mvn -DskipTests package", file=sys.stderr)
        return 2

    fixtures: list[pathlib.Path] = []
    for sub in ("valid", "tampered"):
        fixtures.extend(sorted((CORPUS / sub).iterdir()))
    fixtures = [f for f in fixtures if f.suffix == ".ctp"]

    print(f"Cross-impl harness: {len(fixtures)} fixtures, jar={jar_path}")
    print()

    rows: list[dict] = []
    full_agreements = 0
    disagreements = 0

    for fp in fixtures:
        buf = fp.read_bytes()
        py_result = run_python(buf)
        jv_result = run_java(jar_path, fp)
        agreement = compare(py_result, jv_result)
        if agreement["full_agreement"]:
            full_agreements += 1
        else:
            disagreements += 1

        rows.append({
            "fixture": fp.name,
            "kind": fp.parent.name,
            "python": py_result,
            "java": jv_result,
            "agreement": agreement,
        })

        v = "✓" if agreement["full_agreement"] else "✗"
        print(
            f"  {v} {fp.name:55} "
            f"py={py_result['verdict']:8} {py_result['axis'] or '—':18} "
            f"jv={jv_result['verdict']:8} {jv_result['axis'] or '—':18}"
        )
        if not agreement["full_agreement"]:
            print(
                f"      DIFF  verdict={agreement['verdict_match']}  "
                f"axis={agreement['axis_match']}  attribution={agreement['attribution_match']}"
            )
            print(f"      py.attribution = {py_result['attribution']!r}")
            print(f"      jv.attribution = {jv_result['attribution']!r}")

    REPORT.write_text(json.dumps({
        "summary": {
            "fixtures": len(fixtures),
            "full_agreements": full_agreements,
            "disagreements": disagreements,
        },
        "axis_mapping": {k: v for k, v in PY_STEP_TO_JAVA_AXIS.items()},
        "rows": rows,
    }, indent=2) + "\n")

    print()
    print("=" * 70)
    print(f"  fixtures:        {len(fixtures)}")
    print(f"  full agreements: {full_agreements}")
    print(f"  disagreements:   {disagreements}")
    print(f"  report:          {REPORT.relative_to(REPO)}")
    return 0 if disagreements == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
