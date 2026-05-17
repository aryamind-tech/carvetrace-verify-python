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

"""Phase 3 cross-validation harness — Java + Python (+ optional WASM) verifiers.

USER.REPORT.UPGRADE.V2 D8 — adds optional WASM runner so all three
canonical implementations can be cross-checked in one pass. The WASM
runner is opt-in via --wasm-runner <path-to-Node.js-script> so the
default invocation stays Java↔Python (matching the pre-D8 behaviour).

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


def run_wasm(node_script: pathlib.Path, fixture: pathlib.Path) -> dict | None:
    """Optional D8 — invoke a Node.js wrapper around the WASM verifier.

    The wrapper script (typically carvetrace-verify-wasm/tests/conformance/single_fixture.js)
    must accept a single positional argument (fixture path) and print compact JSON to
    stdout with the same shape as Java's --json output : ``{result, failure: {check, attribution}}``.

    Returns None when ``node_script`` is None (WASM not requested) so the rest of the
    harness keeps its pairwise behaviour.
    """
    if node_script is None:
        return None
    try:
        res = subprocess.run(
            ["node", str(node_script), str(fixture)],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except FileNotFoundError:
        return {
            "verdict": "WASM-NO-NODE",
            "axis": None,
            "attribution": None,
            "error": "node executable not found on PATH",
        }
    try:
        out = json.loads(res.stdout)
    except json.JSONDecodeError as e:
        return {
            "verdict": "WASM-CLI-ERROR",
            "axis": None,
            "attribution": None,
            "raw_stdout": res.stdout[:500],
            "raw_stderr": res.stderr[:500],
            "error": str(e),
        }
    failure = out.get("failure", {}) or {}
    return {
        "verdict": out.get("result") or out.get("verdict"),
        "axis": failure.get("check"),
        "attribution": failure.get("attribution"),
        "reason": failure.get("reason"),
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


def parse_args(argv: list[str]) -> tuple[pathlib.Path | None, bool]:
    """Tiny arg parser : --wasm-runner <path> and a help flag. Avoids the argparse
    boilerplate so this script stays drop-in for the pre-D8 CI invocations."""
    wasm = None
    i = 0
    while i < len(argv):
        if argv[i] == "--wasm-runner" and i + 1 < len(argv):
            wasm = pathlib.Path(argv[i + 1])
            i += 2
            continue
        if argv[i] in ("-h", "--help"):
            print(
                "Usage: run_cross_impl.py [--wasm-runner <node-script>]\n\n"
                "  Java path:   $CARVETRACE_VERIFY_CLI or default jar location\n"
                "  Python path: in-process via carvetrace_verify\n"
                "  WASM path:   optional, requires `node` on PATH and a wrapper\n"
                "               script that prints JSON {result, failure: {...}} for"
                "               a single fixture argument\n"
            )
            return None, True
        i += 1
    return wasm, False


def main() -> int:
    wasm_runner, asked_help = parse_args(sys.argv[1:])
    if asked_help:
        return 0
    jar_path = pathlib.Path(
        __import__("os").environ.get("CARVETRACE_VERIFY_CLI", str(DEFAULT_JAR))
    )
    if not jar_path.exists():
        print(f"ERROR: Java CLI jar not found at {jar_path}", file=sys.stderr)
        print("Build it with:  cd carvetrace-verify && mvn -DskipTests package", file=sys.stderr)
        return 2
    if wasm_runner is not None and not wasm_runner.exists():
        print(f"ERROR: --wasm-runner path not found: {wasm_runner}", file=sys.stderr)
        return 2

    fixtures: list[pathlib.Path] = []
    for sub in ("valid", "tampered"):
        fixtures.extend(sorted((CORPUS / sub).iterdir()))
    fixtures = [f for f in fixtures if f.suffix == ".ctp"]

    wasm_status = "ON" if wasm_runner else "OFF (pairwise Java↔Python only)"
    print(
        f"Cross-impl harness: {len(fixtures)} fixtures, jar={jar_path}, wasm={wasm_status}"
    )
    print()

    rows: list[dict] = []
    full_agreements = 0
    disagreements = 0

    for fp in fixtures:
        buf = fp.read_bytes()
        py_result = run_python(buf)
        jv_result = run_java(jar_path, fp)
        wm_result = run_wasm(wasm_runner, fp) if wasm_runner else None
        agreement = compare(py_result, jv_result)
        # D8 — three-way agreement : the WASM verdict must also match (normalised).
        three_way_ok = agreement["full_agreement"]
        if wm_result is not None:
            wm_norm = normalize_verdict(wm_result.get("verdict"))
            jv_norm = normalize_verdict(jv_result["verdict"])
            wasm_verdict_match = wm_norm == jv_norm
            wasm_axis_match = True
            if wm_norm != "PASS":
                wasm_axis_match = wm_result.get("axis") == jv_result.get("axis")
            three_way_ok = three_way_ok and wasm_verdict_match and wasm_axis_match
            agreement["wasm_verdict_match"] = wasm_verdict_match
            agreement["wasm_axis_match"] = wasm_axis_match
            agreement["three_way_agreement"] = three_way_ok

        if three_way_ok:
            full_agreements += 1
        else:
            disagreements += 1

        row = {
            "fixture": fp.name,
            "kind": fp.parent.name,
            "python": py_result,
            "java": jv_result,
            "agreement": agreement,
        }
        if wm_result is not None:
            row["wasm"] = wm_result
        rows.append(row)

        v = "✓" if three_way_ok else "✗"
        line = (
            f"  {v} {fp.name:55} "
            f"py={py_result['verdict']:8} jv={jv_result['verdict']:8}"
        )
        if wm_result is not None:
            line += f" wm={wm_result.get('verdict','?'):8}"
        print(line)
        if not three_way_ok:
            print(
                f"      DIFF  verdict={agreement['verdict_match']}  "
                f"axis={agreement['axis_match']}  attribution={agreement['attribution_match']}"
            )
            if wm_result is not None:
                print(f"      wasm.diff = {agreement.get('wasm_verdict_match')} / {agreement.get('wasm_axis_match')}")
                print(f"      wasm.attribution = {wm_result.get('attribution')!r}")
            print(f"      py.attribution = {py_result['attribution']!r}")
            print(f"      jv.attribution = {jv_result['attribution']!r}")

    REPORT.write_text(json.dumps({
        "summary": {
            "fixtures": len(fixtures),
            "full_agreements": full_agreements,
            "disagreements": disagreements,
            "wasm_enabled": wasm_runner is not None,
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
