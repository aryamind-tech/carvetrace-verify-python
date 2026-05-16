# Cross-impl conformance corpus (v0.2.1)

22 fixtures (4 valid + 18 tampered) used by `tools/run_corpus.py` and
`tools/run_cross_impl.py` to validate the Python verifier against the
Java + Rust verifiers byte-for-byte.

## Why 22 (not 28)

The pre-v0.2.0 corpus had 28 fixtures (9 valid + 19 tampered). During
CARVETRACE.REBRAND.SHIP (2026-05-15) the corpus was regenerated with
the new `CTP1` magic byte. V01 + V07-V09 regenerate cleanly from the
Java fixture emitters in `carvetrace-verify/src/test/`:

- **V01-vector-a-genesis-single-leaf.ctp** —
  copied from `CrossCompatFixtureGenerator`'s `vector_a.ctp` output.
- **V07-multi-segment-2.ctp / V08-multi-segment-3.ctp / V09-multi-segment-5.ctp**
  — produced by `MultiSegmentFixtureEmitter`.

V02 + V03 + V04 + V05 + V06 were Carvetrace Witness server outputs:

- `V02-sample-payments-static-site-demo.ctp`
- `V03-witness-demo-events-1-to-25.ctp`
- `V04-witness-demo-events-26-to-50.ctp`
- `V05-witness-demo-events-51-to-75.ctp`
- `V06-witness-demo-events-76-to-100.ctp`

`carvetrace-witness` was archived during the 2026-05-15 pivot — there is no
CarveTrace-side replacement that runs the equivalent demo workload.
The corpus shrinks to 4 valid fixtures. The 18 tampered fixtures still
exercise the full §7 verification step matrix.

**Operator decision (accepted)**: shipping the 22-fixture corpus.
Rationale:
- The 4 surviving valid fixtures (single-leaf genesis + 3 multi-segment
  variants) exercise all crypto invariants.
- The 18 tampered fixtures cover the full step-attribution matrix
  (T01 magic, T02-T04 framing, T05-T06 header/payload byte flips,
  T07-T08 signature, T09 fingerprint, T11 algorithm, T12 subject hash,
  T13 producer pubkey, T14 alg replacement, T15-T18 length tampering,
  T17 header hash, T19 content-type, T20 trailing byte).
- Regenerating V02-V06 would require resurrecting `carvetrace-witness`, which
  contradicts the decommissioning decision.

If a follow-on work order adds a long-running demo-event emitter
inside `carvetrace-cli` or `carvetrace-samples/sample-ai-inference`,
new valid fixtures can land back in this corpus then.

## File layout

```
tests/corpus/
├── valid/                 # 4 .ctp files, expected verdict PASS
│   ├── V01-vector-a-genesis-single-leaf.ctp
│   ├── V07-multi-segment-2.ctp
│   ├── V08-multi-segment-3.ctp
│   └── V09-multi-segment-5.ctp
├── tampered/              # 18 .ctp files, expected verdict FAIL
│   ├── T01-bad-magic.ctp
│   ├── T02-truncated-magic-only.ctp
│   ├── ...
│   └── T20-trailing-single-byte.ctp
├── expected.json          # machine-readable expected verdicts + step IDs
├── tampering-procedures.md # human-readable mutation manifest
└── cross_impl_report.json # latest cross-impl run output
```

T10 and T16 are intentionally skipped in the regenerated corpus
because the V01 baseline doesn't carry the schema-registry entries
they mutate. They'd be no-ops on V01.

## Harness commands

```bash
# Python-only harness (no Java required)
python3 tools/run_corpus.py

# Three-way cross-impl harness (requires Java CLI jar built)
cd ../carvetrace-verify && mvn -DskipTests package
cd ../carvetrace-verify-python
python3 tools/run_cross_impl.py
```

## Regenerating the corpus

If V01 changes (e.g., the Java writer's encoding evolves) regenerate:

```bash
cd ~/projects/carvetrace-verify
CARVETRACE_GENERATE_WASM_FIXTURES=1 mvn -Dtest=CrossCompatFixtureGenerator test
GENERATE_MULTI_SEG_FIXTURES=1 \
  mvn -Dtest=MultiSegmentFixtureEmitter \
  -DMULTI_SEG_FIXTURE_DIR=~/projects/carvetrace-verify-python/tests/corpus/valid test

cp ~/projects/carvetrace-verify-wasm/tests/fixtures/vector_a.ctp \
   ~/projects/carvetrace-verify-python/tests/corpus/valid/V01-vector-a-genesis-single-leaf.ctp

cd ~/projects/carvetrace-verify-python
python3 tools/generate_tampered_corpus.py
```

This regenerates expected.json + tampering-procedures.md
automatically.
