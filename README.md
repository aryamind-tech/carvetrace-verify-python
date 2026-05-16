# carvetrace-verify (Python cross-implementation)

A second, independent implementation of the CarveTrace witness proof verifier, in
Python. Used to validate the spec and the Java reference verifier against an
independent reading. **NOT a customer SDK.**

Status: **09.06 Phase 3 complete** — full `.ctp` parser, chain/Merkle/signature
verifier, corpus, and cross-validation harness. 25/25 fixtures verify
identically against the Java reference (`carvetrace-verify/carvetrace-verify-cli.jar`).

## Purpose

When only one implementation of a spec exists, "the spec" and "what the code
happens to do" are indistinguishable. Bugs in the Java verifier and bugs in
the protocol spec become invisible because the verifier is the only thing that
defines what "valid" means.

A second implementation in a different language forces a careful reading of
the spec. If the Python verifier disagrees with the Java verifier on any
`.ctp` file, exactly one of three things is true:

1. The Java verifier has a bug — fix it.
2. The Python verifier has a bug — fix it (only matters for the test
   artefact, not for any product).
3. **The spec is ambiguous — clarify the spec.** This is the highest-value
   finding and the entire reason this project exists.

Findings logged during the development of this verifier:

* **F-1 (RESOLVED)** — CTP §5.1 preimage algorithm contradicted v3.0 §3.3 and
  the Java implementation. Patched to CTP_SPECIFICATION.md v1.0.1 (commit on
  `aryamind-tech/carvetrace-verify`).
* **F-2** — CTP §4.3 / §7 step 13 leave the leaf source for Merkle path
  reconstruction undefined for the single-segment full-audit base case. Both
  verifiers SKIP step 13 when paths are empty. Spec patch tracked as prompt
  09.06.2 (gated on Phase 2/3 completion of multi-segment fixtures).
* **F-3** — Java producer emits non-canonical (indefinite-length) CBOR
  headers; CTP §3.2 says producers MUST emit canonical. Verifiers MUST accept
  either form (and the Python verifier does). Producer-side patch deferred.
* **F-4** — Java verifier has a 3-state `Result` enum (`VERIFIED` /
  `FAILED` / `ERROR`); CTP §7 specifies a 2-state PASS/FAIL contract.
  Cross-impl harness compresses ERROR ≡ FAILED for verdict comparison. Spec
  or Java patch deferred.

Findings live in [`findings.md`](findings.md).

## Scope

This is a **test artefact**, not a product:

* **NOT** published to PyPI. There is no plan to publish it.
* **NOT** a maintained Python SDK. Production producers and consumers should
  use the Java SDK (`carvetrace-sdk-java-core`) until a customer-driven Python SDK
  is funded.
* **NOT** intended for customer use. The CLI is suitable for local debugging
  and the cross-impl harness; it is not a deployment target.

The customer-facing Python and Go SDKs are post-MVP roadmap items per
`carvetrace/docs/carvetrace_technical_spec_v3.0.md` §13.5.

## What's in here

```
carvetrace_verify/
  canonical/              # §3.3 preimage encoding (golden-vector verified)
    preimage.py
  content/                # PM.01 ContentRef primitives
    content_ref.py
  owp/                    # .ctp file format parsing
    cbor_reader.py        # hand-rolled RFC 8949 subset for OWP headers
    proto_reader.py       # hand-rolled Protobuf3 wire format
    proof.py              # typed accessors for CtpWitnessProof
    parser.py             # framing layer: magic + CBOR header + payload hash
  verify/                 # verification primitives
    merkle.py             # CTP §5.2 sibling-path reconstruction
    signature.py          # ECDSA P-256 DER (uses cryptography)
    orchestrator.py       # CTP §7 17-step verification, step-name traced
  trace.py                # 16-step trace vocabulary

tests/
  corpus/                 # cross-validation corpus
    valid/                # 6 known-good .ctp fixtures from Java SDK
    tampered/             # 19 hand-mutated tampered fixtures
    expected.json         # machine-readable expected verdicts + step IDs
    tampering-procedures.md   # human-readable mutation manifest
    cross_impl_report.json    # output of the latest cross-impl run
  fixtures/
    canonical-vectors.json    # golden §3.3 vectors (input to Phase 0 conformance gate)

tools/
  generate_tampered_corpus.py # idempotent generator for tests/corpus/tampered/
  run_corpus.py               # Python-only harness vs expected.json
  run_cross_impl.py           # Java vs Python harness, emits cross_impl_report.json
```

The verifier is **stdlib + cryptography only** — no `cbor2`, no `protobuf`,
no Carvetrace-specific dependencies, no Java reference imports. The CBOR header
reader and Protobuf3 wire-format reader are hand-rolled (~250 lines combined)
specifically so the implementation forces a careful reading of CTP §3 / §4.
This is the prompt-09.06 design intent: "spec implementability check."

## How to run the harness locally

You need the sibling repo `aryamind-tech/carvetrace-verify` checked out alongside
this one (the Java reference is built from there).

```
~/projects/
├── carvetrace-verify/             # sibling
└── carvetrace-verify-python/      # this repo
```

Build the Java CLI jar once per session:

```bash
cd ../carvetrace-verify
mvn -DskipTests package
ls target/carvetrace-verify-*-cli.jar
```

Then from this repo:

```bash
# Install Python dependencies (once)
python3 -m pip install pytest cryptography

# 1. Phase 0 — canonical preimage conformance gate
python3 -m pytest tests/test_canonical_preimage.py -v

# 2. Phase 1 — Python verifier unit tests (parser, merkle, signature, …)
python3 -m pytest tests/ -v

# 3. Phase 2 — Python verifier vs expected.json
python3 tools/run_corpus.py

# 4. Phase 3 — Java verifier vs Python verifier (cross-impl conformance)
python3 tools/run_cross_impl.py
```

The CI workflow at `.github/workflows/cross-impl-harness.yml` runs steps
2–4 on every PR. CI failures block merges into this repo only — they do
**not** block customer product (`carvetrace-verify`) releases.

## How to add new test files to the corpus

### Valid fixtures

1. Generate a `.ctp` file using the Java SDK (e.g. via `CtpFixture`,
   `carvetrace witness` CLI, or running an Carvetrace Witness instance).
2. Drop it into `tests/corpus/valid/V<NN>-<descriptive-name>.ctp`. Use the
   next sequential number.
3. Re-run the tampering generator:

   ```bash
   python3 tools/generate_tampered_corpus.py
   ```

   This refreshes `tests/corpus/expected.json` to include the new fixture
   with `verdict: "PASS"`.

4. Re-run the harness to confirm:

   ```bash
   python3 tools/run_corpus.py
   python3 tools/run_cross_impl.py
   ```

### New tampering procedures

Edit `tools/generate_tampered_corpus.py`:

1. Add a `_tNN()` mutation function that takes baseline bytes, produces
   tampered bytes, and (typically) calls `_refix_header_h` to bypass the
   payload-hash check so the tamper surfaces at the intended deeper step.
2. Add a `Procedure(...)` entry to the `PROCEDURES` list with the expected
   first-failing step ID and attribution.
3. Re-run the generator and the harnesses.

The 16-step trace vocabulary is in `carvetrace_verify/trace.py`. Coverage gaps:
steps 06_PROTOBUF_PARSE, 07_VERSION, 09_TRUST, 10_SCHEMA_HASHES,
11_CHAIN_ALGORITHM, 12_ANCHOR_PATH_COUNTS, 13_MERKLE_RECONSTRUCT_*,
15_SIGNATURE_RECONSTRUCT require multi-segment / schema-bearing fixtures
from a future Java fixture generator (prompt 09.06.3).

## Why no PyPI publication

Per `carvetrace/docs/STRATEGY_DECISIONS.md` §13.5, customer-facing Python and Go
SDKs are post-MVP roadmap items. This repository is a validation-gate test
artefact whose only purpose is to keep the spec honest by surfacing
disagreements between Java and an independent reading. Publishing it to PyPI
would imply maintenance commitments (version compatibility, deprecation
windows, customer support) that are not appropriate for a test artefact.

A customer-facing Python SDK lands when a paying customer drives the
requirement. At that point a fresh repo (`carvetrace-sdk-python`?) ships under a
proper product lifecycle. This repo continues to exist as the cross-impl
harness host, regardless.

## License

Apache 2.0. Matches the rest of the open verification layer per
`carvetrace/docs/STRATEGY_DECISIONS.md` §S5.
