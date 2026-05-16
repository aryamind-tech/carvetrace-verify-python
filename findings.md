# Findings — Python cross-implementation verifier (prompt 09.06)

This file records every spec ambiguity, implementation discrepancy, and
divergence-between-implementations encountered while building the Python
cross-impl verifier. Per the prompt's anti-pattern rule, findings are logged
here rather than auto-resolved.

Each finding is dated and references the spec section + code path.

---

## F-1 — Chain-hash preimage algorithm contradicts itself across spec docs (2026-05-08) — RESOLVED 2026-05-08

**Resolution:** CTP_SPECIFICATION.md patched to v1.0.1 (prompt 09.06.1). §5.1
now reproduces v3.0 §3.3 verbatim with cross-reference, and the
self-contradictory "length-implicit, no framing" prose is removed. The Phase
0 conformance gate re-ran post-patch: both golden vectors PASS preimage_hex
AND expected_hash byte-exact. No code change, no `.ctp` wire format change.
See CTP_SPECIFICATION.md Appendix C changelog v1.0.1.

**Severity:** Critical (would cause cross-impl divergence on any non-trivial event).

**Discovered while:** reading `carvetrace-verify/CTP_SPECIFICATION.md` v1.0.0 §5.1 in
preparation for Phase 1 of 09.06.

**Two contradictory specifications of the canonical event-hash preimage exist:**

### (a) `carvetrace/docs/carvetrace_technical_spec_v3.0.md` §3.3 (committed 2026-05-08)

```
preimage = parent_hash                                  (32 raw bytes)
        ‖ hlc                                           (8 bytes,  big-endian signed int64)
        ‖ schema_hash                                   (32 raw bytes)
        ‖ producer_key_fingerprint                      (32 raw bytes)
        ‖ intended_after_total_bytes                    (4 bytes,  big-endian signed int32, value = N × 32)
        ‖ intended_after[0..N-1]                        (N × 32 raw bytes, concatenated)
        ‖ payload_length                                (4 bytes,  big-endian signed int32)
        ‖ payload                                       (payload_length raw bytes)
```

This algorithm matches `io.carvetrace.protocol.chain.HashComputer.preimage(...)` byte-for-byte
(verified via Phase 0 conformance gate of 09.06: both golden vectors PASS preimage_hex
AND expected_hash byte-exact).

### (b) `carvetrace-verify/CTP_SPECIFICATION.md` v1.0.0 §5.1

```
preimage(event) =
    parent_hash               (32 bytes, raw)
 || hlc                       (8 bytes, big-endian int64)
 || schema_hash               (32 bytes, raw)
 || producer_key_fingerprint  (32 bytes, raw — SHA-256 of SPKI DER)
 || payload                   (variable, raw event bytes)
 || intended_after            (variable; concatenation of zero or more 32-byte hashes)
```

with this self-description: *"This preimage is fixed-order, length-implicit (lengths are
derived from the surrounding event encoding, not embedded), and avoids any varint or
framing."*

### The contradictions

1. **Field order.** CTP §5.1 puts `payload` BEFORE `intended_after`. v3.0 §3.3 (and
   `HashComputer`) puts `intended_after` BEFORE `payload`. Different field order produces
   different bytes; SHA-256 over different bytes produces different hashes; the chain
   doesn't link.

2. **Length encoding.** CTP §5.1 says preimage is "length-implicit" with no embedded
   length prefixes. v3.0 §3.3 (and `HashComputer`) embeds 4-byte big-endian length
   prefixes for both `intended_after_total_bytes` and `payload_length`. Different framing
   produces different bytes.

For any event with non-empty `intended_after` OR non-empty `payload`, the two algorithms
produce different preimages and therefore different chain hashes. Vector A (genesis,
empty `intended_after`, 11-byte payload) would already diverge under CTP §5.1 because
of the missing `payload_length` prefix.

### Which is correct?

**v3.0 §3.3 / `HashComputer`.** Confirmed by Phase 0 PASS against the golden vectors
in `tests/fixtures/canonical-vectors.json` (committed in 09.04). The Java reference is
the live implementation; the v3.0 spec accurately documents it; the golden vectors
verified the documentation byte-by-byte against the algorithm.

`CTP_SPECIFICATION.md` §5.1 is **stale documentation** that pre-dates the actual
implementation. Its "length-implicit, no framing" description is also a self-contradiction
in current code, since `HashComputer` does embed 4-byte length prefixes.

### Why pure `.ctp` verification is unaffected

CTP_SPECIFICATION.md §5.1 paragraph 1 acknowledges: *"The `.ctp` format itself transports
already-computed hashes (anchors, leaf hashes inside `merkle_paths`), so verifiers that
consume only `.ctp` files do not need to recompute chain hashes from event payloads."*

Per CTP §7's 17-step verification procedure, an `.ctp`-only verifier never invokes the
§5.1 preimage. The Merkle reconstruction (step 13) operates on transported leaf hashes;
the proof signature (step 16) covers fields 1–8 of the protobuf envelope, not raw event
preimages.

**Therefore Phase 1 of 09.06 (build the .ctp verifier) can proceed under v3.0 §3.3 as
the canonical preimage**, and CTP §5.1's stale algorithm is a finding that does NOT
block the verifier work.

### Resolution path (for spec patch, NOT pre-emptive fix)

Recommended: **update `carvetrace-verify/CTP_SPECIFICATION.md` §5.1** to match the v3.0
§3.3 algorithm verbatim. The "frozen for v1 launch" claim on CTP_SPECIFICATION.md doesn't
apply to §5.1 because §5.1 was already wrong at v1.0.0 publication; correcting an
error is a patch (1.0.0 → 1.0.1), not a breaking change. The Java implementation
doesn't change; the `.ctp` wire format doesn't change; only the documentation prose
aligns with reality.

Alternative: **mark CTP_SPECIFICATION.md §5.1 as "informational summary; see v3.0 §3.3
for the normative byte layout"** and remove the inaccurate "length-implicit, no framing"
claim. Less invasive but leaves a confusing inline summary.

Either alternative requires a separate prompt; this finding is logged for spec
patch and does not block 09.06 Phase 1. Verifier code in this repository follows
v3.0 §3.3 (and `HashComputer`) — verified against the golden corpus.


## F-2 — CTP §4.3 / §7 step 13: which leaf seeds the path reconstruction? (2026-05-08)

**Severity:** Major (forces verifier behaviour to be conventional rather than
spec-defined for the full-audit base case).

**Discovered while:** writing the Phase 1 Python verifier orchestrator and
running the end-to-end fixture (`test_end_to_end_valid_owp_passes`).

### The ambiguity

CTP_SPECIFICATION.md §4.3 says of `chain_proof.merkle_paths`:

> "one path per non-genesis anchor that links it to the previous anchor's
> chain via **the proof of the leaf attached at that snapshot point**"

CTP §7 step 13 says:

> "Parse merkle_paths[i-1] as a sequence of 33-byte steps. Reconstruct root
> using §5.2 algorithm. Compare with anchors[i]."

§5.2's reconstruction algorithm takes a `leaf_hash` and a sibling path. **§7
step 13 does not specify what `leaf_hash` to pass.** Three plausible
readings:

1. The previous anchor: `leaf_hash = anchors[i-1]`. (My initial implementation.)
2. Some specific event hash at the boundary — unspecified by the OWP spec.
3. Skip reconstruction for paths that are too short to anchor anything (zero
   steps).

For the single-segment full-audit case — **CTP §8.1 Vector A explicitly
prescribes this shape**: `anchors = [genesis, segment_root]`,
`merkle_paths = [empty]` — interpretation (1) gives a wrong answer (the
reconstruction returns `genesis` against expected `segment_root`).

### Existing decision: D26 already noted this

`carvetrace/docs/SPEC_DECISIONS.md` D26 records this as a known spec gap from week
5 (Prompt 05.02 / 05.03):

> "CTP_SPECIFICATION.md §4.3 says merkle_paths[i-1] 'links' anchors[i] to
> the previous anchor's chain via 'the proof of the leaf attached at that
> snapshot point', but §7 step 13 is silent about which leaf seeds the path
> reconstruction. For the single-segment, full-audit Native Mode case
> (anchors = [genesis, segment_root]), no snapshot leaf exists, and the
> §5.2 reconstruction is undefined. Native Mode v1 emits merkle_paths =
> [empty] and full_audit = true; the verifier (Prompt 05.03) treats the
> full-audit base case as 'no path reconstruction; trust comes from the
> signature alone'. … A future spec amendment should clarify §4.3 / §7
> step 13 for the full-audit base case."

D26's resolution: skip empty-path reconstruction in the verifier. The Python
implementation here does the same — empty path entries SKIP step 13 with
attribution explaining the spec gap. Cross-impl conformance commitment:
"Java and Python both SKIP the empty-path full-audit case."

### Resolution path (for spec patch, NOT pre-emptive fix)

Recommended CTP_SPECIFICATION.md §1.0.1 patch:

1. **§4.3** — clarify what "the leaf attached at that snapshot point" means
   in the multi-segment case. Best candidate based on the Java code is "the
   chain head event of the prior snapshot" (i.e. an event whose chain hash
   reconstructs through merkle_paths[i-1] to anchors[i]).
2. **§7 step 13** — explicitly prescribe: "if `merkle_paths[i-1]` is the
   empty byte string, skip reconstruction and rely on §7 step 16 signature
   verification as the only integrity check for this anchor segment;
   otherwise reconstruct using §5.2 with leaf = [the leaf source clarified
   in §4.3]."
3. **§8.1 Vector A** — add an explicit note that the empty-path case is the
   intended canonical encoding for single-segment full-audit proofs.

The Python verifier's current behaviour (skip empty path with explicit trace
attribution) is a one-line tighten-up away from any of the candidate spec
fixes, so this finding does not block Phase 2 corpus generation. It IS the
kind of cross-impl-surfaced ambiguity 09.06 is designed to catch.

### Cross-impl harness implication (for Phase 2 design)

When Phase 2 generates the tampering corpus, every tampering procedure that
relies on Merkle reconstruction must use a multi-segment .ctp where the
paths are non-empty. The single-segment full-audit base case can still be
in the valid corpus (it's the canonical Vector A shape), but any tampering
that flips bytes inside a Merkle path needs ≥2-segment input or the
tampering doesn't trigger any check.


## F-3 — Java producer emits non-canonical (indefinite-length) CBOR header (2026-05-08)

**Severity:** Minor (producer-side spec violation; verifiers MUST accept either form).

**Discovered while:** running the Phase 1 Python verifier against the existing
`vector_a.ctp` reference fixture (in `carvetrace-verify-wasm/tests/fixtures/`).

### The discrepancy

CTP_SPECIFICATION.md §3.2 states:

> Producers MUST emit canonical CBOR (RFC 8949 §4.2.1): keys in shortest
> form, **definite-length map encoding**, no indefinite-length items inside
> the header.

The Java reference producer (`io.carvetrace.verify.gen.CtpFileWriter` and the
`CtpFixture` test helper used to generate `vector_a.ctp`) emits **indefinite-
length** CBOR maps. Byte 4 of `vector_a.ctp` is `0xbf` — major type 5, info
31 (indefinite-length map marker), terminated with the `0xff` break byte —
not the canonical `0xa5` (definite-length, 5 entries).

### Why it doesn't break verification

CTP §3.2 also states:

> Verifiers MUST accept any RFC 8949 valid encoding, but MUST treat a non-
> canonical header as advisory only — the canonical signing scope (§5.3)
> operates on the payload bytes, not the header bytes, so header re-encoding
> does not invalidate the file.

So even though the Java producer is non-conformant against the producer-side
MUST, the verifier-side MUST is "accept either form." The Python verifier
was previously rejecting indefinite-length (test `test_indefinite_length_rejected`
asserted that behaviour), which was a Python verifier bug. **Fix applied
2026-05-08:** `cbor_reader.read_map()` now accepts both forms; the test was
flipped to `test_indefinite_length_accepted`.

### Recommended Java-side resolution

The Java producer should switch to definite-length CBOR encoding to be fully
spec-conformant. Likely culprit: a CBOR library default (Jackson, Bouncycastle,
or hand-rolled) that emits indefinite-length when the entry count is known.
Switching to canonical encoding is a one-line config change in most CBOR
libraries.

This finding does NOT block Phase 2 of 09.06 — every existing real fixture
verifies cleanly under the spec-conformant verifier. Recorded for the Java
side to address as a producer-side patch (separate from the v3.0 spec or
CTP_SPECIFICATION.md prose). When fixed, the Java unit-test suite should
add a regression assertion that emitted `.ctp` files start with `0xa<N>`
(definite-length map) at byte 4.


## F-4 — Java verifier emits 3-state result enum; CTP §7 specifies 2-state PASS/FAIL (2026-05-08)

**Severity:** Minor (semantic-equivalence finding; harness handles, no behaviour change required).

**Discovered while:** running the Phase 3 cross-validation harness on T09 and T13
(producer-fingerprint mismatch fixtures).

### The discrepancy

CTP_SPECIFICATION.md §7 specifies the verifier output contract:

> "Output is exactly one of `PASS`, `FAIL(reason, attribution)`."

This is a **2-state** contract. Conforming verifiers emit one of two
verdicts.

The Java reference verifier's `io.carvetrace.verify.VerificationReport.Result`
enum has **three** states:

```java
public enum Result {
    VERIFIED,
    FAILED,
    ERROR
}
```

`ERROR` is used when "verification couldn't complete structurally" — for
example, the embedded public-key PEM didn't load, or the declared
fingerprint didn't match the SHA-256 of the SPKI DER. T09 and T13 both
trigger `ERROR` because they tamper the producer identity.

The CLI maps both `FAILED` and `ERROR` to exit code 1, so command-line
consumers don't see the difference. The JSON output, however, surfaces
`"result": "ERROR"` distinct from `"result": "FAILED"`.

### Why it doesn't break cross-impl conformance

CTP §7's contract is that conforming verifiers agree on PASS/FAIL for
identical input. Java's `FAILED` and `ERROR` both mean "did not PASS,"
which Python represents as `FAIL`. The Phase 3 cross-impl harness
normalises both Java verdicts to `FAIL` for comparison purposes
(`tools/run_cross_impl.py:normalize_verdict`); this matches the CTP §7
2-state contract. With the normalisation in place, all 25 fixtures
produce full agreement on verdict + axis + attribution.

### Resolution path (for spec patch and Java cleanup)

Two paths, neither blocking 09.06 Phase 3 completion:

1. **Spec patch** — CTP_SPECIFICATION.md §7 could acknowledge that
   conforming verifiers MAY internally distinguish "verification failed"
   from "verification could not complete," but MUST present a single
   non-PASS verdict to external consumers. The exit-code contract
   already does this; the JSON `result` field is the only place the
   distinction leaks.

2. **Java cleanup** — collapse `Result.ERROR` into `Result.FAILED`. The
   subdivision is internal to the Java implementation; external
   conformance treats them identically. This would simplify the
   `result` JSON surface without losing diagnostic information (the
   `failure.check` and `failure.reason` fields already carry the
   "structural" vs "verification" distinction).

This finding does NOT block Phase 3. The harness handles the verdict
normalisation explicitly; cross-impl conformance is established for
the 25-fixture corpus.

### Cross-impl mapping note

Java reports six axis categories: `file_format`, `producer_identity`,
`schema_references`, `chain_integrity`, `merkle_inclusion`, `signature`.
Python emits 16 step IDs (per :mod:`carvetrace_verify.trace`). The mapping is
in `tools/run_cross_impl.py:PY_STEP_TO_JAVA_AXIS` — a structural
many-to-one. No spec issue; documented for future implementers.


## F-6 — D43 multi-segment Merkle prompt under-specifies anchor semantics (2026-05-08)

**Severity:** Blocking (Phase 2+ of prompt 09.06.5 cannot start until
clarified).

**Discovered while:** logging Phase 1 (D43) of prompt 09.06.5 in
`carvetrace/docs/SPEC_DECISIONS.md`.

### The ambiguity

D43.2 in the prompt reads:

> The leaf hash that seeds reconstruction at `merkle_paths[i-1]` is the
> Merkle root of segment `i-1` itself. The sibling path connects segment
> `i-1`'s root to segment `i`'s anchor by hashing `segment_root[i-1]` with
> `segment_root[i]` in canonical Ethereum-convention order to produce the
> chain anchor that `anchors[i]` records.

Read literally:

```
anchors[i] == SHA-256(canonical(segment_root[i-1], segment_root[i]))
```

This contradicts the current single-segment encoding live in
`NativeProofGenerator.java:165` and `ProofPipeline.java:236`, which emits
`anchors[1] == segment_merkle_root` directly (NOT a hash of two roots).
Every existing valid fixture in `tests/corpus/valid/` would stop verifying
under D43.2's literal reading, contradicting D43.5's "existing single-
segment fixtures continue to verify" commitment.

### Three candidate disambiguations

* **(R1) Two anchor encodings switched on path emptiness.** Empty path →
  legacy encoding (`anchors[i] = segment_root[i-1]`); non-empty path → D43.2
  encoding (`anchors[i] = sortedHash(segment_root[i-1], segment_root[i])`).
  Verifiers select interpretation by inspecting path emptiness. Achieves
  D43.5 compatibility but ships two distinct anchor semantics in v1.

* **(R2) Standard binary Merkle over segment roots.** `anchors[i]` for i≥1
  is the root of a Merkle tree whose leaves are the prior segment roots.
  Path is the standard within-segment-tree inclusion path. Cleaner;
  matches CTP §5.2 verbatim; scales O(log N) for N segments.

* **(R3) Anchors stay equal to segment roots; paths are within-segment
  inclusion proofs.** `anchors[i] = segment_root[i-1]` (matches existing
  code). `merkle_paths[i-1]` is a within-segment-tree inclusion path
  proving SOME specific event hash sits in segment[i-1]. The "leaf" in OWP
  §4.3's "leaf attached at that snapshot point" is an event hash, not a
  segment root. Compatible with current encoding; preserves D43.5; matches
  CTP §4.3 wording most directly.

The three readings imply different verifier code, different fixture
encodings, and different CTP §4.3 / §7 step 13 patches. I cannot pick
between them without spec-author clarification.

### Three secondary gaps logged in D43

* **D43.1 config impact** — `CarvetraceNodeServerConfig` (PUBLIC API per D41)
  needs new `rotationUtcHour` + `segmentMaxBytes` fields. Backward-compatible
  but a public-API addition. Confirm field names + defaults.
* **D43.4 unbounded replay** — recovery is O(N) over segment events. Likely
  acceptable for v0.1.0 but should be documented as a known cost. Out of
  scope for 09.06.5; flag for follow-up if customer feedback warrants
  Merkle-state checkpointing.
* **`segment_rotation` lifecycle proto** — Phase 2 of 09.06.5 references a
  `segment_rotation` event type that doesn't exist in
  `carvetrace-protocol/src/main/proto/`. Adding it requires a new proto message,
  schema_hash, and SchemaRegistry entry. Producer-side change in Apache 2.0
  module → minor-version bump for `carvetrace-protocol`. Confirm proto field
  layout before implementing.

### Status

Phase 1 of 09.06.5 (D43 logged) complete. **Phases 2–11 blocked on Q1
resolution** (which of R1/R2/R3 is the intended anchor semantics).

Once spec-author clarifies, this finding becomes RESOLVED with a reference
to the chosen interpretation. The implementation phase ordering is
documented in SPEC_DECISIONS.md D43 "Implementation gating" section.

### What I will NOT do unilaterally

* Pick one of R1/R2/R3 and ship code premised on it. Wrong pick → wire-format
  break or corpus regression.
* Auto-resolve by reading Java code intent: there is no Java code yet that
  implements multi-segment Merkle (per F-5). The intent has to come from the
  spec author.
* Touch any code in carvetrace-store, carvetrace-witness, carvetrace-verify, or
  carvetrace-verify-python until Q1 is answered.


## F-6 — D43.2 anchor semantics (RESOLVED 2026-05-08)

**Resolution:** spec author selected R3 (anchors stay = segment roots; paths
are within-segment inclusion proofs). D43.2 rewritten to lock R3 explicitly
in `carvetrace/docs/SPEC_DECISIONS.md`. Q1–Q4 all answered; Phases 2–11 of prompt
09.06.5 unblocked.


## F-7 — Producer restart Merkle tree recomputation is O(N) per active segment (2026-05-08)

**Severity:** Minor (acceptable trade-off for v0.1.0; documented).

**Decision:** Producer restart re-reads the active segment from Chronicle
Queue and recomputes the in-progress Merkle tree from the leaves. Cost is
O(N) where N is the leaf count in the active segment. With 128 MiB segments
and typical 1 KiB events, worst-case replay is ~131K hash operations,
completing in <100 ms on commodity hardware. Acceptable for v0.1.0.

**Trigger to revisit:** first paying customer with sustained event rates
that make restart latency a measurable operational concern.

**Mitigation:** in-segment Merkle checkpointing every K leaves (e.g., every
10K). Persist checkpoint state to a sidecar file alongside the segment. On
restart: load checkpoint + replay the tail since checkpoint. Reduces worst
case from O(N) to O(K).

Logged per D43 / Q3 resolution. Out of scope for prompt 09.06.5.


## F-8 — Follower-side ProducerContext could emit follower-signed lifecycle events (2026-05-08) — RESOLVED 2026-05-08

**Severity:** Major (would cause primary/follower chain divergence on
rotation during replication-receive).

**Discovery:** during 09.06.5 Step 1 implementation. The initial wiring
auto-installed the SegmentRotation lifecycle emitter inside
`ProducerContext.open(...)`, which is used for both primary and follower
contexts. A follower whose local segment fills during replication-receive
would emit a follower-signed lifecycle event, while the primary's
canonical lifecycle event (signed with the primary's key) arrives via
replication separately — producing two competing lifecycle events at the
same boundary and breaking chain canonicality.

**Resolution:** `ProducerContext.open` no longer installs the emitter.
A new public method `enableLifecycleEmission()` is called explicitly:

  - `CarvetraceNodeServer.start()` (primary path) calls it immediately after
    opening the producer.
  - `BackupNodeServiceImpl.promote()` calls it as part of the promotion
    sequence, BEFORE flipping the `promoted` flag (so any post-promotion
    client write that races in finds the emitter installed).
  - Followers never call it — they receive lifecycle events through
    replication and persist them like any regular event.

The defensive `ReplicationException` thrown when a follower-side rotation
unexpectedly emitted a lifecycle event was removed (now structurally
unreachable: followers cannot install the emitter via supported paths).
If the invariant is violated by misconfiguration, the underlying
`SegmentRotationOccurredException` propagates as `IOException` — surfaces
loudly rather than silently retrying.

**Tests:**
  - `followerDoesNotEmitLifecycleOnLocalRotation` — primary emits N
    lifecycle events; follower receives and persists exactly the same
    set, no follower-side injections.
  - `promoteInstallsLifecycleEmitter` — pre-emitter writes do NOT produce
    lifecycle events; post-emission writes DO.

See carvetrace-store commit `c864378`.


## M1 — §6.2 "annotations are declarative markers" prose contradicts shipped runtime (RESOLVED 2026-05-08)

**Severity:** Medium (documentation-only — annotations always drove a runtime;
the prose was wrong).

**Discovered while:** auditing v3.0 §6.2 in preparation for prompt 09.11. The
pre-09.11 §6.2 prose described `@CarvetraceProducer` / `@CarvetraceConsumer` as "thin
adapters" / "useful for IDE tooling", which contradicted both the shipped
`@CarveAggregationProducer` runtime (D44.6 / 09.08) and the broader runtime
that 09.11 was about to ship.

**Resolution:** prompt 09.11 ships D47 (the annotation runtime for
`@CarvetraceProducer` + extended `@CarvetraceConsumer`) and rewrites §6.2 to document
the actual runtime. Annotations now correctly described as driving:

* `@CarvetraceProducer` → `CarveRuntime.invokeProducer` → `ProducerInvoker`
  (D47.1; distinct from `AggregationProducerProcessor` per Phase 0
  reconnaissance).
* `@CarvetraceConsumer` → extended `ConsumerDispatcher` (D47.2; EXTENDED from
  09.08, not duplicated; wires `ConsumerCheckpointer` and emits
  `consumer.error` on uncaught exceptions).
* `@CarveAggregationProducer` → `AggregationProducerProcessor` (D44.6 /
  09.08, unchanged).

Persistence interfaces `ChainHeadStore` + `ConsumerCheckpointer` placed in
`carvetrace-sdk-java-core` (D47.3 cycle-break, mirrors 09.08 D44.4
`DeduplicationIndex` placement) so carvetrace-store can host the Store-backed
implementations without breaking the dependency layering.

Phase 8 of 09.11 ships an `AnnotationVsDirectApiByteIdentityTest` proving
the runtime is a thin wrapper over `HashComputer` — the annotation path
produces byte-identical chain hashes to the direct-API path for the same
envelope inputs.

See carvetrace-sdk-java-pro commits `ab279d0` (ProducerInvoker + CarveRuntime),
`44c1dc8` (extended ConsumerDispatcher), `925426d` (byte-identity test);
carvetrace commit `788f5df` (§6.2 rewrite + D47 in Appendix B + Appendix D entry).


## F-9 — `CarvetraceNodeServer.start()` throws on `tlsEnabled=true` (RESOLVED 2026-05-08)

**Severity:** High (production deployments cannot enable transport-layer mTLS
even though the only thing missing was the wiring).

**Discovered while:** auditing v3.0 §13.10 in preparation for prompt 09.10.
The week-2 placeholder at
`io.carvetrace.store.CarvetraceNodeServer.start` threw `IllegalStateException("TLS
support is not yet wired up — set tlsEnabled=false for dev or wait for the
mTLS prompt")` whenever `CarvetraceNodeServerConfig.tlsEnabled()` was true. This
was a deliberate safety guard so production deployments wouldn't silently
launch unencrypted, but it also blocked them from launching encrypted.

**Resolution:** 09.10 ships full mTLS per D46 (D46.1–D46.9). The throw is
removed; `start()` now:

1. Loads or generates a self-signed ECDSA P-256 X.509 cert at
   `{dataDir}/keys/node.crt` per D46.1.
2. Opens the chain-backed node-trust log under `{dataDir}/node-trust/log.dat`
   per D46.3 and rebuilds `NodeTrustStore` from replay.
3. Builds Netty `SslContext` via `MtlsHandshake` (custom `X509TrustManager`
   that consults the trust store + invokes `TrustEstablishmentPolicy` on
   unknown peers).
4. Configures the gRPC server with mTLS via
   `NettyServerBuilder.sslContext(...)` (wrapped through
   `GrpcSslContexts.configure` for ALPN + HTTP/2).

Preflight failures surface as
`IOException("mTLS preflight failed for node {nodeId} — check that
{dataDir}/keys/ is writable and any existing node.crt/node.key are valid
PEM-encoded ECDSA P-256: {cause}")` — clear, actionable, never the generic
`IllegalStateException` of the placeholder.

When `tlsEnabled=false`, plaintext gRPC is still supported (development
only) but a stderr warning fires so operators don't accidentally launch
unencrypted in production.

**Tests:** 5 new `CarvetraceNodeServerTlsTest` cases covering generate-on-first-
start, reuse-on-restart, fail-loud-on-malformed-key, custom-TlsConfig, and
plaintext-fallback. Full store-server suite green at 372/372.

See carvetrace-store commit `0624d7c` (D46.8 wire-up); D46.1–D46.9 in
`carvetrace/docs/SPEC_DECISIONS.md`.


## 09.11 deviation 3 — Spring Boot starter deferred to v0.1.1 (RESOLVED 2026-05-09)

**Severity:** Low (the deferred starter was a packaging-and-discovery
ergonomic for Spring Boot consumers; the underlying
`CarveAnnotationRegistrar` shipped in 09.11 and Spring users could wire
it manually via a small `@Configuration` class).

**Origin:** prompt 09.11 D47.4 deviation. The original 09.11 v3 draft
specified `carvetrace-sdk-java-pro-spring-boot-starter` as a sibling Maven
module; the 09.11 execution shipped the manual-`@Configuration` recipe
on `CarveAnnotationRegistrar`'s javadoc instead, deferring the full
starter to a v0.1.1 follow-up to keep the v0.1.0 surface free of
Spring transitive dependencies.

**Resolution:** prompt 09.11.0a closes the deviation by shipping the
starter as a **separate sibling repository** rather than a sibling
Maven module:

* New repo: `aryamind-tech/carvetrace-sdk-java-pro-spring-boot-starter`
* Maven coordinate: `io.carvetrace:carvetrace-sdk-java-pro-spring-boot-starter`
  (private channel per spec §10.3)
* License: proprietary commercial (matches `carvetrace-sdk-java-pro`)

Separate-repo placement (vs sibling-module) preserves the dependency
hygiene that motivated the 09.11 deviation: non-Spring users of
`carvetrace-sdk-java-pro` never see Spring transitively. D47.4 sub-decisions
D47.4.1–D47.4.4 cover the auto-configuration contract, `CarvetraceProperties`
schema, license-boundary preservation, and private-channel
distribution.

The starter ships:

* `CarvetraceAutoConfiguration` (Spring Boot 3.x `@AutoConfiguration`) wiring
  `CarveRuntime`, `CarveAnnotationRegistrar`, and the
  `CarvetraceBeanPostProcessor` that auto-registers
  `@CarvetraceProducer` / `@CarvetraceConsumer` / `@CarveAggregationProducer` beans.
* `CarvetraceProperties` (record) bound under prefix `carvetrace.*`.
* `CarvetraceMetricsActuatorEndpoint` (`@ConditionalOnClass`-guarded, only
  loads when Spring Boot Actuator is on the classpath).
* `SampleProducerApp` + integration test demonstrating end-to-end
  wiring through the Spring path.

The cross-path byte-identity proof between the annotation runtime and
the direct API already ships in
`carvetrace-sdk-java-pro`'s `AnnotationVsDirectApiByteIdentityTest` (09.11
Phase 8); re-running it through the Spring wiring is a follow-up
documented in the starter's `EXECUTION_NOTES.md`.

See carvetrace-sdk-java-pro-spring-boot-starter commits `eacba53` (initial
scaffold), `cb4ee0b` (CarvetraceAutoConfiguration + collaborator beans),
`a6d1c19` (BeanPostProcessor tests), `e797183` (CarvetraceProperties tests),
`f833675` (actuator endpoint tests), `176a036` (sample app +
integration test), `1b9ce2f` (comprehensive README); carvetrace-sdk-java-pro
commit `b8982ec` (README cross-reference); carvetrace commits `d65749a`
(D47.4 revised in SPEC_DECISIONS.md + Appendix A) and `5d74e3d`
(spec Appendix D entry).


## 09.11 deviation 5 — StoreBackedChainHeadStore best-effort zero seq + hlc (RESOLVED 2026-05-10)

**Severity:** Medium-High. The `ProducerInvoker` runtime reads
`prev.producerSeq()` and writes `prev.producerSeq() + 1` for the next
chain head. With `StoreBackedChainHeadStore.getHead` hard-coding
`producerSeq = 0`, every Store-backed write produced a `ChainHead` with
`producerSeq = 1` regardless of how many events had been written before,
breaking the per-producer monotonic-sequence invariant `ChainHead`
documents and silently corrupting any consumer that relied on
`ChainHead.producerSeq()` to detect gaps. Embedded mode was unaffected
because `EmbeddedChainHeadStore` already persisted the full triple in
its own RocksDB instance.

**Origin:** prompt 09.11 D47.3 implementation. The original
`StoreBackedChainHeadStore` returned `new ChainHead(hash, 0L, 0L)` from
`getHead` with a docstring framing this as a "v0.1.0 simplification —
seq + HLC are best-effort" on the rationale that the values were
derivable from the segment store at significant read cost.

**Resolution path (Phase 0 reconnaissance for 09.11.1):**

* First grep (`.seq() / .hlc()` on ChainHead): zero hits — but the
  ChainHead record actually exposes `producerSeq()`, not `seq()`. The
  prompt's grep pattern would have missed the load-bearing call site.
* Broadened to `.producerSeq()`: 1 load-bearing read in
  `ProducerInvoker.java:144` (`prev.producerSeq() + 1` in the CAS
  loop). Plus 4 additional reads in encode-to-disk paths
  (`EmbeddedChainHeadStore`, `EmbeddedConsumerCheckpointer`,
  `StoreBackedConsumerCheckpointer`).

The `ProducerInvoker` read site is load-bearing: the value flows back
into the next `ChainHead` written to the store. **Case B applies**
(wire real values), not Case A (simplify ChainHead).

**Resolution (prompt 09.11.1):** wire the full triple end-to-end
through `cf_heads`. Three concrete changes:

1. `CasStore` gains `compareAndSwapTriple(String, ChainHead, ChainHead)`
   and `getHeadTriple(String, int)`. `cf_heads` value width becomes
   variable: 32 bytes (legacy hash-only — preserved for the
   native-server `ProducerContext` write path that does not need the
   triple) or 48 bytes (full hash + producerSeq + hlc, written by
   `StoreBackedChainHeadStore`). Both readers tolerate either width;
   legacy entries surface `producerSeq=0` / `hlc=0` to the triple
   reader as a documented best-effort fallback for mixed-mode
   deployments. CAS is hash-only for both methods so legacy and
   triple paths interoperate without spurious CAS failures.
2. `StoreBackedChainHeadStore` switches from `cas.compareAndSwap` /
   `cas.getHead` to the new triple-aware methods. The class doc
   loses the "best-effort zero" caveat.
3. `StoreBackedPersistenceTest` updated to assert seq + hlc
   round-trip; new tests cover the ProducerInvoker-style
   read-modify-write loop (`chainHeadProducerInvokerStyleSequenceAdvances`)
   and the legacy hash-only takeover path
   (`chainHeadLegacyHashOnlyEntryReadsAsZeroTriple`).

No changes were needed to `carvetrace-sdk-java-core` (`ChainHead` was
already correct), `carvetrace-sdk-java-pro` (`EmbeddedChainHeadStore`
already persisted the triple, and `ProducerInvoker` already computed
the advance correctly). Only `carvetrace-store` and the spec required edits.

Spec patch: D47.3 amendment recorded in Appendix D. §6.2 prose extended;
Appendix B D47 row updated; Appendix D entry added.

See carvetrace-store commit (this prompt's single commit on that repo) and
carvetrace commit (spec patch).


## 09.02 — WASM verifier cross-compatibility (RESOLVED 2026-05-09 via 09.02.1)

**Severity:** Validation-gate cross-impl item; pre-09.07 alignment audit blocker.

**Status before 09.02.1:** PARTIAL. The Java verifier and Python verifier were
already exercised against the shared 28-fixture corpus
(`tests/corpus/{valid,tampered}/`) by `tools/run_cross_impl.py` /
`.github/workflows/cross-impl-harness.yml` (shipped in 09.06 / 09.06.5,
28/28 full agreement). The third independent implementation — the WASM
verifier in `carvetrace-verify-wasm` — had only Rust unit tests against three
hand-generated fixtures (`tests/cross_compat.rs`); it was NOT exercised
against the canonical 28-fixture corpus, leaving D-CC1's three-way
agreement invariant unproven.

**Resolution.** Prompt 09.02.1 closes the gap end-to-end:

- **D-CC1..D-CC4** logged in `carvetrace/docs/SPEC_DECISIONS.md` (three-way
  conformance, corpus-stays-in-carvetrace-verify-python, Node.js target,
  customer-facing trust statement).
- **WASM Node.js conformance harness** (`carvetrace-verify-wasm/tests/conformance/conformance.js`)
  loads the shared corpus + `expected.json` and asserts byte-identical
  PASS/FAIL via the same axis-translation + attribution-normalisation
  logic as `tools/run_cross_impl.py`.
- **D43.8 leaf-prefix port** in `carvetrace-verify-wasm/src/verifier.rs` —
  the Phase-2 first run of the harness exposed a real WASM gap on
  V07/V08/V09 (the multi-segment fixtures introduced by 09.06.5). The
  WASM verifier predated D43.8 and seeded its Merkle walk with
  `chain.anchors[i-1]` instead of the 32-byte leaf prefix per
  CTP_SPECIFICATION v1.0.2 §5.2. Phase-3 ports the Java logic 1:1.
  Conformance after the fix: 28/28.
- **CI workflow** in `carvetrace-verify-wasm/.github/workflows/wasm-conformance.yml`
  runs the harness on every push + PR (additive to the existing
  `cross-impl-harness.yml`; both green = three-way agreement enforced).
- **Customer-facing statement** in `carvetrace-verify/README.md`
  ("Cross-implementation compatibility" section, after Quickstart).
- **Spec patch** new §7.7 subsection, Appendix B D-CC row, Appendix D entry.

This finding was discovered via the validation-gate / 09.07 alignment-audit
preparation (the same audit that surfaced 09.11 deviations 3 and 5);
09.02.1 is the dedicated closure prompt.

Per-repo commits (local-only per operator override; no push):

- carvetrace meta — D-CC decisions + spec Appendix D entry
- carvetrace-verify-wasm — Phase 2 wrapper + Phase 3 verifier patch + Phase 4 CI workflow
- carvetrace-verify — Phase 5 README cross-compat section
- carvetrace-verify-python — this findings.md entry


## C-1 — Commercial-tier README BUSL prose drift (RESOLVED 2026-05-08)

**Severity:** Minor (documentation drift; LICENSE files were already
correct).

**Discovery:** during 09.04 Phase 4-8 finalisation. Three commercial-tier
repos (`carvetrace-adapters`, `carvetrace-connect`, `carvetrace-contracts`) had README
License sections still referencing the historical BUSL 1.1 licensing
plan despite their `LICENSE` files having been correctly updated to
proprietary commercial during 09.03.

**Resolution:** README License sections updated to drop the residual
BUSL reference. Now match the proprietary commercial language already
in the LICENSE files. Verified zero remaining "BUSL" / "Business Source
License" / "BSL" matches in any of the three READMEs.

Per-repo commits:
  - carvetrace-adapters `c293d3a`
  - carvetrace-connect `0318690`
  - carvetrace-contracts `06a3395`


---

## Resolution status summary (current as of 2026-05-10)

| Finding | Status | Resolution reference |
|---------|--------|----------------------|
| F-1 | RESOLVED | 09.06.1 — CTP §5.1 patched to v1.0.1 |
| F-2 | RESOLVED | 09.06.5 — D43.2 R3 lock + D26 single-segment-skip preserved |
| F-3 | RESOLVED | carvetrace-verify `a3576b0` — canonical CBOR encoder switch |
| F-4(a) | RESOLVED | carvetrace-verify `cd359aa` — Java public Result collapsed to 2-state |
| F-4(b) | RESOLVED | 09.06 Phase 3 — harness `PY_STEP_TO_JAVA_AXIS` mapping landed |
| F-5 | RESOLVED | 09.06.5 — D43 implementation lands the multi-segment-Merkle code path that F-5 anticipated |
| F-6 | RESOLVED | 09.06.5 — spec author selected R3 |
| F-7 | DEFERRED | Per D43.4 rationale; revisit on customer signal, not pre-launch |
| F-8 | RESOLVED | carvetrace-store `c864378` — follower contexts no longer install emitter |
| F-9 | RESOLVED | 09.10 — D46.8 throw-on-tlsEnabled fix + full mTLS wire-up |
| M1  | RESOLVED | 09.11 (D47) — annotation runtime ships; §6.2 prose rewritten. Re-confirmed RESOLVED in 09.12 v2 Phase 8: 09.13 (D49) further extended §6.2 with multi-party annotation semantics; the post-09.13 §6.2 is a coherent narrative (single-party → multi-party → consumer modes → aggregation → persistence). |
| M2  | RESOLVED | 09.07.4 (D55) — carvetrace-cli delivery channel locked to three explicit channels: container-embedded (`/opt/carvetrace/bin/carvetrace-cli.jar`), standalone signed jar in delivery package, customer-internal Maven. See the M2 row below for the closure detail and commit references. |
| M3  | RESOLVED | 09.10 (D46) — node-to-node mTLS shipped, closing the §9.6 vs §13.10 gap (= F-9 in this file). Re-confirmed RESOLVED in 09.12 v2 Phase 8: §13.10 entry removed from the deferred-features table because mTLS is shipped. |
| spec hygiene m1–m5 | SURFACED FOR 09.07 | The five-review synthesis (post-09.06.5) identified five spec-hygiene items (cross-reference consistency between §13 deferred-features entries and the spec body sections that reference them; ordering-mode terminology consistency between §6.2, §9.2, §9.3, §13; `carvetrace-sdk-java-pro-spring-boot-starter` cross-references across §6.2 / §10.3 / Appendix A; consistency of "private direct delivery" wording across §10.2, §S9, §S10 in STRATEGY_DECISIONS). 09.12 v2 cannot reasonably catch all of these without overstepping its consolidation scope; surfaced as 09.07 alignment-audit input rather than resolved here per the prompt's anti-pattern rule "Don't add new architectural decisions in 09.12. If something surfaces that needs a decision, surface it as a finding for 09.07 to address." |
| 09.11 deviation 3 | RESOLVED | 09.11.0a — Spring Boot starter shipped as separate sibling repo (D47.4 revised) |
| 09.11 deviation 5 | RESOLVED | 09.11.1 — `CasStore` triple-aware CAS + `StoreBackedChainHeadStore` persists full ChainHead triple (D47.3 amendment) |
| 09.02 | RESOLVED | 09.02.1 — WASM third leg of cross-impl harness (D-CC1..D-CC4); 28/28 three-way agreement; Phase-3 D43.8 leaf-prefix port closes pre-existing WASM verifier gap |
| C-1 | RESOLVED | Per-repo commits across carvetrace-adapters / carvetrace-connect / carvetrace-contracts |
| F-13 | RESOLVED | Witness-side RESOLVED via 09.05 (D54.1–D54.4). SDK-side closes at 09.07.3 as a no-op under D54.7: reconnaissance confirmed no `CarvetraceClient` / `ManagedChannel` / gRPC stub exists in `carvetrace-sdk-java-core(-pro)` — integration with `carvetrace-store` is in-process via `ProducerContext`, so there is no gRPC call site to wrap. A forward-compatible `io.carvetrace.sdk.pro.resilience` kit (`DefaultGrpcResilienceConfig`, `RetryableSinkClassifier`, `ResilientEventSink`) ships for customers who later wire a remote `EventSink`; `CarveMetrics` gains the resilience counters per D54.9. No spec version bump (wire format unchanged). See D54.7–D54.9 + the F-13 finding entry below for detail. |
| M2 | RESOLVED | 09.07.4 — D55 + D55.1–D55.3 lock the three carvetrace-cli distribution channels (container-embedded, standalone signed jar in delivery package, customer-internal Maven) with a per-customer-profile selection matrix and a documented GPG-verification prerequisite. The "deferred / sales-motion" framing is replaced by an architectural answer customers read directly from the spec. Spec patches: §10.2.1 added (`carvetrace@2d75315`), §10.3 cross-reference extended (same commit); D55 logged in `carvetrace@29ee0a3`. README installation section: `carvetrace-cli@1f49088`. Delivery-package `cli/README.md` template staged at `carvetrace-witness@3ca8637` and `carvetrace-store@49aadc3` (07.02 / 08.01 productisation pipelines fold these in at packaging time). Documentation-only — spec baseline stays at v3.0. |
| spec hygiene m1–m5 | RESOLVED | 09.12 v2 + 09.07 audit text fixes — §13.7/§13.9/§13.10 cleanup landed; §7.3 WASM scope note added (this audit); spec-body cross-references reconciled in 09.12 v2 Phase 8; remaining items closed per 09.07 audit. |
| F-14 | RESOLVED | 09.07.1 — `LifecycleEventCapture` + `ProducerRegisteredIntegrationTest` + `ConsumerErrorIntegrationTest` landed in `carvetrace-sdk-java-pro-spring-boot-starter`. Two green smoke tests assert the wiring that v0.1.0 actually has (post-processor → registrar → consumer dispatcher; metric counter increment on handler throw). The five lifecycle-emission tests originally committed `@Disabled` (per the F-16 follow-up contract) **re-enabled and pass green at 09.07.1.1** alongside the F-16 wiring closures. |
| F-15 | RESOLVED | 09.07.2 — D-WASM-1 (D49 multi-party canonical preimage) + D-WASM-2 (D50 ExternalTimeAnchor codec) shipped byte-for-byte in Rust/WASM. All 5 previously-skipped fixtures (3 multi-party + 2 anchor) reach Java + Python + WASM three-way agreement. The `cross_impl_skip = ["wasm"]` declarations removed from `multi-party-vectors.json` and `anchor-vectors.json`; closure recorded under `cross_impl_closed_by`. F-15 RESOLVED at the cross-impl conformance contract level. |
| F-15-PARTIAL | RESOLVED | 09.07.5 — Reframed under WASM-as-demo per spec §7.3 verifier-roles split (Java authoritative / Python reference / WASM marketing-site demo). Full RFC 3161 cryptographic verification is a non-goal for the demo verifier; `EXTERNAL_TIME_ANCHOR_INVALID` for real-looking tokens correctly directs operators to the Java or Python verifier. Three-way cross-impl agreement on documented F + G fixtures preserved. No further work required unless future customer signal warrants in-browser RFC 3161 cryptographic verification. |
| F-16 | RESOLVED | 09.07.1.1 — D47.1c (`CarveRuntime.emitLifecycle` + `CarveAnnotationRegistrar` emits `producer.registered` once per producer-id, `carvetrace-sdk-java-pro@4bf10f3`); D47.2c (`ConsumerDispatcher.halted` AtomicBoolean + composed registrar reporter emits `consumer.error` AND halts the dispatcher on first handler exception, `carvetrace-sdk-java-pro@855df70`); D47.4c (`CarveRuntime.shutdown()` + `AutoCloseable` emits `producer.suspended` per registered producer-id wrapped in the LifecycleEvent envelope, `carvetrace-sdk-java-pro@deb16c8`; Spring `CarvetraceRuntimeShutdownLifecycle` `SmartLifecycle`+`DisposableBean` wires Spring shutdown to the runtime, `carvetrace-sdk-java-pro-spring-boot-starter@957586b`); D47.5c (spec §6.2 prose at lines 1056-1059 verified accurate post-fix; Appendix B D47 row extended with closure note, `carvetrace@9e63e71`). Five previously-`@Disabled` integration tests in the starter re-enabled and pass green (`carvetrace-sdk-java-pro-spring-boot-starter@b25668b`). All four closures logged in `SPEC_DECISIONS.md` (`carvetrace@ab18d58`). Audit corrigendum recorded in `carvetrace/docs/audit/0.1.0-readiness.md` (`carvetrace@a509dd0`). No spec version bump (wiring-fixes inside the existing D47 surface). |
| F-17 | RESOLVED | 09.07.1.2 — `DefaultStoreChainHeadProvider`, `HttpStoreTsaClient`, and `DefaultStoreAnchorEmitter` shipped in `carvetrace-store/store-server/anchor` and wired into `CarvetraceNodeServer.start(...)`. `CarvetraceNodeServerConfig.Builder` now defaults `timeAnchoring` to enabled with FreeTSA primary + DigiCert fallback at 24h cadence (D50.8). New `ProducerContext.writeLifecycleEvent(payload, schemaHash)` API exposes the lifecycle-emission path without breaking the by-reference codepath. Integration test `ServerAnchorIntegrationTest` exercises the full HTTP → DER → emitter → chain path through an in-process `MockTsaServer` (BC TSP behind JDK `HttpServer` on 127.0.0.1) and asserts the resulting chain leaf payload byte-equals `ExternalTimeAnchorCodec.encode(...)` for the same inputs. Operator-facing stderr notice fires on bundled defaults and stays silent under customer-configured TSAs (D50.10). New D50.7-D50.12 logged in spec Appendix D. Phase 9 broader-codec re-audit surfaced new finding F-18 (AggregationPartialCodec — same anti-pattern, deferred). |
| F-18 | RESOLVED | 09.07.1.3 — `PartialAggregationEmitter` SPI + `DefaultPartialAggregationEmitter` production impl + `AggregationProducerProcessor.Builder.partialEmitter(...)` wiring landed in `carvetrace-sdk-java-pro` (`carvetrace-sdk-java-pro@40ece30`). The processor now fires `emitPartial(...)` after every persisted checkpoint on the live path AND once per replay during `recover()` with the deterministic last folded input hash (`PartialState.foldedInputHashes()`, in-memory accessor — on-disk format version stays at 1 per D44.5). The default emitter routes through `CarveRuntime.emitLifecycle(...)` — the same seam D47.1c shipped for F-16. Two ordering rules locked: D44.8 checkpoint-then-emit (emit failures log/meter and continue; checkpoint is durable source of truth); D44.9 restart-replay byte-determinism on the `AggregationPartial` proto payload. `Builder.partialEmitter(...)` defaults to `noop()` so existing call sites and 153 pre-existing SDK tests stay green. Four new tests in `AggregationPartialEmissionTest` (`carvetrace-sdk-java-pro@f1fe677`) — checkpoint cardinality (3 inputs → 3 emissions), completion ordering, replay byte-identity, and synchronous checkpoint-then-emit observability — all green. `PartialAggregationStore` class doc updated for the two-codec architecture (`carvetrace-sdk-java-pro@ee6a1cc`). D44.8 + D44.9 logged in `SPEC_DECISIONS.md` (`carvetrace@028c5dd`) and absorbed into spec Appendix D (`carvetrace@832635d`). Phase 6 broader-codec re-audit confirmed every lifecycle codec in `carvetrace-protocol` now has at least one production caller — no new F-19 finding. |

## Audit methodology note (post-09.07.1.1)

The 09.07.1 reconnaissance and 09.07.1.1 closure together exposed an
audit pattern the original 09.07 alignment audit missed: when a codec
or hook is described as "wired" in spec prose or in audit findings,
the audit must verify the production call site exists by **`grep -rn
'<codec method>' src/main`** (NOT `src/test`) across all production
modules in the dependency tree. The 09.07 audit's "wired hook +
codec + unit tests" framing for D47.1 and D47.2 conflated three
distinct conditions:

1. The codec exists and is correct.
2. The codec is invoked from at least one production call site.
3. The production call site is reachable from a public-API entry
   point the customer would actually exercise.

Conditions 2 and 3 require call-site reconnaissance. Verifying
condition 1 only and inferring 2 and 3 from a "wired hook" pattern is
unsafe — both F-16 (consumer.error / producer.registered emission) and
F-17 (ExternalTimeAnchor emission) match exactly that pattern (codec
exists, hook signature exists, no production caller). Future
alignment audits SHOULD include a Phase 0 reconnaissance step that
enumerates every encoder method in the lifecycle codecs and confirms
at least one production call site outside `src/test/**`.

The audit corrigendum in `carvetrace/docs/audit/0.1.0-readiness.md` records
this lesson alongside the F-16 closure. The lesson applies to any
"hook + codec + unit test" pattern in spec text or audit findings,
not just to the `RuntimeLifecycleCodec` family.

Zero blocking findings open for code-spec alignment. The spec-hygiene
m1–m5 items closed at the 09.07 alignment audit. M2 (carvetrace-cli delivery
channel) closed at 09.07.4 with D55 — the channel choice is now an
architectural answer (three explicit channels with a per-profile
selection matrix), not a sales-motion deferral. F-14 + F-16 closed at
09.07.1.1 with the D47.1c-D47.5c wiring closures. F-15-PARTIAL closed at
09.07.5 via reframing under the WASM-as-demo decision in spec §7.3
verifier-roles (Java authoritative / Python reference / WASM
marketing-site demo). F-17 closed at 09.07.1.2 with D50.7-D50.12 —
production default wire-up of the Store-side anchor scheduler
(FreeTSA + DigiCert bundled defaults, 24h cadence, integration test
through `MockTsaServer`).

## Final state (post-09.07.1.3)

* **All audit-surfaced findings RESOLVED** except F-7 (correctly
  deferred per D43.4 customer-signal-driven rationale).
* **F-18 closed at 09.07.1.3.** `AggregationPartialCodec` now has a
  production caller via `DefaultPartialAggregationEmitter` wired into
  `AggregationProducerProcessor`; D44.8 + D44.9 lock checkpoint-then-emit
  ordering and replay byte-determinism. Spec baseline at v3.0 with D44.8
  + D44.9 absorbed into Appendix D. Phase 6 broader-codec re-audit clean —
  every lifecycle codec in `carvetrace-protocol` has at least one production
  caller; no F-19 surfaced.
* **Zero blocking findings open.** F-7 is explicitly non-blocking with
  documented rationale.
* **Cross-impl harness 28/28 three-way agreement** on the shared
  fixture corpus (Java + Python + WASM).
* **WASM verifier scope explicitly framed as marketing-site demo**
  per spec §7.3; authoritative verification routed to Java CLI +
  Python verifier. Customer-facing articulation in `carvetrace-verify`
  README "Cross-implementation compatibility" section.
* **All 09.11 deviations RESOLVED** (deviations 1, 2, 4 clean from
  09.11; deviation 3 closed by 09.11.0a; deviation 5 closed by
  09.11.1).
* **SDK-side resilience closed under D54.7** as no-op + forward kit
  per 09.07.3 architectural reality (no `CarvetraceClient` / gRPC stub
  exists; in-process integration via `ProducerContext`). Forward
  kit shipped in `io.carvetrace.sdk.pro.resilience` for customers who
  later wire a remote `EventSink`.
* **`carvetrace-cli` delivery channel locked** to three explicit channels
  per D55 + 09.07.4: container-embedded, standalone signed jar,
  customer-internal Maven.
* **Audit corrigendum landed** in `carvetrace/docs/audit/0.1.0-readiness.md`
  documenting the F-14 → F-16 reconnaissance discovery and the
  methodology lesson for future audits ("codec exists + hook
  exists" is not evidence of "feature shipped" — verify production
  call sites with `grep -rn '<codec method>' src/main`).

**Pending operational steps before v0.1.0 launch** (not findings,
but launch-blocking):

* Push to remotes per `carvetrace/docs/audit/push-checklist.md` (drafted
  by 09.07.5 Phase 6; operator runs the checklist as a deliberate
  batch).
* Spec tag promotion (`v3.0` git tag in carvetrace meta-repo) — gated
  on push completion.
* 07.01 Sonatype RC1 dry-run + drop + procedure documentation —
  the next prompt in the launch sequence.


## Prompt-completion log

- **09.06.5 (multi-segment Merkle, D43)** — closed 2026-05-09. Absorbed
  into spec baseline with full backward compatibility (D43.5 byte-identity);
  cross-impl harness 28/28 full agreement.
- **09.08 (aggregation runtime, D44)** — closed 2026-05-09. Shipped
  `ReorderBuffer` interface + Caffeine impl,
  `DeduplicationIndex` interface with Store-backed and Embedded impls,
  `AggregationPartial` lifecycle event, `Ordering.CAUSAL` /
  `Ordering.AGGREGATION` consumer runtimes,
  `IdempotencyTokenDeriver`, `AnomalyEmittingEvictionPolicy`. Closes
  the v0.1.0 §13.9 "Aggregation runtime" deferral. T13 CRDT gossip
  layer remains out of scope. End-to-end §T11 §12.1 payment workflow
  test passes against both `DeduplicationIndex` impls.
- **09.09 (query index, D45)** — closed 2026-05-09. Shipped the
  embedded RocksDB query index with three filter primitives
  (`eventType+time`, `schemaHash+time`, `seq range`), public
  `QueryBuilder`/`QueryResult` API, `IndexEntry` lifecycle event, and the
  `carvetrace query` CLI subcommand. Closes the v0.1.0 §13.7 "Event query
  index" deferral. 1000-event corpus query correctness verified across
  all primitives.
- **09.10 (node-to-node mTLS, D46)** — closed 2026-05-08. Shipped
  ECDSA P-256 self-signed X.509 certs per node
  (D46.1), `TrustEstablishmentPolicy` PUBLIC strategy + TOFC default
  (D46.2), trust-store-as-Carvetrace-log substrate with three new lifecycle
  events (D46.3), cert rotation with retire TTL (D46.5), cert
  auto-revoke on expiry (D46.6 — improvement over v2.3 which lacked
  expiry handling), compromise revocation via chain-as-revocation-list
  (D46.7), `CarvetraceNodeServer.start()` throw-on-tlsEnabled fix (D46.8,
  resolves F-9). CLI commands `carvetrace rotate-node-key`, `carvetrace trust
  list-nodes`, `carvetrace trust revoke-node`, `carvetrace cluster join` ship
  alongside. Closes the v0.1.0 §13.10 "Node-to-node mTLS" deferral.
- **09.11 (annotation runtime, D47)** — closed 2026-05-08. Shipped
  the `@CarvetraceProducer` runtime (`ProducerInvoker`,
  D47.1, distinct from `AggregationProducerProcessor`), the extended
  `@CarvetraceConsumer` dispatcher (D47.2, with `ConsumerCheckpointer` +
  error reporter for `consumer.error` lifecycle events),
  `ChainHeadStore` + `ConsumerCheckpointer` interfaces in core (D47.3
  cycle-break mirroring D44.4), `CarveAnnotationRegistrar` Spring
  helper (D47.4 deviation — full multi-module starter post-v0.1.0),
  reflection default + opt-in compile-time scanner (D47.5), and the
  `ProducerRegistered` + `ConsumerError` lifecycle events. Resolves
  M1. Phase 8 byte-identity test proves the annotation runtime is a
  thin wrapper over `HashComputer`, never a parallel implementation.
- **09.11.0a (Spring Boot starter, D47.4 revised)** — closed
  2026-05-09. Closes 09.11 deviation 3 by
  shipping `carvetrace-sdk-java-pro-spring-boot-starter` as a separate
  sibling repository (`aryamind-tech/carvetrace-sdk-java-pro-spring-boot-starter`,
  Maven coordinate `io.carvetrace:carvetrace-sdk-java-pro-spring-boot-starter`).
  Provides `CarvetraceAutoConfiguration` (Spring Boot 3.x
  `@AutoConfiguration`), `CarvetraceProperties` bound under prefix
  `carvetrace.*`, `CarvetraceBeanPostProcessor` for auto-discovery of
  `@CarvetraceProducer` / `@CarvetraceConsumer` / `@CarveAggregationProducer`
  beans, and `CarvetraceMetricsActuatorEndpoint` exposed at
  `/actuator/carvetrace` when Spring Boot Actuator is on the classpath.
  Separate-repo placement preserves the dependency hygiene that
  motivated the 09.11 deviation: non-Spring users of
  `carvetrace-sdk-java-pro` never see Spring transitively. Local-only
  commits at the time of writing — initial push of the new repo to
  GitHub is pending. See the new "09.11 deviation 3" RESOLVED entry
  above for the full commit list across the four touched repos.
- **09.11.1 (ChainHead seq + HLC correction)** — closed 2026-05-10.
  Closes 09.11 deviation 5. Phase 0
  reconnaissance disambiguated: `ChainHead.producerSeq()` IS read by
  `ProducerInvoker.java:144` (`prev.producerSeq() + 1`), so Case B
  applies (wire real values), not Case A (simplify ChainHead).
  Fixed by extending `CasStore` with triple-aware CAS methods
  (`compareAndSwapTriple` / `getHeadTriple`) that store a 48-byte
  value (hash + producerSeq + hlc) in `cf_heads` while the legacy
  32-byte hash-only path used by `ProducerContext` continues to work
  unchanged. `StoreBackedChainHeadStore` rewired to the triple
  methods; no changes needed in `carvetrace-sdk-java-core` or
  `carvetrace-sdk-java-pro`. Local-only commits. See the new "09.11
  deviation 5" RESOLVED entry above for the resolution detail.
- **09.02.1 (WASM cross-impl conformance)** — closed 2026-05-09.
  Shipped the WASM third leg of the cross-impl harness
  (D-CC1..D-CC4). Phase 2 added a Node.js conformance wrapper
  in `carvetrace-verify-wasm/tests/conformance/conformance.js` that consumes
  `wasm-pack build --target nodejs --features wasm` output and asserts
  byte-identical PASS/FAIL against the shared 28-fixture corpus in
  `tests/corpus/{valid,tampered}/`. The Phase-2 first run produced
  25/28 passes; V07/V08/V09 (the multi-segment fixtures introduced in
  09.06.5) failed at `merkle_inclusion / ChainProof.merkle_paths[0]`
  because the WASM verifier predated D43.8 (CTP_SPECIFICATION v1.0.2
  leaf-prefix path encoding). Phase 3 ported the Java leaf-prefix
  logic 1:1 from `CtpVerifier.java:200..266` into
  `carvetrace-verify-wasm/src/verifier.rs`; conformance is now 28/28. Phase
  4 added `.github/workflows/wasm-conformance.yml` running the harness
  on every push/PR (additive to the existing
  `cross-impl-harness.yml`). Phase 5 added a customer-facing
  "Cross-implementation compatibility" section to
  `carvetrace-verify/README.md` per D-CC4. Phase 6 added §7.7 to the spec +
  D-CC row in Appendix B + Appendix D entry. Local-only commits per
  operator override (no push). The three-way agreement invariant of
  D-CC1 is now PROVEN against the shared corpus: WASM, Java, and
  Python produce byte-identical PASS/FAIL on every fixture.
- **09.12 v2 (strategic update / post-five-review synthesis)** — closed
  2026-05-10. Documentation-only consolidation prompt. Touched
  `carvetrace/docs/STRATEGY_DECISIONS.md` (S1 + S5 rewritten to lock platform
  identity + commercial positioning per the five-review synthesis;
  predecessor content preserved as S1's acronym-claim reference + S5.1
  preserved license-gradient decision; S12 updated with wedge-vs-platform
  framing + Witness/Store evidence-infrastructure framings; new section
  §11 "Five-review synthesis additions" with S20 — wedge-then-platform
  expansion, S21 — institutional-ambiguity strategic compass, S22 —
  language discipline across positioning layers),
  `carvetrace/docs/SPEC_DECISIONS.md` (D48 cross-reference entry consolidating
  D44–D47 + D49–D52 as the v0.1.0 commercial layer architecture),
  `carvetrace/docs/carvetrace_technical_spec_v3.0.md` (§13
  cleanup removing shipped §13.7 / §13.9 / §13.10 entries, rewriting
  §13.1 Carvetrace Connect with explicit v0.2.0 commitment, reframing §13.2
  Carvetrace Contracts as cryptographic evidence for algorithmic decisions,
  adding §13.12 privacy / selective disclosure and §13.13 anomaly
  detection module deferred entries; Appendix B D48 row added; Appendix D
  consolidated to a chronological decision-history table covering
  D43–D52 + D-CC + D48 plus strategic positioning lock; OWP cross-ref
  in §4.1 reflects the current `CTP_SPECIFICATION.md` version),
  `carvetrace-verify-python/findings.md` (M1 RESOLVED reaffirmed; M2 surfaced
  for 09.07; M3 RESOLVED reaffirmed; spec hygiene m1–m5 surfaced for
  09.07; this closure entry). CTP_SPECIFICATION already carries
  multi-party + anchor verification step from 09.13 / 09.14; no
  backfill required. §6.2 verified coherent as a single-party →
  multi-party → consumer modes → aggregation → persistence narrative;
  no rewrite required. Local-only commits per operator override (no
  push). Spec baseline stays v3.0; tagging gated on 09.07 alignment
  audit closure plus the additional validation gate items per existing
  methodology.


---

## F-13 — Resilience4j integration (prompt 09.05): RESOLVED (Witness side 09.05; SDK side 09.07.3 as no-op + forward kit)

**Resolution status:** RESOLVED in two steps.

- **Witness-side scope (Phases 1, 3, 4, 5, 6, 7 of prompt 09.05): RESOLVED 2026-05-09.**
  Implemented in `carvetrace-witness` via the `io.carvetrace.witness.core.resilience` package
  (decorators `ResilientEventSource` + `ResilientProofWriter`, `ResilienceConfig` record,
  `WitnessMetrics` SPI with `MicrometerWitnessMetrics` impl, `RetryableClassifier`).
  D54 added to `carvetrace/docs/SPEC_DECISIONS.md` capturing pattern selection,
  configuration surface, and metrics catalogue.

- **SDK-side scope (Phase 2 of prompt 09.05 — gRPC client wrapping in `carvetrace-sdk-java-core`):
  CLOSED 2026-05-09 under D54.7 as a no-op + forward kit (prompt 09.07.3).** Phase 0
  reconnaissance disproved the prompt's central assumption: there is no `CarvetraceClient`, no
  `*Stub*`, no `ManagedChannel`, no `io.grpc` import, and no Resilience4j dependency in
  either `carvetrace-sdk-java-core` or `carvetrace-sdk-java-pro`. Integration with `carvetrace-store` is in-process
  via `io.carvetrace.store.producer.ProducerContext` (the pro module's `EventProducer.wrap(...)`
  takes a `ProducerContext` directly); chain heads persist via the embedded RocksDB
  `EmbeddedChainHeadStore`. The SDK does NOT perform network I/O in v0.1.0, so there is no
  transient-failure surface to harden.

  Per the 09.07.3 prompt's "Critical honesty rule," the closure ships as a documented no-op
  rather than a fabricated `CarvetraceClient`. A small forward-compatible kit lands under
  `io.carvetrace.sdk.pro.resilience` for customers who later wire a remote `EventSink` (gRPC,
  HTTP, Kafka, …):

  - `DefaultGrpcResilienceConfig` — Resilience4j defaults matching the original prompt 09.05
    SDK specification (3 attempts, exponential backoff 100 ms × 2.0; 50 % failure
    threshold, 80 % slow-call threshold (5 s), 30 s open-state, 20-call sliding window, 10
    minimum calls; 10 s per-call timeout).
  - `RetryableSinkClassifier` — gRPC + HTTP + IO retryability matrix per D54.8 (reflective
    gRPC + HTTP probes keep the classifier free of any client-library compile dependency;
    SDK conservative default: unknown exception classes do NOT retry, divergent from
    witness which would).
  - `ResilientEventSink` — decorator wrapping any `EventSink` with Resilience4j retry +
    circuit-breaker + per-attempt timeout (`Future.get(timeout)` synchronous semantics
    mirroring the witness-side `ResilientProofWriter` pattern).

  `CarveMetrics` (D47.6) gains `recordSinkRetry` / `recordSinkTimeout` /
  `recordSinkCircuitBreakerTransition` (D54.9). The Spring Boot starter's Micrometer wrapper
  re-exposes these as `carvetrace_sdk_grpc_retries_total{sink_id=…,outcome=…}` /
  `carvetrace_sdk_grpc_circuit_breaker_state{sink_id=…,state=…}` /
  `carvetrace_sdk_grpc_timeouts_total{sink_id=…}` — matching the original prompt 09.05 metric-name
  surface.

  No spec version bump: wire format unchanged, default in-process integration path
  unchanged. The kit is dormant until a customer opts in.

**Severity:** Low (operational hardening; not a correctness bug; not a wire-format issue).

**Discovered while:** executing prompt 09.05 with the Witness-narrowed tier scope.

**Closing commits (09.07.3, all local-only per operator override; no push):**

- `carvetrace` `8472b1a` docs(spec): D54.7-D54.9 close D54.5 SDK-side resilience as no-op + forward kit (09.07.3)
- `carvetrace-sdk-java-pro` `ac0caec` feat(resilience): DefaultGrpcResilienceConfig + RetryableSinkClassifier (D54.5/D54.7/D54.8, 09.07.3)
- `carvetrace-sdk-java-pro` `f0efc77` feat(resilience): ResilientEventSink decorator + CarveMetrics sink counters (D54.5/D54.7/D54.9, 09.07.3)
- `carvetrace-sdk-java-pro` `69cb12b` test(resilience): unit tests for kit (classifier, config, decorator) (D54.5/D54.7, 09.07.3)
- `carvetrace-sdk-java-pro` `47c5acd` docs(execution-notes): document 09.07.3 F-13 SDK-side closure as no-op + forward kit
- `carvetrace` `375ea75` docs(spec): reflect D54.7-D54.9 SDK-side closure + add D54 Appendix B row (09.07.3)

**Cross-reference:** `carvetrace/docs/SPEC_DECISIONS.md` D54.7 (closure rationale + forward-kit
description), D54.8 (SDK retryability matrix with conservative unknown default), D54.9
(`CarveMetrics` resilience surface); `carvetrace-sdk-java-pro/EXECUTION_NOTES.md` (operator-facing
deviation note); `carvetrace-witness/EXECUTION_NOTES.md` (original 09.05 narrowing rationale).


---

## F-14 — D47.2 `consumer.error` / `producer.registered` end-to-end emission test absent (2026-05-09)

**Severity:** NON-BLOCKING (DOCUMENTATION / COVERAGE).

**Discovered while:** prompt 09.07 alignment audit (Task 4 producer-side
spec conformance hunt + Task 5 test coverage gap analysis).

**Surface:**

* `RuntimeLifecycleCodec.encodeRegistered(...)` and `encodeError(...)` exist
  in `carvetrace-protocol` with full unit tests
  (`carvetrace-protocol/src/test/java/io/carvetrace/protocol/lifecycle/RuntimeLifecycleCodecTest.java`).
* `ConsumerDispatcher.withErrorReporter(BiConsumer<CarvetraceEvent, Throwable>)`
  exposes the integration hook for `consumer.error` emission per D47.2.
* `CarveAnnotationRegistrar` performs the equivalent registration step for
  `producer.registered` at registrar time per D47.

**Gap:** No end-to-end test in the open-layer modules
(`carvetrace-sdk-java-pro`) exercises the full path from a thrown handler
exception through the wired error reporter to a chain-emitted
`consumer.error` event, and likewise for `producer.registered` at
registrar time. The wiring is intentional per the cycle-break design
(D47.3): the in-tree pro module exposes the seam; the Spring Boot
starter (`carvetrace-sdk-java-pro-spring-boot-starter`, D47.4) provides the
default end-to-end wiring; customer code performs the chain emission.

**Impact:** No customer-visible correctness gap — the codec is unit-tested,
the hook is wired, and the spec accurately documents the seam. The gap is
audit-coverage only: a future regression in the wiring would not be caught
until the Spring Boot starter integration tests run.

**Resolution path (deferred to post-0.1.0):**

1. Add an integration test in `carvetrace-sdk-java-pro-spring-boot-starter` that
   wires `ConsumerDispatcher.withErrorReporter` to a chain emitter and
   verifies a `consumer.error` event lands on the lifecycle chain.
2. Add an integration test verifying `producer.registered` emission at
   registrar bootstrap.

**Status:** RESOLVED (test scaffolding) — closing reference: prompt
09.07.1 (2026-05-09). Test infrastructure landed in
`carvetrace-sdk-java-pro-spring-boot-starter` at commits `c585734`
(LifecycleEventCapture), `d87c4b4` (ProducerRegisteredIntegrationTest),
`80fb1df` (ConsumerErrorIntegrationTest), `fe91ef2` (component-scan
scope fix). Two green smoke tests verify the wiring v0.1.0 actually
has (`contextBootsAndAutoRegistersConsumer`,
`metricsRecordConsumerErrorWhenHandlerThrows`); five emission-side
tests are committed `@Disabled` and document the contract for the
follow-up that lands the missing production wiring (tracked as F-16
below — F-14 reconnaissance surfaced an actual wiring gap, not just a
coverage gap).

---

## F-16 — Lifecycle event emission wiring is absent (2026-05-09)

**Severity:** NON-BLOCKING (FUNCTIONAL GAP — no customer-visible
correctness regression because no v0.1.0 customer subscribes to the
runtime lifecycle log; surfaces as a wiring TODO that the audit
table in `0.1.0-readiness.md` L142-L143 mis-characterised as "wired
hook").

**Discovered while:** prompt 09.07.1 Phase 0 reconnaissance for F-14
closure (Spring Boot integration test scaffolding).

**Surface:**

* `CarveAnnotationRegistrar.registerConsumer(...)` (line 158-162) wires
  the `ConsumerDispatcher.withErrorReporter` callback exclusively to
  `runtime.metrics().recordConsumerError(...)`. The class's own
  comment says "Phase 7 will additionally emit a consumer.error
  lifecycle event from this same callback" — that emission was never
  added. No production code path calls
  `RuntimeLifecycleCodec.encodeError(...)`.
* `CarveAnnotationRegistrar.register(...)` discovers and counts
  `@CarvetraceProducer`-annotated methods but never calls
  `RuntimeLifecycleCodec.encodeRegistered(...)` either; no
  `producer.registered` event is emitted at registrar bootstrap.
* `CarveRuntime` exposes no `shutdown()` method, no `@PreDestroy`, no
  Spring `SmartLifecycle` participation; consequently
  `LifecycleApiImpl.suspend(...)` (which CAN emit `ProducerSuspended`)
  is never invoked automatically on bean teardown — only manually
  by application code.
* `ConsumerDispatcher` does not implement halt-and-emit semantics:
  after the error reporter fires the dispatcher continues to accept
  `onEvent(...)` calls and re-invokes the handler. Per D47.2 the
  consumer should halt; v0.1.0 does not.

**Spec inaccuracy (§6.2):** Lines 1041-1043 of
`docs/carvetrace_technical_spec_v3.0.md` describe the dispatcher as wiring
"an error reporter that emits `consumer.error` lifecycle events when
the developer's method throws (Phase 7 of 09.11; payload schema in
`carvetrace-protocol`)". The codec ships and the schema lives in
`carvetrace-protocol`, but no production code emits the event. Phase 5 of
prompt 09.07.1 surfaces this in spec prose; the §6.2 fix lands as
part of the F-16 follow-up rather than as a one-line audit edit so
the spec change can ride alongside the wiring change.

**Impact:** No customer-visible correctness gap at v0.1.0 — no
external customer subscribes to the runtime lifecycle log; metric
counters surface consumer errors via the `/actuator/carvetrace` endpoint;
the data chain itself is unaffected. Risk surfaces if a future
release advertises the lifecycle log as a programmatic surface
without first wiring the emitters.

**Resolution path (post-0.1.0):**

1. Wire `CarveAnnotationRegistrar.register(...)` to call
   `RuntimeLifecycleCodec.encodeRegistered(...)` and push the encoded
   bytes through the runtime's `EventSink` once per producer-id at
   bootstrap (idempotent across multiple `register(bean)` calls).
2. Extend the `ConsumerDispatcher.withErrorReporter` callback to also
   emit a `consumer.error` lifecycle event referencing the failing
   event hash + exception class + message + HLC, and HALT the
   dispatcher (drop subsequent `onEvent` deliveries) per D47.2.
3. Add a Spring `@PreDestroy` (or `SmartLifecycle.stop()`) on the
   `CarveAnnotationRegistrar` so each registered producer emits a
   `producer.suspended` lifecycle event on graceful shutdown via
   `LifecycleApiImpl.suspend("SHUTDOWN", null)`.
4. Re-enable the five `@Disabled` integration tests in the starter
   (`ProducerRegisteredIntegrationTest` x3 +
   `ConsumerErrorIntegrationTest` x2).
5. Correct spec §6.2 prose to match the post-fix behaviour (or, if
   the fix is deferred further, soften the §6.2 prose to "the
   dispatcher exposes a `withErrorReporter` hook through which Spring
   Boot starter applications wire `consumer.error` emission" so the
   spec stops promising what the runtime does not deliver).

**Status:** OPEN — DEFERRED to post-0.1.0 follow-up.

---

## F-15 — WASM verifier scope skips multi-party (D49) and anchor (D50) fixtures (2026-05-09)

**Severity:** NON-BLOCKING (DOCUMENTATION).

**Discovered while:** prompt 09.07 alignment audit (Task 1 spec → code
traversal of §7.3 + Task 9 cross-impl harness regression).

**Surface:**

* The cross-impl harness `tools/run_cross_impl.py` runs Java + Python +
  WASM on the full corpus by default.
* Multi-party fixtures (3) and anchor fixtures (2) declare
  `cross_impl_skip = ["wasm"]` in their fixture metadata.
* WASM remains conformant on the full single-segment + multi-segment
  corpus (28 fixtures, all agreed Java/Python/WASM).

**Gap:** The skip set is documented in fixture metadata and in
`carvetrace-verify-wasm` README, but is not surfaced in v3.0 §7.3 or §7.7 prose.
A reader of the spec might infer full coverage; the skip set must be
explicit in the public spec for that reader to know the scope.

**Resolution path (audit-time small surgical edit):**

* Add a one-paragraph note in §7.3 stating the WASM verifier's v0.1.0
  scope (single-segment + multi-segment) and noting that D49 / D50
  extensions land post-0.1.0.

**Status:** RESOLVED-PARTIAL (prompt 09.07.2, 2026-05-09).

**Resolution.** D-WASM-1 + D-WASM-2 shipped in `carvetrace-verify-wasm`:

* `src/canonical.rs` — D49 multi-party canonical preimage, byte-for-byte
  port of the Java + Python references. Vectors C, D, E from
  `tests/fixtures/multi-party-vectors.json` execute on the WASM side via
  `tests/multi_party_vectors.rs`; every listed `preimage_hex` and
  `expected_hash` matches.
* `src/anchor.rs` — D50 ExternalTimeAnchor codec layer, byte-for-byte
  port. Vectors F, G from `tests/fixtures/anchor-vectors.json` parse to
  the documented field values via `tests/anchor_vectors.rs`; the
  verifier surfaces `EXTERNAL_TIME_ANCHOR_MALFORMED` for the placeholder
  TSA tokens to mirror Java + Python.

`cross_impl_skip = ["wasm"]` declarations removed from both fixture
files; closure recorded under `cross_impl_closed_by`. All 5
previously-skipped fixtures now reach Java + Python + WASM three-way
agreement at the cross-impl conformance contract level. F-15
RESOLVED-PARTIAL.

---

## F-15-PARTIAL — Full RFC 3161 token verification in WASM deferred (2026-05-09)

**Severity:** NON-BLOCKING (PARTIAL CLOSURE).

**Discovered while:** prompt 09.07.2 closure of F-15. Reconnaissance
found no mature wasm32-friendly Rust crate for RFC 3161 / CMS
TimeStampToken parsing as of 2026-05-09 (`rfc3161-client` does not
exist on crates.io; `tsp-http-client` is a request-side client only;
manual ASN.1 implementation via `der` + `x509-cert` is feasible but
exceeds the prompt's wall-clock envelope).

**Surface.** The Rust `Rfc3161AnchorVerifier::verify(payload)`:

1. Codec parse via `parse_external_time_anchor_payload`
   (D-WASM-2; full conformance with Java + Python).
2. Sentinel check on the parsed `rfc3161_token` bytes; placeholder
   tokens (the F + G fixtures' 20-byte stubs) → `EXTERNAL_TIME_ANCHOR_MALFORMED`
   (mirrors Java + Python).
3. Real-looking tokens (≥ 256 bytes, leading DER SEQUENCE tag) →
   `EXTERNAL_TIME_ANCHOR_INVALID` with reason "wasm verifier v0.1.0
   ships the D50 codec layer only; full RFC 3161 token verification
   (TSA signature + cert chain) lands in a v0.1.x follow-up — see
   SPEC_DECISIONS.md D-WASM-3."

**Gap.** Operators verifying real TSA-issued tokens in the browser
get a `EXTERNAL_TIME_ANCHOR_INVALID` verdict instead of a real
TSA-signature + cert-chain check; they MUST use the Java or Python
verifier for full token verification today. The cross-impl harness
remains in three-way agreement on the documented F + G fixtures
because all three implementations surface non-PASS for the
placeholder tokens. Bundled DigiCert + FreeTSA roots (D-WASM-4) and
the browser-side `add_trust_root` API are deferred to the same
follow-up that wires them into a working ASN.1 token verifier.

**Resolution path (post-0.1.0):**

1. Adopt or implement a wasm32-compatible RFC 3161 / CMS Rust crate
   (manual ASN.1 via `der` + `x509-cert` likely; revisit crates.io
   coverage every quarter for a dedicated crate).
2. Wire bundled DigiCert + FreeTSA root certificates into the Rust
   crate as `&'static [u8]` constants byte-identical to the Java
   side's bundled roots.
3. Expose `add_trust_root(root_der: &[u8])` to the browser via
   `wasm_bindgen` (D-WASM-4 finalisation).
4. Replace the sentinel check in `anchor.rs` with full token
   verification; surface `EXTERNAL_TIME_ANCHOR_INVALID_SIGNATURE` /
   `EXTERNAL_TIME_ANCHOR_HASH_MISMATCH` /
   `EXTERNAL_TIME_ANCHOR_CERT_EXPIRED` /
   `EXTERNAL_TIME_ANCHOR_UNKNOWN_TSA` per the existing attribution
   surface.
5. Add cross-impl fixtures backed by real TSA-issued tokens (the
   current F + G use placeholder bytes) so the harness exercises
   the full verification path.

**Status:** OPEN — DEFERRED to post-0.1.0 follow-up (v0.1.x).

**RESOLVED 2026-05-09 (prompt 09.07.5 reframe under WASM-as-demo).**
Re-evaluated under the §7.3 verifier-roles framing landed by prompt
09.07.5: the WASM verifier is scoped as a **marketing-site demo** at
`verify.aryamind.ma` whose v0.1.0 mission is single-segment +
multi-segment proof verification with cross-impl byte-identity against
the Java + Python references. Full RFC 3161 TimeStampToken cryptographic
verification (TSA signature + CMS cert chain) is out of scope for the
demo by design, and the placeholder `EXTERNAL_TIME_ANCHOR_INVALID`
verdict directs operators with real-token verification needs to the
**Java authoritative** or **Python reference** verifier. Three-way
cross-impl agreement on the documented F + G fixtures is preserved.

The original deferral framing ("blocked on a wasm32-friendly RFC 3161
crate") implied a v0.1.x crypto-completeness debt; the corrected framing
is that the verifier-roles split makes that completeness a **non-goal**
for the demo verifier. The work in the "Resolution path (post-0.1.0)"
section above remains a viable v0.1.x extension if a customer surfaces
demand for full in-browser RFC 3161 verification, but it is no longer
a deferred-follow-up the audit must track. F-15-PARTIAL is reframed
as RESOLVED under the WASM-as-demo scope — no further work required
unless future customer signal warrants it. See §7.3 of the spec
(prompt 09.07.5) for the verifier-roles statement and `carvetrace-verify`
README "Cross-implementation compatibility" for the customer-facing
articulation.

---

## F-17 — D50 anchor SPI exists without production wire-up (RESOLVED 2026-05-10 via 09.07.1.2)

**Resolution.** Production wire-up shipped as D50.7 — D50.12 (prompt
09.07.1.2). `CarvetraceNodeServer.start(...)` now constructs the
`StoreTimeAnchorScheduler` automatically via three new production
implementations of the existing SPIs:

* `DefaultStoreChainHeadProvider` — single-producer adapter over the
  hosted `ProducerContext`, returning `null` for `EventHash.GENESIS`
  so empty chains are skipped.
* `HttpStoreTsaClient` — JDK-only `HttpURLConnection` POST of the
  RFC 3161 `TimeStampReq` (mirrors `carvetrace-witness-core`'s
  `HttpTsaClient` byte-for-byte; no cross-module dep).
* `DefaultStoreAnchorEmitter` — invokes
  `ExternalTimeAnchorCodec.encode(...)` to produce the canonical
  payload bytes, then appends via the new
  `ProducerContext.writeLifecycleEvent(payload, schemaHash)` API.

`CarvetraceNodeServerConfig.Builder` defaults `timeAnchoring` to
`defaultBundledTimeAnchoring()` — anchoring **enabled by default**
with FreeTSA primary + DigiCert fallback at 24h cadence (D50.8).
Operators dial cadence, swap the TSA list, or disable anchoring via
`.timeAnchoring(...)`. An operator-facing stderr notice fires on
bundled defaults (D50.10) and stays silent under customer-configured
TSAs.

Integration test `ServerAnchorIntegrationTest` exercises the full
HTTP → DER → emitter → chain path through an in-process
`MockTsaServer` (BC TSP token generation behind a JDK `HttpServer`
bound to 127.0.0.1) and asserts the resulting chain leaf payload
**byte-equals** `ExternalTimeAnchorCodec.encode(...)` for the same
inputs — the cross-impl conformance contract that the Java + Python
+ WASM verifiers all rely on. No test reaches DigiCert / FreeTSA /
any real TSA endpoint (D50.9 — hard rule).

D50.7-D50.12 absorbed into spec Appendix D. The Phase 9
broader-codec re-audit run as part of this prompt confirmed every
other lifecycle codec in `carvetrace-protocol` already has a production
caller EXCEPT `AggregationPartialCodec` — logged as new finding F-18.

---

## F-18 — `AggregationPartialCodec` has no production caller (RESOLVED 2026-05-10 via 09.07.1.3)

**Severity:** Non-blocking (matches the F-17 anti-pattern; chain
write path and verifier path are correct independent of this gap).
**Status:** RESOLVED at 09.07.1.3 — see closure notes at the end of this entry.

**Discovered while:** Phase 9 broader-codec re-audit during prompt
09.07.1.2 (the F-17 closure prompt).

**The gap.** `io.carvetrace.protocol.lifecycle.AggregationPartialCodec`
(`carvetrace-protocol`) defines `encode(...)` / `tryDecode(...)` for the
`AggregationPartial` lifecycle event, registered under
`LifecycleSchemaHashes.AGGREGATION_PARTIAL`. The codec, the schema
hash, and the verifier-side decoder are all production-grade.
However, `grep -rn 'AggregationPartialCodec' src/main` across all
production modules in the Carvetrace meta-repo returns ZERO matches:

```
$ grep -rln --include='*.java' 'AggregationPartialCodec' \
    carvetrace-protocol/src/main carvetrace-store/store-server/src/main \
    carvetrace-witness/witness-{core,server}/src/main \
    carvetrace-cli/src/main carvetrace-verify/src/main \
    carvetrace-sdk-java-core*/src/main
carvetrace-protocol/src/main/java/io/carvetrace/protocol/lifecycle/AggregationPartialCodec.java
carvetrace-protocol/src/main/java/io/carvetrace/protocol/lifecycle/ExternalTimeAnchorCodec.java   # doc cross-ref only
```

The closest candidate caller is
`io.carvetrace.sdk.pro.aggregation.PartialAggregationStore` in
`carvetrace-sdk-java-pro`, which manages aggregation-partial checkpoint
state. It currently uses an internal `CarveEventCodec`-based encoding
for that state ("the encoded form matches what the rest of the
runtime emits — no parallel codec to maintain") rather than emitting
an `aggregation.partial` lifecycle event onto a producer chain.

**Same anti-pattern as F-17.** Codec exists, schema hash exists,
verifier-side decode path exists, no production caller emits the
event. Distinct from F-17 only in subject (aggregation partials vs.
external time anchors).

**Why deferred (not closed in 09.07.1.2).** The integration target —
who emits the partial, on what cadence, against which producer's
chain (the consumer's chain, the upstream producer's chain, or a
dedicated partials chain), and whether emission is in-process via the
SDK or out-of-process via a separate Witness flavor — requires
customer-config and product decisions that belong in their own
prompt. Closing F-18 inside 09.07.1.2 would scope-creep beyond the
F-17 anchor wiring and risk shipping a default emitter shape that
turns out wrong once customer-aggregation-runtime requirements land.

**Status:** RESOLVED at 09.07.1.3 (see closure notes below).

**Audit methodology continuity.** F-18 is the second instance of the
"hook + codec + unit test exists, no production caller" anti-pattern
(F-17 was the first). The Phase 0 reconnaissance step prescribed
post-09.07.1.1 ("`grep -rn '<codec method>' src/main` across all
production modules in the dependency tree") correctly surfaced this
gap; the methodology lesson applies and is being followed as
intended.

**Closure (2026-05-10, prompt 09.07.1.3).** Closed by the
`PartialAggregationEmitter` SPI + `DefaultPartialAggregationEmitter`
production impl + `AggregationProducerProcessor.Builder.partialEmitter(...)`
wire-up landed in `carvetrace-sdk-java-pro@40ece30`. The processor fires
`emitPartial(...)` after every persisted checkpoint (live path) and
once per replay during `recover()` with the deterministic last folded
input hash from `PartialState.foldedInputHashes()` (D44.9
byte-identity). The default emitter encodes via
`AggregationPartialCodec.encode(...)` and routes through
`CarveRuntime.emitLifecycle(...)` — the same seam D47.1c shipped for
F-16. Two ordering rules are normative: D44.8 checkpoint-then-emit
(emit failures log/meter and continue; the checkpoint is the
authoritative durable source of truth, the lifecycle event is
observation); D44.9 restart-replay byte-determinism on the
`AggregationPartial` proto payload. The on-disk RocksDB checkpoint
format from D44.5 is unchanged at format version 1 — the new
`foldedInputHashes()` accessor is in-memory derived from the already-
encoded full `CarvetraceEvent` per slot.

`Builder.partialEmitter(...)` defaults to `PartialAggregationEmitter.noop()`
so existing call sites (the `AggregationProducerProcessorTest` setup
from 09.08 / 09.11) keep their behaviour without passing an emitter.

Validation: four new tests in `AggregationPartialEmissionTest`
(`carvetrace-sdk-java-pro@f1fe677`) cover the four contracts —
`emitsAggregationPartialAfterEachCheckpoint` (3 inputs → 3 emissions),
`emitsFinalAggregatedEventAfterCompletion`,
`duplicateEmissionAfterRestartIsByteIdentical` (D44.9), and
`emissionIsSynchronousWithCheckpoint` (D44.8). Pre-existing 153 SDK
pro tests stay green; F-16 and F-17 wiring intact.

`PartialAggregationStore` class doc updated for the two-codec
architecture (`carvetrace-sdk-java-pro@ee6a1cc`). D44.8 + D44.9 absorbed
into spec Appendix D (`carvetrace@832635d`) and logged in `SPEC_DECISIONS.md`
(`carvetrace@028c5dd`).

**Phase 6 broader-codec re-audit (run as part of this closure).**
Every lifecycle codec in `carvetrace-protocol` now has at least one
production caller across the SDK / Witness / Store / CLI dependency
tree. No new F-19 finding — the F-17 / F-18 anti-pattern queue is
empty.

## F-19 — `Pkcs11EventSigner.privateKey()` visibility blocks starter PKCS#11 wiring (2026-05-09)

Surfaced during prompt 02 (07.06 SDK split verification) `mvn clean
install` of `carvetrace-sdk-java-pro-spring-boot-starter`. The starter's
`CarvetraceAutoConfiguration#loadPkcs11Key` (introduced by
`carvetrace-sdk-java-pro-spring-boot-starter@96cb877`, prompt 09.16
Phase 6) calls `signer.privateKey()` from
`io.carvetrace.sdk.pro.spring` to compose a `ProducerKeyMaterial` record
that carries the `PrivateKey` into the `EventSigner` bean factory.
`Pkcs11EventSigner.privateKey()` (in
`io.carvetrace.sdk.pkcs11`, `carvetrace-sdk-java-core`) is package-private — its
javadoc explicitly scopes it to `Pkcs11KeyGenerator`. Result: the
starter fails to compile against a clean `carvetrace-sdk-java-core`
working tree.

```
CarvetraceAutoConfiguration.java:[265,50] privateKey() is not public in
io.carvetrace.sdk.pkcs11.Pkcs11EventSigner; cannot be accessed from outside
package
```

Operator note: a local-only widening of `privateKey()` to public is
known to exist on the operator's bench but has not been committed
(per the prompt 02 brief, the visibility decision is still open).
Three architectural options exist: (1) widen `privateKey()` to
public on the core SDK (smallest diff, exposes a private-key handle
on the public API of an Apache 2.0 module — undesirable for
hardware-backed signers whose whole point is non-extractability);
(2) add a public factory on `Pkcs11EventSigner` that returns an
`EventSigner` directly, keeping the `PrivateKey` reference inside
the core SDK; (3) restructure the starter to bypass the
intermediate `ProducerKeyMaterial` record for the PKCS#11 path and
register the `Pkcs11EventSigner` itself as the `EventSigner` bean
(requires `Pkcs11EventSigner` to either extend `EventSigner` or
implement a shared signer interface — neither relationship exists
today).

Resolution deferred. Prompt 02 verification leaves the SDK and
starter exactly as they are; the starter build failure is the
explicit signal that the visibility decision must land before
07.01 Maven Central setup ships `carvetrace-sdk-java-core 0.1.0` with a
public-API contract that the starter then has to match.

**RESOLVED 2026-05-11 via widening, ACCEPTED 2026-05-11 by operator**
(LAUNCH.01 v2 Phase 1).

`Pkcs11EventSigner.privateKey()` widened from package-private to
public at `carvetrace-sdk-java-core@cbba966`. Operator decision (recorded in
LAUNCH.01 Phase 1): **ACCEPT**. Rationale: Spring starter
`CarvetraceAutoConfiguration` line 265 is a real production caller; the
security invariant (HSM holds key material; method returns handle
reference only) is preserved — the SunPKCS11 `PrivateKey` instance
is a handle, not the underlying key material, regardless of how the
handle is used. Javadoc updated to document the broader caller set
(Witness, Store, Spring starter) and the security invariant
explicitly. The starter rebuilds clean (`mvn clean install` BUILD
SUCCESS, verified 2026-05-11). Of the three options listed above,
option (1) was selected because it is the smallest diff, the
caller set is bounded by D52 design intent, and the security
invariant is genuinely preserved. Options (2) and (3) remain
viable v0.1.x refactors if the public-API surface area becomes a
real maintenance burden.

## Pre-launch state (Stage A complete, 2026-05-11)

* All audit findings RESOLVED except F-7 (deferred per D43.4)
* **151 commits pushed across 11 repos** in dependency order:
  - carvetrace-protocol (foundation, 7 commits)
  - carvetrace-verify (depends on protocol, 13 commits)
  - carvetrace-sdk-java-core (depends on protocol, 6 commits)
  - carvetrace-store (depends on protocol + verify + sdk-java, 17 commits)
  - carvetrace-sdk-java-pro (depends on protocol + verify + sdk-java + store, 15 commits)
  - carvetrace-sdk-java-pro-spring-boot-starter (terminal consumer, 1 commit)
  - carvetrace-cli (terminal consumer, 7 commits)
  - carvetrace-witness (terminal consumer, 12 commits)
  - carvetrace-verify-python (terminal, 20 commits)
  - carvetrace-verify-wasm (terminal, on `master` branch, 7 commits)
  - carvetrace meta-repo (last, 46 commits)
* GitHub Packages snapshot repository configured for **5 publishing
  repos** (carvetrace-protocol, carvetrace-sdk-java-core, carvetrace-store, carvetrace-sdk-java-pro,
  carvetrace-verify) plus `<repositories>` entries on every consumer pom
* CI green verification: **deferred to operator** (the dev environment
  for this push had no `gh` auth; per-repo CI runs must be confirmed
  via the GitHub web UI before Stage B begins). Push itself succeeded
  cleanly on every repo with no remote rejections.
* **Spec stays at v3.0** (LAUNCH.01 v2 Phase 0 spec rewind);
  decision history is the chronological table in Appendix D
* OWP at v1.1.2 (separate version surface, unchanged)
* Cross-impl harness 28/28 three-way agreement preserved

Next: Stage B infrastructure preparation (§§7-9 of MANUAL_ACTIONS.md)
can begin in parallel. Stage C validation (§§5, 10, 11) gates Stage E
GA release.

---

## F-E2E-0 — verify-output parse regex in E2E harness (RESOLVED 2026-05-11 via LAUNCH.05)

**Severity:** Low (harness only; no production-code impact)
**Discovered while:** running E2E scenario 01 the first time
**Surface:** the `total_event_count` helper in
`carvetrace/docs/test-plans/e2e/lib/common.sh` was matching the awk pattern
`/^Events:/` against verify CLI output. The actual format prints
`Events covered: N`, so the helper reported `0` and scenario 01 failed
the "events_verified == event_count" assertion despite the verify CLI
itself reporting PASS.
**Resolution:** changed the awk pattern to `/^Events covered:/` with
field-separator `: *`. Scenario 01 re-ran clean. Single-pattern fix in
the harness; verify CLI output format is the canonical one — the
harness is now consistent with it.
**Tests:** scenarios 01 / 02 / 04 all consume the helper and now sum
correctly to their expected event counts.
**Commit:** see `carvetrace@<LAUNCH.05 commit>`.

---

## F-E2E-1 — original scenario 02 was wrong-shaped (Witness-side anchors) (RESOLVED 2026-05-11 via LAUNCH.05.02)

**Severity:** Medium

**Discovered while:** building E2E scenario 02 (originally
"multi-anchor temporal")

**Initial framing (replaced same day):** "Witness-side external time
anchors absent in v0.1.0." Scenario 02 was scope-reduced to a
"multi-day HLC range" test with the rationale that Witness `.ctp`
archives do not carry per-leaf `schema_hash` and the Witness-side
TSA config was removed in F-19, so anchors couldn't be exercised
without regressing F-19 or making a breaking `.ctp` format change.

**Correction (LAUNCH.05.02):** the deferral was correct that Witness
can't anchor in v0.1.0, but wrong that the scenario therefore can't
run end-to-end. Per D50.7–D50.12 (09.07.1.2), time anchors are
emitted **Store-side** via `DefaultStoreAnchorEmitter` on each
producer's chain. The original scenario 02 was wrong-shaped — it
asked the wrong subsystem to emit anchors. The right move is to
exercise the Store-side path, which already exists.

**Resolution:** scenario 02 rewritten as
`02-multi-anchor-store-side` (renamed from `02-multi-day-hlc-range`,
git history preserved via `git mv`). Backed by a new integration
test
`carvetrace-store/store-server/src/test/java/io/carvetrace/store/anchor/AnchorRuntimeE2ETest.java`
that:

- boots a real `CarvetraceNodeServer` with `StoreTimeAnchoringConfig`
  configured at a 3s cadence pointed at `MockTsaServer` (127.0.0.1
  BC-TSP HTTP endpoint, no real-network call);
- writes 10 initial data events to seed the chain, then interleaves
  20 more data events with the scheduler's wall-clock ticks across
  an 11-second wait window;
- snapshots scheduler-side counters: `ticksFired` and
  `anchorsEmitted` must match each other and the
  `MockTsaServer.requestCount()` (every emit drove one real TSP
  request);
- walks the chain end-to-end, asserts `parentHash` linkage across
  the full mixed stream of data + anchor leaves, decodes each
  anchor via `ExternalTimeAnchorCodec` and confirms
  `tsaIdentity == "MockTSA"` + non-empty RFC 3161 token + 32-byte
  chain hash + positive HLC.

`StoreTimeAnchoringConfig` already accepted arbitrary positive
`Duration` for cadence; no new API needed. The prompt's proposed
D50.13 "test-only cadence override" is unnecessary — the
production-facing builder already supports it.

PASSES on first real run (12.2s wall-clock per run.sh invocation,
including Maven startup; scheduler exercise ~13s). LAUNCH.05.02
scenario 02 acceptance bar met.

**What stays accurate from the original framing:**
- Witness `.ctp` archives are NOT self-anchored in v0.1.0; this is
  D50 architecture (Store-side only) + F-19 (Witness-side TSA
  scaffolding deleted), not a defect.
- Customers needing forensic-temporal evidence pair Witness with the
  Store-side pipeline OR wait for the post-MVP Witness `.ctp` format
  bump (still customer-driven; no behaviour change at v0.1.0).

**Pre-launch impact:** evidence claim "RFC 3161 time anchoring is
validated end-to-end in pipeline shape" is now genuinely earned for
the Store-side architecture. Forensic accounting + regulated
financial services pilots can rely on this.

---

## F-E2E-2 — aggregation runtime exercised at unit level only (RESOLVED 2026-05-11 via LAUNCH.05)

**Severity:** Medium (gating evidence-grade pitch around aggregation
correctness in pipeline shape)
**Discovered while:** building E2E scenario 03 (originally
"aggregation runtime E2E with Kafka roundtrip")

**Initial disposition (replaced same day after operator pushback):**
scenario 03 was reduced to invoking the existing
`AggregationPartialEmissionTest` — a unit-level F-18 closure test
that synthesises `CarvetraceEvent` objects directly rather than exercising
real upstream producer chains. That was a re-run of F-18's unit
invariants, not a pipeline exercise.

**Correction (LAUNCH.05 second pass):** the deferral was over-scoped.
The "runnable aggregator container" framing conflated two things:

1. Building a Kafka-roundtrip `carvetrace-aggregator-cli` Docker image
   (genuinely 3–6 hours; matches v0.1.x customer-driven scope).
2. Exercising `AggregationProducerProcessor` end-to-end with real
   upstream `EventProducer.send()` writes (bounded ≤2 hours).

(2) was achievable within the fix-on-the-spot bound and is what the
scenario actually needed.

**Resolution:** added
`carvetrace-sdk-java-pro/src/test/java/io/carvetrace/sdk/pro/aggregation/AggregationRuntimeE2ETest.java`
— a real aggregator runtime harness:

- Two upstream `EventProducer`s wrapping real `ProducerContext`s,
  writing real `CarvetraceEvent`s into real Chronicle Queue chains via
  the production `write().payload().send()` path.
- `AggregationProducerProcessor` consuming both streams over 100
  correlation windows.
- `DefaultPartialAggregationEmitter` writing `aggregation.partial`
  lifecycle events to the aggregator's output chain via the real
  `ctxOutput.writeLifecycleEvent(...)` path (no capture mock).
- Aggregated output events written via real `outputProducer.write()`.
- Post-run, the output `ProducerContext` is re-opened and every
  `CarvetraceEvent` is walked: chain integrity asserted (parentHash
  linkage), 200 partial-vs-100 data event counts verified by
  `LifecycleSchemaHashes.AGGREGATION_PARTIAL` discrimination.

Test PASSES on first real run (1.15s). Scenario 03's `run.sh` now
invokes both the new runtime test AND the existing 4 unit-level
tests for a total of 5 test methods per Stage C re-run.

**What stays deferred:** the Kafka-roundtrip `carvetrace-aggregator-cli`
runnable container. That is the (1) of the original conflation
above: a separate JAR + Dockerfile + Compose wiring, post-MVP
customer-driven. The aggregation runtime *correctness in pipeline
shape* — which was the real question scenario 03 needed to answer —
is now PASSING.

**Pre-launch impact:** none. Aggregation runtime correctness is now
part of the Stage C E2E gate evidence.
**Customer-disclosure impact:** pilot scoping flags that v0.1.0
ships aggregation as a library (used inside customer JVM), not as a
standalone container; the runnable container is v0.1.x driven by
customer signal. The runtime-correctness question is independent of
that packaging question and is now closed.

---

## E2E coverage expansion — LAUNCH.05.03 (2026-05-12)

Two new scenarios closed major customer-facing gaps that the original
four LAUNCH.05 scenarios didn't cover:

### Scenario 05 — Multi-party signing pipeline E2E

Validates D49 multi-party signing runtime in pipeline shape via
`carvetrace-sdk-java-pro/src/test/java/io/carvetrace/sdk/pro/multiparty/MultiPartySigningE2ETest.java`.
100 events × 3 ECDSA P-256 signers (primary + 2 co-signers,
`MultiPartyMode.REQUIRED_ALL`) through the production
`MultiPartyProducerInvoker.invoke(...)` path. Real
`EmbeddedChainHeadStore`, real preimage construction
(`HashComputer.preimageMultiParty()`), real signature collection
(`MultiPartySignedEvent.aggregate()`), real per-event verification
via `MultiPartySignatureVerifier`. Chain integrity walked end-to-end.
PASSES on first real run (1.15s).

Closes gap: legal-tech / contract-execution buyer profiles can rely
on "multi-party signature verified end-to-end" as a documented
claim — D49 was previously validated only at unit-test level
(`MultiPartyProducerInvokerTest` covers single-event invocation; this
scenario covers chain integrity at scale).

### Scenario 06 — Long-archive forensic replay

Validates the core "verify your records years later" evidence claim
through three replay mechanisms on the same `.ctp` archive bytes:

1. Immediate verification (baseline).
2. Clock-drift simulation via `CARVETRACE_VERIFY_NOW_OVERRIDE=<+6mo>` env
   var on `CarveTraceVerifyCli` (fix-on-the-spot, see
   `carvetrace-verify@<commit>`).
3. Cold-storage replay (archive copied to a different absolute
   path, then verified).

All three produce identical `Result: VERIFIED` with identical
chain length. Demonstrates verifier time + location independence for
v0.1.0 Witness `.ctp` archives in pipeline shape.

Architectural basis for the independence: chain integrity /
signature / Merkle / schema verification never consult
`Instant.now()`; `Rfc3161AnchorVerifier` bounds cert validity to
the TSP token's `genTime`, not verifier-side wall-clock; and per
F-19 closure Witness `.ctp` v0.1.0 don't carry anchor leaves at
all. The single `Instant.now()` consumer is the rendered
EvidenceSummary's metadata, which is verdict-irrelevant; the env
var overrides it.

Closes gap: forensic accounting / regulated finance buyer profiles
can rely on "archive remains verifiable across time" as a
documented claim, with explicit disclosure of what v0.1.0 does vs
does not validate (real elapsed time + cert-chain validation
deferred per F-15-PARTIAL).

### Pre-launch evidence-claim coverage (post-LAUNCH.05.03)

Six scenarios cover the customer-facing surface:

- 01 producer flow
- 02 time anchoring (Store-side)
- 03 aggregation runtime
- 04 ungraceful restart recovery
- 05 multi-party signing
- 06 long-archive forensic replay

All four target buyer profiles (forensic accounting, regulated
finance, legal-tech, pharma supply-chain) have at least one
scenario validating a load-bearing capability for their use case.
F-7 and F-15-PARTIAL remain explicit/bounded deferrals; every other
relevant capability has pipeline-shape coverage.

---

## LAUNCH.06 closeout (2026-05-12)

LAUNCH.06 original prompt was over-prescribed against an assumed
architecture that didn't match shipped v0.1.0. Recon during execution
correctly stopped the prompt, surfaced shipped capabilities, and
identified three real gaps. The closeout prompt that followed locked
a conservative scope: fix the security gap, instrument the in-JVM
multi-node baseline, expand customer-facing DR docs, surface the
remaining items as explicit deferrals.

### F-MN-1 — Replication channel mTLS bypass (RESOLVED 2026-05-12)

**Severity:** High (real security gap, launch blocker for any cluster
on a shared network)

**Discovered while:** auditing the mTLS wiring under LAUNCH.06 Phase 0
recon (`carvetrace-store/.../internal/replication/MultiBackupReplicationManager.channelFor()`).

**Surface:** `MultiBackupReplicationManager.channelFor()` at line 498
called `NettyChannelBuilder.forTarget(endpoint).usePlaintext().build()`
unconditionally. Server-side mTLS was fully wired via D46.8 + the
`MtlsHandshake.serverContext()` plumbing into
`NettyServerBuilder.sslContext(...)`; the client-side replication
channel bypassed mTLS entirely. Inter-node replication ran in
plaintext even when `tlsEnabled=true`.

**Resolution:** added optional `Builder.sslContext(SslContext)` field
+ a stderr fallback notice mirroring the server-side `[mtls]` idiom.
When the caller passes `MtlsHandshake.clientContext()` (the symmetric
peer to `serverContext()`) the channel is built via
`NettyChannelBuilder.sslContext(...)`; otherwise the channel falls
back to `usePlaintext()` with a one-time stderr warning so production
deployments don't accidentally launch unencrypted. Test:
`MultiBackupReplicationManagerSslContextTest` (3 assertions: mTLS
path uses sslContext field; plaintext path emits stderr exactly once
per process; Builder rejects missing required fields independently of
sslContext). All 3 tests pass.

**Pre-launch impact:** mTLS now end-to-end across the replication
path. Launch-blocker closed.

**Commits:** `carvetrace-store@9228cc4`.

### F-MN-2 — Cluster-wide trust automation (DEFERRED 2026-05-12, v0.1.x)

**Severity:** Medium (operational simplicity; not a launch blocker)

**Discovered while:** attempting LAUNCH.06 Item 2 wiring during
closeout.

**Initial framing (replaced):** the LAUNCH.06 closeout prompt
proposed dispatching trust lifecycle events (NODE_TRUST_ESTABLISHED /
NODE_CERT_ROTATED / NODE_TRUST_REVOKED) from `BackupNodeServiceImpl.replicate()`
to the local `NodeTrustLog.appendExternal()` so trust state would
converge cluster-wide via the existing replication path. Estimated
3h.

**Correction:** the dispatch is architecturally impossible without
larger changes. Trust events live exclusively on each node's
`node-trust/log.dat` chain (D46.3 explicit framing —
`NodeTrustLog.java:57` documents it as "local-only: cluster-wide
replication of node-trust events lands with the cluster join CLI
command"). They never enter `BackupNodeServiceImpl.replicate()` —
the only call sites for `appendEstablished/Rotated/Revoked` are inside
`NodeTrustStore`, which writes to the trust log and not the producer
chain. The proposed dispatch would be a no-op.

**Resolution paths considered:**
- **Option A** — new `replicateTrust` gRPC bidirectional stream
  mirroring `replicate` for the trust log. ~8-12h, new feature work.
- **Option B** — restructure trust events to also write to the
  producer chain. ~6-10h, breaks the D46.3 "trust log is its own
  chain" framing.

Both exceed the LAUNCH.06 3h Item budget. Per the prompt's Hard Rule
3, surfaced as deferral rather than silently scope-reduced.

**Status:** v0.1.0 ships per-node TOFC + operator-driven trust
changes as documented (no behaviour regression). D46.4 Phase 8 CLI
remains the v0.1.x closure path. Customer-facing impact: cert
rotation and node-admit events require operator action on each node,
not a single primary-side command. Documented in
`store-pilot-playbook.md` "Documented v0.1.0 trade-offs" section
and `SPEC_DECISIONS.md` D46.4 status note (2026-05-12).

### F-MN-3 — In-JVM 3-node coordination baseline (SHIPPED 2026-05-12)

**Severity:** Low (evidence claim, not a defect)

**Surface:** v0.1.0 customer-facing performance reference at
`carvetrace/docs/performance.md` lacked multi-node throughput numbers. The
full docker harness at `carvetrace-store/benchmarks/` is designed for
real-hardware publishable measurement but has four execution gaps:
`carvetrace-loadgen` source absent; Store Docker image not built locally;
HTTP `/health` endpoint not wired in `src/main`; env-var config
adapter for the compose `CARVETRACE_STORE_*` env vars not implemented.
Together these gate operator-run-today and push real-hardware
benchmark numbers to v0.1.x.

**Resolution:** added the in-JVM baseline as a Scenario-A bridge per
the recon classification. `ThreeNodeClusterIntegrationTest#measureCoordinationThroughputAndLatency`
captures throughput + p50/p95/p99/max latency, asserts every measured
write achieves REGIONAL durability, writes a JSON envelope to
`target/cluster-coordination-baseline.json`. First-run workstation
numbers: 444.9 eps / p50 1.9ms / p95 4.1ms / p99 5.8ms / max 47.6ms
(10K events, all REGIONAL, ~23s measurement window).

**Honest framing** in `benchmarks/in-jvm-baseline.md`: measures
in-JVM coordination overhead only, not inter-machine network or
real-disk I/O at scale. Calibrated against target customer profiles:
forensic accounting (~100-1000 eps) is well-covered above the
444 eps ceiling; regulated finance (~1000-10000 eps) is bottlenecked
on the workstation by shared-volume disk I/O and needs real-hardware
bench (deferred per the four gaps above).

**Commits:** `carvetrace-store@d20ef5d` (test + baseline doc).

### LAUNCH.06 explicit deferrals (alongside F-7, F-15-PARTIAL,
LAUNCH.05.03 deferrals)

Four items deferred to v0.1.x with explicit customer-disclosure
framing per the F-7 / F-15-PARTIAL precedent:

1. **Producer SDK reconnection on primary failover.** SDK is
   in-process via `ProducerContext` per D54.7 honest-scope. Customers
   with remote-EventSink HA requirements build connection logic
   inside their EventSink with the resilience kit as decorator.
   Trigger to reconsider: first paying customer wiring remote
   EventSink with HA. Estimated v0.1.x effort: 2-3 days
   (`CarvetraceClient` + gRPC stub + `PrimaryDiscovery` + ResilientEventSink
   integration).

2. **Region failure recovery.** Explicit out-of-scope per
   `carvetrace-store/docs/deployment.md` lines 19-20. v0.1.0 is
   single-region by design. Trigger: customer with regulatory
   data-residency spanning multiple regions. v0.2.0 scope (multi-
   region topology + WAN-aware failover + data residency framework).

3. **Cluster-wide trust automation** (F-MN-2 above). v0.1.x via the
   cluster-join CLI per D46.4 closure path. v0.1.0 ships per-node
   TOFC + operator-driven changes.

4. **Full docker bench harness for real-hardware multi-node
   throughput** (companion to F-MN-3 above). Four execution gaps
   block today: `carvetrace-loadgen` source, Store image build, /health
   endpoint, env-var adapter. v0.1.x customer-driven + operator-
   hardware provisioning required for publishable numbers.

### Methodology note

LAUNCH.06 cycle pattern matched the F-15-PARTIAL / F-18 / F-E2E-1
precedent for honest recon-driven scope correction:

1. **Prompt over-prescribed** against assumed architecture.
2. **Phase 0 recon stopped the prompt mid-execution**, surfaced
   shipped capabilities + identified real gaps.
3. **Three follow-up classification recons** (trust automation,
   SDK reconnection / DR docs / multi-node bench, closeout
   feasibility) refined the actual scope.
4. **Closeout prompt locked the conservative subset** with explicit
   deferrals matching F-7 / F-15-PARTIAL framing.

Net: the closeout shipped real fixes (replication mTLS bypass, in-JVM
baseline, three customer-facing DR doc sections, scenario 07 E2E
wiring) without inventing decisions that contradict locked
architecture (etcd CAS election, D46.3 local trust log, single-region
deployment, in-process SDK). The pattern is durable — recon-driven
correction at every scope level, not just inside the prompt.


---

## LAUNCH.07 — Meta-audit catalog closeout (2026-05-12)

Systematic recon across 16 production-readiness dimensions surfaced 56
gaps (3 Critical, 2 High, 5 Medium-High, plus ~46 Medium / Low-Medium /
Low). Per `carvetrace/docs/audit/meta-audit/CATALOG.md`, the recommended
close-set (~15-26h) shipped in this closeout cycle. F-MA-* entries
below document what landed and what's deferred with explicit framing.

### F-MA-1 — Apache 2.0 META-INF/LICENSE bundling — RESOLVED 2026-05-12

**Gap (catalog 13.1, Critical).** Three Apache 2.0 module jars
(carvetrace-protocol, carvetrace-sdk-java-core, carvetrace-verify) shipped without
LICENSE / NOTICE in META-INF. Maven Central rejection risk; enterprise
open-source-license scanners (FOSSA, Black Duck) flag artifacts that
don't embed the LICENSE.

**Resolution.** Added `<build><resources>` block to each pom.xml
copying top-level LICENSE + NOTICE into META-INF/. New
`MetaInfLicenseTest` per repo regression-blocks any future build
change that drops the inclusion. Commits: `carvetrace-protocol@4a12086`,
`carvetrace-sdk-java-core@0c64d93`, `carvetrace-verify@b0289b7`.

### F-MA-2 — Store helm chart silent data loss via emptyDir — RESOLVED 2026-05-12

**Gap (catalog 7.1, Critical).** Pre-LAUNCH.07 helm chart used an
`emptyDir` volume regardless of `persistence.size` /
`persistence.storageClass`. Pod restart (OOM, node drain, version
upgrade) wiped `/var/carvetrace`: segments, RocksDB CF state, TOFC trust
log, signing keys. Production-grade chart guaranteed data loss on
first pod restart.

**Resolution.** Converted Deployment → StatefulSet with
`volumeClaimTemplates` honoring `persistence.size` +
`persistence.storageClass`. Pod identity model unchanged
(`CARVETRACE_STORE_NODE_ID = metadata.name` via the downward API resolves
to carvetrace-store-{0,1,2}). Helm template renders validated against
alpine/helm:3. Commit: `carvetrace-store@7dfded2`.

### F-MA-3 — Witness :9090 / :8080 HTTP-endpoint claims retracted — RESOLVED 2026-05-12 (DEFERRED implementation to v0.1.x)

**Gap (catalog 6.1, Critical).** Customer-facing K8s test plan +
Dockerfile + pilot playbook claimed `:8080`/metrics + `:9090`/healthz
endpoints that the Witness Java binary does not bind in v0.1.0. K8s
deployment per the test plan would CrashLoopBackOff on the startup
probe.

**Resolution (Option B per catalog recommendation).** Retracted the
claim, did NOT pull forward an HttpServer. Removed:
- Dockerfile `EXPOSE 8080 9090`
- K8s manifest `prometheus.io/scrape` annotations + containerPorts
  + startup/liveness/readiness probes + Service ports block
- Pilot playbook §7.3 Witness Prometheus claim

**Deferral framing for v0.1.x.** v0.1.0 Witness observability is via
SLF4J stderr/stdout (JSON-on-stdout by default in the bundled image);
operators consume through their existing log-aggregation pipeline
(Fluent Bit / Vector / Promtail / Datadog / etc.). HTTP `/metrics` +
`/healthz` ship in v0.1.x driven by first customer monitoring-
integration signal. Commits: `carvetrace-witness@61bbe98`, `carvetrace@1a20b27`.

### F-MA-4 — MigrationOrchestrator mTLS — RESOLVED 2026-05-12

**Gap (catalog 1.1, High).** Source-side migration channel opened
plaintext gRPC. Same threat class as LAUNCH.06 Item 1 (replication
channel); migration carries full segment payloads + transfer headers
to the target node.

**Resolution.** Mirrored LAUNCH.06 Item 1's MultiBackupReplicationManager
shape: `MigrationOrchestrator` + `CarvetraceMigrationServiceImpl` gain a
nullable `SslContext` parameter; `CarvetraceNodeServer.start()` builds
`handshake.clientContext()` on the same MtlsHandshake as the existing
serverContext and plumbs into the migration service. Plaintext-
fallback emits a once-per-process `[mtls] migration channel opened in
PLAINTEXT` notice via `PLAINTEXT_NOTICE_FIRED` static latch. New
`MigrationOrchestratorSslContextTest` (3 cases) mirrors
`MultiBackupReplicationManagerSslContextTest`. 10/10 tests pass
across both SslContext tests + MigrationProtocolIntegrationTest.
Commit: `carvetrace-store@872f50c`.

### F-MA-5 — Compliance posture pack — RESOLVED 2026-05-12

**Gap (catalog 6.4 / 9.2 / 9.3 / 9.4, Medium-High).** No compliance-
posture document for prospects; GDPR Article 17 architectural
incompatibility not customer-disclosed; data residency story not
formalized.

**Resolution.** Three new docs under `carvetrace/docs/customer-success/shared/`:
- `compliance-posture.md` — current attestation status (pre-SOC 2 /
  ISO 27001 / FedRAMP), what Carvetrace DOES provide (cryptographic
  primitives, 28/28 three-way verification, customer-controlled
  deployment), what it does NOT yet provide (gap honesty), customer
  responsibilities, roadmap to v1.0 standing SOC 2 Type II + ISO 27001.
- `gdpr-considerations.md` — Article 17 disclosure (append-only chain
  ↔ right to erasure). Three customer-side patterns: reference-only
  on chain (A), crypto-shredding (B), on-chain with retention
  obligation (C). Article 15 workflow via `carvetrace query`.
- `data-residency.md` — v0.1.0 single-region per customer environment;
  Aryamind hosts published artifacts, NOT customer data. v0.2.0
  multi-region deferred.

Cross-linked from both pilot playbooks §"Compliance + regulatory
posture". Commit: `carvetrace@16d604f`.

### F-MA-6 — prometheus-rules.yaml metrics drift — RESOLVED 2026-05-12

**Gap (catalog 7.2, Medium).** Rules referenced
`carvetrace_replication_lag_seconds`, `carvetrace_compaction_pending_bytes`, and
`carvetrace_active_set_size` — three metrics in the "Anticipated but NOT
implemented" list per metrics.md. Alerts returned `no data`
permanently, giving false confidence of monitoring coverage.

**Resolution.** Rewrote prometheus-rules.yaml to use only metrics
implemented at v0.1.0 per the workaround section of metrics.md
"Anticipated metrics — NOT implemented". Replication lag → phi-accrual
+ in-flight count + degraded-state gauge. Active-set health →
`carvetrace_cluster_active_set_size` + `carvetrace_cluster_healthy_backup_count`.
Disk → DiskSpaceGuard `carvetrace_disk_status` (0=OK / 1=WARNING / 2=BLOCKED)
+ node-exporter fallback. Each alert annotation cross-references the
relevant operations.md incident section. Commit: `carvetrace-store@c246a11`.

### F-MA-7 — `carvetrace query` flag typos — RESOLVED 2026-05-12

**Gap (catalog 2.1, Medium).** `operations.md §14.5` cold-recovery
walkthrough used `carvetrace query --producer-id=$PRODUCER_ID` —
QueryCommand has no `--producer-id` (real flag is `--producer`).
`shared/forensic-replay.md §2` had the same typo plus an invalid
`--shard-id=0` flag (no such flag on the query CLI; shard is daemon-
set). Required `--data-dir` was missing in both spots.

**Resolution.** Fixed both files to use the actual CLI shape
(`--data-dir=/var/carvetrace --producer=$PRODUCER_ID`). Added a clarifying
note in forensic-replay.md pointing to `carvetrace query --help` for the
full option set. Commits: `carvetrace-store@e7c84b3`, `carvetrace@bbbeac0`.

### F-MA-8 — Witness operations runbook — RESOLVED 2026-05-12

**Gap (catalog 4.2, Medium).** Witness had no operations runbook.
First Witness pilot customer would have no on-call documentation;
every escalation routed to Aryamind support.

**Resolution.** Authored `carvetrace-witness/docs/operations.md` mirroring
the Store runbook shape (slim version per catalog Option B): backup,
restart, version upgrade, signing-key rotation, 4 incident sections
(won't start, Kafka lag, output-rotation stuck, TSA cross-ref),
health-check procedure via stderr log stream (no HTTP endpoint at
v0.1.0 per F-MA-3). Surface table up-front matches Store runbook
convention. Commit: `carvetrace-witness@eccb4ce`.

### F-MA-9 — GPG release key rotation runbook — RESOLVED 2026-05-12

**Gap (catalog 5.1, Medium).** No documented procedure for rotating
the GPG release signing key. First rotation trigger (compromise,
annual cycle, personnel change, algorithm hardening) would have been
improvised under time pressure.

**Resolution.** Authored `carvetrace/docs/release/gpg-rotation.md` covering
planned rotation (10 steps with 30-day overlap window), emergency
rotation (compressed sequence + customer security advisory), recovery
scenarios (lost passphrase, forgotten secret, first-publish failure),
cadence reminders (365 / 335 / 395-day calendar entries), and 5
independent audit-trail sources for SOC 2 prep. Commit: `carvetrace@253eb68`.

### F-MA-10 — JVM metrics binding by default — RESOLVED 2026-05-12

**Gap (catalog 11.1, Low-Medium).** Bundled `SimpleMeterRegistry`
started bare with no Micrometer JVM binders. Every Java service is
expected to expose GC, heap, threads, classloader, CPU, uptime metrics;
operators had to glue together JMX or write their own bindings.

**Resolution.** Both `CarvetraceNodeServer.start()` and
`BackupNodeServer.start()` now bind JvmGcMetrics, JvmMemoryMetrics,
JvmThreadMetrics, ClassLoaderMetrics, ProcessorMetrics, UptimeMetrics
(all Micrometer-bundled, no extra deps). Metrics surface under the
standard `jvm_*` / `process_*` / `system_*` names when the operator
wires a Prometheus exporter. metrics.md "JVM / process metrics"
section updated. Commit: `carvetrace-store@b4cf809`.

### F-MA-PROCESS-1 — Pre-release doc-vs-code audit checklist — DOCUMENTED 2026-05-12

**Gap (catalog Pattern 3, cross-cutting).** Meta-audit surfaced
"customer-facing doc claims a capability that's not shipped" 4 times.
Class is preventable but only by an explicit pre-release check that
didn't yet exist.

**Resolution.** Authored `carvetrace/docs/release/pre-release-checklist.md`
documenting the 5-step manual audit:
1. Grep CLI flags claimed in docs; confirm against `<binary> --help`
2. Grep port / endpoint claims; confirm listeners exist
3. Grep helm values; confirm template consumes them
4. Cross-check prometheus-rules metric names against implemented list
5. Document any discovered deferrals in findings.md

Each step references the specific past LAUNCH.07 incident it would
have caught (Gaps 2.1, 6.1, 7.1, 7.2, 7.3). v0.1.x automation as a
CI gate framed explicitly (~4-8h engineering; out of v0.1.0 scope).
Commit: included in P5 doc-cascade pending commit.

### F-MA-PROCESS-2 — Witness operational-maturity asymmetry framing — DOCUMENTED 2026-05-12

**Gap (catalog Pattern 1, cross-cutting).** Meta-audit surfaced
asymmetry across 4 dimensions (D4 no Witness ops runbook, D7 no
Witness helm chart, D11 no Witness observability dir, D6.1 Witness
:9090 drift) where Witness operational tooling lags Store by roughly
one LAUNCH cycle.

**Framing.** This is a deliberate v0.1.0 scope choice — Store gets
production-grade operational artifacts because Store-side anchoring
is the primary v0.1.0 wedge; Witness operational tooling rounds out
in v0.1.x as Witness-targeted customers (forensic accounting deep
archives, supply-chain audit trails) generate signal.

LAUNCH.07.closeout shipped Witness `operations.md` (F-MA-8) as the
first operational-parity item. Remaining Witness asymmetries
(helm chart, observability dir, HTTP health + Prometheus) deferred
to v0.1.x with the same framing.

Customer-disclosure impact: pilots deploy Store with K8s automation;
Witness deploys via documented manual procedures with stderr-based
monitoring. This is honest disclosure, not a regression. Recorded
in MANUAL_ACTIONS.md deferred-features section (P5 cascade).

### Deferred from LAUNCH.07 catalog (explicit framing)

Per LAUNCH.06 / F-7 / F-15-PARTIAL framing precedent, the catalog
items NOT in the closeout scope:

1. **Internal audit log structured surface (Gap 9.1 A-shape).**
   v0.1.0 ships fragmented audit signals (node-trust log per D46.3,
   compromise/* chain per D33, license-verify stderr lines).
   Consolidated `AuditLog` SLF4J marker scheme deferred to v0.1.x
   first-paying-customer SOC 2 prep cycle (~8-16h).

2. **`carvetrace diagnostic` state-dump CLI (Gap 15.1).** Pilot quality-
   of-life win deferred until first pilot operator surfaces real
   need. v0.1.0 ops use `kubectl logs` + `jcmd` + manual RocksDB
   inspection per operations.md.

3. **Full Awaitility migration in tests (Gap 14.1).** 48 Thread.sleep
   sites concentrated in cluster + coordination integration tests.
   v0.1.x to migrate the top-2 files (~25 of 48 sites) when CI flake
   baseline (Gap 14.2) surfaces real flake rate. Defer remaining
   migrations to subsequent cycles.

4. **RocksDB CF migration mechanism (Gap 10.1).** v0.1.0 has no CF
   schema migration needs; B-shape `cf_meta` version tracking lands
   when the first 0.1.x release requires a CF schema change.
   v0.1.x.

5. **Pattern 3 CI gate automation (~4-8h v0.1.x).** Pre-release
   checklist (F-MA-PROCESS-1) is the manual interim; full CI gate
   automation deferred to v0.1.x first-engineering-cycle.

6. **Dependency CVE scanning (Gap 13.3).** Dependabot enablement
   (~30min × 11 repos) is the cheap minimum; OWASP DC integration
   (~4-8h) deferred. v0.1.x operator-action when first paying
   customer's procurement asks.

7. **Cross-impl harness coverage expansion (Gap 12.1 / 12.2).**
   28/28 → ~36/36 coverage of all 16 verifier step IDs + replay-
   attack fixture is half-day budget; deferred to v0.1.x corpus-
   expansion pass.

8. **Witness production deployment artifacts (Gap 7.4).** Witness
   has no Helm chart / systemd unit / production docker-compose /
   deployment.md. Operations runbook (F-MA-8) is the first
   operational-parity step. Helm chart + remaining deployment
   artifacts deferred to v0.1.x per F-MA-PROCESS-2 asymmetry
   framing.

9. **All remaining catalog Low items** — see CATALOG.md §"Gaps
   ranked by Severity × Effort" for the full list. Each is acceptable
   to defer; none are launch-critical.

10. **All catalog "What's NOT in this catalog" items** — localization,
    NetworkPolicy templates, Vault / External Secrets Operator,
    OpenAPI / gRPC reflection, backup encryption tooling, JaCoCo
    coverage %, docs site. Unknown-unknowns deliberately scoped out
    of this audit; v0.1.x customer-signal-driven.

### Methodology note

LAUNCH.07 broke the iteration pattern surfaced at the meta-audit's
own prompt opening:

> "Each iteration has revealed real gaps. This is evidence of
> incomplete enumeration, not falling completion percentages."

A single systematic recon across 16 dimensions produced ONE catalog
with explicit Severity × Effort × Disposition triplets. The closeout
locked the operator-recommended subset (~15-26h) and shipped 10
F-MA-* fixes + 2 F-MA-PROCESS-* documents.

Pattern observations from the meta-audit (CATALOG.md §"Methodology
observations"):

- **Pattern 1** — Store mature / Witness behind. Surfaced in 4
  dimensions; closeout shipped operations.md as the first step
  (F-MA-8); remaining Witness asymmetry framed as v0.1.x.
- **Pattern 2** — "Config field declared but implementation silently
  ignored" (3 occurrences). Closeout fixed all 3
  (helm persistence → real PVC, Witness :9090 → no listener +
  retracted, Store metrics.port → retained for future wiring).
- **Pattern 3** — "Doc claims capability not shipped" (4 occurrences).
  Closeout fixed all 4 + documented manual pre-release audit
  checklist (F-MA-PROCESS-1) preventing the class going forward;
  v0.1.x automates as a CI gate.

Net: ~19h of closeout work resolved 10 catalog items, documented 2
cross-cutting process commitments, and explicitly deferred the
remaining ~46 items with severity × effort × trigger framing. No
new feature surface, no wire-format changes, no spec bump (stays
v3.0). All commits local; nothing pushed.
