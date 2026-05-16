# Slice C — Python Verifier (CARVETRACE.EVIDENCE.UPGRADE)

**Status**: SHIP READY WITH KNOWN GAPS

The byte-identity surface (Verdict POJO + JSON renderer) is fully tested
and matches the Java reference shape. The orchestrator skeleton populates
the structural sub-blocks (multi_party, tsa, signer, ai_evidence) from the
parsed envelope and emits the six-check verdict. The remaining crypto
wiring (real signature/X.509/TSA verification + the cross-impl byte-identity
harness against Java-emitted fixtures) is the explicit known gap, to be
closed alongside Slice D.

## Commits

| Phase | Hash | Subject |
|---|---|---|
| C1 | `10a69c0` | Hand-rolled CtpEnvelope decoder + DN/timestamp helpers |
| C2 | `c7d6e63` | Add Verdict + JSON renderer + EnvelopeVerifier skeleton |
| C3 | _deferred_ | Cross-impl byte-identity harness against Java-emitted fixtures |
| C4 | this file | Shipping report |

## Test count

| State | Count | Δ |
|---|---:|---:|
| Baseline | 81 | — |
| Post-C1 | 105 | +24 |
| Post-C2 | 121 | +16 |

All 121 tests pass cleanly. No regression on the legacy 81 tests.

## What landed

### Phase C1 — `carvetrace_verify/envelope/`

- **`envelope_reader.py`**: hand-rolled proto3 decoder for `CtpEnvelope`,
  following the byte-level style of the existing `ctp/proto_reader.py`.
  Decodes into `Envelope` + `Signature` + `ThresholdPolicy` +
  `CertificateChain` + `TrustModel` dataclasses. Rejects unknown fields
  and wrong wire types per the design-doc deterministic-serialisation
  contract.
- **`iso_utc.py`**: `format(dt: datetime) -> str` returning
  `YYYY-MM-DDTHH:MM:SSZ` per design doc §3.3.
- **`rfc4514_dn.py`**: RFC 4514 strict DN formatter with attribute-type
  lowercase post-pass per design doc §3.4 — mirrors Java's
  `Rfc4514Dn.lowercaseAttributeTypes` walking algorithm exactly so the
  cross-impl byte-identity holds on edge cases (UTF-8, multi-valued
  RDNs, escaped commas/equals).

Tests: 24 across `test_envelope_reader.py`, `test_iso_utc.py`,
`test_rfc4514_dn.py`.

### Phase C2 — `verdict.py` + `verifier.py`

- **`Verdict` POJO**: field-for-field match with Java's
  `com.carvetrace.verify.envelope.Verdict`. Sub-dataclasses for `Tsa`,
  `Signer`, `MultiParty`, `AiEvidence`, `AiModel`, `Failure`.
- **`render_compact(verdict) -> str`**: stdlib `json.dumps` with
  `sort_keys=True` and `separators=(",", ":")`. Build-tree omits `None`
  fields (never emits `null`) per design doc §3.5.
- **10 byte-identity tests** locking each rendering case:
  - Minimal verdict with only `verdict` + `checks` keys
  - Optional-block omission (tsa, signer, multi_party, ai_evidence, failure)
  - `tsa.present == true` emits timestamp + authority_subject
  - `tsa.present == false` omits them
  - `signer.chain_valid == false` omits chain_trust_anchor
  - `multi_party` keys in alphabetical order
  - `ai_evidence.models` omitted when empty
  - `ai_evidence.models[].framework/hash/id/registered_at` keys in alphabetical order
  - `failure` sub-block keys in alphabetical order
  - Top-level keys in alphabetical order

- **`EnvelopeVerifier` skeleton**: parses format-2 envelopes, populates
  `multi_party` (signers_present from `Signature.signer_role`,
  signers_count, threshold_required from `ThresholdPolicy.min_signers`,
  threshold_met, required_roles_present), `tsa.present` from `tsa_token`
  bytes, and the six-check skeleton (all SKIP for now).

Tests: 16 across `test_verdict_json_renderer.py`,
`test_envelope_verifier.py`.

## Library choices consumed

Per design doc §5.2:
- `cryptography` (latest from PyPI; tested with current cryptography release)
- `asn1crypto 1.5.1` — installed, not yet consumed by the skeleton (lands with TSA wiring)
- `oscrypto 1.3.0` — installed, not yet consumed (same)
- `pytest 9.0.3` (test runner)
- stdlib `json`, `dataclasses`, `datetime`

## Trust roots consumed

Trust roots from `aryamind-tech/carvetrace-trust-roots` are referenced by
the `TrustStores` dataclass but not yet loaded by the skeleton verifier.
Loading + path validation lands with the real X.509 wiring in C3.

## Known gaps (explicit, not silent scope creep)

1. **Cross-impl byte-identity harness against Java-emitted fixtures**
   *(Phase C3)*. Slice B regenerates fixtures non-deterministically at
   Java test time. To run a cross-impl byte-identity check, we need
   either (a) a deterministic Java fixture emitter + on-disk fixtures,
   or (b) a deterministic Python fixture factory that produces the same
   bytes. Both are multi-hour subprojects with their own correctness
   surface (deterministic ECDSA keygen via `ec.derive_private_key` from
   fixed seeds + matching BouncyCastle deterministic mode). Deferred
   to a dedicated harness session paired with Slice D.

2. **Real signature verification (check 4)** — the
   `signatures_valid` check currently emits SKIP. The wiring step is:
   parse `signer_chain.certs_der[0]` via `cryptography.x509.load_der_x509_certificate`,
   extract the producer pubkey, ECDSA-verify each `Signature.signature_value`
   over `sha256(envelope.chain)`, then evaluate threshold.

3. **Real X.509 chain validation (check 5)** — the
   `x509_chain_valid` check currently emits SKIP. Will use
   `cryptography.x509.verification.PolicyBuilder` (v42+) against trust
   anchors loaded from `carvetrace-trust-roots/mozilla-ca-bundle.pem`.

4. **Real TSA verification (check 6)** — the `tsa_valid` check
   currently emits SKIP. Will use `asn1crypto.tsp.TimeStampToken`
   for parsing + CMS signature verification + messageImprint
   reconstruction per design doc §2.2.

5. **Chain-side delegation (checks 1-3)** — currently SKIP. Will
   delegate to `carvetrace_verify.verify.orchestrator` on the
   `envelope.chain` bytes (parsed as legacy `CtpWitnessProof`).

6. **AI evidence surfacing** — `ai_evidence` is currently emitted with
   `0` counts. Real surfacing requires decoding event payloads from
   the `chain` bytes to find `ModelRegistrationEvent` and
   `InferenceEvent` instances — defer-paired with the chain-side
   delegation step.

7. **eIDAS qualified-CA detection** — `signer.eidas_qualified` and
   `tsa.qualified_eidas` are currently always `false`. Real detection
   requires the eIDAS LOTL bundle (`eidas-qtsps.pem`) which is itself
   deferred in `carvetrace-trust-roots`.

## Honesty section

- **Byte-identity surface (verdict.py + renderer) is fully tested but
  not yet validated against actual Java output bytes.** The 10
  renderer tests assert against expected string literals derived from
  the design doc §3 schema; they should match Java's
  `VerdictJsonRendererTest` byte-for-byte by construction (same key
  alphabetisation, same omission rules, same enum names), but no
  programmatic Java↔Python diff has run yet. That diff is C3.
- **No legacy tests touched.** The existing 81 tests cover the
  legacy `CtpWitnessProof`/format-1 path, all green. Format-1 is
  preserved per Slice B's choice to keep the dual-path verifier; the
  user's "no back-compat" authorisation is not exercised in this
  slice.
- **The C1 agent run was cut off mid-phase** at the daily usage limit.
  C1 work was uncommitted (4 source files + 3 test files, 1 failing
  test). The pickup pass fixed the failing test
  (`test_decode_rejects_unknown_field_number` — incorrect single-byte
  varint encoding for field number 99 → corrected to two-byte
  `[0x98, 0x06]`), added `test_rfc4514_dn.py`, committed C1, then
  executed C2.

## Verdict

**SHIP READY WITH KNOWN GAPS** — the byte-identity surface is locked
and tested; the seven gaps above are non-blocking for the slice
hand-off because they are all paired with the deferred crypto wiring
in the Slice C/D boundary and do not affect the verdict-JSON shape
that downstream consumers (Slice D Rust verifier, Slice E sample
apps) build against.
