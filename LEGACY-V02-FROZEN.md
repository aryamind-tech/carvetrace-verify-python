# carvetrace-verify-python — FROZEN at v0.2

**Status as of 2026-05-18 :** **FROZEN — legacy reference implementation.**
No further updates planned.

## What this repo verifies

This Python verifier covers **v0.2 wire formats only** :

- `.ctp` witness files (v0.2 era, deprecated v0.3)
- `CanonicalReport` proto-binary + rendered (PDF / HTML / MD / JSON) — v0.2 schema only
- `SpotlightProof`
- RFC 3161 `TsaAnchor` validation

## What this repo does NOT verify (Java-only in v0.3+)

The following v0.3 formats are **not** implementable here ; verification
requires the Java verifier (`carvetrace-verify` + `carvetrace-cli`) :

- `AnnexIvAuditTrailSupplement` (Annex IV supplement, AI Act §6)
- `RetentionProof` (Article 12.3 retention with cryptographic proof)
- `TamperReport` (TamperReportVerifier signed envelope)
- `Article12CoverageReport` (on-demand Article 12 audit)
- **OpenTimestamps Bitcoin-upgrade verification** (depends on
  `com.eternitywall:java-opentimestamps:1.20`, LGPL-3, no maintained Python
  port that wraps the same protocol)

## Cross-impl harness implication

The original VCP Axis 5 commitment was *"any third party can re-verify any
signed report without trusting CarveTrace"*. With v0.3 that commitment narrows
to : *"any third party can re-verify any signed v0.3 report **in Java**
without trusting CarveTrace"*.

The Python and WASM ports remain available for **v0.2** customers and for
auditors who want a non-Java second opinion on **v0.2** artefacts. They will
NOT be ported to v0.3+ schemas. See `docs/verifier-guide.md` in the main
`carvetrace` repo for the explicit capability matrix.

## Operator action

If you need to verify a v0.3+ signed report from Python or a non-JVM runtime :

1. **Today** : use the Java verifier (downloadable as `target/carvetrace` from
   the carvetrace-cli release artefacts). Call out via subprocess.
2. **Possible future** : if customer demand validates it, a Python OpenTimestamps
   port + AI Act format support is a v0.4+ candidate, tracked in `carvetrace/ROADMAP.md`
   under "Multi-language SDK" deferrals.

## Why frozen, not deleted

The v0.2 audit trail of any production CarveTrace customer who hasn't migrated
to v0.3 yet is still verifiable here. Deleting the repo would break
reproducibility for those customers' historical reports. Freezing preserves
the artefact ; it does not extend it.

## Contact

`product@aryamind.com` for v0.4+ multi-language SDK feature requests.
