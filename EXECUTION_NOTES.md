# EXECUTION_NOTES

Operational notes for verifier developers. This document collects manual
verification recipes, environment requirements, and per-prompt deferrals
that don't belong in the canonical spec or in-tree Javadoc.

## D50 (prompt 09.14) — External time anchor verification

### Optional dependency

The Python anchor verifier requires the optional `rfc3161-client` PyPI
package for full RFC 3161 token validation (TSA signature + cert chain
construction). The codec layer (parsing the `ExternalTimeAnchor` proto
payload) does **not** require it — that layer ships with the verifier's
default deps.

```bash
pip install rfc3161-client
```

When the package is missing, `Rfc3161AnchorVerifier.verify(payload)`
returns `AttributionCode.EXTERNAL_TIME_ANCHOR_INVALID` with a clear
"rfc3161-client is not installed" reason. The cross-impl harness handles
this by accepting either `EXTERNAL_TIME_ANCHOR_MALFORMED` (when the
package is present and rejects the placeholder token in the test
fixtures) or `EXTERNAL_TIME_ANCHOR_INVALID` (when the package is absent).

### Manual verification against a real TSA (FreeTSA)

Per the prompt 09.14 acceptance criterion *"works against at least one
real TSA (FreeTSA for testing)"*, the integration code is byte-shape
correct against RFC 3161 §2.4.1 (TimeStampReq) and §2.4.2
(TimeStampResp). The CI environment for prompt 09.14 does not have
network egress to FreeTSA, so the automated tests use an in-process
Bouncy-Castle-backed TSA (`io.carvetrace.verify.anchor.TestTsa`) that issues
real-shape RFC 3161 tokens against a self-issued cert.

To verify the integration manually against FreeTSA:

1. **Capture a chain head.** Pick any 32-byte SHA-256 digest. For a
   real-world test, hash the head bytes of an Carvetrace chain you own.
   ```bash
   echo -n "test-chain-head" | sha256sum  # → some 64-hex digest
   ```

2. **Build a TimeStampReq and POST it to FreeTSA.** Use OpenSSL or
   `curl` to request a token:
   ```bash
   # Build TimeStampReq for SHA-256 digest of the chain head
   openssl ts -query -data <(echo -n "test-chain-head") -sha256 \
              -no_nonce -cert -out /tmp/req.tsq

   # POST the request
   curl -s -H "Content-Type: application/timestamp-query" \
            --data-binary @/tmp/req.tsq \
            -o /tmp/resp.tsr \
            https://freetsa.org/tsr
   ```

3. **Extract the TimeStampToken bytes from the response.** OpenSSL's
   `ts -reply` emits the token CMS bytes:
   ```bash
   # The .tsr file contains the full TimeStampResp; the inner
   # timeStampToken is the CMS-shape blob the verifier consumes.
   openssl ts -reply -in /tmp/resp.tsr -token_out -out /tmp/token.der
   ```

4. **Verify against FreeTSA's signing cert.** Download the cert from
   freetsa.org and feed it to the Java verifier:
   ```bash
   curl -s https://freetsa.org/files/tsa.crt -o /tmp/freetsa.crt
   ```

5. **Construct an ExternalTimeAnchor payload and verify with the CLI:**
   - Java side: build the payload using
     `io.carvetrace.protocol.lifecycle.ExternalTimeAnchorCodec.encode(
        chainHashBytes, tokenBytes, "FreeTSA", hlcValue)`,
     write to a file, then run
     `carvetrace anchor verify <payload-file> --trust-roots /tmp/freetsa.crt`.
   - Python side: load the payload bytes and call
     `carvetrace_verify.anchor.Rfc3161AnchorVerifier(
        trust_roots_pem=[open('/tmp/freetsa.crt','rb').read()]
     ).verify(payload)`.

A passing verification confirms the integration is correct end-to-end.
This recipe is documented (rather than automated) so the test suite
remains hermetic — TSA availability is not a CI dependency.

### Cross-impl scope

The two anchor fixtures (`F-anchor-valid-payload`,
`G-anchor-tampered-chain-hash`) are marked `cross_impl_skip = ["wasm"]`
in `tests/fixtures/anchor-vectors.json` because v0.1 WASM does not ship
RFC 3161 verification (D50 scope). The Java + Python conformance is
exercised by the codec-layer assertions in
`tests/test_anchor_vectors.py` (Python) and
`carvetrace-protocol/src/test/java/.../ExternalTimeAnchorCodecTest.java`
(Java); both implementations agree on the parsed field values for
identical input bytes.
