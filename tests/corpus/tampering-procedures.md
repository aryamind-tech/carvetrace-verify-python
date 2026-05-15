# Tampering procedures — corpus for prompt 09.06

Each row mutates the baseline `tests/corpus/valid/V01-vector-a-genesis-single-leaf.ctp` in a documented way. The harness asserts the Python verifier's first-failing step matches `expected_first_failure_step` and the attribution matches `expected_attribution`. Cross-impl conformance: the Java verifier MUST emit the same first-failing step ID for the same fixture; disagreement is a finding (per CTP §7's deterministic-output guarantee).

| ID | Name | Expected first failure | Attribution | Description |
|----|------|------------------------|-------------|-------------|
| T01 | `bad-magic` | `01_MAGIC_BYTES` | `file` | Replace the 4-byte 'OWP1' magic prefix with 'BAD!'. |
| T02 | `truncated-magic-only` | `02_CBOR_HEADER_PARSE` | `header` | Truncate the file to its first 4 bytes (just the magic). Header CBOR parse fails. |
| T03 | `truncated-last-byte` | `04_PAYLOAD_LENGTH` | `file` | Drop the last byte of the file. The header reports a length that no longer matches; step 4 fails. |
| T04 | `trailing-junk` | `04_PAYLOAD_LENGTH` | `file` | Append 22 trailing bytes of garbage after the payload. File length exceeds cbor_end + header.len. |
| T05 | `header-byte-flip` | `02_CBOR_HEADER_PARSE` | `header` | Flip a byte at offset 5 (deep in the CBOR header). The header structurally fails to parse. |
| T06 | `payload-byte-flip` | `05_PAYLOAD_HASH` | `header.h` | Flip the first byte of the protobuf payload. SHA-256 of payload no longer matches header.h; step 5 fails. |
| T07 | `signature-last-byte-flip` | `16_SIGNATURE_VERIFY` | `CtpWitnessProof.proof_signature` | Flip the last byte of CtpWitnessProof.proof_signature; recompute header.h to bypass step 5. Signature verification fails at step 16. |
| T08 | `signature-first-byte-flip` | `16_SIGNATURE_VERIFY` | `CtpWitnessProof.proof_signature` | Flip the first byte of proof_signature; recompute header.h. Signature verification fails at step 16. |
| T09 | `fingerprint-string-mismatch` | `08_PRODUCER_FINGERPRINT` | `ProducerIdentity.key_fingerprint` | Replace ProducerIdentity.key_fingerprint with 64 zero hex characters; recompute header.h. Step 8 detects the SHA-256(SPKI DER) ≠ declared mismatch. |
| T11 | `chain-algorithm-wrong` | `03_HEADER_FIELD_SET` | `header.alg` | Replace ChainProof.algorithm 'SHA256' with 'BLAKE3'; recompute header.h. Step 11 fails. (Note: this also mutates the FIRST occurrence of 'SHA256' which is in header.alg — the mutation actually surfaces at step 3 because header.alg is checked earlier than ChainProof.algorithm.) |
| T12 | `subject-from-hash-mismatch` | `14_SUBJECT_ENDPOINTS` | `ProofSubject.from_hash` | Replace ProofSubject.from_hash 32-zero-bytes with 32 0xff bytes (a non-genesis sentinel); recompute header.h. Step 14 fails because subject.from_hash != anchors[0]. |
| T13 | `producer-pubkey-replaced` | `08_PRODUCER_FINGERPRINT` | `ProducerIdentity.key_fingerprint` | Replace ProducerIdentity.public_key_pem with a freshly-generated P-256 PEM of the same length; recompute header.h. Step 8 fails because recomputed SHA-256(DER(SPKI)) doesn't match declared fingerprint. |
| T14 | `header-alg-blake3` | `03_HEADER_FIELD_SET` | `header.alg` | Replace header.alg 'SHA256' with 'BLAKE3' (length-preserving). Step 3 fails with unsupported header.alg. |
| T15 | `truncated-8-bytes` | `04_PAYLOAD_LENGTH` | `file` | Drop the last 8 bytes of the file (truncates the signature DER). Step 4 fails because actual file length is now less than cbor_end + header.len. |
| T16 | `header-break-byte-zeroed` | `02_CBOR_HEADER_PARSE` | `header` | Zero the trailing CBOR break byte (0xff) inside the indefinite-length header map. The CBOR parser consumes past the intended map end. Step 2 fails. |
| T17 | `header-h-byte-flip` | `05_PAYLOAD_HASH` | `header.h` | Flip a byte in the declared header.h field. The verifier's recomputed SHA-256 of payload no longer matches; step 5 fails. |
| T18 | `payload-length-lie-plus-one` | `04_PAYLOAD_LENGTH` | `file` | Increase header.len by 1. Actual file length is now less than cbor_end + claimed-len. Step 4 fails. |
| T19 | `header-ct-wrong` | `03_HEADER_FIELD_SET` | `header.ct` | Replace header.ct 'application/carvetrace.witness.v1' with 'application/onde.witness.v9' (length-preserving). Step 3 fails. |
| T20 | `trailing-single-byte` | `04_PAYLOAD_LENGTH` | `file` | Append a single zero byte after the payload. File length exceeds cbor_end + header.len by 1. Step 4 fails. |
