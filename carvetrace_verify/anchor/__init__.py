# Copyright (c) 2026 Aryamind SARL
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0

"""External time anchor verification for the Python reference verifier
(D50.4, prompt 09.14). Mirrors the Java side at
io.carvetrace.verify.anchor.Rfc3161AnchorVerifier — the two implementations MUST
agree on PASS/FAIL outcomes for any anchor event payload.

The Python anchor verifier requires the optional `rfc3161-client` PyPI
package to perform full token verification (TSA signature + cert chain).
Install it with:

    pip install rfc3161-client

The package is intentionally optional because Python's standard library
does not ship an RFC 3161 implementation; pulling it in by default would
push the verifier's dep footprint up. Anchor-bearing chains require the
package; non-anchored chains verify without it.

The codec layer (parse the ExternalTimeAnchor proto + compare
anchored_chain_hash to the token's messageImprint) does NOT depend on the
package — it works with the standard `cryptography` and `protobuf` deps
already required by the verifier.
"""

from carvetrace_verify.anchor.verifier import (  # noqa: F401
    AnchorVerificationResult,
    AttributionCode,
    Rfc3161AnchorVerifier,
    extract_chain_hash,
    parse_external_time_anchor_payload,
)
