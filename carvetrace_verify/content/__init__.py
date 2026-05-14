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

"""Dual payload mode primitives for Python (PM.01, spec v2.4).

Contract mirrors the Java reference in ``io.carvetrace.protocol.content``:

* ``OCR1_MAGIC`` — 4-byte prefix for by-reference event payloads.
* ``ContentRef`` — namedtuple equivalent of the Java record.
* ``payload_mode_for_event`` — derives :class:`PayloadMode` from an event's
  ``schema_hash`` field (well-known SCHEMA_HASH means by-reference).
* ``decode_content_ref`` / ``encode_content_ref`` — serialize the canonical
  protobuf with the magic prefix.
* ``hash_content_stream`` — streaming SHA-256 helper.

The ``CONTENT_REF_SCHEMA_HASH`` constant is computed once at import time from
the bundled ``content_ref.proto`` descriptor — identical to the Java side's
``ContentRefSchema.SCHEMA_HASH``. Cross-impl divergence on this value is
the single most important corpus assertion (a mismatch is the Python-side
canary that a producer is publishing events the Java verifier will reject).
"""

from .content_ref import (
    OCR1_MAGIC,
    CONTENT_REF_SCHEMA_HASH,
    CONTENT_REF_VERSION,
    ContentRef,
    PayloadMode,
    decode_content_ref,
    encode_content_ref,
    hash_content_stream,
    payload_mode_for_event,
)

__all__ = [
    "OCR1_MAGIC",
    "CONTENT_REF_SCHEMA_HASH",
    "CONTENT_REF_VERSION",
    "ContentRef",
    "PayloadMode",
    "decode_content_ref",
    "encode_content_ref",
    "hash_content_stream",
    "payload_mode_for_event",
]
