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

"""Slice C — Python verifier for ``CtpEnvelope`` (``format_version=2``).

This package mirrors the Java reference under ``com.carvetrace.verify.envelope``:

* :mod:`carvetrace_verify.envelope.envelope_reader` — hand-rolled proto3 decoder
  for ``CtpEnvelope`` (cf. ``carvetrace-protocol/src/main/proto/ctp_envelope.proto``).
* :mod:`carvetrace_verify.envelope.iso_utc` — ``YYYY-MM-DDTHH:MM:SSZ`` formatting
  matching the Java ``IsoUtcInstants`` helper byte-for-byte.
* :mod:`carvetrace_verify.envelope.rfc4514_dn` — RFC 4514 strict DN formatting with
  attribute-type lowercase post-pass, matching Java's ``Rfc4514Dn``.

These three modules are the cross-impl byte-identity primitives consumed by
:mod:`carvetrace_verify.envelope.verifier` (Phase C2).

Naming note: the existing ``carvetrace_verify.report.envelope`` module holds the
legacy ``CarveReport``-wrapping envelope from Format-1 days and is NOT related to
the ``CtpEnvelope`` concept introduced in CARVETRACE.EVIDENCE.UPGRADE. Slice C
intentionally places the new code under this fresh package to avoid that name
collision.
"""
