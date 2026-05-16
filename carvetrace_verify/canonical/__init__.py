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

"""Canonical encoding for Carvetrace events.

Implements §3.3 of `carvetrace/docs/carvetrace_technical_spec_v3.0.md` — the byte-precise
preimage layout that both the SHA-256 chain hash AND the ECDSA signature cover.

This module is the conformance anchor for Phase 0 of prompt 09.06. The Java
reference is `io.carvetrace.protocol.chain.HashComputer.preimage(...)`; this Python
implementation MUST produce byte-identical output for identical inputs.
"""

from .preimage import preimage, event_hash

__all__ = ["preimage", "event_hash"]
