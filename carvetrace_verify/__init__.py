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

"""Carvetrace verifier — Python cross-implementation.

This package mirrors the Java reference verifier in ``carvetrace-verify`` so that
``.ctp`` files produced by Carvetrace Store / Carvetrace Witness can be verified by a
second, independent implementation. Cross-validation is the gate that
catches Java-specific encoding mistakes before they ship to customers.

Status: 09.06 Phase 1 (full verifier implemented; corpus and harness pending).

The public API:

    from carvetrace_verify import verify, verify_to_dict
    from carvetrace_verify import preimage, event_hash      # canonical encoding (§3.3)
    from carvetrace_verify import Trace, StepStatus          # trace framework
"""

from .canonical import preimage, event_hash
from .trace import Trace, TraceStep, StepStatus
from .verify.orchestrator import verify, verify_to_dict

__version__ = "0.1.0"

__all__ = [
    "preimage",
    "event_hash",
    "Trace",
    "TraceStep",
    "StepStatus",
    "verify",
    "verify_to_dict",
]
