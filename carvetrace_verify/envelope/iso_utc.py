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

"""Cross-impl-critical timestamp formatting per ``CTP_EVIDENCE_DESIGN §3.3``.

Output: ``YYYY-MM-DDTHH:MM:SSZ`` (no fractional seconds, no offset other than
``Z``). Sub-second components are truncated, never rounded.

The Java reference is ``com.carvetrace.verify.envelope.IsoUtcInstants``; the Rust
reference is ``chrono::DateTime::<Utc>::format("%Y-%m-%dT%H:%M:%SZ")``. This
helper must produce byte-identical output for every test instant.
"""

from __future__ import annotations

from datetime import datetime, timezone


def format(dt: datetime) -> str:
    """Format ``dt`` per CTP_EVIDENCE_DESIGN §3.3.

    Naive ``datetime`` instances are treated as UTC (the design doc only
    sources timestamps from RFC 3161 ``genTime`` and from cert validity windows,
    both of which are inherently UTC).
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    # Truncate sub-second component (do NOT round).
    dt = dt.replace(microsecond=0)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
