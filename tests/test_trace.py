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

"""Unit tests for the step-name verification trace framework."""

from carvetrace_verify.trace import StepStatus, Trace


def test_empty_trace_passes() -> None:
    t = Trace()
    assert t.verdict == StepStatus.PASS
    assert t.first_failure is None


def test_all_pass_steps() -> None:
    t = Trace()
    t.step("01_MAGIC", True)
    t.step("02_HEADER", True)
    assert t.verdict == StepStatus.PASS
    assert t.first_failure is None
    assert len(t.steps) == 2


def test_first_failure_stops_recording() -> None:
    t = Trace()
    t.step("01_MAGIC", True)
    t.step("02_HEADER", False, "header.h", "computed hash mismatch")
    # Subsequent steps after a FAIL are SKIPPED in the trace.
    t.step("03_VERSION", True)
    assert t.verdict == StepStatus.FAIL
    assert t.first_failure.step_id == "02_HEADER"
    assert t.first_failure.attribution == "header.h"
    assert t.steps[2].status == StepStatus.SKIPPED


def test_to_dict_shape() -> None:
    t = Trace()
    t.step("01_MAGIC", False, "file", "bad bytes")
    d = t.to_dict()
    assert d["verdict"] == "FAIL"
    assert d["first_failure"]["step_id"] == "01_MAGIC"
    assert d["first_failure"]["attribution"] == "file"
    assert len(d["steps"]) == 1


def test_skip_records_explicit_skip() -> None:
    t = Trace()
    t.step("01_MAGIC", True)
    t.skip("09_TRUST", "ProducerIdentity", "wildcard trust set")
    t.step("10_SCHEMA", True)
    statuses = [s.status for s in t.steps]
    assert statuses == [StepStatus.PASS, StepStatus.SKIPPED, StepStatus.PASS]
    assert t.verdict == StepStatus.PASS
