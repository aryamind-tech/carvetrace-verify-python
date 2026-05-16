# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0.

"""Slice C Phase C1 — iso_utc.format edge cases per CTP_EVIDENCE_DESIGN §3.3."""

from __future__ import annotations

from datetime import datetime, timezone, timedelta

from carvetrace_verify.envelope import iso_utc


def test_naive_datetime_treated_as_utc():
    dt = datetime(2026, 5, 12, 14, 32, 18)
    assert iso_utc.format(dt) == "2026-05-12T14:32:18Z"


def test_explicit_utc_timezone():
    dt = datetime(2026, 5, 12, 14, 32, 18, tzinfo=timezone.utc)
    assert iso_utc.format(dt) == "2026-05-12T14:32:18Z"


def test_microseconds_truncated_not_rounded():
    # 999999 microseconds should NOT round up to the next second.
    dt = datetime(2026, 5, 12, 14, 32, 18, 999999, tzinfo=timezone.utc)
    assert iso_utc.format(dt) == "2026-05-12T14:32:18Z"


def test_non_utc_timezone_normalised_to_utc():
    # +02:00 zone at 16:32:18 == 14:32:18Z.
    tz = timezone(timedelta(hours=2))
    dt = datetime(2026, 5, 12, 16, 32, 18, tzinfo=tz)
    assert iso_utc.format(dt) == "2026-05-12T14:32:18Z"


def test_epoch():
    dt = datetime(1970, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    assert iso_utc.format(dt) == "1970-01-01T00:00:00Z"


def test_year_2100_no_y2k_issues():
    dt = datetime(2099, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
    assert iso_utc.format(dt) == "2099-12-31T23:59:59Z"
