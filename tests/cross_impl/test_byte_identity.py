# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Pytest integration for the cross-impl byte-identity harness (Slice C Item 5).

Runs ``tests.cross_impl.run_harness.run()`` and asserts exit code 0. Skips
gracefully when the Java CLI jar is not available (CI gating).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests.cross_impl import run_harness


def _default_jar_path() -> str:
    return os.environ.get(
        "CARVETRACE_VERIFY_JAR",
        str(
            Path(__file__).resolve().parents[2].parent
            / "carvetrace-verify/target/carvetrace-verify-0.1.0-SNAPSHOT-cli.jar"
        ),
    )


def test_cross_impl_byte_identity_harness(tmp_path):
    """Java verdict JSON must byte-match Python verdict JSON for each fixture.

    The 4 fixtures (V01-single-no-tsa, T01-chain-byte-flip,
    V03-multi-2-of-2, T15-threshold-unmet) span the spec's principal
    failure modes: clean verify, chain corruption, multi-signer with
    unknown co-signer key, threshold unmet.
    """
    jar_path = _default_jar_path()
    if not Path(jar_path).is_file():
        pytest.skip(
            f"Java CLI jar not found at {jar_path}; set CARVETRACE_VERIFY_JAR "
            "to point at a built carvetrace-verify-*-cli.jar to enable this test"
        )

    exit_code = run_harness.run(jar_path=jar_path, out_dir=tmp_path / "fixtures")
    assert exit_code == 0, (
        f"cross-impl harness reported divergence (exit={exit_code}); "
        f"see {tmp_path / 'fixtures'} for the .python.json / .java.json "
        f"pair from each fixture"
    )
