# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0
"""carvetrace v0.1.1 report verifier — Python cross-implementation.

Mirrors the Java AttestationVerifier in carvetrace-verify so that signed
CarveTrace reports (HTML / PDF / Markdown / JSON) can be independently
validated by a second implementation. v0.1.1 Python coverage : the JSON
envelope format (the simplest surface ; sufficient for cross-impl byte-
identity assertions). PDF / HTML / Markdown extraction from Python is a
v0.2 enhancement.

Public API:

    from carvetrace_verify.report import verify_json_report

"""
from .envelope import (
    AttestationVerifyResult,
    Reason,
    extract_envelope_from_json,
    verify_json_report,
)

__all__ = [
    "AttestationVerifyResult",
    "Reason",
    "extract_envelope_from_json",
    "verify_json_report",
]
