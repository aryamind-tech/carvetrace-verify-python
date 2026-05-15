# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0
"""carvetrace v0.1.2 report verifier — Python cross-implementation.

Mirrors the Java AttestationVerifier in carvetrace-verify so that signed
CarveTrace reports can be independently validated by a second implementation.

v0.1.2 Python coverage : all 4 formats (HTML / PDF / Markdown / JSON).
- HTML / Markdown / JSON parsers : stdlib only.
- PDF parser : optional ``pypdf`` dep ; raises ImportError with install
  hint when not present.

Public API:

    from carvetrace_verify.report import verify_any_format
    from carvetrace_verify.report import verify_json_report  # JSON-only fast path

"""
from .envelope import (
    AttestationVerifyResult,
    Reason,
    extract_envelope_from_json,
    verify_json_report,
)
from .multi_format import (
    Format,
    detect_format,
    extract_envelope_json_from_html,
    extract_envelope_json_from_markdown,
    extract_envelope_json_from_pdf,
    verify_any_format,
)

__all__ = [
    "AttestationVerifyResult",
    "Reason",
    "Format",
    "detect_format",
    "extract_envelope_from_json",
    "extract_envelope_json_from_html",
    "extract_envelope_json_from_markdown",
    "extract_envelope_json_from_pdf",
    "verify_any_format",
    "verify_json_report",
]
