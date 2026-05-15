# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0
"""v0.1.2 multi-format Python verifier — extracts the v0.1.1 attestation
envelope from any of the 4 rendered surfaces (HTML / PDF / Markdown / JSON)
and runs the existing ``verify_json_report`` flow against the recovered
canonical bytes.

Lib dependencies :
- HTML / Markdown / JSON : stdlib only.
- PDF : optional ``pypdf`` package (raises a clear ImportError with
  install instructions if the operator's Python lacks it).
"""
from __future__ import annotations

import base64
import dataclasses
import json
import re
from enum import Enum
from html.parser import HTMLParser
from typing import Optional

from .envelope import (
    AttestationVerifyResult,
    Reason,
    extract_envelope_from_json,
    verify_json_report,
)

# --- shared helpers --------------------------------------------------------------------------------

ENVELOPE_MIME = "application/x-carvetrace-attestation+json"
MD_BEGIN = "[CARVETRACE-ATTESTATION-BEGIN]"
MD_END = "[CARVETRACE-ATTESTATION-END]"


class Format(str, Enum):
    HTML = "HTML"
    PDF = "PDF"
    MARKDOWN = "MARKDOWN"
    JSON = "JSON"
    UNKNOWN = "UNKNOWN"


def detect_format(data: bytes) -> Format:
    """Auto-detect by magic bytes / leading text."""
    if data is None or len(data) < 4:
        return Format.UNKNOWN
    if data[:4] == b"%PDF":
        return Format.PDF
    head = data[:256].decode("utf-8", errors="ignore").strip().lower()
    if head.startswith("<!doctype html") or head.startswith("<html"):
        return Format.HTML
    if head.startswith("# ") or head.startswith("## ") or "# carvetrace" in head:
        return Format.MARKDOWN
    if head.startswith("{"):
        return Format.JSON
    return Format.UNKNOWN


# --- per-format envelope extractors ---------------------------------------------------------------

class _ScriptTagFinder(HTMLParser):
    """Pulls the text content of the first <script> tag whose type attribute
    equals the carvetrace attestation MIME."""

    def __init__(self) -> None:
        super().__init__()
        self._capturing = False
        self._buffer: list[str] = []
        self.attestation_text: Optional[str] = None

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            attr_dict = {k: v for k, v in attrs}
            if attr_dict.get("type") == ENVELOPE_MIME:
                self._capturing = True
                self._buffer = []

    def handle_endtag(self, tag):
        if tag == "script" and self._capturing:
            self.attestation_text = "".join(self._buffer)
            self._capturing = False

    def handle_data(self, data):
        if self._capturing:
            self._buffer.append(data)


def extract_envelope_json_from_html(html_bytes: bytes) -> bytes:
    """Pull the inner envelope JSON text out of the HTML script tag."""
    parser = _ScriptTagFinder()
    parser.feed(html_bytes.decode("utf-8"))
    if parser.attestation_text is None:
        raise ValueError(
            "HTML does not carry a "
            f"<script type=\"{ENVELOPE_MIME}\"> attestation tag"
        )
    return parser.attestation_text.strip().encode("utf-8")


def extract_envelope_json_from_markdown(md_bytes: bytes) -> bytes:
    """Pull the inner envelope JSON text out of the Markdown fenced section."""
    text = md_bytes.decode("utf-8")
    pattern = re.compile(
        re.escape(MD_BEGIN) + r"\s*(.*?)\s*" + re.escape(MD_END),
        re.DOTALL,
    )
    m = pattern.search(text)
    if m is None:
        raise ValueError(
            f"Markdown does not carry a {MD_BEGIN} ... {MD_END} attestation block"
        )
    return m.group(1).strip().encode("utf-8")


def extract_envelope_json_from_pdf(pdf_bytes: bytes) -> bytes:
    """Pull the carvetrace-attestation.json embedded file out of the PDF.
    Requires the ``pypdf`` package (optional Python dep). Raises a clear
    ImportError with an install hint if the package isn't available.
    """
    try:
        import pypdf
    except Exception as e:
        raise ImportError(
            "extracting the v0.1.1 attestation from a PDF requires the optional"
            " 'pypdf' package. Install with: pip install pypdf"
        ) from e

    import io
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    # pypdf >= 4 exposes .attachments (dict[name, list[bytes]]) ; for older
    # versions the embedded files live under reader.trailer["/Root"]["/Names"]
    # ["/EmbeddedFiles"]["/Names"]. Try the public surface first.
    if hasattr(reader, "attachments") and reader.attachments:
        candidates = reader.attachments.get("carvetrace-attestation.json")
        if candidates:
            payload = candidates[0] if isinstance(candidates, list) else candidates
            if isinstance(payload, (bytes, bytearray)):
                return bytes(payload)
    # Fallback : walk the trailer name tree directly.
    try:
        root = reader.trailer["/Root"]
        names = root["/Names"]
        embedded = names["/EmbeddedFiles"]
        leaves = embedded["/Names"]
        for i in range(0, len(leaves), 2):
            name = leaves[i]
            spec = leaves[i + 1].get_object()
            if str(name) == "carvetrace-attestation.json":
                ef = spec["/EF"]["/F"].get_object()
                return ef.get_data()
    except Exception as e:
        raise ValueError(
            f"PDF carries no carvetrace-attestation.json embedded file: {e}"
        )
    raise ValueError("PDF embedded files do not include carvetrace-attestation.json")


# --- unified verify entry --------------------------------------------------------------------------

def verify_any_format(report_bytes: bytes, public_key_pem: bytes) -> AttestationVerifyResult:
    """Auto-detect format, extract the envelope, run the existing
    ``verify_json_report`` flow against the recovered envelope.

    For HTML / PDF / Markdown the inner envelope is wrapped — we re-pack
    it into the canonical {_attestation_envelope_b64: ...} JSON shape
    that ``verify_json_report`` expects and feed that. The shape is the
    SAME canonical envelope regardless of which format carried it ; the
    verifier's actual cryptographic check is identical.
    """
    fmt = detect_format(report_bytes)
    if fmt == Format.JSON:
        return verify_json_report(report_bytes, public_key_pem)
    if fmt == Format.UNKNOWN:
        return AttestationVerifyResult(False, Reason.MALFORMED,
                                       "could not detect format ; expected HTML/PDF/MD/JSON")
    try:
        if fmt == Format.HTML:
            envelope_json = extract_envelope_json_from_html(report_bytes)
        elif fmt == Format.MARKDOWN:
            envelope_json = extract_envelope_json_from_markdown(report_bytes)
        elif fmt == Format.PDF:
            envelope_json = extract_envelope_json_from_pdf(report_bytes)
        else:
            return AttestationVerifyResult(False, Reason.MALFORMED, f"unsupported format {fmt}")
    except (ValueError, ImportError) as e:
        return AttestationVerifyResult(False, Reason.MALFORMED, str(e))

    # Re-wrap into the canonical {_attestation_envelope_b64: ...} shape so we can
    # reuse verify_json_report unchanged.
    wrapped = {
        "_attestation_envelope_b64": base64.b64encode(envelope_json).decode("ascii").rstrip("=")
    }
    return verify_json_report(json.dumps(wrapped).encode("utf-8"), public_key_pem)
