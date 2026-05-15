# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0
"""Stand-alone runner for the v0.1.2 multi-format report verifier tests."""
from __future__ import annotations

import base64
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from carvetrace_verify.report import (  # noqa: E402
    Format,
    Reason,
    detect_format,
    extract_envelope_json_from_html,
    extract_envelope_json_from_markdown,
    verify_any_format,
)


# Reuse helpers from the JSON-envelope test runner.
from run_report_envelope_tests import (  # noqa: E402
    _build_minimal_canonical_report,
    _build_attestation,
    _make_keypair,
)


def _build_envelope_json(private, fp: bytes) -> bytes:
    """Build the inner envelope JSON (not wrapped) — what the HTML / MD / PDF
    formats embed."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    chain_root = b"\x42" * 32
    hlc = 1715817600000
    report_bytes = _build_minimal_canonical_report(hlc, chain_root, fp)
    canonical_hash = hashlib.sha256(report_bytes).digest()
    signed_payload = canonical_hash + chain_root + struct.pack(">q", hlc)
    signature = private.sign(signed_payload, ec.ECDSA(hashes.SHA256()))
    attestation_bytes = _build_attestation(canonical_hash, signature, fp, hlc)
    envelope = {
        "schema": "carvetrace.attestation-envelope.v1",
        "canonical_report": base64.b64encode(report_bytes).decode("ascii").rstrip("="),
        "attestation": base64.b64encode(attestation_bytes).decode("ascii").rstrip("="),
    }
    return json.dumps(envelope).encode("utf-8")


def _wrap_in_html(envelope_json: bytes) -> bytes:
    template = (
        b"<!DOCTYPE html>\n<html><head>"
        b"<title>test</title>"
        b"<script type=\"application/x-carvetrace-attestation+json\">\n"
        + envelope_json
        + b"\n</script>"
        b"</head><body>...</body></html>"
    )
    return template


def _wrap_in_markdown(envelope_json: bytes) -> bytes:
    return (
        b"# CarveTrace Reconciliation Report\n\n"
        b"Verdict: VERIFIED\n\n"
        b"## Cryptographic Attestation\n\n"
        b"```\n[CARVETRACE-ATTESTATION-BEGIN]\n"
        + envelope_json
        + b"\n[CARVETRACE-ATTESTATION-END]\n```\n"
    )


class MultiFormatTest(unittest.TestCase):

    def setUp(self):
        self.private, self.pub_pem, self.fp = _make_keypair()
        self.envelope = _build_envelope_json(self.private, self.fp)

    # ---- format detection ----

    def test_detect_html(self):
        self.assertEqual(Format.HTML, detect_format(_wrap_in_html(self.envelope)))

    def test_detect_markdown(self):
        self.assertEqual(Format.MARKDOWN, detect_format(_wrap_in_markdown(self.envelope)))

    def test_detect_pdf_magic(self):
        self.assertEqual(Format.PDF, detect_format(b"%PDF-1.4\nbody"))

    def test_detect_json(self):
        self.assertEqual(Format.JSON, detect_format(b'{"key":"value"}'))

    def test_detect_unknown(self):
        self.assertEqual(Format.UNKNOWN, detect_format(b"\x00\x01\x02\x03"))

    # ---- HTML ----

    def test_html_envelope_extracted(self):
        html = _wrap_in_html(self.envelope)
        recovered = extract_envelope_json_from_html(html)
        self.assertEqual(json.loads(recovered.decode()), json.loads(self.envelope.decode()))

    def test_html_e2e_verification_succeeds(self):
        html = _wrap_in_html(self.envelope)
        r = verify_any_format(html, self.pub_pem)
        self.assertTrue(r.ok, f"expected VERIFIED, got: {r}")
        self.assertEqual(r.reason, Reason.VERIFIED)

    def test_html_missing_script_tag_rejected(self):
        bad_html = b"<!DOCTYPE html><html><head></head><body>no script</body></html>"
        r = verify_any_format(bad_html, self.pub_pem)
        self.assertFalse(r.ok)
        self.assertEqual(r.reason, Reason.MALFORMED)

    # ---- Markdown ----

    def test_markdown_envelope_extracted(self):
        md = _wrap_in_markdown(self.envelope)
        recovered = extract_envelope_json_from_markdown(md)
        self.assertEqual(json.loads(recovered.decode()), json.loads(self.envelope.decode()))

    def test_markdown_e2e_verification_succeeds(self):
        md = _wrap_in_markdown(self.envelope)
        r = verify_any_format(md, self.pub_pem)
        self.assertTrue(r.ok, f"expected VERIFIED, got: {r}")
        self.assertEqual(r.reason, Reason.VERIFIED)

    def test_markdown_missing_block_rejected(self):
        bad_md = b"# Report\n\nNo attestation block here.\n"
        r = verify_any_format(bad_md, self.pub_pem)
        self.assertFalse(r.ok)
        self.assertEqual(r.reason, Reason.MALFORMED)

    # ---- PDF (skipped if pypdf not installed) ----

    def test_pdf_extraction_requires_pypdf_or_clear_error(self):
        # We construct a fake "PDF" body that won't parse — the extractor
        # should either succeed (if pypdf is installed and we had a real PDF)
        # or surface a clear ImportError-derived MALFORMED message (if pypdf
        # isn't installed at all).
        try:
            import pypdf  # noqa: F401
        except ImportError:
            r = verify_any_format(b"%PDF-1.4 fake", self.pub_pem)
            self.assertFalse(r.ok)
            self.assertEqual(r.reason, Reason.MALFORMED)
            self.assertIn("pypdf", r.detail)
            return
        # If pypdf IS installed, the fake PDF body will fail to parse — that's
        # also MALFORMED (just a different code path).
        r = verify_any_format(b"%PDF-1.4 fake", self.pub_pem)
        self.assertFalse(r.ok)
        self.assertEqual(r.reason, Reason.MALFORMED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
