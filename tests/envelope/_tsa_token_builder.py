# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Synthetic RFC 3161 TimeStampToken builder for Python verifier tests.

Builds a real CMS SignedData wrapper around a TSTInfo, signed by a
caller-supplied TSA signing key, embedding a caller-supplied TSA signing
cert. Pure-Python; uses ``asn1crypto`` for the ASN.1 plumbing and
``cryptography`` for the actual ECDSA-SHA256 signing.

Output is bytes suitable for ``CtpEnvelope.tsa_token``.

This is test-only — do NOT use as a TSA. We're constructing test
fixtures, not implementing a TSA. The verifier doesn't care about which
side built the token, only that it parses and validates per RFC 3161.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple


def build_tsa_signing_chain(
    common_name: str = "Test TSA Signing",
    ca_common_name: str = "Test TSA Root CA",
    cert_lifetime: timedelta = timedelta(days=365),
    cert_not_before_offset: timedelta = timedelta(days=-1),
) -> Tuple[object, object, bytes, object, object, bytes]:
    """Generate ``(tsa_ca_key, tsa_ca_cert, tsa_ca_pem, tsa_key, tsa_cert, tsa_cert_der)``.

    The CA is self-signed; the TSA signing cert is issued by the CA and
    carries the extendedKeyUsage ``id-kp-timeStamping`` (1.3.6.1.5.5.7.3.8).
    """
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    now = datetime.now(timezone.utc)
    not_before = now + cert_not_before_offset
    not_after = now + cert_lifetime

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, ca_common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Aryamind Test TSA"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "MA"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)

    tsa_key = ec.generate_private_key(ec.SECP256R1())
    tsa_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Aryamind Test TSA"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "MA"),
    ])
    tsa_cert = (
        x509.CertificateBuilder()
        .subject_name(tsa_name)
        .issuer_name(ca_cert.subject)
        .public_key(tsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    tsa_cert_der = tsa_cert.public_bytes(serialization.Encoding.DER)

    return ca_key, ca_cert, ca_pem, tsa_key, tsa_cert, tsa_cert_der


def build_timestamp_token(
    message_imprint: bytes,
    tsa_key,
    tsa_cert_der: bytes,
    gen_time: Optional[datetime] = None,
    serial_number: int = 1,
) -> bytes:
    """Build a real RFC 3161 TimeStampToken byte string.

    The result is a CMS SignedData (DER-encoded ContentInfo) carrying a
    TSTInfo as its encapsulated content. The signature is ECDSA-P256-SHA256
    over the SignerInfo's signedAttrs (DER-encoded as an explicit SET).

    Args:
        message_imprint: 32-byte SHA-256 digest the TSA "stamps".
        tsa_key: ``cryptography`` ECDSA-P256 private key (the TSA's).
        tsa_cert_der: DER bytes of the TSA signing cert, to be embedded
            in the token's ``certificates`` field.
        gen_time: TSA stamp time. Defaults to now (UTC).
        serial_number: TSTInfo serial number.

    Returns:
        DER-encoded ContentInfo (RFC 3161 §2.4.2 TimeStampToken).
    """
    from asn1crypto import cms, core, tsp, x509 as a1c_x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    if len(message_imprint) != 32:
        raise ValueError("message_imprint must be 32 bytes (SHA-256)")

    if gen_time is None:
        gen_time = datetime.now(timezone.utc).replace(microsecond=0)
    else:
        gen_time = gen_time.replace(microsecond=0)
    if gen_time.tzinfo is None:
        gen_time = gen_time.replace(tzinfo=timezone.utc)

    # Build TSTInfo.
    tst_info = tsp.TSTInfo({
        "version": "v1",
        "policy": "1.2.3.4.5",  # arbitrary OID for test policy
        "message_imprint": {
            "hash_algorithm": {"algorithm": "sha256"},
            "hashed_message": message_imprint,
        },
        "serial_number": serial_number,
        "gen_time": gen_time,
    })
    tst_info_der = tst_info.dump()

    # Parse the cert via asn1crypto so we can build CMS structures.
    tsa_cert_asn1 = a1c_x509.Certificate.load(tsa_cert_der)
    issuer = tsa_cert_asn1["tbs_certificate"]["issuer"]
    serial = tsa_cert_asn1["tbs_certificate"]["serial_number"]

    # Compute messageDigest of the TSTInfo (this is the value of the
    # signedAttribute "messageDigest", per CMS).
    message_digest = hashlib.sha256(tst_info_der).digest()

    # Build signedAttrs.
    signed_attrs = cms.CMSAttributes([
        cms.CMSAttribute({
            "type": "content_type",
            "values": [cms.ContentType("tst_info")],
        }),
        cms.CMSAttribute({
            "type": "signing_time",
            "values": [cms.Time({"utc_time": gen_time})],
        }),
        cms.CMSAttribute({
            "type": "message_digest",
            "values": [core.OctetString(message_digest)],
        }),
    ])
    # Sign the DER-encoded signedAttrs (CMS rule: the SET OF is signed
    # with the [0] IMPLICIT tag REPLACED by an explicit SET tag for the
    # signature computation only).
    signed_attrs_der = signed_attrs.dump()
    # asn1crypto's .dump() of a CMSAttributes already produces the SET OF
    # encoding. For signature computation per RFC 5652 §5.4, we use the
    # DER-encoded value with the SET tag (universal tag 0x31). asn1crypto's
    # default .dump() emits the implicit [0] tag (0xa0) — we need to
    # rewrite the first byte to 0x31 ("SET OF"). Validate:
    assert signed_attrs_der[0] in (0xA0, 0x31), (
        f"unexpected signedAttrs tag {hex(signed_attrs_der[0])}"
    )
    if signed_attrs_der[0] == 0xA0:
        signed_attrs_for_sig = bytes([0x31]) + signed_attrs_der[1:]
    else:
        signed_attrs_for_sig = signed_attrs_der

    signature_value = tsa_key.sign(
        signed_attrs_for_sig, ec.ECDSA(hashes.SHA256())
    )

    # Build SignerInfo.
    signer_info = cms.SignerInfo({
        "version": "v1",
        "sid": cms.SignerIdentifier(
            name="issuer_and_serial_number",
            value=cms.IssuerAndSerialNumber({
                "issuer": issuer,
                "serial_number": serial,
            }),
        ),
        "digest_algorithm": {"algorithm": "sha256"},
        "signed_attrs": signed_attrs,
        "signature_algorithm": {"algorithm": "sha256_ecdsa"},
        "signature": signature_value,
    })

    # Build SignedData.
    signed_data = cms.SignedData({
        "version": "v3",
        "digest_algorithms": [{"algorithm": "sha256"}],
        "encap_content_info": {
            "content_type": "tst_info",
            "content": core.ParsableOctetString(tst_info_der),
        },
        "certificates": [cms.CertificateChoices(
            name="certificate", value=tsa_cert_asn1
        )],
        "signer_infos": [signer_info],
    })

    # Wrap in ContentInfo.
    content_info = cms.ContentInfo({
        "content_type": "signed_data",
        "content": signed_data,
    })

    return content_info.dump()
