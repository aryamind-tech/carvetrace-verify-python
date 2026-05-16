# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Cross-impl byte-identity tests for the RFC 4514 DN formatter.

Pairs with the Java reference test ``Rfc4514DnTest`` in
``carvetrace-verify``. Each ``expected`` string here must equal the Java
output character for character.
"""

from __future__ import annotations

from carvetrace_verify.envelope.rfc4514_dn import lowercase_attribute_types


def test_simple_single_rdn():
    # cryptography emits "CN=Aryamind SARL"; we lowercase the attr type.
    assert lowercase_attribute_types("CN=Aryamind SARL") == "cn=Aryamind SARL"


def test_multiple_rdns_preserve_order():
    src = "CN=Aryamind SARL,O=Aryamind,L=Casablanca,C=MA"
    assert (
        lowercase_attribute_types(src)
        == "cn=Aryamind SARL,o=Aryamind,l=Casablanca,c=MA"
    )


def test_multi_valued_rdn_with_plus():
    src = "CN=Common+OU=Engineering,O=Aryamind"
    assert (
        lowercase_attribute_types(src)
        == "cn=Common+ou=Engineering,o=Aryamind"
    )


def test_escaped_comma_in_value_preserved():
    # The cryptography lib escapes ',' inside attribute values with a backslash.
    src = "CN=Last\\, First,O=Aryamind"
    assert (
        lowercase_attribute_types(src)
        == "cn=Last\\, First,o=Aryamind"
    )


def test_escaped_equals_in_value_preserved():
    src = "CN=tagged\\=value,O=Aryamind"
    assert (
        lowercase_attribute_types(src)
        == "cn=tagged\\=value,o=Aryamind"
    )


def test_utf8_codepoints_passthrough_no_nfkc():
    # Arabic + Latin extended — must pass through bytes-verbatim, no NFKC.
    src = "CN=أمين,O=Société Générale"
    assert (
        lowercase_attribute_types(src)
        == "cn=أمين,o=Société Générale"
    )


def test_oid_attribute_type_not_lowercased():
    # An OID-style attribute type contains digits and dots — must not be
    # touched by the lowercase post-pass.
    src = "2.5.4.3=ConservedExactly,CN=Example"
    assert (
        lowercase_attribute_types(src)
        == "2.5.4.3=ConservedExactly,cn=Example"
    )


def test_empty_input():
    assert lowercase_attribute_types("") == ""
