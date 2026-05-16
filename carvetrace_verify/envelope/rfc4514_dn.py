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

"""Cross-impl-critical RFC 4514 strict DN formatting per ``CTP_EVIDENCE_DESIGN §3.4``.

Pairs with the Java reference at
``com.carvetrace.verify.envelope.Rfc4514Dn``. The transformation pipeline is:

  1. Call ``cryptography.x509.Name.rfc4514_string()`` — this produces strict
     RFC 4514 with short-form attribute types in uppercase (``CN``, ``O``, …).
  2. Apply a post-pass that lowercases attribute types in the ASCII-alpha
     short-form bucket (``CN`` → ``cn``). OID-style types (e.g. ``2.5.4.3``)
     are left untouched.

The post-pass must mirror Java's `Rfc4514Dn.lowercaseAttributeTypes` byte-for-byte:
walk left-to-right, track quote/escape state, switch back to "atTypeStart=True"
after every unescaped ``,`` or ``+`` separator.

UTF-8 bytes are passed through verbatim — the ``cryptography`` library already
returns a ``str`` containing UTF-8-encodable codepoints; we never apply NFKC
normalisation.
"""

from __future__ import annotations

from cryptography import x509


def format(name: x509.Name) -> str:
    """Format a cert subject/issuer as RFC 4514 strict + lowercase attrs.

    Per ``CTP_EVIDENCE_DESIGN §3.4`` rule 5, RDN ordering is preserved as
    encoded in the certificate — no reordering. Python's
    :meth:`cryptography.x509.Name.rfc4514_string` REVERSES the RDN list
    per RFC 4514 §2.1 strict reading; that contradicts the design doc's
    cross-impl rule (Java's BouncyCastle ``BCStyle`` preserves on-disk
    order). To match Java byte-for-byte, we iterate ``name.rdns`` in
    forward order and format each RDN via its own ``rfc4514_string``
    method (which doesn't itself reverse).
    """
    parts = [_format_rdn(rdn) for rdn in name.rdns]
    rfc = ",".join(parts)
    return lowercase_attribute_types(rfc)


def _format_rdn(rdn) -> str:
    """Format a single :class:`cryptography.x509.RelativeDistinguishedName`."""
    return rdn.rfc4514_string()


def lowercase_attribute_types(rfc4514: str) -> str:
    """Lowercase the attribute-type portion of each RDN in an RFC 4514 string.

    Implementation mirrors Java's `Rfc4514Dn.lowercaseAttributeTypes` exactly:
    walk char by char, track unescaped ``=`` to find each AttributeTypeAndValue's
    type span, lowercase only if the type is all ASCII-alpha (skip OID-style
    numeric types).
    """
    out: list[str] = []
    i = 0
    n = len(rfc4514)
    at_type_start = True
    while i < n:
        if at_type_start:
            eq = _find_unescaped_equals(rfc4514, i)
            if eq < 0:
                # No '=' remaining — copy the rest verbatim and stop.
                out.append(rfc4514[i:])
                break
            type_str = rfc4514[i:eq]
            if _is_ascii_alpha(type_str):
                out.append(type_str.lower())
            else:
                out.append(type_str)
            out.append("=")
            i = eq + 1
            at_type_start = False
            continue
        c = rfc4514[i]
        if c == "\\" and i + 1 < n:
            out.append(c)
            out.append(rfc4514[i + 1])
            i += 2
            continue
        if c in (",", "+"):
            out.append(c)
            i += 1
            at_type_start = True
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _find_unescaped_equals(s: str, start: int) -> int:
    n = len(s)
    i = start
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            i += 2
            continue
        if c == "=":
            return i
        if c in (",", "+"):
            return -1
        i += 1
    return -1


def _is_ascii_alpha(s: str) -> bool:
    if not s:
        return False
    for c in s:
        if not (("A" <= c <= "Z") or ("a" <= c <= "z")):
            return False
    return True
