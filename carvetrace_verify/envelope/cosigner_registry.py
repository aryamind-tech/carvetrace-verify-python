# Copyright (c) 2026 Aryamind SARL
# Licensed under the Apache License, Version 2.0

"""Verifier-side registry of co-signer public keys, keyed by ``Signature.signer_id``.

Mirrors the Java reference :class:`com.carvetrace.verify.envelope.CoSignerRegistry`.

The producer-side sibling (in ``carvetrace-sdk-java-pro``'s
``MultiPartySignerRegistry``) keys by human-friendly alias and holds
private signers. For the verifier we only need lookups: given the
``signer_id`` carried in a :class:`Signature`, return the
:class:`~cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey`
to verify with.

An unknown ``signer_id`` signals an unregistered co-signer, which the
verifier surfaces as a ``signatures_valid`` FAIL with attribution
``CtpEnvelope.signatures[i].signer_id``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional


@dataclass
class CoSignerRegistry:
    """Map from ``signer_id`` (32-byte SPKI fingerprint, in bytes) to an EC
    public key. Empty by default; callers populate via :meth:`register`.

    The producer's key is NOT registered here — it comes from
    ``CtpEnvelope.signer_chain.certs_der[0]``. This registry is consulted
    only for ``CtpEnvelope.signatures[i]`` where ``i >= 1`` (co-signers).
    """

    _by_id: Dict[bytes, object] = field(default_factory=dict)

    def register(self, signer_id: bytes, pubkey: object) -> "CoSignerRegistry":
        """Register a co-signer's public key under its ``signer_id`` bytes.

        Returns ``self`` so callers can chain registrations.
        """
        if signer_id is None:
            raise ValueError("signer_id must not be None")
        if pubkey is None:
            raise ValueError("pubkey must not be None")
        self._by_id[bytes(signer_id)] = pubkey
        return self

    def lookup(self, signer_id: bytes) -> Optional[object]:
        """Lookup by ``signer_id`` bytes; returns ``None`` if no key is registered."""
        if signer_id is None:
            return None
        return self._by_id.get(bytes(signer_id))

    def size(self) -> int:
        """Number of co-signers registered."""
        return len(self._by_id)

    def is_empty(self) -> bool:
        """True iff no co-signers are registered."""
        return not self._by_id

    @classmethod
    def empty(cls) -> "CoSignerRegistry":
        """Return a fresh empty registry."""
        return cls()


__all__ = ["CoSignerRegistry"]
