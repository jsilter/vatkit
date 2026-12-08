"""Recorder signing identity and verifier-owned public-key trust configuration."""

from __future__ import annotations

import base64
from binascii import Error as Base64Error
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey, MLDSA87PublicKey

from ._model import Record, ValidationError, record, spec
from .canon import canonical_bytes, parse_json
from .keys import generate_key, public_b64, public_from_b64, thumbprint

DIGEST = r"[0-9a-f]{64}"


class Role(str, Enum):
    RECORDER = "recorder"


class UntrustedKeyError(ValueError):
    """The supplied key identifier is not authorized for the required role."""


@dataclass(frozen=True)
class LocalSigner:
    """A software-rooted private key assigned to one signing role."""

    role: Role
    key: MLDSA87PrivateKey

    def __post_init__(self) -> None:
        if not isinstance(self.key, MLDSA87PrivateKey):
            raise TypeError("expected an ML-DSA-87 private key")

    @classmethod
    def generate(cls, role: Role = Role.RECORDER) -> "LocalSigner":
        return cls(role, generate_key())

    @property
    def keyid(self) -> str:
        return thumbprint(self.key.public_key())

    def sign(self, payload: bytes) -> str:
        """Return a base64 ML-DSA-87 signature over the supplied bytes."""
        return base64.b64encode(self.key.sign(payload)).decode()


def signer_for(key: LocalSigner | MLDSA87PrivateKey, role: Role) -> LocalSigner:
    """Accept a raw key or enforce an explicit signer's role."""
    signer = key if isinstance(key, LocalSigner) else LocalSigner(role, key)
    if signer.role != role:
        raise ValueError(f"expected {role.value} signer")
    return signer


@record
class TrustEntry(Record):
    keyid: str = spec(pattern=DIGEST)
    role: Role
    public_key: str
    algorithm: Literal["ML-DSA-87"]

    def validate(self) -> None:
        try:
            key = public_from_b64(self.public_key)
        except (ValueError, Base64Error) as exc:
            raise ValidationError("public key is not a base64 ML-DSA-87 key") from exc
        if self.keyid != thumbprint(key):
            raise ValidationError("key id does not match public key")

    @classmethod
    def from_signer(cls, signer: LocalSigner) -> "TrustEntry":
        """Export only the public part of a signer."""
        return cls(keyid=signer.keyid, role=signer.role, algorithm="ML-DSA-87",
                   public_key=public_b64(signer.key.public_key()))


@record
class TrustBundle(Record):
    """Public trust entries, supplied independently of the evidence being verified."""

    entries: list[TrustEntry] = spec(min_length=1)

    def validate(self) -> None:
        if len({e.keyid for e in self.entries}) != len(self.entries):
            raise ValidationError("roles must use distinct keys")

    @classmethod
    def of(cls, *signers: LocalSigner) -> "TrustBundle":
        return cls(entries=[TrustEntry.from_signer(signer) for signer in signers])

    def resolve(self, keyid: str, role: Role) -> MLDSA87PublicKey:
        """Resolve exactly the listed key in its role."""
        for entry in self.entries:
            if entry.role == role and entry.keyid == keyid:
                return public_from_b64(entry.public_key)
        raise UntrustedKeyError(f"untrusted {role.value} key: {keyid}")

    def save(self, path: Path) -> None:
        """Write public trust configuration as canonical JSON."""
        path.write_bytes(canonical_bytes(self.to_json()))

    @classmethod
    def load(cls, path: Path) -> "TrustBundle":
        """Validate public trust configuration from JSON."""
        return cls.from_json(parse_json(path.read_bytes()))
