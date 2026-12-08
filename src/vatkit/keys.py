"""ML-DSA-87 key handling.

Keys here are software-rooted: a private key file is protected only by OS access control.
Nothing here claims hardware binding; a node's ``assurance_profile`` states the tier.
"""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)


def generate_key() -> MLDSA87PrivateKey:
    return MLDSA87PrivateKey.generate()


def public_bytes(key: MLDSA87PublicKey) -> bytes:
    return key.public_bytes_raw()


def thumbprint(key: MLDSA87PublicKey) -> str:
    """SHA-256 of a raw public key, used as its key id."""
    return hashlib.sha256(public_bytes(key)).hexdigest()


def save_private(key: MLDSA87PrivateKey, path: Path) -> None:
    """Create a private key at mode 0600, refusing to overwrite an existing file."""
    if not isinstance(key, MLDSA87PrivateKey):
        raise TypeError("expected an ML-DSA-87 private key")
    data = key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def load_private(path: Path) -> MLDSA87PrivateKey:
    key = serialization.load_der_private_key(path.read_bytes(), password=None)
    if not isinstance(key, MLDSA87PrivateKey):
        raise ValueError("expected an ML-DSA-87 private key")
    return key


def public_b64(key: MLDSA87PublicKey) -> str:
    return base64.b64encode(public_bytes(key)).decode()


def public_from_b64(data: str) -> MLDSA87PublicKey:
    return MLDSA87PublicKey.from_public_bytes(base64.b64decode(data, validate=True))
