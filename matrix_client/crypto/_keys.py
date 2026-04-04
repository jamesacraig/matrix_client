"""Ed25519 and X25519 key wrappers using the cryptography library."""

from __future__ import annotations

import base64
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


def _b64encode(data: bytes) -> str:
    """Unpadded base64 encoding (Matrix convention)."""
    return base64.b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(s: str) -> bytes:
    """Unpadded base64 decoding."""
    padding = 4 - len(s) % 4
    if padding < 4:
        s += "=" * padding
    return base64.b64decode(s)


class Curve25519Keypair:
    """X25519 Diffie-Hellman keypair."""

    def __init__(self, private_key: X25519PrivateKey | None = None) -> None:
        self._private = private_key or X25519PrivateKey.generate()
        self._public = self._private.public_key()

    @classmethod
    def generate(cls) -> Curve25519Keypair:
        return cls()

    @classmethod
    def from_private_bytes(cls, data: bytes) -> Curve25519Keypair:
        return cls(X25519PrivateKey.from_private_bytes(data))

    @property
    def public_key(self) -> bytes:
        """Raw 32-byte public key."""
        return self._public.public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def public_key_base64(self) -> str:
        return _b64encode(self.public_key)

    @property
    def private_key_bytes(self) -> bytes:
        """Raw 32-byte private key."""
        return self._private.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )

    def diffie_hellman(self, their_public_key: bytes) -> bytes:
        """Perform X25519 DH exchange, returning 32-byte shared secret."""
        their_key = X25519PublicKey.from_public_bytes(their_public_key)
        return self._private.exchange(their_key)

    def key_id(self) -> str:
        """Short ID derived from public key (used for one-time key IDs)."""
        # Use first 6 bytes of SHA-256 of the public key, base64-encoded
        digest = hashlib.sha256(self.public_key).digest()[:6]
        return _b64encode(digest)


class Ed25519Keypair:
    """Ed25519 signing keypair."""

    def __init__(self, private_key: Ed25519PrivateKey | None = None) -> None:
        self._private = private_key or Ed25519PrivateKey.generate()
        self._public = self._private.public_key()

    @classmethod
    def generate(cls) -> Ed25519Keypair:
        return cls()

    @classmethod
    def from_private_bytes(cls, data: bytes) -> Ed25519Keypair:
        return cls(Ed25519PrivateKey.from_private_bytes(data))

    @property
    def public_key(self) -> bytes:
        """Raw 32-byte public key."""
        return self._public.public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def public_key_base64(self) -> str:
        return _b64encode(self.public_key)

    @property
    def private_key_bytes(self) -> bytes:
        """Raw 32-byte private key (seed)."""
        return self._private.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )

    def sign(self, message: bytes) -> bytes:
        """Sign a message, returning the 64-byte signature."""
        return self._private.sign(message)

    def sign_base64(self, message: bytes) -> str:
        return _b64encode(self.sign(message))

    @staticmethod
    def verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
        """Verify an Ed25519 signature. Returns True if valid, False otherwise."""
        from cryptography.exceptions import InvalidSignature

        key = Ed25519PublicKey.from_public_bytes(public_key)
        try:
            key.verify(signature, message)
            return True
        except InvalidSignature:
            return False
