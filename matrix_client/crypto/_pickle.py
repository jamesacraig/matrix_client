"""JSON-based pickle (serialisation) with optional passphrase encryption.

Provides save/load for Account, Session, and GroupSession objects.
When a passphrase is provided, the JSON is encrypted with AES-256-CBC
using a key derived from PBKDF2-SHA256.
"""

from __future__ import annotations

import json
import os

from matrix_client.crypto._cipher import aes_cbc_decrypt, aes_cbc_encrypt
from matrix_client.crypto._keys import _b64decode, _b64encode


def _derive_pickle_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 32-byte key from a passphrase using PBKDF2."""
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def pickle_data(data: dict, passphrase: str = "") -> str:
    """Serialize a dict to a JSON string, optionally encrypted.

    If passphrase is empty, returns plain JSON.
    If passphrase is provided, returns base64(salt + iv + encrypted_json).
    """
    json_bytes = json.dumps(data, sort_keys=True).encode("utf-8")

    if not passphrase:
        return json_bytes.decode("utf-8")

    salt = os.urandom(16)
    iv = os.urandom(16)
    key = _derive_pickle_key(passphrase, salt)
    encrypted = aes_cbc_encrypt(key, iv, json_bytes)
    return _b64encode(salt + iv + encrypted)


def unpickle_data(pickled: str, passphrase: str = "") -> dict:
    """Deserialize a pickled string back to a dict.

    If passphrase is empty, parses as plain JSON.
    If passphrase is provided, decrypts first.
    """
    if not passphrase:
        return json.loads(pickled)

    raw = _b64decode(pickled)
    if len(raw) < 32:
        raise ValueError("Pickled data too short")

    salt = raw[:16]
    iv = raw[16:32]
    encrypted = raw[32:]
    key = _derive_pickle_key(passphrase, salt)
    json_bytes = aes_cbc_decrypt(key, iv, encrypted)
    return json.loads(json_bytes)
