"""JSON-based pickle (serialisation) with optional passphrase encryption.

Provides save/load for Account, Session, and GroupSession objects.
When a passphrase is provided, the JSON is encrypted with AES-256-CBC
using a key derived from PBKDF2-SHA256, with HMAC-SHA-256 for integrity
(encrypt-then-MAC).
"""

from __future__ import annotations

import hmac as _hmac_mod
import json
import os

from matrix_client.crypto._cipher import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    hmac_sha256,
)
from matrix_client.crypto._keys import _b64decode, _b64encode


def _derive_pickle_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 32-byte key from a passphrase using PBKDF2."""
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def pickle_data(data: dict, passphrase: str = "") -> str:
    """Serialize a dict to a JSON string, optionally encrypted.

    If passphrase is empty, returns plain JSON.
    If passphrase is provided, returns base64(salt + iv + ciphertext + mac).
    Uses encrypt-then-MAC: HMAC-SHA-256 over (salt + iv + ciphertext).
    """
    json_bytes = json.dumps(data, sort_keys=True).encode("utf-8")

    if not passphrase:
        return json_bytes.decode("utf-8")

    salt = os.urandom(16)
    iv = os.urandom(16)
    key = _derive_pickle_key(passphrase, salt)
    # Split key: first 16 bytes for AES (padded to 32), last 16 for HMAC
    # Actually, derive two separate keys via HMAC to avoid key reuse
    enc_key = hmac_sha256(key, b"pickle-encrypt")
    mac_key = hmac_sha256(key, b"pickle-mac")
    encrypted = aes_cbc_encrypt(enc_key, iv, json_bytes)
    # Encrypt-then-MAC: MAC covers salt + iv + ciphertext
    mac = hmac_sha256(mac_key, salt + iv + encrypted)
    return _b64encode(salt + iv + encrypted + mac)


def unpickle_data(pickled: str, passphrase: str = "") -> dict:
    """Deserialize a pickled string back to a dict.

    If passphrase is empty, parses as plain JSON.
    If passphrase is provided, verifies MAC then decrypts.
    """
    if not passphrase:
        return json.loads(pickled)

    raw = _b64decode(pickled)
    # salt(16) + iv(16) + ciphertext(>=16) + mac(32) = min 80
    if len(raw) < 80:
        raise ValueError("Pickled data too short")

    mac = raw[-32:]
    salt = raw[:16]
    iv = raw[16:32]
    encrypted = raw[32:-32]

    key = _derive_pickle_key(passphrase, salt)
    enc_key = hmac_sha256(key, b"pickle-encrypt")
    mac_key = hmac_sha256(key, b"pickle-mac")

    # Verify MAC first (constant-time)
    expected_mac = hmac_sha256(mac_key, salt + iv + encrypted)
    if not _hmac_mod.compare_digest(expected_mac, mac):
        raise ValueError("Pickle MAC verification failed — wrong passphrase or tampered data")

    json_bytes = aes_cbc_decrypt(enc_key, iv, encrypted)
    return json.loads(json_bytes)
