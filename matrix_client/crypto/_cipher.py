"""Symmetric cryptography helpers: AES-256-CBC, HMAC-SHA-256, HKDF."""

from __future__ import annotations

import hmac as _hmac_mod
import os

from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand


def hkdf_derive(
    input_key: bytes,
    info: bytes,
    length: int = 32,
    salt: bytes = b"",
) -> bytes:
    """Derive key material using HKDF-SHA-256.

    Per Olm spec:
      - OLM_ROOT: salt=0 (None)
      - OLM_RATCHET: salt=previous root key
      - OLM_KEYS: salt=0 (None)
      - MEGOLM_KEYS: salt=0 (None)
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt if salt else None,
        info=info,
    )
    return hkdf.derive(input_key)


def hkdf_expand(
    prk: bytes,
    info: bytes,
    length: int = 32,
) -> bytes:
    """HKDF-Expand only (when extract is done separately)."""
    hkdf = HKDFExpand(
        algorithm=hashes.SHA256(),
        length=length,
        info=info,
    )
    return hkdf.derive(prk)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Compute HMAC-SHA-256."""
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def hmac_sha256_verify(key: bytes, data: bytes, tag: bytes) -> bool:
    """Verify HMAC-SHA-256 (constant-time). Supports truncated tags.

    N11: Requires minimum 8-byte tag to prevent trivial forgery.
    """
    if len(tag) < 8:
        return False
    computed = hmac_sha256(key, data)
    return _hmac_mod.compare_digest(computed[: len(tag)], tag)


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """AES-256-CBC encrypt with PKCS#7 padding."""
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """AES-256-CBC decrypt and remove PKCS#7 padding."""
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


# -- Olm key derivation --

def derive_olm_message_keys(message_key: bytes) -> tuple[bytes, bytes, bytes]:
    """Derive AES key (32), HMAC key (32), and IV (16) from a message key.

    Per Olm spec: HKDF-SHA-256(salt=0, ikm=message_key, info="OLM_KEYS", L=80)
    """
    derived = hkdf_derive(message_key, info=b"OLM_KEYS", length=80)
    aes_key = derived[:32]
    hmac_key = derived[32:64]
    iv = derived[64:80]
    return aes_key, hmac_key, iv


# -- Megolm key derivation --

def derive_megolm_keys(ratchet_output: bytes) -> tuple[bytes, bytes, bytes]:
    """Derive AES key (32), HMAC key (32), and IV (16) from Megolm ratchet output.

    Per Megolm spec: HKDF-SHA-256(salt=0, ikm=R_i, info="MEGOLM_KEYS", L=80)
    R_i is the concatenated ratchet state (128 bytes), fed directly — no pre-hashing.
    """
    derived = hkdf_derive(ratchet_output, info=b"MEGOLM_KEYS", length=80)
    aes_key = derived[:32]
    hmac_key = derived[32:64]
    iv = derived[64:80]
    return aes_key, hmac_key, iv
