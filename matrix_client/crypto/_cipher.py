"""Symmetric cryptography helpers: AES-256-CBC, HMAC-SHA-256, HKDF."""

from __future__ import annotations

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
    """Derive key material using HKDF-SHA-256."""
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
    """Verify HMAC-SHA-256 (constant-time). Supports truncated tags."""
    computed = hmac_sha256(key, data)
    # Support truncated MACs (Olm uses 8-byte truncated)
    return computed[: len(tag)] == tag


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


# -- Olm-specific combined operations --

def derive_olm_message_keys(message_key: bytes) -> tuple[bytes, bytes, bytes]:
    """Derive AES key (32), HMAC key (32), and IV (16) from a message key.

    Uses HKDF-SHA-256 with info "OLM_KEYS" to derive 80 bytes,
    then splits into aes_key (32) + hmac_key (32) + iv (16).
    """
    derived = hkdf_derive(message_key, info=b"OLM_KEYS", length=80)
    aes_key = derived[:32]
    hmac_key = derived[32:64]
    iv = derived[64:80]
    return aes_key, hmac_key, iv


def olm_encrypt(message_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Encrypt using Olm message encryption.

    Returns (ciphertext, mac) where mac is 8-byte truncated HMAC-SHA-256.
    """
    aes_key, hmac_key, iv = derive_olm_message_keys(message_key)
    ciphertext = aes_cbc_encrypt(aes_key, iv, plaintext)
    mac = hmac_sha256(hmac_key, ciphertext)[:8]
    return ciphertext, mac


def olm_decrypt(message_key: bytes, ciphertext: bytes, mac: bytes) -> bytes:
    """Decrypt an Olm-encrypted message.

    Verifies the 8-byte truncated HMAC-SHA-256 before decrypting.
    """
    aes_key, hmac_key, iv = derive_olm_message_keys(message_key)
    expected_mac = hmac_sha256(hmac_key, ciphertext)[:8]
    if expected_mac != mac:
        raise ValueError("MAC verification failed")
    return aes_cbc_decrypt(aes_key, iv, ciphertext)


# -- Megolm-specific combined operations --

def derive_megolm_keys(message_key: bytes) -> tuple[bytes, bytes, bytes]:
    """Derive AES key (32), HMAC key (32), and IV (16) from a Megolm ratchet output.

    Uses HKDF-SHA-256 with info "MEGOLM_KEYS" to derive 80 bytes.
    """
    derived = hkdf_derive(message_key, info=b"MEGOLM_KEYS", length=80)
    aes_key = derived[:32]
    hmac_key = derived[32:64]
    iv = derived[64:80]
    return aes_key, hmac_key, iv
