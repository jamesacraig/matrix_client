"""Key backup recovery: restore Megolm sessions from server-side backup.

Supports the recovery key format used by Element/Cinny/etc.
Flow: recovery key → secret storage → backup private key → decrypt sessions
"""

from __future__ import annotations

import base64
import hashlib
import hmac as _hmac_mod
import json
import logging

from matrix_client.crypto._cipher import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    hkdf_derive,
    hmac_sha256,
    hmac_sha256_verify,
)
from matrix_client.crypto._keys import Curve25519Keypair, _b64decode, _b64encode

logger = logging.getLogger(__name__)

# Base58 alphabet (same as Bitcoin)
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_RECOVERY_KEY_PREFIX = bytes([0x8B, 0x01])


def decode_recovery_key(recovery_key: str) -> bytes:
    """Decode a Matrix recovery key (base58 with prefix + parity check).

    Returns the 32-byte raw key.
    """
    # Strip spaces
    key_str = recovery_key.replace(" ", "")

    # Base58 decode
    raw = _base58_decode(key_str)

    if len(raw) < 35:  # 2 prefix + 32 key + 1 parity
        raise ValueError("Invalid recovery key")

    # Check prefix
    if raw[:2] != _RECOVERY_KEY_PREFIX:
        raise ValueError(f"Invalid recovery key prefix: {raw[:2].hex()}")

    # Check parity (XOR of all bytes except the last should equal the last)
    parity = 0
    for b in raw[:-1]:
        parity ^= b
    if parity != raw[-1]:
        raise ValueError("Recovery key parity check failed")

    # Extract the 32-byte key
    return raw[2:-1]


def _base58_decode(s: str) -> bytes:
    """Decode a base58 string to bytes."""
    num = 0
    for char in s:
        idx = _BASE58_ALPHABET.index(char)
        num = num * 58 + idx

    # Convert to bytes
    result = []
    while num > 0:
        result.append(num & 0xFF)
        num >>= 8
    result.reverse()

    # Handle leading '1's (which represent leading zero bytes)
    leading_ones = len(s) - len(s.lstrip("1"))
    return bytes(leading_ones) + bytes(result)


def _derive_pk_keys(shared_secret: bytes) -> tuple[bytes, bytes, bytes]:
    """Derive AES key (32), MAC key (32), and IV (16) for PkEncryption.

    Uses HKDF-SHA-256 with a SINGLE zero byte as salt and empty info,
    matching libolm/vodozemac's implementation.
    """
    derived = hkdf_derive(shared_secret, info=b"", length=80, salt=b"\x00")
    return derived[:32], derived[32:64], derived[64:80]


def decrypt_secret_storage(
    storage_key: bytes,
    encrypted: dict,
    secret_name: str,
) -> bytes:
    """Decrypt a secret from secret storage using the storage key.

    encrypted: {"ciphertext": "...", "mac": "...", "iv": "..."}
    """
    # Derive AES and MAC keys from storage key
    # HKDF with empty salt, info = secret name
    derived = hkdf_derive(
        storage_key, info=secret_name.encode("utf-8"), length=64, salt=b"\x00" * 32
    )
    aes_key = derived[:32]
    mac_key = derived[32:64]

    ciphertext = _b64decode(encrypted["ciphertext"])
    iv = _b64decode(encrypted["iv"])
    mac = _b64decode(encrypted["mac"])

    # Verify MAC
    if not hmac_sha256_verify(mac_key, ciphertext, mac):
        raise ValueError("Secret storage MAC verification failed — wrong recovery key?")

    # Decrypt with AES-CTR (not CBC!)
    # AES-CTR: use the AES key with the IV as counter
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    cipher = Cipher(algorithms.AES(aes_key), modes.CTR(iv))
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    return plaintext


def decrypt_backup_session(
    backup_private_key: bytes,
    session_data: dict,
) -> dict:
    """Decrypt a single session from the key backup.

    session_data: {"ephemeral": "...", "ciphertext": "...", "mac": "..."}
    backup_private_key: 32-byte Curve25519 private key

    Returns the decrypted session dict with session_key, sender_key, etc.
    """
    ephemeral_pub = _b64decode(session_data["ephemeral"])
    ciphertext = _b64decode(session_data["ciphertext"])
    mac = _b64decode(session_data["mac"])

    backup_key = Curve25519Keypair.from_private_bytes(backup_private_key)
    shared_secret = backup_key.diffie_hellman(ephemeral_pub)

    aes_key, hmac_key, iv = _derive_pk_keys(shared_secret)

    # MAC on empty message (libolm/vodozemac compatibility — known quirk).
    # The MAC does NOT authenticate the ciphertext; integrity relies on
    # AES-CBC padding validation only. This is a protocol-level issue
    # inherited from libolm.
    expected_mac = hmac_sha256(hmac_key, b"")[:8]
    if not _hmac_mod.compare_digest(expected_mac, mac):
        raise ValueError("Backup session MAC verification failed")

    plaintext = aes_cbc_decrypt(aes_key, iv, ciphertext)
    return json.loads(plaintext)


def encrypt_backup_session(
    backup_public_key: bytes,
    session_data: dict,
) -> dict:
    """Encrypt a session for upload to key backup.

    backup_public_key: 32-byte Curve25519 public key from backup version auth_data
    session_data: {"algorithm", "sender_key", "session_key", "session_id", ...}

    Returns {"ephemeral": "...", "ciphertext": "...", "mac": "..."} for upload.
    """
    ephemeral = Curve25519Keypair.generate()
    shared_secret = ephemeral.diffie_hellman(backup_public_key)

    aes_key, hmac_key, iv = _derive_pk_keys(shared_secret)

    plaintext = json.dumps(session_data).encode("utf-8")
    ciphertext = aes_cbc_encrypt(aes_key, iv, plaintext)

    # MAC on empty message (libolm/vodozemac compatibility — known quirk)
    mac = hmac_sha256(hmac_key, b"")[:8]

    return {
        "ephemeral": _b64encode(ephemeral.public_key),
        "ciphertext": _b64encode(ciphertext),
        "mac": _b64encode(mac),
    }


async def upload_session_to_backup(
    client,
    room_id: str,
    session_id: str,
    session_key: str,
    sender_key: str,
    backup_public_key: bytes,
    backup_version: str,
) -> None:
    """Encrypt and upload a single Megolm session to the server backup."""
    session_data = {
        "algorithm": "m.megolm.v1.aes-sha2",
        "sender_key": sender_key,
        "session_key": session_key,
        "session_id": session_id,
    }

    encrypted = encrypt_backup_session(backup_public_key, session_data)

    await client.api._request(
        "PUT",
        f"/room_keys/keys/{room_id}/{session_id}",
        params={"version": backup_version},
        json={
            "first_message_index": 0,
            "forwarded_count": 0,
            "is_verified": False,
            "session_data": encrypted,
        },
    )


async def recover_from_backup(client, recovery_key_str: str) -> int:
    """Recover all Megolm sessions from server-side key backup.

    Returns the number of sessions recovered.
    """
    from matrix_client.crypto._megolm_session import InboundGroupSession

    # 1. Decode recovery key
    storage_key = decode_recovery_key(recovery_key_str)
    logger.info("Recovery key decoded")

    # 2. Get default key ID from account data
    try:
        default_key_data = await client.api.get_account_data(
            client.user_id, "m.secret_storage.default_key"
        )
        default_key_id = default_key_data.get("key")
    except Exception:
        raise ValueError("No default secret storage key found")

    # 3. Get the backup decryption key from secret storage
    try:
        backup_secret = await client.api.get_account_data(
            client.user_id, "m.megolm_backup.v1"
        )
    except Exception:
        raise ValueError("No key backup secret found in account data")

    encrypted = backup_secret.get("encrypted", {}).get(default_key_id)
    if not encrypted:
        raise ValueError(f"Backup secret not encrypted for key {default_key_id}")

    backup_private_key_raw = decrypt_secret_storage(
        storage_key, encrypted, "m.megolm_backup.v1"
    )
    # The backup key is stored as base64 in secret storage
    try:
        backup_private_key = _b64decode(backup_private_key_raw.decode("utf-8"))
    except Exception:
        backup_private_key = backup_private_key_raw
    logger.info("Backup private key decrypted (%d bytes)", len(backup_private_key))

    # Cache the private key on the client for auto-recovery
    client._backup_private_key_cached = backup_private_key

    # 4. Get the current backup version
    backup_version = await client.api.get_backup_version()
    version = backup_version.get("version")
    if not version:
        raise ValueError("No key backup version found")
    logger.info("Backup version: %s", version)

    # 5. Download all session keys
    backup_keys = await client.api.get_backup_keys(version)

    # 6. Decrypt each session and store
    recovered = 0
    failed = 0
    rooms = backup_keys.get("rooms", {})
    total_sessions = sum(
        len(rd.get("sessions", {})) for rd in rooms.values()
    )
    logger.info(
        "Backup contains %d rooms, %d sessions", len(rooms), total_sessions
    )

    for room_id, room_data in rooms.items():
        sessions = room_data.get("sessions", {})
        for session_id, session_entry in sessions.items():
            try:
                session_data = session_entry.get("session_data", {})
                if not session_data:
                    logger.info("Empty session_data for %s/%s", room_id, session_id)
                    failed += 1
                    continue
                decrypted = decrypt_backup_session(
                    backup_private_key, session_data
                )
                session_key = decrypted.get("session_key", "")
                sender_key = decrypted.get("sender_key", "")
                if session_key:
                    client.crypto.add_inbound_group_session(
                        room_id, session_key, sender_key
                    )
                    recovered += 1
                else:
                    logger.info(
                        "No session_key in decrypted backup for %s/%s: keys=%s",
                        room_id, session_id, list(decrypted.keys()),
                    )
                    failed += 1
            except Exception as e:
                logger.info(
                    "Failed to decrypt backup session %s in %s: %s",
                    session_id, room_id, e,
                )
                failed += 1

    logger.info("Recovered %d sessions, %d failed", recovered, failed)
    return recovered
