"""Crypto state persistence: save/load CryptoManager state to encrypted JSON.

Uses _pickle.py for encrypted serialization. The state file contains:
- Account identity keys (private key bytes)
- One-time key pool
- Inbound Megolm sessions (session key + metadata)
- Device cache
- Device ID

Olm sessions are NOT persisted (they're re-established via key claim).
Outbound Megolm sessions are NOT persisted (they're rotated on restart).
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from matrix_client.crypto._keys import (
    Curve25519Keypair,
    Ed25519Keypair,
    _b64decode,
    _b64encode,
)
from matrix_client.crypto._pickle import pickle_data, unpickle_data

logger = logging.getLogger(__name__)


def get_state_dir(user_id: str) -> Path:
    """Get the state directory for a user."""
    import hashlib
    base = Path(os.environ.get(
        "MATRIX_STATE_DIR",
        os.path.expanduser("~/.local/share/matrix-client"),
    ))

    # M5: Use hash-based directory to prevent path traversal
    safe_id = hashlib.sha256(user_id.encode("utf-8")).hexdigest()[:32]
    result = base / safe_id

    # Backward compat: check for old-style directory and migrate
    legacy_id = user_id.replace(":", "_").replace("@", "")
    legacy_dir = base / legacy_id
    if legacy_dir.exists() and not result.exists():
        legacy_dir.rename(result)
        logger.info("Migrated state dir %s → %s", legacy_dir, result)

    # Belt-and-braces: verify the resolved path is under base
    if not str(result.resolve()).startswith(str(base.resolve())):
        raise ValueError("Invalid state directory path")
    return result


def save_crypto_state(
    crypto_manager,
    device_id: str,
    sync_token: str | None,
    password: str,
    state_dir: Path | None = None,
    backup_private_key: bytes | None = None,
) -> None:
    """Save crypto state to an encrypted file."""
    if state_dir is None:
        state_dir = get_state_dir(crypto_manager.user_id)
    state_dir.mkdir(parents=True, exist_ok=True)

    state = {
        "version": 1,
        "user_id": crypto_manager.user_id,
        "device_id": device_id,
        "sync_token": sync_token,
        "account": _serialize_account(crypto_manager.account),
        "inbound_group_sessions": _serialize_inbound_sessions(
            crypto_manager._inbound_group_sessions
        ),
        "device_cache": _serialize_device_cache(
            crypto_manager._device_cache
        ),
        "olm_sessions": _serialize_olm_sessions(
            crypto_manager._olm_sessions
        ),
        "cross_signing": (
            crypto_manager.cross_signing.to_dict()
            if crypto_manager.cross_signing else None
        ),
        "trust_store": crypto_manager.trust_store.to_dict(),
        "backup_private_key": (
            _b64encode(backup_private_key) if backup_private_key else None
        ),
    }

    encrypted = pickle_data(state, passphrase=password)
    state_file = state_dir / "crypto.json"
    state_file.write_text(encrypted)
    # M4: Restrict permissions to owner only
    state_file.chmod(0o600)
    logger.info("Saved crypto state to %s", state_file)


def load_crypto_state(
    user_id: str,
    password: str,
    state_dir: Path | None = None,
) -> dict | None:
    """Load crypto state from an encrypted file. Returns None if not found."""
    if state_dir is None:
        state_dir = get_state_dir(user_id)
    state_file = state_dir / "crypto.json"

    if not state_file.exists():
        return None

    try:
        encrypted = state_file.read_text()
        state = unpickle_data(encrypted, passphrase=password)
        if state.get("version") != 1:
            logger.warning("Unknown crypto state version: %s", state.get("version"))
            return None
        logger.info("Loaded crypto state from %s", state_file)
        return state
    except Exception:
        logger.warning("Failed to load crypto state", exc_info=True)
        return None


def restore_crypto_manager(state: dict):
    """Restore a CryptoManager from saved state."""
    from matrix_client.crypto_manager import CryptoManager, DeviceInfo
    from matrix_client.crypto._megolm_session import InboundGroupSession

    user_id = state["user_id"]
    device_id = state["device_id"]

    cm = CryptoManager(user_id, device_id)

    # Restore account
    account_data = state["account"]
    cm.account._identity_curve25519 = Curve25519Keypair.from_private_bytes(
        _b64decode(account_data["curve25519_private"])
    )
    cm.account._identity_ed25519 = Ed25519Keypair.from_private_bytes(
        _b64decode(account_data["ed25519_private"])
    )
    cm.account._next_otk_id = account_data.get("next_otk_id", 0)

    # Restore published OTKs
    for key_id, priv_b64 in account_data.get("published_otks", {}).items():
        cm.account._published_one_time_keys[key_id] = (
            Curve25519Keypair.from_private_bytes(_b64decode(priv_b64))
        )

    # Restore inbound group sessions
    for entry in state.get("inbound_group_sessions", []):
        room_id = entry["room_id"]
        session_key = entry["session_key"]
        sender_key = entry["sender_key"]
        try:
            session = InboundGroupSession(session_key)
            cm._inbound_group_sessions[(room_id, session.session_id)] = (
                session, sender_key
            )
        except Exception:
            logger.warning(
                "Failed to restore inbound session for %s", room_id,
                exc_info=True,
            )

    # Restore device cache
    for user, devices in state.get("device_cache", {}).items():
        cm._device_cache[user] = {}
        for dev_id, dev_data in devices.items():
            cm._device_cache[user][dev_id] = DeviceInfo(
                user_id=dev_data["user_id"],
                device_id=dev_data["device_id"],
                curve25519_key=dev_data["curve25519_key"],
                ed25519_key=dev_data["ed25519_key"],
            )

    # Restore Olm sessions
    from matrix_client.crypto._olm_session import Session as OlmSession
    for curve_key, session_dicts in state.get("olm_sessions", {}).items():
        sessions = []
        for sd in session_dicts:
            try:
                sessions.append(OlmSession.from_dict(sd))
            except Exception:
                logger.warning("Failed to restore Olm session", exc_info=True)
        if sessions:
            cm._olm_sessions[curve_key] = sessions

    # Restore cross-signing keys
    from matrix_client.crypto.cross_signing import CrossSigningKeys, TrustStore
    cs_data = state.get("cross_signing")
    if cs_data:
        cm.cross_signing = CrossSigningKeys.from_dict(cs_data)
    trust_data = state.get("trust_store")
    if trust_data:
        cm.trust_store = TrustStore.from_dict(trust_data)

    return cm


def _serialize_account(account) -> dict:
    return {
        "curve25519_private": _b64encode(
            account._identity_curve25519.private_key_bytes
        ),
        "ed25519_private": _b64encode(
            account._identity_ed25519.private_key_bytes
        ),
        "curve25519_public": account.curve25519_key,
        "ed25519_public": account.ed25519_key,
        "next_otk_id": account._next_otk_id,
        "published_otks": {
            kid: _b64encode(kp.private_key_bytes)
            for kid, kp in account._published_one_time_keys.items()
        },
    }


def _serialize_inbound_sessions(sessions: dict) -> list[dict]:
    """Serialize inbound Megolm sessions.

    We store the session_key (which includes ratchet state) so the
    session can be reconstructed. Note: this means the session starts
    at its original first_known_index, not its current position.
    """
    result = []
    for (room_id, session_id), (session, sender_key) in sessions.items():
        # Export the session at its first known index
        try:
            exported = session.export_at(session.first_known_index)
            result.append({
                "room_id": room_id,
                "session_key": exported,
                "sender_key": sender_key,
                "session_id": session_id,
            })
        except Exception:
            logger.warning(
                "Failed to export session %s for room %s",
                session_id, room_id, exc_info=True,
            )
    return result


def _serialize_olm_sessions(sessions: dict) -> dict:
    """Serialize Olm sessions: {curve25519_key: [Session, ...]}"""
    result = {}
    for key, session_list in sessions.items():
        result[key] = []
        for session in session_list:
            try:
                result[key].append(session.to_dict())
            except Exception:
                logger.warning("Failed to serialize Olm session", exc_info=True)
    return result


def _serialize_device_cache(cache: dict) -> dict:
    result = {}
    for user_id, devices in cache.items():
        result[user_id] = {}
        for dev_id, dev in devices.items():
            result[user_id][dev_id] = {
                "user_id": dev.user_id,
                "device_id": dev.device_id,
                "curve25519_key": dev.curve25519_key,
                "ed25519_key": dev.ed25519_key,
            }
    return result
