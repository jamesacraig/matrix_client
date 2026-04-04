"""E2EE orchestration: manages device keys, Olm/Megolm sessions, and encryption.

This module bridges the low-level crypto primitives with the Matrix
Client-Server API. It handles:
  - Device key generation and upload
  - Olm session establishment via key claim
  - Megolm session creation and sharing per room
  - Encrypting outgoing messages
  - Decrypting incoming m.room.encrypted events
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field

from matrix_client.crypto._keys import _b64decode, _b64encode
from matrix_client.crypto._olm_account import Account
from matrix_client.crypto._olm_session import Session
from matrix_client.crypto._olm_message import OlmMessage, OlmMessageType
from matrix_client.crypto._megolm_session import (
    InboundGroupSession,
    OutboundGroupSession,
)

logger = logging.getLogger(__name__)


@dataclass
class DeviceInfo:
    """Cached information about another user's device."""

    user_id: str
    device_id: str
    curve25519_key: str
    ed25519_key: str


class CryptoManager:
    """Manages all E2EE state for a Matrix client session.

    Lifecycle:
      1. Create after login with user_id and device_id
      2. Call upload_device_keys() to register keys with the homeserver
      3. For each encrypted room, call ensure_outbound_session() before sending
      4. Call decrypt_event() for incoming m.room.encrypted events
    """

    def __init__(self, user_id: str, device_id: str) -> None:
        self.user_id = user_id
        self.device_id = device_id
        self.account = Account()

        # Olm sessions: {curve25519_key: [Session, ...]}
        self._olm_sessions: dict[str, list[Session]] = {}

        # Outbound Megolm sessions: {room_id: OutboundGroupSession}
        self._outbound_group_sessions: dict[str, OutboundGroupSession] = {}

        # Inbound Megolm sessions: {(room_id, session_id): InboundGroupSession}
        self._inbound_group_sessions: dict[
            tuple[str, str], InboundGroupSession
        ] = {}

        # Device info cache: {user_id: {device_id: DeviceInfo}}
        self._device_cache: dict[str, dict[str, DeviceInfo]] = {}

        # Track which rooms have had their session shared
        self._session_shared: dict[str, set[str]] = {}  # room_id -> {device_keys}

    # -- Device key management --

    def get_device_keys_payload(self) -> dict:
        """Build the device_keys object for /keys/upload.

        Returns the unsigned payload. The caller should sign it.
        """
        keys = {
            f"curve25519:{self.device_id}": self.account.curve25519_key,
            f"ed25519:{self.device_id}": self.account.ed25519_key,
        }

        device_keys = {
            "user_id": self.user_id,
            "device_id": self.device_id,
            "algorithms": [
                "m.olm.v1.curve25519-aes-sha2",
                "m.megolm.v1.aes-sha2",
            ],
            "keys": keys,
        }

        # Sign the device keys
        sig = self.account.sign(
            _canonical_json(device_keys)
        )
        device_keys["signatures"] = {
            self.user_id: {
                f"ed25519:{self.device_id}": sig,
            }
        }

        return device_keys

    def get_one_time_keys_payload(self) -> dict:
        """Build signed one-time keys for /keys/upload."""
        raw_keys = self.account.one_time_keys.get("curve25519", {})
        signed_keys = {}

        for key_id, key_b64 in raw_keys.items():
            key_obj = {"key": key_b64}
            sig = self.account.sign(_canonical_json(key_obj))
            key_obj["signatures"] = {
                self.user_id: {
                    f"ed25519:{self.device_id}": sig,
                }
            }
            signed_keys[f"signed_curve25519:{key_id}"] = key_obj

        return signed_keys

    # -- Device tracking --

    def update_device_cache(self, query_response: dict) -> None:
        """Update the local device cache from a /keys/query response."""
        for user_id, devices in query_response.get("device_keys", {}).items():
            self._device_cache.setdefault(user_id, {})
            for device_id, device_data in devices.items():
                if device_id == self.device_id and user_id == self.user_id:
                    continue  # Skip our own device
                keys = device_data.get("keys", {})
                curve_key = keys.get(f"curve25519:{device_id}", "")
                ed_key = keys.get(f"ed25519:{device_id}", "")
                if curve_key and ed_key:
                    self._device_cache[user_id][device_id] = DeviceInfo(
                        user_id=user_id,
                        device_id=device_id,
                        curve25519_key=curve_key,
                        ed25519_key=ed_key,
                    )

    def get_devices_for_user(self, user_id: str) -> dict[str, DeviceInfo]:
        return self._device_cache.get(user_id, {})

    def get_all_devices_for_room_members(
        self, member_user_ids: list[str]
    ) -> list[DeviceInfo]:
        """Get all cached devices for room members (excluding ourselves)."""
        devices = []
        for uid in member_user_ids:
            for dev in self._device_cache.get(uid, {}).values():
                devices.append(dev)
        return devices

    # -- Olm session management --

    def create_olm_session(
        self, their_identity_key: str, their_one_time_key: str
    ) -> Session:
        """Create an outbound Olm session with a device."""
        session = self.account.create_outbound_session(
            their_identity_key, their_one_time_key
        )
        self._olm_sessions.setdefault(their_identity_key, []).append(session)
        return session

    def get_olm_session(self, their_identity_key: str) -> Session | None:
        """Get an existing Olm session for a device's identity key."""
        sessions = self._olm_sessions.get(their_identity_key, [])
        return sessions[0] if sessions else None

    def receive_olm_message(
        self,
        sender_key: str,
        message_type: int,
        ciphertext: bytes,
    ) -> str:
        """Decrypt an incoming Olm message."""
        msg = OlmMessage(
            message_type=OlmMessageType(message_type),
            ciphertext=ciphertext,
        )

        # Try existing sessions first
        for session in self._olm_sessions.get(sender_key, []):
            try:
                return session.decrypt(msg)
            except Exception:
                continue

        # If it's a pre-key message, create a new inbound session
        if message_type == OlmMessageType.PRE_KEY:
            session = self.account.create_inbound_session(
                ciphertext, their_identity_key=sender_key
            )
            plaintext = session.decrypt(msg)
            self._olm_sessions.setdefault(sender_key, []).insert(0, session)
            return plaintext

        raise ValueError("No Olm session can decrypt this message")

    # -- Megolm session management --

    def get_or_create_outbound_session(
        self, room_id: str
    ) -> OutboundGroupSession:
        """Get or create a Megolm outbound session for a room."""
        session = self._outbound_group_sessions.get(room_id)
        if session is None:
            session = OutboundGroupSession()
            self._outbound_group_sessions[room_id] = session
            self._session_shared[room_id] = set()
        return session

    def add_inbound_group_session(
        self,
        room_id: str,
        session_key: str,
        sender_key: str,
    ) -> None:
        """Store an inbound Megolm session received via to-device."""
        session = InboundGroupSession(session_key)
        self._inbound_group_sessions[(room_id, session.session_id)] = session
        logger.debug(
            "Added inbound group session %s for room %s",
            session.session_id, room_id,
        )

    # -- Encrypt / Decrypt --

    def encrypt_room_message(
        self, room_id: str, content: dict
    ) -> dict:
        """Encrypt a message for an E2EE room using Megolm.

        Returns the m.room.encrypted event content.
        """
        session = self.get_or_create_outbound_session(room_id)
        plaintext = json.dumps(content)
        ciphertext = session.encrypt(plaintext)

        return {
            "algorithm": "m.megolm.v1.aes-sha2",
            "sender_key": self.account.curve25519_key,
            "ciphertext": ciphertext,
            "session_id": session.session_id,
            "device_id": self.device_id,
        }

    def decrypt_room_event(self, event_content: dict) -> dict:
        """Decrypt an m.room.encrypted event.

        Returns the decrypted event content dict.
        """
        algorithm = event_content.get("algorithm", "")

        if algorithm == "m.megolm.v1.aes-sha2":
            return self._decrypt_megolm(event_content)
        elif algorithm == "m.olm.v1.curve25519-aes-sha2":
            return self._decrypt_olm(event_content)
        else:
            raise ValueError(f"Unsupported encryption algorithm: {algorithm}")

    def _decrypt_megolm(self, content: dict) -> dict:
        session_id = content["session_id"]
        ciphertext = content["ciphertext"]
        room_id = content.get("room_id", "")

        # Find inbound session — try with the room_id from the event
        session = self._inbound_group_sessions.get((room_id, session_id))

        if session is None:
            # Try all rooms with this session_id (fallback)
            for (rid, sid), sess in self._inbound_group_sessions.items():
                if sid == session_id:
                    session = sess
                    break

        if session is None:
            raise ValueError(
                f"No inbound group session for session_id={session_id}"
            )

        plaintext, index = session.decrypt(ciphertext)
        return json.loads(plaintext)

    def _decrypt_olm(self, content: dict) -> dict:
        sender_key = content["sender_key"]
        our_key = self.account.curve25519_key
        ciphertext_info = content.get("ciphertext", {}).get(our_key)

        if ciphertext_info is None:
            raise ValueError("Olm message not encrypted for our device")

        msg_type = ciphertext_info["type"]
        body = ciphertext_info["body"]
        ciphertext_bytes = _b64decode(body)

        plaintext = self.receive_olm_message(sender_key, msg_type, ciphertext_bytes)
        return json.loads(plaintext)

    # -- Session sharing helpers --

    def build_session_share_content(
        self, room_id: str, session: OutboundGroupSession
    ) -> dict:
        """Build the m.room_key to-device event content."""
        return {
            "algorithm": "m.megolm.v1.aes-sha2",
            "room_id": room_id,
            "session_id": session.session_id,
            "session_key": session.session_key,
            "chain_index": session.message_index,
        }

    def encrypt_for_device(
        self, device: DeviceInfo, plaintext_content: dict
    ) -> dict:
        """Encrypt a to-device event for a specific device using Olm."""
        session = self.get_olm_session(device.curve25519_key)
        if session is None:
            raise ValueError(
                f"No Olm session for {device.user_id}:{device.device_id}"
            )

        plaintext = json.dumps(plaintext_content)
        olm_msg = session.encrypt(plaintext)
        return {
            "algorithm": "m.olm.v1.curve25519-aes-sha2",
            "sender_key": self.account.curve25519_key,
            "ciphertext": {
                device.curve25519_key: {
                    "type": int(olm_msg.message_type),
                    "body": _b64encode(olm_msg.ciphertext),
                },
            },
        }

    def needs_session_share(self, room_id: str, device_key: str) -> bool:
        """Check if we need to share the room session with a device."""
        shared = self._session_shared.get(room_id, set())
        return device_key not in shared

    def mark_session_shared(self, room_id: str, device_key: str) -> None:
        """Mark that we've shared the room session with a device."""
        self._session_shared.setdefault(room_id, set()).add(device_key)


def _canonical_json(obj: dict) -> str:
    """Canonical JSON encoding for signing (sorted keys, no spaces)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))
