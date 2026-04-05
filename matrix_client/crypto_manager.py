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
import time
from dataclasses import dataclass, field

from matrix_client.crypto._keys import Ed25519Keypair, _b64decode, _b64encode
from matrix_client.crypto.cross_signing import CrossSigningKeys, TrustStore
from matrix_client.crypto._olm_account import Account
from matrix_client.crypto._olm_session import Session
from matrix_client.crypto._olm_message import OlmMessage, OlmMessageType
from matrix_client.crypto._megolm_session import (
    InboundGroupSession,
    OutboundGroupSession,
)

logger = logging.getLogger(__name__)

# N8: Megolm session rotation policy
_MEGOLM_MAX_MESSAGES = 100
_MEGOLM_MAX_AGE_SECS = 7 * 24 * 3600  # 1 week


@dataclass
class DeviceInfo:
    """Cached information about another user's device."""

    user_id: str
    device_id: str
    curve25519_key: str
    ed25519_key: str


@dataclass
class _MegolmSessionState:
    """Tracks an outbound Megolm session with rotation metadata."""

    session: OutboundGroupSession
    created_at: float = field(default_factory=time.monotonic)
    initial_index: int = 0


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

        # Cross-signing keys and trust tracking
        self.cross_signing: CrossSigningKeys | None = None
        self.trust_store = TrustStore()

        # Olm sessions: {curve25519_key: [Session, ...]}
        self._olm_sessions: dict[str, list[Session]] = {}

        # Outbound Megolm sessions: {room_id: _MegolmSessionState}
        self._outbound_group_sessions: dict[str, _MegolmSessionState] = {}

        # Inbound Megolm sessions: {(room_id, session_id): (InboundGroupSession, sender_key)}
        self._inbound_group_sessions: dict[
            tuple[str, str], tuple[InboundGroupSession, str]
        ] = {}

        # Device info cache: {user_id: {device_id: DeviceInfo}}
        self._device_cache: dict[str, dict[str, DeviceInfo]] = {}

        # Track which rooms have had their session shared
        self._session_shared: dict[str, set[str]] = {}  # room_id -> {device_keys}

    # -- Device key management --

    def get_device_keys_payload(self) -> dict:
        """Build the device_keys object for /keys/upload."""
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
        """Update the local device cache from a /keys/query response.

        N2: Verifies Ed25519 signatures on device keys before trusting them.
        """
        for user_id, devices in query_response.get("device_keys", {}).items():
            self._device_cache.setdefault(user_id, {})
            for device_id, device_data in devices.items():
                if device_id == self.device_id and user_id == self.user_id:
                    continue  # Skip our own device
                keys = device_data.get("keys", {})
                curve_key = keys.get(f"curve25519:{device_id}", "")
                ed_key = keys.get(f"ed25519:{device_id}", "")
                if not curve_key or not ed_key:
                    continue

                # N2: Verify the Ed25519 signature on the device keys
                if not _verify_device_signature(
                    user_id, device_id, ed_key, device_data
                ):
                    logger.warning(
                        "Rejecting device %s:%s — invalid signature",
                        user_id, device_id,
                    )
                    continue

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
        """Decrypt an incoming Olm message.

        N5: Uses narrow exception handling. N1 fix in Session.decrypt()
        ensures ratchet state is not corrupted on failure.
        """
        msg = OlmMessage(
            message_type=OlmMessageType(message_type),
            ciphertext=ciphertext,
        )

        # Try existing sessions first
        for session in self._olm_sessions.get(sender_key, []):
            try:
                return session.decrypt(msg)
            except ValueError:
                # N5: Only catch ValueError (MAC/decode failures),
                # not broad Exception. N1 fix ensures ratchet rollback.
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
        """Get or create a Megolm outbound session for a room.

        N8: Rotates session if it exceeds message count or age limits.
        """
        state = self._outbound_group_sessions.get(room_id)
        if state is not None:
            messages_sent = state.session.message_index - state.initial_index
            age = time.monotonic() - state.created_at
            if messages_sent >= _MEGOLM_MAX_MESSAGES or age >= _MEGOLM_MAX_AGE_SECS:
                logger.info(
                    "Rotating Megolm session for %s (msgs=%d, age=%.0fs)",
                    room_id, messages_sent, age,
                )
                state = None

        if state is None:
            session = OutboundGroupSession()
            state = _MegolmSessionState(
                session=session,
                initial_index=session.message_index,
            )
            self._outbound_group_sessions[room_id] = state
            self._session_shared[room_id] = set()

            # Store an inbound copy so we can decrypt our own messages
            # when they come back in the sync
            self.add_inbound_group_session(
                room_id, session.session_key, self.account.curve25519_key
            )

        return state.session

    def add_inbound_group_session(
        self,
        room_id: str,
        session_key: str,
        sender_key: str,
    ) -> None:
        """Store an inbound Megolm session received via to-device.

        Only replaces an existing session if the new one has an earlier
        first_known_index (can decrypt more messages).
        """
        session = InboundGroupSession(session_key)
        key = (room_id, session.session_id)
        existing = self._inbound_group_sessions.get(key)
        if existing:
            existing_session, _ = existing
            if existing_session.first_known_index <= session.first_known_index:
                # Keep the existing session — it can decrypt more messages
                logger.debug(
                    "Keeping existing session %s (index %d <= %d)",
                    session.session_id[:20],
                    existing_session.first_known_index,
                    session.first_known_index,
                )
                return
        self._inbound_group_sessions[key] = (
            session, sender_key
        )
        logger.debug(
            "Added inbound group session %s for room %s from %s",
            session.session_id, room_id, sender_key,
        )

    # -- Encrypt / Decrypt --

    def encrypt_room_message(
        self, room_id: str, content: dict, event_type: str = "m.room.message"
    ) -> dict:
        """Encrypt a message for an E2EE room using Megolm.

        H4: Per Matrix spec, the encrypted plaintext includes room_id and
        type so the receiver can verify them against the event metadata.
        Returns the m.room.encrypted event content.
        """
        session = self.get_or_create_outbound_session(room_id)
        # Megolm plaintext: type + room_id + content (matching Element's format)
        plaintext_obj = {
            "type": event_type,
            "room_id": room_id,
            "content": content,
        }
        plaintext = json.dumps(plaintext_obj)
        ciphertext = session.encrypt(plaintext)

        return {
            "algorithm": "m.megolm.v1.aes-sha2",
            "sender_key": self.account.curve25519_key,
            "ciphertext": ciphertext,
            "session_id": session.session_id,
            "device_id": self.device_id,
        }

    def decrypt_room_event(
        self, event_content: dict, expected_room_id: str = ""
    ) -> dict:
        """Decrypt an m.room.encrypted event.

        Returns the decrypted event content dict.
        """
        algorithm = event_content.get("algorithm", "")

        if algorithm == "m.megolm.v1.aes-sha2":
            return self._decrypt_megolm(event_content, expected_room_id)
        elif algorithm == "m.olm.v1.curve25519-aes-sha2":
            return self._decrypt_olm(event_content)
        else:
            raise ValueError(f"Unsupported encryption algorithm: {algorithm}")

    def _decrypt_megolm(self, content: dict, expected_room_id: str) -> dict:
        session_id = content["session_id"]
        ciphertext = content["ciphertext"]
        sender_key = content.get("sender_key", "")
        room_id = content.get("room_id", expected_room_id)

        # Find inbound session — must match room_id (N3: no cross-room fallback)
        entry = self._inbound_group_sessions.get((room_id, session_id))

        if entry is None:
            raise ValueError(
                f"No inbound group session for session_id={session_id} "
                f"in room={room_id}"
            )

        session, stored_sender_key = entry

        # N3: Validate sender_key matches the key that shared the session
        if sender_key and stored_sender_key and sender_key != stored_sender_key:
            raise ValueError(
                f"sender_key mismatch: event has {sender_key}, "
                f"session was shared by {stored_sender_key}"
            )

        plaintext, index = session.decrypt(ciphertext)
        decrypted = json.loads(plaintext)

        # N3: Validate room_id in decrypted content matches event room
        decrypted_room = decrypted.get("room_id", "")
        if decrypted_room and expected_room_id and decrypted_room != expected_room_id:
            raise ValueError(
                f"Decrypted room_id {decrypted_room} doesn't match "
                f"event room {expected_room_id}"
            )

        return decrypted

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

    # -- Trust --

    def is_device_verified(self, user_id: str, device_id: str) -> bool:
        return self.trust_store.is_device_verified(user_id, device_id)

    def is_user_verified(self, user_id: str) -> bool:
        return self.trust_store.is_user_verified(user_id)

    def setup_cross_signing(self) -> CrossSigningKeys:
        """Generate cross-signing keys if not already set."""
        if self.cross_signing is None:
            self.cross_signing = CrossSigningKeys()
        return self.cross_signing


def _canonical_json(obj: dict) -> str:
    """Canonical JSON encoding for signing.

    N12: Strips 'signatures' and 'unsigned' fields per Matrix spec.
    """
    stripped = {k: v for k, v in obj.items() if k not in ("signatures", "unsigned")}
    return json.dumps(stripped, sort_keys=True, separators=(",", ":"))


def _verify_device_signature(
    user_id: str, device_id: str, ed25519_key_b64: str, device_data: dict
) -> bool:
    """N2: Verify the Ed25519 signature on a device key object.

    Returns True if the signature is valid, False otherwise.
    """
    signatures = device_data.get("signatures", {})
    user_sigs = signatures.get(user_id, {})
    sig_b64 = user_sigs.get(f"ed25519:{device_id}", "")

    if not sig_b64:
        return False

    try:
        ed_key_bytes = _b64decode(ed25519_key_b64)
        sig_bytes = _b64decode(sig_b64)
        # Canonical JSON of the object without signatures/unsigned
        check_json = _canonical_json(device_data)
        return Ed25519Keypair.verify(ed_key_bytes, sig_bytes, check_json.encode("utf-8"))
    except Exception:
        return False
