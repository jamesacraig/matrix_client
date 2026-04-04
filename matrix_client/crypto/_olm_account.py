"""Olm Account: manages identity keys and one-time key pool."""

from __future__ import annotations

from matrix_client.crypto._keys import Curve25519Keypair, Ed25519Keypair, _b64encode
from matrix_client.crypto._olm_session import Session
from matrix_client.crypto._olm_message import (
    OlmMessageType,
    decode_pre_key_message,
)


class Account:
    """An Olm account holding identity keys and a pool of one-time keys.

    API loosely compatible with vodozemac's Account.
    """

    MAX_ONE_TIME_KEYS = 100

    def __init__(self) -> None:
        self._identity_curve25519 = Curve25519Keypair.generate()
        self._identity_ed25519 = Ed25519Keypair.generate()
        self._one_time_keys: dict[str, Curve25519Keypair] = {}
        self._published_one_time_keys: dict[str, Curve25519Keypair] = {}
        self._fallback_key: Curve25519Keypair | None = None
        self._next_otk_id: int = 0

    # -- Identity keys --

    @property
    def identity_keys(self) -> dict[str, str]:
        return {
            "curve25519": self._identity_curve25519.public_key_base64,
            "ed25519": self._identity_ed25519.public_key_base64,
        }

    @property
    def curve25519_key(self) -> str:
        return self._identity_curve25519.public_key_base64

    @property
    def curve25519_key_bytes(self) -> bytes:
        return self._identity_curve25519.public_key

    @property
    def ed25519_key(self) -> str:
        return self._identity_ed25519.public_key_base64

    @property
    def ed25519_key_bytes(self) -> bytes:
        return self._identity_ed25519.public_key

    # -- Signing --

    def sign(self, message: str | bytes) -> str:
        """Sign a message with the Ed25519 identity key. Returns base64."""
        if isinstance(message, str):
            message = message.encode("utf-8")
        return self._identity_ed25519.sign_base64(message)

    # -- One-time keys --

    def generate_one_time_keys(self, count: int) -> None:
        """Generate a batch of one-time Curve25519 keys."""
        for _ in range(count):
            kp = Curve25519Keypair.generate()
            key_id = f"AAAAAA{self._next_otk_id}"
            self._next_otk_id += 1
            self._one_time_keys[key_id] = kp

    @property
    def one_time_keys(self) -> dict[str, dict[str, str]]:
        """Unpublished one-time keys in the format expected by /keys/upload."""
        curve_keys = {}
        for key_id, kp in self._one_time_keys.items():
            curve_keys[key_id] = kp.public_key_base64
        return {"curve25519": curve_keys}

    def mark_keys_as_published(self) -> None:
        """Mark current one-time keys as published."""
        self._published_one_time_keys.update(self._one_time_keys)
        self._one_time_keys.clear()

    @property
    def stored_one_time_key_count(self) -> int:
        return len(self._one_time_keys) + len(self._published_one_time_keys)

    @property
    def max_number_of_one_time_keys(self) -> int:
        return self.MAX_ONE_TIME_KEYS

    # -- Fallback key --

    def generate_fallback_key(self) -> None:
        self._fallback_key = Curve25519Keypair.generate()

    @property
    def fallback_key(self) -> dict[str, dict[str, str]] | None:
        if self._fallback_key is None:
            return None
        return {
            "curve25519": {
                "fallback": self._fallback_key.public_key_base64,
            }
        }

    # -- Session creation --

    def create_outbound_session(
        self,
        their_identity_key: str | bytes,
        their_one_time_key: str | bytes,
    ) -> Session:
        """Create an outbound Olm session (we are initiating)."""
        from matrix_client.crypto._keys import _b64decode

        if isinstance(their_identity_key, str):
            their_identity_key = _b64decode(their_identity_key)
        if isinstance(their_one_time_key, str):
            their_one_time_key = _b64decode(their_one_time_key)

        return Session.create_outbound(
            our_identity_key=self._identity_curve25519,
            their_identity_key=their_identity_key,
            their_one_time_key=their_one_time_key,
        )

    def create_inbound_session(
        self,
        pre_key_message: bytes,
        their_identity_key: str | bytes | None = None,
    ) -> Session:
        """Create an inbound Olm session from a pre-key message."""
        from matrix_client.crypto._keys import _b64decode

        if isinstance(their_identity_key, str):
            their_identity_key = _b64decode(their_identity_key)

        # Decode the pre-key message to find which one-time key was used
        one_time_key_pub, base_key, sender_identity, inner = (
            decode_pre_key_message(pre_key_message)
        )

        # Verify sender identity if provided
        if their_identity_key and sender_identity != their_identity_key:
            raise ValueError("Sender identity key mismatch")

        # Find the one-time key
        otk_keypair = self._find_one_time_key(one_time_key_pub)
        if otk_keypair is None:
            raise ValueError("Unknown one-time key")

        session = Session.create_inbound(
            our_identity_key=self._identity_curve25519,
            our_one_time_key=otk_keypair,
            their_identity_key=sender_identity,
            their_base_key=base_key,
            pre_key_message=pre_key_message,
        )

        # Remove the used one-time key
        self._remove_one_time_key(one_time_key_pub)

        return session

    def _find_one_time_key(self, public_key: bytes) -> Curve25519Keypair | None:
        """Find a one-time key by its public key bytes."""
        for kp in self._one_time_keys.values():
            if kp.public_key == public_key:
                return kp
        for kp in self._published_one_time_keys.values():
            if kp.public_key == public_key:
                return kp
        if self._fallback_key and self._fallback_key.public_key == public_key:
            return self._fallback_key
        return None

    def _remove_one_time_key(self, public_key: bytes) -> None:
        """Remove a used one-time key."""
        for key_id, kp in list(self._one_time_keys.items()):
            if kp.public_key == public_key:
                del self._one_time_keys[key_id]
                return
        for key_id, kp in list(self._published_one_time_keys.items()):
            if kp.public_key == public_key:
                del self._published_one_time_keys[key_id]
                return
        # Don't remove fallback key — it's reusable
