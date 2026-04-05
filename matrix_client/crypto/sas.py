"""SAS (Short Authentication String) verification protocol.

Implements the m.sas.v1 key verification flow over to-device messages.
Both parties perform an ECDH exchange, derive a SAS, and compare emoji.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from enum import Enum, auto

from matrix_client.crypto._cipher import hkdf_derive, hmac_sha256
from matrix_client.crypto._keys import Curve25519Keypair, _b64decode, _b64encode

logger = logging.getLogger(__name__)

# The 64 SAS emoji per the Matrix spec
SAS_EMOJI = [
    ("🐶", "Dog"), ("🐱", "Cat"), ("🦁", "Lion"), ("🐎", "Horse"),
    ("🦄", "Unicorn"), ("🐷", "Pig"), ("🐘", "Elephant"), ("🐰", "Rabbit"),
    ("🐼", "Panda"), ("🐔", "Rooster"), ("🐧", "Penguin"), ("🐢", "Turtle"),
    ("🐟", "Fish"), ("🐙", "Octopus"), ("🦋", "Butterfly"), ("🌷", "Flower"),
    ("🌳", "Tree"), ("🌵", "Cactus"), ("🍄", "Mushroom"), ("🌏", "Globe"),
    ("🌙", "Moon"), ("☁️", "Cloud"), ("🔥", "Fire"), ("🍌", "Banana"),
    ("🍎", "Apple"), ("🍓", "Strawberry"), ("🌽", "Corn"), ("🍕", "Pizza"),
    ("🎂", "Cake"), ("❤️", "Heart"), ("😀", "Smiley"), ("🤖", "Robot"),
    ("🎩", "Hat"), ("👓", "Glasses"), ("🔧", "Spanner"), ("🎅", "Santa"),
    ("👍", "Thumbs Up"), ("☂️", "Umbrella"), ("⌛", "Hourglass"), ("⏰", "Clock"),
    ("🎁", "Gift"), ("💡", "Light Bulb"), ("📕", "Book"), ("✏️", "Pencil"),
    ("📎", "Paperclip"), ("✂️", "Scissors"), ("🔒", "Lock"), ("🔑", "Key"),
    ("🔨", "Hammer"), ("☎️", "Telephone"), ("🏁", "Flag"), ("🚂", "Train"),
    ("🚲", "Bicycle"), ("✈️", "Aeroplane"), ("🚀", "Rocket"), ("🏆", "Trophy"),
    ("⚽", "Ball"), ("🎸", "Guitar"), ("🎺", "Trumpet"), ("🔔", "Bell"),
    ("⚓", "Anchor"), ("🎧", "Headphones"), ("📁", "Folder"), ("📌", "Pin"),
]


class SASState(Enum):
    """State of a SAS verification transaction."""
    INITIATED = auto()      # We sent request/start
    STARTED = auto()        # We received start or sent accept
    ACCEPTED = auto()       # Accept exchanged, waiting for key
    KEY_EXCHANGED = auto()  # Keys exchanged, showing emoji
    CONFIRMED = auto()      # User confirmed emoji match
    DONE = auto()           # Verification complete
    CANCELLED = auto()      # Verification cancelled


class SASVerification:
    """A single SAS verification transaction.

    Manages the state machine for one verification exchange.
    """

    def __init__(
        self,
        transaction_id: str,
        our_user_id: str,
        our_device_id: str,
        their_user_id: str,
        their_device_id: str,
        our_ed25519_key: str,
        our_curve25519_key: str,
        is_initiator: bool = True,
    ) -> None:
        self.transaction_id = transaction_id
        self.our_user_id = our_user_id
        self.our_device_id = our_device_id
        self.their_user_id = their_user_id
        self.their_device_id = their_device_id
        self.our_ed25519_key = our_ed25519_key
        self.our_curve25519_key = our_curve25519_key
        self.is_initiator = is_initiator
        self.state = SASState.INITIATED
        self._created_at = __import__("time").monotonic()

        # Ephemeral ECDH key for this verification
        self._ecdh_key = Curve25519Keypair.generate()
        self._their_ecdh_key: bytes | None = None
        self._shared_secret: bytes | None = None
        self._commitment: str | None = None
        self._sas_bytes: bytes | None = None

        # The start message content (needed for MAC computation)
        self._start_content: dict | None = None

    @property
    def emoji(self) -> list[tuple[str, str]] | None:
        """Get the 7 SAS emoji, or None if not yet computed."""
        if self._sas_bytes is None:
            return None
        return _sas_to_emoji(self._sas_bytes)

    # -- Message builders --

    def build_request(self) -> dict:
        """Build m.key.verification.request content."""
        return {
            "from_device": self.our_device_id,
            "methods": ["m.sas.v1"],
            "transaction_id": self.transaction_id,
        }

    def build_start(self) -> dict:
        """Build m.key.verification.start content."""
        content = {
            "from_device": self.our_device_id,
            "method": "m.sas.v1",
            "transaction_id": self.transaction_id,
            "key_agreement_protocols": ["curve25519-hkdf-sha256"],
            "hashes": ["sha256"],
            "message_authentication_codes": ["hkdf-hmac-sha256.v2"],
            "short_authentication_string": ["emoji", "decimal"],
        }
        self._start_content = content
        self.state = SASState.STARTED
        return content

    def build_accept(self, start_content: dict) -> dict:
        """Build m.key.verification.accept in response to their start."""
        self._start_content = start_content

        # Commitment: SHA-256(our_ecdh_pubkey || canonical_json(start))
        canonical_start = json.dumps(
            start_content, sort_keys=True, separators=(",", ":")
        )
        commitment_input = (
            _b64encode(self._ecdh_key.public_key) + canonical_start
        )
        commitment = _b64encode(
            hashlib.sha256(commitment_input.encode("utf-8")).digest()
        )

        self.state = SASState.ACCEPTED
        return {
            "transaction_id": self.transaction_id,
            "key_agreement_protocol": "curve25519-hkdf-sha256",
            "hash": "sha256",
            "message_authentication_code": "hkdf-hmac-sha256.v2",
            "short_authentication_string": ["emoji", "decimal"],
            "commitment": commitment,
        }

    def build_key(self) -> dict:
        """Build m.key.verification.key content."""
        if self.state not in (SASState.STARTED, SASState.ACCEPTED):
            raise RuntimeError(f"Cannot build key in state {self.state}")
        return {
            "transaction_id": self.transaction_id,
            "key": _b64encode(self._ecdh_key.public_key),
        }

    def receive_key(self, content: dict) -> None:
        """Process their m.key.verification.key message.

        H4: If we are the initiator, verify the commitment from the
        accept message matches SHA-256(their_key || canonical_json(start)).
        """
        if self.state not in (SASState.STARTED, SASState.ACCEPTED):
            raise RuntimeError(f"Cannot receive key in state {self.state}")
        their_key_b64 = content["key"]
        self._their_ecdh_key = _b64decode(their_key_b64)

        # H4: Verify commitment (initiator only)
        if self.is_initiator and self._commitment and self._start_content:
            canonical_start = json.dumps(
                self._start_content, sort_keys=True, separators=(",", ":")
            )
            commitment_input = their_key_b64 + canonical_start
            expected = _b64encode(
                hashlib.sha256(commitment_input.encode("utf-8")).digest()
            )
            if expected != self._commitment:
                raise ValueError(
                    "SAS commitment mismatch — possible MITM attack"
                )

        # Perform ECDH
        self._shared_secret = self._ecdh_key.diffie_hellman(self._their_ecdh_key)

        # Derive SAS bytes using HKDF
        # Info: "MATRIX_KEY_VERIFICATION_SAS|{our_id}|{our_device}|{our_ecdh}|
        #        {their_id}|{their_device}|{their_ecdh}|{transaction_id}"
        if self.is_initiator:
            info = (
                f"MATRIX_KEY_VERIFICATION_SAS"
                f"|{self.our_user_id}|{self.our_device_id}"
                f"|{_b64encode(self._ecdh_key.public_key)}"
                f"|{self.their_user_id}|{self.their_device_id}"
                f"|{their_key_b64}"
                f"|{self.transaction_id}"
            )
        else:
            info = (
                f"MATRIX_KEY_VERIFICATION_SAS"
                f"|{self.their_user_id}|{self.their_device_id}"
                f"|{their_key_b64}"
                f"|{self.our_user_id}|{self.our_device_id}"
                f"|{_b64encode(self._ecdh_key.public_key)}"
                f"|{self.transaction_id}"
            )

        self._sas_bytes = hkdf_derive(
            self._shared_secret,
            info=info.encode("utf-8"),
            length=6,
        )
        self.state = SASState.KEY_EXCHANGED

    def build_mac(self) -> dict:
        """Build m.key.verification.mac content."""
        if self.state != SASState.KEY_EXCHANGED:
            raise RuntimeError(f"Cannot build MAC in state {self.state}")
        # MAC info base
        base_info = (
            f"MATRIX_KEY_VERIFICATION_MAC"
            f"|{self.our_user_id}|{self.our_device_id}"
            f"|{self.their_user_id}|{self.their_device_id}"
            f"|{self.transaction_id}"
        )

        # MAC our ed25519 key
        key_id = f"ed25519:{self.our_device_id}"
        key_mac = _b64encode(hkdf_derive(
            self._shared_secret,
            info=f"{base_info}|{key_id}".encode("utf-8"),
            length=32,
        ))

        # MAC the key list
        keys_mac = _b64encode(hkdf_derive(
            self._shared_secret,
            info=f"{base_info}|KEY_IDS".encode("utf-8"),
            length=32,
        ))

        self.state = SASState.CONFIRMED
        return {
            "transaction_id": self.transaction_id,
            "mac": {key_id: key_mac},
            "keys": keys_mac,
        }

    def verify_mac(self, content: dict) -> bool:
        """Verify their m.key.verification.mac message."""
        base_info = (
            f"MATRIX_KEY_VERIFICATION_MAC"
            f"|{self.their_user_id}|{self.their_device_id}"
            f"|{self.our_user_id}|{self.our_device_id}"
            f"|{self.transaction_id}"
        )

        # Verify each key MAC
        for key_id, mac_b64 in content.get("mac", {}).items():
            expected = _b64encode(hkdf_derive(
                self._shared_secret,
                info=f"{base_info}|{key_id}".encode("utf-8"),
                length=32,
            ))
            if mac_b64 != expected:
                logger.warning("MAC mismatch for %s", key_id)
                return False

        self.state = SASState.DONE
        return True

    def build_done(self) -> dict:
        """Build m.key.verification.done content."""
        return {"transaction_id": self.transaction_id}

    @staticmethod
    def build_cancel(transaction_id: str, code: str, reason: str) -> dict:
        """Build m.key.verification.cancel content."""
        return {
            "transaction_id": transaction_id,
            "code": code,
            "reason": reason,
        }


def _sas_to_emoji(sas_bytes: bytes) -> list[tuple[str, str]]:
    """Convert 6 SAS bytes (48 bits) to 7 emoji (6 bits each, top 42 bits).

    The top 42 bits of the 48-bit value are used.
    Matches vodozemac: shifts 42, 36, 30, 24, 18, 12, 6.
    """
    num = int.from_bytes(sas_bytes, "big")
    emoji = []
    for i in range(7):
        shift = 42 - i * 6
        index = (num >> shift) & 0x3F
        emoji.append(SAS_EMOJI[index])
    return emoji
