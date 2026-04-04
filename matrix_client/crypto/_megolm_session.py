"""Megolm group session: OutboundGroupSession and InboundGroupSession."""

from __future__ import annotations

from matrix_client.crypto._cipher import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    derive_megolm_keys,
    hmac_sha256,
    hmac_sha256_verify,
)
from matrix_client.crypto._keys import Ed25519Keypair, _b64decode, _b64encode
from matrix_client.crypto._megolm_ratchet import MegolmRatchet


class OutboundGroupSession:
    """Megolm outbound (sender) group session.

    Encrypts messages for a room. The session key must be shared with
    participants via Olm so they can create InboundGroupSessions.
    """

    def __init__(self) -> None:
        self._ratchet = MegolmRatchet.generate()
        self._signing_key = Ed25519Keypair.generate()

    @property
    def session_id(self) -> str:
        """Session ID derived from the Ed25519 signing key."""
        return _b64encode(self._signing_key.public_key)

    @property
    def message_index(self) -> int:
        return self._ratchet.counter

    @property
    def session_key(self) -> str:
        """Export the session key for sharing with participants.

        Format: base64(counter_bytes + ratchet_parts + signing_public_key)
        """
        counter_bytes = self._ratchet.counter.to_bytes(4, "big")
        parts_bytes = b"".join(self._ratchet.parts)
        signing_pub = self._signing_key.public_key
        return _b64encode(counter_bytes + parts_bytes + signing_pub)

    def encrypt(self, plaintext: str | bytes) -> str:
        """Encrypt a message. Returns base64-encoded ciphertext.

        The message format is:
          base64(counter(4) + ciphertext + mac(8) + signature(64))
        """
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")

        # Per Megolm spec: feed ratchet output (R0||R1||R2||R3) directly
        # to HKDF — no pre-hashing
        message_key = self._ratchet.message_key
        aes_key, hmac_key, iv = derive_megolm_keys(message_key)

        # Encrypt
        ciphertext = aes_cbc_encrypt(aes_key, iv, plaintext)

        # Build message: counter + ciphertext
        counter_bytes = self._ratchet.counter.to_bytes(4, "big")
        message_body = counter_bytes + ciphertext

        # MAC (8-byte truncated)
        mac = hmac_sha256(hmac_key, message_body)[:8]

        # Sign the whole thing (body + mac)
        signature = self._signing_key.sign(message_body + mac)

        # Advance ratchet for next message
        self._ratchet.advance()

        return _b64encode(message_body + mac + signature)


class InboundGroupSession:
    """Megolm inbound (receiver) group session.

    Created from a session key shared by the sender.
    """

    # Maximum ratchet advancement to prevent DoS (H2)
    MAX_ADVANCE = 2**20  # ~1 million messages

    def __init__(self, session_key: str) -> None:
        raw = _b64decode(session_key)
        if len(raw) < 4 + 128 + 32:
            raise ValueError("Invalid session key")

        counter = int.from_bytes(raw[:4], "big")
        parts = [raw[4 + i * 32 : 4 + (i + 1) * 32] for i in range(4)]
        signing_pub = raw[4 + 128 : 4 + 128 + 32]

        self._initial_ratchet = MegolmRatchet.from_parts(parts, counter)
        self._ratchet = self._initial_ratchet.copy()
        self._signing_public_key = signing_pub
        self._first_known_index = counter
        # C4: Track decrypted indices to prevent replay
        self._seen_indices: set[int] = set()

    @property
    def session_id(self) -> str:
        return _b64encode(self._signing_public_key)

    @property
    def first_known_index(self) -> int:
        return self._first_known_index

    def decrypt(self, ciphertext_b64: str) -> tuple[str, int]:
        """Decrypt a Megolm message.

        Returns (plaintext, message_index).
        """
        raw = _b64decode(ciphertext_b64)
        if len(raw) < 4 + 8 + 64:
            raise ValueError("Message too short")

        # Split: body + mac(8) + signature(64)
        signature = raw[-64:]
        mac = raw[-72:-64]
        message_body = raw[:-72]

        # Verify signature
        if not Ed25519Keypair.verify(
            self._signing_public_key, signature, message_body + mac
        ):
            raise ValueError("Signature verification failed")

        # Parse counter and ciphertext from body
        counter = int.from_bytes(message_body[:4], "big")
        ciphertext = message_body[4:]

        if counter < self._first_known_index:
            raise ValueError(
                f"Message index {counter} is before first known index "
                f"{self._first_known_index}"
            )

        # C4: Reject replayed messages
        if counter in self._seen_indices:
            raise ValueError(f"Message index {counter} already decrypted (replay)")

        # H2: Bound ratchet advancement to prevent DoS
        advance_needed = counter - self._initial_ratchet.counter
        if advance_needed > self.MAX_ADVANCE:
            raise ValueError(
                f"Message index {counter} too far ahead "
                f"(max advance: {self.MAX_ADVANCE})"
            )

        # Advance a copy of the ratchet to the right position
        ratchet = self._initial_ratchet.copy()
        ratchet.advance_to(counter)

        # Per Megolm spec: feed ratchet output directly to HKDF — no pre-hashing
        message_key = ratchet.message_key
        aes_key, hmac_key, iv = derive_megolm_keys(message_key)

        # Verify MAC (constant-time)
        if not hmac_sha256_verify(hmac_key, message_body, mac):
            raise ValueError("MAC verification failed")

        # Decrypt
        plaintext = aes_cbc_decrypt(aes_key, iv, ciphertext)
        self._seen_indices.add(counter)
        return plaintext.decode("utf-8"), counter

    def export_at(self, index: int) -> str:
        """Export the session at a given message index."""
        if index < self._first_known_index:
            raise ValueError(
                f"Cannot export at {index}, first known is {self._first_known_index}"
            )
        ratchet = self._initial_ratchet.copy()
        ratchet.advance_to(index)
        counter_bytes = index.to_bytes(4, "big")
        parts_bytes = b"".join(ratchet.parts)
        return _b64encode(counter_bytes + parts_bytes + self._signing_public_key)
