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
from matrix_client.crypto._olm_message import _encode_field, _decode_fields

# Megolm session key version byte (matches libolm/vodozemac)
_SESSION_KEY_VERSION = 2

# Megolm message version byte
_MESSAGE_VERSION = 3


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

        Format (matches libolm): base64(version(1) + counter(4) + ratchet(128)
                                       + ed25519_pub(32) + ed25519_sig(64))
        """
        payload = bytes([_SESSION_KEY_VERSION])
        payload += self._ratchet.counter.to_bytes(4, "big")
        payload += b"".join(self._ratchet.parts)
        payload += self._signing_key.public_key
        # Sign the payload (libolm signs the session key)
        signature = self._signing_key.sign(payload)
        return _b64encode(payload + signature)

    def encrypt(self, plaintext: str | bytes) -> str:
        """Encrypt a message. Returns base64-encoded ciphertext.

        Message format (protobuf, matches libolm):
          version(1) + [field 1: counter (varint), field 2: ciphertext (bytes)]
          + mac(8) + signature(64)
        """
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")

        # Per Megolm spec: feed ratchet output directly to HKDF
        message_key = self._ratchet.message_key
        aes_key, hmac_key, iv = derive_megolm_keys(message_key)

        # Encrypt
        ciphertext = aes_cbc_encrypt(aes_key, iv, plaintext)

        # Encode as protobuf (matches libolm/vodozemac wire format)
        body = bytes([_MESSAGE_VERSION])
        body += _encode_field(1, 0, self._ratchet.counter)  # counter as varint
        body += _encode_field(2, 2, ciphertext)  # ciphertext as bytes

        # MAC (8-byte truncated) over the body
        mac = hmac_sha256(hmac_key, body)[:8]

        # Sign (body + mac)
        signature = self._signing_key.sign(body + mac)

        # Advance ratchet for next message
        self._ratchet.advance()

        return _b64encode(body + mac + signature)


class InboundGroupSession:
    """Megolm inbound (receiver) group session.

    Created from a session key shared by the sender.
    """

    # Maximum ratchet advancement to prevent DoS
    MAX_ADVANCE = 2**20

    def __init__(self, session_key: str) -> None:
        raw = _b64decode(session_key)

        # Parse version byte
        if len(raw) < 1:
            raise ValueError("Invalid session key: empty")
        version = raw[0]

        if version == _SESSION_KEY_VERSION:
            # Standard format: version(1) + counter(4) + ratchet(128) + ed25519(32) + sig(64)
            expected = 1 + 4 + 128 + 32 + 64
            if len(raw) < expected:
                raise ValueError(f"Invalid session key: expected {expected} bytes, got {len(raw)}")
            counter = int.from_bytes(raw[1:5], "big")
            parts = [raw[5 + i * 32 : 5 + (i + 1) * 32] for i in range(4)]
            signing_pub = raw[133:165]
            signature = raw[165:229]
            # Verify the signature on the session key (if present)
            # Exported keys may have zero signatures
            payload = raw[:165]
            if signature != b"\x00" * 64:
                if not Ed25519Keypair.verify(signing_pub, signature, payload):
                    raise ValueError("Invalid session key signature")
        else:
            # Legacy format (our old format without version byte): counter(4) + ratchet(128) + ed25519(32)
            if len(raw) < 4 + 128 + 32:
                raise ValueError("Invalid session key")
            counter = int.from_bytes(raw[:4], "big")
            parts = [raw[4 + i * 32 : 4 + (i + 1) * 32] for i in range(4)]
            signing_pub = raw[4 + 128 : 4 + 128 + 32]

        self._initial_ratchet = MegolmRatchet.from_parts(parts, counter)
        self._ratchet = self._initial_ratchet.copy()
        self._signing_public_key = signing_pub
        self._first_known_index = counter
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
        if len(raw) < 1 + 8 + 64:
            raise ValueError("Message too short")

        # Split: body + mac(8) + signature(64)
        signature = raw[-64:]
        mac = raw[-72:-64]
        body = raw[:-72]

        # Verify signature over body + mac
        if not Ed25519Keypair.verify(
            self._signing_public_key, signature, body + mac
        ):
            raise ValueError("Signature verification failed")

        # Parse protobuf body
        version = body[0]
        if version != _MESSAGE_VERSION:
            raise ValueError(f"Unsupported message version: {version}")

        fields = _decode_fields(body[1:])
        counter = fields.get(1, 0)
        ciphertext = fields.get(2, b"")

        if not isinstance(counter, int):
            raise ValueError("Invalid counter field")
        if not isinstance(ciphertext, bytes):
            raise ValueError("Invalid ciphertext field")

        if counter < self._first_known_index:
            raise ValueError(
                f"Message index {counter} is before first known index "
                f"{self._first_known_index}"
            )

        # Reject replayed messages
        if counter in self._seen_indices:
            raise ValueError(f"Message index {counter} already decrypted (replay)")

        # Bound ratchet advancement to prevent DoS
        advance_needed = counter - self._initial_ratchet.counter
        if advance_needed > self.MAX_ADVANCE:
            raise ValueError(
                f"Message index {counter} too far ahead "
                f"(max advance: {self.MAX_ADVANCE})"
            )

        # Advance a copy of the ratchet to the right position
        ratchet = self._initial_ratchet.copy()
        ratchet.advance_to(counter)

        # Derive keys from ratchet output
        message_key = ratchet.message_key
        aes_key, hmac_key, iv = derive_megolm_keys(message_key)

        # Verify MAC (constant-time) over body
        if not hmac_sha256_verify(hmac_key, body, mac):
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
        payload = bytes([_SESSION_KEY_VERSION])
        payload += index.to_bytes(4, "big")
        payload += b"".join(ratchet.parts)
        payload += self._signing_public_key
        # We can't sign exports (we don't have the private key)
        # Use zero signature — consumers should verify via session_id
        payload += b"\x00" * 64
        return _b64encode(payload)
