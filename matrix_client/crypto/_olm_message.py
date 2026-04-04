"""Olm message encoding/decoding.

Olm messages are encoded as a version byte followed by a protobuf-like
variable-length encoding. Two message types:

  Type 0 (PRE_KEY): Used to establish a new session.
    Contains: one_time_key, identity_key, base_key, message (type 1 payload)

  Type 1 (MESSAGE): Normal ratcheted message.
    Contains: ratchet_key, chain_index, ciphertext, mac (8 bytes)

The wire format uses a simplified tag-length-value encoding matching
the Olm spec's protobuf-style format.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum


class OlmMessageType(IntEnum):
    PRE_KEY = 0
    MESSAGE = 1


OLM_PROTOCOL_VERSION = 3


@dataclass
class OlmMessage:
    """An encrypted Olm message."""

    message_type: OlmMessageType
    ciphertext: bytes

    def to_bytes(self) -> bytes:
        return self.ciphertext

    @classmethod
    def from_bytes(cls, data: bytes) -> OlmMessage:
        if not data:
            raise ValueError("Empty message")
        # Pre-key messages start with the version byte of the inner message
        # but are wrapped differently; we distinguish by the type field
        # passed separately in the Matrix protocol
        return cls(message_type=OlmMessageType.MESSAGE, ciphertext=data)


# -- Protobuf-like varint encoding (Olm spec format) --

def _encode_varint(value: int) -> bytes:
    """Encode an integer as a protobuf-style varint."""
    result = bytearray()
    while value > 0x7F:
        result.append((value & 0x7F) | 0x80)
        value >>= 7
    result.append(value & 0x7F)
    return bytes(result)


def _decode_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Decode a varint, returning (value, new_offset).

    Limited to 10 bytes (64-bit value) to prevent memory exhaustion (M1).
    """
    result = 0
    shift = 0
    max_bytes = 10  # protobuf convention
    for _ in range(max_bytes):
        if offset >= len(data):
            raise ValueError("Truncated varint")
        byte = data[offset]
        result |= (byte & 0x7F) << shift
        offset += 1
        if not (byte & 0x80):
            return result, offset
        shift += 7
    raise ValueError("Varint too long")


def _encode_field(field_number: int, wire_type: int, data: bytes | int) -> bytes:
    """Encode a protobuf-style field."""
    tag = (field_number << 3) | wire_type
    if wire_type == 0:  # varint
        return _encode_varint(tag) + _encode_varint(data)
    elif wire_type == 2:  # length-delimited
        return _encode_varint(tag) + _encode_varint(len(data)) + data
    raise ValueError(f"Unknown wire type: {wire_type}")


def _decode_fields(data: bytes) -> dict[int, bytes | int]:
    """Decode all fields from a protobuf-like message."""
    fields = {}
    offset = 0
    while offset < len(data):
        tag, offset = _decode_varint(data, offset)
        field_number = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:  # varint
            value, offset = _decode_varint(data, offset)
            fields[field_number] = value
        elif wire_type == 2:  # length-delimited
            length, offset = _decode_varint(data, offset)
            if offset + length > len(data):
                raise ValueError("Truncated length-delimited field")
            fields[field_number] = data[offset : offset + length]
            offset += length
        else:
            raise ValueError(f"Unknown wire type: {wire_type}")
    return fields


# -- Olm message format --
# Normal message (type 1) fields:
#   Field 1 (bytes): ratchet_key (32 bytes Curve25519 public key)
#   Field 2 (varint): chain_index
#   Field 4 (bytes): ciphertext
# The MAC (8 bytes) is appended after the encoded message body.

def encode_olm_message(
    ratchet_key: bytes,
    chain_index: int,
    ciphertext: bytes,
    mac: bytes,
) -> bytes:
    """Encode a normal (type 1) Olm message."""
    body = bytes([OLM_PROTOCOL_VERSION])
    body += _encode_field(1, 2, ratchet_key)
    body += _encode_field(2, 0, chain_index)
    body += _encode_field(4, 2, ciphertext)
    return body + mac


def decode_olm_message(data: bytes) -> tuple[bytes, int, bytes, bytes]:
    """Decode a normal (type 1) Olm message.

    Returns (ratchet_key, chain_index, ciphertext, mac).
    The MAC is the last 8 bytes.
    """
    if len(data) < 10:
        raise ValueError("Message too short")

    mac = data[-8:]
    body = data[:-8]

    version = body[0]
    if version != OLM_PROTOCOL_VERSION:
        raise ValueError(f"Unsupported Olm version: {version}")

    fields = _decode_fields(body[1:])
    ratchet_key = fields.get(1, b"")
    chain_index = fields.get(2, 0)
    ciphertext = fields.get(4, b"")

    if not isinstance(ratchet_key, bytes) or len(ratchet_key) != 32:
        raise ValueError("Invalid ratchet key")
    if not isinstance(ciphertext, bytes):
        raise ValueError("Invalid ciphertext")

    return ratchet_key, chain_index, ciphertext, mac


# -- Pre-key message format --
# Field 1 (bytes): one_time_key (32 bytes)
# Field 2 (bytes): base_key (32 bytes, ephemeral key)
# Field 3 (bytes): identity_key (32 bytes, sender's Curve25519 identity key)
# Field 4 (bytes): message (encoded type-1 message)

def encode_pre_key_message(
    one_time_key: bytes,
    base_key: bytes,
    identity_key: bytes,
    message: bytes,
) -> bytes:
    """Encode a pre-key (type 0) Olm message."""
    body = bytes([OLM_PROTOCOL_VERSION])
    body += _encode_field(1, 2, one_time_key)
    body += _encode_field(2, 2, base_key)
    body += _encode_field(3, 2, identity_key)
    body += _encode_field(4, 2, message)
    return body


def decode_pre_key_message(
    data: bytes,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Decode a pre-key (type 0) Olm message.

    Returns (one_time_key, base_key, identity_key, inner_message).
    """
    if len(data) < 2:
        raise ValueError("Message too short")

    version = data[0]
    if version != OLM_PROTOCOL_VERSION:
        raise ValueError(f"Unsupported Olm version: {version}")

    fields = _decode_fields(data[1:])
    one_time_key = fields.get(1, b"")
    base_key = fields.get(2, b"")
    identity_key = fields.get(3, b"")
    message = fields.get(4, b"")

    for name, val in [
        ("one_time_key", one_time_key),
        ("base_key", base_key),
        ("identity_key", identity_key),
    ]:
        if not isinstance(val, bytes) or len(val) != 32:
            raise ValueError(f"Invalid {name}")
    if not isinstance(message, bytes):
        raise ValueError("Invalid inner message")

    return one_time_key, base_key, identity_key, message
