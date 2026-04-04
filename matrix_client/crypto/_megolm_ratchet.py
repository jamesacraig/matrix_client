"""Megolm group ratchet implementation.

The Megolm ratchet uses four 256-bit values (R0, R1, R2, R3) that form
a hierarchical hash chain. This allows efficient advancement by large
steps:

  R(i,j) = H(R(i,j-1))  where the rehashing schedule is:
  - R0 is rehashed every 2^24 steps
  - R1 is rehashed every 2^16 steps
  - R2 is rehashed every 2^8 steps
  - R3 is rehashed every step

When a higher-level part is rehashed, all lower parts are also reset
from it, which means the ratchet can advance by up to 2^24 steps in
at most ~1020 HMAC operations.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from matrix_client.crypto._cipher import hmac_sha256


# HMAC seeds for each ratchet part (from the Megolm spec)
_HASH_SEEDS = [
    b"\x00",  # R0
    b"\x01",  # R1
    b"\x02",  # R2
    b"\x03",  # R3
]

# Bit masks for when each part advances
# R0 advances when bits 0-23 are all zero (every 2^24)
# R1 advances when bits 0-15 are all zero (every 2^16)
# R2 advances when bits 0-7 are all zero (every 2^8)
# R3 advances every step
_ADVANCE_MASKS = [
    0x00FFFFFF,  # R0: low 24 bits
    0x0000FFFF,  # R1: low 16 bits
    0x000000FF,  # R2: low 8 bits
    0x00000000,  # R3: always (mask is 0, so counter & mask == 0 always)
]


@dataclass
class MegolmRatchet:
    """Four-part Megolm ratchet state."""

    parts: list[bytes]  # [R0, R1, R2, R3], each 32 bytes
    counter: int = 0

    @classmethod
    def generate(cls) -> MegolmRatchet:
        """Create a new ratchet with random initial state."""
        parts = [os.urandom(32) for _ in range(4)]
        return cls(parts=parts, counter=0)

    @classmethod
    def from_parts(cls, parts: list[bytes], counter: int) -> MegolmRatchet:
        if len(parts) != 4 or any(len(p) != 32 for p in parts):
            raise ValueError("Ratchet requires exactly 4 parts of 32 bytes each")
        return cls(parts=[bytes(p) for p in parts], counter=counter)

    def copy(self) -> MegolmRatchet:
        return MegolmRatchet(
            parts=[bytes(p) for p in self.parts],
            counter=self.counter,
        )

    @property
    def message_key(self) -> bytes:
        """Derive the current message key by concatenating all parts."""
        return b"".join(self.parts)

    def advance(self) -> None:
        """Advance the ratchet by one step."""
        self._advance_to(self.counter + 1)

    def advance_to(self, target: int) -> None:
        """Advance the ratchet to a specific counter value.

        Uses the hierarchical structure to skip efficiently.
        """
        if target < self.counter:
            raise ValueError(
                f"Cannot rewind: current={self.counter}, target={target}"
            )
        if target == self.counter:
            return
        self._advance_to(target)

    def _advance_to(self, target: int) -> None:
        """Internal: advance to target counter, using hierarchical skipping."""
        while self.counter < target:
            # Find the highest-level part that needs to advance at this step.
            # We process from high (R0) to low (R3). When a higher part
            # advances, it resets all lower parts.
            for i in range(4):
                if i == 3 or (self.counter + 1) & _ADVANCE_MASKS[i] == 0:
                    # This is the highest level that advances here.
                    # Hash this part and reset all parts below it.
                    self.parts[i] = hmac_sha256(self.parts[i], _HASH_SEEDS[i])
                    for j in range(i + 1, 4):
                        self.parts[j] = hmac_sha256(self.parts[i], _HASH_SEEDS[j])
                    break
            self.counter += 1

    def export(self) -> tuple[list[bytes], int]:
        """Export the current ratchet state."""
        return [bytes(p) for p in self.parts], self.counter
