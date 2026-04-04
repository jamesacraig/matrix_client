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

# The number of bits that each part covers
# R0: bits 24-31 (advances when low 24 bits are 0)
# R1: bits 16-23 (advances when low 16 bits are 0)
# R2: bits 8-15  (advances when low 8 bits are 0)
# R3: bits 0-7   (advances every step)
_PART_BITS = [24, 16, 8, 0]
_PART_MASKS = [0x00FFFFFF, 0x0000FFFF, 0x000000FF, 0x00000000]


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
        self._advance_single()

    def advance_to(self, target: int) -> None:
        """Advance the ratchet to a specific counter value.

        Uses the hierarchical structure to skip efficiently.
        Worst case is ~1020 HMAC operations regardless of gap size.
        """
        if target < self.counter:
            raise ValueError(
                f"Cannot rewind: current={self.counter}, target={target}"
            )
        if target == self.counter:
            return
        self._advance_to_efficient(target)

    def _advance_single(self) -> None:
        """Advance by exactly one step."""
        next_counter = self.counter + 1
        # Find the highest-level part that triggers at this step
        for i in range(4):
            if i == 3 or next_counter & _PART_MASKS[i] == 0:
                self.parts[i] = hmac_sha256(self.parts[i], _HASH_SEEDS[i])
                for j in range(i + 1, 4):
                    self.parts[j] = hmac_sha256(self.parts[i], _HASH_SEEDS[j])
                break
        self.counter = next_counter

    def _advance_to_efficient(self, target: int) -> None:
        """Efficient skip-ahead using hierarchical reseeding.

        For each part level (R0 through R3), we check if advancing that
        part would bring us closer to the target without overshooting.
        By working from the highest level down, we can skip large ranges
        with a single HMAC at each level.
        """
        while self.counter < target:
            # Find the highest-level part we can safely advance.
            # Advancing part i jumps by the amount needed to reach
            # the next boundary for that part.
            advanced = False
            for i in range(4):
                # How many steps would advancing part i skip?
                if i < 3:
                    step_size = 1 << _PART_BITS[i]
                    # Where is the next boundary for part i?
                    next_boundary = ((self.counter >> _PART_BITS[i]) + 1) << _PART_BITS[i]
                    if next_boundary <= target:
                        # We can advance to this boundary by stepping
                        # through the levels below
                        # But first check: are we aligned for this part?
                        if self.counter & _PART_MASKS[i] == 0:
                            # We're at a boundary for part i.
                            # Advancing part i jumps by step_size.
                            if self.counter + step_size <= target:
                                self.parts[i] = hmac_sha256(
                                    self.parts[i], _HASH_SEEDS[i]
                                )
                                for j in range(i + 1, 4):
                                    self.parts[j] = hmac_sha256(
                                        self.parts[i], _HASH_SEEDS[j]
                                    )
                                self.counter += step_size
                                advanced = True
                                break

            if not advanced:
                # No large skip possible — advance one step
                self._advance_single()

    def export(self) -> tuple[list[bytes], int]:
        """Export the current ratchet state."""
        return [bytes(p) for p in self.parts], self.counter
