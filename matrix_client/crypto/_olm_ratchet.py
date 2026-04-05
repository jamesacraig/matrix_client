"""Olm Double Ratchet implementation.

Implements the symmetric-key ratchet and DH ratchet as specified in the
Olm protocol. The ratchet produces message keys used for AES-256-CBC +
HMAC-SHA-256 encryption.

Key hierarchy:
  Root Key --[DH ratchet]--> new Root Key + Chain Key
  Chain Key --[chain ratchet]--> new Chain Key + Message Key
"""

from __future__ import annotations

from dataclasses import dataclass, field

from matrix_client.crypto._cipher import hkdf_derive, hmac_sha256
from matrix_client.crypto._keys import Curve25519Keypair, _b64decode, _b64encode


# HKDF info strings from the Olm spec
_RATCHET_INFO = b"OLM_RATCHET"

# Chain key derivation constants (from the Olm spec)
# Chain key advancement: HMAC-SHA-256(chain_key, "\x02")
# Message key derivation: HMAC-SHA-256(chain_key, "\x01")
_CHAIN_MESSAGE_SEED = b"\x01"
_CHAIN_ADVANCE_SEED = b"\x02"


@dataclass
class ChainState:
    """One side of the ratchet (sender or receiver chain)."""

    ratchet_key: bytes  # Curve25519 public key for this chain
    chain_key: bytes  # Current chain key (32 bytes)
    index: int = 0  # Message counter

    def copy(self) -> ChainState:
        return ChainState(
            ratchet_key=self.ratchet_key,
            chain_key=self.chain_key,
            index=self.index,
        )

    def to_dict(self) -> dict:
        return {
            "ratchet_key": _b64encode(self.ratchet_key),
            "chain_key": _b64encode(self.chain_key),
            "index": self.index,
        }

    @classmethod
    def from_dict(cls, data: dict) -> ChainState:
        return cls(
            ratchet_key=_b64decode(data["ratchet_key"]),
            chain_key=_b64decode(data["chain_key"]),
            index=data["index"],
        )


@dataclass
class RatchetState:
    """Full Double Ratchet state."""

    root_key: bytes  # 32-byte root key
    sending_chain: ChainState | None = None
    receiving_chain: ChainState | None = None
    # Our current DH ratchet keypair
    our_ratchet_key: Curve25519Keypair | None = None
    # Skipped message keys: {(ratchet_public_key, index): message_key}
    skipped_keys: dict[tuple[bytes, int], bytes] = field(default_factory=dict)
    # Max keys to skip in a single chain advancement
    max_skip: int = 100
    # H6: Max total skipped keys across all chains
    max_total_skipped: int = 1000

    def snapshot(self) -> _RatchetSnapshot:
        """Take a snapshot for rollback on MAC failure (N1 fix)."""
        return _RatchetSnapshot(
            root_key=self.root_key,
            sending_chain=self.sending_chain.copy() if self.sending_chain else None,
            receiving_chain=self.receiving_chain.copy() if self.receiving_chain else None,
            our_ratchet_key=self.our_ratchet_key,
            skipped_keys=dict(self.skipped_keys),
        )

    def restore(self, snap: _RatchetSnapshot) -> None:
        """Restore from a snapshot."""
        self.root_key = snap.root_key
        self.sending_chain = snap.sending_chain
        self.receiving_chain = snap.receiving_chain
        self.our_ratchet_key = snap.our_ratchet_key
        self.skipped_keys = snap.skipped_keys

    def to_dict(self) -> dict:
        skipped = [
            {
                "ratchet_key": _b64encode(rk),
                "index": idx,
                "message_key": _b64encode(mk),
            }
            for (rk, idx), mk in self.skipped_keys.items()
        ]
        return {
            "root_key": _b64encode(self.root_key),
            "sending_chain": self.sending_chain.to_dict() if self.sending_chain else None,
            "receiving_chain": self.receiving_chain.to_dict() if self.receiving_chain else None,
            "our_ratchet_key": (
                _b64encode(self.our_ratchet_key.private_key_bytes)
                if self.our_ratchet_key else None
            ),
            "skipped_keys": skipped,
        }

    @classmethod
    def from_dict(cls, data: dict) -> RatchetState:
        skipped = {}
        for entry in data.get("skipped_keys", []):
            key = (_b64decode(entry["ratchet_key"]), entry["index"])
            skipped[key] = _b64decode(entry["message_key"])
        rk_b64 = data.get("our_ratchet_key")
        return cls(
            root_key=_b64decode(data["root_key"]),
            sending_chain=(
                ChainState.from_dict(data["sending_chain"])
                if data.get("sending_chain") else None
            ),
            receiving_chain=(
                ChainState.from_dict(data["receiving_chain"])
                if data.get("receiving_chain") else None
            ),
            our_ratchet_key=(
                Curve25519Keypair.from_private_bytes(_b64decode(rk_b64))
                if rk_b64 else None
            ),
            skipped_keys=skipped,
        )


@dataclass
class _RatchetSnapshot:
    """Immutable snapshot of ratchet state for rollback."""

    root_key: bytes
    sending_chain: ChainState | None
    receiving_chain: ChainState | None
    our_ratchet_key: Curve25519Keypair | None
    skipped_keys: dict[tuple[bytes, int], bytes]


def advance_chain(chain_key: bytes) -> tuple[bytes, bytes]:
    """Advance the chain, returning (message_key, next_chain_key)."""
    message_key = hmac_sha256(chain_key, _CHAIN_MESSAGE_SEED)
    next_chain_key = hmac_sha256(chain_key, _CHAIN_ADVANCE_SEED)
    return message_key, next_chain_key


def advance_root(root_key: bytes, dh_output: bytes) -> tuple[bytes, bytes]:
    """Perform a DH ratchet step, returning (new_root_key, new_chain_key).

    Uses HKDF-SHA-256 with the current root key as salt and the DH shared
    secret as input key material. Derives 64 bytes: first 32 are the new
    root key, last 32 are the new chain key.
    """
    derived = hkdf_derive(
        input_key=dh_output,
        info=_RATCHET_INFO,
        length=64,
        salt=root_key,
    )
    new_root_key = derived[:32]
    new_chain_key = derived[32:64]
    return new_root_key, new_chain_key


def perform_dh_ratchet(
    state: RatchetState,
    their_ratchet_key: bytes,
) -> None:
    """Perform a full DH ratchet step (receive then send).

    Called when we receive a message with a new ratchet key from the
    other party. Updates the receiving chain, generates a new DH key,
    and updates the sending chain.

    F6: If our_ratchet_key is None (inbound session before first send),
    generate a fresh key for the receive DH step.
    """
    # Step 1: Update receiving chain
    if state.our_ratchet_key is None:
        # F6: No prior ratchet key (inbound session, never sent).
        # Generate one now so the DH ratchet can proceed.
        state.our_ratchet_key = Curve25519Keypair.generate()
    dh_output = state.our_ratchet_key.diffie_hellman(their_ratchet_key)
    state.root_key, new_chain_key = advance_root(state.root_key, dh_output)
    state.receiving_chain = ChainState(
        ratchet_key=their_ratchet_key,
        chain_key=new_chain_key,
    )

    # Step 2: Generate new DH key and update sending chain
    state.our_ratchet_key = Curve25519Keypair.generate()
    dh_output = state.our_ratchet_key.diffie_hellman(their_ratchet_key)
    state.root_key, new_chain_key = advance_root(state.root_key, dh_output)
    state.sending_chain = ChainState(
        ratchet_key=state.our_ratchet_key.public_key,
        chain_key=new_chain_key,
    )


def skip_message_keys(
    state: RatchetState,
    chain: ChainState,
    until_index: int,
) -> None:
    """Store skipped message keys for out-of-order decryption."""
    if until_index - chain.index > state.max_skip:
        raise ValueError(
            f"Too many skipped messages: {until_index - chain.index} "
            f"(max {state.max_skip})"
        )
    while chain.index < until_index:
        message_key, chain.chain_key = advance_chain(chain.chain_key)
        state.skipped_keys[(chain.ratchet_key, chain.index)] = message_key
        chain.index += 1

    # H6: Prune oldest skipped keys if total exceeds cap
    while len(state.skipped_keys) > state.max_total_skipped:
        oldest = next(iter(state.skipped_keys))
        del state.skipped_keys[oldest]


def encrypt_message(state: RatchetState, plaintext: bytes) -> tuple[bytes, int]:
    """Encrypt using the sending chain.

    Returns (message_key, chain_index) — the caller handles
    the actual AES encryption and message formatting.
    """
    if state.sending_chain is None:
        raise RuntimeError("No sending chain established")
    message_key, state.sending_chain.chain_key = advance_chain(
        state.sending_chain.chain_key
    )
    index = state.sending_chain.index
    state.sending_chain.index += 1
    return message_key, index


def decrypt_message(
    state: RatchetState,
    their_ratchet_key: bytes,
    chain_index: int,
) -> bytes:
    """Get the message key for decryption.

    Handles DH ratchet advancement if the ratchet key is new,
    and skipped message keys for out-of-order messages.
    """
    # Check skipped keys first
    skipped_key = state.skipped_keys.pop(
        (their_ratchet_key, chain_index), None
    )
    if skipped_key is not None:
        return skipped_key

    # Check if this is a new ratchet key
    if (
        state.receiving_chain is None
        or state.receiving_chain.ratchet_key != their_ratchet_key
    ):
        # Need to perform DH ratchet
        if state.receiving_chain is not None:
            # Any previously-skipped keys from the old chain are retained
            # in state.skipped_keys (keyed by ratchet_key + index).
            # We can't pre-compute future keys on the old chain because
            # we don't know how many messages were sent on it.
            pass
        perform_dh_ratchet(state, their_ratchet_key)

    # Skip ahead on the current receiving chain if needed
    if chain_index < state.receiving_chain.index:
        raise ValueError(
            f"Message index {chain_index} already decrypted "
            f"(current: {state.receiving_chain.index})"
        )

    skip_message_keys(state, state.receiving_chain, chain_index)

    # Now advance one more to get the message key
    message_key, state.receiving_chain.chain_key = advance_chain(
        state.receiving_chain.chain_key
    )
    state.receiving_chain.index += 1
    return message_key
