"""Olm Session: encrypts and decrypts messages using the Double Ratchet."""

from __future__ import annotations

import hashlib

from matrix_client.crypto._cipher import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    derive_olm_message_keys,
    hkdf_derive,
    hmac_sha256,
    hmac_sha256_verify,
)
from matrix_client.crypto._keys import Curve25519Keypair, _b64encode
from matrix_client.crypto._olm_message import (
    OlmMessage,
    OlmMessageType,
    decode_olm_message,
    decode_pre_key_message,
    encode_olm_message,
    encode_pre_key_message,
)
from matrix_client.crypto._olm_ratchet import (
    ChainState,
    RatchetState,
    advance_chain,
    advance_root,
    decrypt_message,
    encrypt_message,
)


# HKDF info for initial shared secret derivation (salt=0, per spec)
_INIT_INFO = b"OLM_ROOT"


class Session:
    """An Olm session for 1:1 encrypted communication.

    Sessions are created via Account.create_outbound_session() or
    Account.create_inbound_session(), not directly.
    """

    def __init__(
        self,
        ratchet: RatchetState,
        is_outbound: bool,
        session_id: str = "",
    ) -> None:
        self._ratchet = ratchet
        self._is_outbound = is_outbound
        self._has_received = False
        self._session_id = session_id
        # Pre-key message fields (only for outbound before first message)
        self._base_key: bytes | None = None
        self._their_one_time_key: bytes | None = None
        self._our_identity_key: bytes | None = None

    @property
    def session_id(self) -> str:
        """Stable session ID set at creation time."""
        return self._session_id

    @property
    def has_received_message(self) -> bool:
        return self._has_received

    def to_dict(self) -> dict:
        """Serialize session state for persistence."""
        from matrix_client.crypto._keys import _b64encode
        result = {
            "ratchet": self._ratchet.to_dict(),
            "is_outbound": self._is_outbound,
            "has_received": self._has_received,
            "session_id": self._session_id,
        }
        if self._base_key:
            result["base_key"] = _b64encode(self._base_key)
        if self._their_one_time_key:
            result["their_one_time_key"] = _b64encode(self._their_one_time_key)
        if self._our_identity_key:
            result["our_identity_key"] = _b64encode(self._our_identity_key)
        return result

    @classmethod
    def from_dict(cls, data: dict) -> Session:
        """Restore session from serialized state."""
        from matrix_client.crypto._keys import _b64decode
        ratchet = RatchetState.from_dict(data["ratchet"])
        session = cls(
            ratchet=ratchet,
            is_outbound=data["is_outbound"],
            session_id=data.get("session_id", ""),
        )
        session._has_received = data.get("has_received", False)
        if "base_key" in data:
            session._base_key = _b64decode(data["base_key"])
        if "their_one_time_key" in data:
            session._their_one_time_key = _b64decode(data["their_one_time_key"])
        if "our_identity_key" in data:
            session._our_identity_key = _b64decode(data["our_identity_key"])
        return session

    @classmethod
    def create_outbound(
        cls,
        our_identity_key: Curve25519Keypair,
        their_identity_key: bytes,
        their_one_time_key: bytes,
    ) -> Session:
        """Create an outbound session (we are the initiator).

        Per Olm spec:
          1. Triple DH → shared secret S
          2. HKDF(S, "", "OLM_ROOT", 64) → R_0 + C_{0,0}
          3. Generate ratchet key T_0 (included in message for receiver)
          4. Use C_{0,0} directly as sending chain — NO DH ratchet at setup
        """
        # Generate ephemeral base key (E_A)
        base_key = Curve25519Keypair.generate()

        # Triple DH
        dh1 = our_identity_key.diffie_hellman(their_one_time_key)
        dh2 = base_key.diffie_hellman(their_identity_key)
        dh3 = base_key.diffie_hellman(their_one_time_key)

        shared_secret = dh1 + dh2 + dh3

        # Derive initial root key and chain key (64 bytes total)
        derived = hkdf_derive(shared_secret, info=_INIT_INFO, length=64)
        root_key = derived[:32]
        chain_key = derived[32:64]

        # Generate ratchet key T_0 — included in the message for the
        # receiver. Per spec, NO DH ratchet step happens here; C_{0,0}
        # is used directly as the sending chain key.
        our_ratchet_key = Curve25519Keypair.generate()

        # H8: Session ID = SHA-256(alice_identity || alice_base || bob_otk)
        # Matches libolm/vodozemac convention
        sid = _b64encode(hashlib.sha256(
            our_identity_key.public_key + base_key.public_key + their_one_time_key
        ).digest())

        ratchet = RatchetState(
            root_key=root_key,
            sending_chain=ChainState(
                ratchet_key=our_ratchet_key.public_key,
                chain_key=chain_key,
            ),
            our_ratchet_key=our_ratchet_key,
        )

        session = cls(ratchet, is_outbound=True, session_id=sid)
        session._base_key = base_key.public_key
        session._their_one_time_key = their_one_time_key
        session._our_identity_key = our_identity_key.public_key
        return session

    @classmethod
    def create_inbound(
        cls,
        our_identity_key: Curve25519Keypair,
        our_one_time_key: Curve25519Keypair,
        their_identity_key: bytes,
        their_base_key: bytes,
        pre_key_message: bytes,
    ) -> Session:
        """Create an inbound session from a pre-key message.

        Per Olm spec:
          1. Matching Triple DH → same shared secret S
          2. HKDF → same R_0 + C_{0,0}
          3. Extract sender's ratchet key T_0 from message
          4. Use C_{0,0} as receiving chain — NO DH ratchet at setup
          5. Store T_0 for DH ratchet when we want to send
        """
        dh1 = our_one_time_key.diffie_hellman(their_identity_key)
        dh2 = our_identity_key.diffie_hellman(their_base_key)
        dh3 = our_one_time_key.diffie_hellman(their_base_key)

        shared_secret = dh1 + dh2 + dh3

        # Derive initial root key and chain key (same as sender)
        derived = hkdf_derive(shared_secret, info=_INIT_INFO, length=64)
        root_key = derived[:32]
        chain_key = derived[32:64]

        # H8: Session ID = SHA-256(alice_identity || alice_base || bob_otk)
        # their_identity_key = alice's identity, their_base_key = alice's base
        # our_one_time_key = bob's OTK
        sid = _b64encode(hashlib.sha256(
            their_identity_key + their_base_key + our_one_time_key.public_key
        ).digest())

        # Extract the sender's ratchet key T_0 from the inner message
        _, _, _, inner_message = decode_pre_key_message(pre_key_message)
        their_ratchet_key, _, _, _ = decode_olm_message(inner_message)

        ratchet = RatchetState(
            root_key=root_key,
            receiving_chain=ChainState(
                ratchet_key=their_ratchet_key,
                chain_key=chain_key,  # C_{0,0} directly — no DH ratchet
            ),
            # H1 fix: No ratchet key yet. The first encrypt() will generate
            # T_1 and DH(T_1, T_0) to create the sending chain. Setting
            # this to None prevents incorrect DH if perform_dh_ratchet
            # were called before we've sent.
            our_ratchet_key=None,
        )

        session = cls(ratchet, is_outbound=False, session_id=sid)
        return session

    def encrypt(self, plaintext: str | bytes) -> OlmMessage:
        """Encrypt a message.

        Returns an OlmMessage. The first message in an outbound session
        is always a pre-key message (type 0); subsequent messages are
        normal messages (type 1).
        """
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")

        # If we don't have a sending chain yet (inbound session that hasn't
        # sent), we need to do a DH ratchet step to create one.
        if self._ratchet.sending_chain is None:
            self._ratchet.our_ratchet_key = Curve25519Keypair.generate()
            their_key = self._ratchet.receiving_chain.ratchet_key
            dh_output = self._ratchet.our_ratchet_key.diffie_hellman(their_key)
            self._ratchet.root_key, chain_key = advance_root(
                self._ratchet.root_key, dh_output
            )
            self._ratchet.sending_chain = ChainState(
                ratchet_key=self._ratchet.our_ratchet_key.public_key,
                chain_key=chain_key,
            )

        message_key, chain_index = encrypt_message(self._ratchet, plaintext)

        # Derive encryption keys
        aes_key, hmac_key, iv = derive_olm_message_keys(message_key)
        ciphertext = aes_cbc_encrypt(aes_key, iv, plaintext)

        # Encode the inner message (type 1 format) — MAC placeholder first
        ratchet_key = self._ratchet.sending_chain.ratchet_key
        inner_body = encode_olm_message(
            ratchet_key=ratchet_key,
            chain_index=chain_index,
            ciphertext=ciphertext,
            mac=b"",  # placeholder — MAC computed over the full body
        )
        # Per Olm spec: MAC covers version byte + payload (the body before MAC)
        mac = hmac_sha256(hmac_key, inner_body)[:8]
        inner_message = inner_body + mac

        # If this is the first message, wrap in a pre-key message
        if self._is_outbound and self._base_key is not None:
            full_message = encode_pre_key_message(
                one_time_key=self._their_one_time_key,
                base_key=self._base_key,
                identity_key=self._our_identity_key,
                message=inner_message,
            )
            # Clear pre-key fields after first use
            self._base_key = None
            return OlmMessage(
                message_type=OlmMessageType.PRE_KEY,
                ciphertext=full_message,
            )

        return OlmMessage(
            message_type=OlmMessageType.MESSAGE,
            ciphertext=inner_message,
        )

    def decrypt(self, message: OlmMessage) -> str:
        """Decrypt an Olm message. Returns the plaintext as a string.

        N1 fix: snapshots ratchet state before advancing, restores on
        MAC verification failure to prevent state corruption from
        forged messages.
        """
        if message.message_type == OlmMessageType.PRE_KEY:
            _, _, _, inner = decode_pre_key_message(message.ciphertext)
        else:
            inner = message.ciphertext

        ratchet_key, chain_index, ciphertext, mac = decode_olm_message(inner)

        # Snapshot ratchet state before mutation
        snapshot = self._ratchet.snapshot()

        try:
            # Get the message key (may trigger DH ratchet — mutates state)
            message_key = decrypt_message(
                self._ratchet, ratchet_key, chain_index
            )

            # Derive encryption keys
            aes_key, hmac_key, iv = derive_olm_message_keys(message_key)

            # Verify MAC (constant-time): covers version byte + payload
            body = inner[:-8]
            if not hmac_sha256_verify(hmac_key, body, mac):
                raise ValueError("MAC verification failed")

            # Decrypt
            plaintext = aes_cbc_decrypt(aes_key, iv, ciphertext)
        except Exception:
            # Restore ratchet state on any failure
            self._ratchet.restore(snapshot)
            raise

        self._has_received = True
        return plaintext.decode("utf-8")
