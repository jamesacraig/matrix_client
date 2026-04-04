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

    @classmethod
    def create_outbound(
        cls,
        our_identity_key: Curve25519Keypair,
        their_identity_key: bytes,
        their_one_time_key: bytes,
    ) -> Session:
        """Create an outbound session (we are the initiator).

        Performs the Triple DH key agreement per Olm spec:
          DH1 = DH(our_identity, their_one_time)
          DH2 = DH(our_base, their_identity)
          DH3 = DH(our_base, their_one_time)

        Then derives initial root key + chain key via HKDF(salt=0, info="OLM_ROOT").
        """
        # Generate ephemeral base key
        base_key = Curve25519Keypair.generate()

        # Triple DH
        dh1 = our_identity_key.diffie_hellman(their_one_time_key)
        dh2 = base_key.diffie_hellman(their_identity_key)
        dh3 = base_key.diffie_hellman(their_one_time_key)

        shared_secret = dh1 + dh2 + dh3

        # Derive initial root key and chain key (64 bytes total)
        # Per spec: HKDF(salt=0, ikm=S, info="OLM_ROOT", L=64)
        derived = hkdf_derive(shared_secret, info=_INIT_INFO, length=64)
        root_key = derived[:32]
        initial_chain_key = derived[32:64]

        # Generate our first ratchet key (T_0) and perform initial
        # DH ratchet step against their IDENTITY key (per spec)
        our_ratchet_key = Curve25519Keypair.generate()
        dh_output = our_ratchet_key.diffie_hellman(their_identity_key)
        root_key, chain_key = advance_root(root_key, dh_output)

        # Compute stable session ID from the initial root key
        sid = _b64encode(hashlib.sha256(derived[:32]).digest())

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

        Performs the matching Triple DH:
          DH1 = DH(our_one_time, their_identity)
          DH2 = DH(our_identity, their_base)
          DH3 = DH(our_one_time, their_base)
        """
        dh1 = our_one_time_key.diffie_hellman(their_identity_key)
        dh2 = our_identity_key.diffie_hellman(their_base_key)
        dh3 = our_one_time_key.diffie_hellman(their_base_key)

        shared_secret = dh1 + dh2 + dh3

        # Derive initial root key and chain key (same as sender)
        derived = hkdf_derive(shared_secret, info=_INIT_INFO, length=64)
        root_key = derived[:32]

        # Compute stable session ID (same as sender)
        sid = _b64encode(hashlib.sha256(derived[:32]).digest())

        # Extract the sender's ratchet key from the inner message
        _, _, _, inner_message = decode_pre_key_message(pre_key_message)
        their_ratchet_key, _, _, _ = decode_olm_message(inner_message)

        # Compute the same DH ratchet step the sender did:
        # sender DH'd their ratchet key against OUR IDENTITY key
        dh_output = our_identity_key.diffie_hellman(their_ratchet_key)
        root_key, chain_key = advance_root(root_key, dh_output)

        ratchet = RatchetState(
            root_key=root_key,
            receiving_chain=ChainState(
                ratchet_key=their_ratchet_key,
                chain_key=chain_key,
            ),
            # We use our identity key as the initial ratchet key
            # (it was the "previous" ratchet key from the receiver's perspective)
            our_ratchet_key=our_identity_key,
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
