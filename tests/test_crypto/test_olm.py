"""Tests for the Olm implementation: Account, Session, message round-trips."""

import pytest

from matrix_client.crypto._keys import _b64decode
from matrix_client.crypto._olm_account import Account
from matrix_client.crypto._olm_message import (
    OlmMessageType,
    decode_olm_message,
    decode_pre_key_message,
    encode_olm_message,
    encode_pre_key_message,
    _encode_varint,
    _decode_varint,
)
from matrix_client.crypto._olm_ratchet import (
    ChainState,
    RatchetState,
    advance_chain,
    advance_root,
)


class TestVarint:
    def test_small_value(self):
        encoded = _encode_varint(1)
        value, offset = _decode_varint(encoded, 0)
        assert value == 1

    def test_large_value(self):
        encoded = _encode_varint(300)
        value, offset = _decode_varint(encoded, 0)
        assert value == 300

    def test_zero(self):
        encoded = _encode_varint(0)
        value, offset = _decode_varint(encoded, 0)
        assert value == 0


class TestMessageEncoding:
    def test_olm_message_roundtrip(self):
        ratchet_key = b"\x01" * 32
        chain_index = 42
        ciphertext = b"encrypted data here"
        mac = b"\xAA" * 8

        encoded = encode_olm_message(ratchet_key, chain_index, ciphertext, mac)
        r_key, c_idx, ct, m = decode_olm_message(encoded)

        assert r_key == ratchet_key
        assert c_idx == chain_index
        assert ct == ciphertext
        assert m == mac

    def test_pre_key_message_roundtrip(self):
        otk = b"\x01" * 32
        base = b"\x02" * 32
        identity = b"\x03" * 32
        inner = b"inner message data here plus pad"

        encoded = encode_pre_key_message(otk, base, identity, inner)
        d_otk, d_base, d_identity, d_inner = decode_pre_key_message(encoded)

        assert d_otk == otk
        assert d_base == base
        assert d_identity == identity
        assert d_inner == inner


class TestRatchet:
    def test_advance_chain_produces_different_keys(self):
        chain_key = b"\x00" * 32
        msg_key1, chain_key2 = advance_chain(chain_key)
        msg_key2, chain_key3 = advance_chain(chain_key2)
        assert msg_key1 != msg_key2
        assert chain_key2 != chain_key3

    def test_advance_root_deterministic(self):
        root = b"\x00" * 32
        dh_out = b"\x01" * 32
        r1, c1 = advance_root(root, dh_out)
        r2, c2 = advance_root(root, dh_out)
        assert r1 == r2
        assert c1 == c2


class TestAccount:
    def test_create_account(self):
        account = Account()
        keys = account.identity_keys
        assert "curve25519" in keys
        assert "ed25519" in keys

    def test_generate_one_time_keys(self):
        account = Account()
        account.generate_one_time_keys(5)
        otks = account.one_time_keys
        assert len(otks["curve25519"]) == 5

    def test_mark_keys_as_published(self):
        account = Account()
        account.generate_one_time_keys(3)
        account.mark_keys_as_published()
        # Unpublished keys should be empty now
        assert len(account.one_time_keys["curve25519"]) == 0
        # But they're still stored internally
        assert account.stored_one_time_key_count == 3

    def test_sign_and_verify(self):
        account = Account()
        message = "test message"
        sig = account.sign(message)
        assert isinstance(sig, str)
        # We can verify with the Ed25519 key
        from matrix_client.crypto._keys import Ed25519Keypair

        assert Ed25519Keypair.verify(
            _b64decode(account.ed25519_key),
            _b64decode(sig),
            message.encode("utf-8"),
        )


class TestOlmSessionRoundTrip:
    """End-to-end Alice ↔ Bob Olm session tests."""

    def _create_session_pair(self):
        """Create Alice and Bob accounts and establish a session."""
        alice = Account()
        bob = Account()

        # Bob publishes one-time keys
        bob.generate_one_time_keys(1)
        bob_otks = bob.one_time_keys["curve25519"]
        bob_otk_id = list(bob_otks.keys())[0]
        bob_otk = bob_otks[bob_otk_id]
        bob.mark_keys_as_published()

        # Alice creates outbound session to Bob
        alice_session = alice.create_outbound_session(
            their_identity_key=bob.curve25519_key,
            their_one_time_key=bob_otk,
        )

        return alice, bob, alice_session

    def test_first_message_is_pre_key(self):
        alice, bob, alice_session = self._create_session_pair()
        msg = alice_session.encrypt("hello")
        assert msg.message_type == OlmMessageType.PRE_KEY

    def test_second_message_is_normal(self):
        alice, bob, alice_session = self._create_session_pair()
        alice_session.encrypt("first")
        msg = alice_session.encrypt("second")
        assert msg.message_type == OlmMessageType.MESSAGE

    def test_alice_to_bob(self):
        alice, bob, alice_session = self._create_session_pair()

        # Alice sends a pre-key message
        encrypted = alice_session.encrypt("hello bob")
        assert encrypted.message_type == OlmMessageType.PRE_KEY

        # Bob creates inbound session and decrypts
        bob_session = bob.create_inbound_session(encrypted.ciphertext)
        plaintext = bob_session.decrypt(encrypted)

        assert plaintext == "hello bob"

    def test_multiple_messages_alice_to_bob(self):
        alice, bob, alice_session = self._create_session_pair()

        # First message (pre-key)
        msg1 = alice_session.encrypt("message 1")
        bob_session = bob.create_inbound_session(msg1.ciphertext)
        assert bob_session.decrypt(msg1) == "message 1"

        # Second message (normal)
        msg2 = alice_session.encrypt("message 2")
        assert msg2.message_type == OlmMessageType.MESSAGE
        assert bob_session.decrypt(msg2) == "message 2"

        # Third message
        msg3 = alice_session.encrypt("message 3")
        assert bob_session.decrypt(msg3) == "message 3"

    def test_bidirectional(self):
        alice, bob, alice_session = self._create_session_pair()

        # Alice → Bob (pre-key)
        msg1 = alice_session.encrypt("hello from alice")
        bob_session = bob.create_inbound_session(msg1.ciphertext)
        assert bob_session.decrypt(msg1) == "hello from alice"

        # Bob → Alice
        msg2 = bob_session.encrypt("hello from bob")
        assert alice_session.decrypt(msg2) == "hello from bob"

        # Alice → Bob again
        msg3 = alice_session.encrypt("second from alice")
        assert bob_session.decrypt(msg3) == "second from alice"

    def test_unicode_message(self):
        alice, bob, alice_session = self._create_session_pair()
        msg = alice_session.encrypt("héllo wörld 🌍")
        bob_session = bob.create_inbound_session(msg.ciphertext)
        assert bob_session.decrypt(msg) == "héllo wörld 🌍"

    def test_empty_message(self):
        alice, bob, alice_session = self._create_session_pair()
        msg = alice_session.encrypt("")
        bob_session = bob.create_inbound_session(msg.ciphertext)
        assert bob_session.decrypt(msg) == ""

    def test_long_message(self):
        alice, bob, alice_session = self._create_session_pair()
        long_text = "x" * 10000
        msg = alice_session.encrypt(long_text)
        bob_session = bob.create_inbound_session(msg.ciphertext)
        assert bob_session.decrypt(msg) == long_text

    def test_identity_key_mismatch_rejected(self):
        alice, bob, alice_session = self._create_session_pair()
        msg = alice_session.encrypt("test")

        # Try creating session with wrong identity key
        wrong_key = Account().curve25519_key
        with pytest.raises(ValueError, match="mismatch"):
            bob.create_inbound_session(
                msg.ciphertext, their_identity_key=wrong_key
            )
