"""Tests for the Megolm implementation."""

import pytest

from matrix_client.crypto._megolm_ratchet import MegolmRatchet
from matrix_client.crypto._megolm_session import InboundGroupSession, OutboundGroupSession


class TestMegolmRatchet:
    def test_generate(self):
        ratchet = MegolmRatchet.generate()
        assert len(ratchet.parts) == 4
        assert all(len(p) == 32 for p in ratchet.parts)
        assert ratchet.counter == 0

    def test_advance_increments_counter(self):
        ratchet = MegolmRatchet.generate()
        ratchet.advance()
        assert ratchet.counter == 1

    def test_advance_changes_state(self):
        ratchet = MegolmRatchet.generate()
        initial_key = ratchet.message_key
        ratchet.advance()
        assert ratchet.message_key != initial_key

    def test_advance_to_skips(self):
        r1 = MegolmRatchet.generate()
        r2 = r1.copy()

        # Advance one step at a time
        for _ in range(300):
            r1.advance()

        # Skip directly
        r2.advance_to(300)

        assert r1.parts == r2.parts
        assert r1.counter == r2.counter == 300

    def test_advance_to_large_skip(self):
        ratchet = MegolmRatchet.generate()
        ratchet.advance_to(1000)
        assert ratchet.counter == 1000

    def test_cannot_rewind(self):
        ratchet = MegolmRatchet.generate()
        ratchet.advance_to(10)
        with pytest.raises(ValueError, match="rewind"):
            ratchet.advance_to(5)

    def test_copy_independent(self):
        r1 = MegolmRatchet.generate()
        r2 = r1.copy()
        r1.advance()
        assert r1.counter == 1
        assert r2.counter == 0
        assert r1.parts != r2.parts

    def test_message_key_is_128_bytes(self):
        ratchet = MegolmRatchet.generate()
        assert len(ratchet.message_key) == 128  # 4 * 32


class TestOutboundGroupSession:
    def test_create(self):
        session = OutboundGroupSession()
        assert session.message_index == 0
        assert isinstance(session.session_id, str)
        assert isinstance(session.session_key, str)

    def test_encrypt_advances_index(self):
        session = OutboundGroupSession()
        session.encrypt("msg1")
        assert session.message_index == 1
        session.encrypt("msg2")
        assert session.message_index == 2

    def test_encrypt_returns_base64(self):
        session = OutboundGroupSession()
        ct = session.encrypt("hello")
        # Should be valid base64
        from matrix_client.crypto._keys import _b64decode
        raw = _b64decode(ct)
        assert len(raw) > 0


class TestInboundGroupSession:
    def test_create_from_session_key(self):
        outbound = OutboundGroupSession()
        inbound = InboundGroupSession(outbound.session_key)
        assert inbound.session_id == outbound.session_id
        assert inbound.first_known_index == 0

    def test_decrypt_single_message(self):
        outbound = OutboundGroupSession()
        inbound = InboundGroupSession(outbound.session_key)

        ct = outbound.encrypt("hello group")
        plaintext, index = inbound.decrypt(ct)
        assert plaintext == "hello group"
        assert index == 0

    def test_decrypt_multiple_messages(self):
        outbound = OutboundGroupSession()
        inbound = InboundGroupSession(outbound.session_key)

        ct1 = outbound.encrypt("message 1")
        ct2 = outbound.encrypt("message 2")
        ct3 = outbound.encrypt("message 3")

        p1, i1 = inbound.decrypt(ct1)
        p2, i2 = inbound.decrypt(ct2)
        p3, i3 = inbound.decrypt(ct3)

        assert p1 == "message 1" and i1 == 0
        assert p2 == "message 2" and i2 == 1
        assert p3 == "message 3" and i3 == 2

    def test_decrypt_out_of_order(self):
        outbound = OutboundGroupSession()
        inbound = InboundGroupSession(outbound.session_key)

        ct1 = outbound.encrypt("first")
        ct2 = outbound.encrypt("second")

        # Decrypt second first
        p2, _ = inbound.decrypt(ct2)
        assert p2 == "second"

        # Then first
        p1, _ = inbound.decrypt(ct1)
        assert p1 == "first"

    def test_unicode(self):
        outbound = OutboundGroupSession()
        inbound = InboundGroupSession(outbound.session_key)

        ct = outbound.encrypt("héllo 🌍")
        p, _ = inbound.decrypt(ct)
        assert p == "héllo 🌍"

    def test_empty_message(self):
        outbound = OutboundGroupSession()
        inbound = InboundGroupSession(outbound.session_key)

        ct = outbound.encrypt("")
        p, _ = inbound.decrypt(ct)
        assert p == ""

    def test_long_message(self):
        outbound = OutboundGroupSession()
        inbound = InboundGroupSession(outbound.session_key)

        text = "x" * 10000
        ct = outbound.encrypt(text)
        p, _ = inbound.decrypt(ct)
        assert p == text

    def test_signature_tamper_rejected(self):
        outbound = OutboundGroupSession()
        inbound = InboundGroupSession(outbound.session_key)

        ct = outbound.encrypt("test")
        from matrix_client.crypto._keys import _b64decode, _b64encode
        raw = _b64decode(ct)
        # Flip a byte in the signature (last 64 bytes)
        tampered = raw[:-1] + bytes([raw[-1] ^ 0xFF])
        with pytest.raises(ValueError, match="Signature"):
            inbound.decrypt(_b64encode(tampered))

    def test_export_at(self):
        outbound = OutboundGroupSession()
        inbound = InboundGroupSession(outbound.session_key)

        # Encrypt some messages
        outbound.encrypt("m1")
        outbound.encrypt("m2")
        ct3 = outbound.encrypt("m3")

        # Export at index 2
        exported = inbound.export_at(2)

        # Create new inbound from exported key
        inbound2 = InboundGroupSession(exported)
        assert inbound2.first_known_index == 2

        # Should be able to decrypt message 3
        p, i = inbound2.decrypt(ct3)
        assert p == "m3" and i == 2

    def test_cannot_decrypt_before_first_known(self):
        outbound = OutboundGroupSession()

        # Get session key at index 0, then encrypt messages
        inbound_full = InboundGroupSession(outbound.session_key)

        ct1 = outbound.encrypt("early")
        ct2 = outbound.encrypt("later")
        ct3 = outbound.encrypt("latest")

        # Export at index 2 — can only decrypt from index 2 onwards
        exported = inbound_full.export_at(2)
        inbound = InboundGroupSession(exported)
        assert inbound.first_known_index == 2

        # Can decrypt index 2
        p, _ = inbound.decrypt(ct3)
        assert p == "latest"

        # Cannot decrypt index 0
        with pytest.raises(ValueError, match="before first known"):
            inbound.decrypt(ct1)
