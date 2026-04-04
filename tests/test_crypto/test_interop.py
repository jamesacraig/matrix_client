"""Interoperability tests between our Olm/Megolm and vodozemac/libolm.

Tests are skipped if the external library is not installed.
"""

from __future__ import annotations

import pytest

try:
    import vodozemac as vz
    HAS_VODOZEMAC = True
except ImportError:
    HAS_VODOZEMAC = False

try:
    import olm
    HAS_LIBOLM = True
except ImportError:
    HAS_LIBOLM = False

from matrix_client.crypto._olm_account import Account as OurAccount
from matrix_client.crypto._olm_message import OlmMessage, OlmMessageType
from matrix_client.crypto._megolm_session import (
    InboundGroupSession as OurInboundGroup,
    OutboundGroupSession as OurOutboundGroup,
)
from matrix_client.crypto._keys import _b64decode, _b64encode


# ============================================================
# Vodozemac Olm interop
# ============================================================

@pytest.mark.skipif(not HAS_VODOZEMAC, reason="vodozemac not installed")
class TestVodozemacOlmInterop:

    def test_vodozemac_self_roundtrip(self):
        alice = vz.Account()
        bob = vz.Account()
        bob.generate_one_time_keys(1)
        otk = list(bob.one_time_keys.values())[0]
        bob.mark_keys_as_published()

        session_a = alice.create_outbound_session(bob.curve25519_key, otk)
        encrypted = session_a.encrypt(b"vodozemac self-test")
        pre_key = encrypted.to_pre_key()
        session_b, plaintext = bob.create_inbound_session(
            alice.curve25519_key, pre_key
        )
        assert plaintext == b"vodozemac self-test"

    def test_ours_self_roundtrip(self):
        alice = OurAccount()
        bob = OurAccount()
        bob.generate_one_time_keys(1)
        bob_otk = list(bob.one_time_keys["curve25519"].values())[0]
        bob.mark_keys_as_published()

        session_a = alice.create_outbound_session(bob.curve25519_key, bob_otk)
        msg = session_a.encrypt("our self-test")
        session_b = bob.create_inbound_session(msg.ciphertext)
        assert session_b.decrypt(msg) == "our self-test"

    def test_ours_to_vodozemac(self):
        """Our Account encrypts, vodozemac Account decrypts."""
        alice = OurAccount()
        bob_vz = vz.Account()
        bob_vz.generate_one_time_keys(1)
        bob_otk = list(bob_vz.one_time_keys.values())[0]
        bob_vz.mark_keys_as_published()

        bob_curve_b64 = bob_vz.curve25519_key.to_base64()
        bob_otk_b64 = bob_otk.to_base64()

        session_a = alice.create_outbound_session(bob_curve_b64, bob_otk_b64)
        msg = session_a.encrypt("hello from our impl")
        assert msg.message_type == OlmMessageType.PRE_KEY

        pre_key = vz.PreKeyMessage.from_base64(_b64encode(msg.ciphertext))
        alice_curve = vz.Curve25519PublicKey.from_base64(alice.curve25519_key)
        session_b, plaintext = bob_vz.create_inbound_session(alice_curve, pre_key)
        assert plaintext == b"hello from our impl"

        # H8: Verify session IDs match cross-implementation
        our_sid = session_a.session_id
        vz_sid = str(pre_key.session_id())
        assert our_sid == vz_sid, f"Session ID mismatch: ours={our_sid}, vz={vz_sid}"

    def test_vodozemac_to_ours(self):
        """Vodozemac Account encrypts, our Account decrypts."""
        alice_vz = vz.Account()
        bob = OurAccount()
        bob.generate_one_time_keys(1)
        bob_otk_b64 = list(bob.one_time_keys["curve25519"].values())[0]
        bob.mark_keys_as_published()

        bob_curve = vz.Curve25519PublicKey.from_base64(bob.curve25519_key)
        bob_otk = vz.Curve25519PublicKey.from_base64(bob_otk_b64)

        session_a = alice_vz.create_outbound_session(bob_curve, bob_otk)
        encrypted = session_a.encrypt(b"hello from vodozemac")
        pre_key = encrypted.to_pre_key()

        # Get raw bytes from vodozemac PreKeyMessage via to_any().to_parts()
        _, pre_key_bytes = pre_key.to_any().to_parts()
        alice_curve_b64 = alice_vz.curve25519_key.to_base64()
        session_b = bob.create_inbound_session(
            pre_key_bytes, their_identity_key=alice_curve_b64
        )
        olm_msg = OlmMessage(
            message_type=OlmMessageType.PRE_KEY, ciphertext=pre_key_bytes
        )
        assert session_b.decrypt(olm_msg) == "hello from vodozemac"

    def test_bidirectional(self):
        """Multi-message bidirectional exchange."""
        alice = OurAccount()
        bob_vz = vz.Account()
        bob_vz.generate_one_time_keys(1)
        bob_otk = list(bob_vz.one_time_keys.values())[0]
        bob_vz.mark_keys_as_published()

        session_a = alice.create_outbound_session(
            bob_vz.curve25519_key.to_base64(), bob_otk.to_base64()
        )

        # Alice → Bob (pre-key)
        msg1 = session_a.encrypt("msg 1 from alice")
        pre_key = vz.PreKeyMessage.from_base64(_b64encode(msg1.ciphertext))
        alice_curve = vz.Curve25519PublicKey.from_base64(alice.curve25519_key)
        session_b, pt1 = bob_vz.create_inbound_session(alice_curve, pre_key)
        assert pt1 == b"msg 1 from alice"

        # Alice → Bob (normal)
        msg2 = session_a.encrypt("msg 2 from alice")
        assert msg2.message_type == OlmMessageType.MESSAGE
        vz_msg2 = vz.AnyOlmMessage.from_parts(1, msg2.ciphertext)
        assert session_b.decrypt(vz_msg2) == b"msg 2 from alice"

        # Bob → Alice
        encrypted_bob = session_b.encrypt(b"reply from bob")
        msg_type, raw = encrypted_bob.to_parts()
        olm_reply = OlmMessage(
            message_type=OlmMessageType(msg_type), ciphertext=bytes(raw)
        )
        assert session_a.decrypt(olm_reply) == "reply from bob"

    def test_multiple_dh_ratchet_steps(self):
        """Multi-step ratchet: Alice → Bob → Alice → Bob."""
        alice = OurAccount()
        bob_vz = vz.Account()
        bob_vz.generate_one_time_keys(1)
        bob_otk = list(bob_vz.one_time_keys.values())[0]
        bob_vz.mark_keys_as_published()

        session_a = alice.create_outbound_session(
            bob_vz.curve25519_key.to_base64(), bob_otk.to_base64()
        )

        # Alice → Bob (pre-key, chain 0)
        msg1 = session_a.encrypt("a1")
        pre_key = vz.PreKeyMessage.from_base64(_b64encode(msg1.ciphertext))
        alice_curve = vz.Curve25519PublicKey.from_base64(alice.curve25519_key)
        session_b, pt = bob_vz.create_inbound_session(alice_curve, pre_key)
        assert pt == b"a1"

        # Bob → Alice (triggers DH ratchet on both sides, chain 1)
        enc_b1 = session_b.encrypt(b"b1")
        mt, raw = enc_b1.to_parts()
        assert session_a.decrypt(OlmMessage(OlmMessageType(mt), bytes(raw))) == "b1"

        # Alice → Bob again (chain 2)
        msg3 = session_a.encrypt("a2")
        vz_msg = vz.AnyOlmMessage.from_parts(1, msg3.ciphertext)
        assert session_b.decrypt(vz_msg) == b"a2"

        # Bob → Alice again (chain 3)
        enc_b2 = session_b.encrypt(b"b2")
        mt2, raw2 = enc_b2.to_parts()
        assert session_a.decrypt(OlmMessage(OlmMessageType(mt2), bytes(raw2))) == "b2"

        # Alice → Bob once more (chain 4)
        msg5 = session_a.encrypt("a3")
        vz_msg2 = vz.AnyOlmMessage.from_parts(1, msg5.ciphertext)
        assert session_b.decrypt(vz_msg2) == b"a3"

    def test_out_of_order_messages(self):
        """Messages delivered out of order on the same chain."""
        alice = OurAccount()
        bob_vz = vz.Account()
        bob_vz.generate_one_time_keys(1)
        bob_otk = list(bob_vz.one_time_keys.values())[0]
        bob_vz.mark_keys_as_published()

        session_a = alice.create_outbound_session(
            bob_vz.curve25519_key.to_base64(), bob_otk.to_base64()
        )

        # Alice sends 3 messages
        msg1 = session_a.encrypt("first")
        msg2 = session_a.encrypt("second")
        msg3 = session_a.encrypt("third")

        # Bob receives pre-key first (must), then out of order
        pre_key = vz.PreKeyMessage.from_base64(_b64encode(msg1.ciphertext))
        alice_curve = vz.Curve25519PublicKey.from_base64(alice.curve25519_key)
        session_b, pt1 = bob_vz.create_inbound_session(alice_curve, pre_key)
        assert pt1 == b"first"

        # Receive third before second
        vz_msg3 = vz.AnyOlmMessage.from_parts(1, msg3.ciphertext)
        assert session_b.decrypt(vz_msg3) == b"third"

        vz_msg2 = vz.AnyOlmMessage.from_parts(1, msg2.ciphertext)
        assert session_b.decrypt(vz_msg2) == b"second"

    def test_many_messages_same_chain(self):
        """50 messages on the same chain without a DH ratchet step."""
        alice = OurAccount()
        bob_vz = vz.Account()
        bob_vz.generate_one_time_keys(1)
        bob_otk = list(bob_vz.one_time_keys.values())[0]
        bob_vz.mark_keys_as_published()

        session_a = alice.create_outbound_session(
            bob_vz.curve25519_key.to_base64(), bob_otk.to_base64()
        )

        # First message establishes session
        msg0 = session_a.encrypt("msg 0")
        pre_key = vz.PreKeyMessage.from_base64(_b64encode(msg0.ciphertext))
        alice_curve = vz.Curve25519PublicKey.from_base64(alice.curve25519_key)
        session_b, pt = bob_vz.create_inbound_session(alice_curve, pre_key)
        assert pt == b"msg 0"

        # 49 more messages on the same chain
        for i in range(1, 50):
            msg = session_a.encrypt(f"msg {i}")
            vz_msg = vz.AnyOlmMessage.from_parts(1, msg.ciphertext)
            assert session_b.decrypt(vz_msg) == f"msg {i}".encode()

    def test_unicode_and_empty_messages(self):
        """Edge case plaintexts across implementations."""
        alice = OurAccount()
        bob_vz = vz.Account()
        bob_vz.generate_one_time_keys(1)
        bob_otk = list(bob_vz.one_time_keys.values())[0]
        bob_vz.mark_keys_as_published()

        session_a = alice.create_outbound_session(
            bob_vz.curve25519_key.to_base64(), bob_otk.to_base64()
        )

        cases = ["", "hello", "héllo wörld 🌍", "x" * 10000, "\x00\x01\x02"]
        for i, text in enumerate(cases):
            msg = session_a.encrypt(text)
            if i == 0:
                pre_key = vz.PreKeyMessage.from_base64(_b64encode(msg.ciphertext))
                alice_curve = vz.Curve25519PublicKey.from_base64(alice.curve25519_key)
                session_b, pt = bob_vz.create_inbound_session(alice_curve, pre_key)
            else:
                vz_msg = vz.AnyOlmMessage.from_parts(1, msg.ciphertext)
                pt = session_b.decrypt(vz_msg)
            assert pt == text.encode()

    def test_wrong_identity_key_rejected(self):
        """Pre-key message with wrong identity key is rejected."""
        alice = OurAccount()
        wrong_alice = OurAccount()
        bob_vz = vz.Account()
        bob_vz.generate_one_time_keys(1)
        bob_otk = list(bob_vz.one_time_keys.values())[0]
        bob_vz.mark_keys_as_published()

        session_a = alice.create_outbound_session(
            bob_vz.curve25519_key.to_base64(), bob_otk.to_base64()
        )
        msg = session_a.encrypt("test")
        pre_key = vz.PreKeyMessage.from_base64(_b64encode(msg.ciphertext))

        # Try to create session claiming wrong identity
        wrong_curve = vz.Curve25519PublicKey.from_base64(wrong_alice.curve25519_key)
        with pytest.raises(Exception):
            bob_vz.create_inbound_session(wrong_curve, pre_key)


# ============================================================
# Vodozemac Megolm interop
# ============================================================

@pytest.mark.skipif(not HAS_VODOZEMAC, reason="vodozemac not installed")
class TestVodozemacMegolmInterop:

    def test_ours_to_vodozemac(self):
        our_session = OurOutboundGroup()
        session_key = our_session.session_key

        vz_inbound = vz.InboundGroupSession(vz.SessionKey(session_key))

        ct = our_session.encrypt("megolm from ours")
        result = vz_inbound.decrypt(vz.MegolmMessage.from_base64(ct))
        assert result.plaintext == b"megolm from ours"

    def test_vodozemac_to_ours(self):
        vz_session = vz.GroupSession()
        session_key = vz_session.session_key.to_base64()

        our_inbound = OurInboundGroup(session_key)

        ct = vz_session.encrypt(b"megolm from vodozemac")
        plaintext, index = our_inbound.decrypt(ct.to_base64())
        assert plaintext == "megolm from vodozemac"
        assert index == 0

    def test_multiple_messages(self):
        # Ours → vodozemac
        our_out = OurOutboundGroup()
        vz_in = vz.InboundGroupSession(vz.SessionKey(our_out.session_key))
        for i in range(5):
            ct = our_out.encrypt(f"ours {i}")
            result = vz_in.decrypt(vz.MegolmMessage.from_base64(ct))
            assert result.plaintext == f"ours {i}".encode()

        # Vodozemac → ours
        vz_out = vz.GroupSession()
        our_in = OurInboundGroup(vz_out.session_key.to_base64())
        for i in range(5):
            ct = vz_out.encrypt(f"vz {i}".encode())
            pt, idx = our_in.decrypt(ct.to_base64())
            assert pt == f"vz {i}"
            assert idx == i

    def test_megolm_out_of_order(self):
        """Megolm messages decrypted out of order across implementations."""
        vz_out = vz.GroupSession()
        our_in = OurInboundGroup(vz_out.session_key.to_base64())

        ct0 = vz_out.encrypt(b"msg 0")
        ct1 = vz_out.encrypt(b"msg 1")
        ct2 = vz_out.encrypt(b"msg 2")

        # Decrypt out of order: 2, 0, 1
        pt2, idx2 = our_in.decrypt(ct2.to_base64())
        assert pt2 == "msg 2" and idx2 == 2

        pt0, idx0 = our_in.decrypt(ct0.to_base64())
        assert pt0 == "msg 0" and idx0 == 0

        pt1, idx1 = our_in.decrypt(ct1.to_base64())
        assert pt1 == "msg 1" and idx1 == 1

    def test_megolm_export_import_cross_impl(self):
        """Export a Megolm session from vodozemac, import in ours."""
        vz_out = vz.GroupSession()
        # Get session key BEFORE encrypting
        session_key = vz_out.session_key

        ct0 = vz_out.encrypt(b"before export")
        ct1 = vz_out.encrypt(b"after export")

        # Create inbound from the original key, decrypt both to advance
        vz_in = vz.InboundGroupSession(session_key)
        vz_in.decrypt(ct0)
        vz_in.decrypt(ct1)

        # Export at index 1
        exported = vz_in.export_at(1)
        assert exported is not None
        our_in = OurInboundGroup(exported.to_base64())
        assert our_in.first_known_index == 1

        # Can decrypt message at index 1
        pt1, idx1 = our_in.decrypt(ct1.to_base64())
        assert pt1 == "after export" and idx1 == 1

        # Cannot decrypt message at index 0 (before export point)
        with pytest.raises(ValueError, match="before first known"):
            our_in.decrypt(ct0.to_base64())

    def test_megolm_session_id_match(self):
        """Verify Megolm session IDs match cross-implementation."""
        our_out = OurOutboundGroup()
        vz_in = vz.InboundGroupSession(vz.SessionKey(our_out.session_key))
        assert our_out.session_id == vz_in.session_id

    def test_megolm_high_counter(self):
        """Megolm with a high counter value (tests ratchet skip efficiency)."""
        our_out = OurOutboundGroup()
        session_key = our_out.session_key

        # Encrypt many messages to advance the counter
        for i in range(300):
            our_out.encrypt(f"msg {i}")

        ct = our_out.encrypt("message at 300")

        # vodozemac should be able to decrypt (it needs to advance from 0)
        vz_in = vz.InboundGroupSession(vz.SessionKey(session_key))
        result = vz_in.decrypt(vz.MegolmMessage.from_base64(ct))
        assert result.plaintext == b"message at 300"

    def test_our_export_vodozemac_import(self):
        """Export from our InboundGroupSession, import in vodozemac."""
        our_out = OurOutboundGroup()
        session_key = our_out.session_key

        ct0 = our_out.encrypt("msg 0")
        ct1 = our_out.encrypt("msg 1")

        our_in = OurInboundGroup(session_key)
        our_in.decrypt(ct0)
        our_in.decrypt(ct1)
        exported = our_in.export_at(1)

        # vodozemac imports our exported key
        vz_in = vz.InboundGroupSession.import_session(
            vz.ExportedSessionKey(exported),
        )
        assert vz_in.first_known_index == 1

        ct2 = our_out.encrypt("msg 2")
        result = vz_in.decrypt(vz.MegolmMessage.from_base64(ct2))
        assert result.plaintext == b"msg 2"


# ============================================================
# libolm Olm interop
# ============================================================

@pytest.mark.skipif(not HAS_LIBOLM, reason="python-olm not installed")
class TestLibolmOlmInterop:

    def test_libolm_self_roundtrip(self):
        alice = olm.Account()
        bob = olm.Account()
        bob.generate_one_time_keys(1)
        bob_otk = list(bob.one_time_keys["curve25519"].values())[0]
        bob.mark_keys_as_published()

        session_a = olm.OutboundSession(
            alice, bob.identity_keys["curve25519"], bob_otk
        )
        ct = session_a.encrypt("libolm self-test")
        session_b = olm.InboundSession(bob, ct)
        assert session_b.decrypt(ct) == "libolm self-test"

    def test_ours_to_libolm(self):
        """Our Account encrypts, libolm Account decrypts."""
        alice = OurAccount()
        bob_olm = olm.Account()
        bob_olm.generate_one_time_keys(1)
        bob_otk = list(bob_olm.one_time_keys["curve25519"].values())[0]
        bob_olm.mark_keys_as_published()
        bob_curve = bob_olm.identity_keys["curve25519"]

        session_a = alice.create_outbound_session(bob_curve, bob_otk)
        msg = session_a.encrypt("hello from our impl")
        assert msg.message_type == OlmMessageType.PRE_KEY

        ct_b64 = _b64encode(msg.ciphertext)
        olm_msg = olm.OlmPreKeyMessage(ct_b64)
        session_b = olm.InboundSession(bob_olm, olm_msg)
        assert session_b.decrypt(olm_msg) == "hello from our impl"

    def test_libolm_to_ours(self):
        """libolm Account encrypts, our Account decrypts."""
        alice_olm = olm.Account()
        bob = OurAccount()
        bob.generate_one_time_keys(1)
        bob_otk = list(bob.one_time_keys["curve25519"].values())[0]
        bob.mark_keys_as_published()

        session_a = olm.OutboundSession(
            alice_olm, bob.curve25519_key, bob_otk
        )
        ct = session_a.encrypt("hello from libolm")

        ct_bytes = _b64decode(ct.ciphertext)
        alice_curve = alice_olm.identity_keys["curve25519"]
        session_b = bob.create_inbound_session(
            ct_bytes, their_identity_key=alice_curve
        )
        olm_msg = OlmMessage(
            message_type=OlmMessageType.PRE_KEY, ciphertext=ct_bytes
        )
        assert session_b.decrypt(olm_msg) == "hello from libolm"

    def test_multiple_dh_ratchet_steps(self):
        """Multi-step ratchet with libolm."""
        alice = OurAccount()
        bob_olm = olm.Account()
        bob_olm.generate_one_time_keys(1)
        bob_otk = list(bob_olm.one_time_keys["curve25519"].values())[0]
        bob_olm.mark_keys_as_published()
        bob_curve = bob_olm.identity_keys["curve25519"]

        session_a = alice.create_outbound_session(bob_curve, bob_otk)

        # Alice → Bob (pre-key)
        msg1 = session_a.encrypt("a1")
        ct_b64 = _b64encode(msg1.ciphertext)
        olm_msg1 = olm.OlmPreKeyMessage(ct_b64)
        session_b = olm.InboundSession(bob_olm, olm_msg1)
        assert session_b.decrypt(olm_msg1) == "a1"

        # Bob → Alice (triggers ratchet)
        ct_b = session_b.encrypt("b1")
        ct_bytes = _b64decode(ct_b.ciphertext)
        assert session_a.decrypt(
            OlmMessage(OlmMessageType(ct_b.message_type), ct_bytes)
        ) == "b1"

        # Alice → Bob again
        msg3 = session_a.encrypt("a2")
        olm_msg3 = olm.OlmMessage(
            _b64encode(msg3.ciphertext)
        ) if msg3.message_type == OlmMessageType.MESSAGE else olm.OlmPreKeyMessage(
            _b64encode(msg3.ciphertext)
        )
        assert session_b.decrypt(olm_msg3) == "a2"

        # Bob → Alice again
        ct_b2 = session_b.encrypt("b2")
        ct_bytes2 = _b64decode(ct_b2.ciphertext)
        assert session_a.decrypt(
            OlmMessage(OlmMessageType(ct_b2.message_type), ct_bytes2)
        ) == "b2"

    def test_out_of_order_messages(self):
        """Out-of-order Olm messages with libolm.

        Note: libolm sends all messages as pre-key (type 0) until a
        response is received, so all messages from the outbound side
        are pre-key messages with the same one-time key reference.
        """
        alice_olm = olm.Account()
        bob = OurAccount()
        bob.generate_one_time_keys(1)
        bob_otk = list(bob.one_time_keys["curve25519"].values())[0]
        bob.mark_keys_as_published()

        session_a = olm.OutboundSession(
            alice_olm, bob.curve25519_key, bob_otk
        )

        # Alice sends 3 messages (all pre-key until Bob responds)
        ct1 = session_a.encrypt("first")
        ct2 = session_a.encrypt("second")
        ct3 = session_a.encrypt("third")

        alice_curve = alice_olm.identity_keys["curve25519"]

        # Bob receives first (pre-key, establishes session)
        ct1_bytes = _b64decode(ct1.ciphertext)
        session_b = bob.create_inbound_session(
            ct1_bytes, their_identity_key=alice_curve
        )
        assert session_b.decrypt(
            OlmMessage(OlmMessageType.PRE_KEY, ct1_bytes)
        ) == "first"

        # Receive third before second (both are pre-key type)
        ct3_bytes = _b64decode(ct3.ciphertext)
        assert session_b.decrypt(
            OlmMessage(OlmMessageType(ct3.message_type), ct3_bytes)
        ) == "third"

        ct2_bytes = _b64decode(ct2.ciphertext)
        assert session_b.decrypt(
            OlmMessage(OlmMessageType(ct2.message_type), ct2_bytes)
        ) == "second"


# ============================================================
# libolm Megolm interop
# ============================================================

@pytest.mark.skipif(not HAS_LIBOLM, reason="python-olm not installed")
class TestLibolmMegolmInterop:

    def test_ours_to_libolm(self):
        our_session = OurOutboundGroup()
        libolm_inbound = olm.InboundGroupSession(our_session.session_key)
        ct = our_session.encrypt("megolm from ours")
        pt, idx = libolm_inbound.decrypt(ct)
        assert pt == "megolm from ours"

    def test_libolm_to_ours(self):
        libolm_session = olm.OutboundGroupSession()
        our_inbound = OurInboundGroup(libolm_session.session_key)
        ct = libolm_session.encrypt("megolm from libolm")
        plaintext, index = our_inbound.decrypt(ct)
        assert plaintext == "megolm from libolm"
        assert index == 0

    def test_multiple_messages(self):
        # Ours → libolm
        our_out = OurOutboundGroup()
        libolm_in = olm.InboundGroupSession(our_out.session_key)
        for i in range(5):
            ct = our_out.encrypt(f"ours {i}")
            pt, idx = libolm_in.decrypt(ct)
            assert pt == f"ours {i}"

        # libolm → ours
        libolm_out = olm.OutboundGroupSession()
        our_in = OurInboundGroup(libolm_out.session_key)
        for i in range(5):
            ct = libolm_out.encrypt(f"libolm {i}")
            pt, idx = our_in.decrypt(ct)
            assert pt == f"libolm {i}"
            assert idx == i

    def test_megolm_out_of_order(self):
        """Megolm messages decrypted out of order with libolm."""
        libolm_out = olm.OutboundGroupSession()
        our_in = OurInboundGroup(libolm_out.session_key)

        ct0 = libolm_out.encrypt("msg 0")
        ct1 = libolm_out.encrypt("msg 1")
        ct2 = libolm_out.encrypt("msg 2")

        # Decrypt out of order: 2, 0, 1
        pt2, idx2 = our_in.decrypt(ct2)
        assert pt2 == "msg 2" and idx2 == 2

        pt0, idx0 = our_in.decrypt(ct0)
        assert pt0 == "msg 0" and idx0 == 0

        pt1, idx1 = our_in.decrypt(ct1)
        assert pt1 == "msg 1" and idx1 == 1

    def test_megolm_export_import_cross_impl(self):
        """Export from libolm, import in ours."""
        libolm_out = olm.OutboundGroupSession()
        session_key = libolm_out.session_key  # capture before encrypting
        ct0 = libolm_out.encrypt("before")
        ct1 = libolm_out.encrypt("after")

        libolm_in = olm.InboundGroupSession(session_key)
        libolm_in.decrypt(ct0)
        libolm_in.decrypt(ct1)
        exported = libolm_in.export_session(1)

        our_in = OurInboundGroup(exported)
        assert our_in.first_known_index == 1

        pt1, idx1 = our_in.decrypt(ct1)
        assert pt1 == "after" and idx1 == 1

        with pytest.raises(ValueError, match="before first known"):
            our_in.decrypt(ct0)

    def test_megolm_session_id_match(self):
        """Verify Megolm session IDs match cross-implementation."""
        our_out = OurOutboundGroup()
        libolm_in = olm.InboundGroupSession(our_out.session_key)
        assert our_out.session_id == libolm_in.id

    def test_megolm_high_counter(self):
        """Megolm with high counter value, libolm decrypts."""
        our_out = OurOutboundGroup()
        session_key = our_out.session_key

        for i in range(300):
            our_out.encrypt(f"msg {i}")

        ct = our_out.encrypt("message at 300")

        libolm_in = olm.InboundGroupSession(session_key)
        pt, idx = libolm_in.decrypt(ct)
        assert pt == "message at 300"

    def test_our_export_libolm_import(self):
        """Export from our InboundGroupSession, import in libolm."""
        our_out = OurOutboundGroup()
        session_key = our_out.session_key

        ct0 = our_out.encrypt("msg 0")
        ct1 = our_out.encrypt("msg 1")

        our_in = OurInboundGroup(session_key)
        our_in.decrypt(ct0)
        our_in.decrypt(ct1)
        exported = our_in.export_at(1)

        libolm_in = olm.InboundGroupSession.import_session(exported)
        ct2 = our_out.encrypt("msg 2")
        pt, idx = libolm_in.decrypt(ct2)
        assert pt == "msg 2"

    def test_megolm_r1_boundary(self):
        """Test Megolm across R1 ratchet boundary (65536 messages).

        Uses libolm encryption from a pre-advanced counter via export.
        """
        # Create a session, export at a high index near 65536 boundary
        libolm_out = olm.OutboundGroupSession()
        session_key = libolm_out.session_key
        our_in = OurInboundGroup(session_key)

        # Encrypt up to just before the R1 boundary
        for i in range(65535):
            libolm_out.encrypt(f"{i}")

        # Messages at the boundary
        ct_before = libolm_out.encrypt("before R1 boundary")
        ct_at = libolm_out.encrypt("at R1 boundary")
        ct_after = libolm_out.encrypt("after R1 boundary")

        pt1, idx1 = our_in.decrypt(ct_before)
        assert pt1 == "before R1 boundary" and idx1 == 65535

        pt2, idx2 = our_in.decrypt(ct_at)
        assert pt2 == "at R1 boundary" and idx2 == 65536

        pt3, idx3 = our_in.decrypt(ct_after)
        assert pt3 == "after R1 boundary" and idx3 == 65537
