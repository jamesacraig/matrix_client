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
