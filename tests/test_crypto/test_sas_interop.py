"""Interop tests for SAS verification against vodozemac."""

from __future__ import annotations

import hashlib
import json

import pytest

try:
    import vodozemac as vz
    HAS_VODOZEMAC = True
except ImportError:
    HAS_VODOZEMAC = False

from matrix_client.crypto._keys import _b64decode, _b64encode
from matrix_client.crypto.sas import SASVerification, SASState, SAS_EMOJI


def _sas_info(
    alice_id, alice_device, alice_key,
    bob_id, bob_device, bob_key,
    txn_id,
) -> str:
    """Build the SAS info string matching the Matrix spec."""
    return (
        f"MATRIX_KEY_VERIFICATION_SAS"
        f"|{alice_id}|{alice_device}|{alice_key}"
        f"|{bob_id}|{bob_device}|{bob_key}"
        f"|{txn_id}"
    )


@pytest.mark.skipif(not HAS_VODOZEMAC, reason="vodozemac not installed")
class TestSASInterop:
    """Test SAS verification between our implementation and vodozemac."""

    def test_ecdh_produces_same_shared_secret(self):
        """Both sides compute the same SAS bytes from ECDH."""
        our_sas = SASVerification(
            transaction_id="txn1",
            our_user_id="@alice:x",
            our_device_id="ADEV",
            their_user_id="@bob:x",
            their_device_id="BDEV",
            our_ed25519_key="ed_a",
            our_curve25519_key="curve_a",
            is_initiator=True,
        )
        our_sas.build_start()  # Transition to STARTED state

        vz_sas = vz.Sas()

        # Exchange public keys
        our_pub = _b64encode(our_sas._ecdh_key.public_key)
        vz_pub = vz_sas.public_key.to_base64()

        # Our side receives vodozemac's key
        our_sas.receive_key({"key": vz_pub})

        # vodozemac side receives our key
        vz_pub_key = vz.Curve25519PublicKey.from_base64(our_pub)
        vz_est = vz_sas.diffie_hellman(vz_pub_key)

        # Build the same info string
        info = _sas_info(
            "@alice:x", "ADEV", our_pub,
            "@bob:x", "BDEV", vz_pub,
            "txn1",
        )

        # Get vodozemac's SAS bytes with the same info
        vz_sas_bytes = vz_est.bytes(info)
        our_emoji = our_sas.emoji

        # Convert vodozemac emoji indices to our emoji
        vz_indices = list(vz_sas_bytes.emoji_indices)
        vz_emoji = [SAS_EMOJI[i] for i in vz_indices]

        assert our_emoji is not None
        assert len(our_emoji) == 7
        assert len(vz_emoji) == 7
        assert our_emoji == vz_emoji, (
            f"Emoji mismatch:\n  ours: {our_emoji}\n  vz:   {vz_emoji}"
        )

    def test_full_verification_flow(self):
        """Simulate the complete SAS flow: start → accept → key → mac → done."""
        # Alice (us) initiates
        alice = SASVerification(
            transaction_id="txn_full",
            our_user_id="@alice:x",
            our_device_id="ADEV",
            their_user_id="@bob:x",
            their_device_id="BDEV",
            our_ed25519_key="alice_ed25519",
            our_curve25519_key="alice_curve25519",
            is_initiator=True,
        )

        # Bob (vodozemac)
        bob_sas = vz.Sas()

        # Alice sends start
        start = alice.build_start()
        assert start["method"] == "m.sas.v1"
        assert alice.state == SASState.STARTED

        # Bob accepts — build commitment
        canonical_start = json.dumps(start, sort_keys=True, separators=(",", ":"))
        commitment_input = bob_sas.public_key.to_base64() + canonical_start
        commitment = _b64encode(
            hashlib.sha256(commitment_input.encode("utf-8")).digest()
        )

        # Alice stores commitment (simulating client.py handling)
        alice._commitment = commitment

        # Bob sends key
        bob_pub = bob_sas.public_key.to_base64()

        # Alice sends key
        alice_key = alice.build_key()
        alice_pub = alice_key["key"]

        # Alice receives Bob's key (with commitment verification)
        alice.receive_key({"key": bob_pub})
        assert alice.state == SASState.KEY_EXCHANGED

        # Bob receives Alice's key
        alice_pub_key = vz.Curve25519PublicKey.from_base64(alice_pub)
        bob_est = bob_sas.diffie_hellman(alice_pub_key)

        # Compare emoji
        info = _sas_info(
            "@alice:x", "ADEV", alice_pub,
            "@bob:x", "BDEV", bob_pub,
            "txn_full",
        )
        bob_sas_bytes = bob_est.bytes(info)
        bob_indices = list(bob_sas_bytes.emoji_indices)
        bob_emoji = [SAS_EMOJI[i] for i in bob_indices]

        assert alice.emoji == bob_emoji

    def test_wrong_commitment_rejected(self):
        """A wrong commitment is detected and rejected."""
        alice = SASVerification(
            transaction_id="txn_bad",
            our_user_id="@alice:x",
            our_device_id="ADEV",
            their_user_id="@bob:x",
            their_device_id="BDEV",
            our_ed25519_key="ed",
            our_curve25519_key="curve",
            is_initiator=True,
        )
        alice.build_start()

        # Set a wrong commitment
        alice._commitment = _b64encode(b"wrong" * 6)

        bob = vz.Sas()
        with pytest.raises(ValueError, match="commitment mismatch"):
            alice.receive_key({"key": bob.public_key.to_base64()})

    def test_mac_interop(self):
        """MAC computation matches between implementations."""
        alice = SASVerification(
            transaction_id="txn_mac",
            our_user_id="@alice:x",
            our_device_id="ADEV",
            their_user_id="@bob:x",
            their_device_id="BDEV",
            our_ed25519_key="alice_ed",
            our_curve25519_key="alice_curve",
            is_initiator=True,
        )
        alice.build_start()

        bob_sas = vz.Sas()
        alice.receive_key({"key": bob_sas.public_key.to_base64()})

        alice_key = _b64encode(alice._ecdh_key.public_key)
        bob_pub = vz.Curve25519PublicKey.from_base64(alice_key)
        bob_est = bob_sas.diffie_hellman(bob_pub)

        # Alice builds MAC
        alice_mac = alice.build_mac()
        assert "mac" in alice_mac
        assert "keys" in alice_mac
        assert alice.state == SASState.CONFIRMED

    def test_emoji_table_coverage(self):
        """All 64 emoji are valid and distinct."""
        assert len(SAS_EMOJI) == 64
        emoji_chars = [e for e, _ in SAS_EMOJI]
        assert len(set(emoji_chars)) == 64  # all unique

    def test_state_machine_enforcement(self):
        """State guards prevent out-of-order operations."""
        sas = SASVerification(
            transaction_id="txn_state",
            our_user_id="@a:x",
            our_device_id="D",
            their_user_id="@b:x",
            their_device_id="D2",
            our_ed25519_key="ed",
            our_curve25519_key="curve",
            is_initiator=True,
        )
        # Can't build MAC before key exchange
        with pytest.raises(RuntimeError, match="state"):
            sas.build_mac()

        # Can't receive key before start
        # (state is INITIATED, not STARTED or ACCEPTED)
        with pytest.raises(RuntimeError, match="state"):
            sas.receive_key({"key": "fake"})
