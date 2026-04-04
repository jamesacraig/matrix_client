"""Tests for crypto key wrappers."""

from matrix_client.crypto._keys import (
    Curve25519Keypair,
    Ed25519Keypair,
    _b64decode,
    _b64encode,
)


class TestBase64:
    def test_roundtrip(self):
        data = b"hello world"
        assert _b64decode(_b64encode(data)) == data

    def test_unpadded(self):
        encoded = _b64encode(b"\x00\x01\x02")
        assert "=" not in encoded


class TestCurve25519Keypair:
    def test_generate(self):
        kp = Curve25519Keypair.generate()
        assert len(kp.public_key) == 32
        assert len(kp.private_key_bytes) == 32

    def test_from_private_bytes_roundtrip(self):
        kp1 = Curve25519Keypair.generate()
        kp2 = Curve25519Keypair.from_private_bytes(kp1.private_key_bytes)
        assert kp1.public_key == kp2.public_key

    def test_diffie_hellman(self):
        alice = Curve25519Keypair.generate()
        bob = Curve25519Keypair.generate()
        shared_a = alice.diffie_hellman(bob.public_key)
        shared_b = bob.diffie_hellman(alice.public_key)
        assert shared_a == shared_b
        assert len(shared_a) == 32

    def test_public_key_base64(self):
        kp = Curve25519Keypair.generate()
        decoded = _b64decode(kp.public_key_base64)
        assert decoded == kp.public_key

    def test_key_id(self):
        kp = Curve25519Keypair.generate()
        kid = kp.key_id()
        assert isinstance(kid, str)
        assert len(kid) > 0


class TestEd25519Keypair:
    def test_generate(self):
        kp = Ed25519Keypair.generate()
        assert len(kp.public_key) == 32

    def test_from_private_bytes_roundtrip(self):
        kp1 = Ed25519Keypair.generate()
        kp2 = Ed25519Keypair.from_private_bytes(kp1.private_key_bytes)
        assert kp1.public_key == kp2.public_key

    def test_sign_and_verify(self):
        kp = Ed25519Keypair.generate()
        message = b"test message"
        sig = kp.sign(message)
        assert len(sig) == 64
        assert Ed25519Keypair.verify(kp.public_key, sig, message)

    def test_verify_wrong_message_fails(self):
        kp = Ed25519Keypair.generate()
        sig = kp.sign(b"correct")
        assert not Ed25519Keypair.verify(kp.public_key, sig, b"wrong")

    def test_verify_wrong_key_fails(self):
        kp1 = Ed25519Keypair.generate()
        kp2 = Ed25519Keypair.generate()
        sig = kp1.sign(b"test")
        assert not Ed25519Keypair.verify(kp2.public_key, sig, b"test")

    def test_sign_base64(self):
        kp = Ed25519Keypair.generate()
        sig_b64 = kp.sign_base64(b"test")
        sig_bytes = _b64decode(sig_b64)
        assert len(sig_bytes) == 64
