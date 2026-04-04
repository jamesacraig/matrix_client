"""Tests for crypto cipher operations."""

import os

from matrix_client.crypto._cipher import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    derive_megolm_keys,
    derive_olm_message_keys,
    hkdf_derive,
    hmac_sha256,
    hmac_sha256_verify,
)


class TestHKDF:
    def test_deterministic(self):
        key = b"input key material"
        a = hkdf_derive(key, info=b"test", length=32)
        b = hkdf_derive(key, info=b"test", length=32)
        assert a == b

    def test_different_info_different_output(self):
        key = b"input key material"
        a = hkdf_derive(key, info=b"info1", length=32)
        b = hkdf_derive(key, info=b"info2", length=32)
        assert a != b

    def test_length(self):
        key = b"input"
        assert len(hkdf_derive(key, info=b"test", length=64)) == 64
        assert len(hkdf_derive(key, info=b"test", length=16)) == 16


class TestHMAC:
    def test_deterministic(self):
        key = b"secret"
        data = b"message"
        assert hmac_sha256(key, data) == hmac_sha256(key, data)

    def test_different_key_different_output(self):
        data = b"message"
        a = hmac_sha256(b"key1", data)
        b = hmac_sha256(b"key2", data)
        assert a != b

    def test_output_length(self):
        assert len(hmac_sha256(b"key", b"data")) == 32

    def test_verify_full(self):
        key = b"key"
        data = b"data"
        tag = hmac_sha256(key, data)
        assert hmac_sha256_verify(key, data, tag)

    def test_verify_truncated(self):
        key = b"key"
        data = b"data"
        tag = hmac_sha256(key, data)[:8]
        assert hmac_sha256_verify(key, data, tag)

    def test_verify_wrong_tag(self):
        assert not hmac_sha256_verify(b"key", b"data", b"\x00" * 32)


class TestAESCBC:
    def test_encrypt_decrypt_roundtrip(self):
        key = os.urandom(32)
        iv = os.urandom(16)
        plaintext = b"hello world, this is a test message"
        ciphertext = aes_cbc_encrypt(key, iv, plaintext)
        assert ciphertext != plaintext
        decrypted = aes_cbc_decrypt(key, iv, ciphertext)
        assert decrypted == plaintext

    def test_empty_plaintext(self):
        key = os.urandom(32)
        iv = os.urandom(16)
        ciphertext = aes_cbc_encrypt(key, iv, b"")
        assert aes_cbc_decrypt(key, iv, ciphertext) == b""

    def test_block_aligned_plaintext(self):
        key = os.urandom(32)
        iv = os.urandom(16)
        # 16 bytes = exactly one AES block
        plaintext = b"x" * 16
        ciphertext = aes_cbc_encrypt(key, iv, plaintext)
        assert aes_cbc_decrypt(key, iv, ciphertext) == plaintext


class TestDeriveKeys:
    def test_olm_message_keys_lengths(self):
        aes_key, hmac_key, iv = derive_olm_message_keys(os.urandom(32))
        assert len(aes_key) == 32
        assert len(hmac_key) == 32
        assert len(iv) == 16

    def test_megolm_keys_lengths(self):
        aes_key, hmac_key, iv = derive_megolm_keys(os.urandom(32))
        assert len(aes_key) == 32
        assert len(hmac_key) == 32
        assert len(iv) == 16

    def test_olm_and_megolm_differ(self):
        key = os.urandom(32)
        olm = derive_olm_message_keys(key)
        megolm = derive_megolm_keys(key)
        assert olm != megolm  # different info strings
