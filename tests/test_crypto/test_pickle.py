"""Tests for the pickle (serialisation) module."""

import pytest
from matrix_client.crypto._pickle import pickle_data, unpickle_data


class TestPickle:
    def test_plain_roundtrip(self):
        data = {"key": "value", "num": 42, "nested": {"a": [1, 2, 3]}}
        pickled = pickle_data(data)
        assert unpickle_data(pickled) == data

    def test_encrypted_roundtrip(self):
        data = {"secret": "data", "list": [1, 2, 3]}
        pickled = pickle_data(data, passphrase="hunter2")
        result = unpickle_data(pickled, passphrase="hunter2")
        assert result == data

    def test_encrypted_wrong_passphrase(self):
        data = {"secret": "data"}
        pickled = pickle_data(data, passphrase="correct")
        with pytest.raises(Exception):
            unpickle_data(pickled, passphrase="wrong")

    def test_encrypted_is_not_plaintext(self):
        data = {"secret": "visible?"}
        pickled = pickle_data(data, passphrase="key")
        assert "visible?" not in pickled

    def test_plain_is_json(self):
        data = {"hello": "world"}
        pickled = pickle_data(data)
        import json
        assert json.loads(pickled) == data

    def test_empty_dict(self):
        data = {}
        assert unpickle_data(pickle_data(data)) == data
        assert unpickle_data(pickle_data(data, "pw"), "pw") == data

    def test_tampered_ciphertext_rejected(self):
        """H4: Encrypt-then-MAC detects tampered ciphertext."""
        from matrix_client.crypto._keys import _b64decode, _b64encode
        data = {"secret": "data"}
        pickled = pickle_data(data, passphrase="key")
        raw = _b64decode(pickled)
        # Flip a byte in the ciphertext (between iv and mac)
        tampered = bytearray(raw)
        tampered[40] ^= 0xFF
        with pytest.raises(ValueError, match="MAC verification failed"):
            unpickle_data(_b64encode(bytes(tampered)), passphrase="key")

    def test_wrong_passphrase_fails_mac(self):
        data = {"secret": "data"}
        pickled = pickle_data(data, passphrase="correct")
        with pytest.raises(ValueError, match="MAC verification failed"):
            unpickle_data(pickled, passphrase="wrong")
