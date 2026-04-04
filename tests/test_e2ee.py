"""Tests for E2EE integration in the Matrix client."""

import json
from unittest.mock import AsyncMock

import pytest

from matrix_client.client import MatrixClient
from matrix_client.crypto_manager import CryptoManager, _canonical_json
from matrix_client.models import Event, LoginResponse, SyncResponse, RoomSyncData, Room


class TestCryptoManager:
    def test_create(self):
        cm = CryptoManager("@user:x", "DEVID")
        assert cm.user_id == "@user:x"
        assert cm.device_id == "DEVID"

    def test_device_keys_payload(self):
        cm = CryptoManager("@user:x", "DEVID")
        payload = cm.get_device_keys_payload()
        assert payload["user_id"] == "@user:x"
        assert payload["device_id"] == "DEVID"
        assert "m.megolm.v1.aes-sha2" in payload["algorithms"]
        assert f"curve25519:DEVID" in payload["keys"]
        assert f"ed25519:DEVID" in payload["keys"]
        assert "@user:x" in payload["signatures"]

    def test_one_time_keys_payload(self):
        cm = CryptoManager("@user:x", "DEVID")
        cm.account.generate_one_time_keys(5)
        payload = cm.get_one_time_keys_payload()
        assert len(payload) == 5
        for key_id, key_obj in payload.items():
            assert key_id.startswith("signed_curve25519:")
            assert "key" in key_obj
            assert "signatures" in key_obj

    def test_megolm_encrypt_decrypt_roundtrip(self):
        sender = CryptoManager("@alice:x", "ADEV")
        receiver = CryptoManager("@bob:x", "BDEV")

        room_id = "!room:x"
        content = {"msgtype": "m.text", "body": "hello"}

        # Share session key with receiver BEFORE encrypting
        session = sender.get_or_create_outbound_session(room_id)
        receiver.add_inbound_group_session(
            room_id, session.session_key, sender.account.curve25519_key
        )

        # Sender encrypts
        encrypted = sender.encrypt_room_message(room_id, content)
        assert encrypted["algorithm"] == "m.megolm.v1.aes-sha2"

        # Receiver decrypts
        encrypted["room_id"] = room_id
        decrypted = receiver.decrypt_room_event(encrypted, expected_room_id=room_id)
        # Plaintext: {"type", "room_id", "content": {"msgtype", "body"}}
        assert decrypted["content"] == content
        assert decrypted["room_id"] == room_id
        assert decrypted["type"] == "m.room.message"

    def test_device_cache_with_valid_signature(self):
        """N2: Device keys with valid signature are accepted."""
        # Create a real account to get properly signed device keys
        alice_cm = CryptoManager("@alice:x", "ALICE_DEV")
        alice_keys = alice_cm.get_device_keys_payload()

        cm = CryptoManager("@user:x", "DEVID")
        query_response = {"device_keys": {"@alice:x": {"ALICE_DEV": alice_keys}}}
        cm.update_device_cache(query_response)
        devices = cm.get_devices_for_user("@alice:x")
        assert "ALICE_DEV" in devices
        assert devices["ALICE_DEV"].curve25519_key == alice_cm.account.curve25519_key

    def test_device_cache_rejects_invalid_signature(self):
        """N2: Device keys with invalid/missing signature are rejected."""
        cm = CryptoManager("@user:x", "DEVID")
        query_response = {
            "device_keys": {
                "@alice:x": {
                    "ALICE_DEV": {
                        "keys": {
                            "curve25519:ALICE_DEV": "fake_curve_key",
                            "ed25519:ALICE_DEV": "fake_ed_key",
                        },
                        # No signatures
                    }
                }
            }
        }
        cm.update_device_cache(query_response)
        devices = cm.get_devices_for_user("@alice:x")
        assert "ALICE_DEV" not in devices


class TestCanonicalJSON:
    def test_sorted_keys(self):
        result = _canonical_json({"b": 1, "a": 2})
        assert result == '{"a":2,"b":1}'

    def test_no_spaces(self):
        result = _canonical_json({"key": "value"})
        assert " " not in result


class TestClientE2EE:
    @pytest.fixture(autouse=True)
    def _no_state_dir(self, tmp_path, monkeypatch):
        """Prevent tests from finding/creating real state files."""
        monkeypatch.setenv("MATRIX_STATE_DIR", str(tmp_path / "state"))

    @pytest.fixture
    def mock_api(self):
        api = AsyncMock()
        api.login.return_value = LoginResponse(
            user_id="@bot:example.com",
            access_token="tok",
            device_id="DEV",
        )
        api.upload_keys.return_value = {"one_time_key_counts": {"signed_curve25519": 50}}
        api.close = AsyncMock()
        api.logout = AsyncMock()
        return api

    async def test_login_with_e2ee_uploads_keys(self, mock_api):
        client = MatrixClient("https://example.com", api=mock_api, enable_e2ee=True)
        await client.login("bot", "pass")
        assert client.crypto is not None
        mock_api.upload_keys.assert_called_once()
        call_kwargs = mock_api.upload_keys.call_args
        assert "device_keys" in call_kwargs.kwargs or call_kwargs[1].get("device_keys")

    async def test_login_without_e2ee(self, mock_api):
        client = MatrixClient("https://example.com", api=mock_api, enable_e2ee=False)
        await client.login("bot", "pass")
        assert client.crypto is None
        mock_api.upload_keys.assert_not_called()

    async def test_decrypt_event_in_sync(self, mock_api):
        client = MatrixClient("https://example.com", api=mock_api, enable_e2ee=True)
        await client.login("bot", "pass")

        # Create a sender crypto manager
        sender = CryptoManager("@alice:x", "ALICE_DEV")
        room_id = "!room:x"
        content = {"msgtype": "m.text", "body": "secret message"}

        # Share the session key BEFORE encrypting
        session = sender.get_or_create_outbound_session(room_id)
        client.crypto.add_inbound_group_session(
            room_id, session.session_key, sender.account.curve25519_key
        )

        # Now encrypt
        encrypted = sender.encrypt_room_message(room_id, content)

        # Simulate an encrypted event coming through sync
        encrypted_event = Event(
            event_id="$1",
            type="m.room.encrypted",
            sender="@alice:x",
            room_id=room_id,
            content=encrypted,
            origin_server_ts=1000,
        )

        # Process it
        decrypted = client._try_decrypt(encrypted_event)
        assert decrypted.type == "m.room.message"
        assert decrypted.content.get("body") == "secret message"
        assert decrypted.unsigned.get("encrypted") is True

    async def test_undecryptable_event_passed_through(self, mock_api):
        client = MatrixClient("https://example.com", api=mock_api, enable_e2ee=True)
        await client.login("bot", "pass")

        # An encrypted event we can't decrypt (no session)
        event = Event(
            event_id="$1",
            type="m.room.encrypted",
            sender="@alice:x",
            room_id="!room:x",
            content={
                "algorithm": "m.megolm.v1.aes-sha2",
                "session_id": "unknown",
                "ciphertext": "garbage",
            },
        )

        result = client._try_decrypt(event)
        # Should return original event unchanged
        assert result.type == "m.room.encrypted"
