"""Cross-signing key management for Matrix E2EE.

Handles master, self-signing, and user-signing Ed25519 keypairs.
Trust chain: master → self-signing → device keys
             master → user-signing → other users' master keys
"""

from __future__ import annotations

import json
import logging

from matrix_client.crypto._keys import Ed25519Keypair, _b64decode, _b64encode

logger = logging.getLogger(__name__)


def _canonical_json(obj: dict) -> str:
    """Canonical JSON for signing (sorted keys, no spaces, strip signatures/unsigned)."""
    stripped = {k: v for k, v in obj.items() if k not in ("signatures", "unsigned")}
    return json.dumps(stripped, sort_keys=True, separators=(",", ":"))


class CrossSigningKeys:
    """Manages the three cross-signing Ed25519 keypairs."""

    def __init__(
        self,
        master: Ed25519Keypair | None = None,
        self_signing: Ed25519Keypair | None = None,
        user_signing: Ed25519Keypair | None = None,
    ) -> None:
        self.master = master or Ed25519Keypair.generate()
        self.self_signing = self_signing or Ed25519Keypair.generate()
        self.user_signing = user_signing or Ed25519Keypair.generate()

    @property
    def master_key_id(self) -> str:
        return _b64encode(self.master.public_key)

    @property
    def self_signing_key_id(self) -> str:
        return _b64encode(self.self_signing.public_key)

    @property
    def user_signing_key_id(self) -> str:
        return _b64encode(self.user_signing.public_key)

    def get_upload_payload(self, user_id: str) -> dict:
        """Build the payload for /keys/device_signing/upload.

        The master key is self-signed. The self-signing and user-signing
        keys are signed by the master key.
        """
        master_key = self._build_key_obj(user_id, self.master, ["master"])
        # Master key signs itself
        master_sig = self.master.sign_base64(
            _canonical_json(master_key).encode("utf-8")
        )
        master_key["signatures"] = {
            user_id: {f"ed25519:{self.master_key_id}": master_sig}
        }

        self_signing_key = self._build_key_obj(
            user_id, self.self_signing, ["self_signing"]
        )
        # Master key signs self-signing key
        ss_sig = self.master.sign_base64(
            _canonical_json(self_signing_key).encode("utf-8")
        )
        self_signing_key["signatures"] = {
            user_id: {f"ed25519:{self.master_key_id}": ss_sig}
        }

        user_signing_key = self._build_key_obj(
            user_id, self.user_signing, ["user_signing"]
        )
        # Master key signs user-signing key
        us_sig = self.master.sign_base64(
            _canonical_json(user_signing_key).encode("utf-8")
        )
        user_signing_key["signatures"] = {
            user_id: {f"ed25519:{self.master_key_id}": us_sig}
        }

        return {
            "master_key": master_key,
            "self_signing_key": self_signing_key,
            "user_signing_key": user_signing_key,
        }

    def sign_device_keys(self, user_id: str, device_keys: dict) -> dict:
        """Sign a device's keys with the self-signing key.

        Returns a signatures dict to upload via /keys/signatures/upload.
        """
        canonical = _canonical_json(device_keys)
        sig = self.self_signing.sign_base64(canonical.encode("utf-8"))

        device_id = device_keys.get("device_id", "")
        return {
            user_id: {
                device_id: {
                    f"ed25519:{self.self_signing_key_id}": sig,
                }
            }
        }

    def sign_user_master_key(
        self, user_id: str, their_master_key: dict
    ) -> dict:
        """Sign another user's master key with the user-signing key.

        Returns a signatures dict to upload via /keys/signatures/upload.
        """
        canonical = _canonical_json(their_master_key)
        sig = self.user_signing.sign_base64(canonical.encode("utf-8"))

        # The key ID in the master_key object
        their_key_id = ""
        for k in their_master_key.get("keys", {}):
            if k.startswith("ed25519:"):
                their_key_id = k.split(":", 1)[1]
                break

        return {
            user_id: {
                their_key_id: {
                    f"ed25519:{self.user_signing_key_id}": sig,
                }
            }
        }

    @staticmethod
    def _build_key_obj(
        user_id: str, keypair: Ed25519Keypair, usage: list[str]
    ) -> dict:
        key_id = _b64encode(keypair.public_key)
        return {
            "user_id": user_id,
            "usage": usage,
            "keys": {f"ed25519:{key_id}": key_id},
        }

    # -- Serialization --

    def to_dict(self) -> dict:
        return {
            "master_private": _b64encode(self.master.private_key_bytes),
            "self_signing_private": _b64encode(self.self_signing.private_key_bytes),
            "user_signing_private": _b64encode(self.user_signing.private_key_bytes),
        }

    @classmethod
    def from_dict(cls, data: dict) -> CrossSigningKeys:
        return cls(
            master=Ed25519Keypair.from_private_bytes(
                _b64decode(data["master_private"])
            ),
            self_signing=Ed25519Keypair.from_private_bytes(
                _b64decode(data["self_signing_private"])
            ),
            user_signing=Ed25519Keypair.from_private_bytes(
                _b64decode(data["user_signing_private"])
            ),
        )


class TrustStore:
    """Tracks device and user trust state based on cross-signing."""

    def __init__(self) -> None:
        # {user_id: master_key_b64} — master keys we've verified
        self._verified_users: dict[str, str] = {}
        # {(user_id, device_id)} — devices signed by their user's self-signing key
        self._verified_devices: set[tuple[str, str]] = set()

    def mark_user_verified(self, user_id: str, master_key: str) -> None:
        self._verified_users[user_id] = master_key

    def mark_device_verified(self, user_id: str, device_id: str) -> None:
        self._verified_devices.add((user_id, device_id))

    def is_user_verified(self, user_id: str) -> bool:
        return user_id in self._verified_users

    def is_device_verified(self, user_id: str, device_id: str) -> bool:
        return (user_id, device_id) in self._verified_devices

    def to_dict(self) -> dict:
        return {
            "verified_users": self._verified_users,
            "verified_devices": [
                list(t) for t in self._verified_devices
            ],
        }

    @classmethod
    def from_dict(cls, data: dict) -> TrustStore:
        ts = cls()
        ts._verified_users = data.get("verified_users", {})
        ts._verified_devices = {
            tuple(t) for t in data.get("verified_devices", [])
        }
        return ts
