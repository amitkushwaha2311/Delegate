"""Asymmetric cryptography and key management for DELEGATE-X.

Uses Ed25519 via PyCA `cryptography` for per-agent and per-controller signing.
Development-only local keystore limitations:
- `InMemoryPrivateKeyStore` keeps private keys only in process memory.
- `EncryptedFilePrivateKeyStore` encrypts private keys at rest with AES-256-GCM
  derived from `DELEGATE_X_KEYSTORE_MASTER_KEY` (or a local dev keyfile); this
  is suitable for local development only and must be replaced with an HSM/KMS
  or external wallet/DID signer in production.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Protocol, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def normalize_ed25519_public_key_b64(raw_or_spki_b64: str) -> str:
    """
    Normalize a 32-byte raw or 44-byte X.509 SPKI Ed25519 public key
    (standard or URL-safe base64) into canonical unpadded base64url (32 bytes).
    """
    clean = (raw_or_spki_b64 or "").strip()
    if not clean:
        raise ValueError("public_key_b64 must be non-empty")
    try:
        # Support both standard (+/) and URL-safe (-_) base64, padded or unpadded.
        std_normalized = clean.replace("-", "+").replace("_", "/")
        padding = "=" * (-len(std_normalized) % 4)
        decoded = base64.b64decode(std_normalized + padding, validate=True)
    except Exception as exc:
        raise ValueError("invalid base64 encoding for public_key_b64") from exc

    if len(decoded) == 44 and decoded.startswith(_ED25519_SPKI_PREFIX):
        raw_32 = decoded[len(_ED25519_SPKI_PREFIX) :]
    elif len(decoded) == 32:
        raw_32 = decoded
    else:
        raise ValueError(
            "public_key_b64 must decode to 32-byte raw or 44-byte SPKI Ed25519 key"
        )

    try:
        Ed25519PublicKey.from_public_bytes(raw_32)
    except Exception as exc:
        raise ValueError("invalid Ed25519 public key bytes") from exc

    return _b64u_encode(raw_32)


@dataclass
class PublicKeyRecord:
    key_id: str
    owner_type: str
    owner_id: str
    algorithm: str
    public_key_b64: str
    status: str  # "active" | "rotated" | "revoked"
    created_at: int
    rotated_at: Optional[int] = None
    expires_at: Optional[int] = None


class CryptoProvider(Protocol):
    algorithm: str

    def generate_keypair(self) -> Tuple[bytes, str]: ...

    def sign(self, private_key_bytes: bytes, payload: bytes) -> str: ...

    def verify(self, public_key_b64: str, payload: bytes, signature: str) -> bool: ...


class Ed25519CryptoProvider:
    algorithm: str = "Ed25519"

    def generate_keypair(self) -> Tuple[bytes, str]:
        priv = Ed25519PrivateKey.generate()
        priv_bytes = priv.private_bytes(
            encoding=Encoding.Raw,
            format=PrivateFormat.Raw,
            encryption_algorithm=NoEncryption(),
        )
        pub_bytes = priv.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
        return priv_bytes, _b64u_encode(pub_bytes)

    def sign(self, private_key_bytes: bytes, payload: bytes) -> str:
        priv = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
        sig = priv.sign(payload)
        return _b64u_encode(sig)

    def verify(self, public_key_b64: str, payload: bytes, signature: str) -> bool:
        if not public_key_b64 or not signature:
            return False
        try:
            pub_bytes = _b64u_decode(public_key_b64)
            sig_bytes = _b64u_decode(signature)
            pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
            pub.verify(sig_bytes, payload)
            return True
        except (InvalidSignature, ValueError):
            return False


class PrivateKeyStore(Protocol):
    def store_private_key(self, key_id: str, private_bytes: bytes) -> None: ...

    def get_private_key(self, key_id: str) -> Optional[bytes]: ...

    def delete_private_key(self, key_id: str) -> None: ...


class InMemoryPrivateKeyStore:
    def __init__(self) -> None:
        self._keys: Dict[str, bytes] = {}

    def __repr__(self) -> str:
        return f"<InMemoryPrivateKeyStore count={len(self._keys)}>"

    def store_private_key(self, key_id: str, private_bytes: bytes) -> None:
        self._keys[key_id] = bytes(private_bytes)

    def get_private_key(self, key_id: str) -> Optional[bytes]:
        return self._keys.get(key_id)

    def delete_private_key(self, key_id: str) -> None:
        self._keys.pop(key_id, None)


class EncryptedFilePrivateKeyStore:
    """Local development-only AES-256-GCM encrypted private keystore."""

    def __init__(self, store_dir: str, master_secret: Optional[str] = None) -> None:
        self._dir = Path(store_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._file = self._dir / "keys.enc.json"
        self._master_key = self._resolve_master_key(master_secret)

    def __repr__(self) -> str:
        return f"<EncryptedFilePrivateKeyStore dir={str(self._dir)!r}>"

    def _resolve_master_key(self, explicit_secret: Optional[str]) -> bytes:
        secret = explicit_secret or os.getenv("DELEGATE_X_KEYSTORE_MASTER_KEY")
        if secret and secret.strip():
            return hashlib.sha256(secret.strip().encode("utf-8")).digest()

        mode = os.getenv("DELEGATE_X_MODE", "").strip().lower()
        if mode not in {"local-demo", "local", "dev", "development"}:
            raise RuntimeError(
                "DELEGATE_X_KEYSTORE_MASTER_KEY is required outside local-development mode; .dev_master.key is disabled"
            )

        dev_key_file = self._dir / ".dev_master.key"
        if dev_key_file.exists():
            return bytes.fromhex(dev_key_file.read_text(encoding="utf-8").strip())

        generated = secrets.token_bytes(32)
        dev_key_file.write_text(generated.hex(), encoding="utf-8")
        return generated

    def _load_all(self) -> Dict[str, dict]:
        if not self._file.exists():
            return {}
        return json.loads(self._file.read_text(encoding="utf-8"))

    def _save_all(self, data: Dict[str, dict]) -> None:
        self._file.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")

    def store_private_key(self, key_id: str, private_bytes: bytes) -> None:
        aes = AESGCM(self._master_key)
        nonce = secrets.token_bytes(12)
        ciphertext = aes.encrypt(nonce, private_bytes, key_id.encode("utf-8"))
        data = self._load_all()
        data[key_id] = {
            "nonce": _b64u_encode(nonce),
            "ct": _b64u_encode(ciphertext),
        }
        self._save_all(data)

    def get_private_key(self, key_id: str) -> Optional[bytes]:
        data = self._load_all()
        entry = data.get(key_id)
        if not entry:
            return None
        aes = AESGCM(self._master_key)
        return aes.decrypt(
            _b64u_decode(entry["nonce"]),
            _b64u_decode(entry["ct"]),
            key_id.encode("utf-8"),
        )

    def delete_private_key(self, key_id: str) -> None:
        data = self._load_all()
        if key_id in data:
            del data[key_id]
            self._save_all(data)

