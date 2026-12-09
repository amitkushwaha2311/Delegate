"""Test helper for signing FastAPI TestClient requests with Ed25519 keys."""
from __future__ import annotations

import json
import secrets
import time
from typing import Any, Dict, Optional

from delegate_x.auth import canonical_request_payload
from delegate_x.engine import DelegationEngine


def signed_headers(
    engine: DelegationEngine,
    owner_type: str,
    owner_id: str,
    method: str,
    path: str,
    body: Optional[Dict[str, Any]] = None,
    *,
    timestamp: Optional[int] = None,
    nonce: Optional[str] = None,
) -> tuple[Dict[str, str], bytes]:
    key = engine._key_repo.get_active_for_owner(owner_type, owner_id)
    assert key is not None, f"no active key for {owner_type}:{owner_id}"
    priv = engine._private_key_store.get_private_key(key.key_id)
    assert priv is not None, f"no private key for {key.key_id}"

    raw_body = (
        json.dumps(body, separators=(",", ":")).encode("utf-8")
        if body is not None
        else b""
    )
    ts = int(time.time()) if timestamp is None else timestamp
    n = nonce or secrets.token_urlsafe(16)
    payload = canonical_request_payload(
        method=method,
        path=path,
        raw_body=raw_body,
        timestamp=ts,
        nonce=n,
        key_id=key.key_id,
    )
    sig = engine._crypto.sign(priv, payload)
    headers = {
        "Content-Type": "application/json",
        "X-DELEGATE-KEY-ID": key.key_id,
        "X-DELEGATE-TIMESTAMP": str(ts),
        "X-DELEGATE-NONCE": n,
        "X-DELEGATE-SIGNATURE": sig,
    }
    return headers, raw_body

