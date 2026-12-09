import base64
import json
import os
import secrets
import tempfile
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi.testclient import TestClient

from delegate_x import api as api_module
from delegate_x.auth import (
    SlidingWindowRateLimiter,
    canonical_challenge_payload,
    canonical_key_enroll_payload,
    canonical_request_payload,
)
from delegate_x.crypto import _b64u_encode, normalize_ed25519_public_key_b64
from tests.auth_helpers import signed_headers


def _gen_browser_keypair():
    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    spki_bytes = priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    raw_pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, priv_bytes, base64.b64encode(spki_bytes).decode("ascii"), _b64u_encode(raw_pub_bytes)


def _sign_with_priv(priv: Ed25519PrivateKey, payload: bytes) -> str:
    return _b64u_encode(priv.sign(payload))


def _client_signed_headers(
    priv: Ed25519PrivateKey,
    key_id: str,
    method: str,
    path: str,
    body: dict | None = None,
):
    raw = (
        b""
        if body is None
        else json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    ts = int(time.time())
    nonce = secrets.token_urlsafe(16)
    payload = canonical_request_payload(method, path, raw, ts, nonce, key_id)
    sig = _sign_with_priv(priv, payload)
    return (
        {
            "Content-Type": "application/json",
            "X-DELEGATE-KEY-ID": key_id,
            "X-DELEGATE-TIMESTAMP": str(ts),
            "X-DELEGATE-NONCE": nonce,
            "X-DELEGATE-SIGNATURE": sig,
        },
        raw,
    )


class Phase13KeyEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "phase13_auth.db")
        self.keystore_dir = os.path.join(self.tmpdir.name, "keys")
        self.db_url = f"sqlite:///{self.db_path.replace(os.sep, '/')}"

        self.original_engine = api_module.engine
        self.original_auth_limiter = api_module.auth_rate_limiter
        self.original_api_limiter = api_module.api_rate_limiter

        self.engine = api_module.create_persistent_engine(
            self.db_url, auto_create_tables=True, keystore_dir=self.keystore_dir
        )
        api_module.engine = self.engine
        api_module._auth_cache.clear()
        api_module._enroll_cache.clear()
        api_module.auth_rate_limiter = SlidingWindowRateLimiter(max_requests=200)
        api_module.api_rate_limiter = SlidingWindowRateLimiter(max_requests=500)
        self.client = TestClient(api_module.app)

        assert self.client.post("/agents", json={"agent_id": "planner", "controller": "org-1"}).status_code == 201
        assert self.client.post("/agents", json={"agent_id": "worker", "controller": "org-1"}).status_code == 201
        assert self.client.post("/agents", json={"agent_id": "other", "controller": "org-2"}).status_code == 201

    def tearDown(self):
        self.engine._tx.session_factory.kw["bind"].dispose()
        api_module.engine = self.original_engine
        api_module._auth_cache.clear()
        api_module._enroll_cache.clear()
        api_module.auth_rate_limiter = self.original_auth_limiter
        api_module.api_rate_limiter = self.original_api_limiter
        self.tmpdir.cleanup()

    def test_01_public_key_normalization_raw_and_spki(self):
        _, _, spki_b64, raw_b64u = _gen_browser_keypair()
        self.assertEqual(normalize_ed25519_public_key_b64(spki_b64), raw_b64u)
        self.assertEqual(normalize_ed25519_public_key_b64(raw_b64u), raw_b64u)
        with self.assertRaises(ValueError):
            normalize_ed25519_public_key_b64("not-valid-b64!!!")
        with self.assertRaises(ValueError):
            normalize_ed25519_public_key_b64(_b64u_encode(b"too-short"))

    def test_02_bootstrap_enrollment_safeguards_and_existing_server_keys(self):
        enroll_svc = api_module.get_enrollment_service(self.engine)
        priv, _, spki_b64, raw_b64u = _gen_browser_keypair()
        ts = int(time.time())
        nonce = secrets.token_urlsafe(16)
        payload = canonical_key_enroll_payload("controller", "org-1", raw_b64u, ts, nonce)
        sig = _sign_with_priv(priv, payload)

        # Reject invalid bootstrap token
        bad = self.client.post(
            "/keys/bootstrap",
            json={
                "controller_id": "org-1",
                "bootstrap_token": "wrong-bootstrap-token-value",
                "public_key_b64": spki_b64,
                "timestamp": ts,
                "nonce": nonce,
                "signature": sig,
            },
        )
        self.assertEqual(bad.status_code, 401)

        # Reject retire_existing_keys in HTTP request body (StrictModel)
        raw_tok, _ = enroll_svc.mint_bootstrap_token("org-1", ttl_seconds=300)
        injected = self.client.post(
            "/keys/bootstrap",
            json={
                "controller_id": "org-1",
                "bootstrap_token": raw_tok,
                "public_key_b64": spki_b64,
                "timestamp": ts,
                "nonce": secrets.token_urlsafe(16),
                "signature": sig,
                "retire_existing_keys": True,
            },
        )
        self.assertEqual(injected.status_code, 422)

        # Wrong controller for token rejected (and consumes the valid signed nonce)
        nonce2 = secrets.token_urlsafe(16)
        sig2 = _sign_with_priv(
            priv, canonical_key_enroll_payload("controller", "org-2", raw_b64u, ts, nonce2)
        )
        wrong_ctrl = self.client.post(
            "/keys/bootstrap",
            json={
                "controller_id": "org-2",
                "bootstrap_token": raw_tok,
                "public_key_b64": spki_b64,
                "timestamp": ts,
                "nonce": nonce2,
                "signature": sig2,
            },
        )
        self.assertEqual(wrong_ctrl.status_code, 401)

        # Replaying the exact signed (public_key, nonce2) fails with 401 even after failed attempt
        replay_nonce2 = self.client.post(
            "/keys/bootstrap",
            json={
                "controller_id": "org-2",
                "bootstrap_token": raw_tok,
                "public_key_b64": spki_b64,
                "timestamp": ts,
                "nonce": nonce2,
                "signature": sig2,
            },
        )
        self.assertEqual(replay_nonce2.status_code, 401)

        # Valid bootstrap succeeds and preserves existing server-managed controller key
        server_ctrl_key = self.engine._key_repo.get_active_for_owner("controller", "org-1")
        assert server_ctrl_key is not None

        nonce3 = secrets.token_urlsafe(16)
        sig3 = _sign_with_priv(
            priv, canonical_key_enroll_payload("controller", "org-1", raw_b64u, ts, nonce3)
        )
        ok = self.client.post(
            "/keys/bootstrap",
            json={
                "controller_id": "org-1",
                "bootstrap_token": raw_tok,
                "public_key_b64": spki_b64,
                "timestamp": ts,
                "nonce": nonce3,
                "signature": sig3,
            },
        )
        self.assertEqual(ok.status_code, 201, ok.text)
        browser_key_id = ok.json()["key_id"]
        self.assertEqual(ok.json()["status"], "active")

        # Existing server-managed controller key remains active!
        still_active = self.engine._key_repo.get(server_ctrl_key.key_id)
        assert still_active is not None
        self.assertEqual(still_active.status, "active")

        # Replay of consumed bootstrap token fails
        priv_b, _, spki_b, raw_b = _gen_browser_keypair()
        nonce4 = secrets.token_urlsafe(16)
        sig4 = _sign_with_priv(
            priv_b, canonical_key_enroll_payload("controller", "org-1", raw_b, ts, nonce4)
        )
        replay_tok = self.client.post(
            "/keys/bootstrap",
            json={
                "controller_id": "org-1",
                "bootstrap_token": raw_tok,
                "public_key_b64": spki_b,
                "timestamp": ts,
                "nonce": nonce4,
                "signature": sig4,
            },
        )
        self.assertEqual(replay_tok.status_code, 401)

        # Browser key completes /auth/challenge -> /auth/verify and signs protected API calls
        chal = self.client.post(
            "/auth/challenge",
            json={"owner_type": "controller", "owner_id": "org-1", "key_id": browser_key_id},
        ).json()
        chal_sig = _sign_with_priv(
            priv,
            canonical_challenge_payload(
                chal["challenge_id"],
                chal["nonce"],
                chal["owner_type"],
                chal["owner_id"],
                chal["key_id"],
                chal["expires_at"],
            ),
        )
        ver = self.client.post(
            "/auth/verify",
            json={"challenge_id": chal["challenge_id"], "signature": chal_sig},
        )
        self.assertEqual(ver.status_code, 200)
        self.assertTrue(ver.json()["authenticated"])

        hdrs, _ = _client_signed_headers(priv, browser_key_id, "GET", "/agents")
        agents_resp = self.client.get("/agents", headers=hdrs)
        self.assertEqual(agents_resp.status_code, 200)

    def test_03_operator_retire_existing_keys_and_rollback_on_duplicate(self):
        enroll_svc = api_module.get_enrollment_service(self.engine)
        server_ctrl_key = self.engine._key_repo.get_active_for_owner("controller", "org-1")
        assert server_ctrl_key is not None

        priv, _, spki_b64, raw_b64u = _gen_browser_keypair()
        raw_tok, _ = enroll_svc.mint_bootstrap_token(
            "org-1", ttl_seconds=300, retire_existing_keys=True
        )
        ts = int(time.time())
        nonce = secrets.token_urlsafe(16)
        sig = _sign_with_priv(
            priv, canonical_key_enroll_payload("controller", "org-1", raw_b64u, ts, nonce)
        )
        ok = self.client.post(
            "/keys/bootstrap",
            json={
                "controller_id": "org-1",
                "bootstrap_token": raw_tok,
                "public_key_b64": spki_b64,
                "timestamp": ts,
                "nonce": nonce,
                "signature": sig,
            },
        )
        self.assertEqual(ok.status_code, 201)

        retired = self.engine._key_repo.get(server_ctrl_key.key_id)
        assert retired is not None
        self.assertEqual(retired.status, "rotated")

        # Duplicate public key on a second bootstrap token returns 409 and rolls back token consumption
        raw_tok2, _ = enroll_svc.mint_bootstrap_token("org-1", ttl_seconds=300)
        nonce2 = secrets.token_urlsafe(16)
        sig2 = _sign_with_priv(
            priv, canonical_key_enroll_payload("controller", "org-1", raw_b64u, ts, nonce2)
        )
        dup = self.client.post(
            "/keys/bootstrap",
            json={
                "controller_id": "org-1",
                "bootstrap_token": raw_tok2,
                "public_key_b64": spki_b64,
                "timestamp": ts,
                "nonce": nonce2,
                "signature": sig2,
            },
        )
        self.assertEqual(dup.status_code, 409)

        # Because 409 rolled back bootstrap token consumption, raw_tok2 still works with a fresh key!
        priv2, _, spki2, raw2 = _gen_browser_keypair()
        nonce3 = secrets.token_urlsafe(16)
        sig3 = _sign_with_priv(
            priv2, canonical_key_enroll_payload("controller", "org-1", raw2, ts, nonce3)
        )
        ok2 = self.client.post(
            "/keys/bootstrap",
            json={
                "controller_id": "org-1",
                "bootstrap_token": raw_tok2,
                "public_key_b64": spki2,
                "timestamp": ts,
                "nonce": nonce3,
                "signature": sig3,
            },
        )
        self.assertEqual(ok2.status_code, 201)

    def test_04_authenticated_enroll_ownership_rotation_and_historical_verification(self):
        # Unauthenticated /keys/enroll rejected
        priv_a, _, spki_a, raw_a = _gen_browser_keypair()
        ts = int(time.time())
        nonce = secrets.token_urlsafe(16)
        sig_a = _sign_with_priv(
            priv_a, canonical_key_enroll_payload("agent", "worker", raw_a, ts, nonce)
        )
        unauth = self.client.post(
            "/keys/enroll",
            json={
                "owner_type": "agent",
                "owner_id": "worker",
                "public_key_b64": spki_a,
                "timestamp": ts,
                "nonce": nonce,
                "signature": sig_a,
            },
        )
        self.assertEqual(unauth.status_code, 401)

        # Foreign controller org-2 cannot enroll key for org-1's worker
        body_foreign = {
            "owner_type": "agent",
            "owner_id": "worker",
            "public_key_b64": spki_a,
            "timestamp": ts,
            "nonce": nonce,
            "signature": sig_a,
        }
        hdrs_org2, raw_body_foreign = signed_headers(
            self.engine, "controller", "org-2", "POST", "/keys/enroll", body_foreign
        )
        foreign = self.client.post("/keys/enroll", content=raw_body_foreign, headers=hdrs_org2)
        self.assertEqual(foreign.status_code, 403)

        # org-1 controller enrolls browser key for worker (fresh nonce required)
        nonce2 = secrets.token_urlsafe(16)
        sig_a2 = _sign_with_priv(
            priv_a, canonical_key_enroll_payload("agent", "worker", raw_a, ts, nonce2)
        )
        body_ok = {
            "owner_type": "agent",
            "owner_id": "worker",
            "public_key_b64": spki_a,
            "timestamp": ts,
            "nonce": nonce2,
            "signature": sig_a2,
        }
        hdrs_org1, raw_body_ok = signed_headers(
            self.engine, "controller", "org-1", "POST", "/keys/enroll", body_ok
        )
        enrolled = self.client.post("/keys/enroll", content=raw_body_ok, headers=hdrs_org1)
        self.assertEqual(enrolled.status_code, 201)
        key1_id = enrolled.json()["key_id"]

        # Issue a delegation signed by planner (server key), then rotate planner's key
        del_body = {
            "issuer": "planner",
            "subject": "worker",
            "capabilities": ["read:docs"],
            "ttl_seconds": 3600,
            "controller_approval": "org-1",
        }
        hdrs_c, raw_del = signed_headers(
            self.engine, "controller", "org-1", "POST", "/delegations", del_body
        )
        del_resp = self.client.post("/delegations", content=raw_del, headers=hdrs_c)
        self.assertEqual(del_resp.status_code, 201)
        del_id = del_resp.json()["delegation_id"]
        planner_old_key_id = del_resp.json()["key_id"]

        # Rotate worker's enrolled key1 -> key2
        priv_b, _, spki_b, raw_b = _gen_browser_keypair()
        nonce3 = secrets.token_urlsafe(16)
        sig_b = _sign_with_priv(
            priv_b, canonical_key_enroll_payload("agent", "worker", raw_b, ts, nonce3)
        )
        rot_body = {
            "owner_type": "agent",
            "owner_id": "worker",
            "public_key_b64": spki_b,
            "timestamp": ts,
            "nonce": nonce3,
            "signature": sig_b,
            "rotate_previous_key_id": key1_id,
        }
        hdrs_k1, raw_rot = _client_signed_headers(
            priv_a, key1_id, "POST", "/keys/enroll", rot_body
        )
        rot_resp = self.client.post("/keys/enroll", content=raw_rot, headers=hdrs_k1)
        self.assertEqual(rot_resp.status_code, 201)
        key2_id = rot_resp.json()["key_id"]

        # Rotated key1 immediately fails authentication on new API requests
        hdrs_old, _ = _client_signed_headers(priv_a, key1_id, "GET", "/agents")
        self.assertEqual(self.client.get("/agents", headers=hdrs_old).status_code, 401)

        # Rotate planner's server key, and verify historical delegation signed by planner_old_key_id STILL authorizes!
        hdrs_rot_p, _ = signed_headers(
            self.engine, "controller", "org-1", "POST", "/agents/planner/keys/rotate", {}
        )
        self.assertEqual(
            self.client.post("/agents/planner/keys/rotate", content=b"{}", headers=hdrs_rot_p).status_code,
            200,
        )
        self.assertEqual(self.engine._key_repo.get(planner_old_key_id).status, "rotated")

        auth_body = {"delegation_id": del_id, "acting_agent": "worker", "capability": "read:docs"}
        hdrs_k2, raw_auth = _client_signed_headers(
            priv_b, key2_id, "POST", "/authorize", auth_body
        )
        auth_resp = self.client.post("/authorize", content=raw_auth, headers=hdrs_k2)
        self.assertEqual(auth_resp.status_code, 200)
        self.assertTrue(auth_resp.json()["allowed"])

        # Revoke key2 -> key2 immediately fails authentication
        hdrs_rev, _ = signed_headers(
            self.engine, "controller", "org-1", "POST", f"/keys/{key2_id}/revoke", {}
        )
        self.assertEqual(
            self.client.post(f"/keys/{key2_id}/revoke", content=b"{}", headers=hdrs_rev).status_code,
            200,
        )
        hdrs_k2_after, _ = _client_signed_headers(priv_b, key2_id, "GET", "/agents")
        self.assertEqual(self.client.get("/agents", headers=hdrs_k2_after).status_code, 401)


if __name__ == "__main__":
    unittest.main()
