import os
import tempfile
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from delegate_x import api as api_module
from delegate_x.auth import SlidingWindowRateLimiter, canonical_challenge_payload
from delegate_x.engine import DelegationEngine
from tests.auth_helpers import signed_headers


class Phase6AuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "phase6.db")
        self.keystore_dir = os.path.join(self.tmpdir.name, "keys")
        self.db_url = f"sqlite:///{self.db_path.replace(os.sep, '/')}"

        self.original_engine = api_module.engine
        self.original_auth_limiter = api_module.auth_rate_limiter
        self.original_api_limiter = api_module.api_rate_limiter

        self.engine = api_module.create_persistent_engine(
            self.db_url, auto_create_tables=True, keystore_dir=self.keystore_dir
        )
        api_module.engine = self.engine
        api_module.auth_rate_limiter = SlidingWindowRateLimiter(max_requests=100)
        api_module.api_rate_limiter = SlidingWindowRateLimiter(max_requests=200)
        self.client = TestClient(api_module.app)

        # Bootstrap org-1 agents and org-2 attacker agent
        self.client.post(
            "/agents", json={"agent_id": "root", "controller": "org-1"}
        )
        self.client.post(
            "/agents", json={"agent_id": "child", "controller": "org-1"}
        )
        self.client.post(
            "/agents", json={"agent_id": "other", "controller": "org-2"}
        )

    def tearDown(self):
        self.engine._tx.session_factory.kw["bind"].dispose()
        api_module.engine = self.original_engine
        api_module.auth_rate_limiter = self.original_auth_limiter
        api_module.api_rate_limiter = self.original_api_limiter
        self.tmpdir.cleanup()

    def _signed_post(self, owner_type: str, owner_id: str, path: str, body: dict):
        hdrs, raw = signed_headers(
            self.engine, owner_type, owner_id, "POST", path, body
        )
        return self.client.post(path, content=raw, headers=hdrs)

    def _signed_get(self, owner_type: str, owner_id: str, path: str):
        hdrs, _ = signed_headers(self.engine, owner_type, owner_id, "GET", path)
        return self.client.get(path, headers=hdrs)

    def test_valid_agent_and_controller_challenge_response_authentication(self):
        for owner_type, owner_id in [("agent", "root"), ("controller", "org-1")]:
            chal_resp = self.client.post(
                "/auth/challenge",
                json={"owner_type": owner_type, "owner_id": owner_id},
            )
            self.assertEqual(chal_resp.status_code, 200)
            chal = chal_resp.json()

            priv = self.engine._private_key_store.get_private_key(chal["key_id"])
            assert priv is not None
            payload = canonical_challenge_payload(
                chal["challenge_id"],
                chal["nonce"],
                chal["owner_type"],
                chal["owner_id"],
                chal["key_id"],
                chal["expires_at"],
            )
            sig = self.engine._crypto.sign(priv, payload)

            verify_resp = self.client.post(
                "/auth/verify",
                json={"challenge_id": chal["challenge_id"], "signature": sig},
            )
            self.assertEqual(verify_resp.status_code, 200)
            self.assertTrue(verify_resp.json()["authenticated"])
            self.assertEqual(verify_resp.json()["owner_type"], owner_type)
            self.assertEqual(verify_resp.json()["owner_id"], owner_id)

    def test_invalid_challenge_and_request_signatures_rejected(self):
        chal = self.client.post(
            "/auth/challenge", json={"owner_type": "agent", "owner_id": "root"}
        ).json()
        bad_verify = self.client.post(
            "/auth/verify",
            json={"challenge_id": chal["challenge_id"], "signature": "A" * 86},
        )
        self.assertEqual(bad_verify.status_code, 401)

        # Signed request with invalid signature
        hdrs, _ = signed_headers(self.engine, "agent", "root", "GET", "/agents")
        hdrs["X-DELEGATE-SIGNATURE"] = "B" * 86
        resp = self.client.get("/agents", headers=hdrs)
        self.assertEqual(resp.status_code, 401)

        # Unauthenticated request
        self.assertEqual(self.client.get("/agents").status_code, 401)

    def test_expired_and_reused_challenge_rejected(self):
        with patch("delegate_x.auth.time.time", return_value=1000.0):
            chal = self.client.post(
                "/auth/challenge", json={"owner_type": "agent", "owner_id": "root"}
            ).json()

        priv = self.engine._private_key_store.get_private_key(chal["key_id"])
        assert priv is not None
        payload = canonical_challenge_payload(
            chal["challenge_id"],
            chal["nonce"],
            chal["owner_type"],
            chal["owner_id"],
            chal["key_id"],
            chal["expires_at"],
        )
        sig = self.engine._crypto.sign(priv, payload)

        with patch("delegate_x.auth.time.time", return_value=2000.0):
            expired = self.client.post(
                "/auth/verify",
                json={"challenge_id": chal["challenge_id"], "signature": sig},
            )
            self.assertEqual(expired.status_code, 401)

        # Issue a fresh challenge and verify it twice -> second attempt fails
        fresh = self.client.post(
            "/auth/challenge", json={"owner_type": "agent", "owner_id": "root"}
        ).json()
        priv2 = self.engine._private_key_store.get_private_key(fresh["key_id"])
        assert priv2 is not None
        sig2 = self.engine._crypto.sign(
            priv2,
            canonical_challenge_payload(
                fresh["challenge_id"],
                fresh["nonce"],
                fresh["owner_type"],
                fresh["owner_id"],
                fresh["key_id"],
                fresh["expires_at"],
            ),
        )
        self.assertEqual(
            self.client.post(
                "/auth/verify",
                json={"challenge_id": fresh["challenge_id"], "signature": sig2},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/auth/verify",
                json={"challenge_id": fresh["challenge_id"], "signature": sig2},
            ).status_code,
            401,
        )

    def test_unknown_and_revoked_key_rejected(self):
        hdrs, _ = signed_headers(self.engine, "agent", "root", "GET", "/agents")
        bad_key_hdrs = {**hdrs, "X-DELEGATE-KEY-ID": "unknown-key-id"}
        self.assertEqual(
            self.client.get("/agents", headers=bad_key_hdrs).status_code, 401
        )

        root_key = self.engine._key_repo.get_active_for_owner("agent", "root")
        assert root_key is not None
        self.engine.revoke_key(root_key.key_id)

        self.assertEqual(self.client.get("/agents", headers=hdrs).status_code, 401)
        self.assertEqual(
            self.client.post(
                "/auth/challenge",
                json={"owner_type": "agent", "owner_id": "root", "key_id": root_key.key_id},
            ).status_code,
            401,
        )

    def test_request_replay_body_tamper_method_path_and_timestamp_rejected(self):
        # 1. Replay same signed request
        hdrs, _ = signed_headers(self.engine, "agent", "root", "GET", "/agents")
        self.assertEqual(self.client.get("/agents", headers=hdrs).status_code, 200)
        self.assertEqual(self.client.get("/agents", headers=hdrs).status_code, 401)

        # 2. Modified request body after signing
        body = {
            "issuer": "root",
            "subject": "child",
            "capabilities": ["supplier:read"],
        }
        post_hdrs, _ = signed_headers(
            self.engine, "controller", "org-1", "POST", "/delegations", body
        )
        tampered_body = b'{"issuer":"root","subject":"other","capabilities":["supplier:read"]}'
        self.assertEqual(
            self.client.post(
                "/delegations", content=tampered_body, headers=post_hdrs
            ).status_code,
            401,
        )

        # 3. Modified HTTP path or method
        path_hdrs, _ = signed_headers(self.engine, "agent", "root", "GET", "/agents")
        self.assertEqual(
            self.client.get("/delegations", headers=path_hdrs).status_code, 401
        )

        # 4. Expired request timestamp
        old_ts = int(time.time()) - 300
        old_hdrs, _ = signed_headers(
            self.engine, "agent", "root", "GET", "/agents", timestamp=old_ts
        )
        self.assertEqual(self.client.get("/agents", headers=old_hdrs).status_code, 401)

    def test_impersonation_and_unauthorized_controller_and_revocation_blocked(self):
        # Agent cannot approve root delegation even if sending controller_approval="org-1"
        agent_root_attempt = self._signed_post(
            "agent",
            "root",
            "/delegations",
            {
                "issuer": "root",
                "subject": "child",
                "capabilities": ["supplier:read", "delegation:delegate"],
                "controller_approval": "org-1",
            },
        )
        self.assertEqual(agent_root_attempt.status_code, 403)

        # Wrong controller (org-2) cannot approve org-1 root delegation
        wrong_ctrl = self._signed_post(
            "controller",
            "org-2",
            "/delegations",
            {
                "issuer": "root",
                "subject": "child",
                "capabilities": ["supplier:read", "delegation:delegate"],
                "controller_approval": "org-1",
            },
        )
        self.assertEqual(wrong_ctrl.status_code, 403)

        # Legitimate controller org-1 issues root delegation
        root_del = self._signed_post(
            "controller",
            "org-1",
            "/delegations",
            {
                "issuer": "root",
                "subject": "child",
                "capabilities": ["supplier:read", "delegation:delegate"],
            },
        )
        self.assertEqual(root_del.status_code, 201)
        root_did = root_del.json()["delegation_id"]

        # Agent 'other' cannot impersonate 'child' to issue child delegation
        impersonate_issuer = self._signed_post(
            "agent",
            "other",
            "/delegations",
            {
                "issuer": "child",
                "subject": "other",
                "capabilities": ["supplier:read"],
                "parent_id": root_did,
            },
        )
        self.assertEqual(impersonate_issuer.status_code, 403)

        # Agent 'other' cannot impersonate 'child' on /authorize
        impersonate_auth = self._signed_post(
            "agent",
            "other",
            "/authorize",
            {
                "delegation_id": root_did,
                "acting_agent": "child",
                "capability": "supplier:read",
            },
        )
        self.assertEqual(impersonate_auth.status_code, 403)

        # Legitimate 'child' CAN authorize
        ok_auth = self._signed_post(
            "agent",
            "child",
            "/authorize",
            {
                "delegation_id": root_did,
                "acting_agent": "child",
                "capability": "supplier:read",
            },
        )
        self.assertEqual(ok_auth.status_code, 200)
        self.assertTrue(ok_auth.json()["allowed"])

        # Agent 'other' cannot revoke even if spoofing revoker="org-1"
        spoof_revoke = self._signed_post(
            "agent",
            "other",
            f"/delegations/{root_did}/revoke",
            {"revoker": "org-1"},
        )
        self.assertEqual(spoof_revoke.status_code, 403)

        # Legitimate controller 'org-1' CAN revoke
        ok_revoke = self._signed_post(
            "controller",
            "org-1",
            f"/delegations/{root_did}/revoke",
            {},
        )
        self.assertEqual(ok_revoke.status_code, 200)
        self.assertEqual(ok_revoke.json()["revoked"], [root_did])

    def test_protected_key_rotation_and_revocation(self):
        # 'other' (agent or controller org-2) cannot view, rotate, or revoke 'root' keys
        self.assertEqual(
            self._signed_get("agent", "other", "/agents/root/keys").status_code, 403
        )
        self.assertEqual(
            self._signed_post(
                "agent", "other", "/agents/root/keys/rotate", {}
            ).status_code,
            403,
        )
        self.assertEqual(
            self._signed_post(
                "controller", "org-2", "/agents/root/keys/rotate", {}
            ).status_code,
            403,
        )

        # 'root' itself CAN rotate its own key
        rot = self._signed_post("agent", "root", "/agents/root/keys/rotate", {})
        self.assertEqual(rot.status_code, 200)
        new_key_id = rot.json()["key_id"]

        # 'other' cannot revoke new_key_id
        self.assertEqual(
            self._signed_post(
                "agent", "other", f"/keys/{new_key_id}/revoke", {}
            ).status_code,
            403,
        )

        # 'org-1' controller CAN revoke its agent's key
        rev = self._signed_post(
            "controller", "org-1", f"/keys/{new_key_id}/revoke", {}
        )
        self.assertEqual(rev.status_code, 200)
        self.assertEqual(rev.json()["status"], "revoked")

    def test_rate_limiting_enforced(self):
        api_module.auth_rate_limiter = SlidingWindowRateLimiter(max_requests=2)
        self.assertEqual(
            self.client.post(
                "/auth/challenge", json={"owner_type": "agent", "owner_id": "root"}
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/auth/challenge", json={"owner_type": "agent", "owner_id": "root"}
            ).status_code,
            200,
        )
        limited = self.client.post(
            "/auth/challenge", json={"owner_type": "agent", "owner_id": "root"}
        )
        self.assertEqual(limited.status_code, 429)
        self.assertIn("Retry-After", limited.headers)


if __name__ == "__main__":
    unittest.main()
