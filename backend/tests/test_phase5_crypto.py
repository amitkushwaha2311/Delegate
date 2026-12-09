import base64
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from delegate_x import api as api_module
from delegate_x.crypto import EncryptedFilePrivateKeyStore
from delegate_x.engine import AuthorizationError, DelegationEngine
from tests.auth_helpers import signed_headers


class Phase5CryptographyTests(unittest.TestCase):
    def setUp(self):
        self.engine = DelegationEngine()
        self.engine.register_agent("root", "org-1", "Root Agent")
        self.engine.register_agent("child", "org-1", "Child Agent")
        self.engine.register_agent("grandchild", "org-1", "Grandchild Agent")

    def test_valid_ed25519_signature_verification(self):
        d = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read"],
            controller_approval="org-1",
        )
        self.assertTrue(d.key_id)
        self.assertTrue(d.signature)
        res = self.engine.authorize(d.delegation_id, "child", "supplier:read")
        self.assertTrue(res["allowed"])

    def test_invalid_signature_is_rejected(self):
        d = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read"],
            controller_approval="org-1",
        )
        stored = self.engine._delegation_repo.get(d.delegation_id)
        assert stored is not None
        stored.signature = "A" * 86
        with self.assertRaisesRegex(AuthorizationError, "signature invalid"):
            self.engine.authorize(d.delegation_id, "child", "supplier:read")

    def test_payload_tampering_rejected(self):
        d = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read"],
            controller_approval="org-1",
        )
        stored = self.engine._delegation_repo.get(d.delegation_id)
        assert stored is not None

        # Tamper with capabilities without re-signing
        stored.capabilities = ["supplier:read", "payment:send"]
        with self.assertRaisesRegex(AuthorizationError, "signature invalid"):
            self.engine.authorize(d.delegation_id, "child", "payment:send")

        # Restore capabilities, tamper with expiry
        stored.capabilities = ["supplier:read"]
        stored.expires_at += 5000
        with self.assertRaisesRegex(AuthorizationError, "signature invalid"):
            self.engine.authorize(d.delegation_id, "child", "supplier:read")

    def test_wrong_issuer_public_key_rejected(self):
        d = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read"],
            controller_approval="org-1",
        )
        # Replace delegation's key_id with child's active key_id
        child_key = self.engine._key_repo.get_active_for_owner("agent", "child")
        assert child_key is not None
        stored = self.engine._delegation_repo.get(d.delegation_id)
        assert stored is not None
        stored.key_id = child_key.key_id

        with self.assertRaisesRegex(AuthorizationError, "does not belong to issuer"):
            self.engine.authorize(d.delegation_id, "child", "supplier:read")

    def test_unknown_key_identifier_rejected(self):
        d = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read"],
            controller_approval="org-1",
        )
        stored = self.engine._delegation_repo.get(d.delegation_id)
        assert stored is not None
        stored.key_id = "non-existent-key-id"

        with self.assertRaisesRegex(AuthorizationError, "unknown signing key"):
            self.engine.authorize(d.delegation_id, "child", "supplier:read")

    def test_revoked_and_expired_keys_cannot_authorize_or_sign(self):
        d = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read"],
            controller_approval="org-1",
        )
        self.engine.revoke_key(d.key_id)

        with self.assertRaisesRegex(AuthorizationError, "signing key revoked"):
            self.engine.authorize(d.delegation_id, "child", "supplier:read")

        with self.assertRaisesRegex(AuthorizationError, "no active signing key"):
            self.engine.issue_delegation(
                "root",
                "child",
                ["supplier:read"],
                controller_approval="org-1",
            )

        # Rotate to a key with a short expiration and advance time past expiry
        with patch("delegate_x.engine.time.time", return_value=1000.0):
            expiring_key = self.engine.rotate_agent_key("root", expires_at=1050)
            d2 = self.engine.issue_delegation(
                "root",
                "child",
                ["supplier:read"],
                ttl_seconds=3600,
                controller_approval="org-1",
            )
            self.assertEqual(d2.key_id, expiring_key.key_id)

        with patch("delegate_x.engine.time.time", return_value=1050.0):
            with self.assertRaisesRegex(AuthorizationError, "signing key expired"):
                self.engine.authorize(d2.delegation_id, "child", "supplier:read")
            with self.assertRaisesRegex(AuthorizationError, "signing key expired"):
                self.engine.issue_delegation(
                    "root",
                    "child",
                    ["supplier:read"],
                    controller_approval="org-1",
                )

    def test_key_rotation_and_historical_signature_verification(self):
        old_delegation = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read"],
            controller_approval="org-1",
        )
        old_key_id = old_delegation.key_id

        rotated = self.engine.rotate_agent_key("root")
        self.assertNotEqual(rotated.key_id, old_key_id)
        self.assertEqual(rotated.status, "active")

        old_record = self.engine._key_repo.get(old_key_id)
        assert old_record is not None
        self.assertEqual(old_record.status, "rotated")

        # Historical delegation signed with rotated key still verifies
        self.assertTrue(
            self.engine.authorize(
                old_delegation.delegation_id, "child", "supplier:read"
            )["allowed"]
        )

        # New delegations are signed with the new active key
        new_delegation = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read"],
            controller_approval="org-1",
        )
        self.assertEqual(new_delegation.key_id, rotated.key_id)
        self.assertTrue(
            self.engine.authorize(
                new_delegation.delegation_id, "child", "supplier:read"
            )["allowed"]
        )

    def test_delegation_chain_signature_verification(self):
        parent = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read", "delegation:delegate"],
            controller_approval="org-1",
        )
        child = self.engine.issue_delegation(
            "child",
            "grandchild",
            ["supplier:read"],
            parent_id=parent.delegation_id,
        )

        # Tamper with parent's signature
        stored_parent = self.engine._delegation_repo.get(parent.delegation_id)
        assert stored_parent is not None
        stored_parent.signature = "B" * 86

        with self.assertRaisesRegex(AuthorizationError, "signature invalid"):
            self.engine.authorize(child.delegation_id, "grandchild", "supplier:read")

    def test_private_keys_never_exposed_via_api_or_audit_or_repr(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "leak_test.db")
            keystore_dir = os.path.join(tmpdir, "keys")
            db_url = f"sqlite:///{db_path.replace(os.sep, '/')}"

            original_engine = api_module.engine
            test_engine = api_module.create_persistent_engine(
                db_url, auto_create_tables=True, keystore_dir=keystore_dir
            )
            api_module.engine = test_engine
            try:
                client = TestClient(api_module.app)
                client.post(
                    "/agents",
                    json={"agent_id": "root", "controller": "org-1"},
                )
                client.post(
                    "/agents",
                    json={"agent_id": "child", "controller": "org-1"},
                )
                del_body = {
                    "issuer": "root",
                    "subject": "child",
                    "capabilities": ["supplier:read"],
                }
                del_hdrs, del_raw = signed_headers(
                    test_engine, "controller", "org-1", "POST", "/delegations", del_body
                )
                client.post("/delegations", content=del_raw, headers=del_hdrs)

                keys_hdrs, _ = signed_headers(
                    test_engine, "agent", "root", "GET", "/agents/root/keys"
                )
                keys_resp = client.get("/agents/root/keys", headers=keys_hdrs)
                self.assertEqual(keys_resp.status_code, 200)
                root_key_id = keys_resp.json()[0]["key_id"]
                priv_bytes = test_engine._private_key_store.get_private_key(
                    root_key_id
                )
                assert priv_bytes is not None
                priv_b64 = (
                    base64.urlsafe_b64encode(priv_bytes).decode("ascii").rstrip("=")
                )
                priv_hex = priv_bytes.hex()

                agents_hdrs, _ = signed_headers(
                    test_engine, "agent", "root", "GET", "/agents"
                )
                dels_hdrs, _ = signed_headers(
                    test_engine, "agent", "root", "GET", "/delegations"
                )
                audit_hdrs, _ = signed_headers(
                    test_engine, "agent", "root", "GET", "/audit"
                )

                all_responses = "".join(
                    [
                        client.get("/agents", headers=agents_hdrs).text,
                        keys_resp.text,
                        client.get("/delegations", headers=dels_hdrs).text,
                        client.get("/audit", headers=audit_hdrs).text,
                        repr(test_engine._private_key_store),
                    ]
                )
                self.assertNotIn(priv_b64, all_responses)
                self.assertNotIn(priv_hex, all_responses)
                self.assertNotIn("private_key", all_responses)

                # Verify EncryptedFilePrivateKeyStore persists across restart
                restarted_store = EncryptedFilePrivateKeyStore(keystore_dir)
                self.assertEqual(
                    restarted_store.get_private_key(root_key_id), priv_bytes
                )
            finally:
                test_engine._tx.session_factory.kw["bind"].dispose()
                api_module.engine = original_engine


if __name__ == "__main__":
    unittest.main()

