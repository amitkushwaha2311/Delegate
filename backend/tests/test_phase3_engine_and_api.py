import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from fastapi.testclient import TestClient

from delegate_x import api as api_module
from delegate_x.engine import (
    AuthorizationError,
    ConflictError,
    DelegationEngine,
    InvalidRequestError,
    ResourceNotFoundError,
)
from tests.auth_helpers import signed_headers


class Phase3EngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = DelegationEngine(
            b"test-only-secret-key-32-bytes!!", max_chain_depth=3
        )
        for aid in ("root", "child", "grandchild", "leaf", "sibling"):
            self.engine.register_agent(aid, "org-1", aid.title())

    def test_three_level_delegation_chain(self):
        d1 = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read", "credential:verify", "delegation:delegate"],
            controller_approval="org-1",
        )
        d2 = self.engine.issue_delegation(
            "child",
            "grandchild",
            ["supplier:read", "delegation:delegate"],
            parent_id=d1.delegation_id,
        )
        d3 = self.engine.issue_delegation(
            "grandchild",
            "leaf",
            ["supplier:read"],
            parent_id=d2.delegation_id,
        )

        res = self.engine.authorize(d3.delegation_id, "leaf", "supplier:read")
        self.assertTrue(res["allowed"])
        self.assertTrue(res["chain_valid"])

        with self.assertRaisesRegex(AuthorizationError, "capability not granted"):
            self.engine.authorize(d3.delegation_id, "leaf", "credential:verify")

    def test_max_delegation_chain_depth_enforced(self):
        self.engine.register_agent("extra", "org-1", "Extra")
        d1 = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read", "delegation:delegate"],
            controller_approval="org-1",
        )
        d2 = self.engine.issue_delegation(
            "child",
            "grandchild",
            ["supplier:read", "delegation:delegate"],
            parent_id=d1.delegation_id,
        )
        d3 = self.engine.issue_delegation(
            "grandchild",
            "leaf",
            ["supplier:read", "delegation:delegate"],
            parent_id=d2.delegation_id,
        )
        with self.assertRaisesRegex(InvalidRequestError, "maximum depth"):
            self.engine.issue_delegation(
                "leaf",
                "extra",
                ["supplier:read"],
                parent_id=d3.delegation_id,
            )

    def test_expired_parent_delegation_blocks_child_and_authorization(self):
        with patch("delegate_x.engine.time.time", return_value=1000.0):
            parent = self.engine.issue_delegation(
                "root",
                "child",
                ["supplier:read", "delegation:delegate"],
                ttl_seconds=10,
                controller_approval="org-1",
            )
            child = self.engine.issue_delegation(
                "child",
                "grandchild",
                ["supplier:read"],
                ttl_seconds=60,
                parent_id=parent.delegation_id,
            )
            self.assertEqual(child.expires_at, 1010)

        with patch("delegate_x.engine.time.time", return_value=1010.0):
            with self.assertRaisesRegex(AuthorizationError, "expired"):
                self.engine.authorize(child.delegation_id, "grandchild", "supplier:read")
            with self.assertRaisesRegex(AuthorizationError, "expired"):
                self.engine.issue_delegation(
                    "child",
                    "sibling",
                    ["supplier:read"],
                    parent_id=parent.delegation_id,
                )

    def test_middle_node_revocation_invalidates_descendants_only(self):
        d1 = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read", "delegation:delegate"],
            controller_approval="org-1",
        )
        d2 = self.engine.issue_delegation(
            "child",
            "grandchild",
            ["supplier:read", "delegation:delegate"],
            parent_id=d1.delegation_id,
        )
        d3 = self.engine.issue_delegation(
            "grandchild",
            "leaf",
            ["supplier:read"],
            parent_id=d2.delegation_id,
        )

        revoked = self.engine.revoke(d2.delegation_id, "child")
        self.assertEqual(set(revoked), {d2.delegation_id, d3.delegation_id})

        with self.assertRaisesRegex(AuthorizationError, "revoked"):
            self.engine.authorize(d3.delegation_id, "leaf", "supplier:read")

        # Parent d1 remains active
        self.assertTrue(
            self.engine.authorize(d1.delegation_id, "child", "supplier:read")["allowed"]
        )

    def test_sibling_delegation_preserved_on_branch_revocation(self):
        root_grant = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read", "delegation:delegate"],
            controller_approval="org-1",
        )
        branch_a = self.engine.issue_delegation(
            "child",
            "grandchild",
            ["supplier:read"],
            parent_id=root_grant.delegation_id,
        )
        branch_b = self.engine.issue_delegation(
            "child",
            "sibling",
            ["supplier:read"],
            parent_id=root_grant.delegation_id,
        )

        self.engine.revoke(branch_a.delegation_id, "child")
        with self.assertRaisesRegex(AuthorizationError, "revoked"):
            self.engine.authorize(branch_a.delegation_id, "grandchild", "supplier:read")

        self.assertTrue(
            self.engine.authorize(branch_b.delegation_id, "sibling", "supplier:read")[
                "allowed"
            ]
        )

    def test_duplicate_revocation_does_not_duplicate_audit_event(self):
        d = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read"],
            controller_approval="org-1",
        )
        first = self.engine.revoke(d.delegation_id, "org-1")
        second = self.engine.revoke(d.delegation_id, "org-1")

        self.assertEqual(first, [d.delegation_id])
        self.assertEqual(second, [])
        revoked_events = [
            e for e in self.engine.list_audit_log() if e["event"] == "delegation.revoked"
        ]
        self.assertEqual(len(revoked_events), 1)

    def test_whitespace_only_identifiers_rejected(self):
        with self.assertRaises(InvalidRequestError):
            self.engine.register_agent("   ", "org-1")
        with self.assertRaises(InvalidRequestError):
            self.engine.register_agent("valid-agent", "   ")
        with self.assertRaises(InvalidRequestError):
            self.engine.issue_delegation(
                "   ", "child", ["supplier:read"], controller_approval="org-1"
            )
        with self.assertRaises(InvalidRequestError):
            self.engine.authorize("   ", "child", "supplier:read")
        with self.assertRaises(InvalidRequestError):
            self.engine.revoke("   ", "org-1")

    def test_denied_authorization_and_security_failures_are_audited(self):
        d = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read"],
            controller_approval="org-1",
        )
        with self.assertRaises(AuthorizationError):
            self.engine.authorize(d.delegation_id, "child", "payment:send")
        with self.assertRaises(AuthorizationError):
            self.engine.issue_delegation(
                "root", "child", ["supplier:read"], controller_approval="attacker"
            )
        with self.assertRaises(AuthorizationError):
            self.engine.revoke(d.delegation_id, "attacker")

        events = [e["event"] for e in self.engine.list_audit_log()]
        self.assertIn("authorization.denied", events)
        self.assertIn("delegation.denied", events)
        self.assertIn("revocation.denied", events)

    def test_concurrent_agent_registration_is_thread_safe(self):
        def register_same(_idx: int):
            try:
                self.engine.register_agent("race-agent", "org-1", "Race")
                return "created"
            except ConflictError:
                return "conflict"

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(register_same, range(24)))

        self.assertEqual(results.count("created"), 1)
        self.assertEqual(results.count("conflict"), 23)

    def test_concurrent_delegation_issuance_and_revocation(self):
        parent = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read", "delegation:delegate"],
            controller_approval="org-1",
        )

        def issue_child(i: int):
            try:
                return self.engine.issue_delegation(
                    "child",
                    "grandchild",
                    ["supplier:read"],
                    ttl_seconds=600 + i,
                    parent_id=parent.delegation_id,
                )
            except AuthorizationError:
                return None

        with ThreadPoolExecutor(max_workers=10) as pool:
            futures = [pool.submit(issue_child, i) for i in range(20)]
            rev_future = pool.submit(self.engine.revoke, parent.delegation_id, "org-1")
            issued = [f.result() for f in futures]
            rev_future.result()

        # Any child issued before revoke might have been caught by revoke, or any issued
        # after revoke failed; after a final revoke sweep all must be unauthorized.
        self.engine.revoke(parent.delegation_id, "org-1")
        for d in issued:
            if d is not None:
                with self.assertRaises(AuthorizationError):
                    self.engine.authorize(d.delegation_id, "grandchild", "supplier:read")


class Phase3ApiErrorMappingTests(unittest.TestCase):
    def setUp(self):
        api_module.engine = DelegationEngine(
            b"test-only-secret-key-32-bytes!!", max_chain_depth=2
        )
        self.client = TestClient(api_module.app)
        self.client.post(
            "/agents",
            json={"agent_id": "root", "controller": "org-1", "display_name": "Root"},
        )
        self.client.post(
            "/agents",
            json={"agent_id": "child", "controller": "org-1", "display_name": "Child"},
        )

    def _signed_post(self, owner_type: str, owner_id: str, path: str, body: dict):
        headers, raw = signed_headers(
            api_module.engine, owner_type, owner_id, "POST", path, body
        )
        return self.client.post(path, content=raw, headers=headers)

    def test_http_error_status_codes(self):
        self.client.post(
            "/agents",
            json={"agent_id": "attacker-agent", "controller": "attacker"},
        )

        # 409 Conflict: duplicate agent
        dup = self.client.post(
            "/agents", json={"agent_id": "root", "controller": "org-1"}
        )
        self.assertEqual(dup.status_code, 409)

        # 422 Unprocessable Entity: whitespace-only identifier & extra field
        ws = self.client.post(
            "/agents", json={"agent_id": "   ", "controller": "org-1"}
        )
        self.assertEqual(ws.status_code, 422)
        extra = self.client.post(
            "/agents",
            json={"agent_id": "new-agent", "controller": "org-1", "unexpected": True},
        )
        self.assertEqual(extra.status_code, 422)

        # 400 Bad Request: wildcard capability & self-delegation
        bad_cap = self._signed_post(
            "controller",
            "org-1",
            "/delegations",
            {
                "issuer": "root",
                "subject": "child",
                "capabilities": ["supplier:*"],
            },
        )
        self.assertEqual(bad_cap.status_code, 400)

        self_del = self._signed_post(
            "controller",
            "org-1",
            "/delegations",
            {
                "issuer": "root",
                "subject": "root",
                "capabilities": ["supplier:read"],
            },
        )
        self.assertEqual(self_del.status_code, 400)

        # 404 Not Found: missing agent / missing delegation
        missing_agent = self._signed_post(
            "controller",
            "org-1",
            "/delegations",
            {
                "issuer": "missing",
                "subject": "child",
                "capabilities": ["supplier:read"],
            },
        )
        self.assertEqual(missing_agent.status_code, 404)

        missing_auth = self._signed_post(
            "agent",
            "child",
            "/authorize",
            {
                "delegation_id": "non-existent-id",
                "acting_agent": "child",
                "capability": "supplier:read",
            },
        )
        self.assertEqual(missing_auth.status_code, 404)

        missing_revoke = self._signed_post(
            "controller",
            "org-1",
            "/delegations/non-existent-id/revoke",
            {"revoker": "org-1"},
        )
        self.assertEqual(missing_revoke.status_code, 404)

        # 403 Forbidden: wrong controller & denied capability
        bad_ctrl = self._signed_post(
            "controller",
            "attacker",
            "/delegations",
            {
                "issuer": "root",
                "subject": "child",
                "capabilities": ["supplier:read"],
            },
        )
        self.assertEqual(bad_ctrl.status_code, 403)

        issued = self._signed_post(
            "controller",
            "org-1",
            "/delegations",
            {
                "issuer": "root",
                "subject": "child",
                "capabilities": ["supplier:read"],
            },
        )
        self.assertEqual(issued.status_code, 201)
        did = issued.json()["delegation_id"]

        denied = self._signed_post(
            "agent",
            "child",
            "/authorize",
            {
                "delegation_id": did,
                "acting_agent": "child",
                "capability": "payment:send",
            },
        )
        self.assertEqual(denied.status_code, 403)


if __name__ == "__main__":
    unittest.main()

