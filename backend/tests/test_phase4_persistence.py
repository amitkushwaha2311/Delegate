import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from delegate_x import api as api_module
from delegate_x.db import create_db_engine, create_session_factory
from delegate_x.engine import AuthorizationError, ConflictError, DelegationEngine
from delegate_x.models import Base
from delegate_x.repositories import build_sqlalchemy_repositories
from tests.auth_helpers import signed_headers


class Phase4PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_delegate_x.db")
        self.keystore_dir = os.path.join(self.tmpdir.name, "keystore")
        self.db_url = f"sqlite:///{self.db_path.replace(os.sep, '/')}"
        self.engine = api_module.create_persistent_engine(
            self.db_url, auto_create_tables=True, keystore_dir=self.keystore_dir
        )

    def tearDown(self):
        # Dispose SQLAlchemy engine connections before deleting temp directory on Windows.
        self.engine._tx.session_factory.kw["bind"].dispose()
        self.tmpdir.cleanup()

    def _new_engine_instance(self) -> DelegationEngine:
        return api_module.create_persistent_engine(
            self.db_url, auto_create_tables=False, keystore_dir=self.keystore_dir
        )

    def test_agent_delegation_expiry_and_parent_child_persistence(self):
        self.engine.register_agent("root", "org-1", "Root Agent")
        self.engine.register_agent("child", "org-1", "Child Agent")
        self.engine.register_agent("grandchild", "org-1", "Grandchild Agent")

        parent = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read", "delegation:delegate"],
            ttl_seconds=1200,
            controller_approval="org-1",
        )
        child = self.engine.issue_delegation(
            "child",
            "grandchild",
            ["supplier:read"],
            ttl_seconds=3600,
            parent_id=parent.delegation_id,
        )

        # Verify child expiry was capped by parent expiry and persisted
        self.assertEqual(child.expires_at, parent.expires_at)

        # Simulate restart with fresh engine pointing to the same database
        restarted = self._new_engine_instance()
        try:
            agents = {a.agent_id: a for a in restarted.list_agents()}
            self.assertEqual(set(agents.keys()), {"root", "child", "grandchild"})
            res = restarted.authorize(child.delegation_id, "grandchild", "supplier:read")
            self.assertTrue(res["allowed"])
        finally:
            restarted._tx.session_factory.kw["bind"].dispose()

    def test_revocation_cascade_and_audit_persist_across_restart(self):
        self.engine.register_agent("root", "org-1", "Root")
        self.engine.register_agent("child", "org-1", "Child")
        self.engine.register_agent("leaf", "org-1", "Leaf")

        d1 = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read", "delegation:delegate"],
            controller_approval="org-1",
        )
        d2 = self.engine.issue_delegation(
            "child",
            "leaf",
            ["supplier:read"],
            parent_id=d1.delegation_id,
        )
        with self.assertRaises(AuthorizationError):
            self.engine.authorize(d2.delegation_id, "leaf", "payment:send")

        revoked = self.engine.revoke(d1.delegation_id, "org-1")
        self.assertEqual(set(revoked), {d1.delegation_id, d2.delegation_id})

        restarted = self._new_engine_instance()
        try:
            with self.assertRaisesRegex(AuthorizationError, "revoked"):
                restarted.authorize(d2.delegation_id, "leaf", "supplier:read")

            events = [e["event"] for e in restarted.list_audit_log()]
            self.assertIn("agent.registered", events)
            self.assertIn("delegation.issued", events)
            self.assertIn("authorization.denied", events)
            self.assertIn("delegation.revoked", events)
        finally:
            restarted._tx.session_factory.kw["bind"].dispose()

    def test_transaction_rollback_prevents_partial_delegation(self):
        self.engine.register_agent("root", "org-1", "Root")
        self.engine.register_agent("child", "org-1", "Child")

        with patch.object(
            self.engine._audit_repo,
            "append",
            side_effect=RuntimeError("simulated audit failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "simulated audit failure"):
                self.engine.issue_delegation(
                    "root",
                    "child",
                    ["supplier:read"],
                    controller_approval="org-1",
                )

        # Delegation must have been rolled back
        self.assertEqual(self.engine.list_delegations(), [])

    def test_duplicate_agent_and_duplicate_revocation_rejected_or_deduped(self):
        self.engine.register_agent("root", "org-1", "Root")
        with self.assertRaises(ConflictError):
            self.engine.register_agent("root", "org-1", "Root Dup")

        self.engine.register_agent("child", "org-1", "Child")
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

        # Confirm only 1 row exists in revocations table
        db_engine = self.engine._tx.session_factory.kw["bind"]
        with db_engine.connect() as conn:
            count = conn.execute(
                text("SELECT COUNT(*) FROM revocations")
            ).scalar_one()
        self.assertEqual(count, 1)

    def test_concurrent_database_operations(self):
        self.engine.register_agent("root", "org-1", "Root")
        self.engine.register_agent("child", "org-1", "Child")
        parent = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read", "delegation:delegate"],
            controller_approval="org-1",
        )

        def register_worker(idx: int):
            try:
                self.engine.register_agent(f"agent-{idx % 4}", "org-1")
                return "created"
            except ConflictError:
                return "conflict"

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(register_worker, range(16)))

        self.assertEqual(results.count("created"), 4)
        self.assertEqual(results.count("conflict"), 12)

        def issue_child(idx: int):
            return self.engine.issue_delegation(
                "child",
                f"agent-{idx % 4}",
                ["supplier:read"],
                ttl_seconds=300 + idx,
                parent_id=parent.delegation_id,
            )

        with ThreadPoolExecutor(max_workers=6) as pool:
            children = list(pool.map(issue_child, range(8)))

        self.assertEqual(len(children), 8)
        revoked = self.engine.revoke(parent.delegation_id, "org-1")
        self.assertEqual(len(revoked), 9)

    def test_api_pagination_and_safe_database_failure_response(self):
        original_engine = api_module.engine
        api_module.engine = self.engine
        try:
            client = TestClient(api_module.app)
            for idx in range(5):
                res = client.post(
                    "/agents",
                    json={"agent_id": f"agent-{idx}", "controller": "org-1"},
                )
                self.assertEqual(res.status_code, 201)

            page_headers, _ = signed_headers(
                self.engine, "controller", "org-1", "GET", "/agents"
            )
            page = client.get("/agents?limit=2&offset=1", headers=page_headers)
            self.assertEqual(page.status_code, 200)
            self.assertEqual(len(page.json()), 2)

            # Simulate database outage and verify 503 with no leaked URL/secrets
            err_headers, _ = signed_headers(
                self.engine, "controller", "org-1", "GET", "/agents"
            )
            with patch.object(
                self.engine,
                "list_agents",
                side_effect=OperationalError("SELECT 1", {}, Exception("secret-dsn")),
            ):
                err = client.get("/agents", headers=err_headers)
                self.assertEqual(err.status_code, 503)
                self.assertEqual(err.json()["detail"], "database unavailable")
                self.assertNotIn("secret-dsn", err.text)
        finally:
            api_module.engine = original_engine


if __name__ == "__main__":
    unittest.main()

