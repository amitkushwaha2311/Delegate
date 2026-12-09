import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from delegate_x import api as api_module
from delegate_x.auth import AuthenticatedPrincipal, SlidingWindowRateLimiter
from delegate_x.engine import AuthorizationError, ConflictError
from delegate_x.policy import PolicyEngine, classify_risk, compute_params_hash
from tests.auth_helpers import signed_headers


class Phase11PolicyEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "phase11.db")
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
        api_module._cred_cache.clear()
        api_module._policy_cache.clear()
        api_module.auth_rate_limiter = SlidingWindowRateLimiter(max_requests=200)
        api_module.api_rate_limiter = SlidingWindowRateLimiter(max_requests=500)
        self.client = TestClient(api_module.app)

        # Register agents under org-1 and org-2
        assert self.client.post("/agents", json={"agent_id": "planner", "controller": "org-1"}).status_code in (200, 201)
        assert self.client.post("/agents", json={"agent_id": "root", "controller": "org-1"}).status_code in (200, 201)
        assert self.client.post("/agents", json={"agent_id": "child", "controller": "org-1"}).status_code in (200, 201)
        assert self.client.post("/agents", json={"agent_id": "other", "controller": "org-2"}).status_code in (200, 201)

        # Create root delegation planner -> root (read:docs, transfer:funds, write:logs, delegate)
        r_root = self._signed_post(
            "controller",
            "org-1",
            "/delegations",
            {
                "issuer": "planner",
                "subject": "root",
                "capabilities": ["read:docs", "write:logs", "transfer:funds", "delegation:delegate"],
                "ttl_seconds": 3600,
                "controller_approval": "org-1",
            },
        )
        assert r_root.status_code in (200, 201), r_root.text
        self.del_root_id = r_root.json()["delegation_id"]

        # Create attenuated child delegation root -> child (read:docs, transfer:funds)
        r_child = self._signed_post(
            "agent",
            "root",
            "/delegations",
            {
                "parent_id": self.del_root_id,
                "issuer": "root",
                "subject": "child",
                "capabilities": ["read:docs", "transfer:funds"],
                "ttl_seconds": 3600,
            },
        )
        assert r_child.status_code in (200, 201), r_child.text
        self.del_child_id = r_child.json()["delegation_id"]

    def tearDown(self):
        self.engine._tx.session_factory.kw["bind"].dispose()
        api_module.engine = self.original_engine
        api_module._auth_cache.clear()
        api_module._cred_cache.clear()
        api_module._policy_cache.clear()
        api_module.auth_rate_limiter = self.original_auth_limiter
        api_module.api_rate_limiter = self.original_api_limiter
        self.tmpdir.cleanup()

    def _signed_post(self, owner_type: str, owner_id: str, path: str, body: dict | None = None):
        hdrs, raw = signed_headers(
            self.engine, owner_type, owner_id, "POST", path, body if body is not None else {}
        )
        return self.client.post(path, content=raw, headers=hdrs)

    def _signed_get(self, owner_type: str, owner_id: str, path: str):
        hdrs, _ = signed_headers(self.engine, owner_type, owner_id, "GET", path)
        return self.client.get(path, headers=hdrs)

    def _policy_engine(self) -> PolicyEngine:
        return api_module.get_policy_engine(self.engine)

    def test_01_deny_by_default_without_matching_policy(self):
        resp = self._signed_post(
            "agent",
            "root",
            "/policy/evaluate",
            {
                "agent_id": "root",
                "delegation_id": self.del_root_id,
                "capability": "read:docs",
                "resource": "docs/readme.md",
                "action": "read",
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["decision"], "DENY")
        self.assertEqual(data["reason_code"], "NO_MATCHING_POLICY")

    def test_02_capability_mismatch_and_explicit_deny(self):
        r = self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-docs",
                "subject_agents": ["root"],
                "allowed_capabilities": ["read:docs", "write:logs"],
                "denied_capabilities": ["write:logs"],
            },
        )
        self.assertEqual(r.status_code, 200)

        # Explicitly denied capability
        ev_denied = self._signed_post(
            "agent",
            "root",
            "/policy/evaluate",
            {
                "agent_id": "root",
                "delegation_id": self.del_root_id,
                "capability": "write:logs",
                "resource": "logs/app.log",
                "action": "write",
            },
        ).json()
        self.assertEqual(ev_denied["decision"], "DENY")
        self.assertEqual(ev_denied["reason_code"], "POLICY_CAPABILITY_DENIED")

        # Capability not allowed by policy
        ev_not_allowed = self._signed_post(
            "agent",
            "root",
            "/policy/evaluate",
            {
                "agent_id": "root",
                "delegation_id": self.del_root_id,
                "capability": "transfer:funds",
                "resource": "accounts/123",
                "action": "transfer",
            },
        ).json()
        self.assertEqual(ev_not_allowed["decision"], "DENY")
        self.assertEqual(ev_not_allowed["reason_code"], "POLICY_CAPABILITY_NOT_ALLOWED")

        # Allowed LOW-risk capability -> ALLOW
        ev_allow = self._signed_post(
            "agent",
            "root",
            "/policy/evaluate",
            {
                "agent_id": "root",
                "delegation_id": self.del_root_id,
                "capability": "read:docs",
                "resource": "docs/readme.md",
                "action": "read",
            },
        ).json()
        self.assertEqual(ev_allow["decision"], "ALLOW")
        self.assertEqual(ev_allow["risk_level"], "LOW")
        self.assertEqual(ev_allow["reason_code"], "ALLOWED_BY_POLICY")

    def test_03_expired_and_revoked_delegation_denied(self):
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-all",
                "subject_agents": ["*"],
                "allowed_capabilities": ["read:docs"],
            },
        )

        # Create short-lived delegation (ttl=1s) and wait for expiry
        exp_resp = self._signed_post(
            "controller",
            "org-1",
            "/delegations",
            {
                "issuer": "planner",
                "subject": "root",
                "capabilities": ["read:docs"],
                "ttl_seconds": 1,
                "controller_approval": "org-1",
            },
        )
        self.assertIn(exp_resp.status_code, (200, 201))
        exp_id = exp_resp.json()["delegation_id"]
        time.sleep(1.2)

        ev_exp = self._signed_post(
            "agent",
            "root",
            "/policy/evaluate",
            {
                "agent_id": "root",
                "delegation_id": exp_id,
                "capability": "read:docs",
                "resource": "docs/a.md",
                "action": "read",
            },
        ).json()
        self.assertEqual(ev_exp["decision"], "DENY")
        self.assertEqual(ev_exp["reason_code"], "DELEGATION_EXPIRED")

        # Revoke del-root
        rev = self._signed_post(
            "controller",
            "org-1",
            f"/delegations/{self.del_root_id}/revoke",
            {"revoker": "org-1"},
        )
        self.assertEqual(rev.status_code, 200)

        ev_rev = self._signed_post(
            "agent",
            "root",
            "/policy/evaluate",
            {
                "agent_id": "root",
                "delegation_id": self.del_root_id,
                "capability": "read:docs",
                "resource": "docs/a.md",
                "action": "read",
            },
        ).json()
        self.assertEqual(ev_rev["decision"], "DENY")
        self.assertEqual(ev_rev["reason_code"], "DELEGATION_REVOKED")

    def test_04_parent_child_attenuation_enforced_over_broad_policy(self):
        # Policy allows write:logs for child, but del-child only has read:docs & transfer:funds
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-child",
                "subject_agents": ["child"],
                "allowed_capabilities": ["read:docs", "write:logs"],
            },
        )
        ev = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "write:logs",
                "resource": "logs/audit.log",
                "action": "write",
            },
        ).json()
        self.assertEqual(ev["decision"], "DENY")
        self.assertEqual(ev["reason_code"], "DELEGATION_CAPABILITY_DENIED")

    def test_05_policy_version_changes_invalidate_prior_approval_binding(self):
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-transfer",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
                "require_human_approval": True,
            },
        )
        ev1 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "parameters": {"amount": 100},
            },
        ).json()
        self.assertEqual(ev1["decision"], "REQUIRE_APPROVAL")
        self.assertEqual(ev1["policy_version"], 1)
        approval_id = ev1["approval_id"]

        # Approve under v1
        dec = self._signed_post(
            "controller",
            "org-1",
            f"/approvals/{approval_id}/decide",
            {"decision": "APPROVED", "reason": "ok for v1"},
        )
        self.assertEqual(dec.status_code, 200)

        # Publish policy v2
        p2 = self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-transfer",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
                "require_human_approval": True,
            },
        )
        self.assertEqual(p2.status_code, 200)
        self.assertEqual(p2.json()["version"], 2)

        # Approval bound to v1 cannot be used under v2
        ev2 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "parameters": {"amount": 100},
                "approval_id": approval_id,
            },
        ).json()
        self.assertEqual(ev2["decision"], "DENY")
        self.assertEqual(ev2["reason_code"], "APPROVAL_BINDING_MISMATCH")

    def test_06_unauthorized_policy_modification_forbidden(self):
        # Agent cannot create policy
        r_agent = self._signed_post(
            "agent",
            "root",
            "/policies",
            {
                "policy_id": "pol-rogue",
                "controller": "org-1",
                "subject_agents": ["root"],
                "allowed_capabilities": ["*"],
            },
        )
        self.assertEqual(r_agent.status_code, 403)

        # Another controller cannot create policy for org-1
        r_other = self._signed_post(
            "controller",
            "org-2",
            "/policies",
            {
                "policy_id": "pol-rogue",
                "controller": "org-1",
                "subject_agents": ["root"],
                "allowed_capabilities": ["*"],
            },
        )
        self.assertEqual(r_other.status_code, 403)

    def test_07_approval_replay_single_use_enforced(self):
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-transfer",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
            },
        )
        req_eval = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "parameters": {"amount": 50},
            },
        ).json()
        self.assertEqual(req_eval["decision"], "REQUIRE_APPROVAL")
        self.assertEqual(req_eval["risk_level"], "HIGH")
        approval_id = req_eval["approval_id"]

        self._signed_post(
            "controller",
            "org-1",
            f"/approvals/{approval_id}/decide",
            {"decision": "APPROVED"},
        )

        # First use -> ALLOW
        first = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "parameters": {"amount": 50},
                "approval_id": approval_id,
            },
        ).json()
        self.assertEqual(first["decision"], "ALLOW")
        self.assertEqual(first["reason_code"], "ALLOWED_WITH_APPROVAL")

        # Replay -> DENY
        replay = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "parameters": {"amount": 50},
                "approval_id": approval_id,
            },
        ).json()
        self.assertEqual(replay["decision"], "DENY")
        self.assertEqual(replay["reason_code"], "APPROVAL_ALREADY_USED")

    def test_08_approval_expiry_enforced(self):
        pe = self._policy_engine()
        pe._approval_ttl_seconds = -10  # immediately expired
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-transfer",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
            },
        )
        ev1 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "parameters": {"amount": 20},
            },
        ).json()
        approval_id = ev1["approval_id"]

        # Deciding an expired approval returns 409 Conflict
        dec = self._signed_post(
            "controller",
            "org-1",
            f"/approvals/{approval_id}/decide",
            {"decision": "APPROVED"},
        )
        self.assertEqual(dec.status_code, 409)

        # Evaluating with expired approval returns DENY APPROVAL_EXPIRED
        ev2 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "parameters": {"amount": 20},
                "approval_id": approval_id,
            },
        ).json()
        self.assertEqual(ev2["decision"], "DENY")
        self.assertEqual(ev2["reason_code"], "APPROVAL_EXPIRED")

    def test_09_parameter_substitution_rejected(self):
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-transfer",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
            },
        )
        ev1 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "parameters": {"amount": 100, "to": "alice"},
            },
        ).json()
        approval_id = ev1["approval_id"]
        self._signed_post(
            "controller",
            "org-1",
            f"/approvals/{approval_id}/decide",
            {"decision": "APPROVED"},
        )

        # Mutated parameter amount=500 -> APPROVAL_BINDING_MISMATCH
        ev2 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "parameters": {"amount": 500, "to": "alice"},
                "approval_id": approval_id,
            },
        ).json()
        self.assertEqual(ev2["decision"], "DENY")
        self.assertEqual(ev2["reason_code"], "APPROVAL_BINDING_MISMATCH")

    def test_10_unauthorized_human_approval_rejected(self):
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-transfer",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
            },
        )
        ev1 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
            },
        ).json()
        approval_id = ev1["approval_id"]

        # org-2 cannot decide org-1's approval
        r_other = self._signed_post(
            "controller",
            "org-2",
            f"/approvals/{approval_id}/decide",
            {"decision": "APPROVED"},
        )
        self.assertEqual(r_other.status_code, 403)

    def test_11_agent_self_approval_restriction(self):
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-no-self",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
                "allow_agent_self_approval": False,
            },
        )
        ev1 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
            },
        ).json()
        approval_id = ev1["approval_id"]

        r_self = self._signed_post(
            "agent",
            "child",
            f"/approvals/{approval_id}/decide",
            {"decision": "APPROVED"},
        )
        self.assertEqual(r_self.status_code, 403)

        # Now explicitly allow self-approval in v2
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-no-self",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
                "allow_agent_self_approval": True,
            },
        )
        ev2 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
            },
        ).json()
        r_self_ok = self._signed_post(
            "agent",
            "child",
            f"/approvals/{ev2['approval_id']}/decide",
            {"decision": "APPROVED"},
        )
        self.assertEqual(r_self_ok.status_code, 200)

    def test_12_approval_after_delegation_revocation_still_denies(self):
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-transfer",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
            },
        )
        ev1 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
            },
        ).json()
        approval_id = ev1["approval_id"]

        self._signed_post(
            "controller",
            "org-1",
            f"/approvals/{approval_id}/decide",
            {"decision": "APPROVED"},
        )

        # Revoke child delegation before consuming approval
        self._signed_post(
            "agent",
            "root",
            f"/delegations/{self.del_child_id}/revoke",
            {"revoker": "root"},
        )

        ev2 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "approval_id": approval_id,
            },
        ).json()
        self.assertEqual(ev2["decision"], "DENY")
        self.assertEqual(ev2["reason_code"], "DELEGATION_REVOKED")

    def test_13_concurrent_approval_decisions_only_one_succeeds(self):
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-transfer",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
            },
        )
        ev1 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
            },
        ).json()
        approval_id = ev1["approval_id"]
        pe = self._policy_engine()
        ctrl_principal = AuthenticatedPrincipal(
            owner_type="controller",
            owner_id="org-1",
            key_id="k1",
            auth_method="ed25519-pop",
        )

        def _decide(choice: str):
            try:
                pe.decide_approval(
                    ctrl_principal, approval_id=approval_id, decision=choice
                )
                return ("OK", choice)
            except ConflictError:
                return ("CONFLICT", choice)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(_decide, ["APPROVED", "REJECTED"]))

        oks = [r for r in results if r[0] == "OK"]
        conflicts = [r for r in results if r[0] == "CONFLICT"]
        self.assertEqual(len(oks), 1)
        self.assertEqual(len(conflicts), 1)

    def test_14_audit_persistence_and_endpoints_and_credential_check(self):
        # Test deterministic risk classification helper & params hash
        self.assertEqual(classify_risk("read:docs"), "LOW")
        self.assertEqual(classify_risk("create:ticket"), "MEDIUM")
        self.assertEqual(classify_risk("transfer:funds"), "HIGH")
        self.assertEqual(classify_risk("admin:wipe"), "CRITICAL")
        self.assertEqual(classify_risk("custom:unknown_op"), "HIGH")
        self.assertEqual(
            compute_params_hash({"b": 2, "a": 1}),
            compute_params_hash({"a": 1, "b": 2}),
        )

        # Create policy with resource & action constraints
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-constrained",
                "subject_agents": ["child"],
                "allowed_capabilities": ["read:docs", "transfer:funds"],
                "resource_constraints": {"allowed_prefixes": ["docs/", "accounts/"]},
                "action_constraints": {"max_amount": 1000},
            },
        )

        # List policies
        pols = self._signed_get("controller", "org-1", "/policies")
        self.assertEqual(pols.status_code, 200)
        self.assertEqual(len(pols.json()), 1)

        # Credential tamper rejected
        cred_resp = self._signed_post(
            "agent",
            "root",
            "/credentials/issue",
            {"delegation_id": self.del_child_id},
        )
        self.assertIn(cred_resp.status_code, (200, 201))
        cred = cred_resp.json()
        cred["credentialSubject"]["capability"] = ["admin:wipe"]
        ev_bad_cred = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "read:docs",
                "resource": "docs/readme.md",
                "action": "read",
                "credential": cred,
            },
        ).json()
        self.assertEqual(ev_bad_cred["decision"], "DENY")
        self.assertEqual(ev_bad_cred["reason_code"], "CREDENTIAL_INVALID")

        # Constraint failure persisted in /policy/decisions
        ev_limit = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "parameters": {"amount": 5000},
            },
        ).json()
        self.assertEqual(ev_limit["decision"], "DENY")
        self.assertEqual(ev_limit["reason_code"], "POLICY_CONSTRAINT_FAILED")

        # Pending approval + get detail + cancel
        ev_req = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
                "parameters": {"amount": 250},
            },
        ).json()
        self.assertEqual(ev_req["decision"], "REQUIRE_APPROVAL")
        aid = ev_req["approval_id"]

        pending = self._signed_get("controller", "org-1", "/approvals/pending").json()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["approval_id"], aid)

        detail = self._signed_get("controller", "org-1", f"/approvals/{aid}").json()
        self.assertEqual(detail["approval"]["status"], "PENDING")

        cancel = self._signed_post(
            "agent",
            "child",
            f"/approvals/{aid}/cancel",
            {"reason": "no longer needed"},
        )
        self.assertEqual(cancel.status_code, 200)
        self.assertEqual(cancel.json()["approval"]["status"], "CANCELLED")

        decisions = self._signed_get("controller", "org-1", "/policy/decisions").json()
        self.assertGreaterEqual(len(decisions), 3)

        audit = self._signed_get("controller", "org-1", "/audit").json()
        events = [e["event"] for e in audit]
        self.assertIn("POLICY_CREATED", events)
        self.assertIn("POLICY_EVALUATED", events)
        self.assertIn("APPROVAL_REQUESTED", events)
        self.assertIn("APPROVAL_CANCELLED", events)

    def test_15_policy_version_change_invalidates_pending_approval_and_blocks_silent_allow(self):
        # v1 requires approval for read:docs
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-ver",
                "subject_agents": ["child"],
                "allowed_capabilities": ["read:docs"],
                "require_human_approval": True,
            },
        )
        ev1 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "read:docs",
                "resource": "docs/plan.md",
                "action": "read",
            },
        ).json()
        self.assertEqual(ev1["decision"], "REQUIRE_APPROVAL")
        pending_id = ev1["approval_id"]

        # Supersede with v2 where require_human_approval=False
        p2 = self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-ver",
                "subject_agents": ["child"],
                "allowed_capabilities": ["read:docs"],
                "require_human_approval": False,
            },
        )
        self.assertEqual(p2.status_code, 200)
        self.assertEqual(p2.json()["version"], 2)

        # Pending approval from v1 cannot be decided after v2 supersedes it
        dec = self._signed_post(
            "controller",
            "org-1",
            f"/approvals/{pending_id}/decide",
            {"decision": "APPROVED"},
        )
        self.assertEqual(dec.status_code, 409)

        detail = self._signed_get("controller", "org-1", f"/approvals/{pending_id}").json()
        self.assertEqual(detail["approval"]["status"], "CANCELLED")

        # Evaluating with stale v1 approval_id must NOT silently allow even though v2 has require_human_approval=False
        ev2 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "read:docs",
                "resource": "docs/plan.md",
                "action": "read",
                "approval_id": pending_id,
            },
        ).json()
        self.assertEqual(ev2["decision"], "DENY")
        self.assertEqual(ev2["reason_code"], "APPROVAL_BINDING_MISMATCH")

        audit = self._signed_get("controller", "org-1", "/audit").json()
        self.assertIn("APPROVAL_INVALIDATED", [e["event"] for e in audit])

    def test_16_policy_disabled_after_approval_invalidates_pending_and_approved(self):
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-disable",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
            },
        )
        # Create two requests: one remains PENDING, one gets APPROVED
        ev_pend = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/a",
                "action": "transfer",
                "parameters": {"amount": 10},
            },
        ).json()
        pend_id = ev_pend["approval_id"]

        ev_app = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/b",
                "action": "transfer",
                "parameters": {"amount": 20},
            },
        ).json()
        app_id = ev_app["approval_id"]
        self.assertEqual(
            self._signed_post(
                "controller",
                "org-1",
                f"/approvals/{app_id}/decide",
                {"decision": "APPROVED"},
            ).status_code,
            200,
        )

        # Disable policy via v2
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-disable",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
                "enabled": False,
            },
        )

        # Pending approval cannot be decided
        self.assertEqual(
            self._signed_post(
                "controller",
                "org-1",
                f"/approvals/{pend_id}/decide",
                {"decision": "APPROVED"},
            ).status_code,
            409,
        )
        self.assertEqual(
            self._signed_get("controller", "org-1", f"/approvals/{pend_id}").json()[
                "approval"
            ]["status"],
            "CANCELLED",
        )

        # Approved approval cannot authorize action and is invalidated
        ev_replay = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/b",
                "action": "transfer",
                "parameters": {"amount": 20},
                "approval_id": app_id,
            },
        ).json()
        self.assertEqual(ev_replay["decision"], "DENY")
        self.assertEqual(ev_replay["reason_code"], "NO_MATCHING_POLICY")
        self.assertEqual(
            self._signed_get("controller", "org-1", f"/approvals/{app_id}").json()[
                "approval"
            ]["status"],
            "CANCELLED",
        )

    def test_17_policy_expiration_after_approval_invalidates_pending_and_approved(self):
        exp_until = (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat()
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-exp",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
                "valid_until": exp_until,
            },
        )
        ev_pend = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/a",
                "action": "transfer",
            },
        ).json()
        pend_id = ev_pend["approval_id"]

        ev_app = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/b",
                "action": "transfer",
            },
        ).json()
        app_id = ev_app["approval_id"]
        self.assertEqual(
            self._signed_post(
                "controller",
                "org-1",
                f"/approvals/{app_id}/decide",
                {"decision": "APPROVED"},
            ).status_code,
            200,
        )

        # Wait for policy valid_until to expire
        time.sleep(2.2)

        self.assertEqual(
            self._signed_post(
                "controller",
                "org-1",
                f"/approvals/{pend_id}/decide",
                {"decision": "APPROVED"},
            ).status_code,
            409,
        )
        self.assertEqual(
            self._signed_get("controller", "org-1", f"/approvals/{pend_id}").json()[
                "approval"
            ]["status"],
            "EXPIRED",
        )

        ev_after = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/b",
                "action": "transfer",
                "approval_id": app_id,
            },
        ).json()
        self.assertEqual(ev_after["decision"], "DENY")
        self.assertEqual(
            self._signed_get("controller", "org-1", f"/approvals/{app_id}").json()[
                "approval"
            ]["status"],
            "EXPIRED",
        )

    def test_18_concurrent_policy_change_and_approval_consumption(self):
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-race",
                "subject_agents": ["child"],
                "allowed_capabilities": ["transfer:funds"],
            },
        )
        ev1 = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "transfer:funds",
                "resource": "accounts/treasury",
                "action": "transfer",
            },
        ).json()
        aid = ev1["approval_id"]
        self._signed_post(
            "controller",
            "org-1",
            f"/approvals/{aid}/decide",
            {"decision": "APPROVED"},
        )

        pe = self._policy_engine()
        ctrl_p = AuthenticatedPrincipal(
            owner_type="controller",
            owner_id="org-1",
            key_id="k1",
            auth_method="ed25519-pop",
        )
        child_p = AuthenticatedPrincipal(
            owner_type="agent",
            owner_id="child",
            key_id="k2",
            auth_method="ed25519-pop",
        )

        def _update_policy(_):
            return pe.create_policy_version(
                ctrl_p,
                policy_id="pol-race",
                controller="org-1",
                subject_agents=["child"],
                allowed_capabilities=["transfer:funds"],
            )

        def _consume(_):
            return pe.evaluate(
                child_p,
                agent_id="child",
                delegation_id=self.del_child_id,
                capability="transfer:funds",
                resource="accounts/treasury",
                action="transfer",
                approval_id=aid,
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_pol = pool.submit(_update_policy, None)
            f_ev = pool.submit(_consume, None)
            f_pol.result()
            ev_res = f_ev.result()

        self.assertIn(ev_res.decision, ("ALLOW", "DENY"))
        if ev_res.decision == "DENY":
            self.assertEqual(ev_res.reason_code, "APPROVAL_BINDING_MISMATCH")
        # Replay after concurrent race must ALWAYS be DENY
        ev_replay = pe.evaluate(
            child_p,
            agent_id="child",
            delegation_id=self.del_child_id,
            capability="transfer:funds",
            resource="accounts/treasury",
            action="transfer",
            approval_id=aid,
        )
        self.assertEqual(ev_replay.decision, "DENY")

    def test_19_credential_enforcement_optional_and_required(self):
        # 1. Optional policy (require_credential=False)
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-cred-opt",
                "subject_agents": ["child"],
                "allowed_capabilities": ["read:docs"],
                "require_credential": False,
            },
        )
        # Missing credential -> ALLOW
        ev_opt_missing = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "read:docs",
                "resource": "docs/a.md",
                "action": "read",
            },
        ).json()
        self.assertEqual(ev_opt_missing["decision"], "ALLOW")

        # Invalid credential presented under optional policy -> DENY (never silently ignored)
        cred_resp = self._signed_post(
            "agent",
            "root",
            "/credentials/issue",
            {"delegation_id": self.del_child_id},
        )
        self.assertIn(cred_resp.status_code, (200, 201))
        valid_cred = cred_resp.json()
        tampered_cred = {**valid_cred, "credentialSubject": {**valid_cred["credentialSubject"], "capability": ["admin:wipe"]}}
        ev_opt_invalid = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "read:docs",
                "resource": "docs/a.md",
                "action": "read",
                "credential": tampered_cred,
            },
        ).json()
        self.assertEqual(ev_opt_invalid["decision"], "DENY")
        self.assertEqual(ev_opt_invalid["reason_code"], "CREDENTIAL_INVALID")

        # 2. Required policy (require_credential=True)
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-cred-opt",
                "subject_agents": ["child"],
                "allowed_capabilities": ["read:docs"],
                "require_credential": True,
            },
        )
        # Missing credential -> DENY CREDENTIAL_REQUIRED
        ev_req_missing = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "read:docs",
                "resource": "docs/a.md",
                "action": "read",
            },
        ).json()
        self.assertEqual(ev_req_missing["decision"], "DENY")
        self.assertEqual(ev_req_missing["reason_code"], "CREDENTIAL_REQUIRED")

        # Valid credential -> ALLOW
        ev_req_valid = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "read:docs",
                "resource": "docs/a.md",
                "action": "read",
                "credential": valid_cred,
            },
        ).json()
        self.assertEqual(ev_req_valid["decision"], "ALLOW")

        # Expired credential (issued on a short-lived 1s delegation) -> DENY CREDENTIAL_INVALID
        short_del = self._signed_post(
            "agent",
            "root",
            "/delegations",
            {
                "parent_id": self.del_root_id,
                "issuer": "root",
                "subject": "child",
                "capabilities": ["read:docs"],
                "ttl_seconds": 1,
            },
        ).json()["delegation_id"]
        short_cred = self._signed_post(
            "agent",
            "root",
            "/credentials/issue",
            {"delegation_id": short_del},
        ).json()
        time.sleep(1.2)
        ev_req_exp = self._signed_post(
            "agent",
            "child",
            "/policy/evaluate",
            {
                "agent_id": "child",
                "delegation_id": self.del_child_id,
                "capability": "read:docs",
                "resource": "docs/a.md",
                "action": "read",
                "credential": short_cred,
            },
        ).json()
        self.assertEqual(ev_req_exp["decision"], "DENY")
        self.assertEqual(ev_req_exp["reason_code"], "CREDENTIAL_INVALID")


if __name__ == "__main__":
    unittest.main()
