import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

from delegate_x import api as api_module
from delegate_x.auth import AuthenticatedPrincipal, SlidingWindowRateLimiter
from delegate_x.engine import ConflictError
from tests.auth_helpers import signed_headers


class Phase12AgentRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "phase12.db")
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
        api_module._runtime_cache.clear()
        api_module.auth_rate_limiter = SlidingWindowRateLimiter(max_requests=200)
        api_module.api_rate_limiter = SlidingWindowRateLimiter(max_requests=500)
        self.client = TestClient(api_module.app)

        assert self.client.post("/agents", json={"agent_id": "planner", "controller": "org-1"}).status_code in (200, 201)
        assert self.client.post("/agents", json={"agent_id": "worker", "controller": "org-1"}).status_code in (200, 201)
        assert self.client.post("/agents", json={"agent_id": "outsider", "controller": "org-2"}).status_code in (200, 201)

        r_root = self._signed_post(
            "controller",
            "org-1",
            "/delegations",
            {
                "issuer": "planner",
                "subject": "worker",
                "capabilities": ["read:docs", "transfer:funds", "compute:run"],
                "ttl_seconds": 3600,
                "controller_approval": "org-1",
            },
        )
        assert r_root.status_code in (200, 201), r_root.text
        self.del_id = r_root.json()["delegation_id"]

        # Default policy allowing read:docs (LOW) and transfer:funds (HIGH -> approval) and compute:run (HIGH -> override LOW for sandbox tests)
        r_pol = self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-runtime",
                "subject_agents": ["worker"],
                "allowed_capabilities": ["read:docs", "transfer:funds", "compute:run"],
            },
        )
        assert r_pol.status_code == 200, r_pol.text

    def tearDown(self):
        self.engine._tx.session_factory.kw["bind"].dispose()
        api_module.engine = self.original_engine
        api_module._auth_cache.clear()
        api_module._cred_cache.clear()
        api_module._policy_cache.clear()
        api_module._runtime_cache.clear()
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

    def _register_tool(self, **overrides):
        body = {
            "tool_id": "doc-tool",
            "description": "Read docs",
            "input_schema": {
                "type": "object",
                "required": ["query"],
                "additionalProperties": False,
                "properties": {"query": {"type": "string", "maxLength": 64}},
            },
            "required_capability": "read:docs",
            "resource_constraints": {"allowed_prefixes": ["docs/"]},
            "timeout_seconds": 5,
            "handler_kind": "doc_reader",
        }
        body.update(overrides)
        return self._signed_post("controller", "org-1", "/tools", body)

    def test_01_unknown_tool_and_disallowed_handler_rejected(self):
        # Unknown tool
        r = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "nonexistent",
                "tool_version": 1,
                "action": "read",
                "resource": "docs/a.md",
            },
        )
        self.assertEqual(r.status_code, 404)

        # Disallowed arbitrary shell/python handler
        r_bad = self._register_tool(tool_id="shell-tool", handler_kind="bash_exec")
        self.assertEqual(r_bad.status_code, 400)

        # Agent cannot register tool
        r_agent = self._signed_post(
            "agent",
            "worker",
            "/tools",
            {
                "tool_id": "rogue-tool",
                "description": "Rogue",
                "required_capability": "read:docs",
            },
        )
        self.assertEqual(r_agent.status_code, 403)

    def test_02_invalid_parameters_and_capability_mismatch(self):
        t = self._register_tool().json()
        self.assertEqual(t["version"], 1)

        # Missing required param
        r_missing = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "doc-tool",
                "tool_version": 1,
                "action": "read",
                "resource": "docs/a.md",
                "parameters": {},
            },
        )
        self.assertEqual(r_missing.status_code, 400)

        # Unexpected parameter
        r_extra = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "doc-tool",
                "tool_version": 1,
                "action": "read",
                "resource": "docs/a.md",
                "parameters": {"query": "hi", "shell": "rm -rf /"},
            },
        )
        self.assertEqual(r_extra.status_code, 400)

        # Capability mismatch (tool requires write:secrets which worker lacks)
        self._register_tool(
            tool_id="secret-tool",
            required_capability="write:secrets",
            input_schema={},
        )
        r_cap = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "secret-tool",
                "tool_version": 1,
                "action": "write",
                "resource": "docs/a.md",
            },
        )
        self.assertEqual(r_cap.status_code, 200)
        self.assertEqual(r_cap.json()["status"], "DENIED")

    def test_03_revoked_delegation_and_stale_policy_blocked(self):
        self._register_tool()

        # Propose without immediate execution -> AUTHORIZED under pol-runtime v1
        prop = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "doc-tool",
                "tool_version": 1,
                "action": "read",
                "resource": "docs/a.md",
                "parameters": {"query": "hello"},
                "execute_now": False,
            },
        ).json()
        self.assertEqual(prop["status"], "AUTHORIZED")
        eid = prop["execution_id"]

        # Supersede pol-runtime with v2 -> previously authorized execution must fail closed!
        self._signed_post(
            "controller",
            "org-1",
            "/policies",
            {
                "policy_id": "pol-runtime",
                "subject_agents": ["worker"],
                "allowed_capabilities": ["read:docs", "transfer:funds", "compute:run"],
            },
        )
        exec_stale = self._signed_post(
            "agent",
            "worker",
            f"/runtime/executions/{eid}/execute",
        ).json()
        self.assertEqual(exec_stale["status"], "DENIED")
        self.assertEqual(exec_stale["failure_reason"], "STALE_POLICY_VERSION")

        # Revoke delegation -> new proposal is DENIED
        self._signed_post(
            "controller",
            "org-1",
            f"/delegations/{self.del_id}/revoke",
            {"revoker": "org-1"},
        )
        prop_rev = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "doc-tool",
                "tool_version": 1,
                "action": "read",
                "resource": "docs/a.md",
                "parameters": {"query": "hello"},
            },
        ).json()
        self.assertEqual(prop_rev["status"], "DENIED")
        self.assertEqual(prop_rev["failure_reason"], "DELEGATION_REVOKED")

    def test_04_human_approval_and_replay_and_tool_version_change(self):
        self._register_tool(
            tool_id="transfer-tool",
            required_capability="transfer:funds",
            resource_constraints={"allowed_prefixes": ["accounts/"]},
            input_schema={
                "type": "object",
                "required": ["amount"],
                "additionalProperties": False,
                "properties": {"amount": {"type": "integer", "minimum": 1}},
            },
            handler_kind="ledger_transfer_sim",
        )
        # Missing approval -> WAITING_APPROVAL (not executed)
        prop = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "transfer-tool",
                "tool_version": 1,
                "action": "transfer",
                "resource": "accounts/treasury",
                "parameters": {"amount": 250},
            },
        ).json()
        self.assertEqual(prop["status"], "WAITING_APPROVAL")
        aid = prop["approval_id"]
        eid = prop["execution_id"]

        # Approve
        self.assertEqual(
            self._signed_post(
                "controller",
                "org-1",
                f"/approvals/{aid}/decide",
                {"decision": "APPROVED"},
            ).status_code,
            200,
        )

        # Execute approved action -> SUCCEEDED
        done = self._signed_post(
            "agent",
            "worker",
            f"/runtime/executions/{eid}/execute",
        ).json()
        self.assertEqual(done["status"], "SUCCEEDED")
        self.assertEqual(done["sanitized_output"]["amount"], 250)

        # Replay same approval_id on a new proposal -> DENIED
        replay = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "transfer-tool",
                "tool_version": 1,
                "action": "transfer",
                "resource": "accounts/treasury",
                "parameters": {"amount": 250},
                "approval_id": aid,
            },
        ).json()
        self.assertEqual(replay["status"], "DENIED")
        self.assertIn(
            replay["failure_reason"],
            ("APPROVAL_ALREADY_USED", "APPROVAL_BOUND_TO_OTHER_EXECUTION"),
        )

        # Tool version change invalidates older version execution
        self._register_tool()  # doc-tool v1
        prop_doc = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "doc-tool",
                "tool_version": 1,
                "action": "read",
                "resource": "docs/a.md",
                "parameters": {"query": "hi"},
                "execute_now": False,
            },
        ).json()
        self._register_tool()  # doc-tool v2
        exec_v1 = self._signed_post(
            "agent",
            "worker",
            f"/runtime/executions/{prop_doc['execution_id']}/execute",
        ).json()
        self.assertEqual(exec_v1["status"], "FAILED")
        self.assertEqual(exec_v1["failure_reason"], "TOOL_UNAVAILABLE_OR_SUPERSEDED")

    def test_05_concurrent_duplicate_execution_prevented(self):
        self._register_tool()
        prop = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "doc-tool",
                "tool_version": 1,
                "action": "read",
                "resource": "docs/a.md",
                "parameters": {"query": "race"},
                "execute_now": False,
            },
        ).json()
        eid = prop["execution_id"]
        rt = api_module.get_runtime_service(self.engine)
        p = AuthenticatedPrincipal("agent", "worker", "k1", "ed25519-pop")

        def _run(_):
            try:
                return ("OK", rt.execute_authorized(p, eid).status)
            except ConflictError:
                return ("CONFLICT", None)

        with ThreadPoolExecutor(max_workers=2) as pool:
            res = list(pool.map(_run, range(2)))
        oks = [r for r in res if r[0] == "OK"]
        conflicts = [r for r in res if r[0] == "CONFLICT"]
        self.assertEqual(len(oks), 1)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(oks[0][1], "SUCCEEDED")

    def test_06_timeout_isolation_secret_redaction_and_cancellation(self):
        # Allow read:docs tools for sandbox probes without HITL
        # 1. Timeout test
        self._register_tool(
            tool_id="slow-tool",
            required_capability="read:docs",
            input_schema={
                "type": "object",
                "required": ["seconds"],
                "additionalProperties": False,
                "properties": {"seconds": {"type": "number"}},
            },
            resource_constraints={},
            timeout_seconds=1,
            handler_kind="compute_delay",
        )
        r_to = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "slow-tool",
                "tool_version": 1,
                "action": "compute",
                "resource": "docs/job",
                "parameters": {"seconds": 3},
            },
        ).json()
        self.assertEqual(r_to["status"], "FAILED")
        self.assertIn("timeout", r_to["failure_reason"])

        # 2. Subprocess env isolation (parent secret must NOT leak)
        os.environ["DELEGATE_X_TEST_SECRET"] = "top-secret-parent-value"
        try:
            self._register_tool(
                tool_id="env-tool",
                required_capability="read:docs",
                input_schema={},
                resource_constraints={},
                handler_kind="env_probe",
            )
            r_env = self._signed_post(
                "agent",
                "worker",
                "/runtime/propose",
                {
                    "agent_id": "worker",
                    "delegation_id": self.del_id,
                    "tool_id": "env-tool",
                    "tool_version": 1,
                    "action": "probe",
                    "resource": "docs/env",
                },
            ).json()
            self.assertEqual(r_env["status"], "SUCCEEDED")
            self.assertNotIn(
                "DELEGATE_X_TEST_SECRET", r_env["sanitized_output"]["env_keys"]
            )
        finally:
            os.environ.pop("DELEGATE_X_TEST_SECRET", None)

        # 3. Network isolation blocked
        self._register_tool(
            tool_id="net-tool",
            required_capability="read:docs",
            input_schema={},
            resource_constraints={},
            handler_kind="network_probe",
        )
        r_net = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "net-tool",
                "tool_version": 1,
                "action": "net",
                "resource": "docs/net",
            },
        ).json()
        self.assertEqual(r_net["status"], "FAILED")
        self.assertIn("network access is disabled", r_net["failure_reason"])

        # 4. Path traversal blocked
        doc_v2 = self._register_tool(resource_constraints={}).json()["version"]
        r_trav = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "doc-tool",
                "tool_version": doc_v2,
                "action": "read",
                "resource": "../../secret.txt",
                "parameters": {"query": "x"},
            },
        ).json()
        self.assertEqual(r_trav["status"], "FAILED")
        self.assertIn("path traversal", r_trav["failure_reason"])

        # 5. Container isolation fails closed when unavailable
        self._register_tool(
            tool_id="container-tool",
            required_capability="read:docs",
            input_schema={},
            resource_constraints={},
            isolation_level="container",
        )
        r_cont = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "container-tool",
                "tool_version": 1,
                "action": "read",
                "resource": "docs/c",
            },
        ).json()
        self.assertEqual(r_cont["status"], "FAILED")
        self.assertIn("container isolation", r_cont["failure_reason"])

        # 6. Secret output redaction + evidence retrieval
        self._register_tool(
            tool_id="leak-tool",
            required_capability="read:docs",
            input_schema={},
            resource_constraints={},
            handler_kind="secret_output_sim",
        )
        r_leak = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "leak-tool",
                "tool_version": 1,
                "action": "read",
                "resource": "docs/leak",
            },
        ).json()
        self.assertEqual(r_leak["status"], "SUCCEEDED")
        self.assertEqual(r_leak["sanitized_output"]["private_key"], "[REDACTED]")
        self.assertEqual(r_leak["sanitized_output"]["api_key"], "[REDACTED]")

        ev_resp = self._signed_get(
            "controller",
            "org-1",
            f"/runtime/executions/{r_leak['execution_id']}/evidence",
        )
        self.assertEqual(ev_resp.status_code, 200)
        self.assertGreaterEqual(len(ev_resp.json()), 2)

        # 7. Unauthorized cancellation rejected, authorized cancellation succeeds
        r_wait = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "doc-tool",
                "tool_version": doc_v2,
                "action": "read",
                "resource": "docs/pending",
                "parameters": {"query": "wait"},
                "execute_now": False,
            },
        ).json()
        wait_eid = r_wait["execution_id"]

        r_unauth = self._signed_post(
            "agent",
            "outsider",
            f"/runtime/executions/{wait_eid}/cancel",
            {"reason": "attack"},
        )
        self.assertEqual(r_unauth.status_code, 403)

        r_cancel = self._signed_post(
            "controller",
            "org-1",
            f"/runtime/executions/{wait_eid}/cancel",
            {"reason": "abort"},
        )
        self.assertEqual(r_cancel.status_code, 200)
        self.assertEqual(r_cancel.json()["status"], "CANCELLED")

    def test_07_approval_cannot_transfer_across_tools_or_executions(self):
        self._register_tool(
            tool_id="tool-a",
            required_capability="transfer:funds",
            resource_constraints={"allowed_prefixes": ["accounts/"]},
            input_schema={},
            handler_kind="ledger_transfer_sim",
        )
        self._register_tool(
            tool_id="tool-b",
            required_capability="transfer:funds",
            resource_constraints={"allowed_prefixes": ["accounts/"]},
            input_schema={},
            handler_kind="ledger_transfer_sim",
        )

        # Propose on tool-a -> WAITING_APPROVAL (aid1)
        prop_a = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "tool-a",
                "tool_version": 1,
                "action": "transfer",
                "resource": "accounts/treasury",
            },
        ).json()
        self.assertEqual(prop_a["status"], "WAITING_APPROVAL")
        aid1 = prop_a["approval_id"]

        # Approve aid1
        self.assertEqual(
            self._signed_post(
                "controller",
                "org-1",
                f"/approvals/{aid1}/decide",
                {"decision": "APPROVED"},
            ).status_code,
            200,
        )

        # Attempt to transfer aid1 to tool-b -> DENIED (APPROVAL_BOUND_TO_OTHER_EXECUTION)
        hijack = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "tool-b",
                "tool_version": 1,
                "action": "transfer",
                "resource": "accounts/treasury",
                "approval_id": aid1,
            },
        ).json()
        self.assertEqual(hijack["status"], "DENIED")
        self.assertEqual(hijack["failure_reason"], "APPROVAL_BOUND_TO_OTHER_EXECUTION")

        # Original tool-a execution still succeeds with its bound aid1
        ok_a = self._signed_post(
            "agent",
            "worker",
            f"/runtime/executions/{prop_a['execution_id']}/execute",
        ).json()
        self.assertEqual(ok_a["status"], "SUCCEEDED")

    def test_08_risk_floor_cannot_be_weakened_and_idempotency_mismatch_rejected(self):
        # Attempt to register HIGH-risk transfer:funds tool with risk_level="LOW" -> floor remains HIGH
        reg = self._register_tool(
            tool_id="low-attempt",
            required_capability="transfer:funds",
            risk_level="LOW",
            input_schema={},
            resource_constraints={},
        )
        self.assertEqual(reg.status_code, 200)
        self.assertEqual(reg.json()["risk_level"], "HIGH")

        # Idempotency mismatch rejected with 409
        self._register_tool()
        p1 = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "doc-tool",
                "tool_version": 1,
                "action": "read",
                "resource": "docs/a.md",
                "parameters": {"query": "one"},
                "idempotency_key": "idem-1",
            },
        )
        self.assertEqual(p1.status_code, 200)
        p2 = self._signed_post(
            "agent",
            "worker",
            "/runtime/propose",
            {
                "agent_id": "worker",
                "delegation_id": self.del_id,
                "tool_id": "doc-tool",
                "tool_version": 1,
                "action": "read",
                "resource": "docs/a.md",
                "parameters": {"query": "two"},
                "idempotency_key": "idem-1",
            },
        )
        self.assertEqual(p2.status_code, 409)

    def test_09_nested_secret_redaction_drive_path_rejection_and_workdir_cleanup(self):
        from delegate_x.runtime import SubprocessSandboxRunner, sanitize_output

        # Nested dict & list redaction
        sanitized, _ = sanitize_output(
            {
                "nested": {"token": "tok-123", "ok": "visible"},
                "items": [{"password": "pw", "name": "a"}],
            }
        )
        self.assertEqual(sanitized["nested"]["token"], "[REDACTED]")
        self.assertEqual(sanitized["nested"]["ok"], "visible")
        self.assertEqual(sanitized["items"][0]["password"], "[REDACTED]")
        self.assertEqual(sanitized["items"][0]["name"], "a")

        # Absolute & drive-relative paths rejected in doc_reader
        self._register_tool(resource_constraints={})
        for bad_path in ["/etc/passwd", "C:secret.txt"]:
            r_bad = self._signed_post(
                "agent",
                "worker",
                "/runtime/propose",
                {
                    "agent_id": "worker",
                    "delegation_id": self.del_id,
                    "tool_id": "doc-tool",
                    "tool_version": 1,
                    "action": "read",
                    "resource": bad_path,
                    "parameters": {"query": "x"},
                },
            ).json()
            self.assertEqual(r_bad["status"], "FAILED")
            self.assertIn("path", r_bad["failure_reason"])

        # Temporary directory cleanup verified
        with tempfile.TemporaryDirectory() as sandbox_root:
            runner = SubprocessSandboxRunner(sandbox_root=sandbox_root)
            rt = api_module.get_runtime_service(self.engine)
            tool = rt._tool_repo.get_version("org-1", "doc-tool", 1)
            assert tool is not None
            ok, out, err = runner.execute(
                tool=tool,
                agent_id="worker",
                execution_id="exec-clean",
                action="read",
                resource="docs/ok.md",
                parameters={"query": "ok"},
            )
            self.assertTrue(ok, err)
            self.assertIsNotNone(out)
            self.assertEqual(os.listdir(sandbox_root), [])


if __name__ == "__main__":
    unittest.main()
