import os
import secrets
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

from delegate_x import api as api_module
from delegate_x.auth import (
    SlidingWindowRateLimiter,
    canonical_request_payload,
)
from delegate_x.crypto import Ed25519CryptoProvider
from delegate_x.engine import AuthorizationError, DelegationEngine, InvalidRequestError
from tests.auth_helpers import signed_headers

CAP_POOL = ["read:docs", "write:logs", "transfer:funds", "compute:run", "audit:view"]


class Phase14PropertyTests(unittest.TestCase):
    @settings(max_examples=35, deadline=None)
    @given(
        depth=st.integers(min_value=1, max_value=6),
        ttls=st.lists(st.integers(min_value=60, max_value=7200), min_size=6, max_size=6),
        revoke_idx=st.integers(min_value=0, max_value=5),
    )
    def test_delegation_chain_attenuation_expiry_depth_and_revocation_invariants(
        self, depth: int, ttls: list[int], revoke_idx: int
    ):
        eng = DelegationEngine(max_chain_depth=4)
        for i in range(depth + 2):
            eng.register_agent(f"a{i}", "org-1")

        # Root delegation with full CAP_POOL + delegation:delegate
        root_caps = CAP_POOL + ["delegation:delegate"]
        root = eng.issue_delegation(
            "a0",
            "a1",
            root_caps,
            ttl_seconds=ttls[0],
            controller_approval="org-1",
        )
        chain = [root]

        # Attempt to escalate beyond parent's capabilities must always fail
        with self.assertRaises(AuthorizationError):
            eng.issue_delegation(
                "a1",
                "a2",
                ["admin:escalate"],
                ttl_seconds=100,
                parent_id=root.delegation_id,
            )

        # Self-delegation cycle must always fail
        with self.assertRaises(InvalidRequestError):
            eng.issue_delegation(
                "a1",
                "a1",
                ["read:docs"],
                ttl_seconds=100,
                parent_id=root.delegation_id,
            )

        # Build chain up to depth; depth > max_chain_depth (4) must fail
        for step in range(1, depth):
            prev = chain[-1]
            sub_caps = CAP_POOL[: max(1, len(CAP_POOL) - step)] + ["delegation:delegate"]
            if step + 1 > eng.max_chain_depth:
                with self.assertRaises(AuthorizationError):
                    eng.issue_delegation(
                        f"a{step}",
                        f"a{step + 1}",
                        sub_caps,
                        ttl_seconds=ttls[step],
                        parent_id=prev.delegation_id,
                    )
                break
            child = eng.issue_delegation(
                f"a{step}",
                f"a{step + 1}",
                sub_caps,
                ttl_seconds=ttls[step],
                parent_id=prev.delegation_id,
            )
            # Expiry monotonicity invariant
            self.assertLessEqual(child.expires_at, prev.expires_at)
            # Attenuation invariant
            self.assertTrue(set(child.capabilities).issubset(set(prev.capabilities)))
            chain.append(child)

        # Ancestor revocation cascades to all descendants
        target_idx = revoke_idx % len(chain)
        revoked_node = chain[target_idx]
        eng.revoke(revoked_node.delegation_id, "org-1")
        for desc in chain[target_idx:]:
            with self.assertRaises(AuthorizationError):
                eng.authorize(desc.delegation_id, desc.subject, desc.capabilities[0])

    @settings(max_examples=25, deadline=None)
    @given(
        cap=st.sampled_from(["read:docs", "write:logs", "transfer:funds", "custom:op"]),
        res=st.text(min_size=1, max_size=24).filter(lambda s: s.strip() != ""),
        act=st.text(min_size=1, max_size=16).filter(lambda s: s.strip() != ""),
    )
    def test_policy_engine_deny_by_default_invariant(self, cap: str, res: str, act: str):
        from delegate_x.auth import AuthenticatedPrincipal
        from delegate_x.credentials import CredentialService
        from delegate_x.policy import PolicyEngine

        eng = DelegationEngine()
        eng.register_agent("p", "org-1")
        eng.register_agent("w", "org-1")
        d = eng.issue_delegation("p", "w", [cap], ttl_seconds=600, controller_approval="org-1")
        creds = api_module.build_credential_service(eng)
        pe = PolicyEngine(delegation_engine=eng, credential_service=creds)
        principal = AuthenticatedPrincipal("agent", "w", "k", "ed25519-pop")
        ev = pe.evaluate(
            principal,
            agent_id="w",
            delegation_id=d.delegation_id,
            capability=cap,
            resource=res.strip(),
            action=act.strip(),
        )
        self.assertEqual(ev.decision, "DENY")
        self.assertEqual(ev.reason_code, "NO_MATCHING_POLICY")


class Phase14SecurityAndTenantTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "phase14.db")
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

        assert self.client.post("/agents", json={"agent_id": "a1", "controller": "org-1"}).status_code == 201
        assert self.client.post("/agents", json={"agent_id": "a2", "controller": "org-1"}).status_code == 201
        assert self.client.post("/agents", json={"agent_id": "b1", "controller": "org-2"}).status_code == 201
        assert self.client.post("/agents", json={"agent_id": "b2", "controller": "org-2"}).status_code == 201

    def tearDown(self):
        self.engine._tx.session_factory.kw["bind"].dispose()
        api_module.engine = self.original_engine
        api_module._auth_cache.clear()
        api_module._enroll_cache.clear()
        api_module.auth_rate_limiter = self.original_auth_limiter
        api_module.api_rate_limiter = self.original_api_limiter
        os.environ.pop("DELEGATE_X_STRICT_AGENT_REGISTRATION", None)
        self.tmpdir.cleanup()

    def test_01_per_controller_tenant_isolation_agents_delegations_and_audit(self):
        # Issue delegation in org-1 and org-2
        d1_body = {"issuer": "a1", "subject": "a2", "capabilities": ["read:docs"]}
        h1, r1 = signed_headers(self.engine, "controller", "org-1", "POST", "/delegations", d1_body)
        assert self.client.post("/delegations", content=r1, headers=h1).status_code == 201

        d2_body = {"issuer": "b1", "subject": "b2", "capabilities": ["read:docs"]}
        h2, r2 = signed_headers(self.engine, "controller", "org-2", "POST", "/delegations", d2_body)
        assert self.client.post("/delegations", content=r2, headers=h2).status_code == 201

        # org-1 controller sees ONLY org-1 agents, delegations, audit
        ha1, _ = signed_headers(self.engine, "controller", "org-1", "GET", "/agents")
        org1_agents = {a["agent_id"] for a in self.client.get("/agents", headers=ha1).json()}
        self.assertEqual(org1_agents, {"a1", "a2"})

        hd1, _ = signed_headers(self.engine, "controller", "org-1", "GET", "/delegations")
        org1_dels = self.client.get("/delegations", headers=hd1).json()
        self.assertTrue(all(d["issuer"] in {"a1", "a2"} for d in org1_dels))
        self.assertEqual(len(org1_dels), 1)

        hl1, _ = signed_headers(self.engine, "controller", "org-1", "GET", "/audit")
        org1_audit = self.client.get("/audit", headers=hl1).json()
        self.assertFalse(any(e.get("agent_id") == "b1" or e.get("controller") == "org-2" for e in org1_audit))

        # org-1 agent resolves to org-1 controller and NEVER sees org-2
        ha_agent, _ = signed_headers(self.engine, "agent", "a1", "GET", "/agents")
        self.assertEqual({a["agent_id"] for a in self.client.get("/agents", headers=ha_agent).json()}, {"a1", "a2"})

        # org-2 controller sees ONLY org-2
        ha2, _ = signed_headers(self.engine, "controller", "org-2", "GET", "/agents")
        self.assertEqual({a["agent_id"] for a in self.client.get("/agents", headers=ha2).json()}, {"b1", "b2"})

    def test_02_strict_agent_registration_blocks_unauthenticated_injection(self):
        prev_mode = os.environ.get("DELEGATE_X_MODE")
        prev_strict = os.environ.get("DELEGATE_X_STRICT_AGENT_REGISTRATION")
        try:
            # 1. Production mode rejects open registration even for a new controller
            os.environ["DELEGATE_X_MODE"] = "production"
            os.environ.pop("DELEGATE_X_STRICT_AGENT_REGISTRATION", None)
            self.assertEqual(
                self.client.post("/agents", json={"agent_id": "rogue", "controller": "org-1"}).status_code,
                401,
            )
            self.assertEqual(
                self.client.post("/agents", json={"agent_id": "brand-new", "controller": "unseen-org"}).status_code,
                401,
            )

            # 2. Missing DELEGATE_X_MODE defaults to strict (401); disabling strict outside local-dev fails closed (503)
            os.environ.pop("DELEGATE_X_MODE", None)
            self.assertEqual(
                self.client.post("/agents", json={"agent_id": "rogue", "controller": "org-1"}).status_code,
                401,
            )
            os.environ["DELEGATE_X_STRICT_AGENT_REGISTRATION"] = "false"
            self.assertEqual(
                self.client.post("/agents", json={"agent_id": "rogue", "controller": "org-1"}).status_code,
                503,
            )
            os.environ["DELEGATE_X_MODE"] = "production"
            self.assertEqual(
                self.client.post("/agents", json={"agent_id": "rogue", "controller": "org-1"}).status_code,
                503,
            )

            # 3. Authenticated authorized controller registration succeeds in production; foreign fails 403
            os.environ.pop("DELEGATE_X_STRICT_AGENT_REGISTRATION", None)
            body = {"agent_id": "rogue", "controller": "org-1"}
            h2, raw2 = signed_headers(self.engine, "controller", "org-2", "POST", "/agents", body)
            self.assertEqual(self.client.post("/agents", content=raw2, headers=h2).status_code, 403)

            h1, raw1 = signed_headers(self.engine, "controller", "org-1", "POST", "/agents", body)
            self.assertEqual(self.client.post("/agents", content=raw1, headers=h1).status_code, 201)

            # 4. Explicit local-demo compatibility preserves open demo/bootstrap registration
            os.environ["DELEGATE_X_MODE"] = "local-demo"
            self.assertEqual(
                self.client.post("/agents", json={"agent_id": "demo-agent", "controller": "demo-local"}).status_code,
                201,
            )
        finally:
            if prev_mode is None:
                os.environ.pop("DELEGATE_X_MODE", None)
            else:
                os.environ["DELEGATE_X_MODE"] = prev_mode
            if prev_strict is None:
                os.environ.pop("DELEGATE_X_STRICT_AGENT_REGISTRATION", None)
            else:
                os.environ["DELEGATE_X_STRICT_AGENT_REGISTRATION"] = prev_strict

    def test_03_clock_skew_boundaries_cors_rate_limit_and_concurrent_nonce(self):
        now = int(time.time())
        # +59s succeeds, +61s rejected
        h_ok, _ = signed_headers(self.engine, "controller", "org-1", "GET", "/agents", timestamp=now + 59)
        self.assertEqual(self.client.get("/agents", headers=h_ok).status_code, 200)

        h_bad, _ = signed_headers(self.engine, "controller", "org-1", "GET", "/agents", timestamp=now + 61)
        self.assertEqual(self.client.get("/agents", headers=h_bad).status_code, 401)

        # Concurrent nonce reuse -> only 1 succeeds
        shared_nonce = secrets.token_urlsafe(16)
        h_same, _ = signed_headers(
            self.engine, "controller", "org-1", "GET", "/agents", timestamp=now, nonce=shared_nonce
        )

        def _call(_):
            return self.client.get("/agents", headers=h_same).status_code

        with ThreadPoolExecutor(max_workers=6) as pool:
            codes = list(pool.map(_call, range(6)))
        self.assertEqual(codes.count(200), 1)
        self.assertEqual(codes.count(401), 5)

        # CORS allows configured origin only
        cors_ok = self.client.options(
            "/agents",
            headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"},
        )
        self.assertEqual(cors_ok.headers.get("access-control-allow-origin"), "http://localhost:5173")

        # Rate limiting returns 429 with Retry-After
        api_module.api_rate_limiter = SlidingWindowRateLimiter(max_requests=2)
        h_r1, _ = signed_headers(self.engine, "controller", "org-1", "GET", "/agents")
        h_r2, _ = signed_headers(self.engine, "controller", "org-1", "GET", "/agents")
        h_r3, _ = signed_headers(self.engine, "controller", "org-1", "GET", "/agents")
        self.assertEqual(self.client.get("/agents", headers=h_r1).status_code, 200)
        self.assertEqual(self.client.get("/agents", headers=h_r2).status_code, 200)
        r429 = self.client.get("/agents", headers=h_r3)
        self.assertEqual(r429.status_code, 429)
        self.assertIn("retry-after", {k.lower() for k in r429.headers.keys()})

    def test_04_bounded_cleanup_preserves_active_records(self):
        enroll_svc = api_module.get_enrollment_service(self.engine)
        auth_svc = api_module.get_auth_service(self.engine)

        # Mint two tokens: one expired relative to future_now, one still active
        _, tok_short = enroll_svc.mint_bootstrap_token("org-1", ttl_seconds=60)
        _, tok_long = enroll_svc.mint_bootstrap_token("org-1", ttl_seconds=3600)

        # Record two request nonces: one expired, one active
        key = self.engine._key_repo.get_active_for_owner("controller", "org-1")
        assert key is not None
        now = int(time.time())
        auth_svc._nonce_repo.record_if_fresh(key.key_id, "n-old", now - 200, now - 10)
        auth_svc._nonce_repo.record_if_fresh(key.key_id, "n-live", now, now + 3600)

        # Purge at now + 120 -> tok_short expired, tok_long preserved
        res = enroll_svc.purge_expired_artifacts(now=now + 120, batch_limit=100)
        self.assertEqual(res["bootstrap_tokens_purged"], 1)
        req_purged = auth_svc._nonce_repo.purge_expired(now)
        self.assertEqual(req_purged, 1)
        # Active nonce n-live still blocks replay
        self.assertFalse(auth_svc._nonce_repo.record_if_fresh(key.key_id, "n-live", now, now + 3600))


if __name__ == "__main__":
    unittest.main()
