import copy
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from delegate_x import api as api_module
from delegate_x.auth import SlidingWindowRateLimiter
from delegate_x.credentials import (
    CredentialError,
    CredentialService,
    UnsupportedProofSuiteError,
    format_iso_utc,
)
from delegate_x.crypto import InMemoryPrivateKeyStore
from delegate_x.engine import AuthorizationError, DelegationEngine
from delegate_x.repositories import InMemoryRevocationRepository
from tests.auth_helpers import signed_headers


class Phase7CredentialTests(unittest.TestCase):
    def setUp(self):
        self.engine = DelegationEngine()
        for aid in ("root", "child", "grandchild", "leaf"):
            self.engine.register_agent(aid, "org-1", aid.title())
        self.creds = CredentialService(
            key_repo=self.engine._key_repo,
            revocation_repo=self.engine._revocation_repo,
            audit_repo=self.engine._audit_repo,
            private_key_store=self.engine._private_key_store,
            crypto_provider=self.engine._crypto,
        )

    def _issue_chain(self):
        d1 = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read", "credential:verify", "delegation:delegate"],
            ttl_seconds=3600,
            controller_approval="org-1",
        )
        d2 = self.engine.issue_delegation(
            "child",
            "grandchild",
            ["supplier:read", "delegation:delegate"],
            ttl_seconds=1800,
            parent_id=d1.delegation_id,
        )
        d3 = self.engine.issue_delegation(
            "grandchild",
            "leaf",
            ["supplier:read"],
            ttl_seconds=900,
            parent_id=d2.delegation_id,
        )
        vc1 = self.creds.issue_from_delegation(self.engine, d1.delegation_id)
        vc2 = self.creds.issue_from_delegation(self.engine, d2.delegation_id)
        vc3 = self.creds.issue_from_delegation(self.engine, d3.delegation_id)
        return (d1, d2, d3), (vc1, vc2, vc3)

    def test_valid_credential_issuance_and_verification(self):
        d = self.engine.issue_delegation(
            "root", "child", ["supplier:read"], controller_approval="org-1"
        )
        vc = self.creds.issue_from_delegation(self.engine, d.delegation_id)
        self.assertEqual(vc["@context"], ["https://www.w3.org/ns/credentials/v2"])
        self.assertEqual(vc["proof"]["cryptosuite"], "eddsa-jcs-2022")
        self.assertEqual(vc["credentialSubject"]["ucan"]["version"], "ucan-aligned/1.0")

        res = self.creds.verify_credential(
            vc, expected_subject="child", required_capability="supplier:read"
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["issuer"], "root")
        self.assertEqual(res["subject"], "child")

    def test_modified_credential_rejected(self):
        d = self.engine.issue_delegation(
            "root", "child", ["supplier:read"], controller_approval="org-1"
        )
        vc = self.creds.issue_from_delegation(self.engine, d.delegation_id)
        tampered = copy.deepcopy(vc)
        tampered["credentialSubject"]["capabilities"] = ["supplier:read", "payment:send"]
        tampered["credentialSubject"]["ucan"]["cap"].append(
            {"resource": "payment", "action": "send"}
        )
        with self.assertRaisesRegex(CredentialError, "signature"):
            self.creds.verify_credential(tampered)

    def test_wrong_issuer_and_wrong_subject_rejected(self):
        d = self.engine.issue_delegation(
            "root", "child", ["supplier:read"], controller_approval="org-1"
        )
        vc = self.creds.issue_from_delegation(self.engine, d.delegation_id)

        wrong_issuer = copy.deepcopy(vc)
        wrong_issuer["issuer"] = "urn:delegate-x:agent:grandchild"
        wrong_issuer["credentialSubject"]["ucan"]["iss"] = (
            "urn:delegate-x:agent:grandchild"
        )
        with self.assertRaisesRegex(CredentialError, "verificationMethod"):
            self.creds.verify_credential(wrong_issuer)

        with self.assertRaisesRegex(CredentialError, "subject"):
            self.creds.verify_credential(vc, expected_subject="grandchild")

    def test_expired_and_revoked_credential_rejected(self):
        with patch("delegate_x.engine.time.time", return_value=1000.0):
            d = self.engine.issue_delegation(
                "root",
                "child",
                ["supplier:read"],
                ttl_seconds=30,
                controller_approval="org-1",
            )
            vc = self.creds.issue_from_delegation(self.engine, d.delegation_id)

        with self.assertRaisesRegex(CredentialError, "expired"):
            self.creds.verify_credential(vc, now=1030)

        # Revocation check
        d2 = self.engine.issue_delegation(
            "root", "child", ["supplier:read"], controller_approval="org-1"
        )
        vc2 = self.creds.issue_from_delegation(self.engine, d2.delegation_id)
        self.engine.revoke(d2.delegation_id, "org-1")
        with self.assertRaisesRegex(CredentialError, "revoked"):
            self.creds.verify_credential(vc2)

    def test_invalid_parent_proof_rejected(self):
        _, (vc1, vc2, _) = self._issue_chain()
        bad_child = copy.deepcopy(vc2)
        bad_child["credentialSubject"]["ucan"]["prf"] = ["urn:uuid:missing-parent"]
        # Re-sign child with child's own parent key (root) so only parent proof lookup fails
        doc_no_proof = {k: v for k, v in bad_child.items() if k != "proof"}
        resigned = self.creds._sign_document(doc_no_proof, "child", "assertionMethod")
        with self.assertRaisesRegex(CredentialError, "parent credential proof not found"):
            self.creds.verify_credential(resigned)

        # Tampered parent signature passed via ancestor_credentials
        tampered_parent = copy.deepcopy(vc1)
        tampered_parent["proof"]["proofValue"] = "A" * 86
        with self.assertRaisesRegex(CredentialError, "signature"):
            self.creds.verify_credential(
                vc2, ancestor_credentials={tampered_parent["id"]: tampered_parent}
            )

    def test_capability_escalation_and_expiry_monotonicity_enforced(self):
        with patch("delegate_x.engine.time.time", return_value=1000.0):
            d1 = self.engine.issue_delegation(
                "root",
                "child",
                ["supplier:read", "delegation:delegate"],
                ttl_seconds=100,
                controller_approval="org-1",
            )
            d2 = self.engine.issue_delegation(
                "child",
                "grandchild",
                ["supplier:read"],
                ttl_seconds=50,
                parent_id=d1.delegation_id,
            )
            vc1 = self.creds.issue_from_delegation(self.engine, d1.delegation_id)
            vc2 = self.creds.issue_from_delegation(self.engine, d2.delegation_id)

        # Escalate capability in child VC and re-sign with child's valid key
        escalated = copy.deepcopy(vc2)
        escalated["credentialSubject"]["capabilities"] = [
            "supplier:read",
            "payment:send",
        ]
        escalated["credentialSubject"]["ucan"]["cap"] = [
            {"resource": "supplier", "action": "read"},
            {"resource": "payment", "action": "send"},
        ]
        escalated_signed = self.creds._sign_document(
            {k: v for k, v in escalated.items() if k != "proof"},
            "child",
            "assertionMethod",
        )
        with self.assertRaisesRegex(CredentialError, "escalation"):
            self.creds.verify_credential(
                escalated_signed,
                ancestor_credentials={vc1["id"]: vc1},
                now=1010,
            )

        # Child outliving parent
        outlive = copy.deepcopy(vc2)
        outlive["validUntil"] = format_iso_utc(1500)
        outlive["credentialSubject"]["ucan"]["exp"] = 1500
        outlive_signed = self.creds._sign_document(
            {k: v for k, v in outlive.items() if k != "proof"},
            "child",
            "assertionMethod",
        )
        with self.assertRaisesRegex(CredentialError, "outlives parent"):
            self.creds.verify_credential(
                outlive_signed,
                ancestor_credentials={vc1["id"]: vc1},
                now=1010,
            )

    def test_multilevel_verification_and_independent_export_import(self):
        _, (vc1, vc2, vc3) = self._issue_chain()

        # Export all 3 credentials as serialized JSON strings
        exported_leaf = self.creds.export_credential(vc3["id"])
        exported_mid = self.creds.export_credential(vc2["id"])
        exported_root = self.creds.export_credential(vc1["id"])

        # Independent verifier with ZERO in-memory DelegationEngine objects or private keys
        independent_verifier = CredentialService(
            key_repo=self.engine._key_repo,
            revocation_repo=InMemoryRevocationRepository(),
            audit_repo=self.engine._audit_repo,
            private_key_store=InMemoryPrivateKeyStore(),
            crypto_provider=self.engine._crypto,
        )
        ancestors = {
            vc1["id"]: json.loads(exported_root),
            vc2["id"]: json.loads(exported_mid),
        }
        res = independent_verifier.import_and_verify_credential(
            exported_leaf,
            expected_subject="leaf",
            required_capability="supplier:read",
            ancestor_credentials=ancestors,
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["chain_depth"], 3)

        # VerifiablePresentation creation & independent verification
        vp = self.creds.create_presentation(vc3["id"], "leaf")
        vp_res = independent_verifier.verify_presentation(
            vp, expected_holder="leaf", required_capability="supplier:read"
        )
        self.assertTrue(vp_res["valid"])
        self.assertEqual(vp_res["credential"]["chain_depth"], 3)

    def test_key_rotation_compatibility_and_unsupported_proof_suite(self):
        d = self.engine.issue_delegation(
            "root", "child", ["supplier:read"], controller_approval="org-1"
        )
        vc = self.creds.issue_from_delegation(self.engine, d.delegation_id)

        # Rotate root's key -> previously issued VC still verifies
        self.engine.rotate_agent_key("root")
        self.assertTrue(self.creds.verify_credential(vc)["valid"])

        # Unsupported proof suite fails closed
        bad_suite = copy.deepcopy(vc)
        bad_suite["proof"]["cryptosuite"] = "rsa-sha256"
        with self.assertRaises(UnsupportedProofSuiteError):
            self.creds.verify_credential(bad_suite)

    def test_api_credential_and_presentation_endpoints(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "p7.db")
            keystore_dir = os.path.join(tmpdir, "keys")
            db_url = f"sqlite:///{db_path.replace(os.sep, '/')}"

            orig_engine = api_module.engine
            orig_limiter = api_module.api_rate_limiter
            test_engine = api_module.create_persistent_engine(
                db_url, auto_create_tables=True, keystore_dir=keystore_dir
            )
            api_module.engine = test_engine
            api_module.api_rate_limiter = SlidingWindowRateLimiter(max_requests=200)
            try:
                client = TestClient(api_module.app)
                client.post(
                    "/agents", json={"agent_id": "root", "controller": "org-1"}
                )
                client.post(
                    "/agents", json={"agent_id": "child", "controller": "org-1"}
                )

                del_body = {
                    "issuer": "root",
                    "subject": "child",
                    "capabilities": ["supplier:read"],
                }
                hdrs, raw = signed_headers(
                    test_engine, "controller", "org-1", "POST", "/delegations", del_body
                )
                did = client.post(
                    "/delegations", content=raw, headers=hdrs
                ).json()["delegation_id"]

                issue_body = {"delegation_id": did}
                hdrs2, raw2 = signed_headers(
                    test_engine, "agent", "root", "POST", "/credentials/issue", issue_body
                )
                vc_resp = client.post("/credentials/issue", content=raw2, headers=hdrs2)
                self.assertEqual(vc_resp.status_code, 201)
                vc = vc_resp.json()
                cred_uuid = vc["id"].removeprefix("urn:uuid:")

                pres_body = {"credential_id": cred_uuid}
                hdrs3, raw3 = signed_headers(
                    test_engine, "agent", "child", "POST", "/presentations", pres_body
                )
                vp_resp = client.post("/presentations", content=raw3, headers=hdrs3)
                self.assertEqual(vp_resp.status_code, 201)
                vp = vp_resp.json()

                ver_body = {
                    "presentation": vp,
                    "expected_holder": "child",
                    "required_capability": "supplier:read",
                }
                hdrs4, raw4 = signed_headers(
                    test_engine, "agent", "root", "POST", "/presentations/verify", ver_body
                )
                ver_resp = client.post(
                    "/presentations/verify", content=raw4, headers=hdrs4
                )
                self.assertEqual(ver_resp.status_code, 200)
                self.assertTrue(ver_resp.json()["valid"])
            finally:
                test_engine._tx.session_factory.kw["bind"].dispose()
                api_module.engine = orig_engine
                api_module.api_rate_limiter = orig_limiter


if __name__ == "__main__":
    unittest.main()
