import unittest
from delegate_x.engine import DelegationEngine, AuthorizationError


class DelegationEngineTests(unittest.TestCase):
    def setUp(self):
        self.e = DelegationEngine(b"test-only-secret-key-32-bytes!!")
        self.e.register_agent("root", "org-1", "Root")
        self.e.register_agent("child", "org-1", "Child")
        self.e.register_agent("grandchild", "org-1", "Grandchild")
        self.root_scopes = ["supplier:read", "credential:verify", "delegation:delegate"]

    def root(self, scopes=None):
        return self.e.issue_delegation(
            "root", "child", scopes or self.root_scopes,
            controller_approval="org-1"
        )

    def test_valid_authorization(self):
        d = self.root()
        result = self.e.authorize(d.delegation_id, "child", "supplier:read")
        self.assertTrue(result["allowed"])

    def test_root_requires_controller_approval(self):
        with self.assertRaisesRegex(AuthorizationError, "controller approval"):
            self.e.issue_delegation("root", "child", ["supplier:read"])

    def test_wrong_controller_cannot_issue_root(self):
        with self.assertRaisesRegex(AuthorizationError, "controller approval"):
            self.e.issue_delegation("root", "child", ["supplier:read"],
                                    controller_approval="attacker")

    def test_child_cannot_escalate_scope(self):
        parent = self.root(["supplier:read", "delegation:delegate"])
        with self.assertRaisesRegex(AuthorizationError, "exceeds parent"):
            self.e.issue_delegation("child", "grandchild",
                                    ["supplier:read", "payment:send"],
                                    parent_id=parent.delegation_id)

    def test_child_requires_delegation_capability(self):
        parent = self.root(["supplier:read"])
        with self.assertRaisesRegex(AuthorizationError, "does not grant delegation:delegate"):
            self.e.issue_delegation("child", "grandchild", ["supplier:read"],
                                    parent_id=parent.delegation_id)

    def test_child_delegation_attenuates(self):
        parent = self.root()
        child = self.e.issue_delegation("child", "grandchild",
                                        ["credential:verify"],
                                        parent_id=parent.delegation_id)
        self.assertTrue(self.e.authorize(child.delegation_id, "grandchild",
                                         "credential:verify")["allowed"])
        with self.assertRaisesRegex(AuthorizationError, "capability not granted"):
            self.e.authorize(child.delegation_id, "grandchild", "supplier:read")

    def test_revocation_cascades(self):
        parent = self.root()
        child = self.e.issue_delegation("child", "grandchild", ["supplier:read"],
                                        parent_id=parent.delegation_id)
        revoked = self.e.revoke(parent.delegation_id, "org-1")
        self.assertIn(child.delegation_id, revoked)
        with self.assertRaisesRegex(AuthorizationError, "revoked"):
            self.e.authorize(child.delegation_id, "grandchild", "supplier:read")

    def test_unrelated_actor_cannot_revoke(self):
        d = self.root()
        with self.assertRaisesRegex(AuthorizationError, "only the issuing agent"):
            self.e.revoke(d.delegation_id, "attacker")

    def test_wrong_agent_is_denied(self):
        d = self.root()
        with self.assertRaisesRegex(AuthorizationError, "subject does not match"):
            self.e.authorize(d.delegation_id, "grandchild", "supplier:read")

    def test_wildcard_capabilities_are_rejected(self):
        with self.assertRaisesRegex(AuthorizationError, "wildcards are not allowed"):
            self.e.issue_delegation("root", "child", ["supplier:*"] ,
                                    controller_approval="org-1")

    def test_invalid_agent_cannot_issue(self):
        with self.assertRaises(AuthorizationError):
            self.e.issue_delegation("unknown", "child", ["supplier:read"],
                                    controller_approval="org-1")

    def test_audit_log_records_security_events(self):
        d = self.root()
        self.e.authorize(d.delegation_id, "child", "supplier:read")
        events = [x["event"] for x in self.e.audit_log]
        self.assertIn("delegation.issued", events)
        self.assertIn("authorization.allowed", events)


if __name__ == "__main__":
    unittest.main()
