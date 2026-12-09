import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from eth_account import Account
from eth_account.messages import encode_defunct
from fastapi.testclient import TestClient
from web3 import Web3

from delegate_x import api as api_module
from delegate_x.auth import SlidingWindowRateLimiter
from delegate_x.blockchain import (
    BlockchainBridgeService,
    BlockchainUnavailableError,
    Web3DelegationRegistryClient,
)
from delegate_x.commitments import (
    encode_agent_commitment,
    encode_capabilities_hash,
    encode_credential_hash,
    encode_delegation_id,
)
from delegate_x.credentials import jcs_canonicalize
from delegate_x.engine import AuthorizationError, ConflictError, DelegationEngine
from tests.auth_helpers import signed_headers

# Standard Foundry/Anvil deterministic test private keys (never use with real funds).
ANVIL_PK_0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL_PK_1 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
ANVIL_PK_2 = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
ANVIL_PK_3 = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"

ABI_PATH = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "out"
    / "DelegationRegistry.sol"
    / "DelegationRegistry.json"
)


def _find_anvil() -> str:
    found = shutil.which("anvil")
    if found:
        return found
    candidate = Path.home() / ".foundry" / "bin" / "anvil.exe"
    if candidate.exists():
        return str(candidate)
    candidate_unix = Path.home() / ".foundry" / "bin" / "anvil"
    if candidate_unix.exists():
        return str(candidate_unix)
    raise RuntimeError("anvil binary not found")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Phase10CommitmentEncodingTests(unittest.TestCase):
    def test_canonical_encoding_vectors_and_edge_cases(self):
        # Deterministic delegation ID hash
        did_hash = encode_delegation_id("del-123")
        self.assertEqual(len(did_hash), 32)
        self.assertEqual(did_hash, Web3.keccak(text="del-123"))

        # Unicode agent commitment matches URN
        u_hash = encode_agent_commitment("agent-αβγ")
        self.assertEqual(u_hash, Web3.keccak(text="urn:delegate-x:agent:agent-αβγ"))

        # Sorted order invariance & delimiter safety (comma inside capability string)
        c1 = encode_capabilities_hash(["b:act", "a:x,y"])
        c2 = encode_capabilities_hash(["a:x,y", "b:act", "a:x,y"])
        self.assertEqual(c1, c2)
        self.assertEqual(c1, Web3.keccak(jcs_canonicalize(["a:x,y", "b:act"])))

        # Distinct from naive comma-joined string
        self.assertNotEqual(c1, Web3.keccak(text="a:x,y,b:act"))

        # Credential hash matches JCS canonicalization
        vc_doc = {"b": 2, "a": "hello-🌍"}
        self.assertEqual(
            encode_credential_hash(vc_doc),
            Web3.keccak(jcs_canonicalize({"a": "hello-🌍", "b": 2})),
        )

        # Empty inputs rejected
        with self.assertRaises(ValueError):
            encode_delegation_id("   ")
        with self.assertRaises(ValueError):
            encode_agent_commitment("")
        with self.assertRaises(ValueError):
            encode_capabilities_hash(["   "])
        with self.assertRaises(ValueError):
            encode_credential_hash({})


class Phase10AnvilBridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.anvil_bin = _find_anvil()
        cls.port = _free_port()
        cls.rpc_url = f"http://127.0.0.1:{cls.port}"
        cls.anvil_proc = subprocess.Popen(
            [cls.anvil_bin, "--host", "127.0.0.1", "--port", str(cls.port), "--silent"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cls.w3 = Web3(Web3.HTTPProvider(cls.rpc_url))
        for _ in range(40):
            if cls.w3.is_connected():
                break
            time.sleep(0.1)
        if not cls.w3.is_connected():
            cls.anvil_proc.terminate()
            raise RuntimeError("Anvil failed to start")

        cls.artifact = json.loads(ABI_PATH.read_text(encoding="utf-8"))
        cls.deploy_acct = Account.from_key(ANVIL_PK_0)

    @classmethod
    def tearDownClass(cls):
        cls.anvil_proc.terminate()
        cls.anvil_proc.wait(timeout=5)

    def _deploy_fresh_contract(self) -> str:
        contract = self.w3.eth.contract(
            abi=self.artifact["abi"], bytecode=self.artifact["bytecode"]["object"]
        )
        tx = contract.constructor().build_transaction(
            {
                "from": self.deploy_acct.address,
                "nonce": self.w3.eth.get_transaction_count(self.deploy_acct.address),
                "chainId": 31337,
                "gas": 2_000_000,
                "gasPrice": self.w3.eth.gas_price,
            }
        )
        signed = self.w3.eth.account.sign_transaction(tx, ANVIL_PK_0)
        tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)
        return receipt["contractAddress"]

    def setUp(self):
        self.contract_address = self._deploy_fresh_contract()

        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "p10.db")
        self.keystore_dir = os.path.join(self.tmpdir.name, "keys")
        self.db_url = f"sqlite:///{self.db_path.replace(os.sep, '/')}"

        self.orig_engine = api_module.engine
        self.orig_limiter = api_module.api_rate_limiter
        self.engine = api_module.create_persistent_engine(
            self.db_url, auto_create_tables=True, keystore_dir=self.keystore_dir
        )
        api_module.engine = self.engine
        api_module.api_rate_limiter = SlidingWindowRateLimiter(max_requests=500)

        self.ctrl_acct = Account.from_key(ANVIL_PK_0)
        self.root_acct = Account.from_key(ANVIL_PK_1)
        self.child_acct = Account.from_key(ANVIL_PK_2)
        self.leaf_acct = Account.from_key(ANVIL_PK_3)

        self.client_adapter = Web3DelegationRegistryClient(
            rpc_url=self.rpc_url,
            chain_id=31337,
            contract_address=self.contract_address,
            local_signers={
                self.ctrl_acct.address: ANVIL_PK_0,
                self.root_acct.address: ANVIL_PK_1,
                self.child_acct.address: ANVIL_PK_2,
                self.leaf_acct.address: ANVIL_PK_3,
            },
        )
        api_module.set_blockchain_client(self.client_adapter)
        self.http = TestClient(api_module.app)

        for aid in ("root", "child", "leaf"):
            self.http.post("/agents", json={"agent_id": aid, "controller": "org-1"})

    def tearDown(self):
        api_module.set_blockchain_client(None)
        self.engine._tx.session_factory.kw["bind"].dispose()
        api_module.engine = self.orig_engine
        api_module.api_rate_limiter = self.orig_limiter
        self.tmpdir.cleanup()

    def _signed_post(self, owner_type: str, owner_id: str, path: str, body: dict):
        hdrs, raw = signed_headers(
            self.engine, owner_type, owner_id, "POST", path, body
        )
        return self.http.post(path, content=raw, headers=hdrs)

    def _signed_get(self, owner_type: str, owner_id: str, path: str):
        hdrs, _ = signed_headers(self.engine, owner_type, owner_id, "GET", path)
        return self.http.get(path, headers=hdrs)

    def _associate_with_eip191(
        self, owner_type: str, owner_id: str, pk: str
    ) -> int:
        acct = Account.from_key(pk)
        chal_resp = self._signed_post(
            owner_type,
            owner_id,
            "/blockchain/identities/challenge",
            {
                "owner_type": owner_type,
                "owner_id": owner_id,
                "evm_address": acct.address,
            },
        )
        self.assertEqual(chal_resp.status_code, 200)
        chal = chal_resp.json()
        sig = Account.sign_message(
            encode_defunct(text=chal["message"]), pk
        ).signature.hex()
        res = self._signed_post(
            owner_type,
            owner_id,
            "/blockchain/identities/associate",
            {
                "owner_type": owner_type,
                "owner_id": owner_id,
                "evm_address": acct.address,
                "verification_mode": "evm_signed_challenge",
                "challenge_id": chal["challenge_id"],
                "evm_signature": sig,
            },
        )
        return res.status_code

    def _associate_all(self):
        self.assertEqual(
            self._associate_with_eip191("controller", "org-1", ANVIL_PK_0), 201
        )
        for aid, pk in [
            ("root", ANVIL_PK_1),
            ("child", ANVIL_PK_2),
            ("leaf", ANVIL_PK_3),
        ]:
            self.assertEqual(
                self._associate_with_eip191("agent", aid, pk), 201
            )

    def test_identity_association_conflicts_and_unverified_write_rejected(self):
        d = self.engine.issue_delegation(
            "root", "child", ["supplier:read"], controller_approval="org-1"
        )
        # Writing without verified identity associations fails closed
        no_assoc = self._signed_post(
            "controller",
            "org-1",
            f"/blockchain/delegations/{d.delegation_id}/anchor",
            {},
        )
        self.assertEqual(no_assoc.status_code, 403)

        # Associate all via EIP-191 signed challenges
        self._associate_all()

        # Conflicting address for 'root' rejected with 409 (even with valid EIP-191 proof)
        self.assertEqual(
            self._associate_with_eip191("agent", "root", ANVIL_PK_3), 409
        )

        # Unrelated agent cannot associate 'root'
        unauth = self._signed_post(
            "agent",
            "child",
            "/blockchain/identities/associate",
            {
                "owner_type": "agent",
                "owner_id": "root",
                "evm_address": self.child_acct.address,
                "verification_mode": "trusted_controller_assertion",
            },
        )
        self.assertEqual(unauth.status_code, 403)

    def test_root_child_anchoring_idempotency_events_and_revocation(self):
        self._associate_all()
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

        # Anchor root + duplicate idempotency check
        a1 = self._signed_post(
            "controller",
            "org-1",
            f"/blockchain/delegations/{d1.delegation_id}/anchor",
            {},
        )
        self.assertEqual(a1.status_code, 200)
        self.assertIn(a1.json()["status"], {"submitted", "confirmed"})

        a1_dup = self._signed_post(
            "controller",
            "org-1",
            f"/blockchain/delegations/{d1.delegation_id}/anchor",
            {},
        )
        self.assertEqual(a1_dup.status_code, 200)
        self.assertEqual(a1_dup.json()["tx_record_id"], a1.json()["tx_record_id"])
        if a1_dup.json()["status"] != "confirmed":
            time.sleep(0.2)
            a1_dup = self._signed_post(
                "controller",
                "org-1",
                f"/blockchain/transactions/{a1.json()['tx_record_id']}/sync",
                {},
            )
        self.assertEqual(a1_dup.json()["status"], "confirmed")

        # Anchor child
        a2 = self._signed_post(
            "agent",
            "child",
            f"/blockchain/delegations/{d2.delegation_id}/anchor",
            {},
        )
        self.assertEqual(a2.status_code, 200)
        if a2.json()["status"] != "confirmed":
            time.sleep(0.2)
            a2 = self._signed_post(
                "controller",
                "org-1",
                f"/blockchain/transactions/{a2.json()['tx_record_id']}/sync",
                {},
            )
        self.assertEqual(a2.json()["status"], "confirmed")

        # Poll events & verify duplicate poll is idempotent
        poll1 = self._signed_post("controller", "org-1", "/blockchain/indexer/poll", {})
        self.assertEqual(poll1.status_code, 200)
        self.assertEqual(poll1.json()["indexed_new"], 2)

        poll2 = self._signed_post("controller", "org-1", "/blockchain/indexer/poll", {})
        self.assertEqual(poll2.json()["indexed_new"], 0)

        events = self._signed_get("controller", "org-1", "/blockchain/events").json()
        self.assertEqual(len(events), 2)
        self.assertTrue(all(e["verified_against_local"] for e in events))

        # Revoke root on-chain -> child becomes inactive on-chain too
        rev = self._signed_post(
            "controller",
            "org-1",
            f"/blockchain/delegations/{d1.delegation_id}/revoke",
            {},
        )
        self.assertEqual(rev.status_code, 200)
        self.assertEqual(rev.json()["status"], "confirmed")

        self._signed_post("controller", "org-1", "/blockchain/indexer/poll", {})
        status_d2 = self._signed_get(
            "controller", "org-1", f"/blockchain/delegations/{d2.delegation_id}/status"
        ).json()
        self.assertFalse(status_d2["on_chain"]["is_active"])

        # Note: Off-chain engine remains authoritative & unaffected until explicit off-chain revoke
        self.assertTrue(
            self.engine.authorize(d2.delegation_id, "leaf", "supplier:read")[
                "allowed"
            ]
        )

    def test_transaction_revert_and_unconfirmed_events_and_reorg_and_restart(self):
        self._associate_all()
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

        # Anchoring child BEFORE parent is anchored reverts on-chain -> status "failed"
        bridge = api_module.get_blockchain_bridge(self.engine)
        rev_tx = bridge.anchor_delegation(d2.delegation_id)
        self.assertEqual(rev_tx.status, "failed")
        self.assertIn("reverted", rev_tx.error_message or "")

        # Test confirmation depth = 2 (unconfirmed event does not mark confirmed)
        bridge._confirmations = 2
        tx1 = bridge.anchor_delegation(d1.delegation_id)
        self.assertEqual(tx1.status, "submitted")
        poll_unconf = bridge.poll_events()
        self.assertEqual(poll_unconf["indexed_new"], 1)
        self.assertEqual(
            bridge._event_repo.list_for_delegation(
                d1.delegation_id, confirmed_only=True
            ),
            [],
        )

        # Mine 1 more block -> now 2 confirmations -> event & tx confirm
        self.w3.provider.make_request("evm_mine", [])
        bridge.poll_events()
        self.assertEqual(
            len(
                bridge._event_repo.list_for_delegation(
                    d1.delegation_id, confirmed_only=True
                )
            ),
            1,
        )
        synced = bridge.sync_transaction(tx1.tx_record_id)
        self.assertEqual(synced.status, "confirmed")

        # Simulate chain reorg: revert to pre-anchor snapshot & mine empty block
        snap_before_reorg = self.w3.provider.make_request("evm_snapshot", [])["result"]
        # Anchor d2 on fork A
        bridge._confirmations = 1
        bridge.anchor_delegation(d2.delegation_id)
        bridge.poll_events()
        self.assertEqual(len(bridge.list_events()), 2)

        # Reorg back to snap_before_reorg and mine a different block -> block hash changes!
        self.w3.provider.make_request("evm_revert", [snap_before_reorg])
        self.w3.provider.make_request("evm_mine", [])
        reorg_res = bridge.poll_events()
        self.assertTrue(reorg_res["reorg_detected"])
        self.assertGreaterEqual(reorg_res["rolled_back_events"], 1)

        # Restart & catch-up with fresh engine + bridge pointing at same DB
        restarted_engine = api_module.create_persistent_engine(
            self.db_url, auto_create_tables=False, keystore_dir=self.keystore_dir
        )
        try:
            api_module.engine = restarted_engine
            restarted_bridge = api_module.get_blockchain_bridge(restarted_engine)
            # Re-poll should catch up cleanly without duplicating existing events
            catchup = restarted_bridge.poll_events()
            self.assertEqual(catchup["indexed_new"], 0)
        finally:
            restarted_engine._tx.session_factory.kw["bind"].dispose()

    def test_rpc_outage_and_recovery_fails_closed(self):
        self._associate_all()
        d1 = self.engine.issue_delegation(
            "root", "child", ["supplier:read"], controller_approval="org-1"
        )
        with patch.object(
            self.client_adapter,
            "validate_connection",
            side_effect=BlockchainUnavailableError("rpc down"),
        ):
            res = self._signed_post(
                "controller",
                "org-1",
                f"/blockchain/delegations/{d1.delegation_id}/anchor",
                {},
            )
            self.assertEqual(res.status_code, 503)

        # Once RPC recovers, anchoring succeeds
        ok = self._signed_post(
            "controller",
            "org-1",
            f"/blockchain/delegations/{d1.delegation_id}/anchor",
            {},
        )
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["status"], "confirmed")


if __name__ == "__main__":
    unittest.main()
