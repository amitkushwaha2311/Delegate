import json
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from eth_account import Account
from eth_account.messages import encode_defunct
from fastapi.testclient import TestClient
from web3 import Web3

from delegate_x import api as api_module
from delegate_x.auth import SlidingWindowRateLimiter
from delegate_x.blockchain import BlockchainUnavailableError, Web3DelegationRegistryClient
from delegate_x.commitments import (
    encode_agent_commitment,
    encode_capabilities_hash,
    encode_credential_hash,
    encode_delegation_id,
)
from delegate_x.credentials import CredentialService, jcs_canonicalize
from tests.auth_helpers import signed_headers
from tests.test_phase10_blockchain import (
    ABI_PATH,
    ANVIL_PK_0,
    ANVIL_PK_1,
    ANVIL_PK_2,
    ANVIL_PK_3,
    _find_anvil,
    _free_port,
)
import subprocess
import time


class Phase101SecurityAuditTests(unittest.TestCase):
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
        return self.w3.eth.wait_for_transaction_receipt(tx_hash)["contractAddress"]

    def setUp(self):
        self.contract_address = self._deploy_fresh_contract()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "p10_1.db")
        self.keystore_dir = os.path.join(self.tmpdir.name, "keys")
        self.db_url = f"sqlite:///{self.db_path.replace(os.sep, '/')}"

        self.orig_engine = api_module.engine
        self.orig_limiter = api_module.api_rate_limiter
        self.orig_auth_limiter = api_module.auth_rate_limiter

        self.engine = api_module.create_persistent_engine(
            self.db_url, auto_create_tables=True, keystore_dir=self.keystore_dir
        )
        api_module.engine = self.engine
        api_module.api_rate_limiter = SlidingWindowRateLimiter(max_requests=500)
        api_module.auth_rate_limiter = SlidingWindowRateLimiter(max_requests=500)

        self.ctrl_acct = Account.from_key(ANVIL_PK_0)
        self.root_acct = Account.from_key(ANVIL_PK_1)
        self.child_acct = Account.from_key(ANVIL_PK_2)

        self.client_adapter = Web3DelegationRegistryClient(
            rpc_url=self.rpc_url,
            chain_id=31337,
            contract_address=self.contract_address,
            local_signers={
                self.ctrl_acct.address: ANVIL_PK_0,
                self.root_acct.address: ANVIL_PK_1,
                self.child_acct.address: ANVIL_PK_2,
            },
        )
        api_module.set_blockchain_client(self.client_adapter)
        self.http = TestClient(api_module.app)

        self.http.post("/agents", json={"agent_id": "root", "controller": "org-1"})
        self.http.post("/agents", json={"agent_id": "child", "controller": "org-1"})
        self.http.post("/agents", json={"agent_id": "foreign", "controller": "org-2"})

    def tearDown(self):
        api_module.set_blockchain_client(None)
        self.engine._tx.session_factory.kw["bind"].dispose()
        api_module.engine = self.orig_engine
        api_module.api_rate_limiter = self.orig_limiter
        api_module.auth_rate_limiter = self.orig_auth_limiter
        self.tmpdir.cleanup()

    def _signed_post(self, owner_type: str, owner_id: str, path: str, body: dict):
        hdrs, raw = signed_headers(
            self.engine, owner_type, owner_id, "POST", path, body
        )
        return self.http.post(path, content=raw, headers=hdrs)

    def _bind_eip191(self, owner_type: str, owner_id: str, pk: str):
        addr = Account.from_key(pk).address
        chal = self._signed_post(
            owner_type,
            owner_id,
            "/blockchain/identities/challenge",
            {"owner_type": owner_type, "owner_id": owner_id, "evm_address": addr},
        ).json()
        sig = Account.sign_message(
            encode_defunct(text=chal["message"]), pk
        ).signature.hex()
        return self._signed_post(
            owner_type,
            owner_id,
            "/blockchain/identities/associate",
            {
                "owner_type": owner_type,
                "owner_id": owner_id,
                "evm_address": addr,
                "verification_mode": "evm_signed_challenge",
                "challenge_id": chal["challenge_id"],
                "evm_signature": sig,
            },
        )

    def test_arbitrary_evm_address_rejected_and_eip191_replay_expiry_enforced(self):
        arbitrary_addr = Account.from_key(ANVIL_PK_3).address

        # 1. Agent cannot associate arbitrary EVM address without challenge/sig
        no_sig = self._signed_post(
            "agent",
            "root",
            "/blockchain/identities/associate",
            {
                "owner_type": "agent",
                "owner_id": "root",
                "evm_address": arbitrary_addr,
            },
        )
        self.assertEqual(no_sig.status_code, 403)

        # 2. Agent cannot use trusted_controller_assertion
        agent_ctrl_mode = self._signed_post(
            "agent",
            "root",
            "/blockchain/identities/associate",
            {
                "owner_type": "agent",
                "owner_id": "root",
                "evm_address": arbitrary_addr,
                "verification_mode": "trusted_controller_assertion",
            },
        )
        self.assertEqual(agent_ctrl_mode.status_code, 403)

        # 3. Challenge signed by WRONG EVM private key is rejected
        chal = self._signed_post(
            "agent",
            "root",
            "/blockchain/identities/challenge",
            {
                "owner_type": "agent",
                "owner_id": "root",
                "evm_address": self.root_acct.address,
            },
        ).json()
        wrong_sig = Account.sign_message(
            encode_defunct(text=chal["message"]), ANVIL_PK_3
        ).signature.hex()
        wrong_res = self._signed_post(
            "agent",
            "root",
            "/blockchain/identities/associate",
            {
                "owner_type": "agent",
                "owner_id": "root",
                "evm_address": self.root_acct.address,
                "challenge_id": chal["challenge_id"],
                "evm_signature": wrong_sig,
            },
        )
        self.assertEqual(wrong_res.status_code, 403)

        # 4. Reusing the same challenge fails (single-use)
        right_sig = Account.sign_message(
            encode_defunct(text=chal["message"]), ANVIL_PK_1
        ).signature.hex()
        replay = self._signed_post(
            "agent",
            "root",
            "/blockchain/identities/associate",
            {
                "owner_type": "agent",
                "owner_id": "root",
                "evm_address": self.root_acct.address,
                "challenge_id": chal["challenge_id"],
                "evm_signature": right_sig,
            },
        )
        self.assertEqual(replay.status_code, 403)

        # 5. Valid fresh EIP-191 challenge succeeds
        ok = self._bind_eip191("agent", "root", ANVIL_PK_1)
        self.assertEqual(ok.status_code, 201)
        self.assertEqual(ok.json()["verification_method"], "evm_eip191_challenge")

        # 6. Expired challenge rejected
        with patch("delegate_x.blockchain.time.time", return_value=1000.0):
            exp_chal = self._signed_post(
                "agent",
                "child",
                "/blockchain/identities/challenge",
                {
                    "owner_type": "agent",
                    "owner_id": "child",
                    "evm_address": self.child_acct.address,
                },
            ).json()
        exp_sig = Account.sign_message(
            encode_defunct(text=exp_chal["message"]), ANVIL_PK_2
        ).signature.hex()
        with patch("delegate_x.blockchain.time.time", return_value=2000.0):
            exp_res = self._signed_post(
                "agent",
                "child",
                "/blockchain/identities/associate",
                {
                    "owner_type": "agent",
                    "owner_id": "child",
                    "evm_address": self.child_acct.address,
                    "challenge_id": exp_chal["challenge_id"],
                    "evm_signature": exp_sig,
                },
            )
            self.assertEqual(exp_res.status_code, 403)

    def test_trusted_controller_assertion_and_foreign_controller_rejected(self):
        # Foreign controller org-2 cannot assert for org-1's agent
        foreign = self._signed_post(
            "controller",
            "org-2",
            "/blockchain/identities/associate",
            {
                "owner_type": "agent",
                "owner_id": "child",
                "evm_address": self.child_acct.address,
                "verification_mode": "trusted_controller_assertion",
            },
        )
        self.assertEqual(foreign.status_code, 403)

        # org-1 CAN explicitly assert for its own agent 'child'
        ok = self._signed_post(
            "controller",
            "org-1",
            "/blockchain/identities/associate",
            {
                "owner_type": "agent",
                "owner_id": "child",
                "evm_address": self.child_acct.address,
                "verification_mode": "trusted_controller_assertion",
            },
        )
        self.assertEqual(ok.status_code, 201)
        self.assertEqual(
            ok.json()["verification_method"], "trusted_controller_assertion"
        )
        self.assertEqual(ok.json()["source"], "controller_assertion")

    def test_concurrent_duplicate_submissions_and_rpc_timeout_reconciliation(self):
        self.assertEqual(
            self._bind_eip191("controller", "org-1", ANVIL_PK_0).status_code, 201
        )
        self.assertEqual(self._bind_eip191("agent", "root", ANVIL_PK_1).status_code, 201)
        self.assertEqual(
            self._bind_eip191("agent", "child", ANVIL_PK_2).status_code, 201
        )

        d1 = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read", "delegation:delegate"],
            controller_approval="org-1",
        )
        d2 = self.engine.issue_delegation(
            "root",
            "child",
            ["supplier:read"],
            controller_approval="org-1",
        )

        bridge = api_module.get_blockchain_bridge(self.engine)

        # 1. Concurrent duplicate anchor submissions for d1 -> single tx_record_id
        with ThreadPoolExecutor(max_workers=6) as pool:
            txs = list(pool.map(lambda _: bridge.anchor_delegation(d1.delegation_id), range(6)))
        self.assertEqual(len({t.tx_record_id for t in txs}), 1)
        tx_rec = txs[0]
        if tx_rec.status == "submitted":
            # send_raw_transaction returns upon mempool acceptance; sync deterministically until mined
            for _ in range(20):
                tx_rec = bridge.sync_transaction(tx_rec.tx_record_id)
                if tx_rec.status == "confirmed":
                    break
                time.sleep(0.05)
        self.assertEqual(tx_rec.status, "confirmed")

        # 2. Simulate RPC timeout AFTER broadcast for d2
        orig_anchor_root = self.client_adapter.anchor_root

        def broadcast_then_timeout(**kwargs):
            orig_anchor_root(**kwargs)
            raise BlockchainUnavailableError("simulated RPC timeout after broadcast")

        with patch.object(
            self.client_adapter, "anchor_root", side_effect=broadcast_then_timeout
        ):
            with self.assertRaises(BlockchainUnavailableError):
                bridge.anchor_delegation(d2.delegation_id)

        # Record must be "uncertain", NOT "failed"
        recs = bridge._tx_repo.list_for_delegation(d2.delegation_id)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].status, "uncertain")
        self.assertIsNotNone(recs[0].evm_nonce)

        # Retrying anchor_delegation reconciles via nonce + event without sending a 2nd tx!
        reconciled = bridge.anchor_delegation(d2.delegation_id)
        self.assertEqual(reconciled.tx_record_id, recs[0].tx_record_id)
        self.assertEqual(reconciled.status, "confirmed")
        self.assertIsNotNone(reconciled.tx_hash)

    def test_confirmation_depth_boundary_and_solidity_commitment_crosscheck(self):
        self.assertEqual(
            self._bind_eip191("controller", "org-1", ANVIL_PK_0).status_code, 201
        )
        self.assertEqual(self._bind_eip191("agent", "root", ANVIL_PK_1).status_code, 201)
        self.assertEqual(
            self._bind_eip191("agent", "child", ANVIL_PK_2).status_code, 201
        )

        # Issue delegation + W3C VC 2.0 credential
        d = self.engine.issue_delegation(
            "root", "child", ["supplier:read"], controller_approval="org-1"
        )
        creds = CredentialService(
            key_repo=self.engine._key_repo,
            revocation_repo=self.engine._revocation_repo,
            audit_repo=self.engine._audit_repo,
            private_key_store=self.engine._private_key_store,
            crypto_provider=self.engine._crypto,
        )
        vc = creds.issue_from_delegation(self.engine, d.delegation_id)

        # Confirmation depth = 3
        bridge = api_module.get_blockchain_bridge(self.engine)
        bridge._cred_repo = creds._cred_repo
        bridge._confirmations = 3

        tx = bridge.anchor_delegation(d.delegation_id)
        self.assertEqual(tx.status, "submitted")
        self.assertEqual(tx.confirmations, 1)

        self.w3.provider.make_request("evm_mine", [])
        tx = bridge.sync_transaction(tx.tx_record_id)
        self.assertEqual(tx.status, "submitted")
        self.assertEqual(tx.confirmations, 2)

        self.w3.provider.make_request("evm_mine", [])
        tx = bridge.sync_transaction(tx.tx_record_id)
        self.assertEqual(tx.status, "confirmed")
        self.assertEqual(tx.confirmations, 3)

        # Cross-check Python commitment outputs against Solidity verifyCommitments()
        contract = self.w3.eth.contract(
            address=self.contract_address, abi=self.artifact["abi"]
        )
        ok = contract.functions.verifyCommitments(
            encode_delegation_id(d.delegation_id),
            encode_agent_commitment("root"),
            encode_agent_commitment("child"),
            encode_capabilities_hash(["supplier:read"]),
            encode_credential_hash(vc),
        ).call()
        self.assertTrue(ok)

        # Unicode & delimiter-containing capability vectors
        u_caps = encode_capabilities_hash(["doc:читать", "a:x,y;z"])
        self.assertEqual(
            u_caps,
            Web3.keccak(jcs_canonicalize(["a:x,y;z", "doc:читать"])),
        )


if __name__ == "__main__":
    unittest.main()
