import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from eth_account import Account
from sqlalchemy.exc import IntegrityError

from delegate_x import api as api_module
from delegate_x.blockchain import (
    BlockchainBridgeService,
    BlockchainTransaction,
    BlockchainUnavailableError,
    build_blockchain_repositories,
)
from delegate_x.commitments import encode_delegation_id
from delegate_x.db import create_db_engine, create_session_factory
from delegate_x.models import Base, BlockchainTransactionModel
from delegate_x.repositories import SQLAlchemyTransactionManager


class ControlledReorgMockClient:
    """Controlled chain mock for deterministic multi-block empty-block reorg tests."""

    def __init__(self, chain_id: int = 31337, contract_address: str = "0x" + "1" * 40):
        self.chain_id = chain_id
        self.contract_address = contract_address
        self.blocks: Dict[int, str] = {0: "0x" + "00" * 32}
        self.events: List[Dict[str, Any]] = []
        self.receipts: Dict[str, Dict[str, Any]] = {}
        self.pending_nonce: Dict[str, int] = {}
        self.confirmed_nonce: Dict[str, int] = {}
        self.fail_rpc = False
        self.tx_counter = 0

    def validate_connection(self) -> int:
        if self.fail_rpc:
            raise BlockchainUnavailableError("rpc offline")
        return self.chain_id

    def get_pending_nonce(self, address: str) -> int:
        return self.pending_nonce.get(address.lower(), 0)

    def get_confirmed_nonce(self, address: str) -> int:
        return self.confirmed_nonce.get(address.lower(), 0)

    def _next_tx_hash(self) -> str:
        self.tx_counter += 1
        return "0x" + f"{self.tx_counter:064x}"

    def mine_empty_block(self, tag: str) -> int:
        num = max(self.blocks) + 1
        self.blocks[num] = "0x" + tag.encode().hex().ljust(64, "0")[:64]
        return num

    def anchor_root(self, *, signer_address: str, delegation_id: bytes, nonce: Optional[int] = None, **kwargs) -> str:
        if self.fail_rpc:
            raise BlockchainUnavailableError("rpc timeout")
        txh = self._next_tx_hash()
        blk = max(self.blocks) + 1
        bhash = "0x" + f"aa{blk:062x}"
        self.blocks[blk] = bhash
        self.receipts[txh] = {"status": 1, "blockNumber": blk, "blockHash": bhash}
        self.events.append(
            {
                "event_name": "DelegationAnchored",
                "delegation_id_hash": "0x" + delegation_id.hex(),
                "block_number": blk,
                "block_hash": bhash,
                "tx_hash": txh,
                "tx_index": 0,
                "log_index": 0,
                "payload": {"delegationId": "0x" + delegation_id.hex()},
            }
        )
        addr = signer_address.lower()
        used_n = nonce if nonce is not None else self.get_pending_nonce(addr)
        self.pending_nonce[addr] = max(self.pending_nonce.get(addr, 0), used_n + 1)
        self.confirmed_nonce[addr] = self.pending_nonce[addr]
        return txh

    def anchor_child(self, **kwargs) -> str:
        return self.anchor_root(**kwargs)

    def revoke(self, **kwargs) -> str:
        return self._next_tx_hash()

    def get_receipt(self, tx_hash: str) -> Optional[Dict[str, Any]]:
        if self.fail_rpc:
            raise BlockchainUnavailableError("rpc offline")
        return self.receipts.get(tx_hash)

    def get_latest_block(self) -> Tuple[int, str]:
        if self.fail_rpc:
            raise BlockchainUnavailableError("rpc offline")
        num = max(self.blocks)
        return num, self.blocks[num]

    def get_block_hash(self, block_number: int) -> Optional[str]:
        if self.fail_rpc:
            return None
        return self.blocks.get(block_number)

    def fetch_events(self, from_block: int, to_block: int) -> List[Dict[str, Any]]:
        if self.fail_rpc:
            raise BlockchainUnavailableError("rpc offline")
        return [
            e for e in self.events if from_block <= e["block_number"] <= to_block
        ]

    def query_on_chain_status(self, delegation_id: bytes) -> Dict[str, Any]:
        return {"exists": True, "is_active": True, "is_revoked": False, "is_expired": False, "chain_valid": True, "depth": 1}


class Phase102ReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "p10_2.db")
        self.keystore_dir = os.path.join(self.tmpdir.name, "keys")
        self.db_url = f"sqlite:///{self.db_path.replace(os.sep, '/')}"

        self.engine_a = api_module.create_persistent_engine(
            self.db_url, auto_create_tables=True, keystore_dir=self.keystore_dir
        )
        self.engine_b = api_module.create_persistent_engine(
            self.db_url, auto_create_tables=False, keystore_dir=self.keystore_dir
        )
        self.db_engine = self.engine_a._tx.session_factory.kw["bind"]
        self.session_factory = self.engine_a._tx.session_factory
        self.repos = build_blockchain_repositories(self.engine_a._tx)
        self.mock_client = ControlledReorgMockClient()

        self.bridge_a = BlockchainBridgeService(
            engine=self.engine_a,
            client=self.mock_client,
            audit_repo=self.engine_a._audit_repo,
            assoc_repo=self.repos[0],
            tx_repo=self.repos[1],
            event_repo=self.repos[2],
            checkpoint_repo=self.repos[3],
            evm_challenge_repo=self.repos[4],
            nonce_repo=self.repos[5],
            block_repo=self.repos[6],
            transaction_manager=self.engine_a._tx,
        )
        # Second completely independent bridge instance sharing the same SQLite DB
        repos_b = build_blockchain_repositories(self.engine_b._tx)
        self.bridge_b = BlockchainBridgeService(
            engine=self.engine_b,
            client=self.mock_client,
            audit_repo=self.engine_b._audit_repo,
            assoc_repo=repos_b[0],
            tx_repo=repos_b[1],
            event_repo=repos_b[2],
            checkpoint_repo=repos_b[3],
            evm_challenge_repo=repos_b[4],
            nonce_repo=repos_b[5],
            block_repo=repos_b[6],
            transaction_manager=self.engine_b._tx,
        )

        self.engine_a.register_agent("root", "org-1")
        self.engine_a.register_agent("child", "org-1")
        self.ctrl_addr = Account.create().address
        self.root_addr = Account.create().address
        self.child_addr = Account.create().address
        self.bridge_a.associate_identity(
            owner_type="controller",
            owner_id="org-1",
            evm_address=self.ctrl_addr,
            verified_by="controller:org-1",
            verification_mode="trusted_controller_assertion",
            allow_controller_assertion=True,
        )
        for aid, addr in [("root", self.root_addr), ("child", self.child_addr)]:
            self.bridge_a.associate_identity(
                owner_type="agent",
                owner_id=aid,
                evm_address=addr,
                verified_by="controller:org-1",
                verification_mode="trusted_controller_assertion",
                allow_controller_assertion=True,
            )

    def tearDown(self):
        self.engine_a._tx.session_factory.kw["bind"].dispose()
        self.engine_b._tx.session_factory.kw["bind"].dispose()
        self.tmpdir.cleanup()

    def test_cross_process_concurrent_nonce_allocation_is_unique(self):
        nonce_repo_a = self.bridge_a._nonce_repo
        nonce_repo_b = self.bridge_b._nonce_repo

        def reserve(idx: int) -> int:
            repo = nonce_repo_a if idx % 2 == 0 else nonce_repo_b
            return repo.reserve_next_nonce(31337, self.ctrl_addr, 0)

        with ThreadPoolExecutor(max_workers=8) as pool:
            allocated = list(pool.map(reserve, range(20)))

        self.assertEqual(sorted(allocated), list(range(20)))

    def test_duplicate_sender_nonce_db_constraint_and_no_reuse_after_failure(self):
        d1 = self.engine_a.issue_delegation(
            "root", "child", ["supplier:read"], controller_approval="org-1"
        )
        d2 = self.engine_a.issue_delegation(
            "root", "child", ["supplier:read"], controller_approval="org-1"
        )

        # Fail d1 with RPC timeout -> nonce 0 is reserved & marked uncertain (never reused)
        self.mock_client.fail_rpc = True
        # Reserve nonce 0 via bridge_a when RPC is online then fail on broadcast
        self.mock_client.fail_rpc = False
        orig_anchor = self.mock_client.anchor_root

        def fail_once(**kwargs):
            raise RuntimeError("pre-broadcast failure")

        self.mock_client.anchor_root = fail_once
        with self.assertRaises(RuntimeError):
            self.bridge_a.anchor_delegation(d1.delegation_id)
        self.mock_client.anchor_root = orig_anchor

        # Next delegation d2 must get nonce 1 (never reusing nonce 0!)
        tx2 = self.bridge_a.anchor_delegation(d2.delegation_id)
        self.assertEqual(tx2.evm_nonce, 1)

        # Direct DB duplicate (chain_id, sender_address, evm_nonce) rejected by UniqueConstraint
        with self.session_factory() as session:
            session.add(
                BlockchainTransactionModel(
                    tx_record_id="dup-1",
                    delegation_id=d1.delegation_id,
                    operation="anchor_root",
                    idempotency_key="dup-key",
                    tx_hash=None,
                    chain_id=31337,
                    contract_address=self.mock_client.contract_address,
                    status="pending",
                    block_number=None,
                    block_hash=None,
                    sender_address=self.ctrl_addr,
                    evm_nonce=1,
                    confirmations=0,
                    error_message=None,
                    created_at=1,
                    updated_at=1,
                )
            )
            with self.assertRaises(IntegrityError):
                session.flush()

    def test_reorg_across_empty_blocks_rpc_outage_and_repeated_reorg_idempotency(self):
        d1 = self.engine_a.issue_delegation(
            "root", "child", ["supplier:read"], controller_approval="org-1"
        )
        tx1 = self.bridge_a.anchor_delegation(d1.delegation_id)
        self.assertEqual(tx1.status, "confirmed")
        tx1_block = tx1.block_number
        assert tx1_block is not None

        # Mine two EMPTY blocks (no events) after tx1
        b_empty_1 = self.mock_client.mine_empty_block("empty1")
        b_empty_2 = self.mock_client.mine_empty_block("empty2")
        self.bridge_a.poll_events()

        # Simulate RPC outage -> fails closed without corrupting checkpoint
        self.mock_client.fail_rpc = True
        with self.assertRaises(BlockchainUnavailableError):
            self.bridge_a.poll_events()
        self.mock_client.fail_rpc = False

        # Reorg starting at b_empty_1 (an empty block!) AND orphaning tx1's block
        self.mock_client.blocks[tx1_block] = "0x" + "ff" * 32
        self.mock_client.blocks[b_empty_1] = "0x" + "ee" * 32
        self.mock_client.blocks[b_empty_2] = "0x" + "dd" * 32
        self.mock_client.events.clear()
        self.mock_client.receipts.pop(tx1.tx_hash, None)

        res1 = self.bridge_a.poll_events()
        self.assertTrue(res1["reorg_detected"])
        self.assertEqual(res1["rolled_back_events"], 1)

        # Verify no stale confirmation survives rollback
        tx_after = self.bridge_a.get_transaction(tx1.tx_record_id)
        self.assertEqual(tx_after.status, "uncertain")
        self.assertEqual(tx_after.confirmations, 0)
        self.assertIsNone(tx_after.block_number)
        self.assertEqual(
            self.bridge_a._event_repo.list_for_delegation(
                d1.delegation_id, confirmed_only=True
            ),
            [],
        )

        # Repeated poll_events on the same canonical chain is idempotent (no double rollback)
        res2 = self.bridge_a.poll_events()
        self.assertFalse(res2["reorg_detected"])
        self.assertEqual(res2["rolled_back_events"], 0)


if __name__ == "__main__":
    unittest.main()
