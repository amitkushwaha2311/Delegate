"""On-chain / off-chain bridge, identity association, and event indexer for DELEGATE-X."""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Tuple

from eth_account import Account
from eth_account.messages import encode_defunct
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, sessionmaker
from web3 import Web3
from web3.exceptions import Web3Exception

from .commitments import (
    encode_agent_commitment,
    encode_capabilities_hash,
    encode_credential_hash,
    encode_delegation_id,
)
from .engine import (
    AuthorizationError,
    ConflictError,
    Delegation,
    DelegationEngine,
    InvalidRequestError,
    ResourceNotFoundError,
)
from .models import (
    BlockchainTransactionModel,
    EvmIdentityChallengeModel,
    EvmNonceReservationModel,
    IndexedBlockModel,
    IndexedEventModel,
    IndexerCheckpointModel,
    IdentityAssociationModel,
)
from .repositories import (
    AuditRepository,
    CredentialRepository,
    NoOpTransactionManager,
    SQLAlchemyTransactionManager,
    TransactionManager,
)

DEFAULT_ABI_PATH = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "out"
    / "DelegationRegistry.sol"
    / "DelegationRegistry.json"
)


class BlockchainUnavailableError(Exception):
    """Raised when the RPC provider or contract validation fails."""


@dataclass
class IdentityAssociation:
    association_id: str
    owner_type: str
    owner_id: str
    evm_address: str
    source: str
    verification_method: str
    verified_by: str
    status: str
    created_at: int


@dataclass
class BlockchainTransaction:
    tx_record_id: str
    delegation_id: str
    operation: str
    idempotency_key: str
    tx_hash: Optional[str]
    chain_id: int
    contract_address: str
    status: str  # "pending" | "submitted" | "uncertain" | "confirmed" | "failed"
    block_number: Optional[int]
    block_hash: Optional[str]
    confirmations: int
    error_message: Optional[str]
    created_at: int
    updated_at: int
    sender_address: Optional[str] = None
    evm_nonce: Optional[int] = None


@dataclass
class EvmIdentityChallenge:
    challenge_id: str
    owner_type: str
    owner_id: str
    evm_address: str
    chain_id: int
    nonce: str
    message: str
    issued_at: int
    expires_at: int
    used: bool = False
    used_at: Optional[int] = None


@dataclass
class IndexedEvent:
    event_id: str
    event_name: str
    delegation_id_hash: str
    delegation_id: Optional[str]
    block_number: int
    block_hash: str
    tx_hash: str
    tx_index: int
    log_index: int
    confirmed: bool
    reorged: bool
    verified_against_local: bool
    payload: Dict[str, Any]
    created_at: int


@dataclass
class IndexerCheckpoint:
    chain_id: int
    contract_address: str
    last_processed_block: int
    last_block_hash: str
    updated_at: int


class IdentityAssociationRepository(Protocol):
    def add(self, assoc: IdentityAssociation) -> None: ...

    def get_active_for_owner(
        self, owner_type: str, owner_id: str
    ) -> Optional[IdentityAssociation]: ...

    def get_active_for_address(
        self, evm_address: str
    ) -> Optional[IdentityAssociation]: ...


class BlockchainTransactionRepository(Protocol):
    def add(self, tx: BlockchainTransaction) -> None: ...

    def update(self, tx: BlockchainTransaction) -> None: ...

    def get(self, tx_record_id: str) -> Optional[BlockchainTransaction]: ...

    def get_by_idempotency_key(
        self, idempotency_key: str
    ) -> Optional[BlockchainTransaction]: ...

    def list_for_delegation(
        self, delegation_id: str
    ) -> List[BlockchainTransaction]: ...

    def list_from_block(self, min_block: int) -> List[BlockchainTransaction]: ...


class IndexedEventRepository(Protocol):
    def add_if_new(self, event: IndexedEvent) -> bool: ...

    def mark_confirmed_up_to(self, confirmed_block: int) -> None: ...

    def mark_reorged_from_block(self, from_block: int) -> int: ...

    def list_all(
        self,
        *,
        limit: Optional[int] = None,
        offset: int = 0,
        include_reorged: bool = False,
    ) -> List[IndexedEvent]: ...

    def list_for_delegation(
        self, delegation_id: str, *, confirmed_only: bool = True
    ) -> List[IndexedEvent]: ...


class IndexerCheckpointRepository(Protocol):
    def get(
        self, chain_id: int, contract_address: str
    ) -> Optional[IndexerCheckpoint]: ...

    def upsert(self, checkpoint: IndexerCheckpoint) -> None: ...


class EvmChallengeRepository(Protocol):
    def add(self, challenge: EvmIdentityChallenge) -> None: ...

    def get(self, challenge_id: str) -> Optional[EvmIdentityChallenge]: ...

    def mark_used(self, challenge_id: str, used_at: int) -> bool: ...


class EvmNonceRepository(Protocol):
    def reserve_next_nonce(
        self, chain_id: int, sender_address: str, min_nonce: int
    ) -> int: ...


class IndexedBlockRepository(Protocol):
    def upsert_block(
        self,
        chain_id: int,
        contract_address: str,
        block_number: int,
        block_hash: str,
    ) -> None: ...

    def list_desc(
        self, chain_id: int, contract_address: str, limit: int = 256
    ) -> List[Tuple[int, str]]: ...

    def delete_from_block(
        self, chain_id: int, contract_address: str, from_block: int
    ) -> int: ...


class InMemoryEvmNonceRepository:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next: Dict[Tuple[int, str], int] = {}

    def reserve_next_nonce(
        self, chain_id: int, sender_address: str, min_nonce: int
    ) -> int:
        key = (chain_id, sender_address.lower())
        with self._lock:
            current = self._next.get(key, min_nonce)
            allocated = max(current, min_nonce)
            self._next[key] = allocated + 1
            return allocated


class InMemoryIndexedBlockRepository:
    def __init__(self) -> None:
        self._blocks: Dict[Tuple[int, str, int], str] = {}

    def upsert_block(
        self,
        chain_id: int,
        contract_address: str,
        block_number: int,
        block_hash: str,
    ) -> None:
        self._blocks[(chain_id, contract_address.lower(), block_number)] = block_hash

    def list_desc(
        self, chain_id: int, contract_address: str, limit: int = 256
    ) -> List[Tuple[int, str]]:
        addr = contract_address.lower()
        rows = [
            (blk, h)
            for (cid, caddr, blk), h in self._blocks.items()
            if cid == chain_id and caddr == addr
        ]
        rows.sort(key=lambda x: x[0], reverse=True)
        return rows[:limit]

    def delete_from_block(
        self, chain_id: int, contract_address: str, from_block: int
    ) -> int:
        addr = contract_address.lower()
        targets = [
            k
            for k in self._blocks
            if k[0] == chain_id and k[1] == addr and k[2] >= from_block
        ]
        for k in targets:
            del self._blocks[k]
        return len(targets)


class InMemoryEvmChallengeRepository:
    def __init__(self) -> None:
        self._items: Dict[str, EvmIdentityChallenge] = {}

    def add(self, challenge: EvmIdentityChallenge) -> None:
        self._items[challenge.challenge_id] = challenge

    def get(self, challenge_id: str) -> Optional[EvmIdentityChallenge]:
        return self._items.get(challenge_id)

    def mark_used(self, challenge_id: str, used_at: int) -> bool:
        item = self._items.get(challenge_id)
        if not item or item.used:
            return False
        item.used = True
        item.used_at = used_at
        return True


class InMemoryIdentityAssociationRepository:
    def __init__(self) -> None:
        self._items: Dict[str, IdentityAssociation] = {}

    def add(self, assoc: IdentityAssociation) -> None:
        self._items[assoc.association_id] = assoc

    def get_active_for_owner(
        self, owner_type: str, owner_id: str
    ) -> Optional[IdentityAssociation]:
        for item in self._items.values():
            if (
                item.owner_type == owner_type
                and item.owner_id == owner_id
                and item.status == "active"
            ):
                return item
        return None

    def get_active_for_address(
        self, evm_address: str
    ) -> Optional[IdentityAssociation]:
        target = evm_address.lower()
        for item in self._items.values():
            if item.evm_address.lower() == target and item.status == "active":
                return item
        return None


class InMemoryBlockchainTransactionRepository:
    def __init__(self) -> None:
        self._items: Dict[str, BlockchainTransaction] = {}

    def add(self, tx: BlockchainTransaction) -> None:
        self._items[tx.tx_record_id] = tx

    def update(self, tx: BlockchainTransaction) -> None:
        self._items[tx.tx_record_id] = tx

    def get(self, tx_record_id: str) -> Optional[BlockchainTransaction]:
        return self._items.get(tx_record_id)

    def get_by_idempotency_key(
        self, idempotency_key: str
    ) -> Optional[BlockchainTransaction]:
        for tx in self._items.values():
            if tx.idempotency_key == idempotency_key:
                return tx
        return None

    def list_for_delegation(
        self, delegation_id: str
    ) -> List[BlockchainTransaction]:
        return [
            tx for tx in self._items.values() if tx.delegation_id == delegation_id
        ]

    def list_from_block(self, min_block: int) -> List[BlockchainTransaction]:
        return [
            tx
            for tx in self._items.values()
            if tx.block_number is not None and tx.block_number >= min_block
        ]


class InMemoryIndexedEventRepository:
    def __init__(self) -> None:
        self._items: Dict[str, IndexedEvent] = {}

    def add_if_new(self, event: IndexedEvent) -> bool:
        if event.event_id in self._items:
            return False
        self._items[event.event_id] = event
        return True

    def mark_confirmed_up_to(self, confirmed_block: int) -> None:
        for ev in self._items.values():
            if not ev.reorged and ev.block_number <= confirmed_block:
                ev.confirmed = True

    def mark_reorged_from_block(self, from_block: int) -> int:
        count = 0
        for ev in self._items.values():
            if not ev.reorged and ev.block_number >= from_block:
                ev.reorged = True
                ev.confirmed = False
                count += 1
        return count

    def list_all(
        self,
        *,
        limit: Optional[int] = None,
        offset: int = 0,
        include_reorged: bool = False,
    ) -> List[IndexedEvent]:
        rows = [
            ev
            for ev in self._items.values()
            if include_reorged or not ev.reorged
        ]
        rows.sort(key=lambda e: (e.block_number, e.tx_index, e.log_index))
        sliced = rows[max(0, offset) :]
        return sliced[:limit] if limit is not None else sliced

    def list_for_delegation(
        self, delegation_id: str, *, confirmed_only: bool = True
    ) -> List[IndexedEvent]:
        return [
            ev
            for ev in self._items.values()
            if ev.delegation_id == delegation_id
            and not ev.reorged
            and (not confirmed_only or ev.confirmed)
        ]


class InMemoryIndexerCheckpointRepository:
    def __init__(self) -> None:
        self._items: Dict[Tuple[int, str], IndexerCheckpoint] = {}

    def get(
        self, chain_id: int, contract_address: str
    ) -> Optional[IndexerCheckpoint]:
        return self._items.get((chain_id, contract_address.lower()))

    def upsert(self, checkpoint: IndexerCheckpoint) -> None:
        self._items[(checkpoint.chain_id, checkpoint.contract_address.lower())] = (
            checkpoint
        )


class SQLAlchemyIdentityAssociationRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    @staticmethod
    def _to_domain(row: IdentityAssociationModel) -> IdentityAssociation:
        return IdentityAssociation(
            association_id=row.association_id,
            owner_type=row.owner_type,
            owner_id=row.owner_id,
            evm_address=row.evm_address,
            source=row.source,
            verification_method=row.verification_method,
            verified_by=row.verified_by,
            status=row.status,
            created_at=row.created_at,
        )

    def add(self, assoc: IdentityAssociation) -> None:
        with self._tx.session_scope() as session:
            session.add(IdentityAssociationModel(**asdict(assoc)))
            session.flush()

    def get_active_for_owner(
        self, owner_type: str, owner_id: str
    ) -> Optional[IdentityAssociation]:
        with self._tx.session_scope() as session:
            stmt = select(IdentityAssociationModel).where(
                IdentityAssociationModel.owner_type == owner_type,
                IdentityAssociationModel.owner_id == owner_id,
                IdentityAssociationModel.status == "active",
            )
            row = session.scalars(stmt).first()
            return self._to_domain(row) if row else None

    def get_active_for_address(
        self, evm_address: str
    ) -> Optional[IdentityAssociation]:
        with self._tx.session_scope() as session:
            stmt = select(IdentityAssociationModel).where(
                IdentityAssociationModel.evm_address == evm_address,
                IdentityAssociationModel.status == "active",
            )
            row = session.scalars(stmt).first()
            return self._to_domain(row) if row else None


class SQLAlchemyBlockchainTransactionRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    @staticmethod
    def _to_domain(row: BlockchainTransactionModel) -> BlockchainTransaction:
        return BlockchainTransaction(
            tx_record_id=row.tx_record_id,
            delegation_id=row.delegation_id,
            operation=row.operation,
            idempotency_key=row.idempotency_key,
            tx_hash=row.tx_hash,
            chain_id=row.chain_id,
            contract_address=row.contract_address,
            status=row.status,
            block_number=row.block_number,
            block_hash=row.block_hash,
            confirmations=row.confirmations,
            error_message=row.error_message,
            created_at=row.created_at,
            updated_at=row.updated_at,
            sender_address=row.sender_address,
            evm_nonce=row.evm_nonce,
        )

    def add(self, tx: BlockchainTransaction) -> None:
        with self._tx.session_scope() as session:
            session.add(BlockchainTransactionModel(**asdict(tx)))
            try:
                session.flush()
            except IntegrityError as exc:
                raise ConflictError("duplicate blockchain transaction idempotency key") from exc

    def update(self, tx: BlockchainTransaction) -> None:
        with self._tx.session_scope() as session:
            row = session.get(BlockchainTransactionModel, tx.tx_record_id)
            if row:
                row.tx_hash = tx.tx_hash
                row.status = tx.status
                row.block_number = tx.block_number
                row.block_hash = tx.block_hash
                row.sender_address = tx.sender_address
                row.evm_nonce = tx.evm_nonce
                row.confirmations = tx.confirmations
                row.error_message = tx.error_message
                row.updated_at = tx.updated_at
                session.flush()

    def get(self, tx_record_id: str) -> Optional[BlockchainTransaction]:
        with self._tx.session_scope() as session:
            row = session.get(BlockchainTransactionModel, tx_record_id)
            return self._to_domain(row) if row else None

    def get_by_idempotency_key(
        self, idempotency_key: str
    ) -> Optional[BlockchainTransaction]:
        with self._tx.session_scope() as session:
            stmt = select(BlockchainTransactionModel).where(
                BlockchainTransactionModel.idempotency_key == idempotency_key
            )
            row = session.scalars(stmt).first()
            return self._to_domain(row) if row else None

    def list_for_delegation(
        self, delegation_id: str
    ) -> List[BlockchainTransaction]:
        with self._tx.session_scope() as session:
            stmt = select(BlockchainTransactionModel).where(
                BlockchainTransactionModel.delegation_id == delegation_id
            )
            return [self._to_domain(r) for r in session.scalars(stmt).all()]

    def list_from_block(self, min_block: int) -> List[BlockchainTransaction]:
        with self._tx.session_scope() as session:
            stmt = select(BlockchainTransactionModel).where(
                BlockchainTransactionModel.block_number >= min_block
            )
            return [self._to_domain(r) for r in session.scalars(stmt).all()]


class SQLAlchemyIndexedEventRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    @staticmethod
    def _to_domain(row: IndexedEventModel) -> IndexedEvent:
        return IndexedEvent(
            event_id=row.event_id,
            event_name=row.event_name,
            delegation_id_hash=row.delegation_id_hash,
            delegation_id=row.delegation_id,
            block_number=row.block_number,
            block_hash=row.block_hash,
            tx_hash=row.tx_hash,
            tx_index=row.tx_index,
            log_index=row.log_index,
            confirmed=row.confirmed,
            reorged=row.reorged,
            verified_against_local=row.verified_against_local,
            payload=dict(row.payload_json),
            created_at=row.created_at,
        )

    def add_if_new(self, event: IndexedEvent) -> bool:
        with self._tx.session_scope() as session:
            if session.get(IndexedEventModel, event.event_id) is not None:
                return False
            session.add(
                IndexedEventModel(
                    event_id=event.event_id,
                    event_name=event.event_name,
                    delegation_id_hash=event.delegation_id_hash,
                    delegation_id=event.delegation_id,
                    block_number=event.block_number,
                    block_hash=event.block_hash,
                    tx_hash=event.tx_hash,
                    tx_index=event.tx_index,
                    log_index=event.log_index,
                    confirmed=event.confirmed,
                    reorged=event.reorged,
                    verified_against_local=event.verified_against_local,
                    payload_json=event.payload,
                    created_at=event.created_at,
                )
            )
            session.flush()
            return True

    def mark_confirmed_up_to(self, confirmed_block: int) -> None:
        with self._tx.session_scope() as session:
            stmt = select(IndexedEventModel).where(
                IndexedEventModel.reorged.is_(False),
                IndexedEventModel.confirmed.is_(False),
                IndexedEventModel.block_number <= confirmed_block,
            )
            for row in session.scalars(stmt).all():
                row.confirmed = True
            session.flush()

    def mark_reorged_from_block(self, from_block: int) -> int:
        with self._tx.session_scope() as session:
            stmt = select(IndexedEventModel).where(
                IndexedEventModel.reorged.is_(False),
                IndexedEventModel.block_number >= from_block,
            )
            rows = session.scalars(stmt).all()
            for row in rows:
                row.reorged = True
                row.confirmed = False
            session.flush()
            return len(rows)

    def list_all(
        self,
        *,
        limit: Optional[int] = None,
        offset: int = 0,
        include_reorged: bool = False,
    ) -> List[IndexedEvent]:
        with self._tx.session_scope() as session:
            stmt = select(IndexedEventModel)
            if not include_reorged:
                stmt = stmt.where(IndexedEventModel.reorged.is_(False))
            stmt = stmt.order_by(
                IndexedEventModel.block_number,
                IndexedEventModel.tx_index,
                IndexedEventModel.log_index,
            )
            if offset > 0:
                stmt = stmt.offset(offset)
            if limit is not None:
                stmt = stmt.limit(limit)
            return [self._to_domain(r) for r in session.scalars(stmt).all()]

    def list_for_delegation(
        self, delegation_id: str, *, confirmed_only: bool = True
    ) -> List[IndexedEvent]:
        with self._tx.session_scope() as session:
            stmt = select(IndexedEventModel).where(
                IndexedEventModel.delegation_id == delegation_id,
                IndexedEventModel.reorged.is_(False),
            )
            if confirmed_only:
                stmt = stmt.where(IndexedEventModel.confirmed.is_(True))
            return [self._to_domain(r) for r in session.scalars(stmt).all()]


class SQLAlchemyIndexerCheckpointRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    def get(
        self, chain_id: int, contract_address: str
    ) -> Optional[IndexerCheckpoint]:
        with self._tx.session_scope() as session:
            row = session.get(
                IndexerCheckpointModel, (chain_id, contract_address)
            )
            if not row:
                return None
            return IndexerCheckpoint(
                chain_id=row.chain_id,
                contract_address=row.contract_address,
                last_processed_block=row.last_processed_block,
                last_block_hash=row.last_block_hash,
                updated_at=row.updated_at,
            )

    def upsert(self, checkpoint: IndexerCheckpoint) -> None:
        with self._tx.session_scope() as session:
            row = session.get(
                IndexerCheckpointModel,
                (checkpoint.chain_id, checkpoint.contract_address),
            )
            if row:
                row.last_processed_block = checkpoint.last_processed_block
                row.last_block_hash = checkpoint.last_block_hash
                row.updated_at = checkpoint.updated_at
            else:
                session.add(IndexerCheckpointModel(**asdict(checkpoint)))
            session.flush()


class SQLAlchemyEvmChallengeRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    @staticmethod
    def _to_domain(row: EvmIdentityChallengeModel) -> EvmIdentityChallenge:
        return EvmIdentityChallenge(
            challenge_id=row.challenge_id,
            owner_type=row.owner_type,
            owner_id=row.owner_id,
            evm_address=row.evm_address,
            chain_id=row.chain_id,
            nonce=row.nonce,
            message=row.message,
            issued_at=row.issued_at,
            expires_at=row.expires_at,
            used=row.used,
            used_at=row.used_at,
        )

    def add(self, challenge: EvmIdentityChallenge) -> None:
        with self._tx.session_scope() as session:
            session.add(EvmIdentityChallengeModel(**asdict(challenge)))
            session.flush()

    def get(self, challenge_id: str) -> Optional[EvmIdentityChallenge]:
        with self._tx.session_scope() as session:
            row = session.get(EvmIdentityChallengeModel, challenge_id)
            return self._to_domain(row) if row else None

    def mark_used(self, challenge_id: str, used_at: int) -> bool:
        with self._tx.session_scope() as session:
            stmt = (
                update(EvmIdentityChallengeModel)
                .where(
                    EvmIdentityChallengeModel.challenge_id == challenge_id,
                    EvmIdentityChallengeModel.used.is_(False),
                )
                .values(used=True, used_at=used_at)
            )
            res = session.execute(stmt)
            session.flush()
            return (res.rowcount or 0) > 0


class SQLAlchemyEvmNonceRepository:
    """Cross-process atomic nonce allocator using DB CAS + unique constraints."""

    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    def reserve_next_nonce(
        self, chain_id: int, sender_address: str, min_nonce: int
    ) -> int:
        checksum = Web3.to_checksum_address(sender_address)
        for attempt in range(32):
            session = self._tx.session_factory()
            try:
                now = int(time.time())
                row = session.get(EvmNonceReservationModel, (chain_id, checksum))
                if row is None:
                    session.add(
                        EvmNonceReservationModel(
                            chain_id=chain_id,
                            sender_address=checksum,
                            next_nonce=min_nonce + 1,
                            updated_at=now,
                        )
                    )
                    session.commit()
                    return min_nonce

                old_next = row.next_nonce
                allocated = max(old_next, min_nonce)
                stmt = (
                    update(EvmNonceReservationModel)
                    .where(
                        EvmNonceReservationModel.chain_id == chain_id,
                        EvmNonceReservationModel.sender_address == checksum,
                        EvmNonceReservationModel.next_nonce == old_next,
                    )
                    .values(next_nonce=allocated + 1, updated_at=now)
                )
                res = session.execute(stmt)
                if (res.rowcount or 0) == 1:
                    session.commit()
                    return allocated
                session.rollback()
            except (IntegrityError, OperationalError):
                session.rollback()
                time.sleep(0.01 * (attempt + 1))
            finally:
                session.close()
        raise BlockchainUnavailableError("failed to reserve EVM nonce atomically")


class SQLAlchemyIndexedBlockRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    def upsert_block(
        self,
        chain_id: int,
        contract_address: str,
        block_number: int,
        block_hash: str,
    ) -> None:
        with self._tx.session_scope() as session:
            row = session.get(
                IndexedBlockModel, (chain_id, contract_address, block_number)
            )
            if row:
                row.block_hash = block_hash
            else:
                session.add(
                    IndexedBlockModel(
                        chain_id=chain_id,
                        contract_address=contract_address,
                        block_number=block_number,
                        block_hash=block_hash,
                        created_at=int(time.time()),
                    )
                )
            session.flush()

    def list_desc(
        self, chain_id: int, contract_address: str, limit: int = 256
    ) -> List[Tuple[int, str]]:
        with self._tx.session_scope() as session:
            stmt = (
                select(IndexedBlockModel.block_number, IndexedBlockModel.block_hash)
                .where(
                    IndexedBlockModel.chain_id == chain_id,
                    IndexedBlockModel.contract_address == contract_address,
                )
                .order_by(IndexedBlockModel.block_number.desc())
                .limit(limit)
            )
            return [(int(r[0]), str(r[1])) for r in session.execute(stmt).all()]

    def delete_from_block(
        self, chain_id: int, contract_address: str, from_block: int
    ) -> int:
        with self._tx.session_scope() as session:
            stmt = delete(IndexedBlockModel).where(
                IndexedBlockModel.chain_id == chain_id,
                IndexedBlockModel.contract_address == contract_address,
                IndexedBlockModel.block_number >= from_block,
            )
            res = session.execute(stmt)
            session.flush()
            return res.rowcount or 0


class BlockchainClient(Protocol):
    chain_id: int
    contract_address: str

    def validate_connection(self) -> int: ...

    def get_pending_nonce(self, address: str) -> int: ...

    def get_confirmed_nonce(self, address: str) -> int: ...

    def anchor_root(
        self,
        *,
        signer_address: str,
        delegation_id: bytes,
        controller: str,
        issuer_address: str,
        subject_address: str,
        issuer_commitment: bytes,
        subject_commitment: bytes,
        capabilities_hash: bytes,
        credential_hash: bytes,
        expires_at: int,
        nonce: Optional[int] = None,
    ) -> str: ...

    def anchor_child(
        self,
        *,
        signer_address: str,
        delegation_id: bytes,
        parent_id: bytes,
        subject_address: str,
        issuer_commitment: bytes,
        subject_commitment: bytes,
        capabilities_hash: bytes,
        credential_hash: bytes,
        expires_at: int,
        nonce: Optional[int] = None,
    ) -> str: ...

    def revoke(
        self,
        *,
        signer_address: str,
        delegation_id: bytes,
        nonce: Optional[int] = None,
    ) -> str: ...

    def get_receipt(self, tx_hash: str) -> Optional[Dict[str, Any]]: ...

    def get_latest_block(self) -> Tuple[int, str]: ...

    def get_block_hash(self, block_number: int) -> Optional[str]: ...

    def fetch_events(self, from_block: int, to_block: int) -> List[Dict[str, Any]]: ...

    def query_on_chain_status(self, delegation_id: bytes) -> Dict[str, Any]: ...


class Web3DelegationRegistryClient:
    """`web3.py` adapter for DelegationRegistry.sol."""

    def __init__(
        self,
        *,
        rpc_url: str,
        chain_id: int,
        contract_address: str,
        abi_path: Optional[Path] = None,
        local_signers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.rpc_url = rpc_url
        self.chain_id = chain_id
        self.contract_address = Web3.to_checksum_address(contract_address)
        self._signers: Dict[str, str] = {
            Web3.to_checksum_address(k): v for k, v in (local_signers or {}).items()
        }
        default_pk = os.getenv("DELEGATE_X_EVM_PRIVATE_KEY")
        if default_pk and default_pk.strip():
            acct = Account.from_key(default_pk.strip())
            self._signers.setdefault(acct.address, default_pk.strip())

        resolved_abi = abi_path or Path(
            os.getenv("DELEGATE_X_CONTRACT_ABI_PATH", str(DEFAULT_ABI_PATH))
        )
        artifact = json.loads(resolved_abi.read_text(encoding="utf-8"))
        self._w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 10}))
        self._contract = self._w3.eth.contract(
            address=self.contract_address, abi=artifact["abi"]
        )

    def register_local_signer(self, address: str, private_key: str) -> None:
        self._signers[Web3.to_checksum_address(address)] = private_key

    def validate_connection(self) -> int:
        try:
            actual_chain = self._w3.eth.chain_id
            if actual_chain != self.chain_id:
                raise BlockchainUnavailableError(
                    f"chain ID mismatch: expected {self.chain_id}, got {actual_chain}"
                )
            code = self._w3.eth.get_code(self.contract_address)
            if not code or len(code) == 0:
                raise BlockchainUnavailableError(
                    "no contract bytecode at configured address"
                )
            return actual_chain
        except BlockchainUnavailableError:
            raise
        except (Web3Exception, OSError, ValueError) as exc:
            raise BlockchainUnavailableError("blockchain RPC unavailable") from exc

    def get_pending_nonce(self, address: str) -> int:
        try:
            return int(
                self._w3.eth.get_transaction_count(
                    Web3.to_checksum_address(address), "pending"
                )
            )
        except (Web3Exception, OSError, ValueError) as exc:
            raise BlockchainUnavailableError("failed to query pending nonce") from exc

    def get_confirmed_nonce(self, address: str) -> int:
        try:
            return int(
                self._w3.eth.get_transaction_count(
                    Web3.to_checksum_address(address), "latest"
                )
            )
        except (Web3Exception, OSError, ValueError) as exc:
            raise BlockchainUnavailableError("failed to query confirmed nonce") from exc

    def _send_tx(
        self, fn_call: Any, signer_address: str, *, nonce: Optional[int] = None
    ) -> str:
        self.validate_connection()
        checksum = Web3.to_checksum_address(signer_address)
        pk = self._signers.get(checksum)
        if not pk:
            raise AuthorizationError(
                "no EVM signing key configured for authorized sender"
            )
        try:
            resolved_nonce = (
                nonce
                if nonce is not None
                else self._w3.eth.get_transaction_count(checksum, "pending")
            )
            tx_dict = fn_call.build_transaction(
                {
                    "from": checksum,
                    "nonce": resolved_nonce,
                    "chainId": self.chain_id,
                    "gas": 500_000,
                    "gasPrice": self._w3.eth.gas_price,
                }
            )
            signed = self._w3.eth.account.sign_transaction(tx_dict, pk)
            tx_hash = self._w3.eth.send_raw_transaction(signed.raw_transaction)
            return "0x" + tx_hash.hex().removeprefix("0x")
        except (Web3Exception, OSError, ValueError) as exc:
            raise BlockchainUnavailableError("failed to submit transaction") from exc

    def anchor_root(
        self,
        *,
        signer_address: str,
        delegation_id: bytes,
        controller: str,
        issuer_address: str,
        subject_address: str,
        issuer_commitment: bytes,
        subject_commitment: bytes,
        capabilities_hash: bytes,
        credential_hash: bytes,
        expires_at: int,
        nonce: Optional[int] = None,
    ) -> str:
        fn = self._contract.functions.anchorRoot(
            delegation_id,
            Web3.to_checksum_address(controller),
            Web3.to_checksum_address(issuer_address),
            Web3.to_checksum_address(subject_address),
            issuer_commitment,
            subject_commitment,
            capabilities_hash,
            credential_hash,
            expires_at,
        )
        return self._send_tx(fn, signer_address, nonce=nonce)

    def anchor_child(
        self,
        *,
        signer_address: str,
        delegation_id: bytes,
        parent_id: bytes,
        subject_address: str,
        issuer_commitment: bytes,
        subject_commitment: bytes,
        capabilities_hash: bytes,
        credential_hash: bytes,
        expires_at: int,
        nonce: Optional[int] = None,
    ) -> str:
        fn = self._contract.functions.anchorChild(
            delegation_id,
            parent_id,
            Web3.to_checksum_address(subject_address),
            issuer_commitment,
            subject_commitment,
            capabilities_hash,
            credential_hash,
            expires_at,
        )
        return self._send_tx(fn, signer_address, nonce=nonce)

    def revoke(
        self,
        *,
        signer_address: str,
        delegation_id: bytes,
        nonce: Optional[int] = None,
    ) -> str:
        fn = self._contract.functions.revoke(delegation_id)
        return self._send_tx(fn, signer_address, nonce=nonce)

    def get_receipt(self, tx_hash: str) -> Optional[Dict[str, Any]]:
        try:
            receipt = self._w3.eth.get_transaction_receipt(tx_hash)
            return {
                "status": int(receipt["status"]),
                "blockNumber": int(receipt["blockNumber"]),
                "blockHash": "0x" + receipt["blockHash"].hex().removeprefix("0x"),
            }
        except (Web3Exception, OSError, ValueError):
            return None

    def get_latest_block(self) -> Tuple[int, str]:
        try:
            blk = self._w3.eth.get_block("latest")
            return int(blk["number"]), "0x" + blk["hash"].hex().removeprefix("0x")
        except (Web3Exception, OSError, ValueError) as exc:
            raise BlockchainUnavailableError("blockchain RPC unavailable") from exc

    def get_block_hash(self, block_number: int) -> Optional[str]:
        try:
            blk = self._w3.eth.get_block(block_number)
            return "0x" + blk["hash"].hex().removeprefix("0x")
        except (Web3Exception, OSError, ValueError):
            return None

    def fetch_events(self, from_block: int, to_block: int) -> List[Dict[str, Any]]:
        if from_block > to_block:
            return []
        try:
            anchored = self._contract.events.DelegationAnchored.get_logs(
                from_block=from_block, to_block=to_block
            )
            revoked = self._contract.events.DelegationRevoked.get_logs(
                from_block=from_block, to_block=to_block
            )
        except (Web3Exception, OSError, ValueError) as exc:
            raise BlockchainUnavailableError("failed to fetch contract logs") from exc

        results: List[Dict[str, Any]] = []
        for ev in list(anchored) + list(revoked):
            args = dict(ev["args"])
            serializable_args = {
                k: ("0x" + v.hex() if isinstance(v, (bytes, bytearray)) else v)
                for k, v in args.items()
            }
            results.append(
                {
                    "event_name": ev["event"],
                    "delegation_id_hash": serializable_args["delegationId"],
                    "block_number": int(ev["blockNumber"]),
                    "block_hash": "0x" + ev["blockHash"].hex().removeprefix("0x"),
                    "tx_hash": "0x" + ev["transactionHash"].hex().removeprefix("0x"),
                    "tx_index": int(ev["transactionIndex"]),
                    "log_index": int(ev["logIndex"]),
                    "payload": serializable_args,
                }
            )
        results.sort(
            key=lambda e: (e["block_number"], e["tx_index"], e["log_index"])
        )
        return results

    def query_on_chain_status(self, delegation_id: bytes) -> Dict[str, Any]:
        self.validate_connection()
        try:
            exists = bool(self._contract.functions.exists(delegation_id).call())
            is_active = bool(self._contract.functions.isActive(delegation_id).call())
            is_revoked = bool(self._contract.functions.isRevoked(delegation_id).call())
            is_expired = bool(self._contract.functions.isExpired(delegation_id).call())
            valid, depth = self._contract.functions.verifyChain(delegation_id).call()
            return {
                "exists": exists,
                "is_active": is_active,
                "is_revoked": is_revoked,
                "is_expired": is_expired,
                "chain_valid": bool(valid),
                "depth": int(depth),
            }
        except (Web3Exception, OSError, ValueError) as exc:
            raise BlockchainUnavailableError("failed to query on-chain status") from exc


class BlockchainBridgeService:
    """Coordinates off-chain delegations with DelegationRegistry.sol."""

    def __init__(
        self,
        *,
        engine: DelegationEngine,
        client: BlockchainClient,
        audit_repo: AuditRepository,
        credential_repo: Optional[CredentialRepository] = None,
        assoc_repo: Optional[IdentityAssociationRepository] = None,
        tx_repo: Optional[BlockchainTransactionRepository] = None,
        event_repo: Optional[IndexedEventRepository] = None,
        checkpoint_repo: Optional[IndexerCheckpointRepository] = None,
        evm_challenge_repo: Optional[EvmChallengeRepository] = None,
        nonce_repo: Optional[EvmNonceRepository] = None,
        block_repo: Optional[IndexedBlockRepository] = None,
        transaction_manager: Optional[TransactionManager] = None,
        required_confirmations: int = 1,
    ) -> None:
        self._lock = threading.RLock()
        self._engine = engine
        self._client = client
        self._audit_repo = audit_repo
        self._cred_repo = credential_repo
        self._assoc_repo: IdentityAssociationRepository = (
            assoc_repo or InMemoryIdentityAssociationRepository()
        )
        self._tx_repo: BlockchainTransactionRepository = (
            tx_repo or InMemoryBlockchainTransactionRepository()
        )
        self._event_repo: IndexedEventRepository = (
            event_repo or InMemoryIndexedEventRepository()
        )
        self._checkpoint_repo: IndexerCheckpointRepository = (
            checkpoint_repo or InMemoryIndexerCheckpointRepository()
        )
        self._evm_challenge_repo: EvmChallengeRepository = (
            evm_challenge_repo or InMemoryEvmChallengeRepository()
        )
        self._nonce_repo: EvmNonceRepository = (
            nonce_repo or InMemoryEvmNonceRepository()
        )
        self._block_repo: IndexedBlockRepository = (
            block_repo or InMemoryIndexedBlockRepository()
        )
        self._tx: TransactionManager = transaction_manager or NoOpTransactionManager()
        self._confirmations = max(1, required_confirmations)

    def _audit(self, event: str, **details) -> None:
        self._audit_repo.append({"at": int(time.time()), "event": event, **details})

    def issue_evm_challenge(
        self,
        *,
        owner_type: str,
        owner_id: str,
        evm_address: str,
        ttl_seconds: int = 120,
    ) -> EvmIdentityChallenge:
        clean_type = (owner_type or "").strip()
        clean_id = (owner_id or "").strip()
        if clean_type not in {"agent", "controller"} or not clean_id:
            raise InvalidRequestError("valid owner_type and owner_id are required")
        try:
            checksum = Web3.to_checksum_address((evm_address or "").strip())
        except ValueError as exc:
            raise InvalidRequestError("invalid EVM address") from exc

        with self._lock:
            with self._tx.transaction():
                now = int(time.time())
                cid = str(uuid.uuid4())
                nonce = secrets.token_urlsafe(24)
                expires_at = now + max(30, min(600, ttl_seconds))
                message = (
                    "DELEGATE-X EVM Identity Binding v1\n"
                    f"Owner: {clean_type}:{clean_id}\n"
                    f"Address: {checksum}\n"
                    f"Chain ID: {self._client.chain_id}\n"
                    f"Challenge ID: {cid}\n"
                    f"Nonce: {nonce}\n"
                    f"Expires At: {expires_at}"
                )
                challenge = EvmIdentityChallenge(
                    challenge_id=cid,
                    owner_type=clean_type,
                    owner_id=clean_id,
                    evm_address=checksum,
                    chain_id=self._client.chain_id,
                    nonce=nonce,
                    message=message,
                    issued_at=now,
                    expires_at=expires_at,
                    used=False,
                    used_at=None,
                )
                self._evm_challenge_repo.add(challenge)
                self._audit(
                    "blockchain.evm_challenge_issued",
                    challenge_id=cid,
                    owner_type=clean_type,
                    owner_id=clean_id,
                    evm_address=checksum,
                )
                return challenge

    def associate_identity(
        self,
        *,
        owner_type: str,
        owner_id: str,
        evm_address: str,
        verified_by: str,
        verification_mode: str = "evm_signed_challenge",
        challenge_id: Optional[str] = None,
        evm_signature: Optional[str] = None,
        allow_controller_assertion: bool = False,
    ) -> IdentityAssociation:
        clean_type = (owner_type or "").strip()
        clean_id = (owner_id or "").strip()
        if clean_type not in {"agent", "controller"} or not clean_id:
            raise InvalidRequestError("valid owner_type and owner_id are required")
        try:
            checksum = Web3.to_checksum_address((evm_address or "").strip())
        except ValueError as exc:
            raise InvalidRequestError("invalid EVM address") from exc

        with self._lock:
            if verification_mode == "evm_signed_challenge":
                clean_cid = (challenge_id or "").strip()
                clean_sig = (evm_signature or "").strip()
                if not clean_cid or not clean_sig:
                    raise AuthorizationError(
                        "EVM address association requires challenge_id and evm_signature"
                    )
                with self._tx.transaction():
                    challenge = self._evm_challenge_repo.get(clean_cid)
                    if not challenge:
                        raise AuthorizationError("EVM identity challenge not found")
                    if challenge.used:
                        raise AuthorizationError("EVM identity challenge already used")
                    now = int(time.time())
                    if now >= challenge.expires_at:
                        raise AuthorizationError("EVM identity challenge expired")
                    if (
                        challenge.owner_type != clean_type
                        or challenge.owner_id != clean_id
                        or challenge.evm_address.lower() != checksum.lower()
                        or challenge.chain_id != self._client.chain_id
                    ):
                        raise AuthorizationError(
                            "EVM identity challenge does not match requested binding"
                        )
                    if not self._evm_challenge_repo.mark_used(clean_cid, now):
                        raise AuthorizationError("EVM identity challenge already used")

                # Challenge consumption is now committed even if signature check fails.
                try:
                    recovered = Account.recover_message(
                        encode_defunct(text=challenge.message),
                        signature=clean_sig,
                    )
                except Exception as exc:
                    raise AuthorizationError(
                        "invalid EVM challenge signature"
                    ) from exc
                if recovered.lower() != checksum.lower():
                    raise AuthorizationError(
                        "EVM signature does not match target address"
                    )
                source = f"evm_signature_proof:{clean_cid}"
                verification_method = "evm_eip191_challenge"
            elif verification_mode == "trusted_controller_assertion":
                if not allow_controller_assertion:
                    raise AuthorizationError(
                        "trusted_controller_assertion requires authenticated controller authority"
                    )
                source = "controller_assertion"
                verification_method = "trusted_controller_assertion"
            else:
                raise InvalidRequestError("unsupported identity verification_mode")

            with self._tx.transaction():
                existing_owner = self._assoc_repo.get_active_for_owner(
                    clean_type, clean_id
                )
                if existing_owner:
                    if existing_owner.evm_address.lower() == checksum.lower():
                        return existing_owner
                    raise ConflictError(
                        "identity already associated with a different EVM address"
                    )

                existing_addr = self._assoc_repo.get_active_for_address(checksum)
                if existing_addr and (
                    existing_addr.owner_type != clean_type
                    or existing_addr.owner_id != clean_id
                ):
                    raise ConflictError(
                        "EVM address is already associated with another identity"
                    )

                assoc = IdentityAssociation(
                    association_id=str(uuid.uuid4()),
                    owner_type=clean_type,
                    owner_id=clean_id,
                    evm_address=checksum,
                    source=source,
                    verification_method=verification_method,
                    verified_by=verified_by,
                    status="active",
                    created_at=int(time.time()),
                )
                self._assoc_repo.add(assoc)
                self._audit(
                    "blockchain.identity_associated",
                    owner_type=clean_type,
                    owner_id=clean_id,
                    evm_address=checksum,
                    source=source,
                    verification_method=verification_method,
                    verified_by=verified_by,
                )
                return assoc

    def _require_association(self, owner_type: str, owner_id: str) -> str:
        assoc = self._assoc_repo.get_active_for_owner(owner_type, owner_id)
        if not assoc:
            raise AuthorizationError(
                f"no verified EVM address association for {owner_type}:{owner_id}"
            )
        return assoc.evm_address

    def _credential_hash_for(self, d: Delegation) -> bytes:
        if self._cred_repo is not None:
            stored = self._cred_repo.get_by_delegation(d.delegation_id)
            if stored:
                return encode_credential_hash(json.loads(stored.credential_json))
        return encode_credential_hash(asdict(d))

    def _reconcile_receipt(self, tx: BlockchainTransaction) -> BlockchainTransaction:
        if tx.status in {"confirmed", "failed"}:
            return tx

        # If broadcast outcome was uncertain and tx_hash was never received,
        # reconcile via sender nonce + on-chain contract events.
        if (
            tx.status == "uncertain"
            and not tx.tx_hash
            and tx.sender_address
            and tx.evm_nonce is not None
        ):
            confirmed_nonce = self._client.get_confirmed_nonce(tx.sender_address)
            if confirmed_nonce <= tx.evm_nonce:
                return tx
            latest_num, _ = self._client.get_latest_block()
            did_hex = "0x" + encode_delegation_id(tx.delegation_id).hex()
            expected_event = (
                "DelegationRevoked"
                if tx.operation == "revoke"
                else "DelegationAnchored"
            )
            events = self._client.fetch_events(max(0, latest_num - 64), latest_num)
            for ev in reversed(events):
                if (
                    ev["event_name"] == expected_event
                    and ev["delegation_id_hash"] == did_hex
                ):
                    tx.tx_hash = ev["tx_hash"]
                    tx.status = "submitted"
                    tx.error_message = None
                    tx.updated_at = int(time.time())
                    self._tx_repo.update(tx)
                    break
            if not tx.tx_hash:
                tx.status = "failed"
                tx.error_message = "nonce consumed without matching contract event"
                tx.updated_at = int(time.time())
                self._tx_repo.update(tx)
                return tx

        if not tx.tx_hash:
            return tx

        receipt = self._client.get_receipt(tx.tx_hash)
        if receipt is None:
            return tx
        latest_num, _ = self._client.get_latest_block()
        now = int(time.time())
        tx.block_number = receipt["blockNumber"]
        tx.block_hash = receipt["blockHash"]
        tx.updated_at = now
        if receipt["status"] == 0:
            tx.status = "failed"
            tx.error_message = "on-chain transaction reverted"
            tx.confirmations = 0
        else:
            confs = max(1, latest_num - receipt["blockNumber"] + 1)
            tx.confirmations = confs
            if confs >= self._confirmations:
                tx.status = "confirmed"
                self._audit(
                    "blockchain.tx_confirmed",
                    tx_record_id=tx.tx_record_id,
                    delegation_id=tx.delegation_id,
                    operation=tx.operation,
                    tx_hash=tx.tx_hash,
                    block_number=tx.block_number,
                )
        self._tx_repo.update(tx)
        return tx

    def anchor_delegation(self, delegation_id: str) -> BlockchainTransaction:
        clean_id = (delegation_id or "").strip()
        if not clean_id:
            raise InvalidRequestError("delegation_id is required")

        with self._lock:
            with self._tx.transaction():
                d = self._engine._get_valid_delegation(clean_id)
                issuer_agent = self._engine._agent_repo.get(d.issuer)
                if not issuer_agent:
                    raise ResourceNotFoundError("issuer agent not found")

                op = "anchor_child" if d.parent_id else "anchor_root"
                idem_key = f"{op}:{d.delegation_id}"
                existing = self._tx_repo.get_by_idempotency_key(idem_key)
                if existing and existing.status in {
                    "pending",
                    "submitted",
                    "uncertain",
                    "confirmed",
                }:
                    return self._reconcile_receipt(existing)

                ctrl_addr = self._require_association(
                    "controller", issuer_agent.controller
                )
                issuer_addr = self._require_association("agent", d.issuer)
                subject_addr = self._require_association("agent", d.subject)
                signer_addr = issuer_addr if d.parent_id else ctrl_addr
                self._client.validate_connection()
                allocated_nonce = self._nonce_repo.reserve_next_nonce(
                    self._client.chain_id,
                    signer_addr,
                    self._client.get_pending_nonce(signer_addr),
                )

                did_bytes = encode_delegation_id(d.delegation_id)
                issuer_comm = encode_agent_commitment(d.issuer)
                subject_comm = encode_agent_commitment(d.subject)
                caps_hash = encode_capabilities_hash(d.capabilities)
                cred_hash = self._credential_hash_for(d)

                now = int(time.time())
                if existing and existing.status == "failed":
                    tx_rec = existing
                    tx_rec.status = "pending"
                    tx_rec.error_message = None
                    tx_rec.tx_hash = None
                    tx_rec.sender_address = signer_addr
                    tx_rec.evm_nonce = allocated_nonce
                    tx_rec.updated_at = now
                    self._tx_repo.update(tx_rec)
                else:
                    tx_rec = BlockchainTransaction(
                        tx_record_id=str(uuid.uuid4()),
                        delegation_id=d.delegation_id,
                        operation=op,
                        idempotency_key=idem_key,
                        tx_hash=None,
                        chain_id=self._client.chain_id,
                        contract_address=self._client.contract_address,
                        status="pending",
                        block_number=None,
                        block_hash=None,
                        confirmations=0,
                        error_message=None,
                        created_at=now,
                        updated_at=now,
                        sender_address=signer_addr,
                        evm_nonce=allocated_nonce,
                    )
                    self._tx_repo.add(tx_rec)

            # Broadcast outside the pending-record transaction so uncertain state persists.
            try:
                if d.parent_id:
                    tx_hash = self._client.anchor_child(
                        signer_address=issuer_addr,
                        delegation_id=did_bytes,
                        parent_id=encode_delegation_id(d.parent_id),
                        subject_address=subject_addr,
                        issuer_commitment=issuer_comm,
                        subject_commitment=subject_comm,
                        capabilities_hash=caps_hash,
                        credential_hash=cred_hash,
                        expires_at=d.expires_at,
                        nonce=allocated_nonce,
                    )
                else:
                    tx_hash = self._client.anchor_root(
                        signer_address=ctrl_addr,
                        delegation_id=did_bytes,
                        controller=ctrl_addr,
                        issuer_address=issuer_addr,
                        subject_address=subject_addr,
                        issuer_commitment=issuer_comm,
                        subject_commitment=subject_comm,
                        capabilities_hash=caps_hash,
                        credential_hash=cred_hash,
                        expires_at=d.expires_at,
                        nonce=allocated_nonce,
                    )
                with self._tx.transaction():
                    tx_rec.tx_hash = tx_hash
                    tx_rec.status = "submitted"
                    tx_rec.updated_at = int(time.time())
                    self._tx_repo.update(tx_rec)
                    return self._reconcile_receipt(tx_rec)
            except BlockchainUnavailableError as exc:
                with self._tx.transaction():
                    tx_rec.status = "uncertain"
                    tx_rec.error_message = str(exc)
                    tx_rec.updated_at = int(time.time())
                    self._tx_repo.update(tx_rec)
                raise
            except Exception as exc:
                with self._tx.transaction():
                    tx_rec.status = "failed"
                    tx_rec.error_message = str(exc)
                    tx_rec.updated_at = int(time.time())
                    self._tx_repo.update(tx_rec)
                raise

    def revoke_delegation(
        self, delegation_id: str, *, signer_owner_type: str, signer_owner_id: str
    ) -> BlockchainTransaction:
        clean_id = (delegation_id or "").strip()
        if not clean_id:
            raise InvalidRequestError("delegation_id is required")

        with self._lock:
            with self._tx.transaction():
                d = self._engine._delegation_repo.get(clean_id)
                if not d:
                    raise ResourceNotFoundError("delegation not found")

                idem_key = f"revoke:{clean_id}"
                existing = self._tx_repo.get_by_idempotency_key(idem_key)
                if existing and existing.status in {
                    "pending",
                    "submitted",
                    "uncertain",
                    "confirmed",
                }:
                    return self._reconcile_receipt(existing)

                signer_addr = self._require_association(
                    signer_owner_type, signer_owner_id
                )
                self._client.validate_connection()
                allocated_nonce = self._nonce_repo.reserve_next_nonce(
                    self._client.chain_id,
                    signer_addr,
                    self._client.get_pending_nonce(signer_addr),
                )
                now = int(time.time())
                if existing and existing.status == "failed":
                    tx_rec = existing
                    tx_rec.status = "pending"
                    tx_rec.error_message = None
                    tx_rec.tx_hash = None
                    tx_rec.sender_address = signer_addr
                    tx_rec.evm_nonce = allocated_nonce
                    tx_rec.updated_at = now
                    self._tx_repo.update(tx_rec)
                else:
                    tx_rec = BlockchainTransaction(
                        tx_record_id=str(uuid.uuid4()),
                        delegation_id=clean_id,
                        operation="revoke",
                        idempotency_key=idem_key,
                        tx_hash=None,
                        chain_id=self._client.chain_id,
                        contract_address=self._client.contract_address,
                        status="pending",
                        block_number=None,
                        block_hash=None,
                        confirmations=0,
                        error_message=None,
                        created_at=now,
                        updated_at=now,
                        sender_address=signer_addr,
                        evm_nonce=allocated_nonce,
                    )
                    self._tx_repo.add(tx_rec)

            try:
                tx_hash = self._client.revoke(
                    signer_address=signer_addr,
                    delegation_id=encode_delegation_id(clean_id),
                    nonce=allocated_nonce,
                )
                with self._tx.transaction():
                    tx_rec.tx_hash = tx_hash
                    tx_rec.status = "submitted"
                    tx_rec.updated_at = int(time.time())
                    self._tx_repo.update(tx_rec)
                    return self._reconcile_receipt(tx_rec)
            except BlockchainUnavailableError as exc:
                with self._tx.transaction():
                    tx_rec.status = "uncertain"
                    tx_rec.error_message = str(exc)
                    tx_rec.updated_at = int(time.time())
                    self._tx_repo.update(tx_rec)
                raise
            except Exception as exc:
                with self._tx.transaction():
                    tx_rec.status = "failed"
                    tx_rec.error_message = str(exc)
                    tx_rec.updated_at = int(time.time())
                    self._tx_repo.update(tx_rec)
                raise

    def sync_transaction(self, tx_record_id: str) -> BlockchainTransaction:
        with self._lock:
            with self._tx.transaction():
                tx = self._tx_repo.get(tx_record_id)
                if not tx:
                    raise ResourceNotFoundError("transaction record not found")
                return self._reconcile_receipt(tx)

    def get_transaction(self, tx_record_id: str) -> BlockchainTransaction:
        with self._lock:
            with self._tx.transaction():
                tx = self._tx_repo.get(tx_record_id)
                if not tx:
                    raise ResourceNotFoundError("transaction record not found")
                return tx

    def poll_events(self) -> Dict[str, Any]:
        """Poll contract events with checkpointing and reorg rollback."""
        with self._lock:
            with self._tx.transaction():
                self._client.validate_connection()
                latest_num, latest_hash = self._client.get_latest_block()
                cp = self._checkpoint_repo.get(
                    self._client.chain_id, self._client.contract_address
                )
                reorg_detected = False
                rolled_back_events = 0
                start_block = 0

                if cp is not None:
                    chain_hash = self._client.get_block_hash(cp.last_processed_block)
                    if chain_hash != cp.last_block_hash:
                        # Chain reorganization detected: walk canonical indexed_blocks
                        # (including empty blocks) to find the earliest divergent block.
                        reorg_detected = True
                        rollback_from = cp.last_processed_block
                        for blk_num, stored_hash in self._block_repo.list_desc(
                            self._client.chain_id, self._client.contract_address
                        ):
                            actual_h = self._client.get_block_hash(blk_num)
                            if actual_h != stored_hash:
                                rollback_from = min(rollback_from, blk_num)
                            else:
                                break

                        self._block_repo.delete_from_block(
                            self._client.chain_id,
                            self._client.contract_address,
                            rollback_from,
                        )
                        rolled_back_events = self._event_repo.mark_reorged_from_block(
                            rollback_from
                        )
                        for tx in self._tx_repo.list_from_block(rollback_from):
                            if tx.block_hash and (
                                self._client.get_block_hash(tx.block_number or 0)
                                != tx.block_hash
                            ):
                                tx.status = "uncertain"
                                tx.block_number = None
                                tx.block_hash = None
                                tx.confirmations = 0
                                tx.error_message = "orphaned by chain reorganization"
                                tx.updated_at = int(time.time())
                                self._tx_repo.update(tx)
                        start_block = max(0, rollback_from)
                        self._audit(
                            "blockchain.reorg_detected",
                            reorged_from_block=rollback_from,
                            rolled_back_events=rolled_back_events,
                        )
                    else:
                        start_block = cp.last_processed_block + 1

                # Build hash->delegation_id lookup from local delegations
                hash_to_did = {
                    "0x" + encode_delegation_id(d.delegation_id).hex(): d.delegation_id
                    for d in self._engine._delegation_repo.list_all()
                }

                raw_events = self._client.fetch_events(start_block, latest_num)
                inserted = 0
                confirmed_cutoff = latest_num - self._confirmations + 1

                for raw in raw_events:
                    did_hash = raw["delegation_id_hash"]
                    local_did = hash_to_did.get(did_hash)
                    verified = False
                    if local_did:
                        d = self._engine._delegation_repo.get(local_did)
                        if d is not None:
                            verified = True
                    is_conf = raw["block_number"] <= confirmed_cutoff
                    ev = IndexedEvent(
                        event_id=f"{raw['tx_hash']}:{raw['log_index']}",
                        event_name=raw["event_name"],
                        delegation_id_hash=did_hash,
                        delegation_id=local_did,
                        block_number=raw["block_number"],
                        block_hash=raw["block_hash"],
                        tx_hash=raw["tx_hash"],
                        tx_index=raw["tx_index"],
                        log_index=raw["log_index"],
                        confirmed=is_conf,
                        reorged=False,
                        verified_against_local=verified,
                        payload=raw["payload"],
                        created_at=int(time.time()),
                    )
                    if self._event_repo.add_if_new(ev):
                        inserted += 1

                if confirmed_cutoff >= 0:
                    self._event_repo.mark_confirmed_up_to(confirmed_cutoff)

                event_block_hashes = {
                    raw["block_number"]: raw["block_hash"] for raw in raw_events
                }
                event_block_hashes[latest_num] = latest_hash
                track_from = max(start_block, latest_num - 255)
                for blk_num in range(track_from, latest_num + 1):
                    blk_h = event_block_hashes.get(blk_num)
                    if blk_h is None:
                        blk_h = self._client.get_block_hash(blk_num)
                    if blk_h:
                        self._block_repo.upsert_block(
                            self._client.chain_id,
                            self._client.contract_address,
                            blk_num,
                            blk_h,
                        )

                self._checkpoint_repo.upsert(
                    IndexerCheckpoint(
                        chain_id=self._client.chain_id,
                        contract_address=self._client.contract_address,
                        last_processed_block=latest_num,
                        last_block_hash=latest_hash,
                        updated_at=int(time.time()),
                    )
                )
                return {
                    "latest_block": latest_num,
                    "indexed_new": inserted,
                    "reorg_detected": reorg_detected,
                    "rolled_back_events": rolled_back_events,
                }

    def get_on_chain_status(self, delegation_id: str) -> Dict[str, Any]:
        clean_id = (delegation_id or "").strip()
        if not clean_id:
            raise InvalidRequestError("delegation_id is required")

        with self._lock:
            with self._tx.transaction():
                d = self._engine._delegation_repo.get(clean_id)
                if not d:
                    raise ResourceNotFoundError("delegation not found")
                on_chain = self._client.query_on_chain_status(
                    encode_delegation_id(clean_id)
                )
                txs = [
                    asdict(tx) for tx in self._tx_repo.list_for_delegation(clean_id)
                ]
                confirmed_events = [
                    asdict(ev)
                    for ev in self._event_repo.list_for_delegation(
                        clean_id, confirmed_only=True
                    )
                ]
                return {
                    "delegation_id": clean_id,
                    "on_chain": on_chain,
                    "transactions": txs,
                    "confirmed_events": confirmed_events,
                }

    def list_events(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[Dict[str, Any]]:
        with self._lock:
            with self._tx.transaction():
                return [
                    asdict(ev)
                    for ev in self._event_repo.list_all(limit=limit, offset=offset)
                ]


def build_blockchain_repositories(
    tx: SQLAlchemyTransactionManager,
) -> Tuple[
    SQLAlchemyIdentityAssociationRepository,
    SQLAlchemyBlockchainTransactionRepository,
    SQLAlchemyIndexedEventRepository,
    SQLAlchemyIndexerCheckpointRepository,
    SQLAlchemyEvmChallengeRepository,
    SQLAlchemyEvmNonceRepository,
    SQLAlchemyIndexedBlockRepository,
]:
    return (
        SQLAlchemyIdentityAssociationRepository(tx),
        SQLAlchemyBlockchainTransactionRepository(tx),
        SQLAlchemyIndexedEventRepository(tx),
        SQLAlchemyIndexerCheckpointRepository(tx),
        SQLAlchemyEvmChallengeRepository(tx),
        SQLAlchemyEvmNonceRepository(tx),
        SQLAlchemyIndexedBlockRepository(tx),
    )
