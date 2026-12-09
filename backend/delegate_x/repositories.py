"""Repository interfaces, in-memory implementations, and SQLAlchemy implementations."""
from __future__ import annotations

import contextlib
import contextvars
import json
import time
from typing import (
    TYPE_CHECKING,
    ContextManager,
    Dict,
    Iterable,
    Iterator,
    List,
    Optional,
    Protocol,
    Set,
    Tuple,
)

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from .crypto import PublicKeyRecord
from .db import StorageUnavailableError
from .models import (
    AgentModel,
    AuditEventModel,
    AuthChallengeModel,
    CredentialModel,
    DelegationModel,
    KeyRecordModel,
    RequestNonceModel,
    RevocationModel,
)

if TYPE_CHECKING:
    from .auth import ChallengeRecord
    from .credentials import StoredCredential
    from .engine import Agent, Delegation


class TransactionManager(Protocol):
    def transaction(self) -> ContextManager[None]: ...


class AgentRepository(Protocol):
    def get(self, agent_id: str) -> Optional[Agent]: ...

    def exists(self, agent_id: str) -> bool: ...

    def add(self, agent: Agent) -> None: ...

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[Agent]: ...


class DelegationRepository(Protocol):
    def get(self, delegation_id: str) -> Optional[Delegation]: ...

    def add(self, delegation: Delegation) -> None: ...

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[Delegation]: ...


class RevocationRepository(Protocol):
    def is_revoked(self, delegation_id: str) -> bool: ...

    def revoke_many(
        self, delegation_ids: Iterable[str], revoker: str = "system"
    ) -> List[str]: ...

    def list_revoked(self) -> Set[str]: ...


class AuditRepository(Protocol):
    def append(self, entry: dict) -> None: ...

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[dict]: ...


class KeyRepository(Protocol):
    def add(self, record: PublicKeyRecord) -> None: ...

    def get(self, key_id: str) -> Optional[PublicKeyRecord]: ...

    def get_by_public_key(self, public_key_b64: str) -> Optional[PublicKeyRecord]: ...

    def get_active_for_owner(
        self, owner_type: str, owner_id: str
    ) -> Optional[PublicKeyRecord]: ...

    def list_for_owner(
        self, owner_type: str, owner_id: str
    ) -> List[PublicKeyRecord]: ...

    def update_status(
        self, key_id: str, status: str, rotated_at: Optional[int] = None
    ) -> Optional[PublicKeyRecord]: ...


class AuthChallengeRepository(Protocol):
    def add(self, challenge: ChallengeRecord) -> None: ...

    def get(self, challenge_id: str) -> Optional[ChallengeRecord]: ...

    def mark_used(self, challenge_id: str, used_at: int) -> bool: ...


class RequestNonceRepository(Protocol):
    def record_if_fresh(
        self, key_id: str, nonce: str, timestamp: int, expires_at: int
    ) -> bool: ...

    def purge_expired(self, now: int) -> int: ...


class CredentialRepository(Protocol):
    def add(self, record: StoredCredential) -> None: ...

    def get(self, credential_id: str) -> Optional[StoredCredential]: ...

    def get_by_delegation(self, delegation_id: str) -> Optional[StoredCredential]: ...

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[StoredCredential]: ...


def _slice_items(items: list, limit: Optional[int], offset: int) -> list:
    if offset < 0:
        offset = 0
    sliced = items[offset:]
    if limit is not None:
        return sliced[:limit]
    return sliced


class NoOpTransactionManager:
    @contextlib.contextmanager
    def transaction(self) -> Iterator[None]:
        yield


class InMemoryAgentRepository:
    def __init__(self) -> None:
        self._items: Dict[str, Agent] = {}

    def get(self, agent_id: str) -> Optional[Agent]:
        return self._items.get(agent_id)

    def exists(self, agent_id: str) -> bool:
        return agent_id in self._items

    def add(self, agent: Agent) -> None:
        self._items[agent.agent_id] = agent

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[Agent]:
        return _slice_items(list(self._items.values()), limit, offset)


class InMemoryDelegationRepository:
    def __init__(self) -> None:
        self._items: Dict[str, Delegation] = {}

    def get(self, delegation_id: str) -> Optional[Delegation]:
        return self._items.get(delegation_id)

    def add(self, delegation: Delegation) -> None:
        self._items[delegation.delegation_id] = delegation

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[Delegation]:
        return _slice_items(list(self._items.values()), limit, offset)


class InMemoryRevocationRepository:
    def __init__(self) -> None:
        self._revoked: Set[str] = set()

    def is_revoked(self, delegation_id: str) -> bool:
        return delegation_id in self._revoked

    def revoke_many(
        self, delegation_ids: Iterable[str], revoker: str = "system"
    ) -> List[str]:
        targets = set(delegation_ids)
        newly_revoked = sorted(targets - self._revoked)
        self._revoked.update(newly_revoked)
        return newly_revoked

    def list_revoked(self) -> Set[str]:
        return set(self._revoked)


class InMemoryAuditRepository:
    def __init__(self) -> None:
        self._entries: List[dict] = []

    def append(self, entry: dict) -> None:
        self._entries.append(dict(entry))

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[dict]:
        return [dict(entry) for entry in _slice_items(self._entries, limit, offset)]


class InMemoryKeyRepository:
    def __init__(self) -> None:
        self._keys: Dict[str, PublicKeyRecord] = {}

    def add(self, record: PublicKeyRecord) -> None:
        self._keys[record.key_id] = record

    def get(self, key_id: str) -> Optional[PublicKeyRecord]:
        return self._keys.get(key_id)

    def get_by_public_key(self, public_key_b64: str) -> Optional[PublicKeyRecord]:
        for record in self._keys.values():
            if record.public_key_b64 == public_key_b64:
                return record
        return None

    def get_active_for_owner(
        self, owner_type: str, owner_id: str
    ) -> Optional[PublicKeyRecord]:
        for record in self._keys.values():
            if (
                record.owner_type == owner_type
                and record.owner_id == owner_id
                and record.status == "active"
            ):
                return record
        return None

    def list_for_owner(
        self, owner_type: str, owner_id: str
    ) -> List[PublicKeyRecord]:
        return [
            r
            for r in self._keys.values()
            if r.owner_type == owner_type and r.owner_id == owner_id
        ]

    def update_status(
        self, key_id: str, status: str, rotated_at: Optional[int] = None
    ) -> Optional[PublicKeyRecord]:
        record = self._keys.get(key_id)
        if not record:
            return None
        record.status = status
        if rotated_at is not None:
            record.rotated_at = rotated_at
        return record


class InMemoryAuthChallengeRepository:
    def __init__(self) -> None:
        self._challenges: Dict[str, ChallengeRecord] = {}

    def add(self, challenge: ChallengeRecord) -> None:
        self._challenges[challenge.challenge_id] = challenge

    def get(self, challenge_id: str) -> Optional[ChallengeRecord]:
        return self._challenges.get(challenge_id)

    def mark_used(self, challenge_id: str, used_at: int) -> bool:
        c = self._challenges.get(challenge_id)
        if not c or c.used:
            return False
        c.used = True
        c.used_at = used_at
        return True


class InMemoryRequestNonceRepository:
    def __init__(self) -> None:
        self._nonces: Dict[Tuple[str, str], int] = {}

    def record_if_fresh(
        self, key_id: str, nonce: str, timestamp: int, expires_at: int
    ) -> bool:
        key = (key_id, nonce)
        if key in self._nonces:
            return False
        self._nonces[key] = expires_at
        return True

    def purge_expired(self, now: int) -> int:
        expired = [k for k, exp in self._nonces.items() if exp <= now]
        for k in expired:
            del self._nonces[k]
        return len(expired)


class InMemoryCredentialRepository:
    def __init__(self) -> None:
        self._items: Dict[str, StoredCredential] = {}
        self._by_delegation: Dict[str, str] = {}

    def add(self, record: StoredCredential) -> None:
        self._items[record.credential_id] = record
        self._by_delegation[record.delegation_id] = record.credential_id

    def get(self, credential_id: str) -> Optional[StoredCredential]:
        return self._items.get(credential_id)

    def get_by_delegation(self, delegation_id: str) -> Optional[StoredCredential]:
        cid = self._by_delegation.get(delegation_id)
        return self._items.get(cid) if cid else None

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[StoredCredential]:
        return _slice_items(list(self._items.values()), limit, offset)


class SQLAlchemyTransactionManager:
    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory
        self._current_session: contextvars.ContextVar[Optional[Session]] = (
            contextvars.ContextVar("delegate_x_db_session", default=None)
        )

    @property
    def session_factory(self) -> sessionmaker[Session]:
        return self._session_factory

    @contextlib.contextmanager
    def transaction(self) -> Iterator[None]:
        existing = self._current_session.get()
        if existing is not None:
            yield
            return

        session = self._session_factory()
        token = self._current_session.set(session)
        try:
            yield
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            raise StorageUnavailableError("database transaction failed") from exc
        except Exception:
            session.rollback()
            raise
        finally:
            self._current_session.reset(token)
            session.close()

    @contextlib.contextmanager
    def session_scope(self) -> Iterator[Session]:
        existing = self._current_session.get()
        if existing is not None:
            yield existing
            return
        with self.transaction():
            active = self._current_session.get()
            assert active is not None
            yield active


class _SQLAlchemyRepoBase:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx


class SQLAlchemyAgentRepository(_SQLAlchemyRepoBase):
    @staticmethod
    def _to_domain(row: AgentModel) -> Agent:
        from .engine import Agent

        return Agent(
            agent_id=row.agent_id,
            controller=row.controller,
            display_name=row.display_name,
        )

    def get(self, agent_id: str) -> Optional[Agent]:
        with self._tx.session_scope() as session:
            row = session.get(AgentModel, agent_id)
            return self._to_domain(row) if row else None

    def exists(self, agent_id: str) -> bool:
        with self._tx.session_scope() as session:
            stmt = select(AgentModel.agent_id).where(AgentModel.agent_id == agent_id)
            return session.execute(stmt).first() is not None

    def add(self, agent: Agent) -> None:
        from .engine import ConflictError

        with self._tx.session_scope() as session:
            session.add(
                AgentModel(
                    agent_id=agent.agent_id,
                    controller=agent.controller,
                    display_name=agent.display_name,
                    created_at=int(time.time()),
                )
            )
            try:
                session.flush()
            except IntegrityError as exc:
                raise ConflictError("agent already registered") from exc

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[Agent]:
        with self._tx.session_scope() as session:
            stmt = select(AgentModel).order_by(AgentModel.created_at, AgentModel.agent_id)
            if offset > 0:
                stmt = stmt.offset(offset)
            if limit is not None:
                stmt = stmt.limit(limit)
            rows = session.scalars(stmt).all()
            return [self._to_domain(row) for row in rows]


class SQLAlchemyDelegationRepository(_SQLAlchemyRepoBase):
    @staticmethod
    def _to_domain(row: DelegationModel) -> Delegation:
        from .engine import Delegation

        return Delegation(
            delegation_id=row.delegation_id,
            issuer=row.issuer,
            subject=row.subject,
            capabilities=json.loads(row.capabilities_json),
            issued_at=row.issued_at,
            expires_at=row.expires_at,
            parent_id=row.parent_id,
            key_id=row.key_id,
            signature=row.signature,
        )

    def get(self, delegation_id: str) -> Optional[Delegation]:
        with self._tx.session_scope() as session:
            row = session.get(DelegationModel, delegation_id)
            return self._to_domain(row) if row else None

    def add(self, delegation: Delegation) -> None:
        with self._tx.session_scope() as session:
            session.add(
                DelegationModel(
                    delegation_id=delegation.delegation_id,
                    issuer=delegation.issuer,
                    subject=delegation.subject,
                    capabilities_json=json.dumps(delegation.capabilities),
                    issued_at=delegation.issued_at,
                    expires_at=delegation.expires_at,
                    parent_id=delegation.parent_id,
                    key_id=delegation.key_id,
                    signature=delegation.signature,
                )
            )
            session.flush()

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[Delegation]:
        with self._tx.session_scope() as session:
            stmt = select(DelegationModel).order_by(
                DelegationModel.issued_at, DelegationModel.delegation_id
            )
            if offset > 0:
                stmt = stmt.offset(offset)
            if limit is not None:
                stmt = stmt.limit(limit)
            rows = session.scalars(stmt).all()
            return [self._to_domain(row) for row in rows]


class SQLAlchemyRevocationRepository(_SQLAlchemyRepoBase):
    def is_revoked(self, delegation_id: str) -> bool:
        with self._tx.session_scope() as session:
            stmt = select(RevocationModel.delegation_id).where(
                RevocationModel.delegation_id == delegation_id
            )
            return session.execute(stmt).first() is not None

    def revoke_many(
        self, delegation_ids: Iterable[str], revoker: str = "system"
    ) -> List[str]:
        targets = set(delegation_ids)
        if not targets:
            return []

        with self._tx.session_scope() as session:
            existing_stmt = select(RevocationModel.delegation_id).where(
                RevocationModel.delegation_id.in_(targets)
            )
            already_revoked = set(session.scalars(existing_stmt).all())
            newly_revoked = sorted(targets - already_revoked)
            now = int(time.time())
            for delegation_id in newly_revoked:
                session.add(
                    RevocationModel(
                        delegation_id=delegation_id,
                        revoker=revoker,
                        revoked_at=now,
                    )
                )
            session.flush()
            return newly_revoked

    def list_revoked(self) -> Set[str]:
        with self._tx.session_scope() as session:
            rows = session.scalars(select(RevocationModel.delegation_id)).all()
            return set(rows)


class SQLAlchemyAuditRepository(_SQLAlchemyRepoBase):
    """Append-only SQLAlchemy audit event repository (no update/delete operations)."""

    def append(self, entry: dict) -> None:
        payload = dict(entry)
        at = int(payload.pop("at", int(time.time())))
        event_name = str(payload.pop("event", "unknown"))
        with self._tx.session_scope() as session:
            session.add(
                AuditEventModel(
                    at=at,
                    event=event_name,
                    details_json=payload,
                )
            )
            session.flush()

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[dict]:
        with self._tx.session_scope() as session:
            stmt = select(AuditEventModel).order_by(AuditEventModel.id)
            if offset > 0:
                stmt = stmt.offset(offset)
            if limit is not None:
                stmt = stmt.limit(limit)
            rows = session.scalars(stmt).all()
            return [
                {"at": row.at, "event": row.event, **dict(row.details_json)}
                for row in rows
            ]


class SQLAlchemyKeyRepository(_SQLAlchemyRepoBase):
    @staticmethod
    def _to_domain(row: KeyRecordModel) -> PublicKeyRecord:
        return PublicKeyRecord(
            key_id=row.key_id,
            owner_type=row.owner_type,
            owner_id=row.owner_id,
            algorithm=row.algorithm,
            public_key_b64=row.public_key_b64,
            status=row.status,
            created_at=row.created_at,
            rotated_at=row.rotated_at,
            expires_at=row.expires_at,
        )

    def add(self, record: PublicKeyRecord) -> None:
        with self._tx.session_scope() as session:
            session.add(
                KeyRecordModel(
                    key_id=record.key_id,
                    owner_type=record.owner_type,
                    owner_id=record.owner_id,
                    algorithm=record.algorithm,
                    public_key_b64=record.public_key_b64,
                    status=record.status,
                    created_at=record.created_at,
                    rotated_at=record.rotated_at,
                    expires_at=record.expires_at,
                )
            )
            session.flush()

    def get(self, key_id: str) -> Optional[PublicKeyRecord]:
        with self._tx.session_scope() as session:
            row = session.get(KeyRecordModel, key_id)
            return self._to_domain(row) if row else None

    def get_by_public_key(self, public_key_b64: str) -> Optional[PublicKeyRecord]:
        with self._tx.session_scope() as session:
            stmt = select(KeyRecordModel).where(
                KeyRecordModel.public_key_b64 == public_key_b64
            )
            row = session.scalars(stmt).first()
            return self._to_domain(row) if row else None

    def get_active_for_owner(
        self, owner_type: str, owner_id: str
    ) -> Optional[PublicKeyRecord]:
        with self._tx.session_scope() as session:
            stmt = select(KeyRecordModel).where(
                KeyRecordModel.owner_type == owner_type,
                KeyRecordModel.owner_id == owner_id,
                KeyRecordModel.status == "active",
            )
            row = session.scalars(stmt).first()
            return self._to_domain(row) if row else None

    def list_for_owner(
        self, owner_type: str, owner_id: str
    ) -> List[PublicKeyRecord]:
        with self._tx.session_scope() as session:
            stmt = (
                select(KeyRecordModel)
                .where(
                    KeyRecordModel.owner_type == owner_type,
                    KeyRecordModel.owner_id == owner_id,
                )
                .order_by(KeyRecordModel.created_at, KeyRecordModel.key_id)
            )
            rows = session.scalars(stmt).all()
            return [self._to_domain(row) for row in rows]

    def update_status(
        self, key_id: str, status: str, rotated_at: Optional[int] = None
    ) -> Optional[PublicKeyRecord]:
        with self._tx.session_scope() as session:
            row = session.get(KeyRecordModel, key_id)
            if not row:
                return None
            row.status = status
            if rotated_at is not None:
                row.rotated_at = rotated_at
            session.flush()
            return self._to_domain(row)


class SQLAlchemyAuthChallengeRepository(_SQLAlchemyRepoBase):
    @staticmethod
    def _to_domain(row: AuthChallengeModel) -> ChallengeRecord:
        from .auth import ChallengeRecord

        return ChallengeRecord(
            challenge_id=row.challenge_id,
            owner_type=row.owner_type,
            owner_id=row.owner_id,
            key_id=row.key_id,
            nonce=row.nonce,
            issued_at=row.issued_at,
            expires_at=row.expires_at,
            used=row.used,
            used_at=row.used_at,
        )

    def add(self, challenge: ChallengeRecord) -> None:
        with self._tx.session_scope() as session:
            session.add(
                AuthChallengeModel(
                    challenge_id=challenge.challenge_id,
                    owner_type=challenge.owner_type,
                    owner_id=challenge.owner_id,
                    key_id=challenge.key_id,
                    nonce=challenge.nonce,
                    issued_at=challenge.issued_at,
                    expires_at=challenge.expires_at,
                    used=challenge.used,
                    used_at=challenge.used_at,
                )
            )
            session.flush()

    def get(self, challenge_id: str) -> Optional[ChallengeRecord]:
        with self._tx.session_scope() as session:
            row = session.get(AuthChallengeModel, challenge_id)
            return self._to_domain(row) if row else None

    def mark_used(self, challenge_id: str, used_at: int) -> bool:
        with self._tx.session_scope() as session:
            stmt = (
                update(AuthChallengeModel)
                .where(
                    AuthChallengeModel.challenge_id == challenge_id,
                    AuthChallengeModel.used.is_(False),
                )
                .values(used=True, used_at=used_at)
            )
            res = session.execute(stmt)
            session.flush()
            return (res.rowcount or 0) > 0


class SQLAlchemyRequestNonceRepository(_SQLAlchemyRepoBase):
    def record_if_fresh(
        self, key_id: str, nonce: str, timestamp: int, expires_at: int
    ) -> bool:
        with self._tx.session_scope() as session:
            session.add(
                RequestNonceModel(
                    key_id=key_id,
                    nonce=nonce,
                    timestamp=timestamp,
                    expires_at=expires_at,
                )
            )
            try:
                session.flush()
                return True
            except IntegrityError:
                session.rollback()
                return False

    def purge_expired(self, now: int) -> int:
        with self._tx.session_scope() as session:
            stmt = delete(RequestNonceModel).where(RequestNonceModel.expires_at <= now)
            res = session.execute(stmt)
            session.flush()
            return res.rowcount or 0


def build_auth_repositories(
    tx: SQLAlchemyTransactionManager,
) -> Tuple[SQLAlchemyAuthChallengeRepository, SQLAlchemyRequestNonceRepository]:
    return SQLAlchemyAuthChallengeRepository(tx), SQLAlchemyRequestNonceRepository(tx)


class SQLAlchemyCredentialRepository(_SQLAlchemyRepoBase):
    @staticmethod
    def _to_domain(row: CredentialModel) -> StoredCredential:
        from .credentials import StoredCredential

        return StoredCredential(
            credential_id=row.credential_id,
            version=row.version,
            delegation_id=row.delegation_id,
            issuer=row.issuer,
            subject=row.subject,
            parent_credential_id=row.parent_credential_id,
            key_id=row.key_id,
            valid_from=row.valid_from,
            valid_until=row.valid_until,
            credential_json=row.credential_json,
            created_at=row.created_at,
        )

    def add(self, record: StoredCredential) -> None:
        with self._tx.session_scope() as session:
            session.add(
                CredentialModel(
                    credential_id=record.credential_id,
                    version=record.version,
                    delegation_id=record.delegation_id,
                    issuer=record.issuer,
                    subject=record.subject,
                    parent_credential_id=record.parent_credential_id,
                    key_id=record.key_id,
                    valid_from=record.valid_from,
                    valid_until=record.valid_until,
                    credential_json=record.credential_json,
                    created_at=record.created_at,
                )
            )
            session.flush()

    def get(self, credential_id: str) -> Optional[StoredCredential]:
        with self._tx.session_scope() as session:
            row = session.get(CredentialModel, credential_id)
            return self._to_domain(row) if row else None

    def get_by_delegation(self, delegation_id: str) -> Optional[StoredCredential]:
        with self._tx.session_scope() as session:
            stmt = select(CredentialModel).where(
                CredentialModel.delegation_id == delegation_id
            )
            row = session.scalars(stmt).first()
            return self._to_domain(row) if row else None

    def list_all(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[StoredCredential]:
        with self._tx.session_scope() as session:
            stmt = select(CredentialModel).order_by(
                CredentialModel.created_at, CredentialModel.credential_id
            )
            if offset > 0:
                stmt = stmt.offset(offset)
            if limit is not None:
                stmt = stmt.limit(limit)
            rows = session.scalars(stmt).all()
            return [self._to_domain(row) for row in rows]


def build_credential_repository(
    tx: SQLAlchemyTransactionManager,
) -> SQLAlchemyCredentialRepository:
    return SQLAlchemyCredentialRepository(tx)


def build_sqlalchemy_repositories(
    session_factory: sessionmaker[Session],
) -> Tuple[
    SQLAlchemyTransactionManager,
    SQLAlchemyAgentRepository,
    SQLAlchemyDelegationRepository,
    SQLAlchemyRevocationRepository,
    SQLAlchemyAuditRepository,
    SQLAlchemyKeyRepository,
]:
    tx = SQLAlchemyTransactionManager(session_factory)
    return (
        tx,
        SQLAlchemyAgentRepository(tx),
        SQLAlchemyDelegationRepository(tx),
        SQLAlchemyRevocationRepository(tx),
        SQLAlchemyAuditRepository(tx),
        SQLAlchemyKeyRepository(tx),
    )
