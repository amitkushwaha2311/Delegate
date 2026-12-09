"""Deterministic delegation engine for the DELEGATE-X prototype.

Uses per-agent and per-controller Ed25519 asymmetric signatures for
delegation issuance and verification.
"""
from __future__ import annotations

import hmac
import json
import re
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Set, Tuple

from .crypto import (
    CryptoProvider,
    Ed25519CryptoProvider,
    InMemoryPrivateKeyStore,
    PrivateKeyStore,
    PublicKeyRecord,
)
from .repositories import (
    AgentRepository,
    AuditRepository,
    DelegationRepository,
    InMemoryAgentRepository,
    InMemoryAuditRepository,
    InMemoryDelegationRepository,
    InMemoryKeyRepository,
    InMemoryRevocationRepository,
    KeyRepository,
    NoOpTransactionManager,
    RevocationRepository,
    TransactionManager,
)

CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_-]*:[a-z][a-z0-9_-]*$")
DELEGATE_CAPABILITY = "delegation:delegate"
DEFAULT_MAX_CHAIN_DEPTH = 8
PAYLOAD_DOMAIN_PREFIX = b"DELEGATE-X:v1:delegation:"


@dataclass
class Agent:
    agent_id: str
    controller: str
    display_name: str


@dataclass
class Delegation:
    delegation_id: str
    issuer: str
    subject: str
    capabilities: List[str]
    issued_at: int
    expires_at: int
    parent_id: Optional[str]
    key_id: str
    signature: str


class AuthorizationError(Exception):
    """Raised when an identity, delegation or requested action is unauthorized."""


class InvalidRequestError(AuthorizationError):
    """Raised when request parameters or capability syntax are invalid."""


class ResourceNotFoundError(AuthorizationError):
    """Raised when a referenced agent, key or delegation does not exist."""


class ConflictError(AuthorizationError):
    """Raised when creating a duplicate resource or conflicting state."""


class DelegationEngine:
    def __init__(
        self,
        _deprecated_signing_key: Optional[bytes] = None,
        max_chain_depth: int = DEFAULT_MAX_CHAIN_DEPTH,
        *,
        agents: Optional[AgentRepository] = None,
        delegations: Optional[DelegationRepository] = None,
        revocations: Optional[RevocationRepository] = None,
        audit_log: Optional[AuditRepository] = None,
        keys: Optional[KeyRepository] = None,
        private_key_store: Optional[PrivateKeyStore] = None,
        crypto_provider: Optional[CryptoProvider] = None,
        transaction_manager: Optional[TransactionManager] = None,
    ):
        if max_chain_depth < 1:
            raise ValueError("max_chain_depth must be at least 1")

        self._max_chain_depth = max_chain_depth
        self._lock = threading.RLock()
        self._tx: TransactionManager = transaction_manager or NoOpTransactionManager()
        self._agent_repo: AgentRepository = agents or InMemoryAgentRepository()
        self._delegation_repo: DelegationRepository = (
            delegations or InMemoryDelegationRepository()
        )
        self._revocation_repo: RevocationRepository = (
            revocations or InMemoryRevocationRepository()
        )
        self._audit_repo: AuditRepository = audit_log or InMemoryAuditRepository()
        self._key_repo: KeyRepository = keys or InMemoryKeyRepository()
        self._private_key_store: PrivateKeyStore = (
            private_key_store or InMemoryPrivateKeyStore()
        )
        self._crypto: CryptoProvider = crypto_provider or Ed25519CryptoProvider()

    @property
    def max_chain_depth(self) -> int:
        return self._max_chain_depth

    @property
    def agents(self) -> Dict[str, Agent]:
        with self._lock:
            return {a.agent_id: a for a in self._agent_repo.list_all()}

    @property
    def delegations(self) -> Dict[str, Delegation]:
        with self._lock:
            return {d.delegation_id: d for d in self._delegation_repo.list_all()}

    @property
    def revoked(self) -> Set[str]:
        with self._lock:
            return self._revocation_repo.list_revoked()

    @property
    def audit_log(self) -> List[dict]:
        with self._lock:
            return self._audit_repo.list_all()

    def _audit(self, event: str, **details) -> None:
        self._audit_repo.append({"at": int(time.time()), "event": event, **details})

    def _provision_keypair(
        self,
        owner_type: str,
        owner_id: str,
        *,
        expires_at: Optional[int] = None,
        now: Optional[int] = None,
    ) -> PublicKeyRecord:
        created_at = int(time.time()) if now is None else now
        priv_bytes, pub_b64 = self._crypto.generate_keypair()
        record = PublicKeyRecord(
            key_id=str(uuid.uuid4()),
            owner_type=owner_type,
            owner_id=owner_id,
            algorithm=self._crypto.algorithm,
            public_key_b64=pub_b64,
            status="active",
            created_at=created_at,
            rotated_at=None,
            expires_at=expires_at,
        )
        self._key_repo.add(record)
        self._private_key_store.store_private_key(record.key_id, priv_bytes)
        self._audit(
            "key.created",
            key_id=record.key_id,
            owner_type=owner_type,
            owner_id=owner_id,
            algorithm=record.algorithm,
            public_key_b64=pub_b64,
        )
        return record

    def register_agent(
        self, agent_id: str, controller: str, display_name: str = ""
    ) -> Agent:
        clean_id = (agent_id or "").strip()
        clean_controller = (controller or "").strip()
        if not clean_id or not clean_controller:
            raise InvalidRequestError("agent_id and controller are required")
        clean_display = (display_name or "").strip() or clean_id

        with self._lock:
            with self._tx.transaction():
                if self._agent_repo.exists(clean_id):
                    raise ConflictError("agent already registered")
                agent = Agent(clean_id, clean_controller, clean_display)
                self._agent_repo.add(agent)
                now = int(time.time())
                self._provision_keypair("agent", clean_id, now=now)
                if not self._key_repo.get_active_for_owner(
                    "controller", clean_controller
                ):
                    self._provision_keypair("controller", clean_controller, now=now)
                self._audit(
                    "agent.registered", agent_id=clean_id, controller=clean_controller
                )
                return agent

    def rotate_agent_key(
        self, agent_id: str, expires_at: Optional[int] = None
    ) -> PublicKeyRecord:
        clean_id = (agent_id or "").strip()
        if not clean_id:
            raise InvalidRequestError("agent_id is required")

        with self._lock:
            with self._tx.transaction():
                if not self._agent_repo.exists(clean_id):
                    raise ResourceNotFoundError("agent not found")
                now = int(time.time())
                if expires_at is not None and expires_at <= now:
                    raise InvalidRequestError("expires_at must be in the future")
                current = self._key_repo.get_active_for_owner("agent", clean_id)
                if current:
                    self._key_repo.update_status(
                        current.key_id, "rotated", rotated_at=now
                    )
                new_key = self._provision_keypair(
                    "agent", clean_id, expires_at=expires_at, now=now
                )
                self._audit(
                    "key.rotated",
                    agent_id=clean_id,
                    previous_key_id=current.key_id if current else None,
                    new_key_id=new_key.key_id,
                )
                return new_key

    def revoke_key(self, key_id: str) -> PublicKeyRecord:
        clean_key_id = (key_id or "").strip()
        if not clean_key_id:
            raise InvalidRequestError("key_id is required")

        with self._lock:
            with self._tx.transaction():
                record = self._key_repo.get(clean_key_id)
                if not record:
                    raise ResourceNotFoundError("key not found")
                if record.status != "revoked":
                    updated = self._key_repo.update_status(clean_key_id, "revoked")
                    assert updated is not None
                    record = updated
                    self._audit(
                        "key.revoked",
                        key_id=clean_key_id,
                        owner_type=record.owner_type,
                        owner_id=record.owner_id,
                    )
                return record

    def list_agent_keys(self, agent_id: str) -> List[PublicKeyRecord]:
        clean_id = (agent_id or "").strip()
        if not clean_id:
            raise InvalidRequestError("agent_id is required")
        with self._lock:
            with self._tx.transaction():
                if not self._agent_repo.exists(clean_id):
                    raise ResourceNotFoundError("agent not found")
                return self._key_repo.list_for_owner("agent", clean_id)

    def list_agents(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[Agent]:
        with self._lock:
            return self._agent_repo.list_all(limit=limit, offset=offset)

    @staticmethod
    def _payload(d: Delegation) -> bytes:
        canonical = {
            "delegation_id": d.delegation_id,
            "issuer": d.issuer,
            "subject": d.subject,
            "capabilities": sorted(d.capabilities),
            "issued_at": d.issued_at,
            "expires_at": d.expires_at,
            "parent_id": d.parent_id,
            "key_id": d.key_id,
        }
        encoded = json.dumps(
            canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return PAYLOAD_DOMAIN_PREFIX + encoded

    def _sign_delegation(self, d: Delegation, key_id: str) -> str:
        priv_bytes = self._private_key_store.get_private_key(key_id)
        if not priv_bytes:
            raise AuthorizationError("signing private key unavailable")
        return self._crypto.sign(priv_bytes, self._payload(d))

    def _verify_delegation_signature(
        self, d: Delegation, check_time: int
    ) -> None:
        key = self._key_repo.get(d.key_id)
        if not key:
            raise AuthorizationError("unknown signing key")
        if key.owner_type != "agent" or key.owner_id != d.issuer:
            raise AuthorizationError("signing key does not belong to issuer")
        if key.status == "revoked":
            raise AuthorizationError("signing key revoked")
        if key.status not in {"active", "rotated"}:
            raise AuthorizationError("signing key inactive")
        if key.expires_at is not None and check_time >= key.expires_at:
            raise AuthorizationError("signing key expired")
        if not self._crypto.verify(key.public_key_b64, self._payload(d), d.signature):
            raise AuthorizationError("delegation signature invalid")

    @staticmethod
    def _validate_capabilities(capabilities: List[str]) -> List[str]:
        if not isinstance(capabilities, list):
            raise InvalidRequestError("capabilities must be a list")
        cleaned = sorted(
            set(c.strip() for c in capabilities if isinstance(c, str) and c.strip())
        )
        if not cleaned or len(cleaned) != len(
            set(c.strip() for c in capabilities if isinstance(c, str))
        ):
            raise InvalidRequestError("at least one non-empty capability is required")
        if any(not CAPABILITY_RE.fullmatch(c) for c in cleaned):
            raise InvalidRequestError(
                "capabilities must use exact namespace:action format; wildcards are not allowed"
            )
        return cleaned

    def issue_delegation(
        self,
        issuer: str,
        subject: str,
        capabilities: List[str],
        ttl_seconds: int = 3600,
        parent_id: Optional[str] = None,
        controller_approval: Optional[str] = None,
    ) -> Delegation:
        clean_issuer = (issuer or "").strip()
        clean_subject = (subject or "").strip()
        clean_parent_id = (parent_id or "").strip() or None
        clean_approval = (
            controller_approval.strip() if isinstance(controller_approval, str) else None
        )

        with self._lock:
            try:
                with self._tx.transaction():
                    if not clean_issuer or not clean_subject:
                        raise InvalidRequestError("issuer and subject are required")
                    issuer_agent = self._agent_repo.get(clean_issuer)
                    subject_agent = self._agent_repo.get(clean_subject)
                    if not issuer_agent or not subject_agent:
                        raise ResourceNotFoundError(
                            "issuer and subject must be registered agents"
                        )
                    if clean_issuer == clean_subject:
                        raise InvalidRequestError("an agent cannot delegate to itself")
                    if (
                        isinstance(ttl_seconds, bool)
                        or not isinstance(ttl_seconds, int)
                        or ttl_seconds <= 0
                        or ttl_seconds > 86400
                    ):
                        raise InvalidRequestError(
                            "ttl_seconds must be between 1 and 86400"
                        )
                    scopes = self._validate_capabilities(capabilities)
                    now = int(time.time())

                    active_key = self._key_repo.get_active_for_owner(
                        "agent", clean_issuer
                    )
                    if not active_key or active_key.status != "active":
                        raise AuthorizationError("issuer has no active signing key")
                    if active_key.expires_at is not None and now >= active_key.expires_at:
                        raise AuthorizationError("issuer active signing key expired")

                    if clean_parent_id:
                        parent, parent_depth = self._validate_chain(
                            clean_parent_id, now=now
                        )
                        if parent_depth >= self._max_chain_depth:
                            raise InvalidRequestError(
                                f"delegation chain exceeds maximum depth of {self._max_chain_depth}"
                            )
                        if parent.subject != clean_issuer:
                            raise AuthorizationError(
                                "issuer is not the parent delegation's subject"
                            )
                        if DELEGATE_CAPABILITY not in parent.capabilities:
                            raise AuthorizationError(
                                "parent delegation does not grant delegation:delegate"
                            )
                        if not set(scopes).issubset(set(parent.capabilities)):
                            raise AuthorizationError("delegation exceeds parent capabilities")
                        expires = min(now + ttl_seconds, parent.expires_at)
                    else:
                        # Root authority must be explicitly approved by the registered controller.
                        expected_controller = issuer_agent.controller
                        if not clean_approval or not hmac.compare_digest(
                            clean_approval, expected_controller
                        ):
                            raise AuthorizationError(
                                "valid controller approval is required for root delegation"
                            )
                        expires = now + ttl_seconds

                    d = Delegation(
                        delegation_id=str(uuid.uuid4()),
                        issuer=clean_issuer,
                        subject=clean_subject,
                        capabilities=scopes,
                        issued_at=now,
                        expires_at=expires,
                        parent_id=clean_parent_id,
                        key_id=active_key.key_id,
                        signature="",
                    )
                    d.signature = self._sign_delegation(d, active_key.key_id)
                    self._delegation_repo.add(d)
                    self._audit(
                        "delegation.issued",
                        delegation_id=d.delegation_id,
                        issuer=clean_issuer,
                        subject=clean_subject,
                        parent_id=clean_parent_id,
                        key_id=active_key.key_id,
                        capabilities=scopes,
                        expires_at=expires,
                    )
                    return d
            except AuthorizationError as exc:
                with self._tx.transaction():
                    self._audit(
                        "delegation.denied",
                        issuer=clean_issuer or issuer,
                        subject=clean_subject or subject,
                        parent_id=clean_parent_id,
                        reason=str(exc),
                    )
                raise

    def _validate_chain(
        self, delegation_id: str, now: Optional[int] = None
    ) -> Tuple[Delegation, int]:
        check_time = int(time.time()) if now is None else now
        visited: Set[str] = set()
        current_id: Optional[str] = delegation_id
        leaf: Optional[Delegation] = None
        child: Optional[Delegation] = None
        depth = 0

        while current_id is not None:
            if current_id in visited:
                raise AuthorizationError("delegation cycle detected")
            visited.add(current_id)
            depth += 1
            if depth > self._max_chain_depth:
                raise InvalidRequestError(
                    f"delegation chain exceeds maximum depth of {self._max_chain_depth}"
                )

            current = self._delegation_repo.get(current_id)
            if not current:
                raise ResourceNotFoundError("delegation not found")
            if self._revocation_repo.is_revoked(current_id):
                raise AuthorizationError("delegation revoked")
            if check_time >= current.expires_at:
                raise AuthorizationError("delegation expired")
            self._verify_delegation_signature(current, check_time)
            if not self._agent_repo.exists(current.issuer) or not self._agent_repo.exists(
                current.subject
            ):
                raise AuthorizationError("delegation references unknown agent")

            if child is not None:
                if current.subject != child.issuer:
                    raise AuthorizationError("broken delegation chain")
                if DELEGATE_CAPABILITY not in current.capabilities:
                    raise AuthorizationError("parent does not permit further delegation")
                if not set(child.capabilities).issubset(set(current.capabilities)):
                    raise AuthorizationError("scope attenuation violated")
                if child.expires_at > current.expires_at:
                    raise AuthorizationError("child outlives parent")

            if leaf is None:
                leaf = current
            child = current
            current_id = current.parent_id

        assert leaf is not None
        return leaf, depth

    def _get_valid_delegation(self, delegation_id: str) -> Delegation:
        leaf, _ = self._validate_chain(delegation_id)
        return leaf

    def authorize(self, delegation_id: str, acting_agent: str, capability: str) -> dict:
        clean_delegation_id = (delegation_id or "").strip()
        clean_agent = (acting_agent or "").strip()
        clean_capability = (capability or "").strip()

        with self._lock:
            try:
                with self._tx.transaction():
                    if not clean_delegation_id or not clean_agent:
                        raise InvalidRequestError(
                            "delegation_id and acting_agent are required"
                        )
                    if not CAPABILITY_RE.fullmatch(clean_capability):
                        raise InvalidRequestError(
                            "requested capability must use exact namespace:action format"
                        )

                    d = self._get_valid_delegation(clean_delegation_id)
                    if d.subject != clean_agent:
                        raise AuthorizationError(
                            "delegation subject does not match acting agent"
                        )
                    if clean_capability not in d.capabilities:
                        raise AuthorizationError("capability not granted")

                    result = {
                        "allowed": True,
                        "delegation_id": d.delegation_id,
                        "acting_agent": clean_agent,
                        "capability": clean_capability,
                        "expires_at": d.expires_at,
                        "chain_valid": True,
                        "reason": "valid signature, delegation chain, scope, expiry and revocation status",
                    }
                    self._audit(
                        "authorization.allowed",
                        delegation_id=clean_delegation_id,
                        acting_agent=clean_agent,
                        capability=clean_capability,
                    )
                    return result
            except AuthorizationError as exc:
                with self._tx.transaction():
                    self._audit(
                        "authorization.denied",
                        delegation_id=clean_delegation_id or delegation_id,
                        acting_agent=clean_agent or acting_agent,
                        capability=clean_capability or capability,
                        reason=str(exc),
                    )
                raise

    def revoke(self, delegation_id: str, revoker: str) -> list:
        clean_delegation_id = (delegation_id or "").strip()
        clean_revoker = (revoker or "").strip()

        with self._lock:
            try:
                with self._tx.transaction():
                    if not clean_delegation_id or not clean_revoker:
                        raise InvalidRequestError(
                            "delegation_id and revoker are required"
                        )

                    d = self._delegation_repo.get(clean_delegation_id)
                    if not d:
                        raise ResourceNotFoundError("delegation not found")
                    issuer = self._agent_repo.get(d.issuer)
                    if not issuer or clean_revoker not in {d.issuer, issuer.controller}:
                        raise AuthorizationError(
                            "only the issuing agent or its controller may revoke this delegation"
                        )

                    all_delegations = self._delegation_repo.list_all()
                    to_revoke = {clean_delegation_id}
                    changed = True
                    while changed:
                        changed = False
                        for item in all_delegations:
                            if (
                                item.parent_id in to_revoke
                                and item.delegation_id not in to_revoke
                            ):
                                to_revoke.add(item.delegation_id)
                                changed = True

                    newly_revoked = self._revocation_repo.revoke_many(
                        to_revoke, revoker=clean_revoker
                    )
                    if newly_revoked:
                        self._audit(
                            "delegation.revoked",
                            delegation_id=clean_delegation_id,
                            revoker=clean_revoker,
                            affected=newly_revoked,
                        )
                    return newly_revoked
            except AuthorizationError as exc:
                with self._tx.transaction():
                    self._audit(
                        "revocation.denied",
                        delegation_id=clean_delegation_id or delegation_id,
                        revoker=clean_revoker or revoker,
                        reason=str(exc),
                    )
                raise

    def list_delegations(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> list:
        with self._lock:
            with self._tx.transaction():
                revoked_ids = self._revocation_repo.list_revoked()
                return [
                    asdict(d) | {"revoked": d.delegation_id in revoked_ids}
                    for d in self._delegation_repo.list_all(limit=limit, offset=offset)
                ]

    def list_audit_log(
        self, limit: Optional[int] = None, offset: int = 0
    ) -> List[dict]:
        with self._lock:
            with self._tx.transaction():
                return self._audit_repo.list_all(limit=limit, offset=offset)
