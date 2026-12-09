from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Protocol, Tuple

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from delegate_x.auth import AuthenticatedPrincipal
from delegate_x.credentials import CredentialError, CredentialService, jcs_canonicalize
from delegate_x.engine import (
    AuthorizationError,
    ConflictError,
    DelegationEngine,
    InvalidRequestError,
    ResourceNotFoundError,
)
from delegate_x.models import (
    ApprovalDecisionModel,
    ApprovalRequestModel,
    PolicyEvaluationModel,
    PolicyModel,
)
from delegate_x.repositories import (
    AuditRepository,
    NoOpTransactionManager,
    SQLAlchemyTransactionManager,
    TransactionManager,
)

RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
RISK_ORDER: Dict[str, int] = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
    "CRITICAL": 3,
}

APPROVAL_STATUSES = ("PENDING", "APPROVED", "REJECTED", "EXPIRED", "CANCELLED")
DECISION_OUTCOMES = ("ALLOW", "DENY", "REQUIRE_APPROVAL")

DEFAULT_APPROVAL_TTL_SECONDS = 900


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _dt_to_epoch(dt: Optional[datetime]) -> Optional[int]:
    if dt is None:
        return None
    utc_dt = _ensure_utc(dt)
    assert utc_dt is not None
    return int(utc_dt.timestamp())


def _epoch_to_dt(ts: Optional[int]) -> Optional[datetime]:
    if ts is None:
        return None
    return datetime.fromtimestamp(int(ts), tz=timezone.utc)


def compute_params_hash(parameters: Optional[Dict[str, Any]]) -> str:
    """Compute canonical SHA-256 hash of action parameters using JCS."""
    canonical = jcs_canonicalize(parameters if parameters is not None else {})
    return hashlib.sha256(canonical).hexdigest()


def _capability_matches(pattern: str, capability: str) -> bool:
    """Match a capability against an exact capability string or wildcard pattern."""
    if pattern == "*":
        return True
    if pattern.endswith(":*"):
        prefix = pattern[:-1]
        return capability.startswith(prefix)
    return pattern == capability


def classify_risk(
    capability: str,
    *,
    policy_risk_level: Optional[str] = None,
    action_constraints: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Deterministic baseline risk classification.

    Fail-safe default for unclassified capabilities is HIGH.
    If policy_risk_level or action_constraints['risk_level'] is specified,
    returns the higher (more conservative) risk level.
    """
    cap = (capability or "").strip().lower()
    baseline = "HIGH"

    critical_prefixes = ("admin:", "keys:", "policy:", "root:", "system:delete", "withdraw:")
    critical_exact = ("delegation:delegate", "delegate", "system:shutdown", "keys:rotate", "keys:revoke")
    high_prefixes = ("write:", "delete:", "execute:", "deploy:", "transfer:", "payments:", "send:")
    medium_prefixes = ("create:", "update:", "modify:", "submit:")
    low_prefixes = ("read:", "list:", "get:", "view:", "inspect:", "verify:")

    if cap in critical_exact or cap.startswith(critical_prefixes) or ":delete_all" in cap:
        baseline = "CRITICAL"
    elif cap.startswith(high_prefixes) or ":delete" in cap or ":write" in cap:
        baseline = "HIGH"
    elif cap.startswith(medium_prefixes):
        baseline = "MEDIUM"
    elif cap.startswith(low_prefixes):
        baseline = "LOW"

    effective = baseline
    if policy_risk_level and policy_risk_level in RISK_ORDER:
        if RISK_ORDER[policy_risk_level] > RISK_ORDER[effective]:
            effective = policy_risk_level

    if action_constraints:
        constraint_risk = action_constraints.get("risk_level")
        if isinstance(constraint_risk, str) and constraint_risk in RISK_ORDER:
            if RISK_ORDER[constraint_risk] > RISK_ORDER[effective]:
                effective = constraint_risk

    return effective


def _matches_resource_constraints(
    resource: str, constraints: Dict[str, Any]
) -> Tuple[bool, Optional[str]]:
    if not constraints:
        return True, None
    denied_prefixes = constraints.get("denied_prefixes") or []
    for prefix in denied_prefixes:
        if resource.startswith(str(prefix)):
            return False, f"Resource '{resource}' matches denied prefix '{prefix}'"

    allowed_prefixes = constraints.get("allowed_prefixes")
    if allowed_prefixes is not None:
        if not any(resource.startswith(str(p)) for p in allowed_prefixes):
            return False, f"Resource '{resource}' does not match any allowed prefix"

    allowed_exact = constraints.get("allowed_resources")
    if allowed_exact is not None and resource not in allowed_exact:
        return False, f"Resource '{resource}' is not in allowed_resources"

    return True, None


def _matches_action_constraints(
    action: str,
    parameters: Optional[Dict[str, Any]],
    constraints: Dict[str, Any],
) -> Tuple[bool, Optional[str]]:
    if not constraints:
        return True, None

    denied_actions = constraints.get("denied_actions") or []
    if action in denied_actions:
        return False, f"Action '{action}' is explicitly denied"

    allowed_actions = constraints.get("allowed_actions")
    if allowed_actions is not None and action not in allowed_actions:
        return False, f"Action '{action}' is not in allowed_actions"

    max_amount = constraints.get("max_amount")
    if max_amount is not None and parameters and "amount" in parameters:
        try:
            if float(parameters["amount"]) > float(max_amount):
                return (
                    False,
                    f"Parameter amount {parameters['amount']} exceeds max_amount {max_amount}",
                )
        except (TypeError, ValueError):
            return False, "Parameter 'amount' must be numeric"

    required_keys = constraints.get("required_param_keys") or []
    params = parameters or {}
    for key in required_keys:
        if key not in params:
            return False, f"Missing required parameter '{key}'"

    return True, None


@dataclass(frozen=True)
class PolicyRecord:
    policy_row_id: str
    policy_id: str
    version: int
    controller: str
    subject_agents: List[str]
    allowed_capabilities: List[str]
    denied_capabilities: List[str]
    resource_constraints: Dict[str, Any]
    action_constraints: Dict[str, Any]
    risk_level: Optional[str]
    require_human_approval: bool
    allow_agent_self_approval: bool
    valid_from: Optional[datetime]
    valid_until: Optional[datetime]
    enabled: bool
    created_at: datetime
    require_credential: bool = False


@dataclass(frozen=True)
class ApprovalRequest:
    approval_id: str
    controller: str
    agent_id: str
    delegation_id: str
    policy_id: str
    policy_version: int
    capability: str
    resource: str
    action: str
    params_hash: str
    risk_level: str
    status: str
    used: bool
    used_at: Optional[datetime]
    expires_at: datetime
    created_at: datetime


@dataclass(frozen=True)
class ApprovalDecision:
    decision_id: str
    approval_id: str
    decider_type: str
    decider_id: str
    decision: str
    reason: Optional[str]
    decided_at: datetime


@dataclass(frozen=True)
class PolicyEvaluation:
    evaluation_id: str
    agent_id: str
    delegation_id: str
    capability: str
    resource: str
    action: str
    params_hash: str
    policy_id: Optional[str]
    policy_version: Optional[int]
    risk_level: str
    decision: str
    reason_code: str
    approval_id: Optional[str]
    evidence: Dict[str, Any]
    evaluated_at: datetime


class PolicyRepository(Protocol):
    def save(self, policy: PolicyRecord) -> None: ...
    def get_version(
        self, controller: str, policy_id: str, version: int
    ) -> Optional[PolicyRecord]: ...
    def get_latest_version_number(self, controller: str, policy_id: str) -> int: ...
    def list_policies(
        self,
        *,
        controller: Optional[str] = None,
        policy_id: Optional[str] = None,
        enabled_only: bool = False,
    ) -> List[PolicyRecord]: ...


class ApprovalRepository(Protocol):
    def create_request(self, request: ApprovalRequest) -> None: ...
    def get_request(self, approval_id: str) -> Optional[ApprovalRequest]: ...
    def list_pending(
        self, *, controller: Optional[str] = None, agent_id: Optional[str] = None
    ) -> List[ApprovalRequest]: ...
    def transition_status_atomic(
        self, approval_id: str, expected_status: str, new_status: str
    ) -> bool: ...
    def consume_approved_atomic(
        self, approval_id: str, used_at: datetime
    ) -> bool: ...
    def save_decision(self, decision: ApprovalDecision) -> None: ...
    def list_decisions(self, approval_id: str) -> List[ApprovalDecision]: ...


class PolicyEvaluationRepository(Protocol):
    def append(self, evaluation: PolicyEvaluation) -> None: ...
    def list_evaluations(
        self,
        *,
        agent_id: Optional[str] = None,
        delegation_id: Optional[str] = None,
        decision: Optional[str] = None,
    ) -> List[PolicyEvaluation]: ...


class InMemoryPolicyRepository:
    def __init__(self) -> None:
        self._policies: Dict[Tuple[str, str, int], PolicyRecord] = {}

    def save(self, policy: PolicyRecord) -> None:
        key = (policy.controller, policy.policy_id, policy.version)
        if key in self._policies:
            raise ConflictError(
                f"Policy '{policy.policy_id}' version {policy.version} already exists"
            )
        self._policies[key] = policy

    def get_version(
        self, controller: str, policy_id: str, version: int
    ) -> Optional[PolicyRecord]:
        return self._policies.get((controller, policy_id, version))

    def get_latest_version_number(self, controller: str, policy_id: str) -> int:
        versions = [
            p.version
            for (c, pid, _), p in self._policies.items()
            if c == controller and pid == policy_id
        ]
        return max(versions) if versions else 0

    def list_policies(
        self,
        *,
        controller: Optional[str] = None,
        policy_id: Optional[str] = None,
        enabled_only: bool = False,
    ) -> List[PolicyRecord]:
        rows = list(self._policies.values())
        if controller is not None:
            rows = [r for r in rows if r.controller == controller]
        if policy_id is not None:
            rows = [r for r in rows if r.policy_id == policy_id]
        if enabled_only:
            rows = [r for r in rows if r.enabled]
        rows.sort(key=lambda r: (r.controller, r.policy_id, r.version))
        return rows


class InMemoryApprovalRepository:
    def __init__(self) -> None:
        self._requests: Dict[str, ApprovalRequest] = {}
        self._decisions: Dict[str, List[ApprovalDecision]] = {}

    def create_request(self, request: ApprovalRequest) -> None:
        if request.approval_id in self._requests:
            raise ConflictError(f"Approval '{request.approval_id}' already exists")
        self._requests[request.approval_id] = request

    def get_request(self, approval_id: str) -> Optional[ApprovalRequest]:
        return self._requests.get(approval_id)

    def list_pending(
        self, *, controller: Optional[str] = None, agent_id: Optional[str] = None
    ) -> List[ApprovalRequest]:
        rows = [r for r in self._requests.values() if r.status == "PENDING"]
        if controller is not None:
            rows = [r for r in rows if r.controller == controller]
        if agent_id is not None:
            rows = [r for r in rows if r.agent_id == agent_id]
        rows.sort(key=lambda r: r.created_at)
        return rows

    def transition_status_atomic(
        self, approval_id: str, expected_status: str, new_status: str
    ) -> bool:
        req = self._requests.get(approval_id)
        if req is None or req.status != expected_status:
            return False
        self._requests[approval_id] = ApprovalRequest(
            approval_id=req.approval_id,
            controller=req.controller,
            agent_id=req.agent_id,
            delegation_id=req.delegation_id,
            policy_id=req.policy_id,
            policy_version=req.policy_version,
            capability=req.capability,
            resource=req.resource,
            action=req.action,
            params_hash=req.params_hash,
            risk_level=req.risk_level,
            status=new_status,
            used=req.used,
            used_at=req.used_at,
            expires_at=req.expires_at,
            created_at=req.created_at,
        )
        return True

    def consume_approved_atomic(self, approval_id: str, used_at: datetime) -> bool:
        req = self._requests.get(approval_id)
        if req is None or req.status != "APPROVED" or req.used:
            return False
        self._requests[approval_id] = ApprovalRequest(
            approval_id=req.approval_id,
            controller=req.controller,
            agent_id=req.agent_id,
            delegation_id=req.delegation_id,
            policy_id=req.policy_id,
            policy_version=req.policy_version,
            capability=req.capability,
            resource=req.resource,
            action=req.action,
            params_hash=req.params_hash,
            risk_level=req.risk_level,
            status=req.status,
            used=True,
            used_at=used_at,
            expires_at=req.expires_at,
            created_at=req.created_at,
        )
        return True

    def save_decision(self, decision: ApprovalDecision) -> None:
        self._decisions.setdefault(decision.approval_id, []).append(decision)

    def list_decisions(self, approval_id: str) -> List[ApprovalDecision]:
        return list(self._decisions.get(approval_id, []))


class InMemoryPolicyEvaluationRepository:
    def __init__(self) -> None:
        self._items: List[PolicyEvaluation] = []

    def append(self, evaluation: PolicyEvaluation) -> None:
        self._items.append(evaluation)

    def list_evaluations(
        self,
        *,
        agent_id: Optional[str] = None,
        delegation_id: Optional[str] = None,
        decision: Optional[str] = None,
    ) -> List[PolicyEvaluation]:
        rows = list(self._items)
        if agent_id is not None:
            rows = [r for r in rows if r.agent_id == agent_id]
        if delegation_id is not None:
            rows = [r for r in rows if r.delegation_id == delegation_id]
        if decision is not None:
            rows = [r for r in rows if r.decision == decision]
        return rows


def _model_to_policy(row: PolicyModel) -> PolicyRecord:
    return PolicyRecord(
        policy_row_id=row.policy_row_id,
        policy_id=row.policy_id,
        version=row.version,
        controller=row.controller,
        subject_agents=list(row.subject_agents_json),
        allowed_capabilities=list(row.allowed_capabilities_json),
        denied_capabilities=list(row.denied_capabilities_json),
        resource_constraints=dict(row.resource_constraints_json),
        action_constraints=dict(row.action_constraints_json),
        risk_level=None if row.risk_level in ("", "AUTO") else row.risk_level,
        require_human_approval=row.require_human_approval,
        allow_agent_self_approval=row.allow_agent_self_approval,
        require_credential=bool(getattr(row, "require_credential", False)),
        valid_from=None if row.valid_from == 0 else _epoch_to_dt(row.valid_from),
        valid_until=_epoch_to_dt(row.valid_until),
        enabled=row.enabled,
        created_at=_epoch_to_dt(row.created_at) or _utcnow(),
    )


def _model_to_approval(row: ApprovalRequestModel) -> ApprovalRequest:
    return ApprovalRequest(
        approval_id=row.approval_id,
        controller=row.controller,
        agent_id=row.agent_id,
        delegation_id=row.delegation_id,
        policy_id=row.policy_id,
        policy_version=row.policy_version,
        capability=row.capability,
        resource=row.resource,
        action=row.action,
        params_hash=row.params_hash,
        risk_level=row.risk_level,
        status=row.status,
        used=row.used,
        used_at=_epoch_to_dt(row.used_at),
        expires_at=_epoch_to_dt(row.expires_at) or _utcnow(),
        created_at=_epoch_to_dt(row.created_at) or _utcnow(),
    )


def _model_to_decision(row: ApprovalDecisionModel) -> ApprovalDecision:
    return ApprovalDecision(
        decision_id=row.decision_id,
        approval_id=row.approval_id,
        decider_type=row.decider_type,
        decider_id=row.decider_id,
        decision=row.decision,
        reason=row.reason or None,
        decided_at=_epoch_to_dt(row.decided_at) or _utcnow(),
    )


def _model_to_evaluation(row: PolicyEvaluationModel) -> PolicyEvaluation:
    return PolicyEvaluation(
        evaluation_id=row.evaluation_id,
        agent_id=row.agent_id,
        delegation_id=row.delegation_id,
        capability=row.capability,
        resource=row.resource,
        action=row.action,
        params_hash=row.params_hash,
        policy_id=row.policy_id,
        policy_version=row.policy_version,
        risk_level=row.risk_level,
        decision=row.decision,
        reason_code=row.reason_code,
        approval_id=row.approval_id,
        evidence=dict(row.evidence_json),
        evaluated_at=_epoch_to_dt(row.evaluated_at) or _utcnow(),
    )


class SQLAlchemyPolicyRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    def save(self, policy: PolicyRecord) -> None:
        with self._tx.session_scope() as session:
            model = PolicyModel(
                policy_row_id=policy.policy_row_id,
                policy_id=policy.policy_id,
                version=policy.version,
                controller=policy.controller,
                subject_agents_json=list(policy.subject_agents),
                allowed_capabilities_json=list(policy.allowed_capabilities),
                denied_capabilities_json=list(policy.denied_capabilities),
                resource_constraints_json=dict(policy.resource_constraints),
                action_constraints_json=dict(policy.action_constraints),
                risk_level=policy.risk_level or "AUTO",
                require_human_approval=policy.require_human_approval,
                allow_agent_self_approval=policy.allow_agent_self_approval,
                require_credential=policy.require_credential,
                valid_from=_dt_to_epoch(policy.valid_from) or 0,
                valid_until=_dt_to_epoch(policy.valid_until),
                enabled=policy.enabled,
                created_at=_dt_to_epoch(policy.created_at) or 0,
            )
            session.add(model)
            try:
                session.flush()
            except IntegrityError as exc:
                raise ConflictError(
                    f"Policy '{policy.policy_id}' version {policy.version} already exists"
                ) from exc

    def get_version(
        self, controller: str, policy_id: str, version: int
    ) -> Optional[PolicyRecord]:
        with self._tx.session_scope() as session:
            stmt = select(PolicyModel).where(
                PolicyModel.controller == controller,
                PolicyModel.policy_id == policy_id,
                PolicyModel.version == version,
            )
            row = session.scalar(stmt)
            return _model_to_policy(row) if row is not None else None

    def get_latest_version_number(self, controller: str, policy_id: str) -> int:
        with self._tx.session_scope() as session:
            stmt = (
                select(PolicyModel.version)
                .where(
                    PolicyModel.controller == controller,
                    PolicyModel.policy_id == policy_id,
                )
                .order_by(PolicyModel.version.desc())
                .limit(1)
            )
            val = session.scalar(stmt)
            return int(val) if val is not None else 0

    def list_policies(
        self,
        *,
        controller: Optional[str] = None,
        policy_id: Optional[str] = None,
        enabled_only: bool = False,
    ) -> List[PolicyRecord]:
        with self._tx.session_scope() as session:
            stmt = select(PolicyModel)
            if controller is not None:
                stmt = stmt.where(PolicyModel.controller == controller)
            if policy_id is not None:
                stmt = stmt.where(PolicyModel.policy_id == policy_id)
            if enabled_only:
                stmt = stmt.where(PolicyModel.enabled.is_(True))
            stmt = stmt.order_by(
                PolicyModel.controller.asc(),
                PolicyModel.policy_id.asc(),
                PolicyModel.version.asc(),
            )
            return [_model_to_policy(row) for row in session.scalars(stmt).all()]


class SQLAlchemyApprovalRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    def create_request(self, request: ApprovalRequest) -> None:
        with self._tx.session_scope() as session:
            model = ApprovalRequestModel(
                approval_id=request.approval_id,
                controller=request.controller,
                agent_id=request.agent_id,
                delegation_id=request.delegation_id,
                policy_id=request.policy_id,
                policy_version=request.policy_version,
                capability=request.capability,
                resource=request.resource,
                action=request.action,
                params_hash=request.params_hash,
                risk_level=request.risk_level,
                status=request.status,
                used=request.used,
                used_at=_dt_to_epoch(request.used_at),
                expires_at=_dt_to_epoch(request.expires_at) or 0,
                created_at=_dt_to_epoch(request.created_at) or 0,
            )
            session.add(model)
            try:
                session.flush()
            except IntegrityError as exc:
                raise ConflictError(
                    f"Approval '{request.approval_id}' already exists"
                ) from exc

    def get_request(self, approval_id: str) -> Optional[ApprovalRequest]:
        with self._tx.session_scope() as session:
            row = session.get(ApprovalRequestModel, approval_id)
            return _model_to_approval(row) if row is not None else None

    def list_pending(
        self, *, controller: Optional[str] = None, agent_id: Optional[str] = None
    ) -> List[ApprovalRequest]:
        with self._tx.session_scope() as session:
            stmt = select(ApprovalRequestModel).where(
                ApprovalRequestModel.status == "PENDING"
            )
            if controller is not None:
                stmt = stmt.where(ApprovalRequestModel.controller == controller)
            if agent_id is not None:
                stmt = stmt.where(ApprovalRequestModel.agent_id == agent_id)
            stmt = stmt.order_by(ApprovalRequestModel.created_at.asc())
            return [_model_to_approval(r) for r in session.scalars(stmt).all()]

    def transition_status_atomic(
        self, approval_id: str, expected_status: str, new_status: str
    ) -> bool:
        with self._tx.session_scope() as session:
            stmt = (
                update(ApprovalRequestModel)
                .where(
                    ApprovalRequestModel.approval_id == approval_id,
                    ApprovalRequestModel.status == expected_status,
                )
                .values(status=new_status)
            )
            result = session.execute(stmt)
            return bool(result.rowcount and result.rowcount > 0)

    def consume_approved_atomic(self, approval_id: str, used_at: datetime) -> bool:
        with self._tx.session_scope() as session:
            stmt = (
                update(ApprovalRequestModel)
                .where(
                    ApprovalRequestModel.approval_id == approval_id,
                    ApprovalRequestModel.status == "APPROVED",
                    ApprovalRequestModel.used.is_(False),
                )
                .values(used=True, used_at=_dt_to_epoch(used_at))
            )
            result = session.execute(stmt)
            return bool(result.rowcount and result.rowcount > 0)

    def save_decision(self, decision: ApprovalDecision) -> None:
        with self._tx.session_scope() as session:
            session.add(
                ApprovalDecisionModel(
                    decision_id=decision.decision_id,
                    approval_id=decision.approval_id,
                    decider_type=decision.decider_type,
                    decider_id=decision.decider_id,
                    decision=decision.decision,
                    reason=decision.reason or "",
                    decided_at=_dt_to_epoch(decision.decided_at) or 0,
                )
            )

    def list_decisions(self, approval_id: str) -> List[ApprovalDecision]:
        with self._tx.session_scope() as session:
            stmt = (
                select(ApprovalDecisionModel)
                .where(ApprovalDecisionModel.approval_id == approval_id)
                .order_by(ApprovalDecisionModel.decided_at.asc())
            )
            return [_model_to_decision(r) for r in session.scalars(stmt).all()]


class SQLAlchemyPolicyEvaluationRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    def append(self, evaluation: PolicyEvaluation) -> None:
        with self._tx.session_scope() as session:
            session.add(
                PolicyEvaluationModel(
                    evaluation_id=evaluation.evaluation_id,
                    agent_id=evaluation.agent_id,
                    delegation_id=evaluation.delegation_id,
                    capability=evaluation.capability,
                    resource=evaluation.resource,
                    action=evaluation.action,
                    params_hash=evaluation.params_hash,
                    policy_id=evaluation.policy_id,
                    policy_version=evaluation.policy_version,
                    risk_level=evaluation.risk_level,
                    decision=evaluation.decision,
                    reason_code=evaluation.reason_code,
                    approval_id=evaluation.approval_id,
                    evidence_json=dict(evaluation.evidence),
                    evaluated_at=_dt_to_epoch(evaluation.evaluated_at) or 0,
                )
            )

    def list_evaluations(
        self,
        *,
        agent_id: Optional[str] = None,
        delegation_id: Optional[str] = None,
        decision: Optional[str] = None,
    ) -> List[PolicyEvaluation]:
        with self._tx.session_scope() as session:
            stmt = select(PolicyEvaluationModel)
            if agent_id is not None:
                stmt = stmt.where(PolicyEvaluationModel.agent_id == agent_id)
            if delegation_id is not None:
                stmt = stmt.where(
                    PolicyEvaluationModel.delegation_id == delegation_id
                )
            if decision is not None:
                stmt = stmt.where(PolicyEvaluationModel.decision == decision)
            stmt = stmt.order_by(PolicyEvaluationModel.evaluated_at.asc())
            return [_model_to_evaluation(r) for r in session.scalars(stmt).all()]


def build_policy_repositories(
    tx: Optional[TransactionManager] = None,
) -> Tuple[
    PolicyRepository,
    ApprovalRepository,
    PolicyEvaluationRepository,
]:
    if isinstance(tx, SQLAlchemyTransactionManager):
        return (
            SQLAlchemyPolicyRepository(tx),
            SQLAlchemyApprovalRepository(tx),
            SQLAlchemyPolicyEvaluationRepository(tx),
        )
    return (
        InMemoryPolicyRepository(),
        InMemoryApprovalRepository(),
        InMemoryPolicyEvaluationRepository(),
    )


class PolicyEngine:
    """
    Deterministic Policy Engine and Human-in-the-Loop (HITL) Approval Controller.

    All authorization decisions are strictly deterministic and deny-by-default.
    No LLM may make or override authorization decisions, and approved requests
    never bypass delegation or credential verification and never auto-execute.
    """

    def __init__(
        self,
        *,
        delegation_engine: DelegationEngine,
        credential_service: CredentialService,
        policy_repo: Optional[PolicyRepository] = None,
        approval_repo: Optional[ApprovalRepository] = None,
        evaluation_repo: Optional[PolicyEvaluationRepository] = None,
        audit_repo: Optional[AuditRepository] = None,
        tx: Optional[TransactionManager] = None,
        approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
    ) -> None:
        self._engine = delegation_engine
        self._credential_service = credential_service
        self._tx = tx or getattr(delegation_engine, "_tx", None) or NoOpTransactionManager()
        if policy_repo is not None and approval_repo is not None and evaluation_repo is not None:
            self._policy_repo = policy_repo
            self._approval_repo = approval_repo
            self._evaluation_repo = evaluation_repo
        else:
            p_repo, a_repo, e_repo = build_policy_repositories(self._tx)
            self._policy_repo = policy_repo or p_repo
            self._approval_repo = approval_repo or a_repo
            self._evaluation_repo = evaluation_repo or e_repo
        self._audit_repo = audit_repo or getattr(delegation_engine, "_audit_repo", None)
        self._approval_ttl_seconds = approval_ttl_seconds

    def _audit(self, event: str, payload: Dict[str, Any]) -> None:
        if self._audit_repo is None:
            return
        self._audit_repo.append(
            {
                "event": event,
                "timestamp": _utcnow().isoformat(),
                **payload,
            }
        )

    def create_policy_version(
        self,
        principal: AuthenticatedPrincipal,
        *,
        policy_id: str,
        controller: str,
        subject_agents: List[str],
        allowed_capabilities: List[str],
        denied_capabilities: Optional[List[str]] = None,
        resource_constraints: Optional[Dict[str, Any]] = None,
        action_constraints: Optional[Dict[str, Any]] = None,
        risk_level: Optional[str] = None,
        require_human_approval: bool = False,
        allow_agent_self_approval: bool = False,
        require_credential: bool = False,
        valid_from: Optional[datetime] = None,
        valid_until: Optional[datetime] = None,
        enabled: bool = True,
    ) -> PolicyRecord:
        if principal.owner_type != "controller" or principal.owner_id != controller:
            raise AuthorizationError(
                "Only the owning controller may create or update a policy"
            )
        pid = (policy_id or "").strip()
        if not pid:
            raise InvalidRequestError("policy_id must be non-empty")
        if not subject_agents:
            raise InvalidRequestError("subject_agents must be non-empty")
        if risk_level is not None and risk_level not in RISK_LEVELS:
            raise InvalidRequestError(f"risk_level must be one of {RISK_LEVELS}")

        vf = _ensure_utc(valid_from)
        vu = _ensure_utc(valid_until)
        if vf is not None and vu is not None and vf >= vu:
            raise InvalidRequestError("valid_from must be earlier than valid_until")

        with self._tx.transaction():
            next_version = self._policy_repo.get_latest_version_number(controller, pid) + 1
            record = PolicyRecord(
                policy_row_id=str(uuid.uuid4()),
                policy_id=pid,
                version=next_version,
                controller=controller,
                subject_agents=list(subject_agents),
                allowed_capabilities=list(allowed_capabilities),
                denied_capabilities=list(denied_capabilities or []),
                resource_constraints=dict(resource_constraints or {}),
                action_constraints=dict(action_constraints or {}),
                risk_level=risk_level,
                require_human_approval=bool(require_human_approval),
                allow_agent_self_approval=bool(allow_agent_self_approval),
                require_credential=bool(require_credential),
                valid_from=vf,
                valid_until=vu,
                enabled=bool(enabled),
                created_at=_utcnow(),
            )
            self._policy_repo.save(record)
            self._audit(
                "POLICY_CREATED",
                {
                    "policy_id": record.policy_id,
                    "version": record.version,
                    "controller": record.controller,
                    "enabled": record.enabled,
                    "principal_key_id": principal.key_id,
                },
            )
        return record

    def list_policies(
        self,
        principal: AuthenticatedPrincipal,
        *,
        controller: Optional[str] = None,
        policy_id: Optional[str] = None,
        enabled_only: bool = False,
    ) -> List[PolicyRecord]:
        if principal.owner_type == "controller":
            if controller is not None and controller != principal.owner_id:
                raise AuthorizationError("Cannot list policies for another controller")
            target_controller = principal.owner_id
            policies = self._policy_repo.list_policies(
                controller=target_controller,
                policy_id=policy_id,
                enabled_only=enabled_only,
            )
            return policies
        if principal.owner_type == "agent":
            agent = self._engine._agent_repo.get(principal.owner_id)
            if agent is None:
                raise ResourceNotFoundError(f"Agent '{principal.owner_id}' not found")
            if controller is not None and controller != agent.controller:
                raise AuthorizationError("Cannot list policies for another controller")
            policies = self._policy_repo.list_policies(
                controller=agent.controller,
                policy_id=policy_id,
                enabled_only=enabled_only,
            )
            return [
                p
                for p in policies
                if "*" in p.subject_agents or principal.owner_id in p.subject_agents
            ]
        raise AuthorizationError("Unsupported principal type")

    def _active_latest_policies(
        self, controller: str, agent_id: str, now: datetime
    ) -> List[PolicyRecord]:
        all_rows = self._policy_repo.list_policies(controller=controller)
        latest_by_id: Dict[str, PolicyRecord] = {}
        for row in all_rows:
            prev = latest_by_id.get(row.policy_id)
            if prev is None or row.version > prev.version:
                latest_by_id[row.policy_id] = row

        matching: List[PolicyRecord] = []
        for p in latest_by_id.values():
            if not p.enabled:
                continue
            if p.valid_from is not None and now < p.valid_from:
                continue
            if p.valid_until is not None and now >= p.valid_until:
                continue
            if "*" not in p.subject_agents and agent_id not in p.subject_agents:
                continue
            matching.append(p)

        matching.sort(key=lambda r: (r.policy_id, r.version))
        return matching

    def _invalidate_approval_for_policy_change(
        self, req: ApprovalRequest, now: datetime
    ) -> Optional[Tuple[str, str]]:
        """
        If an unused PENDING/APPROVED approval's bound policy version is missing,
        disabled, expired, not yet valid, or superseded, transition it to an
        explicit terminal status and record an audit event.
        """
        if req.used or req.status in ("REJECTED", "EXPIRED", "CANCELLED"):
            return None

        bound = self._policy_repo.get_version(
            req.controller, req.policy_id, req.policy_version
        )
        latest_ver = self._policy_repo.get_latest_version_number(
            req.controller, req.policy_id
        )
        new_status: Optional[str] = None
        reason: Optional[str] = None

        if bound is None:
            new_status = "CANCELLED"
            reason = f"Bound policy '{req.policy_id}' v{req.policy_version} not found"
        elif not bound.enabled:
            new_status = "CANCELLED"
            reason = f"Bound policy '{req.policy_id}' v{req.policy_version} is disabled"
        elif bound.valid_until is not None and now >= bound.valid_until:
            new_status = "EXPIRED"
            reason = f"Bound policy '{req.policy_id}' v{req.policy_version} has expired"
        elif bound.valid_from is not None and now < bound.valid_from:
            new_status = "CANCELLED"
            reason = f"Bound policy '{req.policy_id}' v{req.policy_version} is not yet valid"
        elif latest_ver != req.policy_version:
            new_status = "CANCELLED"
            reason = (
                f"Bound policy '{req.policy_id}' v{req.policy_version} "
                f"was superseded by v{latest_ver}"
            )

        if new_status is None or reason is None:
            return None

        transitioned = self._approval_repo.transition_status_atomic(
            req.approval_id, req.status, new_status
        )
        if transitioned:
            dec = ApprovalDecision(
                decision_id=str(uuid.uuid4()),
                approval_id=req.approval_id,
                decider_type="system",
                decider_id="policy-engine",
                decision=new_status,
                reason=reason,
                decided_at=now,
            )
            self._approval_repo.save_decision(dec)
            self._audit(
                "APPROVAL_INVALIDATED",
                {
                    "approval_id": req.approval_id,
                    "controller": req.controller,
                    "agent_id": req.agent_id,
                    "previous_status": req.status,
                    "new_status": new_status,
                    "policy_id": req.policy_id,
                    "policy_version": req.policy_version,
                    "latest_version": latest_ver,
                    "reason": reason,
                },
            )
        return new_status, reason

    def _record_evaluation(
        self,
        *,
        agent_id: str,
        delegation_id: str,
        capability: str,
        resource: str,
        action: str,
        params_hash: str,
        policy_id: Optional[str],
        policy_version: Optional[int],
        risk_level: str,
        decision: str,
        reason_code: str,
        approval_id: Optional[str],
        evidence: Dict[str, Any],
        now: datetime,
    ) -> PolicyEvaluation:
        evaluation = PolicyEvaluation(
            evaluation_id=str(uuid.uuid4()),
            agent_id=agent_id,
            delegation_id=delegation_id,
            capability=capability,
            resource=resource,
            action=action,
            params_hash=params_hash,
            policy_id=policy_id,
            policy_version=policy_version,
            risk_level=risk_level,
            decision=decision,
            reason_code=reason_code,
            approval_id=approval_id,
            evidence=evidence,
            evaluated_at=now,
        )
        self._evaluation_repo.append(evaluation)
        self._audit(
            "POLICY_EVALUATED",
            {
                "evaluation_id": evaluation.evaluation_id,
                "agent_id": agent_id,
                "delegation_id": delegation_id,
                "capability": capability,
                "resource": resource,
                "action": action,
                "policy_id": policy_id,
                "policy_version": policy_version,
                "risk_level": risk_level,
                "decision": decision,
                "reason_code": reason_code,
                "approval_id": approval_id,
            },
        )
        return evaluation

    def evaluate(
        self,
        principal: AuthenticatedPrincipal,
        *,
        agent_id: str,
        delegation_id: str,
        capability: str,
        resource: str,
        action: str,
        parameters: Optional[Dict[str, Any]] = None,
        credential: Optional[Dict[str, Any]] = None,
        approval_id: Optional[str] = None,
    ) -> PolicyEvaluation:
        if not (agent_id or "").strip() or not (delegation_id or "").strip():
            raise InvalidRequestError("agent_id and delegation_id are required")
        if not (capability or "").strip() or not (resource or "").strip() or not (action or "").strip():
            raise InvalidRequestError("capability, resource, and action are required")

        now = _utcnow()
        params_hash = compute_params_hash(parameters)
        baseline_risk = classify_risk(capability)

        with self._tx.transaction():
            # 1. Agent & Principal check
            agent = self._engine._agent_repo.get(agent_id)
            if agent is None:
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=None,
                    policy_version=None,
                    risk_level=baseline_risk,
                    decision="DENY",
                    reason_code="AGENT_NOT_FOUND",
                    approval_id=approval_id,
                    evidence={"principal": principal.owner_id},
                    now=now,
                )

            principal_ok = (
                principal.owner_type == "agent" and principal.owner_id == agent_id
            ) or (
                principal.owner_type == "controller"
                and principal.owner_id == agent.controller
            )
            if not principal_ok:
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=None,
                    policy_version=None,
                    risk_level=baseline_risk,
                    decision="DENY",
                    reason_code="PRINCIPAL_MISMATCH",
                    approval_id=approval_id,
                    evidence={
                        "principal_type": principal.owner_type,
                        "principal_id": principal.owner_id,
                        "expected_agent": agent_id,
                        "expected_controller": agent.controller,
                    },
                    now=now,
                )

            # 2. Delegation chain verification (never bypassed even if approval exists)
            try:
                chain_result = self._engine.authorize(delegation_id, agent_id, capability)
            except ResourceNotFoundError as exc:
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=None,
                    policy_version=None,
                    risk_level=baseline_risk,
                    decision="DENY",
                    reason_code="DELEGATION_NOT_FOUND",
                    approval_id=approval_id,
                    evidence={"error": str(exc)},
                    now=now,
                )
            except (AuthorizationError, InvalidRequestError) as exc:
                msg = str(exc).lower()
                if "revoked" in msg:
                    code = "DELEGATION_REVOKED"
                elif "expired" in msg:
                    code = "DELEGATION_EXPIRED"
                elif "capability" in msg or "delegate" in msg:
                    code = "DELEGATION_CAPABILITY_DENIED"
                else:
                    code = "DELEGATION_INVALID"
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=None,
                    policy_version=None,
                    risk_level=baseline_risk,
                    decision="DENY",
                    reason_code=code,
                    approval_id=approval_id,
                    evidence={"error": str(exc)},
                    now=now,
                )

            # 3. Credential verification (if provided)
            if credential is not None:
                try:
                    cred_result = self._credential_service.verify_credential(
                        credential,
                        expected_subject=agent_id,
                        required_capability=capability,
                    )
                except CredentialError as exc:
                    return self._record_evaluation(
                        agent_id=agent_id,
                        delegation_id=delegation_id,
                        capability=capability,
                        resource=resource,
                        action=action,
                        params_hash=params_hash,
                        policy_id=None,
                        policy_version=None,
                        risk_level=baseline_risk,
                        decision="DENY",
                        reason_code="CREDENTIAL_INVALID",
                        approval_id=approval_id,
                        evidence={"error": str(exc)},
                        now=now,
                    )
                if not cred_result.get("valid", False):
                    return self._record_evaluation(
                        agent_id=agent_id,
                        delegation_id=delegation_id,
                        capability=capability,
                        resource=resource,
                        action=action,
                        params_hash=params_hash,
                        policy_id=None,
                        policy_version=None,
                        risk_level=baseline_risk,
                        decision="DENY",
                        reason_code="CREDENTIAL_INVALID",
                        approval_id=approval_id,
                        evidence={"credential_result": cred_result},
                        now=now,
                    )

            # 4. Policy evaluation (deny-by-default)
            active_policies = self._active_latest_policies(agent.controller, agent_id, now)
            if not active_policies:
                inv_evidence: Dict[str, Any] = {
                    "controller": agent.controller,
                    "agent_id": agent_id,
                }
                if approval_id is not None:
                    stale = self._approval_repo.get_request(approval_id)
                    if stale is not None:
                        inv = self._invalidate_approval_for_policy_change(stale, now)
                        if inv is not None:
                            inv_evidence["approval_invalidated"] = inv[0]
                            inv_evidence["invalidation_reason"] = inv[1]
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=None,
                    policy_version=None,
                    risk_level=baseline_risk,
                    decision="DENY",
                    reason_code="NO_MATCHING_POLICY",
                    approval_id=approval_id,
                    evidence=inv_evidence,
                    now=now,
                )

            for p in active_policies:
                if any(_capability_matches(pat, capability) for pat in p.denied_capabilities):
                    return self._record_evaluation(
                        agent_id=agent_id,
                        delegation_id=delegation_id,
                        capability=capability,
                        resource=resource,
                        action=action,
                        params_hash=params_hash,
                        policy_id=p.policy_id,
                        policy_version=p.version,
                        risk_level=classify_risk(
                            capability,
                            policy_risk_level=p.risk_level,
                            action_constraints=p.action_constraints,
                        ),
                        decision="DENY",
                        reason_code="POLICY_CAPABILITY_DENIED",
                        approval_id=approval_id,
                        evidence={"denied_by_policy": p.policy_id, "version": p.version},
                        now=now,
                    )

            matched_policy: Optional[PolicyRecord] = None
            constraint_failures: List[str] = []
            for p in active_policies:
                if not any(_capability_matches(pat, capability) for pat in p.allowed_capabilities):
                    continue
                res_ok, res_err = _matches_resource_constraints(resource, p.resource_constraints)
                if not res_ok:
                    constraint_failures.append(f"{p.policy_id}: {res_err}")
                    continue
                act_ok, act_err = _matches_action_constraints(
                    action, parameters, p.action_constraints
                )
                if not act_ok:
                    constraint_failures.append(f"{p.policy_id}: {act_err}")
                    continue
                matched_policy = p
                break

            if matched_policy is None:
                reason_code = (
                    "POLICY_CONSTRAINT_FAILED"
                    if constraint_failures
                    else "POLICY_CAPABILITY_NOT_ALLOWED"
                )
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=None,
                    policy_version=None,
                    risk_level=baseline_risk,
                    decision="DENY",
                    reason_code=reason_code,
                    approval_id=approval_id,
                    evidence={"constraint_failures": constraint_failures},
                    now=now,
                )

            # 5. Credential requirement & Risk classification & HITL approval enforcement
            risk_level = classify_risk(
                capability,
                policy_risk_level=matched_policy.risk_level,
                action_constraints=matched_policy.action_constraints,
            )
            needs_approval = matched_policy.require_human_approval or risk_level in (
                "HIGH",
                "CRITICAL",
            )

            base_evidence: Dict[str, Any] = {
                "controller": agent.controller,
                "delegation_chain": chain_result.get("chain", []),
                "policy_id": matched_policy.policy_id,
                "policy_version": matched_policy.version,
                "risk_level": risk_level,
                "needs_approval": needs_approval,
                "require_credential": matched_policy.require_credential,
            }

            if matched_policy.require_credential and credential is None:
                if approval_id is not None:
                    stale = self._approval_repo.get_request(approval_id)
                    if stale is not None:
                        self._invalidate_approval_for_policy_change(stale, now)
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="DENY",
                    reason_code="CREDENTIAL_REQUIRED",
                    approval_id=approval_id,
                    evidence=base_evidence,
                    now=now,
                )

            if not needs_approval and approval_id is None:
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="ALLOW",
                    reason_code="ALLOWED_BY_POLICY",
                    approval_id=None,
                    evidence=base_evidence,
                    now=now,
                )

            # Approval required
            if approval_id is None:
                new_approval_id = str(uuid.uuid4())
                req = ApprovalRequest(
                    approval_id=new_approval_id,
                    controller=agent.controller,
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    risk_level=risk_level,
                    status="PENDING",
                    used=False,
                    used_at=None,
                    expires_at=now + timedelta(seconds=self._approval_ttl_seconds),
                    created_at=now,
                )
                self._approval_repo.create_request(req)
                self._audit(
                    "APPROVAL_REQUESTED",
                    {
                        "approval_id": new_approval_id,
                        "controller": agent.controller,
                        "agent_id": agent_id,
                        "delegation_id": delegation_id,
                        "policy_id": matched_policy.policy_id,
                        "policy_version": matched_policy.version,
                        "capability": capability,
                        "resource": resource,
                        "action": action,
                        "params_hash": params_hash,
                        "risk_level": risk_level,
                    },
                )
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="REQUIRE_APPROVAL",
                    reason_code="APPROVAL_REQUIRED",
                    approval_id=new_approval_id,
                    evidence={**base_evidence, "approval_id": new_approval_id},
                    now=now,
                )

            # Validate supplied approval_id
            approval = self._approval_repo.get_request(approval_id)
            if approval is None:
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="DENY",
                    reason_code="APPROVAL_NOT_FOUND",
                    approval_id=approval_id,
                    evidence=base_evidence,
                    now=now,
                )

            binding_matches = (
                approval.controller == agent.controller
                and approval.agent_id == agent_id
                and approval.delegation_id == delegation_id
                and approval.policy_id == matched_policy.policy_id
                and approval.policy_version == matched_policy.version
                and approval.capability == capability
                and approval.resource == resource
                and approval.action == action
                and approval.params_hash == params_hash
            )
            if not binding_matches:
                inv = self._invalidate_approval_for_policy_change(approval, now)
                inv_meta: Dict[str, Any] = {}
                if inv is not None:
                    inv_meta["approval_invalidated"] = inv[0]
                    inv_meta["invalidation_reason"] = inv[1]
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="DENY",
                    reason_code="APPROVAL_BINDING_MISMATCH",
                    approval_id=approval_id,
                    evidence={
                        **base_evidence,
                        **inv_meta,
                        "approval_policy_id": approval.policy_id,
                        "approval_policy_version": approval.policy_version,
                        "approval_params_hash": approval.params_hash,
                        "request_params_hash": params_hash,
                    },
                    now=now,
                )

            inv = self._invalidate_approval_for_policy_change(approval, now)
            if inv is not None:
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="DENY",
                    reason_code="APPROVAL_POLICY_INVALIDATED",
                    approval_id=approval_id,
                    evidence={
                        **base_evidence,
                        "approval_invalidated": inv[0],
                        "invalidation_reason": inv[1],
                    },
                    now=now,
                )

            if approval.used:
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="DENY",
                    reason_code="APPROVAL_ALREADY_USED",
                    approval_id=approval_id,
                    evidence=base_evidence,
                    now=now,
                )

            if approval.expires_at <= now:
                if approval.status == "PENDING":
                    self._approval_repo.transition_status_atomic(
                        approval_id, "PENDING", "EXPIRED"
                    )
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="DENY",
                    reason_code="APPROVAL_EXPIRED",
                    approval_id=approval_id,
                    evidence=base_evidence,
                    now=now,
                )

            if approval.status == "PENDING":
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="REQUIRE_APPROVAL",
                    reason_code="APPROVAL_PENDING",
                    approval_id=approval_id,
                    evidence=base_evidence,
                    now=now,
                )

            if approval.status == "REJECTED":
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="DENY",
                    reason_code="APPROVAL_REJECTED",
                    approval_id=approval_id,
                    evidence=base_evidence,
                    now=now,
                )

            if approval.status == "CANCELLED":
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="DENY",
                    reason_code="APPROVAL_CANCELLED",
                    approval_id=approval_id,
                    evidence=base_evidence,
                    now=now,
                )

            if approval.status == "EXPIRED":
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="DENY",
                    reason_code="APPROVAL_EXPIRED",
                    approval_id=approval_id,
                    evidence=base_evidence,
                    now=now,
                )

            if approval.status == "APPROVED":
                consumed = self._approval_repo.consume_approved_atomic(approval_id, now)
                if not consumed:
                    return self._record_evaluation(
                        agent_id=agent_id,
                        delegation_id=delegation_id,
                        capability=capability,
                        resource=resource,
                        action=action,
                        params_hash=params_hash,
                        policy_id=matched_policy.policy_id,
                        policy_version=matched_policy.version,
                        risk_level=risk_level,
                        decision="DENY",
                        reason_code="APPROVAL_ALREADY_USED",
                        approval_id=approval_id,
                        evidence=base_evidence,
                        now=now,
                    )
                self._audit(
                    "APPROVAL_CONSUMED",
                    {
                        "approval_id": approval_id,
                        "agent_id": agent_id,
                        "delegation_id": delegation_id,
                        "policy_id": matched_policy.policy_id,
                        "policy_version": matched_policy.version,
                    },
                )
                return self._record_evaluation(
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    capability=capability,
                    resource=resource,
                    action=action,
                    params_hash=params_hash,
                    policy_id=matched_policy.policy_id,
                    policy_version=matched_policy.version,
                    risk_level=risk_level,
                    decision="ALLOW",
                    reason_code="ALLOWED_WITH_APPROVAL",
                    approval_id=approval_id,
                    evidence={**base_evidence, "approval_consumed": True},
                    now=now,
                )

            return self._record_evaluation(
                agent_id=agent_id,
                delegation_id=delegation_id,
                capability=capability,
                resource=resource,
                action=action,
                params_hash=params_hash,
                policy_id=matched_policy.policy_id,
                policy_version=matched_policy.version,
                risk_level=risk_level,
                decision="DENY",
                reason_code="APPROVAL_INVALID_STATE",
                approval_id=approval_id,
                evidence=base_evidence,
                now=now,
            )

    def list_pending_approvals(
        self,
        principal: AuthenticatedPrincipal,
        *,
        agent_id: Optional[str] = None,
    ) -> List[ApprovalRequest]:
        if principal.owner_type == "controller":
            return self._approval_repo.list_pending(
                controller=principal.owner_id, agent_id=agent_id
            )
        if principal.owner_type == "agent":
            if agent_id is not None and agent_id != principal.owner_id:
                raise AuthorizationError("Agent may only view its own pending approvals")
            return self._approval_repo.list_pending(agent_id=principal.owner_id)
        raise AuthorizationError("Unsupported principal type")

    def get_approval(
        self, principal: AuthenticatedPrincipal, approval_id: str
    ) -> Tuple[ApprovalRequest, List[ApprovalDecision]]:
        req = self._approval_repo.get_request(approval_id)
        if req is None:
            raise ResourceNotFoundError(f"Approval '{approval_id}' not found")
        allowed = (
            principal.owner_type == "controller" and principal.owner_id == req.controller
        ) or (principal.owner_type == "agent" and principal.owner_id == req.agent_id)
        if not allowed:
            raise AuthorizationError("Not authorized to view this approval request")
        return req, self._approval_repo.list_decisions(approval_id)

    def decide_approval(
        self,
        principal: AuthenticatedPrincipal,
        *,
        approval_id: str,
        decision: str,
        reason: Optional[str] = None,
    ) -> Tuple[ApprovalRequest, ApprovalDecision]:
        if decision not in ("APPROVED", "REJECTED"):
            raise InvalidRequestError("decision must be 'APPROVED' or 'REJECTED'")

        now = _utcnow()
        conflict_error: Optional[str] = None
        result: Optional[Tuple[ApprovalRequest, ApprovalDecision]] = None
        with self._tx.transaction():
            req = self._approval_repo.get_request(approval_id)
            if req is None:
                raise ResourceNotFoundError(f"Approval '{approval_id}' not found")

            policy = self._policy_repo.get_version(
                req.controller, req.policy_id, req.policy_version
            )
            if principal.owner_type == "controller":
                if principal.owner_id != req.controller:
                    raise AuthorizationError(
                        "Only the owning controller may decide this approval"
                    )
            elif principal.owner_type == "agent":
                if principal.owner_id != req.agent_id:
                    raise AuthorizationError("Agent may not decide another agent's approval")
                if policy is None or not policy.allow_agent_self_approval:
                    raise AuthorizationError("Agent self-approval is not permitted")
            else:
                raise AuthorizationError("Unsupported principal type")

            inv = self._invalidate_approval_for_policy_change(req, now)
            if inv is not None:
                conflict_error = inv[1]
            elif req.expires_at <= now:
                self._approval_repo.transition_status_atomic(
                    approval_id, "PENDING", "EXPIRED"
                )
                conflict_error = "Approval request has expired"
            else:
                updated = self._approval_repo.transition_status_atomic(
                    approval_id, "PENDING", decision
                )
                if not updated:
                    raise ConflictError(
                        f"Approval '{approval_id}' is no longer PENDING"
                    )

                dec = ApprovalDecision(
                    decision_id=str(uuid.uuid4()),
                    approval_id=approval_id,
                    decider_type=principal.owner_type,
                    decider_id=principal.owner_id,
                    decision=decision,
                    reason=reason,
                    decided_at=now,
                )
                self._approval_repo.save_decision(dec)
                self._audit(
                    "APPROVAL_DECIDED",
                    {
                        "approval_id": approval_id,
                        "controller": req.controller,
                        "agent_id": req.agent_id,
                        "decision_id": dec.decision_id,
                        "decision": decision,
                        "decider_type": principal.owner_type,
                        "decider_id": principal.owner_id,
                        "reason": reason,
                    },
                )
                updated_req = self._approval_repo.get_request(approval_id)
                assert updated_req is not None
                result = (updated_req, dec)

        if conflict_error is not None:
            raise ConflictError(conflict_error)
        assert result is not None
        return result

    def cancel_approval(
        self,
        principal: AuthenticatedPrincipal,
        *,
        approval_id: str,
        reason: Optional[str] = None,
    ) -> Tuple[ApprovalRequest, ApprovalDecision]:
        now = _utcnow()
        with self._tx.transaction():
            req = self._approval_repo.get_request(approval_id)
            if req is None:
                raise ResourceNotFoundError(f"Approval '{approval_id}' not found")

            allowed = (
                principal.owner_type == "controller"
                and principal.owner_id == req.controller
            ) or (principal.owner_type == "agent" and principal.owner_id == req.agent_id)
            if not allowed:
                raise AuthorizationError("Not authorized to cancel this approval request")

            updated = self._approval_repo.transition_status_atomic(
                approval_id, "PENDING", "CANCELLED"
            )
            if not updated:
                raise ConflictError(
                    f"Approval '{approval_id}' is no longer PENDING"
                )

            dec = ApprovalDecision(
                decision_id=str(uuid.uuid4()),
                approval_id=approval_id,
                decider_type=principal.owner_type,
                decider_id=principal.owner_id,
                decision="CANCELLED",
                reason=reason,
                decided_at=now,
            )
            self._approval_repo.save_decision(dec)
            self._audit(
                "APPROVAL_CANCELLED",
                {
                    "approval_id": approval_id,
                    "controller": req.controller,
                    "agent_id": req.agent_id,
                    "decision_id": dec.decision_id,
                    "decider_type": principal.owner_type,
                    "decider_id": principal.owner_id,
                    "reason": reason,
                },
            )
            updated_req = self._approval_repo.get_request(approval_id)
            assert updated_req is not None
            return updated_req, dec

    def list_evaluations(
        self,
        principal: AuthenticatedPrincipal,
        *,
        agent_id: Optional[str] = None,
        delegation_id: Optional[str] = None,
        decision: Optional[str] = None,
    ) -> List[PolicyEvaluation]:
        rows = self._evaluation_repo.list_evaluations(
            agent_id=agent_id,
            delegation_id=delegation_id,
            decision=decision,
        )
        if principal.owner_type == "agent":
            return [r for r in rows if r.agent_id == principal.owner_id]
        if principal.owner_type == "controller":
            allowed_agents = {
                a.agent_id
                for a in self._engine._agent_repo.list_all()
                if a.controller == principal.owner_id
            }
            return [r for r in rows if r.agent_id in allowed_agents]
        raise AuthorizationError("Unsupported principal type")
