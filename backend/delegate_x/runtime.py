from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Tuple

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from delegate_x.auth import AuthenticatedPrincipal
from delegate_x.credentials import CredentialError, CredentialService, jcs_canonicalize
from delegate_x.engine import (
    CAPABILITY_RE,
    AuthorizationError,
    ConflictError,
    DelegationEngine,
    InvalidRequestError,
    ResourceNotFoundError,
)
from delegate_x.models import (
    AgentExecutionModel,
    ExecutionEvidenceModel,
    ToolModel,
)
from delegate_x.policy import (
    RISK_LEVELS,
    PolicyEngine,
    _dt_to_epoch,
    _epoch_to_dt,
    _matches_resource_constraints,
    _utcnow,
    classify_risk,
    compute_params_hash,
)
from delegate_x.repositories import (
    AuditRepository,
    NoOpTransactionManager,
    SQLAlchemyTransactionManager,
    TransactionManager,
)
from delegate_x.sandbox_worker import ALLOWED_HANDLERS

EXECUTION_STATUSES = (
    "PROPOSED",
    "DENIED",
    "WAITING_APPROVAL",
    "AUTHORIZED",
    "RUNNING",
    "SUCCEEDED",
    "FAILED",
    "CANCELLED",
    "EXPIRED",
)

ISOLATION_LEVELS = ("subprocess", "container")
DEFAULT_EXECUTION_TTL_SECONDS = 900
MAX_TOOL_TIMEOUT_SECONDS = 60
MAX_SANDBOX_OUTPUT_BYTES = 65_536

_SENSITIVE_KEY_RE = re.compile(
    r"(private_key|secret|token|password|biometric|api_key|mnemonic|credential_secret)",
    re.IGNORECASE,
)
_SENSITIVE_VALUE_RE = re.compile(
    r"(private_key|secret|token|password|biometric|api_key|mnemonic)\s*[:=]\s*\S+",
    re.IGNORECASE,
)


def redact_text(text: str, max_len: int = 512) -> str:
    """Redact inline secret-like key=value patterns and cap error message length."""
    cleaned = _SENSITIVE_VALUE_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    return cleaned[:max_len]


def sanitize_output(data: Any) -> Tuple[Dict[str, Any], str]:
    """Redact sensitive keys recursively and compute canonical SHA-256 hash."""

    def _redact(obj: Any) -> Any:
        if isinstance(obj, dict):
            cleaned: Dict[str, Any] = {}
            for k, v in obj.items():
                if _SENSITIVE_KEY_RE.search(str(k)):
                    cleaned[str(k)] = "[REDACTED]"
                else:
                    cleaned[str(k)] = _redact(v)
            return cleaned
        if isinstance(obj, list):
            return [_redact(item) for item in obj]
        if isinstance(obj, str) and len(obj) > 4096:
            return obj[:4096] + "...[truncated]"
        return obj

    sanitized = _redact(data if isinstance(data, dict) else {"value": data})
    canonical = jcs_canonicalize(sanitized)
    output_hash = hashlib.sha256(canonical).hexdigest()
    return sanitized, output_hash


def validate_tool_parameters(
    schema: Dict[str, Any], parameters: Optional[Dict[str, Any]]
) -> None:
    """Deterministic strict input validation against a tool's JSON-like schema."""
    params = parameters if parameters is not None else {}
    if not isinstance(params, dict):
        raise InvalidRequestError("parameters must be a JSON object")

    required = schema.get("required") or []
    for key in required:
        if key not in params:
            raise InvalidRequestError(f"Missing required tool parameter '{key}'")

    properties = schema.get("properties") or {}
    additional_allowed = schema.get("additionalProperties", False)
    if not additional_allowed:
        unknown = [k for k in params.keys() if k not in properties]
        if unknown:
            raise InvalidRequestError(
                f"Unexpected tool parameter(s): {', '.join(sorted(unknown))}"
            )

    type_map = {
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "object": dict,
        "array": list,
    }
    for key, val in params.items():
        prop = properties.get(key)
        if not prop:
            continue
        expected_type = prop.get("type")
        if expected_type:
            py_type = type_map.get(expected_type)
            if py_type is None:
                raise InvalidRequestError(f"Unsupported schema type '{expected_type}'")
            if expected_type in ("integer", "number") and isinstance(val, bool):
                raise InvalidRequestError(
                    f"Parameter '{key}' must be {expected_type}, not boolean"
                )
            if not isinstance(val, py_type):
                raise InvalidRequestError(
                    f"Parameter '{key}' must be of type {expected_type}"
                )
        if isinstance(val, str):
            max_len = prop.get("maxLength")
            if max_len is not None and len(val) > int(max_len):
                raise InvalidRequestError(
                    f"Parameter '{key}' exceeds maxLength {max_len}"
                )
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            minimum = prop.get("minimum")
            maximum = prop.get("maximum")
            if minimum is not None and val < minimum:
                raise InvalidRequestError(
                    f"Parameter '{key}' must be >= {minimum}"
                )
            if maximum is not None and val > maximum:
                raise InvalidRequestError(
                    f"Parameter '{key}' must be <= {maximum}"
                )
        enum_vals = prop.get("enum")
        if enum_vals is not None and val not in enum_vals:
            raise InvalidRequestError(
                f"Parameter '{key}' must be one of {enum_vals}"
            )


@dataclass(frozen=True)
class ToolDefinition:
    tool_row_id: str
    tool_id: str
    version: int
    controller: str
    description: str
    input_schema: Dict[str, Any]
    required_capability: str
    risk_level: str
    resource_constraints: Dict[str, Any]
    timeout_seconds: int
    require_human_approval: bool
    isolation_level: str
    idempotent: bool
    handler_kind: str
    enabled: bool
    created_at: datetime


@dataclass(frozen=True)
class ExecutionRecord:
    execution_id: str
    controller: str
    agent_id: str
    delegation_id: str
    tool_id: str
    tool_version: int
    action: str
    resource: str
    parameters: Dict[str, Any]
    params_hash: str
    policy_evaluation_id: Optional[str]
    policy_id: Optional[str]
    policy_version: Optional[int]
    approval_id: Optional[str]
    status: str
    idempotency_key: Optional[str]
    output_hash: Optional[str]
    sanitized_output: Optional[Dict[str, Any]]
    failure_reason: Optional[str]
    expires_at: datetime
    started_at: Optional[datetime]
    ended_at: Optional[datetime]
    created_at: datetime


@dataclass(frozen=True)
class ExecutionEvidence:
    evidence_id: str
    execution_id: str
    agent_id: str
    delegation_id: str
    policy_id: Optional[str]
    policy_version: Optional[int]
    tool_id: str
    tool_version: int
    params_hash: str
    approval_id: Optional[str]
    status: str
    output_hash: Optional[str]
    sanitized_output: Optional[Dict[str, Any]]
    failure_reason: Optional[str]
    started_at: Optional[datetime]
    ended_at: Optional[datetime]
    recorded_at: datetime


class SandboxRunner(Protocol):
    def execute(
        self,
        *,
        tool: ToolDefinition,
        agent_id: str,
        execution_id: str,
        action: str,
        resource: str,
        parameters: Dict[str, Any],
    ) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]: ...


class SubprocessSandboxRunner:
    """
    Isolated OS subprocess runner (`python -I -m delegate_x.sandbox_worker`).

    Security properties:
    - Strips inherited environment variables (no parent secrets/DB URLs/keys).
    - Isolates working directory per (agent_id, execution_id).
    - Disables network sockets inside the worker.
    - Enforces wall-clock timeout and output size limit.
    - Fails closed if a tool requires 'container' isolation (no container
      runtime is configured in this local deployment).
    """

    def __init__(self, sandbox_root: Optional[str] = None) -> None:
        self._sandbox_root = sandbox_root
        self._worker_path = str(Path(__file__).resolve().parent / "sandbox_worker.py")

    def execute(
        self,
        *,
        tool: ToolDefinition,
        agent_id: str,
        execution_id: str,
        action: str,
        resource: str,
        parameters: Dict[str, Any],
    ) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
        if tool.isolation_level == "container":
            return (
                False,
                None,
                "container isolation required by tool but no container runtime is available (fail-closed)",
            )
        if tool.handler_kind not in ALLOWED_HANDLERS:
            return (
                False,
                None,
                f"unregistered handler_kind '{tool.handler_kind}'",
            )

        safe_agent = re.sub(r"[^a-zA-Z0-9_.-]", "_", agent_id)
        safe_exec = re.sub(r"[^a-zA-Z0-9_.-]", "_", execution_id)

        with tempfile.TemporaryDirectory(
            prefix=f"dx_{safe_agent}_{safe_exec}_",
            dir=self._sandbox_root,
        ) as workdir:
            minimal_env: Dict[str, str] = {
                "DELEGATE_X_SANDBOX": "1",
                "DELEGATE_X_AGENT_ID": agent_id,
                "DELEGATE_X_EXECUTION_ID": execution_id,
            }
            if os.name == "nt" and "SYSTEMROOT" in os.environ:
                minimal_env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]

            payload = json.dumps(
                {
                    "handler_kind": tool.handler_kind,
                    "action": action,
                    "resource": resource,
                    "parameters": parameters,
                    "agent_id": agent_id,
                    "execution_id": execution_id,
                },
                sort_keys=True,
            )

            try:
                proc = subprocess.run(
                    [sys.executable, "-I", self._worker_path],
                    input=payload,
                    capture_output=True,
                    text=True,
                    cwd=workdir,
                    env=minimal_env,
                    timeout=tool.timeout_seconds,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return False, None, f"execution timeout after {tool.timeout_seconds}s"
            except OSError as exc:
                return False, None, f"sandbox launch failed: {exc}"

            raw_out = (proc.stdout or "").strip()
            if len(raw_out.encode("utf-8")) > MAX_SANDBOX_OUTPUT_BYTES:
                return False, None, "sandbox output exceeded maximum byte limit"

            if not raw_out:
                err = (proc.stderr or "").strip() or f"sandbox exited with code {proc.returncode}"
                return False, None, redact_text(err)

            try:
                parsed = json.loads(raw_out)
            except ValueError:
                return False, None, "sandbox produced invalid JSON output"

            if proc.returncode != 0 or not parsed.get("ok", False):
                return False, None, redact_text(str(parsed.get("error") or "tool execution failed"))

            return True, parsed, None


class ToolRepository(Protocol):
    def save(self, tool: ToolDefinition) -> None: ...
    def get_version(
        self, controller: str, tool_id: str, version: int
    ) -> Optional[ToolDefinition]: ...
    def get_latest_version_number(self, controller: str, tool_id: str) -> int: ...
    def list_tools(
        self,
        *,
        controller: Optional[str] = None,
        tool_id: Optional[str] = None,
        enabled_only: bool = False,
    ) -> List[ToolDefinition]: ...


class ExecutionRepository(Protocol):
    def create(self, record: ExecutionRecord) -> None: ...
    def get(self, execution_id: str) -> Optional[ExecutionRecord]: ...
    def get_by_idempotency(
        self, agent_id: str, idempotency_key: str
    ) -> Optional[ExecutionRecord]: ...
    def get_by_approval_id(self, approval_id: str) -> Optional[ExecutionRecord]: ...
    def transition_status_atomic(
        self,
        execution_id: str,
        expected_status: str,
        new_status: str,
        *,
        policy_evaluation_id: Optional[str] = None,
        approval_id: Optional[str] = None,
        output_hash: Optional[str] = None,
        sanitized_output: Optional[Dict[str, Any]] = None,
        failure_reason: Optional[str] = None,
        started_at: Optional[datetime] = None,
        ended_at: Optional[datetime] = None,
    ) -> bool: ...


class ExecutionEvidenceRepository(Protocol):
    def append(self, evidence: ExecutionEvidence) -> None: ...
    def list_for_execution(self, execution_id: str) -> List[ExecutionEvidence]: ...


class InMemoryToolRepository:
    def __init__(self) -> None:
        self._tools: Dict[Tuple[str, str, int], ToolDefinition] = {}

    def save(self, tool: ToolDefinition) -> None:
        key = (tool.controller, tool.tool_id, tool.version)
        if key in self._tools:
            raise ConflictError(f"Tool '{tool.tool_id}' v{tool.version} already exists")
        self._tools[key] = tool

    def get_version(
        self, controller: str, tool_id: str, version: int
    ) -> Optional[ToolDefinition]:
        return self._tools.get((controller, tool_id, version))

    def get_latest_version_number(self, controller: str, tool_id: str) -> int:
        versions = [
            t.version
            for (c, tid, _), t in self._tools.items()
            if c == controller and tid == tool_id
        ]
        return max(versions) if versions else 0

    def list_tools(
        self,
        *,
        controller: Optional[str] = None,
        tool_id: Optional[str] = None,
        enabled_only: bool = False,
    ) -> List[ToolDefinition]:
        rows = list(self._tools.values())
        if controller is not None:
            rows = [r for r in rows if r.controller == controller]
        if tool_id is not None:
            rows = [r for r in rows if r.tool_id == tool_id]
        if enabled_only:
            rows = [r for r in rows if r.enabled]
        rows.sort(key=lambda r: (r.controller, r.tool_id, r.version))
        return rows


class InMemoryExecutionRepository:
    def __init__(self) -> None:
        self._items: Dict[str, ExecutionRecord] = {}
        self._idem: Dict[Tuple[str, str], str] = {}

    def create(self, record: ExecutionRecord) -> None:
        if record.execution_id in self._items:
            raise ConflictError(f"Execution '{record.execution_id}' already exists")
        if record.idempotency_key is not None:
            key = (record.agent_id, record.idempotency_key)
            if key in self._idem:
                raise ConflictError("Duplicate idempotency_key for agent")
            self._idem[key] = record.execution_id
        self._items[record.execution_id] = record

    def get(self, execution_id: str) -> Optional[ExecutionRecord]:
        return self._items.get(execution_id)

    def get_by_idempotency(
        self, agent_id: str, idempotency_key: str
    ) -> Optional[ExecutionRecord]:
        eid = self._idem.get((agent_id, idempotency_key))
        return self._items.get(eid) if eid is not None else None

    def get_by_approval_id(self, approval_id: str) -> Optional[ExecutionRecord]:
        for rec in self._items.values():
            if rec.approval_id == approval_id:
                return rec
        return None

    def transition_status_atomic(
        self,
        execution_id: str,
        expected_status: str,
        new_status: str,
        *,
        policy_evaluation_id: Optional[str] = None,
        approval_id: Optional[str] = None,
        output_hash: Optional[str] = None,
        sanitized_output: Optional[Dict[str, Any]] = None,
        failure_reason: Optional[str] = None,
        started_at: Optional[datetime] = None,
        ended_at: Optional[datetime] = None,
    ) -> bool:
        cur = self._items.get(execution_id)
        if cur is None or cur.status != expected_status:
            return False
        self._items[execution_id] = ExecutionRecord(
            execution_id=cur.execution_id,
            controller=cur.controller,
            agent_id=cur.agent_id,
            delegation_id=cur.delegation_id,
            tool_id=cur.tool_id,
            tool_version=cur.tool_version,
            action=cur.action,
            resource=cur.resource,
            parameters=cur.parameters,
            params_hash=cur.params_hash,
            policy_evaluation_id=(
                policy_evaluation_id
                if policy_evaluation_id is not None
                else cur.policy_evaluation_id
            ),
            policy_id=cur.policy_id,
            policy_version=cur.policy_version,
            approval_id=approval_id if approval_id is not None else cur.approval_id,
            status=new_status,
            idempotency_key=cur.idempotency_key,
            output_hash=output_hash if output_hash is not None else cur.output_hash,
            sanitized_output=(
                sanitized_output
                if sanitized_output is not None
                else cur.sanitized_output
            ),
            failure_reason=(
                failure_reason if failure_reason is not None else cur.failure_reason
            ),
            expires_at=cur.expires_at,
            started_at=started_at if started_at is not None else cur.started_at,
            ended_at=ended_at if ended_at is not None else cur.ended_at,
            created_at=cur.created_at,
        )
        return True


class InMemoryExecutionEvidenceRepository:
    def __init__(self) -> None:
        self._items: List[ExecutionEvidence] = []

    def append(self, evidence: ExecutionEvidence) -> None:
        self._items.append(evidence)

    def list_for_execution(self, execution_id: str) -> List[ExecutionEvidence]:
        return [e for e in self._items if e.execution_id == execution_id]


def _model_to_tool(row: ToolModel) -> ToolDefinition:
    return ToolDefinition(
        tool_row_id=row.tool_row_id,
        tool_id=row.tool_id,
        version=row.version,
        controller=row.controller,
        description=row.description,
        input_schema=dict(row.input_schema_json),
        required_capability=row.required_capability,
        risk_level=row.risk_level,
        resource_constraints=dict(row.resource_constraints_json),
        timeout_seconds=row.timeout_seconds,
        require_human_approval=row.require_human_approval,
        isolation_level=row.isolation_level,
        idempotent=row.idempotent,
        handler_kind=row.handler_kind,
        enabled=row.enabled,
        created_at=_epoch_to_dt(row.created_at) or _utcnow(),
    )


def _model_to_execution(row: AgentExecutionModel) -> ExecutionRecord:
    return ExecutionRecord(
        execution_id=row.execution_id,
        controller=row.controller,
        agent_id=row.agent_id,
        delegation_id=row.delegation_id,
        tool_id=row.tool_id,
        tool_version=row.tool_version,
        action=row.action,
        resource=row.resource,
        parameters=dict(row.parameters_json),
        params_hash=row.params_hash,
        policy_evaluation_id=row.policy_evaluation_id,
        policy_id=row.policy_id,
        policy_version=row.policy_version,
        approval_id=row.approval_id,
        status=row.status,
        idempotency_key=row.idempotency_key,
        output_hash=row.output_hash,
        sanitized_output=(
            dict(row.sanitized_output_json)
            if row.sanitized_output_json is not None
            else None
        ),
        failure_reason=row.failure_reason,
        expires_at=_epoch_to_dt(row.expires_at) or _utcnow(),
        started_at=_epoch_to_dt(row.started_at),
        ended_at=_epoch_to_dt(row.ended_at),
        created_at=_epoch_to_dt(row.created_at) or _utcnow(),
    )


def _model_to_evidence(row: ExecutionEvidenceModel) -> ExecutionEvidence:
    return ExecutionEvidence(
        evidence_id=row.evidence_id,
        execution_id=row.execution_id,
        agent_id=row.agent_id,
        delegation_id=row.delegation_id,
        policy_id=row.policy_id,
        policy_version=row.policy_version,
        tool_id=row.tool_id,
        tool_version=row.tool_version,
        params_hash=row.params_hash,
        approval_id=row.approval_id,
        status=row.status,
        output_hash=row.output_hash,
        sanitized_output=(
            dict(row.sanitized_output_json)
            if row.sanitized_output_json is not None
            else None
        ),
        failure_reason=row.failure_reason,
        started_at=_epoch_to_dt(row.started_at),
        ended_at=_epoch_to_dt(row.ended_at),
        recorded_at=_epoch_to_dt(row.recorded_at) or _utcnow(),
    )


class SQLAlchemyToolRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    def save(self, tool: ToolDefinition) -> None:
        with self._tx.session_scope() as session:
            session.add(
                ToolModel(
                    tool_row_id=tool.tool_row_id,
                    tool_id=tool.tool_id,
                    version=tool.version,
                    controller=tool.controller,
                    description=tool.description,
                    input_schema_json=dict(tool.input_schema),
                    required_capability=tool.required_capability,
                    risk_level=tool.risk_level,
                    resource_constraints_json=dict(tool.resource_constraints),
                    timeout_seconds=tool.timeout_seconds,
                    require_human_approval=tool.require_human_approval,
                    isolation_level=tool.isolation_level,
                    idempotent=tool.idempotent,
                    handler_kind=tool.handler_kind,
                    enabled=tool.enabled,
                    created_at=_dt_to_epoch(tool.created_at) or 0,
                )
            )
            try:
                session.flush()
            except IntegrityError as exc:
                raise ConflictError(
                    f"Tool '{tool.tool_id}' v{tool.version} already exists"
                ) from exc

    def get_version(
        self, controller: str, tool_id: str, version: int
    ) -> Optional[ToolDefinition]:
        with self._tx.session_scope() as session:
            stmt = select(ToolModel).where(
                ToolModel.controller == controller,
                ToolModel.tool_id == tool_id,
                ToolModel.version == version,
            )
            row = session.scalar(stmt)
            return _model_to_tool(row) if row is not None else None

    def get_latest_version_number(self, controller: str, tool_id: str) -> int:
        with self._tx.session_scope() as session:
            stmt = (
                select(ToolModel.version)
                .where(
                    ToolModel.controller == controller,
                    ToolModel.tool_id == tool_id,
                )
                .order_by(ToolModel.version.desc())
                .limit(1)
            )
            val = session.scalar(stmt)
            return int(val) if val is not None else 0

    def list_tools(
        self,
        *,
        controller: Optional[str] = None,
        tool_id: Optional[str] = None,
        enabled_only: bool = False,
    ) -> List[ToolDefinition]:
        with self._tx.session_scope() as session:
            stmt = select(ToolModel)
            if controller is not None:
                stmt = stmt.where(ToolModel.controller == controller)
            if tool_id is not None:
                stmt = stmt.where(ToolModel.tool_id == tool_id)
            if enabled_only:
                stmt = stmt.where(ToolModel.enabled.is_(True))
            stmt = stmt.order_by(
                ToolModel.controller.asc(),
                ToolModel.tool_id.asc(),
                ToolModel.version.asc(),
            )
            return [_model_to_tool(r) for r in session.scalars(stmt).all()]


class SQLAlchemyExecutionRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    def create(self, record: ExecutionRecord) -> None:
        with self._tx.session_scope() as session:
            session.add(
                AgentExecutionModel(
                    execution_id=record.execution_id,
                    controller=record.controller,
                    agent_id=record.agent_id,
                    delegation_id=record.delegation_id,
                    tool_id=record.tool_id,
                    tool_version=record.tool_version,
                    action=record.action,
                    resource=record.resource,
                    parameters_json=dict(record.parameters),
                    params_hash=record.params_hash,
                    policy_evaluation_id=record.policy_evaluation_id,
                    policy_id=record.policy_id,
                    policy_version=record.policy_version,
                    approval_id=record.approval_id,
                    status=record.status,
                    idempotency_key=record.idempotency_key,
                    output_hash=record.output_hash,
                    sanitized_output_json=record.sanitized_output,
                    failure_reason=record.failure_reason,
                    expires_at=_dt_to_epoch(record.expires_at) or 0,
                    started_at=_dt_to_epoch(record.started_at),
                    ended_at=_dt_to_epoch(record.ended_at),
                    created_at=_dt_to_epoch(record.created_at) or 0,
                )
            )
            try:
                session.flush()
            except IntegrityError as exc:
                raise ConflictError("Duplicate execution or idempotency_key") from exc

    def get(self, execution_id: str) -> Optional[ExecutionRecord]:
        with self._tx.session_scope() as session:
            row = session.get(AgentExecutionModel, execution_id)
            return _model_to_execution(row) if row is not None else None

    def get_by_idempotency(
        self, agent_id: str, idempotency_key: str
    ) -> Optional[ExecutionRecord]:
        with self._tx.session_scope() as session:
            stmt = select(AgentExecutionModel).where(
                AgentExecutionModel.agent_id == agent_id,
                AgentExecutionModel.idempotency_key == idempotency_key,
            )
            row = session.scalar(stmt)
            return _model_to_execution(row) if row is not None else None

    def get_by_approval_id(self, approval_id: str) -> Optional[ExecutionRecord]:
        with self._tx.session_scope() as session:
            stmt = (
                select(AgentExecutionModel)
                .where(AgentExecutionModel.approval_id == approval_id)
                .limit(1)
            )
            row = session.scalar(stmt)
            return _model_to_execution(row) if row is not None else None

    def transition_status_atomic(
        self,
        execution_id: str,
        expected_status: str,
        new_status: str,
        *,
        policy_evaluation_id: Optional[str] = None,
        approval_id: Optional[str] = None,
        output_hash: Optional[str] = None,
        sanitized_output: Optional[Dict[str, Any]] = None,
        failure_reason: Optional[str] = None,
        started_at: Optional[datetime] = None,
        ended_at: Optional[datetime] = None,
    ) -> bool:
        values: Dict[str, Any] = {"status": new_status}
        if policy_evaluation_id is not None:
            values["policy_evaluation_id"] = policy_evaluation_id
        if approval_id is not None:
            values["approval_id"] = approval_id
        if output_hash is not None:
            values["output_hash"] = output_hash
        if sanitized_output is not None:
            values["sanitized_output_json"] = dict(sanitized_output)
        if failure_reason is not None:
            values["failure_reason"] = failure_reason
        if started_at is not None:
            values["started_at"] = _dt_to_epoch(started_at)
        if ended_at is not None:
            values["ended_at"] = _dt_to_epoch(ended_at)

        with self._tx.session_scope() as session:
            stmt = (
                update(AgentExecutionModel)
                .where(
                    AgentExecutionModel.execution_id == execution_id,
                    AgentExecutionModel.status == expected_status,
                )
                .values(**values)
            )
            result = session.execute(stmt)
            return bool(result.rowcount and result.rowcount > 0)


class SQLAlchemyExecutionEvidenceRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    def append(self, evidence: ExecutionEvidence) -> None:
        with self._tx.session_scope() as session:
            session.add(
                ExecutionEvidenceModel(
                    evidence_id=evidence.evidence_id,
                    execution_id=evidence.execution_id,
                    agent_id=evidence.agent_id,
                    delegation_id=evidence.delegation_id,
                    policy_id=evidence.policy_id,
                    policy_version=evidence.policy_version,
                    tool_id=evidence.tool_id,
                    tool_version=evidence.tool_version,
                    params_hash=evidence.params_hash,
                    approval_id=evidence.approval_id,
                    status=evidence.status,
                    output_hash=evidence.output_hash,
                    sanitized_output_json=evidence.sanitized_output,
                    failure_reason=evidence.failure_reason,
                    started_at=_dt_to_epoch(evidence.started_at),
                    ended_at=_dt_to_epoch(evidence.ended_at),
                    recorded_at=_dt_to_epoch(evidence.recorded_at) or 0,
                )
            )

    def list_for_execution(self, execution_id: str) -> List[ExecutionEvidence]:
        with self._tx.session_scope() as session:
            stmt = (
                select(ExecutionEvidenceModel)
                .where(ExecutionEvidenceModel.execution_id == execution_id)
                .order_by(ExecutionEvidenceModel.recorded_at.asc())
            )
            return [_model_to_evidence(r) for r in session.scalars(stmt).all()]


def build_runtime_repositories(
    tx: Optional[TransactionManager] = None,
) -> Tuple[ToolRepository, ExecutionRepository, ExecutionEvidenceRepository]:
    if isinstance(tx, SQLAlchemyTransactionManager):
        return (
            SQLAlchemyToolRepository(tx),
            SQLAlchemyExecutionRepository(tx),
            SQLAlchemyExecutionEvidenceRepository(tx),
        )
    return (
        InMemoryToolRepository(),
        InMemoryExecutionRepository(),
        InMemoryExecutionEvidenceRepository(),
    )


class AgentRuntimeService:
    """
    Controlled AI Agent Runtime & Secure Tool Execution Coordinator.

    AI planning/proposals remain strictly separated from deterministic
    authorization (`PolicyEngine` + `DelegationEngine` + `CredentialService`).
    """

    def __init__(
        self,
        *,
        delegation_engine: DelegationEngine,
        credential_service: CredentialService,
        policy_engine: PolicyEngine,
        tool_repo: Optional[ToolRepository] = None,
        execution_repo: Optional[ExecutionRepository] = None,
        evidence_repo: Optional[ExecutionEvidenceRepository] = None,
        sandbox_runner: Optional[SandboxRunner] = None,
        audit_repo: Optional[AuditRepository] = None,
        tx: Optional[TransactionManager] = None,
        execution_ttl_seconds: int = DEFAULT_EXECUTION_TTL_SECONDS,
    ) -> None:
        self._engine = delegation_engine
        self._credential_service = credential_service
        self._policy_engine = policy_engine
        self._tx = tx or getattr(delegation_engine, "_tx", None) or NoOpTransactionManager()
        if tool_repo and execution_repo and evidence_repo:
            self._tool_repo = tool_repo
            self._execution_repo = execution_repo
            self._evidence_repo = evidence_repo
        else:
            t_repo, ex_repo, ev_repo = build_runtime_repositories(self._tx)
            self._tool_repo = tool_repo or t_repo
            self._execution_repo = execution_repo or ex_repo
            self._evidence_repo = evidence_repo or ev_repo
        self._sandbox = sandbox_runner or SubprocessSandboxRunner()
        self._audit_repo = audit_repo or getattr(delegation_engine, "_audit_repo", None)
        self._execution_ttl_seconds = execution_ttl_seconds

    def _audit(self, event: str, payload: Dict[str, Any]) -> None:
        if self._audit_repo is None:
            return
        self._audit_repo.append(
            {"event": event, "timestamp": _utcnow().isoformat(), **payload}
        )

    def _record_evidence(self, rec: ExecutionRecord) -> None:
        ev = ExecutionEvidence(
            evidence_id=str(uuid.uuid4()),
            execution_id=rec.execution_id,
            agent_id=rec.agent_id,
            delegation_id=rec.delegation_id,
            policy_id=rec.policy_id,
            policy_version=rec.policy_version,
            tool_id=rec.tool_id,
            tool_version=rec.tool_version,
            params_hash=rec.params_hash,
            approval_id=rec.approval_id,
            status=rec.status,
            output_hash=rec.output_hash,
            sanitized_output=rec.sanitized_output,
            failure_reason=rec.failure_reason,
            started_at=rec.started_at,
            ended_at=rec.ended_at,
            recorded_at=_utcnow(),
        )
        self._evidence_repo.append(ev)

    def register_tool(
        self,
        principal: AuthenticatedPrincipal,
        *,
        tool_id: str,
        controller: str,
        description: str,
        input_schema: Dict[str, Any],
        required_capability: str,
        risk_level: Optional[str] = None,
        resource_constraints: Optional[Dict[str, Any]] = None,
        timeout_seconds: int = 10,
        require_human_approval: bool = False,
        isolation_level: str = "subprocess",
        idempotent: bool = False,
        handler_kind: str = "echo_sanitized",
        enabled: bool = True,
    ) -> ToolDefinition:
        if principal.owner_type != "controller" or principal.owner_id != controller:
            raise AuthorizationError("Only the owning controller may register a tool")
        tid = (tool_id or "").strip()
        if not tid:
            raise InvalidRequestError("tool_id must be non-empty")
        cap = (required_capability or "").strip()
        if not CAPABILITY_RE.match(cap):
            raise InvalidRequestError(
                "required_capability must use exact namespace:action format"
            )
        if handler_kind not in ALLOWED_HANDLERS:
            raise InvalidRequestError(
                f"handler_kind '{handler_kind}' is not in the allowed sandbox handlers"
            )
        if isolation_level not in ISOLATION_LEVELS:
            raise InvalidRequestError(
                f"isolation_level must be one of {ISOLATION_LEVELS}"
            )
        if timeout_seconds < 1 or timeout_seconds > MAX_TOOL_TIMEOUT_SECONDS:
            raise InvalidRequestError(
                f"timeout_seconds must be between 1 and {MAX_TOOL_TIMEOUT_SECONDS}"
            )
        if risk_level is not None and risk_level not in RISK_LEVELS:
            raise InvalidRequestError(f"risk_level must be one of {RISK_LEVELS}")
        effective_risk = classify_risk(cap, policy_risk_level=risk_level)

        with self._tx.transaction():
            next_ver = self._tool_repo.get_latest_version_number(controller, tid) + 1
            tool = ToolDefinition(
                tool_row_id=str(uuid.uuid4()),
                tool_id=tid,
                version=next_ver,
                controller=controller,
                description=(description or "").strip() or tid,
                input_schema=dict(input_schema or {}),
                required_capability=cap,
                risk_level=effective_risk,
                resource_constraints=dict(resource_constraints or {}),
                timeout_seconds=int(timeout_seconds),
                require_human_approval=bool(require_human_approval),
                isolation_level=isolation_level,
                idempotent=bool(idempotent),
                handler_kind=handler_kind,
                enabled=bool(enabled),
                created_at=_utcnow(),
            )
            self._tool_repo.save(tool)
            self._audit(
                "TOOL_REGISTERED",
                {
                    "tool_id": tool.tool_id,
                    "version": tool.version,
                    "controller": tool.controller,
                    "required_capability": tool.required_capability,
                    "handler_kind": tool.handler_kind,
                    "isolation_level": tool.isolation_level,
                },
            )
        return tool

    def list_tools(
        self,
        principal: AuthenticatedPrincipal,
        *,
        controller: Optional[str] = None,
        tool_id: Optional[str] = None,
        enabled_only: bool = False,
    ) -> List[ToolDefinition]:
        if principal.owner_type == "controller":
            if controller is not None and controller != principal.owner_id:
                raise AuthorizationError("Cannot list tools for another controller")
            return self._tool_repo.list_tools(
                controller=principal.owner_id,
                tool_id=tool_id,
                enabled_only=enabled_only,
            )
        if principal.owner_type == "agent":
            agent = self._engine._agent_repo.get(principal.owner_id)
            if agent is None:
                raise ResourceNotFoundError(f"Agent '{principal.owner_id}' not found")
            if controller is not None and controller != agent.controller:
                raise AuthorizationError("Cannot list tools for another controller")
            return self._tool_repo.list_tools(
                controller=agent.controller,
                tool_id=tool_id,
                enabled_only=enabled_only,
            )
        raise AuthorizationError("Unsupported principal type")

    def get_tool(
        self,
        principal: AuthenticatedPrincipal,
        tool_id: str,
        *,
        version: Optional[int] = None,
    ) -> ToolDefinition:
        if principal.owner_type == "controller":
            ctrl = principal.owner_id
        elif principal.owner_type == "agent":
            agent = self._engine._agent_repo.get(principal.owner_id)
            if agent is None:
                raise ResourceNotFoundError(f"Agent '{principal.owner_id}' not found")
            ctrl = agent.controller
        else:
            raise AuthorizationError("Unsupported principal type")

        ver = (
            version
            if version is not None
            else self._tool_repo.get_latest_version_number(ctrl, tool_id)
        )
        if ver <= 0:
            raise ResourceNotFoundError(f"Tool '{tool_id}' not found")
        tool = self._tool_repo.get_version(ctrl, tool_id, ver)
        if tool is None:
            raise ResourceNotFoundError(f"Tool '{tool_id}' v{ver} not found")
        return tool

    def _require_principal_for_agent(
        self, principal: AuthenticatedPrincipal, agent_id: str
    ) -> str:
        agent = self._engine._agent_repo.get(agent_id)
        if agent is None:
            raise ResourceNotFoundError(f"Agent '{agent_id}' not found")
        allowed = (
            principal.owner_type == "agent" and principal.owner_id == agent_id
        ) or (
            principal.owner_type == "controller"
            and principal.owner_id == agent.controller
        )
        if not allowed:
            raise AuthorizationError(
                "Caller is not authorized for this agent's execution"
            )
        return agent.controller

    def propose_action(
        self,
        principal: AuthenticatedPrincipal,
        *,
        agent_id: str,
        delegation_id: str,
        tool_id: str,
        tool_version: int,
        action: str,
        resource: str,
        parameters: Optional[Dict[str, Any]] = None,
        credential: Optional[Dict[str, Any]] = None,
        approval_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        execute_now: bool = True,
    ) -> ExecutionRecord:
        controller = self._require_principal_for_agent(principal, agent_id)
        tool = self._tool_repo.get_version(controller, tool_id, tool_version)
        if tool is None:
            raise ResourceNotFoundError(
                f"Tool '{tool_id}' v{tool_version} is not registered"
            )
        if not tool.enabled:
            raise InvalidRequestError(f"Tool '{tool_id}' v{tool_version} is disabled")
        latest_tool_ver = self._tool_repo.get_latest_version_number(controller, tool_id)
        if latest_tool_ver != tool_version:
            raise InvalidRequestError(
                f"Tool '{tool_id}' v{tool_version} has been superseded by v{latest_tool_ver}"
            )

        params = dict(parameters or {})
        validate_tool_parameters(tool.input_schema, params)
        params_hash = compute_params_hash(params)

        if idempotency_key is not None:
            existing = self._execution_repo.get_by_idempotency(agent_id, idempotency_key)
            if existing is not None:
                if (
                    existing.tool_id != tool_id
                    or existing.tool_version != tool_version
                    or existing.action != action
                    or existing.resource != resource
                    or existing.params_hash != params_hash
                ):
                    raise ConflictError(
                        "idempotency_key already bound to different execution parameters"
                    )
                return existing

        res_ok, res_err = _matches_resource_constraints(resource, tool.resource_constraints)
        now = _utcnow()
        execution_id = str(uuid.uuid4())

        if approval_id is not None:
            bound_exec = self._execution_repo.get_by_approval_id(approval_id)
            if bound_exec is not None and (
                bound_exec.execution_id != execution_id
                or bound_exec.tool_id != tool_id
                or bound_exec.tool_version != tool_version
            ):
                with self._tx.transaction():
                    rec = ExecutionRecord(
                        execution_id=execution_id,
                        controller=controller,
                        agent_id=agent_id,
                        delegation_id=delegation_id,
                        tool_id=tool.tool_id,
                        tool_version=tool.version,
                        action=action,
                        resource=resource,
                        parameters=params,
                        params_hash=params_hash,
                        policy_evaluation_id=None,
                        policy_id=None,
                        policy_version=None,
                        approval_id=None,
                        status="DENIED",
                        idempotency_key=idempotency_key,
                        output_hash=None,
                        sanitized_output=None,
                        failure_reason="APPROVAL_BOUND_TO_OTHER_EXECUTION",
                        expires_at=now + timedelta(seconds=self._execution_ttl_seconds),
                        started_at=None,
                        ended_at=now,
                        created_at=now,
                    )
                    self._execution_repo.create(rec)
                    self._record_evidence(rec)
                    self._audit(
                        "EXECUTION_DENIED",
                        {
                            "execution_id": execution_id,
                            "agent_id": agent_id,
                            "tool_id": tool.tool_id,
                            "tool_version": tool.version,
                            "reason": rec.failure_reason,
                        },
                    )
                return rec

        if not res_ok:
            with self._tx.transaction():
                rec = ExecutionRecord(
                    execution_id=execution_id,
                    controller=controller,
                    agent_id=agent_id,
                    delegation_id=delegation_id,
                    tool_id=tool.tool_id,
                    tool_version=tool.version,
                    action=action,
                    resource=resource,
                    parameters=params,
                    params_hash=params_hash,
                    policy_evaluation_id=None,
                    policy_id=None,
                    policy_version=None,
                    approval_id=approval_id,
                    status="DENIED",
                    idempotency_key=idempotency_key,
                    output_hash=None,
                    sanitized_output=None,
                    failure_reason=res_err or "TOOL_RESOURCE_CONSTRAINT_FAILED",
                    expires_at=now + timedelta(seconds=self._execution_ttl_seconds),
                    started_at=None,
                    ended_at=now,
                    created_at=now,
                )
                self._execution_repo.create(rec)
                self._record_evidence(rec)
                self._audit(
                    "EXECUTION_DENIED",
                    {
                        "execution_id": execution_id,
                        "agent_id": agent_id,
                        "tool_id": tool.tool_id,
                        "tool_version": tool.version,
                        "reason": rec.failure_reason,
                    },
                )
            return rec

        # Evaluate via deterministic PolicyEngine
        ev = self._policy_engine.evaluate(
            principal,
            agent_id=agent_id,
            delegation_id=delegation_id,
            capability=tool.required_capability,
            resource=resource,
            action=action,
            parameters=params,
            credential=credential,
            approval_id=approval_id,
        )

        # Tool-level approval requirement cannot be bypassed even if policy is LOW risk
        if ev.decision == "ALLOW" and tool.require_human_approval and approval_id is None:
            # Force approval requirement via PolicyEngine if tool demands it
            status = "DENIED"
            failure_reason = "TOOL_REQUIRES_HUMAN_APPROVAL"
        elif ev.decision == "DENY":
            status = "DENIED"
            failure_reason = ev.reason_code
        elif ev.decision == "REQUIRE_APPROVAL":
            status = "WAITING_APPROVAL"
            failure_reason = None
        else:
            status = "AUTHORIZED"
            failure_reason = None

        with self._tx.transaction():
            rec = ExecutionRecord(
                execution_id=execution_id,
                controller=controller,
                agent_id=agent_id,
                delegation_id=delegation_id,
                tool_id=tool.tool_id,
                tool_version=tool.version,
                action=action,
                resource=resource,
                parameters=params,
                params_hash=params_hash,
                policy_evaluation_id=ev.evaluation_id,
                policy_id=ev.policy_id,
                policy_version=ev.policy_version,
                approval_id=ev.approval_id,
                status=status,
                idempotency_key=idempotency_key,
                output_hash=None,
                sanitized_output=None,
                failure_reason=failure_reason,
                expires_at=now + timedelta(seconds=self._execution_ttl_seconds),
                started_at=None,
                ended_at=now if status == "DENIED" else None,
                created_at=now,
            )
            self._execution_repo.create(rec)
            self._record_evidence(rec)
            self._audit(
                f"EXECUTION_{status}",
                {
                    "execution_id": execution_id,
                    "agent_id": agent_id,
                    "delegation_id": delegation_id,
                    "tool_id": tool.tool_id,
                    "tool_version": tool.version,
                    "policy_id": ev.policy_id,
                    "policy_version": ev.policy_version,
                    "approval_id": ev.approval_id,
                    "reason": failure_reason,
                },
            )

        if status == "AUTHORIZED" and execute_now:
            return self.execute_authorized(
                principal,
                execution_id,
                credential=credential,
                _skip_policy_recheck_approval=True,
            )
        return rec

    def execute_authorized(
        self,
        principal: AuthenticatedPrincipal,
        execution_id: str,
        *,
        credential: Optional[Dict[str, Any]] = None,
        approval_id: Optional[str] = None,
        _skip_policy_recheck_approval: bool = False,
    ) -> ExecutionRecord:
        now = _utcnow()
        rec = self._execution_repo.get(execution_id)
        if rec is None:
            raise ResourceNotFoundError(f"Execution '{execution_id}' not found")
        self._require_principal_for_agent(principal, rec.agent_id)

        if rec.status in ("SUCCEEDED", "FAILED", "CANCELLED", "DENIED", "EXPIRED"):
            raise ConflictError(
                f"Execution '{execution_id}' is already in terminal state '{rec.status}'"
            )

        if rec.expires_at <= now:
            with self._tx.transaction():
                self._execution_repo.transition_status_atomic(
                    execution_id,
                    rec.status,
                    "EXPIRED",
                    failure_reason="EXECUTION_EXPIRED",
                    ended_at=now,
                )
                updated = self._execution_repo.get(execution_id)
                assert updated is not None
                self._record_evidence(updated)
                return updated

        tool = self._tool_repo.get_version(rec.controller, rec.tool_id, rec.tool_version)
        if (
            tool is None
            or not tool.enabled
            or self._tool_repo.get_latest_version_number(rec.controller, rec.tool_id)
            != rec.tool_version
        ):
            with self._tx.transaction():
                self._execution_repo.transition_status_atomic(
                    execution_id,
                    rec.status,
                    "FAILED",
                    failure_reason="TOOL_UNAVAILABLE_OR_SUPERSEDED",
                    ended_at=now,
                )
                updated = self._execution_repo.get(execution_id)
                assert updated is not None
                self._record_evidence(updated)
                return updated

        # Verify parameter hash integrity
        if compute_params_hash(rec.parameters) != rec.params_hash:
            with self._tx.transaction():
                self._execution_repo.transition_status_atomic(
                    execution_id,
                    rec.status,
                    "FAILED",
                    failure_reason="PARAMS_HASH_MISMATCH",
                    ended_at=now,
                )
                updated = self._execution_repo.get(execution_id)
                assert updated is not None
                self._record_evidence(updated)
                return updated

        # If WAITING_APPROVAL, evaluate via PolicyEngine to consume single-use approval
        if rec.status == "WAITING_APPROVAL":
            if (
                approval_id is not None
                and rec.approval_id is not None
                and approval_id != rec.approval_id
            ):
                with self._tx.transaction():
                    self._execution_repo.transition_status_atomic(
                        execution_id,
                        "WAITING_APPROVAL",
                        "DENIED",
                        failure_reason="APPROVAL_EXECUTION_MISMATCH",
                        ended_at=now,
                    )
                    updated = self._execution_repo.get(execution_id)
                    assert updated is not None
                    self._record_evidence(updated)
                    return updated
            effective_aid = approval_id or rec.approval_id
            ev = self._policy_engine.evaluate(
                principal,
                agent_id=rec.agent_id,
                delegation_id=rec.delegation_id,
                capability=tool.required_capability,
                resource=rec.resource,
                action=rec.action,
                parameters=rec.parameters,
                credential=credential,
                approval_id=effective_aid,
            )
            if ev.decision == "REQUIRE_APPROVAL":
                return rec
            if ev.decision == "DENY":
                with self._tx.transaction():
                    self._execution_repo.transition_status_atomic(
                        execution_id,
                        "WAITING_APPROVAL",
                        "DENIED",
                        policy_evaluation_id=ev.evaluation_id,
                        failure_reason=ev.reason_code,
                        ended_at=now,
                    )
                    updated = self._execution_repo.get(execution_id)
                    assert updated is not None
                    self._record_evidence(updated)
                    return updated
            if ev.policy_id != rec.policy_id or ev.policy_version != rec.policy_version:
                with self._tx.transaction():
                    self._execution_repo.transition_status_atomic(
                        execution_id,
                        "WAITING_APPROVAL",
                        "DENIED",
                        policy_evaluation_id=ev.evaluation_id,
                        failure_reason="STALE_POLICY_VERSION",
                        ended_at=now,
                    )
                    updated = self._execution_repo.get(execution_id)
                    assert updated is not None
                    self._record_evidence(updated)
                    return updated
            with self._tx.transaction():
                ok = self._execution_repo.transition_status_atomic(
                    execution_id,
                    "WAITING_APPROVAL",
                    "AUTHORIZED",
                    policy_evaluation_id=ev.evaluation_id,
                    approval_id=effective_aid,
                )
                if not ok:
                    raise ConflictError("Concurrent execution state transition")
        elif rec.status == "AUTHORIZED" and not _skip_policy_recheck_approval:
            # Revalidate delegation, credential, and policy freshness before running!
            try:
                self._engine.authorize(
                    rec.delegation_id, rec.agent_id, tool.required_capability
                )
            except (AuthorizationError, ResourceNotFoundError, InvalidRequestError) as exc:
                with self._tx.transaction():
                    self._execution_repo.transition_status_atomic(
                        execution_id,
                        "AUTHORIZED",
                        "DENIED",
                        failure_reason=f"DELEGATION_INVALID: {exc}",
                        ended_at=now,
                    )
                    updated = self._execution_repo.get(execution_id)
                    assert updated is not None
                    self._record_evidence(updated)
                    return updated

            if rec.policy_id is None or rec.policy_version is None:
                raise AuthorizationError("Execution missing bound policy version")
            bound_pol = self._policy_engine._policy_repo.get_version(
                rec.controller, rec.policy_id, rec.policy_version
            )
            latest_pol_ver = self._policy_engine._policy_repo.get_latest_version_number(
                rec.controller, rec.policy_id
            )
            pol_stale = (
                bound_pol is None
                or not bound_pol.enabled
                or latest_pol_ver != rec.policy_version
                or (bound_pol.valid_until is not None and now >= bound_pol.valid_until)
            )
            if pol_stale:
                with self._tx.transaction():
                    self._execution_repo.transition_status_atomic(
                        execution_id,
                        "AUTHORIZED",
                        "DENIED",
                        failure_reason="STALE_POLICY_VERSION",
                        ended_at=now,
                    )
                    updated = self._execution_repo.get(execution_id)
                    assert updated is not None
                    self._record_evidence(updated)
                    return updated

            if bound_pol.require_credential and credential is None:
                with self._tx.transaction():
                    self._execution_repo.transition_status_atomic(
                        execution_id,
                        "AUTHORIZED",
                        "DENIED",
                        failure_reason="CREDENTIAL_REQUIRED",
                        ended_at=now,
                    )
                    updated = self._execution_repo.get(execution_id)
                    assert updated is not None
                    self._record_evidence(updated)
                    return updated

            if credential is not None:
                try:
                    c_res = self._credential_service.verify_credential(
                        credential,
                        expected_subject=rec.agent_id,
                        required_capability=tool.required_capability,
                    )
                    if not c_res.get("valid", False):
                        raise CredentialError("credential invalid")
                except CredentialError as exc:
                    with self._tx.transaction():
                        self._execution_repo.transition_status_atomic(
                            execution_id,
                            "AUTHORIZED",
                            "DENIED",
                            failure_reason=f"CREDENTIAL_INVALID: {exc}",
                            ended_at=now,
                        )
                        updated = self._execution_repo.get(execution_id)
                        assert updated is not None
                        self._record_evidence(updated)
                        return updated

        # Atomic AUTHORIZED -> RUNNING transition prevents duplicate execution
        started_at = _utcnow()
        with self._tx.transaction():
            claimed = self._execution_repo.transition_status_atomic(
                execution_id,
                "AUTHORIZED",
                "RUNNING",
                started_at=started_at,
            )
        if not claimed:
            raise ConflictError(
                f"Execution '{execution_id}' could not be claimed (already running or completed)"
            )

        # Execute inside isolated sandbox outside DB transaction
        ok, raw_out, err = self._sandbox.execute(
            tool=tool,
            agent_id=rec.agent_id,
            execution_id=execution_id,
            action=rec.action,
            resource=rec.resource,
            parameters=rec.parameters,
        )
        ended_at = _utcnow()

        with self._tx.transaction():
            if ok and raw_out is not None:
                sanitized, out_hash = sanitize_output(raw_out)
                self._execution_repo.transition_status_atomic(
                    execution_id,
                    "RUNNING",
                    "SUCCEEDED",
                    output_hash=out_hash,
                    sanitized_output=sanitized,
                    ended_at=ended_at,
                )
                audit_event = "EXECUTION_SUCCEEDED"
            else:
                self._execution_repo.transition_status_atomic(
                    execution_id,
                    "RUNNING",
                    "FAILED",
                    failure_reason=err or "sandbox execution failed",
                    ended_at=ended_at,
                )
                audit_event = "EXECUTION_FAILED"

            final_rec = self._execution_repo.get(execution_id)
            assert final_rec is not None
            self._record_evidence(final_rec)
            self._audit(
                audit_event,
                {
                    "execution_id": execution_id,
                    "agent_id": final_rec.agent_id,
                    "tool_id": final_rec.tool_id,
                    "tool_version": final_rec.tool_version,
                    "status": final_rec.status,
                    "output_hash": final_rec.output_hash,
                    "failure_reason": final_rec.failure_reason,
                },
            )
            return final_rec

    def cancel_execution(
        self,
        principal: AuthenticatedPrincipal,
        execution_id: str,
        *,
        reason: Optional[str] = None,
    ) -> ExecutionRecord:
        now = _utcnow()
        with self._tx.transaction():
            rec = self._execution_repo.get(execution_id)
            if rec is None:
                raise ResourceNotFoundError(f"Execution '{execution_id}' not found")
            self._require_principal_for_agent(principal, rec.agent_id)
            if rec.status not in ("PROPOSED", "WAITING_APPROVAL", "AUTHORIZED"):
                raise ConflictError(
                    f"Cannot cancel execution in status '{rec.status}'"
                )
            ok = self._execution_repo.transition_status_atomic(
                execution_id,
                rec.status,
                "CANCELLED",
                failure_reason=reason or "cancelled by caller",
                ended_at=now,
            )
            if not ok:
                raise ConflictError("Concurrent execution state transition")
            updated = self._execution_repo.get(execution_id)
            assert updated is not None
            self._record_evidence(updated)
            self._audit(
                "EXECUTION_CANCELLED",
                {
                    "execution_id": execution_id,
                    "cancelled_by": principal.owner_id,
                    "reason": reason,
                },
            )
            return updated

    def get_execution(
        self, principal: AuthenticatedPrincipal, execution_id: str
    ) -> ExecutionRecord:
        rec = self._execution_repo.get(execution_id)
        if rec is None:
            raise ResourceNotFoundError(f"Execution '{execution_id}' not found")
        self._require_principal_for_agent(principal, rec.agent_id)
        return rec

    def get_execution_evidence(
        self, principal: AuthenticatedPrincipal, execution_id: str
    ) -> List[ExecutionEvidence]:
        rec = self._execution_repo.get(execution_id)
        if rec is None:
            raise ResourceNotFoundError(f"Execution '{execution_id}' not found")
        self._require_principal_for_agent(principal, rec.agent_id)
        return self._evidence_repo.list_for_execution(execution_id)
