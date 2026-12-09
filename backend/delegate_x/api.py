import hmac
import ipaddress
import json
import logging
import os
import re
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from .auth import (
    AuthenticatedPrincipal,
    AuthenticationError,
    AuthService,
    KeyEnrollmentService,
    RateLimitExceededError,
    SlidingWindowRateLimiter,
    build_enrollment_repositories,
)
from .blockchain import (
    BlockchainBridgeService,
    BlockchainClient,
    BlockchainUnavailableError,
    Web3DelegationRegistryClient,
    build_blockchain_repositories,
)
from .commitments import encode_delegation_id
from .credentials import CredentialService
from .crypto import EncryptedFilePrivateKeyStore
from .db import (
    StorageUnavailableError,
    create_db_engine,
    create_session_factory,
    get_database_url,
)
from .engine import (
    DEFAULT_MAX_CHAIN_DEPTH,
    AuthorizationError,
    ConflictError,
    DelegationEngine,
    InvalidRequestError,
    ResourceNotFoundError,
)
from .models import Base
from .policy import PolicyEngine, build_policy_repositories
from .runtime import AgentRuntimeService, build_runtime_repositories
from .repositories import (
    SQLAlchemyTransactionManager,
    build_auth_repositories,
    build_credential_repository,
    build_sqlalchemy_repositories,
)


_LOCAL_DEV_MODES = {"local-demo", "local", "dev", "development"}
_TRUTHY = {"1", "true", "yes", "on"}
_FALSY = {"0", "false", "no", "off"}
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _current_mode() -> str:
    raw = os.getenv("DELEGATE_X_MODE", "").strip().lower()
    return raw or "production"


def _is_local_dev_mode() -> bool:
    return os.getenv("DELEGATE_X_MODE", "").strip().lower() in _LOCAL_DEV_MODES


class _JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field in ("request_id", "method", "path", "status_code", "duration_ms"):
            val = getattr(record, field, None)
            if val is not None:
                payload[field] = val
        return json.dumps(payload, separators=(",", ":"))


def _build_api_logger() -> logging.Logger:
    logger = logging.getLogger("delegate_x.api")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(_JsonLogFormatter())
        logger.addHandler(handler)
    logger.setLevel(os.getenv("DELEGATE_X_LOG_LEVEL", "INFO").upper())
    logger.propagate = False
    return logger


api_logger = _build_api_logger()

_service_metrics: Dict[str, int] = {
    "requests_total": 0,
    "errors_5xx_total": 0,
    "rate_limited_total": 0,
    "auth_failures_total": 0,
}


def validate_production_config() -> None:
    """Fail closed at startup if required production configuration is missing or unsafe."""
    if _is_local_dev_mode():
        return

    auto_ddl = os.getenv("DELEGATE_X_AUTO_CREATE_TABLES")
    if auto_ddl is not None and auto_ddl.strip().lower() in _TRUTHY:
        raise RuntimeError(
            "DELEGATE_X_AUTO_CREATE_TABLES must be false outside local-development mode"
        )

    strict_reg = os.getenv("DELEGATE_X_STRICT_AGENT_REGISTRATION")
    if strict_reg is not None and strict_reg.strip().lower() in _FALSY:
        raise RuntimeError(
            "DELEGATE_X_STRICT_AGENT_REGISTRATION cannot be disabled outside local-development mode"
        )

    db_url = (os.getenv("DATABASE_URL") or os.getenv("DELEGATE_X_DATABASE_URL") or "").strip()
    if not db_url:
        raise RuntimeError("DATABASE_URL is required outside local-development mode")
    if db_url.lower().startswith("sqlite"):
        raise RuntimeError("SQLite is not permitted outside local-development mode")

    master_key = (os.getenv("DELEGATE_X_KEYSTORE_MASTER_KEY") or "").strip()
    if len(master_key) < 16:
        raise RuntimeError(
            "DELEGATE_X_KEYSTORE_MASTER_KEY (>= 16 chars) is required outside local-development mode"
        )

    cors_raw = (os.getenv("DELEGATE_X_CORS_ORIGINS") or "").strip()
    if not cors_raw:
        raise RuntimeError("DELEGATE_X_CORS_ORIGINS is required outside local-development mode")
    origins = [o.strip() for o in cors_raw.split(",") if o.strip()]
    if not origins or any(o == "*" or not o.startswith("https://") for o in origins):
        raise RuntimeError(
            "DELEGATE_X_CORS_ORIGINS must list explicit https:// origins in production"
        )


def _configured_int(env_var: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(env_var)
    if not raw:
        return default
    try:
        value = int(raw)
        return value if value >= minimum else default
    except ValueError:
        return default


def _configured_cors_origins() -> List[str]:
    raw = os.getenv(
        "DELEGATE_X_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
    )
    origins = [o.strip() for o in raw.split(",") if o.strip()]
    return origins or ["http://localhost:5173", "http://127.0.0.1:5173"]


def create_persistent_engine(
    database_url: Optional[str] = None,
    *,
    auto_create_tables: Optional[bool] = None,
    keystore_dir: Optional[str] = None,
) -> DelegationEngine:
    url = database_url or get_database_url()
    db_engine = create_db_engine(url)
    if auto_create_tables is not None:
        should_create = auto_create_tables
    else:
        raw_auto = os.getenv("DELEGATE_X_AUTO_CREATE_TABLES")
        if not _is_local_dev_mode():
            if raw_auto is not None and raw_auto.strip().lower() in _TRUTHY:
                raise RuntimeError(
                    "DELEGATE_X_AUTO_CREATE_TABLES must be false outside local-development mode; run 'alembic upgrade head'"
                )
            should_create = False
        else:
            should_create = (
                raw_auto.strip().lower() in _TRUTHY if raw_auto is not None else True
            )
    if should_create:
        Base.metadata.create_all(bind=db_engine)
    session_factory = create_session_factory(db_engine)
    tx, agents, delegations, revocations, audit_log, keys = (
        build_sqlalchemy_repositories(session_factory)
    )
    resolved_keystore_dir = keystore_dir or os.getenv(
        "DELEGATE_X_KEYSTORE_DIR", "./.delegate_x_keys"
    )
    private_key_store = EncryptedFilePrivateKeyStore(resolved_keystore_dir)
    return DelegationEngine(
        max_chain_depth=_configured_int(
            "DELEGATE_X_MAX_CHAIN_DEPTH", DEFAULT_MAX_CHAIN_DEPTH
        ),
        agents=agents,
        delegations=delegations,
        revocations=revocations,
        audit_log=audit_log,
        keys=keys,
        private_key_store=private_key_store,
        transaction_manager=tx,
    )


def build_auth_service(target_engine: DelegationEngine) -> AuthService:
    challenge_repo = None
    nonce_repo = None
    if isinstance(target_engine._tx, SQLAlchemyTransactionManager):
        challenge_repo, nonce_repo = build_auth_repositories(target_engine._tx)
    return AuthService(
        key_repo=target_engine._key_repo,
        audit_repo=target_engine._audit_repo,
        challenge_repo=challenge_repo,
        nonce_repo=nonce_repo,
        crypto_provider=target_engine._crypto,
        transaction_manager=target_engine._tx,
    )


engine = create_persistent_engine()
_auth_cache: dict[int, AuthService] = {}
_enroll_cache: dict[int, KeyEnrollmentService] = {}
_cred_cache: dict[int, CredentialService] = {}
_bridge_cache: dict[int, BlockchainBridgeService] = {}
_policy_cache: dict[int, PolicyEngine] = {}
_runtime_cache: dict[int, AgentRuntimeService] = {}
_custom_blockchain_client: Optional[BlockchainClient] = None


def set_blockchain_client(client: Optional[BlockchainClient]) -> None:
    global _custom_blockchain_client
    _custom_blockchain_client = client
    _bridge_cache.clear()


def _build_blockchain_client() -> BlockchainClient:
    if _custom_blockchain_client is not None:
        return _custom_blockchain_client
    rpc_url = os.getenv("DELEGATE_X_RPC_URL", "").strip()
    contract_addr = os.getenv("DELEGATE_X_CONTRACT_ADDRESS", "").strip()
    chain_id = _configured_int("DELEGATE_X_CHAIN_ID", 31337)
    if not rpc_url or not contract_addr:
        raise BlockchainUnavailableError("blockchain adapter not configured")
    return Web3DelegationRegistryClient(
        rpc_url=rpc_url,
        chain_id=chain_id,
        contract_address=contract_addr,
    )


def get_engine() -> DelegationEngine:
    return engine


def get_blockchain_bridge(
    eng: DelegationEngine = Depends(get_engine),
) -> BlockchainBridgeService:
    key = id(eng)
    svc = _bridge_cache.get(key)
    if svc is None or svc._engine is not eng:
        client = _build_blockchain_client()
        cred_repo = None
        assoc_repo = tx_repo = event_repo = cp_repo = evm_chal_repo = nonce_repo = block_repo = None
        if isinstance(eng._tx, SQLAlchemyTransactionManager):
            cred_repo = build_credential_repository(eng._tx)
            (
                assoc_repo,
                tx_repo,
                event_repo,
                cp_repo,
                evm_chal_repo,
                nonce_repo,
                block_repo,
            ) = build_blockchain_repositories(eng._tx)
        svc = BlockchainBridgeService(
            engine=eng,
            client=client,
            audit_repo=eng._audit_repo,
            credential_repo=cred_repo,
            assoc_repo=assoc_repo,
            tx_repo=tx_repo,
            event_repo=event_repo,
            checkpoint_repo=cp_repo,
            evm_challenge_repo=evm_chal_repo,
            nonce_repo=nonce_repo,
            block_repo=block_repo,
            transaction_manager=eng._tx,
            required_confirmations=_configured_int("DELEGATE_X_CONFIRMATIONS", 1),
        )
        _bridge_cache[key] = svc
    return svc


def build_credential_service(target_engine: DelegationEngine) -> CredentialService:
    cred_repo = None
    if isinstance(target_engine._tx, SQLAlchemyTransactionManager):
        cred_repo = build_credential_repository(target_engine._tx)
    return CredentialService(
        key_repo=target_engine._key_repo,
        revocation_repo=target_engine._revocation_repo,
        audit_repo=target_engine._audit_repo,
        private_key_store=target_engine._private_key_store,
        credential_repo=cred_repo,
        crypto_provider=target_engine._crypto,
        transaction_manager=target_engine._tx,
        max_chain_depth=target_engine.max_chain_depth,
    )


def get_credential_service(
    eng: DelegationEngine = Depends(get_engine),
) -> CredentialService:
    key = id(eng)
    svc = _cred_cache.get(key)
    if svc is None or svc._key_repo is not eng._key_repo:
        svc = build_credential_service(eng)
        _cred_cache[key] = svc
    return svc


def get_policy_engine(
    eng: DelegationEngine = Depends(get_engine),
) -> PolicyEngine:
    key = id(eng)
    svc = _policy_cache.get(key)
    if svc is None or svc._engine is not eng:
        cred_svc = get_credential_service(eng)
        p_repo, a_repo, e_repo = build_policy_repositories(eng._tx)
        svc = PolicyEngine(
            delegation_engine=eng,
            credential_service=cred_svc,
            policy_repo=p_repo,
            approval_repo=a_repo,
            evaluation_repo=e_repo,
            audit_repo=eng._audit_repo,
            tx=eng._tx,
        )
        _policy_cache[key] = svc
    return svc


def get_runtime_service(
    eng: DelegationEngine = Depends(get_engine),
) -> AgentRuntimeService:
    key = id(eng)
    svc = _runtime_cache.get(key)
    if svc is None or svc._engine is not eng:
        cred_svc = get_credential_service(eng)
        pol_eng = get_policy_engine(eng)
        t_repo, ex_repo, ev_repo = build_runtime_repositories(eng._tx)
        svc = AgentRuntimeService(
            delegation_engine=eng,
            credential_service=cred_svc,
            policy_engine=pol_eng,
            tool_repo=t_repo,
            execution_repo=ex_repo,
            evidence_repo=ev_repo,
            audit_repo=eng._audit_repo,
            tx=eng._tx,
        )
        _runtime_cache[key] = svc
    return svc


auth_rate_limiter = SlidingWindowRateLimiter(
    max_requests=_configured_int("DELEGATE_X_RATE_LIMIT_AUTH", 30)
)
api_rate_limiter = SlidingWindowRateLimiter(
    max_requests=_configured_int("DELEGATE_X_RATE_LIMIT_API", 120)
)


def get_auth_service(
    eng: DelegationEngine = Depends(get_engine),
) -> AuthService:
    key = id(eng)
    svc = _auth_cache.get(key)
    if svc is None or svc._key_repo is not eng._key_repo:
        svc = build_auth_service(eng)
        _auth_cache[key] = svc
    return svc


def get_enrollment_service(
    eng: DelegationEngine = Depends(get_engine),
) -> KeyEnrollmentService:
    key = id(eng)
    svc = _enroll_cache.get(key)
    if svc is None or svc._key_repo is not eng._key_repo:
        b_repo, n_repo = build_enrollment_repositories(eng._tx)
        svc = KeyEnrollmentService(
            key_repo=eng._key_repo,
            agent_repo=eng._agent_repo,
            audit_repo=eng._audit_repo,
            bootstrap_repo=b_repo,
            enroll_nonce_repo=n_repo,
            crypto_provider=eng._crypto,
            transaction_manager=eng._tx,
        )
        _enroll_cache[key] = svc
    return svc


def _trusted_proxy_networks() -> List[ipaddress._BaseNetwork]:
    raw = os.getenv("DELEGATE_X_TRUSTED_PROXIES", "")
    nets: List[ipaddress._BaseNetwork] = []
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return nets


def _ip_in_networks(ip_str: str, networks: List[ipaddress._BaseNetwork]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def _client_key(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    trusted = _trusted_proxy_networks()
    if not trusted or not _ip_in_networks(peer, trusted):
        return peer
    xff = request.headers.get("x-forwarded-for", "")
    if not xff:
        return peer
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    for hop in reversed(hops):
        if not _ip_in_networks(hop, trusted):
            return hop
    return hops[0] if hops else peer


def rate_limit_auth(request: Request) -> None:
    try:
        auth_rate_limiter.check(f"auth:{_client_key(request)}")
    except RateLimitExceededError as exc:
        _service_metrics["rate_limited_total"] += 1
        raise HTTPException(
            status_code=429,
            detail="rate limit exceeded",
            headers={"Retry-After": str(exc.retry_after_seconds)},
        )


def rate_limit_api(request: Request) -> None:
    try:
        api_rate_limiter.check(f"api:{_client_key(request)}")
    except RateLimitExceededError as exc:
        _service_metrics["rate_limited_total"] += 1
        raise HTTPException(
            status_code=429,
            detail="rate limit exceeded",
            headers={"Retry-After": str(exc.retry_after_seconds)},
        )


async def require_principal(
    request: Request,
    x_delegate_key_id: Optional[str] = Header(default=None),
    x_delegate_timestamp: Optional[str] = Header(default=None),
    x_delegate_nonce: Optional[str] = Header(default=None),
    x_delegate_signature: Optional[str] = Header(default=None),
    auth: AuthService = Depends(get_auth_service),
) -> AuthenticatedPrincipal:
    raw_body = await request.body()
    try:
        return auth.authenticate_request(
            method=request.method,
            path=request.url.path,
            raw_body=raw_body,
            key_id=x_delegate_key_id,
            timestamp_raw=x_delegate_timestamp,
            nonce=x_delegate_nonce,
            signature=x_delegate_signature,
        )
    except AuthenticationError as exc:
        _service_metrics["auth_failures_total"] += 1
        raise HTTPException(status_code=401, detail=str(exc))
    except (StorageUnavailableError, SQLAlchemyError):
        raise HTTPException(status_code=503, detail="database unavailable")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    validate_production_config()
    api_logger.info("service startup mode=%s", _current_mode())
    yield


app = FastAPI(
    title="DELEGATE-X API",
    version="0.3.0",
    description="Local prototype with Ed25519 asymmetric signing and proof-of-possession caller authentication.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_configured_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=[
        "Content-Type",
        "X-DELEGATE-KEY-ID",
        "X-DELEGATE-TIMESTAMP",
        "X-DELEGATE-NONCE",
        "X-DELEGATE-SIGNATURE",
    ],
)


@app.middleware("http")
async def _observability_middleware(request: Request, call_next):
    incoming_id = (request.headers.get("x-request-id") or "").strip()
    request_id = incoming_id if _SAFE_REQUEST_ID_RE.match(incoming_id) else uuid.uuid4().hex
    request.state.request_id = request_id
    started = time.perf_counter()
    _service_metrics["requests_total"] += 1
    try:
        response = await call_next(request)
    except Exception:
        _service_metrics["errors_5xx_total"] += 1
        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        api_logger.error(
            "unhandled request exception",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": 500,
                "duration_ms": duration_ms,
            },
        )
        raise
    if response.status_code >= 500:
        _service_metrics["errors_5xx_total"] += 1
    duration_ms = round((time.perf_counter() - started) * 1000, 2)
    response.headers["X-Request-ID"] = request_id
    api_logger.info(
        "http request completed",
        extra={
            "request_id": request_id,
            "method": request.method,
            "path": request.url.path,
            "status_code": response.status_code,
            "duration_ms": duration_ms,
        },
    )
    return response


@app.exception_handler(BlockchainUnavailableError)
def _blockchain_unavailable_handler(
    _request: Request, _exc: BlockchainUnavailableError
) -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={"detail": "blockchain service unavailable"},
    )


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ChallengeIn(StrictModel):
    owner_type: str = Field(pattern="^(agent|controller)$")
    owner_id: str = Field(min_length=1, max_length=120)
    key_id: Optional[str] = Field(default=None, max_length=64)

    @field_validator("owner_id", "key_id", mode="before")
    @classmethod
    def strip_fields(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip() or None
        return value


class ChallengeVerifyIn(StrictModel):
    challenge_id: str = Field(min_length=1, max_length=64)
    signature: str = Field(min_length=1, max_length=256)

    @field_validator("challenge_id", "signature", mode="before")
    @classmethod
    def strip_required(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value


class AgentIn(StrictModel):
    agent_id: str = Field(min_length=2, max_length=80)
    controller: str = Field(min_length=2, max_length=120)
    display_name: str = Field(default="", max_length=120)

    @field_validator("agent_id", "controller", mode="before")
    @classmethod
    def strip_required(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("display_name", mode="before")
    @classmethod
    def strip_optional(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value


class DelegationIn(StrictModel):
    issuer: str = Field(min_length=1)
    subject: str = Field(min_length=1)
    capabilities: List[str] = Field(min_length=1, max_length=30)
    ttl_seconds: int = Field(default=3600, ge=1, le=86400)
    parent_id: Optional[str] = None
    controller_approval: Optional[str] = None

    @field_validator("issuer", "subject", mode="before")
    @classmethod
    def strip_required(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("parent_id", "controller_approval", mode="before")
    @classmethod
    def strip_nullable(cls, value: object) -> object:
        if isinstance(value, str):
            cleaned = value.strip()
            return cleaned or None
        return value


class AuthorizeIn(StrictModel):
    delegation_id: str = Field(min_length=1)
    acting_agent: str = Field(min_length=1)
    capability: str = Field(min_length=1)

    @field_validator("delegation_id", "acting_agent", "capability", mode="before")
    @classmethod
    def strip_required(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value


class RevokeIn(StrictModel):
    revoker: Optional[str] = None

    @field_validator("revoker", mode="before")
    @classmethod
    def strip_optional(cls, value: object) -> object:
        if isinstance(value, str):
            cleaned = value.strip()
            return cleaned or None
        return value


class CredentialIssueIn(StrictModel):
    delegation_id: str = Field(min_length=1)

    @field_validator("delegation_id", mode="before")
    @classmethod
    def strip_required(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value


class CredentialVerifyIn(StrictModel):
    credential: dict
    expected_subject: Optional[str] = None
    required_capability: Optional[str] = None
    ancestor_credentials: Optional[dict] = None


class PresentationCreateIn(StrictModel):
    credential_id: str = Field(min_length=1)

    @field_validator("credential_id", mode="before")
    @classmethod
    def strip_required(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value


class PresentationVerifyIn(StrictModel):
    presentation: dict
    expected_holder: Optional[str] = None
    required_capability: Optional[str] = None


class EvmChallengeIn(StrictModel):
    owner_type: str = Field(pattern="^(agent|controller)$")
    owner_id: str = Field(min_length=1, max_length=120)
    evm_address: str = Field(min_length=42, max_length=42)

    @field_validator("owner_id", "evm_address", mode="before")
    @classmethod
    def strip_required(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value


class IdentityAssociateIn(StrictModel):
    owner_type: str = Field(pattern="^(agent|controller)$")
    owner_id: str = Field(min_length=1, max_length=120)
    evm_address: str = Field(min_length=42, max_length=42)
    verification_mode: str = Field(
        default="evm_signed_challenge",
        pattern="^(evm_signed_challenge|trusted_controller_assertion)$",
    )
    challenge_id: Optional[str] = Field(default=None, max_length=64)
    evm_signature: Optional[str] = Field(default=None, max_length=256)

    @field_validator("owner_id", "evm_address", mode="before")
    @classmethod
    def strip_required(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("challenge_id", "evm_signature", mode="before")
    @classmethod
    def strip_optional(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip() or None
        return value


def run(call):
    try:
        return call()
    except InvalidRequestError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    except ResourceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except BlockchainUnavailableError:
        raise HTTPException(status_code=503, detail="blockchain service unavailable")
    except (StorageUnavailableError, SQLAlchemyError):
        raise HTTPException(status_code=503, detail="database unavailable")


def _require_agent_or_controller(
    principal: AuthenticatedPrincipal,
    agent_id: str,
    eng: DelegationEngine,
) -> None:
    agent = eng._agent_repo.get(agent_id)
    if not agent:
        raise ResourceNotFoundError("agent not found")
    is_agent = principal.owner_type == "agent" and hmac.compare_digest(
        principal.owner_id, agent_id
    )
    is_controller = principal.owner_type == "controller" and hmac.compare_digest(
        principal.owner_id, agent.controller
    )
    if not (is_agent or is_controller):
        raise AuthorizationError(
            "caller is not authorized to manage this agent's keys"
        )


def _resolve_tenant_controller(
    principal: AuthenticatedPrincipal,
    eng: DelegationEngine,
) -> str:
    if principal.owner_type == "controller":
        clean = (principal.owner_id or "").strip()
        if not clean:
            raise AuthorizationError("controller tenant ownership could not be resolved")
        return clean
    if principal.owner_type == "agent":
        agent = eng._agent_repo.get(principal.owner_id)
        if agent is None or not (agent.controller or "").strip():
            raise AuthorizationError("agent tenant ownership could not be resolved")
        return agent.controller
    raise AuthorizationError("unsupported principal type for tenant resolution")


def _paginate(items: list, limit: Optional[int], offset: int) -> list:
    sliced = items[offset:]
    return sliced[:limit] if limit is not None else sliced


def _tenant_agents_and_delegations(
    tenant_ctrl: str,
    eng: DelegationEngine,
):
    agents = [
        a for a in eng.list_agents() if hmac.compare_digest(a.controller, tenant_ctrl)
    ]
    agent_ids = {a.agent_id for a in agents}
    delegations = [
        d
        for d in eng.list_delegations()
        if d.get("issuer") in agent_ids and d.get("subject") in agent_ids
    ]
    delegation_ids = {d["delegation_id"] for d in delegations}
    return agents, agent_ids, delegations, delegation_ids


def _audit_entry_belongs_to_tenant(
    entry: dict,
    tenant_ctrl: str,
    tenant_agents: set[str],
    tenant_delegations: set[str],
) -> bool:
    if entry.get("controller") == tenant_ctrl or entry.get("controller_id") == tenant_ctrl:
        return True
    if entry.get("owner_type") == "controller" and entry.get("owner_id") == tenant_ctrl:
        return True
    if entry.get("owner_type") == "agent" and entry.get("owner_id") in tenant_agents:
        return True
    if (
        entry.get("agent_id") in tenant_agents
        or entry.get("issuer") in tenant_agents
        or entry.get("subject") in tenant_agents
    ):
        return True
    if entry.get("delegation_id") in tenant_delegations:
        return True
    return False


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "delegate-x",
        "version": "0.3.0",
        "mode": _current_mode(),
    }


@app.get("/ready")
def ready(eng: DelegationEngine = Depends(get_engine)):
    if not isinstance(eng._tx, SQLAlchemyTransactionManager):
        return {"status": "ready", "database": "in-memory", "mode": _current_mode()}
    try:
        with eng._tx._session_factory() as session:
            session.execute(text("SELECT 1"))
    except SQLAlchemyError:
        raise HTTPException(
            status_code=503,
            detail={"status": "not_ready", "database": "unavailable"},
        )
    return {"status": "ready", "database": "ok", "mode": _current_mode()}


@app.get("/metrics")
def metrics():
    lines = [
        f"delegate_x_requests_total {_service_metrics['requests_total']}",
        f"delegate_x_errors_5xx_total {_service_metrics['errors_5xx_total']}",
        f"delegate_x_rate_limited_total {_service_metrics['rate_limited_total']}",
        f"delegate_x_auth_failures_total {_service_metrics['auth_failures_total']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@app.post("/auth/challenge", dependencies=[Depends(rate_limit_auth)])
def issue_auth_challenge(
    body: ChallengeIn,
    auth: AuthService = Depends(get_auth_service),
):
    c = run(lambda: auth.issue_challenge(body.owner_type, body.owner_id, body.key_id))
    return {
        "challenge_id": c.challenge_id,
        "nonce": c.nonce,
        "owner_type": c.owner_type,
        "owner_id": c.owner_id,
        "key_id": c.key_id,
        "expires_at": c.expires_at,
        "domain": "DELEGATE-X:v1:challenge",
    }


@app.post("/auth/verify", dependencies=[Depends(rate_limit_auth)])
def verify_auth_challenge(
    body: ChallengeVerifyIn,
    auth: AuthService = Depends(get_auth_service),
):
    principal = run(lambda: auth.verify_challenge(body.challenge_id, body.signature))
    return {
        "authenticated": True,
        "owner_type": principal.owner_type,
        "owner_id": principal.owner_id,
        "key_id": principal.key_id,
    }


@app.post("/agents", status_code=201, dependencies=[Depends(rate_limit_api)])
async def register_agent(
    request: Request,
    body: AgentIn,
    x_delegate_key_id: Optional[str] = Header(default=None),
    x_delegate_timestamp: Optional[str] = Header(default=None),
    x_delegate_nonce: Optional[str] = Header(default=None),
    x_delegate_signature: Optional[str] = Header(default=None),
    eng: DelegationEngine = Depends(get_engine),
    auth: AuthService = Depends(get_auth_service),
):
    raw_body = await request.body()
    mode = os.getenv("DELEGATE_X_MODE", "").strip().lower()
    is_local_dev = mode in {"local-demo", "local", "dev", "development"}
    strict_env = os.getenv("DELEGATE_X_STRICT_AGENT_REGISTRATION")
    strict_disabled = (
        strict_env is not None
        and strict_env.strip().lower() in {"0", "false", "no", "off"}
    )
    if not is_local_dev and strict_disabled:
        raise HTTPException(
            status_code=503,
            detail="strict agent registration cannot be disabled outside local-development mode",
        )

    strict_mode = (
        not is_local_dev
        or (strict_env is not None and strict_env.strip().lower() in {"1", "true", "yes", "on"})
    )
    has_auth_headers = any(
        h is not None
        for h in (
            x_delegate_key_id,
            x_delegate_timestamp,
            x_delegate_nonce,
            x_delegate_signature,
        )
    )
    existing_ctrl_key = eng._key_repo.get_active_for_owner(
        "controller", body.controller
    )
    require_auth = has_auth_headers or (
        strict_mode and (not is_local_dev or existing_ctrl_key is not None)
    )
    if require_auth:
        try:
            principal = auth.authenticate_request(
                method=request.method,
                path=request.url.path,
                raw_body=raw_body,
                key_id=x_delegate_key_id,
                timestamp_raw=x_delegate_timestamp,
                nonce=x_delegate_nonce,
                signature=x_delegate_signature,
            )
        except AuthenticationError as exc:
            raise HTTPException(status_code=401, detail=str(exc))
        if principal.owner_type != "controller" or not hmac.compare_digest(
            principal.owner_id, body.controller
        ):
            raise HTTPException(
                status_code=403,
                detail="caller is not authorized to register agents for this controller",
            )

    return run(
        lambda: eng.register_agent(
            body.agent_id, body.controller, body.display_name
        ).__dict__
    )


@app.get("/agents", dependencies=[Depends(rate_limit_api)])
def list_agents(
    limit: Optional[int] = Query(default=None, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
):
    def _execute():
        tenant_ctrl = _resolve_tenant_controller(principal, eng)
        agents, _, _, _ = _tenant_agents_and_delegations(tenant_ctrl, eng)
        return _paginate([a.__dict__ for a in agents], limit, offset)

    return run(_execute)


@app.post("/delegations", status_code=201, dependencies=[Depends(rate_limit_api)])
def issue_delegation(
    body: DelegationIn,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
):
    def _execute():
        issuer_agent = eng._agent_repo.get(body.issuer)
        if not issuer_agent:
            raise ResourceNotFoundError("issuer and subject must be registered agents")

        if body.parent_id is None:
            if principal.owner_type != "controller" or not hmac.compare_digest(
                principal.owner_id, issuer_agent.controller
            ):
                raise AuthorizationError(
                    "root delegation requires authenticated controller proof-of-possession"
                )
            if body.controller_approval and not hmac.compare_digest(
                body.controller_approval, principal.owner_id
            ):
                raise AuthorizationError("controller_approval does not match caller")
            controller_identity = principal.owner_id
        else:
            if principal.owner_type != "agent" or not hmac.compare_digest(
                principal.owner_id, body.issuer
            ):
                raise AuthorizationError(
                    "authenticated caller does not match delegation issuer"
                )
            controller_identity = None

        return eng.issue_delegation(
            body.issuer,
            body.subject,
            body.capabilities,
            body.ttl_seconds,
            body.parent_id,
            controller_identity,
        ).__dict__

    return run(_execute)


@app.get("/delegations", dependencies=[Depends(rate_limit_api)])
def list_delegations(
    limit: Optional[int] = Query(default=None, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
):
    def _execute():
        tenant_ctrl = _resolve_tenant_controller(principal, eng)
        _, _, delegations, _ = _tenant_agents_and_delegations(tenant_ctrl, eng)
        return _paginate(delegations, limit, offset)

    return run(_execute)


@app.post("/authorize", dependencies=[Depends(rate_limit_api)])
def authorize(
    body: AuthorizeIn,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
):
    def _execute():
        if principal.owner_type != "agent" or not hmac.compare_digest(
            principal.owner_id, body.acting_agent
        ):
            raise AuthorizationError(
                "authenticated caller cannot act on behalf of another agent"
            )
        return eng.authorize(body.delegation_id, principal.owner_id, body.capability)

    return run(_execute)


@app.post(
    "/delegations/{delegation_id}/revoke", dependencies=[Depends(rate_limit_api)]
)
def revoke(
    delegation_id: str,
    body: Optional[RevokeIn] = None,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
):
    def _execute():
        d = eng._delegation_repo.get(delegation_id)
        if not d:
            raise ResourceNotFoundError("delegation not found")
        issuer_agent = eng._agent_repo.get(d.issuer)
        is_issuer = principal.owner_type == "agent" and hmac.compare_digest(
            principal.owner_id, d.issuer
        )
        is_controller = (
            issuer_agent is not None
            and principal.owner_type == "controller"
            and hmac.compare_digest(principal.owner_id, issuer_agent.controller)
        )
        if not (is_issuer or is_controller):
            raise AuthorizationError(
                "only the authenticated issuing agent or its controller may revoke this delegation"
            )
        if body and body.revoker and not hmac.compare_digest(
            body.revoker, principal.owner_id
        ):
            raise AuthorizationError("revoker does not match authenticated caller")
        return {"revoked": eng.revoke(delegation_id, principal.owner_id)}

    return run(_execute)


@app.get("/agents/{agent_id}/keys", dependencies=[Depends(rate_limit_api)])
def list_agent_keys(
    agent_id: str,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
):
    def _execute():
        _require_agent_or_controller(principal, agent_id, eng)
        return [asdict(k) for k in eng.list_agent_keys(agent_id)]

    return run(_execute)


@app.post("/agents/{agent_id}/keys/rotate", dependencies=[Depends(rate_limit_api)])
def rotate_agent_key(
    agent_id: str,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
):
    def _execute():
        _require_agent_or_controller(principal, agent_id, eng)
        return asdict(eng.rotate_agent_key(agent_id))

    return run(_execute)


class KeyEnrollIn(StrictModel):
    owner_type: str = Field(pattern="^(agent|controller)$")
    owner_id: str = Field(min_length=1, max_length=120)
    public_key_b64: str = Field(min_length=32, max_length=128)
    timestamp: int
    nonce: str = Field(min_length=8, max_length=128)
    signature: str = Field(min_length=1, max_length=256)
    rotate_previous_key_id: Optional[str] = Field(default=None, max_length=64)


class KeyBootstrapIn(StrictModel):
    controller_id: str = Field(min_length=1, max_length=120)
    bootstrap_token: str = Field(min_length=16, max_length=256)
    public_key_b64: str = Field(min_length=32, max_length=128)
    timestamp: int
    nonce: str = Field(min_length=8, max_length=128)
    signature: str = Field(min_length=1, max_length=256)


@app.post("/keys/enroll", status_code=201, dependencies=[Depends(rate_limit_auth)])
def enroll_key(
    body: KeyEnrollIn,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    enroll: KeyEnrollmentService = Depends(get_enrollment_service),
):
    return run(
        lambda: asdict(
            enroll.enroll_authenticated(
                principal,
                owner_type=body.owner_type,
                owner_id=body.owner_id,
                public_key_b64=body.public_key_b64,
                timestamp=body.timestamp,
                nonce=body.nonce,
                signature=body.signature,
                rotate_previous_key_id=body.rotate_previous_key_id,
            )
        )
    )


@app.post("/keys/bootstrap", status_code=201, dependencies=[Depends(rate_limit_auth)])
def bootstrap_controller_key(
    body: KeyBootstrapIn,
    enroll: KeyEnrollmentService = Depends(get_enrollment_service),
):
    return run(
        lambda: asdict(
            enroll.enroll_bootstrap(
                controller_id=body.controller_id,
                bootstrap_token=body.bootstrap_token,
                public_key_b64=body.public_key_b64,
                timestamp=body.timestamp,
                nonce=body.nonce,
                signature=body.signature,
            )
        )
    )


@app.post("/keys/{key_id}/revoke", dependencies=[Depends(rate_limit_api)])
def revoke_key(
    key_id: str,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
):
    def _execute():
        record = eng._key_repo.get(key_id)
        if not record:
            raise ResourceNotFoundError("key not found")
        if record.owner_type == "agent":
            _require_agent_or_controller(principal, record.owner_id, eng)
        elif not (
            principal.owner_type == "controller"
            and hmac.compare_digest(principal.owner_id, record.owner_id)
        ):
            raise AuthorizationError(
                "caller is not authorized to revoke this controller key"
            )
        return asdict(eng.revoke_key(key_id))

    return run(_execute)


@app.post("/credentials/issue", status_code=201, dependencies=[Depends(rate_limit_api)])
def issue_credential(
    body: CredentialIssueIn,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
    creds: CredentialService = Depends(get_credential_service),
):
    def _execute():
        d = eng._delegation_repo.get(body.delegation_id)
        if not d:
            raise ResourceNotFoundError("delegation not found")
        _require_agent_or_controller(principal, d.issuer, eng)
        return creds.issue_from_delegation(eng, body.delegation_id)

    return run(_execute)


@app.get("/credentials/{credential_id}", dependencies=[Depends(rate_limit_api)])
def get_credential(
    credential_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_principal),
    creds: CredentialService = Depends(get_credential_service),
):
    return run(lambda: creds.get_credential(credential_id))


@app.post("/credentials/verify", dependencies=[Depends(rate_limit_api)])
def verify_credential(
    body: CredentialVerifyIn,
    _principal: AuthenticatedPrincipal = Depends(require_principal),
    creds: CredentialService = Depends(get_credential_service),
):
    return run(
        lambda: creds.verify_credential(
            body.credential,
            expected_subject=body.expected_subject,
            required_capability=body.required_capability,
            ancestor_credentials=body.ancestor_credentials,
        )
    )


@app.post("/presentations", status_code=201, dependencies=[Depends(rate_limit_api)])
def create_presentation(
    body: PresentationCreateIn,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    creds: CredentialService = Depends(get_credential_service),
):
    def _execute():
        if principal.owner_type != "agent":
            raise AuthorizationError("only an authenticated agent may present credentials")
        return creds.create_presentation(body.credential_id, principal.owner_id)

    return run(_execute)


@app.post("/presentations/verify", dependencies=[Depends(rate_limit_api)])
def verify_presentation(
    body: PresentationVerifyIn,
    _principal: AuthenticatedPrincipal = Depends(require_principal),
    creds: CredentialService = Depends(get_credential_service),
):
    return run(
        lambda: creds.verify_presentation(
            body.presentation,
            expected_holder=body.expected_holder,
            required_capability=body.required_capability,
        )
    )


@app.post(
    "/blockchain/identities/challenge",
    dependencies=[Depends(rate_limit_auth)],
)
def issue_evm_identity_challenge(
    body: EvmChallengeIn,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
    bridge: BlockchainBridgeService = Depends(get_blockchain_bridge),
):
    def _execute():
        if body.owner_type == "controller":
            if principal.owner_type != "controller" or not hmac.compare_digest(
                principal.owner_id, body.owner_id
            ):
                raise AuthorizationError(
                    "caller is not authorized to request challenge for this controller"
                )
        else:
            _require_agent_or_controller(principal, body.owner_id, eng)
        c = bridge.issue_evm_challenge(
            owner_type=body.owner_type,
            owner_id=body.owner_id,
            evm_address=body.evm_address,
        )
        return asdict(c)

    return run(_execute)


@app.post(
    "/blockchain/identities/associate",
    status_code=201,
    dependencies=[Depends(rate_limit_api)],
)
def associate_evm_identity(
    body: IdentityAssociateIn,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
    bridge: BlockchainBridgeService = Depends(get_blockchain_bridge),
):
    def _execute():
        allow_ctrl_assertion = False
        if body.owner_type == "controller":
            if principal.owner_type != "controller" or not hmac.compare_digest(
                principal.owner_id, body.owner_id
            ):
                raise AuthorizationError(
                    "caller is not authorized to associate this controller address"
                )
        else:
            _require_agent_or_controller(principal, body.owner_id, eng)
            if body.verification_mode == "trusted_controller_assertion":
                agent = eng._agent_repo.get(body.owner_id)
                allow_ctrl_assertion = (
                    agent is not None
                    and principal.owner_type == "controller"
                    and hmac.compare_digest(principal.owner_id, agent.controller)
                )

        return asdict(
            bridge.associate_identity(
                owner_type=body.owner_type,
                owner_id=body.owner_id,
                evm_address=body.evm_address,
                verified_by=f"{principal.owner_type}:{principal.owner_id}",
                verification_mode=body.verification_mode,
                challenge_id=body.challenge_id,
                evm_signature=body.evm_signature,
                allow_controller_assertion=allow_ctrl_assertion,
            )
        )

    return run(_execute)


@app.post(
    "/blockchain/delegations/{delegation_id}/anchor",
    dependencies=[Depends(rate_limit_api)],
)
def anchor_delegation_on_chain(
    delegation_id: str,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
    bridge: BlockchainBridgeService = Depends(get_blockchain_bridge),
):
    def _execute():
        d = eng._delegation_repo.get(delegation_id)
        if not d:
            raise ResourceNotFoundError("delegation not found")
        issuer_agent = eng._agent_repo.get(d.issuer)
        if not issuer_agent:
            raise ResourceNotFoundError("issuer agent not found")
        if d.parent_id is None:
            if principal.owner_type != "controller" or not hmac.compare_digest(
                principal.owner_id, issuer_agent.controller
            ):
                raise AuthorizationError(
                    "only authenticated controller may anchor root delegation"
                )
        else:
            _require_agent_or_controller(principal, d.issuer, eng)
        return asdict(bridge.anchor_delegation(delegation_id))

    return run(_execute)


@app.post(
    "/blockchain/delegations/{delegation_id}/revoke",
    dependencies=[Depends(rate_limit_api)],
)
def revoke_delegation_on_chain(
    delegation_id: str,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
    bridge: BlockchainBridgeService = Depends(get_blockchain_bridge),
):
    def _execute():
        d = eng._delegation_repo.get(delegation_id)
        if not d:
            raise ResourceNotFoundError("delegation not found")
        issuer_agent = eng._agent_repo.get(d.issuer)
        is_issuer = principal.owner_type == "agent" and hmac.compare_digest(
            principal.owner_id, d.issuer
        )
        is_ctrl = (
            issuer_agent is not None
            and principal.owner_type == "controller"
            and hmac.compare_digest(principal.owner_id, issuer_agent.controller)
        )
        if not (is_issuer or is_ctrl):
            raise AuthorizationError(
                "only authenticated issuer or controller may revoke on-chain"
            )
        return asdict(
            bridge.revoke_delegation(
                delegation_id,
                signer_owner_type=principal.owner_type,
                signer_owner_id=principal.owner_id,
            )
        )

    return run(_execute)


@app.get(
    "/blockchain/delegations/{delegation_id}/status",
    dependencies=[Depends(rate_limit_api)],
)
def get_blockchain_delegation_status(
    delegation_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_principal),
    bridge: BlockchainBridgeService = Depends(get_blockchain_bridge),
):
    return run(lambda: bridge.get_on_chain_status(delegation_id))


@app.get(
    "/blockchain/transactions/{tx_record_id}",
    dependencies=[Depends(rate_limit_api)],
)
def get_blockchain_transaction(
    tx_record_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_principal),
    bridge: BlockchainBridgeService = Depends(get_blockchain_bridge),
):
    return run(lambda: asdict(bridge.get_transaction(tx_record_id)))


@app.post(
    "/blockchain/transactions/{tx_record_id}/sync",
    dependencies=[Depends(rate_limit_api)],
)
def sync_blockchain_transaction(
    tx_record_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_principal),
    bridge: BlockchainBridgeService = Depends(get_blockchain_bridge),
):
    return run(lambda: asdict(bridge.sync_transaction(tx_record_id)))


@app.get("/blockchain/events", dependencies=[Depends(rate_limit_api)])
def list_blockchain_events(
    limit: Optional[int] = Query(default=None, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
    bridge: BlockchainBridgeService = Depends(get_blockchain_bridge),
):
    def _execute():
        tenant_ctrl = _resolve_tenant_controller(principal, eng)
        _, _, _, delegation_ids = _tenant_agents_and_delegations(tenant_ctrl, eng)
        tenant_hashes = {
            "0x" + encode_delegation_id(did).hex() for did in delegation_ids
        }
        scoped = [
            ev
            for ev in bridge.list_events()
            if ev.get("delegation_id_hash") in tenant_hashes
        ]
        return _paginate(scoped, limit, offset)

    return run(_execute)


@app.post("/blockchain/indexer/poll", dependencies=[Depends(rate_limit_api)])
def poll_blockchain_events(
    _principal: AuthenticatedPrincipal = Depends(require_principal),
    bridge: BlockchainBridgeService = Depends(get_blockchain_bridge),
):
    return run(lambda: bridge.poll_events())


class PolicyCreateRequest(StrictModel):
    policy_id: str = Field(..., min_length=1, max_length=128)
    controller: Optional[str] = Field(default=None, min_length=1, max_length=128)
    subject_agents: List[str] = Field(..., min_length=1)
    allowed_capabilities: List[str] = Field(default_factory=list)
    denied_capabilities: List[str] = Field(default_factory=list)
    resource_constraints: Dict[str, Any] = Field(default_factory=dict)
    action_constraints: Dict[str, Any] = Field(default_factory=dict)
    risk_level: Optional[str] = Field(default=None, max_length=16)
    require_human_approval: bool = False
    allow_agent_self_approval: bool = False
    require_credential: bool = False
    valid_from: Optional[datetime] = None
    valid_until: Optional[datetime] = None
    enabled: bool = True


class PolicyEvaluateRequest(StrictModel):
    agent_id: str = Field(..., min_length=1, max_length=128)
    delegation_id: str = Field(..., min_length=1, max_length=128)
    capability: str = Field(..., min_length=1, max_length=128)
    resource: str = Field(..., min_length=1, max_length=512)
    action: str = Field(..., min_length=1, max_length=128)
    parameters: Optional[Dict[str, Any]] = None
    credential: Optional[Dict[str, Any]] = None
    approval_id: Optional[str] = Field(default=None, min_length=1, max_length=128)


class ApprovalDecideRequest(StrictModel):
    decision: str = Field(..., min_length=1, max_length=32)
    reason: Optional[str] = Field(default=None, max_length=512)


class ApprovalCancelRequest(StrictModel):
    reason: Optional[str] = Field(default=None, max_length=512)


@app.post("/policies", dependencies=[Depends(rate_limit_api)])
def create_policy(
    req: PolicyCreateRequest,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
):
    target_controller = req.controller or principal.owner_id
    return run(
        lambda: asdict(
            policy_engine.create_policy_version(
                principal,
                policy_id=req.policy_id,
                controller=target_controller,
                subject_agents=req.subject_agents,
                allowed_capabilities=req.allowed_capabilities,
                denied_capabilities=req.denied_capabilities,
                resource_constraints=req.resource_constraints,
                action_constraints=req.action_constraints,
                risk_level=req.risk_level,
                require_human_approval=req.require_human_approval,
                allow_agent_self_approval=req.allow_agent_self_approval,
                require_credential=req.require_credential,
                valid_from=req.valid_from,
                valid_until=req.valid_until,
                enabled=req.enabled,
            )
        )
    )


@app.get("/policies", dependencies=[Depends(rate_limit_api)])
def list_policies(
    controller: Optional[str] = Query(default=None),
    policy_id: Optional[str] = Query(default=None),
    enabled_only: bool = Query(default=False),
    principal: AuthenticatedPrincipal = Depends(require_principal),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
):
    return run(
        lambda: [
            asdict(p)
            for p in policy_engine.list_policies(
                principal,
                controller=controller,
                policy_id=policy_id,
                enabled_only=enabled_only,
            )
        ]
    )


@app.post("/policy/evaluate", dependencies=[Depends(rate_limit_api)])
def evaluate_policy(
    req: PolicyEvaluateRequest,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
):
    return run(
        lambda: asdict(
            policy_engine.evaluate(
                principal,
                agent_id=req.agent_id,
                delegation_id=req.delegation_id,
                capability=req.capability,
                resource=req.resource,
                action=req.action,
                parameters=req.parameters,
                credential=req.credential,
                approval_id=req.approval_id,
            )
        )
    )


@app.get("/approvals/pending", dependencies=[Depends(rate_limit_api)])
def list_pending_approvals(
    agent_id: Optional[str] = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(require_principal),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
):
    return run(
        lambda: [
            asdict(a)
            for a in policy_engine.list_pending_approvals(
                principal, agent_id=agent_id
            )
        ]
    )


@app.get("/approvals/{approval_id}", dependencies=[Depends(rate_limit_api)])
def get_approval_detail(
    approval_id: str,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
):
    def _execute():
        req_obj, decisions = policy_engine.get_approval(principal, approval_id)
        return {
            "approval": asdict(req_obj),
            "decisions": [asdict(d) for d in decisions],
        }

    return run(_execute)


@app.post("/approvals/{approval_id}/decide", dependencies=[Depends(rate_limit_api)])
def decide_approval(
    approval_id: str,
    req: ApprovalDecideRequest,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
):
    def _execute():
        updated_req, dec = policy_engine.decide_approval(
            principal,
            approval_id=approval_id,
            decision=req.decision,
            reason=req.reason,
        )
        return {
            "approval": asdict(updated_req),
            "decision": asdict(dec),
        }

    return run(_execute)


@app.post("/approvals/{approval_id}/cancel", dependencies=[Depends(rate_limit_api)])
def cancel_approval(
    approval_id: str,
    req: Optional[ApprovalCancelRequest] = None,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
):
    def _execute():
        updated_req, dec = policy_engine.cancel_approval(
            principal,
            approval_id=approval_id,
            reason=req.reason if req is not None else None,
        )
        return {
            "approval": asdict(updated_req),
            "decision": asdict(dec),
        }

    return run(_execute)


@app.get("/policy/decisions", dependencies=[Depends(rate_limit_api)])
def list_policy_decisions(
    agent_id: Optional[str] = Query(default=None),
    delegation_id: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(require_principal),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
):
    return run(
        lambda: [
            asdict(ev)
            for ev in policy_engine.list_evaluations(
                principal,
                agent_id=agent_id,
                delegation_id=delegation_id,
                decision=decision,
            )
        ]
    )


class ToolRegisterRequest(StrictModel):
    tool_id: str = Field(..., min_length=1, max_length=64)
    controller: Optional[str] = Field(default=None, min_length=1, max_length=120)
    description: str = Field(..., min_length=1, max_length=512)
    input_schema: Dict[str, Any] = Field(default_factory=dict)
    required_capability: str = Field(..., min_length=1, max_length=120)
    risk_level: Optional[str] = Field(default=None, max_length=16)
    resource_constraints: Dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: int = Field(default=10, ge=1, le=60)
    require_human_approval: bool = False
    isolation_level: str = Field(default="subprocess", max_length=32)
    idempotent: bool = False
    handler_kind: str = Field(default="echo_sanitized", max_length=64)
    enabled: bool = True


class ActionProposeRequest(StrictModel):
    agent_id: str = Field(..., min_length=1, max_length=80)
    delegation_id: str = Field(..., min_length=1, max_length=64)
    tool_id: str = Field(..., min_length=1, max_length=64)
    tool_version: int = Field(..., ge=1)
    action: str = Field(..., min_length=1, max_length=120)
    resource: str = Field(..., min_length=1, max_length=256)
    parameters: Optional[Dict[str, Any]] = None
    credential: Optional[Dict[str, Any]] = None
    approval_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    idempotency_key: Optional[str] = Field(default=None, min_length=1, max_length=128)
    execute_now: bool = True


class ExecutionRunRequest(StrictModel):
    credential: Optional[Dict[str, Any]] = None
    approval_id: Optional[str] = Field(default=None, min_length=1, max_length=64)


class ExecutionCancelRequest(StrictModel):
    reason: Optional[str] = Field(default=None, max_length=512)


@app.post("/tools", dependencies=[Depends(rate_limit_api)])
def register_tool(
    req: ToolRegisterRequest,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    runtime: AgentRuntimeService = Depends(get_runtime_service),
):
    target_controller = req.controller or principal.owner_id
    return run(
        lambda: asdict(
            runtime.register_tool(
                principal,
                tool_id=req.tool_id,
                controller=target_controller,
                description=req.description,
                input_schema=req.input_schema,
                required_capability=req.required_capability,
                risk_level=req.risk_level,
                resource_constraints=req.resource_constraints,
                timeout_seconds=req.timeout_seconds,
                require_human_approval=req.require_human_approval,
                isolation_level=req.isolation_level,
                idempotent=req.idempotent,
                handler_kind=req.handler_kind,
                enabled=req.enabled,
            )
        )
    )


@app.get("/tools", dependencies=[Depends(rate_limit_api)])
def list_tools(
    controller: Optional[str] = Query(default=None),
    tool_id: Optional[str] = Query(default=None),
    enabled_only: bool = Query(default=False),
    principal: AuthenticatedPrincipal = Depends(require_principal),
    runtime: AgentRuntimeService = Depends(get_runtime_service),
):
    return run(
        lambda: [
            asdict(t)
            for t in runtime.list_tools(
                principal,
                controller=controller,
                tool_id=tool_id,
                enabled_only=enabled_only,
            )
        ]
    )


@app.get("/tools/{tool_id}", dependencies=[Depends(rate_limit_api)])
def get_tool(
    tool_id: str,
    version: Optional[int] = Query(default=None, ge=1),
    principal: AuthenticatedPrincipal = Depends(require_principal),
    runtime: AgentRuntimeService = Depends(get_runtime_service),
):
    return run(
        lambda: asdict(runtime.get_tool(principal, tool_id, version=version))
    )


@app.post("/runtime/propose", dependencies=[Depends(rate_limit_api)])
def propose_agent_action(
    req: ActionProposeRequest,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    runtime: AgentRuntimeService = Depends(get_runtime_service),
):
    return run(
        lambda: asdict(
            runtime.propose_action(
                principal,
                agent_id=req.agent_id,
                delegation_id=req.delegation_id,
                tool_id=req.tool_id,
                tool_version=req.tool_version,
                action=req.action,
                resource=req.resource,
                parameters=req.parameters,
                credential=req.credential,
                approval_id=req.approval_id,
                idempotency_key=req.idempotency_key,
                execute_now=req.execute_now,
            )
        )
    )


@app.post("/runtime/executions/{execution_id}/execute", dependencies=[Depends(rate_limit_api)])
def execute_authorized_action(
    execution_id: str,
    req: Optional[ExecutionRunRequest] = None,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    runtime: AgentRuntimeService = Depends(get_runtime_service),
):
    return run(
        lambda: asdict(
            runtime.execute_authorized(
                principal,
                execution_id,
                credential=req.credential if req is not None else None,
                approval_id=req.approval_id if req is not None else None,
            )
        )
    )


@app.get("/runtime/executions/{execution_id}", dependencies=[Depends(rate_limit_api)])
def get_execution_status(
    execution_id: str,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    runtime: AgentRuntimeService = Depends(get_runtime_service),
):
    return run(lambda: asdict(runtime.get_execution(principal, execution_id)))


@app.post("/runtime/executions/{execution_id}/cancel", dependencies=[Depends(rate_limit_api)])
def cancel_execution(
    execution_id: str,
    req: Optional[ExecutionCancelRequest] = None,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    runtime: AgentRuntimeService = Depends(get_runtime_service),
):
    return run(
        lambda: asdict(
            runtime.cancel_execution(
                principal,
                execution_id,
                reason=req.reason if req is not None else None,
            )
        )
    )


@app.get("/runtime/executions/{execution_id}/evidence", dependencies=[Depends(rate_limit_api)])
def get_execution_evidence(
    execution_id: str,
    principal: AuthenticatedPrincipal = Depends(require_principal),
    runtime: AgentRuntimeService = Depends(get_runtime_service),
):
    return run(
        lambda: [
            asdict(ev)
            for ev in runtime.get_execution_evidence(principal, execution_id)
        ]
    )


@app.get("/audit", dependencies=[Depends(rate_limit_api)])
def audit_log(
    limit: Optional[int] = Query(default=None, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_principal),
    eng: DelegationEngine = Depends(get_engine),
):
    def _execute():
        tenant_ctrl = _resolve_tenant_controller(principal, eng)
        _, agent_ids, _, delegation_ids = _tenant_agents_and_delegations(
            tenant_ctrl, eng
        )
        scoped = [
            entry
            for entry in eng.list_audit_log()
            if _audit_entry_belongs_to_tenant(
                entry, tenant_ctrl, agent_ids, delegation_ids
            )
        ]
        return _paginate(scoped, limit, offset)

    return run(_execute)
