"""Cryptographic caller authentication, challenge-response, and rate limiting.

Development-mode authentication model notes:
- Callers sign canonical challenges and HTTP requests using their registered
  Ed25519 keys.
- In production, private keys must be held exclusively by the calling agent or
  controller (e.g., HSM/KMS or hardware/wallet signer) rather than a shared
  server-side development keystore.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional, Protocol, Tuple

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from .crypto import (
    CryptoProvider,
    Ed25519CryptoProvider,
    PublicKeyRecord,
    normalize_ed25519_public_key_b64,
)
from .models import BootstrapTokenModel, EnrollmentNonceModel
from .repositories import (
    AgentRepository,
    AuditRepository,
    AuthChallengeRepository,
    InMemoryAuthChallengeRepository,
    InMemoryRequestNonceRepository,
    KeyRepository,
    NoOpTransactionManager,
    RequestNonceRepository,
    SQLAlchemyTransactionManager,
    TransactionManager,
)

CHALLENGE_DOMAIN_PREFIX = b"DELEGATE-X:v1:challenge:"
REQUEST_DOMAIN_PREFIX = b"DELEGATE-X:v1:request:"
ENROLL_DOMAIN_PREFIX = b"DELEGATE-X:v1:key-enroll:"
DEFAULT_CHALLENGE_TTL_SECONDS = 120
DEFAULT_MAX_CLOCK_SKEW_SECONDS = 60
DEFAULT_NONCE_TTL_SECONDS = 300


class AuthenticationError(Exception):
    """Raised when caller identity proof is missing, invalid, expired, or replayed."""


class RateLimitExceededError(Exception):
    """Raised when a caller exceeds configured request rate limits."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("rate limit exceeded")
        self.retry_after_seconds = max(1, retry_after_seconds)


@dataclass
class ChallengeRecord:
    challenge_id: str
    owner_type: str
    owner_id: str
    key_id: str
    nonce: str
    issued_at: int
    expires_at: int
    used: bool = False
    used_at: Optional[int] = None


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    owner_type: str
    owner_id: str
    key_id: str
    auth_method: str


def canonical_challenge_payload(
    challenge_id: str,
    nonce: str,
    owner_type: str,
    owner_id: str,
    key_id: str,
    expires_at: int,
) -> bytes:
    body = json.dumps(
        {
            "challenge_id": challenge_id,
            "nonce": nonce,
            "owner_type": owner_type,
            "owner_id": owner_id,
            "key_id": key_id,
            "expires_at": expires_at,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return CHALLENGE_DOMAIN_PREFIX + body


def canonical_request_payload(
    method: str,
    path: str,
    raw_body: bytes,
    timestamp: int,
    nonce: str,
    key_id: str,
) -> bytes:
    body_sha256 = hashlib.sha256(raw_body).hexdigest()
    body = json.dumps(
        {
            "method": method.upper(),
            "path": path,
            "body_sha256": body_sha256,
            "timestamp": timestamp,
            "nonce": nonce,
            "key_id": key_id,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return REQUEST_DOMAIN_PREFIX + body


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int, window_seconds: int = 60) -> None:
        self._max_requests = max(1, max_requests)
        self._window_seconds = max(1, window_seconds)
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = {}

    def check(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                retry_after = int(self._window_seconds - (now - bucket[0])) + 1
                raise RateLimitExceededError(retry_after)
            bucket.append(now)


class AuthService:
    def __init__(
        self,
        *,
        key_repo: KeyRepository,
        audit_repo: AuditRepository,
        challenge_repo: Optional[AuthChallengeRepository] = None,
        nonce_repo: Optional[RequestNonceRepository] = None,
        crypto_provider: Optional[CryptoProvider] = None,
        transaction_manager: Optional[TransactionManager] = None,
        challenge_ttl_seconds: int = DEFAULT_CHALLENGE_TTL_SECONDS,
        max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
        nonce_ttl_seconds: int = DEFAULT_NONCE_TTL_SECONDS,
    ) -> None:
        self._lock = threading.RLock()
        self._key_repo = key_repo
        self._audit_repo = audit_repo
        self._challenge_repo: AuthChallengeRepository = (
            challenge_repo or InMemoryAuthChallengeRepository()
        )
        self._nonce_repo: RequestNonceRepository = (
            nonce_repo or InMemoryRequestNonceRepository()
        )
        self._crypto: CryptoProvider = crypto_provider or Ed25519CryptoProvider()
        self._tx: TransactionManager = transaction_manager or NoOpTransactionManager()
        self._challenge_ttl = challenge_ttl_seconds
        self._max_skew = max_clock_skew_seconds
        self._nonce_ttl = max(nonce_ttl_seconds, max_clock_skew_seconds * 2)

    def _audit(self, event: str, **details) -> None:
        self._audit_repo.append({"at": int(time.time()), "event": event, **details})

    def issue_challenge(
        self, owner_type: str, owner_id: str, key_id: Optional[str] = None
    ) -> ChallengeRecord:
        clean_type = (owner_type or "").strip()
        clean_id = (owner_id or "").strip()
        clean_key_id = (key_id or "").strip() or None

        if clean_type not in {"agent", "controller"} or not clean_id:
            raise AuthenticationError("valid owner_type and owner_id are required")

        with self._lock:
            with self._tx.transaction():
                now = int(time.time())
                if clean_key_id:
                    key = self._key_repo.get(clean_key_id)
                else:
                    key = self._key_repo.get_active_for_owner(clean_type, clean_id)

                if not key:
                    raise AuthenticationError("authentication key not found")
                if not (
                    hmac.compare_digest(key.owner_type, clean_type)
                    and hmac.compare_digest(key.owner_id, clean_id)
                ):
                    raise AuthenticationError("key does not belong to requested identity")
                if key.status != "active":
                    raise AuthenticationError("authentication key is not active")
                if key.expires_at is not None and now >= key.expires_at:
                    raise AuthenticationError("authentication key expired")

                record = ChallengeRecord(
                    challenge_id=str(uuid.uuid4()),
                    owner_type=clean_type,
                    owner_id=clean_id,
                    key_id=key.key_id,
                    nonce=secrets.token_urlsafe(32),
                    issued_at=now,
                    expires_at=now + self._challenge_ttl,
                    used=False,
                    used_at=None,
                )
                self._challenge_repo.add(record)
                self._audit(
                    "auth.challenge_issued",
                    challenge_id=record.challenge_id,
                    owner_type=clean_type,
                    owner_id=clean_id,
                    key_id=key.key_id,
                )
                return record

    def verify_challenge(
        self, challenge_id: str, signature: str
    ) -> AuthenticatedPrincipal:
        clean_cid = (challenge_id or "").strip()
        clean_sig = (signature or "").strip()
        if not clean_cid or not clean_sig:
            raise AuthenticationError("challenge_id and signature are required")

        with self._lock:
            try:
                with self._tx.transaction():
                    now = int(time.time())
                    challenge = self._challenge_repo.get(clean_cid)
                    if not challenge:
                        raise AuthenticationError("challenge not found")
                    if challenge.used:
                        raise AuthenticationError("challenge already used")
                    if now >= challenge.expires_at:
                        raise AuthenticationError("challenge expired")

                    if not self._challenge_repo.mark_used(clean_cid, now):
                        raise AuthenticationError("challenge already used")

                    key = self._key_repo.get(challenge.key_id)
                    if not key or key.status != "active":
                        raise AuthenticationError("authentication key is not active")
                    if key.expires_at is not None and now >= key.expires_at:
                        raise AuthenticationError("authentication key expired")

                    payload = canonical_challenge_payload(
                        challenge.challenge_id,
                        challenge.nonce,
                        challenge.owner_type,
                        challenge.owner_id,
                        challenge.key_id,
                        challenge.expires_at,
                    )
                    if not self._crypto.verify(key.public_key_b64, payload, clean_sig):
                        raise AuthenticationError("invalid challenge signature")

                    principal = AuthenticatedPrincipal(
                        owner_type=key.owner_type,
                        owner_id=key.owner_id,
                        key_id=key.key_id,
                        auth_method="challenge",
                    )
                    self._audit(
                        "auth.challenge_verified",
                        challenge_id=clean_cid,
                        owner_type=principal.owner_type,
                        owner_id=principal.owner_id,
                        key_id=principal.key_id,
                    )
                    return principal
            except AuthenticationError as exc:
                with self._tx.transaction():
                    self._audit(
                        "auth.failed",
                        method="challenge",
                        challenge_id=clean_cid,
                        reason=str(exc),
                    )
                raise

    def authenticate_request(
        self,
        *,
        method: str,
        path: str,
        raw_body: bytes,
        key_id: Optional[str],
        timestamp_raw: Optional[str],
        nonce: Optional[str],
        signature: Optional[str],
    ) -> AuthenticatedPrincipal:
        clean_key_id = (key_id or "").strip()
        clean_nonce = (nonce or "").strip()
        clean_sig = (signature or "").strip()
        clean_ts = (timestamp_raw or "").strip()

        with self._lock:
            try:
                with self._tx.transaction():
                    if (
                        not clean_key_id
                        or not clean_nonce
                        or not clean_sig
                        or not clean_ts
                    ):
                        raise AuthenticationError("missing authentication headers")
                    if len(clean_nonce) < 8 or len(clean_nonce) > 128:
                        raise AuthenticationError("invalid authentication nonce")
                    try:
                        timestamp = int(clean_ts)
                    except ValueError as exc:
                        raise AuthenticationError("invalid authentication timestamp") from exc

                    now = int(time.time())
                    if abs(now - timestamp) > self._max_skew:
                        raise AuthenticationError("request timestamp outside allowed window")

                    key = self._key_repo.get(clean_key_id)
                    if not key:
                        raise AuthenticationError("unknown authentication key")
                    if key.status != "active":
                        raise AuthenticationError("authentication key is not active")
                    if key.expires_at is not None and now >= key.expires_at:
                        raise AuthenticationError("authentication key expired")

                    payload = canonical_request_payload(
                        method=method,
                        path=path,
                        raw_body=raw_body,
                        timestamp=timestamp,
                        nonce=clean_nonce,
                        key_id=clean_key_id,
                    )
                    if not self._crypto.verify(key.public_key_b64, payload, clean_sig):
                        raise AuthenticationError("invalid request signature")

                    if not self._nonce_repo.record_if_fresh(
                        clean_key_id,
                        clean_nonce,
                        timestamp,
                        now + self._nonce_ttl,
                    ):
                        raise AuthenticationError("replayed request nonce")

                    principal = AuthenticatedPrincipal(
                        owner_type=key.owner_type,
                        owner_id=key.owner_id,
                        key_id=key.key_id,
                        auth_method="request-signature",
                    )
                    self._audit(
                        "auth.succeeded",
                        owner_type=principal.owner_type,
                        owner_id=principal.owner_id,
                        key_id=principal.key_id,
                        http_method=method.upper(),
                        path=path,
                    )
                    return principal
            except AuthenticationError as exc:
                with self._tx.transaction():
                    self._audit(
                        "auth.failed",
                        method="request-signature",
                        key_id=clean_key_id or None,
                        http_method=method.upper(),
                        path=path,
                        reason=str(exc),
                    )
                raise


def canonical_key_enroll_payload(
    owner_type: str,
    owner_id: str,
    public_key_b64: str,
    timestamp: int,
    nonce: str,
) -> bytes:
    body = json.dumps(
        {
            "nonce": nonce,
            "owner_id": owner_id,
            "owner_type": owner_type,
            "public_key_b64": public_key_b64,
            "timestamp": timestamp,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return ENROLL_DOMAIN_PREFIX + body


@dataclass
class BootstrapTokenRecord:
    token_id: str
    controller_id: str
    token_hash: str
    retire_existing_keys: bool
    issued_at: int
    expires_at: int
    used: bool = False
    used_at: Optional[int] = None
    consumed_key_id: Optional[str] = None


class BootstrapTokenRepository(Protocol):
    def create(self, record: BootstrapTokenRecord) -> None: ...
    def consume_atomic(
        self, token_hash: str, controller_id: str, now: int, consumed_key_id: str
    ) -> Optional[BootstrapTokenRecord]: ...
    def purge_expired(self, now: int, limit: int = 500) -> int: ...


class EnrollmentNonceRepository(Protocol):
    def record_if_fresh(
        self, public_key_b64: str, nonce: str, timestamp: int, expires_at: int
    ) -> bool: ...
    def purge_expired(self, now: int, limit: int = 500) -> int: ...


class InMemoryBootstrapTokenRepository:
    def __init__(self) -> None:
        self._tokens: Dict[str, BootstrapTokenRecord] = {}
        self._by_hash: Dict[str, str] = {}

    def create(self, record: BootstrapTokenRecord) -> None:
        self._tokens[record.token_id] = record
        self._by_hash[record.token_hash] = record.token_id

    def consume_atomic(
        self, token_hash: str, controller_id: str, now: int, consumed_key_id: str
    ) -> Optional[BootstrapTokenRecord]:
        tid = self._by_hash.get(token_hash)
        if tid is None:
            return None
        rec = self._tokens.get(tid)
        if (
            rec is None
            or rec.controller_id != controller_id
            or rec.used
            or now >= rec.expires_at
        ):
            return None
        rec.used = True
        rec.used_at = now
        rec.consumed_key_id = consumed_key_id
        return rec

    def purge_expired(self, now: int, limit: int = 500) -> int:
        expired_ids = [
            tid for tid, r in self._tokens.items() if r.expires_at <= now
        ][:limit]
        for tid in expired_ids:
            rec = self._tokens.pop(tid, None)
            if rec is not None:
                self._by_hash.pop(rec.token_hash, None)
        return len(expired_ids)


class InMemoryEnrollmentNonceRepository:
    def __init__(self) -> None:
        self._seen: Dict[Tuple[str, str], int] = {}

    def record_if_fresh(
        self, public_key_b64: str, nonce: str, timestamp: int, expires_at: int
    ) -> bool:
        key = (public_key_b64, nonce)
        if key in self._seen:
            return False
        self._seen[key] = expires_at
        return True

    def purge_expired(self, now: int, limit: int = 500) -> int:
        expired = [k for k, exp in self._seen.items() if exp <= now][:limit]
        for k in expired:
            self._seen.pop(k, None)
        return len(expired)


class SQLAlchemyBootstrapTokenRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    @staticmethod
    def _to_domain(row: BootstrapTokenModel) -> BootstrapTokenRecord:
        return BootstrapTokenRecord(
            token_id=row.token_id,
            controller_id=row.controller_id,
            token_hash=row.token_hash,
            retire_existing_keys=row.retire_existing_keys,
            issued_at=row.issued_at,
            expires_at=row.expires_at,
            used=row.used,
            used_at=row.used_at,
            consumed_key_id=row.consumed_key_id,
        )

    def create(self, record: BootstrapTokenRecord) -> None:
        with self._tx.session_scope() as session:
            session.add(
                BootstrapTokenModel(
                    token_id=record.token_id,
                    controller_id=record.controller_id,
                    token_hash=record.token_hash,
                    retire_existing_keys=record.retire_existing_keys,
                    issued_at=record.issued_at,
                    expires_at=record.expires_at,
                    used=record.used,
                    used_at=record.used_at,
                    consumed_key_id=record.consumed_key_id,
                )
            )
            session.flush()

    def consume_atomic(
        self, token_hash: str, controller_id: str, now: int, consumed_key_id: str
    ) -> Optional[BootstrapTokenRecord]:
        with self._tx.session_scope() as session:
            stmt = (
                update(BootstrapTokenModel)
                .where(
                    BootstrapTokenModel.token_hash == token_hash,
                    BootstrapTokenModel.controller_id == controller_id,
                    BootstrapTokenModel.used.is_(False),
                    BootstrapTokenModel.expires_at > now,
                )
                .values(used=True, used_at=now, consumed_key_id=consumed_key_id)
            )
            res = session.execute(stmt)
            if not res.rowcount or res.rowcount <= 0:
                return None
            row = session.scalar(
                select(BootstrapTokenModel).where(
                    BootstrapTokenModel.token_hash == token_hash
                )
            )
            return self._to_domain(row) if row is not None else None

    def purge_expired(self, now: int, limit: int = 500) -> int:
        with self._tx.session_scope() as session:
            sub = (
                select(BootstrapTokenModel.token_id)
                .where(BootstrapTokenModel.expires_at <= now)
                .limit(limit)
            )
            ids = list(session.scalars(sub).all())
            if not ids:
                return 0
            res = session.execute(
                delete(BootstrapTokenModel).where(BootstrapTokenModel.token_id.in_(ids))
            )
            session.flush()
            return int(res.rowcount or 0)


class SQLAlchemyEnrollmentNonceRepository:
    def __init__(self, tx: SQLAlchemyTransactionManager) -> None:
        self._tx = tx

    def record_if_fresh(
        self, public_key_b64: str, nonce: str, timestamp: int, expires_at: int
    ) -> bool:
        with self._tx.session_scope() as session:
            session.add(
                EnrollmentNonceModel(
                    public_key_b64=public_key_b64,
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

    def purge_expired(self, now: int, limit: int = 500) -> int:
        with self._tx.session_scope() as session:
            sub = (
                select(
                    EnrollmentNonceModel.public_key_b64,
                    EnrollmentNonceModel.nonce,
                )
                .where(EnrollmentNonceModel.expires_at <= now)
                .limit(limit)
            )
            pairs = list(session.execute(sub).all())
            if not pairs:
                return 0
            deleted = 0
            for pub_b64, n in pairs:
                res = session.execute(
                    delete(EnrollmentNonceModel).where(
                        EnrollmentNonceModel.public_key_b64 == pub_b64,
                        EnrollmentNonceModel.nonce == n,
                    )
                )
                deleted += int(res.rowcount or 0)
            session.flush()
            return deleted


def build_enrollment_repositories(
    tx: TransactionManager,
) -> Tuple[BootstrapTokenRepository, EnrollmentNonceRepository]:
    if isinstance(tx, SQLAlchemyTransactionManager):
        return (
            SQLAlchemyBootstrapTokenRepository(tx),
            SQLAlchemyEnrollmentNonceRepository(tx),
        )
    return InMemoryBootstrapTokenRepository(), InMemoryEnrollmentNonceRepository()


class KeyEnrollmentService:
    """
    Dual-mode Ed25519 public-key enrollment for browser-held keys:
    - Authenticated enrollment (`enroll_authenticated`) via existing X-DELEGATE-* PoP.
    - First-key bootstrap (`enroll_bootstrap`) via operator-issued single-use token.
    """

    def __init__(
        self,
        *,
        key_repo: KeyRepository,
        agent_repo: AgentRepository,
        audit_repo: AuditRepository,
        bootstrap_repo: Optional[BootstrapTokenRepository] = None,
        enroll_nonce_repo: Optional[EnrollmentNonceRepository] = None,
        crypto_provider: Optional[CryptoProvider] = None,
        transaction_manager: Optional[TransactionManager] = None,
        max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
        nonce_ttl_seconds: int = DEFAULT_NONCE_TTL_SECONDS,
    ) -> None:
        self._lock = threading.RLock()
        self._key_repo = key_repo
        self._agent_repo = agent_repo
        self._audit_repo = audit_repo
        self._tx = transaction_manager or NoOpTransactionManager()
        if bootstrap_repo is not None and enroll_nonce_repo is not None:
            self._bootstrap_repo = bootstrap_repo
            self._enroll_nonce_repo = enroll_nonce_repo
        else:
            b_repo, n_repo = build_enrollment_repositories(self._tx)
            self._bootstrap_repo = bootstrap_repo or b_repo
            self._enroll_nonce_repo = enroll_nonce_repo or n_repo
        self._crypto: CryptoProvider = crypto_provider or Ed25519CryptoProvider()
        self._max_skew = max_clock_skew_seconds
        self._nonce_ttl = max(nonce_ttl_seconds, max_clock_skew_seconds * 2)

    def _audit(self, event: str, **details) -> None:
        self._audit_repo.append({"at": int(time.time()), "event": event, **details})

    def mint_bootstrap_token(
        self,
        controller_id: str,
        *,
        ttl_seconds: int = 600,
        retire_existing_keys: bool = False,
    ) -> Tuple[str, BootstrapTokenRecord]:
        from .engine import InvalidRequestError

        clean_ctrl = (controller_id or "").strip()
        if not clean_ctrl:
            raise InvalidRequestError("controller_id is required")
        if ttl_seconds < 30 or ttl_seconds > 86400:
            raise InvalidRequestError("ttl_seconds must be between 30 and 86400")

        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = int(time.time())
        rec = BootstrapTokenRecord(
            token_id=str(uuid.uuid4()),
            controller_id=clean_ctrl,
            token_hash=token_hash,
            retire_existing_keys=bool(retire_existing_keys),
            issued_at=now,
            expires_at=now + ttl_seconds,
            used=False,
            used_at=None,
            consumed_key_id=None,
        )
        with self._tx.transaction():
            self._bootstrap_repo.create(rec)
            self._audit(
                "bootstrap.token_issued",
                token_id=rec.token_id,
                controller_id=clean_ctrl,
                retire_existing_keys=rec.retire_existing_keys,
                expires_at=rec.expires_at,
            )
        return raw_token, rec

    def _verify_and_consume_enrollment_proof(
        self,
        *,
        owner_type: str,
        owner_id: str,
        public_key_b64: str,
        timestamp: int,
        nonce: str,
        signature: str,
    ) -> Tuple[str, int]:
        from .engine import InvalidRequestError

        clean_type = (owner_type or "").strip()
        clean_id = (owner_id or "").strip()
        clean_nonce = (nonce or "").strip()
        clean_sig = (signature or "").strip()
        if clean_type not in {"agent", "controller"} or not clean_id:
            raise InvalidRequestError("valid owner_type and owner_id are required")
        if not clean_nonce or not clean_sig:
            raise AuthenticationError("enrollment nonce and signature are required")

        try:
            norm_pub = normalize_ed25519_public_key_b64(public_key_b64)
        except ValueError as exc:
            raise InvalidRequestError(str(exc)) from exc

        now = int(time.time())
        if abs(now - timestamp) > self._max_skew:
            raise AuthenticationError("enrollment timestamp outside allowed clock skew")

        payload = canonical_key_enroll_payload(
            owner_type=clean_type,
            owner_id=clean_id,
            public_key_b64=norm_pub,
            timestamp=timestamp,
            nonce=clean_nonce,
        )
        if not self._crypto.verify(norm_pub, payload, clean_sig):
            raise AuthenticationError("invalid enrollment proof-of-possession signature")

        # Consume enrollment nonce atomically in its own committed unit so a
        # valid signed enrollment payload cannot be replayed even if later
        # authorization or conflict checks fail.
        if not self._enroll_nonce_repo.record_if_fresh(
            norm_pub, clean_nonce, timestamp, now + self._nonce_ttl
        ):
            raise AuthenticationError("replayed enrollment nonce")

        return norm_pub, now

    def enroll_authenticated(
        self,
        principal: AuthenticatedPrincipal,
        *,
        owner_type: str,
        owner_id: str,
        public_key_b64: str,
        timestamp: int,
        nonce: str,
        signature: str,
        rotate_previous_key_id: Optional[str] = None,
    ) -> PublicKeyRecord:
        from .engine import AuthorizationError, ConflictError, ResourceNotFoundError

        norm_pub, now = self._verify_and_consume_enrollment_proof(
            owner_type=owner_type,
            owner_id=owner_id,
            public_key_b64=public_key_b64,
            timestamp=timestamp,
            nonce=nonce,
            signature=signature,
        )
        clean_type = owner_type.strip()
        clean_id = owner_id.strip()
        clean_rot = (rotate_previous_key_id or "").strip() or None

        with self._lock:
            with self._tx.transaction():
                if clean_type == "controller":
                    if principal.owner_type != "controller" or not hmac.compare_digest(
                        principal.owner_id, clean_id
                    ):
                        raise AuthorizationError(
                            "caller is not authorized to enroll a key for this controller"
                        )
                else:
                    agent = self._agent_repo.get(clean_id)
                    if agent is None:
                        raise ResourceNotFoundError("agent not found")
                    is_agent = principal.owner_type == "agent" and hmac.compare_digest(
                        principal.owner_id, clean_id
                    )
                    is_ctrl = (
                        principal.owner_type == "controller"
                        and hmac.compare_digest(principal.owner_id, agent.controller)
                    )
                    if not (is_agent or is_ctrl):
                        raise AuthorizationError(
                            "caller is not authorized to enroll a key for this agent"
                        )

                if self._key_repo.get_by_public_key(norm_pub) is not None:
                    raise ConflictError("public key already registered")

                if clean_rot is not None:
                    prev = self._key_repo.get(clean_rot)
                    if prev is None or prev.owner_type != clean_type or prev.owner_id != clean_id:
                        raise AuthorizationError(
                            "rotate_previous_key_id does not belong to target identity"
                        )
                    if prev.status == "active":
                        self._key_repo.update_status(clean_rot, "rotated", rotated_at=now)
                        self._audit(
                            "key.rotated",
                            owner_type=clean_type,
                            owner_id=clean_id,
                            previous_key_id=clean_rot,
                        )

                record = PublicKeyRecord(
                    key_id=str(uuid.uuid4()),
                    owner_type=clean_type,
                    owner_id=clean_id,
                    algorithm="Ed25519",
                    public_key_b64=norm_pub,
                    status="active",
                    created_at=now,
                    rotated_at=None,
                    expires_at=None,
                )
                self._key_repo.add(record)
                self._audit(
                    "key.enrolled",
                    key_id=record.key_id,
                    owner_type=clean_type,
                    owner_id=clean_id,
                    enrolled_by=f"{principal.owner_type}:{principal.owner_id}",
                    public_key_b64=norm_pub,
                )
                return record

    def enroll_bootstrap(
        self,
        *,
        controller_id: str,
        bootstrap_token: str,
        public_key_b64: str,
        timestamp: int,
        nonce: str,
        signature: str,
    ) -> PublicKeyRecord:
        from .engine import ConflictError, InvalidRequestError

        clean_ctrl = (controller_id or "").strip()
        clean_tok = (bootstrap_token or "").strip()
        if not clean_ctrl or not clean_tok:
            raise InvalidRequestError("controller_id and bootstrap_token are required")

        norm_pub, now = self._verify_and_consume_enrollment_proof(
            owner_type="controller",
            owner_id=clean_ctrl,
            public_key_b64=public_key_b64,
            timestamp=timestamp,
            nonce=nonce,
            signature=signature,
        )
        token_hash = hashlib.sha256(clean_tok.encode("utf-8")).hexdigest()
        new_key_id = str(uuid.uuid4())

        with self._lock:
            with self._tx.transaction():
                if self._key_repo.get_by_public_key(norm_pub) is not None:
                    raise ConflictError("public key already registered")

                consumed = self._bootstrap_repo.consume_atomic(
                    token_hash, clean_ctrl, now, new_key_id
                )
                if consumed is None:
                    raise AuthenticationError(
                        "invalid, expired, or already used bootstrap token"
                    )

                if consumed.retire_existing_keys:
                    for existing in self._key_repo.list_for_owner(
                        "controller", clean_ctrl
                    ):
                        if existing.status == "active":
                            self._key_repo.update_status(
                                existing.key_id, "rotated", rotated_at=now
                            )
                            self._audit(
                                "key.rotated",
                                owner_type="controller",
                                owner_id=clean_ctrl,
                                previous_key_id=existing.key_id,
                                new_key_id=new_key_id,
                            )

                record = PublicKeyRecord(
                    key_id=new_key_id,
                    owner_type="controller",
                    owner_id=clean_ctrl,
                    algorithm="Ed25519",
                    public_key_b64=norm_pub,
                    status="active",
                    created_at=now,
                    rotated_at=None,
                    expires_at=None,
                )
                self._key_repo.add(record)
                self._audit(
                    "bootstrap.token_consumed",
                    token_id=consumed.token_id,
                    controller_id=clean_ctrl,
                    key_id=new_key_id,
                )
                self._audit(
                    "key.enrolled",
                    key_id=new_key_id,
                    owner_type="controller",
                    owner_id=clean_ctrl,
                    enrolled_by=f"bootstrap:{consumed.token_id}",
                    public_key_b64=norm_pub,
                )
                return record

    def purge_expired_artifacts(
        self, *, now: Optional[int] = None, batch_limit: int = 500
    ) -> Dict[str, int]:
        """Bounded cleanup of expired bootstrap tokens and enrollment nonces."""
        ts = int(time.time()) if now is None else now
        limit = max(1, min(batch_limit, 5000))
        with self._lock:
            with self._tx.transaction():
                tokens_purged = self._bootstrap_repo.purge_expired(ts, limit=limit)
                nonces_purged = self._enroll_nonce_repo.purge_expired(ts, limit=limit)
                return {
                    "bootstrap_tokens_purged": tokens_purged,
                    "enrollment_nonces_purged": nonces_purged,
                }

