"""SQLAlchemy 2.x ORM models for DELEGATE-X."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class AgentModel(Base):
    __tablename__ = "agents"

    agent_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    controller: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)

    issued_delegations: Mapped[List["DelegationModel"]] = relationship(
        back_populates="issuer_agent",
        foreign_keys="DelegationModel.issuer",
    )
    received_delegations: Mapped[List["DelegationModel"]] = relationship(
        back_populates="subject_agent",
        foreign_keys="DelegationModel.subject",
    )


class KeyRecordModel(Base):
    __tablename__ = "keys"
    __table_args__ = (
        Index("ix_keys_owner_status", "owner_type", "owner_id", "status"),
    )

    key_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    owner_type: Mapped[str] = mapped_column(String(20), nullable=False)
    owner_id: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(32), nullable=False)
    public_key_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    rotated_at: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    expires_at: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)


class DelegationModel(Base):
    __tablename__ = "delegations"
    __table_args__ = (
        CheckConstraint("issuer <> subject", name="ck_delegations_no_self_delegation"),
        CheckConstraint("expires_at > issued_at", name="ck_delegations_valid_expiry"),
        Index("ix_delegations_issuer_subject", "issuer", "subject"),
    )

    delegation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    issuer: Mapped[str] = mapped_column(
        String(80),
        ForeignKey("agents.agent_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    subject: Mapped[str] = mapped_column(
        String(80),
        ForeignKey("agents.agent_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    capabilities_json: Mapped[str] = mapped_column(Text, nullable=False)
    issued_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    parent_id: Mapped[Optional[str]] = mapped_column(
        String(64),
        ForeignKey("delegations.delegation_id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    key_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("keys.key_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    signature: Mapped[str] = mapped_column(String(128), nullable=False)

    issuer_agent: Mapped[AgentModel] = relationship(
        back_populates="issued_delegations",
        foreign_keys=[issuer],
    )
    subject_agent: Mapped[AgentModel] = relationship(
        back_populates="received_delegations",
        foreign_keys=[subject],
    )
    parent: Mapped[Optional["DelegationModel"]] = relationship(
        remote_side=[delegation_id],
        back_populates="children",
    )
    children: Mapped[List["DelegationModel"]] = relationship(
        back_populates="parent",
    )
    revocation: Mapped[Optional["RevocationModel"]] = relationship(
        back_populates="delegation",
        uselist=False,
    )


class RevocationModel(Base):
    __tablename__ = "revocations"

    delegation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("delegations.delegation_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    revoker: Mapped[str] = mapped_column(String(120), nullable=False)
    revoked_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)

    delegation: Mapped[DelegationModel] = relationship(back_populates="revocation")


class AuditEventModel(Base):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_events_at_event", "at", "event"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    event: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    details_json: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)


class AuthChallengeModel(Base):
    __tablename__ = "auth_challenges"

    challenge_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    owner_type: Mapped[str] = mapped_column(String(20), nullable=False)
    owner_id: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    key_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("keys.key_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    nonce: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    issued_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    used_at: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)


class RequestNonceModel(Base):
    __tablename__ = "request_nonces"

    key_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("keys.key_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    nonce: Mapped[str] = mapped_column(String(128), primary_key=True)
    timestamp: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class CredentialModel(Base):
    __tablename__ = "credentials"

    credential_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    version: Mapped[str] = mapped_column(String(16), nullable=False)
    delegation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("delegations.delegation_id", ondelete="RESTRICT"),
        nullable=False,
        unique=True,
        index=True,
    )
    issuer: Mapped[str] = mapped_column(
        String(80),
        ForeignKey("agents.agent_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    subject: Mapped[str] = mapped_column(
        String(80),
        ForeignKey("agents.agent_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    parent_credential_id: Mapped[Optional[str]] = mapped_column(
        String(64),
        ForeignKey("credentials.credential_id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    key_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("keys.key_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    valid_from: Mapped[int] = mapped_column(BigInteger, nullable=False)
    valid_until: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    credential_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class IdentityAssociationModel(Base):
    __tablename__ = "identity_associations"
    __table_args__ = (
        Index("ix_identity_assoc_owner", "owner_type", "owner_id", "status"),
        Index("ix_identity_assoc_addr_status", "evm_address", "status"),
    )

    association_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    owner_type: Mapped[str] = mapped_column(String(20), nullable=False)
    owner_id: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    evm_address: Mapped[str] = mapped_column(String(42), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    verification_method: Mapped[str] = mapped_column(String(64), nullable=False)
    verified_by: Mapped[str] = mapped_column(String(140), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class BlockchainTransactionModel(Base):
    __tablename__ = "blockchain_transactions"
    __table_args__ = (
        UniqueConstraint(
            "chain_id",
            "sender_address",
            "evm_nonce",
            name="uq_btx_chain_sender_nonce",
        ),
    )

    tx_record_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    delegation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("delegations.delegation_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    operation: Mapped[str] = mapped_column(String(32), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(
        String(120), nullable=False, unique=True, index=True
    )
    tx_hash: Mapped[Optional[str]] = mapped_column(
        String(66), nullable=True, unique=True, index=True
    )
    chain_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    contract_address: Mapped[str] = mapped_column(String(42), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    block_number: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    block_hash: Mapped[Optional[str]] = mapped_column(String(66), nullable=True)
    sender_address: Mapped[Optional[str]] = mapped_column(String(42), nullable=True)
    evm_nonce: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    confirmations: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class IndexedEventModel(Base):
    __tablename__ = "indexed_events"
    __table_args__ = (
        UniqueConstraint("tx_hash", "log_index", name="uq_indexed_events_tx_log"),
    )

    event_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    event_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    delegation_id_hash: Mapped[str] = mapped_column(
        String(66), nullable=False, index=True
    )
    delegation_id: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True, index=True
    )
    block_number: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    block_hash: Mapped[str] = mapped_column(String(66), nullable=False, index=True)
    tx_hash: Mapped[str] = mapped_column(String(66), nullable=False, index=True)
    tx_index: Mapped[int] = mapped_column(Integer, nullable=False)
    log_index: Mapped[int] = mapped_column(Integer, nullable=False)
    confirmed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    reorged: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    verified_against_local: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    payload_json: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class IndexerCheckpointModel(Base):
    __tablename__ = "indexer_checkpoints"

    chain_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    contract_address: Mapped[str] = mapped_column(String(42), primary_key=True)
    last_processed_block: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_block_hash: Mapped[str] = mapped_column(String(66), nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class EvmIdentityChallengeModel(Base):
    __tablename__ = "evm_identity_challenges"

    challenge_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    owner_type: Mapped[str] = mapped_column(String(20), nullable=False)
    owner_id: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    evm_address: Mapped[str] = mapped_column(String(42), nullable=False, index=True)
    chain_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    issued_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    used_at: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)


class EvmNonceReservationModel(Base):
    __tablename__ = "evm_nonce_reservations"

    chain_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    sender_address: Mapped[str] = mapped_column(String(42), primary_key=True)
    next_nonce: Mapped[int] = mapped_column(Integer, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class IndexedBlockModel(Base):
    __tablename__ = "indexed_blocks"

    chain_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    contract_address: Mapped[str] = mapped_column(String(42), primary_key=True)
    block_number: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    block_hash: Mapped[str] = mapped_column(String(66), nullable=False, index=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class PolicyModel(Base):
    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("policy_id", "version", name="uq_policies_id_version"),
        Index("ix_policies_controller_enabled", "controller", "enabled"),
    )

    policy_row_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    policy_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    controller: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    subject_agents_json: Mapped[List[str]] = mapped_column(JSON, nullable=False)
    allowed_capabilities_json: Mapped[List[str]] = mapped_column(JSON, nullable=False)
    denied_capabilities_json: Mapped[List[str]] = mapped_column(JSON, nullable=False)
    resource_constraints_json: Mapped[Dict[str, Any]] = mapped_column(
        JSON, nullable=False
    )
    action_constraints_json: Mapped[Dict[str, Any]] = mapped_column(
        JSON, nullable=False
    )
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    require_human_approval: Mapped[bool] = mapped_column(Boolean, nullable=False)
    allow_agent_self_approval: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    require_credential: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    valid_from: Mapped[int] = mapped_column(BigInteger, nullable=False)
    valid_until: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class ApprovalRequestModel(Base):
    __tablename__ = "approval_requests"

    approval_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    controller: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(
        String(80),
        ForeignKey("agents.agent_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    delegation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("delegations.delegation_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    policy_id: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False)
    capability: Mapped[str] = mapped_column(String(120), nullable=False)
    resource: Mapped[str] = mapped_column(String(256), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    params_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    used_at: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class ApprovalDecisionModel(Base):
    __tablename__ = "approval_decisions"

    decision_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    approval_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("approval_requests.approval_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    decider_type: Mapped[str] = mapped_column(String(20), nullable=False)
    decider_id: Mapped[str] = mapped_column(String(120), nullable=False)
    decision: Mapped[str] = mapped_column(String(20), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    decided_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class PolicyEvaluationModel(Base):
    __tablename__ = "policy_evaluations"

    evaluation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    delegation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    capability: Mapped[str] = mapped_column(String(120), nullable=False)
    resource: Mapped[str] = mapped_column(String(256), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    params_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    policy_version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    decision: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    reason_code: Mapped[str] = mapped_column(String(64), nullable=False)
    approval_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    evidence_json: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    evaluated_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class ToolModel(Base):
    __tablename__ = "tools"
    __table_args__ = (
        UniqueConstraint("tool_id", "version", name="uq_tools_id_version"),
        Index("ix_tools_controller_enabled", "controller", "enabled"),
    )

    tool_row_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tool_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    controller: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    input_schema_json: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    required_capability: Mapped[str] = mapped_column(String(120), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    resource_constraints_json: Mapped[Dict[str, Any]] = mapped_column(
        JSON, nullable=False
    )
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    require_human_approval: Mapped[bool] = mapped_column(Boolean, nullable=False)
    isolation_level: Mapped[str] = mapped_column(
        String(32), nullable=False, default="subprocess"
    )
    idempotent: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    handler_kind: Mapped[str] = mapped_column(String(64), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class AgentExecutionModel(Base):
    __tablename__ = "agent_executions"
    __table_args__ = (
        UniqueConstraint(
            "agent_id", "idempotency_key", name="uq_executions_agent_idempotency"
        ),
    )

    execution_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    controller: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(
        String(80),
        ForeignKey("agents.agent_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    delegation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("delegations.delegation_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    tool_id: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_version: Mapped[int] = mapped_column(Integer, nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource: Mapped[str] = mapped_column(String(256), nullable=False)
    parameters_json: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    params_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_evaluation_id: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True
    )
    policy_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    policy_version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    approval_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    idempotency_key: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    output_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    sanitized_output_json: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSON, nullable=True
    )
    failure_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    started_at: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    ended_at: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class ExecutionEvidenceModel(Base):
    __tablename__ = "execution_evidence"

    evidence_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    execution_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("agent_executions.execution_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    agent_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    delegation_id: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    policy_version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    tool_id: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_version: Mapped[int] = mapped_column(Integer, nullable=False)
    params_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    approval_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    output_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    sanitized_output_json: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSON, nullable=True
    )
    failure_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    ended_at: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    recorded_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class BootstrapTokenModel(Base):
    __tablename__ = "bootstrap_tokens"

    token_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    controller_id: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    retire_existing_keys: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    issued_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    used_at: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    consumed_key_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)


class EnrollmentNonceModel(Base):
    __tablename__ = "enrollment_nonces"

    public_key_b64: Mapped[str] = mapped_column(String(64), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(128), primary_key=True)
    timestamp: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)

