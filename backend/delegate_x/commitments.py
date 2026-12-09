"""Canonical Keccak-256 commitment encoders for DelegationRegistry.sol.

Preserves Phase 7's `eddsa-jcs-2022` signing semantics and domain separator.
Every helper documents the exact UTF-8 / RFC 8785 JCS byte sequence hashed:
- `encode_delegation_id`: keccak256(utf8(delegation_id))
- `encode_agent_commitment`: keccak256(utf8("urn:delegate-x:agent:" + agent_id))
- `encode_capabilities_hash`: keccak256(jcs_canonicalize(sorted(unique_capabilities)))
- `encode_credential_hash`: keccak256(jcs_canonicalize(credential_dict))
"""
from __future__ import annotations

from typing import Any, Dict, Iterable

from eth_utils import keccak

from .credentials import agent_urn, jcs_canonicalize


def encode_delegation_id(delegation_id: str) -> bytes:
    """Hash UTF-8 `delegation_id` bytes -> 32-byte Keccak-256 digest."""
    if not isinstance(delegation_id, str) or not delegation_id.strip():
        raise ValueError("delegation_id must be a non-empty string")
    return bytes(keccak(text=delegation_id.strip()))


def encode_agent_commitment(agent_id: str) -> bytes:
    """Hash UTF-8 `urn:delegate-x:agent:<agent_id>` -> 32-byte Keccak-256 digest."""
    if not isinstance(agent_id, str) or not agent_id.strip():
        raise ValueError("agent_id must be a non-empty string")
    return bytes(keccak(text=agent_urn(agent_id.strip())))


def encode_capabilities_hash(capabilities: Iterable[str]) -> bytes:
    """Hash RFC 8785 JCS canonicalized sorted unique capability array -> 32 bytes."""
    cleaned = sorted(
        {c.strip() for c in capabilities if isinstance(c, str) and c.strip()}
    )
    if not cleaned:
        raise ValueError("at least one non-empty capability is required")
    return bytes(keccak(primitive=jcs_canonicalize(cleaned)))


def encode_credential_hash(credential_data: Dict[str, Any]) -> bytes:
    """Hash RFC 8785 JCS canonicalized credential dictionary -> 32 bytes."""
    if not isinstance(credential_data, dict) or not credential_data:
        raise ValueError("credential_data must be a non-empty dictionary")
    return bytes(keccak(primitive=jcs_canonicalize(credential_data)))
