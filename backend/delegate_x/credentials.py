"""W3C Verifiable Credentials 2.0 & UCAN-aligned delegation credentials.

Implements a scoped subset of W3C VCDM 2.0 + Data Integrity (`eddsa-jcs-2022`)
paired with an embedded UCAN-aligned capability payload (`iss`, `aud`, `cap`,
`prf`, `nbf`, `exp`, `nonce`).
"""
from __future__ import annotations

import json
import secrets
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from .crypto import CryptoProvider, Ed25519CryptoProvider, PrivateKeyStore
from .engine import (
    CAPABILITY_RE,
    DEFAULT_MAX_CHAIN_DEPTH,
    DELEGATE_CAPABILITY,
    AuthorizationError,
    Delegation,
    DelegationEngine,
    InvalidRequestError,
    ResourceNotFoundError,
)
from .repositories import (
    AuditRepository,
    CredentialRepository,
    InMemoryCredentialRepository,
    KeyRepository,
    NoOpTransactionManager,
    RevocationRepository,
    TransactionManager,
)

VCDM_2_CONTEXT = "https://www.w3.org/ns/credentials/v2"
CREDENTIAL_VERSION = "2.0"
SUPPORTED_PROOF_TYPE = "DataIntegrityProof"
SUPPORTED_CRYPTOSUITE = "eddsa-jcs-2022"
VC_SIGNING_DOMAIN = b"DELEGATE-X:v1:vc-eddsa-jcs-2022:"


class CredentialError(AuthorizationError):
    """Raised when a delegation credential or presentation fails verification."""


class UnsupportedProofSuiteError(InvalidRequestError):
    """Raised when a credential uses an unsupported proof type or cryptosuite."""


@dataclass
class StoredCredential:
    credential_id: str
    version: str
    delegation_id: str
    issuer: str
    subject: str
    parent_credential_id: Optional[str]
    key_id: str
    valid_from: int
    valid_until: int
    credential_json: str
    created_at: int


def jcs_canonicalize(obj: Any) -> bytes:
    """Deterministic RFC 8785-aligned JSON canonicalization for JSON data."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def format_iso_utc(ts: int) -> str:
    return (
        datetime.fromtimestamp(ts, tz=timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    )


def parse_iso_utc(value: str) -> int:
    if not isinstance(value, str) or not value.strip():
        raise CredentialError("invalid ISO timestamp")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            raise CredentialError("timestamp must include timezone")
        return int(dt.timestamp())
    except ValueError as exc:
        raise CredentialError("invalid ISO timestamp") from exc


def agent_urn(agent_id: str) -> str:
    return f"urn:delegate-x:agent:{agent_id}"


def parse_agent_urn(urn: str) -> str:
    prefix = "urn:delegate-x:agent:"
    if not isinstance(urn, str) or not urn.startswith(prefix) or len(urn) <= len(prefix):
        raise CredentialError("invalid agent URN")
    return urn[len(prefix) :]


def parse_ucan_capability(cap: str) -> Dict[str, str]:
    if not isinstance(cap, str) or not CAPABILITY_RE.fullmatch(cap):
        raise CredentialError(f"invalid capability format: {cap!r}")
    resource, action = cap.split(":", 1)
    return {"resource": resource, "action": action}


def _signing_input(doc_without_proof: Dict[str, Any], proof_options: Dict[str, Any]) -> bytes:
    return VC_SIGNING_DOMAIN + jcs_canonicalize(
        {"document": doc_without_proof, "proofConfig": proof_options}
    )


class CredentialService:
    def __init__(
        self,
        *,
        key_repo: KeyRepository,
        revocation_repo: RevocationRepository,
        audit_repo: AuditRepository,
        private_key_store: PrivateKeyStore,
        credential_repo: Optional[CredentialRepository] = None,
        crypto_provider: Optional[CryptoProvider] = None,
        transaction_manager: Optional[TransactionManager] = None,
        max_chain_depth: int = DEFAULT_MAX_CHAIN_DEPTH,
    ) -> None:
        self._lock = threading.RLock()
        self._key_repo = key_repo
        self._revocation_repo = revocation_repo
        self._audit_repo = audit_repo
        self._private_key_store = private_key_store
        self._cred_repo: CredentialRepository = (
            credential_repo or InMemoryCredentialRepository()
        )
        self._crypto: CryptoProvider = crypto_provider or Ed25519CryptoProvider()
        self._tx: TransactionManager = transaction_manager or NoOpTransactionManager()
        self._max_chain_depth = max_chain_depth

    def _audit(self, event: str, **details) -> None:
        self._audit_repo.append({"at": int(time.time()), "event": event, **details})

    def _sign_document(
        self, doc_without_proof: Dict[str, Any], signer_agent_id: str, purpose: str
    ) -> Dict[str, Any]:
        now = int(time.time())
        key = self._key_repo.get_active_for_owner("agent", signer_agent_id)
        if not key or key.status != "active":
            raise CredentialError("signer has no active signing key")
        if key.expires_at is not None and now >= key.expires_at:
            raise CredentialError("signer active key expired")
        priv = self._private_key_store.get_private_key(key.key_id)
        if not priv:
            raise CredentialError("signer private key unavailable")

        proof_options = {
            "type": SUPPORTED_PROOF_TYPE,
            "cryptosuite": SUPPORTED_CRYPTOSUITE,
            "created": format_iso_utc(now),
            "verificationMethod": f"{agent_urn(signer_agent_id)}#{key.key_id}",
            "proofPurpose": purpose,
        }
        sig = self._crypto.sign(priv, _signing_input(doc_without_proof, proof_options))
        signed = dict(doc_without_proof)
        signed["proof"] = {**proof_options, "proofValue": sig}
        return signed

    def _verify_proof(
        self,
        document: Dict[str, Any],
        expected_signer_id: str,
        expected_purpose: str,
        check_time: int,
    ) -> str:
        proof = document.get("proof")
        if not isinstance(proof, dict):
            raise CredentialError("missing proof object")

        if (
            proof.get("type") != SUPPORTED_PROOF_TYPE
            or proof.get("cryptosuite") != SUPPORTED_CRYPTOSUITE
        ):
            raise UnsupportedProofSuiteError(
                f"unsupported proof suite: {proof.get('type')}/{proof.get('cryptosuite')}"
            )
        if proof.get("proofPurpose") != expected_purpose:
            raise CredentialError("invalid proofPurpose")

        vm = proof.get("verificationMethod", "")
        if not isinstance(vm, str) or "#" not in vm:
            raise CredentialError("invalid verificationMethod")
        vm_agent_urn, key_id = vm.split("#", 1)
        vm_agent_id = parse_agent_urn(vm_agent_urn)
        if vm_agent_id != expected_signer_id:
            raise CredentialError("verificationMethod does not match issuer")

        key = self._key_repo.get(key_id)
        if not key:
            raise CredentialError("unknown verification key")
        if key.owner_type != "agent" or key.owner_id != expected_signer_id:
            raise CredentialError("verification key does not belong to issuer")
        if key.status == "revoked":
            raise CredentialError("verification key revoked")
        if key.status not in {"active", "rotated"}:
            raise CredentialError("verification key inactive")
        if key.expires_at is not None and check_time >= key.expires_at:
            raise CredentialError("verification key expired")

        proof_value = proof.get("proofValue")
        if not isinstance(proof_value, str) or not proof_value:
            raise CredentialError("missing proofValue")

        proof_options = {
            k: proof[k]
            for k in (
                "type",
                "cryptosuite",
                "created",
                "verificationMethod",
                "proofPurpose",
            )
            if k in proof
        }
        doc_without_proof = {k: v for k, v in document.items() if k != "proof"}
        if not self._crypto.verify(
            key.public_key_b64,
            _signing_input(doc_without_proof, proof_options),
            proof_value,
        ):
            raise CredentialError("invalid credential cryptographic signature")
        return key_id

    def issue_from_delegation(
        self,
        engine: DelegationEngine,
        delegation_id: str,
    ) -> Dict[str, Any]:
        clean_did = (delegation_id or "").strip()
        if not clean_did:
            raise InvalidRequestError("delegation_id is required")

        with self._lock:
            with self._tx.transaction():
                existing = self._cred_repo.get_by_delegation(clean_did)
                if existing:
                    return json.loads(existing.credential_json)

                delegation: Delegation = engine._get_valid_delegation(clean_did)
                parent_cred_id: Optional[str] = None
                if delegation.parent_id:
                    parent_rec = self._cred_repo.get_by_delegation(delegation.parent_id)
                    if not parent_rec:
                        parent_doc = self.issue_from_delegation(
                            engine, delegation.parent_id
                        )
                        parent_cred_id = parent_doc["id"].removeprefix("urn:uuid:")
                    else:
                        parent_cred_id = parent_rec.credential_id

                cred_id = str(uuid.uuid4())
                now = int(time.time())
                doc_without_proof = {
                    "@context": [VCDM_2_CONTEXT],
                    "id": f"urn:uuid:{cred_id}",
                    "type": ["VerifiableCredential", "DelegationCredential"],
                    "version": CREDENTIAL_VERSION,
                    "issuer": agent_urn(delegation.issuer),
                    "validFrom": format_iso_utc(delegation.issued_at),
                    "validUntil": format_iso_utc(delegation.expires_at),
                    "credentialStatus": {
                        "id": f"urn:delegate-x:status:{delegation.delegation_id}",
                        "type": "DelegateXRevocationStatus",
                        "statusPurpose": "revocation",
                        "delegationId": delegation.delegation_id,
                    },
                    "credentialSubject": {
                        "id": agent_urn(delegation.subject),
                        "delegationId": delegation.delegation_id,
                        "capabilities": sorted(delegation.capabilities),
                        "ucan": {
                            "version": "ucan-aligned/1.0",
                            "iss": agent_urn(delegation.issuer),
                            "aud": agent_urn(delegation.subject),
                            "cap": [
                                parse_ucan_capability(c)
                                for c in sorted(delegation.capabilities)
                            ],
                            "prf": (
                                [f"urn:uuid:{parent_cred_id}"]
                                if parent_cred_id
                                else []
                            ),
                            "nbf": delegation.issued_at,
                            "exp": delegation.expires_at,
                            "nonce": secrets.token_urlsafe(16),
                        },
                    },
                }

                signed_doc = self._sign_document(
                    doc_without_proof, delegation.issuer, "assertionMethod"
                )
                key_id = signed_doc["proof"]["verificationMethod"].split("#", 1)[1]
                record = StoredCredential(
                    credential_id=cred_id,
                    version=CREDENTIAL_VERSION,
                    delegation_id=delegation.delegation_id,
                    issuer=delegation.issuer,
                    subject=delegation.subject,
                    parent_credential_id=parent_cred_id,
                    key_id=key_id,
                    valid_from=delegation.issued_at,
                    valid_until=delegation.expires_at,
                    credential_json=json.dumps(
                        signed_doc, sort_keys=True, separators=(",", ":")
                    ),
                    created_at=now,
                )
                self._cred_repo.add(record)
                self._audit(
                    "credential.issued",
                    credential_id=cred_id,
                    delegation_id=delegation.delegation_id,
                    issuer=delegation.issuer,
                    subject=delegation.subject,
                    parent_credential_id=parent_cred_id,
                )
                return signed_doc

    def get_credential(self, credential_id: str) -> Dict[str, Any]:
        clean_id = (credential_id or "").strip().removeprefix("urn:uuid:")
        with self._lock:
            with self._tx.transaction():
                rec = self._cred_repo.get(clean_id)
                if not rec:
                    raise ResourceNotFoundError("credential not found")
                return json.loads(rec.credential_json)

    def export_credential(self, credential_id: str) -> str:
        doc = self.get_credential(credential_id)
        return json.dumps(doc, sort_keys=True, separators=(",", ":"))

    def verify_credential(
        self,
        credential_data: Dict[str, Any],
        *,
        expected_subject: Optional[str] = None,
        required_capability: Optional[str] = None,
        ancestor_credentials: Optional[Dict[str, Dict[str, Any]]] = None,
        resolve_revocation: bool = True,
        now: Optional[int] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            try:
                with self._tx.transaction():
                    check_time = int(time.time()) if now is None else now
                    result = self._verify_chain_node(
                        credential_data,
                        ancestor_credentials=ancestor_credentials or {},
                        resolve_revocation=resolve_revocation,
                        check_time=check_time,
                        visited=set(),
                        depth=1,
                    )
                    if expected_subject and result["subject"] != expected_subject:
                        raise CredentialError(
                            "credential subject does not match expected subject"
                        )
                    if (
                        required_capability
                        and required_capability not in result["capabilities"]
                    ):
                        raise CredentialError(
                            "required capability not granted by credential"
                        )
                    self._audit(
                        "credential.verified",
                        credential_id=result["credential_id"],
                        issuer=result["issuer"],
                        subject=result["subject"],
                        chain_depth=result["chain_depth"],
                    )
                    return result
            except AuthorizationError as exc:
                with self._tx.transaction():
                    self._audit(
                        "credential.verification_failed",
                        credential_id=(
                            credential_data.get("id")
                            if isinstance(credential_data, dict)
                            else None
                        ),
                        reason=str(exc),
                    )
                raise

    def import_and_verify_credential(
        self,
        raw_json: str,
        *,
        expected_subject: Optional[str] = None,
        required_capability: Optional[str] = None,
        ancestor_credentials: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise InvalidRequestError("invalid credential JSON") from exc
        if not isinstance(data, dict):
            raise InvalidRequestError("credential JSON must be an object")
        return self.verify_credential(
            data,
            expected_subject=expected_subject,
            required_capability=required_capability,
            ancestor_credentials=ancestor_credentials,
        )

    def _verify_chain_node(
        self,
        doc: Dict[str, Any],
        *,
        ancestor_credentials: Dict[str, Dict[str, Any]],
        resolve_revocation: bool,
        check_time: int,
        visited: Set[str],
        depth: int,
    ) -> Dict[str, Any]:
        if not isinstance(doc, dict):
            raise CredentialError("credential must be a JSON object")
        if depth > self._max_chain_depth:
            raise InvalidRequestError(
                f"credential chain exceeds maximum depth of {self._max_chain_depth}"
            )

        contexts = doc.get("@context")
        types = doc.get("type")
        cred_urn = doc.get("id")
        if not isinstance(contexts, list) or VCDM_2_CONTEXT not in contexts:
            raise CredentialError("missing VCDM 2.0 @context")
        if (
            not isinstance(types, list)
            or "VerifiableCredential" not in types
            or "DelegationCredential" not in types
        ):
            raise CredentialError("invalid credential type")
        if not isinstance(cred_urn, str) or not cred_urn.startswith("urn:uuid:"):
            raise CredentialError("invalid credential id")
        cred_id = cred_urn.removeprefix("urn:uuid:")
        if cred_id in visited:
            raise CredentialError("credential delegation cycle detected")
        visited = visited | {cred_id}

        issuer_id = parse_agent_urn(doc.get("issuer", ""))
        valid_from = parse_iso_utc(doc.get("validFrom", ""))
        valid_until = parse_iso_utc(doc.get("validUntil", ""))
        if check_time < valid_from:
            raise CredentialError("credential not yet valid")
        if check_time >= valid_until:
            raise CredentialError("credential expired")

        subject_obj = doc.get("credentialSubject")
        if not isinstance(subject_obj, dict):
            raise CredentialError("missing credentialSubject")
        subject_id = parse_agent_urn(subject_obj.get("id", ""))
        if issuer_id == subject_id:
            raise CredentialError("self-delegation credential is invalid")

        delegation_id = subject_obj.get("delegationId")
        capabilities = subject_obj.get("capabilities")
        ucan = subject_obj.get("ucan")
        if (
            not isinstance(delegation_id, str)
            or not delegation_id
            or not isinstance(capabilities, list)
            or not capabilities
            or not isinstance(ucan, dict)
        ):
            raise CredentialError("malformed credentialSubject delegation fields")

        # Validate UCAN alignment
        if (
            ucan.get("iss") != doc.get("issuer")
            or ucan.get("aud") != subject_obj.get("id")
            or ucan.get("nbf") != valid_from
            or ucan.get("exp") != valid_until
        ):
            raise CredentialError("UCAN metadata mismatch with VCDM fields")

        expected_ucan_caps = [parse_ucan_capability(c) for c in capabilities]
        if ucan.get("cap") != expected_ucan_caps:
            raise CredentialError("UCAN capability mismatch")

        status_obj = doc.get("credentialStatus")
        if (
            not isinstance(status_obj, dict)
            or status_obj.get("delegationId") != delegation_id
        ):
            raise CredentialError("invalid credentialStatus")

        # Verify cryptographic Ed25519 DataIntegrityProof
        key_id = self._verify_proof(doc, issuer_id, "assertionMethod", check_time)

        if resolve_revocation and self._revocation_repo.is_revoked(delegation_id):
            raise CredentialError("credential delegation revoked")

        prf = ucan.get("prf", [])
        if not isinstance(prf, list):
            raise CredentialError("invalid UCAN prf field")

        chain_depth = 1
        if prf:
            if len(prf) != 1 or not isinstance(prf[0], str):
                raise CredentialError("invalid parent proof reference")
            parent_urn = prf[0]
            parent_id = parent_urn.removeprefix("urn:uuid:")
            parent_doc = ancestor_credentials.get(parent_urn) or ancestor_credentials.get(
                parent_id
            )
            if parent_doc is None:
                stored_parent = self._cred_repo.get(parent_id)
                if not stored_parent:
                    raise CredentialError("parent credential proof not found")
                parent_doc = json.loads(stored_parent.credential_json)

            parent_res = self._verify_chain_node(
                parent_doc,
                ancestor_credentials=ancestor_credentials,
                resolve_revocation=resolve_revocation,
                check_time=check_time,
                visited=visited,
                depth=depth + 1,
            )
            if parent_res["subject"] != issuer_id:
                raise CredentialError("broken credential delegation chain")
            if DELEGATE_CAPABILITY not in parent_res["capabilities"]:
                raise CredentialError(
                    "parent credential does not grant delegation:delegate"
                )
            if not set(capabilities).issubset(set(parent_res["capabilities"])):
                raise CredentialError("credential capability escalation rejected")
            if valid_until > parent_res["valid_until"]:
                raise CredentialError("child credential outlives parent")
            chain_depth = 1 + parent_res["chain_depth"]

        return {
            "valid": True,
            "credential_id": cred_id,
            "delegation_id": delegation_id,
            "issuer": issuer_id,
            "subject": subject_id,
            "capabilities": list(capabilities),
            "valid_from": valid_from,
            "valid_until": valid_until,
            "key_id": key_id,
            "chain_depth": chain_depth,
        }

    def create_presentation(
        self, credential_id: str, holder_agent_id: str
    ) -> Dict[str, Any]:
        clean_cid = (credential_id or "").strip().removeprefix("urn:uuid:")
        clean_holder = (holder_agent_id or "").strip()
        if not clean_cid or not clean_holder:
            raise InvalidRequestError("credential_id and holder_agent_id are required")

        with self._lock:
            with self._tx.transaction():
                chain_docs: List[Dict[str, Any]] = []
                current_id: Optional[str] = clean_cid
                visited: Set[str] = set()
                while current_id:
                    if current_id in visited:
                        raise CredentialError("credential cycle detected")
                    visited.add(current_id)
                    rec = self._cred_repo.get(current_id)
                    if not rec:
                        raise ResourceNotFoundError("credential not found")
                    doc = json.loads(rec.credential_json)
                    chain_docs.append(doc)
                    current_id = rec.parent_credential_id

                leaf = chain_docs[0]
                leaf_subject = parse_agent_urn(leaf["credentialSubject"]["id"])
                if leaf_subject != clean_holder:
                    raise AuthorizationError(
                        "holder does not match leaf credential subject"
                    )

                pres_without_proof = {
                    "@context": [VCDM_2_CONTEXT],
                    "id": f"urn:uuid:{uuid.uuid4()}",
                    "type": ["VerifiablePresentation"],
                    "holder": agent_urn(clean_holder),
                    "verifiableCredential": chain_docs,
                }
                return self._sign_document(
                    pres_without_proof, clean_holder, "authentication"
                )

    def verify_presentation(
        self,
        presentation_data: Dict[str, Any],
        *,
        expected_holder: Optional[str] = None,
        required_capability: Optional[str] = None,
        resolve_revocation: bool = True,
        now: Optional[int] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            with self._tx.transaction():
                check_time = int(time.time()) if now is None else now
                if not isinstance(presentation_data, dict):
                    raise CredentialError("presentation must be a JSON object")
                contexts = presentation_data.get("@context")
                types = presentation_data.get("type")
                if not isinstance(contexts, list) or VCDM_2_CONTEXT not in contexts:
                    raise CredentialError("missing VCDM 2.0 @context")
                if (
                    not isinstance(types, list)
                    or "VerifiablePresentation" not in types
                ):
                    raise CredentialError("invalid presentation type")

                holder_id = parse_agent_urn(presentation_data.get("holder", ""))
                if expected_holder and holder_id != expected_holder:
                    raise CredentialError("presentation holder mismatch")

                self._verify_proof(
                    presentation_data, holder_id, "authentication", check_time
                )

                vcs = presentation_data.get("verifiableCredential")
                if not isinstance(vcs, list) or not vcs:
                    raise CredentialError("presentation contains no credentials")

                ancestors: Dict[str, Dict[str, Any]] = {}
                for vc in vcs:
                    if isinstance(vc, dict) and isinstance(vc.get("id"), str):
                        ancestors[vc["id"]] = vc

                leaf_result = self.verify_credential(
                    vcs[0],
                    expected_subject=holder_id,
                    required_capability=required_capability,
                    ancestor_credentials=ancestors,
                    resolve_revocation=resolve_revocation,
                    now=check_time,
                )
                return {
                    "valid": True,
                    "holder": holder_id,
                    "credential": leaf_result,
                }

