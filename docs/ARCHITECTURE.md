# DELEGATE-X architecture (initial)

## Trust boundaries
- Owner/controller: authorises the root agent.
- Agent identity adapter: planned Soulverse DID / VC integration.
- Delegation issuer: signs a capability grant.
- Child agent: can act only within the attenuated capability set.
- Policy engine: deterministic enforcement point; AI is never the policy authority.
- Registry contract: optional testnet commitment and issuer revocation event.

## Authorization decision
A request is allowed only if:
1. The delegation exists and its signature verifies.
2. The acting agent is the delegation subject.
3. Every parent delegation exists, is valid and is not revoked.
4. Every child capability set is a subset of its parent's capabilities.
5. Child expiry does not exceed parent expiry.
6. The requested capability is included in the leaf delegation.

## Known limitations
- The starter uses in-memory storage.
- HMAC uses a shared development key and is not a decentralized signature.
- Revocation cascade is implemented in the local engine; the Solidity example only revokes an issuer's own registry record and does not yet implement on-chain descendant indexing.
- DID, VC, Soulverse REV, wallet signing and production key management are not integrated yet.
- No payment or real-fund movement is implemented.

## Prototype API (v0.2)
- `POST /agents` — register a demo agent.
- `GET /agents` — list registered agents.
- `POST /delegations` — issue a controller-approved root grant or a child grant.
- `GET /delegations` — list grants and revocation status.
- `POST /authorize` — deterministic permission check.
- `POST /delegations/{id}/revoke` — revoke a grant and all descendants.
- `GET /audit` — inspect security events.

A root grant requires a controller approval string matching the registered controller. This is only a demo check; it is not cryptographic authentication. A child grant requires the parent to contain `delegation:delegate`, and its capabilities must be a subset of the parent.
