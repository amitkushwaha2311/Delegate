# Initial threat model

| Threat | Prototype control | Remaining work |
|---|---|---|
| Scope escalation | Child scopes must be subsets of parent scopes | Property-based tests and policy language review |
| Delegation replay after expiry | Expiry checked on every authorization | Clock skew policy and nonce strategy |
| Revoked parent with active child | Local cascade revocation | On-chain status propagation / resolver integration |
| Wrong agent uses token | Subject-to-actor equality | DID proof-of-possession |
| Forged delegation | HMAC integrity in demo only | Per-agent asymmetric signatures and VC proof verification |
| AI prompt injection | AI cannot directly approve actions | Tool sandboxing and request canonicalisation |
| Compromised root key | Not solved in starter | Key rotation, recovery, multi-sig controller |
