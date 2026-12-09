# DELEGATE-X — Phase 13 Frontend & Integration Audit

**Date:** 2026-12-03  
**Scope:** Full inspection of `frontend/`, `backend/delegate_x/api.py`, `backend/delegate_x/auth.py`, `backend/delegate_x/blockchain.py`, `backend/delegate_x/policy.py`, `backend/delegate_x/runtime.py`, and `contracts/src/DelegationRegistry.sol`.

---

## 1. Existing Frontend Architecture

- **Stack:** React `^18.3.1`, TypeScript `~5.7.2` (`strict: true`), Vite `^6.0.7`, `lucide-react` `^0.468.0`. No router library, no CSS framework, no Web3 library, and no frontend test runner (`vitest`/`playwright`) are currently installed.
- **Files:**
  - `frontend/index.html` — dark theme metadata (`#080b14`), mounts `/src/main.tsx`.
  - `frontend/src/main.tsx` — renders `<App />`.
  - `frontend/src/App.tsx` — 121-line monolithic single-file component with 4 local-state tabs (`overview`, `agents`, `delegations`, `audit`), polling `/health`, `/agents`, `/delegations`, `/audit` every 5 seconds.
  - `frontend/src/styles.css` — 2-line minified CSS stylesheet with custom dark purple/slate theme.
  - `frontend/.env.example` — `VITE_API_URL=http://localhost:8000`.
- **Build scripts:** `npm run dev`, `npm run build` (`tsc -b && vite build`), `npm run preview`.

---

## 2. Existing Backend API Contracts & Authentication Requirements

### 2.1 Authentication Protocol (`backend/delegate_x/auth.py` & `api.py`)
- **Public endpoints (no PoP headers):**
  - `GET /health`
  - `POST /auth/challenge` (`{owner_type: "agent"|"controller", owner_id, key_id?}`)
  - `POST /auth/verify` (`{challenge_id, signature}`)
  - `POST /agents` (`{agent_id, controller, display_name?}`) — returns `201`.
- **Protected endpoints (ALL 39 remaining routes):**
  - Require `require_principal` via four HTTP headers:
    - `X-DELEGATE-KEY-ID`
    - `X-DELEGATE-TIMESTAMP` (Unix epoch seconds, `±60s` clock skew)
    - `X-DELEGATE-NONCE` (unique single-use nonce)
    - `X-DELEGATE-SIGNATURE` (Ed25519 signature over `b"DELEGATE-X:v1:request:" + canonical_json({method, path, body_sha256, timestamp, nonce, key_id})`)
- **CORS (`api.py`):** `allow_methods=["GET", "POST"]`, `allow_headers=["Content-Type", "X-DELEGATE-KEY-ID", "X-DELEGATE-TIMESTAMP", "X-DELEGATE-NONCE", "X-DELEGATE-SIGNATURE"]`, `allow_credentials=False`.

### 2.2 Complete Backend Route Inventory (Verified in `api.py`)
- **Identity & Keys:** `POST /agents`, `GET /agents`, `GET /agents/{agent_id}/keys`, `POST /agents/{agent_id}/keys/rotate`, `POST /keys/{key_id}/revoke`.
- **Delegations & Legacy Authorize:** `POST /delegations`, `GET /delegations`, `POST /authorize`, `POST /delegations/{delegation_id}/revoke`.
- **Credentials & Presentations (Phase 7):** `POST /credentials/issue`, `GET /credentials/{credential_id}`, `POST /credentials/verify`, `POST /presentations`, `POST /presentations/verify`.
- **Blockchain Bridge & Indexer (Phase 10–10.2):** `POST /blockchain/identities/challenge`, `POST /blockchain/identities/associate`, `POST /blockchain/delegations/{delegation_id}/anchor`, `POST /blockchain/delegations/{delegation_id}/revoke`, `GET /blockchain/delegations/{delegation_id}/status`, `GET /blockchain/transactions/{tx_record_id}`, `POST /blockchain/transactions/{tx_record_id}/sync`, `GET /blockchain/events`, `POST /blockchain/indexer/poll`.
- **Policy Engine & HITL Approvals (Phase 11–11.1):** `POST /policies`, `GET /policies`, `POST /policy/evaluate`, `GET /approvals/pending`, `GET /approvals/{approval_id}`, `POST /approvals/{approval_id}/decide`, `POST /approvals/{approval_id}/cancel`, `GET /policy/decisions`.
- **Agent Runtime & Tool Sandbox (Phase 12–12.1):** `POST /tools`, `GET /tools`, `GET /tools/{tool_id}`, `POST /runtime/propose`, `POST /runtime/executions/{execution_id}/execute`, `GET /runtime/executions/{execution_id}`, `POST /runtime/executions/{execution_id}/cancel`, `GET /runtime/executions/{execution_id}/evidence`.
- **Audit:** `GET /audit`.

---

## 3. Existing Frontend Defects

1. **CRITICAL — All protected API calls fail with `401 Unauthorized`:** `App.tsx` sends unauthenticated `fetch()` calls without `X-DELEGATE-*` PoP headers.
2. **CRITICAL — Unsafe `window.prompt` & fake client-supplied authority fields:** `revoke()` uses `window.prompt(...)` for `revoker`, and `createGrant()` exposes a `controller_approval` text input (both are obsolete/unsafe under Phase 6 PoP where authority comes from the verified cryptographic principal).
3. **HIGH — `authResult` hardcodes `ALLOW`:** `App.tsx` line 100 renders `<b>ALLOW</b>` whenever `/authorize` returns HTTP 200 without checking `authResult.authorized` or handling `403` denials cleanly; stale `authResult` is not cleared when switching delegations.
4. **HIGH — Missing Phase 7–12 capabilities:** No UI exists for Ed25519 challenge-response auth, key rotation/revocation, W3C VC / UCAN-aligned credentials, Policy Engine (`POST /policies`, `POST /policy/evaluate`), HITL Approvals (`/approvals/*`), Agent Runtime & Tool Registry (`/tools`, `/runtime/*`), or Blockchain Bridge (`/blockchain/*`).
5. **MEDIUM — Monolithic structure & accessibility gaps:** Single 121-line `App.tsx`, no URL routing, no modal focus trapping or `Escape` handling, no `prefers-reduced-motion` handling, non-idempotent `seedDemo()` (re-issues duplicate delegations on repeat clicks).

---

## 4. Required Frontend Modules & Routes

- **Public Route:**
  - `/` — Editorial Landing Page (problem statement, delegation/policy/HITL lifecycle, security architecture, entry CTA to `/app`).
- **Authenticated Application Routes (`/app/*`):**
  - `/app` (Dashboard) — Live counts (agents, active delegations, policy decisions, pending approvals, recent executions, audit events, blockchain sync status).
  - `/app/auth` (Authentication & Controller Identity) — Challenge-response PoP sign-in, in-memory Ed25519 key session state, key rotation/revocation, optional EVM wallet challenge signing (`/blockchain/identities/*`).
  - `/app/agents` (Agents) — Agent list, controller relationship, key lifecycle (`/agents/{id}/keys`), delegation history.
  - `/app/delegations` (Delegations) — Issue root/child delegations, interactive hierarchy tree, active/expired/revoked/ancestor-revoked states, modal revocation, credential issue/verify.
  - `/app/policy` (Authorization & Policy) — Policy registry (`POST /policies`, `GET /policies`), deterministic policy evaluator (`POST /policy/evaluate` showing `ALLOW`/`DENY`/`REQUIRE_APPROVAL`, reason codes, chain/constraint evidence), decision history (`/policy/decisions`).
  - `/app/approvals` (Human Approvals) — Pending approvals queue (`/approvals/pending`), bound action/parameters/delegation/policy context, explicit modal confirmation for `APPROVED`/`REJECTED`/`CANCELLED`.
  - `/app/runtime` (Runtime & Tools) — Tool registry (`/tools`), action proposal (`/runtime/propose`), execution lifecycle (`PROPOSED` -> `WAITING_APPROVAL` / `AUTHORIZED` -> `RUNNING` -> `SUCCEEDED`/`FAILED`/`CANCELLED`/`EXPIRED`), execution evidence (`/runtime/executions/{id}/evidence`), explicit sandbox & redaction limitation notices.
  - `/app/audit` (Audit & Blockchain Sync) — Searchable/filterable audit log (`/audit`), blockchain anchoring/revocation/sync controls (`/blockchain/*`), indexed events.

---

## 5. Web3 Integration Requirements

- **EVM Wallet Signing (`window.ethereum` / EIP-1193 `personal_sign`):**
  1. Call `POST /blockchain/identities/challenge` with `{owner_type, owner_id, evm_address}` (authenticated via Ed25519 PoP).
  2. Sign the returned EIP-191 challenge message using the connected wallet (`personal_sign`) — **never** store private keys in the browser.
  3. Submit `POST /blockchain/identities/associate` with `{owner_type, owner_id, evm_address, verification_mode: "evm_signed_challenge", challenge_id, evm_signature}`.
- **On-Chain Anchoring & Indexer:** Expose `POST /blockchain/delegations/{id}/anchor`, `POST /blockchain/delegations/{id}/revoke`, `GET /blockchain/delegations/{id}/status`, `POST /blockchain/transactions/{id}/sync`, `GET /blockchain/events`, `POST /blockchain/indexer/poll` with clear 503 handling when RPC/Anvil is not configured.
- **Soulverse:** Optional controller step-up only if credentials/SDK are explicitly configured; do not invent `did:soul` resolution or REV APIs.

---

## 6. Design-Reference Mapping

- **Public Landing (`/`):** `studionamma.com` / Palomar Labs editorial direction (`#2d3a2e`, `#3d5a3e`, `#f5f3ef`, `#faf8f5`, fixed navbar, full-viewport video hero) + selective ThreeUI `GlassAiButton` / `GetStartedButton` CTAs + optional Driftbar meadow footer (`#f1f1ee`, `#0c0c0c`, Inter).
- **Authenticated App (`/app/*`):** RIVR visual treatment (`#f0f0f0` canvas, rounded visual frames, controlled glassmorphism cards, Helvetica Regular / Inter typography, crisp status badges where color is never the sole indicator).
- **ThreeUI Selection Rule:** Fetch and SHA-256-verify only selected components (`GlassAiButton`, `GetStartedButton`, and optionally `ShaderButtons` or `KageLandingPage` if aligned with the landing page). Avoid running multiple heavy WebGL scenes on the authenticated security dashboard.

---

## 7. Critical Gaps, Risks & Unresolved Questions

1. **CRITICAL CONTRACT GAP — Browser Ed25519 Key Onboarding / Session Auth:**
   - All 39 protected endpoints require `X-DELEGATE-*` Ed25519 signatures verified against keys registered in the backend `keys` table.
   - Currently, `POST /agents` generates the Ed25519 keypair server-side (`EncryptedFilePrivateKeyStore`) and **does not return** the private key, and there is **no** endpoint to register a browser-generated Ed25519 public key (e.g., `POST /keys/register`) or exchange a verified `/auth/verify` challenge for a short-lived signed session token.
   - **Impact:** A browser user cannot sign `X-DELEGATE-*` requests unless they either (a) paste an existing keypair into in-memory state (unsuitable for normal UX) or (b) a minimal backend addition is approved (e.g., `POST /keys/register` for client-generated WebCrypto Ed25519 public keys, or a short-lived session token from `POST /auth/verify`).
2. **Unresolved Question for User Review:**
   - Should the frontend authenticate via **(A)** an in-memory Ed25519 key import / dev-key signer only (strictly zero backend edits), or **(B)** adding a minimal, security-reviewed `POST /keys/register` (or `POST /auth/verify` session token) endpoint so the browser can generate an in-memory WebCrypto Ed25519 keypair and authenticate natively?
   - Note: `cors` in `api.py` only allows `GET` and `POST`, which already matches all 43 routes.
