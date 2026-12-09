# DELEGATE-X — Coderelay 5.0

A prototype runtime authorization layer for delegated AI-agent actions.

## Current status
- Backend API and deterministic delegation engine implemented.
- React + TypeScript dashboard implemented.
- Solidity delegation registry starter included.
- Unit tests cover controller approval, least-privilege delegation, scope attenuation, delegation authority, expiry, revocation cascade and audit events.
- Soulverse DID / VC / REV integration is **not yet implemented**. The actual hackathon SDK must be inspected and tested first.

## Run locally

### 1. Backend
```bash
cd backend
python -m venv .venv
# Windows PowerShell:
.venv\\Scripts\\Activate.ps1
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
uvicorn delegate_x.api:app --reload
```
API docs: http://127.0.0.1:8000/docs

### 2. Frontend (new terminal)
```bash
cd frontend
npm install
npm run dev
```
Open http://localhost:5173.

Set `VITE_API_URL` if the API is hosted somewhere other than `http://localhost:8000`.

### 3. Tests
```bash
cd backend
PYTHONPATH=. python -m unittest discover -s tests -v
```

## Demo walkthrough
1. Start backend and frontend.
2. Click **Load demo scenario**.
3. Open **Delegations** to inspect root and child grants.
4. In Overview, select the child grant and test `supplier:read` (allowed).
5. Test a scope not granted to the child, such as `payment:send` (denied).
6. Revoke the root grant using its controller (`demo-org`).
7. Re-run authorization; the child grant must also be rejected.

## Security boundary — read before deployment
The local engine currently uses HMAC with a development key. The `controller_approval` field is a demo identity check, not authenticated proof of controller ownership. This is deliberately not production security and must not be deployed as-is. Before a public demo or real use:
- replace HMAC with per-agent asymmetric signatures / verified DID proofs;
- replace controller string approval with authenticated controller signatures;
- implement W3C VC issuance, presentation and status verification;
- validate Soulverse DID, REV and supported chain compatibility using the official hackathon SDK;
- persist state safely (e.g. PostgreSQL), add authn/authz, rate limits and key management;
- add contract tests and on-chain revocation/descendant semantics;
- never store PII, private keys or seed phrases on-chain; never use real funds.

## Architecture
See `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/DECISIONS.md`, and `docs/RESEARCH_BASELINE_2026-12-01.md`.

## Current verification results (this build)
- Backend unit tests: **12 passed**.
- FastAPI TestClient smoke flow: **passed** (health, agent registration, root grant, child grant, allow, deny, parent revocation cascade, deny after revocation).
- Frontend source is included, but its Vite production build has not yet been verified because dependency installation timed out in this environment. Run `npm install && npm run build` locally.
- API currently has no user authentication and stores state in memory. It is for local demo/testing only.
