# DELEGATE-X — Phase 15 Production Deployment Readiness Audit

**Audit Type:** Inspection-only pre-deployment readiness review (no code modified, no packages installed, no services deployed).

---

## 1. Current Infrastructure & Architecture Summary

### 1.1 Application Components
- **Backend (`backend/delegate_x/`):** FastAPI (`0.165.1`) + Uvicorn (`0.55.0`) on Python `3.13.7` (CI targets Python `3.13`), SQLAlchemy `2.1.9`, Alembic `1.20.1` (`0001`–`0011`), `cryptography 51.0.0` (Ed25519 PoP), `web3 7.16.0`, and `psycopg[binary] 3.3.9`.
- **Frontend (`frontend/`):** React + TypeScript + Vite `6.4.6` (`tsc -b && vite build` -> static `frontend/dist/`), using `BrowserRouter` across 9 routes (`/`, `/app`, `/app/auth`, `/app/agents`, `/app/delegations`, `/app/policy`, `/app/approvals`, `/app/runtime`, `/app/audit`), Web Crypto non-extractable Ed25519 keys in `IndexedDB` (memory-only fallback), and `VITE_API_URL`. Verified locally on Node `v24.14.1` / npm `11.11.0` (CI pins Node `22`).
- **Database & Migrations (`backend/alembic/versions/`):** 11 sequential Alembic revisions (`0001_initial_schema` through `0011_key_enrollment_and_bootstrap`). `db.py` normalizes `postgres://` and `postgresql://` to `postgresql+psycopg://` with `pool_pre_ping=True`.
- **Smart Contracts (`contracts/`):** Solidity `0.8.24` (`evm_version = "cancun"`, `via_ir = true`) built and tested with Foundry (`DelegationRegistry.sol`, `DeployDelegationRegistry.s.sol`).
- **Agent Runtime (`backend/delegate_x/runtime.py`, `sandbox_worker.py`):** Registered tool handlers execute in isolated `python -I` subprocesses with stripped environment and blocked Python sockets.
- **CI (`.github/workflows/ci.yml`):** GitHub Actions runs `unittest`/`pytest` (Python `3.13`) and `npm run build` (Node `22`). No container build, Alembic migration check, Foundry check, or CD workflow is configured yet.

### 1.2 Missing Production Components
- No `Dockerfile` (backend or frontend), `.dockerignore`, or `docker-compose.yml` for reproducible multi-service deployment.
- No `/ready` readiness endpoint checking PostgreSQL (`SELECT 1`) and optional RPC reachability; `GET /health` currently returns static JSON with hardcoded `"mode": "local-demo"`.
- No structured JSON logging, request-ID correlation middleware, or metrics/error-tracking integration (Prometheus/OpenTelemetry/Sentry).
- No distributed rate limiter (current `SlidingWindowRateLimiter` in `api.py` is process-local in-memory) and no reverse-proxy `X-Forwarded-For` handling in `_client_key`.
- No SPA rewrite/fallback configuration file (e.g., `vercel.json`, `netlify.toml`, or Nginx `try_files`) for `BrowserRouter` deep links.
- No scheduled/periodic invocation wired for `KeyEnrollmentService.purge_expired_artifacts()` (bounded cleanup exists, but must be triggered externally or via background task).

---

## 2. Critical Blockers Before Production Cutover

1. **PostgreSQL Unverified:** Only SQLite has been tested in Phases 1–14 (`psql` not installed; `DATABASE_URL` unset). Running `alembic upgrade head` and the full test suite against a real PostgreSQL instance is a **mandatory blocker** before production deployment.
2. **Startup Auto-DDL Default (`DELEGATE_X_AUTO_CREATE_TABLES`):** `api.py:88` defaults `DELEGATE_X_AUTO_CREATE_TABLES` to `"true"`, which calls `Base.metadata.create_all(...)` on boot. Production must set `DELEGATE_X_AUTO_CREATE_TABLES=false` and run `alembic upgrade head` exclusively as a pre-deploy migration step.
3. **Ephemeral Local Keystore (`EncryptedFilePrivateKeyStore`):** Server-side agent/credential keys stored in `DELEGATE_X_KEYSTORE_DIR` (`./.delegate_x_keys`) encrypted with `DELEGATE_X_KEYSTORE_MASTER_KEY` will be lost on stateless container restarts unless mounted on persistent encrypted storage or replaced by an external KMS/HSM adapter.
4. **Hardcoded `/health` Mode & Missing Readiness Probe:** `GET /health` hardcodes `"mode": "local-demo"` and does not verify database connectivity. Load balancers/orchestrators need a true DB-backed `/ready` check.
5. **Single-Process Rate Limiting & Proxy IP Resolution:** Deploying multiple Uvicorn/Gunicorn workers behind a reverse proxy will split in-memory rate-limit counters and attribute all traffic to the proxy IP unless `ProxyHeadersMiddleware` + shared Redis/gateway rate limiting are configured.

---

## 3. Production Security Assessment

| Control | Current State | Production Requirement |
| :--- | :--- | :--- |
| **`DELEGATE_X_MODE`** | Defaults to strict when unset; `.env.example` sets `local-demo` | Set `DELEGATE_X_MODE=production` explicitly in production. |
| **`DELEGATE_X_STRICT_AGENT_REGISTRATION`** | Enforced by default outside `local-demo`/`local`/`dev`/`development`; disabling it outside local-dev fails closed (`503`) | Leave unset or `true`; never set `local-demo` in production. |
| **Ed25519 Key Custody** | Controller keys stay non-extractable in browser `IndexedDB`; server keys use `EncryptedFilePrivateKeyStore` | Require explicit `DELEGATE_X_KEYSTORE_MASTER_KEY` (32+ random bytes) + persistent encrypted volume, or integrate KMS/HSM for server-held keys. |
| **CORS (`DELEGATE_X_CORS_ORIGINS`)** | Explicit origin list (`allow_credentials=False`, explicit `X-DELEGATE-*` headers) | Set exact HTTPS frontend origin(s); never use `*`. |
| **Rate Limiting** | In-memory `SlidingWindowRateLimiter` (`30` auth, `120` api) | Enforce gateway/WAF or Redis-backed rate limits in multi-replica deployments. |
| **Runtime Sandbox** | `python -I` subprocess, stripped env, blocked Python sockets | Not OS/container/seccomp isolation. Keep `container_required` tools failing closed until a real container/microVM runner (e.g. gVisor/Firecracker/isolated worker) is attached. |
| **EVM Signer (`DELEGATE_X_EVM_PRIVATE_KEY`)** | Raw hex private key env var in `blockchain.py` | Only enable on dedicated testnet/staging or behind KMS/hardware signer; keep unset when anchoring is disabled. |

---

## 4. Deployment Options Comparison

### 4.1 Frontend (Static SPA: `frontend/dist`)
| Option | Complexity | Security & Ops Trade-offs | Cost Notes |
| :--- | :--- | :--- | :--- |
| **Cloudflare Pages / Netlify / Vercel** | Low | Global CDN, automatic TLS, easy `/* -> /index.html` SPA rewrite, immutable asset caching. | Usage/seat-based plans; verify current pricing/limits per vendor (do not assume free tier). |
| **Containerized Nginx** | Medium | Full header/CSP control and self-hosted parity with backend, requires TLS/CDN management. | Bundled with container host compute. |

### 4.2 FastAPI Backend (`uvicorn delegate_x.api:app`)
| Option | Complexity | Security & Ops Trade-offs | Cost Notes |
| :--- | :--- | :--- | :--- |
| **Docker on Render / Fly.io / Railway** | Low–Medium | Fast container deploys, managed TLS, supports persistent volumes for `DELEGATE_X_KEYSTORE_DIR` (if single-instance). | Predictable per-instance monthly pricing; persistent volumes billed per GB. |
| **AWS ECS Fargate / GCP Cloud Run** | Medium–High | Strong IAM/KMS integration, VPC isolation to RDS/Cloud SQL; stateless by default (Cloud Run cannot rely on local disk keystore). | Pay-per-vCPU/RAM; requires KMS/EFS/GCS if server-side keys persist. |

### 4.3 PostgreSQL Database
| Option | Complexity | Security & Ops Trade-offs | Cost Notes |
| :--- | :--- | :--- | :--- |
| **Managed PostgreSQL (Neon / Supabase / RDS / Cloud SQL)** | Low–Medium | Automated backups, point-in-time recovery, TLS in transit, connection pooling. | Tiered by compute, storage, and IOPS. |

### 4.4 Blockchain Integration
| Option | Complexity | Security & Ops Trade-offs | Cost Notes |
| :--- | :--- | :--- | :--- |
| **Sepolia / Base Sepolia Testnet via Managed RPC (Alchemy/Infura) + Foundry Deploy** | Medium | Ideal for verifiable public demo without real-asset risk; requires funded testnet deployer key. | RPC request-based; zero real-token value on testnets. |
| **Disabled in API (`DELEGATE_X_RPC_URL` unset)** | Lowest | API cleanly returns `503` on `/blockchain/*` while core delegation/policy/HITL/runtime features run normally. | \$0. |

---

## 5. Recommended Deployment Architecture

- **Frontend:** Hosted on a static CDN (e.g., Cloudflare Pages / Vercel) with SPA fallback (`/* -> /index.html`), strict HTTPS, and `VITE_API_URL` pointing to the backend API origin.
- **Backend:** Containerized FastAPI + Uvicorn (single worker initially while rate limiting is in-memory, or multi-worker once Redis/gateway rate limiting is added) behind TLS termination with `--proxy-headers`, connected to **Managed PostgreSQL** over TLS (`sslmode=require`).
- **Key Custody:** Controller keys remain browser-side (`Web Crypto` + `IndexedDB`); `DELEGATE_X_KEYSTORE_DIR` mounted on an encrypted persistent volume with `DELEGATE_X_KEYSTORE_MASTER_KEY` injected from the platform secret manager.
- **Blockchain (Optional / Demo):** `DelegationRegistry.sol` deployed to a public EVM testnet (e.g., Sepolia) via `DeployDelegationRegistry.s.sol`, with RPC URL and contract address configured via env vars.

---

## 6. Required Environment Variables (Names Only)

### Backend
- **Core & Security:** `DELEGATE_X_MODE`, `DELEGATE_X_STRICT_AGENT_REGISTRATION`, `DELEGATE_X_CORS_ORIGINS`, `DELEGATE_X_MAX_CHAIN_DEPTH`
- **Database & Migrations:** `DATABASE_URL` (or `DELEGATE_X_DATABASE_URL`), `DELEGATE_X_AUTO_CREATE_TABLES`
- **Keystore:** `DELEGATE_X_KEYSTORE_DIR`, `DELEGATE_X_KEYSTORE_MASTER_KEY`
- **Rate Limiting:** `DELEGATE_X_RATE_LIMIT_AUTH`, `DELEGATE_X_RATE_LIMIT_API`
- **Blockchain (Optional):** `DELEGATE_X_RPC_URL`, `DELEGATE_X_CHAIN_ID`, `DELEGATE_X_CONTRACT_ADDRESS`, `DELEGATE_X_CONFIRMATIONS`, `DELEGATE_X_EVM_PRIVATE_KEY`, `DELEGATE_X_CONTRACT_ABI_PATH`

### Frontend (Build-Time)
- `VITE_API_URL`

---

## 7. Deployment Sequence & Rollback Strategy

### 7.1 Deployment Sequence
1. Provision Managed PostgreSQL (TLS enabled) and secret-manager entries (`DATABASE_URL`, `DELEGATE_X_KEYSTORE_MASTER_KEY`, optional `DELEGATE_X_EVM_PRIVATE_KEY`).
2. (Optional) Deploy `DelegationRegistry.sol` to target testnet via `forge script` and record `DELEGATE_X_CONTRACT_ADDRESS`.
3. Build backend container image; run `alembic upgrade head` against PostgreSQL as an explicit one-off pre-deploy job (`DELEGATE_X_AUTO_CREATE_TABLES=false`).
4. Deploy backend container (`uvicorn delegate_x.api:app --host 0.0.0.0 --port 8000 --proxy-headers`); verify `/health` and `/ready`.
5. Mint initial operator bootstrap token via `python -m delegate_x.bootstrap_cli --controller <org> --ttl 600` in a secure one-off admin shell.
6. Build and deploy frontend (`npm run build` with `VITE_API_URL` set to the HTTPS backend URL) with SPA fallback rewrites.
7. Run post-deploy smoke test: bootstrap enrollment -> `/auth/verify` -> signed `GET /agents` -> policy evaluate -> audit check.

### 7.2 Rollback Strategy
- **Application Rollback:** Keep previous immutable backend container tag and previous frontend CDN deployment active for instant traffic switchback.
- **Database Rollback:** Take a pre-migration PostgreSQL snapshot before running `alembic upgrade head`. Prefer forward-compatible migrations; if a migration must be reverted, restore from snapshot or run `alembic downgrade <prev_rev>` only after verifying no destructive data loss.
- **Key/Token Safety:** Do not wipe `DELEGATE_X_KEYSTORE_DIR` or `asymmetric_public_keys` on rollback; rotated keys remain required for historical verification.

---

## 8. Observability Plan

1. **Health & Readiness:** Update `GET /health` to reflect `DELEGATE_X_MODE` dynamically and add `GET /ready` executing `SELECT 1` against the configured database (plus optional RPC `eth_chainId` status).
2. **Structured Logging:** Configure JSON access + application logs (timestamp, level, `request_id`, HTTP method/path/status, latency_ms, `key_id` prefix, never secrets/signatures/private keys).
3. **Audit & Cleanup:** Retain immutable `audit_log` records; schedule periodic execution of `KeyEnrollmentService.purge_expired_artifacts()` so expired nonces/tokens stay bounded.
4. **Metrics & Alerting:** Track 4xx/5xx rates, `429` rate-limit hits, `401`/`403` auth spike alerts, DB pool errors (`503`), and runtime execution timeouts.

---

## 9. End-to-End Demo Plan

1. **Public Landing (`/`):** Present architecture, threat model, and documented sandbox/redaction boundaries.
2. **Controller Enrollment (`/app/auth`):** Operator uses single-use bootstrap token to enroll a browser-generated non-extractable Ed25519 key in `IndexedDB`; refresh page to demonstrate seamless challenge/verify recovery.
3. **Agent Creation (`/app` / `/app/agents`):** Register `org-root` and `research-agent` (signed by controller PoP).
4. **Delegation Issuance (`/app/delegations`):** Issue attenuated root/child delegation (`read:docs`, `transfer:funds`) and inspect hierarchy.
5. **Policy Evaluation (`/app/policy`):** Publish policy version and demonstrate deterministic `ALLOW`, `DENY`, and `REQUIRE_APPROVAL`.
6. **Human Approval (`/app/approvals`):** Approve the pending `REQUIRE_APPROVAL` request.
7. **Runtime Execution (`/app/runtime`):** Register `doc-reader` v1, submit agent action proposal, observe `SUCCEEDED` execution with evidence hash.
8. **Audit & Blockchain Evidence (`/app/audit`):** Inspect tenant-scoped audit trail (and on-chain anchor events if testnet RPC is enabled).
