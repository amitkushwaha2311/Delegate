# DELEGATE-X — Phase 15 Deployment, Operations & Demo Runbook

**Status:** Local Docker Compose + PostgreSQL 16 verification complete (single-worker backend only; no public deployment performed).

---

## 1. Deliverables & Infrastructure Artifacts

- **Backend Container:** [`backend/Dockerfile`](../backend/Dockerfile) — Python `3.13-slim`, non-root user `delegatex`, `/data/keys` keystore directory, `--proxy-headers`, `/health` `HEALTHCHECK`. No secrets baked into the image.
- **Frontend Container & SPA Routing:** [`frontend/Dockerfile`](../frontend/Dockerfile) + [`frontend/nginx.conf`](../frontend/nginx.conf) — multi-stage Node `22-alpine` build served by `nginx:1.27-alpine` with `try_files $uri $uri/ /index.html;` for all `BrowserRouter` routes and security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).
- **Local Production-Like Stack:** [`docker-compose.yml`](../docker-compose.yml) — `postgres:16-alpine` (healthchecked), one-shot `migrate` (`alembic upgrade head`), `backend` (persistent `delegatex_keystore` volume, `DELEGATE_X_AUTO_CREATE_TABLES=false`), and `frontend`.
- **Docker Ignore:** [`.dockerignore`](../.dockerignore) — excludes `.git`, `.venv`, `node_modules`, `*.db`, `.delegate_x_keys`, `.dev_master.key`, and `.env*` secrets.
- **Production Environment Template:** [`backend/.env.production.example`](../backend/.env.production.example) — required/optional variable names only, zero real secrets.
- **CI/CD Pipeline:** [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) — `backend-tests` (SQLite), `backend-postgres` (`postgres:16-alpine` + `alembic upgrade head` + persistence/prod tests), `frontend-build` (Vitest + `tsc -b && vite build`), `foundry-contracts` (`forge test -vvv`), and `container-build` (`docker build` for backend and frontend).

---

## 2. Production Configuration & Fail-Closed Guards

When `DELEGATE_X_MODE` is not an explicit local-development mode (`local-demo`, `local`, `dev`, `development`), `validate_production_config()` in `backend/delegate_x/api.py` and `EncryptedFilePrivateKeyStore` in `backend/delegate_x/crypto.py` fail closed at startup if:
1. `DELEGATE_X_AUTO_CREATE_TABLES` is enabled (`true`/`1`/`yes`/`on`).
2. `DELEGATE_X_STRICT_AGENT_REGISTRATION` is disabled (`false`/`0`/`no`/`off`).
3. `DATABASE_URL` (or `DELEGATE_X_DATABASE_URL`) is missing or starts with `sqlite`.
4. `DELEGATE_X_KEYSTORE_MASTER_KEY` is missing or shorter than 16 characters (`.dev_master.key` is disabled outside local-development mode).
5. `DELEGATE_X_CORS_ORIGINS` is missing, `*`, or contains non-`https://` origins.

---

## 3. Environment Variable Reference (Names Only)

| Variable | Required in Prod | Purpose |
| :--- | :--- | :--- |
| `DELEGATE_X_MODE` | Yes (`production` / `staging`) | Enables strict production guards; reported by `/health` and `/ready`. |
| `DELEGATE_X_AUTO_CREATE_TABLES` | Yes (`false`) | Must be `false` outside local-dev; schema managed solely by Alembic. |
| `DELEGATE_X_STRICT_AGENT_REGISTRATION` | Yes (`true` or unset) | Enforces controller PoP on `POST /agents`. |
| `DATABASE_URL` | Yes (`postgresql+psycopg://...`) | PostgreSQL connection string (`sslmode=require` recommended). |
| `DELEGATE_X_KEYSTORE_DIR` | Yes (`/data/keys`) | Persistent encrypted volume path for server-side keystore. |
| `DELEGATE_X_KEYSTORE_MASTER_KEY` | Yes (secret manager) | Master secret (>= 16 chars) for `EncryptedFilePrivateKeyStore`. |
| `DELEGATE_X_CORS_ORIGINS` | Yes (`https://...`) | Comma-separated explicit HTTPS frontend origins. |
| `DELEGATE_X_TRUSTED_PROXIES` | Recommended | Comma-separated trusted proxy IPs/CIDRs for `X-Forwarded-For` parsing. |
| `DELEGATE_X_RATE_LIMIT_AUTH` / `API` | Optional (`30` / `120`) | Per-minute sliding-window limits (single-worker in-memory). |
| `DELEGATE_X_LOG_LEVEL` | Optional (`INFO`) | JSON logger level for `delegate_x.api`. |
| `DELEGATE_X_RPC_URL`, `DELEGATE_X_CHAIN_ID`, `DELEGATE_X_CONTRACT_ADDRESS`, `DELEGATE_X_CONFIRMATIONS`, `DELEGATE_X_EVM_PRIVATE_KEY` | Optional | Enables on-chain anchoring; leave unset to return `503` on `/blockchain/*`. |
| `VITE_API_URL` | Yes (frontend build) | Public HTTPS backend URL baked into `frontend/dist`. |

---

## 4. Startup, Migration, Backup & Rollback Procedures

### 4.1 Startup & Migration
1. Provision Managed PostgreSQL (TLS enabled) and store secrets in your secret manager.
2. Run Alembic migrations as a pre-deploy step:
   ```bash
   alembic upgrade head
   alembic current  # expect 0011_key_enrollment_and_bootstrap (head)
   ```
3. Start the backend (`uvicorn delegate_x.api:app --host 0.0.0.0 --port 8000 --proxy-headers`) and verify:
   - `GET /health` returns `200` with `"mode": "production"`.
   - `GET /ready` returns `200` with `"database": "ok"`.
   - `GET /metrics` returns Prometheus counters.
4. Mint the initial operator bootstrap token via an authenticated admin shell:
   ```bash
   python -m delegate_x.bootstrap_cli --controller <org-id> --ttl 600
   ```
5. Serve `frontend/dist` behind TLS with SPA fallback (`/* -> /index.html`).

### 4.2 Backup & Rollback
- **Pre-Deploy Snapshot:** Always take a PostgreSQL logical/volume snapshot (`pg_dump` or managed snapshot) and back up `DELEGATE_X_KEYSTORE_DIR` before running `alembic upgrade head`.
- **Application Rollback:** Re-point traffic to the previous immutable backend container tag and previous frontend build.
- **Database Rollback:** Restore the pre-migration PostgreSQL snapshot (or run `alembic downgrade <prev_rev>` only for verified non-destructive rollbacks). Never delete `asymmetric_public_keys` or `DELEGATE_X_KEYSTORE_DIR`, as rotated keys remain required for historical verification.

---

## 5. Scaling, Rate-Limiting & Sandbox Limitations

1. **Single-Worker Rate Limiting (Mandatory Restriction):** `SlidingWindowRateLimiter` in `backend/delegate_x/api.py` is process-local in-memory. Production deployments **must** remain restricted to **one backend worker** (`--workers 1`, default in `backend/Dockerfile`) until a shared Redis-backed rate limiter or trusted API gateway/WAF rate limit is verified. Multi-worker readiness is **not** claimed.
2. **PostgreSQL Schema Compatibility Fix (`alembic_version`):** Live PostgreSQL testing uncovered that Alembic's default `alembic_version.version_num` (`VARCHAR(32)`) truncated revision IDs > 32 chars (e.g. `0005_blockchain_bridge_and_indexer`, `0011_key_enrollment_and_bootstrap`). `backend/alembic/env.py` now ensures `alembic_version.version_num` is `VARCHAR(128)` on PostgreSQL, and all migrations `0001`–`0011` plus all `108` backend tests passed against PostgreSQL 16.
3. **Runtime Sandbox:** `python -I` subprocess execution with stripped environment and blocked Python sockets is **not** hardened OS/container seccomp isolation; tools requiring container isolation continue to fail closed.

---

## 6. Reproducible Local Demo Instructions

1. Start Docker Desktop and run the production-like local stack:
   ```bash
   docker compose up --build
   ```
2. Mint a controller bootstrap token:
   ```bash
   docker compose exec backend python -m delegate_x.bootstrap_cli --controller demo-org --ttl 600
   ```
3. Open `http://localhost:8080`, navigate to `/app/auth`, enroll the browser Ed25519 key (`IndexedDB`), then walk through `/app` (Seed Demo Agents) -> `/app/delegations` -> `/app/policy` (`ALLOW`/`DENY`/`REQUIRE_APPROVAL`) -> `/app/approvals` -> `/app/runtime` -> `/app/audit`.
