# DELEGATE-X — Phase 14 Security Audit Report

**Scope:** Full-stack security audit, tenant-isolation hardening, dependency vulnerability remediation, and boundary verification across backend (`FastAPI`, `SQLAlchemy`, `Ed25519`, `PolicyEngine`, `Runtime`), frontend (`React`, `Web Crypto`, `IndexedDB`), and smart contracts (`Foundry`).

---

## 1. Executive Summary

| Severity | Finding | Status | Remediation / Mitigation |
| :--- | :--- | :--- | :--- |
| **High** | Workspace-wide read exposure on `GET /agents`, `GET /delegations`, `GET /audit`, and `GET /blockchain/events` | **Fixed** | Implemented fail-closed per-controller tenant isolation (`_resolve_tenant_controller`, `_tenant_agents_and_delegations`, `_audit_entry_belongs_to_tenant`) in `backend/delegate_x/api.py` and added `controller`/`agent_id` audit fields in `backend/delegate_x/policy.py`. |
| **Medium** | Public `POST /agents` allowed unauthenticated agent identity creation / key registration by default | **Fixed** | Made strict controller PoP authentication the default on `POST /agents` outside explicit local-development mode (`DELEGATE_X_MODE` in `local-demo`/`local`/`dev`/`development`); missing `DELEGATE_X_MODE` defaults to strict (`401`) and disabling `DELEGATE_X_STRICT_AGENT_REGISTRATION` outside local-dev fails closed (`503`). |
| **Medium** | Unbounded growth of expired `request_nonces`, `enrollment_nonces`, and `bootstrap_tokens` | **Fixed** | Added bounded `purge_expired` methods on `BootstrapTokenRepository` and `EnrollmentNonceRepository` and `KeyEnrollmentService.purge_expired_artifacts()` in `backend/delegate_x/auth.py` (preserving active/unconsumed records). |
| **Medium** | `pip-audit` reported 9 vulnerability entries (5 distinct advisories) across `cryptography 46.0.7` and `pytest 8.4.2` | **Fixed** | Upgraded `cryptography` to `51.0.0` (`requirements.txt`: `>=50.0.0,<52.0`) and `pytest` to `9.2.0` (`requirements-dev.txt`: `>=9.0.3,<10.0`). Re-ran `pip-audit`: `No known vulnerabilities found`. |
| **Low** | `BlockchainUnavailableError` in `Depends(get_blockchain_bridge)` bypassed `CORSMiddleware` as an unhandled `500` when blockchain env vars were unset | **Fixed** | Registered `@app.exception_handler(BlockchainUnavailableError)` in `backend/delegate_x/api.py` to return HTTP `503` with CORS headers intact. |
| **Info** | `npm audit` vulnerability scan | **Clean** | `0` vulnerabilities reported across frontend dependencies. |

---

## 2. Detailed Findings & Implemented Controls

### 2.1 Per-Controller Tenant Isolation (High — Fixed)
- **Previous Risk:** Authenticated controllers and agents could enumerate workspace-wide records via `GET /agents`, `GET /delegations`, `GET /audit`, and `GET /blockchain/events`.
- **Fix:**
  - `_resolve_tenant_controller(principal, eng)` resolves both `controller:<id>` principals and `agent:<id>` principals to their owning controller, failing closed if ownership cannot be established.
  - `_tenant_agents_and_delegations(tenant_ctrl, eng)` restricts agent and delegation queries to records owned by `tenant_ctrl`.
  - `_audit_entry_belongs_to_tenant(...)` scopes `GET /audit` entries to the caller's tenant; `backend/delegate_x/policy.py` records `controller` and `agent_id` on `APPROVAL_INVALIDATED`, `APPROVAL_DECIDED`, and `APPROVAL_CANCELLED` audit events so approval audit trails resolve cleanly.
  - `GET /blockchain/events` filters indexed events to `delegation_id_hash` values belonging to the caller's tenant delegations.
- **Verification:** Covered by `backend/tests/test_phase14_properties_and_security.py`.

### 2.2 Public `POST /agents` Hardening (Medium — Fixed)
- **Risk:** Unauthenticated `POST /agents` could be abused to register arbitrary agent records or keys when exposed outside localhost.
- **Fix:** Updated `POST /agents` in `backend/delegate_x/api.py` so strict controller PoP authentication (`X-DELEGATE-*` headers) is **enabled by default** outside explicit local-development mode (`DELEGATE_X_MODE` in `{"local-demo", "local", "dev", "development"}`):
  - **Production / Staging / Missing `DELEGATE_X_MODE`:** Unconditionally requires authenticated controller PoP (`401` if unauthenticated, `403` if foreign/non-controller), even for controllers with no prior keys.
  - **Fail-Closed Guard:** If `DELEGATE_X_STRICT_AGENT_REGISTRATION` is explicitly disabled (`false`/`0`/`no`/`off`) outside explicit local-development mode, `POST /agents` fails closed with HTTP `503`.
  - **Local Development Compatibility:** Explicit `DELEGATE_X_MODE=local-demo` (as configured in `backend/.env.example` and `backend/tests/conftest.py`) preserves open demo/bootstrap registration unless `DELEGATE_X_STRICT_AGENT_REGISTRATION=true` is set.
- **Verification:** Covered by `test_02_strict_agent_registration_blocks_unauthenticated_injection` in `backend/tests/test_phase14_properties_and_security.py`.

### 2.3 Bounded Artifact Cleanup (Medium — Fixed)
- **Fix:** Implemented `purge_expired` on `BootstrapTokenRepository` (`InMemory` + `SQLAlchemy`) and `EnrollmentNonceRepository` (`InMemory` + `SQLAlchemy`), exposed via `KeyEnrollmentService.purge_expired_artifacts()` in `backend/delegate_x/auth.py`.
- **Verification:** Verified via `test_04_bounded_cleanup_preserves_active_records` in `backend/tests/test_phase14_properties_and_security.py`.

### 2.4 CORS & Error-Boundary Handling on Unconfigured Blockchain (Low — Fixed)
- **Finding:** During Playwright Chromium E2E testing against live `uvicorn` without `DELEGATE_X_RPC_URL`, `GET /blockchain/events` failed inside `Depends(get_blockchain_bridge)` with `BlockchainUnavailableError` before entering the route's `run(...)` wrapper. Starlette's `ServerErrorMiddleware` returned `500` outside `CORSMiddleware`, causing browser CORS blocks (`ERR_FAILED`).
- **Fix:** Added `@app.exception_handler(BlockchainUnavailableError)` in `backend/delegate_x/api.py` returning HTTP `503` (`{"detail": "blockchain service unavailable"}`) inside `CORSMiddleware`.

### 2.5 Dependency Audit & Remediation (`pip-audit` & `npm audit`)

Initial `.\backend\.venv\Scripts\pip-audit.exe --format json` reported 9 vulnerability entries (5 distinct advisories across 2 packages, duplicated across PyPI/OSV advisory sources):

| Package & Affected Version | Dependency Type | Advisory IDs | Summary | Patched Version | Action Taken |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `cryptography 46.0.7` | **Production** | `PYSEC-2026-3554` / `CVE-2026-69248` / `GHSA-m2h6-j472-rp4c` (x2) | X.509 `NameConstraints` wildcard DNS SAN scope escape | `49.0.0` | Upgraded to `51.0.0` |
| `cryptography 46.0.7` | **Production** | `PYSEC-2026-3552` / `CVE-2026-69247` / `GHSA-g6cj-pr64-35w5` (x2) | PKCS7 RSA `RecipientInfo` decrypt length/timing oracle | `50.0.0` | Upgraded to `51.0.0` |
| `cryptography 46.0.7` | **Production** | `PYSEC-2026-3553` / `CVE-2026-69249` / `GHSA-jwv3-5hgf-82ww` (x2) | X.509 chain verification duplicate self-signed cert handling | `49.0.0` | Upgraded to `51.0.0` |
| `cryptography 46.0.7` | **Production** | `GHSA-537c-gmf6-5ccf` | Bundled OpenSSL vulnerabilities in wheels prior to `48.0.1` | `48.0.1` | Upgraded to `51.0.0` |
| `pytest 8.4.2` | **Development** | `PYSEC-2026-1845` / `CVE-2025-71176` / `GHSA-6w46-j5rx-g56g` (x2) | UNIX `/tmp/pytest-of-{user}` predictable directory DoS / privilege escalation | `9.0.3` | Upgraded to `9.2.0` |

- **Post-Upgrade Re-Audit (`.\backend\.venv\Scripts\pip-audit.exe`):** `No known vulnerabilities found` (exit code `0`).
- **Frontend (`npm audit`):** `0` vulnerabilities.

---

## 3. Documented System Boundaries & Limitations

1. **Database Engine:** Only **SQLite** (with Alembic migrations `0001` through `0011`) was tested in this environment (`psql` is not installed and `DATABASE_URL` was unset). PostgreSQL concurrency and locking semantics are **not** verified here.
2. **Runtime Sandbox:** Subprocess execution (`python -I`, stripped environment, blocked Python sockets) is **not** equivalent to OS/container/seccomp isolation. Tools configured to require container isolation fail closed.
3. **Output Redaction:** Key-name output redaction is not complete secret-scanning or DLP.
4. **Local Keystore & Browser Persistence:** Browser private keys use non-extractable Web Crypto `CryptoKey`s persisted in `IndexedDB` (or memory-only fallback) and never touch `localStorage`/`sessionStorage`.
