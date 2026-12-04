# Poly AI Workspace — Hardening & Production Readiness Report

Generated: 2026-12-04  
Baseline Commit: `e3ef71e` -> Final Branch State: Phase 1–5 Complete (`main`)

---

## 1. Summary of Completed Phases

| Phase | Scope | Commit | Verification Result |
|---|---|---|---|
| **Phase 0** | Read-only architecture, UI inventory, duplicate & security audit (`AUDIT.md`) | — (included in `4ff056d`) | Clean read-only baseline |
| **Phase 1** | Unofficial scraping removal + duplicate UI/backend consolidation | `bd0f568`, `e0f1c1f`, `55611cf` | `compileall` + `node --check` + 7 `pytest` tests passed |
| **Phase 2** | Wired broken buttons, shortcuts, double-submit guards, public disclosures | `70a2048` | `compileall` + `node --check` + 7 `pytest` tests passed |
| **Phase 3** | Gateway admin/budget isolation, PKCE `S256`, upload/session/Docker hardening | `4b2d1c6` | `pip check` + `compileall` + 7 `pytest` tests passed |
| **Phase 4** | Startup validation, migrations, graceful shutdown, SEO/legal pages, 12-test suite | `4ff056d` | `pip check` + `compileall` + `node --check` + 12 `pytest` tests passed |
| **Phase 5** | Full local daemon restart, end-to-end verification, `REPORT.md` & deployment | Final commit | `12 passed` + live local & Vercel HTTP 200 verification |

---

## 2. Duplicates Removed & Consolidated

1. **Duplicate Usage Dashboard (`templates/dashboard.html`)** — Deleted separate dashboard page; consolidated `/dashboard` via redirect to `/settings#usage-section` using `_usage_stats_content.html` and updated links in `templates/landing/_how_it_works.html`.
2. **Duplicate Rename Modal & Sidebar Chat Handlers** — Removed `#rename-modal` in `templates/chat.html` and duplicated sidebar filter/rename/delete handlers in `static/js/chat.js`; standardized on `templates/base.html` (`#poly-prompt-modal` and canonical sidebar logic).
3. **Duplicate `polyUrl` & Theme Sync Helpers** — Removed inline `window.polyUrl ? ...` fallbacks across `static/js/chat.js`, `static/js/landing.js`, `static/js/workspace_pages.js`, and `static/js/spotlight.js`, and unified `setTheme` in `templates/base.html`.
4. **Duplicate SSRF Validators, SSE Wrappers & Logger Setup** — Replaced `poly/ai_router.py:_is_safe_public_url` with shared `poly/security.validate_provider_base_url(..., allow_local_override=False)`, unified `security.make_sse_response` and `security.configure_logging` across `app.py`, `poly/routes/common.py`, and `gateway/server.py`, and extracted `poly/claude_client.persist_and_emit_completion` across Anthropic and external provider streams.
5. **Conflicting Default Claude Model Aliases** — Replaced fictional/mismatched `claude-sonnet-5-5` references in `poly/config.py` and `poly/ai_router.py` with official model IDs (`claude-sonnet-4-5-20250929`, `claude-haiku-4-5-20251001`, `claude-sonnet-4-20250514`, `claude-3-5-sonnet-20241022`).

---

## 3. Features & Dead Code Deliberately Removed (with Reasons)

1. **Chrome Extension (`chrome-extension/`), Extension Sync Bridge & `poly/chrome_launcher.py`**  
   - **Reason:** Violated Phase 3 security requirement (*official Anthropic API keys only — never session-cookie scraping or unofficial endpoints*), depended on raw `claude.ai` `sessionKey` cookies via `curl_cffi`, and introduced cross-origin extension relay risks.
   - **Removed Routes & Code:** `curl_cffi` (`requirements.txt`, `poly/ai_router.py`), `sk-ant-sid*` acceptance in `poly/routes/accounts.py`, `/api/extension/*`, `/api/browsers*`, `/api/chrome/*`, `/api/chat/bridge-save`, gateway `/admin/sync`, dead `web_conv_*` / `extension_token*` helpers in `poly/db.py`, and dead UI elements (`#btn-header-compare`, `#btn-chrome-launcher`, `#btn-topbar-usage-tab`, `focusSearch`).
2. **Unused Backend Maintenance & Legacy Gateway Polling Routes**  
   - **Reason:** Zero active UI callers after consolidation; reduced exposed attack surface (`/api/database/optimize`, `/api/gateway/status`, `/api/gateway/logs`, unused `Config.REDIS_URL`).

---

## 4. UI & Interactive Elements Fixed

- **Settings Save & Spend Limit Inputs (`templates/settings.html`, `static/js/settings.js`):**
  - Added `#monthly-budget-input`, `#acc-budget-input`, `#edit-acc-budget-input`, and `#gw-client-limit` (`poly-w-110`) so admin saves no longer overwrite stored budgets to `$0.00`.
  - Added double-submit protection (`Saving...` disabled button state with `finally`/error reset) on `#btn-save-all-settings` and displayed scoped key daily dollar caps dynamically.
  - Exposed `#btn-logout-all-sessions` for workspace admins in the Security tab.
- **Global Keyboard Shortcuts (`templates/base.html`):**
  - Bound `Ctrl/Cmd+K` and `/` (open Spotlight search) and `?` (open `#poly-shortcuts-modal`), matching UI tooltips and landing copy.
- **Chat Header Sync & Escape Guard (`static/js/chat.js`):**
  - Updated `#chat-project-select` change handler to update the header project badge live without requiring a page reload, and hardened `escapeHtml(str)` against non-string inputs.
- **Landing Composer & Low-End Device Fallbacks (`static/js/landing.js`, `static/css/style.css`):**
  - Wired `#poly-land-router-toggle` to persist `localStorage.poly_pending_router` (`auto` / `manual`) into `/chat`.
  - Added `.poly-low-power` CSS fallback triggered on `prefers-reduced-motion`, `hardwareConcurrency <= 2`, `deviceMemory <= 2`, or `navigator.connection.saveData`.
- **Canonical Password Reset Signatures (`poly/auth.py`):**
  - Added strict base64url canonical signature comparison (`_b64u_encode(expected_sig) == sig_b64`) alongside raw digest `hmac.compare_digest` in `verify_password_reset_token()`.

---

## 5. Security Issues Fixed by Severity

### Critical
1. **Gateway `/admin/*` Authorization Bypass & Multi-Tenant Exposure (`gateway/server.py`, `poly/db.py`):** Added `require_primary_gateway_auth` rejecting scoped client keys (`g.forced_client_label != ""`) with HTTP `403`, and scoped `/admin/accounts` to `owner_email="", include_shared=True` so tenant BYOK keys cannot be listed or overwritten.
2. **Container Secret & DB Leak + Windows DPAPI Mount Failure (`.dockerignore`, `Dockerfile`, `docker-compose.yml`):** Updated `.dockerignore` to exclude `.secret_key`, `.vault_key`, `.gateway_key`, `*.db*`, `logs/`, and `backups/`; switched `Dockerfile` to non-root user `poly`; replaced `./.secret_key` host mount in `docker-compose.yml` with `.env` env-vars + `poly_data:/app/data`.
3. **Unofficial Cookie Scraping Removal (`poly/claude_client.py`, `poly/routes/accounts.py`):** Rewrote `ClaudePoolManager` to use official `anthropic.Anthropic` SDK only (`follow_redirects=False`, `trust_env=False`, `close_all()`) and rejected `sk-ant-sid*` keys across all account endpoints.

### High
4. **Budget Enforcement Missing (`poly/db.py`, `gateway/server.py`):** `db.verify_gateway_key` now computes today's `token_usage` spend for scoped keys against `daily_limit` and `require_gateway_auth` returns HTTP `429` once exhausted. Wired `db.check_budget_status` (`BUDGET_WARNING_PCT` 80%, `BUDGET_THROTTLE_PCT` 90%, `BUDGET_BLOCK_PCT` 100%).
5. **OIDC PKCE & ID Token Enforcement (`poly/auth.py`):** Enabled `"code_challenge_method": "S256"` for both Auth0 and Google OIDC registrations and required a verified OIDC `id_token` on callback.
6. **Public Information Leaks (`templates/landing/_*.html`, `templates/login.html`, `templates/settings.html`):** Scrubbed internal references (`127.0.0.1:8787`, `Chrome extension`, `enc::v3`, `Windows DPAPI`, `SQLite FTS5`, `scrypt`, `ALLOWED_EMAILS`, `AUTH0_*`, callback URL, `RESEND_API_KEY`, localhost log instructions) from public templates.
7. **Base URL Test Gap & Gateway Host Check (`poly/provider_clients.py`, `gateway/server.py`):** Passed explicit `base_url` cleanly in `test_provider_connection` and standardized Gateway Host checking on `security.is_allowed_request_host(...)`.

### Medium & Low
8. **Session Timestamp Integrity & Log Hygiene (`poly/auth.py`, `poly/security.py`):** `@login_required` now clears incomplete sessions missing `_created_at` or `_last_seen`; removed plaintext reset URL from localhost `INFO` logs; expanded `_KEY_RE` to redact `poly-usr-*` and Resend `re_*` tokens; replaced silent `pass` in `log_security_audit` with explicit warnings; fixed accidental undefined `event` variable inside `suppress_crash_dumps()`.
9. **Upload Extension & Body Cap Alignment (`poly/security.py`, `app.py`, `wsgi.py`):** Required explicit matching file extensions (`.png`, `.jpg`/`.jpeg`, `.gif`, `.webp`, `.pdf`) in `verify_file_magic` and aligned Waitress `max_request_body_size` with `Config.MAX_CONTENT_LENGTH` (`32 MB`).
10. **Pinned Dependencies (`requirements.txt`):** Pinned all 13 Python dependencies (`Flask==3.1.3`, `Flask-Limiter==4.1.1`, `anthropic==2.14.0`, `Authlib==1.9.10`, `cryptography==50.0.2`, `psycopg==3.3.9`, `psycopg-binary==3.3.9`, etc.).

---

## 6. Production Readiness Additions (Phase 4)

- **Startup Validation (`Config.validate_startup`):** Logs startup warnings when `PUBLIC_MODE=true` is missing `ALLOWED_HOSTS`, `VAULT_MASTER_KEY`, or serverless `DATABASE_URL`, and fails fast with `RuntimeError` when `STRICT_STARTUP_VALIDATION=true` (kept opt-in so existing deployments without `DATABASE_URL`/`ALLOWED_HOSTS` remain reachable).
- **Observability & Graceful Shutdown:** Added `X-Request-Id` header propagation, optional JSON logging (`LOG_FORMAT=json`), sanitized `ERROR_MONITOR_WEBHOOK_URL` hook, and `SIGTERM`/`SIGINT`/`atexit` hooks closing `claude_manager.close_all()` and `db.close_pg_pools()`.
- **Database Migrations & Retention:** Added versioned `schema_migrations` tracking in `db.init_db()` (`1: core_schema`, `2: fts5_and_indexes`, `3: user_isolation_and_vault_v3`) and encrypted snapshot rotation pruning (`keep_backups=10`) in `db.backup_database()`.
- **Compliance & SEO:** Added `/privacy`, `/terms`, `/robots.txt`, OpenGraph/Twitter meta tags in `templates/base.html`, and footer/login links.

---

## 7. Remaining Operational Risks & Limitations

1. **GitHub Actions CI Push Scope (`.github/workflows/ci.yml`):** Updated on disk locally (`ruff`, `compileall`, `node --check`, `pip check`, `pytest` across SQLite & Postgres 16), but not pushed to `origin/main` because the configured Git OAuth credential lacks `workflow` scope. Push `.github/workflows/ci.yml` manually with a PAT holding `workflow` scope if using GitHub Actions.
2. **Local Non-Public Defaults & Live Cloud Persistence:** By design for local development, `.env` defaults `PUBLIC_MODE=false`. Before enforcing `STRICT_STARTUP_VALIDATION=true` publicly, ensure `ALLOWED_HOSTS`, `VAULT_MASTER_KEY`, `ADMIN_EMAILS`, `FORCE_HTTPS=true`, `SESSION_COOKIE_SECURE=true`, and managed PostgreSQL `DATABASE_URL` are set on Vercel (`https://www.amankumarx1.xyz/poly` currently lacks `DATABASE_URL` & `ALLOWED_HOSTS`, discovered via live deployment probe and handled safely without bricking runtime availability).
3. **Browser Engine Absence in Test Environment:** Interactive UI DOM elements, routes, CSP headers, auth guards, and gateway permissions were verified through Flask test client + SQLite tests; Playwright headless Chromium is not installed in `venv` or Node workspace modules.

---

## 8. Run, Verify & Deploy Instructions

### Local Verification Commands (Verified Passing)
```powershell
.\venv\Scripts\python.exe -m pip check
.\venv\Scripts\python.exe -m compileall -q app.py wsgi.py poly gateway tests
Get-ChildItem static\js\*.js | ForEach-Object { node --check $_.FullName }
.\venv\Scripts\python.exe -m pytest -v tests/
```
Latest result observed: `No broken requirements found.`, `compileall` & JS checks exit code `0`, and `pytest -v tests/` -> **`12 passed in 7.13s`**.

### Local Run
```powershell
.\venv\Scripts\python.exe gateway\server.py
.\venv\Scripts\python.exe wsgi.py
```
- Web UI: `http://127.0.0.1:5000` (`/health` -> `{"status":"healthy"}`)
- Companion Gateway: `http://127.0.0.1:8787` (`/health` -> `{"status":"ok", ...}`)

### Docker / Cloud Deploy
```bash
cp .env.example .env   # Fill FLASK_SECRET_KEY, VAULT_MASTER_KEY, Auth0, PUBLIC_MODE=true, ALLOWED_HOSTS
docker compose up -d --build
```
On Vercel/serverless, set `PUBLIC_MODE=true`, `ALLOWED_HOSTS`, `VAULT_MASTER_KEY`, `FLASK_SECRET_KEY`, `ALLOW_ENV_SECRET_KEY=1`, and managed PostgreSQL `DATABASE_URL`.
