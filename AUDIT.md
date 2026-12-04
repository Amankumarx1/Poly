# Poly AI Workspace — Phase 0 Read-Only Audit

Generated: 2026-12-04  
Repository: `c:\D Drive\Aman\Claude` (`HEAD` `e3ef71e`)  
Scope: Full-stack, UI, architecture, dependency, and security audit prior to any code changes.

---

## 1. Architecture & System Overview

### Stack & Entry Points
- **Backend Web Application:** Flask (`>=3.0.0`), Jinja2 templates, Waitress (`wsgi.py` on Windows/local) / Gunicorn+gevent (`Dockerfile`), Flask-Limiter + optional Upstash Redis REST sliding-window rate limiter.
  - Primary WSGI module: `app.py` (imports `poly.auth.auth_bp`, `poly.routes.*`, initializes OAuth, rate limiter, middleware, DB).
  - Production WSGI launcher: `wsgi.py` (`application = app`, serves via Waitress on `HOST:PORT`, default `127.0.0.1:5000`).
- **Companion AI Gateway Microservice:** `gateway/server.py` (`gateway_app` on `GATEWAY_HOST:GATEWAY_PORT`, default `127.0.0.1:8787`), exposing `/health`, `/v1/models`, `/v1/messages`, `/v1/chat/completions`, and `/admin/*`.
- **Frontend:** Vanilla JS modules (`static/js/chat.js`, `settings.js`, `workspace_pages.js`, `dashboard.js`, `spotlight.js`, `auth.js`, `landing.js`), shared shell/UI helpers in `templates/base.html`, CSS design system (`static/css/style.css`, 5,745 lines), vendored libraries with SHA-256 SRI (`marked.min.js`, `highlight.min.js`, `purify.min.js`, `chart.umd.min.js`, `github*.min.css`).
- **Chrome Extension (MV3):** `chrome-extension/` (`v1.3.0`) injecting `poly_page_bridge.js` into configured Poly origins to sync `claude.ai` `sessionKey`/Cloudflare cookies and relay client-side completions.

### Routing & State Management
- **Server Middleware (`app.py:87-228`):** `ProxyFix` (when `TRUST_PROXY_HEADERS=true`), `_SubpathProxyMiddleware` (rewriting `/__poly_subpath/...` -> `SCRIPT_NAME=/poly`), `enforce_csrf_and_origin_guards` (Host allowlist, `Sec-Fetch-Site`, Origin/Referer matching, HMAC CSRF on `/api/*`), `apply_security_headers` (strict nonce CSP + HSTS).
- **View Routes (`app.py:372-528`):** `/` (public landing), `/chat`, `/settings` (standalone + `?embed=1` iframe), `/projects`, `/prompts`, `/knowledge`, `/dashboard`.
- **Auth Blueprint (`poly/auth.py`):** `/login`, `/auth/login`, `/auth/register`, `/auth/auth0`, `/auth/auth0/callback`, `/auth/google`, `/auth/callback`, `/logout`, `/auth/dev-login`, `/auth/forgot-password`, `/auth/reset-password`.
- **Modular APIs (`poly/routes/`):** `accounts.py`, `chat.py`, `workspace.py`, `admin.py` (83 total URL rules).
- **Client State:** DOM attributes + `APP_CONFIG` (`data-*` on `#poly-chat-config-data`, `#poly-settings-config-data`), `localStorage` (`claude_theme`, `poly_sidebar_collapsed`, `poly_draft_<convId>`, `poly_pending_prompt`), and `chrome.storage.local` / `chrome.storage.session` in the extension.

### Database & Persistence (`poly/db.py`, `poly/db_users.py`, `poly/db_workspace.py`)
- **Dual Backend:** PostgreSQL via `psycopg` (`LifoQueue(maxsize=12)` pool at `poly/db.py:124-219`) when `DATABASE_URL` / `POSTGRES_URL` / `POSTGRES_PRISMA_URL` is configured; SQLite WAL (`claude_chat.db`) locally.
- **Tables (13):** `conversations`, `messages`, `claude_accounts`, `token_usage`, `app_settings`, `account_web_conversations`, `gateway_requests`, `projects`, `knowledge_docs`, `knowledge_chunks` (+ SQLite `knowledge_chunks_fts` FTS5 / PG GIN `idx_kchunks_fts`), `prompt_templates`, `gateway_clients`, `users`.
- **Migrations:** No migration tool; schema evolution relies on idempotent `CREATE TABLE IF NOT EXISTS` and inline `ALTER TABLE` statements inside `db.init_db()` on every startup.

### Auth Flow (`poly/auth.py`)
- **OIDC (Auth0 / Google):** Authlib OIDC discovery (`server_metadata_url`) with `scope="openid email profile"`, verifying `id_token` JWKS signature, `iss`, `aud`, `exp`, `nonce`, and `state`; falls back to `/userinfo` if `id_token` absent (`auth.py:454-456, 496-498`). **PKCE (`code_challenge_method="S256"`) is not configured.**
- **Local Email/Password:** Salted `scrypt` (`n=16384`), strength rules (10-256 chars, 4+ distinct, non-sequential/common), brute-force lockout, HMAC-SHA256 single-use password reset tokens (`user_epoch` + `password_hash[:16]`).
- **Session Cookies:** Signed Flask cookies (`HttpOnly`, `SameSite=Lax` with OAuth / `Strict` without, `Secure` when HTTPS/Vercel), 24h absolute max lifetime, 120m sliding idle timeout, global `_epoch` and per-user `_user_epoch` revocation.

### Build & Deploy Setup
- **Local:** `wsgi.py` (Waitress `:5000`) + `gateway/server.py` (`:8787`).
- **Docker:** `Dockerfile` (`python:3.11-slim` + Gunicorn/gevent `:5000`), `docker-compose.yml` (web `:5000` + gateway `:8787`).
- **Serverless:** Vercel Python WSGI (`wsgi:app`, `vercel.json`, `.vercelignore`).
- **CI (untracked locally):** `.github/workflows/ci.yml` (`compileall`, `node --check`, `pytest` on SQLite & Postgres 16).

### Environment Variables Inventory (Code vs `.env.example`)
- **Documented in `.env.example`:** `FLASK_SECRET_KEY`, `ANTHROPIC_API_KEY_1..4`, `ANTHROPIC_ACCOUNT_NAME_1..4`, `ANTHROPIC_API_KEYS`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`, `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, `AUTH0_CLIENT_SECRET`, `AUTH0_GOOGLE_CONNECTION`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `ALLOWED_EMAILS`, `PUBLIC_MODE`, `ADMIN_EMAILS`, `ALLOWED_HOSTS`, `TRUST_PROXY_HEADERS`, `FORCE_HTTPS`, `SESSION_COOKIE_SECURE`, `ALLOW_LOCAL_PROVIDER_URLS`, `PORT`, `FLASK_ENV`, `DATABASE_PATH`, `DATABASE_URL`, `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN`, `ALLOW_USER_BYOK`, `ALLOW_SHARED_POOL_FOR_USERS`, `DEFAULT_MONTHLY_BUDGET`.
- **Used in code but missing from `.env.example`:** `HOST`, `GATEWAY_HOST`, `GATEWAY_PORT`, `GATEWAY_URL`, `GATEWAY_API_KEY`, `VAULT_MASTER_KEY`, `ALLOW_ENV_SECRET_KEY`, `POLY_DATA_DIR`, `TMPDIR`, `ENV`, `FLASK_DEBUG`, `WAITRESS_THREADS`, `SESSION_LIFETIME_DAYS`, `TRUSTED_PROXY_ORIGINS`, `ALLOW_PRIVATE_PROVIDER_URLS`, `POSTGRES_URL`, `POSTGRES_PRISMA_URL`, `KV_REST_API_URL`, `KV_REST_API_TOKEN`, `REDIS_URL`, `RESEND_API_KEY`, `RESEND_FROM_EMAIL`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, `POLY_WORKSPACE_EMAIL`, `POLY_WORKSPACE_NAME`, `POLY_EXTENSION_ID`, `GUNICORN_WORKERS`, `GUNICORN_CONNECTIONS`.

---

## 2a. UI Inventory

### Global Shell, Sidebar, Modals & Shortcuts (`templates/base.html`, `templates/_poly_sidebar.html`, `static/js/spotlight.js`)

| Location | Element | Handler | API/route | Expected result | Status |
|---|---|---|---|---|---|
| `base.html:26` | Skip link `a.poly-skip-link` | Native `#main-content` anchor | — | Moves focus to `<main>` | Working |
| `base.html:40` | Flash dismiss `button.flash-close` | `base.html:666` (`dismissParent`) | — | Removes flash toast | Working |
| `base.html:634` | `[data-poly-click="focusSearch"]` | `base.html:634` | — | Focuses search input | **Dead** (unused by any HTML element) |
| `base.html:773-819` | `#poly-spotlight-modal`, `#poly-spotlight-input`, `#poly-spotlight-close`, 5 `.poly-spotlight-tab`, `#poly-spotlight-results`, `#poly-spotlight-manage-link` | `spotlight.js:518-569`, `base.html:555` | `GET /api/conversations`, `/api/projects`, `/api/prompts`, `/api/knowledge`; `POST /api/projects`; `PATCH /api/conversations/<id>` | Unified search palette across chats/projects/prompts/knowledge | Working |
| `base.html:823-856` | `#poly-settings-modal`, `iframe#poly-settings-frame`, close btn | `base.html:568-627,673` | `/settings?embed=1#<section>` | Embeds Settings modal; refreshes page state on close | Working |
| `base.html:859-875` | `#poly-confirm-modal` (`#poly-confirm-cancel`, `#poly-confirm-ok`, close) | `base.html:238-266` | — | Async confirmation modal | Working |
| `base.html:877-894` | `#poly-prompt-modal` (`#poly-prompt-input`, `#poly-prompt-cancel`, `#poly-prompt-ok`, close) | `base.html:268-301` | — | Async text prompt modal | Working |
| `_poly_sidebar.html:6` | `#btn-collapse-sidebar` (`Ctrl+B`) | `base.html:352,632` | — | Collapses/expands sidebar rail | Working |
| `_poly_sidebar.html:15` | `a.poly-brand-lockup` | Native link | `GET /chat` | Opens chat view | Working |
| `_poly_sidebar.html:28,37` | `#btn-new-chat` (`Ctrl+N`) | `chat.js:246` / `/chat?new=1` | `GET /chat?new=1` | Starts new conversation | Working |
| `_poly_sidebar.html:51` | `#btn-sidebar-search` (tooltip says `(/)`) | `base.html:555`, `spotlight.js:500` | Spotlight APIs | Opens Spotlight (`all` tab) | **Broken shortcut hint** (`/` not bound globally) |
| `_poly_sidebar.html:60,72,82` | Sidebar Projects / Prompts / Knowledge links | `base.html:555` (left-click) / link | `/projects`, `/prompts`, `/knowledge` | Opens Spotlight tab (left-click) or full page (Ctrl-click) | Working |
| `_poly_sidebar.html:92` | Compare link `a[href="/chat?new=1&compare=1"]` | Native link | `GET /chat?new=1&compare=1` | Opens side-by-side compare mode | Working |
| `_poly_sidebar.html:109` | `#btn-toggle-conv-filter` | `base.html:652` | — | Shows/hides `#conv-search-wrap` | Working |
| `_poly_sidebar.html:126` | `input#conv-search` | `chat.js:355` / `base.html:446` | Client filter | Filters sidebar conversations | Working |
| `_poly_sidebar.html:132` | `a.conv-link` | Native link | `GET /chat?c=<id>` | Loads conversation | Working |
| `_poly_sidebar.html:137` | `button.btn-rename` | `chat.js:1724` / `base.html:484` | `PATCH /api/conversations/<id>` | Renames conversation | Working (2 modal flows) |
| `_poly_sidebar.html:140` | `button.btn-delete` | `chat.js:1762` / `base.html:512` | `DELETE /api/conversations/<id>` | Deletes conversation after confirm | Working |
| `_poly_sidebar.html:154,166,169,173` | User popover links (`5h pool`, `Usage & stats`, `Settings & accounts`, `Preferences`) | `base.html:568` | `/settings?embed=1#<section>` | Opens Settings modal at section | Working |
| `_poly_sidebar.html:176` | Popover theme toggle | `base.html:106,628` | — | Switches dark/light theme | Working |
| `_poly_sidebar.html:178` | Sign out `a[href="/logout"]` | `base.html:427` + link | `GET /logout` | Clears drafts & signs out | Working |
| `_poly_sidebar.html:183` | `#btn-sidebar-user-menu` | `base.html:646` | — | Toggles `#sidebar-user-popover` | Working |
| `_poly_sidebar.html:195` | `#nav-settings-link` | `base.html:568` | `/settings?embed=1#providers-section` | Opens Settings modal | Working |
| Shortcut | `Ctrl/Cmd+K`, `/`, `?` | **None** | — | Advertised in `landing/_how_it_works.html:6`, `_poly_sidebar.html:52`, `base.html:703` | **Dead / Unbound** |
| Shortcut | `Esc`, `Tab`, `Ctrl/Cmd+B`, `Ctrl/Cmd+N`, `Enter` | `base.html:705-770`, `chat.js:627-630`, `spotlight.js:536-564` | — | Modal close, focus trap, sidebar, new chat, send/abort | Working |

### Chat Page (`templates/chat.html`, `static/js/chat.js`)

| Location | Element | Handler | API/route | Expected result | Status |
|---|---|---|---|---|---|
| `chat.html:9` | `#sidebar-toggle` | `base.html:630` | — | Opens mobile sidebar | Working |
| `chat.html:30` | Header project badge `a.badge-provider` | `base.html:555` | `/projects` / Spotlight | Opens Projects Spotlight tab | Working |
| `chat.html:38` | `select#chat-project-select` | `chat.js:280` | `PATCH /api/conversations/<id>` | Assigns project to chat (header badge stale until reload) | Working (minor DOM sync gap) |
| `chat.html:46` | `select#chat-account-select` | `chat.js:256,455` | `GET /api/accounts` or `/api/user/accounts` | Selects `auto` pool or specific account | Working |
| `chat.html:55,82,91` | `#btn-toggle-system-prompt`, `#btn-close-system-prompt`, `#btn-save-system-prompt`, `#system-prompt-input` | `chat.js:359-372,1850` | `PATCH /api/conversations/<id>` | Opens drawer & persists system prompt | Working |
| `chat.html:65` | `#btn-export-md` | `chat.js:1550,1933` | `GET /api/conversations/<id>/export` | Downloads Markdown transcript | Working |
| `chat.html:69` | Topbar `.btn-theme-switch` | `base.html:628` | — | Toggles theme | Working |
| `chat.html:111-126` | 4 `.usecase-card` buttons (`coding`, `reasoning`, `browsing`, `docs`) | `chat.js:650,1908` | `PATCH /api/conversations/<id>` | Pre-fills prompt & selects usecase | Working |
| `chat.html:198-206` | `.btn-copy-msg`, `.btn-regenerate`, `.btn-switch-ai`, `.btn-keep-winner` | `chat.js:1912-1922` | `POST /api/chat/regenerate`, `POST /api/chat/compare/pick` | Copy, regenerate, re-run on chosen provider/model, or pick compare winner | Working |
| `chat.html:210` | `.btn-edit-user-msg` (+ `.btn-save-edit`, `.btn-cancel-edit`) | `chat.js:1589,1923` | `POST /api/chat/edit` | Edits message, truncates tail, re-streams | Working |
| `chat.js:127` | `.code-copy-btn` (dynamic) | `chat.js:138,1902` | — | Copies fenced code block | Working |
| `chat.html:220` | `#btn-scroll-bottom` | `chat.js:382` | — | Scrolls chat to bottom | Working |
| `chat.html:237,248` | `#btn-attach`, `#file-upload-input`, `.attachment-staged-remove` | `chat.js:243,669,1906` | `POST /api/upload` | Uploads attachment & stages chip | Working |
| `chat.html:241` | `textarea#chat-textarea` | `chat.js:228-237,611,625` | — | Auto-resize, draft save, slash command, Enter send | Working |
| `chat.html:257` | `select#chat-model-select` | `chat.js:295` | `PATCH /api/conversations/<id>` | Selects model / auto / usecase | Working |
| `chat.html:300` | `select#chat-effort-select` | `chat.js:268` | `PATCH /api/conversations/<id>` | Selects effort (`low`..`max`) | Working |
| `chat.html:313,333` | `#chat-compare-toggle`, `#chat-compare-model-select` | `chat.js:321-344` | `POST /api/chat/compare/init`, `POST /api/chat/stream` | Toggles side-by-side compare stream | Working |
| `chat.html:327` | `#chat-optimize-toggle` | `chat.js:306` | `PATCH /api/conversations/<id>` | Toggles prompt optimizer | Working |
| `chat.html:337,338` | `#btn-send`, `#btn-stop` | `chat.js:240-241,843,1292` | `POST /api/chat/stream` | Sends prompt or aborts `AbortController` | Working |
| `chat.html:349-370` | `#rename-modal` (`#rename-input`, `#btn-save-conv-rename`, cancel/close) | `chat.js:373,1724` | `PATCH /api/conversations/<id>` | Renames active conversation | Working |
| `chat.html:406` / `chat.js:320,1934` | `#btn-header-compare` / `toggleCompareFromHeader()` | `chat.js:320,1934` | — | Toggle compare from header | **Dead** (button absent from HTML) |
| `chat.js:427-560,1932` | `#btn-chrome-launcher`, `#chrome-launcher-menu`, `#chrome-launcher-list`, `#btn-create-chrome-profile` | `chat.js:427-560` | `POST /api/chrome/profiles/create` | Toolbar Chrome profile switcher | **Dead** (HTML menu removed) |

### Settings Page (`templates/settings.html`, `static/js/settings.js`)

| Location | Element | Handler | API/route | Expected result | Status |
|---|---|---|---|---|---|
| `settings.html:12,38` | `#sidebar-toggle`, `.btn-theme-switch` | `base.html:630,628` | — | Mobile sidebar / theme toggle | Working |
| `settings.html:34` | `#global-quick-search` | `settings.js:56,974` | — | Filters settings cards across tabs | Working |
| `settings.html:55` | `#btn-test-all-agents` | `settings.js:341,977` | `POST /api/accounts/test-all` or `/api/user/accounts/test-all` | Tests all active accounts | Working |
| `settings.html:56` | `#btn-save-all-settings` | `settings.js:566,978` | `POST /api/settings` (admin) or `/api/user/preferences` | Saves settings & routing | **Broken for admins** (`settings.js:567,606` reads non-existent `#monthly-budget-input`, resetting stored `monthly_budget` to `"0"` on every save!) |
| `settings.html:62-70` | `.poly-tab-chip[data-section]` (6 admin / 4 user tabs) | `settings.js:1116-1135` | — | Switches settings tabs + arrow/Home/End keys | Working |
| `settings.html:96,110` | `.btn-config-provider[data-provider]`, `#btn-open-add-account` | `settings.js:162,170,979,1149` | — | Opens `#add-account-modal` | Working |
| `settings.html:155,158,159,163` | `.chk-toggle-account`, `.btn-test-account`, `.btn-edit-account`, `.btn-delete-account` | `settings.js:1150-1153` | `PATCH`/`POST`/`DELETE /api/[user/]accounts/<id>` | Enable/disable, test, edit, delete account | Working |
| `settings.html:184,404,684` | `#btn-download-extension` + 2 duplicate links | Native link | `GET /api/extension/download` | Downloads extension `.zip` | Working (3x duplicate) |
| `settings.html:186,401` | `#btn-pair-ext-providers`, `#btn-pair-ext-security` | `settings.js:873,985-986` | `POST /api/[user/]extension/token` + `POLY_PAIR_EXTENSION` | Auto-pairs Chrome extension | Working (2x duplicate) |
| `settings.html:187,402,686` | `#btn-copy-ext-token-providers`, `#btn-copy-ext-token`, `#btn-copy-ext-token-modal` | `settings.js:946,987-989` | `POST /api/[user/]extension/token` | Reveals & copies pairing token | Working (3x duplicate) |
| `settings.html:189,193` | `Copy Unpacked Path`, `#btn-copy-ext-page` | `base.html:696` | — | Copies path / `chrome://extensions` | Working |
| `settings.html:199-229` | `#settings-browser-select`, `#new-chrome-profile-name`, `#btn-create-chrome-profile-settings`, `.btn-launch-chrome-settings` | `settings.js:191,980,1154` | `POST /api/chrome/profiles/create`, `/api/chrome/launch` | Creates/launches browser profile | Working (extension/unofficial flow) |
| `settings.html:270` & `_usage_stats_content.html:59` | `#btn-export-dashboard-csv`, `#btn-sync-5h-accounts` | `dashboard.js:190,208,236-238` | `POST /api/[user/]accounts/sync-5h` | Exports usage CSV / syncs 5h stats | Working |
| `settings.html:305,306` | `#gw-copy-key-btn`, `#gw-rotate-key-btn` | `settings.js:363,381,981-982` | `POST /api/gateway/reveal-key`, `/rotate-key` | Copies/rotates primary gateway key | Working |
| `settings.html:322-355` | `#gw-client-label`, `#btn-issue-gw-client`, `#gw-one-time-key-banner` close, `#btn-copy-one-time-gw`, `.chk-toggle-gw-client`, `.btn-delete-gw-client` | `settings.js:694,763,769,786,1155-1156` | `POST/PATCH/DELETE /api/gateway/clients` | Issues/toggles/revokes scoped keys (`settings.js:696` references absent `#gw-client-limit`) | Working (dead `#gw-client-limit` ref) |
| `settings.html:388,392` | `#app-pin-input`, `#clear-app-pin-toggle` | `settings.js:609-613,1159` | `POST /api/settings` | Sets/clears workspace access PIN | Working |
| `settings.html:403` | `#btn-rotate-ext-token` | `settings.js:946,990` | `POST /api/[user/]extension/token` | Rotates pairing token | Working |
| `settings.html:409,412` | Export bundle link, `#workspace-import-file` | Native / `settings.js:831,1113` | `GET /api/workspace/export`, `POST /api/workspace/import` | Exports/imports workspace JSON | Working |
| `settings.html:415` | `#btn-snapshot-backup` (admin SQLite only) | `settings.js:812,1011` | `POST /api/database/backup` | Writes `.db.enc` snapshot | Working |
| `settings.html:417` | `#btn-logout-all-sessions` (non-admin only) | `settings.js:991` | `POST /api/auth/logout-all` | Revokes other sessions (hidden for admins!) | Working |
| `settings.html:440-448` | Password change inputs + `#btn-change-account-password` | `settings.js:1012` | `POST /api/auth/change-password` | Updates account password | Working |
| `settings.html:495,501` | `.chk-toggle-db-user`, `.btn-reset-db-user-pw` | `settings.js:1051-1093` | `PATCH /api/admin/users/<id>`, `POST .../reset-password` | Suspends/activates user or resets password | Working |
| `settings.html:524-525` | Theme radio buttons `setTheme` | `base.html:680` | — | Switches dark/light theme | Working |
| `settings.html:556,575,582,611-612,640-645` | `.routing-rule-select`, `#prompt-caching-toggle`, `#prompt-optimizer-toggle`, `.btn-move-chain`, `#pricing-table input` | `settings.js:548,566,1157,1173` | `POST /api/settings` or `/api/user/preferences` | Saves routing, caching, optimizer, chain, pricing | Working |
| `settings.html:661-726` | `#add-account-modal` + form fields + `#btn-modal-create-browser-profile` + `#btn-test-new-acc` + `#btn-submit-add-acc` | `settings.js:162,298,419,1094-1112` | `POST /api/[user/]providers/test`, `/api/[user/]accounts` | Adds/tests account (`settings.js:1111` reads `#acc-name-input` for profile name; `#acc-budget-input` absent) | Working (minor quirks) |
| `settings.html:729-769` | `#edit-account-modal` + `#btn-submit-edit-acc` | `settings.js:266,454,1096` | `PATCH /api/[user/]accounts/<id>` | Updates account (`#edit-acc-budget-input` absent) | Working |
| `settings.js:1136` | `#btn-topbar-usage-tab` | `settings.js:1136` | — | Switch to usage tab | **Dead** (element absent from HTML) |

### Dashboard, Projects, Prompts, Knowledge, Login & Error Pages

| Location | Element | Handler | API/route | Expected result | Status |
|---|---|---|---|---|---|
| `dashboard.html:11,30,34,40` & `_usage_stats_content.html:59` | `#sidebar-toggle`, `#global-quick-search`, `.btn-theme-switch`, `#btn-export-dashboard-csv`, `#btn-sync-5h-accounts` | `base.html`, `dashboard.html:89`, `dashboard.js` | `POST /api/[user/]accounts/sync-5h` | Analytics charts, row filter, CSV export, 5h sync | Working (page is unlinked in sidebar!) |
| `projects.html:7,27,30,38,67,68,71,93,104-135` | Filter, `#btn-create-project`, `#btn-empty-create-project`, Open chat link, `.btn-edit-project`, `.btn-delete-project`, `#project-modal` (`#btn-save-project`) | `workspace_pages.js:7-98`, `base.html` | `POST/PATCH/DELETE /api/projects` | Full Projects CRUD | Working |
| `prompts.html:7,21,24,30,61,62,64,80,90-125` | Filter, `#btn-new-prompt`, `#btn-empty-new-prompt`, `.btn-use-prompt`, `.btn-edit-prompt`, `.btn-delete-prompt`, `#prompt-modal` (`#btn-save-prompt`) | `workspace_pages.js:100-200`, `base.html` | `POST/PATCH/DELETE /api/prompts` | Full Prompt Library CRUD + handoff to `/chat` | Working |
| `knowledge.html:7,21,24,30,46,92,112-146` | Filter + Enter FTS search (`#global-quick-search`), Upload modal trigger, search results close, `.btn-delete-kdoc`, `#k-upload-modal` (`#btn-upload-knowledge`) | `workspace_pages.js:202-330`, `base.html` | `POST /api/knowledge`, `GET /api/knowledge/search`, `DELETE /api/knowledge/<id>` | Knowledge RAG CRUD & FTS search | Working |
| `login.html:10,35,36,49-263` | Home links, theme toggle, Login form, Register form, Forgot form, Reset form, `.poly-password-toggle`, `[data-auth-switch]`, Google/Auth0 buttons, `#btn-google-setup-toggle`, Loopback dev-login form | `auth.js:7-72`, `base.html` | `POST /auth/login`, `/auth/register`, `/auth/forgot-password`, `GET/POST /auth/reset-password`, `GET /auth/auth0`, `GET /auth/google`, `POST /auth/dev-login` | Authentication, signup, OAuth, password recovery | Working |
| `error.html:16-20` | Back to Chat / Settings / Home / Sign in links | Native links | `/chat`, `/settings`, `/`, `/login` | Recovery links on error pages | Working |

### Landing Page (`templates/landing/*`, `static/js/landing.js`)

| Location | Element | Handler | API/route | Expected result | Status |
|---|---|---|---|---|---|
| `_navbar.html:4,10-14,18,24,25,26,39-47` | Brand link, 5 `#` section anchors (desktop + mobile), `.btn-theme-switch`, `Sign in`, `Start Workspace`, `#poly-land-menu-btn` | `landing.js:16-47`, `base.html:628` | `/`, `/login`, `/chat` | Navigation, smooth scroll, mobile drawer | Working |
| `_hero_section.html:18,26,36` | `#poly-land-prompt-input`, Knowledge link `/knowledge`, `#poly-land-prompt-go` | `landing.js:65-90` | `/knowledge`, `/chat` (`localStorage.poly_pending_prompt`) | Launches workspace with prompt | Working |
| `_hero_section.html:29` | `#poly-land-router-toggle` (`Auto-Route On` / `Manual Model`) | `landing.js:52-63` | — | Toggles visual pill only; `launchWorkspaceWithPrompt()` never persists or passes router mode to `/chat` | **Stub** |
| `_hero_section.html:49-52` | 4 preset chips (`[data-land-preset]`) | `landing.js:92-100` | — | Populates `#poly-land-prompt-input` (`Compare Models` chip does not enable compare mode) | Working |
| `_feature_section.html:11,18-20` | Feature 01 CTA + 3 preview tabs (`[data-preview-tab]`) | Link / `landing.js:103-117` | `/chat` | Switches preview panes / navigates | Working |
| `_how_it_works.html:11,23,36,47` | 4 Showcase cards | Native links | `/chat?compare=1`, `/projects`, `/knowledge`, `/dashboard` | Navigates to workspace feature | Working |
| `_model_ecosystem.html:27,41,51-57` | `Launch Workspace`, `Sign in to Poly`, Security CTA | Native links | `/chat`, `/login`, `/auth/auth0` or `/auth/google` | Auth / workspace CTAs | Working |
| `_security_section.html:10,20,30,40` | 4 FAQ triggers (`[data-faq-toggle]`) | `landing.js:120-143` | — | Expands/collapses FAQ answers | Working |
| `_final_cta.html:5` | `Open Poly Workspace` CTA | Native link | `/chat` | Launches workspace | Working |
| `_footer.html:4,10-15` | Brand, `#` section links, `Sign in`, external `GitHub` | Native links | `/`, `/login`, GitHub | Footer navigation (**missing Privacy & Terms links**) | **Gap (No Privacy/Terms)** |

---

## 2b. Feature Inventory

- **Chat (`static/js/chat.js`, `poly/routes/chat.py`, `poly/claude_client.py`, `poly/ai_router.py`):**
  - Send, SSE token streaming (with rAF markdown batching + DOMPurify sanitization), Stop (`AbortController`), Regenerate (`POST /api/chat/regenerate`), Switch AI re-run on chosen provider/model, Inline Edit + branch truncate (`POST /api/chat/edit`), Compare Mode (`POST /api/chat/compare/init` + winner pick), Copy message & per-block code copy, Delete/Rename conversation, Filter/Search (sidebar + Spotlight), Markdown export (`GET /api/conversations/<id>/export`), System Prompt drawer & Project selector (`#chat-project-select`), File/PDF/Image attachments (`POST /api/upload`).
  - **Gap:** On `/api/chat/stream` upstream stream errors (`claude_client.py` / `ai_router.py`), errors are emitted mid-SSE; `chat.js:1463` injects `.btn-chrome-launch` extension recovery buttons tied to unofficial Chrome session scraping. Also cancelling `/api/chat/stream` closes the HTTP socket via `AbortController`, which aborts Waitress/WSGI consumption only if upstream generator checks closed socket / iterates slowly; Python generators iterating slow non-yielding HTTP calls don't explicitly register an abort hook.
- **Account Manager (`poly/routes/accounts.py`, `poly/claude_client.py`, `templates/settings.html`):**
  - Supports multiple official Anthropic keys AND multiple other provider keys (Gemini, OpenAI, Grok, Groq, OpenRouter) + unofficial `claude.ai` `sessionKey` accounts (`sk-ant-sid...`).
  - Add, Test (`POST /api/[user/]providers/test` & `/api/[user/]accounts/<id>/test`), Enable/Disable (`PATCH`), Edit, Delete, Test All, 5h window sync, Auto-Pool cooldown rotation on quota exhaustion, per-message provider/account/model/effort badge.
  - **Bug (`provider_clients.py:462`):** `test_provider_connection` ignores custom `base_url` when testing Claude keys.
  - **Bug (`settings.js:567,606`):** Admin "Save All Settings" overwrites global `monthly_budget` to `"0"` due to missing `#monthly-budget-input`.
- **Intent Router (`poly/ai_router.py`, `poly/config.py`, `poly/routes/chat.py`):**
  - Slash commands (`/code`, `/web`, `/qa`, `/docs`, `/reasoning`, `/search`, `/social`, `/auto`), `usecase:*` presets, automatic heuristic + fast LLM classification (`classify_and_optimize_single_call`), DuckDuckGo web search / SSRF-guarded URL context, Knowledge FTS5 snippet injection, customizable provider priority per category (`routing_rules`), automatic fallback chain (`fallback_chain`), manual model/account override, visible `Routed: <category>` badge on messages.
  - **Gap:** `ai_router.py` is testable cleanly only if LLM helper is mocked; DuckDuckGo HTML scrape has no circuit breaker beyond timeout; URL regex in `ai_router.py:392` duplicates SSRF checks in `security.py`.
- **Model Selector (`templates/chat.html:257-335`, `poly/config.py`):**
  - Grouped optgroups for Auto, Use-Case presets, Anthropic Claude, Google Gemini, OpenAI, xAI Grok, Groq, OpenRouter; effort selector (`low`, `medium`, `high`, `extra`, `max`); Optimize toggle; Compare secondary model selector.
  - **Gap (`poly/config.py:242-388`):** Default model IDs include fictional/custom model aliases (`claude-sonnet-5-5`, `claude-haiku-5-5`, `claude-sonnet-5`) mapped inside `poly/claude_client.py` rather than pure standard Anthropic model IDs in one canonical registry, and `poly/db.py:248, 443, 2053` still default `selected_model` to `'claude-3-5-sonnet-20241022'`.
- **Settings (`templates/settings.html`, `static/js/settings.js`, `poly/routes/admin.py`):**
  - Providers/Accounts CRUD, Usage tab, Gateway tab (virtual keys, scoped client keys, logs), Security tab (App PIN, Workspace Export/Import, Encrypted SQLite Backup, Change Password, Sign Out Other Sessions, Admin Users Table, Theme), Smart Routing tab, Pricing tab.
  - **Gaps:** Admin Users view lacks user delete/create controls cleanly; Logout All Sessions hidden from admins in UI; `#btn-topbar-usage-tab`, `#monthly-budget-input`, `#acc-budget-input`, `#edit-acc-budget-input`, `#gw-client-limit` dead DOM references in `settings.js`.
- **Auth (`poly/auth.py`, `templates/login.html`, `static/js/auth.js`):**
  - Email/Password sign-in & registration (`scrypt`), Auth0 OIDC, Google OAuth, Localhost loopback `dev-login`, Forgot Password + Single-use HMAC Reset Password, Session idle/absolute timeouts, session epochs.
  - **Gaps:** No PKCE `code_challenge_method="S256"`; `/userinfo` fallback if `id_token` absent; no Auth0 refresh-token handling; Host-header reset link poisoning if `ALLOWED_HOSTS` unset.
- **Landing Page (`templates/landing/*`, `static/js/landing.js`):**
  - Visual composer, preset chips, interactive mockup tabs, 4 showcase cards, deployment bento, FAQ accordion, mobile menu, reduced-motion support.
  - **Gaps:** `#poly-land-router-toggle` is a non-functional stub; low-end GPU/saveData fallback missing; Privacy & Terms pages/links missing; internal architecture/env vars/loopback ports/envelope tags leaked on public pages; CSS-only aurora hero (not a WebGL/Three.js lazy 3D scene if expected, or lightweight aurora/glass hero).

---

## 3. Duplicates & Dead Code

1. **Duplicate Usage Dashboards:** `templates/dashboard.html` (`/dashboard`) vs `templates/settings.html` `#usage-section` — both render `templates/_usage_stats_content.html` + `static/js/dashboard.js`, with inconsistent search behavior (`tbody tr` vs `.settings-card`), and `/dashboard` is omitted from sidebar navigation.
2. **Duplicate Settings Delivery & Modals:** Full-page `/settings` vs iframe `/settings?embed=1` (`#poly-settings-modal`); `#rename-modal` (`chat.html`) vs `#poly-prompt-modal` (`base.html`) for sidebar rename; inline Browser Profile panel vs `#add-account-modal` Browser Profile creator (`settings.html`); Extension Download (x3), Pairing Token Copy (x3), 1-Click Pair (x2).
3. **Duplicate Sidebar Chat-List Logic:** `templates/base.html:446-538` and `static/js/chat.js:1724-1848` implement two diverging copies of sidebar filter/rename/delete (gated by `window.__polyChatHandlesSidebar`).
4. **Duplicate JS Helpers & Dead Code:**
   - Repeated `window.polyUrl ? window.polyUrl(...) : ...` across `chat.js`, `landing.js`, `workspace_pages.js`, `spotlight.js` (`_spUrl`).
   - Duplicate theme-sync logic between `window.toggleTheme` (`base.html:106`) and `setTheme` (`base.html:680`).
   - Duplicate Chrome launcher callers (`chat.js:522-609` [dead UI] vs `settings.js:635-692`).
   - Unused `resolveChromeClaudeOrgUuid` in `chrome-extension/background.js:148-165` duplicating `poly_ext_common.js:131-148`.
   - Dead DOM references / handlers: `base.html:634` (`focusSearch`), `chat.html:406` / `chat.js:320,1934` (`#btn-header-compare`), `chat.js:427-560,1932` (`#btn-chrome-launcher` menu), `settings.js:1136` (`#btn-topbar-usage-tab`), `settings.js:284,425,461,567,606` (budget inputs), `settings.js:696` (`#gw-client-limit`).
5. **Duplicate Backend SSRF Validators:** `poly/security.py:412` (`validate_provider_base_url`), `poly/security.py:523` (`safe_requests_call`), and `poly/ai_router.py:392` (`_is_safe_public_url`).
6. **Duplicate Backend SSE / Usage / Logging Plumbing:** `_make_sse_response` in `poly/routes/chat.py:178` & `gateway/server.py:179`; completion persistence (`db.log_token_usage` + `db.add_message` + SSE `metadata`/`done`) duplicated 3 times (`claude_client.py:1232,1355`, `provider_clients.py:38`); separate logging/redaction setup in `app.py:41` & `gateway/server.py:34`; duplicate compatibility routes (`/api/chrome/*` vs `/api/browsers/*` in `accounts.py:648-733`); duplicate env var lookups (`os.getenv` in `poly/security.py` & `app.py` alongside `poly/config.py`).
7. **Unofficial Cookie Scraping vs Official SDK:** Dual Anthropic paths (`sk-ant-sid*` + `cf_cookies` + `curl_cffi` + `chrome-extension/` + `chrome_launcher.py` vs official `anthropic.Anthropic` SDK).
8. **Conflicting Default Model Strings:** `poly/config.py:243` (`claude-sonnet-5-5`) vs `poly/db.py:248,443` (`claude-3-5-sonnet-20241022`) vs `poly/db.py:2053` (`claude-3-haiku-20240307`).
9. **Unused Backend API Endpoints (no UI callers):** `POST /api/database/optimize`, `GET /api/gateway/status`, `GET /api/gateway/logs`, `GET /api/browsers`, `GET /api/chrome/profiles`.

---

## 4. Security Findings (Ranked)

### Critical
1. **Scoped Gateway Client Keys Bypass Admin Authorization on Gateway `/admin/*` & Tenant Pool Exposure (`gateway/server.py:113-161, 983-1061`, `poly/db.py:2560-2593`)**  
   `@require_gateway_auth` allows scoped client keys (`g.forced_client_label != ""`) onto `/admin/accounts`, `/admin/sync`, and `/admin/accounts/<id>/toggle`. Any scoped client key can list all accounts (including multi-tenant accounts because `db.list_accounts()` is called with `owner_email=None`), toggle accounts, or overwrite pooled credentials.
2. **Docker Image & Compose Secret/DB Exposure + DPAPI Incompatibility (`Dockerfile:16`, `.dockerignore:1-12`, `docker-compose.yml:12-44`, `poly/crypto_utils.py:106-108, 168-193`)**  
   `.dockerignore` fails to ignore `.secret_key`, `.vault_key`, `.gateway_key`, `claude_chat.db`, `logs/`, `backups/`, so `COPY . .` embeds local secrets and DB into the image. Moreover, Windows DPAPI-sealed `.secret_key` fails to unseal inside the Linux container (`crypto_utils.py:107-108`) and `.vault_key` / `.gateway_key` are not mounted.
3. **Unofficial `claude.ai` Session-Cookie Scraping & Extension Bridge Risk (`poly/claude_client.py:298-422, 543-586, 927-1315`, `poly/routes/accounts.py:423-632`, `poly/chrome_launcher.py:25-571`, `chrome-extension/*`)**  
   Replays raw `claude.ai` session cookies via `curl_cffi` against undocumented endpoints (Anthropic ToS violation & Phase 3 policy violation) and injects a page bridge onto `localhost:5000` / Vercel domains that can trigger authenticated `claude.ai` uploads/requests or overwrite `poly_app_url` (`background.js:343-351`) without an origin allowlist.

### High
4. **Enforced Budgets Missing (`daily_limit` & Monthly Cap Ignored) (`poly/db.py:2350-2405, 2560-2593`, `gateway/server.py:139`, `poly/claude_client.py:783`)**  
   `db.verify_gateway_key` always returns `float("inf")` for `remaining_daily`, `db.check_budget_status` hardcodes `status="normal"` ignoring configured `BUDGET_THROTTLE_PCT`/`BUDGET_BLOCK_PCT`, and `forced_cheap` is hardcoded `False`.
5. **PKCE (`code_challenge_method="S256"`) Omitted from Auth0/Google OAuth Config (`poly/auth.py:46-65` vs `templates/landing/_model_ecosystem.html:49`)**  
   Authlib verifies `state`, `nonce`, and `id_token` JWKS when present, but omits `code_challenge_method="S256"` (no PKCE sent) and falls back to `/userinfo` if `id_token` is omitted (`auth.py:455, 497`).
6. **Ephemeral `/tmp/poly/.vault_key` on Serverless Causes Multi-Worker Decryption Failures (`poly/crypto_utils.py:36-48, 203-217`, `poly/config.py:35-56`)**  
   Without fail-fast enforcement of `VAULT_MASTER_KEY` and `FLASK_SECRET_KEY` on serverless/Postgres deployments, cold-start workers generate mismatched per-instance encryption keys.
7. **Custom `base_url` SSRF Gaps (TOCTOU, Redirects, Env Proxies) & Ignored `base_url` in Claude Test (`poly/claude_client.py:144-158, 1321`, `poly/provider_clients.py:462`, `gateway/server.py:51`)**  
   `anthropic.Anthropic(base_url=...)` is instantiated after a non-pinned pre-check (vulnerable to DNS rebinding, redirects, `trust_env`), `test_provider_connection` drops `base_url` for Claude, and `gateway/server.py:51` skips Host validation when `GATEWAY_HOST` is non-loopback (`0.0.0.0` in Docker).
8. **Chrome Extension Arbitrary `appUrl` Save & Permissive CORS Origin (`chrome-extension/background.js:339-358`, `poly/routes/common.py:58-65`)**  
   `POLY_PAIR_EXTENSION` accepts any `msg.appUrl` from allowed origins; `_is_allowed_extension_origin` accepts any `chrome-extension://*` / `moz-extension://*` ID unless `POLY_EXTENSION_ID` is set.

### Medium
9. **Host-Header Password Reset Poisoning & Reset Link Logged (`poly/auth.py:760, 767-768`, `poly/security.py:353-376`)**  
   If `PUBLIC_MODE=true` runs without `ALLOWED_HOSTS` (no fail-fast validation), `security.is_allowed_request_host` returns `True` for arbitrary `Host` headers, poisoning `_external=True` reset URLs. Local dev also logs full `reset_url` (with token) at `INFO` level.
10. **Upload Limit Mismatch & In-Memory Base64 Buffering (`poly/config.py:237`, `app.py:578, 591`, `wsgi.py:39, 52`, `poly/routes/chat.py:708`, `poly/routes/workspace.py:178`, `poly/security.py:814-828`)**  
    Waitress caps request bodies at **12 MB** (`12582912`) while Flask/config advertise **32 MB** / **25 MB** / **15 MB**, Gateway caps at **2 MB** (`4 MB` Waitress). `verify_file_magic` allows empty extensions (`""`).
11. **Unpinned Dependencies in `requirements.txt` (`requirements.txt:1-12`)**  
    All 12 packages use `>=` ranges with no lockfile or hashes (`cryptography>=42.0.0`, `Flask>=3.0.0`, `authlib>=1.3.1`, etc.). Note `curl_cffi` is only used for unofficial `claude.ai` TLS impersonation.
12. **Public Landing & Login Information Disclosure (`templates/landing/_*.html`, `templates/login.html:116-123, 203-211`, `templates/base.html:29, 703`)**  
    Exposes internal port `127.0.0.1:8787`, `enc::v3::`, `ALLOWED_EMAILS`, `SQLite FTS5`, `Windows DPAPI`, `AUTH0_DOMAIN`/`AUTH0_CLIENT_ID`/`AUTH0_CLIENT_SECRET`, `RESEND_API_KEY`, localhost log instructions, callback URL, and GitHub repo URL to unauthenticated visitors.
13. **Secret Redaction & Audit Error Swallowing (`poly/security.py:1013-1014, 1089`)**  
    `_KEY_RE` omits `poly-usr-...` personal extension tokens and `re_...` Resend API keys; `log_security_audit` silently ignores all write failures (`except Exception: pass`). Raw exception strings (redacted) are streamed to SSE error bubbles.
14. **`escapeHtml` String Assumption (`static/js/chat.js:1881`)**  
    CSP and `DOMPurify` are strict and well-configured, though `escapeHtml(str)` throws if passed non-string values (`null`/`number`).

### Low
15. **Gateway `db.init_db()` Timing & Session Cookie Timestamp Guard (`gateway/server.py:1066`, `poly/auth.py:155-172`)**  
    `gateway_app` skips `db.init_db()` when imported via Gunicorn/WSGI; `@login_required` skips `_created_at`/`_last_seen` expiry if missing from session dict.
16. **Git History & Keyfile Permissions Scan:**  
    Verified via `git log --all`: `.env`, `.secret_key`, `.vault_key`, `.gateway_key`, and `claude_chat.db` were **never committed** to git, and key regexes only matched synthetic test fixtures in commit `e3ef71e` (`tests/test_poly_suite.py`). Local keyfiles on Windows have owner-only `icacls` permissions.

---

## 5. Production Gaps (vs Phase 4)

| Requirement | Current State | Required Action |
|---|---|---|
| **Startup Env Validation (Fail-Fast)** | Silent defaults on missing `FLASK_SECRET_KEY`, `VAULT_MASTER_KEY`, `ALLOWED_HOSTS`, `ADMIN_EMAILS`, `DATABASE_URL` | Validate required env vars in `Config.validate_startup()` at boot; fail fast when `PUBLIC_MODE=true` or serverless lacks required keys/hosts/DB. |
| **Official-Only Anthropic Policy (Phase 3)** | Supports unofficial `claude.ai` `sk-ant-sid*` session cookies, `curl_cffi`, `chrome_launcher.py`, and `chrome-extension/` | Remove unofficial cookie scraping, `curl_cffi`, Chrome launcher/profile scraping, and Chrome extension relay; enforce official `anthropic` API keys (`sk-ant-api...`) only. |
| **Graceful Shutdown** | No `SIGTERM`/`SIGINT` / `atexit` pool close | Add signal handlers & `atexit` cleanup closing `_PG_POOLS` and HTTP sessions cleanly. |
| **Structured Logging & Error Hook** | Plain text logs; no request IDs; no error hook | Add JSON structured logging formatter (with redaction + `X-Request-Id` correlation) and optional `ERROR_MONITOR_WEBHOOK_URL` / Sentry hook. |
| **Database Migrations & Backups** | Inline `ALTER TABLE`; 21 unpruned `.db.enc` files in `backups/`; unused `decrypt_backup_bytes` | Introduce versioned `schema_migrations` runner, backup retention pruning + CLI restore helper, consistent PG pool sizing & health checks. |
| **SEO / OG / Legal / Assets** | Missing `<meta name="description">`, `og:*`, Twitter tags, `/privacy`, `/terms`, `robots.txt`; 243 KB PNG hero logo; 12 MB/32 MB body mismatch | Add meta/OG tags, `/privacy` & `/terms` templates + footer/login links, align Waitress/Flask max body sizes, optimize/lazy-load hero assets + low-end GPU fallbacks. |
| **Container & CI Hardening** | Root container; `.dockerignore` leaks secrets/DB; unpinned `requirements.txt`; `.github/workflows/ci.yml` unpushed & lacks `pip-audit` | Fix `.dockerignore`, run Dockerfile as non-root `appuser`, fix Linux env-key Compose config, pin `requirements.txt` versions (`==`), add lint/audit checks to CI, align `README.md` + `.env.example`. |
| **Full Inventory Browser Smoke Tests** | `tests/test_poly_suite.py` has 7 tests; no router accuracy unit matrix, no Auth0 JWKS/PKCE unit test, no full Playwright inventory button click-through test in repo | Expand `tests/` with router & Auth0 unit tests, multi-account failover/isolation integration tests, and automated Playwright/client smoke tests covering all inventory controls. |
