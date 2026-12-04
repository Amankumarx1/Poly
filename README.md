# Poly — Multi-Agent AI Workspace

A private, multi-provider AI chat workspace and OpenAI/Anthropic-compatible gateway built with Flask, Waitress/Gunicorn, SQLite WAL (with FTS5) or managed PostgreSQL, Auth0 OIDC with PKCE (`S256`), and AES-256-GCM AEAD secret storage.

## Quick Start

1. **Create / activate a virtual environment & install pinned dependencies**
   ```powershell
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
2. **Configure environment**
   Copy `.env.example` to `.env` and set `FLASK_SECRET_KEY`, `VAULT_MASTER_KEY` (required on serverless/container hosts), Auth0 / Google OAuth credentials, `PUBLIC_MODE`, `ADMIN_EMAILS`, and `ALLOWED_HOSTS`.
3. **Add official AI provider API keys**
   Inside **Settings -> Providers**, add official Anthropic keys (`sk-ant-api...`), Google Gemini, OpenAI, Groq, xAI Grok, or OpenRouter keys. Keys remain strictly server-side, encrypted with AES-256-GCM AEAD, and masked in every UI response.
4. **Run the Web Workspace & Companion Gateway**
   ```powershell
   .\venv\Scripts\python.exe wsgi.py
   .\venv\Scripts\python.exe gateway\server.py
   ```
   - Web Workspace (`/`, `/login`, `/privacy`, `/terms`, `/chat`, `/settings`): `http://127.0.0.1:5000`
   - Gateway API (`/v1/messages`, `/v1/chat/completions`): `http://127.0.0.1:8787`

## Authentication & Public Deployment

- **Auth0 OIDC (`google-oauth2` + PKCE S256):** Set `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, and `AUTH0_CLIENT_SECRET`, and allow `<origin>/auth/auth0/callback` and `<origin>/login` in your Auth0 Application settings.
- **Public Multi-Tenant Mode:** Set `PUBLIC_MODE=true`, `ADMIN_EMAILS=<admin-emails>`, `ALLOWED_HOSTS=<your-domain>`, `TRUST_PROXY_HEADERS=true`, `FORCE_HTTPS=true`, `SESSION_COOKIE_SECURE=true`, `VAULT_MASTER_KEY`, and `DATABASE_URL` (PostgreSQL) on serverless platforms such as Vercel. `Config.validate_startup(strict=True)` fails fast on missing critical config when `PUBLIC_MODE=true`.

## Testing & Verification

```powershell
.\venv\Scripts\python.exe -m compileall -q app.py wsgi.py poly gateway tests
.\venv\Scripts\python.exe -m pytest -v tests/
```

## Docker Deployment

```bash
docker compose up -d --build
```

Containers run as non-root user `poly` and store state in the `poly_data` volume (`/app/data`) without mounting host key files.

## Project Structure

```text
├── app.py                        # Flask application factory, security headers, routes & shutdown hooks
├── wsgi.py                       # Waitress WSGI entrypoint (:5000)
├── requirements.txt              # Pinned Python dependencies
├── Dockerfile / docker-compose.yml
├── .env.example                  # Environment & security configuration template
├── poly/
│   ├── config.py                 # Env config, startup validation & provider catalog
│   ├── auth.py                   # Auth0 OIDC (PKCE S256), Google OAuth, RBAC & session epoch guard
│   ├── security.py               # CSP (nonces/SRI), CSRF, SSRF guard, rate limit, structured logs & audit chain
│   ├── crypto_utils.py           # AES-256-GCM AEAD vault, DPAPI sealing & HKDF
│   ├── db.py                     # SQLite WAL / PostgreSQL pool, migrations, FTS5 & encrypted backups
│   ├── ai_router.py              # Intent classification, manual override, prompt optimizer & failover
│   ├── claude_client.py          # Official Anthropic SDK pool & 429 cooldown rotation
│   ├── provider_clients.py       # Gemini, OpenAI, Groq & OpenRouter adapters
│   └── routes/                   # Split HTTP blueprints (accounts, admin, chat, workspace)
├── gateway/server.py             # Standalone OpenAI/Anthropic gateway with primary/scoped key enforcement
├── templates/                    # Jinja2 HTML views (landing, login, privacy, terms, chat, settings, errors)
├── static/                       # CSS design system, modular CSP-safe JS & SRI-pinned vendor bundles
└── tests/                        # Automated unit, integration & UI inventory test suite
```
