# Poly — Multi-Agent AI Workspace

A private, multi-provider AI chat workspace and OpenAI/Anthropic-compatible gateway built with Flask, Waitress, SQLite (WAL + FTS5), Auth0 / Google OIDC authentication, and AEAD local secret storage.

## Quick Start

1. **Create / activate the virtual environment & install dependencies**
   ```powershell
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
2. **Configure environment**
   Copy `.env.example` to `.env` and fill in your keys (Auth0 / Google OAuth credentials, `ALLOWED_EMAILS`, `PUBLIC_MODE`, `ADMIN_EMAILS`, and AI provider keys or connect Claude accounts in Settings).
3. **Run the Web Workspace & Companion Gateway**
   ```powershell
   .\venv\Scripts\python.exe wsgi.py
   .\venv\Scripts\python.exe gateway\server.py
   ```
   - Web Workspace (`/` landing, `/login`, `/chat`): `http://127.0.0.1:5000`
   - Gateway API (`/v1/messages`, `/v1/chat/completions`): `http://127.0.0.1:8787`

## Authentication & Public Deployment

- **Auth0 Google OIDC (`google-oauth2`):** Set `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, and `AUTH0_CLIENT_SECRET` in `.env`, and register `http://<your-host>/auth/auth0/callback` in Auth0.
- **Public Multi-Tenant Mode:** Set `PUBLIC_MODE=true`, `ADMIN_EMAILS=<admin-emails>`, `ALLOWED_HOSTS=<your-domain>`, `TRUST_PROXY_HEADERS=true`, `FORCE_HTTPS=true`, and `SESSION_COOKIE_SECURE=true`.
- **Browser Extension Sync:** Download the extension archive anytime inside **Settings -> Providers -> Download Chrome Extension (.zip)** (`/api/extension/download`).

## Project Structure

```text
├── app.py                        # Flask application entrypoint & fallback runner
├── wsgi.py                       # Production Waitress WSGI entrypoint (:5000)
├── requirements.txt              # Python dependencies
├── Dockerfile / docker-compose.yml
├── .env.example                  # Environment & security configuration template
├── poly/                         # Core application backend package
│   ├── __init__.py
│   ├── config.py                 # Env config, OAuth/Auth0 settings & security flags
│   ├── auth.py                   # Auth0 OIDC, Google OAuth, RBAC & session epoch guard
│   ├── security.py               # CSP, CSRF, SRI, pinned SSRF guard, rate limit & audit log
│   ├── crypto_utils.py           # AES-256-GCM AEAD vault, DPAPI sealing & HKDF
│   ├── db.py                     # SQLite WAL persistence, FTS5 search & workspace bundles
│   ├── ai_router.py              # Intent classification, prompt optimization & URL context
│   ├── claude_client.py          # Pooled Claude client, 5h reset sync & 429 failover
│   ├── provider_clients.py       # Gemini, OpenAI, Groq, OpenRouter & Ollama adapters
│   └── chrome_launcher.py        # Local loopback Chrome/Edge profile helper
├── gateway/                      # Companion OpenAI/Anthropic API Gateway (:8787)
│   ├── __init__.py
│   └── server.py
├── templates/                    # Jinja2 HTML views (landing, login, chat, spotlight, settings)
├── static/                       # CSS design system, modular JS & offline vendor bundles
├── chrome-extension/             # Manifest V3 Chrome profile sync extension source
├── backups/                      # Encrypted SQLite backup directory (.db.enc)
└── logs/                         # Rotating app & tamper-evident security audit logs
```
