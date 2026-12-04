import os
import re
import secrets
from pathlib import Path

# Load environment variables from .env file
BASE_DIR = Path(__file__).resolve().parent.parent
try:
    from dotenv import load_dotenv
    load_dotenv(BASE_DIR / ".env")
except ImportError:
    pass


IS_VERCEL = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))


def _resolve_runtime_data_dir() -> Path:
    """Return a writable directory for runtime state (falls back to /tmp/poly on read-only serverless hosts)."""
    custom = os.getenv("POLY_DATA_DIR", "").strip()
    if custom:
        p = Path(custom)
        p.mkdir(parents=True, exist_ok=True)
        return p
    if not IS_VERCEL and os.access(BASE_DIR, os.W_OK):
        return BASE_DIR
    tmp_dir = Path(os.getenv("TMPDIR", "/tmp")) / "poly"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    return tmp_dir


RUNTIME_DATA_DIR = _resolve_runtime_data_dir()


def _get_or_create_secret_key() -> str:
    """
    Returns Flask session SECRET_KEY from DPAPI-sealed `.secret_key` file (preferred),
    or FLASK_SECRET_KEY env var on serverless / explicitly configured hosts.
    """
    from poly.crypto_utils import load_or_create_protected_key

    secret_file = BASE_DIR / ".secret_key"
    if secret_file.exists():
        return load_or_create_protected_key(secret_file, lambda: secrets.token_hex(32), min_len=64)

    env_key = os.getenv("FLASK_SECRET_KEY", "").strip()
    allow_env = os.getenv("ALLOW_ENV_SECRET_KEY") == "1" or IS_VERCEL or (RUNTIME_DATA_DIR != BASE_DIR)
    if (
        env_key
        and len(env_key) >= 32
        and env_key not in ("dev-secret-key-change-in-production", "replace_with_a_secure_random_hex_string")
        and allow_env
    ):
        return env_key

    return load_or_create_protected_key(RUNTIME_DATA_DIR / ".secret_key", lambda: secrets.token_hex(32), min_len=64)


def _get_or_create_gateway_key() -> str:
    """Return the gateway API key — stored DPAPI-sealed separately from Flask SECRET_KEY."""
    from poly.crypto_utils import load_or_create_protected_key

    env_key = os.getenv("GATEWAY_API_KEY", "").strip()
    if env_key:
        return env_key

    base_gw = BASE_DIR / ".gateway_key"
    gw_file = base_gw if base_gw.exists() else (RUNTIME_DATA_DIR / ".gateway_key")
    return load_or_create_protected_key(gw_file, lambda: f"sk-gw-{secrets.token_hex(20)}", min_len=20)


class Config:
    """Application configuration loaded from environment variables and defaults."""

    BASE_DIR = BASE_DIR
    RUNTIME_DATA_DIR = RUNTIME_DATA_DIR
    IS_VERCEL = IS_VERCEL

    # Legacy fallback strictly for one-time enc::v1:: -> enc::v2:: vault migration
    LEGACY_FLASK_SECRET_KEY = os.getenv("FLASK_SECRET_KEY", "").strip()

    # Production-ready persistent secret key (DPAPI-sealed on Windows)
    SECRET_KEY = _get_or_create_secret_key()

    # Gateway key is separate from the Flask session secret — never share the two
    GATEWAY_API_KEY = _get_or_create_gateway_key()

    # Server environment — default bind is loopback-only to prevent LAN/Wi-Fi exposure
    IS_PRODUCTION = os.getenv("FLASK_ENV") == "production" or os.getenv("ENV") == "production" or IS_VERCEL
    HOST = os.getenv("HOST", "127.0.0.1")
    GATEWAY_HOST = os.getenv("GATEWAY_HOST", HOST)
    PORT = int(os.getenv("PORT", 5000))
    GATEWAY_PORT = int(os.getenv("GATEWAY_PORT", 8787))
    GATEWAY_URL = os.getenv("GATEWAY_URL", f"http://127.0.0.1:{int(os.getenv('GATEWAY_PORT', 8787))}").rstrip("/")
    SESSION_LIFETIME_DAYS = int(os.getenv("SESSION_LIFETIME_DAYS", 14))
    TRUST_PROXY_HEADERS = os.getenv("TRUST_PROXY_HEADERS", "").lower() == "true" or IS_VERCEL
    FORCE_HTTPS = os.getenv("FORCE_HTTPS", "").lower() == "true" or IS_VERCEL
    SESSION_COOKIE_SECURE = (
        os.getenv("SESSION_COOKIE_SECURE", "").lower() == "true"
        or (IS_VERCEL and os.getenv("SESSION_COOKIE_SECURE", "").lower() != "false")
        or FORCE_HTTPS
    )
    PUBLIC_MODE = (
        os.getenv("PUBLIC_MODE", "").lower() == "true"
        or TRUST_PROXY_HEADERS
        or IS_VERCEL
        or (HOST.strip().lower() not in ("127.0.0.1", "localhost", "::1"))
    )
    ALLOW_LOCAL_PROVIDER_URLS = os.getenv("ALLOW_LOCAL_PROVIDER_URLS", "").lower() == "true"
    ALLOWED_HOSTS = [
        h.strip().lower()
        for h in os.getenv("ALLOWED_HOSTS", "").split(",")
        if h.strip()
    ]
    TRUSTED_PROXY_ORIGINS = [
        o.strip().lower()
        for o in os.getenv("TRUSTED_PROXY_ORIGINS", "amankumarx1.xyz,www.amankumarx1.xyz").split(",")
        if o.strip()
    ]
    ADMIN_EMAILS = [
        email.strip().lower()
        for email in os.getenv("ADMIN_EMAILS", "").split(",")
        if email.strip()
    ]

    # Production logging (uses writable /tmp/poly/logs when deployed on read-only serverless)
    LOG_DIR = RUNTIME_DATA_DIR / "logs"
    LOG_FILE = LOG_DIR / "app.log"
    LOG_MAX_BYTES = 10 * 1024 * 1024  # 10 MB per log file
    LOG_BACKUP_COUNT = 5
    
    # Anthropic API Configuration
    ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
    # Optional Custom Base URL (for self-made proxy servers, custom bridges, or Ollama/OpenAI proxies)
    ANTHROPIC_BASE_URL = os.getenv("ANTHROPIC_BASE_URL", "").strip() or None

    # Multi-Account setup: 4 Claude Accounts from 4 Chrome profiles
    INITIAL_ACCOUNTS = []
    
    # 1. Parse ANTHROPIC_API_KEY_1 through ANTHROPIC_API_KEY_4
    for i in range(1, 5):
        key = os.getenv(f"ANTHROPIC_API_KEY_{i}", "").strip()
        name = os.getenv(f"ANTHROPIC_ACCOUNT_NAME_{i}", f"Chrome Profile {i}").strip()
        if key and not key.startswith("replace_with"):
            INITIAL_ACCOUNTS.append({
                "name": name,
                "api_key": key,
                "monthly_budget": 5.00
            })

    # 2. Parse comma-separated ANTHROPIC_API_KEYS
    if not INITIAL_ACCOUNTS and os.getenv("ANTHROPIC_API_KEYS"):
        raw_keys = os.getenv("ANTHROPIC_API_KEYS", "").split(",")
        for idx, k in enumerate(raw_keys):
            k = k.strip()
            if k and not k.startswith("replace_with"):
                INITIAL_ACCOUNTS.append({
                    "name": f"Chrome Profile {idx + 1}",
                    "api_key": k,
                    "monthly_budget": 5.00
                })

    # 3. Fallback to single ANTHROPIC_API_KEY if present
    if not INITIAL_ACCOUNTS and ANTHROPIC_API_KEY and not ANTHROPIC_API_KEY.startswith("replace_with"):
        INITIAL_ACCOUNTS.append({
            "name": "Chrome Profile 1",
            "api_key": ANTHROPIC_API_KEY,
            "monthly_budget": 5.00
        })

    # Google OAuth (Direct)
    GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()

    # Auth0 OIDC (Google OAuth / Universal Login via Auth0)
    _raw_auth0_domain = (
        os.getenv("AUTH0_DOMAIN", "")
        .strip()
        .removeprefix("https://")
        .removeprefix("http://")
        .rstrip("/")
    )
    AUTH0_DOMAIN = _raw_auth0_domain if re.fullmatch(r"[a-zA-Z0-9.-]{3,253}", _raw_auth0_domain) else ""
    AUTH0_CLIENT_ID = os.getenv("AUTH0_CLIENT_ID", "").strip()
    AUTH0_CLIENT_SECRET = os.getenv("AUTH0_CLIENT_SECRET", "").strip()
    AUTH0_GOOGLE_CONNECTION = os.getenv("AUTH0_GOOGLE_CONNECTION", "google-oauth2").strip() or "google-oauth2"
    
    # Allowed Gmail / Google Account emails across all 4 Chrome profiles
    _raw_allowed = os.getenv("ALLOWED_EMAILS", "")
    ALLOWED_EMAILS = [
        email.strip().lower()
        for email in _raw_allowed.split(",")
        if email.strip()
    ]

    # Database: Managed Postgres (Neon/Supabase/RDS) when DATABASE_URL/POSTGRES_URL is set, else local SQLite
    DATABASE_URL = (
        os.getenv("DATABASE_URL")
        or os.getenv("POSTGRES_URL")
        or os.getenv("POSTGRES_PRISMA_URL")
        or ""
    ).strip()
    DB_BACKEND = "postgres" if DATABASE_URL.startswith(("postgres://", "postgresql://")) else "sqlite"

    # Shared Redis rate-limit / auth-lockout store (Upstash REST API works cleanly in serverless too)
    UPSTASH_REDIS_REST_URL = (os.getenv("UPSTASH_REDIS_REST_URL") or os.getenv("KV_REST_API_URL") or "").strip().rstrip("/")
    UPSTASH_REDIS_REST_TOKEN = (os.getenv("UPSTASH_REDIS_REST_TOKEN") or os.getenv("KV_REST_API_TOKEN") or "").strip()

    # Multi-user BYOK & shared pool controls (strict per-user isolation by default)
    ALLOW_USER_BYOK = os.getenv("ALLOW_USER_BYOK", "true").lower() != "false"
    ALLOW_SHARED_POOL_FOR_USERS = os.getenv("ALLOW_SHARED_POOL_FOR_USERS", "false").lower() == "true"

    @classmethod
    def is_admin_email(cls, email: str) -> bool:
        clean = (email or "").strip().lower()
        if not clean:
            return False
        if cls.ADMIN_EMAILS:
            return clean in cls.ADMIN_EMAILS
        if cls.PUBLIC_MODE:
            return len(cls.ALLOWED_EMAILS) == 1 and clean == cls.ALLOWED_EMAILS[0]
        return True

    # SQLite fallback path (resolve relative paths inside writable RUNTIME_DATA_DIR on read-only serverless hosts)
    _raw_db_path = (os.getenv("DATABASE_PATH") or "").strip()
    if _raw_db_path:
        _db_candidate = Path(_raw_db_path)
        if not _db_candidate.is_absolute() and (IS_VERCEL or RUNTIME_DATA_DIR != BASE_DIR):
            DATABASE_PATH = str(RUNTIME_DATA_DIR / _db_candidate)
        else:
            DATABASE_PATH = str(_db_candidate)
    else:
        DATABASE_PATH = str(RUNTIME_DATA_DIR / "claude_chat.db")
    
    # Upload limits (Images, PDFs)
    MAX_CONTENT_LENGTH = 32 * 1024 * 1024  # 32 MB max request size
    ALLOWED_IMAGE_TYPES = {"image/png", "image/jpeg", "image/webp", "image/gif"}
    ALLOWED_DOC_TYPES = {"application/pdf"}

    # Official Anthropic Claude Model Catalog
    DEFAULT_MODELS = [
        {
            "id": "claude-sonnet-4-5-20250929",
            "name": "Claude Sonnet 4.5",
            "description": "Balanced intelligence and coding speed (Default flagship model).",
            "is_default": True,
            "cost_per_m_input": 3.00,
            "cost_per_m_output": 15.00,
            "cost_per_m_cache_write": 3.75,
            "cost_per_m_cache_read": 0.30,
        },
        {
            "id": "claude-haiku-4-5-20251001",
            "name": "Claude Haiku 4.5",
            "description": "Fast, cost-efficient model for quick answers and summaries.",
            "is_default": False,
            "cost_per_m_input": 0.80,
            "cost_per_m_output": 4.00,
            "cost_per_m_cache_write": 1.00,
            "cost_per_m_cache_read": 0.08,
        },
        {
            "id": "claude-sonnet-4-20250514",
            "name": "Claude Sonnet 4",
            "description": "Reliable general coding and technical documentation.",
            "is_default": False,
            "cost_per_m_input": 3.00,
            "cost_per_m_output": 15.00,
            "cost_per_m_cache_write": 3.75,
            "cost_per_m_cache_read": 0.30,
        },
        {
            "id": "claude-3-5-sonnet-20241022",
            "name": "Claude 3.5 Sonnet",
            "description": "Previous-generation compatibility model.",
            "is_default": False,
            "cost_per_m_input": 3.00,
            "cost_per_m_output": 15.00,
            "cost_per_m_cache_write": 3.75,
            "cost_per_m_cache_read": 0.30,
        },
    ]

    # Budget defaults
    DEFAULT_MONTHLY_BUDGET = float(os.getenv("DEFAULT_MONTHLY_BUDGET", "5.00"))
    BUDGET_WARNING_PCT = 0.80   # 80%: Warning banner shown
    BUDGET_THROTTLE_PCT = 0.90  # 90%: Auto switch to cheapest model
    BUDGET_BLOCK_PCT = 1.00     # 100%: Block new requests

    # Multi-Agent Provider Catalog (single source of truth for router, adapters, and UI)
    PROVIDER_CATALOG = {
        "claude": {
            "id": "claude",
            "name": "Anthropic Claude",
            "short_name": "Claude",
            "badge_color": "#d97706",
            "default_model": "claude-sonnet-4-5-20250929",
            "models": ["claude-sonnet-4-5-20250929", "claude-haiku-4-5-20251001", "claude-sonnet-4-20250514", "claude-3-5-sonnet-20241022"],
            "base_url": "",
            "strengths": "Coding, debugging, architecture, deep reasoning",
            "is_free_tier": False,
        },
        "gemini": {
            "id": "gemini",
            "name": "Google Gemini",
            "short_name": "Gemini",
            "badge_color": "#2563eb",
            "default_model": "gemini-2.5-flash",
            "models": ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"],
            "base_url": "https://generativelanguage.googleapis.com/v1beta",
            "strengths": "Live web browsing (Google Search), long docs, vision",
            "is_free_tier": True,
        },
        "openai": {
            "id": "openai",
            "name": "OpenAI ChatGPT",
            "short_name": "ChatGPT",
            "badge_color": "#10a37f",
            "default_model": "gpt-4o-mini",
            "models": ["gpt-4o-mini", "gpt-4o", "o3-mini"],
            "base_url": "https://api.openai.com/v1",
            "strengths": "General writing, everyday Q&A, explanations",
            "is_free_tier": False,
        },
        "grok": {
            "id": "grok",
            "name": "xAI Grok",
            "short_name": "Grok",
            "badge_color": "#64748b",
            "default_model": "grok-3-mini",
            "models": ["grok-3-mini", "grok-3"],
            "base_url": "https://api.x.ai/v1",
            "strengths": "Real-time trends, news, social context, brainstorming",
            "is_free_tier": False,
        },
        "groq": {
            "id": "groq",
            "name": "Groq Cloud",
            "short_name": "Groq",
            "badge_color": "#9333ea",
            "default_model": "openai/gpt-oss-120b",
            "models": ["openai/gpt-oss-120b", "qwen/qwen3-32b", "openai/gpt-oss-20b"],
            "base_url": "https://api.groq.com/openai/v1",
            "strengths": "Ultra-fast free Q&A, summaries, quick writing",
            "is_free_tier": True,
        },
        "openrouter": {
            "id": "openrouter",
            "name": "OpenRouter",
            "short_name": "OpenRouter",
            "badge_color": "#0891b2",
            "default_model": "deepseek/deepseek-r1:free",
            "models": ["deepseek/deepseek-r1:free", "meta-llama/llama-3.3-70b-instruct:free", "qwen/qwen-2.5-coder-32b-instruct:free"],
            "base_url": "https://openrouter.ai/api/v1",
            "strengths": "Unified free/paid cloud router for open & frontier models",
            "is_free_tier": True,
        },
    }

    DEFAULT_ROUTING_RULES = {
        "coding": ["claude", "groq", "openrouter", "openai", "gemini", "grok"],
        "browsing": ["gemini", "grok", "openai", "openrouter", "groq", "claude"],
        "realtime_social": ["grok", "gemini", "openai", "openrouter", "groq", "claude"],
        "general": ["groq", "gemini", "openai", "openrouter", "grok", "claude"],
        "vision_docs": ["gemini", "claude", "openai", "grok", "openrouter"],
    }

    MODEL_USE_CASES = {
        "claude-sonnet-4-5-20250929": "Coding, Debugging & Complex Reasoning",
        "claude-haiku-4-5-20251001": "Fast Code Edits & Quick Q&A",
        "claude-sonnet-4-20250514": "Balanced Coding & Technical Docs",
        "claude-3-5-sonnet-20241022": "Code Review, Writing & Docs",
        "gemini-2.5-flash": "Web Browsing, Search & Long Docs",
        "gemini-2.5-pro": "Deep Reasoning, Research & Vision",
        "gemini-2.0-flash": "Fast Search & Summarization",
        "gpt-4o-mini": "Everyday Q&A & Fast Writing",
        "gpt-4o": "Writing, Analysis & Documentation",
        "o3-mini": "Deep Reasoning & Logic",
        "grok-3-mini": "Real-Time Trends & Fast Q&A",
        "grok-3": "Live News, Trends & Reasoning",
        "openai/gpt-oss-120b": "Ultra-Fast Free Q&A & Reasoning",
        "qwen/qwen3-32b": "Fast Q&A, Math & Coding Help",
        "openai/gpt-oss-20b": "Instant Lightweight Q&A",
        "deepseek/deepseek-r1:free": "Deep Step-by-Step Reasoning",
        "meta-llama/llama-3.3-70b-instruct:free": "General Q&A & Documentation",
        "qwen/qwen-2.5-coder-32b-instruct:free": "Coding & Script Generation",
    }

    @classmethod
    def validate_startup(cls, strict: bool = False):
        """Validate critical security & persistence configuration at startup."""
        errors = []
        if not cls.SECRET_KEY or len(cls.SECRET_KEY) < 32 or str(cls.SECRET_KEY).startswith("replace_with"):
            errors.append("FLASK_SECRET_KEY / .secret_key must be configured (>= 32 chars, non-placeholder).")
        if cls.PUBLIC_MODE:
            if not cls.ALLOWED_HOSTS:
                errors.append("ALLOWED_HOSTS must be configured when PUBLIC_MODE=true.")
            if IS_VERCEL and cls.DB_BACKEND != "postgres":
                errors.append("DATABASE_URL (PostgreSQL) is required when PUBLIC_MODE=true on Vercel.")
            if IS_VERCEL and not (os.getenv("VAULT_MASTER_KEY") or "").strip():
                errors.append("VAULT_MASTER_KEY must be set on serverless hosts when PUBLIC_MODE=true.")
            has_auth = bool(
                (cls.AUTH0_DOMAIN and cls.AUTH0_CLIENT_ID and cls.AUTH0_CLIENT_SECRET)
                or (cls.GOOGLE_CLIENT_ID and cls.GOOGLE_CLIENT_SECRET)
                or os.getenv("ALLOW_PUBLIC_LOCAL_AUTH", "true").lower() == "true"
            )
            if not has_auth:
                errors.append("At least one authentication method must be enabled in PUBLIC_MODE.")
        if strict and errors:
            raise RuntimeError("Startup configuration validation failed: " + "; ".join(errors))
        return errors
