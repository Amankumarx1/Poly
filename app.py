import base64
from datetime import timedelta
import io
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import sys
from typing import Any, Dict
import zipfile
import requests
from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.utils import secure_filename

from poly import ai_router, chrome_launcher, db, provider_clients, security
from poly.auth import admin_required, auth_bp, get_current_user, init_oauth, is_admin_user, login_required
from poly.claude_client import claude_manager
from poly.config import Config

# Setup production logging with rotation (falls back cleanly to stdout on read-only serverless)
log_formatter = logging.Formatter("%(asctime)s [%(levelname)s] [%(name)s]: %(message)s")
_log_filter = security.SecretRedactingFilter()

file_handler = None
try:
    os.makedirs(Config.LOG_DIR, exist_ok=True)
    file_handler = RotatingFileHandler(
        Config.LOG_FILE,
        maxBytes=Config.LOG_MAX_BYTES,
        backupCount=Config.LOG_BACKUP_COUNT,
        encoding="utf-8",
    )
    file_handler.setFormatter(log_formatter)
    file_handler.setLevel(logging.INFO)
    file_handler.addFilter(_log_filter)
except OSError:
    file_handler = None

console_handler = logging.StreamHandler(sys.stdout)
console_handler.setFormatter(log_formatter)
console_handler.setLevel(logging.INFO)
console_handler.addFilter(_log_filter)

root_logger = logging.getLogger()
root_logger.setLevel(logging.INFO)
if file_handler and not any(isinstance(h, RotatingFileHandler) for h in root_logger.handlers):
    root_logger.addHandler(file_handler)
if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, RotatingFileHandler) for h in root_logger.handlers):
    root_logger.addHandler(console_handler)
security.suppress_crash_dumps()

logger = logging.getLogger("claude_chat")

_has_oauth = bool(
    (Config.GOOGLE_CLIENT_ID and Config.GOOGLE_CLIENT_SECRET)
    or (Config.AUTH0_DOMAIN and Config.AUTH0_CLIENT_ID and Config.AUTH0_CLIENT_SECRET)
)
app = Flask(__name__)
app.config.update(
    SECRET_KEY=Config.SECRET_KEY,
    MAX_CONTENT_LENGTH=Config.MAX_CONTENT_LENGTH,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax" if _has_oauth else "Strict",
    SESSION_COOKIE_SECURE=bool(Config.SESSION_COOKIE_SECURE or Config.FORCE_HTTPS or os.getenv("FORCE_HTTPS") == "true"),
    PERMANENT_SESSION_LIFETIME=timedelta(days=Config.SESSION_LIFETIME_DAYS),
    SEND_FILE_MAX_AGE_DEFAULT=43200,
)

if Config.TRUST_PROXY_HEADERS:
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)


class _SubpathProxyMiddleware:
    """Mount Poly cleanly under /poly when proxied from a portfolio domain via /__poly_subpath."""

    def __init__(self, wsgi_app, mount_prefix: str = "/poly", marker: str = "/__poly_subpath"):
        self.wsgi_app = wsgi_app
        self.mount_prefix = mount_prefix
        self.marker = marker

    def __call__(self, environ, start_response):
        environ.pop("HTTP_X_POLY_SUBPATH", None)
        environ.pop("poly.is_subpath", None)
        path = environ.get("PATH_INFO", "") or "/"
        if path == self.marker or path.startswith(self.marker + "/"):
            remainder = path[len(self.marker):] or "/"
            environ["PATH_INFO"] = remainder
            environ["SCRIPT_NAME"] = self.mount_prefix
            environ["poly.is_subpath"] = True
        return self.wsgi_app(environ, start_response)


app.wsgi_app = _SubpathProxyMiddleware(app.wsgi_app)

init_oauth(app)
security.init_limiter(app)   # attach rate limiter
db.init_db()
app.register_blueprint(auth_bp)


# ==========================================
# Security Headers & Custom Error Handlers
# ==========================================

@app.before_request
def enforce_csrf_and_origin_guards():
    """
    Enforce anti-DNS-rebinding Host checks and CSRF validation on all state-mutating /api/* endpoints.
    Extension bridge (/api/extension/register) enforces loopback IP + extension Origin/Sec-Fetch checks.
    """
    if not security.is_allowed_request_host(request.host, is_public=Config.PUBLIC_MODE):
        logger.warning("Blocked untrusted Host header '%s' from %s", request.host, request.remote_addr)
        security.log_security_audit("host_blocked", detail=f"host={str(request.host)[:120]}")
        return jsonify({"error": "Untrusted Host header."}), 403

    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    if request.path == "/api/extension/register":
        return None

    # Block explicit cross-site Fetch metadata on mutating routes
    sec_fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        logger.warning("Blocked cross-site Sec-Fetch-Site on %s %s", request.method, request.path)
        security.log_security_audit("origin_blocked", detail=f"{request.method} {request.path} sec_fetch=cross-site")
        return jsonify({"error": "Cross-site request rejected."}), 403

    # Enforce Origin / Referer exact scheme + host + port verification on mutating browser requests
    expected_scheme = (request.scheme or "http").lower()
    expected_host = (request.host or "").lower()
    req_origin = (request.headers.get("Origin") or "").strip()
    if req_origin:
        if req_origin.lower() == "null":
            # Chromium/Edge may emit Origin: null on same-origin form POSTs (e.g. under strict privacy/no-referrer headers).
            # /auth/dev-login validates session-bound HMAC _csrf_token and loopback/PIN auth; still block cross-site and /api/* calls.
            if request.path in ("/auth/dev-login", "/auth/login", "/auth/register") and not request.is_json and sec_fetch_site in ("", "same-origin", "none"):
                return None
            logger.warning("Blocked 'null' Origin mutating request Host=%s", request.host)
            security.log_security_audit("origin_blocked", detail=f"{request.method} {request.path} origin=null")
            return jsonify({"error": "Cross-origin 'null' origin rejected."}), 403
        from urllib.parse import urlparse as _up
        parsed_o = _up(req_origin)
        o_host = (parsed_o.netloc or "").lower()
        is_trusted_subpath_origin = (
            bool(request.environ.get("poly.is_subpath"))
            and parsed_o.scheme.lower() == "https"
            and o_host in Config.TRUSTED_PROXY_ORIGINS
        )
        if not is_trusted_subpath_origin and (parsed_o.scheme.lower() != expected_scheme or o_host != expected_host):
            logger.warning("Blocked cross-origin mutating request Origin=%s Host=%s", req_origin, request.host)
            security.log_security_audit("origin_blocked", detail=f"{request.method} {request.path} origin={req_origin}")
            return jsonify({"error": "Cross-origin request rejected."}), 403
    else:
        req_ref = (request.headers.get("Referer") or "").strip()
        if req_ref:
            from urllib.parse import urlparse as _up
            parsed_r = _up(req_ref)
            r_host = (parsed_r.netloc or "").lower()
            is_trusted_subpath_ref = (
                bool(request.environ.get("poly.is_subpath"))
                and (not parsed_r.scheme or parsed_r.scheme.lower() == "https")
                and r_host in Config.TRUSTED_PROXY_ORIGINS
            )
            if not is_trusted_subpath_ref and (
                (parsed_r.scheme and parsed_r.scheme.lower() != expected_scheme)
                or (r_host and r_host != expected_host)
            ):
                logger.warning("Blocked cross-referer mutating request Referer=%s Host=%s", req_ref, request.host)
                return jsonify({"error": "Cross-origin referer rejected."}), 403

    if request.path.startswith("/api/"):
        if not security.validate_csrf_token():
            logger.warning(
                "CSRF validation blocked %s %s from %s",
                request.method,
                request.path,
                security.get_client_ip(),
            )
            security.log_security_audit("csrf_blocked", detail=f"{request.method} {request.path}")
            return jsonify({"error": "Invalid or missing CSRF token. Refresh the page and retry."}), 403
    return None


@app.after_request
def apply_security_headers(response: Response) -> Response:
    """Applies OWASP-recommended security headers to every HTTP response."""
    is_embed_settings = request.path == "/settings" and request.args.get("embed") == "1"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN" if is_embed_settings else "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers["Cross-Origin-Embedder-Policy"] = "credentialless"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    response.headers["Content-Security-Policy"] = security.build_csp(
        nonce=security.get_csp_nonce(),
        strict_scripts=True,
        allow_same_origin_frame=is_embed_settings,
    )
    if not request.path.startswith("/static/"):
        response.headers.setdefault("Cache-Control", "no-store, private")
    # Remove server fingerprint header
    response.headers.pop("Server", None)
    if request.is_secure or Config.FORCE_HTTPS:
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    return response


@app.errorhandler(400)
def bad_request_error(e):
    if request.is_json or request.path.startswith("/api/"):
        return jsonify({"error": "Invalid JSON or request parameters."}), 400
    return render_template(
        "error.html",
        error_code=400,
        error_title="Bad Request",
        error_message="The request could not be processed due to invalid syntax or parameters."
    ), 400


@app.errorhandler(405)
def method_not_allowed_error(e):
    if request.is_json or request.path.startswith("/api/"):
        return jsonify({"error": "Method not allowed."}), 405
    return render_template(
        "error.html",
        error_code=405,
        error_title="Method Not Allowed",
        error_message="This HTTP method is not supported for the requested endpoint."
    ), 405


@app.errorhandler(403)
def forbidden_error(e):
    if request.is_json or request.path.startswith("/api/"):
        return jsonify({"error": "Forbidden", "message": "You do not have permission to access this resource."}), 403
    return render_template(
        "error.html",
        error_code=403,
        error_title="Access Denied",
        error_message="You are not authorized to view or perform this action."
    ), 403


@app.errorhandler(404)
def not_found_error(e):
    if request.is_json or request.path.startswith("/api/"):
        return jsonify({"error": "Resource not found"}), 404
    return render_template(
        "error.html",
        error_code=404,
        error_title="Page Not Found",
        error_message="The conversation or page you requested does not exist or has been deleted."
    ), 404


@app.errorhandler(413)
def request_entity_too_large(e):
    if request.is_json or request.path.startswith("/api/"):
        return jsonify({"error": "File size exceeds the 32 MB limit."}), 413
    return render_template(
        "error.html",
        error_code=413,
        error_title="File Too Large",
        error_message="The uploaded file exceeds the 32 MB maximum size limit."
    ), 413


@app.errorhandler(500)
def internal_server_error(e):
    logger.exception("Internal Server Error on %s: %s", request.path, e)
    if request.is_json or request.path.startswith("/api/"):
        return jsonify({"error": "An internal server error occurred. Please try again."}), 500
    return render_template(
        "error.html",
        error_code=500,
        error_title="Internal Server Error",
        error_message="An unexpected server error occurred. Our logging system has recorded the incident."
    ), 500


@app.context_processor
def inject_global_template_vars() -> Dict[str, Any]:
    user = get_current_user()
    is_admin = is_admin_user(user) if user else False
    budget_info = db.check_budget_status() if (user and is_admin) else None
    pricing_map = db.get_model_pricing_dict()
    user_email_clean = (user.get("email") or "").strip().lower() if user else ""
    raw_all_accounts = (
        db.list_accounts(
            owner_email=user_email_clean,
            include_shared=(is_admin or Config.ALLOW_SHARED_POOL_FOR_USERS),
        )
        if user
        else []
    )
    safe_accounts = [{k: v for k, v in a.items() if k not in ("api_key", "cf_cookies")} for a in raw_all_accounts]
    window_5h = db.summarize_window_5h(safe_accounts) if user else {"total_tokens": 0, "input_tokens": 0, "output_tokens": 0, "requests": 0, "refresh_text": "Ready", "refresh_secs": 0, "reset_epoch": 0, "elapsed_pct": 0.0}
    active_providers = sorted({a.get("provider", "claude") for a in raw_all_accounts if a.get("is_active")})
    expose_local_browsers = bool(user and is_admin and not Config.PUBLIC_MODE)
    installed_browsers = chrome_launcher.list_installed_browsers() if expose_local_browsers else []
    chrome_profiles = (
        next((b["profiles"] for b in installed_browsers if b["id"] == "chrome"), None)
        or (installed_browsers[0]["profiles"] if installed_browsers else [])
    )
    chrome_available = bool(installed_browsers) if expose_local_browsers else False
    return {
        "current_user": user,
        "is_admin": is_admin,
        "is_postgres": db.is_postgres(),
        "public_mode": Config.PUBLIC_MODE,
        "allow_user_byok": Config.ALLOW_USER_BYOK,
        "allow_shared_pool_for_users": Config.ALLOW_SHARED_POOL_FOR_USERS,
        "csrf_token": security.generate_csrf_token(),
        "csp_nonce": security.get_csp_nonce(),
        "vendor_sri": security.VENDOR_SRI,
        "budget_info": budget_info,
        "window_5h": window_5h,
        "available_models": list(pricing_map.values()),
        "accounts": safe_accounts,
        "active_account_count": len([a for a in raw_all_accounts if a["is_active"]]),
        "api_configured": claude_manager.is_configured(user_email=user["email"] if user else None),
        "installed_browsers": installed_browsers,
        "chrome_profiles": chrome_profiles,
        "chrome_available": chrome_available,
        "provider_catalog": Config.PROVIDER_CATALOG,
        "model_use_cases": Config.MODEL_USE_CASES,
        "active_providers": active_providers,
        "routing_rules": (
            db.get_routing_rules()
            if (user and is_admin)
            else (db.get_user_preferences(user["email"]).get("routing_rules", Config.DEFAULT_ROUTING_RULES) if user else Config.DEFAULT_ROUTING_RULES)
        ),
        "user_projects": db.list_projects(user["email"]) if user else [],
        "conversations": db.list_conversations(user["email"]) if user else [],
    }


# ==========================================
# Core View Routes
# ==========================================

@app.route("/")
def index():
    if get_current_user():
        return redirect(url_for("chat_view"))
    return render_template(
        "landing.html",
        auth0_configured=bool(Config.AUTH0_DOMAIN and Config.AUTH0_CLIENT_ID and Config.AUTH0_CLIENT_SECRET),
        google_configured=bool(Config.GOOGLE_CLIENT_ID and Config.GOOGLE_CLIENT_SECRET),
    )


@app.route("/chat")
@login_required
def chat_view():
    user = get_current_user()
    user_email = user["email"]
    
    active_conv_id = request.args.get("c")
    req_project_id = (request.args.get("project") or request.args.get("project_id") or "").strip()
    conversations = db.list_conversations(user_email)

    active_conv = None
    messages = []

    if active_conv_id:
        active_conv = db.get_conversation(active_conv_id, user_email)
        if not active_conv:
            active_conv_id = ""

    if active_conv:
        messages = db.get_messages(active_conv["id"])

    pricing_map = db.get_model_pricing_dict()
    fallback_chain = db.get_fallback_chain()
    accounts = [
        {k: v for k, v in a.items() if k not in ("api_key", "cf_cookies")}
        for a in (
            db.list_accounts()
            if is_admin_user(user)
            else db.list_accounts(owner_email=user_email, include_shared=Config.ALLOW_SHARED_POOL_FOR_USERS)
        )
    ]
    active_project_id = (active_conv.get("project_id") if active_conv else req_project_id) or ""
    active_project = db.get_project(active_project_id, user_email) if active_project_id else None

    return render_template(
        "chat.html",
        conversations=conversations,
        active_conv=active_conv,
        active_conv_id=active_conv_id or "",
        active_project_id=active_project_id,
        active_project=active_project,
        messages=messages,
        models=pricing_map,
        fallback_chain=fallback_chain,
        accounts=accounts,
    )


def _probe_gateway_status() -> dict:
    """Check whether the companion Custom AI Gateway (:8787) is reachable (never exposes raw key)."""
    gateway_url = (Config.GATEWAY_URL or "http://127.0.0.1:8787").rstrip("/")
    active_key = db.get_active_gateway_key()
    masked_key = f"{active_key[:6]}...{active_key[-4:]}" if len(active_key) > 14 else "***"
    info = {
        "online": False,
        "url": gateway_url,
        "port": Config.GATEWAY_PORT,
        "masked_key": masked_key,
        "active_claude_accounts": 0,
        "active_providers": [],
        "recent_logs": db.get_recent_gateway_requests(limit=12),
    }
    try:
        r = requests.get(f"{gateway_url}/health", timeout=2)
        if r.status_code == 200:
            payload = r.json() or {}
            info["online"] = payload.get("status") == "ok"
            info["active_claude_accounts"] = payload.get("active_claude_accounts", 0)
            info["active_providers"] = payload.get("active_providers", [])
    except Exception:
        pass
    return info


@app.route("/settings")
@login_required
def settings_view():
    user = get_current_user()
    admin = is_admin_user(user)
    try:
        if admin:
            claude_manager.sync_all_claude_5h_windows(max_age_secs=90)
        else:
            claude_manager.sync_all_claude_5h_windows(max_age_secs=90, owner_email=user["email"], include_shared=False)
    except Exception:
        pass
    settings = db.get_all_settings() if admin else db.get_user_preferences(user["email"])
    for secret_k in list(settings.keys()):
        if secret_k in ("gateway_api_key", "app_access_pin_hash", "ext_pairing_token", "session_epoch") or secret_k.startswith(("user_epoch:", "user_ext_token:", "user_prefs:")):
            settings.pop(secret_k, None)
    budget_info = db.check_budget_status() if admin else None
    pricing_map = db.get_model_pricing_dict()
    fallback_chain = db.get_fallback_chain()
    accounts = [
        {k: v for k, v in a.items() if k not in ("api_key", "cf_cookies")}
        for a in (
            db.list_accounts()
            if admin
            else db.list_accounts(owner_email=user["email"], include_shared=False)
        )
    ]
    gateway_info = _probe_gateway_status() if admin else {"online": False, "url": "", "port": 0, "masked_key": "", "active_claude_accounts": 0, "active_providers": [], "recent_logs": []}
    stats = db.get_dashboard_stats(user_email=None if admin else user["email"])
    db_user = db.get_user_by_email(user["email"]) or {
        "email": user["email"],
        "name": user.get("name", ""),
        "auth_provider": session.get("_auth_provider", "local"),
        "has_password": 0,
    }
    db_users = db.list_users() if admin else []
    db_status = {
        "backend": "PostgreSQL" if db.is_postgres() else "SQLite",
        "is_postgres": db.is_postgres(),
        "persistent": db.is_postgres() or not Config.IS_VERCEL,
        "user_count": len(db_users) if admin else 0,
    }

    return render_template(
        "settings.html",
        settings=settings,
        budget_info=budget_info,
        models=pricing_map,
        fallback_chain=fallback_chain,
        accounts=accounts,
        gateway_info=gateway_info,
        gateway_clients=db.list_gateway_clients() if admin else [],
        stats=stats,
        pin_enabled=db.has_app_pin() if admin else False,
        db_user=db_user,
        db_users=db_users,
        db_status=db_status,
        embed_mode=(request.args.get("embed") == "1"),
        extension_dir="chrome-extension/",
    )


@app.route("/projects")
@login_required
def projects_view():
    user = get_current_user()
    return render_template("projects.html", projects=db.list_projects(user["email"]))


@app.route("/prompts")
@login_required
def prompts_view():
    user = get_current_user()
    return render_template("prompts.html", prompts=db.list_prompt_templates(user["email"]))


@app.route("/knowledge")
@login_required
def knowledge_view():
    user = get_current_user()
    docs = db.list_knowledge_docs(user["email"])
    return render_template("knowledge.html", docs=docs, projects=db.list_projects(user["email"]))


@app.route("/dashboard")
@login_required
def dashboard_view():
    user = get_current_user()
    admin = is_admin_user(user)
    try:
        if admin:
            claude_manager.sync_all_claude_5h_windows(max_age_secs=90)
        else:
            claude_manager.sync_all_claude_5h_windows(max_age_secs=90, owner_email=user["email"], include_shared=False)
    except Exception:
        pass
    stats = db.get_dashboard_stats(user_email=None if admin else user["email"])
    return render_template("dashboard.html", stats=stats)


# ==========================================
# API: Accounts Management (4 Chrome Profiles)
# ==========================================

@app.route("/api/accounts", methods=["GET"])
@admin_required
def api_list_accounts():
    accounts = [{k: v for k, v in a.items() if k not in ("api_key", "cf_cookies")} for a in db.list_accounts()]
    return jsonify({"accounts": accounts})


@app.route("/api/accounts/sync-5h", methods=["POST"])
@admin_required
@security.limiter.limit("20 per minute")
def api_sync_accounts_5h():
    """Force-refresh live 5-hour session timing and model token activity from claude.ai."""
    synced_count = claude_manager.sync_all_claude_5h_windows(max_age_secs=0)
    accounts = [{k: v for k, v in a.items() if k not in ("api_key", "cf_cookies")} for a in db.list_accounts()]
    return jsonify({
        "success": True,
        "synced_count": synced_count,
        "accounts": accounts,
        "window_5h": db.summarize_window_5h(accounts),
    })


def _get_json_dict(allow_empty: bool = False) -> tuple[dict | None, tuple | None]:
    raw = request.get_json(silent=True)
    if raw is None:
        return ({}, None) if allow_empty else (None, (jsonify({"error": "Invalid JSON object payload."}), 400))
    if not isinstance(raw, dict):
        return None, (jsonify({"error": "Invalid JSON object payload."}), 400)
    return raw, None


def _parse_and_validate_new_account(data: dict) -> tuple[dict | None, tuple | None]:
    """Validate and sanitize new AI account / BYOK credential payload."""
    name = security.sanitise_text((data.get("name") or "").strip(), 100)
    api_key = (data.get("api_key") or "").strip()
    try:
        budget = float(data.get("monthly_budget", 5.0))
    except (TypeError, ValueError):
        return None, (jsonify({"error": "Invalid monthly_budget value."}), 400)
    provider = security.sanitise_text((data.get("provider") or "claude").strip().lower(), 30)
    if provider not in Config.PROVIDER_CATALOG:
        return None, (jsonify({"error": f"Unsupported provider '{provider}'."}), 400)
    default_model = security.sanitise_text((data.get("default_model") or "").strip(), 100)
    base_url = (data.get("base_url") or "").strip()
    role_tags = security.sanitise_text((data.get("role_tags") or "").strip(), 200)

    if not name or not api_key:
        return None, (jsonify({"error": "Account name and API key are required."}), 400)

    ok_url, url_err = security.validate_provider_base_url(base_url)
    if not ok_url:
        return None, (jsonify({"error": url_err}), 400)

    if not (0.0 <= budget <= 1000.0):
        return None, (jsonify({"error": "Monthly budget must be between $0 and $1000."}), 400)

    return {
        "name": name,
        "api_key": api_key,
        "monthly_budget": budget,
        "provider": provider,
        "default_model": default_model,
        "base_url": base_url,
        "role_tags": role_tags,
    }, None


def _parse_and_validate_account_patch(data: dict) -> tuple[dict | None, tuple | None]:
    """Validate and sanitize partial AI account / BYOK update payload."""
    clean_provider = None
    if data.get("provider") is not None:
        clean_provider = security.sanitise_text(str(data["provider"]).strip().lower(), 30)
        if clean_provider not in Config.PROVIDER_CATALOG:
            return None, (jsonify({"error": f"Unsupported provider '{clean_provider}'."}), 400)

    clean_base_url = None
    if "base_url" in data and data["base_url"] is not None:
        clean_base_url = str(data["base_url"]).strip()
        ok_url, url_err = security.validate_provider_base_url(clean_base_url)
        if not ok_url:
            return None, (jsonify({"error": url_err}), 400)

    clean_budget = None
    if "monthly_budget" in data and data["monthly_budget"] is not None:
        try:
            clean_budget = float(data["monthly_budget"])
        except (TypeError, ValueError):
            return None, (jsonify({"error": "Invalid monthly_budget value."}), 400)
        if not (0.0 <= clean_budget <= 1000.0):
            return None, (jsonify({"error": "Monthly budget must be between $0 and $1000."}), 400)

    return {
        "name": security.sanitise_text(data["name"], 100) if data.get("name") is not None else None,
        "api_key": str(data["api_key"]).strip() if data.get("api_key") is not None else None,
        "monthly_budget": clean_budget,
        "is_active": data.get("is_active"),
        "provider": clean_provider,
        "default_model": security.sanitise_text(data["default_model"], 100) if data.get("default_model") is not None else None,
        "base_url": clean_base_url,
        "role_tags": security.sanitise_text(data["role_tags"], 200) if data.get("role_tags") is not None else None,
    }, None


@app.route("/api/accounts", methods=["POST"])
@admin_required
@security.limiter.limit("30 per minute")
def api_add_account():
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    parsed, err = _parse_and_validate_new_account(data)
    if err:
        return err
    acc_id = db.add_account(**parsed)
    return jsonify({"success": True, "account_id": acc_id}), 201


@app.route("/api/accounts/<account_id>", methods=["PATCH"])
@admin_required
def api_update_account(account_id: str):
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    parsed, err = _parse_and_validate_account_patch(data)
    if err:
        return err
    success = db.update_account(account_id=account_id, **parsed)
    return jsonify({"success": success})


@app.route("/api/accounts/<account_id>/test", methods=["POST"])
@admin_required
def api_test_existing_account(account_id: str):
    acc = db.get_account(account_id)
    if not acc:
        return jsonify({"ok": False, "message": "Account not found."}), 404
    ok, msg = provider_clients.test_provider_connection(
        provider=acc.get("provider") or "claude",
        api_key=acc["api_key"],
        model=acc.get("default_model") or "",
        base_url=acc.get("base_url") or "",
    )
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)


def _run_accounts_test_all(accounts: list[dict]) -> list[dict]:
    results = []
    for acc in accounts:
        if not acc.get("is_active"):
            continue
        ok, msg = provider_clients.test_provider_connection(
            provider=acc.get("provider") or "claude",
            api_key=acc["api_key"],
            model=acc.get("default_model") or "",
            base_url=acc.get("base_url") or "",
        )
        results.append({
            "id": acc["id"],
            "name": acc["name"],
            "provider": acc.get("provider") or "claude",
            "ok": ok,
            "message": msg,
            "exhausted_remaining": acc.get("exhausted_remaining") or "",
        })
    return results


@app.route("/api/accounts/test-all", methods=["POST"])
@admin_required
def api_test_all_accounts():
    """Run live pre-flight connection probes across all active pooled accounts."""
    return jsonify({"results": _run_accounts_test_all(db.list_accounts())})


@app.route("/api/providers/test", methods=["POST"])
@admin_required
@security.limiter.limit("20 per minute")
def api_test_provider_credentials():
    data, jerr = _get_json_dict()
    if jerr:
        return jsonify({"ok": False, "message": "Invalid JSON object payload."}), 400
    provider = (data.get("provider") or "claude").strip().lower()
    api_key = (data.get("api_key") or "").strip()
    model = (data.get("model") or "").strip()
    base_url = (data.get("base_url") or "").strip()
    if not api_key:
        return jsonify({"ok": False, "message": "API key is required to test."}), 400
    ok_url, url_err = security.validate_provider_base_url(base_url)
    if not ok_url:
        return jsonify({"ok": False, "message": url_err}), 400
    ok, msg = provider_clients.test_provider_connection(provider=provider, api_key=api_key, model=model, base_url=base_url)
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)


@app.route("/api/accounts/<account_id>", methods=["DELETE"])
@admin_required
def api_delete_account(account_id: str):
    success = db.delete_account(account_id)
    return jsonify({"success": success})


# ==========================================
# API: User BYOK Accounts (Per-User Scoped)
# ==========================================

@app.route("/api/user/accounts", methods=["GET"])
@login_required
def api_list_user_accounts():
    user = get_current_user()
    if not Config.ALLOW_USER_BYOK:
        return jsonify({"accounts": [], "byok_enabled": False})
    user_email = user["email"].strip().lower()
    accounts = [
        {k: v for k, v in a.items() if k not in ("api_key", "cf_cookies")}
        for a in db.list_accounts(owner_email=user_email, include_shared=False)
    ]
    return jsonify({"accounts": accounts, "byok_enabled": True})


@app.route("/api/user/accounts", methods=["POST"])
@login_required
@security.limiter.limit("30 per minute")
def api_add_user_account():
    if not Config.ALLOW_USER_BYOK:
        return jsonify({"error": "Personal API keys (BYOK) are disabled on this workspace."}), 403
    user = get_current_user()
    user_email = user["email"].strip().lower()
    existing = db.list_accounts(owner_email=user_email, include_shared=False)
    if len(existing) >= 20:
        return jsonify({"error": "Personal key limit reached (max 20 per user)."}), 400
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    parsed, err = _parse_and_validate_new_account(data)
    if err:
        return err
    acc_id = db.add_account(owner_email=user_email, **parsed)
    return jsonify({"success": True, "account_id": acc_id}), 201


@app.route("/api/user/accounts/<account_id>", methods=["PATCH"])
@login_required
def api_update_user_account(account_id: str):
    if not Config.ALLOW_USER_BYOK:
        return jsonify({"error": "Personal API keys (BYOK) are disabled on this workspace."}), 403
    user = get_current_user()
    acc = db.get_account(account_id)
    if not acc or acc.get("owner_email") != user["email"].strip().lower():
        return jsonify({"error": "Account not found."}), 404
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    parsed, err = _parse_and_validate_account_patch(data)
    if err:
        return err
    success = db.update_account(account_id=account_id, **parsed)
    return jsonify({"success": success})


@app.route("/api/user/accounts/<account_id>/test", methods=["POST"])
@login_required
@security.limiter.limit("20 per minute")
def api_test_user_account(account_id: str):
    user = get_current_user()
    acc = db.get_account(account_id)
    if not acc or acc.get("owner_email") != user["email"].strip().lower():
        return jsonify({"ok": False, "message": "Account not found."}), 404
    ok, msg = provider_clients.test_provider_connection(
        provider=acc.get("provider") or "claude",
        api_key=acc["api_key"],
        model=acc.get("default_model") or "",
        base_url=acc.get("base_url") or "",
    )
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)


@app.route("/api/user/accounts/test-all", methods=["POST"])
@login_required
@security.limiter.limit("10 per minute")
def api_test_all_user_accounts():
    """Run live pre-flight connection probes across the signed-in user's own active keys."""
    user = get_current_user()
    user_email = user["email"].strip().lower()
    accounts = db.list_accounts(owner_email=user_email, include_shared=False)
    return jsonify({"results": _run_accounts_test_all(accounts)})


@app.route("/api/user/accounts/sync-5h", methods=["POST"])
@login_required
@security.limiter.limit("20 per minute")
def api_sync_user_accounts_5h():
    """Force-refresh live 5-hour timing and token activity for the signed-in user's own Claude accounts."""
    user = get_current_user()
    user_email = user["email"].strip().lower()
    synced_count = claude_manager.sync_all_claude_5h_windows(max_age_secs=0, owner_email=user_email, include_shared=False)
    accounts = [
        {k: v for k, v in a.items() if k not in ("api_key", "cf_cookies")}
        for a in db.list_accounts(owner_email=user_email, include_shared=False)
    ]
    return jsonify({
        "success": True,
        "synced_count": synced_count,
        "accounts": accounts,
        "window_5h": db.summarize_window_5h(accounts),
    })


@app.route("/api/user/accounts/<account_id>", methods=["DELETE"])
@login_required
def api_delete_user_account(account_id: str):
    user = get_current_user()
    acc = db.get_account(account_id)
    if not acc or acc.get("owner_email") != user["email"].strip().lower():
        return jsonify({"error": "Account not found."}), 404
    success = db.delete_account(account_id)
    return jsonify({"success": success})


@app.route("/api/user/providers/test", methods=["POST"])
@login_required
@security.limiter.limit("20 per minute")
def api_test_user_provider_credentials():
    if not Config.ALLOW_USER_BYOK:
        return jsonify({"ok": False, "message": "Personal API keys (BYOK) are disabled."}), 403
    data, jerr = _get_json_dict()
    if jerr:
        return jsonify({"ok": False, "message": "Invalid JSON object payload."}), 400
    provider = (data.get("provider") or "claude").strip().lower()
    api_key = (data.get("api_key") or "").strip()
    model = (data.get("model") or "").strip()
    base_url = (data.get("base_url") or "").strip()
    if not api_key:
        return jsonify({"ok": False, "message": "API key is required to test."}), 400
    ok_url, url_err = security.validate_provider_base_url(base_url)
    if not ok_url:
        return jsonify({"ok": False, "message": url_err}), 400
    ok, msg = provider_clients.test_provider_connection(provider=provider, api_key=api_key, model=model, base_url=base_url)
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)


def _is_allowed_extension_origin(origin: str) -> bool:
    """Return True when the request Origin belongs to an unpacked/installed browser extension."""
    if not origin:
        return False
    allowed_ext_id = os.getenv("POLY_EXTENSION_ID", "").strip()
    if allowed_ext_id:
        return origin == f"chrome-extension://{allowed_ext_id}"
    return origin.startswith("chrome-extension://") or origin.startswith("moz-extension://")


def _resolve_extension_app_url() -> str:
    """Detect the external Poly workspace URL (supporting /poly subpath proxy and direct hosts)."""
    from urllib.parse import urlparse, urlunparse

    if bool(request.environ.get("poly.is_subpath")):
        for hdr in ("Origin", "Referer"):
            raw = (request.headers.get(hdr) or "").strip()
            if raw:
                parsed = urlparse(raw)
                host = (parsed.hostname or "").lower()
                if parsed.scheme in ("http", "https") and host and any(
                    host == o or host.endswith("." + o) for o in Config.TRUSTED_PROXY_ORIGINS
                ):
                    return f"{parsed.scheme}://{parsed.netloc}/poly"
        return "https://www.amankumarx1.xyz/poly"

    base = (request.host_url or "http://127.0.0.1:5000").rstrip("/") + (request.script_root or "").rstrip("/")
    parsed = urlparse(base)
    host = (parsed.hostname or "").lower()
    if (Config.FORCE_HTTPS or Config.IS_VERCEL) and host not in ("127.0.0.1", "localhost", "::1"):
        base = urlunparse(parsed._replace(scheme="https")).rstrip("/")
    return base


@app.route("/api/extension/download", methods=["GET"])
@login_required
@security.limiter.limit("20 per minute")
def api_download_extension():
    """Package the bundled chrome-extension directory into a live .zip download pre-pointed at this workspace."""
    ext_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chrome-extension")
    if not os.path.isdir(ext_dir):
        return jsonify({"error": "Chrome extension source directory not found."}), 404

    default_app_url = _resolve_extension_app_url()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root_dir, _, files in os.walk(ext_dir):
            for fname in sorted(files):
                if fname.startswith(".") or fname.endswith((".pyc", ".pyo")) or fname == "config.json":
                    continue
                full_path = os.path.join(root_dir, fname)
                rel_path = os.path.relpath(full_path, ext_dir)
                zf.write(full_path, rel_path)
        zf.writestr(
            "config.json",
            json.dumps({"default_app_url": default_app_url}, indent=2),
        )
    buf.seek(0)
    resp = send_file(
        buf,
        mimetype="application/zip",
        as_attachment=True,
        download_name="poly-chrome-extension.zip",
    )
    resp.headers["Cache-Control"] = "no-store, private"
    return resp


@app.route("/api/extension/register", methods=["POST", "OPTIONS"])
@security.limiter.limit("20 per minute")
def api_extension_register():
    """
    Receives profile/provider credentials from the Chrome Extension Bridge.
    On public/live hosts (e.g. Vercel / amankumarx1.xyz/poly), strictly requires a
    browser extension Origin AND a valid per-user or admin X-Poly-Ext-Token.
    """
    raw_remote = request.remote_addr or ""
    origin = (request.headers.get("Origin") or "").strip()
    sec_fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
    is_ext_origin = _is_allowed_extension_origin(origin)
    allow_origin = origin if is_ext_origin else "null"

    def _ext_json(payload: dict, status: int = 200):
        resp = jsonify(payload)
        resp.headers["Access-Control-Allow-Origin"] = allow_origin
        resp.headers["Vary"] = "Origin"
        if is_ext_origin:
            resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
        return resp, status

    if origin and not is_ext_origin:
        logger.warning("Blocked cross-origin extension registration from Origin=%s", origin)
        return jsonify({"error": "Cross-origin extension sync denied."}), 403
    if sec_fetch_site == "cross-site":
        logger.warning("Blocked cross-site Sec-Fetch-Site on extension sync")
        return jsonify({"error": "Cross-site extension sync denied."}), 403
    if (Config.PUBLIC_MODE or not security.is_loopback_ip(raw_remote)) and not is_ext_origin:
        logger.warning("Blocked remote non-extension sync in public/non-loopback mode from %s", raw_remote)
        return jsonify({"error": "Extension sync on live hosts requires the Poly browser extension."}), 403

    if request.method == "OPTIONS":
        resp = jsonify({"ok": True})
        resp.headers["Access-Control-Allow-Origin"] = allow_origin
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Poly-Ext-Token"
        resp.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
        resp.headers["Vary"] = "Origin"
        if is_ext_origin:
            resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
        return resp, 200

    client_ip = security.get_client_ip()
    ext_bf_bucket = f"ext_reg:{client_ip}"
    if security.is_login_blocked(ext_bf_bucket):
        return _ext_json({"error": "Too many failed extension sync attempts. Try again later."}, 429)

    ext_token = (request.headers.get("X-Poly-Ext-Token") or "").strip()
    ok_tok, token_owner = db.resolve_extension_token(ext_token)
    if not ok_tok:
        security.record_failed_login(ext_bf_bucket)
        logger.warning("Blocked extension sync without valid X-Poly-Ext-Token from %s", raw_remote)
        security.log_security_audit("ext_register_denied", detail="Missing or invalid X-Poly-Ext-Token")
        return _ext_json({"error": "Invalid or missing extension pairing token. Copy it from Settings -> Providers or Security."}, 403)
    security.clear_failed_logins(ext_bf_bucket)

    data, jerr = _get_json_dict()
    if jerr:
        return _ext_json({"error": "Invalid JSON object payload."}, 400)
    provider = (data.get("provider") or "claude").strip().lower()
    if provider not in Config.PROVIDER_CATALOG:
        return _ext_json({"error": f"Unsupported provider '{provider}'."}, 400)
    catalog_info = Config.PROVIDER_CATALOG[provider]

    name = security.sanitise_text((data.get("name") or "").strip(), 80) or ("Chrome Profile" if provider == "claude" else f"{catalog_info['short_name']} Key")
    key = (data.get("session_key") or data.get("api_key") or "").strip()
    default_model = security.sanitise_text((data.get("default_model") or catalog_info.get("default_model") or "").strip(), 100)
    raw_base_url = (data.get("base_url") or "").strip()
    if raw_base_url:
        ok_url, url_err = security.validate_provider_base_url(raw_base_url)
        if not ok_url:
            return _ext_json({"error": url_err}, 400)
    final_base_url = raw_base_url or (catalog_info.get("base_url") or "")

    try:
        budget = float(data.get("monthly_budget", 0.0))
    except (TypeError, ValueError):
        budget = 0.0
    if not (0.0 <= budget <= 1000.0):
        budget = 0.0
    sync_source = (data.get("source") or "manual").strip().lower()
    raw_cf = data.get("cf_cookies")
    cf_cookies = {str(k)[:64]: str(v)[:4096] for k, v in raw_cf.items() if k and v} if isinstance(raw_cf, dict) else None
    provided_org_uuid = security.sanitise_text((data.get("org_uuid") or "").strip(), 64)

    if not key or len(key) < 16 or len(key) > 4096:
        return _ext_json({"error": "Invalid or missing session key / API key."}, 400)

    # Auto-detect real account email/organization from claude.ai for Claude web session keys
    final_name = name
    detected_email = ""
    detected_org_uuid = provided_org_uuid if provider == "claude" else ""
    org_verified = False
    if provider == "claude" and key.startswith("sk-ant-sid"):
        try:
            headers = {
                "Accept": "application/json",
                "Cookie": claude_manager._build_cookie_header(key, cf_cookies),
                "Origin": "https://claude.ai",
                "Referer": "https://claude.ai/",
            }
            r = claude_manager._web_request("GET", "https://claude.ai/api/organizations", headers=headers, timeout=6)
            if r.status_code == 200:
                org_verified = True
                orgs = r.json()
                if orgs and isinstance(orgs, list) and len(orgs) > 0:
                    detected_org_uuid = detected_org_uuid or (orgs[0].get("uuid") or "")
                    raw_org_name = orgs[0].get("name", "")
                    clean_org = raw_org_name.replace("'s Organization", "").strip()
                    if clean_org:
                        if "@" in clean_org:
                            detected_email = clean_org.lower()
                        if name and name != "Chrome Profile" and "@" not in name:
                            final_name = f"{name} ({clean_org})"
                        else:
                            final_name = clean_org
        except Exception as e:
            logger.debug(f"Could not fetch org for extension register: {e}")

    # Match existing account strictly inside the token owner's scope
    accounts = db.list_accounts(owner_email=token_owner, include_shared=False)
    existing = next((a for a in accounts if a["api_key"] == key and (a.get("provider") or "claude") == provider), None)
    if not existing and detected_email:
        existing = next(
            (a for a in accounts if (a.get("provider") or "claude") == provider and detected_email in (a.get("name") or "").lower()),
            None,
        )

    if existing:
        if provider == "claude" and key.startswith("sk-ant-sid") and not is_ext_origin and not org_verified:
            return _ext_json({"error": "Unverified session key cannot overwrite existing account without extension origin."}, 403)
        key_rotated = existing["api_key"] != key
        next_active = True if sync_source == "manual" else None
        db.update_account(
            existing["id"],
            name=final_name,
            api_key=key,
            monthly_budget=budget,
            is_active=next_active,
            provider=provider,
            default_model=default_model or existing.get("default_model") or "",
            base_url=final_base_url or existing.get("base_url") or "",
            org_uuid=(detected_org_uuid or None) if provider == "claude" else None,
            cf_cookies=cf_cookies if provider == "claude" else None,
        )
        if sync_source == "manual" or key_rotated:
            db.clear_account_exhaustion(existing["id"])
        acc_id = existing["id"]
    else:
        acc_id = db.add_account(
            name=final_name,
            api_key=key,
            monthly_budget=budget,
            provider=provider,
            default_model=default_model,
            base_url=final_base_url,
            org_uuid=detected_org_uuid,
            cf_cookies=cf_cookies if provider == "claude" else None,
            owner_email=token_owner,
        )

    security.log_security_audit("ext_account_synced", actor=final_name, detail=f"provider={provider} source={sync_source}")
    return _ext_json({
        "success": True,
        "account_id": acc_id,
        "provider": provider,
        "name": final_name,
        "org_uuid": detected_org_uuid,
        "message": f"{catalog_info['short_name']} account '{final_name}' synced.",
    }, 200)


# ==========================================
# API: Installed Browsers & Profile Launcher
# ==========================================

@app.route("/api/browsers", methods=["GET"])
@admin_required
def api_list_installed_browsers():
    """Return browsers installed on the host system along with their profiles."""
    if Config.PUBLIC_MODE:
        return jsonify({"available": False, "browsers": []})
    browsers = chrome_launcher.list_installed_browsers()
    return jsonify({"available": bool(browsers), "browsers": browsers})


@app.route("/api/chrome/profiles", methods=["GET"])
@app.route("/api/browsers/profiles", methods=["GET"])
@admin_required
def api_list_chrome_profiles():
    """Return local profiles for the requested installed browser (default Chrome or first available)."""
    if Config.PUBLIC_MODE:
        return jsonify({"available": False, "browser": "chrome", "browsers": [], "profiles": []})
    installed = chrome_launcher.list_installed_browsers()
    req_browser = (request.args.get("browser") or request.args.get("browser_id") or "").strip().lower()
    if not req_browser:
        req_browser = "chrome" if any(b["id"] == "chrome" for b in installed) else (installed[0]["id"] if installed else "chrome")
    try:
        profiles = chrome_launcher.list_browser_profiles(req_browser)
        available = chrome_launcher.find_browser_executable(req_browser) is not None
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({
        "available": available,
        "browser": req_browser,
        "browsers": installed,
        "profiles": profiles,
    })


@app.route("/api/chrome/launch", methods=["POST"])
@app.route("/api/browsers/launch", methods=["POST"])
@admin_required
def api_launch_chrome_profile():
    """Launch a specific installed browser profile directly to https://claude.ai."""
    if Config.PUBLIC_MODE:
        return jsonify({"error": "Host browser launcher is disabled in public mode."}), 403
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload."}), 400
    data = raw_data
    browser_id = str(data.get("browser") or data.get("browser_id") or "chrome").strip().lower() or "chrome"
    profile_directory = str(data.get("profile_directory") or "").strip() or None
    account_id = str(data.get("account_id") or "").strip() or None
    email = str(data.get("email") or "").strip() or None

    try:
        result = chrome_launcher.launch_browser_profile(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_id=account_id,
            email=email,
        )
        return jsonify(result), 200
    except FileNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.exception("Failed to launch browser profile: %s", exc)
        return jsonify({"error": "Failed to launch browser profile."}), 500


@app.route("/api/chrome/profiles/create", methods=["POST"])
@app.route("/api/browsers/profiles/create", methods=["POST"])
@admin_required
def api_create_chrome_profile():
    """Create a brand-new profile in the selected installed browser and open it to https://claude.ai."""
    if Config.PUBLIC_MODE:
        return jsonify({"error": "Host browser launcher is disabled in public mode."}), 403
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload."}), 400
    data = raw_data
    browser_id = str(data.get("browser") or data.get("browser_id") or "chrome").strip().lower() or "chrome"
    profile_name = str(data.get("name") or "").strip() or None
    custom_dir = str(data.get("directory") or "").strip() or None

    try:
        result = chrome_launcher.create_and_launch_browser_profile(
            browser_id=browser_id,
            profile_name=profile_name,
            custom_directory=custom_dir,
        )
        return jsonify(result), 201
    except FileNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.exception("Failed to create browser profile: %s", exc)
        return jsonify({"error": "Failed to create browser profile."}), 500


# ==========================================
# API: Conversation Management
# ==========================================

@app.route("/api/conversations", methods=["GET"])
@login_required
def api_list_conversations():
    user = get_current_user()
    query = request.args.get("q", "")
    conversations = db.list_conversations(user["email"], query=query)
    return jsonify({"conversations": conversations})


@app.route("/api/conversations", methods=["POST"])
@login_required
def api_create_conversation():
    user = get_current_user()
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload"}), 400
    data = raw_data
    title = security.sanitise_title(str(data.get("title") or "New Chat").strip()) or "New Chat"
    system_prompt = security.sanitise_text(str(data.get("system_prompt") or "").strip(), security.MAX_SYSTEM_PROMPT_LEN)
    model = security.sanitise_text(str(data.get("model") or "auto").strip(), 120) or "auto"
    effort = str(data.get("effort") or "medium").strip().lower()
    if effort not in ("low", "medium", "high", "extra", "max"):
        effort = "medium"
    optimize_prompt = data.get("optimize_prompt", True)
    req_project_id = str(data.get("project_id") or "").strip()
    if req_project_id and not db.get_project(req_project_id, user["email"]):
        return jsonify({"error": "Project not found"}), 404

    conv_id = db.create_conversation(
        user_email=user["email"],
        title=title,
        system_prompt=system_prompt,
        model=model,
        effort=effort,
        optimize_prompt=bool(optimize_prompt),
        project_id=req_project_id,
    )
    return jsonify({"success": True, "conversation_id": conv_id}), 201


@app.route("/api/conversations/<conv_id>", methods=["GET"])
@login_required
def api_get_conversation(conv_id: str):
    user = get_current_user()
    conv = db.get_conversation(conv_id, user["email"])
    if not conv:
        return jsonify({"error": "Conversation not found"}), 404
    messages = db.get_messages(conv_id)
    return jsonify({"conversation": conv, "messages": messages})


@app.route("/api/conversations/<conv_id>", methods=["PATCH"])
@login_required
def api_update_conversation(conv_id: str):
    user = get_current_user()
    conv = db.get_conversation(conv_id, user["email"])
    if not conv:
        return jsonify({"error": "Conversation not found"}), 404

    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload"}), 400
    data = raw_data
    clean_title = security.sanitise_title(str(data["title"])) if data.get("title") is not None else None
    clean_sys = security.sanitise_text(str(data["system_prompt"]), security.MAX_SYSTEM_PROMPT_LEN) if data.get("system_prompt") is not None else None
    clean_effort = None
    if data.get("effort") is not None:
        cand_eff = str(data["effort"]).strip().lower()
        clean_effort = cand_eff if cand_eff in ("low", "medium", "high", "extra", "max") else "medium"
    clean_project_id = None
    if "project_id" in data and data["project_id"] is not None:
        clean_project_id = str(data["project_id"]).strip()
        if clean_project_id and not db.get_project(clean_project_id, user["email"]):
            return jsonify({"error": "Project not found"}), 404
    success = db.update_conversation(
        conv_id=conv_id,
        title=clean_title,
        system_prompt=clean_sys,
        selected_model=security.sanitise_text(data["model"], 120) if data.get("model") is not None else None,
        effort=clean_effort,
        optimize_prompt=data.get("optimize_prompt"),
        project_id=clean_project_id,
    )
    return jsonify({"success": success})


@app.route("/api/conversations/<conv_id>", methods=["DELETE"])
@login_required
def api_delete_conversation(conv_id: str):
    user = get_current_user()
    success = db.delete_conversation(conv_id, user["email"])
    return jsonify({"success": success})


@app.route("/api/conversations/<conv_id>/export", methods=["GET"])
@login_required
def api_export_conversation_markdown(conv_id: str):
    """Export a conversation thread cleanly as a downloadable Markdown (.md) document."""
    user = get_current_user()
    conv = db.get_conversation(conv_id, user["email"])
    if not conv:
        return jsonify({"error": "Conversation not found"}), 404

    messages = db.get_messages(conv_id)
    title = conv.get("title") or "Conversation"
    lines = [f"# {title}", ""]
    if conv.get("system_prompt"):
        lines.extend(["> **System Prompt:** " + conv["system_prompt"].replace("\n", "\n> "), ""])

    for msg in messages:
        role = msg.get("role", "user")
        if role == "user":
            lines.append("## You")
        else:
            prov = (msg.get("provider_used") or "claude").upper()
            model_used = msg.get("model_used") or ""
            acc_name = msg.get("account_name") or ""
            meta_parts = [prov]
            if model_used:
                meta_parts.append(f"`{model_used}`")
            if acc_name:
                meta_parts.append(acc_name)
            lines.append(f"## Assistant ({' · '.join(meta_parts)})")
            if msg.get("route_reason"):
                lines.append(f"_Route: {msg['route_reason']}_")
                lines.append("")

        lines.append((msg.get("content") or "").strip())
        lines.append("")
        lines.append("---")
        lines.append("")

    safe_slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", title).strip("_")[:48] or "chat"
    md_bytes = "\n".join(lines).encode("utf-8")
    return Response(
        md_bytes,
        mimetype="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_slug}.md"',
            "Cache-Control": "no-store",
        },
    )


# ==========================================
# API: Chat Streaming (SSE) & Regeneration
# ==========================================

def _make_sse_response(generator) -> Response:
    """Build a PEP 3333 compliant SSE streaming Response (no hop-by-hop headers)."""
    response = Response(generator, mimetype="text/event-stream")
    response.headers["Cache-Control"] = "no-cache"
    response.headers["X-Accel-Buffering"] = "no"
    return response


def _stream_conv_sse(
    *,
    conv_id: str,
    user_msg_id: str,
    requested_model: str,
    system_prompt: str,
    history: list,
    user_prompt: str,
    attachments: list,
    account_id: str,
    effort: str,
    optimize_enabled: bool,
    compare_group_id: str = "",
    pre_optimized_override=None,
    user_email: str = "",
    project_id: str = "",
):
    """Shared SSE generator for /api/chat/stream, /api/chat/edit, and /api/chat/regenerate."""
    init_event = {
        "type": "init",
        "conversation_id": conv_id,
        "user_message_id": user_msg_id,
        "compare_group_id": compare_group_id,
    }
    yield f"data: {json.dumps(init_event)}\n\n"

    try:
        for event in ai_router.stream_routed_completion(
            conversation_id=conv_id,
            user_message_id=user_msg_id,
            requested_model=requested_model,
            system_prompt=system_prompt,
            history=history,
            new_user_message=user_prompt,
            attachments=attachments,
            requested_account_id=account_id,
            effort=effort,
            optimize_enabled=optimize_enabled,
            compare_group_id=compare_group_id,
            pre_optimized_override=pre_optimized_override,
            user_email=user_email,
            project_id=project_id,
        ):
            yield event
    except Exception as e:
        logger.exception("Error in chat stream: %s", security.redact_secrets(str(e)))
        yield f"data: {json.dumps({'type': 'error', 'message': security.redact_secrets(str(e))})}\n\n"


@app.route("/api/chat/compare/init", methods=["POST"])
@login_required
@security.limiter.limit("30 per minute")
def api_chat_compare_init():
    """Create the shared user message once and resolve a single shared prompt for both Compare branches."""
    import uuid as _uuid

    user = get_current_user()
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload"}), 400
    data = raw_data
    conv_id = data.get("conversation_id")
    if conv_id is not None and not isinstance(conv_id, str):
        return jsonify({"error": "Invalid conversation_id"}), 400
    raw_msg = data.get("message")
    if raw_msg is not None and not isinstance(raw_msg, str):
        return jsonify({"error": "Message must be text"}), 400
    user_prompt = security.sanitise_text((raw_msg or "").strip())
    attachments = data.get("attachments") or []
    if not isinstance(attachments, list) or any(not isinstance(a, dict) for a in attachments):
        return jsonify({"error": "Attachments must be a list of objects"}), 400
    if len(attachments) > 20:
        return jsonify({"error": "Too many attachments (max 20)."}), 400
    requested_model = str(data.get("model") or "auto")
    effort = str(data.get("effort") or "medium").strip().lower()
    if effort not in ("low", "medium", "high", "extra", "max"):
        effort = "medium"
    optimize_prompt = data.get("optimize_prompt")
    custom_system_prompt = (
        security.sanitise_text(str(data["system_prompt"]), security.MAX_SYSTEM_PROMPT_LEN)
        if data.get("system_prompt") is not None
        else None
    )
    req_project_id = str(data.get("project_id") or "").strip()

    if not user_prompt and not attachments:
        return jsonify({"error": "Message or attachment is required"}), 400

    if req_project_id and not db.get_project(req_project_id, user["email"]):
        return jsonify({"error": "Project not found"}), 404

    if not conv_id:
        auto_title = user_prompt[:30].strip() or "Compare Chat"
        conv_id = db.create_conversation(
            user_email=user["email"],
            title=auto_title,
            system_prompt=custom_system_prompt or "",
            model=requested_model,
            effort=effort,
            optimize_prompt=True if optimize_prompt is None else bool(optimize_prompt),
            project_id=req_project_id,
        )
    else:
        conv = db.get_conversation(conv_id, user["email"])
        if not conv:
            return jsonify({"error": "Conversation not found"}), 404
        if custom_system_prompt is not None:
            db.update_conversation(conv_id=conv_id, system_prompt=custom_system_prompt)

    conv = db.get_conversation(conv_id, user["email"])
    if conv.get("title") in ("New Chat", "Chat with Claude", "Smart AI Chat") and user_prompt:
        clean_title = (user_prompt[:35] + "...") if len(user_prompt) > 35 else user_prompt
        db.update_conversation(conv_id, title=clean_title)

    prior_history = db.get_messages(conv_id)
    eff_opt = bool(conv.get("optimize_prompt", 1)) if optimize_prompt is None else bool(optimize_prompt)
    shared_optimized = user_prompt
    if eff_opt and user_prompt:
        cat, _reason, pre_opt, was_opt = ai_router.classify_and_optimize_single_call(
            user_prompt,
            attachments=attachments,
            history=prior_history,
            effort=effort,
            optimize_enabled=True,
            user_email=user["email"],
        )
        if pre_opt is not None:
            shared_optimized = pre_opt
        else:
            shared_optimized, _ = ai_router.optimize_prompt_for_agent(
                prompt=user_prompt,
                category=cat,
                target_provider="claude",
                effort=effort,
                optimize_enabled=True,
                user_email=user["email"],
            )

    user_msg_id = db.add_message(
        conversation_id=conv_id,
        role="user",
        content=user_prompt,
        attachments=attachments,
    )
    compare_group_id = str(_uuid.uuid4())
    return jsonify({
        "conversation_id": conv_id,
        "user_message_id": user_msg_id,
        "compare_group_id": compare_group_id,
        "optimized_prompt": shared_optimized,
    })


@app.route("/api/chat/compare/pick", methods=["POST"])
@login_required
def api_chat_compare_pick():
    """Keep the selected winning response in Compare Mode and discard the alternative."""
    user = get_current_user()
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload"}), 400
    data = raw_data
    conv_id = data.get("conversation_id")
    keep_id = data.get("keep_message_id")
    discard_id = data.get("discard_message_id")
    if not isinstance(conv_id, str) or not isinstance(keep_id, str) or not conv_id or not keep_id:
        return jsonify({"error": "conversation_id and keep_message_id are required"}), 400
    conv = db.get_conversation(conv_id, user["email"])
    if not conv:
        return jsonify({"error": "Conversation not found"}), 404

    if discard_id and discard_id != keep_id:
        db.delete_message_by_id(conv_id, discard_id)
    db.clear_compare_group(conv_id, keep_id)
    return jsonify({"success": True})


@app.route("/api/chat/bridge-save", methods=["POST"])
@login_required
@security.limiter.limit("30 per minute")
def api_chat_bridge_save():
    """Persist an assistant response streamed client-side through the Poly Chrome Extension Bridge."""
    user = get_current_user()
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    conv_id = str(data.get("conversation_id") or "").strip()
    user_msg_id = str(data.get("user_message_id") or "").strip()
    content = security.sanitise_text(str(data.get("content") or ""), 200_000).strip()
    model = security.sanitise_text(str(data.get("model") or "claude-sonnet-5-5").strip(), 100)
    account_id = security.sanitise_text(str(data.get("account_id") or "").strip(), 80)
    account_name = security.sanitise_text(str(data.get("account_name") or "Chrome Extension").strip(), 80)
    route_reason = security.sanitise_text(str(data.get("route_reason") or "").strip(), 240)
    optimized_prompt = security.sanitise_text(str(data.get("optimized_prompt") or "").strip(), 8000)

    if not conv_id or not content:
        return jsonify({"error": "conversation_id and non-empty content are required."}), 400
    conv = db.get_conversation(conv_id, user["email"])
    if not conv:
        return jsonify({"error": "Conversation not found"}), 404

    if account_id:
        acc = db.get_account(account_id)
        owner = (acc.get("owner_email") or "").strip().lower() if acc else None
        if not acc or (not is_admin_user(user) and owner != user["email"].strip().lower() and not (owner == "" and Config.ALLOW_SHARED_POOL_FOR_USERS)):
            account_id = ""

    assistant_msg_id = db.add_message(
        conversation_id=conv_id,
        role="assistant",
        content=content,
        model_used=model,
        account_id=account_id,
        account_name=account_name,
        provider_used="claude",
        route_reason=route_reason,
        optimized_prompt=optimized_prompt,
    )
    try:
        in_est = max(1, len(content) // 8)
        out_est = max(1, len(content) // 4)
        db.log_token_usage(
            conversation_id=conv_id,
            message_id=user_msg_id or None,
            model=model,
            input_tokens=in_est,
            output_tokens=out_est,
            account_id=account_id or "ext_bridge",
            account_name=account_name or "Chrome Extension",
            provider="claude",
            source="web",
        )
    except Exception:
        pass
    return jsonify({"success": True, "message_id": assistant_msg_id})


@app.route("/api/chat/stream", methods=["POST"])
@login_required
@security.limiter.limit("30 per minute")
def api_chat_stream():
    user = get_current_user()
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload"}), 400
    data = raw_data

    conv_id = data.get("conversation_id")
    if conv_id is not None and not isinstance(conv_id, str):
        return jsonify({"error": "Invalid conversation_id"}), 400
    raw_msg = data.get("message")
    if raw_msg is not None and not isinstance(raw_msg, str):
        return jsonify({"error": "Message must be text"}), 400
    user_prompt = security.sanitise_text((raw_msg or "").strip())
    attachments = data.get("attachments") or []
    if not isinstance(attachments, list) or any(not isinstance(a, dict) for a in attachments):
        return jsonify({"error": "Attachments must be a list of objects"}), 400
    requested_model = str(data.get("model") or "auto")
    effort = str(data.get("effort") or "medium").strip().lower()
    optimize_prompt = data.get("optimize_prompt")
    custom_system_prompt = (
        security.sanitise_text(str(data["system_prompt"]), security.MAX_SYSTEM_PROMPT_LEN)
        if data.get("system_prompt") is not None
        else None
    )
    account_id = str(data.get("account_id") or "auto")
    existing_user_msg_id = str(data.get("existing_user_message_id") or "").strip()
    compare_group_id = str(data.get("compare_group_id") or "").strip()
    pre_optimized_override = data.get("optimized_prompt_override")
    req_project_id = str(data.get("project_id") or "").strip()

    # Validate effort value against allowed set
    if effort not in ("low", "medium", "high", "extra", "max"):
        effort = "medium"

    if not user_prompt and not attachments:
        return jsonify({"error": "Message or attachment is required"}), 400

    # Cap attachment count
    if len(attachments) > 20:
        return jsonify({"error": "Too many attachments (max 20)."}), 400

    if req_project_id and not db.get_project(req_project_id, user["email"]):
        return jsonify({"error": "Project not found"}), 404

    if not conv_id:
        auto_title = user_prompt[:30].strip() or "Smart AI Chat"
        conv_id = db.create_conversation(
            user_email=user["email"],
            title=auto_title,
            system_prompt=custom_system_prompt or "",
            model=requested_model,
            effort=effort,
            optimize_prompt=True if optimize_prompt is None else bool(optimize_prompt),
            project_id=req_project_id,
        )
    else:
        conv = db.get_conversation(conv_id, user["email"])
        if not conv:
            return jsonify({"error": "Conversation not found"}), 404
        if not existing_user_msg_id:
            db.update_conversation(
                conv_id=conv_id,
                system_prompt=custom_system_prompt,
                selected_model=requested_model,
                effort=effort,
                optimize_prompt=optimize_prompt,
            )

    conv = db.get_conversation(conv_id, user["email"])
    system_prompt = conv.get("system_prompt", "")
    all_messages = db.get_messages(conv_id)
    conv_opt = conv.get("optimize_prompt", 1)
    effective_optimize = bool(conv_opt) if optimize_prompt is None else bool(optimize_prompt)

    if conv.get("title") in ("New Chat", "Chat with Claude", "Smart AI Chat") and user_prompt:
        clean_title = (user_prompt[:35] + "...") if len(user_prompt) > 35 else user_prompt
        db.update_conversation(conv_id, title=clean_title)

    if existing_user_msg_id:
        user_msg_id = existing_user_msg_id
        # Slice history strictly to messages preceding the shared user message inside this conversation
        u_idx = next(
            (i for i, m in enumerate(all_messages) if m.get("id") == existing_user_msg_id and m.get("role") == "user"),
            None,
        )
        if u_idx is None:
            return jsonify({"error": "Referenced user message not found in conversation."}), 404
        history = all_messages[:u_idx]
    else:
        history = all_messages
        user_msg_id = db.add_message(
            conversation_id=conv_id,
            role="user",
            content=user_prompt,
            attachments=attachments
        )

    return _make_sse_response(
        _stream_conv_sse(
            conv_id=conv_id,
            user_msg_id=user_msg_id,
            requested_model=requested_model,
            system_prompt=system_prompt,
            history=history,
            user_prompt=user_prompt,
            attachments=attachments,
            account_id=account_id,
            effort=effort,
            optimize_enabled=effective_optimize,
            compare_group_id=compare_group_id,
            pre_optimized_override=pre_optimized_override,
            user_email=user["email"],
            project_id=conv.get("project_id") or req_project_id,
        )
    )


@app.route("/api/chat/edit", methods=["POST"])
@login_required
@security.limiter.limit("30 per minute")
def api_chat_edit():
    """Edit an earlier user message in-place, delete subsequent turns, and stream a fresh answer."""
    user = get_current_user()
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload"}), 400
    data = raw_data
    conv_id = data.get("conversation_id")
    target_msg_id = data.get("message_id")
    raw_new = data.get("message")
    if raw_new is not None and not isinstance(raw_new, str):
        return jsonify({"error": "Message must be text"}), 400
    new_content = security.sanitise_text((raw_new or "").strip())
    account_id = str(data.get("account_id") or "auto")

    if not conv_id or not target_msg_id or not new_content:
        return jsonify({"error": "conversation_id, message_id, and non-empty message required"}), 400

    conv = db.get_conversation(conv_id, user["email"])
    if not conv:
        return jsonify({"error": "Conversation not found"}), 404

    existing_msgs = db.get_messages(conv_id)
    orig = next((m for m in existing_msgs if m["id"] == target_msg_id and m["role"] == "user"), None)
    if not orig:
        return jsonify({"error": "User message not found"}), 404

    db.delete_message_and_following(conv_id, target_msg_id)
    db.clear_web_conv_state(conv_id)
    prior_history = db.get_messages(conv_id)

    new_user_msg_id = db.add_message(
        conversation_id=conv_id,
        role="user",
        content=new_content,
        attachments=orig.get("attachments") or [],
    )

    model = data.get("model") or conv.get("selected_model", "auto")
    effort = (data.get("effort") or conv.get("effort", "medium")).strip().lower()
    opt = data.get("optimize_prompt")
    if opt is None:
        opt = bool(conv.get("optimize_prompt", 1))

    return _make_sse_response(
        _stream_conv_sse(
            conv_id=conv_id,
            user_msg_id=new_user_msg_id,
            requested_model=model,
            system_prompt=conv.get("system_prompt", ""),
            history=prior_history,
            user_prompt=new_content,
            attachments=orig.get("attachments") or [],
            account_id=account_id,
            effort=effort if effort in ("low", "medium", "high", "extra", "max") else "medium",
            optimize_enabled=bool(opt),
            user_email=user["email"],
            project_id=conv.get("project_id", ""),
        )
    )


@app.route("/api/chat/regenerate", methods=["POST"])
@login_required
@security.limiter.limit("30 per minute")
def api_chat_regenerate():
    user = get_current_user()
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload"}), 400
    data = raw_data
    conv_id = data.get("conversation_id")
    target_msg_id = data.get("message_id")
    account_id = str(data.get("account_id") or "auto")

    if not conv_id or not target_msg_id or not isinstance(conv_id, str) or not isinstance(target_msg_id, str):
        return jsonify({"error": "conversation_id and message_id required"}), 400

    conv = db.get_conversation(conv_id, user["email"])
    if not conv:
        return jsonify({"error": "Conversation not found"}), 404

    existing_msgs = db.get_messages(conv_id)
    target_idx = next((i for i, m in enumerate(existing_msgs) if m["id"] == target_msg_id), None)
    if target_idx is None:
        return jsonify({"error": "Target message not found"}), 404
    if existing_msgs[target_idx].get("role") != "assistant":
        return jsonify({"error": "Only assistant messages can be regenerated"}), 400
    if target_idx == 0 or existing_msgs[target_idx - 1].get("role") != "user":
        return jsonify({"error": "Expected preceding message to be user role"}), 400

    db.delete_message_and_following(conv_id, target_msg_id)
    db.clear_web_conv_state(conv_id)

    messages = db.get_messages(conv_id)
    if not messages:
        return jsonify({"error": "No messages remaining"}), 400

    last_user_msg = messages[-1]
    if last_user_msg["role"] != "user":
        return jsonify({"error": "Expected last message to be user role"}), 400

    prior_history = messages[:-1]
    user_prompt = last_user_msg["content"]
    attachments = last_user_msg.get("attachments", [])
    override_model = (data.get("override_model") or "").strip()
    model = override_model or data.get("model") or conv.get("selected_model", "auto")
    effort = (data.get("effort") or conv.get("effort", "medium")).strip().lower()
    if effort not in ("low", "medium", "high", "extra", "max"):
        effort = "medium"
    optimize_prompt = data.get("optimize_prompt")
    if optimize_prompt is None:
        optimize_prompt = bool(conv.get("optimize_prompt", 1))
    system_prompt = conv.get("system_prompt", "")

    return _make_sse_response(
        _stream_conv_sse(
            conv_id=conv_id,
            user_msg_id=last_user_msg["id"],
            requested_model=model,
            system_prompt=system_prompt,
            history=prior_history,
            user_prompt=user_prompt,
            attachments=attachments,
            account_id=account_id,
            effort=effort,
            optimize_enabled=bool(optimize_prompt),
            user_email=user["email"],
            project_id=conv.get("project_id", ""),
        )
    )


# ==========================================
# API: File & PDF Uploads
# ==========================================

@app.route("/api/upload", methods=["POST"])
@login_required
@security.limiter.limit("30 per minute")
def api_upload_file():
    if "file" not in request.files:
        return jsonify({"error": "No file part in request"}), 400

    file = request.files["file"]
    if not file or not file.filename:
        return jsonify({"error": "No selected file"}), 400

    filename = secure_filename(file.filename)
    if not filename or not security.is_safe_filename(filename):
        return jsonify({"error": "Invalid filename."}), 400
    mimetype = file.mimetype or "application/octet-stream"

    is_image = mimetype in Config.ALLOWED_IMAGE_TYPES
    is_pdf = mimetype in Config.ALLOWED_DOC_TYPES

    if not is_image and not is_pdf:
        return jsonify({
            "error": f"Unsupported file type ({mimetype}). Allowed: PNG, JPEG, WEBP, GIF, and PDF documents."
        }), 400

    file_bytes = file.read()
    if len(file_bytes) > 25 * 1024 * 1024:
        return jsonify({"error": "File size exceeds 25 MB limit"}), 400

    valid_magic, magic_err = security.verify_file_magic(file_bytes, mimetype, filename)
    if not valid_magic:
        return jsonify({"error": magic_err}), 400

    b64_data = base64.b64encode(file_bytes).decode("utf-8")

    return jsonify({
        "success": True,
        "attachment": {
            "name": filename,
            "type": "image" if is_image else "document",
            "media_type": mimetype,
            "size": len(file_bytes),
            "data": b64_data
        }
    })


# ==========================================
# API: Settings & Dashboard
# ==========================================

@app.route("/api/settings", methods=["POST"])
@admin_required
def api_update_settings():
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    
    if "monthly_budget" in data:
        try:
            budget_val = float(data["monthly_budget"])
            if budget_val < 0:
                return jsonify({"error": "Budget value cannot be negative"}), 400
            db.set_setting("monthly_budget", str(budget_val))
        except ValueError:
            return jsonify({"error": "Invalid monthly budget value"}), 400

    if "fallback_chain" in data:
        chain = data["fallback_chain"]
        if isinstance(chain, list) and len(chain) > 0:
            db.set_setting("fallback_chain", json.dumps(chain))

    if "model_pricing" in data:
        pricing = data["model_pricing"]
        if isinstance(pricing, list):
            db.set_setting("model_pricing", json.dumps(pricing))

    if "prompt_caching_enabled" in data:
        caching = "true" if data["prompt_caching_enabled"] else "false"
        db.set_setting("prompt_caching_enabled", caching)

    if "prompt_optimizer_enabled" in data:
        opt = "true" if data["prompt_optimizer_enabled"] else "false"
        db.set_setting("prompt_optimizer_enabled", opt)

    if "routing_rules" in data and isinstance(data["routing_rules"], dict):
        db.set_setting("routing_rules", json.dumps(data["routing_rules"]))

    if data.get("clear_app_pin"):
        db.set_app_pin("")
        from flask import session as _sess
        _sess["_epoch"] = db.get_session_epoch()
        security.log_security_audit("access_pin_cleared", actor=get_current_user()["email"])
    elif data.get("app_access_pin"):
        pin_str = str(data["app_access_pin"]).strip()
        lower_pin = pin_str.lower()
        weak_seq = "01234567890123456789" in lower_pin or lower_pin in "98765432109876543210" or lower_pin in "abcdefghijklmnopqrstuvwxyz"
        common_pins = {"password123", "qwertyuiop", "admin12345", "polyworkspace", "1234567890", "0987654321", "letmein1234"}
        if len(pin_str) < 10 or len(set(pin_str)) < 4 or weak_seq or lower_pin in common_pins:
            return jsonify({"error": "Choose a stronger passphrase (10+ characters, 4+ distinct, non-sequential/common)."}), 400
        db.set_app_pin(pin_str)
        from flask import session as _sess
        _sess["_epoch"] = db.get_session_epoch()
        security.log_security_audit("access_pin_updated", actor=get_current_user()["email"])

    return jsonify({"success": True, "message": "Settings updated successfully."})


@app.route("/api/dashboard/stats", methods=["GET"])
@login_required
def api_dashboard_stats():
    user = get_current_user()
    stats = db.get_dashboard_stats(user_email=None if is_admin_user(user) else user["email"])
    return jsonify(stats)


@app.route("/api/database/backup", methods=["POST"])
@admin_required
def api_database_backup():
    try:
        backup_file = db.backup_database()
        # Return only the basename, never the full filesystem path
        import os as _os
        return jsonify({"success": True, "backup_file": _os.path.basename(backup_file), "message": "Database backup created successfully."})
    except RuntimeError as re_err:
        return jsonify({"error": str(re_err)}), 400
    except Exception as e:
        logger.exception("Error backing up database: %s", security.redact_secrets(str(e)))
        return jsonify({"error": "Database backup failed. Check server logs."}), 500


@app.route("/api/database/optimize", methods=["POST"])
@admin_required
def api_database_optimize():
    try:
        res = db.optimize_database()
        return jsonify({"success": True, "result": res})
    except Exception as e:
        logger.exception("Error optimizing database: %s", security.redact_secrets(str(e)))
        return jsonify({"error": "Database optimization failed. Check server logs."}), 500


@app.route("/api/gateway/status", methods=["GET"])
@admin_required
def api_gateway_status():
    """Return live health and masked connection details of the companion Custom Gateway."""
    return jsonify(_probe_gateway_status())


@app.route("/api/gateway/reveal-key", methods=["POST"])
@admin_required
@security.limiter.limit("10 per minute")
def api_gateway_reveal_key():
    """Explicitly reveal active gateway virtual key over authenticated no-store POST for copying."""
    active_key = db.get_active_gateway_key()
    security.log_security_audit("gateway_key_revealed", actor=get_current_user()["email"])
    masked = f"{active_key[:6]}...{active_key[-4:]}" if len(active_key) > 14 else "***"
    resp = jsonify({"success": True, "api_key": active_key, "masked_key": masked})
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/gateway/rotate-key", methods=["POST"])
@admin_required
@security.limiter.limit("10 per minute")
def api_gateway_rotate_key():
    """Rotate the virtual gateway key immediately without restarting services."""
    new_key = db.rotate_gateway_key()
    security.log_security_audit("gateway_key_rotated", actor=get_current_user()["email"])
    masked = f"{new_key[:6]}...{new_key[-4:]}"
    resp = jsonify({
        "success": True,
        "masked_key": masked,
        "one_time_key": new_key,
        "message": "Gateway key rotated. Update your client config.",
    })
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/gateway/logs", methods=["GET"])
@admin_required
def api_gateway_logs():
    """Return recent Custom Gateway telemetry entries."""
    return jsonify({"logs": db.get_recent_gateway_requests(limit=25)})


# ==========================================
# API: Scoped Gateway Client Keys
# ==========================================

@app.route("/api/gateway/clients", methods=["GET", "POST"])
@admin_required
@security.limiter.limit("20 per minute")
def api_gateway_clients():
    if request.method == "GET":
        return jsonify({"clients": db.list_gateway_clients()})
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    label = security.sanitise_text((data.get("label") or "").strip(), 40)
    if not label:
        return jsonify({"error": "Client label is required."}), 400
    try:
        daily_limit = float(data.get("daily_limit", 0.0))
    except (TypeError, ValueError):
        daily_limit = 0.0
    if not (0.0 <= daily_limit <= 500.0):
        return jsonify({"error": "Daily limit must be between $0 and $500."}), 400
    created = db.create_gateway_client(label=label, daily_limit=daily_limit)
    security.log_security_audit("gateway_client_issued", actor=get_current_user()["email"], detail=f"label={label} cap={daily_limit}")
    resp = jsonify({"success": True, "client": created})
    resp.headers["Cache-Control"] = "no-store"
    return resp, 201


@app.route("/api/gateway/clients/<client_id>", methods=["PATCH", "DELETE"])
@admin_required
def api_gateway_client_item(client_id: str):
    actor = get_current_user()["email"]
    if request.method == "DELETE":
        ok = db.delete_gateway_client(client_id)
        if ok:
            security.log_security_audit("gateway_client_revoked", actor=actor, detail=f"id={client_id}")
        return jsonify({"success": ok})
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    active = bool(data.get("is_active", True))
    ok = db.toggle_gateway_client(client_id, active)
    if ok:
        security.log_security_audit("gateway_client_toggled", actor=actor, detail=f"id={client_id} active={active}")
    return jsonify({"success": ok})


@app.route("/api/extension/token", methods=["POST"])
@admin_required
@security.limiter.limit("10 per minute")
def api_extension_token_manage():
    """Reveal (on explicit authenticated POST) or rotate the Chrome extension pairing secret."""
    data = request.get_json(silent=True) or {}
    actor = get_current_user()["email"]
    if data.get("rotate"):
        tok = db.rotate_extension_token()
        security.log_security_audit("extension_token_rotated", actor=actor)
    else:
        tok = db.get_or_create_extension_token()
        security.log_security_audit("extension_token_viewed", actor=actor)
    resp = jsonify({"success": True, "token": tok, "masked": f"{tok[:12]}...{tok[-4:]}"})
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/user/extension/token", methods=["POST"])
@login_required
@security.limiter.limit("15 per minute")
def api_user_extension_token_manage():
    """Reveal or rotate the signed-in user's personal Chrome extension pairing token."""
    data = request.get_json(silent=True) or {}
    actor = get_current_user()["email"].strip().lower()
    if data.get("rotate"):
        tok = db.rotate_user_extension_token(actor)
        security.log_security_audit("user_extension_token_rotated", actor=actor)
    else:
        tok = db.get_or_create_user_extension_token(actor)
        security.log_security_audit("user_extension_token_viewed", actor=actor)
    resp = jsonify({"success": True, "token": tok, "masked": f"{tok[:12]}...{tok[-4:]}"})
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/user/preferences", methods=["POST"])
@login_required
@security.limiter.limit("30 per minute")
def api_user_preferences_save():
    """Persist per-user smart routing and prompt optimizer/caching preferences."""
    user = get_current_user()
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    saved = db.save_user_preferences(
        user_email=user["email"],
        routing_rules=data.get("routing_rules") if isinstance(data.get("routing_rules"), dict) else None,
        prompt_caching_enabled=data.get("prompt_caching_enabled") if "prompt_caching_enabled" in data else None,
        prompt_optimizer_enabled=data.get("prompt_optimizer_enabled") if "prompt_optimizer_enabled" in data else None,
    )
    return jsonify({"success": True, "preferences": saved, "message": "Preferences saved successfully."})


# ==========================================
# API: Projects, Prompts, Knowledge & Workspace Export
# ==========================================

@app.route("/api/projects", methods=["GET", "POST"])
@login_required
def api_projects():
    user = get_current_user()
    if request.method == "GET":
        return jsonify({"projects": db.list_projects(user["email"])})
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload."}), 400
    data = raw_data
    name = security.sanitise_title(str(data.get("name") or "").strip())
    if not name:
        return jsonify({"error": "Project name is required."}), 400
    desc = security.sanitise_text(str(data.get("description") or "").strip(), 500)
    sp = security.sanitise_text(str(data.get("system_prompt") or "").strip(), security.MAX_SYSTEM_PROMPT_LEN)
    pid = db.create_project(user["email"], name=name, description=desc, system_prompt=sp)
    return jsonify({"success": True, "project_id": pid}), 201


@app.route("/api/projects/<project_id>", methods=["PATCH", "DELETE"])
@login_required
def api_project_item(project_id: str):
    user = get_current_user()
    if request.method == "DELETE":
        return jsonify({"success": db.delete_project(project_id, user["email"])})
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload."}), 400
    data = raw_data
    ok = db.update_project(
        project_id,
        user["email"],
        name=security.sanitise_title(str(data["name"])) if "name" in data and data["name"] is not None else None,
        description=security.sanitise_text(str(data["description"]), 500) if "description" in data and data["description"] is not None else None,
        system_prompt=security.sanitise_text(str(data["system_prompt"]), security.MAX_SYSTEM_PROMPT_LEN) if "system_prompt" in data and data["system_prompt"] is not None else None,
    )
    return jsonify({"success": ok})


@app.route("/api/prompts", methods=["GET", "POST"])
@login_required
def api_prompts():
    user = get_current_user()
    if request.method == "GET":
        return jsonify({"prompts": db.list_prompt_templates(user["email"])})
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload."}), 400
    data = raw_data
    name = security.sanitise_title(str(data.get("name") or "").strip())
    content = security.sanitise_text(str(data.get("content") or "").strip(), 24000)
    if not name or not content:
        return jsonify({"error": "Prompt name and content are required."}), 400
    tid = db.create_prompt_template(
        user["email"],
        name=name,
        content=content,
        category=security.sanitise_text(str(data.get("category") or "general").strip(), 32),
        description=security.sanitise_text(str(data.get("description") or "").strip(), 240),
        is_system_preset=bool(data.get("is_system_preset", False)),
    )
    return jsonify({"success": True, "prompt_id": tid}), 201


@app.route("/api/prompts/<tpl_id>", methods=["PATCH", "DELETE"])
@login_required
def api_prompt_item(tpl_id: str):
    user = get_current_user()
    if request.method == "DELETE":
        return jsonify({"success": db.delete_prompt_template(tpl_id, user["email"])})
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload."}), 400
    data = raw_data
    name = security.sanitise_title(str(data.get("name") or "").strip())
    content = security.sanitise_text(str(data.get("content") or "").strip(), 24000)
    if not name or not content:
        return jsonify({"error": "Prompt name and content are required."}), 400
    ok = db.update_prompt_template(
        tpl_id,
        user["email"],
        name=name,
        content=content,
        category=security.sanitise_text(str(data.get("category") or "general").strip(), 32),
        description=security.sanitise_text(str(data.get("description") or "").strip(), 240),
    )
    return jsonify({"success": ok})


def _extract_knowledge_text(raw_bytes: bytes, filename: str, mimetype: str) -> str:
    """Extract clean searchable text from uploaded PDF or plain-text/code files."""
    ext = os.path.splitext(filename or "")[1].lower()
    if ext == ".pdf" or mimetype == "application/pdf":
        ok_pdf, err_pdf = security.verify_file_magic(raw_bytes, "application/pdf", filename)
        if not ok_pdf:
            raise ValueError(err_pdf)
        try:
            import fitz
            doc = fitz.open(stream=raw_bytes, filetype="pdf")
            parts = []
            acc = 0
            for p in doc[:40]:
                t = p.get_text("text") or ""
                parts.append(t)
                acc += len(t)
                if acc >= 400_000:
                    break
            txt = "\n".join(parts).strip()[:400_000]
            doc.close()
            if txt:
                return txt
        except Exception:
            pass
        from pypdf import PdfReader
        import io as _io
        reader = PdfReader(_io.BytesIO(raw_bytes))
        parts = []
        acc = 0
        for p in reader.pages[:40]:
            t = (p.extract_text() or "").strip()
            parts.append(t)
            acc += len(t)
            if acc >= 400_000:
                break
        return "\n".join(parts).strip()[:400_000]

    allowed_text_exts = {".txt", ".md", ".py", ".js", ".ts", ".json", ".csv", ".yaml", ".yml", ".html", ".css", ".sql", ".log"}
    if ext not in allowed_text_exts and not mimetype.startswith("text/"):
        raise ValueError("Allowed formats: PDF, Markdown, TXT, CSV, JSON, YAML, HTML, CSS, SQL, Python, JS/TS.")
    if b"\x00" in raw_bytes[:2048]:
        raise ValueError("Binary file cannot be indexed as text.")
    return raw_bytes.decode("utf-8", errors="ignore").strip()


@app.route("/api/knowledge", methods=["GET", "POST"])
@login_required
@security.limiter.limit("30 per minute")
def api_knowledge():
    user = get_current_user()
    if request.method == "GET":
        pid = (request.args.get("project_id") or "").strip() or None
        return jsonify({"docs": db.list_knowledge_docs(user["email"], project_id=pid)})

    if "file" in request.files and request.files["file"].filename:
        f = request.files["file"]
        filename = secure_filename(f.filename)
        if not filename or not security.is_safe_filename(filename):
            return jsonify({"error": "Invalid filename."}), 400
        raw_bytes = f.read()
        if len(raw_bytes) > 15 * 1024 * 1024:
            return jsonify({"error": "Knowledge file exceeds 15 MB limit."}), 400
        try:
            content_text = _extract_knowledge_text(raw_bytes, filename, f.mimetype or "")
        except ValueError as ve:
            return jsonify({"error": str(ve)}), 400
        title = security.sanitise_title((request.form.get("title") or filename).strip())
        project_id = (request.form.get("project_id") or "").strip()
        media_type = f.mimetype or "text/plain"
    else:
        data, jerr = _get_json_dict()
        if jerr:
            return jerr
        title = security.sanitise_title((data.get("title") or "").strip())
        content_text = security.sanitise_text((data.get("content") or "").strip(), 400_000)
        filename = secure_filename(data.get("filename") or f"{title[:32]}.md") or "note.md"
        project_id = (data.get("project_id") or "").strip()
        media_type = "text/markdown"

    if not content_text:
        return jsonify({"error": "No extractable text found in document."}), 400
    if project_id and not db.get_project(project_id, user["email"]):
        return jsonify({"error": "Project not found"}), 404

    doc_id = db.add_knowledge_doc(
        user_email=user["email"],
        title=title or filename,
        filename=filename,
        content_text=content_text[:400_000],
        media_type=media_type,
        project_id=project_id,
    )
    return jsonify({"success": True, "doc_id": doc_id}), 201


@app.route("/api/knowledge/search", methods=["GET"])
@login_required
def api_knowledge_search():
    user = get_current_user()
    q = (request.args.get("q") or "").strip()
    pid = (request.args.get("project_id") or "").strip()
    return jsonify({"hits": db.search_knowledge(user["email"], q, project_id=pid, limit=6)})


@app.route("/api/knowledge/<doc_id>", methods=["DELETE"])
@login_required
def api_knowledge_delete(doc_id: str):
    user = get_current_user()
    return jsonify({"success": db.delete_knowledge_doc(doc_id, user["email"])})


@app.route("/api/workspace/export", methods=["GET"])
@login_required
def api_workspace_export():
    """Download a sanitized JSON backup of conversations, projects, prompts, and non-secret settings."""
    user = get_current_user()
    bundle = db.export_workspace_bundle(user["email"])
    payload = json.dumps(bundle, indent=2, default=str).encode("utf-8")
    return Response(
        payload,
        mimetype="application/json; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="poly_workspace_export.json"',
            "Cache-Control": "no-store",
        },
    )


@app.route("/api/workspace/import", methods=["POST"])
@login_required
@security.limiter.limit("10 per minute")
def api_workspace_import():
    """Dry-run preview or idempotent merge of a `poly-workspace-export-v1` JSON bundle."""
    user = get_current_user()
    if (request.content_length or 0) > 10 * 1024 * 1024:
        return jsonify({"error": "Workspace import bundle exceeds 10 MB limit."}), 413
    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict):
        return jsonify({"error": "Invalid JSON object payload."}), 400
    data = raw_data
    ok_depth, depth_msg = security.check_json_depth(data, max_depth=12)
    if not ok_depth:
        return jsonify({"error": depth_msg}), 400
    bundle = data.get("bundle") if isinstance(data.get("bundle"), dict) else data
    apply_changes = bool(data.get("apply", False))
    try:
        summary = db.import_workspace_bundle(user["email"], bundle, apply=apply_changes)
        if apply_changes:
            security.log_security_audit(
                "workspace_imported",
                actor=user["email"],
                detail=f"proj={summary.get('added_projects')} tpl={summary.get('added_prompts')} conv={summary.get('added_conversations')}",
            )
        return jsonify({"success": True, **summary}), 200
    except ValueError as ve:
        return jsonify({"error": str(ve)}), 400
    except Exception as exc:
        logger.exception("Workspace import error: %s", security.redact_secrets(str(exc)))
        return jsonify({"error": "Failed to import workspace bundle."}), 500


@app.route("/api/auth/logout-all", methods=["POST"])
@login_required
@security.limiter.limit("10 per minute")
def api_logout_all_sessions():
    """Rotate server-side session epoch to revoke all other active browser cookies for this user."""
    user = get_current_user()
    from flask import session as _sess
    req_data = request.get_json(silent=True) or {}
    if req_data.get("scope") == "global" and is_admin_user(user):
        new_ep = db.bump_session_epoch()
        _sess["_epoch"] = new_ep
        security.log_security_audit("sessions_revoked_global", actor=user["email"], detail=f"epoch={new_ep}")
        return jsonify({"success": True, "session_epoch": new_ep, "scope": "global"})
    new_u_ep = db.bump_user_session_epoch(user["email"])
    _sess["_user_epoch"] = new_u_ep
    security.log_security_audit("sessions_revoked_user", actor=user["email"], detail=f"user_epoch={new_u_ep}")
    return jsonify({"success": True, "session_epoch": new_u_ep, "scope": "user"})


@app.route("/api/auth/change-password", methods=["POST"])
@login_required
@security.limiter.limit("10 per 15 minutes")
def api_change_password():
    """Update or set a local password for the signed-in user without revoking their active browser session."""
    user = get_current_user()
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    current_pw = str(data.get("current_password") or "")
    new_pw = str(data.get("new_password") or "")
    confirm_pw = str(data.get("confirm_password") or "")
    if confirm_pw and new_pw != confirm_pw:
        return jsonify({"error": "New passwords do not match."}), 400
    ok, msg = db.change_user_password(user["email"], current_pw, new_pw)
    if not ok:
        return jsonify({"error": msg}), 400
    session["_user_epoch"] = db.get_user_session_epoch(user["email"])
    security.log_security_audit("user_password_changed", actor=user["email"])
    return jsonify({"success": True, "message": msg})


@app.route("/api/admin/users", methods=["GET"])
@admin_required
def api_admin_list_users():
    return jsonify({"users": db.list_users()})


@app.route("/api/admin/users/<user_id>", methods=["PATCH"])
@admin_required
def api_admin_update_user(user_id: str):
    actor = get_current_user()["email"]
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    if "is_active" not in data:
        return jsonify({"error": "is_active field is required."}), 400
    ok, err = db.set_user_active(user_id, bool(data["is_active"]), acting_email=actor)
    if not ok:
        return jsonify({"error": err or "Failed to update user."}), 400
    security.log_security_audit("admin_user_status", actor=actor, detail=f"user_id={user_id} active={bool(data['is_active'])}")
    return jsonify({"success": True})


@app.route("/api/admin/users/<user_id>/reset-password", methods=["POST"])
@admin_required
@security.limiter.limit("10 per 15 minutes")
def api_admin_reset_user_password(user_id: str):
    actor = get_current_user()["email"]
    data, jerr = _get_json_dict()
    if jerr:
        return jerr
    new_pw = str(data.get("new_password") or "")
    ok, msg = db.admin_reset_user_password(user_id, new_pw)
    if not ok:
        return jsonify({"error": msg}), 400
    security.log_security_audit("admin_user_password_reset", actor=actor, detail=f"user_id={user_id}")
    return jsonify({"success": True, "message": msg})


@app.route("/health")
@security.limiter.limit("30 per minute")
def health_check():
    # Return minimal info — never expose internal paths or detailed config to unauthenticated callers
    resp = jsonify({"status": "healthy"})
    origin = (request.headers.get("Origin") or "").strip()
    if _is_allowed_extension_origin(origin):
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Vary"] = "Origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
    return resp


@app.route("/healthz")
@admin_required
@security.limiter.limit("30 per minute")
def health_self_check():
    """Authenticated startup/self-check endpoint verifying SQLite integrity, vault crypto, and vendor SRI."""
    check = db.run_startup_self_check()
    return jsonify(check), (200 if check["ok"] else 503)


if __name__ == "__main__":
    port = int(os.getenv("PORT", Config.PORT))
    host = os.getenv("HOST", Config.HOST)
    is_production = Config.IS_PRODUCTION or "--production" in sys.argv or "-p" in sys.argv

    if is_production:
        try:
            from waitress import serve
        except ModuleNotFoundError:
            if Config.PUBLIC_MODE:
                logger.error(
                    "waitress is not installed in '%s'. Refusing to start Werkzeug dev server in PUBLIC_MODE. "
                    "Activate venv (.\\venv\\Scripts\\Activate.ps1) or run: .\\venv\\Scripts\\python.exe wsgi.py",
                    sys.executable,
                )
                sys.exit(1)
            logger.warning(
                "waitress not found in '%s' — starting local threaded fallback. "
                "For production Waitress WSGI, use: .\\venv\\Scripts\\python.exe wsgi.py",
                sys.executable,
            )
            app.run(host=host, port=port, debug=False, threaded=True)
            sys.exit(0)
        logger.info(f"Serving Poly with Waitress (Production WSGI) on http://{host}:{port} [threads=8]")
        if host == "127.0.0.1":
            serve(
                app,
                listen=f"127.0.0.1:{port} [::1]:{port}",
                threads=8,
                channel_timeout=120,
                connection_limit=128,
                max_request_header_size=16384,
                max_request_body_size=12582912,
                cleanup_interval=10,
                ident="",
            )
        else:
            serve(
                app,
                host=host,
                port=port,
                threads=8,
                channel_timeout=120,
                connection_limit=128,
                max_request_header_size=16384,
                max_request_body_size=12582912,
                cleanup_interval=10,
                ident="",
            )
    else:
        enable_debug = os.getenv("FLASK_DEBUG", "").lower() == "true" and security.is_loopback_ip(host)
        logger.info(f"Starting Poly AI Workspace Server on http://{host}:{port} (debug={enable_debug})")
        app.run(host=host, port=port, debug=enable_debug)
