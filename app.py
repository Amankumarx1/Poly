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
    g,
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
from poly.routes.common import _get_cached_accounts, _probe_gateway_status
from poly.routes import (
    register_accounts_routes,
    register_admin_routes,
    register_chat_routes,
    register_workspace_routes,
)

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
    allow_shared = is_admin or Config.ALLOW_SHARED_POOL_FOR_USERS
    raw_all_accounts = (
        _get_cached_accounts(
            owner_email=None if is_admin else user_email_clean,
            include_shared=allow_shared,
        )
        if user
        else []
    )
    safe_accounts = [{k: v for k, v in a.items() if k not in ("api_key", "cf_cookies")} for a in raw_all_accounts]
    window_5h = db.summarize_window_5h(safe_accounts) if user else {"total_tokens": 0, "input_tokens": 0, "output_tokens": 0, "requests": 0, "refresh_text": "Ready", "refresh_secs": 0, "reset_epoch": 0, "elapsed_pct": 0.0}
    active_providers = sorted({a.get("provider", "claude") for a in raw_all_accounts if a.get("is_active")})
    has_configured_api = any(a.get("is_active") and a.get("api_key") for a in raw_all_accounts) or (
        allow_shared
        and bool(claude_manager.default_api_key and not claude_manager.default_api_key.startswith("replace_with"))
    )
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
        "api_configured": has_configured_api if user else False,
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
        for a in _get_cached_accounts(
            owner_email=None if is_admin_user(user) else user_email,
            include_shared=is_admin_user(user) or Config.ALLOW_SHARED_POOL_FOR_USERS,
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
        for a in _get_cached_accounts(
            owner_email=None if admin else user["email"],
            include_shared=admin,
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
# Modular Route Registration
# ==========================================
for _reg in (
    register_accounts_routes,
    register_chat_routes,
    register_workspace_routes,
    register_admin_routes,
):
    _exported = _reg(app)
    for _k, _v in _exported.items():
        if _k != "app" and _k not in globals():
            globals()[_k] = _v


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
