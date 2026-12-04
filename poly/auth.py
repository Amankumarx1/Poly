"""auth.py — Authentication blueprint with brute-force protection, session hardening, and OAuth."""

import base64
from email.message import EmailMessage
import hashlib
import hmac
import json
import logging
import os
import secrets
import smtplib
import time
from functools import wraps
from typing import Callable, Optional, Dict, Any, Tuple
import requests

from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from authlib.integrations.flask_client import OAuth

from poly.config import Config
from poly import db, security

logger = logging.getLogger("auth")
auth_bp = Blueprint("auth", __name__)
oauth = OAuth()


def _auth0_configured() -> bool:
    return bool(Config.AUTH0_DOMAIN and Config.AUTH0_CLIENT_ID and Config.AUTH0_CLIENT_SECRET)


def _google_configured() -> bool:
    return bool(Config.GOOGLE_CLIENT_ID and Config.GOOGLE_CLIENT_SECRET)


def init_oauth(app) -> None:
    """Initialize Authlib OAuth with Google and Auth0 OpenID Connect providers using PKCE S256."""
    oauth.init_app(app)
    if _google_configured():
        oauth.register(
            name="google",
            client_id=Config.GOOGLE_CLIENT_ID,
            client_secret=Config.GOOGLE_CLIENT_SECRET,
            server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile", "code_challenge_method": "S256"},
        )
    if _auth0_configured():
        oauth.register(
            name="auth0",
            client_id=Config.AUTH0_CLIENT_ID,
            client_secret=Config.AUTH0_CLIENT_SECRET,
            server_metadata_url=f"https://{Config.AUTH0_DOMAIN}/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile", "code_challenge_method": "S256"},
        )


def get_current_user() -> Optional[Dict[str, Any]]:
    """Retrieve logged-in user details from session."""
    return session.get("user")


def is_admin_user(user: Optional[Dict[str, Any]] = None) -> bool:
    """
    Determine whether the authenticated user holds workspace administrator privileges.
    - If ADMIN_EMAILS is configured: strict membership check.
    - In PUBLIC_MODE without ADMIN_EMAILS: only single-owner ALLOWED_EMAILS[0] (when len == 1) is admin.
    - In local non-public loopback mode: the local operator is admin.
    """
    u = user or get_current_user()
    if not u:
        return False
    email = (u.get("email") or "").strip().lower()
    if not email:
        return False
    if Config.ADMIN_EMAILS:
        if email in Config.ADMIN_EMAILS:
            return True
        db_user = db.get_user_by_email(email)
        return bool(db_user and db_user.get("role") == "admin" and db_user.get("is_active", 1))
    if Config.PUBLIC_MODE:
        if len(Config.ALLOWED_EMAILS) == 1 and email == Config.ALLOWED_EMAILS[0]:
            return True
        db_user = db.get_user_by_email(email)
        return bool(db_user and db_user.get("role") == "admin" and db_user.get("is_active", 1))
    return True


def admin_required(f: Callable) -> Callable:
    """Decorator enforcing both authentication and workspace administrator privileges."""
    @wraps(f)
    @login_required
    def decorated_admin(*args, **kwargs):
        if not is_admin_user():
            actor = (get_current_user() or {}).get("email", "unknown")
            security.log_security_audit("admin_denied", actor=actor, detail=f"{request.method} {request.path}")
            if request.is_json or request.path.startswith("/api/") or request.path == "/healthz":
                return jsonify({"error": "Administrator privileges required for this action."}), 403
            flash("Administrator privileges are required to access this page.", "danger")
            return redirect(url_for("chat_view"))
        return f(*args, **kwargs)
    return decorated_admin


def login_required(f: Callable) -> Callable:
    """Decorator ensuring route is only accessible to authenticated & authorized users."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if not user:
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required. Please sign in."}), 401
            session["next_url"] = (request.script_root or "").rstrip("/") + request.full_path.rstrip("?")
            return redirect(url_for("auth.login"))

        # Verify email is still on the allowlist
        allowed = Config.ALLOWED_EMAILS
        user_email = user.get("email", "").lower()
        if allowed and user_email not in allowed:
            session.clear()
            security.log_security_audit("auth_denied_allowlist", actor=user_email, detail="Removed from ALLOWED_EMAILS")
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Access revoked. Please sign in again."}), 401
            flash("Your email address is no longer authorized for this personal instance.", "danger")
            return redirect(url_for("auth.login"))

        # Verify database active status if user record exists
        db_user = db.get_user_by_email(user_email)
        if db_user and not db_user.get("is_active"):
            session.clear()
            security.log_security_audit("session_deactivated", actor=user_email)
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Your account has been deactivated."}), 403
            flash("Your account has been deactivated by an administrator.", "danger")
            return redirect(url_for("auth.login"))

        # Verify server-side session revocation epochs (global + per-user)
        user_ep_expected = db.get_user_session_epoch(user_email)
        sess_user_ep = session.get("_user_epoch")
        if int(session.get("_epoch", 0)) != db.get_session_epoch() or (
            sess_user_ep is not None and int(sess_user_ep) != user_ep_expected
        ) or (sess_user_ep is None and user_ep_expected > 1):
            session.clear()
            security.log_security_audit("session_revoked", actor=user_email, detail="Session epoch invalidated")
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Session invalidated. Please sign in again."}), 401
            flash("Your session was invalidated by a security change. Please sign in again.", "info")
            return redirect(url_for("auth.login"))

        # Enforce sliding idle timeout (120m), absolute lifetime (24h), and mandatory timestamp integrity
        import time as _time
        now_ts = int(_time.time())
        created_at = session.get("_created_at")
        last_seen = session.get("_last_seen")
        if not created_at or not last_seen:
            session.clear()
            security.log_security_audit("session_missing_timestamps", actor=user_email, detail="Cleared incomplete session")
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Session invalid. Please sign in again."}), 401
            return redirect(url_for("auth.login"))
        if (now_ts - int(created_at)) > 86400:
            session.clear()
            security.log_security_audit("session_max_lifetime", actor=user_email, detail="Expired after 24h absolute limit")
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Session expired. Please sign in again."}), 401
            flash("Your session reached its 24-hour maximum lifetime. Please sign in again.", "info")
            return redirect(url_for("auth.login"))
        if (now_ts - int(last_seen)) > 7200:
            session.clear()
            security.log_security_audit("session_idle_timeout", actor=user_email, detail="Expired after 120m inactivity")
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Session timed out. Please sign in again."}), 401
            flash("Your session timed out due to inactivity. Please sign in again.", "info")
            return redirect(url_for("auth.login"))
        session["_last_seen"] = now_ts

        return f(*args, **kwargs)
    return decorated_function


# ── Helper: safe open-redirect guard ──────────────────────────────────────────

def _safe_redirect(url: Optional[str], fallback: str) -> str:
    """
    Return `url` only if it is a clean relative path on the same host.
    Prevents open-redirect attacks (including //, scheme://, /\\, or control chars).
    """
    if not url:
        return fallback
    if any(ord(c) < 32 for c in url) or "\\" in url:
        logger.warning("Malformed/open-redirect attempt blocked: %s", url)
        return fallback
    # Accept only relative URLs (no scheme, no leading //)
    if url.startswith("//") or "://" in url:
        logger.warning("Open-redirect attempt blocked: %s", url)
        return fallback
    if not url.startswith("/"):
        return fallback
    return url


# ── Login page ────────────────────────────────────────────────────────────────

@auth_bp.route("/login")
def login():
    """Authentication page supporting Email/Password sign-in, local signup, Google Auth0, and local mode."""
    if get_current_user():
        return redirect(url_for("chat_view"))

    req_mode = (request.args.get("mode") or "login").strip().lower()
    if req_mode not in ("login", "register", "forgot", "reset"):
        req_mode = "login"

    csrf_token = security.generate_csrf_token()
    auth0_configured = _auth0_configured()
    google_configured = _google_configured()
    oauth_configured = auth0_configured or google_configured
    email_reset_configured = bool(os.getenv("RESEND_API_KEY") or os.getenv("SMTP_HOST"))

    return render_template(
        "login.html",
        auth_mode=req_mode,
        oauth_configured=oauth_configured,
        auth0_configured=auth0_configured,
        google_configured=google_configured,
        auth0_domain=Config.AUTH0_DOMAIN,
        has_allowed_emails=bool(Config.ALLOWED_EMAILS),
        allowed_count=len(Config.ALLOWED_EMAILS),
        pin_required=db.has_app_pin(),
        email_reset_configured=email_reset_configured,
        reset_token=(request.args.get("token") or "").strip() if req_mode == "reset" else "",
        reset_valid=False,
        reset_error="",
        csrf_token=csrf_token,
    )


def _start_authenticated_session(
    email: str,
    name: str,
    picture: str = "",
    provider_label: str = "local",
    remember: bool = True,
) -> str:
    """Rotate session, stamp user & global revocation epochs, and return safe next redirect."""
    import time as _time
    next_url = session.pop("next_url", None)
    session.clear()
    session["user"] = {"email": email, "name": name, "picture": picture}
    session["_auth_provider"] = provider_label
    session["_rotated"] = True
    session["_epoch"] = db.get_session_epoch()
    session["_user_epoch"] = db.get_user_session_epoch(email)
    now_ts = int(_time.time())
    session["_created_at"] = now_ts
    session["_last_seen"] = now_ts
    session.permanent = bool(remember)
    security.generate_csrf_token()
    return _safe_redirect(next_url, url_for("chat_view"))


def _finalize_oauth_login(userinfo: Dict[str, Any], provider_label: str):
    """Validate verified OIDC userinfo against allowlist, rotate session, and redirect."""
    ip = security.get_client_ip()
    email = str(userinfo.get("email") or "").lower().strip()
    if not email:
        security.record_failed_login(ip)
        flash("Authentication provider did not return an email address.", "danger")
        return redirect(url_for("auth.login"))

    if userinfo.get("email_verified") is not True:
        security.record_failed_login(ip)
        security.log_security_audit("oauth_unverified_email", actor=email, detail=provider_label)
        flash("Your account email must be verified before signing in.", "danger")
        return redirect(url_for("auth.login"))

    name = str(userinfo.get("name") or email).strip() or email
    picture = str(userinfo.get("picture") or "").strip()
    if picture and not picture.startswith("https://"):
        picture = ""

    allowed_emails = Config.ALLOWED_EMAILS
    if allowed_emails and email not in allowed_emails:
        security.record_failed_login(ip)
        logger.warning("%s login denied for %s from %s", provider_label, email, ip)
        security.log_security_audit("oauth_denied_allowlist", actor=email, detail=provider_label)
        flash("Access Denied: your account is not authorized for this Poly workspace.", "danger")
        return redirect(url_for("auth.login"))

    db_user = db.upsert_user_account(
        email=email,
        name=name,
        picture=picture,
        auth_provider=provider_label,
        email_verified=True,
    )
    if not db_user:
        security.record_failed_login(ip)
        security.log_security_audit("oauth_denied_inactive", actor=email, detail=provider_label)
        flash("This account has been deactivated. Contact an administrator.", "danger")
        return redirect(url_for("auth.login"))

    target = _start_authenticated_session(
        email=email,
        name=db_user["name"],
        picture=picture,
        provider_label=provider_label,
        remember=True,
    )
    security.clear_failed_logins(ip)
    security.log_security_audit("oauth_login_success", actor=email, detail=provider_label)

    logger.info("%s login success: %s from %s", provider_label, email, ip)
    flash(f"Welcome back, {name}!", "success")
    return redirect(target)


# ── Email + Password Local Auth ──────────────────────────────────────────────

@auth_bp.route("/auth/login", methods=["POST"])
@security.limiter.limit("12 per 5 minutes")
def password_login():
    """Authenticate an email + password local Poly account with brute-force and CSRF protection."""
    if not security.validate_csrf_token():
        flash("Session expired or invalid CSRF token. Please try again.", "danger")
        return redirect(url_for("auth.login"))

    ip = security.get_client_ip()
    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""
    remember = request.form.get("remember_me") in ("1", "on", "true", "yes")
    email_bucket = f"login_email:{email or 'empty'}"

    if security.is_login_blocked(ip) or security.is_login_blocked(email_bucket):
        flash("Too many failed sign-in attempts. Please wait a few minutes and try again.", "danger")
        return redirect(url_for("auth.login"))

    if not email or not password:
        flash("Please enter both your email address and password.", "danger")
        return redirect(url_for("auth.login"))

    if Config.ALLOWED_EMAILS and email not in Config.ALLOWED_EMAILS:
        security.record_failed_login(ip)
        security.record_failed_login(email_bucket)
        security.log_security_audit("password_login_denied_allowlist", actor=email)
        flash("Invalid email or password.", "danger")
        return redirect(url_for("auth.login"))

    verified = db.verify_local_user(email, password)
    if not verified:
        security.record_failed_login(ip)
        security.record_failed_login(email_bucket)
        security.log_security_audit("password_login_failed", actor=email or "unknown")
        flash("Invalid email or password.", "danger")
        return redirect(url_for("auth.login"))

    target = _start_authenticated_session(
        email=verified["email"],
        name=verified["name"],
        picture="",
        provider_label="local",
        remember=remember,
    )
    security.clear_failed_logins(ip)
    security.clear_failed_logins(email_bucket)
    security.log_security_audit("password_login_success", actor=verified["email"])
    flash(f"Welcome back, {verified['name']}!", "success")
    return redirect(target)


@auth_bp.route("/auth/register", methods=["POST"])
@security.limiter.limit("8 per 15 minutes")
def register_local_account():
    """Create a local email/password Poly account with strong scrypt hashing."""
    if not security.validate_csrf_token():
        flash("Session expired or invalid CSRF token. Please try again.", "danger")
        return redirect(url_for("auth.login", mode="register"))

    ip = security.get_client_ip()
    if security.is_login_blocked(ip):
        flash("Too many registration attempts. Please try again later.", "danger")
        return redirect(url_for("auth.login", mode="register"))

    name = (request.form.get("name") or "").strip()
    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""
    confirm = request.form.get("confirm_password") or ""

    if password != confirm:
        flash("Passwords do not match.", "danger")
        return redirect(url_for("auth.login", mode="register"))

    if Config.ALLOWED_EMAILS and email not in Config.ALLOWED_EMAILS:
        security.record_failed_login(ip)
        security.log_security_audit("register_denied_allowlist", actor=email)
        flash("Registration is restricted or unable to create account with that email.", "danger")
        return redirect(url_for("auth.login", mode="register"))

    try:
        created = db.create_local_user(email=email, password=password, name=name)
    except ValueError as ve:
        security.record_failed_login(ip)
        flash(str(ve), "danger")
        return redirect(url_for("auth.login", mode="register"))

    target = _start_authenticated_session(
        email=created["email"],
        name=created["name"],
        picture="",
        provider_label="local",
        remember=True,
    )
    security.clear_failed_logins(ip)
    security.log_security_audit("local_account_registered", actor=created["email"])
    flash(f"Welcome to Poly, {created['name']}!", "success")
    return redirect(target)


# ── Auth0 (Google OAuth & Universal Login) ───────────────────────────────────

@auth_bp.route("/auth/auth0")
@security.limiter.limit("30 per 5 minutes")
def auth0_login():
    """Redirect user to Auth0 Universal Login (defaults to Google OAuth connection)."""
    if not _auth0_configured():
        flash("Auth0 credentials (AUTH0_DOMAIN, AUTH0_CLIENT_ID, AUTH0_CLIENT_SECRET) are not configured in .env.", "warning")
        return redirect(url_for("auth.login"))

    redirect_uri = url_for("auth.auth0_callback", _external=True)
    kwargs: Dict[str, Any] = {}
    if request.args.get("sso") != "1" and Config.AUTH0_GOOGLE_CONNECTION:
        kwargs["connection"] = Config.AUTH0_GOOGLE_CONNECTION
        kwargs["prompt"] = "select_account"
    return oauth.auth0.authorize_redirect(redirect_uri, **kwargs)


@auth_bp.route("/auth/auth0/callback")
@security.limiter.limit("30 per 5 minutes")
def auth0_callback():
    """Handle callback from Auth0 OpenID Connect authentication flow."""
    ip = security.get_client_ip()
    if not _auth0_configured():
        flash("Auth0 is not configured.", "danger")
        return redirect(url_for("auth.login"))
    if security.is_login_blocked(ip):
        flash("Too many failed login attempts. Please wait 15 minutes.", "danger")
        return redirect(url_for("auth.login"))
    if request.args.get("error"):
        err_desc = request.args.get("error_description") or request.args.get("error")
        security.record_failed_login(ip)
        logger.warning("Auth0 callback error from %s: %s", ip, err_desc)
        flash(f"Auth0 sign-in failed: {err_desc}", "danger")
        return redirect(url_for("auth.login"))

    try:
        token = oauth.auth0.authorize_access_token()
        if not token or not token.get("id_token"):
            raise ValueError("Missing verified OIDC id_token from Auth0")
        userinfo = token.get("userinfo")
        if not userinfo:
            userinfo = oauth.auth0.userinfo()
    except Exception as e:
        security.record_failed_login(ip)
        logger.warning("Auth0 token exchange error from %s: %s", ip, e)
        flash("Auth0 authentication error. Please try again.", "danger")
        return redirect(url_for("auth.login"))

    return _finalize_oauth_login(userinfo or {}, "auth0")


# ── Direct Google OAuth flow ─────────────────────────────────────────────────

@auth_bp.route("/auth/google")
@security.limiter.limit("30 per 5 minutes")
def google_login():
    """Redirect user to Google OpenID Connect authentication flow."""
    if not _google_configured():
        flash("Google OAuth credentials are not configured in your .env file.", "warning")
        return redirect(url_for("auth.login"))

    redirect_uri = url_for("auth.google_callback", _external=True)
    return oauth.google.authorize_redirect(redirect_uri, prompt="select_account")


@auth_bp.route("/auth/callback")
@security.limiter.limit("30 per 5 minutes")
def google_callback():
    """Handle callback from Google OAuth and verify user against email allowlist."""
    ip = security.get_client_ip()

    if not _google_configured():
        flash("Google OAuth is not configured.", "danger")
        return redirect(url_for("auth.login"))

    if security.is_login_blocked(ip):
        flash("Too many failed login attempts. Please wait 15 minutes.", "danger")
        return redirect(url_for("auth.login"))

    try:
        token = oauth.google.authorize_access_token()
        if not token or not token.get("id_token"):
            raise ValueError("Missing verified OIDC id_token from Google")
        userinfo = token.get("userinfo")
        if not userinfo:
            userinfo = oauth.google.userinfo()
    except Exception as e:
        security.record_failed_login(ip)
        logger.warning("OAuth error from %s: %s", ip, e)
        flash("OAuth authentication error. Please try again.", "danger")
        return redirect(url_for("auth.login"))

    return _finalize_oauth_login(userinfo or {}, "google")


# ── Logout ─────────────────────────────────────────────────────────────────────

@auth_bp.route("/logout")
@security.limiter.limit("30 per 5 minutes")
def logout():
    """Clear local session and optionally sign out of Auth0 session."""
    auth_provider = session.get("_auth_provider", "")
    session.clear()
    if auth_provider == "auth0" and _auth0_configured():
        from urllib.parse import urlencode
        params = urlencode({
            "client_id": Config.AUTH0_CLIENT_ID,
            "returnTo": url_for("index", _external=True),
        })
        return redirect(f"https://{Config.AUTH0_DOMAIN}/v2/logout?{params}")
    flash("You have been signed out successfully.", "info")
    return redirect(url_for("auth.login"))


# ── Dev-login (local only, no OAuth, with rate-limit & PIN) ──────────────────

@auth_bp.route("/auth/dev-login", methods=["POST"])
@security.limiter.limit("10 per 5 minutes")
def dev_login():
    """
    Local workspace bypass — ONLY active when Auth0 and Google OAuth credentials are unset.
    - Enforces optional LAN access PIN & brute-force lockout.
    - Non-loopback LAN clients are blocked unless a LAN Access PIN is configured.
    - Form submissions verify CSRF token.
    """
    ip = security.get_client_ip()
    raw_remote = request.remote_addr or "127.0.0.1"

    # Hard block: external OAuth/Auth0, PUBLIC_MODE, or proxied traffic must never bypass OAuth
    if _auth0_configured() or _google_configured():
        flash("External OAuth is enabled. Please sign in with Google.", "warning")
        return redirect(url_for("auth.login"))

    has_proxy_hdr = any(
        request.headers.get(h)
        for h in ("X-Forwarded-For", "X-Forwarded-Host", "Forwarded", "CF-Connecting-IP", "X-Real-IP")
    )
    if Config.PUBLIC_MODE or Config.TRUST_PROXY_HEADERS or has_proxy_hdr:
        logger.warning("Blocked dev-login in public/proxied mode from %s", ip)
        security.log_security_audit("dev_login_blocked_public", actor=ip)
        return jsonify({
            "error": "Local workspace login is disabled in public or reverse-proxied deployments."
        }), 403

    # Block zero-auth dev-login over LAN/Wi-Fi unless PIN protection is enabled
    if not security.is_loopback_ip(raw_remote) and not db.has_app_pin():
        logger.warning("Blocked unauthenticated LAN dev-login attempt from %s (no PIN set)", raw_remote)
        return jsonify({
            "error": "LAN access requires a PIN or Google OAuth. Set an Access PIN in Settings on localhost first."
        }), 403

    # Always enforce session-bound CSRF validation on local workspace sign-in
    if not security.validate_csrf_token():
        logger.warning("Blocked dev-login with invalid/missing CSRF token from %s", ip)
        if request.is_json:
            return jsonify({"error": "Invalid or missing CSRF token."}), 403
        flash("Session expired or invalid CSRF token. Please try again.", "danger")
        return redirect(url_for("auth.login"))

    # Brute-force check
    if security.is_login_blocked(ip):
        flash("Too many failed login attempts. Please wait 15 minutes.", "danger")
        return redirect(url_for("auth.login"))

    # Accept PIN from both JSON body (test clients) and HTML form
    if request.is_json:
        payload = request.get_json(silent=True) or {}
        submitted_pin = payload.get("password", "") or payload.get("access_pin", "")
    else:
        submitted_pin = request.form.get("access_pin", "")

    if db.has_app_pin():
        if not db.verify_app_pin(submitted_pin):
            security.record_failed_login(ip)
            remaining = security.MAX_LOGIN_ATTEMPTS - security.get_attempt_count(ip)
            logger.warning("dev-login PIN failure from %s (%d remaining)", ip, max(remaining, 0))
            security.log_security_audit("pin_login_failed", actor="dev_login", detail=f"remaining={max(remaining, 0)}")
            flash("Invalid access PIN / passphrase.", "danger")
            return redirect(url_for("auth.login"))

    workspace_email = Config.ALLOWED_EMAILS[0] if Config.ALLOWED_EMAILS else os.getenv("POLY_WORKSPACE_EMAIL", "workspace@poly.local").strip()
    workspace_name = os.getenv("POLY_WORKSPACE_NAME", "Poly Workspace").strip() or "Poly Workspace"
    db.upsert_user_account(
        email=workspace_email,
        name=workspace_name,
        picture="",
        auth_provider="dev",
        email_verified=True,
    )

    target = _start_authenticated_session(
        email=workspace_email,
        name=workspace_name,
        picture="",
        provider_label="dev",
        remember=True,
    )
    security.clear_failed_logins(ip)
    security.log_security_audit("workspace_login_success", actor=workspace_email)

    logger.info("Workspace login success from %s as %s", ip, workspace_email)
    flash("Signed in to Poly workspace.", "info")
    return redirect(target)


# ── Self-Service Password Reset (HMAC + Epoch + Hash Prefix bound) ────────────

def _password_reset_signing_key() -> bytes:
    secret = (Config.SECRET_KEY or "").encode("utf-8")
    return hmac.new(secret, b"poly-self-service-pw-reset-v1", hashlib.sha256).digest()


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def generate_password_reset_token(email: str, ttl_seconds: int = 1800) -> Optional[str]:
    """Create a single-use, time-limited password reset token bound to user epoch and password hash prefix."""
    clean_email = (email or "").strip().lower()
    info = db.get_user_password_fingerprint(clean_email)
    if not info or not bool(info.get("is_active", True)):
        return None
    if Config.ALLOWED_EMAILS and clean_email not in Config.ALLOWED_EMAILS:
        return None
    exp = int(time.time()) + max(60, int(ttl_seconds))
    payload = {
        "e": clean_email,
        "exp": exp,
        "ep": int(db.get_user_session_epoch(clean_email)),
        "fp": str(info.get("password_hash_prefix") or ""),
        "n": secrets.token_urlsafe(8),
    }
    raw_payload = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64u_encode(raw_payload)
    sig = hmac.new(_password_reset_signing_key(), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64u_encode(sig)}"


def verify_password_reset_token(token: str) -> Tuple[bool, Optional[str], str]:
    """Verify HMAC signature, expiry, user active state, session epoch, and password fingerprint."""
    raw = (token or "").strip()
    if not raw or "." not in raw or len(raw) > 1024:
        return False, None, "Invalid or malformed password reset link."
    try:
        payload_b64, sig_b64 = raw.split(".", 1)
        expected_sig = hmac.new(_password_reset_signing_key(), payload_b64.encode("ascii"), hashlib.sha256).digest()
        expected_sig_b64 = _b64u_encode(expected_sig)
        got_sig = _b64u_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, got_sig) or not hmac.compare_digest(expected_sig_b64, sig_b64):
            return False, None, "Invalid or tampered password reset link."
        data = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
        email = str(data.get("e") or "").strip().lower()
        exp = int(data.get("exp") or 0)
        tok_epoch = int(data.get("ep") or 0)
        tok_fp = str(data.get("fp") or "")
    except Exception:
        return False, None, "Invalid or malformed password reset link."

    if exp < int(time.time()):
        return False, None, "This password reset link has expired. Please request a new one."

    info = db.get_user_password_fingerprint(email)
    if not info or not bool(info.get("is_active", True)):
        return False, None, "This account is not eligible for password reset."
    if Config.ALLOWED_EMAILS and email not in Config.ALLOWED_EMAILS:
        return False, None, "This account is not authorized on this workspace."

    current_epoch = int(db.get_user_session_epoch(email))
    current_fp = str(info.get("password_hash_prefix") or "")
    if tok_epoch != current_epoch or not hmac.compare_digest(tok_fp, current_fp):
        return False, None, "This password reset link has already been used or superseded."

    return True, email, ""


def _send_password_reset_email(email: str, reset_url: str) -> Tuple[bool, str]:
    """Send reset email via Resend HTTPS API or SMTP if configured."""
    resend_key = os.getenv("RESEND_API_KEY", "").strip()
    from_addr = (os.getenv("RESEND_FROM_EMAIL") or os.getenv("SMTP_FROM") or "Poly AI <noreply@poly.local>").strip()
    subject = "Reset your Poly AI password"
    body_text = (
        "You requested a password reset for your Poly AI workspace.\n\n"
        f"Open this link within 30 minutes to choose a new password:\n{reset_url}\n\n"
        "If you did not request this, you can safely ignore this email."
    )
    if resend_key:
        try:
            resp = requests.post(
                "https://api.resend.com/emails",
                headers={"Authorization": f"Bearer {resend_key}", "Content-Type": "application/json"},
                json={"from": from_addr, "to": [email], "subject": subject, "text": body_text},
                timeout=8,
            )
            if 200 <= resp.status_code < 300:
                return True, "resend"
            logger.warning("Resend password reset email failed (HTTP %s)", resp.status_code)
        except Exception as exc:
            logger.warning("Resend delivery error: %s", exc)

    smtp_host = os.getenv("SMTP_HOST", "").strip()
    if smtp_host:
        try:
            smtp_port = int(os.getenv("SMTP_PORT", "587") or 587)
            smtp_user = os.getenv("SMTP_USER", "").strip()
            smtp_pass = os.getenv("SMTP_PASS", "").strip()
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = from_addr
            msg["To"] = email
            msg.set_content(body_text)
            if smtp_port == 465:
                with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10) as s:
                    if smtp_user and smtp_pass:
                        s.login(smtp_user, smtp_pass)
                    s.send_message(msg)
            else:
                with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as s:
                    s.starttls()
                    if smtp_user and smtp_pass:
                        s.login(smtp_user, smtp_pass)
                    s.send_message(msg)
            return True, "smtp"
        except Exception as exc:
            logger.warning("SMTP delivery error: %s", exc)
    return False, "none"


@auth_bp.route("/auth/forgot-password", methods=["POST"])
@security.limiter.limit("6 per 10 minutes")
def forgot_password():
    """Issue a single-use password reset email without leaking account existence."""
    if not security.validate_csrf_token():
        flash("Session expired or invalid CSRF token. Please try again.", "danger")
        return redirect(url_for("auth.login", mode="forgot"))

    email = (request.form.get("email") or "").strip().lower()
    if not email or "@" not in email or len(email) > 254:
        flash("Please enter a valid email address.", "danger")
        return redirect(url_for("auth.login", mode="forgot"))

    ip = security.get_client_ip()
    token = generate_password_reset_token(email)
    if token:
        reset_url = url_for("auth.reset_password", token=token, _external=True)
        sent, channel = _send_password_reset_email(email, reset_url)
        security.log_security_audit(
            "password_reset_requested",
            actor=email,
            detail=f"sent={sent} channel={channel} ip={ip}",
        )
        if not sent and not Config.PUBLIC_MODE and security.is_loopback_ip(request.remote_addr or ""):
            logger.info("Password reset token issued on loopback for %s (email delivery unconfigured)", email)
    else:
        security.log_security_audit("password_reset_ignored", actor=email, detail=f"ip={ip}")

    flash(
        "If an active account exists for that email, password reset instructions have been sent (or logged on localhost when email delivery is unconfigured).",
        "info",
    )
    return redirect(url_for("auth.login", mode="forgot"))


@auth_bp.route("/auth/reset-password", methods=["GET", "POST"])
@security.limiter.limit("12 per 10 minutes")
def reset_password():
    """Verify signed reset token and update user password."""
    csrf_token = security.generate_csrf_token()
    auth0_configured = _auth0_configured()
    google_configured = _google_configured()
    oauth_configured = auth0_configured or google_configured
    email_reset_configured = bool(os.getenv("RESEND_API_KEY") or os.getenv("SMTP_HOST"))

    if request.method == "GET":
        token = (request.args.get("token") or "").strip()
        ok, _email, err = verify_password_reset_token(token)
        return render_template(
            "login.html",
            auth_mode="reset",
            oauth_configured=oauth_configured,
            auth0_configured=auth0_configured,
            google_configured=google_configured,
            auth0_domain=Config.AUTH0_DOMAIN,
            has_allowed_emails=bool(Config.ALLOWED_EMAILS),
            allowed_count=len(Config.ALLOWED_EMAILS),
            pin_required=db.has_app_pin(),
            email_reset_configured=email_reset_configured,
            reset_token=token if ok else "",
            reset_valid=ok,
            reset_error="" if ok else err,
            csrf_token=csrf_token,
        )

    if not security.validate_csrf_token():
        flash("Session expired or invalid CSRF token. Please try again.", "danger")
        return redirect(url_for("auth.login", mode="forgot"))

    token = (request.form.get("token") or "").strip()
    new_pw = request.form.get("new_password") or ""
    confirm_pw = request.form.get("confirm_password") or ""

    ok, email, err = verify_password_reset_token(token)
    if not ok or not email:
        flash(err or "Invalid or expired password reset link.", "danger")
        return redirect(url_for("auth.login", mode="forgot"))

    if len(new_pw) > 256:
        flash("Password must be 256 characters or fewer.", "danger")
        return redirect(url_for("auth.reset_password", token=token))

    if new_pw != confirm_pw:
        flash("Passwords do not match.", "danger")
        return redirect(url_for("auth.reset_password", token=token))

    saved, msg = db.reset_user_password_with_token(email, new_pw)
    if not saved:
        flash(msg, "danger")
        return redirect(url_for("auth.reset_password", token=token))

    ip = security.get_client_ip()
    security.clear_failed_logins(ip)
    security.clear_failed_logins(f"login_email:{email}")
    security.log_security_audit("self_password_reset_complete", actor=email, detail=f"ip={ip}")
    flash(msg, "success")
    return redirect(url_for("auth.login"))
