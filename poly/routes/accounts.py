"""accounts.py — Account pool, BYOK, extension bridge sync, and browser profile routes."""

import base64
import io
import json
import logging
import os
import re
import time
import zipfile
import requests
from flask import Response, jsonify, request, send_file
from werkzeug.utils import secure_filename

from poly import ai_router, chrome_launcher, db, provider_clients, security
from poly.auth import admin_required, get_current_user, is_admin_user, login_required
from poly.claude_client import claude_manager
from poly.config import Config
from poly.routes.common import _get_json_dict, _is_allowed_extension_origin, _probe_gateway_status

logger = logging.getLogger("claude_chat")


def register_accounts_routes(app):
    """Register routes onto the Flask app preserving canonical endpoint names."""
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
        ext_dir = os.path.join(str(Config.BASE_DIR), "chrome-extension")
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

        # Persist real-time 5h usage telemetry forwarded from the Chrome extension
        live_usage = data.get("live_window_usage")
        if provider == "claude" and isinstance(live_usage, dict):
            try:
                now_epoch = int(time.time())
                resets_raw = live_usage.get("resets_at")
                resets_dt = claude_manager._parse_iso_utc(resets_raw) if isinstance(resets_raw, str) else None
                reset_epoch = int(resets_dt.timestamp()) if resets_dt and int(resets_dt.timestamp()) > now_epoch else 0

                util_val = None
                raw_u = live_usage.get("utilization")
                if isinstance(raw_u, (int, float)) and not isinstance(raw_u, bool):
                    u_num = float(raw_u)
                    if 0 < u_num <= 1.0:
                        u_num *= 100.0
                    util_val = round(max(0.0, min(100.0, u_num)), 1)

                prev_snap = (existing or {}).get("live_window") if isinstance((existing or {}).get("live_window"), dict) else {}
                prev_reset = int(prev_snap.get("reset_epoch") or 0)
                final_reset = reset_epoch or (prev_reset if prev_reset > now_epoch else 0)
                final_start = max(0, final_reset - 18000) if final_reset > now_epoch else int(prev_snap.get("start_epoch") or 0)

                if final_reset or util_val is not None:
                    db.save_account_live_window(acc_id, {
                        "start_epoch": final_start,
                        "reset_epoch": final_reset,
                        "utilization": util_val if util_val is not None else prev_snap.get("utilization"),
                        "models": list(prev_snap.get("models") or []),
                        "source": "extension",
                    })
                if util_val is not None and util_val >= 100.0:
                    db.mark_account_exhausted(
                        acc_id,
                        minutes=300,
                        reset_until_utc=resets_dt.isoformat() if resets_dt else None,
                    )
            except Exception as lw_err:
                logger.debug(f"Extension live_window_usage save skipped: {lw_err}")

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

    return locals()
