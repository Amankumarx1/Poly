"""accounts.py — Unified account pool, per-user BYOK management, and provider credential probing."""

import logging
from flask import jsonify, request

from poly import db, provider_clients, security
from poly.auth import admin_required, get_current_user, login_required
from poly.config import Config
from poly.routes.common import _get_json_dict

logger = logging.getLogger("claude_chat")


def _strip_secret_fields(account: dict) -> dict:
    return {k: v for k, v in account.items() if k not in ("api_key", "cf_cookies", "org_uuid")}


def _validate_official_provider_key(provider: str, api_key: str) -> tuple[bool, str]:
    if provider == "claude" and api_key.startswith("sk-ant-sid"):
        return False, "Unofficial web session keys (sk-ant-sid) are unsupported. Enter an official Anthropic API key (sk-ant-api...)."
    return True, ""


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

    ok_key, key_err = _validate_official_provider_key(provider, api_key)
    if not ok_key:
        return None, (jsonify({"error": key_err}), 400)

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

    clean_key = data["api_key"].strip() if data.get("api_key") is not None and str(data["api_key"]).strip() else None
    if clean_key:
        ok_key, key_err = _validate_official_provider_key(clean_provider or "claude", clean_key)
        if not ok_key:
            return None, (jsonify({"error": key_err}), 400)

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
        "api_key": clean_key,
        "monthly_budget": clean_budget,
        "is_active": data.get("is_active"),
        "provider": clean_provider,
        "default_model": security.sanitise_text(data["default_model"], 100) if data.get("default_model") is not None else None,
        "base_url": clean_base_url,
        "role_tags": security.sanitise_text(data["role_tags"], 200) if data.get("role_tags") is not None else None,
    }, None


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


def _probe_credentials_payload():
    data, jerr = _get_json_dict()
    if jerr:
        return jsonify({"ok": False, "message": "Invalid JSON object payload."}), 400
    provider = (data.get("provider") or "claude").strip().lower()
    if provider not in Config.PROVIDER_CATALOG:
        return jsonify({"ok": False, "message": f"Unsupported provider '{provider}'."}), 400
    api_key = (data.get("api_key") or "").strip()
    model = (data.get("model") or "").strip()
    base_url = (data.get("base_url") or "").strip()
    if not api_key:
        return jsonify({"ok": False, "message": "API key is required to test."}), 400
    ok_key, key_err = _validate_official_provider_key(provider, api_key)
    if not ok_key:
        return jsonify({"ok": False, "message": key_err}), 400
    ok_url, url_err = security.validate_provider_base_url(base_url)
    if not ok_url:
        return jsonify({"ok": False, "message": url_err}), 400
    ok, msg = provider_clients.test_provider_connection(provider=provider, api_key=api_key, model=model, base_url=base_url)
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)


def register_accounts_routes(app):
    """Register shared-pool (admin) and scoped BYOK (user) account management endpoints."""

    # ---- Admin shared pool endpoints ----

    @app.route("/api/accounts", methods=["GET"])
    @admin_required
    def api_list_accounts():
        accounts = [_strip_secret_fields(a) for a in db.list_accounts()]
        return jsonify({"accounts": accounts})

    @app.route("/api/accounts/sync-5h", methods=["POST"])
    @admin_required
    @security.limiter.limit("20 per minute")
    def api_sync_accounts_5h():
        accounts = [_strip_secret_fields(a) for a in db.list_accounts()]
        return jsonify({
            "success": True,
            "synced_count": 0,
            "accounts": accounts,
            "window_5h": db.summarize_window_5h(accounts),
        })

    @app.route("/api/accounts", methods=["POST"])
    @admin_required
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
        acc = db.get_account(account_id)
        if not acc:
            return jsonify({"error": "Account not found."}), 404
        data, jerr = _get_json_dict()
        if jerr:
            return jerr
        parsed, err = _parse_and_validate_account_patch(data)
        if err:
            return err
        if parsed["api_key"] and (parsed["provider"] or acc.get("provider") or "claude") == "claude":
            ok_key, key_err = _validate_official_provider_key("claude", parsed["api_key"])
            if not ok_key:
                return jsonify({"error": key_err}), 400
        db.update_account(account_id, **parsed)
        return jsonify({"success": True})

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

    @app.route("/api/accounts/test-all", methods=["POST"])
    @admin_required
    def api_test_all_accounts():
        return jsonify({"results": _run_accounts_test_all(db.list_accounts())})

    @app.route("/api/providers/test", methods=["POST"])
    @admin_required
    @security.limiter.limit("20 per minute")
    def api_test_provider_credentials():
        return _probe_credentials_payload()

    @app.route("/api/accounts/<account_id>", methods=["DELETE"])
    @admin_required
    def api_delete_account(account_id: str):
        return jsonify({"success": db.delete_account(account_id)})

    # ---- Per-user scoped BYOK endpoints ----

    @app.route("/api/user/accounts", methods=["GET"])
    @login_required
    def api_list_user_accounts():
        if not Config.ALLOW_USER_BYOK:
            return jsonify({"accounts": [], "byok_enabled": False})
        user_email = get_current_user()["email"].strip().lower()
        accounts = [_strip_secret_fields(a) for a in db.list_accounts(owner_email=user_email, include_shared=False)]
        return jsonify({"accounts": accounts, "byok_enabled": True})

    @app.route("/api/user/accounts", methods=["POST"])
    @login_required
    @security.limiter.limit("30 per minute")
    def api_add_user_account():
        if not Config.ALLOW_USER_BYOK:
            return jsonify({"error": "Personal API keys (BYOK) are disabled on this workspace."}), 403
        user_email = get_current_user()["email"].strip().lower()
        if len(db.list_accounts(owner_email=user_email, include_shared=False)) >= 20:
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
        user_email = get_current_user()["email"].strip().lower()
        acc = db.get_account(account_id)
        if not acc or acc.get("owner_email") != user_email:
            return jsonify({"error": "Account not found."}), 404
        data, jerr = _get_json_dict()
        if jerr:
            return jerr
        parsed, err = _parse_and_validate_account_patch(data)
        if err:
            return err
        if parsed["api_key"] and (parsed["provider"] or acc.get("provider") or "claude") == "claude":
            ok_key, key_err = _validate_official_provider_key("claude", parsed["api_key"])
            if not ok_key:
                return jsonify({"error": key_err}), 400
        db.update_account(account_id, **parsed)
        return jsonify({"success": True})

    @app.route("/api/user/accounts/<account_id>/test", methods=["POST"])
    @login_required
    @security.limiter.limit("20 per minute")
    def api_test_user_account(account_id: str):
        user_email = get_current_user()["email"].strip().lower()
        acc = db.get_account(account_id)
        if not acc or acc.get("owner_email") != user_email:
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
        user_email = get_current_user()["email"].strip().lower()
        accounts = db.list_accounts(owner_email=user_email, include_shared=False)
        return jsonify({"results": _run_accounts_test_all(accounts)})

    @app.route("/api/user/accounts/sync-5h", methods=["POST"])
    @login_required
    @security.limiter.limit("20 per minute")
    def api_sync_user_accounts_5h():
        user_email = get_current_user()["email"].strip().lower()
        accounts = [_strip_secret_fields(a) for a in db.list_accounts(owner_email=user_email, include_shared=False)]
        return jsonify({
            "success": True,
            "synced_count": 0,
            "accounts": accounts,
            "window_5h": db.summarize_window_5h(accounts),
        })

    @app.route("/api/user/accounts/<account_id>", methods=["DELETE"])
    @login_required
    def api_delete_user_account(account_id: str):
        user_email = get_current_user()["email"].strip().lower()
        acc = db.get_account(account_id)
        if not acc or acc.get("owner_email") != user_email:
            return jsonify({"error": "Account not found."}), 404
        return jsonify({"success": db.delete_account(account_id)})

    @app.route("/api/user/providers/test", methods=["POST"])
    @login_required
    @security.limiter.limit("20 per minute")
    def api_test_user_provider_credentials():
        if not Config.ALLOW_USER_BYOK:
            return jsonify({"ok": False, "message": "Personal API keys (BYOK) are disabled."}), 403
        return _probe_credentials_payload()

    return locals()
