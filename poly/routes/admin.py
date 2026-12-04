"""admin.py — Settings, gateway, tokens, session/password management, admin users, and health routes."""

import base64
import io
import json
import logging
import os
import re
import time
import zipfile
import requests
from pathlib import Path
from flask import Response, jsonify, render_template, request, send_file, session
from werkzeug.utils import secure_filename

from poly import ai_router, db, provider_clients, security
from poly.auth import admin_required, get_current_user, is_admin_user, login_required
from poly.claude_client import claude_manager
from poly.config import Config
from poly.routes.common import _get_cached_accounts, _get_json_dict, _probe_gateway_status

logger = logging.getLogger("claude_chat")


def register_admin_routes(app):
    """Register routes onto the Flask app preserving canonical endpoint names."""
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


    def _read_recent_audit_entries(limit: int = 40):
        audit_path = Path(Config.LOG_DIR) / "security_audit.log"
        if not audit_path.exists():
            return []
        try:
            lines = [ln for ln in audit_path.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
            parsed = []
            for ln in lines[-max(1, min(int(limit), 200)):]:
                try:
                    item = json.loads(ln)
                    item["actor"] = security.redact_secrets(str(item.get("actor") or ""))
                    item["detail"] = security.redact_secrets(str(item.get("detail") or ""))[:200]
                    parsed.append(item)
                except Exception:
                    continue
            parsed.reverse()
            return parsed
        except Exception:
            return []

    @app.route("/admin")
    @admin_required
    def admin_console_view():
        """Dedicated administrator console for users, roles, audit logs, and pool health."""
        users = db.list_users()
        audit_ok, audit_count = security.verify_audit_log_chain()
        raw_accs = _get_cached_accounts(owner_email=None, include_shared=True)
        pool_summary = {
            "total": len(raw_accs),
            "active": len([a for a in raw_accs if a.get("is_active")]),
            "exhausted": len([a for a in raw_accs if a.get("is_exhausted")]),
            "providers": len({a.get("provider", "claude") for a in raw_accs if a.get("is_active")}),
        }
        db_status = {
            "backend": "PostgreSQL" if db.is_postgres() else "SQLite",
            "is_postgres": db.is_postgres(),
            "persistent": db.is_postgres() or not Config.IS_VERCEL,
            "user_count": len(users),
        }
        return render_template(
            "admin.html",
            db_users=users,
            db_status=db_status,
            pool_summary=pool_summary,
            gateway_info=_probe_gateway_status(),
            audit_chain_ok=audit_ok,
            audit_total=audit_count,
            audit_entries=_read_recent_audit_entries(40),
        )

    @app.route("/api/admin/users", methods=["GET", "POST"])
    @admin_required
    def api_admin_list_users():
        if request.method == "GET":
            return jsonify({"users": db.list_users()})
        actor = get_current_user()["email"]
        data, jerr = _get_json_dict()
        if jerr:
            return jerr
        email = str(data.get("email") or "").strip().lower()
        name = str(data.get("name") or "").strip()
        password = str(data.get("password") or "")
        role = str(data.get("role") or "user").strip().lower()
        try:
            created = db.create_local_user(email=email, password=password, name=name, role=role)
        except ValueError as ve:
            return jsonify({"error": str(ve)}), 400
        security.log_security_audit("admin_user_created", actor=actor, detail=f"email={created['email']} role={created['role']}")
        return jsonify({"success": True, "user": created}), 201


    @app.route("/api/admin/users/<user_id>", methods=["PATCH", "DELETE"])
    @admin_required
    def api_admin_update_user(user_id: str):
        actor = get_current_user()["email"]
        if request.method == "DELETE":
            ok, msg = db.delete_user_account(user_id, acting_email=actor)
            if not ok:
                return jsonify({"error": msg}), 400
            security.log_security_audit("admin_user_deleted", actor=actor, detail=f"user_id={user_id}")
            return jsonify({"success": True, "message": msg})

        data, jerr = _get_json_dict()
        if jerr:
            return jerr
        if "is_active" not in data and "role" not in data:
            return jsonify({"error": "Provide is_active and/or role to update."}), 400
        if "is_active" in data:
            ok, err = db.set_user_active(user_id, bool(data["is_active"]), acting_email=actor)
            if not ok:
                return jsonify({"error": err or "Failed to update active status."}), 400
            security.log_security_audit("admin_user_status", actor=actor, detail=f"user_id={user_id} active={bool(data['is_active'])}")
        if "role" in data:
            ok_r, err_r = db.set_user_role(user_id, str(data["role"]), acting_email=actor)
            if not ok_r:
                return jsonify({"error": err_r or "Failed to update role."}), 400
            security.log_security_audit("admin_user_role", actor=actor, detail=f"user_id={user_id} role={str(data['role']).lower()}")
        return jsonify({"success": True})


    @app.route("/api/admin/audit-logs", methods=["GET"])
    @admin_required
    def api_admin_audit_logs():
        ok, count = security.verify_audit_log_chain()
        return jsonify({"chain_ok": ok, "total_entries": count, "entries": _read_recent_audit_entries(60)})


    @app.route("/api/extension/download", methods=["GET"])
    @login_required
    def api_download_companion_extension():
        """Serve the clean, official-API companion MV3 extension folder as a zip archive."""
        ext_root = Path(Config.BASE_DIR) / "chrome-extension"
        if not ext_root.is_dir():
            return jsonify({"error": "Companion extension package unavailable."}), 404
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(ext_root.rglob("*")):
                if item.is_file():
                    rel = item.relative_to(ext_root).as_posix()
                    zf.write(item, arcname=f"poly-companion/{rel}")
        buf.seek(0)
        return send_file(
            buf,
            mimetype="application/zip",
            as_attachment=True,
            download_name="poly-companion-extension.zip",
        )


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
        return jsonify({"status": "healthy"})


    @app.route("/healthz")
    @admin_required
    @security.limiter.limit("30 per minute")
    def health_self_check():
        """Authenticated startup/self-check endpoint verifying SQLite integrity, vault crypto, and vendor SRI."""
        check = db.run_startup_self_check()
        return jsonify(check), (200 if check["ok"] else 503)

    return locals()
