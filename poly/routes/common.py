"""common.py — Shared route helpers and per-request caching utilities."""

import os
import requests
from flask import g, jsonify, request

from poly import db
from poly.config import Config


def _get_cached_accounts(owner_email: str | None = None, include_shared: bool = True) -> list[dict]:
    """Per-request cache for db.list_accounts so context_processor and view handlers never query accounts twice."""
    cache = getattr(g, "_poly_accounts_cache", None)
    if cache is None:
        cache = {}
        g._poly_accounts_cache = cache
    key = ((owner_email or "").strip().lower() if owner_email is not None else None, bool(include_shared))
    if key not in cache:
        cache[key] = db.list_accounts(owner_email=owner_email, include_shared=include_shared)
    return cache[key]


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


def _get_json_dict(allow_empty: bool = False) -> tuple[dict | None, tuple | None]:
    raw = request.get_json(silent=True)
    if raw is None:
        return ({}, None) if allow_empty else (None, (jsonify({"error": "Invalid JSON object payload."}), 400))
    if not isinstance(raw, dict):
        return None, (jsonify({"error": "Invalid JSON object payload."}), 400)
    return raw, None


def _is_allowed_extension_origin(origin: str) -> bool:
    """Return True when the request Origin belongs to an unpacked/installed browser extension."""
    if not origin:
        return False
    allowed_ext_id = os.getenv("POLY_EXTENSION_ID", "").strip()
    if allowed_ext_id:
        return origin == f"chrome-extension://{allowed_ext_id}"
    return origin.startswith("chrome-extension://") or origin.startswith("moz-extension://")
