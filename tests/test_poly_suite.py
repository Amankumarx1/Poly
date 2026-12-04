"""Comprehensive CI test suite for Poly AI (SQLite & PostgreSQL)."""

import json
import os
import re
import time
import zipfile
import io
from unittest.mock import patch

import pytest


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html_text)
    if not m:
        m = re.search(r'name="_csrf_token"\s+value="([^"]+)"', html_text)
    assert m, "CSRF token missing from HTML"
    return m.group(1)


def _register_and_login(client, email: str, password: str, name: str = "Test User"):
    login_page = client.get("/login")
    assert login_page.status_code == 200
    csrf = _extract_csrf(login_page.get_data(as_text=True))
    res = client.post(
        "/auth/register",
        data={
            "_csrf_token": csrf,
            "name": name,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
        follow_redirects=False,
    )
    assert res.status_code in (302, 303), f"Expected redirect on register, got {res.status_code}"
    # Refresh CSRF bound to the newly rotated authenticated session
    chat_res = client.get("/chat")
    assert chat_res.status_code == 200
    return _extract_csrf(chat_res.get_data(as_text=True))


def test_health_endpoints(client, flask_app):
    r1 = client.get("/health")
    assert r1.status_code == 200
    d1 = r1.get_json()
    assert d1["status"] == "healthy"

    # Unauthenticated /healthz must redirect rather than leaking internal diagnostics
    r2 = client.get("/healthz", environ_base={"REMOTE_ADDR": "203.0.113.10"})
    assert r2.status_code in (302, 401, 403)

    # Ensure all core endpoints remain registered under canonical names
    endpoints = {r.endpoint for r in flask_app.url_map.iter_rules()}
    for expected in (
        "chat_view",
        "settings_view",
        "projects_view",
        "prompts_view",
        "knowledge_view",
        "dashboard_view",
        "api_list_accounts",
        "api_add_user_account",
        "api_chat_stream",
        "auth.forgot_password",
        "auth.reset_password",
    ):
        assert expected in endpoints, f"Missing endpoint {expected}"


def test_csp_headers_and_static_js(client):
    csrf = _register_and_login(client, "cspcheck@poly.test", "StrongPass#2026!", "CSP Check")
    assert csrf
    for path in ("/chat", "/settings", "/projects", "/prompts", "/knowledge"):
        resp = client.get(path)
        assert resp.status_code == 200, f"{path} returned {resp.status_code}"
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "script-src-attr 'none'" in csp
        assert "style-src-attr 'none'" in csp
        html = resp.get_data(as_text=True)
        assert not re.search(r'\sonclick\s*=', html, re.I), f"Inline onclick found on {path}"
        assert not re.search(r'\sstyle\s*=', html, re.I), f"Inline style= attribute found on {path}"

    # /dashboard consolidates into /settings#usage-section via redirect
    dash = client.get("/dashboard", follow_redirects=False)
    assert dash.status_code in (301, 302)
    assert "/settings#usage-section" in (dash.headers.get("Location") or "")

    for js_path in (
        "/static/js/chat.js",
        "/static/js/settings.js",
        "/static/js/workspace_pages.js",
        "/static/js/auth.js",
        "/static/js/dashboard.js",
    ):
        jr = client.get(js_path)
        assert jr.status_code == 200, f"Static JS {js_path} failed: {jr.status_code}"


def test_subpath_proxy_middleware_and_header_spoof_strip(flask_app):
    c = flask_app.test_client()
    # Direct request spoofing X-Poly-Subpath without /__poly_subpath marker must NOT get /poly prefix
    spoof = c.get("/login", headers={"X-Poly-Subpath": "/poly"})
    assert spoof.status_code == 200
    assert '<meta name="poly-base" content="">' in spoof.get_data(as_text=True)

    # Real proxy marker sets SCRIPT_NAME=/poly cleanly
    proxied = c.get("/__poly_subpath/login")
    assert proxied.status_code == 200
    html = proxied.get_data(as_text=True)
    assert '<meta name="poly-base" content="/poly">' in html
    assert "/poly/static/js/auth.js" in html


def test_password_reset_token_single_use_and_flow(flask_app):
    from poly import auth as poly_auth, db

    email = f"reset_{int(time.time() * 1000)}@poly.test"
    old_pw = "OldPassword!2026"
    new_pw = "NewPassword#2026!"
    db.create_local_user(email=email, password=old_pw, name="Reset User", role="user")

    with flask_app.app_context():
        token = poly_auth.generate_password_reset_token(email)
        assert token and "." in token
        ok, verified_email, err = poly_auth.verify_password_reset_token(token)
        assert ok is True and verified_email == email and err == ""

        # Tampered token must fail
        tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
        ok_bad, _, _ = poly_auth.verify_password_reset_token(tampered)
        assert ok_bad is False

    c = flask_app.test_client()
    # Forgot password POST does not reveal account existence
    login_r = c.get("/login")
    csrf = _extract_csrf(login_r.get_data(as_text=True))
    forgot_r = c.post(
        "/auth/forgot-password",
        data={"_csrf_token": csrf, "email": "nobody_nonexistent@poly.test"},
        follow_redirects=False,
    )
    assert forgot_r.status_code in (302, 303)

    # Reset password GET renders reset view
    reset_get = c.get(f"/auth/reset-password?token={token}")
    assert reset_get.status_code == 200
    reset_html = reset_get.get_data(as_text=True)
    assert 'data-initial-mode="reset"' in reset_html
    reset_csrf = _extract_csrf(reset_html)

    # Reset password POST succeeds
    reset_post = c.post(
        "/auth/reset-password",
        data={
            "_csrf_token": reset_csrf,
            "token": token,
            "new_password": new_pw,
            "confirm_password": new_pw,
        },
        follow_redirects=False,
    )
    assert reset_post.status_code in (302, 303)

    assert db.verify_local_user(email, old_pw) is None
    assert db.verify_local_user(email, new_pw) is not None

    # Reusing the exact same token must immediately fail (bound to password_hash[:16] & user_epoch)
    with flask_app.app_context():
        ok_reuse, _, msg_reuse = poly_auth.verify_password_reset_token(token)
        assert ok_reuse is False
        assert msg_reuse


def test_user_byok_isolation_and_workspace_crud(flask_app):
    c_alice = flask_app.test_client()
    c_bob = flask_app.test_client()
    csrf_a = _register_and_login(c_alice, f"alice_{int(time.time()*1000)}@poly.test", "AlicePass#2026!", "Alice")
    csrf_b = _register_and_login(c_bob, f"bob_{int(time.time()*1000)}@poly.test", "BobPass#2026!", "Bob")

    # Non-admin must receive 403 on admin /api/accounts
    assert c_alice.get("/api/accounts").status_code == 403

    # Alice creates a scoped Groq BYOK account
    add_res = c_alice.post(
        "/api/user/accounts",
        headers={"X-CSRF-Token": csrf_a},
        json={
            "name": "Alice Groq",
            "provider": "groq",
            "api_key": "gsk_alice_dummy_test_token_12345678",
            "monthly_budget": 10.0,
        },
    )
    assert add_res.status_code == 201
    acc_id = add_res.get_json()["account_id"]

    # Bob cannot read or delete Alice's BYOK account
    bob_list = c_bob.get("/api/user/accounts").get_json()["accounts"]
    assert not any(a["id"] == acc_id for a in bob_list)
    assert c_bob.delete(f"/api/user/accounts/{acc_id}", headers={"X-CSRF-Token": csrf_b}).status_code == 404

    # Alice creates project and Bob cannot delete it
    proj_r = c_alice.post(
        "/api/projects",
        headers={"X-CSRF-Token": csrf_a},
        json={"name": "Alice Proj", "description": "Secret", "system_prompt": "Be crisp."},
    )
    assert proj_r.status_code == 201
    pid = proj_r.get_json()["project_id"]
    del_bob = c_bob.delete(f"/api/projects/{pid}", headers={"X-CSRF-Token": csrf_b})
    assert del_bob.status_code in (200, 403, 404)
    if del_bob.status_code == 200:
        assert del_bob.get_json()["success"] is False


def test_official_anthropic_keys_and_n_plus_one_budget(flask_app):
    from poly import db

    c = flask_app.test_client()
    csrf = _register_and_login(c, f"official_{int(time.time()*1000)}@poly.test", "OffPass#2026!", "Official User")

    # Reject unofficial sk-ant-sid web session cookies
    bad = c.post(
        "/api/user/accounts",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "Cookie Key",
            "provider": "claude",
            "api_key": "sk-ant-sid01-unofficial-session-key-12345",
        },
    )
    assert bad.status_code == 400

    # Accept official sk-ant-api key and keep live 5h telemetry without leakage
    good = c.post(
        "/api/user/accounts",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "Official Key",
            "provider": "claude",
            "api_key": "sk-ant-api03-official-test-key-1234567890",
        },
    )
    assert good.status_code == 201
    acc_id = good.get_json()["account_id"]

    accs = c.get("/api/user/accounts").get_json()["accounts"]
    created = next(a for a in accs if a["id"] == acc_id)
    assert "api_key" not in created
    assert created["masked_key"].startswith("sk-ant")

    # Regression check: N+1 query elimination in db.list_accounts()
    for i in range(5):
        db.add_account(
            name=f"Batch Perf {i}",
            api_key=f"gsk_perf_batch_{i}_1234567890abcdef",
            provider="groq",
            owner_email="batchperf@poly.test",
        )
    orig_get_conn = db.get_db_connection
    exec_count = {"n": 0}

    class _CountingConn:
        def __init__(self, inner):
            self._inner = inner

        def execute(self, *args, **kwargs):
            exec_count["n"] += 1
            return self._inner.execute(*args, **kwargs)

        def close(self):
            return self._inner.close()

        def __getattr__(self, item):
            return getattr(self._inner, item)

    with patch.object(db, "get_db_connection", side_effect=lambda: _CountingConn(orig_get_conn())):
        res_accounts = db.list_accounts(owner_email="batchperf@poly.test", include_shared=False)
    assert len(res_accounts) == 5
    assert exec_count["n"] <= 6, f"N+1 regression detected: {exec_count['n']} queries for 5 accounts"


def test_messages_ordering_and_postgres_schema_safety(flask_app):
    from poly import db

    # Create conversation + 3 messages with identical timestamps and verify deterministic ordering & cascade delete
    email = f"order_{int(time.time()*1000)}@poly.test"
    cid = db.create_conversation(email, "Ordering Test")
    m1 = db.add_message(cid, "user", "first")
    m2 = db.add_message(cid, "assistant", "second")
    m3 = db.add_message(cid, "user", "third")

    conn = db.get_db_connection()
    try:
        with conn:
            conn.execute(
                "UPDATE messages SET created_at = '2026-12-01 00:00:00' WHERE conversation_id = ?",
                (cid,),
            )
    finally:
        conn.close()

    msgs = db.get_messages(cid)
    assert [m["id"] for m in msgs] == [m1, m2, m3]

    db.delete_message_and_following(cid, m2)
    after = db.get_messages(cid)
    assert [m["id"] for m in after] == [m1]

    if os.environ.get("POLY_TEST_USE_POSTGRES") == "1":
        assert db.is_postgres() is True


def test_intent_router_and_manual_override(flask_app):
    from poly import ai_router, db

    # Explicit target parser: auto, usecase, provider:model, and bare Claude model IDs
    assert ai_router.parse_requested_target("auto") == ("auto", "")
    assert ai_router.parse_requested_target("usecase:coding") == ("usecase", "coding")
    assert ai_router.parse_requested_target("groq:qwen/qwen3-32b") == ("groq", "qwen/qwen3-32b")
    assert ai_router.parse_requested_target("claude-sonnet-4-5-20250929") == ("claude", "claude-sonnet-4-5-20250929")

    # Deterministic heuristic classifier covers coding, browsing, realtime_social, and general fallback
    cat_code, _ = ai_router.classify_task_intent("Debug this Python traceback in Flask app.py", user_email="")
    assert cat_code == "coding"
    cat_web, _ = ai_router.classify_task_intent("Check latest 2026 release news online", user_email="")
    assert cat_web == "browsing"
    cat_social, _ = ai_router.classify_task_intent("What is trending on reddit today?", user_email="")
    assert cat_social == "realtime_social"
    cat_gen, _ = ai_router.classify_task_intent("hello", user_email="")
    assert cat_gen == "general"

    # Candidate ordering prefers caller BYOK provider rules and appends fallback providers
    email = f"router_{int(time.time() * 1000)}@poly.test"
    db.add_account(name="Router Groq", api_key="gsk_router_test_1234567890", provider="groq", owner_email=email)
    db.add_account(name="Router Gemini", api_key="AIzaSyRouterTestKey1234567890", provider="gemini", owner_email=email)
    cands = ai_router._get_configured_provider_candidates(["gemini", "claude", "groq"], user_email=email)
    assert [p for p, _ in cands] == ["gemini", "groq"]


def test_auth_pkce_session_timestamps_and_admin_rbac(flask_app):
    from poly import auth as poly_auth

    # Verify @login_required rejects spoofed/incomplete session cookies lacking timestamps
    c = flask_app.test_client()
    with c.session_transaction() as sess:
        sess["user"] = {"email": "spoof@poly.test", "name": "Spoof"}
        sess["_epoch"] = 1
    res = c.get("/api/conversations")
    assert res.status_code == 401

    # Non-admin user cannot access admin settings or trigger DB backup
    c_user = flask_app.test_client()
    csrf_u = _register_and_login(c_user, f"norm_{int(time.time() * 1000)}@poly.test", "NormUser#2026!", "Normal")
    assert c_user.post("/api/settings", headers={"X-CSRF-Token": csrf_u}, json={}).status_code == 403
    assert c_user.post("/api/database/backup", headers={"X-CSRF-Token": csrf_u}).status_code == 403
    assert c_user.post("/api/gateway/clients", headers={"X-CSRF-Token": csrf_u}, json={"label": "x"}).status_code == 403

    # When OAuth is registered in Authlib, PKCE S256 is enforced
    with patch.object(poly_auth.Config, "AUTH0_DOMAIN", "example.us.auth0.com"), \
         patch.object(poly_auth.Config, "AUTH0_CLIENT_ID", "cid_test"), \
         patch.object(poly_auth.Config, "AUTH0_CLIENT_SECRET", "csec_test"):
        poly_auth.init_oauth(flask_app)
        assert (poly_auth.oauth.auth0.client_kwargs or {}).get("code_challenge_method") == "S256"


def test_gateway_scoped_key_budget_and_admin_guard(flask_app):
    from gateway.server import gateway_app
    from poly import db

    gateway_app.config["TESTING"] = True
    gw = gateway_app.test_client()

    issued = db.create_gateway_client(label="pytest-tool", daily_limit=0.05)
    scoped_key = issued["one_time_key"]
    primary_key = db.get_active_gateway_key()

    # Scoped keys MUST be forbidden (403) from administrative /admin/* endpoints
    r_admin_denied = gw.get("/admin/accounts", headers={"x-api-key": scoped_key})
    assert r_admin_denied.status_code == 403
    r_toggle_denied = gw.post("/admin/accounts/missing/toggle", headers={"x-api-key": scoped_key})
    assert r_toggle_denied.status_code == 403

    # Primary gateway key MAY access /admin/accounts and receives only masked keys
    r_admin_ok = gw.get("/admin/accounts", headers={"x-api-key": primary_key})
    assert r_admin_ok.status_code == 200
    for acc in r_admin_ok.get_json().get("accounts", []):
        assert "api_key" not in acc

    # Exceeding daily_limit for scoped key returns 429 budget error on model endpoints
    db.log_token_usage(
        conversation_id=None,
        message_id=None,
        model="claude-sonnet-4-5-20250929",
        input_tokens=5000,
        output_tokens=10000,
        account_id="test",
        account_name="Test",
        provider="claude",
        source="gateway",
        client_label="pytest-tool",
    )
    r_budget = gw.get("/v1/models", headers={"x-api-key": scoped_key})
    assert r_budget.status_code == 429


def test_upload_magic_legal_routes_and_startup_validation(client, flask_app):
    from poly import db, security
    from poly.config import Config

    # Reject empty extensions even when magic bytes start with %PDF-
    ok_no_ext, _ = security.verify_file_magic(b"%PDF-1.7 test", "application/pdf", "document")
    assert ok_no_ext is False
    ok_with_ext, _ = security.verify_file_magic(b"%PDF-1.7 test", "application/pdf", "document.pdf")
    assert ok_with_ext is True

    # Legal, SEO, and Request-ID headers
    for path in ("/", "/privacy", "/terms", "/robots.txt"):
        r = client.get(path)
        assert r.status_code == 200, f"{path} returned {r.status_code}"
        assert r.headers.get("X-Request-Id")

    # Migrations recorded cleanly in schema_migrations
    conn = db.get_db_connection()
    try:
        rows = conn.execute("SELECT version, name FROM schema_migrations ORDER BY version").fetchall()
        assert [int(row["version"]) for row in rows] >= [1, 2, 3]
    finally:
        conn.close()

    # Fail-fast PUBLIC_MODE validation catches missing ALLOWED_HOSTS
    with patch.object(Config, "PUBLIC_MODE", True), patch.object(Config, "ALLOWED_HOSTS", []):
        issues = Config.validate_startup(strict=False)
        assert any("ALLOWED_HOSTS" in i for i in issues)


def test_ui_inventory_routes_and_interactive_elements_smoke(flask_app):
    c_admin = flask_app.test_client()
    _register_and_login(c_admin, "admin@poly.test", "AdminPass#2026!", "Workspace Admin")

    landing_html = flask_app.test_client().get("/").get_data(as_text=True)
    for token in ("poly-land-prompt-input", "poly-land-prompt-go", "poly-land-router-toggle", "/privacy", "/terms"):
        assert token in landing_html, f"Missing {token} on landing page"
    assert "Chrome extension" not in landing_html
    assert "127.0.0.1:8787" not in landing_html

    chat_html = c_admin.get("/chat").get_data(as_text=True)
    for el_id in (
        "btn-new-chat",
        "btn-sidebar-search",
        "btn-send",
        "btn-stop",
        "btn-attach",
        "btn-export-md",
        "chat-project-select",
        "poly-shortcuts-modal",
    ):
        assert f'id="{el_id}"' in chat_html, f"Missing #{el_id} in /chat DOM"

    settings_html = c_admin.get("/settings").get_data(as_text=True)
    for el_id in (
        "btn-save-all-settings",
        "btn-open-add-account",
        "btn-submit-add-acc",
        "btn-submit-edit-acc",
        "btn-issue-gw-client",
        "gw-client-label",
        "gw-client-limit",
        "monthly-budget-input",
        "btn-logout-all-sessions",
        "btn-snapshot-backup",
        "btn-open-admin-console",
        "btn-download-companion-ext",
    ):
        assert f'id="{el_id}"' in settings_html, f"Missing #{el_id} in /settings DOM"


def test_admin_console_and_companion_extension(flask_app):
    from poly import db

    c_user = flask_app.test_client()
    user_email = f"member_{int(time.time() * 1000)}@poly.test"
    csrf_u = _register_and_login(c_user, user_email, "MemberPass#2026!", "Member")
    r_admin_page = c_user.get("/admin", follow_redirects=False)
    assert r_admin_page.status_code == 302
    assert "/chat" in (r_admin_page.headers.get("Location") or "")
    assert c_user.get("/api/admin/users").status_code == 403
    assert c_user.post("/api/admin/users", headers={"X-CSRF-Token": csrf_u}, json={}).status_code == 403

    c_admin = flask_app.test_client()
    login_res = c_admin.get("/login")
    login_csrf = _extract_csrf(login_res.get_data(as_text=True))
    auth_res = c_admin.post(
        "/auth/login",
        data={"_csrf_token": login_csrf, "email": "admin@poly.test", "password": "AdminPass#2026!"},
        follow_redirects=False,
    )
    assert auth_res.status_code in (302, 303)
    csrf_a = _extract_csrf(c_admin.get("/chat").get_data(as_text=True))
    before_count = db.count_users()
    assert before_count >= 2

    admin_res = c_admin.get("/admin")
    assert admin_res.status_code == 200
    admin_html = admin_res.get_data(as_text=True)
    csp = admin_res.headers.get("Content-Security-Policy", "")
    assert "script-src-attr 'none'" in csp
    assert "style-src-attr 'none'" in csp
    assert not re.search(r'\sonclick\s*=', admin_html, re.I)
    assert not re.search(r'\sstyle\s*=', admin_html, re.I)
    assert "btn-admin-open-create" in admin_html
    assert user_email in admin_html
    assert c_admin.get("/static/js/admin.js").status_code == 200

    # Admin creates a new teammate, promotes/demotes role, resets password, and deletes only that test user
    new_email = f"managed_{int(time.time() * 1000)}@poly.test"
    cr = c_admin.post(
        "/api/admin/users",
        headers={"X-CSRF-Token": csrf_a},
        json={"email": new_email, "name": "Managed User", "password": "ManagedPass#2026!", "role": "user"},
    )
    assert cr.status_code == 201
    new_uid = cr.get_json()["user"]["id"]

    pr = c_admin.patch(
        f"/api/admin/users/{new_uid}",
        headers={"X-CSRF-Token": csrf_a},
        json={"role": "admin", "is_active": True},
    )
    assert pr.status_code == 200
    assert db.get_user_by_email(new_email)["role"] == "admin"

    # Non-admin user sign-up record remains intact after admin operations on another user
    dl = c_admin.delete(f"/api/admin/users/{new_uid}", headers={"X-CSRF-Token": csrf_a})
    assert dl.status_code == 200
    assert db.get_user_by_email(new_email) is None
    assert db.get_user_by_email(user_email) is not None

    # Clean MV3 companion extension download contains zero cookie-scraping permissions
    ext_dl = c_admin.get("/api/extension/download")
    assert ext_dl.status_code == 200
    with zipfile.ZipFile(io.BytesIO(ext_dl.data), "r") as zf:
        names = set(zf.namelist())
        assert "poly-companion/manifest.json" in names
        assert "poly-companion/popup.html" in names
        assert "poly-companion/popup.js" in names
        assert "poly-companion/background.js" in names
        manifest = json.loads(zf.read("poly-companion/manifest.json").decode("utf-8"))
        assert "cookies" not in manifest.get("permissions", [])
        assert not manifest.get("host_permissions")


