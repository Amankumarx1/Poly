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
