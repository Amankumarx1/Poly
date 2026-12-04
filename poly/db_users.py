"""db_users.py — Local user accounts, password hashing, session epochs, and admin user controls."""

import hmac
import secrets
import sqlite3
import uuid
from typing import Any, Dict, List, Optional, Tuple
from poly.config import Config


def _db():
    import poly.db as _m
    return _m


# ==========================================
# Local Email & Password User Accounts
# ==========================================

_DUMMY_SCRYPT_SALT = b"poly-dummy-salt!"
_COMMON_PASSWORDS = {
    "password123", "qwertyuiop", "admin12345", "polyworkspace",
    "1234567890", "0987654321", "letmein1234", "welcome123",
}


def validate_password_strength(password: str) -> Tuple[bool, str]:
    """Enforce strong password rules (10-256 chars, 4+ distinct, non-sequential/common)."""
    raw = str(password or "")
    if len(raw) > 256:
        return False, "Password must not exceed 256 characters."
    lower = raw.strip().lower()
    weak_seq = (
        "01234567890123456789" in lower
        or (len(lower) >= 6 and lower in "98765432109876543210")
        or (len(lower) >= 6 and lower in "abcdefghijklmnopqrstuvwxyz")
    )
    if len(raw) < 10 or len(set(raw)) < 4 or weak_seq or lower in _COMMON_PASSWORDS:
        return False, "Password must be at least 10 characters with 4+ distinct characters and not sequential/common."
    return True, ""


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _db()._derive_scrypt(password.encode("utf-8"), salt, n=16384)
    return f"scrypt${salt.hex()}${digest.hex()}"


def _verify_password_hash(password: str, stored_hash: str) -> bool:
    if not stored_hash or not stored_hash.startswith("scrypt$"):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3:
        return False
    try:
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
        cand = _db()._derive_scrypt(password.encode("utf-8"), salt, n=16384)
        return hmac.compare_digest(cand, expected)
    except Exception:
        return False


def get_local_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    clean_email = (email or "").strip().lower()
    if not clean_email:
        return None
    conn = _db().get_db_connection()
    try:
        row = conn.execute(
            "SELECT id, email, name, role, is_active, created_at, last_login_at FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_local_user(email: str, password: str, name: str = "", role: str = "user") -> Dict[str, Any]:
    """Create a salted scrypt local account; raises ValueError on invalid input or conflict."""
    clean_email = (email or "").strip().lower()
    if not clean_email or "@" not in clean_email or len(clean_email) > 254:
        raise ValueError("Please enter a valid email address.")
    ok_pw, pw_err = validate_password_strength(password)
    if not ok_pw:
        raise ValueError(pw_err)
    clean_name = (name or "").strip()[:80] or clean_email.split("@", 1)[0]
    pw_hash = _hash_password(password)
    uid = str(uuid.uuid4())
    final_role = "admin" if Config.is_admin_email(clean_email) else (role if role in ("user", "admin") else "user")
    conn = _db().get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO users (id, email, name, password_hash, role, auth_provider, email_verified, is_active, created_at, updated_at, last_login_at)
                   VALUES (?, ?, ?, ?, ?, 'local', 0, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (uid, clean_email, clean_name, pw_hash, final_role),
            )
    except (sqlite3.IntegrityError, _db().PG_INTEGRITY_ERROR) as exc:
        raise ValueError("Unable to create account with that email address.") from exc
    finally:
        conn.close()
    return {"id": uid, "email": clean_email, "name": clean_name, "role": final_role}


def verify_local_user(email: str, password: str) -> Optional[Dict[str, Any]]:
    """Verify email + password with bounded scrypt work on missing/OAuth-only accounts."""
    clean_email = (email or "").strip().lower()
    raw_pw = str(password or "")
    if len(raw_pw) > 256:
        return None
    conn = _db().get_db_connection()
    try:
        row = conn.execute(
            "SELECT id, email, name, password_hash, role, auth_provider, is_active FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
        if not row or not row["password_hash"]:
            try:
                _db()._derive_scrypt(raw_pw.encode("utf-8"), _DUMMY_SCRYPT_SALT, n=16384)
            except Exception:
                pass
            return None
        if not row["is_active"] or not _verify_password_hash(raw_pw, row["password_hash"]):
            return None
        with conn:
            conn.execute("UPDATE users SET last_login_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (row["id"],))
        return {"id": row["id"], "email": row["email"], "name": row["name"], "role": row["role"]}
    finally:
        conn.close()


def upsert_user_account(
    email: str,
    name: str = "",
    picture: str = "",
    auth_provider: str = "google",
    email_verified: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Create or update a user record on OAuth / workspace login.
    Returns None if the existing user account has been deactivated by an admin.
    """
    clean_email = (email or "").strip().lower()
    if not clean_email or "@" not in clean_email:
        return None
    clean_name = (name or "").strip()[:80] or clean_email.split("@", 1)[0]
    clean_pic = (picture or "").strip()[:512]
    clean_prov = (auth_provider or "google").strip().lower()[:32]
    is_admin = Config.is_admin_email(clean_email)

    conn = _db().get_db_connection()
    try:
        existing = conn.execute(
            "SELECT id, email, name, role, auth_provider, is_active FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
        if existing:
            if not existing["is_active"]:
                return None
            next_role = "admin" if is_admin else (existing["role"] or "user")
            with conn:
                conn.execute(
                    """UPDATE users
                       SET name = ?, picture = COALESCE(NULLIF(?, ''), picture),
                           email_verified = CASE WHEN ? = 1 THEN 1 ELSE email_verified END,
                           role = ?, auth_provider = CASE WHEN COALESCE(auth_provider, '') IN ('', 'dev') THEN ? ELSE auth_provider END,
                           last_login_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
                       WHERE id = ?""",
                    (clean_name, clean_pic, 1 if email_verified else 0, next_role, clean_prov, existing["id"]),
                )
            return {"id": existing["id"], "email": clean_email, "name": clean_name, "role": next_role, "auth_provider": existing["auth_provider"] or clean_prov}

        uid = str(uuid.uuid4())
        role = "admin" if is_admin else "user"
        with conn:
            conn.execute(
                """INSERT INTO users (id, email, name, password_hash, role, auth_provider, picture, email_verified, is_active, created_at, updated_at, last_login_at)
                   VALUES (?, ?, ?, '', ?, ?, ?, ?, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (uid, clean_email, clean_name, role, clean_prov, clean_pic, 1 if email_verified else 0),
            )
        return {"id": uid, "email": clean_email, "name": clean_name, "role": role, "auth_provider": clean_prov}
    finally:
        conn.close()


def get_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    """Fetch public user profile/status from users table (never returns password_hash)."""
    clean_email = (email or "").strip().lower()
    if not clean_email:
        return None
    conn = _db().get_db_connection()
    try:
        row = conn.execute(
            """SELECT id, email, name, role, auth_provider, picture, email_verified, is_active,
                      (CASE WHEN COALESCE(password_hash, '') <> '' THEN 1 ELSE 0 END) AS has_password,
                      created_at, updated_at, last_login_at
               FROM users WHERE email = ?""",
            (clean_email,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_users(limit: int = 200) -> List[Dict[str, Any]]:
    """Return registered users and per-user resource counts for Admin User Directory."""
    conn = _db().get_db_connection()
    try:
        rows = conn.execute(
            """SELECT u.id, u.email, u.name, u.role, u.auth_provider, u.email_verified, u.is_active,
                      u.created_at, u.last_login_at,
                      (SELECT COUNT(*) FROM conversations c WHERE LOWER(c.user_email) = LOWER(u.email)) AS conversation_count,
                      (SELECT COUNT(*) FROM claude_accounts a WHERE LOWER(a.owner_email) = LOWER(u.email)) AS account_count
               FROM users u
               ORDER BY COALESCE(u.last_login_at, u.created_at) DESC
               LIMIT ?""",
            (max(1, min(int(limit), 500)),),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def count_users() -> int:
    conn = _db().get_db_connection()
    try:
        row = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
        return int(row["c"]) if row else 0
    finally:
        conn.close()


def set_user_active(user_id: str, is_active: bool, acting_email: str = "") -> Tuple[bool, Optional[str]]:
    """Enable or suspend a user in the database and immediately revoke active cookies if suspended."""
    conn = _db().get_db_connection()
    try:
        row = conn.execute("SELECT id, email, role, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False, "User not found."
        target_email = (row["email"] or "").strip().lower()
        if not is_active and acting_email and target_email == acting_email.strip().lower():
            return False, "Cannot deactivate your own signed-in administrator account."
        with conn:
            conn.execute(
                "UPDATE users SET is_active = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (1 if is_active else 0, user_id),
            )
    finally:
        conn.close()
    if not is_active:
        _db().bump_user_session_epoch(target_email)
    return True, None


def change_user_password(email: str, current_password: str, new_password: str) -> Tuple[bool, str]:
    """Update or set a local password for a signed-in user and revoke older sessions."""
    clean_email = (email or "").strip().lower()
    ok_pw, pw_err = validate_password_strength(new_password)
    if not ok_pw:
        return False, pw_err
    conn = _db().get_db_connection()
    try:
        row = conn.execute("SELECT id, email, password_hash FROM users WHERE email = ?", (clean_email,)).fetchone()
        if not row:
            return False, "User record not found in database."
        if row["password_hash"] and not _verify_password_hash(str(current_password or ""), row["password_hash"]):
            return False, "Current password is incorrect."
        new_hash = _hash_password(new_password)
        with conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (new_hash, row["id"]),
            )
    finally:
        conn.close()
    _db().bump_user_session_epoch(clean_email)
    return True, "Password updated. Other sessions have been signed out."


def admin_reset_user_password(user_id: str, new_password: str) -> Tuple[bool, str]:
    """Admin-initiated password reset with session epoch invalidation."""
    ok_pw, pw_err = validate_password_strength(new_password)
    if not ok_pw:
        return False, pw_err
    new_hash = _hash_password(new_password)
    conn = _db().get_db_connection()
    try:
        row = conn.execute("SELECT id, email FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False, "User not found."
        target_email = (row["email"] or "").strip().lower()
        with conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (new_hash, user_id),
            )
    finally:
        conn.close()
    _db().bump_user_session_epoch(target_email)
    return True, f"Password updated for {target_email}."


def get_user_password_fingerprint(email: str) -> Optional[Dict[str, Any]]:
    """Return user identity and a non-secret password hash prefix for stateless reset token binding."""
    clean_email = (email or "").strip().lower()
    if not clean_email:
        return None
    conn = _db().get_db_connection()
    try:
        row = conn.execute(
            "SELECT id, email, name, is_active, auth_provider, password_hash FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        raw_hash = d.pop("password_hash", "") or ""
        d["password_hash_prefix"] = raw_hash[:16]
        return d
    finally:
        conn.close()


def reset_user_password_with_token(email: str, new_password: str) -> Tuple[bool, str]:
    """Update a user's password via verified self-service token and invalidate prior sessions/tokens."""
    clean_email = (email or "").strip().lower()
    ok_pw, pw_err = validate_password_strength(new_password)
    if not ok_pw:
        return False, pw_err
    new_hash = _hash_password(new_password)
    conn = _db().get_db_connection()
    try:
        row = conn.execute("SELECT id, email, is_active FROM users WHERE email = ?", (clean_email,)).fetchone()
        if not row or not bool(row["is_active"]):
            return False, "Account unavailable for password reset."
        with conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (new_hash, row["id"]),
            )
    finally:
        conn.close()
    _db().bump_user_session_epoch(clean_email)
    return True, "Password updated. You can now sign in with your new password."


def set_user_role(user_id: str, role: str, acting_email: str = "") -> Tuple[bool, Optional[str]]:
    """Promote or demote a user role ('user' or 'admin'), guarding self-demotion and last active admin."""
    next_role = (role or "").strip().lower()
    if next_role not in ("user", "admin"):
        return False, "Role must be 'user' or 'admin'."
    conn = _db().get_db_connection()
    try:
        row = conn.execute("SELECT id, email, role, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False, "User not found."
        target_email = (row["email"] or "").strip().lower()
        if next_role != "admin":
            if acting_email and target_email == acting_email.strip().lower():
                return False, "Cannot demote your own active administrator account."
            if row["role"] == "admin":
                cnt_row = conn.execute(
                    "SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND is_active = 1"
                ).fetchone()
                if cnt_row and int(cnt_row["c"]) <= 1:
                    return False, "Cannot demote the last active administrator."
        with conn:
            conn.execute(
                "UPDATE users SET role = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (next_role, user_id),
            )
        return True, None
    finally:
        conn.close()


def delete_user_account(user_id: str, acting_email: str = "") -> Tuple[bool, str]:
    """Delete a single user record by admin request without touching other users' sign-up data."""
    conn = _db().get_db_connection()
    try:
        row = conn.execute("SELECT id, email, role, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False, "User not found."
        target_email = (row["email"] or "").strip().lower()
        if acting_email and target_email == acting_email.strip().lower():
            return False, "Cannot delete your own signed-in administrator account."
        if row["role"] == "admin" and row["is_active"]:
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND is_active = 1"
            ).fetchone()
            if cnt_row and int(cnt_row["c"]) <= 1:
                return False, "Cannot delete the last active administrator."
        with conn:
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    finally:
        conn.close()
    _db().bump_user_session_epoch(target_email)
    return True, f"Deleted user record for {target_email}."



