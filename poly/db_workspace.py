"""db_workspace.py — Projects, Knowledge RAG FTS/GIN indexing, Prompt Library, and Workspace bundles."""

import json
import unicodedata
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional


def _db():
    import poly.db as _m
    return _m


# ==========================================
# Projects Operations
# ==========================================

def list_projects(user_email: str) -> List[Dict[str, Any]]:
    """Return user's projects along with conversation & knowledge document counts."""
    conn = _db().get_db_connection()
    try:
        rows = conn.execute(
            """SELECT p.*,
                 (SELECT COUNT(*) FROM conversations c WHERE c.project_id = p.id AND c.user_email = p.user_email) AS chat_count,
                 (SELECT COUNT(*) FROM knowledge_docs k WHERE k.project_id = p.id AND k.user_email = p.user_email) AS doc_count
               FROM projects p
               WHERE p.user_email = ?
               ORDER BY p.updated_at DESC""",
            (user_email,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_project(project_id: str, user_email: Optional[str] = None) -> Optional[Dict[str, Any]]:
    if not project_id:
        return None
    conn = _db().get_db_connection()
    try:
        if user_email:
            row = conn.execute("SELECT * FROM projects WHERE id = ? AND user_email = ?", (project_id, user_email)).fetchone()
        else:
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_project(user_email: str, name: str, description: str = "", system_prompt: str = "") -> str:
    pid = str(uuid.uuid4())
    conn = _db().get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO projects (id, user_email, name, description, system_prompt, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (pid, user_email, name.strip(), description.strip(), system_prompt.strip()),
            )
        return pid
    finally:
        conn.close()


def update_project(project_id: str, user_email: str, name: Optional[str] = None, description: Optional[str] = None, system_prompt: Optional[str] = None) -> bool:
    conn = _db().get_db_connection()
    try:
        fields, vals = [], []
        if name is not None:
            fields.append("name = ?"); vals.append(name.strip())
        if description is not None:
            fields.append("description = ?"); vals.append(description.strip())
        if system_prompt is not None:
            fields.append("system_prompt = ?"); vals.append(system_prompt.strip())
        if not fields:
            return False
        fields.append("updated_at = CURRENT_TIMESTAMP")
        vals.extend([project_id, user_email])
        with conn:
            cur = conn.execute(f"UPDATE projects SET {', '.join(fields)} WHERE id = ? AND user_email = ?", tuple(vals))
            return cur.rowcount > 0
    finally:
        conn.close()


def delete_project(project_id: str, user_email: str) -> bool:
    conn = _db().get_db_connection()
    try:
        with conn:
            conn.execute("UPDATE conversations SET project_id = '' WHERE project_id = ? AND user_email = ?", (project_id, user_email))
            conn.execute("UPDATE knowledge_docs SET project_id = '' WHERE project_id = ? AND user_email = ?", (project_id, user_email))
            cur = conn.execute("DELETE FROM projects WHERE id = ? AND user_email = ?", (project_id, user_email))
            return cur.rowcount > 0
    finally:
        conn.close()


# ==========================================
# Knowledge & Files Indexing Operations
# ==========================================

def _chunk_text(text: str, chunk_size: int = 1200, overlap: int = 150) -> List[str]:
    clean = (text or "").strip()
    if not clean:
        return []
    chunks = []
    pos = 0
    step = max(200, chunk_size - overlap)
    while pos < len(clean) and len(chunks) < 250:
        piece = clean[pos : pos + chunk_size].strip()
        if piece:
            chunks.append(piece)
        pos += step
    return chunks


def add_knowledge_doc(
    user_email: str,
    title: str,
    filename: str,
    content_text: str,
    media_type: str = "text/plain",
    project_id: str = "",
) -> str:
    doc_id = str(uuid.uuid4())
    chunks = _chunk_text(content_text)
    conn = _db().get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO knowledge_docs (id, user_email, project_id, title, filename, media_type, char_count, chunk_count, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)""",
                (doc_id, user_email, project_id or "", title.strip(), filename.strip(), media_type, len(content_text), len(chunks)),
            )
            pg_mode = _db().is_postgres()
            for idx, piece in enumerate(chunks):
                chunk_id = str(uuid.uuid4())
                conn.execute(
                    """INSERT INTO knowledge_chunks (id, doc_id, project_id, chunk_index, content)
                       VALUES (?, ?, ?, ?, ?)""",
                    (chunk_id, doc_id, project_id or "", idx, piece),
                )
                if not pg_mode:
                    conn.execute(
                        """INSERT INTO knowledge_chunks_fts (chunk_id, doc_id, user_email, project_id, title, content)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        (chunk_id, doc_id, user_email, project_id or "", title.strip(), piece),
                    )
        return doc_id
    finally:
        conn.close()


def list_knowledge_docs(user_email: str, project_id: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = _db().get_db_connection()
    try:
        if project_id:
            rows = conn.execute(
                """SELECT k.*, COALESCE(p.name, '') AS project_name
                   FROM knowledge_docs k
                   LEFT JOIN projects p ON k.project_id = p.id
                   WHERE k.user_email = ? AND k.project_id = ?
                   ORDER BY k.created_at DESC""",
                (user_email, project_id),
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT k.*, COALESCE(p.name, '') AS project_name
                   FROM knowledge_docs k
                   LEFT JOIN projects p ON k.project_id = p.id
                   WHERE k.user_email = ?
                   ORDER BY k.created_at DESC""",
                (user_email,),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def delete_knowledge_doc(doc_id: str, user_email: str) -> bool:
    conn = _db().get_db_connection()
    try:
        with conn:
            if not _db().is_postgres():
                conn.execute("DELETE FROM knowledge_chunks_fts WHERE doc_id = ? AND user_email = ?", (doc_id, user_email))
            cur = conn.execute("DELETE FROM knowledge_docs WHERE id = ? AND user_email = ?", (doc_id, user_email))
            return cur.rowcount > 0
    finally:
        conn.close()


def search_knowledge(
    user_email: str,
    query: str,
    project_id: str = "",
    limit: int = 4,
) -> List[Dict[str, Any]]:
    """Retrieve the highest-scoring indexed knowledge chunks via Postgres GIN / SQLite FTS5 BM25 (with token fallback)."""
    import re as _re
    words = [w.lower() for w in _re.findall(r"[A-Za-z0-9_]{2,}", query or "")]
    conn = _db().get_db_connection()
    try:
        # 1. Primary path: Postgres tsvector GIN ranking or SQLite FTS5 BM25 ranking
        if words:
            if _db().is_postgres():
                pg_q = " ".join(words[:12])
                try:
                    if project_id:
                        fts_rows = conn.execute(
                            """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id,
                                      ts_rank(to_tsvector('english', kc.content), plainto_tsquery('english', ?)) AS rank_score
                               FROM knowledge_chunks kc
                               JOIN knowledge_docs kd ON kc.doc_id = kd.id
                               WHERE to_tsvector('english', kc.content) @@ plainto_tsquery('english', ?)
                                 AND kd.user_email = ?
                                 AND (kd.project_id = ? OR kd.project_id = '')
                               ORDER BY (kd.project_id = ?) DESC, rank_score DESC
                               LIMIT ?""",
                            (pg_q, pg_q, user_email, project_id, project_id, limit),
                        ).fetchall()
                    else:
                        fts_rows = conn.execute(
                            """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id,
                                      ts_rank(to_tsvector('english', kc.content), plainto_tsquery('english', ?)) AS rank_score
                               FROM knowledge_chunks kc
                               JOIN knowledge_docs kd ON kc.doc_id = kd.id
                               WHERE to_tsvector('english', kc.content) @@ plainto_tsquery('english', ?)
                                 AND kd.user_email = ?
                               ORDER BY rank_score DESC
                               LIMIT ?""",
                            (pg_q, pg_q, user_email, limit),
                        ).fetchall()
                    if fts_rows:
                        return [{k: r[k] for k in ("content", "chunk_index", "title", "filename", "project_id")} for r in fts_rows]
                except Exception:
                    pass
            else:
                fts_expr = " OR ".join(f'"{w}"*' for w in words[:12])
                try:
                    if project_id:
                        fts_rows = conn.execute(
                            """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id,
                                      bm25(knowledge_chunks_fts) AS rank_score
                               FROM knowledge_chunks_fts
                               JOIN knowledge_chunks kc ON kc.id = knowledge_chunks_fts.chunk_id
                               JOIN knowledge_docs kd ON kd.id = knowledge_chunks_fts.doc_id
                               WHERE knowledge_chunks_fts MATCH ?
                                 AND knowledge_chunks_fts.user_email = ?
                                 AND (knowledge_chunks_fts.project_id = ? OR knowledge_chunks_fts.project_id = '')
                               ORDER BY (knowledge_chunks_fts.project_id = ?) DESC, rank_score ASC
                               LIMIT ?""",
                            (fts_expr, user_email, project_id, project_id, limit),
                        ).fetchall()
                    else:
                        fts_rows = conn.execute(
                            """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id,
                                      bm25(knowledge_chunks_fts) AS rank_score
                               FROM knowledge_chunks_fts
                               JOIN knowledge_chunks kc ON kc.id = knowledge_chunks_fts.chunk_id
                               JOIN knowledge_docs kd ON kd.id = knowledge_chunks_fts.doc_id
                               WHERE knowledge_chunks_fts MATCH ?
                                 AND knowledge_chunks_fts.user_email = ?
                               ORDER BY rank_score ASC
                               LIMIT ?""",
                            (fts_expr, user_email, limit),
                        ).fetchall()
                    if fts_rows:
                        return [{k: r[k] for k in ("content", "chunk_index", "title", "filename", "project_id")} for r in fts_rows]
                except Exception:
                    pass

        # 2. Fallback path: substring/project-priority scan
        if project_id:
            rows = conn.execute(
                """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id
                   FROM knowledge_chunks kc
                   JOIN knowledge_docs kd ON kc.doc_id = kd.id
                   WHERE kd.user_email = ? AND (kd.project_id = ? OR kd.project_id = '')
                   ORDER BY (kd.project_id = ?) DESC, kc.chunk_index ASC
                   LIMIT 200""",
                (user_email, project_id, project_id),
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id
                   FROM knowledge_chunks kc
                   JOIN knowledge_docs kd ON kc.doc_id = kd.id
                   WHERE kd.user_email = ?
                   ORDER BY kd.created_at DESC, kc.chunk_index ASC
                   LIMIT 160""",
                (user_email,),
            ).fetchall()

        if not rows:
            return []

        scored = []
        for r in rows:
            txt_low = r["content"].lower()
            title_low = r["title"].lower()
            score = sum(2 if w in title_low else 0 for w in words) + sum(txt_low.count(w) for w in words)
            if project_id and r["project_id"] == project_id:
                score += 1
            if score > 0 or (project_id and r["project_id"] == project_id and not words):
                scored.append((score, dict(r)))

        scored.sort(key=lambda item: item[0], reverse=True)
        return [item[1] for item in scored[:limit]]
    finally:
        conn.close()


# ==========================================
# Prompt Library
# ==========================================


def list_prompt_templates(user_email: str) -> List[Dict[str, Any]]:
    conn = _db().get_db_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM prompt_templates WHERE user_email = ? ORDER BY is_system_preset DESC, updated_at DESC",
            (user_email,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def create_prompt_template(user_email: str, name: str, content: str, category: str = "general", description: str = "", is_system_preset: bool = False) -> str:
    tid = str(uuid.uuid4())
    conn = _db().get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO prompt_templates (id, user_email, name, category, description, content, is_system_preset, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (tid, user_email, name.strip(), category.strip().lower() or "general", description.strip(), content.strip(), 1 if is_system_preset else 0),
            )
        return tid
    finally:
        conn.close()


def update_prompt_template(tpl_id: str, user_email: str, name: str, content: str, category: str = "general", description: str = "") -> bool:
    conn = _db().get_db_connection()
    try:
        with conn:
            cur = conn.execute(
                """UPDATE prompt_templates
                   SET name = ?, content = ?, category = ?, description = ?, updated_at = CURRENT_TIMESTAMP
                   WHERE id = ? AND user_email = ?""",
                (name.strip(), content.strip(), category.strip().lower() or "general", description.strip(), tpl_id, user_email),
            )
            return cur.rowcount > 0
    finally:
        conn.close()


def delete_prompt_template(tpl_id: str, user_email: str) -> bool:
    conn = _db().get_db_connection()
    try:
        with conn:
            cur = conn.execute("DELETE FROM prompt_templates WHERE id = ? AND user_email = ?", (tpl_id, user_email))
            return cur.rowcount > 0
    finally:
        conn.close()


# ==========================================
# Workspace Export Bundle (Zero Secrets)
# ==========================================

def export_workspace_bundle(user_email: str) -> Dict[str, Any]:
    """Export all user conversations, messages, projects, prompts, and non-secret settings cleanly."""
    convs = _db().list_conversations(user_email)
    conv_ids = [c["id"] for c in convs]
    messages_by_conv: Dict[str, List[Dict[str, Any]]] = {}
    for cid in conv_ids:
        messages_by_conv[cid] = _db().get_messages(cid)

    safe_settings = _db().get_all_settings()
    for secret_k in list(safe_settings.keys()):
        if (
            secret_k in ("gateway_api_key", "app_access_pin_hash", "ext_pairing_token", "session_epoch")
            or secret_k.startswith("user_epoch:")
        ):
            safe_settings.pop(secret_k, None)

    return {
        "schema": "poly-workspace-export-v1",
        "exported_at": datetime.utcnow().isoformat() + "Z",
        "user_email": user_email,
        "projects": list_projects(user_email),
        "prompt_templates": list_prompt_templates(user_email),
        "knowledge_docs": list_knowledge_docs(user_email),
        "conversations": convs,
        "messages": messages_by_conv,
        "settings": safe_settings,
    }


def _norm_import_text(val: Any, max_len: int) -> str:
    txt = unicodedata.normalize("NFC", str(val or "")).replace("\x00", "")
    return txt[:max_len]


def _sanitize_import_timestamp(val: Any) -> Optional[str]:
    import re as _re
    if not isinstance(val, str):
        return None
    s = val.strip()
    if _re.fullmatch(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?", s):
        return s[:40]
    return None


def _nfc_normalize_bundle(obj: Any) -> Any:
    """Normalize dict keys & string values to Unicode NFC before schema allowlist & ID checks."""
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj).replace("\x00", "")
    if isinstance(obj, list):
        return [_nfc_normalize_bundle(x) for x in obj]
    if isinstance(obj, dict):
        return {unicodedata.normalize("NFC", str(k)): _nfc_normalize_bundle(v) for k, v in obj.items()}
    return obj


def import_workspace_bundle(
    user_email: str,
    bundle: Dict[str, Any],
    apply: bool = False,
) -> Dict[str, Any]:
    """
    Validate and idempotently merge a `poly-workspace-export-v1` bundle into the signed-in user's workspace.
    Enforces depth/pollution checks, pre-allowlist Unicode NFC canonicalization, and strict field allowlists.
    When `apply=False`, performs a non-mutating dry-run and returns counts of new items.
    """
    from poly import security as _sec

    if not isinstance(bundle, dict):
        raise ValueError("Unsupported bundle format (expected schema 'poly-workspace-export-v1').")

    ok_depth, depth_msg = _sec.check_json_depth(bundle, max_depth=12)
    if not ok_depth:
        raise ValueError(depth_msg)

    bundle = _nfc_normalize_bundle(bundle)
    ok_depth_norm, depth_msg_norm = _sec.check_json_depth(bundle, max_depth=12)
    if not ok_depth_norm:
        raise ValueError(depth_msg_norm)

    if bundle.get("schema") != "poly-workspace-export-v1":
        raise ValueError("Unsupported bundle format (expected schema 'poly-workspace-export-v1').")

    allowed_top = {"schema", "exported_at", "user_email", "projects", "prompt_templates", "knowledge_docs", "conversations", "messages", "settings"}
    extra_top = set(bundle.keys()) - allowed_top
    if extra_top:
        raise ValueError(f"Unexpected bundle keys rejected: {', '.join(sorted(extra_top)[:5])}")

    projects = bundle.get("projects") if isinstance(bundle.get("projects"), list) else []
    prompts = bundle.get("prompt_templates") if isinstance(bundle.get("prompt_templates"), list) else []
    convs = bundle.get("conversations") if isinstance(bundle.get("conversations"), list) else []
    msgs_map = bundle.get("messages") if isinstance(bundle.get("messages"), dict) else {}

    if len(projects) > 100 or len(prompts) > 200 or len(convs) > 500:
        raise ValueError("Workspace bundle exceeds item safety limits (max 100 projects, 200 prompts, 500 chats).")

    allowed_proj = {"id", "name", "description", "system_prompt", "created_at", "updated_at"}
    allowed_prompt = {"id", "name", "category", "description", "content", "is_system_preset", "created_at", "updated_at"}
    allowed_conv = {"id", "title", "system_prompt", "selected_model", "effort", "optimize_prompt", "project_id", "created_at", "updated_at"}
    allowed_msg = {"id", "role", "content", "model_used", "account_id", "account_name", "fallback_occurred", "fallback_details", "attachments", "provider_used", "route_reason", "optimized_prompt", "compare_group_id", "created_at"}

    for item in projects:
        if not isinstance(item, dict) or (set(item.keys()) - allowed_proj):
            raise ValueError("Invalid or unpermitted fields in imported project record.")
    for item in prompts:
        if not isinstance(item, dict) or (set(item.keys()) - allowed_prompt):
            raise ValueError("Invalid or unpermitted fields in imported prompt record.")
    for item in convs:
        if not isinstance(item, dict) or (set(item.keys()) - allowed_conv):
            raise ValueError("Invalid or unpermitted fields in imported conversation record.")

    conn = _db().get_db_connection()
    try:
        existing_pids = {
            r[0]
            for r in conn.execute("SELECT id FROM projects WHERE user_email = ?", (user_email,)).fetchall()
        }
        existing_tids = {
            r[0]
            for r in conn.execute("SELECT id FROM prompt_templates WHERE user_email = ?", (user_email,)).fetchall()
        }
        existing_cids = {
            r[0]
            for r in conn.execute("SELECT id FROM conversations WHERE user_email = ?", (user_email,)).fetchall()
        }
        existing_mids = {
            r[0]
            for r in conn.execute(
                """SELECT m.id FROM messages m
                   JOIN conversations c ON m.conversation_id = c.id
                   WHERE c.user_email = ?""",
                (user_email,),
            ).fetchall()
        }
        global_cids = {r[0] for r in conn.execute("SELECT id FROM conversations").fetchall()}

        new_projects = [p for p in projects if isinstance(p, dict) and p.get("id") and str(p["id"]) not in existing_pids]
        new_prompts = [t for t in prompts if isinstance(t, dict) and t.get("id") and str(t["id"]) not in existing_tids]
        new_convs = [c for c in convs if isinstance(c, dict) and c.get("id") and str(c["id"]) not in global_cids]

        valid_conv_ids = existing_cids | {str(c["id"]) for c in new_convs}
        new_msgs = []
        for cid, msg_list in msgs_map.items():
            if cid not in valid_conv_ids or not isinstance(msg_list, list):
                continue
            for m in msg_list:
                if not isinstance(m, dict) or (set(m.keys()) - allowed_msg):
                    raise ValueError("Invalid or unpermitted fields in imported message record.")
                atts = m.get("attachments")
                if isinstance(atts, list) and len(atts) > 10:
                    raise ValueError("Imported message exceeds maximum 10 attachments limit.")
                if m.get("id") and str(m["id"]) not in existing_mids:
                    new_msgs.append((cid, m))
                    if len(new_msgs) > 5000:
                        raise ValueError("Workspace bundle exceeds 5000 message import safety cap.")

        summary = {
            "dry_run": not apply,
            "added_projects": len(new_projects),
            "added_prompts": len(new_prompts),
            "added_conversations": len(new_convs),
            "added_messages": len(new_msgs),
        }
        if not apply:
            return summary

        with conn:
            for p in new_projects:
                conn.execute(
                    """INSERT INTO projects (id, user_email, name, description, system_prompt, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                       ON CONFLICT DO NOTHING""",
                    (
                        _norm_import_text(p["id"], 64),
                        user_email,
                        _norm_import_text(p.get("name") or "Imported Project", 120),
                        _norm_import_text(p.get("description") or "", 500),
                        _norm_import_text(p.get("system_prompt") or "", 8000),
                    ),
                )
            for t in new_prompts:
                conn.execute(
                    """INSERT INTO prompt_templates (id, user_email, name, category, description, content, is_system_preset, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                       ON CONFLICT DO NOTHING""",
                    (
                        _norm_import_text(t["id"], 64),
                        user_email,
                        _norm_import_text(t.get("name") or "Imported Prompt", 120),
                        _norm_import_text(t.get("category") or "general", 32),
                        _norm_import_text(t.get("description") or "", 240),
                        _norm_import_text(t.get("content") or "", 24000),
                        1 if t.get("is_system_preset") else 0,
                    ),
                )
            for c in new_convs:
                conn.execute(
                    """INSERT INTO conversations (id, user_email, title, system_prompt, selected_model, effort, optimize_prompt, project_id, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, CURRENT_TIMESTAMP), COALESCE(?, CURRENT_TIMESTAMP))
                       ON CONFLICT DO NOTHING""",
                    (
                        _norm_import_text(c["id"], 64),
                        user_email,
                        _norm_import_text(c.get("title") or "Imported Chat", 200),
                        _norm_import_text(c.get("system_prompt") or "", 8000),
                        _norm_import_text(c.get("selected_model") or "auto", 120),
                        _norm_import_text(c.get("effort") or "medium", 16),
                        1 if c.get("optimize_prompt", 1) else 0,
                        _norm_import_text(c.get("project_id") or "", 64),
                        _sanitize_import_timestamp(c.get("created_at")),
                        _sanitize_import_timestamp(c.get("updated_at")),
                    ),
                )
            for cid, m in new_msgs:
                role = "assistant" if m.get("role") == "assistant" else "user"
                atts = m.get("attachments")
                atts_json = json.dumps(atts) if isinstance(atts, list) else (str(atts) if atts else "[]")
                conn.execute(
                    """INSERT INTO messages
                       (id, conversation_id, role, content, model_used, account_id, account_name, fallback_occurred, fallback_details, attachments, provider_used, route_reason, optimized_prompt, compare_group_id, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, CURRENT_TIMESTAMP))
                       ON CONFLICT DO NOTHING""",
                    (
                        str(m["id"]),
                        str(cid),
                        role,
                        str(m.get("content") or ""),
                        m.get("model_used"),
                        str(m.get("account_id") or ""),
                        str(m.get("account_name") or ""),
                        1 if m.get("fallback_occurred") else 0,
                        str(m.get("fallback_details") or ""),
                        atts_json,
                        str(m.get("provider_used") or "claude"),
                        str(m.get("route_reason") or ""),
                        str(m.get("optimized_prompt") or ""),
                        str(m.get("compare_group_id") or ""),
                        _sanitize_import_timestamp(m.get("created_at")),
                    ),
                )
        return summary
    finally:
        conn.close()
