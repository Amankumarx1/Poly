"""workspace.py — Projects, prompt templates, knowledge RAG, and workspace bundle routes."""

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


def register_workspace_routes(app):
    """Register routes onto the Flask app preserving canonical endpoint names."""
    # ==========================================
    # API: Projects, Prompts, Knowledge & Workspace Export
    # ==========================================

    @app.route("/api/projects", methods=["GET", "POST"])
    @login_required
    def api_projects():
        user = get_current_user()
        if request.method == "GET":
            return jsonify({"projects": db.list_projects(user["email"])})
        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload."}), 400
        data = raw_data
        name = security.sanitise_title(str(data.get("name") or "").strip())
        if not name:
            return jsonify({"error": "Project name is required."}), 400
        desc = security.sanitise_text(str(data.get("description") or "").strip(), 500)
        sp = security.sanitise_text(str(data.get("system_prompt") or "").strip(), security.MAX_SYSTEM_PROMPT_LEN)
        pid = db.create_project(user["email"], name=name, description=desc, system_prompt=sp)
        return jsonify({"success": True, "project_id": pid}), 201


    @app.route("/api/projects/<project_id>", methods=["PATCH", "DELETE"])
    @login_required
    def api_project_item(project_id: str):
        user = get_current_user()
        if request.method == "DELETE":
            return jsonify({"success": db.delete_project(project_id, user["email"])})
        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload."}), 400
        data = raw_data
        ok = db.update_project(
            project_id,
            user["email"],
            name=security.sanitise_title(str(data["name"])) if "name" in data and data["name"] is not None else None,
            description=security.sanitise_text(str(data["description"]), 500) if "description" in data and data["description"] is not None else None,
            system_prompt=security.sanitise_text(str(data["system_prompt"]), security.MAX_SYSTEM_PROMPT_LEN) if "system_prompt" in data and data["system_prompt"] is not None else None,
        )
        return jsonify({"success": ok})


    @app.route("/api/prompts", methods=["GET", "POST"])
    @login_required
    def api_prompts():
        user = get_current_user()
        if request.method == "GET":
            return jsonify({"prompts": db.list_prompt_templates(user["email"])})
        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload."}), 400
        data = raw_data
        name = security.sanitise_title(str(data.get("name") or "").strip())
        content = security.sanitise_text(str(data.get("content") or "").strip(), 24000)
        if not name or not content:
            return jsonify({"error": "Prompt name and content are required."}), 400
        tid = db.create_prompt_template(
            user["email"],
            name=name,
            content=content,
            category=security.sanitise_text(str(data.get("category") or "general").strip(), 32),
            description=security.sanitise_text(str(data.get("description") or "").strip(), 240),
            is_system_preset=bool(data.get("is_system_preset", False)),
        )
        return jsonify({"success": True, "prompt_id": tid}), 201


    @app.route("/api/prompts/<tpl_id>", methods=["PATCH", "DELETE"])
    @login_required
    def api_prompt_item(tpl_id: str):
        user = get_current_user()
        if request.method == "DELETE":
            return jsonify({"success": db.delete_prompt_template(tpl_id, user["email"])})
        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload."}), 400
        data = raw_data
        name = security.sanitise_title(str(data.get("name") or "").strip())
        content = security.sanitise_text(str(data.get("content") or "").strip(), 24000)
        if not name or not content:
            return jsonify({"error": "Prompt name and content are required."}), 400
        ok = db.update_prompt_template(
            tpl_id,
            user["email"],
            name=name,
            content=content,
            category=security.sanitise_text(str(data.get("category") or "general").strip(), 32),
            description=security.sanitise_text(str(data.get("description") or "").strip(), 240),
        )
        return jsonify({"success": ok})


    def _extract_knowledge_text(raw_bytes: bytes, filename: str, mimetype: str) -> str:
        """Extract clean searchable text from uploaded PDF or plain-text/code files."""
        ext = os.path.splitext(filename or "")[1].lower()
        if ext == ".pdf" or mimetype == "application/pdf":
            ok_pdf, err_pdf = security.verify_file_magic(raw_bytes, "application/pdf", filename)
            if not ok_pdf:
                raise ValueError(err_pdf)
            try:
                import fitz
                doc = fitz.open(stream=raw_bytes, filetype="pdf")
                parts = []
                acc = 0
                for p in doc[:40]:
                    t = p.get_text("text") or ""
                    parts.append(t)
                    acc += len(t)
                    if acc >= 400_000:
                        break
                txt = "\n".join(parts).strip()[:400_000]
                doc.close()
                if txt:
                    return txt
            except Exception:
                pass
            from pypdf import PdfReader
            import io as _io
            reader = PdfReader(_io.BytesIO(raw_bytes))
            parts = []
            acc = 0
            for p in reader.pages[:40]:
                t = (p.extract_text() or "").strip()
                parts.append(t)
                acc += len(t)
                if acc >= 400_000:
                    break
            return "\n".join(parts).strip()[:400_000]

        allowed_text_exts = {".txt", ".md", ".py", ".js", ".ts", ".json", ".csv", ".yaml", ".yml", ".html", ".css", ".sql", ".log"}
        if ext not in allowed_text_exts and not mimetype.startswith("text/"):
            raise ValueError("Allowed formats: PDF, Markdown, TXT, CSV, JSON, YAML, HTML, CSS, SQL, Python, JS/TS.")
        if b"\x00" in raw_bytes[:2048]:
            raise ValueError("Binary file cannot be indexed as text.")
        return raw_bytes.decode("utf-8", errors="ignore").strip()


    @app.route("/api/knowledge", methods=["GET", "POST"])
    @login_required
    @security.limiter.limit("30 per minute")
    def api_knowledge():
        user = get_current_user()
        if request.method == "GET":
            pid = (request.args.get("project_id") or "").strip() or None
            return jsonify({"docs": db.list_knowledge_docs(user["email"], project_id=pid)})

        if "file" in request.files and request.files["file"].filename:
            f = request.files["file"]
            filename = secure_filename(f.filename)
            if not filename or not security.is_safe_filename(filename):
                return jsonify({"error": "Invalid filename."}), 400
            raw_bytes = f.read()
            if len(raw_bytes) > 15 * 1024 * 1024:
                return jsonify({"error": "Knowledge file exceeds 15 MB limit."}), 400
            try:
                content_text = _extract_knowledge_text(raw_bytes, filename, f.mimetype or "")
            except ValueError as ve:
                return jsonify({"error": str(ve)}), 400
            title = security.sanitise_title((request.form.get("title") or filename).strip())
            project_id = (request.form.get("project_id") or "").strip()
            media_type = f.mimetype or "text/plain"
        else:
            data, jerr = _get_json_dict()
            if jerr:
                return jerr
            title = security.sanitise_title((data.get("title") or "").strip())
            content_text = security.sanitise_text((data.get("content") or "").strip(), 400_000)
            filename = secure_filename(data.get("filename") or f"{title[:32]}.md") or "note.md"
            project_id = (data.get("project_id") or "").strip()
            media_type = "text/markdown"

        if not content_text:
            return jsonify({"error": "No extractable text found in document."}), 400
        if project_id and not db.get_project(project_id, user["email"]):
            return jsonify({"error": "Project not found"}), 404

        doc_id = db.add_knowledge_doc(
            user_email=user["email"],
            title=title or filename,
            filename=filename,
            content_text=content_text[:400_000],
            media_type=media_type,
            project_id=project_id,
        )
        return jsonify({"success": True, "doc_id": doc_id}), 201


    @app.route("/api/knowledge/search", methods=["GET"])
    @login_required
    def api_knowledge_search():
        user = get_current_user()
        q = (request.args.get("q") or "").strip()
        pid = (request.args.get("project_id") or "").strip()
        return jsonify({"hits": db.search_knowledge(user["email"], q, project_id=pid, limit=6)})


    @app.route("/api/knowledge/<doc_id>", methods=["DELETE"])
    @login_required
    def api_knowledge_delete(doc_id: str):
        user = get_current_user()
        return jsonify({"success": db.delete_knowledge_doc(doc_id, user["email"])})


    @app.route("/api/workspace/export", methods=["GET"])
    @login_required
    def api_workspace_export():
        """Download a sanitized JSON backup of conversations, projects, prompts, and non-secret settings."""
        user = get_current_user()
        bundle = db.export_workspace_bundle(user["email"])
        payload = json.dumps(bundle, indent=2, default=str).encode("utf-8")
        return Response(
            payload,
            mimetype="application/json; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="poly_workspace_export.json"',
                "Cache-Control": "no-store",
            },
        )


    @app.route("/api/workspace/import", methods=["POST"])
    @login_required
    @security.limiter.limit("10 per minute")
    def api_workspace_import():
        """Dry-run preview or idempotent merge of a `poly-workspace-export-v1` JSON bundle."""
        user = get_current_user()
        if (request.content_length or 0) > 10 * 1024 * 1024:
            return jsonify({"error": "Workspace import bundle exceeds 10 MB limit."}), 413
        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload."}), 400
        data = raw_data
        ok_depth, depth_msg = security.check_json_depth(data, max_depth=12)
        if not ok_depth:
            return jsonify({"error": depth_msg}), 400
        bundle = data.get("bundle") if isinstance(data.get("bundle"), dict) else data
        apply_changes = bool(data.get("apply", False))
        try:
            summary = db.import_workspace_bundle(user["email"], bundle, apply=apply_changes)
            if apply_changes:
                security.log_security_audit(
                    "workspace_imported",
                    actor=user["email"],
                    detail=f"proj={summary.get('added_projects')} tpl={summary.get('added_prompts')} conv={summary.get('added_conversations')}",
                )
            return jsonify({"success": True, **summary}), 200
        except ValueError as ve:
            return jsonify({"error": str(ve)}), 400
        except Exception as exc:
            logger.exception("Workspace import error: %s", security.redact_secrets(str(exc)))
            return jsonify({"error": "Failed to import workspace bundle."}), 500

    return locals()
