"""chat.py — Conversation CRUD, SSE chat streaming/compare/regeneration, and upload routes."""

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


def register_chat_routes(app):
    """Register routes onto the Flask app preserving canonical endpoint names."""
    # ==========================================
    # API: Conversation Management
    # ==========================================

    @app.route("/api/conversations", methods=["GET"])
    @login_required
    def api_list_conversations():
        user = get_current_user()
        query = request.args.get("q", "")
        conversations = db.list_conversations(user["email"], query=query)
        return jsonify({"conversations": conversations})


    @app.route("/api/conversations", methods=["POST"])
    @login_required
    def api_create_conversation():
        user = get_current_user()
        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload"}), 400
        data = raw_data
        title = security.sanitise_title(str(data.get("title") or "New Chat").strip()) or "New Chat"
        system_prompt = security.sanitise_text(str(data.get("system_prompt") or "").strip(), security.MAX_SYSTEM_PROMPT_LEN)
        model = security.sanitise_text(str(data.get("model") or "auto").strip(), 120) or "auto"
        effort = str(data.get("effort") or "medium").strip().lower()
        if effort not in ("low", "medium", "high", "extra", "max"):
            effort = "medium"
        optimize_prompt = data.get("optimize_prompt", True)
        req_project_id = str(data.get("project_id") or "").strip()
        if req_project_id and not db.get_project(req_project_id, user["email"]):
            return jsonify({"error": "Project not found"}), 404

        conv_id = db.create_conversation(
            user_email=user["email"],
            title=title,
            system_prompt=system_prompt,
            model=model,
            effort=effort,
            optimize_prompt=bool(optimize_prompt),
            project_id=req_project_id,
        )
        return jsonify({"success": True, "conversation_id": conv_id}), 201


    @app.route("/api/conversations/<conv_id>", methods=["GET"])
    @login_required
    def api_get_conversation(conv_id: str):
        user = get_current_user()
        conv = db.get_conversation(conv_id, user["email"])
        if not conv:
            return jsonify({"error": "Conversation not found"}), 404
        messages = db.get_messages(conv_id)
        return jsonify({"conversation": conv, "messages": messages})


    @app.route("/api/conversations/<conv_id>", methods=["PATCH"])
    @login_required
    def api_update_conversation(conv_id: str):
        user = get_current_user()
        conv = db.get_conversation(conv_id, user["email"])
        if not conv:
            return jsonify({"error": "Conversation not found"}), 404

        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload"}), 400
        data = raw_data
        clean_title = security.sanitise_title(str(data["title"])) if data.get("title") is not None else None
        clean_sys = security.sanitise_text(str(data["system_prompt"]), security.MAX_SYSTEM_PROMPT_LEN) if data.get("system_prompt") is not None else None
        clean_effort = None
        if data.get("effort") is not None:
            cand_eff = str(data["effort"]).strip().lower()
            clean_effort = cand_eff if cand_eff in ("low", "medium", "high", "extra", "max") else "medium"
        clean_project_id = None
        if "project_id" in data and data["project_id"] is not None:
            clean_project_id = str(data["project_id"]).strip()
            if clean_project_id and not db.get_project(clean_project_id, user["email"]):
                return jsonify({"error": "Project not found"}), 404
        success = db.update_conversation(
            conv_id=conv_id,
            title=clean_title,
            system_prompt=clean_sys,
            selected_model=security.sanitise_text(data["model"], 120) if data.get("model") is not None else None,
            effort=clean_effort,
            optimize_prompt=data.get("optimize_prompt"),
            project_id=clean_project_id,
        )
        return jsonify({"success": success})


    @app.route("/api/conversations/<conv_id>", methods=["DELETE"])
    @login_required
    def api_delete_conversation(conv_id: str):
        user = get_current_user()
        success = db.delete_conversation(conv_id, user["email"])
        return jsonify({"success": success})


    @app.route("/api/conversations/<conv_id>/export", methods=["GET"])
    @login_required
    def api_export_conversation_markdown(conv_id: str):
        """Export a conversation thread cleanly as a downloadable Markdown (.md) document."""
        user = get_current_user()
        conv = db.get_conversation(conv_id, user["email"])
        if not conv:
            return jsonify({"error": "Conversation not found"}), 404

        messages = db.get_messages(conv_id)
        title = conv.get("title") or "Conversation"
        lines = [f"# {title}", ""]
        if conv.get("system_prompt"):
            lines.extend(["> **System Prompt:** " + conv["system_prompt"].replace("\n", "\n> "), ""])

        for msg in messages:
            role = msg.get("role", "user")
            if role == "user":
                lines.append("## You")
            else:
                prov = (msg.get("provider_used") or "claude").upper()
                model_used = msg.get("model_used") or ""
                acc_name = msg.get("account_name") or ""
                meta_parts = [prov]
                if model_used:
                    meta_parts.append(f"`{model_used}`")
                if acc_name:
                    meta_parts.append(acc_name)
                lines.append(f"## Assistant ({' · '.join(meta_parts)})")
                if msg.get("route_reason"):
                    lines.append(f"_Route: {msg['route_reason']}_")
                    lines.append("")

            lines.append((msg.get("content") or "").strip())
            lines.append("")
            lines.append("---")
            lines.append("")

        safe_slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", title).strip("_")[:48] or "chat"
        md_bytes = "\n".join(lines).encode("utf-8")
        return Response(
            md_bytes,
            mimetype="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_slug}.md"',
                "Cache-Control": "no-store",
            },
        )


    # ==========================================
    # API: Chat Streaming (SSE) & Regeneration
    # ==========================================

    def _make_sse_response(generator) -> Response:
        """Build a PEP 3333 compliant SSE streaming Response (no hop-by-hop headers)."""
        response = Response(generator, mimetype="text/event-stream")
        response.headers["Cache-Control"] = "no-cache"
        response.headers["X-Accel-Buffering"] = "no"
        return response


    def _stream_conv_sse(
        *,
        conv_id: str,
        user_msg_id: str,
        requested_model: str,
        system_prompt: str,
        history: list,
        user_prompt: str,
        attachments: list,
        account_id: str,
        effort: str,
        optimize_enabled: bool,
        compare_group_id: str = "",
        pre_optimized_override=None,
        user_email: str = "",
        project_id: str = "",
    ):
        """Shared SSE generator for /api/chat/stream, /api/chat/edit, and /api/chat/regenerate."""
        init_event = {
            "type": "init",
            "conversation_id": conv_id,
            "user_message_id": user_msg_id,
            "compare_group_id": compare_group_id,
        }
        yield f"data: {json.dumps(init_event)}\n\n"

        try:
            for event in ai_router.stream_routed_completion(
                conversation_id=conv_id,
                user_message_id=user_msg_id,
                requested_model=requested_model,
                system_prompt=system_prompt,
                history=history,
                new_user_message=user_prompt,
                attachments=attachments,
                requested_account_id=account_id,
                effort=effort,
                optimize_enabled=optimize_enabled,
                compare_group_id=compare_group_id,
                pre_optimized_override=pre_optimized_override,
                user_email=user_email,
                project_id=project_id,
            ):
                yield event
        except Exception as e:
            logger.exception("Error in chat stream: %s", security.redact_secrets(str(e)))
            yield f"data: {json.dumps({'type': 'error', 'message': security.redact_secrets(str(e))})}\n\n"


    @app.route("/api/chat/compare/init", methods=["POST"])
    @login_required
    @security.limiter.limit("30 per minute")
    def api_chat_compare_init():
        """Create the shared user message once and resolve a single shared prompt for both Compare branches."""
        import uuid as _uuid

        user = get_current_user()
        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload"}), 400
        data = raw_data
        conv_id = data.get("conversation_id")
        if conv_id is not None and not isinstance(conv_id, str):
            return jsonify({"error": "Invalid conversation_id"}), 400
        raw_msg = data.get("message")
        if raw_msg is not None and not isinstance(raw_msg, str):
            return jsonify({"error": "Message must be text"}), 400
        user_prompt = security.sanitise_text((raw_msg or "").strip())
        attachments = data.get("attachments") or []
        if not isinstance(attachments, list) or any(not isinstance(a, dict) for a in attachments):
            return jsonify({"error": "Attachments must be a list of objects"}), 400
        if len(attachments) > 20:
            return jsonify({"error": "Too many attachments (max 20)."}), 400
        requested_model = str(data.get("model") or "auto")
        effort = str(data.get("effort") or "medium").strip().lower()
        if effort not in ("low", "medium", "high", "extra", "max"):
            effort = "medium"
        optimize_prompt = data.get("optimize_prompt")
        custom_system_prompt = (
            security.sanitise_text(str(data["system_prompt"]), security.MAX_SYSTEM_PROMPT_LEN)
            if data.get("system_prompt") is not None
            else None
        )
        req_project_id = str(data.get("project_id") or "").strip()

        if not user_prompt and not attachments:
            return jsonify({"error": "Message or attachment is required"}), 400

        if req_project_id and not db.get_project(req_project_id, user["email"]):
            return jsonify({"error": "Project not found"}), 404

        if not conv_id:
            auto_title = user_prompt[:30].strip() or "Compare Chat"
            conv_id = db.create_conversation(
                user_email=user["email"],
                title=auto_title,
                system_prompt=custom_system_prompt or "",
                model=requested_model,
                effort=effort,
                optimize_prompt=True if optimize_prompt is None else bool(optimize_prompt),
                project_id=req_project_id,
            )
        else:
            conv = db.get_conversation(conv_id, user["email"])
            if not conv:
                return jsonify({"error": "Conversation not found"}), 404
            if custom_system_prompt is not None:
                db.update_conversation(conv_id=conv_id, system_prompt=custom_system_prompt)

        conv = db.get_conversation(conv_id, user["email"])
        if conv.get("title") in ("New Chat", "Chat with Claude", "Smart AI Chat") and user_prompt:
            clean_title = (user_prompt[:35] + "...") if len(user_prompt) > 35 else user_prompt
            db.update_conversation(conv_id, title=clean_title)

        prior_history = db.get_messages(conv_id)
        eff_opt = bool(conv.get("optimize_prompt", 1)) if optimize_prompt is None else bool(optimize_prompt)
        shared_optimized = user_prompt
        if eff_opt and user_prompt:
            cat, _reason, pre_opt, was_opt = ai_router.classify_and_optimize_single_call(
                user_prompt,
                attachments=attachments,
                history=prior_history,
                effort=effort,
                optimize_enabled=True,
                user_email=user["email"],
            )
            if pre_opt is not None:
                shared_optimized = pre_opt
            else:
                shared_optimized, _ = ai_router.optimize_prompt_for_agent(
                    prompt=user_prompt,
                    category=cat,
                    target_provider="claude",
                    effort=effort,
                    optimize_enabled=True,
                    user_email=user["email"],
                )

        user_msg_id = db.add_message(
            conversation_id=conv_id,
            role="user",
            content=user_prompt,
            attachments=attachments,
        )
        compare_group_id = str(_uuid.uuid4())
        return jsonify({
            "conversation_id": conv_id,
            "user_message_id": user_msg_id,
            "compare_group_id": compare_group_id,
            "optimized_prompt": shared_optimized,
        })


    @app.route("/api/chat/compare/pick", methods=["POST"])
    @login_required
    def api_chat_compare_pick():
        """Keep the selected winning response in Compare Mode and discard the alternative."""
        user = get_current_user()
        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload"}), 400
        data = raw_data
        conv_id = data.get("conversation_id")
        keep_id = data.get("keep_message_id")
        discard_id = data.get("discard_message_id")
        if not isinstance(conv_id, str) or not isinstance(keep_id, str) or not conv_id or not keep_id:
            return jsonify({"error": "conversation_id and keep_message_id are required"}), 400
        conv = db.get_conversation(conv_id, user["email"])
        if not conv:
            return jsonify({"error": "Conversation not found"}), 404

        if discard_id and discard_id != keep_id:
            db.delete_message_by_id(conv_id, discard_id)
        db.clear_compare_group(conv_id, keep_id)
        return jsonify({"success": True})


    @app.route("/api/chat/bridge-save", methods=["POST"])
    @login_required
    @security.limiter.limit("30 per minute")
    def api_chat_bridge_save():
        """Persist an assistant response streamed client-side through the Poly Chrome Extension Bridge."""
        user = get_current_user()
        data, jerr = _get_json_dict()
        if jerr:
            return jerr
        conv_id = str(data.get("conversation_id") or "").strip()
        user_msg_id = str(data.get("user_message_id") or "").strip()
        content = security.sanitise_text(str(data.get("content") or ""), 200_000).strip()
        model = security.sanitise_text(str(data.get("model") or "claude-sonnet-5-5").strip(), 100)
        account_id = security.sanitise_text(str(data.get("account_id") or "").strip(), 80)
        account_name = security.sanitise_text(str(data.get("account_name") or "Chrome Extension").strip(), 80)
        route_reason = security.sanitise_text(str(data.get("route_reason") or "").strip(), 240)
        optimized_prompt = security.sanitise_text(str(data.get("optimized_prompt") or "").strip(), 8000)

        if not conv_id or not content:
            return jsonify({"error": "conversation_id and non-empty content are required."}), 400
        conv = db.get_conversation(conv_id, user["email"])
        if not conv:
            return jsonify({"error": "Conversation not found"}), 404

        if account_id:
            acc = db.get_account(account_id)
            owner = (acc.get("owner_email") or "").strip().lower() if acc else None
            if not acc or (not is_admin_user(user) and owner != user["email"].strip().lower() and not (owner == "" and Config.ALLOW_SHARED_POOL_FOR_USERS)):
                account_id = ""

        assistant_msg_id = db.add_message(
            conversation_id=conv_id,
            role="assistant",
            content=content,
            model_used=model,
            account_id=account_id,
            account_name=account_name,
            provider_used="claude",
            route_reason=route_reason,
            optimized_prompt=optimized_prompt,
        )
        try:
            in_est = max(1, len(content) // 8)
            out_est = max(1, len(content) // 4)
            db.log_token_usage(
                conversation_id=conv_id,
                message_id=user_msg_id or None,
                model=model,
                input_tokens=in_est,
                output_tokens=out_est,
                account_id=account_id or "ext_bridge",
                account_name=account_name or "Chrome Extension",
                provider="claude",
                source="web",
            )
        except Exception:
            pass
        return jsonify({"success": True, "message_id": assistant_msg_id})


    @app.route("/api/chat/stream", methods=["POST"])
    @login_required
    @security.limiter.limit("30 per minute")
    def api_chat_stream():
        user = get_current_user()
        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload"}), 400
        data = raw_data

        conv_id = data.get("conversation_id")
        if conv_id is not None and not isinstance(conv_id, str):
            return jsonify({"error": "Invalid conversation_id"}), 400
        raw_msg = data.get("message")
        if raw_msg is not None and not isinstance(raw_msg, str):
            return jsonify({"error": "Message must be text"}), 400
        user_prompt = security.sanitise_text((raw_msg or "").strip())
        attachments = data.get("attachments") or []
        if not isinstance(attachments, list) or any(not isinstance(a, dict) for a in attachments):
            return jsonify({"error": "Attachments must be a list of objects"}), 400
        requested_model = str(data.get("model") or "auto")
        effort = str(data.get("effort") or "medium").strip().lower()
        optimize_prompt = data.get("optimize_prompt")
        custom_system_prompt = (
            security.sanitise_text(str(data["system_prompt"]), security.MAX_SYSTEM_PROMPT_LEN)
            if data.get("system_prompt") is not None
            else None
        )
        account_id = str(data.get("account_id") or "auto")
        existing_user_msg_id = str(data.get("existing_user_message_id") or "").strip()
        compare_group_id = str(data.get("compare_group_id") or "").strip()
        pre_optimized_override = data.get("optimized_prompt_override")
        req_project_id = str(data.get("project_id") or "").strip()

        # Validate effort value against allowed set
        if effort not in ("low", "medium", "high", "extra", "max"):
            effort = "medium"

        if not user_prompt and not attachments:
            return jsonify({"error": "Message or attachment is required"}), 400

        # Cap attachment count
        if len(attachments) > 20:
            return jsonify({"error": "Too many attachments (max 20)."}), 400

        if req_project_id and not db.get_project(req_project_id, user["email"]):
            return jsonify({"error": "Project not found"}), 404

        if not conv_id:
            auto_title = user_prompt[:30].strip() or "Smart AI Chat"
            conv_id = db.create_conversation(
                user_email=user["email"],
                title=auto_title,
                system_prompt=custom_system_prompt or "",
                model=requested_model,
                effort=effort,
                optimize_prompt=True if optimize_prompt is None else bool(optimize_prompt),
                project_id=req_project_id,
            )
        else:
            conv = db.get_conversation(conv_id, user["email"])
            if not conv:
                return jsonify({"error": "Conversation not found"}), 404
            if not existing_user_msg_id:
                db.update_conversation(
                    conv_id=conv_id,
                    system_prompt=custom_system_prompt,
                    selected_model=requested_model,
                    effort=effort,
                    optimize_prompt=optimize_prompt,
                )

        conv = db.get_conversation(conv_id, user["email"])
        system_prompt = conv.get("system_prompt", "")
        all_messages = db.get_messages(conv_id)
        conv_opt = conv.get("optimize_prompt", 1)
        effective_optimize = bool(conv_opt) if optimize_prompt is None else bool(optimize_prompt)

        if conv.get("title") in ("New Chat", "Chat with Claude", "Smart AI Chat") and user_prompt:
            clean_title = (user_prompt[:35] + "...") if len(user_prompt) > 35 else user_prompt
            db.update_conversation(conv_id, title=clean_title)

        if existing_user_msg_id:
            user_msg_id = existing_user_msg_id
            # Slice history strictly to messages preceding the shared user message inside this conversation
            u_idx = next(
                (i for i, m in enumerate(all_messages) if m.get("id") == existing_user_msg_id and m.get("role") == "user"),
                None,
            )
            if u_idx is None:
                return jsonify({"error": "Referenced user message not found in conversation."}), 404
            history = all_messages[:u_idx]
        else:
            history = all_messages
            user_msg_id = db.add_message(
                conversation_id=conv_id,
                role="user",
                content=user_prompt,
                attachments=attachments
            )

        return _make_sse_response(
            _stream_conv_sse(
                conv_id=conv_id,
                user_msg_id=user_msg_id,
                requested_model=requested_model,
                system_prompt=system_prompt,
                history=history,
                user_prompt=user_prompt,
                attachments=attachments,
                account_id=account_id,
                effort=effort,
                optimize_enabled=effective_optimize,
                compare_group_id=compare_group_id,
                pre_optimized_override=pre_optimized_override,
                user_email=user["email"],
                project_id=conv.get("project_id") or req_project_id,
            )
        )


    @app.route("/api/chat/edit", methods=["POST"])
    @login_required
    @security.limiter.limit("30 per minute")
    def api_chat_edit():
        """Edit an earlier user message in-place, delete subsequent turns, and stream a fresh answer."""
        user = get_current_user()
        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload"}), 400
        data = raw_data
        conv_id = data.get("conversation_id")
        target_msg_id = data.get("message_id")
        raw_new = data.get("message")
        if raw_new is not None and not isinstance(raw_new, str):
            return jsonify({"error": "Message must be text"}), 400
        new_content = security.sanitise_text((raw_new or "").strip())
        account_id = str(data.get("account_id") or "auto")

        if not conv_id or not target_msg_id or not new_content:
            return jsonify({"error": "conversation_id, message_id, and non-empty message required"}), 400

        conv = db.get_conversation(conv_id, user["email"])
        if not conv:
            return jsonify({"error": "Conversation not found"}), 404

        existing_msgs = db.get_messages(conv_id)
        orig = next((m for m in existing_msgs if m["id"] == target_msg_id and m["role"] == "user"), None)
        if not orig:
            return jsonify({"error": "User message not found"}), 404

        db.delete_message_and_following(conv_id, target_msg_id)
        db.clear_web_conv_state(conv_id)
        prior_history = db.get_messages(conv_id)

        new_user_msg_id = db.add_message(
            conversation_id=conv_id,
            role="user",
            content=new_content,
            attachments=orig.get("attachments") or [],
        )

        model = data.get("model") or conv.get("selected_model", "auto")
        effort = (data.get("effort") or conv.get("effort", "medium")).strip().lower()
        opt = data.get("optimize_prompt")
        if opt is None:
            opt = bool(conv.get("optimize_prompt", 1))

        return _make_sse_response(
            _stream_conv_sse(
                conv_id=conv_id,
                user_msg_id=new_user_msg_id,
                requested_model=model,
                system_prompt=conv.get("system_prompt", ""),
                history=prior_history,
                user_prompt=new_content,
                attachments=orig.get("attachments") or [],
                account_id=account_id,
                effort=effort if effort in ("low", "medium", "high", "extra", "max") else "medium",
                optimize_enabled=bool(opt),
                user_email=user["email"],
                project_id=conv.get("project_id", ""),
            )
        )


    @app.route("/api/chat/regenerate", methods=["POST"])
    @login_required
    @security.limiter.limit("30 per minute")
    def api_chat_regenerate():
        user = get_current_user()
        raw_data = request.get_json(silent=True)
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid JSON object payload"}), 400
        data = raw_data
        conv_id = data.get("conversation_id")
        target_msg_id = data.get("message_id")
        account_id = str(data.get("account_id") or "auto")

        if not conv_id or not target_msg_id or not isinstance(conv_id, str) or not isinstance(target_msg_id, str):
            return jsonify({"error": "conversation_id and message_id required"}), 400

        conv = db.get_conversation(conv_id, user["email"])
        if not conv:
            return jsonify({"error": "Conversation not found"}), 404

        existing_msgs = db.get_messages(conv_id)
        target_idx = next((i for i, m in enumerate(existing_msgs) if m["id"] == target_msg_id), None)
        if target_idx is None:
            return jsonify({"error": "Target message not found"}), 404
        if existing_msgs[target_idx].get("role") != "assistant":
            return jsonify({"error": "Only assistant messages can be regenerated"}), 400
        if target_idx == 0 or existing_msgs[target_idx - 1].get("role") != "user":
            return jsonify({"error": "Expected preceding message to be user role"}), 400

        db.delete_message_and_following(conv_id, target_msg_id)
        db.clear_web_conv_state(conv_id)

        messages = db.get_messages(conv_id)
        if not messages:
            return jsonify({"error": "No messages remaining"}), 400

        last_user_msg = messages[-1]
        if last_user_msg["role"] != "user":
            return jsonify({"error": "Expected last message to be user role"}), 400

        prior_history = messages[:-1]
        user_prompt = last_user_msg["content"]
        attachments = last_user_msg.get("attachments", [])
        override_model = (data.get("override_model") or "").strip()
        model = override_model or data.get("model") or conv.get("selected_model", "auto")
        effort = (data.get("effort") or conv.get("effort", "medium")).strip().lower()
        if effort not in ("low", "medium", "high", "extra", "max"):
            effort = "medium"
        optimize_prompt = data.get("optimize_prompt")
        if optimize_prompt is None:
            optimize_prompt = bool(conv.get("optimize_prompt", 1))
        system_prompt = conv.get("system_prompt", "")

        return _make_sse_response(
            _stream_conv_sse(
                conv_id=conv_id,
                user_msg_id=last_user_msg["id"],
                requested_model=model,
                system_prompt=system_prompt,
                history=prior_history,
                user_prompt=user_prompt,
                attachments=attachments,
                account_id=account_id,
                effort=effort,
                optimize_enabled=bool(optimize_prompt),
                user_email=user["email"],
                project_id=conv.get("project_id", ""),
            )
        )


    # ==========================================
    # API: File & PDF Uploads
    # ==========================================

    @app.route("/api/upload", methods=["POST"])
    @login_required
    @security.limiter.limit("30 per minute")
    def api_upload_file():
        if "file" not in request.files:
            return jsonify({"error": "No file part in request"}), 400

        file = request.files["file"]
        if not file or not file.filename:
            return jsonify({"error": "No selected file"}), 400

        filename = secure_filename(file.filename)
        if not filename or not security.is_safe_filename(filename):
            return jsonify({"error": "Invalid filename."}), 400
        mimetype = file.mimetype or "application/octet-stream"

        is_image = mimetype in Config.ALLOWED_IMAGE_TYPES
        is_pdf = mimetype in Config.ALLOWED_DOC_TYPES

        if not is_image and not is_pdf:
            return jsonify({
                "error": f"Unsupported file type ({mimetype}). Allowed: PNG, JPEG, WEBP, GIF, and PDF documents."
            }), 400

        file_bytes = file.read()
        if len(file_bytes) > 25 * 1024 * 1024:
            return jsonify({"error": "File size exceeds 25 MB limit"}), 400

        valid_magic, magic_err = security.verify_file_magic(file_bytes, mimetype, filename)
        if not valid_magic:
            return jsonify({"error": magic_err}), 400

        b64_data = base64.b64encode(file_bytes).decode("utf-8")

        return jsonify({
            "success": True,
            "attachment": {
                "name": filename,
                "type": "image" if is_image else "document",
                "media_type": mimetype,
                "size": len(file_bytes),
                "data": b64_data
            }
        })

    return locals()
