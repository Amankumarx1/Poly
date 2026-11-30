"""
Standalone Custom AI Gateway Microservice (`localhost:8787`).

Exposes Anthropic (`/v1/messages`) and OpenAI (`/v1/chat/completions`) compatible APIs
authenticated by virtual gateway key (`Config.GATEWAY_API_KEY`), backed by the shared
SQLite encrypted pool of Claude Chrome Web Sessions + External Providers.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import re
import sys
import time
import uuid
from functools import wraps
from typing import Any, Dict, Generator, List, Optional, Tuple

from flask import Flask, Response, g, jsonify, request

# Ensure parent project modules (`config`, `db`, `claude_client`, `ai_router`) resolve cleanly
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from poly.ai_router import parse_requested_target, stream_routed_completion  # noqa: E402
from poly.claude_client import claude_manager, resolve_model_id  # noqa: E402
from poly.config import Config  # noqa: E402
from poly import db, security  # noqa: E402

logger = logging.getLogger("custom_gateway")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("[%(asctime)s] %(levelname)s [%(name)s]: %(message)s", "%Y-%m-%d %H:%M:%S"))
    handler.addFilter(security.SecretRedactingFilter())
    logger.addHandler(handler)
logger.setLevel(logging.INFO)
security.suppress_crash_dumps()

gateway_app = Flask("custom_gateway")
gateway_app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB cap on Gateway JSON payloads
_gw_concurrency_sem = __import__("threading").Semaphore(8)


@gateway_app.before_request
def _guard_gw_host_header():
    """Isolate Gateway (:8787) from browser cross-port CSRF, session cookies, and DNS rebinding."""
    if security.is_loopback_ip(Config.GATEWAY_HOST) and not security.is_allowed_local_host(request.host):
        logger.warning("Gateway blocked untrusted Host header '%s' from %s", request.host, request.remote_addr)
        return jsonify({"type": "error", "error": {"type": "permission_error", "message": "Untrusted Host header."}}), 403
    if request.headers.get("Origin") or request.headers.get("Cookie"):
        logger.warning("Gateway rejected browser Origin/Cookie header on API port from %s", request.remote_addr)
        return jsonify({"type": "error", "error": {"type": "permission_error", "message": "Gateway API rejects browser Origin and session Cookie headers."}}), 403
    return None


@gateway_app.after_request
def _apply_gw_security_headers(resp: Response) -> Response:
    """Attach security headers and disable caching on all gateway responses."""
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Embedder-Policy"] = "credentialless"
    resp.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    resp.headers.pop("Server", None)
    return resp


@gateway_app.errorhandler(400)
def _gw_bad_request(_e):
    return jsonify({"type": "error", "error": {"type": "invalid_request_error", "message": "Invalid JSON or request parameters."}}), 400


@gateway_app.errorhandler(404)
def _gw_not_found(_e):
    return jsonify({"type": "error", "error": {"type": "not_found_error", "message": "Gateway endpoint not found."}}), 404


@gateway_app.errorhandler(405)
def _gw_method_not_allowed(_e):
    return jsonify({"type": "error", "error": {"type": "invalid_request_error", "message": "Method not allowed on this gateway endpoint."}}), 405


@gateway_app.errorhandler(413)
def _gw_too_large(_e):
    return jsonify({"type": "error", "error": {"type": "invalid_request_error", "message": "Request payload exceeds 2 MB limit."}}), 413


@gateway_app.errorhandler(500)
def _gw_internal_error(err):
    logger.exception("Unhandled Gateway error: %s", security.redact_secrets(str(err)))
    return jsonify({"type": "error", "error": {"type": "api_error", "message": "Internal gateway error."}}), 500


def _extract_provided_key() -> str:
    """Read gateway virtual key from either x-api-key or Authorization: Bearer headers."""
    x_key = (request.headers.get("x-api-key") or "").strip()
    if x_key:
        return x_key
    auth = (request.headers.get("Authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def require_gateway_auth(fn):
    """Enforce dynamic primary or scoped virtual client keys with brute-force lockout & daily caps."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        ip = security.get_client_ip()
        provided = _extract_provided_key()
        import hashlib as _hl
        key_fp = _hl.sha256((provided[:12] or "missing").encode("utf-8")).hexdigest()[:12]
        gw_bucket = f"gw_auth_fail:{ip}:{key_fp}"
        spray_bucket = f"gw_auth_spray:{ip}"

        if security.is_login_blocked(gw_bucket) or security.get_attempt_count(spray_bucket) >= 60:
            return (
                jsonify(
                    {
                        "type": "error",
                        "error": {
                            "type": "rate_limit_error",
                            "message": "Too many invalid gateway key attempts. Try again later.",
                        },
                    }
                ),
                429,
            )

        ok, scoped_label, remaining_daily = db.verify_gateway_key(provided)
        if not ok:
            security.record_failed_login(gw_bucket)
            security.record_failed_login(spray_bucket)
            logger.warning("Gateway auth failed from %s on %s", ip, request.path)
            return (
                jsonify(
                    {
                        "type": "error",
                        "error": {
                            "type": "authentication_error",
                            "message": "Invalid or missing gateway API key.",
                        },
                    }
                ),
                401,
            )
        g.forced_client_label = scoped_label
        security.clear_failed_logins(gw_bucket)
        security.clear_failed_logins(spray_bucket)
        return fn(*args, **kwargs)

    return wrapper


def _extract_client_label() -> str:
    """Infer caller application from scoped client key, header, or User-Agent."""
    forced = (getattr(g, "forced_client_label", "") or "").strip()
    if forced:
        return forced[:40]
    explicit = (request.headers.get("X-Client-Name") or "").strip()
    if explicit:
        return explicit[:40]
    ua = (request.headers.get("User-Agent") or "").lower()
    for token in ("claude-code", "claude-cli", "cursor", "cline", "continue", "anthropic", "openai"):
        if token in ua:
            return token
    return "sdk"


def _make_sse_response(generator: Generator[str, None, None]) -> Response:
    """Return PEP 3333 compliant SSE Response without Waitress-forbidden hop-by-hop headers."""
    return Response(
        generator,
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


def _extract_blocks_and_attachments(content: Any, tool_calls: Any = None) -> Tuple[str, List[Dict[str, Any]]]:
    """
    Normalize Anthropic/OpenAI message content & tool arrays into (plain_text, attachments).
    Supports image base64 / data-URI blocks, tool_use, tool_calls, and tool_result turns.
    """
    parts: List[str] = []
    attachments: List[Dict[str, Any]] = []

    if isinstance(content, str):
        if content:
            parts.append(content)
    elif isinstance(content, list):
        for idx, item in enumerate(content):
            if isinstance(item, str):
                parts.append(item)
                continue
            if not isinstance(item, dict):
                continue
            btype = (item.get("type") or "").lower()
            if btype in ("text", "input_text") and item.get("text"):
                parts.append(str(item["text"]))
            elif btype == "tool_use":
                tname = item.get("name", "tool")
                tid = item.get("id", "")
                tinp = json.dumps(item.get("input") or {}, ensure_ascii=False)
                parts.append(f"[Previous Tool Call {tname} id={tid}: {tinp}]")
            elif btype == "tool_result":
                tid = item.get("tool_use_id", "")
                res_txt, res_atts = _extract_blocks_and_attachments(item.get("content"))
                attachments.extend(res_atts)
                parts.append(f"[Tool Result id={tid}]: {res_txt}")
            elif btype == "image":
                src = item.get("source") or {}
                if src.get("type") == "base64" and src.get("data"):
                    mtype = src.get("media_type") or "image/png"
                    attachments.append({
                        "name": f"gateway_image_{idx + 1}.png",
                        "type": "image",
                        "media_type": mtype,
                        "data": src["data"],
                    })
            elif btype == "image_url":
                url_val = str(((item.get("image_url") or {}).get("url")) or "")
                m = re.match(r"^data:([^;]+);base64,(.+)$", url_val, re.DOTALL)
                if m:
                    attachments.append({
                        "name": f"gateway_image_{idx + 1}.png",
                        "type": "image",
                        "media_type": m.group(1),
                        "data": m.group(2).strip(),
                    })

    if isinstance(tool_calls, list):
        for tc in tool_calls:
            if not isinstance(tc, dict):
                continue
            fn = tc.get("function") or {}
            tname = fn.get("name") or tc.get("name") or "tool"
            targs = fn.get("arguments") or "{}"
            parts.append(f"[Previous Tool Call {tname} id={tc.get('id', '')}: {targs}]")

    return "\n".join(p for p in parts if p).strip(), attachments


def _split_messages(
    raw_messages: List[Dict[str, Any]],
    raw_system: Any = "",
) -> Tuple[str, List[Dict[str, Any]], str, List[Dict[str, Any]]]:
    """
    Convert Anthropic or OpenAI `messages` payload into
    (system_prompt, history, latest_user_message, latest_attachments).
    """
    system_parts: List[str] = []
    if raw_system:
        sys_txt, _ = _extract_blocks_and_attachments(raw_system)
        if sys_txt:
            system_parts.append(sys_txt)

    normalized: List[Dict[str, Any]] = []
    if not isinstance(raw_messages, list):
        return "\n\n".join(system_parts), [], "", []
    for msg in raw_messages:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user").strip().lower()
        text, msg_atts = _extract_blocks_and_attachments(msg.get("content"), msg.get("tool_calls"))
        if role == "system" or role == "developer":
            if text:
                system_parts.append(text)
            continue
        if role == "tool":
            tc_id = msg.get("tool_call_id") or ""
            normalized.append({"role": "user", "content": f"[Tool Result id={tc_id}]: {text}", "attachments": msg_atts})
            continue
        if role in ("user", "assistant") and (text or msg_atts):
            normalized.append({"role": role, "content": text or "(see attached image)", "attachments": msg_atts})

    system_prompt = "\n\n".join(system_parts)
    if not normalized:
        return system_prompt, [], "", []

    latest_user = normalized[-1]["content"]
    latest_atts = normalized[-1].get("attachments") or []
    history = [{"role": m["role"], "content": m["content"]} for m in normalized[:-1]]
    return system_prompt, history, latest_user, latest_atts


def _normalize_tools(raw_tools: Any) -> List[Dict[str, Any]]:
    """Normalize Anthropic and OpenAI tool schemas into a unified list."""
    normalized: List[Dict[str, Any]] = []
    if not isinstance(raw_tools, list):
        return normalized
    for t in raw_tools:
        if not isinstance(t, dict):
            continue
        if t.get("type") == "function" and isinstance(t.get("function"), dict):
            fn = t["function"]
            if fn.get("name"):
                normalized.append({
                    "name": str(fn["name"]),
                    "description": str(fn.get("description") or ""),
                    "input_schema": fn.get("parameters") or {"type": "object", "properties": {}},
                })
        elif t.get("name"):
            normalized.append({
                "name": str(t["name"]),
                "description": str(t.get("description") or ""),
                "input_schema": t.get("input_schema") or {"type": "object", "properties": {}},
            })
    return normalized


def _inject_tools_system_prompt(system_prompt: str, tools: List[Dict[str, Any]], tool_choice: Any = None) -> str:
    """Append strict structured tool-calling protocol when caller passes tools=[...]."""
    if not tools:
        return system_prompt
    tools_desc = json.dumps(tools, ensure_ascii=False)
    choice_note = ""
    if isinstance(tool_choice, dict) and tool_choice.get("name"):
        choice_note = f"\nRequired tool: you MUST invoke `{tool_choice['name']}`."
    elif isinstance(tool_choice, str) and tool_choice == "required":
        choice_note = "\nYou MUST invoke one of the available tools."

    block = (
        "[TOOL CALLING PROTOCOL]\n"
        "You have access to the following tools. Whenever you decide to call a tool, output one or more blocks in EXACTLY this format:\n"
        '<tool_call>{"name": "<tool_name>", "input": {<json_arguments>}}</tool_call>\n'
        "Only emit valid JSON inside <tool_call> tags. If no tool is needed, reply normally.\n"
        f"Available tools JSON schema:\n{tools_desc}{choice_note}\n"
        "[END TOOL PROTOCOL]"
    )
    return f"{system_prompt}\n\n{block}".strip() if system_prompt else block


def _extract_tool_calls_from_text(full_text: str, valid_names: List[str]) -> Tuple[str, List[Dict[str, Any]]]:
    """Parse `<tool_call>{...}</tool_call>` emissions into structured tool call objects."""
    if not full_text or "<tool_call>" not in full_text:
        return full_text, []

    calls: List[Dict[str, Any]] = []
    pattern = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)

    def _repl(match):
        raw_json = match.group(1)
        try:
            obj = json.loads(raw_json)
            if isinstance(obj, dict) and obj.get("name"):
                tname = str(obj["name"])
                if not valid_names or tname in valid_names:
                    tinp = obj.get("input") if isinstance(obj.get("input"), dict) else obj.get("arguments", {})
                    if isinstance(tinp, str):
                        try:
                            tinp = json.loads(tinp)
                        except Exception:
                            tinp = {}
                    calls.append({
                        "id": f"toolu_{uuid.uuid4().hex[:20]}",
                        "name": tname,
                        "input": tinp if isinstance(tinp, dict) else {},
                    })
                    return ""
        except Exception:
            pass
        return match.group(0)

    clean_text = pattern.sub(_repl, full_text).strip()
    return clean_text, calls


def _parse_internal_sse(internal_stream: Generator[str, None, None]) -> Generator[Dict[str, Any], None, None]:
    """Decode `data: {...}\\n\\n` events yielded by `claude_manager` / `ai_router`."""
    for raw_line in internal_stream:
        if not raw_line or not raw_line.startswith("data:"):
            continue
        payload = raw_line[5:].strip()
        if not payload:
            continue
        try:
            yield json.loads(payload)
        except json.JSONDecodeError:
            continue


def _map_anthropic_effort(body: Dict[str, Any]) -> str:
    """Resolve optional effort header/body field into Poly's 5-level scale."""
    output_cfg = body.get("output_config")
    if isinstance(output_cfg, dict) and output_cfg.get("effort"):
        eff = str(output_cfg["effort"]).strip().lower()
        if eff in ("low", "medium", "high", "xhigh", "max"):
            return eff
    req_effort = str(body.get("effort") or "").strip().lower()
    if req_effort in ("low", "medium", "high", "xhigh", "max"):
        return req_effort
    return "medium"


@gateway_app.get("/health")
def gateway_health():
    """Gateway health endpoint: returns pool metrics on loopback only, minimal OK otherwise."""
    if not security.is_loopback_ip(request.remote_addr or ""):
        return jsonify({"status": "ok"})
    accounts = db.list_accounts()
    claude_active = [a for a in accounts if a.get("provider", "claude") == "claude" and a.get("is_active") and not a.get("is_exhausted")]
    providers = sorted({a.get("provider", "claude") for a in accounts if a.get("is_active") and not a.get("is_exhausted")})
    return jsonify(
        {
            "status": "ok",
            "service": "personal-claude-custom-gateway",
            "port": Config.GATEWAY_PORT,
            "total_accounts": len(accounts),
            "active_claude_accounts": len(claude_active),
            "active_providers": providers,
            "uptime_ts": int(time.time()),
        }
    )


@gateway_app.get("/v1/models")
@require_gateway_auth
def gateway_list_models():
    """List free Claude models and configured external models through the gateway."""
    data = []
    created = int(time.time())
    for m in Config.DEFAULT_MODELS:
        data.append(
            {
                "id": m["id"],
                "object": "model",
                "created": created,
                "owned_by": "anthropic-pool",
                "display_name": m["name"],
            }
        )
    for prov_id, meta in Config.PROVIDER_CATALOG.items():
        if prov_id == "claude":
            continue
        for model_name in meta.get("models", []):
            data.append(
                {
                    "id": f"{prov_id}:{model_name}",
                    "object": "model",
                    "created": created,
                    "owned_by": prov_id,
                    "display_name": f"{meta['short_name']}: {model_name}",
                }
            )
    return jsonify({"object": "list", "data": data})


def _collect_internal_response(
    internal_gen: Generator[str, None, None],
    default_model: str,
) -> Dict[str, Any]:
    """Consume an internal SSE stream into text, usage, account, provider, and error fields."""
    chunks: List[str] = []
    usage = {"input_tokens": 0, "output_tokens": 0}
    active_model = default_model
    provider_used = "claude"
    account_name = ""
    estimated_cost = 0.0
    error_message = ""

    for evt in _parse_internal_sse(internal_gen):
        etype = evt.get("type")
        if etype == "model_start":
            active_model = evt.get("model") or active_model
            provider_used = evt.get("provider") or provider_used
            account_name = evt.get("account_name") or account_name
        elif etype == "chunk":
            chunks.append(evt.get("content") or "")
        elif etype == "metadata":
            u = evt.get("usage") or {}
            usage = {
                "input_tokens": int(u.get("input_tokens") or 0),
                "output_tokens": int(u.get("output_tokens") or 0),
            }
            estimated_cost = float(evt.get("cost") or 0.0)
            provider_used = evt.get("provider") or provider_used
            account_name = evt.get("account_name") or account_name
        elif etype == "error":
            error_message = security.redact_secrets(evt.get("message") or "Upstream error")

    return {
        "text": "".join(chunks),
        "usage": usage,
        "model": active_model,
        "provider": provider_used,
        "account_name": account_name,
        "cost": estimated_cost,
        "error": error_message,
    }


def _safe_log_gateway(
    *,
    endpoint: str,
    client_label: str,
    requested_model: str,
    provider_used: str,
    account_name: str,
    status_code: int,
    started_at: float,
    usage: Dict[str, int],
    cost: float,
    has_tools: bool,
) -> None:
    """Persist gateway request telemetry cleanly without breaking API responses."""
    try:
        db.log_gateway_request(
            endpoint=endpoint,
            client_label=client_label,
            requested_model=requested_model,
            provider_used=provider_used,
            account_name=account_name,
            status_code=status_code,
            latency_ms=max(1, int((time.time() - started_at) * 1000)),
            input_tokens=int(usage.get("input_tokens") or 0),
            output_tokens=int(usage.get("output_tokens") or 0),
            estimated_cost=cost,
            has_tools=has_tools,
        )
    except Exception as exc:
        logger.debug("Gateway telemetry log skipped: %s", exc)


@gateway_app.post("/v1/messages")
@require_gateway_auth
def anthropic_messages():
    """
    Anthropic Messages API compatible endpoint (`/v1/messages`).
    Supports Claude Code / Anthropic SDK (`ANTHROPIC_BASE_URL=http://localhost:8787`),
    multimodal images, and full tool_use/tool_result calling.
    """
    started_at = time.time()
    client_label = _extract_client_label()
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return (
            jsonify({"type": "error", "error": {"type": "invalid_request_error", "message": "Request body must be a JSON object."}}),
            400,
        )
    requested_model = str(body.get("model") or "claude-sonnet-5-5").strip()
    stream = bool(body.get("stream", False))
    effort = _map_anthropic_effort(body)

    tools = _normalize_tools(body.get("tools"))
    tool_names = [t["name"] for t in tools]
    system_prompt, history, latest_user, latest_atts = _split_messages(
        body.get("messages") or [],
        raw_system=body.get("system", ""),
    )
    if not latest_user and not latest_atts:
        return (
            jsonify(
                {
                    "type": "error",
                    "error": {"type": "invalid_request_error", "message": "messages must include at least one non-empty user message."},
                }
            ),
            400,
        )

    effective_system = _inject_tools_system_prompt(system_prompt, tools, body.get("tool_choice"))
    forced_provider, parsed_model = parse_requested_target(requested_model)
    target_model = resolve_model_id(parsed_model or requested_model) if forced_provider == "claude" else "claude-sonnet-5-5"
    msg_id = f"msg_{uuid.uuid4().hex[:24]}"

    internal_gen = claude_manager.stream_chat_completion(
        conversation_id="",
        user_message_id="",
        requested_model=target_model,
        system_prompt=effective_system,
        history=history,
        new_user_message=latest_user,
        attachments=latest_atts,
        effort=effort,
        emit_error=True,
        client_label=client_label,
    )

    if stream:

        def sse_anthropic() -> Generator[str, None, None]:
            start_payload = {
                "type": "message_start",
                "message": {
                    "id": msg_id,
                    "type": "message",
                    "role": "assistant",
                    "content": [],
                    "model": target_model,
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": {"input_tokens": 0, "output_tokens": 0},
                },
            }
            yield f"event: message_start\ndata: {json.dumps(start_payload)}\n\n"
            yield f"event: content_block_start\ndata: {json.dumps({'type': 'content_block_start', 'index': 0, 'content_block': {'type': 'text', 'text': ''}})}\n\n"

            final_usage = {"input_tokens": 0, "output_tokens": 0}
            active_model = target_model
            provider_used = "claude"
            account_name = ""
            cost = 0.0
            saw_error = False
            pending_buf = ""
            raw_chunks: List[str] = []
            in_tool_tag = False
            guard_len = 14 if tools else 0

            for evt in _parse_internal_sse(internal_gen):
                etype = evt.get("type")
                if etype == "model_start":
                    active_model = evt.get("model") or active_model
                    provider_used = evt.get("provider") or provider_used
                    account_name = evt.get("account_name") or account_name
                elif etype == "chunk":
                    delta_text = evt.get("content") or ""
                    if not delta_text:
                        continue
                    raw_chunks.append(delta_text)
                    if in_tool_tag:
                        pending_buf += delta_text
                        continue
                    pending_buf += delta_text
                    if tools and "<tool_call" in pending_buf:
                        tag_pos = pending_buf.index("<tool_call")
                        flush_part = pending_buf[:tag_pos]
                        pending_buf = pending_buf[tag_pos:]
                        in_tool_tag = True
                    elif guard_len and len(pending_buf) > guard_len:
                        flush_part = pending_buf[:-guard_len]
                        pending_buf = pending_buf[-guard_len:]
                    elif not guard_len:
                        flush_part = pending_buf
                        pending_buf = ""
                    else:
                        flush_part = ""
                    if flush_part:
                        delta_evt = {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "text_delta", "text": flush_part},
                        }
                        yield f"event: content_block_delta\ndata: {json.dumps(delta_evt)}\n\n"
                elif etype == "metadata":
                    u = evt.get("usage") or {}
                    final_usage = {
                        "input_tokens": int(u.get("input_tokens") or 0),
                        "output_tokens": int(u.get("output_tokens") or 0),
                    }
                    cost = float(evt.get("cost") or 0.0)
                    provider_used = evt.get("provider") or provider_used
                    account_name = evt.get("account_name") or account_name
                elif etype == "error":
                    saw_error = True
                    err_evt = {
                        "type": "error",
                        "error": {"type": "api_error", "message": security.redact_secrets(evt.get("message", "Gateway upstream error"))},
                    }
                    yield f"event: error\ndata: {json.dumps(err_evt)}\n\n"

            extracted_calls: List[Dict[str, Any]] = []
            if not saw_error:
                if tools:
                    _, extracted_calls = _extract_tool_calls_from_text("".join(raw_chunks), tool_names)
                    if not in_tool_tag and pending_buf:
                        yield f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'text_delta', 'text': pending_buf}})}\n\n"
                elif pending_buf:
                    yield f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'text_delta', 'text': pending_buf}})}\n\n"

            _safe_log_gateway(
                endpoint="/v1/messages",
                client_label=client_label,
                requested_model=active_model,
                provider_used=provider_used,
                account_name=account_name,
                status_code=502 if saw_error else 200,
                started_at=started_at,
                usage=final_usage,
                cost=cost,
                has_tools=bool(tools),
            )

            if not saw_error:
                yield f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': 0})}\n\n"
                for idx_offset, tc in enumerate(extracted_calls, start=1):
                    yield f"event: content_block_start\ndata: {json.dumps({'type': 'content_block_start', 'index': idx_offset, 'content_block': {'type': 'tool_use', 'id': tc['id'], 'name': tc['name'], 'input': {}}})}\n\n"
                    yield f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': idx_offset, 'delta': {'type': 'input_json_delta', 'partial_json': json.dumps(tc['input'])}})}\n\n"
                    yield f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': idx_offset})}\n\n"
                stop_reason = "tool_use" if extracted_calls else "end_turn"
                yield f"event: message_delta\ndata: {json.dumps({'type': 'message_delta', 'delta': {'stop_reason': stop_reason, 'stop_sequence': None}, 'usage': final_usage})}\n\n"
                yield f"event: message_stop\ndata: {json.dumps({'type': 'message_stop'})}\n\n"

        return _make_sse_response(sse_anthropic())

    res = _collect_internal_response(internal_gen, target_model)
    if res["error"] and not res["text"]:
        _safe_log_gateway(
            endpoint="/v1/messages",
            client_label=client_label,
            requested_model=res["model"],
            provider_used=res["provider"],
            account_name=res["account_name"],
            status_code=502,
            started_at=started_at,
            usage=res["usage"],
            cost=res["cost"],
            has_tools=bool(tools),
        )
        return jsonify({"type": "error", "error": {"type": "api_error", "message": res["error"]}}), 502

    clean_text, tool_calls = _extract_tool_calls_from_text(res["text"], tool_names) if tools else (res["text"], [])
    content_blocks: List[Dict[str, Any]] = []
    if clean_text:
        content_blocks.append({"type": "text", "text": clean_text})
    for tc in tool_calls:
        content_blocks.append({"type": "tool_use", "id": tc["id"], "name": tc["name"], "input": tc["input"]})
    if not content_blocks:
        content_blocks.append({"type": "text", "text": ""})
    stop_reason = "tool_use" if tool_calls else "end_turn"

    _safe_log_gateway(
        endpoint="/v1/messages",
        client_label=client_label,
        requested_model=res["model"],
        provider_used=res["provider"],
        account_name=res["account_name"],
        status_code=200,
        started_at=started_at,
        usage=res["usage"],
        cost=res["cost"],
        has_tools=bool(tools),
    )

    if stream:

        def sse_anthropic_buffered() -> Generator[str, None, None]:
            start_payload = {
                "type": "message_start",
                "message": {
                    "id": msg_id,
                    "type": "message",
                    "role": "assistant",
                    "content": [],
                    "model": res["model"],
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": {"input_tokens": res["usage"]["input_tokens"], "output_tokens": 0},
                },
            }
            yield f"event: message_start\ndata: {json.dumps(start_payload)}\n\n"
            for b_idx, blk in enumerate(content_blocks):
                if blk["type"] == "text":
                    yield f"event: content_block_start\ndata: {json.dumps({'type': 'content_block_start', 'index': b_idx, 'content_block': {'type': 'text', 'text': ''}})}\n\n"
                    yield f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': b_idx, 'delta': {'type': 'text_delta', 'text': blk['text']}})}\n\n"
                else:
                    yield f"event: content_block_start\ndata: {json.dumps({'type': 'content_block_start', 'index': b_idx, 'content_block': {'type': 'tool_use', 'id': blk['id'], 'name': blk['name'], 'input': {}}})}\n\n"
                    yield f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': b_idx, 'delta': {'type': 'input_json_delta', 'partial_json': json.dumps(blk['input'])}})}\n\n"
                yield f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': b_idx})}\n\n"
            yield f"event: message_delta\ndata: {json.dumps({'type': 'message_delta', 'delta': {'stop_reason': stop_reason, 'stop_sequence': None}, 'usage': res['usage']})}\n\n"
            yield f"event: message_stop\ndata: {json.dumps({'type': 'message_stop'})}\n\n"

        return _make_sse_response(sse_anthropic_buffered())

    return jsonify(
        {
            "id": msg_id,
            "type": "message",
            "role": "assistant",
            "model": res["model"],
            "content": content_blocks,
            "stop_reason": stop_reason,
            "stop_sequence": None,
            "usage": res["usage"],
        }
    )


@gateway_app.post("/v1/chat/completions")
@require_gateway_auth
def openai_chat_completions():
    """
    OpenAI Chat Completions compatible endpoint (`/v1/chat/completions`).
    Delegates to `ai_router.stream_routed_completion()` with full Smart Router,
    multimodal image support, and OpenAI `tools`/`tool_calls` support.
    """
    started_at = time.time()
    client_label = _extract_client_label()
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return (
            jsonify({"type": "error", "error": {"type": "invalid_request_error", "message": "Request body must be a JSON object."}}),
            400,
        )
    requested_model = str(body.get("model") or "auto").strip()
    stream = bool(body.get("stream", False))
    effort = _map_anthropic_effort(body)

    tools = _normalize_tools(body.get("tools"))
    tool_names = [t["name"] for t in tools]
    system_prompt, history, latest_user, latest_atts = _split_messages(body.get("messages") or [])
    if not latest_user and not latest_atts:
        return jsonify({"error": {"message": "messages must contain a user message.", "type": "invalid_request_error"}}), 400

    effective_system = _inject_tools_system_prompt(system_prompt, tools, body.get("tool_choice"))
    comp_id = f"chatcmpl-{uuid.uuid4().hex[:24]}"
    created_ts = int(time.time())

    internal_gen = stream_routed_completion(
        conversation_id="",
        user_message_id="",
        requested_model=requested_model,
        system_prompt=effective_system,
        history=history,
        new_user_message=latest_user,
        attachments=latest_atts,
        effort=effort,
        optimize_enabled=bool(body.get("optimize_prompt", False)),
        client_label=client_label,
    )

    if stream and not tools:

        def sse_openai() -> Generator[str, None, None]:
            active_model = requested_model
            provider_used = ""
            account_name = ""
            final_usage = {"input_tokens": 0, "output_tokens": 0}
            cost = 0.0
            saw_error = False

            for evt in _parse_internal_sse(internal_gen):
                etype = evt.get("type")
                if etype == "model_start":
                    active_model = evt.get("model") or active_model
                    provider_used = evt.get("provider") or provider_used
                    account_name = evt.get("account_name") or account_name
                    first_chunk = {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created_ts,
                        "model": active_model,
                        "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
                    }
                    yield f"data: {json.dumps(first_chunk)}\n\n"
                elif etype == "chunk":
                    delta_text = evt.get("content") or ""
                    if delta_text:
                        chunk_obj = {
                            "id": comp_id,
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": active_model,
                            "choices": [{"index": 0, "delta": {"content": delta_text}, "finish_reason": None}],
                        }
                        yield f"data: {json.dumps(chunk_obj)}\n\n"
                elif etype == "metadata":
                    u = evt.get("usage") or {}
                    final_usage = {
                        "input_tokens": int(u.get("input_tokens") or 0),
                        "output_tokens": int(u.get("output_tokens") or 0),
                    }
                    cost = float(evt.get("cost") or 0.0)
                elif etype == "error":
                    saw_error = True
                    yield f"data: {json.dumps({'error': {'message': evt.get('message', 'Gateway upstream error')}})}\n\n"
                    yield "data: [DONE]\n\n"
                    break
                elif etype == "done":
                    stop_chunk = {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created_ts,
                        "model": active_model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    }
                    yield f"data: {json.dumps(stop_chunk)}\n\n"
                    yield "data: [DONE]\n\n"
                    break

            _safe_log_gateway(
                endpoint="/v1/chat/completions",
                client_label=client_label,
                requested_model=active_model,
                provider_used=provider_used,
                account_name=account_name,
                status_code=502 if saw_error else 200,
                started_at=started_at,
                usage=final_usage,
                cost=cost,
                has_tools=False,
            )

        return _make_sse_response(sse_openai())

    res = _collect_internal_response(internal_gen, requested_model)
    if res["error"] and not res["text"]:
        _safe_log_gateway(
            endpoint="/v1/chat/completions",
            client_label=client_label,
            requested_model=res["model"],
            provider_used=res["provider"],
            account_name=res["account_name"],
            status_code=502,
            started_at=started_at,
            usage=res["usage"],
            cost=res["cost"],
            has_tools=bool(tools),
        )
        return jsonify({"error": {"message": res["error"], "type": "api_error"}}), 502

    clean_text, tool_calls = _extract_tool_calls_from_text(res["text"], tool_names) if tools else (res["text"], [])
    oai_calls = [
        {
            "id": f"call_{tc['id'][-16:]}",
            "type": "function",
            "function": {"name": tc["name"], "arguments": json.dumps(tc["input"])},
        }
        for tc in tool_calls
    ]
    finish_reason = "tool_calls" if oai_calls else "stop"

    _safe_log_gateway(
        endpoint="/v1/chat/completions",
        client_label=client_label,
        requested_model=res["model"],
        provider_used=res["provider"],
        account_name=res["account_name"],
        status_code=200,
        started_at=started_at,
        usage=res["usage"],
        cost=res["cost"],
        has_tools=bool(tools),
    )

    inp = res["usage"]["input_tokens"]
    out = res["usage"]["output_tokens"]
    usage_oai = {"prompt_tokens": inp, "completion_tokens": out, "total_tokens": inp + out}

    if stream:

        def sse_openai_buffered() -> Generator[str, None, None]:
            delta: Dict[str, Any] = {"role": "assistant"}
            if clean_text:
                delta["content"] = clean_text
            if oai_calls:
                delta["tool_calls"] = [{"index": i, **c} for i, c in enumerate(oai_calls)]
            yield f"data: {json.dumps({'id': comp_id, 'object': 'chat.completion.chunk', 'created': created_ts, 'model': res['model'], 'choices': [{'index': 0, 'delta': delta, 'finish_reason': None}]})}\n\n"
            yield f"data: {json.dumps({'id': comp_id, 'object': 'chat.completion.chunk', 'created': created_ts, 'model': res['model'], 'choices': [{'index': 0, 'delta': {}, 'finish_reason': finish_reason}]})}\n\n"
            yield "data: [DONE]\n\n"

        return _make_sse_response(sse_openai_buffered())

    msg_obj: Dict[str, Any] = {"role": "assistant", "content": clean_text or None}
    if oai_calls:
        msg_obj["tool_calls"] = oai_calls
    elif not msg_obj["content"]:
        msg_obj["content"] = ""

    return jsonify(
        {
            "id": comp_id,
            "object": "chat.completion",
            "created": created_ts,
            "model": res["model"],
            "choices": [{"index": 0, "message": msg_obj, "finish_reason": finish_reason}],
            "usage": usage_oai,
        }
    )


@gateway_app.get("/admin/accounts")
@require_gateway_auth
def admin_list_accounts():
    """Return all pooled accounts with masked secret previews."""
    accounts = db.list_accounts()
    sanitized = []
    for acc in accounts:
        raw_key = acc.get("api_key") or ""
        masked = acc.get("masked_key") or db.mask_api_key(raw_key)
        sanitized.append(
            {
                "id": acc["id"],
                "name": acc["name"],
                "provider": acc.get("provider", "claude"),
                "default_model": acc.get("default_model", ""),
                "is_active": bool(acc.get("is_active")),
                "status": acc.get("status", "UNKNOWN"),
                "is_exhausted": bool(acc.get("is_exhausted")),
                "exhausted_remaining": acc.get("exhausted_remaining", ""),
                "has_cf_cookies": bool(acc.get("cf_cookies")),
                "org_uuid": acc.get("org_uuid", ""),
                "key_preview": masked,
            }
        )
    return jsonify({"accounts": sanitized})


@gateway_app.post("/admin/sync")
@require_gateway_auth
def admin_sync_session():
    """Register or update a Claude web sessionKey + optional cf_cookies directly on the Gateway."""
    body = request.get_json(silent=True) or {}
    session_key = str(body.get("session_key") or "").strip()
    if not session_key:
        return jsonify({"error": "session_key is required"}), 400

    acc_name = str(body.get("account_name") or "Chrome Profile").strip()
    cf_cookies = body.get("cf_cookies") if isinstance(body.get("cf_cookies"), dict) else None
    org_uuid = str(body.get("org_uuid") or "").strip()

    if not org_uuid and session_key.startswith("sk-ant-sid"):
        org_uuid = claude_manager.get_web_org_uuid(session_key, cf_cookies=cf_cookies) or ""

    accounts = db.list_accounts()
    existing = next((a for a in accounts if a.get("api_key") == session_key), None)
    if existing:
        db.update_account(
            existing["id"],
            name=acc_name,
            api_key=session_key,
            is_active=True,
            org_uuid=org_uuid or None,
            cf_cookies=cf_cookies,
        )
        db.clear_account_exhaustion(existing["id"])
        acc_id = existing["id"]
        action = "updated"
    else:
        acc_id = db.add_account(
            name=acc_name,
            api_key=session_key,
            org_uuid=org_uuid,
            cf_cookies=cf_cookies,
        )
        action = "created"

    return jsonify({"status": "ok", "action": action, "account_id": acc_id, "org_uuid": org_uuid})


@gateway_app.post("/admin/accounts/<account_id>/toggle")
@require_gateway_auth
def admin_toggle_account(account_id: str):
    """Toggle active state of any pooled gateway account."""
    acc = db.get_account(account_id)
    if not acc:
        return jsonify({"error": "Account not found"}), 404
    new_state = not bool(acc.get("is_active", 1))
    db.update_account(account_id, is_active=new_state)
    return jsonify({"status": "ok", "account_id": account_id, "is_active": new_state})


def run_gateway() -> None:
    """Serve the Custom Gateway using Waitress WSGI server."""
    db.init_db()
    from waitress import serve

    gw_host = getattr(Config, "GATEWAY_HOST", Config.HOST)
    logger.info(
        "Custom AI Gateway starting on http://%s:%s (auth=enabled, key=***)",
        gw_host,
        Config.GATEWAY_PORT,
    )
    if gw_host == "127.0.0.1":
        serve(
            gateway_app,
            listen=f"127.0.0.1:{Config.GATEWAY_PORT} [::1]:{Config.GATEWAY_PORT}",
            threads=8,
            channel_timeout=120,
            connection_limit=128,
            max_request_header_size=16384,
            max_request_body_size=4194304,
            cleanup_interval=10,
            ident="",
        )
    else:
        serve(
            gateway_app,
            host=gw_host,
            port=Config.GATEWAY_PORT,
            threads=8,
            channel_timeout=120,
            connection_limit=128,
            max_request_header_size=16384,
            max_request_body_size=4194304,
            cleanup_interval=10,
            ident="",
        )


if __name__ == "__main__":
    run_gateway()
