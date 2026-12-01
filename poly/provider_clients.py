"""
Unified Streaming Provider Adapters for Multi-Agent Routing.
Supports Google Gemini (with Search Grounding), ChatGPT (OpenAI), xAI Grok,
Groq Cloud, OpenRouter, and delegates Claude to ClaudeClientManager.
"""

import json
import logging
import uuid
from typing import Any, Dict, Generator, List, Optional, Tuple

from poly.claude_client import EFFORT_INSTRUCTIONS, claude_manager
from poly.config import Config
from poly import db, security

logger = logging.getLogger("claude_chat.providers")


class ProviderRequestError(Exception):
    """Raised when a provider rejects a request so the orchestrator can failover."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


def _build_effort_system_prompt(system_prompt: str, effort: str) -> str:
    """Combine user system prompt with the selected Effort guideline."""
    parts = []
    if system_prompt and system_prompt.strip():
        parts.append(system_prompt.strip())
    effort_key = (effort or "medium").strip().lower()
    if effort_key in EFFORT_INSTRUCTIONS:
        parts.append(EFFORT_INSTRUCTIONS[effort_key])
    return "\n\n".join(parts)


def _persist_and_emit_completion(
    conversation_id: str,
    user_message_id: str,
    provider: str,
    model_used: str,
    account_id: str,
    account_name: str,
    full_response: str,
    input_tokens: int,
    output_tokens: int,
    effort: str,
    fallback_occurred: bool,
    fallback_details: str,
    route_reason: str,
    optimized_prompt: str,
    compare_group_id: str = "",
    client_label: str = "",
) -> Generator[str, None, None]:
    """Log token usage, persist assistant message, and emit metadata + done SSE events."""
    assistant_msg_id = str(uuid.uuid4())
    estimated_cost = 0.0
    usage_source = "web" if conversation_id else "gateway"
    try:
        estimated_cost = db.log_token_usage(
            conversation_id=conversation_id or None,
            message_id=user_message_id or None,
            model=model_used,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cache_creation_tokens=0,
            cache_read_tokens=0,
            account_id=account_id,
            account_name=account_name,
            provider=provider,
            source=usage_source,
            client_label=client_label,
        )
    except Exception as exc:
        logger.warning("Failed to log token usage for %s: %s", provider, exc)

    if conversation_id:
        db.add_message(
            conversation_id=conversation_id,
            role="assistant",
            content=full_response,
            model_used=model_used,
            account_id=account_id,
            account_name=account_name,
            fallback_occurred=fallback_occurred,
            fallback_details=fallback_details,
            custom_id=assistant_msg_id,
            provider_used=provider,
            route_reason=route_reason,
            optimized_prompt=optimized_prompt,
            compare_group_id=compare_group_id,
        )

    usage_info = {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_creation_input_tokens": 0,
        "cache_read_input_tokens": 0,
    }
    yield f"data: {json.dumps({'type': 'metadata', 'message_id': assistant_msg_id, 'provider': provider, 'model': model_used, 'effort': effort, 'account_id': account_id, 'account_name': account_name, 'usage': usage_info, 'cost': estimated_cost})}\n\n"
    yield f"data: {json.dumps({'type': 'done'})}\n\n"


class OpenAICompatibleAdapter:
    """
    Shared streaming adapter for OpenAI ChatGPT, xAI Grok, Groq Cloud, and OpenRouter.
    All four providers implement the OpenAI /chat/completions SSE specification.
    """

    def stream(
        self,
        account: Dict[str, Any],
        provider: str,
        model: str,
        conversation_id: str,
        user_message_id: str,
        system_prompt: str,
        history: List[Dict[str, Any]],
        user_prompt: str,
        attachments: Optional[List[Dict[str, Any]]],
        effort: str,
        fallback_occurred: bool,
        fallback_details: str,
        route_reason: str,
        optimized_prompt: str,
        compare_group_id: str = "",
        client_label: str = "",
    ) -> Generator[str, None, None]:
        catalog = Config.PROVIDER_CATALOG.get(provider, {})
        base_url = (account.get("base_url") or catalog.get("base_url") or "").rstrip("/")
        if not base_url:
            raise ProviderRequestError(400, f"Missing API base URL for {provider}.")

        endpoint = f"{base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {account['api_key']}",
            "Content-Type": "application/json",
        }
        if provider == "openrouter":
            headers["HTTP-Referer"] = "http://localhost:5000"
            headers["X-Title"] = "Poly AI Workspace"

        messages: List[Dict[str, Any]] = []
        full_sys = _build_effort_system_prompt(system_prompt, effort)
        if full_sys:
            messages.append({"role": "system", "content": full_sys})

        for msg in history:
            role = "assistant" if msg.get("role") == "assistant" else "user"
            messages.append({"role": role, "content": msg.get("content", "")})

        # Build user message with image attachments if present
        if attachments:
            blocks: List[Dict[str, Any]] = []
            for att in attachments:
                mtype = att.get("media_type", "")
                if mtype.startswith("image/") and att.get("data"):
                    blocks.append({
                        "type": "image_url",
                        "image_url": {"url": f"data:{mtype};base64,{att['data']}"},
                    })
                else:
                    blocks.append({"type": "text", "text": f"[Attached file: {att.get('name', 'doc')}]"})
            if user_prompt:
                blocks.append({"type": "text", "text": user_prompt})
            messages.append({"role": "user", "content": blocks})
        else:
            messages.append({"role": "user", "content": user_prompt})

        payload: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": True,
        }
        if provider in ("openai", "groq", "openrouter"):
            payload["stream_options"] = {"include_usage": True}

        resp = security.safe_requests_call("POST", endpoint, headers=headers, json=payload, stream=True, timeout=60)
        if resp.status_code != 200:
            err_preview = security.redact_secrets((resp.text or "")[:300])
            try:
                resp.close()
            except Exception:
                pass
            raise ProviderRequestError(resp.status_code, f"{provider.upper()} HTTP {resp.status_code}: {err_preview}")

        acc_name = account.get("name") or catalog.get("short_name", provider)
        accumulated: List[str] = []
        input_tokens = max(1, len(user_prompt) // 4)
        output_tokens = 1

        try:
            yield f"data: {json.dumps({'type': 'model_start', 'provider': provider, 'model': model, 'effort': effort, 'account_id': account['id'], 'account_name': acc_name, 'fallback': fallback_occurred, 'fallback_details': fallback_details, 'route_reason': route_reason, 'optimized_prompt': optimized_prompt})}\n\n"
            for raw_line in resp.iter_lines():
                if not raw_line:
                    continue
                decoded = raw_line.decode("utf-8", errors="ignore")
                if not decoded.startswith("data: "):
                    continue
                payload_str = decoded[6:].strip()
                if payload_str == "[DONE]":
                    break
                try:
                    chunk_data = json.loads(payload_str)
                    if chunk_data.get("usage"):
                        usage = chunk_data["usage"]
                        input_tokens = int(usage.get("prompt_tokens") or input_tokens)
                        output_tokens = int(usage.get("completion_tokens") or output_tokens)
                    choices = chunk_data.get("choices") or []
                    if choices:
                        delta = choices[0].get("delta") or {}
                        text = delta.get("content")
                        if text:
                            accumulated.append(text)
                            yield f"data: {json.dumps({'type': 'chunk', 'content': text})}\n\n"
                except Exception:
                    continue
        finally:
            try:
                resp.close()
            except Exception:
                pass

        full_text = "".join(accumulated)
        if not full_text:
            raise ProviderRequestError(502, f"{provider.upper()} returned an empty stream.")

        output_tokens = max(output_tokens, len(full_text) // 4)
        yield from _persist_and_emit_completion(
            conversation_id=conversation_id,
            user_message_id=user_message_id,
            provider=provider,
            model_used=model,
            account_id=account["id"],
            account_name=acc_name,
            full_response=full_text,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            effort=effort,
            fallback_occurred=fallback_occurred,
            fallback_details=fallback_details,
            route_reason=route_reason,
            optimized_prompt=optimized_prompt,
            compare_group_id=compare_group_id,
            client_label=client_label,
        )


class GeminiAdapter:
    """Google Gemini streaming adapter with optional Google Search Grounding for live browsing."""

    def stream(
        self,
        account: Dict[str, Any],
        model: str,
        conversation_id: str,
        user_message_id: str,
        system_prompt: str,
        history: List[Dict[str, Any]],
        user_prompt: str,
        attachments: Optional[List[Dict[str, Any]]],
        effort: str,
        enable_search: bool,
        fallback_occurred: bool,
        fallback_details: str,
        route_reason: str,
        optimized_prompt: str,
        compare_group_id: str = "",
        client_label: str = "",
    ) -> Generator[str, None, None]:
        base_url = (account.get("base_url") or Config.PROVIDER_CATALOG["gemini"]["base_url"]).rstrip("/")
        endpoint = f"{base_url}/models/{model}:streamGenerateContent?alt=sse"

        contents: List[Dict[str, Any]] = []
        for msg in history:
            g_role = "model" if msg.get("role") == "assistant" else "user"
            contents.append({"role": g_role, "parts": [{"text": msg.get("content", "")}]})

        user_parts: List[Dict[str, Any]] = []
        if attachments:
            for att in attachments:
                mtype = att.get("media_type", "")
                if att.get("data") and (mtype.startswith("image/") or mtype == "application/pdf"):
                    user_parts.append({
                        "inlineData": {
                            "mimeType": mtype,
                            "data": att["data"],
                        }
                    })
        if user_prompt:
            user_parts.append({"text": user_prompt})
        contents.append({"role": "user", "parts": user_parts})

        payload: Dict[str, Any] = {"contents": contents}
        full_sys = _build_effort_system_prompt(system_prompt, effort)
        if full_sys:
            payload["systemInstruction"] = {"parts": [{"text": full_sys}]}
        if enable_search:
            payload["tools"] = [{"google_search": {}}]

        resp = security.safe_requests_call(
            "POST",
            endpoint,
            headers={"Content-Type": "application/json", "x-goog-api-key": account["api_key"]},
            json=payload,
            stream=True,
            timeout=60,
        )
        if resp.status_code != 200:
            err_txt = security.redact_secrets((resp.text or "")[:300])
            try:
                resp.close()
            except Exception:
                pass
            raise ProviderRequestError(resp.status_code, f"GEMINI HTTP {resp.status_code}: {err_txt}")

        acc_name = account.get("name") or "Google Gemini"
        accumulated: List[str] = []
        input_tokens = max(1, len(user_prompt) // 4)
        output_tokens = 1
        grounding_sources: List[Tuple[str, str]] = []

        try:
            yield f"data: {json.dumps({'type': 'model_start', 'provider': 'gemini', 'model': model, 'effort': effort, 'account_id': account['id'], 'account_name': acc_name, 'fallback': fallback_occurred, 'fallback_details': fallback_details, 'route_reason': route_reason, 'optimized_prompt': optimized_prompt})}\n\n"
            for raw_line in resp.iter_lines():
                if not raw_line:
                    continue
                decoded = raw_line.decode("utf-8", errors="ignore")
                if not decoded.startswith("data: "):
                    continue
                payload_str = decoded[6:].strip()
                if not payload_str:
                    continue
                try:
                    data = json.loads(payload_str)
                    usage_meta = data.get("usageMetadata") or {}
                    if usage_meta:
                        input_tokens = int(usage_meta.get("promptTokenCount") or input_tokens)
                        output_tokens = int(usage_meta.get("candidatesTokenCount") or output_tokens)

                    candidates = data.get("candidates") or []
                    if candidates:
                        cand = candidates[0]
                        parts = (cand.get("content") or {}).get("parts") or []
                        for part in parts:
                            txt = part.get("text")
                            if txt:
                                accumulated.append(txt)
                                yield f"data: {json.dumps({'type': 'chunk', 'content': txt})}\n\n"

                        g_meta = cand.get("groundingMetadata") or {}
                        for chunk in g_meta.get("groundingChunks") or []:
                            web = chunk.get("web") or {}
                            if web.get("uri"):
                                grounding_sources.append((web.get("title") or web["uri"], web["uri"]))
                except Exception:
                    continue
        finally:
            try:
                resp.close()
            except Exception:
                pass

        # Append deduplicated web citations if Google Search Grounding returned sources
        if grounding_sources:
            seen = set()
            unique_links = []
            for title, uri in grounding_sources:
                if uri not in seen:
                    seen.add(uri)
                    unique_links.append(f"- [{title}]({uri})")
            if unique_links:
                sources_md = "\n\n---\n**Sources (Google Search):**\n" + "\n".join(unique_links[:5])
                accumulated.append(sources_md)
                yield f"data: {json.dumps({'type': 'chunk', 'content': sources_md})}\n\n"

        full_text = "".join(accumulated)
        if not full_text:
            raise ProviderRequestError(502, "Gemini returned an empty stream.")

        output_tokens = max(output_tokens, len(full_text) // 4)
        yield from _persist_and_emit_completion(
            conversation_id=conversation_id,
            user_message_id=user_message_id,
            provider="gemini",
            model_used=model,
            account_id=account["id"],
            account_name=acc_name,
            full_response=full_text,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            effort=effort,
            fallback_occurred=fallback_occurred,
            fallback_details=fallback_details,
            route_reason=route_reason,
            optimized_prompt=optimized_prompt,
            compare_group_id=compare_group_id,
            client_label=client_label,
        )


openai_compatible_adapter = OpenAICompatibleAdapter()
gemini_adapter = GeminiAdapter()


def call_fast_json_helper(prompt: str, user_email: str = "") -> Optional[str]:
    """
    Calls a fast non-Claude free model (Groq or Gemini) for ambiguous intent classification
    or prompt rewriting without touching Claude quota. Returns raw text or None.
    """
    for provider in ("groq", "gemini", "openrouter", "openai"):
        accounts = db.get_active_accounts_for_pool(provider=provider, user_email=user_email or None)
        if not accounts:
            continue
        acc = accounts[0]
        catalog = Config.PROVIDER_CATALOG.get(provider, {})
        model = acc.get("default_model") or catalog.get("default_model", "")
        try:
            if provider == "gemini":
                base = (acc.get("base_url") or catalog["base_url"]).rstrip("/")
                r = security.safe_requests_call(
                    "POST",
                    f"{base}/models/{model}:generateContent?key={acc['api_key']}",
                    json={"contents": [{"role": "user", "parts": [{"text": prompt}]}]},
                    timeout=8,
                )
                if r.status_code == 200:
                    cands = r.json().get("candidates") or []
                    parts = (cands[0].get("content") or {}).get("parts") or [] if cands else []
                    if parts and parts[0].get("text"):
                        return parts[0]["text"]
            else:
                base = (acc.get("base_url") or catalog["base_url"]).rstrip("/")
                r = security.safe_requests_call(
                    "POST",
                    f"{base}/chat/completions",
                    headers={"Authorization": f"Bearer {acc['api_key']}", "Content-Type": "application/json"},
                    json={"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.2},
                    timeout=8,
                )
                if r.status_code == 200:
                    choices = r.json().get("choices") or []
                    if choices:
                        return (choices[0].get("message") or {}).get("content")
        except Exception as exc:
            logger.debug("Fast helper call on %s skipped: %s", provider, exc)
    return None


def test_provider_connection(provider: str, api_key: str, model: str = "", base_url: str = "") -> Tuple[bool, str]:
    """Validate an account key across any supported provider with a minimal lightweight request."""
    prov = (provider or "claude").strip().lower()
    catalog = Config.PROVIDER_CATALOG.get(prov, {})
    target_model = (model or catalog.get("default_model") or "").strip()

    try:
        if prov == "claude":
            if api_key.startswith("sk-ant-sid"):
                org = claude_manager.get_web_org_uuid(api_key)
                return (True, f"Valid Claude web session (org: {org})") if org else (False, "Claude sessionKey expired or invalid.")
            client = claude_manager.get_client_for_key(api_key)
            client.messages.create(model=target_model or "claude-haiku-5-5", max_tokens=5, messages=[{"role": "user", "content": "hi"}])
            return True, "Valid Anthropic API key."

        if prov == "gemini":
            base = (base_url or catalog["base_url"]).rstrip("/")
            r = security.safe_requests_call(
                "GET",
                f"{base}/models",
                headers={"x-goog-api-key": api_key},
                timeout=8,
            )
            if r.status_code == 200:
                return True, f"Valid Gemini API key (default: {target_model})."
            return False, security.redact_secrets(f"Gemini error HTTP {r.status_code}: {r.text[:160]}")

        base = (base_url or catalog.get("base_url") or "").rstrip("/")
        if not base:
            return False, f"Missing base URL for {prov}."
        r = security.safe_requests_call(
            "POST",
            f"{base}/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": target_model, "messages": [{"role": "user", "content": "Say ok"}], "max_tokens": 5},
            timeout=10,
        )
        if r.status_code == 200:
            return True, f"Valid {catalog.get('short_name', prov)} API key ({target_model})."
        return False, security.redact_secrets(f"{prov.upper()} HTTP {r.status_code}: {r.text[:180]}")
    except Exception as exc:
        return False, security.redact_secrets(str(exc))
