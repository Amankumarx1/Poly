"""Official Anthropic API multi-account client manager with pooling, failover, and prompt caching."""

import json
import logging
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Generator, List, Optional

import anthropic
from anthropic import APIConnectionError, APIStatusError, InternalServerError, RateLimitError

from poly import db, security
from poly.config import Config

logger = logging.getLogger(__name__)

# Map UI/legacy aliases to valid official Anthropic Messages API model identifiers
MODEL_ALIASES = {
    "claude-sonnet-5-5": "claude-sonnet-4-5-20250929",
    "sonnet-5-5": "claude-sonnet-4-5-20250929",
    "sonnet 5.5": "claude-sonnet-4-5-20250929",
    "claude-sonnet-5": "claude-sonnet-4-20250514",
    "sonnet-5": "claude-sonnet-4-20250514",
    "sonnet 5": "claude-sonnet-4-20250514",
    "claude-sonnet-4-6": "claude-3-5-sonnet-20241022",
    "sonnet-4-6": "claude-3-5-sonnet-20241022",
    "sonnet 4.6": "claude-3-5-sonnet-20241022",
    "claude-3-5-sonnet": "claude-3-5-sonnet-20241022",
    "claude-haiku-5-5": "claude-haiku-4-5-20251001",
    "haiku-5-5": "claude-haiku-4-5-20251001",
    "haiku 5.5": "claude-haiku-4-5-20251001",
    "claude-3-5-haiku": "claude-3-5-haiku-20241022",
}

EFFORT_INSTRUCTIONS = {
    "low": "[Effort Level: Low. Keep responses direct, concise, and to the point with minimal preamble.]",
    "medium": "[Effort Level: Medium. Provide a clear, balanced, and comprehensive response.]",
    "high": "[Effort Level: High. Provide a detailed, in-depth explanation covering key considerations and edge cases.]",
    "extra": "[Effort Level: Extra. Provide an exhaustive, rigorous, step-by-step reasoning and comprehensive solution.]",
    "xhigh": "[Effort Level: Extra. Provide an exhaustive, rigorous, step-by-step reasoning and comprehensive solution.]",
    "max": "[Effort Level: Max. Provide maximum analytical depth, exhaustive edge cases, rigorous proofs, and complete implementation.]",
}


def resolve_model_id(model_id: str) -> str:
    """Resolve friendly/legacy model names into canonical Anthropic model identifiers."""
    cleaned = (model_id or "").strip().lower()
    return MODEL_ALIASES.get(cleaned, (model_id or "").strip())


def persist_and_emit_completion(
    *,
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
    cache_creation_tokens: int = 0,
    cache_read_tokens: int = 0,
    include_fallback_meta: bool = False,
) -> Generator[str, None, None]:
    """Single canonical helper to log token usage, persist assistant reply, and yield metadata + done SSE events."""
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
            cache_creation_tokens=cache_creation_tokens,
            cache_read_tokens=cache_read_tokens,
            account_id=account_id,
            account_name=account_name,
            provider=provider,
            source=usage_source,
            client_label=client_label,
        )
    except Exception as exc:
        logger.warning("Failed to log token usage for %s: %s", provider, exc)

    if conversation_id:
        try:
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
        except Exception as exc:
            logger.warning("Could not save assistant message for %s: %s", provider, exc)

    usage_info = {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_creation_input_tokens": cache_creation_tokens,
        "cache_read_input_tokens": cache_read_tokens,
    }
    meta_evt: Dict[str, Any] = {
        "type": "metadata",
        "message_id": assistant_msg_id,
        "provider": provider,
        "model": model_used,
        "effort": effort,
        "account_id": account_id,
        "account_name": account_name,
        "usage": usage_info,
        "cost": estimated_cost,
    }
    if include_fallback_meta:
        meta_evt["fallback"] = fallback_occurred
        meta_evt["fallback_details"] = fallback_details
    yield f"data: {json.dumps(meta_evt)}\n\n"
    yield f"data: {json.dumps({'type': 'done'})}\n\n"


class ClaudeClientManager:
    """Manages official Anthropic API accounts with multi-account pooling, failover, and usage tracking."""

    def __init__(self, api_key: Optional[str] = None):
        self.default_api_key = api_key or Config.ANTHROPIC_API_KEY
        self._cached_clients: Dict[str, anthropic.Anthropic] = {}
        self._client_lock = threading.Lock()

    def get_client_for_key(self, api_key: str, base_url: Optional[str] = None) -> anthropic.Anthropic:
        """Cache and retrieve an official Anthropic SDK client scoped per API key and validated base URL."""
        effective_base = (base_url or Config.ANTHROPIC_BASE_URL or "").strip() or None
        if effective_base:
            ok_u, err_u = security.validate_provider_base_url(effective_base)
            if not ok_u:
                raise ValueError(f"Blocked custom base_url: {err_u}")
        cache_key = f"{api_key}::{effective_base or ''}"
        with self._client_lock:
            if cache_key not in self._cached_clients:
                import httpx
                http_client = httpx.Client(follow_redirects=False, trust_env=False, timeout=120.0)
                kwargs: Dict[str, Any] = {"api_key": api_key, "http_client": http_client, "timeout": 120.0}
                if effective_base:
                    kwargs["base_url"] = effective_base
                self._cached_clients[cache_key] = anthropic.Anthropic(**kwargs)
            return self._cached_clients[cache_key]

    def close_all(self) -> None:
        """Close cached SDK HTTP clients cleanly on process shutdown."""
        with self._client_lock:
            for client in self._cached_clients.values():
                try:
                    client.close()
                except Exception:
                    pass
            self._cached_clients.clear()

    def is_configured(self, user_email: Optional[str] = None) -> bool:
        clean_user = (user_email or "").strip().lower()
        allow_shared = (not clean_user) or Config.ALLOW_SHARED_POOL_FOR_USERS or Config.is_admin_email(clean_user)
        if user_email is not None:
            accounts = db.list_accounts(owner_email=clean_user, include_shared=allow_shared)
        else:
            accounts = db.list_accounts()
        if any(a["is_active"] and a["api_key"] and not str(a["api_key"]).startswith("sk-ant-sid") for a in accounts):
            return True
        if not allow_shared:
            return False
        return bool(
            self.default_api_key
            and not self.default_api_key.startswith("replace_with")
            and not self.default_api_key.startswith("sk-ant-sid")
        )

    @staticmethod
    def _clean_history_for_context(
        history: List[Dict[str, Any]],
        max_total_chars: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Deduplicate compare alternatives, collapse unanswered retries, and optionally cap history size."""
        if not history:
            return []

        last_cmp_idx: Dict[str, int] = {}
        for idx, msg in enumerate(history):
            cgid = (msg.get("compare_group_id") or "").strip()
            if cgid and msg.get("role") == "assistant":
                last_cmp_idx[cgid] = idx

        deduped: List[Dict[str, Any]] = []
        for idx, msg in enumerate(history):
            cgid = (msg.get("compare_group_id") or "").strip()
            if cgid and msg.get("role") == "assistant" and last_cmp_idx.get(cgid) != idx:
                continue
            if (
                msg.get("role") == "user"
                and deduped
                and deduped[-1].get("role") == "user"
                and (deduped[-1].get("content") or "").strip() == (msg.get("content") or "").strip()
            ):
                continue
            deduped.append(msg)

        if not max_total_chars or max_total_chars <= 0:
            return deduped

        kept_rev: List[Dict[str, Any]] = []
        dropped_oldest: List[Dict[str, Any]] = []
        running_chars = 0
        budget = max(4000, max_total_chars - 2400)
        for idx in range(len(deduped) - 1, -1, -1):
            msg = deduped[idx]
            content = str(msg.get("content") or "")
            cost = len(content) + 40
            if kept_rev and running_chars + cost > budget:
                dropped_oldest = deduped[: idx + 1]
                break
            kept_rev.append(msg)
            running_chars += cost

        recent = list(reversed(kept_rev))
        if dropped_oldest:
            digest_lines = []
            for dm in dropped_oldest[-16:]:
                who = "User" if dm.get("role") == "user" else "Assistant"
                snip = str(dm.get("content") or "").replace("\n", " ").strip()[:220]
                if snip:
                    digest_lines.append(f"- {who}: {snip}")
            summary_body = "\n".join(digest_lines)
            try:
                from poly.provider_clients import call_fast_json_helper
                raw_transcript = "\n".join(digest_lines)[:3500]
                llm_summary = call_fast_json_helper(
                    "Summarize these earlier conversation turns into concise bullet points preserving all project names, user requirements, code decisions, and key facts:\n\n"
                    + raw_transcript
                )
                if llm_summary and len(llm_summary.strip()) > 30:
                    summary_body = llm_summary.strip()[:2000]
            except Exception:
                pass
            if summary_body:
                recent.insert(0, {
                    "id": "rolling-summary",
                    "role": "assistant",
                    "provider_used": "poly",
                    "content": f"[Earlier Conversation Summary ({len(dropped_oldest)} prior turns)]\n{summary_body}",
                })
        return recent

    def prepare_content_blocks(
        self,
        text_content: str,
        attachments: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        blocks: List[Dict[str, Any]] = []
        if attachments:
            for att in attachments:
                media_type = att.get("media_type", "")
                data_b64 = att.get("data", "")
                if media_type == "application/pdf":
                    blocks.append({
                        "type": "document",
                        "source": {"type": "base64", "media_type": "application/pdf", "data": data_b64},
                    })
                elif media_type.startswith("image/"):
                    blocks.append({
                        "type": "image",
                        "source": {"type": "base64", "media_type": media_type, "data": data_b64},
                    })
        if text_content and text_content.strip():
            blocks.append({"type": "text", "text": text_content})
        return blocks

    def format_history_for_api(
        self,
        messages: List[Dict[str, Any]],
        enable_caching: bool = True,
    ) -> List[Dict[str, Any]]:
        api_messages: List[Dict[str, Any]] = []
        for msg in messages:
            role = msg["role"]
            content = msg["content"]
            attachments = msg.get("attachments") or []
            if role == "assistant":
                api_messages.append({"role": "assistant", "content": content})
            else:
                blocks = self.prepare_content_blocks(content, attachments)
                api_messages.append({"role": "user", "content": blocks if blocks else content})

        if enable_caching and len(api_messages) >= 2:
            target_msg = api_messages[-2]
            if isinstance(target_msg["content"], list) and target_msg["content"]:
                target_msg["content"][-1]["cache_control"] = {"type": "ephemeral"}
            elif isinstance(target_msg["content"], str):
                target_msg["content"] = [
                    {"type": "text", "text": target_msg["content"], "cache_control": {"type": "ephemeral"}}
                ]
        return api_messages

    def stream_chat_completion(
        self,
        conversation_id: str,
        user_message_id: str,
        requested_model: str,
        system_prompt: str,
        history: List[Dict[str, Any]],
        new_user_message: str,
        attachments: Optional[List[Dict[str, Any]]] = None,
        requested_account_id: Optional[str] = None,
        effort: str = "medium",
        route_reason: str = "",
        optimized_prompt: str = "",
        emit_error: bool = True,
        compare_group_id: str = "",
        client_label: str = "",
        user_email: str = "",
    ) -> Generator[str, None, None]:
        """Stream a Claude response over official Anthropic API keys with pool failover."""
        if not self.is_configured(user_email=user_email or None):
            yield f"data: {json.dumps({'type': 'error', 'message': 'No official Anthropic API keys are configured. Add your Anthropic API key (sk-ant-api...) in Settings.'})}\n\n"
            return

        active_requested_model = resolve_model_id(requested_model or Config.PROVIDER_CATALOG["claude"]["default_model"])

        clean_user = (user_email or "").strip().lower()
        allow_shared = (not clean_user) or Config.ALLOW_SHARED_POOL_FOR_USERS or Config.is_admin_email(clean_user)

        budget_status = db.check_budget_status(user_email=clean_user or None)
        forced_cheap = False
        if budget_status.get("status") == "blocked":
            msg = "Monthly spending budget reached (100%). Increase your monthly budget in Settings to continue."
            if not emit_error:
                raise RuntimeError(msg)
            yield f"data: {json.dumps({'type': 'error', 'message': msg})}\n\n"
            return
        if budget_status.get("status") == "throttled":
            forced_cheap = True
            active_requested_model = resolve_model_id("claude-haiku-4-5-20251001")

        full_history = self._clean_history_for_context(list(history or []))

        all_accounts = [
            a for a in db.list_accounts(
                owner_email=clean_user if clean_user else "",
                include_shared=allow_shared,
            )
            if a.get("provider", "claude") == "claude" and not str(a.get("api_key") or "").startswith("sk-ant-sid")
        ]
        candidate_accounts = []

        if requested_account_id and requested_account_id not in ("auto", "pool", ""):
            chosen = next((a for a in all_accounts if a["id"] == requested_account_id and a["is_active"]), None)
            if chosen:
                candidate_accounts.append(chosen)
            for a in all_accounts:
                if a["is_active"] and a["id"] != requested_account_id:
                    candidate_accounts.append(a)
        else:
            candidate_accounts = [
                a for a in db.get_active_accounts_for_pool(provider="claude", user_email=clean_user or None)
                if not str(a.get("api_key") or "").startswith("sk-ant-sid")
            ]
            conv_last_acc_id = None
            for msg in reversed(full_history):
                if msg.get("account_id") and (msg.get("provider_used", "claude") == "claude"):
                    conv_last_acc_id = msg.get("account_id")
                    break
            if conv_last_acc_id:
                matching = next((a for a in candidate_accounts if a["id"] == conv_last_acc_id), None)
                if matching:
                    candidate_accounts.remove(matching)
                    candidate_accounts.insert(0, matching)

        if not candidate_accounts:
            candidate_accounts = [a for a in all_accounts if a["is_active"]]

        if (
            not candidate_accounts
            and allow_shared
            and self.default_api_key
            and not self.default_api_key.startswith("replace_with")
            and not self.default_api_key.startswith("sk-ant-sid")
        ):
            candidate_accounts = [{
                "id": "default",
                "name": "Default Account",
                "api_key": self.default_api_key,
                "monthly_budget": Config.DEFAULT_MONTHLY_BUDGET,
                "current_spend": 0.0,
            }]

        if not candidate_accounts:
            msg = "No active official Anthropic API accounts are available. Please add an API key in Settings."
            if not emit_error:
                raise RuntimeError(msg)
            yield f"data: {json.dumps({'type': 'error', 'message': msg})}\n\n"
            return

        configured_chain = [resolve_model_id(m) for m in (db.get_fallback_chain() or [m["id"] for m in Config.DEFAULT_MODELS])]
        models_to_try = [active_requested_model]
        for m in configured_chain:
            if m and m not in models_to_try:
                models_to_try.append(m)

        prompt_caching_enabled = db.get_setting("prompt_caching_enabled", "true") == "true"
        sys_parts: List[str] = []
        if system_prompt and system_prompt.strip():
            sys_parts.append(system_prompt.strip())
        effort_key = (effort or "medium").strip().lower()
        if effort_key != "medium" and effort_key in EFFORT_INSTRUCTIONS:
            sys_parts.append(EFFORT_INSTRUCTIONS[effort_key])
        combined_sys = "\n\n".join(sys_parts).strip()

        formatted_system: Any = []
        if combined_sys:
            if prompt_caching_enabled:
                formatted_system = [{"type": "text", "text": combined_sys, "cache_control": {"type": "ephemeral"}}]
            else:
                formatted_system = combined_sys

        api_messages = self.format_history_for_api(full_history, enable_caching=prompt_caching_enabled)
        new_blocks = self.prepare_content_blocks(new_user_message, attachments)
        api_messages.append({"role": "user", "content": new_blocks if new_blocks else new_user_message})

        generation_succeeded = False
        fallback_occurred = forced_cheap
        fallback_details = f"Auto-throttled to {active_requested_model} due to budget threshold." if forced_cheap else ""
        last_error_reason = ""

        for model_idx, current_model in enumerate(models_to_try):
            if model_idx > 0 and not fallback_occurred:
                fallback_occurred = True
                prev_model = models_to_try[model_idx - 1]
                fallback_details = f"Fell back from {prev_model} to {current_model}"

            for acc_idx, current_acc in enumerate(candidate_accounts):
                acc_name = current_acc["name"]
                acc_id = current_acc["id"]
                api_key = current_acc["api_key"]
                logger.info("Trying official Anthropic account '%s' on model '%s' effort='%s'", acc_name, current_model, effort)

                yield f"data: {json.dumps({'type': 'model_start', 'provider': 'claude', 'model': current_model, 'effort': effort, 'account_id': acc_id, 'account_name': acc_name, 'fallback': fallback_occurred, 'fallback_details': fallback_details, 'route_reason': route_reason, 'optimized_prompt': optimized_prompt})}\n\n"

                accumulated_text: List[str] = []
                client = self.get_client_for_key(api_key, base_url=current_acc.get("base_url"))
                usage_info = {
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "cache_creation_input_tokens": 0,
                    "cache_read_input_tokens": 0,
                }

                try:
                    extra_headers = {}
                    has_pdf = attachments and any(a.get("media_type") == "application/pdf" for a in attachments)
                    if has_pdf:
                        extra_headers["anthropic-beta"] = "pdfs-2024-09-25"

                    with client.messages.stream(
                        model=current_model,
                        max_tokens=4096,
                        system=formatted_system if formatted_system else anthropic.NOT_GIVEN,
                        messages=api_messages,
                        extra_headers=extra_headers if extra_headers else None,
                    ) as stream:
                        for text in stream.text_stream:
                            accumulated_text.append(text)
                            yield f"data: {json.dumps({'type': 'chunk', 'content': text})}\n\n"

                        final_message = stream.get_final_message()
                        if final_message and final_message.usage:
                            usage_info["input_tokens"] = getattr(final_message.usage, "input_tokens", 0) or 0
                            usage_info["output_tokens"] = getattr(final_message.usage, "output_tokens", 0) or 0
                            usage_info["cache_creation_input_tokens"] = getattr(final_message.usage, "cache_creation_input_tokens", 0) or 0
                            usage_info["cache_read_input_tokens"] = getattr(final_message.usage, "cache_read_input_tokens", 0) or 0

                    full_response = "".join(accumulated_text)
                    yield from persist_and_emit_completion(
                        conversation_id=conversation_id,
                        user_message_id=user_message_id,
                        provider="claude",
                        model_used=current_model,
                        account_id=acc_id,
                        account_name=acc_name,
                        full_response=full_response,
                        input_tokens=usage_info["input_tokens"],
                        output_tokens=usage_info["output_tokens"],
                        effort=effort,
                        fallback_occurred=fallback_occurred,
                        fallback_details=fallback_details,
                        route_reason=route_reason,
                        optimized_prompt=optimized_prompt,
                        compare_group_id=compare_group_id,
                        client_label=client_label,
                        cache_creation_tokens=usage_info["cache_creation_input_tokens"],
                        cache_read_tokens=usage_info["cache_read_input_tokens"],
                        include_fallback_meta=True,
                    )

                    generation_succeeded = True
                    break

                except RateLimitError as rle:
                    last_error_reason = f"{acc_name}: rate limited"
                    logger.warning("Rate limit 429 on account '%s': %s", acc_name, rle)
                    db.mark_account_exhausted(acc_id, minutes=5)
                    if acc_idx + 1 < len(candidate_accounts):
                        next_acc_name = candidate_accounts[acc_idx + 1]["name"]
                        fallback_occurred = True
                        fallback_details = f"Rate limit on {acc_name}; switched to {next_acc_name}."
                        yield f"data: {json.dumps({'type': 'notice', 'content': f'Rate limit on {acc_name}. Switching to {next_acc_name}...'})}\n\n"
                        continue
                    yield f"data: {json.dumps({'type': 'notice', 'content': f'All {len(candidate_accounts)} accounts rate-limited on {current_model}. Falling back to next model...'})}\n\n"
                    break

                except (InternalServerError, APIStatusError) as ase:
                    status_code = getattr(ase, "status_code", 500)
                    last_error_reason = f"{acc_name}: HTTP {status_code}"
                    logger.warning("API Error %s on account '%s': %s", status_code, acc_name, ase)
                    if acc_idx + 1 < len(candidate_accounts):
                        next_acc_name = candidate_accounts[acc_idx + 1]["name"]
                        fallback_occurred = True
                        fallback_details = f"{acc_name} returned HTTP {status_code}; switched to {next_acc_name}."
                        yield f"data: {json.dumps({'type': 'notice', 'content': f'{acc_name} returned HTTP {status_code}. Switching to {next_acc_name}...'})}\n\n"
                        continue
                    break

                except APIConnectionError as ace:
                    last_error_reason = f"{acc_name}: connection error"
                    logger.warning("Connection error on %s: %s", acc_name, ace)
                    if acc_idx + 1 < len(candidate_accounts):
                        continue
                    break

                except Exception as ex:
                    last_error_reason = f"{acc_name}: request failed"
                    logger.warning("Error on account %s: %s", acc_name, ex)
                    if acc_idx + 1 < len(candidate_accounts):
                        continue
                    break

            if generation_succeeded:
                break

        if not generation_succeeded:
            err_msg = last_error_reason or "All configured Anthropic accounts are currently unavailable."
            if not emit_error:
                raise RuntimeError(err_msg)
            yield f"data: {json.dumps({'type': 'error', 'message': security.redact_secrets(err_msg)})}\n\n"

    def sync_all_claude_5h_windows(self, **kwargs) -> int:
        """Retained as no-op compatibility stub; unofficial claude.ai window scraping is disabled."""
        return 0


claude_manager = ClaudeClientManager()
