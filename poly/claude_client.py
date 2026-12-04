from datetime import datetime, timezone
import base64
import io
import json
import logging
import re
import threading
import time
import uuid
from typing import Any, Dict, Generator, List, Optional, Tuple
import anthropic
from anthropic import APIConnectionError, APIStatusError, InternalServerError, RateLimitError
import requests

try:
    from curl_cffi import requests as cffi_requests
    HAS_CURL_CFFI = True
except ImportError:
    cffi_requests = None
    HAS_CURL_CFFI = False

from poly.config import Config
from poly import db, security

logger = logging.getLogger(__name__)

QUOTA_EXHAUSTION_PHRASES = (
    "out of messages",
    "run out of messages",
    "resets at",
    "reset at",
    "resets in",
    "resets_at",
    "messaging limit",
    "message limit",
    "quota",
    "try again at",
)


def _extract_reset_utc(raw_body: str) -> Optional[str]:
    """Parse exact reset timestamp from Claude.ai 429 JSON if available, formatted as SQLite UTC."""
    if not raw_body:
        return None
    try:
        parsed = json.loads(raw_body)
        err = parsed.get("error") if isinstance(parsed, dict) else {}
        if not isinstance(err, dict):
            return None
        resets_val = err.get("resets_at") or err.get("resetsAt") or parsed.get("resets_at")
        if isinstance(resets_val, (int, float)) and resets_val > 1_000_000_000:
            dt = datetime.fromtimestamp(float(resets_val), tz=timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        if isinstance(resets_val, str) and resets_val.strip():
            clean = resets_val.strip().replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean).astimezone(timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        pass
    return None


def _is_true_quota_exhaustion(raw_body: str) -> bool:
    lower = (raw_body or "").lower()
    return any(phrase in lower for phrase in QUOTA_EXHAUSTION_PHRASES)

# Model Aliases for Claude Free Tier Models
MODEL_ALIASES = {
    "claude-sonnet-5-5": "claude-sonnet-5-5",
    "sonnet-5-5": "claude-sonnet-5-5",
    "sonnet 5.5": "claude-sonnet-5-5",
    "claude-3-5-sonnet-20241022": "claude-sonnet-5-5",
    "claude-3-5-sonnet": "claude-sonnet-5-5",
    "claude-haiku-5-5": "claude-haiku-5-5",
    "haiku-5-5": "claude-haiku-5-5",
    "haiku 5.5": "claude-haiku-5-5",
    "claude-3-5-haiku-20241022": "claude-haiku-5-5",
    "claude-3-5-haiku": "claude-haiku-5-5",
    "claude-sonnet-5": "claude-sonnet-5",
    "sonnet-5": "claude-sonnet-5",
    "sonnet 5": "claude-sonnet-5",
    "claude-sonnet-4-6": "claude-sonnet-4-6",
    "sonnet-4-6": "claude-sonnet-4-6",
    "sonnet 4.6": "claude-sonnet-4-6",
}

EFFORT_INSTRUCTIONS = {
    "low": "[Effort Level: Low. Keep responses direct, concise, and to the point with minimal preamble.]",
    "medium": "[Effort Level: Medium. Provide a clear, balanced, and comprehensive response.]",
    "high": "[Effort Level: High. Provide a detailed, in-depth explanation covering key considerations and edge cases.]",
    "extra": "[Effort Level: Extra. Provide an exhaustive, rigorous, step-by-step reasoning and comprehensive solution.]",
    "xhigh": "[Effort Level: Extra. Provide an exhaustive, rigorous, step-by-step reasoning and comprehensive solution.]",
    "max": "[Effort Level: Max. Provide maximum analytical depth, exhaustive edge cases, rigorous proofs, and complete implementation.]"
}

# Mapping between user-friendly Effort names and Claude.ai completion backend schema
EFFORT_API_MAP = {
    "low": "low",
    "medium": "medium",
    "high": "high",
    "extra": "xhigh",
    "xhigh": "xhigh",
    "max": "max"
}


class _WebAuthError(Exception):
    """Raised when claude.ai web session returns HTTP 401/403 (expired cookie or Cloudflare challenge)."""

    def __init__(self, message: str, status_code: int = 403, is_cloudflare: bool = False):
        super().__init__(message)
        self.status_code = status_code
        self.is_cloudflare = is_cloudflare


class _WebRateLimitError(Exception):
    """Raised when claude.ai web conversation creation returns HTTP 429."""


def resolve_model_id(model_id: str) -> str:
    cleaned = (model_id or "").strip().lower()
    return MODEL_ALIASES.get(cleaned, model_id)


class ClaudeClientManager:
    """
    Manages Claude interactions supporting:
    1. Direct Web Session Keys (sk-ant-sid...) from Chrome profiles without developer API fees!
    2. Official Anthropic API Keys (sk-ant-api...) with prompt caching & usage logging.
    3. Multi-Account Pool & Load Balancing across up to 4 Chrome profiles.
    4. Instant Account Failover on 429 Rate Limits (switches instantly to the next profile!).
    5. Automatic model fallback chain.
    6. Multimodal support (Images and PDF documents).
    7. Server-Sent Events (SSE) streaming.
    """

    def __init__(self, api_key: Optional[str] = None):
        self.default_api_key = api_key or Config.ANTHROPIC_API_KEY
        self._cached_clients: Dict[str, anthropic.Anthropic] = {}
        self._cached_org_uuids: Dict[str, str] = {}
        self._web_sessions: Dict[str, Any] = {}
        self._session_lock = threading.Lock()

    def get_client_for_key(self, api_key: str, base_url: Optional[str] = None) -> anthropic.Anthropic:
        """Cache and retrieve Anthropic client instances per API key + optional Custom Gateway URL."""
        effective_base = (base_url or Config.ANTHROPIC_BASE_URL or "").strip() or None
        if effective_base:
            from poly import security as _sec
            ok_u, err_u = _sec.validate_provider_base_url(effective_base)
            if not ok_u:
                raise ValueError(f"Blocked custom base_url: {err_u}")
        cache_key = f"{api_key}::{effective_base or ''}"
        if cache_key not in self._cached_clients:
            client_kwargs = {"api_key": api_key}
            if effective_base:
                client_kwargs["base_url"] = effective_base
            self._cached_clients[cache_key] = anthropic.Anthropic(**client_kwargs)
        return self._cached_clients[cache_key]

    def is_configured(self, user_email: Optional[str] = None) -> bool:
        clean_user = (user_email or "").strip().lower()
        allow_shared = (not clean_user) or Config.ALLOW_SHARED_POOL_FOR_USERS or Config.is_admin_email(clean_user)
        if user_email is not None:
            accounts = db.list_accounts(owner_email=clean_user, include_shared=allow_shared)
        else:
            accounts = db.list_accounts()
        if any(a["is_active"] and a["api_key"] for a in accounts):
            return True
        if not allow_shared:
            return False
        return bool(self.default_api_key and not self.default_api_key.startswith("replace_with"))

    def _get_web_session(self, session_key: Optional[str]):
        """Return a persistent curl_cffi Session per claude.ai account so Cloudflare cookies persist."""
        if not (HAS_CURL_CFFI and cffi_requests is not None and session_key):
            return None
        with self._session_lock:
            sess = self._web_sessions.get(session_key)
            if sess is None:
                sess = cffi_requests.Session(impersonate="chrome")
                self._web_sessions[session_key] = sess
            return sess

    def _reset_web_session(self, session_key: Optional[str]) -> None:
        if not session_key:
            return
        with self._session_lock:
            old = self._web_sessions.pop(session_key, None)
        if old is not None:
            try:
                old.close()
            except Exception:
                pass

    @staticmethod
    def _extract_session_key_from_headers(headers: Optional[Dict[str, str]]) -> Optional[str]:
        if not headers:
            return None
        cookie_hdr = headers.get("Cookie") or headers.get("cookie") or ""
        m = re.search(r"(?:^|;\s*)sessionKey=([^;]+)", cookie_hdr)
        return m.group(1).strip() if m else None

    @staticmethod
    def _read_stream_error_text(resp: Any) -> str:
        """Read full error response body even when stream=True on curl_cffi responses."""
        try:
            txt = getattr(resp, "text", None)
            if txt:
                return str(txt)
        except Exception:
            pass
        try:
            raw = getattr(resp, "content", None)
            if raw:
                return raw.decode("utf-8", errors="ignore") if isinstance(raw, (bytes, bytearray)) else str(raw)
        except Exception:
            pass
        try:
            if hasattr(resp, "iter_content"):
                chunks: List[bytes] = []
                for ch in resp.iter_content():
                    if ch:
                        chunks.append(ch if isinstance(ch, (bytes, bytearray)) else str(ch).encode("utf-8", "ignore"))
                if chunks:
                    return b"".join(chunks).decode("utf-8", errors="ignore")
        except Exception:
            pass
        return ""

    @staticmethod
    def _is_cloudflare_challenge(raw_body: str) -> bool:
        if not raw_body:
            return False
        low = raw_body.lower()
        return any(
            sig in low
            for sig in (
                "<title>just a moment",
                "cf-browser-verification",
                "_cf_chl_opt",
                "challenges.cloudflare.com",
                "<!doctype html",
                "<html",
            )
        )

    @classmethod
    def _extract_upstream_error_message(cls, raw_body: str, status_code: int) -> str:
        """Extract a clean human-readable message from an upstream claude.ai error body."""
        if raw_body:
            if cls._is_cloudflare_challenge(raw_body):
                return f"Cloudflare security challenge blocked cloud IP on claude.ai (HTTP {status_code})"
            try:
                parsed = json.loads(raw_body)
                if isinstance(parsed, dict):
                    err = parsed.get("error")
                    if isinstance(err, dict):
                        msg = (err.get("message") or "").strip()
                        etype = (err.get("type") or "").strip()
                        if msg and etype:
                            return f"{msg} ({etype})"
                        if msg or etype:
                            return msg or etype
                    msg = (parsed.get("message") or parsed.get("detail") or "").strip()
                    if msg:
                        return msg
            except Exception:
                pass
            compact = " ".join(raw_body.strip().split())
            if compact:
                return compact[:200]
        return f"HTTP {status_code}"

    def _build_cookie_header(
        self,
        session_key: str,
        cf_cookies: Optional[Dict[str, str]] = None,
        org_uuid: Optional[str] = None,
    ) -> str:
        """Build deduplicated Cookie header combining sessionKey, org cookie, stored CF cookies, and live session jar."""
        merged: Dict[str, str] = {"sessionKey": session_key}
        if cf_cookies and isinstance(cf_cookies, dict):
            for cname, cval in cf_cookies.items():
                if cname != "sessionKey" and cval:
                    merged[cname] = str(cval)
        sess = self._get_web_session(session_key)
        if sess is not None:
            try:
                for cname, cval in dict(sess.cookies).items():
                    if cname != "sessionKey" and cval:
                        merged[str(cname)] = str(cval)
            except Exception:
                pass
        if org_uuid and not merged.get("lastActiveOrg"):
            merged["lastActiveOrg"] = org_uuid
        return "; ".join(f"{k}={v}" for k, v in merged.items())

    def _web_request(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        json_body: Optional[Dict[str, Any]] = None,
        stream: bool = False,
        timeout: int = 60,
        session_key: Optional[str] = None,
    ):
        """Execute HTTP request using per-account Chrome TLS Session (curl_cffi) with requests fallback."""
        eff_key = session_key or self._extract_session_key_from_headers(headers)
        if HAS_CURL_CFFI and cffi_requests is not None:
            kwargs: Dict[str, Any] = {
                "headers": headers,
                "stream": stream,
                "timeout": timeout,
            }
            if json_body is not None:
                kwargs["json"] = json_body
            sess = self._get_web_session(eff_key)
            if sess is not None:
                return sess.request(method, url, **kwargs)
            kwargs["impersonate"] = "chrome"
            return cffi_requests.request(method, url, **kwargs)
        req_kwargs: Dict[str, Any] = {"headers": headers, "stream": stream, "timeout": timeout}
        if json_body is not None:
            req_kwargs["json"] = json_body
        return requests.request(method, url, **req_kwargs)

    def get_web_org_uuid(
        self,
        session_key: str,
        account_id: Optional[str] = None,
        cf_cookies: Optional[Dict[str, str]] = None,
        cached_org_uuid: Optional[str] = None,
    ) -> Optional[str]:
        """Fetch or reuse organization UUID for a claude.ai web session."""
        if cached_org_uuid:
            return cached_org_uuid
        if session_key in self._cached_org_uuids:
            return self._cached_org_uuids[session_key]

        headers = {
            "Accept": "application/json",
            "Cookie": self._build_cookie_header(session_key, cf_cookies),
        }
        try:
            r = self._web_request("GET", "https://claude.ai/api/organizations", headers=headers, timeout=10)
            if r.status_code == 200:
                orgs = r.json()
                if orgs and isinstance(orgs, list) and len(orgs) > 0:
                    org_uuid = orgs[0].get("uuid")
                    if org_uuid:
                        self._cached_org_uuids[session_key] = org_uuid
                        if account_id:
                            db.update_account(account_id, org_uuid=org_uuid)
                        return org_uuid
            logger.warning(f"Failed to fetch organization for sessionKey: status={r.status_code}")
        except Exception as e:
            logger.error(f"Error querying claude.ai organizations: {e}")
        return None

    def get_or_create_web_conv(
        self,
        session_key: str,
        org_uuid: str,
        conversation_id: str,
        account_id: str,
        conv_title: str = "Chat",
        cf_cookies: Optional[Dict[str, str]] = None,
    ) -> Tuple[str, bool, str]:
        """
        Gets existing or creates a new conversation on claude.ai.
        Returns (web_conv_uuid, is_new, last_synced_msg_id).
        """
        if conversation_id:
            existing_uuid, last_synced_msg_id = db.get_web_conv_state(conversation_id, account_id)
            if existing_uuid:
                return existing_uuid, False, last_synced_msg_id

        new_uuid = str(uuid.uuid4())
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Cookie": self._build_cookie_header(session_key, cf_cookies, org_uuid=org_uuid),
            "Origin": "https://claude.ai",
            "Referer": "https://claude.ai/",
            "anthropic-client-platform": "web_claude_ai",
        }
        payload = {"uuid": new_uuid, "name": (conv_title or "Chat")[:60]}
        try:
            r = self._web_request(
                "POST",
                f"https://claude.ai/api/organizations/{org_uuid}/chat_conversations",
                headers=headers,
                json_body=payload,
                timeout=10,
                session_key=session_key,
            )
            if r.status_code in (200, 201):
                if conversation_id:
                    db.save_web_conv_uuid(conversation_id, account_id, new_uuid, "")
                return new_uuid, True, ""
            elif r.status_code == 429:
                detail = self._extract_upstream_error_message(self._read_stream_error_text(r), 429)
                raise _WebRateLimitError(f"Rate limit creating conversation on claude.ai: {detail}")
            elif r.status_code in (401, 403):
                raw_err = self._read_stream_error_text(r)
                detail = self._extract_upstream_error_message(raw_err, r.status_code)
                is_cf = self._is_cloudflare_challenge(raw_err)
                raise _WebAuthError(
                    detail or f"Authentication failed for web session (HTTP {r.status_code})",
                    status_code=r.status_code,
                    is_cloudflare=is_cf,
                )
            else:
                logger.warning(f"Unexpected status {r.status_code} creating conv on claude.ai: {self._read_stream_error_text(r)[:200]}")
        except (_WebRateLimitError, _WebAuthError, RateLimitError, APIStatusError):
            raise
        except Exception as e:
            logger.warning(f"Error calling create conv on claude.ai: {e}")

        # Do NOT persist a phantom web_conv_uuid that wasn't confirmed by claude.ai
        return new_uuid, True, ""

    @staticmethod
    def _extract_attachment_text(att: Dict[str, Any], max_chars: int = 8000) -> str:
        """Extract readable text from PDF or text attachments so web-session profiles can read them."""
        if not isinstance(att, dict):
            return ""
        mtype = (att.get("media_type") or "").lower()
        data_b64 = att.get("data") or ""
        if not data_b64:
            return ""
        if mtype == "application/pdf":
            try:
                raw_bytes = base64.b64decode(data_b64)
            except Exception:
                return ""
            try:
                import fitz  # pymupdf
                doc = fitz.open(stream=raw_bytes, filetype="pdf")
                pages_txt = [page.get_text("text") for page in doc[:15]]
                doc.close()
                joined = "\n".join(p.strip() for p in pages_txt if p and p.strip()).strip()
                if joined:
                    return joined[:max_chars]
            except Exception:
                pass
            try:
                from pypdf import PdfReader
                reader = PdfReader(io.BytesIO(raw_bytes))
                pages_txt = [(p.extract_text() or "").strip() for p in reader.pages[:15]]
                joined = "\n".join(p for p in pages_txt if p).strip()
                if joined:
                    return joined[:max_chars]
            except Exception:
                pass
        return ""

    @staticmethod
    def _clean_history_for_context(
        history: List[Dict[str, Any]],
        max_total_chars: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """
        Normalize conversation history before context handoff / API dispatch:
        1. Deduplicate unpicked Compare-Mode alternatives (keep latest per compare_group_id).
        2. Collapse consecutive identical unanswered user retries.
        3. Enforce an optional character budget when explicitly specified.
        """
        if not history:
            return []

        # Step 1: Resolve compare groups -> keep last index seen for each non-empty group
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
            # Step 2: Skip identical back-to-back user retries (prior failed attempt)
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

        # Step 3: Trim from oldest only when an explicit character budget is requested
        kept_rev: List[Dict[str, Any]] = []
        dropped_oldest: List[Dict[str, Any]] = []
        running_chars = 0
        budget = max(4000, max_total_chars - 2400)  # reserve room for optional summary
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
            # Summarize dropped turns compactly (try free helper first, fallback to clean bullet digest)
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

    def _upload_web_attachments(
        self,
        org_uuid: str,
        session_key: str,
        cf_cookies: Optional[Dict[str, str]],
        attachments: Optional[List[Dict[str, Any]]],
    ) -> List[str]:
        """Upload images/documents to claude.ai web `/api/{org_uuid}/upload` so free sessions can view images."""
        if not attachments or not org_uuid or not session_key:
            return []
        uploaded_uuids: List[str] = []
        cookie_hdr = self._build_cookie_header(session_key, cf_cookies)
        upload_url = f"https://claude.ai/api/{org_uuid}/upload"
        for att in attachments[:5]:
            if not isinstance(att, dict):
                continue
            mtype = (att.get("media_type") or "").lower()
            data_b64 = att.get("data") or ""
            fname = att.get("name") or ("image.png" if mtype.startswith("image/") else "document.pdf")
            if not data_b64 or not (mtype.startswith("image/") or mtype == "application/pdf"):
                continue
            try:
                raw_bytes = base64.b64decode(data_b64)
            except Exception:
                continue
            try:
                headers = {
                    "Cookie": cookie_hdr,
                    "Origin": "https://claude.ai",
                    "Referer": "https://claude.ai/new",
                }
                files_arg = {"file": (fname, raw_bytes, mtype)}
                if HAS_CURL_CFFI and cffi_requests is not None:
                    r = cffi_requests.post(upload_url, headers=headers, files=files_arg, impersonate="chrome124", timeout=20)
                else:
                    r = requests.post(upload_url, headers=headers, files=files_arg, timeout=20)
                if r.status_code in (200, 201):
                    resp_json = r.json()
                    f_uuid = resp_json.get("file_uuid") or resp_json.get("uuid") or resp_json.get("id")
                    if f_uuid:
                        uploaded_uuids.append(str(f_uuid))
            except Exception as exc:
                logger.debug("Web attachment upload skipped (%s): %s", fname, exc)
        return uploaded_uuids

    def format_prompt_for_web(
        self,
        new_user_message: str,
        history: List[Dict[str, Any]],
        system_prompt: str,
        attachments: Optional[List[Dict[str, Any]]] = None,
        is_new: bool = False,
        effort: str = "medium"
    ) -> str:
        """
        Formats prompt for claude.ai web endpoint, injecting system instructions plus any
        unsynced history (including turns answered by other Claude profiles or Gemini/Groq/ChatGPT/Grok).
        """
        parts = []

        sys_parts = []
        if system_prompt and system_prompt.strip():
            sys_parts.append(system_prompt.strip())
        effort_key = (effort or "medium").strip().lower()
        if effort_key in EFFORT_INSTRUCTIONS:
            sys_parts.append(EFFORT_INSTRUCTIONS[effort_key])

        if sys_parts:
            joined_sys = "\n".join(sys_parts)
            parts.append(f"[System Instructions:\n{joined_sys}]")

        if history:
            if is_new:
                parts.append(
                    "[CONVERSATION CONTEXT HANDOFF — CONTINUE SEAMLESSLY]\n"
                    "You are continuing an existing conversation in the user's Poly workspace "
                    "(this thread switched to a backup account/profile to preserve uninterrupted limits).\n"
                    "Treat the entire transcript below as your own direct memory of this conversation. "
                    "Do NOT claim you lack prior context or mention switching profiles unless asked.\n"
                    "--- PRIOR CONVERSATION TRANSCRIPT ---"
                )
            else:
                parts.append(
                    "[NEW MESSAGES IN THIS CONVERSATION SINCE YOUR LAST REPLY]\n"
                    "Other profiles or AI models handled the turns below since your last message in this thread. "
                    "Absorb them into your active context and continue seamlessly:\n"
                    "--- RECENT TURNS ---"
                )

            for h in history:
                if h.get("role") == "user":
                    role_label = "User"
                else:
                    prov = (h.get("provider_used") or "claude").capitalize()
                    model_note = f", {h['model_used']}" if h.get("model_used") else ""
                    role_label = f"Assistant ({prov}{model_note})"

                turn_text = str(h.get("content") or "").strip()
                hist_atts = h.get("attachments") or []
                att_notes: List[str] = []
                for hat in hist_atts:
                    hname = hat.get("name", "attachment")
                    extracted = self._extract_attachment_text(hat, max_chars=4000)
                    if extracted:
                        att_notes.append(f"[Attached {hname} content:\n{extracted}\n]")
                    else:
                        att_notes.append(f"[Attached file: {hname}]")
                if att_notes:
                    turn_text = f"{turn_text}\n" + "\n".join(att_notes) if turn_text else "\n".join(att_notes)

                parts.append(f"{role_label}: {turn_text}")

            parts.append("--- END OF CONTEXT ---")

        if attachments:
            for att in attachments:
                name = att.get("name", "attachment")
                media_type = att.get("media_type", "")
                extracted = self._extract_attachment_text(att, max_chars=10000)
                if extracted:
                    parts.append(f"[Attached Document: {name} ({media_type})\nContent:\n{extracted}\n]")
                else:
                    parts.append(f"[Attached File: {name} ({media_type})]")

        if history:
            parts.append(f"New message from User:\n{new_user_message}")
        else:
            if parts:
                parts.append(new_user_message)
                return "\n\n".join(parts)
            return new_user_message

        return "\n\n".join(parts)

    def prepare_content_blocks(
        self,
        text_content: str,
        attachments: Optional[List[Dict[str, Any]]] = None
    ) -> List[Dict[str, Any]]:
        blocks: List[Dict[str, Any]] = []

        if attachments:
            for att in attachments:
                media_type = att.get("media_type", "")
                data_b64 = att.get("data", "")
                
                if media_type == "application/pdf":
                    blocks.append({
                        "type": "document",
                        "source": {
                            "type": "base64",
                            "media_type": "application/pdf",
                            "data": data_b64
                        }
                    })
                elif media_type.startswith("image/"):
                    blocks.append({
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": media_type,
                            "data": data_b64
                        }
                    })

        if text_content and text_content.strip():
            blocks.append({
                "type": "text",
                "text": text_content
            })

        return blocks

    def format_history_for_api(
        self,
        messages: List[Dict[str, Any]],
        enable_caching: bool = True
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
                api_messages.append({
                    "role": "user",
                    "content": blocks if blocks else content
                })

        # Apply ephemeral cache breakpoint to the last user message in history
        if enable_caching and len(api_messages) >= 2:
            target_msg = api_messages[-2]
            if isinstance(target_msg["content"], list) and target_msg["content"]:
                target_msg["content"][-1]["cache_control"] = {"type": "ephemeral"}
            elif isinstance(target_msg["content"], str):
                target_msg["content"] = [
                    {
                        "type": "text",
                        "text": target_msg["content"],
                        "cache_control": {"type": "ephemeral"}
                    }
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
        """
        Executes streaming chat response with:
        - Multi-Account load balancing across up to 4 Chrome profiles
        - Instant Account Failover on 429 Rate Limits
        - Direct support for free Web Session Keys (sk-ant-sid...)
        - Server-Sent Events formatting
        """
        if not self.is_configured(user_email=user_email or None):
            yield f"data: {json.dumps({'type': 'error', 'message': 'No Claude API keys are configured. Add your API key / profile keys in Settings or sync via the Chrome extension.'})}\n\n"
            return

        active_requested_model = resolve_model_id(requested_model or "claude-sonnet-5-5")
        forced_cheap = False

        # Prepare cleaned, deduplicated chronological history list
        full_history = self._clean_history_for_context(list(history or []))
        conv_title = "Chat"
        if conversation_id:
            try:
                conv_meta = db.get_conversation(conversation_id)
                if conv_meta and conv_meta.get("title"):
                    conv_title = str(conv_meta["title"])
            except Exception:
                pass

        # 2. Candidate Accounts Pool Selection (strictly user's own BYOK keys; shared pool only if admin/explicitly enabled)
        clean_user = (user_email or "").strip().lower()
        allow_shared = (not clean_user) or Config.ALLOW_SHARED_POOL_FOR_USERS or Config.is_admin_email(clean_user)
        all_accounts = [
            a for a in db.list_accounts(
                owner_email=clean_user if clean_user else "",
                include_shared=allow_shared,
            )
            if a.get("provider", "claude") == "claude"
        ]
        candidate_accounts = []

        if requested_account_id and requested_account_id not in ("auto", "pool", ""):
            # User specifically chose one account (only allowed if owned by caller or permitted shared pool)
            chosen = next((a for a in all_accounts if a["id"] == requested_account_id and a["is_active"]), None)
            if chosen:
                candidate_accounts.append(chosen)
            # Add remaining active accounts as backups in case the chosen one hits upstream 429
            for a in all_accounts:
                if a["is_active"] and a["id"] != requested_account_id:
                    candidate_accounts.append(a)
        else:
            # Auto-Pool Mode: user's personal keys first, then shared pool (only if allowed)
            candidate_accounts = db.get_active_accounts_for_pool(provider="claude", user_email=clean_user or None)

            # Conversation Affinity: stick to the Claude account already answering this conversation!
            conv_last_acc_id = None
            for msg in reversed(full_history):
                if msg.get("account_id") and (msg.get("provider_used", "claude") == "claude"):
                    conv_last_acc_id = msg.get("account_id")
                    break

            if conv_last_acc_id:
                matching = next((a for a in candidate_accounts if a["id"] == conv_last_acc_id), None)
                if matching:
                    # Keep this conversation on the EXACT same account!
                    candidate_accounts.remove(matching)
                    candidate_accounts.insert(0, matching)

        # Fallback to any active allowed account in DB
        if not candidate_accounts:
            candidate_accounts = [a for a in all_accounts if a["is_active"]]

        allow_env_default = allow_shared
        if not candidate_accounts and allow_env_default and self.default_api_key and not self.default_api_key.startswith("replace_with"):
            candidate_accounts = [{
                "id": "default",
                "name": "Default Account",
                "api_key": self.default_api_key,
                "monthly_budget": 5.0,
                "current_spend": 0.0
            }]

        if not candidate_accounts:
            if not emit_error:
                raise RuntimeError("No active Claude accounts available.")
            yield f"data: {json.dumps({'type': 'error', 'message': 'No active Claude accounts found. Please sync your Chrome profiles using the Claude Profile Bridge extension or check Settings.'})}\n\n"
            return

        # 3. Model Fallback Chain
        has_web_sessions = any(a.get("api_key", "").startswith("sk-ant-sid") for a in candidate_accounts)
        if has_web_sessions:
            # For free web sessions, Sonnet 5.5 is the only model supported.
            # Do NOT iterate through API models like Opus that fail on free accounts!
            models_to_try = [active_requested_model]
        else:
            configured_chain = db.get_fallback_chain()
            if not configured_chain:
                configured_chain = [m["id"] for m in Config.DEFAULT_MODELS]

            models_to_try = [active_requested_model]
            for m in configured_chain:
                if m not in models_to_try:
                    models_to_try.append(m)

        # 4. Prompt Caching System Prompt (for official API calls)
        prompt_caching_enabled = db.get_setting("prompt_caching_enabled", "true") == "true"
        formatted_system: Any = []
        if system_prompt and system_prompt.strip():
            if prompt_caching_enabled:
                formatted_system = [
                    {
                        "type": "text",
                        "text": system_prompt.strip(),
                        "cache_control": {"type": "ephemeral"}
                    }
                ]
            else:
                formatted_system = system_prompt.strip()

        # 5. Build API messages (for official API calls)
        api_messages = self.format_history_for_api(full_history, enable_caching=prompt_caching_enabled)
        new_blocks = self.prepare_content_blocks(new_user_message, attachments)
        api_messages.append({
            "role": "user",
            "content": new_blocks if new_blocks else new_user_message
        })

        # 6. Execution Loop: (Model Chain) x (Multi-Account Pool)
        generation_succeeded = False
        fallback_occurred = forced_cheap
        fallback_details = f"Auto-throttled to {active_requested_model} due to 90% budget cap." if forced_cheap else ""
        last_error_reason = ""
        saw_quota_exhaustion = False
        saw_auth_error = False
        saw_cloudflare_block = False
        last_web_relay_info: Optional[Dict[str, Any]] = None

        for model_idx, current_model in enumerate(models_to_try):
            if model_idx > 0 and not fallback_occurred:
                fallback_occurred = True
                prev_model = models_to_try[model_idx - 1]
                fallback_details = f"Fell back from {prev_model} to {current_model}"

            for acc_idx, current_acc in enumerate(candidate_accounts):
                acc_name = current_acc["name"]
                acc_id = current_acc["id"]
                api_key = current_acc["api_key"]
                is_web_session = api_key.startswith("sk-ant-sid")

                display_model = resolve_model_id(current_model)
                logger.info(f"Trying Account '{acc_name}' (web={is_web_session}) on Model '{display_model}', Effort '{effort}'")

                # Send start event informing client of active provider, account, model and effort
                yield f"data: {json.dumps({'type': 'model_start', 'provider': 'claude', 'model': display_model, 'effort': effort, 'account_id': acc_id, 'account_name': acc_name, 'fallback': fallback_occurred, 'fallback_details': fallback_details, 'route_reason': route_reason, 'optimized_prompt': optimized_prompt})}\n\n"

                accumulated_text = []

                # =========================================================================
                # BRANCH A: Claude.ai Web Session (Chrome Profile Bridge - $0 Free Tier)
                # =========================================================================
                if is_web_session:
                    try:
                        cf_cookies = current_acc.get("cf_cookies") or {}
                        org_uuid = self.get_web_org_uuid(
                            api_key,
                            account_id=acc_id,
                            cf_cookies=cf_cookies,
                            cached_org_uuid=current_acc.get("org_uuid") or None,
                        )
                        if not org_uuid:
                            saw_auth_error = True
                            saw_cloudflare_block = saw_cloudflare_block or Config.PUBLIC_MODE
                            last_error_reason = last_error_reason or f"{acc_name}: claude.ai organization lookup blocked or session expired"
                            last_web_relay_info = {
                                "model": display_model,
                                "prompt": self.format_prompt_for_web(
                                    new_user_message=new_user_message,
                                    history=full_history,
                                    system_prompt=system_prompt,
                                    attachments=attachments,
                                    is_new=True,
                                    effort=effort,
                                ),
                                "org_uuid": current_acc.get("org_uuid") or "",
                                "effort": effort,
                                "account_id": acc_id,
                                "account_name": acc_name,
                            }
                            logger.warning(f"Could not get org UUID for account {acc_name}. Session key may have expired.")
                            if acc_idx + 1 < len(candidate_accounts):
                                next_acc_name = candidate_accounts[acc_idx + 1]["name"]
                                fallback_occurred = True
                                fallback_details = f"Session key expired on {acc_name}; switched to {next_acc_name}."
                                yield f"data: {json.dumps({'type': 'notice', 'content': f'Session key on {acc_name} expired. Switching to {next_acc_name}...' })}\n\n"
                                continue
                            break

                        effective_conv_id = "" if compare_group_id else conversation_id
                        web_conv_uuid, is_new, last_synced_msg_id = self.get_or_create_web_conv(
                            session_key=api_key,
                            org_uuid=org_uuid,
                            conversation_id=effective_conv_id,
                            account_id=acc_id,
                            conv_title=conv_title,
                            cf_cookies=cf_cookies,
                        )

                        # Cross-profile & cross-agent memory: compute unsynced turns after last_synced_msg_id
                        effective_is_new = is_new or (not last_synced_msg_id)
                        unsynced_history: List[Dict[str, Any]] = []
                        if effective_is_new:
                            unsynced_history = full_history
                        else:
                            found_cursor = False
                            for h in full_history:
                                if found_cursor:
                                    unsynced_history.append(h)
                                elif h.get("id") == last_synced_msg_id:
                                    found_cursor = True
                            if not found_cursor:
                                # Cursor was removed/rewound; rebuild full handoff context on safe side
                                unsynced_history = full_history
                                effective_is_new = True

                        final_prompt = self.format_prompt_for_web(
                            new_user_message=new_user_message,
                            history=unsynced_history,
                            system_prompt=system_prompt,
                            attachments=attachments,
                            is_new=effective_is_new,
                            effort=effort
                        )

                        headers = {
                            "Accept": "application/json, text/event-stream",
                            "Content-Type": "application/json",
                            "Cookie": self._build_cookie_header(api_key, cf_cookies, org_uuid=org_uuid),
                            "Origin": "https://claude.ai",
                            "Referer": f"https://claude.ai/chat/{web_conv_uuid}",
                            "anthropic-client-platform": "web_claude_ai",
                        }

                        uploaded_file_ids = self._upload_web_attachments(org_uuid, api_key, cf_cookies, attachments)

                        payload = {
                            "prompt": final_prompt,
                            "model": display_model,
                            "effort": EFFORT_API_MAP.get(effort.lower(), "medium"),
                            "timezone": "Asia/Kolkata",
                            "attachments": [],
                            "files": uploaded_file_ids
                        }

                        completion_url = f"https://claude.ai/api/organizations/{org_uuid}/chat_conversations/{web_conv_uuid}/completion"
                        resp = self._web_request(
                            "POST",
                            completion_url,
                            headers=headers,
                            json_body=payload,
                            stream=True,
                            timeout=60,
                            session_key=api_key,
                        )

                        # Recover automatically if mapped claude.ai thread returned 404 (deleted or expired)
                        if resp.status_code == 404 and effective_conv_id:
                            logger.warning(f"Stale claude.ai thread {web_conv_uuid} on '{acc_name}' (HTTP 404). Recreating with full chat context...")
                            db.clear_web_conv_state(effective_conv_id, acc_id)
                            web_conv_uuid, _, _ = self.get_or_create_web_conv(
                                session_key=api_key,
                                org_uuid=org_uuid,
                                conversation_id=effective_conv_id,
                                account_id=acc_id,
                                conv_title=conv_title,
                                cf_cookies=cf_cookies,
                            )
                            final_prompt = self.format_prompt_for_web(
                                new_user_message=new_user_message,
                                history=full_history,
                                system_prompt=system_prompt,
                                attachments=attachments,
                                is_new=True,
                                effort=effort,
                            )
                            payload["prompt"] = final_prompt
                            headers["Cookie"] = self._build_cookie_header(api_key, cf_cookies, org_uuid=org_uuid)
                            headers["Referer"] = f"https://claude.ai/chat/{web_conv_uuid}"
                            completion_url = f"https://claude.ai/api/organizations/{org_uuid}/chat_conversations/{web_conv_uuid}/completion"
                            resp = self._web_request(
                                "POST",
                                completion_url,
                                headers=headers,
                                json_body=payload,
                                stream=True,
                                timeout=60,
                                session_key=api_key,
                            )

                        # If 429 rate limit encountered: read streamed body properly & distinguish debounce from real quota
                        if resp.status_code == 429:
                            raw_body = self._read_stream_error_text(resp)
                            err_detail = self._extract_upstream_error_message(raw_body, 429)
                            reset_utc = _extract_reset_utc(raw_body)
                            is_quota_exhausted = _is_true_quota_exhaustion(raw_body) or bool(reset_utc)

                            if not is_quota_exhausted:
                                retry_after_raw = (resp.headers.get("retry-after") or "").strip() if hasattr(resp, "headers") else ""
                                logger.info(f"Claude 429 rapid cooldown on '{acc_name}' ({err_detail}). Performing silent backoff...")
                                for retry_attempt in range(1, 3):
                                    wait_sec = 3.5 if retry_attempt == 1 else 5.5
                                    if retry_attempt == 1 and retry_after_raw.isdigit():
                                        ra_val = int(retry_after_raw)
                                        if 1 <= ra_val <= 12:
                                            wait_sec = float(ra_val) + 0.5
                                    time.sleep(wait_sec)
                                    if retry_attempt == 2:
                                        # Refresh Chrome TLS / Cloudflare cookie jar before final attempt
                                        self._reset_web_session(api_key)
                                    headers["Cookie"] = self._build_cookie_header(api_key, cf_cookies, org_uuid=org_uuid)
                                    resp = self._web_request(
                                        "POST",
                                        completion_url,
                                        headers=headers,
                                        json_body=payload,
                                        stream=True,
                                        timeout=60,
                                        session_key=api_key,
                                    )
                                    if resp.status_code == 200:
                                        logger.info(f"Cooldown cleared on '{acc_name}' on retry {retry_attempt}.")
                                        break
                                    retry_body = self._read_stream_error_text(resp)
                                    err_detail = self._extract_upstream_error_message(retry_body, resp.status_code)
                                    reset_utc = _extract_reset_utc(retry_body) or reset_utc
                                    if _is_true_quota_exhaustion(retry_body) or reset_utc:
                                        is_quota_exhausted = True
                                        break

                            if resp.status_code != 200:
                                last_error_reason = f"{acc_name}: {err_detail}"
                                if is_quota_exhausted:
                                    saw_quota_exhaustion = True
                                    logger.warning(f"Free tier quota limit reached on '{acc_name}' (reset={reset_utc}): {err_detail}")
                                    db.mark_account_exhausted(acc_id, minutes=300, reset_until_utc=reset_utc)
                                    notice_msg = f"⚡ Free tier quota reached on {acc_name}."
                                else:
                                    logger.warning(f"Upstream 429 rate_limit on '{acc_name}' ({err_detail}); failing over without locking account.")
                                    notice_msg = f"Profile {acc_name} temporarily rate-limited ({err_detail})."

                                if acc_idx + 1 < len(candidate_accounts):
                                    next_acc_name = candidate_accounts[acc_idx + 1]["name"]
                                    fallback_occurred = True
                                    fallback_details = f"{notice_msg} Switched to {next_acc_name} (with full chat context)."
                                    yield f"data: {json.dumps({'type': 'notice', 'content': f'{notice_msg} Switching to {next_acc_name} with full chat context...' })}\n\n"
                                    continue
                                else:
                                    logger.warning(f"All candidate accounts hit upstream errors (last={last_error_reason}).")
                                    break

                        if resp.status_code in (401, 403):
                            raw_err = self._read_stream_error_text(resp)
                            err_detail = self._extract_upstream_error_message(raw_err, resp.status_code)
                            saw_auth_error = True
                            if self._is_cloudflare_challenge(raw_err):
                                saw_cloudflare_block = True
                            last_web_relay_info = {
                                "model": display_model,
                                "prompt": self.format_prompt_for_web(
                                    new_user_message=new_user_message,
                                    history=full_history,
                                    system_prompt=system_prompt,
                                    attachments=attachments,
                                    is_new=True,
                                    effort=effort,
                                ),
                                "org_uuid": org_uuid,
                                "effort": effort,
                                "account_id": acc_id,
                                "account_name": acc_name,
                            }
                            last_error_reason = f"{acc_name}: {err_detail}" if "HTTP" in err_detail else f"{acc_name}: HTTP {resp.status_code} ({err_detail})"
                            logger.warning(f"Claude.ai session rejected (HTTP {resp.status_code}) on {acc_name}: {err_detail}")
                            if acc_idx + 1 < len(candidate_accounts):
                                next_acc_name = candidate_accounts[acc_idx + 1]["name"]
                                fallback_occurred = True
                                fallback_details = f"{acc_name} session expired; switched to {next_acc_name}."
                                yield f"data: {json.dumps({'type': 'notice', 'content': f'{acc_name} session unavailable. Switching to {next_acc_name}...' })}\n\n"
                                continue
                            break

                        if resp.status_code != 200:
                            raw_err = self._read_stream_error_text(resp)
                            err_detail = self._extract_upstream_error_message(raw_err, resp.status_code)
                            last_error_reason = f"{acc_name}: HTTP {resp.status_code} ({err_detail})"
                            logger.warning(f"Claude.ai HTTP {resp.status_code} on {acc_name}: {err_detail}")
                            if acc_idx + 1 < len(candidate_accounts):
                                continue
                            break

                        stream_rate_limited = False
                        mid_stream_err = ""
                        stream_msg_limit: Optional[Dict[str, Any]] = None
                        try:
                            for line in resp.iter_lines():
                                if line:
                                    decoded = line.decode("utf-8", errors="ignore") if isinstance(line, bytes) else str(line)
                                    if decoded.startswith("data: "):
                                        try:
                                            data = json.loads(decoded[6:])
                                            if isinstance(data.get("messageLimit"), dict):
                                                stream_msg_limit = data["messageLimit"]
                                            if data.get("error"):
                                                mid_stream_err = data.get("error", {}).get("message", "")
                                                if "rate limit" in mid_stream_err.lower() or "limit" in mid_stream_err.lower() or "quota" in mid_stream_err.lower():
                                                    stream_rate_limited = True
                                                    break
                                            chunk = data.get("completion")
                                            if not chunk and data.get("type") == "content_block_delta":
                                                delta = data.get("delta") or {}
                                                if isinstance(delta, dict) and delta.get("type") == "text_delta":
                                                    chunk = delta.get("text")
                                            if chunk:
                                                accumulated_text.append(chunk)
                                                yield f"data: {json.dumps({'type': 'chunk', 'content': chunk})}\n\n"
                                        except Exception:
                                            pass
                        finally:
                            try:
                                resp.close()
                            except Exception:
                                pass

                        if stream_rate_limited:
                            is_q = _is_true_quota_exhaustion(mid_stream_err)
                            last_error_reason = f"{acc_name}: {mid_stream_err or 'Mid-stream rate limit'}"
                            if is_q:
                                saw_quota_exhaustion = True
                                reset_utc = _extract_reset_utc(mid_stream_err)
                                db.mark_account_exhausted(acc_id, minutes=300, reset_until_utc=reset_utc)
                            if acc_idx + 1 < len(candidate_accounts):
                                next_acc_name = candidate_accounts[acc_idx + 1]["name"]
                                fallback_occurred = True
                                fallback_details = f"Rate limit on {acc_name}; switched to {next_acc_name}."
                                yield f"data: {json.dumps({'type': 'notice', 'content': f'⚡ Limit on {acc_name}. Switched to {next_acc_name}...' })}\n\n"
                                continue
                            break

                        full_response = "".join(accumulated_text)
                        if not full_response:
                            last_error_reason = last_error_reason or f"{acc_name}: Empty response from claude.ai"
                            logger.warning(f"No response text received from {acc_name}")
                            if acc_idx + 1 < len(candidate_accounts):
                                continue
                            break

                        usage_info = {
                            "input_tokens": max(1, len(final_prompt) // 4),
                            "output_tokens": max(1, len(full_response) // 4),
                            "cache_creation_input_tokens": 0,
                            "cache_read_input_tokens": 0,
                        }

                        if stream_msg_limit:
                            self._update_live_window_from_sse(acc_id, stream_msg_limit, display_model, usage_info)

                        estimated_cost = 0.0
                        assistant_msg_id = str(uuid.uuid4())
                        usage_source = "web" if conversation_id else "gateway"
                        try:
                            estimated_cost = db.log_token_usage(
                                conversation_id=conversation_id or None,
                                message_id=user_message_id or None,
                                model=display_model,
                                input_tokens=usage_info["input_tokens"],
                                output_tokens=usage_info["output_tokens"],
                                cache_creation_tokens=0,
                                cache_read_tokens=0,
                                account_id=acc_id,
                                account_name=acc_name,
                                provider="claude",
                                source=usage_source,
                                client_label=client_label,
                            )
                        except Exception as dbe:
                            logger.warning(f"Could not log usage to DB: {dbe}")
                        if conversation_id:
                            try:
                                assistant_msg_id = db.add_message(
                                    conversation_id=conversation_id,
                                    role="assistant",
                                    content=full_response,
                                    model_used=display_model,
                                    account_id=acc_id,
                                    account_name=acc_name,
                                    fallback_occurred=fallback_occurred,
                                    fallback_details=fallback_details,
                                    provider_used="claude",
                                    route_reason=route_reason,
                                    optimized_prompt=optimized_prompt,
                                    compare_group_id=compare_group_id,
                                )
                                if not compare_group_id:
                                    db.save_web_conv_uuid(conversation_id, acc_id, web_conv_uuid, assistant_msg_id)
                            except Exception as dbe:
                                logger.warning(f"Could not log message to DB: {dbe}")

                        yield f"data: {json.dumps({'type': 'metadata', 'message_id': assistant_msg_id, 'provider': 'claude', 'model': display_model, 'effort': effort, 'account_id': acc_id, 'account_name': acc_name, 'fallback': fallback_occurred, 'fallback_details': fallback_details, 'usage': usage_info, 'cost': estimated_cost})}\n\n"
                        yield f"data: {json.dumps({'type': 'done'})}\n\n"

                        generation_succeeded = True
                        break

                    except Exception as ex:
                        last_error_reason = f"{acc_name}: {ex}"
                        if isinstance(ex, (_WebRateLimitError, RateLimitError)):
                            logger.warning(f"Transient web rate limit on {acc_name}: {ex}")
                        elif isinstance(ex, (_WebAuthError, APIStatusError)):
                            saw_auth_error = True
                            err_str = str(ex)
                            if (
                                (isinstance(ex, _WebAuthError) and ex.is_cloudflare)
                                or self._is_cloudflare_challenge(err_str)
                                or "cloudflare" in err_str.lower()
                                or Config.PUBLIC_MODE
                            ):
                                saw_cloudflare_block = True
                            last_web_relay_info = {
                                "model": display_model,
                                "prompt": self.format_prompt_for_web(
                                    new_user_message=new_user_message,
                                    history=full_history,
                                    system_prompt=system_prompt,
                                    attachments=attachments,
                                    is_new=True,
                                    effort=effort,
                                ),
                                "org_uuid": org_uuid or current_acc.get("org_uuid") or "",
                                "effort": effort,
                                "account_id": acc_id,
                                "account_name": acc_name,
                            }
                            logger.warning(f"Auth failure on {acc_name}: {ex}")
                        else:
                            logger.error(f"Error executing web session on {acc_name}: {ex}")
                        if acc_idx + 1 < len(candidate_accounts):
                            next_acc_name = candidate_accounts[acc_idx + 1]["name"]
                            yield f"data: {json.dumps({'type': 'notice', 'content': f'Issue on {acc_name}. Switching to {next_acc_name}...' })}\n\n"
                            continue
                        break

                # =========================================================================
                # BRANCH B: Official Anthropic API SDK (sk-ant-api...)
                # =========================================================================
                else:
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
                            system=formatted_system if formatted_system else None,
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

                        estimated_cost = 0.0
                        assistant_msg_id = str(uuid.uuid4())
                        usage_source = "web" if conversation_id else "gateway"
                        try:
                            estimated_cost = db.log_token_usage(
                                conversation_id=conversation_id or None,
                                message_id=user_message_id or None,
                                model=current_model,
                                input_tokens=usage_info["input_tokens"],
                                output_tokens=usage_info["output_tokens"],
                                cache_creation_tokens=usage_info["cache_creation_input_tokens"],
                                cache_read_tokens=usage_info["cache_read_input_tokens"],
                                account_id=acc_id,
                                account_name=acc_name,
                                provider="claude",
                                source=usage_source,
                                client_label=client_label,
                            )
                        except Exception as dbe:
                            logger.warning(f"Could not log usage to DB: {dbe}")
                        if conversation_id:
                            try:
                                assistant_msg_id = db.add_message(
                                    conversation_id=conversation_id,
                                    role="assistant",
                                    content=full_response,
                                    model_used=current_model,
                                    account_id=acc_id,
                                    account_name=acc_name,
                                    fallback_occurred=fallback_occurred,
                                    fallback_details=fallback_details,
                                    provider_used="claude",
                                    route_reason=route_reason,
                                    optimized_prompt=optimized_prompt,
                                    compare_group_id=compare_group_id,
                                )
                            except Exception as dbe:
                                logger.warning(f"Could not log message to DB: {dbe}")

                        yield f"data: {json.dumps({'type': 'metadata', 'message_id': assistant_msg_id, 'provider': 'claude', 'model': current_model, 'effort': effort, 'account_id': acc_id, 'account_name': acc_name, 'fallback': fallback_occurred, 'fallback_details': fallback_details, 'usage': usage_info, 'cost': estimated_cost})}\n\n"
                        yield f"data: {json.dumps({'type': 'done'})}\n\n"

                        generation_succeeded = True
                        break

                    except RateLimitError as rle:
                        logger.warning(f"Rate limit 429 on account '{acc_name}': {rle}")
                        if acc_idx + 1 < len(candidate_accounts):
                            next_acc_name = candidate_accounts[acc_idx + 1]["name"]
                            fallback_occurred = True
                            fallback_details = f"Rate limit on {acc_name}; instant failover to {next_acc_name}."
                            yield f"data: {json.dumps({'type': 'notice', 'content': f'⚡ Rate limit on {acc_name}. Instantly switching to {next_acc_name}...' })}\n\n"
                            continue
                        else:
                            yield f"data: {json.dumps({'type': 'notice', 'content': f'All {len(candidate_accounts)} accounts rate-limited on {current_model}. Falling back to next model...' })}\n\n"
                            time.sleep(1.5)
                            break

                    except (InternalServerError, APIStatusError) as ase:
                        status_code = getattr(ase, "status_code", 500)
                        logger.warning(f"API Error {status_code} on account '{acc_name}': {ase}")
                        if acc_idx + 1 < len(candidate_accounts):
                            next_acc_name = candidate_accounts[acc_idx + 1]["name"]
                            fallback_occurred = True
                            fallback_details = f"{acc_name} encountered HTTP {status_code}; switched to {next_acc_name}."
                            yield f"data: {json.dumps({'type': 'notice', 'content': f'{acc_name} is overloaded (HTTP {status_code}). Switching to {next_acc_name}...' })}\n\n"
                            continue
                        else:
                            time.sleep(1.0)
                            break

                    except APIConnectionError as ace:
                        logger.warning(f"Connection error on {acc_name}: {ace}")
                        if acc_idx + 1 < len(candidate_accounts):
                            continue
                        break

                    except Exception as ex:
                        logger.error(f"Error on account {acc_name}: {ex}")
                        if acc_idx + 1 < len(candidate_accounts):
                            continue
                        break

            if generation_succeeded:
                break

        if not generation_succeeded:
            if not emit_error:
                raise RuntimeError(last_error_reason or "All configured Claude accounts are exhausted or unavailable.")
            if saw_quota_exhaustion:
                err_msg = (
                    "All configured Claude accounts are currently at their Claude free-tier message limits. "
                    "Please connect another Chrome profile or wait for your 5-hour quota to refresh."
                )
            elif saw_cloudflare_block or (saw_auth_error and Config.PUBLIC_MODE):
                err_msg = (
                    "Cloudflare blocked direct cloud server access to your claude.ai web cookie. "
                    "Reload or update the Poly Chrome Extension so Poly can relay directly from your browser, "
                    "or add a free Gemini / Groq / OpenRouter API key in Settings."
                )
            elif saw_auth_error:
                err_msg = (
                    f"Claude Chrome profile session expired or rejected ({last_error_reason or 'HTTP 401/403'}). "
                    "Click a Chrome profile button below or re-sync with the Poly Chrome Extension."
                )
            elif last_error_reason:
                err_msg = (
                    f"Claude.ai could not complete the request right now ({last_error_reason}). "
                    "Please wait a few seconds and retry."
                )
            else:
                err_msg = (
                    "All configured Claude accounts are currently unavailable. "
                    "Please verify your Chrome profile sessions or wait a moment and retry."
                )
            if (saw_cloudflare_block or saw_auth_error) and last_web_relay_info and not compare_group_id:
                relay_attachments = [
                    {
                        "name": str(a.get("name") or "file"),
                        "type": str(a.get("type") or "application/octet-stream"),
                        "data": str(a.get("data") or ""),
                    }
                    for a in (attachments or [])[:4]
                    if isinstance(a, dict) and 0 < len(str(a.get("data") or "")) <= 4_000_000
                ]
                yield f"data: {json.dumps({'type': 'extension_claude_fallback', 'provider': 'claude', 'model': last_web_relay_info['model'], 'prompt': last_web_relay_info['prompt'], 'org_uuid': last_web_relay_info['org_uuid'], 'effort': last_web_relay_info['effort'], 'account_id': last_web_relay_info['account_id'], 'account_name': last_web_relay_info['account_name'], 'conversation_id': conversation_id or '', 'attachments': relay_attachments, 'route_reason': route_reason, 'optimized_prompt': optimized_prompt, 'fallback_message': err_msg})}\n\n"
                return
            yield f"data: {json.dumps({'type': 'error', 'message': security.redact_secrets(err_msg)})}\n\n"

    def _update_live_window_from_sse(
        self,
        acc_id: str,
        msg_limit: Dict[str, Any],
        model_name: str,
        usage_info: Dict[str, Any],
    ) -> None:
        """Persist exact 5h window reset epoch and utilization from claude.ai completion SSE messageLimit."""
        try:
            now_epoch = int(datetime.now(timezone.utc).timestamp())
            win_5h = (msg_limit.get("windows") or {}).get("5h") or {}
            resolved_limit = (msg_limit.get("resolved") or {}).get("limit") or {}

            reset_epoch = 0
            raw_reset = win_5h.get("resets_at")
            if isinstance(raw_reset, (int, float)) and raw_reset > now_epoch:
                reset_epoch = int(raw_reset)
            else:
                resets_dt = self._parse_iso_utc(resolved_limit.get("resets_at") or msg_limit.get("resetsAt"))
                if resets_dt and int(resets_dt.timestamp()) > now_epoch:
                    reset_epoch = int(resets_dt.timestamp())

            utilization = None
            if resolved_limit.get("percent") is not None:
                utilization = round(float(resolved_limit["percent"]), 1)
            elif win_5h.get("utilization") is not None:
                u = float(win_5h["utilization"])
                utilization = round(u * 100.0 if u <= 1.0 else u, 1)

            if not reset_epoch and utilization is None:
                return

            existing_acc = next((a for a in db.list_accounts() if a["id"] == acc_id), None)
            prev_snap = (existing_acc or {}).get("live_window") or {}
            prev_models = list(prev_snap.get("models") or [])

            in_tok = int(usage_info.get("input_tokens") or 0)
            out_tok = int(usage_info.get("output_tokens") or 0)
            matched = False
            for m in prev_models:
                if (m.get("model") or "").lower() == (model_name or "").lower():
                    m["requests"] = int(m.get("requests") or 0) + 1
                    m["input_tokens"] = int(m.get("input_tokens") or 0) + in_tok
                    m["output_tokens"] = int(m.get("output_tokens") or 0) + out_tok
                    m["total_tokens"] = m["input_tokens"] + m["output_tokens"]
                    matched = True
                    break
            if not matched and model_name:
                prev_models.append({
                    "model": model_name,
                    "requests": 1,
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "total_tokens": in_tok + out_tok,
                })

            final_reset = reset_epoch or int(prev_snap.get("reset_epoch") or 0)
            final_start = max(0, final_reset - 18000) if final_reset > now_epoch else int(prev_snap.get("start_epoch") or 0)
            snapshot = {
                "start_epoch": final_start,
                "reset_epoch": final_reset,
                "utilization": utilization if utilization is not None else prev_snap.get("utilization"),
                "models": prev_models,
                "source": "claude.ai",
            }
            db.save_account_live_window(acc_id, snapshot)
        except Exception as exc:
            logger.debug("Live SSE 5h window update skipped: %s", exc)

    def _parse_iso_utc(self, raw_ts: Optional[str]) -> Optional[datetime]:
        if not raw_ts or not isinstance(raw_ts, str):
            return None
        try:
            return datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00")).astimezone(timezone.utc)
        except Exception:
            return None

    def sync_account_5h_window(self, acc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Query live claude.ai session usage & active 5h conversations to match exact account timing."""
        api_key = (acc.get("api_key") or "").strip()
        if (acc.get("provider") or "claude").lower() != "claude" or not api_key.startswith("sk-ant-sid"):
            return None
        acc_id = acc["id"]
        cf_cookies = acc.get("cf_cookies") or {}
        org_uuid = self.get_web_org_uuid(
            api_key,
            account_id=acc_id,
            cf_cookies=cf_cookies,
            cached_org_uuid=acc.get("org_uuid") or None,
        )
        if not org_uuid:
            return None

        headers = {
            "Accept": "application/json",
            "Cookie": self._build_cookie_header(api_key, cf_cookies),
        }
        now_dt = datetime.now(timezone.utc)
        now_epoch = int(now_dt.timestamp())

        auth_reset_epoch = 0
        utilization = None
        try:
            u_resp = self._web_request(
                "GET",
                f"https://claude.ai/api/organizations/{org_uuid}/usage",
                headers=headers,
                timeout=8,
            )
            if u_resp.status_code == 200:
                u_data = u_resp.json() or {}
                five_h = u_data.get("five_hour") if isinstance(u_data, dict) else None
                if isinstance(five_h, dict):
                    if five_h.get("utilization") is not None:
                        utilization = float(five_h["utilization"])
                    resets_dt = self._parse_iso_utc(five_h.get("resets_at"))
                    if resets_dt and int(resets_dt.timestamp()) > now_epoch:
                        auth_reset_epoch = int(resets_dt.timestamp())
                        if utilization is not None and utilization >= 100.0:
                            db.mark_account_exhausted(
                                acc_id,
                                reset_until_utc=resets_dt.strftime("%Y-%m-%d %H:%M:%S"),
                            )
        except Exception as exc:
            logger.debug("claude.ai /usage probe skipped for %s: %s", acc.get("name"), exc)

        cutoff_epoch = (auth_reset_epoch - 18000) if auth_reset_epoch > now_epoch else (now_epoch - 18000)
        cutoff_dt = datetime.fromtimestamp(cutoff_epoch, tz=timezone.utc)

        by_model: Dict[str, Dict[str, Any]] = {}
        earliest_dt: Optional[datetime] = None

        try:
            list_resp = self._web_request(
                "GET",
                f"https://claude.ai/api/organizations/{org_uuid}/chat_conversations?limit=20",
                headers=headers,
                timeout=8,
            )
            if list_resp.status_code == 200:
                convs = list_resp.json() or []
                recent_convs = []
                for c in convs:
                    if not isinstance(c, dict) or not c.get("uuid"):
                        continue
                    upd = self._parse_iso_utc(c.get("updated_at"))
                    if upd and upd >= cutoff_dt:
                        recent_convs.append(c)
                for c in recent_convs[:12]:
                    try:
                        c_resp = self._web_request(
                            "GET",
                            f"https://claude.ai/api/organizations/{org_uuid}/chat_conversations/{c['uuid']}",
                            headers=headers,
                            timeout=8,
                        )
                        if c_resp.status_code != 200:
                            continue
                        detail = c_resp.json() or {}
                        conv_model = detail.get("model") or c.get("model") or acc.get("default_model") or "claude-sonnet-5-5"
                        for m in detail.get("chat_messages") or []:
                            if not isinstance(m, dict):
                                continue
                            m_dt = self._parse_iso_utc(m.get("created_at") or m.get("updated_at"))
                            if not m_dt or m_dt < cutoff_dt:
                                continue
                            if earliest_dt is None or m_dt < earliest_dt:
                                earliest_dt = m_dt
                            mname = m.get("model") or conv_model
                            entry = by_model.setdefault(
                                mname,
                                {"model": mname, "requests": 0, "input_tokens": 0, "output_tokens": 0},
                            )
                            txt = m.get("text")
                            if not txt and isinstance(m.get("content"), list):
                                txt = " ".join(
                                    str(p.get("text", "")) for p in m["content"] if isinstance(p, dict)
                                )
                            est_tok = max(1, len(str(txt or "")) // 4)
                            sender = (m.get("sender") or "").lower()
                            if sender == "human":
                                entry["input_tokens"] += est_tok
                            elif sender == "assistant":
                                entry["requests"] += 1
                                entry["output_tokens"] += est_tok
                    except Exception as exc:
                        logger.debug("Conversation detail fetch failed for %s: %s", c.get("uuid"), exc)
        except Exception as exc:
            logger.debug("claude.ai /chat_conversations sync skipped for %s: %s", acc.get("name"), exc)

        prev_snap = acc.get("live_window") if isinstance(acc.get("live_window"), dict) else {}
        prev_reset_epoch = int(prev_snap.get("reset_epoch") or 0)
        start_epoch = 0
        reset_epoch = 0
        if auth_reset_epoch > now_epoch:
            reset_epoch = auth_reset_epoch
            start_epoch = max(0, auth_reset_epoch - 18000)
        elif prev_reset_epoch > now_epoch:
            reset_epoch = prev_reset_epoch
            start_epoch = max(0, prev_reset_epoch - 18000)
        elif earliest_dt is not None:
            e_ep = int(earliest_dt.timestamp())
            if e_ep + 18000 > now_epoch:
                start_epoch = e_ep
                reset_epoch = e_ep + 18000

        if utilization is None and prev_reset_epoch > now_epoch:
            utilization = prev_snap.get("utilization")

        models_list = sorted(
            [
                {
                    **v,
                    "total_tokens": v["input_tokens"] + v["output_tokens"],
                }
                for v in by_model.values()
                if v["requests"] > 0 or v["input_tokens"] > 0 or v["output_tokens"] > 0
            ],
            key=lambda x: (x["total_tokens"], x["requests"]),
            reverse=True,
        )

        snapshot = {
            "start_epoch": start_epoch,
            "reset_epoch": reset_epoch,
            "utilization": utilization,
            "models": models_list,
            "source": "claude.ai",
        }
        db.save_account_live_window(acc_id, snapshot)
        return snapshot

    def sync_all_claude_5h_windows(
        self,
        max_age_secs: int = 90,
        owner_email: Optional[str] = None,
        include_shared: bool = True,
    ) -> int:
        """Concurrently refresh active Claude web accounts whose cached 5h snapshot is stale."""
        from concurrent.futures import ThreadPoolExecutor

        now_dt = datetime.now(timezone.utc)
        targets = []
        raw_accounts = (
            db.list_accounts()
            if owner_email is None
            else db.list_accounts(owner_email=owner_email, include_shared=include_shared)
        )
        for acc in raw_accounts:
            if not acc.get("is_active"):
                continue
            if (acc.get("provider") or "claude").lower() != "claude":
                continue
            if not (acc.get("api_key") or "").startswith("sk-ant-sid"):
                continue
            if max_age_secs > 0 and acc.get("live_window_synced_at"):
                try:
                    synced_dt = datetime.strptime(acc["live_window_synced_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                    if (now_dt - synced_dt).total_seconds() < max_age_secs:
                        continue
                except Exception:
                    pass
            targets.append(acc)

        if not targets:
            return 0

        synced = 0
        with ThreadPoolExecutor(max_workers=min(4, len(targets))) as pool:
            for res in pool.map(self.sync_account_5h_window, targets):
                if res is not None:
                    synced += 1
        return synced


claude_manager = ClaudeClientManager()
