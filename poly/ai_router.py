"""
Intelligent Multi-Agent Task Router & Prompt Optimizer.
Routes prompts to the best AI provider by task domain (reserving Claude for coding
while using Gemini/ChatGPT/Grok/Groq for browsing & general queries) and optimizes
user prompts prior to dispatch.
"""

import html as html_lib
import ipaddress
import json
import logging
import re
import socket
from typing import Any, Dict, Generator, List, Optional, Tuple
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

try:
    from curl_cffi import requests as cffi_requests
except ImportError:
    cffi_requests = None
import requests

from poly.claude_client import claude_manager
from poly.config import Config
from poly import db, security
from poly.provider_clients import (
    ProviderRequestError,
    call_fast_json_helper,
    gemini_adapter,
    openai_compatible_adapter,
)

logger = logging.getLogger("claude_chat.router")

TRIVIAL_GREETINGS = {
    "hi", "hello", "hey", "yo", "sup", "ok", "okay", "thanks", "thank you",
    "good morning", "good evening", "good night", "bye", "test", "ping"
}

CODING_KEYWORDS = {
    "python", "javascript", "typescript", "react", "vue", "angular", "node",
    "flask", "django", "fastapi", "sql", "postgres", "sqlite", "mongodb",
    "docker", "kubernetes", "git", "bash", "powershell", "regex", "html", "css",
    "c++", "java", "rust", "golang", "php", "ruby", "swift", "kotlin",
    "code", "coding", "program", "script", "function", "class", "method",
    "debug", "bug", "error", "traceback", "exception", "stacktrace", "refactor",
    "optimize", "compile", "syntax", "endpoint", "api", "json", "schema",
    "algorithm", "leetcode", "unit test", "pytest", "dockerfile", "nginx",
}

BROWSING_KEYWORDS = {
    "search", "browse", "google", "look up", "lookup", "find online", "check web",
    "latest", "today", "current", "currently", "now", "recent", "news",
    "weather", "price", "stock", "crypto", "bitcoin", "gold rate", "score",
    "match", "live", "update", "release date", "who won", "election",
    "2026", "2027", "this week", "this month", "yesterday", "what happened",
}

SOCIAL_TREND_KEYWORDS = {
    "twitter", "x.com", "trending", "viral", "meme", "grok", "reddit",
    "public opinion", "drama", "hot take", "roast", "social media",
}


CATEGORY_REASONS = {
    "coding": "Smart classifier detected coding/engineering → Claude prioritized.",
    "browsing": "Smart classifier detected web/fact lookup → Saving Claude quota.",
    "realtime_social": "Smart classifier detected trends/social topic → Grok prioritized.",
    "vision_docs": "Document / visual analysis → Multimodal agent prioritized.",
    "general": "General Q&A / writing → Fast efficient agent selected.",
}

OPTIMIZER_ROLE_DESCRIPTIONS = {
    "coding": "an expert software engineering prompt",
    "browsing": "a clear, search-ready factual prompt asking for up-to-date verified facts",
    "realtime_social": "a sharp prompt capturing current public context and trends",
    "vision_docs": "a clear analytical prompt for reviewing the attached document/image",
    "general": "a well-structured, unambiguous prompt",
}


def _classify_heuristic(
    prompt: str,
    attachments: Optional[List[Dict[str, Any]]] = None,
    history: Optional[List[Dict[str, Any]]] = None,
) -> Optional[Tuple[str, str]]:
    """Run deterministic keyword/pattern classification before touching any LLM."""
    text = (prompt or "").strip()
    lower = text.lower()
    has_attachments = bool(attachments)

    has_code_fence = "```" in text
    has_file_ext = bool(re.search(r"\b[\w\-]+\.(py|js|ts|tsx|jsx|html|css|sql|sh|ps1|go|rs|java|cpp|json|yaml|yml)\b", lower))
    has_traceback = any(
        sig in text
        for sig in (
            "Traceback (most recent call last)",
            "SyntaxError:",
            "TypeError:",
            "AttributeError:",
            "ImportError:",
            "Exception:",
        )
    )
    coding_hits = sum(1 for kw in CODING_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", lower))

    has_url = bool(re.search(r"https?://\S+", lower))
    browsing_hits = sum(1 for kw in BROWSING_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", lower))
    social_hits = sum(1 for kw in SOCIAL_TREND_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", lower))

    if has_code_fence or has_traceback or has_file_ext or coding_hits >= 2:
        return "coding", "Coding & technical engineering detected → Claude excels at code."

    if coding_hits == 1 and browsing_hits == 0 and social_hits == 0:
        return "coding", "Programming task detected → Claude prioritized."

    if social_hits >= 1 and not has_url:
        return "realtime_social", "Real-time trends / social context → Grok prioritized."

    if has_url or browsing_hits >= 1:
        return "browsing", "Live web / current-info query → Routed to search-capable agent (saving Claude quota)."

    if has_attachments and coding_hits == 0:
        return "vision_docs", "Document / visual analysis → Multimodal agent prioritized."

    if history and len(text.split()) <= 10 and browsing_hits == 0:
        for msg in reversed(history[-3:]):
            if msg.get("provider_used") == "claude" and any(
                k in (msg.get("route_reason") or "").lower() for k in ("coding", "programming")
            ):
                return "coding", "Follow-up inside active coding thread → Keeping Claude."

    return None


def _should_skip_optimization(raw: str, optimize_enabled: bool) -> bool:
    """Return True when optimization should be bypassed cleanly."""
    if not optimize_enabled or not raw:
        return True
    normalized = re.sub(r"[^\w\s]", "", raw.lower()).strip()
    if normalized in TRIVIAL_GREETINGS or len(raw) < 12:
        return True
    if len(raw) > 350 and ("\n-" in raw or "\n1." in raw or "```" in raw):
        return True
    return False


def _deterministic_optimize_fallback(raw: str, category: str) -> Tuple[str, bool]:
    """Zero-latency prompt structure improvement when no fast external helper responds."""
    if category == "coding" and len(raw.split()) <= 25:
        enhanced = (
            f"{raw}\n\n"
            "Requirements: Provide clean, production-ready code, handle edge cases explicitly, "
            "and briefly explain the key fix or design choice."
        )
        return enhanced, True

    if category == "browsing" and len(raw.split()) <= 25:
        enhanced = (
            f"{raw}\n\n"
            "Please check current information, include key dates/numbers clearly, and summarize the most reliable facts."
        )
        return enhanced, True

    return raw, False


def _extract_json_object(raw_text: str) -> Optional[Dict[str, Any]]:
    """Parse a JSON object from helper output even if wrapped in markdown fences."""
    if not raw_text:
        return None
    cleaned = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1)
    else:
        obj_match = re.search(r"(\{.*\})", cleaned, re.DOTALL)
        if obj_match:
            cleaned = obj_match.group(1)
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def classify_task_intent(
    prompt: str,
    attachments: Optional[List[Dict[str, Any]]] = None,
    history: Optional[List[Dict[str, Any]]] = None,
    user_email: str = "",
) -> Tuple[str, str]:
    """
    Classify the user's prompt into a task category without consuming Claude quota.
    Returns (category, human_readable_reason).
    """
    heuristic = _classify_heuristic(prompt, attachments=attachments, history=history)
    if heuristic:
        return heuristic

    text = (prompt or "").strip()
    if len(text.split()) >= 8:
        classifier_prompt = (
            "Classify this user prompt into EXACTLY ONE category word from: "
            "coding, browsing, realtime_social, general.\n"
            "Rules: browsing = needs web search, live facts, current news, prices, or lookup; "
            "coding = programming, debugging, SQL, scripts, system design; "
            "realtime_social = social trends/opinions; general = writing, math, static Q&A.\n"
            f"Prompt: {text[:400]}\nReply with only one lowercase word."
        )
        llm_cat = call_fast_json_helper(classifier_prompt, user_email=user_email)
        if llm_cat:
            cleaned = re.sub(r"[^a-z_]", "", llm_cat.strip().lower())
            if cleaned in ("coding", "browsing", "realtime_social", "general"):
                return cleaned, CATEGORY_REASONS[cleaned]

    return "general", "General Q&A / writing → Efficient non-Claude agent prioritized."


def optimize_prompt_for_agent(
    prompt: str,
    category: str,
    target_provider: str,
    effort: str = "medium",
    optimize_enabled: bool = True,
    user_email: str = "",
) -> Tuple[str, bool]:
    """
    Optimize casual user prompts into clear, structured instructions tailored
    for the target agent. Uses free helper models if available, with deterministic fallback.
    Returns (final_prompt, was_optimized).
    """
    raw = (prompt or "").strip()
    if _should_skip_optimization(raw, optimize_enabled):
        return raw, False

    system_role = OPTIMIZER_ROLE_DESCRIPTIONS.get(category, "a clear prompt")
    rewrite_instruction = (
        f"Rewrite the following user request into {system_role} for an AI assistant ({target_provider}, effort={effort}). "
        "Keep ALL technical details, constraints, and intent intact. Do NOT answer the question—output ONLY the improved prompt text, concise and ready to execute.\n\n"
        f"User request: {raw}"
    )
    rewritten = call_fast_json_helper(rewrite_instruction, user_email=user_email)
    if rewritten:
        cleaned = rewritten.strip().strip('"')
        if 10 <= len(cleaned) <= max(600, len(raw) * 4) and cleaned.lower() != raw.lower():
            return cleaned, True

    return _deterministic_optimize_fallback(raw, category)


def classify_and_optimize_single_call(
    prompt: str,
    attachments: Optional[List[Dict[str, Any]]] = None,
    history: Optional[List[Dict[str, Any]]] = None,
    effort: str = "medium",
    optimize_enabled: bool = True,
    user_email: str = "",
) -> Tuple[str, str, Optional[str], bool]:
    """
    Combine intent classification and prompt optimization into a single fast LLM JSON round-trip
    whenever heuristics are inconclusive, halving pre-stream router latency.
    Returns (category, reason, pre_optimized_prompt_or_None, was_optimized).
    """
    heuristic = _classify_heuristic(prompt, attachments=attachments, history=history)
    if heuristic:
        return heuristic[0], heuristic[1], None, False

    raw = (prompt or "").strip()
    if len(raw.split()) < 8:
        # Preserve original follow-up phrasing verbatim in multi-turn threads
        return "general", "General Q&A / writing → Efficient non-Claude agent prioritized.", None, False

    skip_opt = _should_skip_optimization(raw, optimize_enabled) or bool(history)
    if skip_opt:
        cat, reason = classify_task_intent(raw, attachments=attachments, history=history, user_email=user_email)
        return cat, reason, raw, False

    combined_prompt = (
        "Analyze this user prompt and return ONLY a valid JSON object with two keys:\n"
        '- "category": one of "coding", "browsing", "realtime_social", "general"\n'
        '- "optimized_prompt": a clear, well-structured rewrite tailored to that category '
        f"(effort={effort}). Keep all technical details and intent intact; do NOT answer the question.\n\n"
        "Category rules: browsing = needs web search, live facts, current news, prices, or lookup; "
        "coding = programming, debugging, SQL, scripts, system design; "
        "realtime_social = social trends/opinions; general = writing, math, static Q&A.\n\n"
        f"User prompt: {raw[:1200]}"
    )
    helper_raw = call_fast_json_helper(combined_prompt, user_email=user_email)
    parsed = _extract_json_object(helper_raw or "")

    if parsed:
        raw_cat = re.sub(r"[^a-z_]", "", str(parsed.get("category") or "").strip().lower())
        category = raw_cat if raw_cat in ("coding", "browsing", "realtime_social", "general") else "general"
        reason = CATEGORY_REASONS.get(category, CATEGORY_REASONS["general"])
        rewritten = str(parsed.get("optimized_prompt") or "").strip().strip('"')
        if 10 <= len(rewritten) <= max(600, len(raw) * 4) and rewritten.lower() != raw.lower():
            return category, reason, rewritten, True
        return category, reason, None, False

    return "general", "General Q&A / writing → Efficient non-Claude agent prioritized.", None, False


def _fetch_web_search_context(query: str, max_results: int = 5) -> str:
    """
    Fetch live DuckDuckGo HTML snippets as a search-grounding fallback whenever a
    'browsing' prompt is routed to a provider without native Google Search grounding.
    """
    clean_query = re.sub(r"\s+", " ", (query or "").strip())[:220]
    if not clean_query:
        return ""

    url = f"https://html.duckduckgo.com/html/?q={quote_plus(clean_query)}"
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "en-US,en;q=0.9",
    }

    html_text = ""
    try:
        if cffi_requests is not None:
            resp = cffi_requests.get(url, headers=headers, impersonate="chrome", timeout=8)
        else:
            resp = requests.get(url, headers=headers, timeout=8)
        if resp.status_code == 200 and "result__a" in (resp.text or ""):
            html_text = resp.text
        else:
            # Fallback to DuckDuckGo Lite endpoint if HTML endpoint serves challenge/202
            lite_url = f"https://lite.duckduckgo.com/lite/?q={quote_plus(clean_query)}"
            resp = (cffi_requests.get(lite_url, headers=headers, impersonate="chrome", timeout=8) if cffi_requests else requests.get(lite_url, headers=headers, timeout=8))
            if resp.status_code == 200:
                html_text = resp.text or ""
    except Exception as exc:
        logger.debug("Live web search fallback request failed: %s", exc)
        return ""

    if not html_text:
        return ""

    # Attribute-order-independent extraction across HTML & Lite result markup
    anchor_pattern = re.compile(r"<a\b([^>]*)>(.*?)</a>", re.IGNORECASE | re.DOTALL)
    links: List[Tuple[str, str]] = []
    for attrs, raw_title in anchor_pattern.findall(html_text):
        if "result__a" not in attrs and "result-link" not in attrs:
            continue
        href_match = re.search(r'href\s*=\s*["\']([^"\']+)["\']', attrs, re.IGNORECASE)
        if href_match:
            links.append((href_match.group(1), raw_title))

    snippet_pattern = re.compile(
        r'<(?:a|div|td)[^>]*class\s*=\s*["\'][^"\']*(?:result__snippet|result-snippet)[^"\']*["\'][^>]*>(.*?)</(?:a|div|td)>',
        re.IGNORECASE | re.DOTALL,
    )
    snippets = snippet_pattern.findall(html_text)
    if not links:
        return ""

    results: List[str] = []
    for idx, (raw_href, raw_title) in enumerate(links[:max_results]):
        title = html_lib.unescape(re.sub(r"<[^>]+>", "", raw_title)).strip()
        snippet = ""
        if idx < len(snippets):
            snippet = html_lib.unescape(re.sub(r"<[^>]+>", "", snippets[idx])).strip()

        resolved_url = html_lib.unescape(raw_href)
        if "uddg=" in resolved_url:
            qs = parse_qs(urlparse(resolved_url).query)
            if qs.get("uddg"):
                resolved_url = unquote(qs["uddg"][0])
        elif resolved_url.startswith("//"):
            resolved_url = f"https:{resolved_url}"

        if title:
            entry = f"[{idx + 1}] {title}\nURL: {resolved_url}"
            if snippet:
                entry += f"\nSnippet: {snippet}"
            results.append(entry)

    if not results:
        return ""

    return (
        "[LIVE WEB SEARCH RESULTS — USE AS CURRENT GROUNDING]\n"
        + "\n\n".join(results)
        + "\n[END LIVE WEB SEARCH RESULTS]"
    )


def _is_safe_public_url(url: str) -> bool:
    """Block localhost, loopback, link-local, and private network URLs before fetching."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        host = parsed.hostname.lower()
        if host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
            return False
        try:
            ip = ipaddress.ip_address(host)
            return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
        except ValueError:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for info in infos[:3]:
                addr = info[4][0]
                ip = ipaddress.ip_address(addr)
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                    return False
            return True
    except Exception:
        return False


def _fetch_url_content(url: str, max_chars: int = 3500) -> str:
    """Fetch an external webpage URL safely (pinned DNS SSRF protection, validated redirects, bounded bytes)."""
    from urllib.parse import urljoin
    from poly import security

    current_url = url
    max_bytes = 512 * 1024  # 512 KB cap to prevent memory DoS
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
    }
    try:
        resp = None
        for _hop in range(4):
            if not _is_safe_public_url(current_url):
                return ""
            parsed_cur = urlparse(current_url)
            cur_host = (parsed_cur.hostname or "").strip().lower()
            if cur_host in ("localhost", "127.0.0.1", "::1"):
                return ""
            resp = security.safe_requests_call(
                "GET",
                current_url,
                headers=headers,
                stream=False,
                timeout=8,
                max_bytes=max_bytes,
            )
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = (resp.headers.get("Location") or "").strip()
                if not loc:
                    return ""
                current_url = urljoin(current_url, loc)
                continue
            break

        if not resp or resp.status_code != 200:
            return ""
        ctype = (resp.headers.get("Content-Type") or "").lower()
        raw = (resp.text or "")[:max_bytes]
        if "json" in ctype or "text/plain" in ctype or "markdown" in ctype:
            cleaned = raw.strip()
        else:
            cleaned = re.sub(r"<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", raw, flags=re.IGNORECASE | re.DOTALL)
            cleaned = re.sub(r"<[^>]+>", " ", cleaned)
            cleaned = html_lib.unescape(cleaned)
            cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if len(cleaned) < 40:
            return ""
        return cleaned[:max_chars]
    except Exception as exc:
        logger.debug("Direct URL read failed for %s: %s", url, exc)
        return ""


def _fetch_urls_from_prompt(prompt: str) -> str:
    """Detect explicit external URLs in prompt and extract up to 2 page summaries."""
    urls = re.findall(r"https?://[^\s<>\"'\)\]]+", prompt or "")
    if not urls:
        return ""
    blocks: List[str] = []
    seen = set()
    for u in urls:
        clean_u = u.rstrip(".,;:!?")
        if clean_u in seen:
            continue
        seen.add(clean_u)
        content = _fetch_url_content(clean_u)
        if content:
            blocks.append(f"URL: {clean_u}\nContent Excerpt:\n{content}")
        if len(blocks) >= 2:
            break
    if not blocks:
        return ""
    return "[FETCHED WEBPAGE CONTENT]\n" + "\n\n".join(blocks) + "\n[END FETCHED WEBPAGE CONTENT]"


def _get_configured_provider_candidates(
    ordered_providers: List[str],
    user_email: str = "",
) -> List[Tuple[str, Dict[str, Any]]]:
    """
    Build an ordered list of (provider_id, representative_account) for providers that actually
    have active accounts (caller's BYOK keys first, optional shared pool fallback).
    """
    candidates: List[Tuple[str, Dict[str, Any]]] = []
    seen = set()
    clean_user = (user_email or "").strip().lower() or None
    allow_env_default = (not clean_user) or Config.ALLOW_SHARED_POOL_FOR_USERS or Config.is_admin_email(clean_user)

    for prov in ordered_providers:
        if prov in seen:
            continue
        accs = db.get_active_accounts_for_pool(provider=prov, user_email=clean_user)
        if not accs and allow_env_default and prov == "claude" and claude_manager.default_api_key and not claude_manager.default_api_key.startswith("replace_with"):
            accs = [{
                "id": "default",
                "name": "Default Claude",
                "provider": "claude",
                "api_key": claude_manager.default_api_key,
                "default_model": "claude-sonnet-5-5",
            }]
        if accs:
            seen.add(prov)
            candidates.append((prov, accs[0]))

    # Ensure any remaining active provider in DB is appended as final last-resort fallback
    for prov in Config.PROVIDER_CATALOG.keys():
        if prov not in seen:
            accs = db.get_active_accounts_for_pool(provider=prov, user_email=clean_user)
            if accs:
                seen.add(prov)
                candidates.append((prov, accs[0]))

    return candidates


def parse_requested_target(requested_model: str) -> Tuple[str, str]:
    """
    Parse #chat-model-select values:
    - 'auto' -> ('auto', '')
    - 'usecase:coding' -> ('usecase', 'coding')
    - 'gemini:gemini-2.5-flash' -> ('gemini', 'gemini-2.5-flash')
    - 'claude-sonnet-5-5' -> ('claude', 'claude-sonnet-5-5')
    """
    val = (requested_model or "auto").strip()
    if not val or val.lower() == "auto":
        return "auto", ""
    if ":" in val:
        prefix, remainder = val.split(":", 1)
        prefix_clean = prefix.strip().lower()
        if prefix_clean == "usecase":
            return "usecase", remainder.strip().lower()
        if prefix_clean in Config.PROVIDER_CATALOG:
            return prefix_clean, remainder.strip()
    return "claude", val


USECASE_MAP = {
    "coding": ("coding", "Use Case: Coding & Debugging → Claude prioritized."),
    "reasoning": ("coding", "Use Case: Deep Reasoning & Math → Best reasoning model selected."),
    "browsing": ("browsing", "Use Case: Web Browsing & Search → Search-capable agent prioritized."),
    "qa": ("general", "Use Case: Quick Question Answering → Fast Q&A agent prioritized."),
    "docs": ("vision_docs", "Use Case: Documentation & Long Docs → Doc/multimodal agent prioritized."),
    "social": ("realtime_social", "Use Case: Real-Time Trends & Social → Grok / Gemini prioritized."),
}


def stream_routed_completion(
    conversation_id: str,
    user_message_id: str,
    requested_model: str,
    system_prompt: str,
    history: List[Dict[str, Any]],
    new_user_message: str,
    attachments: Optional[List[Dict[str, Any]]] = None,
    requested_account_id: Optional[str] = None,
    effort: str = "medium",
    optimize_enabled: Optional[bool] = None,
    compare_group_id: str = "",
    client_label: str = "",
    pre_optimized_override: Optional[str] = None,
    user_email: str = "",
    project_id: str = "",
) -> Generator[str, None, None]:
    """
    Orchestrate multi-agent routing, project/knowledge RAG grounding, prompt optimization,
    streaming execution, and automatic cross-provider failover.
    """
    # Merge Project instructions if the conversation belongs to a Project
    effective_sys_prompt = system_prompt or ""
    if project_id and user_email:
        proj = db.get_project(project_id, user_email)
        if proj and proj.get("system_prompt"):
            proj_sp = proj["system_prompt"].strip()
            effective_sys_prompt = f"{proj_sp}\n\n{effective_sys_prompt}".strip() if effective_sys_prompt.strip() else proj_sp
    system_prompt = effective_sys_prompt

    settings = db.get_user_preferences(user_email) if user_email else db.get_all_settings()
    if optimize_enabled is None:
        optimize_enabled = bool(settings.get("prompt_optimizer_enabled", True))

    routing_rules = settings.get("routing_rules") or db.get_routing_rules()
    forced_provider, forced_model = parse_requested_target(requested_model)

    pre_optimized: Optional[str] = pre_optimized_override
    was_optimized = bool(pre_optimized_override and pre_optimized_override.strip() != (new_user_message or "").strip())

    if forced_provider == "auto":
        if pre_optimized_override is not None:
            category, route_reason = classify_task_intent(new_user_message, attachments=attachments, history=history, user_email=user_email)
        else:
            category, route_reason, pre_optimized, was_optimized = classify_and_optimize_single_call(
                new_user_message,
                attachments=attachments,
                history=history,
                effort=effort,
                optimize_enabled=optimize_enabled,
                user_email=user_email,
            )
        provider_order = routing_rules.get(category, Config.DEFAULT_ROUTING_RULES["general"])
    elif forced_provider == "usecase":
        category, route_reason = USECASE_MAP.get(forced_model, ("general", "Use Case routing active."))
        provider_order = routing_rules.get(category, Config.DEFAULT_ROUTING_RULES["general"])
        forced_model = ""
    else:
        category = "manual"
        catalog = Config.PROVIDER_CATALOG.get(forced_provider, {})
        route_reason = f"Manually selected {catalog.get('short_name', forced_provider)}."
        # Prioritize chosen provider, then keep category fallbacks ready only if auto-pool
        provider_order = [forced_provider] + [p for p in Config.PROVIDER_CATALOG.keys() if p != forced_provider]

    candidates = _get_configured_provider_candidates(provider_order, user_email=user_email)
    if not candidates:
        yield f"data: {json.dumps({'type': 'error', 'message': 'No active AI providers or API keys configured. Add your own Gemini/Groq/Claude key in Settings.'})}\n\n"
        return

    primary_provider = candidates[0][0]
    if pre_optimized is not None:
        optimized_prompt = pre_optimized
    elif history:
        # In active multi-turn chats, avoid blind rewriting that strips pronouns/references to prior turns
        optimized_prompt, was_optimized = new_user_message, False
    else:
        optimized_prompt, was_optimized = optimize_prompt_for_agent(
            prompt=new_user_message,
            category=category,
            target_provider=primary_provider,
            effort=effort,
            optimize_enabled=optimize_enabled,
            user_email=user_email,
        )

    stored_optimized = optimized_prompt if was_optimized else ""
    yield f"data: {json.dumps({'type': 'route_info', 'category': category, 'provider': primary_provider, 'reason': route_reason, 'was_optimized': was_optimized, 'optimized_prompt': stored_optimized})}\n\n"

    fallback_occurred = False
    fallback_details = ""
    cached_web_context: Optional[str] = None
    cached_url_context: Optional[str] = None
    cached_knowledge_context: Optional[str] = None

    if user_email and new_user_message:
        hits = db.search_knowledge(user_email, new_user_message, project_id=project_id, limit=3)
        if hits:
            k_blocks = [f"[{h['title']} — {h['filename']}]\n{h['content']}" for h in hits]
            cached_knowledge_context = "[KNOWLEDGE BASE CONTEXT]\n" + "\n\n".join(k_blocks) + "\n[END KNOWLEDGE BASE CONTEXT]"
            yield f"data: {json.dumps({'type': 'notice', 'content': f'📚 Grounded with {len(hits)} matching Knowledge excerpt(s).'})}\n\n"

    for idx, (provider, account) in enumerate(candidates):
        catalog = Config.PROVIDER_CATALOG.get(provider, {})
        model_id = (
            forced_model
            if (idx == 0 and forced_model)
            else (account.get("default_model") or catalog.get("default_model") or "")
        )

        # If falling back from an earlier provider, announce cleanly
        if idx > 0:
            prev_provider = candidates[idx - 1][0]
            prev_name = Config.PROVIDER_CATALOG.get(prev_provider, {}).get("short_name", prev_provider)
            curr_name = catalog.get("short_name", provider)
            fallback_occurred = True
            fallback_details = f"{prev_name} unavailable; switched to {curr_name}."
            yield f"data: {json.dumps({'type': 'notice', 'content': f'⚡ {prev_name} unavailable — switching to {curr_name} ({model_id})...'})}\n\n"

        # Direct URL reader + Knowledge Base grounding + Live web search fallback
        effective_prompt = optimized_prompt
        if cached_knowledge_context:
            effective_prompt = f"{effective_prompt}\n\n{cached_knowledge_context}"
        if cached_url_context is None:
            cached_url_context = _fetch_urls_from_prompt(new_user_message)
        if cached_url_context:
            effective_prompt = f"{effective_prompt}\n\n{cached_url_context}"
            yield f"data: {json.dumps({'type': 'notice', 'content': '🔗 Read linked webpage content for context.'})}\n\n"

        if category == "browsing" and provider != "gemini" and not cached_url_context:
            if cached_web_context is None:
                cached_web_context = _fetch_web_search_context(new_user_message)
            if cached_web_context:
                effective_prompt = f"{effective_prompt}\n\n{cached_web_context}"
                yield f"data: {json.dumps({'type': 'notice', 'content': '🌐 Fetched live DuckDuckGo web results to ground this answer.'})}\n\n"

        has_more_providers = (idx + 1) < len(candidates)

        try:
            if provider == "claude":
                yield from claude_manager.stream_chat_completion(
                    conversation_id=conversation_id,
                    user_message_id=user_message_id,
                    requested_model=model_id or "claude-sonnet-5-5",
                    system_prompt=system_prompt,
                    history=history,
                    new_user_message=effective_prompt,
                    attachments=attachments,
                    requested_account_id=requested_account_id,
                    effort=effort,
                    route_reason=route_reason,
                    optimized_prompt=stored_optimized,
                    emit_error=not has_more_providers,
                    compare_group_id=compare_group_id,
                    client_label=client_label,
                    user_email=user_email,
                )
                return

            if provider == "gemini":
                enable_search = (category == "browsing")
                yield from gemini_adapter.stream(
                    account=account,
                    model=model_id or "gemini-2.5-flash",
                    conversation_id=conversation_id,
                    user_message_id=user_message_id,
                    system_prompt=system_prompt,
                    history=history,
                    user_prompt=effective_prompt,
                    attachments=attachments,
                    effort=effort,
                    enable_search=enable_search,
                    fallback_occurred=fallback_occurred,
                    fallback_details=fallback_details,
                    route_reason=route_reason,
                    optimized_prompt=stored_optimized,
                    compare_group_id=compare_group_id,
                    client_label=client_label,
                )
                return

            # OpenAI ChatGPT, xAI Grok, Groq Cloud, OpenRouter
            yield from openai_compatible_adapter.stream(
                account=account,
                provider=provider,
                model=model_id,
                conversation_id=conversation_id,
                user_message_id=user_message_id,
                system_prompt=system_prompt,
                history=history,
                user_prompt=effective_prompt,
                attachments=attachments,
                effort=effort,
                fallback_occurred=fallback_occurred,
                fallback_details=fallback_details,
                route_reason=route_reason,
                optimized_prompt=stored_optimized,
                compare_group_id=compare_group_id,
                client_label=client_label,
            )
            return

        except (ProviderRequestError, RuntimeError) as exc:
            logger.warning("Provider '%s' failed (%s). Remaining fallbacks: %s", provider, exc, has_more_providers)
            if isinstance(exc, ProviderRequestError) and exc.status_code == 429:
                db.mark_account_exhausted(account["id"], minutes=2)
            if has_more_providers:
                continue
            yield f"data: {json.dumps({'type': 'error', 'message': security.redact_secrets(str(exc))})}\n\n"
            return
        except Exception as exc:
            logger.exception("Unexpected error from provider '%s': %s", provider, exc)
            if has_more_providers:
                continue
            yield f"data: {json.dumps({'type': 'error', 'message': security.redact_secrets(f'{provider} error: {exc}')})}\n\n"
            return
