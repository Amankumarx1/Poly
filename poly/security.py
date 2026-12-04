"""
security.py — Centralised zero-dependency security utilities for Poly.

Covers:
  • Zero-dependency thread-safe sliding-window rate limiter (@security.limiter.limit)
  • CSRF double-submit token protection (X-CSRF-Token header / _csrf_token field)
  • Input sanitisation & length caps
  • Brute-force IP lockout tracking
  • Content-Security-Policy & security headers
  • Path-traversal guard & upload magic-byte verification
  • Secret redactor for safe logging/error output
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import threading
import time
from collections import deque
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Optional, Tuple
from urllib.parse import urlparse

import requests
from flask import Response, current_app, g, jsonify, request, session

logger = logging.getLogger("security")


# ──────────────────────────────────────────────────────────────────────────────
# Optional Shared Upstash Redis REST Backend (for Multi-Instance / Serverless)
# ──────────────────────────────────────────────────────────────────────────────

_UPSTASH_LOCK = threading.Lock()
_UPSTASH_SESSION: Optional[requests.Session] = None


def _get_upstash_creds() -> Tuple[str, str]:
    url = (os.getenv("UPSTASH_REDIS_REST_URL") or os.getenv("KV_REST_API_URL") or "").strip().rstrip("/")
    tok = (os.getenv("UPSTASH_REDIS_REST_TOKEN") or os.getenv("KV_REST_API_TOKEN") or "").strip()
    return url, tok


def _upstash_pipeline(commands: list[list[Any]]) -> Optional[list[Dict[str, Any]]]:
    url, tok = _get_upstash_creds()
    if not (url and tok):
        return None
    global _UPSTASH_SESSION
    with _UPSTASH_LOCK:
        if _UPSTASH_SESSION is None:
            _UPSTASH_SESSION = requests.Session()
    try:
        r = _UPSTASH_SESSION.post(
            f"{url}/pipeline",
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
            json=commands,
            timeout=1.5,
        )
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                return data
    except Exception as exc:
        logger.debug("Upstash Redis pipeline unavailable (falling back to local memory): %s", exc)
    return None


# ──────────────────────────────────────────────────────────────────────────────
# Zero-Dependency Thread-Safe Sliding-Window Rate Limiter
# ──────────────────────────────────────────────────────────────────────────────

_UNIT_SECONDS = {
    "s": 1, "sec": 1, "second": 1, "seconds": 1,
    "m": 60, "min": 60, "minute": 60, "minutes": 60,
    "h": 3600, "hr": 3600, "hour": 3600, "hours": 3600,
    "d": 86400, "day": 86400, "days": 86400,
}


def _parse_rate_rule(rule_str: str) -> list[Tuple[int, int]]:
    """Parse '120 per minute; 500 per hour' into [(120, 60), (500, 3600)]."""
    rules: list[Tuple[int, int]] = []
    for part in rule_str.split(";"):
        m = re.match(r"^\s*(\d+)\s*(?:per|/)\s*(?:(\d+)\s+)?([a-zA-Z]+)\s*$", part)
        if not m:
            continue
        limit_count = int(m.group(1))
        multiplier = int(m.group(2) or 1)
        unit = m.group(3).lower()
        secs = _UNIT_SECONDS.get(unit, 60) * multiplier
        rules.append((limit_count, secs))
    return rules


class SlidingWindowLimiter:
    """Thread-safe sliding-window rate limiter with optional shared Upstash Redis store."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = {}

    def init_app(self, app) -> None:
        """No-op compatibility hook for Flask app initialization."""
        app.extensions["personal_claude_limiter"] = self

    def _check_local(self, bucket: str, limit_count: int, window_seconds: int) -> Tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._hits.get(bucket)
            if dq is None:
                dq = deque()
                self._hits[bucket] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit_count:
                retry_after = max(1, int(dq[0] + window_seconds - now) + 1)
                return False, retry_after
            dq.append(now)
            # Periodic cleanup to bound memory growth
            if len(self._hits) > 2048:
                stale = [k for k, v in self._hits.items() if not v or v[-1] < now - 3600]
                for k in stale[:512]:
                    self._hits.pop(k, None)
            return True, 0

    def check(self, bucket: str, limit_count: int, window_seconds: int) -> Tuple[bool, int]:
        """Record a hit and return (allowed, retry_after_seconds)."""
        if window_seconds <= 0:
            window_seconds = 60
        url, tok = _get_upstash_creds()
        if url and tok:
            win_slot = int(time.time() // window_seconds)
            rkey = f"poly:rl:{hashlib.sha256(bucket.encode('utf-8')).hexdigest()[:24]}:{win_slot}"
            res = _upstash_pipeline([
                ["INCR", rkey],
                ["EXPIRE", rkey, window_seconds + 2, "NX"],
                ["TTL", rkey],
            ])
            if res and len(res) >= 3 and "result" in res[0]:
                count = int(res[0]["result"] or 0)
                ttl_val = int(res[2].get("result") or window_seconds)
                if count > limit_count:
                    return False, max(1, ttl_val)
                return True, 0
        return self._check_local(bucket, limit_count, window_seconds)

    def limit(self, rule_str: str) -> Callable:
        """Decorator enforcing sliding-window rate limits per client IP and endpoint."""
        parsed = _parse_rate_rule(rule_str)

        def decorator(fn: Callable) -> Callable:
            @wraps(fn)
            def wrapper(*args, **kwargs):
                ip = get_client_ip()
                endpoint_key = f"{request.endpoint or fn.__name__}:{ip}"
                for limit_count, window_secs in parsed:
                    bucket = f"{endpoint_key}:{window_secs}"
                    allowed, retry_after = self.check(bucket, limit_count, window_secs)
                    if not allowed:
                        logger.warning("Rate limit exceeded on %s from %s", request.path, ip)
                        resp = jsonify({
                            "error": "Rate limit exceeded. Please slow down.",
                            "retry_after": retry_after,
                        })
                        resp.status_code = 429
                        resp.headers["Retry-After"] = str(retry_after)
                        return resp
                return fn(*args, **kwargs)

            return wrapper

        return decorator


limiter = SlidingWindowLimiter()


def init_limiter(app) -> None:
    """Attach the limiter to the Flask application."""
    limiter.init_app(app)


# ──────────────────────────────────────────────────────────────────────────────
# Brute-Force / Login-Attempt Tracking
# ──────────────────────────────────────────────────────────────────────────────

_lock = threading.Lock()
_failed_attempts: Dict[str, Tuple[int, float]] = {}  # ip -> (count, first_failure_ts)

MAX_LOGIN_ATTEMPTS = 8           # exponential backoff kicks in cleanly
MAX_GLOBAL_LOGIN_ATTEMPTS = 60   # high threshold prevents trivial remote DoS while capping spray
LOGIN_LOCKOUT_SECONDS = 900      # max backoff cap (15 min)
ATTEMPT_WINDOW_SECONDS = 300
_GLOBAL_AUTH_KEY = "__global_auth_lockout__"


def _bf_redis_key(key: str) -> str:
    return f"poly:bf:{hashlib.sha256(key.encode('utf-8')).hexdigest()[:24]}"


def _bf_redis_get(keys: list[str]) -> Optional[Dict[str, Tuple[int, float]]]:
    url, tok = _get_upstash_creds()
    if not (url and tok):
        return None
    res = _upstash_pipeline([["GET", _bf_redis_key(k)] for k in keys])
    if not res or len(res) != len(keys):
        return None
    out: Dict[str, Tuple[int, float]] = {}
    for k, item in zip(keys, res):
        raw = item.get("result") if isinstance(item, dict) else None
        if raw:
            try:
                parsed = json.loads(raw)
                out[k] = (int(parsed.get("c", 0)), float(parsed.get("t", 0.0)))
                continue
            except Exception:
                pass
        out[k] = (0, 0.0)
    return out


def record_failed_login(ip: str) -> None:
    """Record one failed login attempt with per-IP exponential backoff tracking."""
    now_wall = time.time()
    r_state = _bf_redis_get([ip, _GLOBAL_AUTH_KEY])
    if r_state is not None:
        cmds: list[list[Any]] = []
        for key in (ip, _GLOBAL_AUTH_KEY):
            count, first_ts = r_state.get(key, (0, now_wall))
            if first_ts <= 0 or now_wall - first_ts > LOGIN_LOCKOUT_SECONDS:
                count, first_ts = 0, now_wall
            next_val = json.dumps({"c": count + 1, "t": now_wall if count >= 3 else first_ts})
            cmds.append(["SET", _bf_redis_key(key), next_val, "EX", LOGIN_LOCKOUT_SECONDS + 60])
        _upstash_pipeline(cmds)

    with _lock:
        now = time.monotonic()
        for key in (ip, _GLOBAL_AUTH_KEY):
            count, first_ts = _failed_attempts.get(key, (0, now))
            if now - first_ts > LOGIN_LOCKOUT_SECONDS:
                count, first_ts = 0, now
            _failed_attempts[key] = (count + 1, now if count >= 3 else first_ts)


def is_login_blocked(ip: str) -> bool:
    """Return True if IP exponential backoff or global spray guard is currently active."""
    r_state = _bf_redis_get([ip, _GLOBAL_AUTH_KEY])
    if r_state is not None:
        now_wall = time.time()
        ip_cnt, ip_ts = r_state.get(ip, (0, 0.0))
        if ip_cnt >= 3:
            backoff = min(LOGIN_LOCKOUT_SECONDS, 2 ** min(10, ip_cnt - 2))
            if now_wall - ip_ts < backoff:
                return True
        g_cnt, g_ts = r_state.get(_GLOBAL_AUTH_KEY, (0, 0.0))
        if g_cnt >= MAX_GLOBAL_LOGIN_ATTEMPTS:
            if now_wall - g_ts < 60:
                return True
            _upstash_pipeline([["DEL", _bf_redis_key(_GLOBAL_AUTH_KEY)]])
        return False

    with _lock:
        now = time.monotonic()
        ip_cnt, ip_ts = _failed_attempts.get(ip, (0, 0.0))
        if ip_cnt >= 3:
            backoff = min(LOGIN_LOCKOUT_SECONDS, 2 ** min(10, ip_cnt - 2))
            if now - ip_ts < backoff:
                return True
        g_cnt, g_ts = _failed_attempts.get(_GLOBAL_AUTH_KEY, (0, 0.0))
        if g_cnt >= MAX_GLOBAL_LOGIN_ATTEMPTS:
            if now - g_ts < 60:
                return True
            _failed_attempts.pop(_GLOBAL_AUTH_KEY, None)
        return False


def clear_failed_logins(ip: str) -> None:
    """Clear login-failure record after a successful login."""
    url, tok = _get_upstash_creds()
    if url and tok:
        _upstash_pipeline([["DEL", _bf_redis_key(ip)], ["DEL", _bf_redis_key(_GLOBAL_AUTH_KEY)]])
    with _lock:
        _failed_attempts.pop(ip, None)
        _failed_attempts.pop(_GLOBAL_AUTH_KEY, None)


def get_attempt_count(ip: str) -> int:
    """Return the current failed-login count for the given IP."""
    r_state = _bf_redis_get([ip])
    if r_state is not None:
        return r_state.get(ip, (0, 0.0))[0]
    with _lock:
        count, _ = _failed_attempts.get(ip, (0, 0.0))
        return count


def is_loopback_ip(ip: str) -> bool:
    """Return True if IP address is a local loopback interface."""
    clean = (ip or "").strip().lower()
    return clean in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost")


def get_client_ip() -> str:
    """
    Return the direct client IP.
    When TRUST_PROXY_HEADERS=true or on Vercel, inspects Vercel-signed / rightmost proxy-appended IP
    (never leftmost XFF[0], which is trivially spoofable for rate-limit bypass).
    """
    remote = request.remote_addr or "127.0.0.1"
    trust_proxy = os.getenv("TRUST_PROXY_HEADERS", "").lower() == "true" or bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))
    if trust_proxy and is_loopback_ip(remote):
        raw_xff = (request.headers.get("X-Vercel-Forwarded-For") or request.headers.get("X-Forwarded-For") or "")
        parts = [p.strip() for p in raw_xff.split(",") if p.strip()]
        if parts:
            candidate = parts[-1]
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
    return remote


def is_allowed_local_host(host_header: str) -> bool:
    """
    Guard loopback-bound Waitress/Flask services against DNS rebinding (`evil.com -> 127.0.0.1`).
    Allows localhost/loopback names, Flask test client hosts, and any host listed in ALLOWED_HOSTS.
    """
    raw = (host_header or "").strip().lower()
    if not raw:
        return True
    if any(ch in raw for ch in (" ", "\t", "\r", "\n", "@", "/", "\\")):
        return False
    if raw.startswith("["):
        host_only = raw.split("]", 1)[0] + "]"
    else:
        host_only = raw.split(":", 1)[0]
    allowed = {"localhost", "127.0.0.1", "[::1]", "::1", "testserver", "testclient"}
    extra_hosts = {h.strip().lower() for h in os.getenv("ALLOWED_HOSTS", "").split(",") if h.strip()}
    return host_only in (allowed | extra_hosts)


def is_allowed_request_host(host_header: str, is_public: bool = False) -> bool:
    """
    Prevent Host Header Injection across both loopback and public deployments.
    - Rejects malformed Host headers containing whitespace, control chars, slashes, or userinfo (`@`).
    - In public deployments with ALLOWED_HOSTS configured, enforces exact host membership.
    - In loopback deployments, enforces localhost / ALLOWED_HOSTS allowlist.
    """
    raw = (host_header or "").strip().lower()
    if any(ch in raw for ch in (" ", "\t", "\r", "\n", "@", "/", "\\")):
        return False
    if not is_public:
        return is_allowed_local_host(raw)
    if raw.startswith("["):
        host_only = raw.split("]", 1)[0] + "]"
    else:
        host_only = raw.split(":", 1)[0]
    extra_hosts = {h.strip().lower() for h in os.getenv("ALLOWED_HOSTS", "").split(",") if h.strip()}
    if extra_hosts:
        for vercel_env in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"):
            vhost = (os.getenv(vercel_env) or "").strip().lower()
            if vhost:
                extra_hosts.add(vhost.split(":", 1)[0])
        return host_only in (extra_hosts | {"testserver", "testclient"})
    return bool(host_only)


_SPECIAL_V6_NETS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _is_blocked_ip(ip_obj: ipaddress._BaseAddress, allow_private: bool = False) -> bool:
    """Return True if an IP (including mapped/NAT64/6to4/Teredo/ULA IPv6) targets internal or metadata space."""
    candidates = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped:
            candidates.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour:
            candidates.append(ip_obj.sixtofour)
        if ip_obj.teredo:
            candidates.extend(ip_obj.teredo)
        if any(ip_obj in net for net in _SPECIAL_V6_NETS):
            if not allow_private or ip_obj not in ipaddress.ip_network("fc00::/7"):
                return True
    for addr in candidates:
        if addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_loopback or addr.is_reserved:
            return True
        if str(addr) == "100.100.100.200":
            return True
        if addr.is_private and not allow_private:
            return True
    return False


def validate_provider_base_url(url: str, allow_local_override: bool = True) -> Tuple[bool, str]:
    """
    Validate optional external/provider URL against SSRF, metadata IPs, mapped IPv6, and DNS resolution.
    Allows HTTPS remote public hosts; loopback targets are permitted only when allow_local_override=True
    in local mode or when ALLOW_LOCAL_PROVIDER_URLS=true.
    """
    clean = (url or "").strip()
    if not clean:
        return True, ""
    if len(clean) > 300 or any(ch.isspace() for ch in clean):
        return False, "base_url is invalid or exceeds maximum length."
    try:
        parsed = urlparse(clean)
    except Exception:
        return False, "Invalid base_url syntax."

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, "base_url must use http or https."
    if parsed.username or parsed.password:
        return False, "base_url must not contain embedded credentials."

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return False, "base_url must specify a hostname."

    if allow_local_override:
        try:
            from poly.config import Config
            allow_local = (not Config.PUBLIC_MODE) or Config.ALLOW_LOCAL_PROVIDER_URLS
        except Exception:
            allow_local = os.getenv("PUBLIC_MODE", "").lower() != "true"
    else:
        allow_local = False

    if hostname in ("localhost", "127.0.0.1", "::1"):
        if allow_local:
            return True, ""
        return False, "Loopback URLs are blocked in public deployment mode."

    if scheme != "https":
        return False, "Non-local base_url must use HTTPS."

    blocked_names = ("metadata.google.internal", "169.254.169.254", "100.100.100.200")
    if hostname in blocked_names or hostname.endswith(".local") or hostname.endswith(".internal"):
        return False, "Blocked internal or metadata hostname in base_url."

    allow_private = os.getenv("ALLOW_PRIVATE_PROVIDER_URLS", "").lower() == "true"

    # Reject ambiguous non-canonical IP encodings (decimal/hex/octal like 0177.0.0.1, 2130706433, 0x7f000001)
    if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", hostname) or any(
        part.startswith("0") and len(part) > 1 and part.isdigit() for part in hostname.split(".")
    ):
        return False, "Blocked non-canonical numeric/octal/hex IP in base_url."

    # Literal IP check (covers canonical IPv4/IPv6 + mapped/ULA/NAT64)
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if _is_blocked_ip(ip_obj, allow_private=allow_private):
            return False, "Blocked internal, loopback, or metadata IP in base_url."
        return True, ""
    except ValueError:
        pass

    # DNS resolution check (handles decimal/octal IP tricks and private DNS A/AAAA records)
    try:
        infos = socket.getaddrinfo(hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
        for info in infos:
            ip_str = info[4][0].split("%", 1)[0]
            resolved_ip = ipaddress.ip_address(ip_str)
            if _is_blocked_ip(resolved_ip, allow_private=allow_private):
                return False, "Hostname resolves to a blocked internal, loopback, or metadata IP."
    except socket.gaierror:
        # Unresolvable hostnames still cannot reach internal IPs, or fail safely if IP literal trick
        if re.fullmatch(r"[0-9xXa-fA-F.]+", hostname):
            return False, "Blocked numeric/ambiguous IP encoding in base_url."
    except Exception:
        return False, "Could not safely validate base_url destination."

    return True, ""


def check_json_depth(obj: object, max_depth: int = 12, max_nodes: int = 20_000) -> Tuple[bool, str]:
    """Reject deeply nested (> max_depth), oversized (> max_nodes), or prototype-polluting JSON."""
    bad_keys = {"__proto__", "constructor", "prototype"}
    stack = [(obj, 0)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            return False, f"JSON node count exceeds safety maximum ({max_nodes})."
        if depth > max_depth:
            return False, f"JSON nesting depth exceeds maximum ({max_depth})."
        if isinstance(cur, dict):
            for k, v in cur.items():
                nodes += 1
                if nodes > max_nodes:
                    return False, f"JSON node count exceeds safety maximum ({max_nodes})."
                if str(k) in bad_keys:
                    return False, f"Rejected reserved key '{k}' in JSON payload."
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
                else:
                    nodes += 1
                    if nodes > max_nodes:
                        return False, f"JSON node count exceeds safety maximum ({max_nodes})."
    return True, ""


def safe_requests_call(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    json: Any = None,
    data: Any = None,
    stream: bool = False,
    timeout: float = 15,
    max_bytes: int = 5 * 1024 * 1024,
):
    """
    Execute an outbound HTTP(S) request with atomic DNS resolution, special-range SSRF
    blocking, per-request non-pooled connection pinned to the validated IP (preserving
    TLS SNI/hostname verification and Host header), trust_env=False, allow_redirects=False,
    and hard non-streaming byte caps.
    """
    import requests
    from requests.adapters import HTTPAdapter
    from urllib.parse import urlunparse

    clean = (url or "").strip()
    parsed = urlparse(clean)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("Outbound URL must use http or https.")
    if parsed.username or parsed.password:
        raise ValueError("Outbound URL must not contain embedded credentials.")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("Outbound URL missing hostname.")

    if allow_local_override:
        try:
            from poly.config import Config
            allow_local = (not Config.PUBLIC_MODE) or Config.ALLOW_LOCAL_PROVIDER_URLS
        except Exception:
            allow_local = os.getenv("PUBLIC_MODE", "").lower() != "true"
    else:
        allow_local = False

    is_loopback = hostname in ("localhost", "127.0.0.1", "::1")
    if is_loopback and not allow_local:
        raise ValueError("Loopback outbound URLs are disabled in public deployment mode.")
    if not is_loopback and scheme != "https":
        raise ValueError("Non-local outbound URL must use HTTPS.")

    blocked_names = ("metadata.google.internal", "169.254.169.254", "100.100.100.200")
    if hostname in blocked_names or hostname.endswith(".local") or hostname.endswith(".internal"):
        raise ValueError("Blocked internal or metadata hostname.")

    if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", hostname) or any(
        part.startswith("0") and len(part) > 1 and part.isdigit() for part in hostname.split(".")
    ):
        raise ValueError("Blocked non-canonical numeric/octal/hex IP in URL.")

    allow_private = os.getenv("ALLOW_PRIVATE_PROVIDER_URLS", "").lower() == "true"
    port = parsed.port or (443 if scheme == "https" else 80)

    resolved_ips: list[str] = []
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if not is_loopback and _is_blocked_ip(ip_obj, allow_private=allow_private):
            raise ValueError(f"Blocked outbound target IP: {hostname}")
        if is_loopback and not ip_obj.is_loopback:
            raise ValueError(f"Invalid loopback target IP: {hostname}")
        resolved_ips.append(str(ip_obj))
    except ValueError as ip_err:
        if "Blocked " in str(ip_err) or "Invalid loopback" in str(ip_err):
            raise
        if re.fullmatch(r"[0-9xXa-fA-F.]+", hostname):
            raise ValueError("Blocked ambiguous numeric hostname.")
        try:
            infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
        except OSError as exc:
            raise ValueError(f"DNS resolution failed for outbound host '{hostname}': {exc}") from exc
        for info in infos:
            ip_str = info[4][0].split("%", 1)[0]
            ip_obj = ipaddress.ip_address(ip_str)
            if is_loopback:
                if not ip_obj.is_loopback:
                    raise ValueError(f"Loopback hostname resolved to non-loopback IP: {ip_str}")
            elif _is_blocked_ip(ip_obj, allow_private=allow_private):
                raise ValueError(f"Hostname resolved to blocked IP: {ip_str}")
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise ValueError(f"No valid IP resolved for '{hostname}'.")

    pinned_ip = resolved_ips[0]
    netloc_ip = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    pinned_netloc = f"{netloc_ip}:{parsed.port}" if parsed.port else netloc_ip
    pinned_url = urlunparse((scheme, pinned_netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))

    class _PinnedSNIAdapter(HTTPAdapter):
        def __init__(self, expected_host: str, *args, **kwargs):
            self._expected_host = expected_host
            super().__init__(*args, **kwargs)

        def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
            if scheme == "https":
                pool_kwargs["assert_hostname"] = self._expected_host
                pool_kwargs["server_hostname"] = self._expected_host
            return super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)

    req_headers = dict(headers or {})
    if not any(k.lower() == "host" for k in req_headers):
        req_headers["Host"] = f"{hostname}:{parsed.port}" if parsed.port else hostname
    if not any(k.lower() == "accept-encoding" for k in req_headers):
        req_headers["Accept-Encoding"] = "identity"

    sess = requests.Session()
    sess.trust_env = False
    sess.proxies = {"http": None, "https": None}
    adapter = _PinnedSNIAdapter(hostname, pool_connections=1, pool_maxsize=1)
    sess.mount(f"{scheme}://", adapter)

    timeout_tuple = (min(10.0, float(timeout)), float(timeout))
    max_duration = max(30.0, float(timeout) * 3.0)
    deadline = time.monotonic() + max_duration
    resp = sess.request(
        method=method,
        url=pinned_url,
        headers=req_headers,
        json=json,
        data=data,
        stream=True,
        timeout=timeout_tuple,
        allow_redirects=False,
    )
    stream_cap = max(max_bytes, 32 * 1024 * 1024)
    declared_len = resp.headers.get("Content-Length")
    if declared_len and declared_len.isdigit():
        cap = stream_cap if stream else max_bytes
        if int(declared_len) > cap:
            try:
                resp.close()
            finally:
                sess.close()
            raise ValueError(f"Outbound HTTP Content-Length exceeds {cap} byte safety cap.")

    if stream:
        orig_close = resp.close
        orig_iter_lines = resp.iter_lines

        def _capped_iter_lines(*i_args, **i_kwargs):
            seen_bytes = 0
            for ln in orig_iter_lines(*i_args, **i_kwargs):
                if time.monotonic() > deadline:
                    raise TimeoutError("Outbound HTTP stream exceeded total wall-clock deadline.")
                seen_bytes += len(ln) if ln else 0
                if seen_bytes > stream_cap:
                    raise ValueError(f"Outbound HTTP stream exceeded {stream_cap} byte safety cap.")
                yield ln

        def _closed_with_sess():
            try:
                orig_close()
            finally:
                sess.close()

        resp.iter_lines = _capped_iter_lines
        resp.close = _closed_with_sess
        return resp

    try:
        chunks = []
        total = 0
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                continue
            if time.monotonic() > deadline:
                raise TimeoutError("Outbound HTTP response exceeded total wall-clock deadline.")
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Outbound HTTP response exceeded {max_bytes} byte safety cap.")
            chunks.append(chunk)
        resp._content = b"".join(chunks)
        resp._content_consumed = True
        return resp
    finally:
        try:
            resp.close()
        finally:
            sess.close()


# ──────────────────────────────────────────────────────────────────────────────
# Session-Bound HMAC CSRF Token Protection
# ──────────────────────────────────────────────────────────────────────────────

import hashlib  # noqa: E402

CSRF_HEADER = "X-CSRF-Token"
CSRF_SESSION_KEY = "_csrf_token"
_CSRF_TOKEN_LEN = 32


def _sign_csrf_seed(seed: str) -> str:
    try:
        secret = str(current_app.config.get("SECRET_KEY") or "")
    except RuntimeError:
        secret = ""
    if not secret:
        from poly.config import Config
        secret = str(getattr(Config, "SECRET_KEY", "") or os.getenv("FLASK_SECRET_KEY", ""))
    return hmac.new(secret.encode("utf-8"), seed.encode("utf-8"), hashlib.sha256).hexdigest()


def generate_csrf_token() -> str:
    """Generate and store a session-bound HMAC-signed CSRF token if absent."""
    seed = session.get(CSRF_SESSION_KEY)
    if not seed or "." in str(seed):
        seed = secrets.token_hex(16)
        session[CSRF_SESSION_KEY] = seed
    return f"{seed}.{_sign_csrf_seed(seed)}"


def validate_csrf_token() -> bool:
    """
    Validate session-bound HMAC CSRF token on state-mutating requests (POST/PUT/PATCH/DELETE).
    Checks X-CSRF-Token header or _csrf_token form field against signed session seed.
    """
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return True
    seed = session.get(CSRF_SESSION_KEY)
    if not seed:
        return False
    expected = f"{seed}.{_sign_csrf_seed(str(seed))}"
    provided = (
        request.headers.get(CSRF_HEADER)
        or (request.form.get("_csrf_token") if request.form else None)
        or ""
    )
    if not provided:
        return False
    return hmac.compare_digest(str(expected), str(provided))


def csrf_protect(fn: Callable) -> Callable:
    """Decorator enforcing CSRF token validation on state-mutating endpoints."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not validate_csrf_token():
            logger.warning(
                "CSRF validation failed for %s %s from %s",
                request.method, request.path, get_client_ip(),
            )
            return jsonify({"error": "CSRF validation failed. Please refresh the page."}), 403
        return fn(*args, **kwargs)
    return wrapper


# ──────────────────────────────────────────────────────────────────────────────
# Input Sanitisation & Upload Magic-Byte Validation
# ──────────────────────────────────────────────────────────────────────────────

MAX_MESSAGE_LEN = 100_000
MAX_SYSTEM_PROMPT_LEN = 8_000
MAX_TITLE_LEN = 200


def sanitise_text(value: str, max_len: int = MAX_MESSAGE_LEN) -> str:
    """Strip null bytes, collapse extreme newline runs, and cap length."""
    if not isinstance(value, str):
        return ""
    value = value.replace("\x00", "")
    value = re.sub(r"\n{10,}", "\n\n\n", value)
    return value[:max_len]


def sanitise_title(value: str) -> str:
    return sanitise_text(value, MAX_TITLE_LEN)


def is_safe_filename(filename: str) -> bool:
    """Return True if filename contains no path-traversal or illegal characters."""
    if not filename:
        return False
    bad = set(r'\/:*?"<>|')
    if any(c in bad for c in filename):
        return False
    if ".." in filename or filename.startswith("."):
        return False
    return True


def verify_file_magic(file_bytes: bytes, mimetype: str, filename: str) -> Tuple[bool, str]:
    """
    Verify that uploaded bytes match the claimed image/PDF MIME type and extension.
    Prevents MIME-spoofed HTML/SVG/executable uploads.
    """
    ext = Path(filename or "").suffix.lower()
    if mimetype == "image/png":
        if ext != ".png" or not file_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            return False, "File signature does not match PNG image."
    elif mimetype == "image/jpeg":
        if ext not in (".jpg", ".jpeg") or not file_bytes.startswith(b"\xff\xd8\xff"):
            return False, "File signature does not match JPEG image."
    elif mimetype == "image/gif":
        if ext != ".gif" or not (file_bytes.startswith(b"GIF87a") or file_bytes.startswith(b"GIF89a")):
            return False, "File signature does not match GIF image."
    elif mimetype == "image/webp":
        if ext != ".webp" or not (len(file_bytes) >= 12 and file_bytes[:4] == b"RIFF" and file_bytes[8:12] == b"WEBP"):
            return False, "File signature does not match WEBP image."
    elif mimetype == "application/pdf":
        if ext != ".pdf" or not file_bytes.lstrip()[:5].startswith(b"%PDF-"):
            return False, "File signature does not match PDF document."
    else:
        return False, "Unsupported MIME type."
    return True, ""


def guard_path(base_dir: str, user_path: str) -> Optional[str]:
    """Resolve user_path under base_dir; return None if traversal escapes base_dir."""
    base = Path(base_dir).resolve()
    target = (base / user_path).resolve()
    if base not in target.parents and target != base:
        logger.error("Path traversal attempt: %s -> %s", user_path, target)
        return None
    return str(target)


# ──────────────────────────────────────────────────────────────────────────────
# Content-Security-Policy & Vendor Subresource Integrity (SRI)
# ──────────────────────────────────────────────────────────────────────────────

VENDOR_SRI: Dict[str, str] = {
    "vendor/chart.umd.min.js": "sha256-0q+JdOlScWOHcunpUk21uab1jW7C1deBQARHtKMcaB4=",
    "vendor/github-dark.min.css": "sha256-nyCNAiECsdDHrr/s2OQsp5l9XeY2ZJ0rMepjCT2AkBk=",
    "vendor/github.min.css": "sha256-Oppd74ucMR5a5Dq96FxjEzGF7tTw2fZ/6ksAqDCM8GY=",
    "vendor/highlight.min.js": "sha256-g3pvpbDHNrUrveKythkPMF2j/J7UFoHbUyFQcFe1yEY=",
    "vendor/marked.min.js": "sha256-Pn59f+s+XVjLbIBPaKtcJMx+XrYnD9bly7kSRzkhfQw=",
    "vendor/purify.min.js": "sha256-o4dmiN/9oJkRdegv9EfbqViVvMcC9TiNBP+qYkD0OrI=",
}


def get_csp_nonce() -> str:
    """Return or create a per-request cryptographic nonce for strict CSP script tags."""
    nonce = getattr(g, "csp_nonce", None)
    if not nonce:
        nonce = secrets.token_urlsafe(16)
        g.csp_nonce = nonce
    return nonce


def verify_vendor_integrity(static_dir: Path) -> Tuple[bool, list[str]]:
    """Verify SHA-256 checksums of all vendored JS/CSS files on startup."""
    import base64 as _b64
    failures = []
    for rel, expected in VENDOR_SRI.items():
        fp = static_dir / rel
        if not fp.is_file():
            failures.append(f"Missing vendor file: {rel}")
            continue
        digest = "sha256-" + _b64.b64encode(hashlib.sha256(fp.read_bytes()).digest()).decode("ascii")
        if not hmac.compare_digest(digest, expected):
            failures.append(f"Checksum mismatch for {rel}")
    return len(failures) == 0, failures


CSP_DIRECTIVES = {
    "default-src": ["'none'"],
    "script-src": ["'self'", "'unsafe-inline'"],
    "script-src-attr": ["'none'"],
    "style-src": ["'self'"],
    "style-src-elem": ["'self'"],
    "style-src-attr": ["'none'"],
    "font-src": ["'self'", "data:"],
    "img-src": ["'self'", "data:", "blob:"],
    "connect-src": ["'self'"],
    "frame-src": ["'self'"],
    "frame-ancestors": ["'none'"],
    "base-uri": ["'none'"],
    "form-action": ["'self'"],
    "object-src": ["'none'"],
    "manifest-src": ["'self'"],
}


def build_csp(
    nonce: Optional[str] = None,
    strict_scripts: bool = False,
    allow_same_origin_frame: bool = False,
) -> str:
    directives = {k: list(v) for k, v in CSP_DIRECTIVES.items()}
    try:
        from poly.config import Config
        has_auth0 = bool(Config.AUTH0_DOMAIN and Config.AUTH0_CLIENT_ID and Config.AUTH0_CLIENT_SECRET)
        has_google = bool(Config.GOOGLE_CLIENT_ID and Config.GOOGLE_CLIENT_SECRET)
        if has_auth0 or has_google:
            directives["img-src"].extend([
                "https://lh3.googleusercontent.com",
                "https://*.googleusercontent.com",
                "https://s.gravatar.com",
                "https://cdn.auth0.com",
            ])
    except Exception as exc:
        logger.warning("Security audit log write failed (%s): %s", event, redact_secrets(str(exc)))
    if allow_same_origin_frame:
        directives["frame-ancestors"] = ["'self'"]
    if strict_scripts and nonce:
        directives["script-src"] = ["'self'", f"'nonce-{nonce}'"]
    elif nonce:
        directives["script-src"] = ["'self'", "'unsafe-inline'", f"'nonce-{nonce}'"]
    return "; ".join(
        f"{directive} {' '.join(sources)}"
        for directive, sources in directives.items()
    )


_audit_lock = threading.Lock()
_AUDIT_MAX_BYTES = 2 * 1024 * 1024


def _audit_hmac_key() -> bytes:
    from poly.crypto_utils import derive_hkdf_subkey
    return derive_hkdf_subkey("poly-audit-hmac-v1", 32)


def _compute_audit_sig(prev_hash: str, payload_json: str) -> str:
    msg = f"{prev_hash}|{payload_json}".encode("utf-8")
    return hmac.new(_audit_hmac_key(), msg, hashlib.sha256).hexdigest()


def _audit_checkpoint_path(log_dir: Path) -> Path:
    return log_dir / ".audit_checkpoint"


def _read_tail_audit(path: Path) -> Tuple[int, str]:
    if not path.exists() or path.stat().st_size == 0:
        return 0, "GENESIS"
    try:
        lines = [ln for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
        if not lines:
            return 0, "GENESIS"
        last = json.loads(lines[-1])
        return int(last.get("seq") or len(lines)), str(last.get("hash") or "GENESIS")
    except Exception:
        return 0, "GENESIS"


def log_security_audit(event: str, actor: str = "", detail: str = "") -> None:
    """Write a tamper-evident HMAC hash-chained audit record with rotation linkage & truncation checkpoint."""
    try:
        from poly.config import Config
        from poly.crypto_utils import restrict_file_permissions

        log_dir = Path(Config.LOG_DIR)
        os.makedirs(log_dir, exist_ok=True)
        audit_path = log_dir / "security_audit.log"
        ckpt_path = _audit_checkpoint_path(log_dir)
        with _audit_lock:
            rotated_from = None
            if audit_path.exists() and audit_path.stat().st_size >= _AUDIT_MAX_BYTES:
                prev_seq, prev_tail_hash = _read_tail_audit(audit_path)
                rot = log_dir / "security_audit.log.1"
                if rot.exists():
                    rot.unlink()
                audit_path.rename(rot)
                rotated_from = (prev_seq, prev_tail_hash)

            if rotated_from is not None:
                prev_seq, tail_h = rotated_from
                prev_hash = f"ROTATED:{tail_h}"
            else:
                prev_seq, prev_hash = _read_tail_audit(audit_path)
                if prev_seq == 0 and ckpt_path.exists():
                    try:
                        ck = json.loads(ckpt_path.read_text(encoding="utf-8"))
                        prev_seq = int(ck.get("seq") or 0)
                    except Exception:
                        pass

            seq = prev_seq + 1
            body = {
                "seq": seq,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "event": event,
                "ip": get_client_ip() if request else "system",
                "actor": redact_secrets(actor or ""),
                "detail": redact_secrets(detail or "")[:400],
                "prev_hash": prev_hash,
            }
            canon = json.dumps(body, ensure_ascii=False, sort_keys=True)
            sig = _compute_audit_sig(prev_hash, canon)
            body["hash"] = sig
            with open(audit_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(body, ensure_ascii=False, sort_keys=True) + "\n")
            restrict_file_permissions(audit_path)

            ckpt_path.write_text(json.dumps({"seq": seq, "last_hash": sig}), encoding="utf-8")
            restrict_file_permissions(ckpt_path)
    except Exception as exc:
        logger.warning("Security audit log write failed (%s): %s", event, redact_secrets(str(exc)))


def verify_audit_log_chain() -> Tuple[bool, int]:
    """Verify hash-chain, rotation linkage, and anti-truncation checkpoint of logs/security_audit.log."""
    try:
        from poly.config import Config
        log_dir = Path(Config.LOG_DIR)
        audit_path = log_dir / "security_audit.log"
        ckpt_path = _audit_checkpoint_path(log_dir)

        ckpt = None
        if ckpt_path.exists():
            try:
                ckpt = json.loads(ckpt_path.read_text(encoding="utf-8"))
            except Exception:
                return False, 0

        if not audit_path.exists():
            if ckpt and int(ckpt.get("seq") or 0) > 0:
                return False, 0
            return True, 0

        lines = [ln for ln in audit_path.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
        if not lines:
            if ckpt and int(ckpt.get("seq") or 0) > 0:
                return False, 0
            return True, 0

        expected_prev = None
        last_hash = None
        last_seq = 0
        for idx, ln in enumerate(lines):
            obj = json.loads(ln)
            rec_hash = obj.pop("hash", None)
            prev_hash = obj.get("prev_hash")
            if not rec_hash or not prev_hash:
                if expected_prev is not None:
                    return False, len(lines)
                continue
            if idx == 0 and isinstance(prev_hash, str) and prev_hash.startswith("ROTATED:"):
                rot_path = log_dir / "security_audit.log.1"
                if rot_path.exists():
                    _, rot_tail = _read_tail_audit(rot_path)
                    if not hmac.compare_digest(prev_hash[len("ROTATED:"):], rot_tail):
                        return False, len(lines)
            elif expected_prev is not None and not hmac.compare_digest(prev_hash, expected_prev):
                return False, len(lines)

            canon = json.dumps(obj, ensure_ascii=False, sort_keys=True)
            if not hmac.compare_digest(rec_hash, _compute_audit_sig(prev_hash, canon)):
                return False, len(lines)
            expected_prev = rec_hash
            last_hash = rec_hash
            if "seq" in obj:
                last_seq = int(obj["seq"])

        if ckpt and expected_prev is not None:
            ck_hash = str(ckpt.get("last_hash") or "")
            ck_seq = int(ckpt.get("seq") or 0)
            if last_seq and last_seq < ck_seq:
                return False, len(lines)
            if ck_hash and last_hash and not hmac.compare_digest(last_hash, ck_hash):
                return False, len(lines)

        return True, len(lines)
    except Exception:
        return False, 0


# ──────────────────────────────────────────────────────────────────────────────
# Secret Exposure Redactor
# ──────────────────────────────────────────────────────────────────────────────

_KEY_RE = re.compile(
    r"(sk-ant-sid\d{2}-[A-Za-z0-9_\-]+|sk-ant-api\w*-[A-Za-z0-9_\-]+|sk-gw-[A-Za-z0-9_\-]+|poly-usr-[A-Za-z0-9_\-]+|poly-ext-[A-Za-z0-9_\-]{12,}|re_[A-Za-z0-9_\-]{12,}|sk-[a-zA-Z0-9_\-]{20,}|AIza[0-9A-Za-z\-_]{20,}|gsk_[A-Za-z0-9_\-]{20,}|xai-[A-Za-z0-9_\-]{20,}|Bearer\s+[A-Za-z0-9._\-]{10,}|postgres(?:ql)?://[^:\s/@]+:[^@\s]+@|(?:sessionKey|cf_clearance|__cf_bm|__cf_chl_tk)=[^;\s]+|[?&]key=[^&\s\"']+)",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> str:
    """Replace known API key, sessionKey, and cookie patterns with [REDACTED] for safe logging."""
    if not text:
        return ""
    return _KEY_RE.sub("[REDACTED]", str(text))


def sanitise_log_text(text: str) -> str:
    """Redact credentials and neutralise CRLF log-forging characters."""
    cleaned = redact_secrets(text or "")
    return cleaned.replace("\r", " ").replace("\n", " ")


class SecretRedactingFilter(logging.Filter):
    """Logging filter that strips CRLF log-injection characters and redacts secrets across all loggers."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            safe = sanitise_log_text(rendered)
            record.msg = safe.replace("%", "%%")
            record.args = ()
        except Exception:
            pass
        return True


def suppress_crash_dumps() -> None:
    """Disable Windows error-reporting dump dialogs and faulthandler to reduce plaintext key leakage."""
    try:
        import faulthandler
        faulthandler.disable()
    except Exception:
        pass
    try:
        import sys as _sys
        if _sys.platform == "win32":
            import ctypes
            # SEM_FAILCRITICALERRORS (0x0001) | SEM_NOGPFAULTERRORBOX (0x0002)
            ctypes.windll.kernel32.SetErrorMode(0x0003)
    except Exception:
        pass


def report_server_error(err: Exception, path: str = "", method: str = "") -> None:
    """Best-effort non-blocking error monitoring webhook hook (redacts all secrets)."""
    hook = (os.getenv("ERROR_MONITOR_WEBHOOK_URL") or "").strip()
    if not hook:
        return
    ok_u, _ = validate_provider_base_url(hook, allow_local_override=False)
    if not ok_u:
        return
    req_id = getattr(g, "request_id", "") if has_request_context() else ""
    payload = {
        "service": "poly",
        "event": "unhandled_exception",
        "request_id": str(req_id)[:32],
        "method": (method or "")[:16],
        "path": (path or "")[:160],
        "error_type": type(err).__name__,
        "message": redact_secrets(str(err))[:300],
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    def _send() -> None:
        try:
            safe_requests_call("POST", hook, json=payload, timeout=3, stream=False)
        except Exception:
            pass

    threading.Thread(target=_send, daemon=True).start()


def make_sse_response(generator) -> Response:
    """Wrap an SSE generator in standard PEP 3333 compliant streaming headers."""
    return Response(
        generator,
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


class _JsonLogFormatter(logging.Formatter):
    """Structured single-line JSON log formatter including optional Flask request_id."""

    def format(self, record: logging.LogRecord) -> str:
        req_id = ""
        try:
            if has_request_context():
                req_id = str(getattr(g, "request_id", "") or "")
        except Exception:
            pass
        obj = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if req_id:
            obj["request_id"] = req_id
        return json.dumps(obj, ensure_ascii=False)


def configure_logging(
    logger_name: str = "",
    *,
    log_file: Optional[Path | str] = None,
    log_dir: Optional[Path | str] = None,
    max_bytes: int = 10 * 1024 * 1024,
    backup_count: int = 5,
    attach_to_root: bool = False,
) -> logging.Logger:
    """Configure standardized stdout + optional rotating file logging with secret redaction."""
    import sys
    from logging.handlers import RotatingFileHandler

    use_json = (os.getenv("LOG_FORMAT") or "").strip().lower() == "json"
    formatter: logging.Formatter = (
        _JsonLogFormatter()
        if use_json
        else logging.Formatter("%(asctime)s [%(levelname)s] [%(name)s]: %(message)s")
    )
    log_filter = SecretRedactingFilter()
    target = logging.getLogger() if attach_to_root else logging.getLogger(logger_name)
    target.setLevel(logging.INFO)

    if log_file and not any(isinstance(h, RotatingFileHandler) for h in target.handlers):
        try:
            if log_dir:
                os.makedirs(log_dir, exist_ok=True)
            fh = RotatingFileHandler(log_file, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8")
            fh.setFormatter(formatter)
            fh.setLevel(logging.INFO)
            fh.addFilter(log_filter)
            target.addHandler(fh)
        except OSError:
            pass

    if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, RotatingFileHandler) for h in target.handlers):
        ch = logging.StreamHandler(sys.stdout)
        ch.setFormatter(formatter)
        ch.setLevel(logging.INFO)
        ch.addFilter(log_filter)
        target.addHandler(ch)

    suppress_crash_dumps()
    return logging.getLogger(logger_name) if logger_name else target
