/**
 * Shared helpers for Poly Chrome Extension (popup + MV3 background service worker).
 */
(function (root) {
  'use strict';

  const DEFAULT_LIVE_URL = 'https://www.amankumarx1.xyz/poly';
  const VERCEL_DIRECT_URL = 'https://poly-ai-beta.vercel.app';
  const LOCAL_FALLBACK_URLS = ['http://127.0.0.1:5000', 'http://localhost:5000'];

  function normalizeWorkspaceUrl(raw) {
    let url = String(raw || '').trim();
    if (!url) return '';
    if (!/^https?:\/\//i.test(url)) {
      const isLocal = /^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(\/|$)/i.test(url);
      url = (isLocal ? 'http://' : 'https://') + url;
    }
    try {
      const parsed = new URL(url);
      let path = parsed.pathname.replace(/\/+$/, '');
      path = path.replace(/\/(health|healthz|settings|chat|login|register|api\/extension\/register)$/i, '');
      path = path.replace(/\/+$/, '');
      return parsed.origin + path;
    } catch (_) {
      return url.replace(/\/+$/, '');
    }
  }

  async function readBundledConfigUrl() {
    try {
      const res = await fetch(chrome.runtime.getURL('config.json'));
      if (!res.ok) return '';
      const cfg = await res.json();
      return normalizeWorkspaceUrl(cfg && cfg.default_app_url);
    } catch (_) {
      return '';
    }
  }

  async function detectOpenPolyTabUrl() {
    try {
      const tabs = await chrome.tabs.query({});
      for (const tab of tabs) {
        const u = (tab && tab.url) || '';
        if (!/^https?:\/\//i.test(u)) continue;
        try {
          const parsed = new URL(u);
          const host = parsed.hostname.toLowerCase();
          if ((host === 'amankumarx1.xyz' || host.endsWith('.amankumarx1.xyz')) && parsed.pathname.startsWith('/poly')) {
            return `${parsed.origin}/poly`;
          }
          if (host === 'poly-ai-beta.vercel.app') {
            return parsed.origin;
          }
          if ((host === '127.0.0.1' || host === 'localhost') && parsed.port === '5000') {
            return parsed.origin;
          }
        } catch (_) {}
      }
    } catch (_) {}
    return '';
  }

  async function checkWorkspaceHealth(appUrl) {
    const clean = normalizeWorkspaceUrl(appUrl);
    if (!clean) return { ok: false, url: clean };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    try {
      const res = await fetch(`${clean}/health`, { method: 'GET', signal: controller.signal });
      if (!res.ok) return { ok: false, url: clean, status: res.status };
      const data = await res.json().catch(() => ({}));
      return { ok: data && data.status === 'healthy', url: clean, status: res.status };
    } catch (_) {
      return { ok: false, url: clean, status: 0 };
    } finally {
      clearTimeout(timer);
    }
  }

  async function resolveWorkspaceUrl() {
    const stored = await chrome.storage.local.get(['poly_app_url']);
    const saved = normalizeWorkspaceUrl(stored.poly_app_url);
    if (saved) return saved;

    const bundled = await readBundledConfigUrl();
    if (bundled) {
      await chrome.storage.local.set({ poly_app_url: bundled });
      return bundled;
    }

    const fromTab = await detectOpenPolyTabUrl();
    if (fromTab) {
      await chrome.storage.local.set({ poly_app_url: fromTab });
      return fromTab;
    }

    for (const candidate of LOCAL_FALLBACK_URLS) {
      const probe = await checkWorkspaceHealth(candidate);
      if (probe.ok) {
        return candidate;
      }
    }
    return DEFAULT_LIVE_URL;
  }

  async function collectClaudeSessionData() {
    const cookies = await chrome.cookies.getAll({ domain: 'claude.ai' });
    let sessionCookie = null;
    let orgUuid = '';
    const cfCookies = {};
    for (const c of cookies) {
      if (c.name === 'sessionKey' && c.value) {
        sessionCookie = c.value;
      } else if (c.name === 'lastActiveOrg' && c.value) {
        orgUuid = c.value;
      } else if (
        c.value &&
        (c.name.startsWith('__cf') || c.name.startsWith('cf_') || c.name === '__cflb' || c.name === 'anthropic-device-id')
      ) {
        cfCookies[c.name] = c.value;
      }
    }
    if (!sessionCookie) {
      const legacy = await chrome.cookies.get({ url: 'https://claude.ai', name: 'sessionKey' });
      if (legacy && legacy.value) sessionCookie = legacy.value;
    }
    return { sessionKey: sessionCookie, cfCookies, orgUuid };
  }

  async function resolveClaudeOrgUuid(preferredOrg) {
    if (preferredOrg) return preferredOrg;
    try {
      const res = await fetch('https://claude.ai/api/organizations', {
        method: 'GET',
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });
      if (res.ok) {
        const orgs = await res.json().catch(() => []);
        if (Array.isArray(orgs) && orgs.length && orgs[0].uuid) {
          return String(orgs[0].uuid);
        }
      }
    } catch (_) {}
    const sess = await collectClaudeSessionData();
    return sess.orgUuid || '';
  }

  async function fetchLiveClaudeUsage(preferredOrg) {
    try {
      const orgUuid = await resolveClaudeOrgUuid(preferredOrg);
      if (!orgUuid) return null;
      const res = await fetch(`https://claude.ai/api/organizations/${orgUuid}/usage`, {
        method: 'GET',
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });
      if (!res.ok) return { orgUuid };
      const data = await res.json().catch(() => null);
      if (!data || typeof data !== 'object') return { orgUuid };
      const fiveHour = data.five_hour && typeof data.five_hour === 'object' ? data.five_hour : null;
      return fiveHour ? { orgUuid, five_hour: { utilization: fiveHour.utilization, resets_at: fiveHour.resets_at } } : { orgUuid };
    } catch (_) {
      return null;
    }
  }

  async function postExtensionRegister(appUrl, pairingToken, payload) {
    const cleanUrl = normalizeWorkspaceUrl(appUrl);
    if (!cleanUrl) {
      return { ok: false, status: 0, error: 'Missing Poly Workspace URL.' };
    }
    if (!pairingToken) {
      return { ok: false, status: 403, error: 'Missing Extension Pairing Token. Copy it from Poly Settings.' };
    }
    try {
      const res = await fetch(`${cleanUrl}/api/extension/register`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Poly-Ext-Token': pairingToken,
        },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.success) {
        return { ok: true, status: res.status, data };
      }
      return {
        ok: false,
        status: res.status,
        error: data.error || `Workspace rejected sync (HTTP ${res.status}).`,
      };
    } catch (err) {
      return {
        ok: false,
        status: 0,
        error: `Cannot reach ${cleanUrl}: ${err && err.message ? err.message : 'network error'}`,
      };
    }
  }

  root.PolyExtCommon = {
    DEFAULT_LIVE_URL,
    VERCEL_DIRECT_URL,
    LOCAL_FALLBACK_URLS,
    normalizeWorkspaceUrl,
    resolveWorkspaceUrl,
    checkWorkspaceHealth,
    collectClaudeSessionData,
    resolveClaudeOrgUuid,
    fetchLiveClaudeUsage,
    postExtensionRegister,
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
