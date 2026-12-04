/**
 * Poly Chrome Extension - Background Service Worker (Manifest V3)
 * Keeps your Chrome profile's Claude web session synced AND relays live Claude web
 * completions using Chrome's authenticated session when cloud servers hit Cloudflare.
 */
importScripts('poly_ext_common.js');

const C = globalThis.PolyExtCommon;
let lastSyncedSignature = '';
const memoryConvCache = new Map();

async function getMappedClaudeConvUuid(polyConvId) {
  if (!polyConvId) return '';
  try {
    if (chrome.storage && chrome.storage.session) {
      const key = `poly_webconv_${polyConvId}`;
      const res = await chrome.storage.session.get([key]);
      if (res && res[key]) return String(res[key]);
    }
  } catch (_) {}
  return memoryConvCache.get(polyConvId) || '';
}

async function setMappedClaudeConvUuid(polyConvId, webConvUuid) {
  if (!polyConvId || !webConvUuid) return;
  memoryConvCache.set(polyConvId, webConvUuid);
  try {
    if (chrome.storage && chrome.storage.session) {
      await chrome.storage.session.set({ [`poly_webconv_${polyConvId}`]: webConvUuid });
    }
  } catch (_) {}
}

async function clearMappedClaudeConvUuid(polyConvId) {
  if (!polyConvId) return;
  memoryConvCache.delete(polyConvId);
  try {
    if (chrome.storage && chrome.storage.session) {
      await chrome.storage.session.remove([`poly_webconv_${polyConvId}`]);
    }
  } catch (_) {}
}

function base64ToBlob(b64, contentType) {
  const byteChars = atob(b64);
  const bytes = new Uint8Array(byteChars.length);
  for (let i = 0; i < byteChars.length; i++) {
    bytes[i] = byteChars.charCodeAt(i);
  }
  return new Blob([bytes], { type: contentType || 'application/octet-stream' });
}

async function uploadClaudeAttachments(orgUuid, attachments, signal) {
  if (!Array.isArray(attachments) || !attachments.length) return [];
  const uploaded = [];
  for (const att of attachments.slice(0, 4)) {
    if (!att || !att.data || !att.media_type) continue;
    const mtype = String(att.media_type).toLowerCase();
    if (!mtype.startsWith('image/') && mtype !== 'application/pdf') continue;
    try {
      const form = new FormData();
      const fname = att.name || (mtype.startsWith('image/') ? 'image.png' : 'document.pdf');
      form.append('file', base64ToBlob(att.data, mtype), fname);
      const upRes = await fetch(`https://claude.ai/api/${orgUuid}/upload`, {
        method: 'POST',
        credentials: 'include',
        signal,
        body: form,
      });
      if (upRes.ok) {
        const j = await upRes.json().catch(() => ({}));
        const fid = j.file_uuid || j.uuid || j.id;
        if (fid) uploaded.push(String(fid));
      }
    } catch (_) {}
  }
  return uploaded;
}

async function notifyOpenPolyTabs() {
  try {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      const u = (tab && tab.url) || '';
      if (
        tab.id &&
        (u.includes('amankumarx1.xyz/poly') ||
          u.includes('poly-ai-beta.vercel.app') ||
          u.includes('localhost:5000') ||
          u.includes('127.0.0.1:5000'))
      ) {
        chrome.tabs.sendMessage(tab.id, { type: 'POLY_ACCOUNT_SYNCED' }).catch(() => {});
      }
    }
  } catch (_) {}
}

async function syncClaudeSession(triggerSource) {
  try {
    const stored = await chrome.storage.local.get(['poly_pairing_token', 'poly_profile_label']);
    const pairingToken = (stored.poly_pairing_token || '').trim();
    if (!pairingToken) return;

    const appUrl = await C.resolveWorkspaceUrl();
    if (!appUrl) return;

    const sess = await C.collectClaudeSessionData();
    if (!sess.sessionKey) return { ok: false, error: 'Not signed into claude.ai' };

    const sig = `${appUrl}|${sess.sessionKey}|${Object.keys(sess.cfCookies || {}).sort().join(',')}|${sess.orgUuid}`;
    if (sig === lastSyncedSignature && triggerSource !== 'alarm' && triggerSource !== 'paired' && triggerSource !== 'manual') {
      return { ok: true, skipped: true };
    }

    const liveUsage = await C.fetchLiveClaudeUsage(sess.orgUuid);
    const resolvedOrg = (liveUsage && liveUsage.orgUuid) || sess.orgUuid;

    const profileLabel = (stored.poly_profile_label || '').trim() || 'Chrome Auto Profile';
    const payload = {
      provider: 'claude',
      name: profileLabel,
      session_key: sess.sessionKey,
      cf_cookies: sess.cfCookies,
      org_uuid: resolvedOrg,
      source: 'auto',
    };
    if (liveUsage && liveUsage.five_hour) {
      payload.live_window_usage = liveUsage.five_hour;
    }
    const res = await C.postExtensionRegister(appUrl, pairingToken, payload);

    if (res.ok) {
      lastSyncedSignature = sig;
      console.log('[Poly Bridge] Auto-synced session:', res.data && res.data.name, 'trigger=', triggerSource);
      notifyOpenPolyTabs();
      return { ok: true, data: res.data };
    } else if (res.status === 403) {
      console.warn('[Poly Bridge] Sync rejected (403): check pairing token.');
      return { ok: false, error: (res.data && res.data.error) || 'Invalid pairing token' };
    }
    return { ok: false, error: res.error || 'Sync failed' };
  } catch (err) {
    console.debug('[Poly Bridge] Auto-sync skipped:', err && err.message);
    return { ok: false, error: (err && err.message) || 'Auto-sync skipped' };
  }
}

async function resolveChromeClaudeOrgUuid(preferredOrg) {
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
        return orgs[0].uuid;
      }
    }
  } catch (_) {}
  const sess = await C.collectClaudeSessionData();
  return sess.orgUuid || '';
}

function parseCleanClaudeError(rawText, status) {
  if (rawText) {
    if (/<html|<!doctype|just a moment|cf-browser-verification/i.test(rawText)) {
      return `Open claude.ai in Chrome and complete any check, then retry (HTTP ${status}).`;
    }
    try {
      const parsed = JSON.parse(rawText);
      const msg = (parsed && parsed.error && parsed.error.message) || parsed.message || parsed.detail;
      if (msg) return String(msg);
    } catch (_) {}
    const clean = rawText.replace(/\s+/g, ' ').trim();
    if (clean) return clean.slice(0, 180);
  }
  return `claude.ai returned HTTP ${status}`;
}

async function runChromeClaudeCompletion(port, payload, controller) {
  try {
    const orgUuid = await C.resolveClaudeOrgUuid(payload && payload.org_uuid);
    if (!orgUuid) {
      port.postMessage({
        type: 'error',
        message: 'Not signed into claude.ai in this Chrome profile. Open claude.ai and sign in first.',
      });
      return;
    }

    const polyConvId = String((payload && payload.conversation_id) || '').trim();
    let webConvUuid = await getMappedClaudeConvUuid(polyConvId);
    if (!webConvUuid) {
      webConvUuid = crypto.randomUUID();
      const createRes = await fetch(`https://claude.ai/api/organizations/${orgUuid}/chat_conversations`, {
        method: 'POST',
        credentials: 'include',
        signal: controller.signal,
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Origin: 'https://claude.ai',
          Referer: 'https://claude.ai/',
        },
        body: JSON.stringify({ uuid: webConvUuid, name: '' }),
      });
      if (!createRes.ok) {
        const errTxt = await createRes.text().catch(() => '');
        port.postMessage({ type: 'error', message: parseCleanClaudeError(errTxt, createRes.status) });
        return;
      }
      if (polyConvId) await setMappedClaudeConvUuid(polyConvId, webConvUuid);
    }

    const uploadedFileIds = await uploadClaudeAttachments(orgUuid, payload && payload.attachments, controller.signal);
    const effortMap = { low: 'low', medium: 'medium', high: 'high', extra: 'high', max: 'max' };
    let localTz = 'UTC';
    try {
      localTz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
    } catch (_) {}
    const makeCompletionReq = (convUuid) =>
      fetch(`https://claude.ai/api/organizations/${orgUuid}/chat_conversations/${convUuid}/completion`, {
        method: 'POST',
        credentials: 'include',
        signal: controller.signal,
        headers: {
          Accept: 'application/json, text/event-stream',
          'Content-Type': 'application/json',
          Origin: 'https://claude.ai',
          Referer: `https://claude.ai/chat/${convUuid}`,
          'anthropic-client-platform': 'web_claude_ai',
        },
        body: JSON.stringify({
          prompt: String((payload && payload.prompt) || ''),
          model: String((payload && payload.model) || 'claude-sonnet-5-5'),
          effort: effortMap[String((payload && payload.effort) || 'medium').toLowerCase()] || 'medium',
          timezone: localTz,
          attachments: [],
          files: uploadedFileIds,
        }),
      });

    let compRes = await makeCompletionReq(webConvUuid);
    if (compRes.status === 404 && polyConvId) {
      await clearMappedClaudeConvUuid(polyConvId);
      webConvUuid = crypto.randomUUID();
      const recreateRes = await fetch(`https://claude.ai/api/organizations/${orgUuid}/chat_conversations`, {
        method: 'POST',
        credentials: 'include',
        signal: controller.signal,
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ uuid: webConvUuid, name: '' }),
      });
      if (recreateRes.ok) {
        await setMappedClaudeConvUuid(polyConvId, webConvUuid);
        compRes = await makeCompletionReq(webConvUuid);
      }
    }

    if (!compRes.ok || !compRes.body) {
      const errTxt = await compRes.text().catch(() => '');
      port.postMessage({ type: 'error', message: parseCleanClaudeError(errTxt, compRes.status) });
      return;
    }

    const reader = compRes.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buf = '';

    const handleSseLine = (line) => {
      if (!line.startsWith('data: ')) return;
      const raw = line.slice(6).trim();
      if (!raw) return;
      try {
        const evt = JSON.parse(raw);
        if (evt.error) {
          port.postMessage({
            type: 'error',
            message: (evt.error && evt.error.message) || 'Claude web session error.',
          });
          return 'stop';
        }
        let chunkText = evt.completion;
        if (!chunkText && evt.type === 'content_block_delta' && evt.delta && evt.delta.type === 'text_delta') {
          chunkText = evt.delta.text;
        }
        if (chunkText) {
          port.postMessage({ type: 'chunk', content: chunkText });
        }
      } catch (_) {}
      return null;
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop() || '';
      for (const line of lines) {
        if (handleSseLine(line) === 'stop') return;
      }
    }
    if (buf && buf.trim()) {
      if (handleSseLine(buf.trim()) === 'stop') return;
    }

    port.postMessage({ type: 'done' });
  } catch (err) {
    if (err && err.name === 'AbortError') return;
    try {
      port.postMessage({
        type: 'error',
        message: (err && err.message) || 'Failed to reach claude.ai from Chrome extension.',
      });
    } catch (_) {}
  }
}

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== 'poly-claude-stream') return;
  const controller = new AbortController();
  port.onDisconnect.addListener(() => controller.abort());
  port.onMessage.addListener((msg) => {
    if (msg && msg.type === 'start') {
      runChromeClaudeCompletion(port, msg.payload || {}, controller);
    }
  });
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === 'POLY_MANUAL_SYNC_DONE') {
    notifyOpenPolyTabs();
    return false;
  }
  if (msg && msg.type === 'POLY_PAIR_EXTENSION') {
    (async () => {
      try {
        const cleanTok = String(msg.token || '').trim();
        const cleanUrl = C.normalizeWorkspaceUrl(msg.appUrl || '');
        if (!cleanTok) {
          sendResponse({ ok: false, message: 'Missing pairing token.' });
          return;
        }
        const updateObj = { poly_pairing_token: cleanTok };
        if (cleanUrl) updateObj.poly_app_url = cleanUrl;
        if (msg.label) updateObj.poly_profile_label = String(msg.label).trim();
        await chrome.storage.local.set(updateObj);
        const syncRes = await syncClaudeSession('paired');
        if (syncRes && syncRes.ok) {
          const syncedName = syncRes.data && syncRes.data.name ? ` (${syncRes.data.name})` : '';
          sendResponse({ ok: true, message: `Extension paired & Claude profile synced${syncedName}!` });
        } else {
          sendResponse({ ok: true, message: 'Extension paired! Sign into claude.ai anytime to auto-sync.' });
        }
      } catch (err) {
        sendResponse({ ok: false, message: (err && err.message) || 'Pairing failed.' });
      }
    })();
    return true;
  }
  return false;
});

chrome.runtime.onStartup.addListener(() => {
  syncClaudeSession('startup');
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create('poly_sync_heartbeat', { periodInMinutes: 15 });
  syncClaudeSession('installed');
});

chrome.cookies.onChanged.addListener((changeInfo) => {
  const c = changeInfo && changeInfo.cookie;
  if (
    !changeInfo.removed &&
    c &&
    c.domain.includes('claude.ai') &&
    (c.name === 'sessionKey' || c.name === 'cf_clearance' || c.name === '__cf_bm' || c.name === 'lastActiveOrg')
  ) {
    syncClaudeSession('cookie_changed');
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' && tab && tab.url && tab.url.startsWith('https://claude.ai')) {
    syncClaudeSession('tab_loaded');
  }
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'poly_sync_heartbeat') {
    syncClaudeSession('alarm');
  }
});
