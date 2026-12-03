/**
 * Poly Chrome Extension - Background Service Worker (Manifest V3)
 * Keeps your Chrome profile's Claude web session & Cloudflare cookies synced
 * automatically with your configured Poly Workspace (live or local).
 */
importScripts('poly_ext_common.js');

const C = globalThis.PolyExtCommon;
let lastSyncedSignature = '';

async function syncClaudeSession(triggerSource) {
  try {
    const stored = await chrome.storage.local.get(['poly_pairing_token', 'poly_profile_label']);
    const pairingToken = (stored.poly_pairing_token || '').trim();
    if (!pairingToken) return;

    const appUrl = await C.resolveWorkspaceUrl();
    if (!appUrl) return;

    const sess = await C.collectClaudeSessionData();
    if (!sess.sessionKey) return;

    const sig = `${appUrl}|${sess.sessionKey}|${Object.keys(sess.cfCookies || {}).sort().join(',')}|${sess.orgUuid}`;
    if (sig === lastSyncedSignature && triggerSource !== 'alarm') {
      return;
    }

    const profileLabel = (stored.poly_profile_label || '').trim() || 'Chrome Auto Profile';
    const res = await C.postExtensionRegister(appUrl, pairingToken, {
      provider: 'claude',
      name: profileLabel,
      session_key: sess.sessionKey,
      cf_cookies: sess.cfCookies,
      org_uuid: sess.orgUuid,
      source: 'auto',
    });

    if (res.ok) {
      lastSyncedSignature = sig;
      console.log('[Poly Bridge] Auto-synced session:', res.data && res.data.name, 'trigger=', triggerSource);
    } else if (res.status === 403) {
      console.warn('[Poly Bridge] Sync rejected (403): check pairing token.');
    }
  } catch (err) {
    console.debug('[Poly Bridge] Auto-sync skipped:', err && err.message);
  }
}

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
