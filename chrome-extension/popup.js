/**
 * Poly Chrome Extension Popup Script
 */
(function () {
  'use strict';

  const C = globalThis.PolyExtCommon;

  const appUrlEl = document.getElementById('app-url');
  const appStatusEl = document.getElementById('app-status');
  const claudeStatusEl = document.getElementById('claude-status');
  const tokenEl = document.getElementById('pairing-token');
  const providerEl = document.getElementById('sync-provider');
  const profileNameEl = document.getElementById('profile-name');
  const apiKeyGroupEl = document.getElementById('api-key-group');
  const apiKeyInputEl = document.getElementById('provider-api-key');
  const syncHintEl = document.getElementById('sync-hint');
  const btnSync = document.getElementById('btn-sync');
  const btnOpenClaude = document.getElementById('btn-open-claude');
  const btnOpenSettings = document.getElementById('btn-open-settings');
  const resultMsg = document.getElementById('result-msg');

  let activeSessionKey = null;
  let activeCfCookies = {};
  let activeOrgUuid = '';

  const PROVIDER_KEY_HINTS = {
    claude: 'Automatically fetches your active claude.ai session from this Chrome profile and links it to your Poly account.',
    gemini: 'Connects your Google AI Studio Gemini API key directly to your Poly workspace.',
    groq: 'Connects your Groq Cloud API key directly to your Poly workspace.',
    openai: 'Connects your OpenAI API key directly to your Poly workspace.',
    grok: 'Connects your xAI Grok API key directly to your Poly workspace.',
    openrouter: 'Connects your OpenRouter API key directly to your Poly workspace.',
  };

  function showMessage(text, isOk) {
    resultMsg.className = isOk ? 'msg msg-ok' : 'msg msg-err';
    resultMsg.textContent = text;
  }

  function clearMessage() {
    resultMsg.className = 'msg';
    resultMsg.textContent = '';
  }

  async function refreshWorkspaceStatus() {
    const cleanUrl = C.normalizeWorkspaceUrl(appUrlEl.value);
    if (!cleanUrl) {
      appStatusEl.className = 'status-badge badge-err';
      appStatusEl.textContent = 'No URL';
      return false;
    }
    appStatusEl.className = 'status-badge badge-warn';
    appStatusEl.textContent = 'Checking...';
    const health = await C.checkWorkspaceHealth(cleanUrl);
    if (health.ok) {
      appStatusEl.className = 'status-badge badge-ok';
      appStatusEl.textContent = 'Connected';
      return true;
    }
    appStatusEl.className = 'status-badge badge-err';
    appStatusEl.textContent = 'Offline / Unreachable';
    return false;
  }

  async function checkClaudeLogin() {
    try {
      const sess = await C.collectClaudeSessionData();
      activeSessionKey = sess.sessionKey;
      activeCfCookies = sess.cfCookies || {};
      activeOrgUuid = sess.orgUuid || '';
      if (activeSessionKey) {
        claudeStatusEl.className = 'status-badge badge-ok';
        claudeStatusEl.textContent = 'Logged In';
        if (btnOpenClaude) btnOpenClaude.classList.add('hidden');
        return true;
      }
      claudeStatusEl.className = 'status-badge badge-err';
      claudeStatusEl.textContent = 'Not Signed In';
      if (btnOpenClaude) btnOpenClaude.classList.remove('hidden');
      return false;
    } catch (_) {
      claudeStatusEl.className = 'status-badge badge-err';
      claudeStatusEl.textContent = 'Cookie Error';
      return false;
    }
  }

  function updateProviderUI() {
    const prov = (providerEl.value || 'claude').toLowerCase();
    const isClaudeAuto = prov === 'claude';
    apiKeyGroupEl.classList.toggle('hidden', isClaudeAuto);
    syncHintEl.textContent = PROVIDER_KEY_HINTS[prov] || PROVIDER_KEY_HINTS.claude;
    profileNameEl.placeholder = isClaudeAuto ? 'e.g. Chrome Work Profile' : `e.g. My ${prov} key`;
    updateSyncButtonState();
  }

  function updateSyncButtonState() {
    const prov = (providerEl.value || 'claude').toLowerCase();
    const hasUrl = Boolean(C.normalizeWorkspaceUrl(appUrlEl.value));
    if (prov === 'claude') {
      btnSync.disabled = !(hasUrl && (activeSessionKey || (apiKeyInputEl.value || '').trim()));
    } else {
      btnSync.disabled = !(hasUrl && (apiKeyInputEl.value || '').trim());
    }
  }

  async function persistInputs() {
    const cleanUrl = C.normalizeWorkspaceUrl(appUrlEl.value);
    const tok = (tokenEl.value || '').trim();
    const lbl = (profileNameEl.value || '').trim();
    const payload = {};
    if (cleanUrl) payload.poly_app_url = cleanUrl;
    payload.poly_pairing_token = tok;
    if (lbl) payload.poly_profile_label = lbl;
    await chrome.storage.local.set(payload);
  }

  async function init() {
    const stored = await chrome.storage.local.get(['poly_pairing_token', 'poly_profile_label']);
    if (stored.poly_pairing_token) tokenEl.value = stored.poly_pairing_token;
    if (stored.poly_profile_label) profileNameEl.value = stored.poly_profile_label;

    const resolvedUrl = await C.resolveWorkspaceUrl();
    appUrlEl.value = resolvedUrl;

    await Promise.all([refreshWorkspaceStatus(), checkClaudeLogin()]);
    updateProviderUI();
  }

  let urlDebounce = null;
  appUrlEl.addEventListener('input', () => {
    clearMessage();
    updateSyncButtonState();
    clearTimeout(urlDebounce);
    urlDebounce = setTimeout(async () => {
      const normalized = C.normalizeWorkspaceUrl(appUrlEl.value);
      if (normalized) await chrome.storage.local.set({ poly_app_url: normalized });
      await refreshWorkspaceStatus();
    }, 450);
  });

  appUrlEl.addEventListener('blur', async () => {
    const normalized = C.normalizeWorkspaceUrl(appUrlEl.value);
    if (normalized) {
      appUrlEl.value = normalized;
      await chrome.storage.local.set({ poly_app_url: normalized });
      await refreshWorkspaceStatus();
    }
  });

  document.querySelectorAll('.preset-btn[data-url]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      clearMessage();
      appUrlEl.value = btn.dataset.url;
      await chrome.storage.local.set({ poly_app_url: btn.dataset.url });
      await refreshWorkspaceStatus();
      updateSyncButtonState();
    });
  });

  tokenEl.addEventListener('input', persistInputs);
  profileNameEl.addEventListener('input', persistInputs);
  providerEl.addEventListener('change', () => {
    clearMessage();
    updateProviderUI();
  });
  apiKeyInputEl.addEventListener('input', updateSyncButtonState);

  if (btnOpenClaude) {
    btnOpenClaude.addEventListener('click', () => {
      chrome.tabs.create({ url: 'https://claude.ai' });
    });
  }

  if (btnOpenSettings) {
    btnOpenSettings.addEventListener('click', async () => {
      const cleanUrl = C.normalizeWorkspaceUrl(appUrlEl.value) || C.DEFAULT_LIVE_URL;
      chrome.tabs.create({ url: `${cleanUrl}/settings` });
    });
  }

  btnSync.addEventListener('click', async () => {
    const cleanUrl = C.normalizeWorkspaceUrl(appUrlEl.value);
    const token = (tokenEl.value || '').trim();
    const prov = (providerEl.value || 'claude').toLowerCase();
    const label = (profileNameEl.value || '').trim() || (prov === 'claude' ? 'Chrome Profile' : `${prov.toUpperCase()} Key`);
    const manualKey = (apiKeyInputEl.value || '').trim();
    const keyToSend = prov === 'claude' ? (activeSessionKey || manualKey) : manualKey;

    if (!cleanUrl) {
      showMessage('Enter a Poly Workspace URL first.', false);
      return;
    }
    if (!token) {
      showMessage('Paste your Extension Pairing Token from Poly Settings -> Providers (or Security).', false);
      return;
    }
    if (!keyToSend) {
      showMessage(prov === 'claude' ? 'Sign into claude.ai first, then click Sync.' : 'Paste an API key first.', false);
      return;
    }

    await persistInputs();
    btnSync.disabled = true;
    btnSync.textContent = 'Syncing...';
    clearMessage();

    const payload = {
      provider: prov,
      name: label,
      source: 'manual',
    };
    if (prov === 'claude') {
      payload.session_key = keyToSend;
      payload.cf_cookies = activeCfCookies;
      const liveUsage = await C.fetchLiveClaudeUsage(activeOrgUuid);
      payload.org_uuid = (liveUsage && liveUsage.orgUuid) || activeOrgUuid;
      if (liveUsage && liveUsage.five_hour) {
        payload.live_window_usage = liveUsage.five_hour;
      }
    } else {
      payload.api_key = keyToSend;
    }

    const res = await C.postExtensionRegister(cleanUrl, token, payload);
    if (res.ok) {
      showMessage(`Connected: ${res.data.message || label}`, true);
      if (prov !== 'claude') apiKeyInputEl.value = '';
      chrome.runtime.sendMessage({ type: 'POLY_MANUAL_SYNC_DONE' }).catch(() => {});
    } else {
      showMessage(res.error || 'Sync failed.', false);
    }
    btnSync.textContent = 'Connect & Sync to Poly';
    updateSyncButtonState();
  });

  init();
})();
