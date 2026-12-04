'use strict';

(function () {
  const DEFAULT_URL = 'https://www.amankumarx1.xyz/poly';
  const urlInput = document.getElementById('workspace-url-input');
  const drawer = document.getElementById('settings-drawer');
  const toggleBtn = document.getElementById('btn-toggle-settings');
  const envPill = document.getElementById('env-pill');
  const promptInput = document.getElementById('prompt-input');
  const statusEl = document.getElementById('status-msg');
  let activePrefix = '';
  let workspaceUrl = DEFAULT_URL;

  function normalizeUrl(raw) {
    const clean = String(raw || '').trim().replace(/\/+$/, '');
    if (!clean) return DEFAULT_URL;
    try {
      const parsed = new URL(clean);
      const localOk = parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
      if (parsed.protocol === 'https:' || localOk) {
        return parsed.origin + parsed.pathname.replace(/\/+$/, '');
      }
    } catch (_) {}
    return DEFAULT_URL;
  }

  function updateEnvPill() {
    const isLocal = workspaceUrl.includes('127.0.0.1') || workspaceUrl.includes('localhost');
    envPill.textContent = isLocal ? 'Local' : 'Live';
  }

  function setStatus(msg) {
    statusEl.textContent = msg || '';
  }

  async function init() {
    const stored = await chrome.storage.local.get({ polyWorkspaceUrl: DEFAULT_URL });
    workspaceUrl = normalizeUrl(stored.polyWorkspaceUrl);
    urlInput.value = workspaceUrl;
    updateEnvPill();

    // Pre-fill highlighted text from the active browser tab (no background host permissions needed)
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tab && tab.id && /^https?:\/\//i.test(tab.url || '')) {
        const res = await chrome.scripting.executeScript({
          target: { tabId: tab.id },
          func: () => (window.getSelection ? window.getSelection().toString().trim() : ''),
        });
        const sel = res && res[0] && res[0].result ? String(res[0].result).slice(0, 4000) : '';
        if (sel && !promptInput.value) {
          promptInput.value = sel;
        }
      }
    } catch (_) {}
  }

  toggleBtn.addEventListener('click', () => {
    const open = drawer.classList.toggle('hidden') === false;
    toggleBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
  });

  document.querySelectorAll('[data-url]').forEach((btn) => {
    btn.addEventListener('click', () => {
      urlInput.value = btn.getAttribute('data-url') || DEFAULT_URL;
    });
  });

  document.getElementById('btn-save-url').addEventListener('click', async () => {
    const next = normalizeUrl(urlInput.value);
    workspaceUrl = next;
    urlInput.value = next;
    await chrome.storage.local.set({ polyWorkspaceUrl: next });
    updateEnvPill();
    drawer.classList.add('hidden');
    toggleBtn.setAttribute('aria-expanded', 'false');
    setStatus('Workspace URL saved.');
  });

  document.querySelectorAll('.intent-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      document.querySelectorAll('.intent-chip').forEach((c) => c.classList.remove('active'));
      chip.classList.add('active');
      activePrefix = chip.getAttribute('data-prefix') || '';
    });
  });

  document.getElementById('btn-send').addEventListener('click', () => {
    const body = promptInput.value.trim();
    const combined = (activePrefix + body).trim();
    const target = combined
      ? `${workspaceUrl}/chat?q=${encodeURIComponent(combined)}`
      : `${workspaceUrl}/chat`;
    chrome.tabs.create({ url: target });
  });

  document.getElementById('btn-open-chat').addEventListener('click', () => {
    chrome.tabs.create({ url: `${workspaceUrl}/chat` });
  });

  document.getElementById('btn-open-settings').addEventListener('click', () => {
    chrome.tabs.create({ url: `${workspaceUrl}/settings#providers-section` });
  });

  init();
})();
