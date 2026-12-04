'use strict';

const DEFAULT_WORKSPACE_URL = 'https://www.amankumarx1.xyz/poly';

function normalizeWorkspaceUrl(raw) {
  const trimmed = String(raw || '').trim().replace(/\/+$/, '');
  if (!trimmed) return DEFAULT_WORKSPACE_URL;
  try {
    const parsed = new URL(trimmed);
    const isLocalHttp = parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
    if (parsed.protocol === 'https:' || isLocalHttp) {
      return parsed.origin + parsed.pathname.replace(/\/+$/, '');
    }
  } catch (_) {}
  return DEFAULT_WORKSPACE_URL;
}

async function getWorkspaceUrl() {
  const data = await chrome.storage.local.get({ polyWorkspaceUrl: DEFAULT_WORKSPACE_URL });
  return normalizeWorkspaceUrl(data.polyWorkspaceUrl);
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'poly-ask-selection',
      title: 'Ask Poly about "%s"',
      contexts: ['selection'],
    });
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== 'poly-ask-selection') return;
  const baseUrl = await getWorkspaceUrl();
  const selected = String(info.selectionText || '').trim().slice(0, 4000);
  const target = selected
    ? `${baseUrl}/chat?q=${encodeURIComponent(selected)}`
    : `${baseUrl}/chat`;
  chrome.tabs.create({ url: target });
});
