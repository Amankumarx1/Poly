/**
 * Poly - Chrome Profile Bridge Service Worker
 * Automatically syncs Claude.ai session keys to the local Flask app in the background:
 * - On Chrome startup
 * - On extension install / update
 * - Whenever the sessionKey cookie changes or refreshes
 * - Periodically every 15 minutes
 */

async function syncSessionKey() {
  try {
    const cookie = await chrome.cookies.get({
      url: 'https://claude.ai',
      name: 'sessionKey',
    });

    if (!cookie || !cookie.value) {
      return;
    }

    const sessionKey = cookie.value;
    const allCookies = await chrome.cookies.getAll({ domain: 'claude.ai' });
    const cfCookies = {};
    for (const c of allCookies || []) {
      if (c && c.name && c.value && (c.name === 'cf_clearance' || c.name.startsWith('__cf') || c.name.startsWith('cf_'))) {
        cfCookies[c.name] = c.value;
      }
    }

    // Load or detect profile label, org_uuid & pairing secret
    const stored = await chrome.storage.local.get(['profile_name', 'org_uuid', 'ext_pairing_token']);
    const pairingToken = stored && stored.ext_pairing_token ? String(stored.ext_pairing_token).trim() : '';
    if (!pairingToken) {
      return;
    }
    let profileName = stored ? stored.profile_name : null;
    let orgUuid = stored ? stored.org_uuid : '';

    if (!profileName || !profileName.includes('@') || !orgUuid) {
      try {
        const orgRes = await fetch('https://claude.ai/api/organizations', { credentials: 'include' });
        if (orgRes.ok) {
          const orgs = await orgRes.json();
          if (orgs && orgs.length > 0) {
            if (orgs[0].uuid) {
              orgUuid = orgs[0].uuid;
              await chrome.storage.local.set({ org_uuid: orgUuid });
            }
            if (orgs[0].name && (!profileName || !profileName.includes('@'))) {
              profileName = orgs[0].name.replace(/'s Organization/i, '').trim();
              await chrome.storage.local.set({ profile_name: profileName });
            }
          }
        }
      } catch (e) {}
    }

    if (!profileName) {
      profileName = 'Chrome Profile';
    }

    // Register to local Flask server (automatically encrypts & shares with Custom Gateway)
    await fetch('http://localhost:5000/api/extension/register', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Poly-Ext-Token': pairingToken,
      },
      body: JSON.stringify({
        name: profileName,
        session_key: sessionKey,
        cf_cookies: cfCookies,
        org_uuid: orgUuid || '',
        monthly_budget: 5.0,
        source: 'auto',
      }),
    });

    console.log(`[Poly] Auto-synced session for ${profileName}`);
  } catch (err) {
    // Local server might not be running yet, silent ignore
  }
}

// 1. Sync on Chrome Startup
chrome.runtime.onStartup.addListener(() => {
  syncSessionKey();
});

// 2. Sync on Install / Update
chrome.runtime.onInstalled.addListener(() => {
  syncSessionKey();
});

// 3. Sync whenever session cookie changes or refreshes
chrome.cookies.onChanged.addListener((changeInfo) => {
  if (changeInfo.cookie.domain.includes('claude.ai') && changeInfo.cookie.name === 'sessionKey') {
    if (!changeInfo.removed) {
      syncSessionKey();
    }
  }
});

// 4. Sync when a claude.ai tab finishes loading (instant sync after 1-click Chrome launch)
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' && tab && tab.url && tab.url.startsWith('https://claude.ai')) {
    syncSessionKey();
  }
});

// 5. Periodic background sync every 15 minutes
chrome.alarms.create('claude_session_sync', { periodInMinutes: 15 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'claude_session_sync') {
    syncSessionKey();
  }
});

// Run once immediately when background worker starts
syncSessionKey();
