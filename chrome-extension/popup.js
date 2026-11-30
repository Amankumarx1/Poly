/**
 * Poly - Chrome Profile Bridge Popup Controller
 */

(function () {
  'use strict';

  const elements = {
    appStatus: document.getElementById('app-status'),
    claudeStatus: document.getElementById('claude-status'),
    profileName: document.getElementById('profile-name'),
    pairingToken: document.getElementById('pairing-token'),
    btnSync: document.getElementById('btn-sync'),
    resultMsg: document.getElementById('result-msg'),
  };

  let detectedSessionKey = null;
  let detectedOrgUuid = '';

  async function collectCloudflareCookies() {
    const cfCookies = {};
    try {
      const allCookies = await chrome.cookies.getAll({ domain: 'claude.ai' });
      for (const c of allCookies || []) {
        if (c && c.name && c.value && (c.name === 'cf_clearance' || c.name.startsWith('__cf') || c.name.startsWith('cf_'))) {
          cfCookies[c.name] = c.value;
        }
      }
    } catch (e) {}
    return cfCookies;
  }

  async function checkLocalApp() {
    try {
      const res = await fetch('http://localhost:5000/health', { method: 'GET' });
      if (res.ok) {
        elements.appStatus.textContent = 'Connected (Port 5000)';
        elements.appStatus.className = 'badge badge-ok';
        return true;
      }
    } catch (err) {}

    elements.appStatus.textContent = 'Not Running (Port 5000)';
    elements.appStatus.className = 'badge badge-error';
    return false;
  }

  async function checkClaudeLogin() {
    try {
      const cookie = await chrome.cookies.get({
        url: 'https://claude.ai',
        name: 'sessionKey',
      });

      if (cookie && cookie.value) {
        detectedSessionKey = cookie.value;
        elements.claudeStatus.textContent = 'Logged In';
        elements.claudeStatus.className = 'badge badge-ok';

        // Try detecting account email from organizations
        try {
          const orgRes = await fetch('https://claude.ai/api/organizations', { credentials: 'include' });
          if (orgRes.ok) {
            const orgs = await orgRes.json();
            if (orgs && orgs.length > 0) {
              if (orgs[0].uuid) {
                detectedOrgUuid = orgs[0].uuid;
                await chrome.storage.local.set({ org_uuid: detectedOrgUuid });
              }
              if (orgs[0].name) {
                const detectedName = orgs[0].name.replace(/'s Organization/i, '').trim();
                if (detectedName && !elements.profileName.value.includes('@')) {
                  elements.profileName.value = detectedName;
                  await chrome.storage.local.set({ profile_name: detectedName });
                }
              }
            }
          }
        } catch (e) {}

        return true;
      }
    } catch (err) {}

    elements.claudeStatus.textContent = 'Not Logged In to claude.ai';
    elements.claudeStatus.className = 'badge badge-warn';
    return false;
  }

  async function init() {
    // Load stored profile label & pairing token
    const stored = await chrome.storage.local.get(['profile_name', 'ext_pairing_token']);
    if (stored && stored.profile_name) {
      elements.profileName.value = stored.profile_name;
    } else {
      elements.profileName.value = 'Chrome Profile ' + Math.floor(Math.random() * 4 + 1);
    }
    if (elements.pairingToken && stored && stored.ext_pairing_token) {
      elements.pairingToken.value = stored.ext_pairing_token;
    }

    await Promise.all([checkLocalApp(), checkClaudeLogin()]);

    elements.btnSync.addEventListener('click', handleSync);
  }

  async function handleSync() {
    const name = elements.profileName.value.trim() || 'Chrome Profile';
    const pairingToken = elements.pairingToken ? elements.pairingToken.value.trim() : '';
    if (!pairingToken) {
      showResult('Paste your Extension Pairing Token from Poly Settings first.', false);
      return;
    }
    await chrome.storage.local.set({ profile_name: name, ext_pairing_token: pairingToken });

    elements.btnSync.disabled = true;
    elements.btnSync.innerHTML = '<span>⏳ Connecting...</span>';
    hideResult();

    // Verify session
    const hasCookie = await checkClaudeLogin();
    if (!hasCookie || !detectedSessionKey) {
      showResult('Please open https://claude.ai and log in first.', false);
      elements.btnSync.disabled = false;
      elements.btnSync.innerHTML = '<span>🔗 Sync Profile to Chat App</span>';
      return;
    }

    try {
      const cfCookies = await collectCloudflareCookies();
      const res = await fetch('http://localhost:5000/api/extension/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Poly-Ext-Token': pairingToken,
        },
        body: JSON.stringify({
          name: name,
          session_key: detectedSessionKey,
          cf_cookies: cfCookies,
          org_uuid: detectedOrgUuid || '',
          monthly_budget: 5.0,
          source: 'manual',
        }),
      });

      const data = await res.json();
      if (res.ok && data.success) {
        const linkedName = data.name || name;
        elements.profileName.value = linkedName;
        await chrome.storage.local.set({ profile_name: linkedName });
        showResult(`✓ "${linkedName}" successfully linked to Poly!`, true);
      } else {
        showResult('Failed to register: ' + (data.error || 'Unknown error'), false);
      }
    } catch (err) {
      showResult('Cannot reach Poly App. Run "python app.py" first.', false);
    } finally {
      elements.btnSync.disabled = false;
      elements.btnSync.innerHTML = '<span>🔗 Sync Profile to Chat App</span>';
    }
  }

  function showResult(text, isSuccess) {
    elements.resultMsg.style.display = 'block';
    elements.resultMsg.textContent = text;
    elements.resultMsg.className = isSuccess
      ? 'result-msg result-success'
      : 'result-msg result-error';
  }

  function hideResult() {
    elements.resultMsg.style.display = 'none';
  }

  document.addEventListener('DOMContentLoaded', init);
})();
