/**
 * Poly AI — Settings Console Client Script
 */
(function () {
  'use strict';

  const _cfgDs = (document.getElementById('poly-settings-config-data') || {}).dataset || {};
  const _parseCfg = (raw, fb) => { try { return raw ? JSON.parse(raw) : fb; } catch (_) { return fb; } };
  window.DASHBOARD_DATA = _parseCfg(_cfgDs.stats, {});
  const PROVIDER_CATALOG = _parseCfg(_cfgDs.providerCatalog, {});
  const EXISTING_ROUTING_RULES = _parseCfg(_cfgDs.routingRules, {});
  const INSTALLED_BROWSERS = _parseCfg(_cfgDs.installedBrowsers, []);
  const ACCOUNTS_API_BASE = _cfgDs.accountsApiBase || '/api/accounts';
  const PROVIDERS_TEST_URL = _cfgDs.providersTestUrl || '/api/providers/test';
  const EXT_TOKEN_URL = _cfgDs.extTokenUrl || '/api/extension/token';
  const SETTINGS_SAVE_URL = _cfgDs.settingsSaveUrl || '/api/settings';
  const IS_ADMIN = _cfgDs.isAdmin === '1';

  let activeSettingsTab = 'providers-section';
  const SETTINGS_TABS = Array.from(document.querySelectorAll('.poly-tab-chip[data-section]')).map(el => el.dataset.section);
  if (!SETTINGS_TABS.length) SETTINGS_TABS.push('providers-section');

  function switchSettingsTab(id, opts = {}) {
    if (!SETTINGS_TABS.includes(id)) id = 'providers-section';
    activeSettingsTab = id;
    const qs = document.getElementById('global-quick-search');
    if (qs && qs.value) {
      qs.value = '';
    }
    document.querySelectorAll('.poly-tab-chip[data-section]').forEach(c => {
      const active = c.dataset.section === id;
      c.classList.toggle('active', active);
      c.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    document.querySelectorAll('.poly-tab-panel').forEach(panel => {
      const show = panel.id === id;
      panel.classList.toggle('poly-hidden', !show);
    });
    document.querySelectorAll('.settings-card').forEach(c => c.classList.remove('poly-hidden'));
    const strip = document.querySelector('.poly-providers-strip');
    if (strip) strip.classList.remove('poly-hidden');
    const emptyEl = document.getElementById('settings-filter-empty');
    if (emptyEl) emptyEl.classList.add('poly-hidden');
    if (opts.updateHash !== false && window.history && window.history.replaceState) {
      window.history.replaceState(null, '', '#' + id);
    }
    if (id === 'usage-section' && typeof window.renderPolyCharts === 'function') {
      requestAnimationFrame(() => window.renderPolyCharts());
    }
    if (opts.scrollTop) {
      const sc = document.querySelector('.workspace-scroll');
      if (sc) sc.scrollTop = 0;
    }
  }

  function filterSettingsCards(q) {
    const query = (q || '').trim().toLowerCase();
    if (!query) {
      switchSettingsTab(activeSettingsTab, { updateHash: false });
      const totalCards = document.querySelectorAll('.poly-tab-panel .settings-card').length;
      if (window.PolyUI && window.PolyUI.announceFilter) window.PolyUI.announceFilter(totalCards, totalCards, 'settings sections');
      return;
    }
    const panels = Array.from(document.querySelectorAll('.poly-tab-panel'));
    let shown = 0;
    let totalCards = 0;
    panels.forEach(panel => {
      const cards = Array.from(panel.querySelectorAll('.settings-card'));
      totalCards += cards.length;
      let panelMatches = 0;
      cards.forEach(card => {
        const ok = card.textContent.toLowerCase().includes(query);
        card.classList.toggle('poly-hidden', !ok);
        if (ok) {
          shown += 1;
          panelMatches += 1;
        }
      });
      const strip = panel.querySelector('.poly-providers-strip');
      let stripMatch = false;
      if (strip) {
        stripMatch = strip.textContent.toLowerCase().includes(query);
        strip.classList.toggle('poly-hidden', !stripMatch);
      }
      const showPanel = panelMatches > 0 || stripMatch;
      panel.classList.toggle('poly-hidden', !showPanel);
    });
    const emptyEl = document.getElementById('settings-filter-empty');
    if (emptyEl) emptyEl.classList.toggle('poly-hidden', shown > 0);
    if (window.PolyUI && window.PolyUI.announceFilter) window.PolyUI.announceFilter(shown, totalCards, 'settings sections');
  }

  const PROVIDER_PLACEHOLDERS = {
    claude: {
      name: 'e.g. Claude Personal Key',
      key: 'sk-ant-api03-... or sk-ant-sid01-...',
      baseUrl: 'Optional (leave blank for api.anthropic.com)'
    },
    gemini: {
      name: 'e.g. Google Gemini Free',
      key: 'AIzaSy... (from aistudio.google.com/apikey)',
      baseUrl: 'https://generativelanguage.googleapis.com/v1beta'
    },
    groq: {
      name: 'e.g. Groq Free Cloud',
      key: 'gsk_... (from console.groq.com/keys)',
      baseUrl: 'https://api.groq.com/openai/v1'
    },
    openai: {
      name: 'e.g. OpenAI ChatGPT',
      key: 'sk-proj-... or sk-... (from platform.openai.com)',
      baseUrl: 'https://api.openai.com/v1'
    },
    grok: {
      name: 'e.g. xAI Grok',
      key: 'xai-... (from console.x.ai)',
      baseUrl: 'https://api.x.ai/v1'
    },
    openrouter: {
      name: 'e.g. OpenRouter Free',
      key: 'sk-or-v1-... (from openrouter.ai/keys)',
      baseUrl: 'https://openrouter.ai/api/v1'
    }
  };

  function onAddProviderChange() {
    const pid = document.getElementById('acc-provider-select').value;
    const info = PROVIDER_CATALOG[pid] || {};
    const ph = PROVIDER_PLACEHOLDERS[pid] || {};
    document.getElementById('acc-model-input').value = info.default_model || '';
    const baseUrlEl = document.getElementById('acc-base-url-input');
    if (baseUrlEl) {
      baseUrlEl.value = info.base_url || '';
      baseUrlEl.placeholder = ph.baseUrl || 'https://...';
    }
    const nameEl = document.getElementById('acc-name-input');
    if (nameEl) {
      nameEl.placeholder = ph.name || `e.g. ${info.short_name || pid} Key`;
    }
    const keyEl = document.getElementById('acc-key-input');
    if (keyEl) {
      keyEl.placeholder = ph.key || 'Paste your provider API key...';
    }
    const brSection = document.getElementById('add-acc-browser-section');
    if (brSection) {
      const showBrowser = pid === 'claude';
      brSection.classList.toggle('poly-hidden', !showBrowser);
      if (showBrowser && (INSTALLED_BROWSERS || []).length > 0) renderModalBrowserProfiles();
    }
    document.getElementById('add-acc-test-result').textContent = info.strengths ? `Best for: ${info.strengths}` : '';
  }

  function resetAddAccountModalFields() {
    const nameEl = document.getElementById('acc-name-input');
    const keyEl = document.getElementById('acc-key-input');
    const resEl = document.getElementById('add-acc-test-result');
    if (nameEl) nameEl.value = '';
    if (keyEl) keyEl.value = '';
    if (resEl) resEl.textContent = '';
  }

  function openAddAccountModal() {
    resetAddAccountModalFields();
    window.PolyUI.openModal('add-account-modal');
    onAddProviderChange();
    const nameEl = document.getElementById('acc-name-input');
    if (nameEl) setTimeout(() => nameEl.focus(), 20);
  }

  function openAddAccountModalFor(pid) {
    resetAddAccountModalFields();
    const sel = document.getElementById('acc-provider-select');
    if (sel && pid) {
      sel.value = pid;
    }
    window.PolyUI.openModal('add-account-modal');
    onAddProviderChange();
    const keyEl = document.getElementById('acc-key-input');
    const nameEl = document.getElementById('acc-name-input');
    if (nameEl && !nameEl.value.trim()) {
      setTimeout(() => nameEl.focus(), 20);
    } else if (keyEl) {
      setTimeout(() => keyEl.focus(), 20);
    }
  }

  function getInstalledBrowser(bid) {
    return (INSTALLED_BROWSERS || []).find(b => b.id === bid) || (INSTALLED_BROWSERS || [])[0] || null;
  }

  function renderSettingsBrowserProfiles() {
    const sel = document.getElementById('settings-browser-select');
    const grid = document.getElementById('settings-browser-profiles-grid');
    const createBtn = document.getElementById('btn-create-chrome-profile-settings');
    if (!sel || !grid) return;
    const br = getInstalledBrowser(sel.value);
    if (!br) return;
    if (createBtn) createBtn.textContent = `+ Create & Open ${br.name} Profile`;
    grid.innerHTML = '';
    const profiles = br.profiles || [];
    if (!profiles.length) {
      const empty = document.createElement('div');
      empty.className = 'text-muted poly-text-12';
      empty.textContent = `No existing profiles detected in ${br.name}. Enter a label above to create one.`;
      grid.appendChild(empty);
      return;
    }
    profiles.forEach(cp => {
      const card = document.createElement('div');
      card.className = 'settings-chrome-card';
      const meta = document.createElement('div');
      meta.className = 'settings-chrome-meta';
      const strong = document.createElement('strong');
      strong.textContent = cp.name || cp.directory;
      const sub = document.createElement('span');
      sub.className = 'text-muted poly-text-12';
      sub.textContent = cp.email || cp.directory || '';
      meta.append(strong, sub);

      const right = document.createElement('div');
      right.className = 'poly-row-gap-8';
      const badge = document.createElement('span');
      badge.className = `badge ${cp.is_synced ? 'badge-success' : 'badge-model'}`;
      badge.textContent = cp.is_synced ? 'Synced' : 'Not Linked';
      const openBtn = document.createElement('button');
      openBtn.type = 'button';
      openBtn.className = 'btn btn-sm btn-primary btn-launch-chrome-settings';
      openBtn.textContent = 'Open';
      openBtn.addEventListener('click', () => launchChromeProfileSettings(cp.directory, openBtn, br.id));
      right.append(badge, openBtn);
      card.append(meta, right);
      grid.appendChild(card);
    });
  }

  function renderModalBrowserProfiles() {
    const sel = document.getElementById('add-acc-browser-select');
    const listEl = document.getElementById('add-acc-browser-profiles');
    const noteEl = document.getElementById('add-acc-browser-note');
    const createBtn = document.getElementById('btn-modal-create-browser-profile');
    if (!sel || !listEl) return;
    const br = getInstalledBrowser(sel.value);
    if (!br) return;
    if (createBtn) createBtn.textContent = `+ Create & Open in ${br.name}`;
    if (noteEl) {
      noteEl.textContent = br.supports_extension
        ? `Opens claude.ai in ${br.name} (supports 1-click extension auto-sync) — or paste a key below.`
        : `Opens claude.ai in ${br.name}. Sign in and paste sessionKey below to connect.`;
    }
    listEl.innerHTML = '';
    (br.profiles || []).forEach(cp => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-secondary btn-sm';
      const label = cp.email ? `${cp.name} (${cp.email})` : (cp.name || cp.directory);
      btn.textContent = `Open ${label}`;
      btn.addEventListener('click', () => launchChromeProfileSettings(cp.directory, btn, br.id));
      listEl.appendChild(btn);
    });
  }

  function closeAddAccountModal() {
    window.PolyUI.closeModal('add-account-modal');
  }

  function syncEditProviderPlaceholders() {
    const pid = document.getElementById('edit-acc-provider-select').value;
    const info = PROVIDER_CATALOG[pid] || {};
    const ph = PROVIDER_PLACEHOLDERS[pid] || {};
    const nameEl = document.getElementById('edit-acc-name-input');
    const keyEl = document.getElementById('edit-acc-key-input');
    const baseEl = document.getElementById('edit-acc-base-url-input');
    const modelEl = document.getElementById('edit-acc-model-input');
    if (nameEl) nameEl.placeholder = ph.name || `e.g. ${info.short_name || pid} Key`;
    if (keyEl) keyEl.placeholder = ph.key || 'Paste new key (leave blank to keep current)...';
    if (baseEl) baseEl.placeholder = ph.baseUrl || 'https://...';
    if (modelEl) modelEl.placeholder = info.default_model || '';
  }

  function openEditAccountModal(id, name, budget, provider, defaultModel, baseUrl) {
    document.getElementById('edit-acc-id').value = id;
    document.getElementById('edit-acc-name-input').value = name;
    document.getElementById('edit-acc-key-input').value = '';
    const budgetEl = document.getElementById('edit-acc-budget-input');
    if (budgetEl) budgetEl.value = budget || 0;
    document.getElementById('edit-acc-provider-select').value = provider || 'claude';
    document.getElementById('edit-acc-model-input').value = defaultModel || '';
    document.getElementById('edit-acc-base-url-input').value = baseUrl || '';
    syncEditProviderPlaceholders();
    window.PolyUI.openModal('edit-account-modal');
    document.getElementById('edit-acc-name-input').focus();
  }

  function closeEditAccountModal() {
    window.PolyUI.closeModal('edit-account-modal');
  }

  async function testNewAccountCredentials(btn) {
    const provider = document.getElementById('acc-provider-select').value;
    const api_key = document.getElementById('acc-key-input').value.trim();
    const model = document.getElementById('acc-model-input').value.trim();
    const base_url = document.getElementById('acc-base-url-input').value.trim();
    const statusEl = document.getElementById('add-acc-test-result');
    if (!api_key) {
      statusEl.textContent = 'Enter an API key / sessionKey first.';
      return;
    }
    btn.disabled = true;
    statusEl.textContent = 'Testing connection...';
    try {
      const res = await fetch(PROVIDERS_TEST_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider, api_key, model, base_url })
      });
      const data = await res.json();
      statusEl.textContent = (data.ok ? '✅ ' : '❌ ') + data.message;
    } catch (err) {
      statusEl.textContent = '❌ Test error: ' + err.message;
    } finally {
      btn.disabled = false;
    }
  }

  async function testExistingAccount(id, btn) {
    const orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '...';
    try {
      const res = await fetch(`${ACCOUNTS_API_BASE}/${id}/test`, { method: 'POST' });
      const data = await res.json();
      window.PolyUI.toast(data.message || 'Check finished.', data.ok ? 'success' : 'error');
    } catch (err) {
      window.PolyUI.toast('Error: ' + err.message, 'error');
    } finally {
      btn.innerHTML = orig;
      btn.disabled = false;
    }
  }

  async function testAllAccounts(btn) {
    const orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = 'Testing...';
    try {
      const res = await fetch(`${ACCOUNTS_API_BASE}/test-all`, { method: 'POST' });
      const data = await res.json();
      const results = data.results || [];
      if (!results.length) {
        window.PolyUI.toast('No active accounts configured.', 'info');
      } else {
        const passed = results.filter(r => r.ok).length;
        window.PolyUI.toast(`Agent check complete: ${passed}/${results.length} connected.`, passed === results.length ? 'success' : 'warning', 5000);
      }
    } catch (err) {
      window.PolyUI.toast('Test All failed: ' + err.message, 'error');
    } finally {
      btn.innerHTML = orig;
      btn.disabled = false;
    }
  }

  async function copyGatewayKey(btn) {
    const orig = btn.innerHTML;
    btn.disabled = true;
    try {
      const res = await fetch('/api/gateway/reveal-key', { method: 'POST' });
      const data = await res.json();
      if (res.ok && data.api_key) {
        await window.PolyUI.copyText(data.api_key, btn, 'Gateway API key copied to clipboard.');
      } else {
        window.PolyUI.toast(data.error || 'Could not retrieve gateway key.', 'error');
      }
    } catch (err) {
      window.PolyUI.toast('Failed to copy key: ' + err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  }

  async function rotateGatewayKey(btn) {
    const ok = await window.PolyUI.confirm({
      title: 'Rotate Gateway Virtual Key?',
      message: 'Existing IDE/CLI tools will lose access until updated with the new sk-gw-... key.',
      confirmText: 'Rotate Key',
      dangerous: true,
    });
    if (!ok) return;
    const orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = 'Rotating...';
    try {
      const res = await fetch('/api/gateway/rotate-key', { method: 'POST' });
      const data = await res.json();
      if (res.ok && data.success) {
        document.getElementById('gw-masked-key').textContent = data.masked_key;
        if (data.one_time_key) {
          const banner = document.getElementById('gw-one-time-key-banner');
          const valEl = document.getElementById('gw-one-time-key-val');
          if (banner && valEl) {
            valEl.textContent = data.one_time_key;
            banner.classList.remove('poly-hidden');
          }
          await window.PolyUI.copyText(data.one_time_key, null, 'New Gateway Key generated & copied.');
        } else {
          window.PolyUI.toast('Gateway key rotated.', 'success', 3000);
        }
      } else {
        window.PolyUI.toast(data.error || 'Failed to rotate key.', 'error');
      }
    } catch (err) {
      window.PolyUI.toast('Error rotating key: ' + err.message, 'error');
    } finally {
      btn.innerHTML = orig;
      btn.disabled = false;
    }
  }

  async function submitAddAccount() {
    const provider = document.getElementById('acc-provider-select').value;
    const name = document.getElementById('acc-name-input').value.trim();
    const key = document.getElementById('acc-key-input').value.trim();
    const default_model = document.getElementById('acc-model-input').value.trim();
    const base_url = document.getElementById('acc-base-url-input').value.trim();
    const accBudgetEl = document.getElementById('acc-budget-input');
    const budget = accBudgetEl ? (parseFloat(accBudgetEl.value) || 0) : 5.0;

    if (!name || !key) {
      window.PolyUI.toast('Please provide both an account name and an API key.', 'warning');
      return;
    }

    const submitBtn = document.getElementById('btn-submit-add-acc');
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await fetch(ACCOUNTS_API_BASE, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider, name, api_key: key, default_model, base_url, monthly_budget: budget })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        window.location.reload();
      } else {
        window.PolyUI.toast(data.error || 'Failed to add account', 'error');
      }
    } catch (err) {
      window.PolyUI.toast(err.message, 'error');
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  }

  async function submitEditAccount() {
    const id = document.getElementById('edit-acc-id').value;
    const provider = document.getElementById('edit-acc-provider-select').value;
    const name = document.getElementById('edit-acc-name-input').value.trim();
    const key = document.getElementById('edit-acc-key-input').value.trim();
    const default_model = document.getElementById('edit-acc-model-input').value.trim();
    const base_url = document.getElementById('edit-acc-base-url-input').value.trim();
    const editBudgetEl = document.getElementById('edit-acc-budget-input');

    if (!name) {
      window.PolyUI.toast('Profile / Account Label cannot be empty.', 'warning');
      return;
    }

    const payload = { provider, name, default_model, base_url };
    if (editBudgetEl) payload.monthly_budget = parseFloat(editBudgetEl.value) || 0;
    if (key) payload.api_key = key;

    const submitBtn = document.getElementById('btn-submit-edit-acc');
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await fetch(`${ACCOUNTS_API_BASE}/${id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      if (res.ok) {
        window.location.reload();
      } else {
        const data = await res.json().catch(() => ({}));
        window.PolyUI.toast(data.error || 'Failed to update account.', 'error');
      }
    } catch (err) {
      window.PolyUI.toast(err.message, 'error');
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  }

  async function toggleAccountActive(id, isActive, chkEl) {
    try {
      const res = await fetch(`${ACCOUNTS_API_BASE}/${id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ is_active: isActive })
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || 'Status update failed');
      }
      window.PolyUI.toast(isActive ? 'Account enabled in pool.' : 'Account paused.', 'info', 1800);
    } catch (err) {
      if (chkEl) chkEl.checked = !isActive;
      window.PolyUI.toast('Error updating status: ' + err.message, 'error');
    }
  }

  async function deleteAccount(id, name) {
    const ok = await window.PolyUI.confirm({
      title: 'Remove connected account?',
      message: `Remove "${name || 'this account'}" from your workspace pool?`,
      confirmText: 'Remove Account',
      dangerous: true,
    });
    if (!ok) return;
    try {
      const res = await fetch(`${ACCOUNTS_API_BASE}/${id}`, { method: 'DELETE' });
      if (res.ok) {
        const tbody = document.getElementById('accounts-table-body');
        const row = tbody ? tbody.querySelector(`tr[data-id="${CSS.escape(id)}"]`) : null;
        if (row) row.remove();
        if (tbody && !tbody.querySelector('tr[data-id]')) {
          tbody.innerHTML = '<tr><td colspan="8" class="text-center text-muted poly-p-24">No AI accounts connected yet. Add Gemini, Groq, OpenRouter, Grok, ChatGPT, or sync Chrome profiles.</td></tr>';
        }
        window.PolyUI.toast('Account removed.', 'success', 2200);
      } else {
        const data = await res.json().catch(() => ({}));
        window.PolyUI.toast(data.error || 'Failed to remove account.', 'error');
      }
    } catch (err) {
      window.PolyUI.toast('Error: ' + err.message, 'error');
    }
  }

  let settingsDirty = false;
  function markSettingsDirty() {
    settingsDirty = true;
    const btn = document.getElementById('btn-save-all-settings');
    if (btn && !btn.dataset.dirty) {
      btn.dataset.dirty = '1';
      btn.textContent = 'Save changes *';
    }
  }

  function moveChainItem(btn, direction) {
    const item = btn.closest('.chain-item');
    if (direction === -1 && item.previousElementSibling) {
      item.parentNode.insertBefore(item, item.previousElementSibling);
      markSettingsDirty();
    } else if (direction === 1 && item.nextElementSibling) {
      item.parentNode.insertBefore(item.nextElementSibling, item);
      markSettingsDirty();
    }
    updateChainNumbers();
  }

  function updateChainNumbers() {
    document.querySelectorAll('.chain-item').forEach((item, index) => {
      item.querySelector('.chain-order-num').textContent = index + 1;
    });
  }

  async function saveAllSettings() {
    const budgetInputEl = document.getElementById('monthly-budget-input');
    const monthlyBudget = budgetInputEl ? (parseFloat(budgetInputEl.value) || 0) : 0;
    const cachingEl = document.getElementById('prompt-caching-toggle');
    const optimizerEl = document.getElementById('prompt-optimizer-toggle');
    const promptCaching = cachingEl ? !!cachingEl.checked : true;
    const promptOptimizer = optimizerEl ? !!optimizerEl.checked : true;
    const chainItems = document.querySelectorAll('.chain-item');
    const fallbackChain = Array.from(chainItems).map(el => el.getAttribute('data-id'));

    const updatedRules = Object.assign({}, EXISTING_ROUTING_RULES);
    document.querySelectorAll('.routing-rule-select').forEach(sel => {
      const cat = sel.getAttribute('data-category');
      const chosen = sel.value;
      const oldList = Array.isArray(updatedRules[cat]) ? updatedRules[cat] : Object.keys(PROVIDER_CATALOG);
      updatedRules[cat] = [chosen].concat(oldList.filter(p => p !== chosen));
    });

    const tableRows = document.querySelectorAll('#pricing-table tbody tr');
    const modelPricing = [];
    tableRows.forEach(tr => {
      modelPricing.push({
        id: tr.getAttribute('data-id'),
        name: tr.querySelector('.m-name').value,
        cost_per_m_input: parseFloat(tr.querySelector('.m-in').value) || 0,
        cost_per_m_output: parseFloat(tr.querySelector('.m-out').value) || 0,
        cost_per_m_cache_write: parseFloat(tr.querySelector('.m-cw').value) || 0,
        cost_per_m_cache_read: parseFloat(tr.querySelector('.m-cr').value) || 0
      });
    });

    try {
      const payload = {
        prompt_caching_enabled: promptCaching,
        prompt_optimizer_enabled: promptOptimizer,
        routing_rules: updatedRules,
      };
      if (IS_ADMIN) {
        const pinInput = document.getElementById('app-pin-input');
        const clearPinEl = document.getElementById('clear-app-pin-toggle');
        payload.monthly_budget = monthlyBudget;
        payload.fallback_chain = fallbackChain;
        payload.model_pricing = modelPricing;
        if (clearPinEl && clearPinEl.checked) {
          payload.clear_app_pin = true;
        } else if (pinInput && pinInput.value.trim()) {
          payload.app_access_pin = pinInput.value.trim();
        }
      }

      const res = await fetch(SETTINGS_SAVE_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });

      const data = await res.json();
      if (res.ok) {
        settingsDirty = false;
        window.PolyUI.toast('Settings saved successfully!', 'success', 2000);
        setTimeout(() => window.location.reload(), 650);
      } else {
        window.PolyUI.toast(data.error || 'Unknown error saving settings', 'error');
      }
    } catch (err) {
      window.PolyUI.toast('Error saving settings: ' + err.message, 'error');
    }
  }

  async function launchChromeProfileSettings(profileDir, btn, browserId = '') {
    const sel = document.getElementById('settings-browser-select');
    const chosenBrowser = browserId || (sel ? sel.value : 'chrome') || 'chrome';
    const orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = 'Opening...';
    try {
      const res = await fetch('/api/chrome/launch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ browser: chosenBrowser, profile_directory: profileDir })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        btn.innerHTML = '✓ Opened';
        window.PolyUI.toast((data.message || 'Browser profile launched.') + ' Syncing session...', 'success', 3500);
        setTimeout(() => { window.location.reload(); }, 4500);
      } else {
        window.PolyUI.toast(data.error || 'Could not launch browser profile', 'error');
        btn.innerHTML = orig;
        btn.disabled = false;
      }
    } catch (err) {
      window.PolyUI.toast('Error: ' + err.message, 'error');
      btn.innerHTML = orig;
      btn.disabled = false;
    }
  }

  async function createNewChromeProfileSettings(btn, customBrowserId = '', customNameInputId = 'new-chrome-profile-name') {
    const sel = document.getElementById('settings-browser-select');
    const chosenBrowser = customBrowserId || (sel ? sel.value : 'chrome') || 'chrome';
    const nameInput = document.getElementById(customNameInputId);
    const name = nameInput ? nameInput.value.trim() : '';
    const orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = 'Creating...';
    try {
      const res = await fetch('/api/chrome/profiles/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ browser: chosenBrowser, name })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        window.PolyUI.toast((data.message || 'Profile created') + ' Sign into claude.ai & sync.', 'success', 4500);
        setTimeout(() => window.location.reload(), 1200);
      } else {
        window.PolyUI.toast(data.error || 'Could not create browser profile', 'error');
        btn.innerHTML = orig;
        btn.disabled = false;
      }
    } catch (err) {
      window.PolyUI.toast('Error: ' + err.message, 'error');
      btn.innerHTML = orig;
      btn.disabled = false;
    }
  }

  async function issueGatewayClientKey(btn) {
    const labelEl = document.getElementById('gw-client-label');
    const limitEl = document.getElementById('gw-client-limit');
    const label = (labelEl && labelEl.value.trim()) || 'Workspace Tool';
    const daily_limit = parseFloat((limitEl && limitEl.value) || '0') || 0;
    const orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = 'Issuing...';
    try {
      const res = await fetch('/api/gateway/clients', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ label, daily_limit })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to issue scoped key');
      const client = data.client || {};
      const banner = document.getElementById('gw-one-time-key-banner');
      const valEl = document.getElementById('gw-one-time-key-val');
      if (banner && valEl && client.one_time_key) {
        valEl.textContent = client.one_time_key;
        banner.classList.remove('poly-hidden');
      }
      if (labelEl) labelEl.value = '';
      const listEl = document.getElementById('gw-clients-list');
      if (listEl && client.id) {
        const emptyHint = listEl.querySelector('.text-muted:only-child');
        if (emptyHint) emptyHint.remove();
        const row = document.createElement('div');
        row.className = 'gateway-detail-item poly-row-between-wrap';
        row.id = `gw-client-row-${client.id}`;
        const left = document.createElement('div');
        left.className = 'poly-row-gap-10-wrap';
        const strong = document.createElement('strong');
        strong.textContent = client.label || label;
        const code = document.createElement('code');
        code.textContent = client.key_preview || '';
        const cap = document.createElement('span');
        cap.className = 'text-muted poly-text-12';
        cap.textContent = 'Unlimited';
        left.append(strong, code, cap);
        const right = document.createElement('div');
        right.className = 'poly-row-gap-10-wrap';
        const lbl = document.createElement('label');
        lbl.className = 'poly-check-label-sm';
        const chk = document.createElement('input');
        chk.type = 'checkbox';
        chk.checked = true;
        chk.addEventListener('change', () => toggleGatewayClientKey(client.id, chk.checked));
        const spn = document.createElement('span');
        spn.textContent = 'Active';
        lbl.append(chk, spn);
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn btn-sm btn-secondary';
        delBtn.textContent = 'Revoke';
        delBtn.addEventListener('click', () => deleteGatewayClientKey(client.id));
        right.append(lbl, delBtn);
        row.append(left, right);
        listEl.prepend(row);
      }
    } catch (err) {
      window.PolyUI.toast('Error issuing scoped key: ' + err.message, 'error');
    } finally {
      btn.innerHTML = orig;
      btn.disabled = false;
    }
  }

  function copyOneTimeClientKey(btn) {
    const valEl = document.getElementById('gw-one-time-key-val');
    if (!valEl) return;
    window.PolyUI.copyText(valEl.textContent, btn, 'Key copied to clipboard.');
  }

  async function toggleGatewayClientKey(clientId, isActive) {
    try {
      const res = await fetch(`/api/gateway/clients/${encodeURIComponent(clientId)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ is_active: !!isActive })
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || 'Toggle failed');
      }
    } catch (err) {
      window.PolyUI.toast('Error updating client key: ' + err.message, 'error');
      window.location.reload();
    }
  }

  async function deleteGatewayClientKey(clientId) {
    const ok = await window.PolyUI.confirm({
      title: 'Revoke scoped gateway key?',
      message: 'Any tool or IDE using this scoped key will lose access immediately.',
      confirmText: 'Revoke Key',
      dangerous: true,
    });
    if (!ok) return;
    try {
      const res = await fetch(`/api/gateway/clients/${encodeURIComponent(clientId)}`, { method: 'DELETE' });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || 'Revoke failed');
      }
      const row = document.getElementById(`gw-client-row-${clientId}`);
      if (row) row.remove();
      const listEl = document.getElementById('gw-clients-list');
      if (listEl && !listEl.querySelector('.gateway-detail-item')) {
        listEl.innerHTML = '<div class="text-muted poly-text-12">No scoped client keys issued yet.</div>';
      }
      window.PolyUI.toast('Scoped key revoked.', 'success', 2400);
    } catch (err) {
      window.PolyUI.toast('Error revoking client key: ' + err.message, 'error');
    }
  }

  async function createDatabaseBackupBtn(btn) {
    const orig = btn.innerHTML;
    const statusEl = document.getElementById('workspace-import-status');
    btn.disabled = true;
    btn.innerHTML = 'Backing up...';
    try {
      const res = await fetch('/api/database/backup', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Backup failed');
      if (statusEl) statusEl.textContent = '✓ Encrypted AEAD snapshot created: ' + (data.backup_file || 'ok');
      window.PolyUI.toast('Encrypted database snapshot saved.', 'success', 2600);
    } catch (err) {
      window.PolyUI.toast('Backup error: ' + err.message, 'error');
    } finally {
      btn.innerHTML = orig;
      btn.disabled = false;
    }
  }

  async function handleWorkspaceImportFile(inputEl) {
    const file = inputEl.files && inputEl.files[0];
    if (!file) return;
    const statusEl = document.getElementById('workspace-import-status');
    try {
      const text = await file.text();
      const bundle = JSON.parse(text);
      const preRes = await fetch('/api/workspace/import', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ bundle, apply: false })
      });
      const preview = await preRes.json();
      if (!preRes.ok) throw new Error(preview.error || 'Invalid workspace bundle');
      const ok = await window.PolyUI.confirm({
        title: 'Merge workspace bundle?',
        message: `Dry-Run: +${preview.added_projects} projects, +${preview.added_prompts} templates, +${preview.added_conversations} chats, +${preview.added_messages} messages. Existing items are never overwritten.`,
        confirmText: 'Merge Import',
        dangerous: false,
      });
      if (!ok) {
        if (statusEl) statusEl.textContent = 'Import cancelled.';
        return;
      }
      const appRes = await fetch('/api/workspace/import', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ bundle, apply: true })
      });
      const result = await appRes.json();
      if (!appRes.ok) throw new Error(result.error || 'Import failed');
      if (statusEl) {
        statusEl.textContent = `✓ Imported ${result.added_projects} projects, ${result.added_prompts} prompts, ${result.added_conversations} chats, ${result.added_messages} messages.`;
      }
      window.PolyUI.toast('Workspace bundle imported.', 'success', 3200);
    } catch (err) {
      window.PolyUI.toast('Import error: ' + err.message, 'error');
    } finally {
      inputEl.value = '';
    }
  }

  async function pairExtensionAutomatically(btn) {
    const orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = 'Pairing...';
    try {
      const res = await fetch(EXT_TOKEN_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rotate: false })
      });
      const data = await res.json();
      if (!res.ok || !data.token) throw new Error(data.error || 'Could not retrieve pairing token');
      const prevEl = document.getElementById('ext-pairing-preview');
      if (prevEl && data.masked) prevEl.textContent = data.masked;

      if (document.documentElement.dataset.polyExtBridge !== '1') {
        await window.PolyUI.copyText(data.token, null, 'Extension bridge not detected on this tab — token copied to clipboard instead.');
        return;
      }

      const appUrl = window.location.origin + (window.POLY_BASE || '');
      const reqId = `pair_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      const result = await new Promise((resolve) => {
        let done = false;
        const timer = setTimeout(() => {
          if (done) return;
          done = true;
          window.removeEventListener('message', onMsg);
          resolve({ ok: false, timedOut: true, message: 'Extension did not respond.' });
        }, 4000);
        const onMsg = (ev) => {
          if (ev.source !== window || ev.origin !== window.location.origin) return;
          const m = ev.data;
          if (!m || m.source !== 'poly-extension' || m.type !== 'POLY_PAIR_RESULT' || m.requestId !== reqId) return;
          if (done) return;
          done = true;
          clearTimeout(timer);
          window.removeEventListener('message', onMsg);
          resolve(m);
        };
        window.addEventListener('message', onMsg);
        window.postMessage(
          {
            source: 'poly-web',
            type: 'POLY_PAIR_EXTENSION',
            requestId: reqId,
            token: data.token,
            appUrl: appUrl,
            label: ''
          },
          window.location.origin
        );
      });

      if (result.ok) {
        btn.innerHTML = 'Paired ✓';
        window.PolyUI.toast(result.message || 'Chrome Extension paired & synced automatically!', 'success', 3200);
        setTimeout(() => { btn.innerHTML = orig; }, 2400);
      } else if (result.timedOut) {
        await window.PolyUI.copyText(data.token, null, 'Extension timed out — pairing token copied so you can paste it in the popup.');
        btn.innerHTML = orig;
      } else {
        window.PolyUI.toast(result.message || 'Extension pairing failed.', 'error');
        btn.innerHTML = orig;
      }
    } catch (err) {
      window.PolyUI.toast('Extension pairing error: ' + err.message, 'error');
      btn.innerHTML = orig;
    } finally {
      btn.disabled = false;
    }
  }

  async function manageExtensionPairingToken(rotate, btn) {
    const orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = rotate ? 'Rotating...' : 'Loading...';
    try {
      const res = await fetch(EXT_TOKEN_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rotate: !!rotate })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Request failed');
      const prevEl = document.getElementById('ext-pairing-preview');
      if (prevEl && data.masked) prevEl.textContent = data.masked;
      if (data.token) {
        await window.PolyUI.copyText(data.token, btn, rotate ? 'Extension token rotated & copied.' : 'Extension token copied.');
      } else {
        btn.innerHTML = orig;
      }
    } catch (err) {
      window.PolyUI.toast('Extension token error: ' + err.message, 'error');
      btn.innerHTML = orig;
    } finally {
      btn.disabled = false;
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    const qs = document.getElementById('global-quick-search');
    if (qs) qs.addEventListener('input', () => filterSettingsCards(qs.value));
    const bind = (id, fn) => { const el = document.getElementById(id); if (el) el.addEventListener('click', () => fn(el)); };
    bind('btn-test-all-agents', testAllAccounts);
    bind('btn-save-all-settings', () => saveAllSettings());
    bind('btn-open-add-account', () => openAddAccountModal());
    bind('btn-create-chrome-profile-settings', createNewChromeProfileSettings);
    bind('gw-copy-key-btn', copyGatewayKey);
    bind('gw-rotate-key-btn', rotateGatewayKey);
    bind('btn-issue-gw-client', issueGatewayClientKey);
    bind('btn-copy-one-time-gw', copyOneTimeClientKey);
    bind('btn-pair-ext-providers', pairExtensionAutomatically);
    bind('btn-pair-ext-security', pairExtensionAutomatically);
    bind('btn-copy-ext-token', (el) => manageExtensionPairingToken(false, el));
    bind('btn-copy-ext-token-providers', (el) => manageExtensionPairingToken(false, el));
    bind('btn-copy-ext-token-modal', (el) => manageExtensionPairingToken(false, el));
    bind('btn-rotate-ext-token', (el) => manageExtensionPairingToken(true, el));
    bind('btn-logout-all-sessions', async (btn) => {
      const ok = await window.PolyUI.confirm({
        title: 'Sign out all other sessions?',
        message: 'Revokes all other logged-in browsers/devices immediately while keeping your current session active.',
        confirmText: 'Sign Out Others',
        dangerous: false,
      });
      if (!ok) return;
      btn.disabled = true;
      try {
        const res = await fetch('/api/auth/logout-all', { method: 'POST' });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || 'Failed to revoke sessions');
        window.PolyUI.toast('All other sessions have been signed out.', 'success', 2600);
      } catch (err) {
        window.PolyUI.toast('Error: ' + err.message, 'error');
      } finally {
        btn.disabled = false;
      }
    });
    bind('btn-snapshot-backup', createDatabaseBackupBtn);
    bind('btn-change-account-password', async (btn) => {
      const curEl = document.getElementById('cur-account-password');
      const newEl = document.getElementById('new-account-password');
      const confEl = document.getElementById('confirm-account-password');
      const statusEl = document.getElementById('change-password-status');
      const new_password = newEl ? newEl.value : '';
      const confirm_password = confEl ? confEl.value : '';
      const current_password = curEl ? curEl.value : '';
      if (!new_password || new_password.length < 10) {
        if (statusEl) statusEl.textContent = 'Use at least 10 characters.';
        window.PolyUI.toast('New password must be at least 10 characters.', 'warning');
        return;
      }
      if (new_password !== confirm_password) {
        if (statusEl) statusEl.textContent = 'Passwords do not match.';
        window.PolyUI.toast('Passwords do not match.', 'warning');
        return;
      }
      btn.disabled = true;
      try {
        const res = await fetch('/api/auth/change-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ current_password, new_password, confirm_password }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || 'Password update failed');
        if (curEl) curEl.value = '';
        if (newEl) newEl.value = '';
        if (confEl) confEl.value = '';
        if (statusEl) statusEl.textContent = data.message || 'Password updated.';
        window.PolyUI.toast(data.message || 'Password updated.', 'success', 3000);
      } catch (err) {
        if (statusEl) statusEl.textContent = err.message;
        window.PolyUI.toast('Password error: ' + err.message, 'error');
      } finally {
        btn.disabled = false;
      }
    });
    document.querySelectorAll('.chk-toggle-db-user').forEach(chk => chk.addEventListener('change', async () => {
      const uid = chk.dataset.userId;
      const email = chk.dataset.email || 'user';
      try {
        const res = await fetch(`/api/admin/users/${encodeURIComponent(uid)}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ is_active: chk.checked }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || 'Failed to update user');
        window.PolyUI.toast(chk.checked ? `Activated ${email}` : `Suspended ${email}`, 'info', 2200);
      } catch (err) {
        chk.checked = !chk.checked;
        window.PolyUI.toast(err.message, 'error');
      }
    }));
    document.querySelectorAll('.btn-reset-db-user-pw').forEach(b => b.addEventListener('click', async () => {
      const uid = b.dataset.userId;
      const email = b.dataset.email || 'user';
      const newPw = await window.PolyUI.promptInput({
        title: `Reset Password (${email})`,
        message: 'Enter a temporary strong password (10+ characters with upper/lower/digit/symbol):',
        placeholder: 'New strong password...',
        confirmText: 'Set Password',
      });
      if (!newPw) return;
      b.disabled = true;
      try {
        const res = await fetch(`/api/admin/users/${encodeURIComponent(uid)}/reset-password`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ new_password: newPw }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || 'Reset failed');
        window.PolyUI.toast(data.message || 'Password reset.', 'success', 2800);
      } catch (err) {
        window.PolyUI.toast(err.message, 'error');
      } finally {
        b.disabled = false;
      }
    }));
    bind('btn-test-new-acc', testNewAccountCredentials);
    bind('btn-submit-add-acc', () => submitAddAccount());
    bind('btn-submit-edit-acc', () => submitEditAccount());

    const accProvSel = document.getElementById('acc-provider-select');
    if (accProvSel) accProvSel.addEventListener('change', onAddProviderChange);
    const editProvSel = document.getElementById('edit-acc-provider-select');
    if (editProvSel) editProvSel.addEventListener('change', syncEditProviderPlaceholders);
    const settingsBrowserSel = document.getElementById('settings-browser-select');
    if (settingsBrowserSel) {
      settingsBrowserSel.addEventListener('change', renderSettingsBrowserProfiles);
      renderSettingsBrowserProfiles();
    }
    const modalBrowserSel = document.getElementById('add-acc-browser-select');
    if (modalBrowserSel) modalBrowserSel.addEventListener('change', renderModalBrowserProfiles);
    bind('btn-modal-create-browser-profile', (el) => {
      const mSel = document.getElementById('add-acc-browser-select');
      createNewChromeProfileSettings(el, mSel ? mSel.value : 'chrome', 'acc-name-input');
    });
    const impFile = document.getElementById('workspace-import-file');
    if (impFile) impFile.addEventListener('change', () => handleWorkspaceImportFile(impFile));

    const tabChips = Array.from(document.querySelectorAll('.poly-tab-chip[data-section]'));
    tabChips.forEach((c, idx) => {
      c.addEventListener('click', () => switchSettingsTab(c.dataset.section, { scrollTop: true }));
      c.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          const next = tabChips[(idx + (e.key === 'ArrowRight' ? 1 : -1) + tabChips.length) % tabChips.length];
          next.focus();
          switchSettingsTab(next.dataset.section);
        } else if (e.key === 'Home') {
          e.preventDefault();
          tabChips[0].focus();
          switchSettingsTab(tabChips[0].dataset.section);
        } else if (e.key === 'End') {
          e.preventDefault();
          tabChips[tabChips.length - 1].focus();
          switchSettingsTab(tabChips[tabChips.length - 1].dataset.section);
        }
      });
    });
    const topUsageBtn = document.getElementById('btn-topbar-usage-tab');
    if (topUsageBtn) {
      topUsageBtn.addEventListener('click', (e) => {
        e.preventDefault();
        switchSettingsTab('usage-section', { scrollTop: true });
      });
    }
    const initHash = (window.location.hash || '').replace(/^#/, '');
    switchSettingsTab(SETTINGS_TABS.includes(initHash) ? initHash : 'providers-section', { updateHash: false });
    window.addEventListener('hashchange', () => {
      const h = (window.location.hash || '').replace(/^#/, '');
      if (SETTINGS_TABS.includes(h)) switchSettingsTab(h, { updateHash: false });
    });
    document.querySelectorAll('.btn-config-provider').forEach(b => b.addEventListener('click', () => openAddAccountModalFor(b.dataset.provider)));
    document.querySelectorAll('.chk-toggle-account').forEach(chk => chk.addEventListener('change', () => toggleAccountActive(chk.dataset.id, chk.checked, chk)));
    document.querySelectorAll('.btn-test-account').forEach(b => b.addEventListener('click', () => testExistingAccount(b.dataset.id, b)));
    document.querySelectorAll('.btn-edit-account').forEach(b => b.addEventListener('click', () => openEditAccountModal(b.dataset.id, b.dataset.name, parseFloat(b.dataset.budget || '5'), b.dataset.provider, b.dataset.model, b.dataset.baseurl)));
    document.querySelectorAll('.btn-delete-account').forEach(b => b.addEventListener('click', () => deleteAccount(b.dataset.id, b.dataset.name)));
    document.querySelectorAll('.btn-launch-chrome-settings').forEach(b => b.addEventListener('click', () => launchChromeProfileSettings(b.dataset.dir, b, b.dataset.browser || '')));
    document.querySelectorAll('.chk-toggle-gw-client').forEach(chk => chk.addEventListener('change', () => toggleGatewayClientKey(chk.dataset.id, chk.checked)));
    document.querySelectorAll('.btn-delete-gw-client').forEach(b => b.addEventListener('click', () => deleteGatewayClientKey(b.dataset.id)));
    document.querySelectorAll('.btn-move-chain').forEach(b => b.addEventListener('click', () => moveChainItem(b, parseInt(b.dataset.dir, 10))));

    const clearPinEl = document.getElementById('clear-app-pin-toggle');
    const pinInputEl = document.getElementById('app-pin-input');
    if (clearPinEl && pinInputEl) {
      clearPinEl.addEventListener('change', () => {
        pinInputEl.disabled = clearPinEl.checked;
        if (clearPinEl.checked) pinInputEl.value = '';
        markSettingsDirty();
      });
    }
    ['#app-pin-input', '#monthly-budget-input', '#prompt-caching-toggle', '#prompt-optimizer-toggle'].forEach(sel => {
      const el = document.querySelector(sel);
      if (el) el.addEventListener('input', markSettingsDirty);
      if (el && el.type === 'checkbox') el.addEventListener('change', markSettingsDirty);
    });
    document.querySelectorAll('.routing-rule-select, #pricing-table input').forEach(el => {
      el.addEventListener('change', markSettingsDirty);
    });
    window.addEventListener('beforeunload', (e) => {
      if (settingsDirty) {
        e.preventDefault();
        e.returnValue = '';
      }
    });
  });
})();
