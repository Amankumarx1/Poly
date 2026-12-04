/**
 * Poly AI Workspace - Main Frontend Controller
 * Hand-written Vanilla JavaScript with SSE streaming, Marked.js, Highlight.js,
 * file/PDF upload staging, multi-account pooling (4 Chrome profiles), and budget guardrails.
 */

(function () {
  'use strict';

  window.__polyChatHandlesSidebar = true;

  // DOM Elements
  const elements = {
    sidebar: document.getElementById('sidebar'),
    sidebarToggle: document.getElementById('sidebar-toggle'),
    convList: document.getElementById('conversation-list'),
    convSearch: document.getElementById('conv-search') || document.getElementById('global-quick-search'),
    btnNewChat: document.getElementById('btn-new-chat'),
    chatTitle: document.getElementById('current-chat-title'),
    accountSelect: document.getElementById('chat-account-select'),
    effortSelect: document.getElementById('chat-effort-select'),
    optimizeToggle: document.getElementById('chat-optimize-toggle'),
    compareToggle: document.getElementById('chat-compare-toggle'),
    compareModelSelect: document.getElementById('chat-compare-model-select'),
    modelSelect: document.getElementById('chat-model-select'),
    messagesContainer: document.getElementById('messages-container'),
    emptyState: document.getElementById('empty-state'),
    chatTextarea: document.getElementById('chat-textarea'),
    btnSend: document.getElementById('btn-send'),
    btnStop: document.getElementById('btn-stop'),
    btnAttach: document.getElementById('btn-attach'),
    fileInput: document.getElementById('file-upload-input'),
    attachmentsTray: document.getElementById('attachments-tray'),
    streamNoticeBanner: document.getElementById('stream-notice-banner'),
    streamNoticeText: document.getElementById('stream-notice-text'),
    btnToggleSystemPrompt: document.getElementById('btn-toggle-system-prompt'),
    systemPromptDrawer: document.getElementById('system-prompt-drawer'),
    btnCloseSystemPrompt: document.getElementById('btn-close-system-prompt'),
    systemPromptInput: document.getElementById('system-prompt-input'),
    btnSaveSystemPrompt: document.getElementById('btn-save-system-prompt'),
    systemPromptIndicator: document.getElementById('system-prompt-indicator'),
    renameModal: document.getElementById('rename-modal'),
    renameInput: document.getElementById('rename-input'),
    renameConvId: document.getElementById('rename-conv-id'),
  };

  // State Management
  const state = {
    conversationId: window.APP_CONFIG.activeConvId || null,
    selectedModel: window.APP_CONFIG.defaultModel || 'auto',
    selectedEffort: window.APP_CONFIG.defaultEffort || 'medium',
    optimizePrompt: window.APP_CONFIG.defaultOptimize !== undefined ? Boolean(window.APP_CONFIG.defaultOptimize) : true,
    compareMode: false,
    selectedAccount: elements.accountSelect ? elements.accountSelect.value : 'auto',
    isStreaming: false,
    abortController: null,
    stagedAttachments: [],
  };

  // ==========================================
  // Markdown & Syntax Highlighting Setup
  // ==========================================

  marked.setOptions({
    gfm: true,
    breaks: true,
    highlight: function (code, lang) {
      if (lang && hljs.getLanguage(lang)) {
        try {
          return hljs.highlight(code, { language: lang }).value;
        } catch (err) { }
      }
      return hljs.highlightAuto(code).value;
    },
  });

  if (typeof DOMPurify !== 'undefined' && typeof DOMPurify.addHook === 'function') {
    DOMPurify.addHook('afterSanitizeAttributes', function (node) {
      if (node.tagName === 'A') {
        const href = (node.getAttribute('href') || '').trim();
        if (!/^(https?:|mailto:|#)/i.test(href)) {
          node.removeAttribute('href');
        } else if (/^https?:/i.test(href)) {
          node.setAttribute('target', '_blank');
          node.setAttribute('rel', 'noopener noreferrer');
        }
      }
    });
  }

  function renderMarkdown(rawText) {
    if (!rawText) return '';
    const dirtyHtml = marked.parse(rawText);
    return DOMPurify.sanitize(dirtyHtml, {
      FORBID_TAGS: ['style', 'iframe', 'object', 'embed', 'form', 'input', 'textarea', 'button', 'svg', 'math', 'meta', 'link', 'base', 'template', 'script'],
      FORBID_ATTR: ['style'],
      ALLOW_DATA_ATTR: false,
      SANITIZE_NAMED_PROPS: true,
    });
  }

  function enhanceCodeBlocks(container) {
    const codeBlocks = container.querySelectorAll('pre code');
    codeBlocks.forEach((block) => {
      const pre = block.parentElement;
      if (pre.parentElement.classList.contains('code-block-wrapper')) {
        return;
      }

      const wrapper = document.createElement('div');
      wrapper.className = 'code-block-wrapper';

      const header = document.createElement('div');
      header.className = 'code-header';

      let lang = 'code';
      block.classList.forEach((cls) => {
        if (cls.startsWith('language-')) {
          lang = cls.replace('language-', '');
        }
      });
      header.innerHTML = `
        <span class="code-header-left">
          <span class="term-dots" aria-hidden="true"><i></i><i></i><i></i></span>
          <span class="code-lang">${escapeHtml(lang)}</span>
        </span>
        <button type="button" class="code-copy-btn">
          📋 Copy
        </button>
      `;

      pre.parentNode.insertBefore(wrapper, pre);
      wrapper.appendChild(header);
      wrapper.appendChild(pre);
    });
  }

  window.copyCodeFromBlock = function (btn) {
    const wrapper = btn.closest('.code-block-wrapper');
    const codeEl = wrapper && wrapper.querySelector('pre code');
    if (codeEl && window.PolyUI && window.PolyUI.copyText) {
      window.PolyUI.copyText(codeEl.innerText, btn);
    }
  };

  window.copyMessageText = function (btn) {
    const bubble = btn.closest('.message-bubble');
    const textEl = bubble && bubble.querySelector('.message-text');
    if (textEl && window.PolyUI && window.PolyUI.copyText) {
      const raw = textEl.getAttribute('data-raw') || textEl.innerText;
      window.PolyUI.copyText(raw, btn);
    }
  };

  // ==========================================
  // Initialization & Event Listeners
  // ==========================================

  const SLASH_PRESETS = {
    '/code': 'usecase:coding',
    '/reasoning': 'usecase:reasoning',
    '/web': 'usecase:browsing',
    '/search': 'usecase:browsing',
    '/qa': 'usecase:qa',
    '/docs': 'usecase:docs',
    '/social': 'usecase:social',
    '/auto': 'auto',
  };

  function applyLeadingSlashCommand(rawText, clearInputPrefix = false) {
    const m = (rawText || '').match(/^(\/[a-z]+)(?:\s+(.*))?$/is);
    if (!m) return rawText;
    const cmd = m[1].toLowerCase();
    const target = SLASH_PRESETS[cmd];
    if (!target) return rawText;

    state.selectedModel = target;
    if (elements.modelSelect) {
      elements.modelSelect.value = target;
    }
    const remainder = m[2] || '';
    if (clearInputPrefix && elements.chatTextarea) {
      elements.chatTextarea.value = remainder;
    }
    return remainder;
  }

  function groupLoadedCompareMessages() {
    if (!elements.messagesContainer) return;
    const rows = Array.from(elements.messagesContainer.querySelectorAll('.message-assistant[data-compare-group]'));
    const byGroup = new Map();
    rows.forEach((row) => {
      const gid = row.getAttribute('data-compare-group');
      if (!gid) return;
      if (!byGroup.has(gid)) byGroup.set(gid, []);
      byGroup.get(gid).push(row);
    });
    byGroup.forEach((groupRows) => {
      if (groupRows.length < 2 || groupRows[0].parentElement.classList.contains('compare-grid')) return;
      const grid = document.createElement('div');
      grid.className = 'compare-grid';
      groupRows[0].parentNode.insertBefore(grid, groupRows[0]);
      groupRows.forEach((r) => grid.appendChild(r));
    });
  }

  function init() {
    document.querySelectorAll('.message-assistant .message-text').forEach((el) => {
      const raw = el.getAttribute('data-raw') || el.textContent;
      el.innerHTML = renderMarkdown(raw);
      enhanceCodeBlocks(el);
    });
    groupLoadedCompareMessages();

    scrollToBottom();

    const draftKey = `poly_draft_${state.conversationId || 'new'}`;
    try {
      const savedDraft = localStorage.getItem(draftKey);
      if (savedDraft && !elements.chatTextarea.value) {
        elements.chatTextarea.value = savedDraft;
      }
    } catch (_) {}
    if (elements.chatTextarea.value) {
      autoResizeTextarea();
    }

    elements.chatTextarea.addEventListener('input', () => {
      autoResizeTextarea();
      syncSendButtonState();
      try {
        const val = elements.chatTextarea.value;
        if (val) localStorage.setItem(draftKey, val);
        else localStorage.removeItem(draftKey);
      } catch (_) {}
    });
    elements.chatTextarea.addEventListener('keydown', handleTextareaKeydown);
    syncSendButtonState();

    elements.btnSend.addEventListener('click', handleSendMessage);
    elements.btnStop.addEventListener('click', handleStopGeneration);

    elements.btnAttach.addEventListener('click', () => elements.fileInput.click());
    elements.fileInput.addEventListener('change', handleFileSelected);

    elements.btnNewChat.addEventListener('click', () => {
      const hasRenderedMsgs = Boolean(elements.messagesContainer && elements.messagesContainer.querySelector('.message-row'));
      if (!state.conversationId && !hasRenderedMsgs) {
        elements.chatTextarea.focus();
        scrollToBottom();
        return;
      }
      window.location.href = window.polyUrl ? window.polyUrl('/chat?new=1') : '/chat?new=1';
    });

    if (elements.accountSelect) {
      elements.accountSelect.addEventListener('change', (e) => {
        state.selectedAccount = e.target.value;
      });
    }

    if (elements.effortSelect) {
      if (state.selectedEffort) {
        elements.effortSelect.value = state.selectedEffort;
      } else if (elements.effortSelect.value) {
        state.selectedEffort = elements.effortSelect.value;
      }
      elements.effortSelect.addEventListener('change', (e) => {
        state.selectedEffort = e.target.value;
        if (state.conversationId) {
          fetch(`/api/conversations/${state.conversationId}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ effort: state.selectedEffort }),
          });
        }
      });
    }

    const projectSelect = document.getElementById('chat-project-select');
    if (projectSelect) {
      projectSelect.addEventListener('change', (e) => {
        const nextPid = e.target.value || '';
        if (window.APP_CONFIG) window.APP_CONFIG.projectId = nextPid;
        if (state.conversationId) {
          fetch(`/api/conversations/${state.conversationId}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ project_id: nextPid }),
          });
        }
      });
    }

    elements.modelSelect.addEventListener('change', (e) => {
      state.selectedModel = e.target.value;
      if (state.conversationId) {
        fetch(`/api/conversations/${state.conversationId}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ model: state.selectedModel }),
        });
      }
    });

    if (elements.optimizeToggle) {
      elements.optimizeToggle.checked = state.optimizePrompt;
      elements.optimizeToggle.addEventListener('change', (e) => {
        state.optimizePrompt = e.target.checked;
        if (state.conversationId) {
          fetch(`/api/conversations/${state.conversationId}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ optimize_prompt: state.optimizePrompt }),
          });
        }
      });
    }

    const headerCompareBtn = document.getElementById('btn-header-compare');
    const syncCompareUI = (enabled) => {
      state.compareMode = !!enabled;
      if (elements.compareModelSelect) {
        elements.compareModelSelect.classList.toggle('poly-hidden', !state.compareMode);
        elements.compareModelSelect.style.display = state.compareMode ? 'inline-block' : 'none';
      }
      if (headerCompareBtn) {
        headerCompareBtn.setAttribute('aria-pressed', state.compareMode ? 'true' : 'false');
        headerCompareBtn.classList.toggle('active', state.compareMode);
        const span = headerCompareBtn.querySelector('.btn-text');
        const label = state.compareMode ? '✓ Compare ON' : 'Compare';
        if (span) span.textContent = label;
        else headerCompareBtn.textContent = label;
      }
    };

    if (elements.compareToggle) {
      const startCompare = new URLSearchParams(window.location.search).get('compare') === '1';
      elements.compareToggle.checked = startCompare;
      syncCompareUI(startCompare);
      elements.compareToggle.addEventListener('change', (e) => {
        syncCompareUI(e.target.checked);
      });
    }

    // Ensure model selector UI reflects the active conversation or default Sonnet model
    if (elements.modelSelect) {
      if (state.selectedModel) {
        elements.modelSelect.value = state.selectedModel;
      } else if (elements.modelSelect.value) {
        state.selectedModel = elements.modelSelect.value;
      }
    }

    if (elements.convSearch) {
      elements.convSearch.addEventListener('input', debounce(filterConversations, 250));
    }

    elements.btnToggleSystemPrompt.addEventListener('click', () => {
      const isHidden = elements.systemPromptDrawer.classList.contains('poly-hidden') || elements.systemPromptDrawer.style.display === 'none';
      elements.systemPromptDrawer.classList.toggle('poly-hidden', !isHidden);
      elements.systemPromptDrawer.style.display = isHidden ? 'block' : 'none';
      elements.btnToggleSystemPrompt.setAttribute('aria-expanded', isHidden ? 'true' : 'false');
      if (isHidden && elements.systemPromptInput) elements.systemPromptInput.focus();
    });
    elements.btnCloseSystemPrompt.addEventListener('click', () => {
      elements.systemPromptDrawer.classList.add('poly-hidden');
      elements.systemPromptDrawer.style.display = 'none';
      elements.btnToggleSystemPrompt.setAttribute('aria-expanded', 'false');
      elements.btnToggleSystemPrompt.focus();
    });
    elements.btnSaveSystemPrompt.addEventListener('click', handleSaveSystemPrompt);
    if (elements.renameInput) {
      elements.renameInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          window.saveConversationRename();
        }
      });
    }

    const scrollBtn = document.getElementById('btn-scroll-bottom');
    if (elements.messagesContainer && scrollBtn) {
      const updateScrollBtn = () => {
        const mc = elements.messagesContainer;
        const distFromBottom = mc.scrollHeight - mc.scrollTop - mc.clientHeight;
        const farUp = distFromBottom > 180;
        scrollBtn.classList.toggle('poly-hidden', !farUp);
        if (!farUp) {
          scrollBtn.classList.remove('has-unread');
          scrollBtn.textContent = '↓ Jump to latest';
        }
      };
      elements.messagesContainer.addEventListener('scroll', updateScrollBtn, { passive: true });
      scrollBtn.addEventListener('click', () => {
        elements.messagesContainer.scrollTo({ top: elements.messagesContainer.scrollHeight, behavior: 'smooth' });
        scrollBtn.classList.remove('has-unread');
        scrollBtn.textContent = '↓ Jump to latest';
      });
      updateScrollBtn();
    }

    initChromeLauncherMenu();
    window.addEventListener('message', (ev) => {
      if (ev.source === window && ev.origin === window.location.origin && ev.data && ev.data.source === 'poly-extension' && ev.data.type === 'POLY_BRIDGE_READY') {
        document.documentElement.dataset.polyExtBridge = '1';
      }
    });
    if (document.documentElement.dataset.polyExtBridge !== '1') {
      window.postMessage({ source: 'poly-web', type: 'POLY_PING_BRIDGE' }, window.location.origin);
    }
    document.addEventListener('poly-account-synced', () => {
      refreshAccountDropdown();
    });
    document.addEventListener('poly-settings-modal-closed', () => {
      refreshAccountDropdown();
    });
    window.addEventListener('focus', () => {
      if (!state.isStreaming) refreshAccountDropdown();
    });
  }

  // ==========================================
  // 1-Click Local Chrome Profile Launcher
  // ==========================================

  function initChromeLauncherMenu() {
    const btn = document.getElementById('btn-chrome-launcher');
    const menu = document.getElementById('chrome-launcher-menu');
    if (!btn || !menu) return;

    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const isVisible = getComputedStyle(menu).display !== 'none';
      menu.style.display = isVisible ? 'none' : 'block';
      btn.setAttribute('aria-expanded', isVisible ? 'false' : 'true');
    });

    document.addEventListener('click', (e) => {
      if (!menu.contains(e.target) && e.target !== btn && !btn.contains(e.target)) {
        menu.style.display = 'none';
        btn.setAttribute('aria-expanded', 'false');
      }
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && getComputedStyle(menu).display !== 'none') {
        menu.style.display = 'none';
        btn.setAttribute('aria-expanded', 'false');
        btn.focus();
      }
    });
  }

  async function refreshAccountDropdown() {
    if (!elements.accountSelect) return;
    try {
      const url = elements.accountSelect.dataset.accountsUrl || '/api/accounts';
      const res = await fetch(url);
      if (!res.ok) return;
      const data = await res.json();
      const accounts = data.accounts || [];
      const currentVal = elements.accountSelect.value;

      elements.accountSelect.innerHTML = '<option value="auto">✦ Auto-Pool (Smart)</option>';
      let activeCount = 0;
      accounts.forEach((acc) => {
        if (acc.is_active) {
          activeCount += 1;
          const opt = document.createElement('option');
          opt.value = acc.id;
          const provTag = (acc.provider || 'claude').toUpperCase();
          const exhSuffix = acc.is_exhausted ? ` [⏳ ${acc.exhausted_remaining || 'Exhausted'}]` : '';
          const tokText = Number(acc.window_total_tokens || 0).toLocaleString();
          const refSuffix = acc.window_refresh_text && acc.window_refresh_text !== 'Ready' ? ` · ↻ ${acc.window_refresh_text}` : '';
          opt.textContent = `[${provTag}] ${acc.name} (5h: ${tokText} tok${refSuffix})${exhSuffix}`;
          elements.accountSelect.appendChild(opt);
        }
      });

      const chatMetaEl = document.querySelector('.poly-chat-meta-line');
      if (chatMetaEl) {
        chatMetaEl.textContent = chatMetaEl.textContent.replace(/^\d+\s+active\b/, `${activeCount} active`);
      }
      const emptyStatusEl = document.querySelector('.empty-status-line');
      if (emptyStatusEl) {
        const noun = activeCount === 1 ? 'account' : 'accounts';
        emptyStatusEl.textContent = emptyStatusEl.textContent.replace(/^\d+\s+active\s+accounts?\b/, `${activeCount} active ${noun}`);
      }

      if (currentVal && Array.from(elements.accountSelect.options).some((o) => o.value === currentVal)) {
        elements.accountSelect.value = currentVal;
      }
    } catch (err) { }
  }

  function renderChromeLauncherList(profiles) {
    const listEl = document.getElementById('chrome-launcher-list');
    if (!listEl || !Array.isArray(profiles)) return;
    listEl.innerHTML = profiles
      .map((cp) => {
        const badge = cp.is_synced
          ? '<span class="badge badge-success">Linked</span>'
          : '<span class="badge badge-model">Open &rarr;</span>';
        const emailHtml = cp.email ? `<span class="chrome-profile-email">${escapeHtml(cp.email)}</span>` : '';
        return `
          <button type="button" class="chrome-profile-item btn-launch-chrome" data-dir="${escapeHtml(cp.directory)}">
            <div class="chrome-profile-info">
              <span class="chrome-profile-name">${escapeHtml(cp.name)}</span>
              ${emailHtml}
            </div>
            <span class="chrome-profile-action">${badge}</span>
          </button>
        `;
      })
      .join('');
    if (window.APP_CONFIG) {
      window.APP_CONFIG.chromeProfiles = profiles;
    }
  }

  window.promptCreateChromeProfile = async function (btnEl) {
    const chosenName = await (window.PolyUI
      ? window.PolyUI.promptInput({
          title: 'Create Chrome Profile',
          message: 'Enter a label for the new Chrome profile (leave blank for automatic):',
          placeholder: 'e.g. Claude Work Profile',
          confirmText: 'Create & Open',
        })
      : Promise.resolve(''));
    if (chosenName === null) return;

    const origText = btnEl ? btnEl.innerHTML : '';
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.innerHTML = '⏳ Creating...';
    }
    try {
      const res = await fetch('/api/chrome/profiles/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: chosenName.trim() }),
      });
      const data = await res.json();
      if (res.ok && data.success) {
        if (data.profiles) renderChromeLauncherList(data.profiles);
        showNoticeBanner(data.message || 'New Chrome profile created & opened.');
        [3000, 7000].forEach((delay) => setTimeout(refreshAccountDropdown, delay));
      } else {
        if (window.PolyUI) window.PolyUI.toast(data.error || 'Failed to create Chrome profile', 'error');
      }
    } catch (err) {
      if (window.PolyUI) window.PolyUI.toast(err.message, 'error');
    } finally {
      if (btnEl) {
        btnEl.disabled = false;
        btnEl.innerHTML = origText;
      }
    }
  };

  window.launchChromeProfile = async function (profileDir, btnElement) {
    const origHtml = btnElement ? btnElement.innerHTML : '';
    if (btnElement) {
      btnElement.disabled = true;
      btnElement.innerHTML = '⏳ Opening...';
    }

    try {
      const browserId = (btnElement && btnElement.dataset && btnElement.dataset.browser) || 'chrome';
      const res = await fetch('/api/chrome/launch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ browser: browserId, profile_directory: profileDir }),
      });
      const data = await res.json();

      if (res.ok && data.success) {
        showNoticeBanner(data.message + ' Syncing extension in background...');
        if (btnElement) {
          btnElement.innerHTML = '✓ Opened! Syncing...';
        }
        // Poll account pool briefly so newly synced profile appears automatically
        [2000, 4500, 7500].forEach((delay) => {
          setTimeout(refreshAccountDropdown, delay);
        });
        setTimeout(() => {
          if (btnElement) {
            btnElement.innerHTML = origHtml;
            btnElement.disabled = false;
          }
          const menu = document.getElementById('chrome-launcher-menu');
          if (menu) menu.style.display = 'none';
        }, 2500);
      } else {
        showNoticeBanner(data.error || 'Could not launch Chrome profile.');
        if (btnElement) {
          btnElement.innerHTML = origHtml;
          btnElement.disabled = false;
        }
      }
    } catch (err) {
      showNoticeBanner('Error launching Chrome: ' + err.message);
      if (btnElement) {
        btnElement.innerHTML = origHtml;
        btnElement.disabled = false;
      }
    }
  };

  function autoResizeTextarea() {
    const el = elements.chatTextarea;
    const spaceShortcut = el.value.match(/^(\/[a-z]+)\s$/i);
    if (spaceShortcut && SLASH_PRESETS[spaceShortcut[1].toLowerCase()]) {
      applyLeadingSlashCommand(el.value, true);
      showNoticeBanner(`Switched routing preset via ${spaceShortcut[1].toLowerCase()}`);
      setTimeout(hideNoticeBanner, 1800);
    }
    el.style.height = 'auto';
    const newHeight = Math.min(el.scrollHeight, 180);
    el.style.height = newHeight + 'px';
    el.style.overflowY = el.scrollHeight > 180 ? 'auto' : 'hidden';
  }

  function handleTextareaKeydown(e) {
    if (e.isComposing) return;
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSendMessage();
    } else if (e.key === 'Escape' && state.isStreaming) {
      e.preventDefault();
      handleStopGeneration();
    }
  }

  function syncSendButtonState() {
    if (!elements.btnSend) return;
    const hasText = Boolean(elements.chatTextarea && elements.chatTextarea.value.trim());
    const hasFiles = state.stagedAttachments.length > 0;
    elements.btnSend.disabled = state.isStreaming || (!hasText && !hasFiles);
  }

  window.setPromptAndFocus = function (promptText) {
    elements.chatTextarea.value = promptText;
    autoResizeTextarea();
    syncSendButtonState();
    elements.chatTextarea.focus();
  };

  window.selectUseCaseAndPrompt = function (modeValue, promptText) {
    if (elements.modelSelect && Array.from(elements.modelSelect.options).some((o) => o.value === modeValue)) {
      elements.modelSelect.value = modeValue;
      state.selectedModel = modeValue;
      if (state.conversationId) {
        fetch(`/api/conversations/${state.conversationId}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ model: modeValue }),
        });
      }
    }
    window.setPromptAndFocus(promptText);
  };

  // ==========================================
  // Attachments
  // ==========================================

  async function handleFileSelected(e) {
    const files = Array.from(e.target.files);
    if (!files.length) return;

    for (const file of files) {
      const formData = new FormData();
      formData.append('file', file);

      try {
        const res = await fetch('/api/upload', {
          method: 'POST',
          body: formData,
        });
        const data = await res.json();
        if (res.ok && data.attachment) {
          state.stagedAttachments.push(data.attachment);
          renderStagedAttachments();
        } else {
          if (window.PolyUI) window.PolyUI.toast('Upload failed: ' + (data.error || 'Unknown error'), 'error');
        }
      } catch (err) {
        if (window.PolyUI) window.PolyUI.toast('Upload error: ' + err.message, 'error');
      }
    }
    elements.fileInput.value = '';
  }

  function renderStagedAttachments() {
    if (!state.stagedAttachments.length) {
      elements.attachmentsTray.classList.add('poly-hidden');
      elements.attachmentsTray.style.display = 'none';
      elements.attachmentsTray.innerHTML = '';
      syncSendButtonState();
      return;
    }

    elements.attachmentsTray.classList.remove('poly-hidden');
    elements.attachmentsTray.style.display = 'flex';
    elements.attachmentsTray.innerHTML = state.stagedAttachments
      .map(
        (att, idx) => `
        <div class="attachment-staged" data-index="${idx}">
          <span>${att.type === 'document' ? '📄' : '🖼️'}</span>
          <span>${escapeHtml(att.name)}</span>
          <button type="button" class="attachment-staged-remove" data-idx="${idx}" aria-label="Remove attachment ${escapeHtml(att.name)}">&times;</button>
        </div>
      `
      )
      .join('');
    syncSendButtonState();
  }

  window.removeStagedAttachment = function (idx) {
    state.stagedAttachments.splice(idx, 1);
    renderStagedAttachments();
  };

  // ==========================================
  // Chat Message Sending & Streaming
  // ==========================================

  async function streamEndpointIntoBubble(endpoint, payload, assistantBubble, options = {}) {
    if (assistantBubble) {
      assistantBubble._startedAt = performance.now();
    }
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: state.abortController ? state.abortController.signal : undefined,
      body: JSON.stringify(payload),
    });

    if (!response.ok) {
      throw new Error(await extractErrorMessage(response));
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';
    let accumulatedResponse = '';
    let sawTerminalEvent = false;
    let extensionFallbackEvent = null;

    const processLine = (line) => {
      if (!line.startsWith('data: ')) return;
      const rawJson = line.slice(6).trim();
      if (!rawJson) return;
      try {
        const event = JSON.parse(rawJson);
        if (event.type === 'done' || event.type === 'error') {
          sawTerminalEvent = true;
        }
        if (event.type === 'extension_claude_fallback') {
          extensionFallbackEvent = event;
          return;
        }
        handleStreamEvent(
          event,
          assistantBubble,
          (newChunk) => {
            accumulatedResponse += newChunk;
            updateAssistantBubbleText(assistantBubble, accumulatedResponse);
          },
          options
        );
      } catch (err) { }
    };

    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop();
        for (const line of lines) {
          processLine(line);
        }
      }
      if (buffer && buffer.trim()) {
        processLine(buffer.trim());
      }
      if (extensionFallbackEvent) {
        const relayed = await relayClaudeViaExtensionBridge(
          extensionFallbackEvent,
          assistantBubble,
          (newChunk) => {
            accumulatedResponse += newChunk;
            updateAssistantBubbleText(assistantBubble, accumulatedResponse);
          },
          options
        );
        if (relayed) {
          sawTerminalEvent = true;
        }
      }
    } catch (err) {
      if (err && err.name === 'AbortError' && assistantBubble) {
        flushAssistantBubbleText(assistantBubble);
        const tsEl = assistantBubble.querySelector('.message-timestamp');
        if (tsEl && tsEl.textContent === 'Streaming...') tsEl.textContent = 'Stopped';
        if (!accumulatedResponse) {
          const textEl = assistantBubble.querySelector('.message-text');
          if (textEl) textEl.textContent = 'Generation stopped.';
        } else {
          enhanceCodeBlocks(assistantBubble);
          const actionsEl = assistantBubble.querySelector('.message-actions');
          if (actionsEl) {
            actionsEl.classList.remove('poly-hidden');
            actionsEl.style.display = 'flex';
          }
        }
      }
      throw err;
    }

    if (!sawTerminalEvent && assistantBubble) {
      flushAssistantBubbleText(assistantBubble);
      if (!accumulatedResponse) {
        showErrorInAssistantBubble(assistantBubble, 'Connection closed before a response was received.');
      } else {
        enhanceCodeBlocks(assistantBubble);
        const actionsEl = assistantBubble.querySelector('.message-actions');
        if (actionsEl) {
          actionsEl.classList.remove('poly-hidden');
          actionsEl.style.display = 'flex';
        }
        const tsEl = assistantBubble.querySelector('.message-timestamp');
        if (tsEl && tsEl.textContent === 'Streaming...') tsEl.textContent = 'Just now';
      }
    }
  }

  async function handleSendMessage() {
    let text = applyLeadingSlashCommand(elements.chatTextarea.value.trim(), false).trim();
    const attachments = [...state.stagedAttachments];

    if (!text && !attachments.length) return;
    if (state.isStreaming) return;

    elements.chatTextarea.value = '';
    elements.chatTextarea.style.height = 'auto';
    try { localStorage.removeItem(`poly_draft_${state.conversationId || 'new'}`); } catch (_) {}
    state.stagedAttachments = [];
    renderStagedAttachments();

    if (elements.emptyState) {
      elements.emptyState.style.display = 'none';
    }

    const userRow = appendUserMessageToDOM(text, attachments);
    setStreamingState(true);
    state.abortController = new AbortController();

    const currentAcc = elements.accountSelect ? elements.accountSelect.value : state.selectedAccount;
    const sysPrompt = elements.systemPromptInput.value.trim();

    if (state.compareMode && elements.compareModelSelect) {
      try {
        const initRes = await fetch('/api/chat/compare/init', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            conversation_id: state.conversationId,
            project_id: (window.APP_CONFIG && window.APP_CONFIG.projectId) || '',
            message: text,
            attachments: attachments,
            model: state.selectedModel,
            effort: state.selectedEffort,
            optimize_prompt: state.optimizePrompt,
            system_prompt: sysPrompt,
          }),
        });
        if (!initRes.ok) {
          throw new Error(await extractErrorMessage(initRes));
        }
        const initData = await initRes.json();
        if (!state.conversationId && initData.conversation_id) {
          state.conversationId = initData.conversation_id;
          const nextChatUrl = window.polyUrl ? window.polyUrl(`/chat?c=${state.conversationId}`) : `/chat?c=${state.conversationId}`;
          history.pushState(null, '', nextChatUrl);
          refreshSidebarConversations();
        }
        if (initData.user_message_id && userRow) {
          userRow.id = `msg-${initData.user_message_id}`;
          userRow.setAttribute('data-id', initData.user_message_id);
        }

        const compareGrid = document.createElement('div');
        compareGrid.className = 'compare-grid';
        elements.messagesContainer.appendChild(compareGrid);

        const modelA = state.selectedModel;
        const modelB = elements.compareModelSelect.value;
        const cmpGroupId = initData.compare_group_id || '';
        const sharedOptOverride = initData.optimized_prompt !== undefined ? initData.optimized_prompt : null;
        const bubbleA = createAssistantMessageBubble(modelA, compareGrid, cmpGroupId);
        const bubbleB = createAssistantMessageBubble(modelB, compareGrid, cmpGroupId);

        const runBranch = async (modelId, bubble) => {
          try {
            await streamEndpointIntoBubble(
              '/api/chat/stream',
              {
                conversation_id: state.conversationId,
                project_id: (window.APP_CONFIG && window.APP_CONFIG.projectId) || '',
                existing_user_message_id: initData.user_message_id,
                compare_group_id: cmpGroupId,
                optimized_prompt_override: sharedOptOverride,
                message: text,
                attachments: attachments,
                model: modelId,
                effort: state.selectedEffort,
                optimize_prompt: state.optimizePrompt,
                account_id: currentAcc,
                system_prompt: sysPrompt,
              },
              bubble,
              { keepStreamingFlag: true }
            );
          } catch (err) {
            if (err.name === 'AbortError') {
              showNoticeBanner('Generation stopped by user.');
            } else {
              showErrorInAssistantBubble(bubble, err.message);
            }
          }
        };

        await Promise.all([runBranch(modelA, bubbleA), runBranch(modelB, bubbleB)]);
      } catch (err) {
        showNoticeBanner(err.message);
      } finally {
        setStreamingState(false);
        hideNoticeBanner();
      }
      return;
    }

    const assistantBubble = createAssistantMessageBubble();
    try {
      await streamEndpointIntoBubble(
        '/api/chat/stream',
        {
          conversation_id: state.conversationId,
          project_id: (window.APP_CONFIG && window.APP_CONFIG.projectId) || '',
          message: text,
          attachments: attachments,
          model: state.selectedModel,
          effort: state.selectedEffort,
          optimize_prompt: state.optimizePrompt,
          account_id: currentAcc,
          system_prompt: sysPrompt,
        },
        assistantBubble,
        { userRow }
      );
    } catch (err) {
      if (err.name === 'AbortError') {
        showNoticeBanner('Generation stopped by user.');
        setTimeout(hideNoticeBanner, 2500);
      } else {
        showErrorInAssistantBubble(assistantBubble, err.message);
      }
    } finally {
      setStreamingState(false);
      hideNoticeBanner();
    }
  }

  function handleStreamEvent(event, bubble, onChunk, options = {}) {
    switch (event.type) {
      case 'init':
        if (options.userRow && event.user_message_id) {
          options.userRow.id = `msg-${event.user_message_id}`;
          options.userRow.setAttribute('data-id', event.user_message_id);
        }
        if (!state.conversationId && event.conversation_id) {
          state.conversationId = event.conversation_id;
          const nextChatUrl = window.polyUrl ? window.polyUrl(`/chat?c=${event.conversation_id}`) : `/chat?c=${event.conversation_id}`;
          history.pushState(null, '', nextChatUrl);
          refreshSidebarConversations();
        }
        break;

      case 'route_info': {
        const headerEl = bubble.querySelector('.message-meta-header');
        if (event.reason && headerEl) {
          let routeBadge = bubble.querySelector('.badge-route');
          if (!routeBadge) {
            routeBadge = document.createElement('span');
            routeBadge.className = 'badge badge-route';
            headerEl.appendChild(routeBadge);
          }
          routeBadge.textContent = `🎯 ${event.category === 'manual' ? 'Manual' : 'Routed: ' + event.category}`;
          routeBadge.title = event.reason;
        }
        if (event.was_optimized && event.optimized_prompt) {
          const msgBubble = bubble.querySelector('.message-bubble');
          const textDiv = bubble.querySelector('.message-text');
          if (msgBubble && textDiv && !bubble.querySelector('.optimized-prompt-details')) {
            const det = document.createElement('details');
            det.className = 'optimized-prompt-details';
            det.innerHTML = `<summary>✨ Prompt optimized &amp; routed — ${escapeHtml(event.reason || '')}</summary><div class="optimized-prompt-body">${escapeHtml(event.optimized_prompt)}</div>`;
            msgBubble.insertBefore(det, textDiv);
          }
        }
        break;
      }

      case 'model_start': {
        const ann = document.getElementById('chat-live-announcer');
        if (ann) ann.textContent = `Poly (${(event.provider || 'AI')}) started generating a response.`;
        const header = bubble.querySelector('.message-meta-header');
        const prov = (event.provider || 'claude').toLowerCase();
        const catalog = (window.APP_CONFIG && window.APP_CONFIG.providerCatalog) || {};
        const provShort = (catalog[prov] && catalog[prov].short_name) || prov.toUpperCase();

        const senderEl = bubble.querySelector('.message-sender');
        if (senderEl) senderEl.textContent = `Poly · ${provShort}`;

        let provBadge = bubble.querySelector('.badge-provider');
        if (!provBadge) {
          provBadge = document.createElement('span');
          header.insertBefore(provBadge, bubble.querySelector('.badge-account') || bubble.querySelector('.badge-model') || null);
        }
        provBadge.className = `badge badge-provider provider-${prov}`;
        provBadge.textContent = provShort;

        // Update Account Badge
        if (event.account_name) {
          let accBadge = bubble.querySelector('.badge-account');
          if (!accBadge) {
            accBadge = document.createElement('span');
            accBadge.className = 'badge badge-account';
            header.insertBefore(accBadge, bubble.querySelector('.badge-model') || null);
          }
          accBadge.textContent = event.account_name;
        }

        // Update Model Badge
        const modelBadge = bubble.querySelector('.badge-model');
        if (modelBadge) {
          modelBadge.textContent = event.model;
        }

        // Update Effort Badge
        const effortVal = event.effort || state.selectedEffort;
        if (effortVal) {
          let effortBadge = bubble.querySelector('.badge-effort');
          if (!effortBadge) {
            effortBadge = document.createElement('span');
            effortBadge.className = 'badge badge-effort';
            header.insertBefore(effortBadge, bubble.querySelector('.badge-fallback') || null);
          }
          const effortLabels = {
            low: '⚡ Low Effort',
            medium: '⚖️ Medium Effort',
            high: '🧠 High Effort',
            extra: '🔥 Extra Effort',
            max: '💥 Max Effort'
          };
          effortBadge.textContent = effortLabels[effortVal.toLowerCase()] || `Effort: ${effortVal}`;
        }

        // Fallback Badge
        if (event.fallback) {
          let fallbackBadge = bubble.querySelector('.badge-fallback');
          if (!fallbackBadge) {
            fallbackBadge = document.createElement('span');
            fallbackBadge.className = 'badge badge-fallback';
            header.appendChild(fallbackBadge);
          }
          fallbackBadge.textContent = '⚡ Fallback';
          fallbackBadge.title = event.fallback_details || 'Fallback occurred';
        }
        break;
      }

      case 'notice':
        showNoticeBanner(event.content);
        break;

      case 'chunk': {
        hideNoticeBanner();
        onChunk(event.content);
        const scrollBtn = document.getElementById('btn-scroll-bottom');
        if (scrollBtn && !scrollBtn.classList.contains('poly-hidden')) {
          scrollBtn.classList.add('has-unread');
          scrollBtn.textContent = '↓ New messages';
        }
        break;
      }

      case 'metadata': {
        flushAssistantBubbleText(bubble);
        bubble.setAttribute('data-id', event.message_id || '');
        const metaHeader = bubble.querySelector('.message-meta-header');
        if (metaHeader && bubble._startedAt) {
          const elapsedSec = ((performance.now() - bubble._startedAt) / 1000).toFixed(2);
          const latBadge = document.createElement('span');
          latBadge.className = 'badge badge-model';
          latBadge.title = 'End-to-end response latency';
          latBadge.textContent = `${elapsedSec}s`;
          metaHeader.appendChild(latBadge);
        }
        if (metaHeader && event.usage) {
          const inTok = Number(event.usage.input_tokens || 0);
          const outTok = Number(event.usage.output_tokens || 0);
          const cacheTok = Number(event.usage.cache_read_input_tokens || 0);
          const tokBadge = document.createElement('span');
          tokBadge.className = 'badge badge-model';
          tokBadge.title = `Tokens In: ${inTok.toLocaleString()}, Out: ${outTok.toLocaleString()}, Cached: ${cacheTok.toLocaleString()}`;
          tokBadge.textContent = `${(inTok + outTok).toLocaleString()} tok`;
          metaHeader.appendChild(tokBadge);
        }
        break;
      }

      case 'error':
        flushAssistantBubbleText(bubble);
        showErrorInAssistantBubble(bubble, event.message);
        break;

      case 'done': {
        flushAssistantBubbleText(bubble);
        if (!options.keepStreamingFlag) {
          setStreamingState(false);
        }
        enhanceCodeBlocks(bubble);
        const actionsEl = bubble.querySelector('.message-actions');
        if (actionsEl) {
          actionsEl.classList.remove('poly-hidden');
          actionsEl.style.display = 'flex';
        }
        const tsEl = bubble.querySelector('.message-timestamp');
        if (tsEl && tsEl.textContent === 'Streaming...') tsEl.textContent = 'Just now';
        const ann = document.getElementById('chat-live-announcer');
        if (ann) ann.textContent = 'Response complete.';
        break;
      }
    }
  }

  function relayClaudeViaExtensionBridge(fallbackEvent, bubble, onChunk, options = {}) {
    if (document.documentElement.dataset.polyExtBridge !== '1') {
      showErrorInAssistantBubble(bubble, fallbackEvent.fallback_message || 'Claude session unavailable.');
      return Promise.resolve(true);
    }
    showNoticeBanner('Relaying Claude response cleanly via your Chrome Extension session...');
    return new Promise((resolve) => {
      const reqId = `ext_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      let fullText = '';
      let settled = false;

      const finish = async (hadError, errMsg) => {
        if (settled) return;
        settled = true;
        flushAssistantBubbleText(bubble);
        window.removeEventListener('message', onMsg);
        if (state.abortController && state.abortController.signal) {
          state.abortController.signal.removeEventListener('abort', onAbort);
        }
        if (hadError) {
          showErrorInAssistantBubble(bubble, errMsg || fallbackEvent.fallback_message || 'Chrome extension relay failed.');
          resolve(true);
          return;
        }
        if (!fullText.trim()) {
          showErrorInAssistantBubble(bubble, fallbackEvent.fallback_message || 'Empty response from Chrome extension.');
          resolve(true);
          return;
        }
        let savedMsgId = '';
        if (state.conversationId) {
          try {
            const saveRes = await fetch('/api/chat/bridge-save', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                conversation_id: state.conversationId,
                user_message_id: (options.userRow && options.userRow.getAttribute('data-id')) || '',
                content: fullText,
                model: fallbackEvent.model || 'claude-sonnet-5-5',
                account_id: fallbackEvent.account_id || '',
                account_name: fallbackEvent.account_name || 'Chrome Extension',
                route_reason: fallbackEvent.route_reason || '',
                optimized_prompt: fallbackEvent.optimized_prompt || '',
              }),
            });
            if (saveRes.ok) {
              const sd = await saveRes.json().catch(() => ({}));
              if (sd.message_id) savedMsgId = sd.message_id;
            }
          } catch (_) {}
        }
        if (savedMsgId) bubble.setAttribute('data-id', savedMsgId);
        handleStreamEvent({ type: 'done' }, bubble, onChunk, options);
        resolve(true);
      };

      const onAbort = () => {
        if (settled) return;
        settled = true;
        flushAssistantBubbleText(bubble);
        window.removeEventListener('message', onMsg);
        if (state.abortController && state.abortController.signal) {
          state.abortController.signal.removeEventListener('abort', onAbort);
        }
        window.postMessage({ source: 'poly-web', type: 'POLY_CLAUDE_ABORT', requestId: reqId }, window.location.origin);
        hideNoticeBanner();
        const tsEl = bubble.querySelector('.message-timestamp');
        if (tsEl && tsEl.textContent === 'Streaming...') tsEl.textContent = 'Stopped';
        if (!fullText.trim()) {
          const textEl = bubble.querySelector('.message-text');
          if (textEl) textEl.textContent = 'Generation stopped.';
          const accBadge = bubble.querySelector('.badge-account');
          if (accBadge && accBadge.textContent === 'Routing...') accBadge.textContent = 'Stopped';
        } else {
          enhanceCodeBlocks(bubble);
          const actionsEl = bubble.querySelector('.message-actions');
          if (actionsEl) {
            actionsEl.classList.remove('poly-hidden');
            actionsEl.style.display = 'flex';
          }
        }
        if (!options.keepStreamingFlag) setStreamingState(false);
        resolve(true);
      };

      const onMsg = (ev) => {
        if (ev.source !== window || ev.origin !== window.location.origin) return;
        const msg = ev.data;
        if (!msg || msg.source !== 'poly-extension' || msg.type !== 'POLY_CLAUDE_EVENT' || msg.requestId !== reqId) return;
        const evt = msg.event || {};
        if (evt.type === 'chunk' && evt.content) {
          hideNoticeBanner();
          fullText += evt.content;
          onChunk(evt.content);
        } else if (evt.type === 'done') {
          finish(false);
        } else if (evt.type === 'error') {
          finish(true, evt.message);
        }
      };

      window.addEventListener('message', onMsg);
      if (state.abortController && state.abortController.signal) {
        if (state.abortController.signal.aborted) {
          onAbort();
          return;
        }
        state.abortController.signal.addEventListener('abort', onAbort, { once: true });
      }
      window.postMessage(
        {
          source: 'poly-web',
          type: 'POLY_CLAUDE_STREAM',
          requestId: reqId,
          payload: {
            model: fallbackEvent.model || 'claude-sonnet-5-5',
            prompt: fallbackEvent.prompt || '',
            org_uuid: fallbackEvent.org_uuid || '',
            effort: fallbackEvent.effort || state.selectedEffort || 'medium',
            conversation_id: fallbackEvent.conversation_id || state.conversationId || '',
            attachments: Array.isArray(fallbackEvent.attachments) ? fallbackEvent.attachments : [],
          },
        },
        window.location.origin
      );
    });
  }

  function setStreamingState(isStreaming) {
    state.isStreaming = isStreaming;
    elements.btnSend.classList.toggle('poly-hidden', isStreaming);
    elements.btnSend.style.display = isStreaming ? 'none' : 'inline-flex';
    elements.btnStop.classList.toggle('poly-hidden', !isStreaming);
    elements.btnStop.style.display = isStreaming ? 'inline-flex' : 'none';
    syncSendButtonState();
  }

  function handleStopGeneration() {
    if (state.abortController) {
      state.abortController.abort();
    }
  }

  let noticeTimer = null;
  function showNoticeBanner(text) {
    if (!elements.streamNoticeBanner) return;
    elements.streamNoticeBanner.classList.remove('poly-hidden');
    elements.streamNoticeBanner.style.display = 'flex';
    elements.streamNoticeText.textContent = text;
    if (noticeTimer) clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => {
      hideNoticeBanner();
    }, 3500);
  }

  function hideNoticeBanner() {
    if (noticeTimer) {
      clearTimeout(noticeTimer);
      noticeTimer = null;
    }
    if (elements.streamNoticeBanner) {
      elements.streamNoticeBanner.classList.add('poly-hidden');
      elements.streamNoticeBanner.style.display = 'none';
    }
  }

  function appendUserMessageToDOM(text, attachments) {
    const row = document.createElement('div');
    row.className = 'message-row message-user poly-msg-enter';

    let attHtml = '';
    if (attachments && attachments.length) {
      attHtml = `
        <div class="message-attachments-preview">
          ${attachments
          .map(
            (a) => `
            <div class="attachment-chip">
              <span>${a.type === 'document' ? '📄' : '🖼️'}</span>
              <span>${escapeHtml(a.name)}</span>
            </div>
          `
          )
          .join('')}
        </div>
      `;
    }

    const userInitial = ((window.APP_CONFIG.userName || 'U').trim().slice(0, 1) || 'U').toUpperCase();
    row.innerHTML = `
      <div class="message-avatar"><span>${escapeHtml(userInitial)}</span></div>
      <div class="message-bubble">
        <div class="message-meta-header">
          <span class="message-sender">${escapeHtml(window.APP_CONFIG.userName || 'You')}</span>
          <span class="message-timestamp">Just now</span>
        </div>
        ${attHtml}
        <div class="message-text" data-raw="${escapeHtml(text)}">${escapeHtml(text)}</div>
        <div class="user-message-actions">
          <button type="button" class="btn-msg-action btn-edit-user-msg" title="Edit prompt and re-run">
            ✏️ Edit
          </button>
        </div>
      </div>
    `;

    elements.messagesContainer.appendChild(row);
    scrollToBottom();
    return row;
  }

  function createAssistantMessageBubble(overrideModelLabel = null, parentContainer = null, compareGroupId = '') {
    const row = document.createElement('div');
    row.className = 'message-row message-assistant poly-msg-enter';
    if (compareGroupId) row.setAttribute('data-compare-group', compareGroupId);
    const targetModel = overrideModelLabel || state.selectedModel;
    const initialModelLabel =
      targetModel === 'auto'
        ? 'Selecting best AI...'
        : targetModel.startsWith('usecase:')
          ? targetModel.replace('usecase:', 'Use Case: ')
          : targetModel;

    const keepWinnerHtml = compareGroupId
      ? `<button type="button" class="btn-msg-action btn-keep-winner">Keep This</button>`
      : '';

    row.innerHTML = `
      <div class="message-avatar"><div class="poly-msg-fox-avatar"><img src="${(window.POLY_BASE || '')}/static/img/poly-fox.png" alt="Poly"></div></div>
      <div class="message-bubble">
        <div class="message-meta-header">
          <span class="message-sender">Poly</span>
          <span class="badge badge-account">Routing...</span>
          <span class="badge badge-model">${escapeHtml(initialModelLabel)}</span>
          <span class="message-timestamp">Streaming...</span>
        </div>
        <div class="message-text markdown-body" data-raw="">
          <span class="poly-thinking-dots" aria-label="Poly is thinking"><i></i><i></i><i></i><span>Thinking...</span></span>
        </div>
        <div class="message-actions poly-hidden">
          <button type="button" class="btn-msg-action btn-copy-msg">Copy</button>
          <button type="button" class="btn-msg-action btn-regenerate">Regenerate</button>
          <button type="button" class="btn-msg-action btn-switch-ai">Switch AI</button>
          ${keepWinnerHtml}
        </div>
      </div>
    `;

    (parentContainer || elements.messagesContainer).appendChild(row);
    scrollToBottom();
    return row;
  }

  function isNearBottom() {
    const mc = elements.messagesContainer;
    if (!mc) return true;
    return mc.scrollHeight - mc.scrollTop - mc.clientHeight < 120;
  }

  function flushAssistantBubbleText(bubble) {
    if (!bubble) return;
    if (bubble._rafId) {
      if (typeof cancelAnimationFrame === 'function') {
        cancelAnimationFrame(bubble._rafId);
      }
      bubble._rafId = 0;
    }
    if (bubble._pendingRaw == null) return;
    const rawText = bubble._pendingRaw;
    bubble._pendingRaw = null;
    const sticky = isNearBottom();
    const textEl = bubble.querySelector('.message-text');
    if (textEl) {
      textEl.setAttribute('data-raw', rawText);
      textEl.innerHTML = renderMarkdown(rawText);
    }
    if (sticky) scrollToBottom();
  }

  function updateAssistantBubbleText(bubble, rawText) {
    if (!bubble) return;
    bubble._pendingRaw = rawText;
    if (bubble._rafId) return;
    const schedule =
      typeof requestAnimationFrame === 'function'
        ? requestAnimationFrame
        : (fn) => setTimeout(fn, 16);
    bubble._rafId = schedule(() => {
      bubble._rafId = 0;
      flushAssistantBubbleText(bubble);
    });
  }

  function showErrorInAssistantBubble(bubble, errorMsg) {
    if (bubble && bubble._rafId) {
      if (typeof cancelAnimationFrame === 'function') {
        cancelAnimationFrame(bubble._rafId);
      }
      bubble._rafId = 0;
    }
    if (bubble) bubble._pendingRaw = null;
    const accBadge = bubble.querySelector('.badge-account');
    if (accBadge && accBadge.textContent === 'Routing...') accBadge.textContent = 'Error';
    const tsEl = bubble.querySelector('.message-timestamp');
    if (tsEl && tsEl.textContent === 'Streaming...') tsEl.textContent = 'Failed';

    const textEl = bubble.querySelector('.message-text');
    const profiles = (window.APP_CONFIG && window.APP_CONFIG.chromeProfiles) || [];
    const chromeAvail = Boolean(window.APP_CONFIG && window.APP_CONFIG.chromeAvailable);

    let launcherHtml = '';
    if (chromeAvail && profiles.length > 0) {
      const buttonsHtml = profiles
        .map((cp) => {
          const label = cp.email ? `${cp.name} (${cp.email})` : cp.name;
          return `<button type="button" class="btn btn-secondary btn-sm btn-chrome-launch" data-dir="${escapeHtml(cp.directory)}">Open ${escapeHtml(label)}</button>`;
        })
        .join('');

      launcherHtml = `
        <div class="chrome-recovery-box">
          <div class="chrome-recovery-title">Chrome profile closed or session expired? Launch a profile in 1 click to auto-sync:</div>
          <div class="chrome-recovery-buttons">${buttonsHtml}</div>
        </div>
      `;
    } else {
      launcherHtml = `
        <div class="chrome-recovery-box">
          <div class="chrome-recovery-buttons">
            <button type="button" class="btn btn-secondary btn-sm" data-poly-click="openSettingsModal" data-settings-section="providers-section">Configure API Keys in Settings</button>
          </div>
        </div>
      `;
    }

    textEl.innerHTML = `
      <div class="flash-toast flash-danger poly-inline-error-toast">
        <span><strong>Error:</strong> ${escapeHtml(errorMsg)}</span>
      </div>
      ${launcherHtml}
    `;
    scrollToBottom();
  }

  function scrollToBottom() {
    elements.messagesContainer.scrollTop = elements.messagesContainer.scrollHeight;
  }

  window.regenerateAssistantMessage = async function (target, overrideModel = '') {
    if (state.isStreaming) return;

    let msgId = '';
    let msgRow = null;

    if (typeof target === 'string') {
      msgId = target;
      msgRow = document.getElementById(`msg-${msgId}`) || document.querySelector(`.message-row[data-id="${msgId}"]`);
    } else {
      msgRow = target.closest('.message-row');
      msgId = msgRow ? msgRow.getAttribute('data-id') : '';
    }

    if (!msgId || !state.conversationId) return;

    if (msgRow) msgRow.remove();

    const assistantBubble = createAssistantMessageBubble(overrideModel || null);
    setStreamingState(true);
    state.abortController = new AbortController();

    const currentAcc = elements.accountSelect ? elements.accountSelect.value : state.selectedAccount;

    try {
      await streamEndpointIntoBubble(
        '/api/chat/regenerate',
        {
          conversation_id: state.conversationId,
          message_id: msgId,
          account_id: currentAcc,
          effort: state.selectedEffort,
          optimize_prompt: state.optimizePrompt,
          override_model: overrideModel || '',
        },
        assistantBubble
      );
    } catch (err) {
      if (err.name !== 'AbortError') {
        showErrorInAssistantBubble(assistantBubble, err.message);
      }
    } finally {
      setStreamingState(false);
      hideNoticeBanner();
    }
  };

  window.exportActiveConversation = function () {
    if (!state.conversationId) {
      showNoticeBanner('Send a message first to create a conversation to export.');
      return;
    }
    window.location.href = window.polyUrl ? window.polyUrl(`/api/conversations/${encodeURIComponent(state.conversationId)}/export`) : `/api/conversations/${encodeURIComponent(state.conversationId)}/export`;
  };

  window.pickCompareWinner = async function (keepMsgId, btnEl) {
    if (state.isStreaming || !keepMsgId || !state.conversationId) return;
    const keepRow = btnEl.closest('.message-row');
    const grid = keepRow ? keepRow.closest('.compare-grid') : null;
    if (!grid) return;

    const siblings = Array.from(grid.querySelectorAll('.message-row'));
    const discardRow = siblings.find((r) => r !== keepRow);
    const discardId = discardRow ? discardRow.getAttribute('data-id') : '';

    try {
      const res = await fetch('/api/chat/compare/pick', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          conversation_id: state.conversationId,
          keep_message_id: keepMsgId,
          discard_message_id: discardId || '',
        }),
      });
      if (!res.ok) throw new Error('Failed to save choice');
      keepRow.removeAttribute('data-compare-group');
      const keepBtn = keepRow.querySelector('.btn-keep-winner');
      if (keepBtn) keepBtn.remove();
      grid.parentNode.insertBefore(keepRow, grid);
      grid.remove();
    } catch (err) {
      if (window.PolyUI) window.PolyUI.toast(err.message, 'error');
    }
  };

  window.editUserMessage = function (msgId, btnEl) {
    if (state.isStreaming || !msgId || !state.conversationId) return;
    const userRow = (btnEl && btnEl.closest('.message-row')) || document.getElementById(`msg-${msgId}`);
    if (!userRow) return;
    const textEl = userRow.querySelector('.message-text');
    if (!textEl || userRow.querySelector('.inline-edit-box')) return;

    const origText = (textEl.getAttribute('data-raw') || textEl.textContent || '').trim();
    textEl.style.display = 'none';

    const editBox = document.createElement('div');
    editBox.className = 'inline-edit-box';
    editBox.innerHTML = `
      <textarea class="inline-edit-textarea">${escapeHtml(origText)}</textarea>
      <div class="poly-row-gap-8">
        <button type="button" class="btn btn-primary btn-sm btn-save-edit">Save &amp; Re-run</button>
        <button type="button" class="btn btn-secondary btn-sm btn-cancel-edit">Cancel</button>
      </div>
    `;
    textEl.parentNode.insertBefore(editBox, textEl.nextSibling);

    const ta = editBox.querySelector('.inline-edit-textarea');
    ta.focus();

    editBox.querySelector('.btn-cancel-edit').onclick = () => {
      editBox.remove();
      textEl.style.display = '';
    };

    editBox.querySelector('.btn-save-edit').onclick = async () => {
      const updated = ta.value.trim();
      if (!updated) {
        if (window.PolyUI) window.PolyUI.toast('Message cannot be empty.', 'warning');
        ta.focus();
        return;
      }

      // Remove edited bubble's old text box and all subsequent messages
      let nextEl = userRow.nextElementSibling;
      while (nextEl) {
        const toDel = nextEl;
        nextEl = nextEl.nextElementSibling;
        toDel.remove();
      }
      editBox.remove();
      textEl.setAttribute('data-raw', updated);
      textEl.textContent = updated;
      textEl.style.display = '';

      const assistantBubble = createAssistantMessageBubble();
      setStreamingState(true);
      state.abortController = new AbortController();
      const currentAcc = elements.accountSelect ? elements.accountSelect.value : state.selectedAccount;

      try {
        await streamEndpointIntoBubble(
          '/api/chat/edit',
          {
            conversation_id: state.conversationId,
            message_id: msgId,
            message: updated,
            model: state.selectedModel,
            effort: state.selectedEffort,
            optimize_prompt: state.optimizePrompt,
            account_id: currentAcc,
          },
          assistantBubble,
          { userRow }
        );
      } catch (err) {
        if (err.name !== 'AbortError') {
          showErrorInAssistantBubble(assistantBubble, err.message);
        }
      } finally {
        setStreamingState(false);
        hideNoticeBanner();
      }
    };
  };

  window.openSwitchAiPicker = function (btnEl) {
    document.querySelectorAll('.switch-ai-menu').forEach((m) => m.remove());
    const actionsRow = btnEl.closest('.message-actions');
    const msgRow = btnEl.closest('.message-row');
    const msgId = msgRow ? msgRow.getAttribute('data-id') : '';
    if (!actionsRow || !msgId || !elements.modelSelect) return;

    const menu = document.createElement('div');
    menu.className = 'switch-ai-menu';
    const quickChoices = [
      { val: 'claude-sonnet-5-5', label: '🟠 Claude Sonnet 5.5 (Coding)' },
      { val: 'claude-haiku-5-5', label: '🟠 Claude Haiku 5.5 (Fast)' },
      { val: 'gemini:gemini-2.5-flash', label: '🔵 Gemini 2.5 Flash (Search)' },
      { val: 'groq:openai/gpt-oss-120b', label: '🟣 Groq GPT-OSS 120B (Instant)' },
      { val: 'grok:grok-3-mini', label: '⚫ xAI Grok 3 Mini' },
      { val: 'openai:gpt-4o-mini', label: '🟢 ChatGPT 4o-mini' },
      { val: 'openrouter:deepseek/deepseek-r1:free', label: '🔷 DeepSeek R1 (Free)' },
    ];

    quickChoices.forEach((item) => {
      const optBtn = document.createElement('button');
      optBtn.type = 'button';
      optBtn.className = 'switch-ai-option';
      optBtn.textContent = item.label;
      optBtn.onclick = () => {
        menu.remove();
        window.regenerateAssistantMessage(msgId, item.val);
      };
      menu.appendChild(optBtn);
    });

    actionsRow.style.position = 'relative';
    actionsRow.appendChild(menu);

    setTimeout(() => {
      const dismiss = (evt) => {
        if (!menu.contains(evt.target) && evt.target !== btnEl) {
          cleanup();
        }
      };
      const onEsc = (evt) => {
        if (evt.key === 'Escape') {
          cleanup();
        }
      };
      const cleanup = () => {
        menu.remove();
        document.removeEventListener('click', dismiss);
        document.removeEventListener('keydown', onEsc);
      };
      document.addEventListener('click', dismiss);
      document.addEventListener('keydown', onEsc);
    }, 10);
  };

  window.promptRenameConversation = function (convId, currentTitle) {
    elements.renameConvId.value = convId;
    elements.renameInput.value = currentTitle;
    if (window.PolyUI) window.PolyUI.openModal(elements.renameModal);
    else elements.renameModal.style.display = 'flex';
    elements.renameInput.focus();
  };

  window.closeRenameModal = function () {
    if (window.PolyUI) window.PolyUI.closeModal(elements.renameModal);
    else elements.renameModal.style.display = 'none';
  };

  window.saveConversationRename = async function () {
    const convId = elements.renameConvId.value;
    const newTitle = elements.renameInput.value.trim();
    if (!newTitle) return;

    try {
      const res = await fetch(`/api/conversations/${convId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: newTitle }),
      });

      if (res.ok) {
        closeRenameModal();
        if (state.conversationId === convId) {
          elements.chatTitle.textContent = newTitle;
        }
        if (window.PolyUI) window.PolyUI.toast('Conversation renamed.', 'success', 2200);
        refreshSidebarConversations();
      }
    } catch (err) {
      if (window.PolyUI) window.PolyUI.toast('Failed to rename conversation: ' + err.message, 'error');
    }
  };

  window.confirmDeleteConversation = async function (convId) {
    const ok = window.PolyUI
      ? await window.PolyUI.confirm({
          title: 'Delete conversation?',
          message: 'This will permanently delete the selected conversation and its messages.',
          confirmText: 'Delete',
          dangerous: true,
        })
      : false;
    if (!ok) return;
    try {
      const res = await fetch(`/api/conversations/${convId}`, { method: 'DELETE' });
      if (res.ok) {
        if (state.conversationId === convId) {
          window.location.href = window.polyUrl ? window.polyUrl('/chat') : '/chat';
        } else {
          if (window.PolyUI) window.PolyUI.toast('Conversation deleted.', 'success', 2200);
          refreshSidebarConversations();
        }
      }
    } catch (err) {
      if (window.PolyUI) window.PolyUI.toast('Failed to delete conversation: ' + err.message, 'error');
    }
  };

  async function refreshSidebarConversations() {
    try {
      const res = await fetch('/api/conversations');
      const data = await res.json();
      if (data && data.conversations) {
        renderSidebarList(data.conversations);
      }
    } catch (err) { }
  }

  function renderSidebarList(convs) {
    if (!convs.length) {
      elements.convList.innerHTML = '<div class="conv-empty text-muted">No conversations yet.</div>';
      return;
    }

    elements.convList.innerHTML = convs
      .map(
        (c) => {
          const cUrl = window.polyUrl ? window.polyUrl(`/chat?c=${encodeURIComponent(c.id)}`) : `/chat?c=${encodeURIComponent(c.id)}`;
          return `
        <div class="conv-item ${c.id === state.conversationId ? 'active' : ''}" data-id="${escapeHtml(c.id)}">
          <a href="${escapeHtml(cUrl)}" class="conv-link">
            <span class="conv-dot" aria-hidden="true"></span>
            <span class="conv-title">${escapeHtml(c.title)}</span>
          </a>
          <div class="conv-actions">
            <button type="button" class="btn-conv-action btn-rename" title="Rename" aria-label="Rename conversation ${escapeHtml(c.title)}" data-id="${escapeHtml(c.id)}" data-title="${escapeHtml(c.title)}">✎</button>
            <button type="button" class="btn-conv-action btn-delete" title="Delete" aria-label="Delete conversation ${escapeHtml(c.title)}" data-id="${escapeHtml(c.id)}">✕</button>
          </div>
        </div>
      `;
        }
      )
      .join('');
  }

  function filterConversations() {
    if (!elements.convSearch || !elements.convList) return;
    const q = elements.convSearch.value.trim().toLowerCase();
    const items = elements.convList.querySelectorAll('.conv-item');
    let shown = 0;
    items.forEach((item) => {
      const title = item.querySelector('.conv-title').textContent.toLowerCase();
      const match = title.includes(q);
      item.classList.toggle('poly-hidden', !match);
      if (match) shown += 1;
    });
    let noMatch = elements.convList.querySelector('.conv-search-empty');
    if (items.length && shown === 0) {
      if (!noMatch) {
        noMatch = document.createElement('div');
        noMatch.className = 'conv-empty conv-search-empty text-muted';
        noMatch.textContent = 'No matching chats.';
        elements.convList.appendChild(noMatch);
      }
      noMatch.classList.remove('poly-hidden');
    } else if (noMatch) {
      noMatch.classList.add('poly-hidden');
    }
    if (window.PolyUI && window.PolyUI.announceFilter) window.PolyUI.announceFilter(shown, items.length, 'chats');
  }

  async function handleSaveSystemPrompt() {
    const promptText = elements.systemPromptInput.value.trim();
    if (state.conversationId) {
      try {
        const res = await fetch(`/api/conversations/${state.conversationId}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ system_prompt: promptText }),
        });
        if (!res.ok) throw new Error('Failed to save system prompt');
      } catch (err) {
        if (window.PolyUI) window.PolyUI.toast(err.message, 'error');
        return;
      }
    }
    elements.systemPromptIndicator.classList.toggle('badge-active', promptText.length > 0);
    elements.systemPromptDrawer.classList.add('poly-hidden');
    elements.systemPromptDrawer.style.display = 'none';
    if (elements.btnToggleSystemPrompt) elements.btnToggleSystemPrompt.setAttribute('aria-expanded', 'false');
    if (window.PolyUI) window.PolyUI.toast(promptText ? 'System prompt saved.' : 'System prompt cleared.', 'success', 2000);
  }

  async function extractErrorMessage(response) {
    const rawText = await response.text();
    try {
      const parsed = JSON.parse(rawText);
      if (parsed && parsed.error) return parsed.error;
    } catch (e) { }
    return rawText ? `${rawText.slice(0, 200)} (HTTP ${response.status})` : `HTTP ${response.status}`;
  }

  function escapeHtml(str) {
    if (!str) return '';
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  function debounce(func, wait) {
    let timeout;
    return function (...args) {
      clearTimeout(timeout);
      timeout = setTimeout(() => func.apply(this, args), wait);
    };
  }

  // Event delegation for CSP-strict UI interactions (zero inline onclick)
  document.addEventListener('click', (e) => {
    const t = e.target;
    const copyCodeBtn = t.closest('.code-copy-btn');
    if (copyCodeBtn) return window.copyCodeFromBlock(copyCodeBtn);
    const chromeBtn = t.closest('.btn-launch-chrome, .btn-chrome-launch');
    if (chromeBtn) return window.launchChromeProfile(chromeBtn.dataset.dir, chromeBtn);
    const removeAtt = t.closest('.attachment-staged-remove');
    if (removeAtt) return window.removeStagedAttachment(parseInt(removeAtt.dataset.idx, 10));
    const useCaseCard = t.closest('.usecase-card');
    if (useCaseCard && useCaseCard.dataset.usecase) {
      return window.selectUseCaseAndPrompt(useCaseCard.dataset.usecase, useCaseCard.dataset.prompt || '');
    }
    const copyMsgBtn = t.closest('.btn-copy-msg');
    if (copyMsgBtn) return window.copyMessageText(copyMsgBtn);
    const regenBtn = t.closest('.btn-regenerate');
    if (regenBtn) return window.regenerateAssistantMessage(regenBtn.dataset.id || regenBtn);
    const switchBtn = t.closest('.btn-switch-ai');
    if (switchBtn) return window.openSwitchAiPicker(switchBtn);
    const keepBtn = t.closest('.btn-keep-winner');
    if (keepBtn) {
      const mid = keepBtn.dataset.id || (keepBtn.closest('.message-row') && keepBtn.closest('.message-row').getAttribute('data-id'));
      return window.pickCompareWinner(mid, keepBtn);
    }
    const editMsgBtn = t.closest('.btn-edit-user-msg');
    if (editMsgBtn) {
      const mid = editMsgBtn.dataset.id || (editMsgBtn.closest('.message-row') && editMsgBtn.closest('.message-row').getAttribute('data-id'));
      return window.editUserMessage(mid, editMsgBtn);
    }
    const renameConvBtn = t.closest('.btn-rename');
    if (renameConvBtn) return window.promptRenameConversation(renameConvBtn.dataset.id, renameConvBtn.dataset.title);
    const delConvBtn = t.closest('.btn-delete');
    if (delConvBtn) return window.confirmDeleteConversation(delConvBtn.dataset.id);
    if (t.closest('#btn-create-chrome-profile')) return window.promptCreateChromeProfile(t.closest('#btn-create-chrome-profile'));
    if (t.closest('#btn-export-md')) return window.exportActiveConversation();
    if (t.closest('#btn-header-compare')) return window.toggleCompareFromHeader && window.toggleCompareFromHeader();
    if (t.closest('#btn-save-conv-rename')) return window.saveConversationRename();
  });

  document.addEventListener('DOMContentLoaded', init);
})();
