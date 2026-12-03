/**
 * Poly Workspace Floating Spotlight Modal
 * Unified quick switcher for Search, Chats, Projects, Prompts, and Knowledge.
 */
(function () {
  'use strict';

  const TABS = ['all', 'chats', 'projects', 'prompts', 'knowledge'];
  const _spUrl = (p) => (window.polyUrl ? window.polyUrl(p) : p);
  const PAGE_ROUTES = {
    all: null,
    chats: null,
    projects: { label: 'Open Projects page', href: _spUrl('/projects') },
    prompts: { label: 'Open Prompts page', href: _spUrl('/prompts') },
    knowledge: { label: 'Open Knowledge page', href: _spUrl('/knowledge') },
  };

  const state = {
    activeTab: 'all',
    selectedIndex: 0,
    renderedItems: [],
    data: {
      chats: [],
      projects: [],
      prompts: [],
      knowledge: [],
    },
    loaded: false,
    loading: false,
  };

  function seedChatsFromSidebar() {
    if (state.data.chats.length) return;
    const rows = document.querySelectorAll('#conversation-list .conv-item');
    if (!rows.length) return;
    state.data.chats = Array.from(rows).map((row) => {
      const link = row.querySelector('.conv-link');
      const titleNode = row.querySelector('.conv-title');
      return {
        id: row.dataset.id || '',
        title: titleNode ? titleNode.textContent.trim() : 'Chat',
        href: link ? link.getAttribute('href') : '/chat',
        isActive: row.classList.contains('active'),
      };
    });
  }

  async function refreshSpotlightData() {
    if (state.loading) return;
    state.loading = true;
    try {
      const [cRes, pRes, prRes, kRes] = await Promise.all([
        fetch('/api/conversations').then((r) => (r.ok ? r.json() : null)).catch(() => null),
        fetch('/api/projects').then((r) => (r.ok ? r.json() : null)).catch(() => null),
        fetch('/api/prompts').then((r) => (r.ok ? r.json() : null)).catch(() => null),
        fetch('/api/knowledge').then((r) => (r.ok ? r.json() : null)).catch(() => null),
      ]);
      if (cRes && Array.isArray(cRes.conversations)) {
        state.data.chats = cRes.conversations.map((c) => ({
          id: c.id,
          title: c.title || 'New Chat',
          project_id: c.project_id || '',
          href: `/chat?c=${encodeURIComponent(c.id)}`,
        }));
      }
      if (pRes && Array.isArray(pRes.projects)) {
        state.data.projects = pRes.projects;
      }
      if (prRes && Array.isArray(prRes.prompts)) {
        state.data.prompts = prRes.prompts;
      }
      if (kRes && Array.isArray(kRes.docs)) {
        state.data.knowledge = kRes.docs;
      }
      state.loaded = true;
      renderResults();
    } finally {
      state.loading = false;
    }
  }

  function makeSvgIcon(kind) {
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('width', '16');
    svg.setAttribute('height', '16');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.85');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');

    const paths = {
      chat: ['M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z'],
      newChat: ['M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z', 'M12 7v6', 'M9 10h6'],
      project: ['M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z'],
      prompt: ['M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z', 'M14 2v6h6', 'M16 13H8', 'M16 17H8'],
      knowledge: ['M4 19.5A2.5 2.5 0 0 1 6.5 17H20', 'M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z'],
      plus: ['M12 5v14', 'M5 12h14'],
      external: ['M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6', 'M15 3h6v6', 'M10 14L21 3'],
    };
    (paths[kind] || paths.chat).forEach((d) => {
      const p = document.createElementNS(svgNS, 'path');
      p.setAttribute('d', d);
      svg.appendChild(p);
    });
    return svg;
  }

  function closeSpotlight() {
    const modal = document.getElementById('poly-spotlight-modal');
    if (modal && window.PolyUI && window.PolyUI.closeModal) {
      window.PolyUI.closeModal(modal);
    }
  }

  function buildSections(query) {
    const q = (query || '').trim().toLowerCase();
    const tab = state.activeTab;
    const matches = (text) => !q || String(text || '').toLowerCase().includes(q);

    const sections = [];

    const chatItems = state.data.chats
      .filter((c) => matches(c.title))
      .slice(0, tab === 'chats' ? 30 : q ? 8 : 6)
      .map((c) => ({
        kind: 'chat',
        icon: 'chat',
        id: c.id,
        title: c.title || 'New Chat',
        meta: '',
        canRename: Boolean(c.id),
        run: () => {
          closeSpotlight();
          window.location.href = c.href ? _spUrl(c.href) : _spUrl(`/chat?c=${encodeURIComponent(c.id)}`);
        },
      }));

    const projectItems = state.data.projects
      .filter((p) => matches(p.name) || matches(p.description))
      .slice(0, tab === 'projects' ? 30 : q ? 6 : 4)
      .map((p) => ({
        kind: 'project',
        icon: 'project',
        id: p.id,
        title: p.name || 'Untitled Project',
        meta: p.description || (p.system_prompt ? 'Custom instructions' : 'Project'),
        run: () => {
          closeSpotlight();
          window.location.href = _spUrl(`/chat?new=1&project_id=${encodeURIComponent(p.id)}`);
        },
      }));

    const promptItems = state.data.prompts
      .filter((pr) => matches(pr.name) || matches(pr.category) || matches(pr.description) || matches(pr.content))
      .slice(0, tab === 'prompts' ? 30 : q ? 6 : 4)
      .map((pr) => ({
        kind: 'prompt',
        icon: 'prompt',
        id: pr.id,
        title: pr.name || 'Untitled Prompt',
        meta: [pr.category, pr.description].filter(Boolean).join(' · ') || 'Prompt template',
        run: () => {
          const content = pr.content || '';
          const chatBox = document.getElementById('chat-textarea');
          if (chatBox && window.location.pathname.endsWith('/chat')) {
            chatBox.value = content;
            chatBox.dispatchEvent(new Event('input', { bubbles: true }));
            closeSpotlight();
            setTimeout(() => chatBox.focus(), 20);
            if (window.PolyUI && window.PolyUI.toast) {
              window.PolyUI.toast(`Loaded prompt "${pr.name}".`, 'success', 2000);
            }
          } else {
            try {
              localStorage.setItem('poly_pending_prompt', content);
            } catch (_) {}
            closeSpotlight();
            window.location.href = _spUrl('/chat?new=1');
          }
        },
      }));

    const knowledgeItems = state.data.knowledge
      .filter((k) => matches(k.title) || matches(k.filename) || matches(k.content_text))
      .slice(0, tab === 'knowledge' ? 30 : q ? 6 : 4)
      .map((k) => ({
        kind: 'knowledge',
        icon: 'knowledge',
        id: k.id,
        title: k.title || k.filename || 'Document',
        meta: k.filename || k.media_type || 'Knowledge file',
        run: () => {
          closeSpotlight();
          window.location.href = _spUrl(`/knowledge?q=${encodeURIComponent(k.title || k.filename || '')}`);
        },
      }));

    if (tab === 'all') {
      if (chatItems.length) sections.push({ heading: q ? 'Chats' : 'Recents', items: chatItems });
      if (projectItems.length) sections.push({ heading: 'Projects', items: projectItems });
      if (promptItems.length) sections.push({ heading: 'Prompts', items: promptItems });
      if (knowledgeItems.length) sections.push({ heading: 'Knowledge', items: knowledgeItems });
    } else if (tab === 'chats') {
      if (chatItems.length) sections.push({ heading: q ? 'Matching chats' : 'Recents', items: chatItems });
    } else if (tab === 'projects') {
      if (projectItems.length) sections.push({ heading: 'Projects', items: projectItems });
    } else if (tab === 'prompts') {
      if (promptItems.length) sections.push({ heading: 'Prompts', items: promptItems });
    } else if (tab === 'knowledge') {
      if (knowledgeItems.length) sections.push({ heading: 'Knowledge', items: knowledgeItems });
    }

    const actionItems = [];
    if (tab === 'all' || tab === 'chats') {
      actionItems.push({
        kind: 'action',
        icon: 'newChat',
        title: 'New chat',
        meta: '',
        hintReturn: true,
        run: () => {
          closeSpotlight();
          const btnNew = document.getElementById('btn-new-chat');
          if (btnNew && window.location.pathname.endsWith('/chat')) {
            btnNew.click();
          } else {
            window.location.href = _spUrl('/chat?new=1');
          }
        },
      });
    } else if (tab === 'projects') {
      actionItems.push({
        kind: 'action',
        icon: 'plus',
        title: 'Create new project',
        meta: 'Shared system prompt & knowledge',
        hintReturn: true,
        run: async () => {
          if (!window.PolyUI || !window.PolyUI.promptInput) {
            window.location.href = _spUrl('/projects');
            return;
          }
          const name = await window.PolyUI.promptInput({
            title: 'Create new project',
            message: 'Enter a name for your new Poly Project:',
            placeholder: 'e.g. Backend Refactor, Research Notes',
            confirmText: 'Create Project',
          });
          const trimmed = (name || '').trim();
          if (!trimmed) return;
          try {
            const res = await fetch('/api/projects', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ name: trimmed }),
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || 'Failed to create project');
            window.PolyUI.toast(`Project "${trimmed}" created.`, 'success', 2400);
            await refreshSpotlightData();
            const spInp = document.getElementById('poly-spotlight-input');
            if (spInp) spInp.focus();
          } catch (err) {
            window.PolyUI.toast(err.message || 'Project creation failed.', 'error');
          }
        },
      });
      actionItems.push({
        kind: 'action',
        icon: 'external',
        title: 'Open Projects page',
        meta: 'Edit project instructions & delete projects',
        run: () => {
          closeSpotlight();
          window.location.href = _spUrl('/projects');
        },
      });
    } else if (tab === 'prompts') {
      actionItems.push({
        kind: 'action',
        icon: 'external',
        title: 'Open Prompts page',
        meta: 'Create, edit, or organize templates',
        hintReturn: true,
        run: () => {
          closeSpotlight();
          window.location.href = _spUrl('/prompts');
        },
      });
    } else if (tab === 'knowledge') {
      actionItems.push({
        kind: 'action',
        icon: 'external',
        title: 'Upload or manage Knowledge',
        meta: 'PDF, Markdown, TXT & code indexing',
        hintReturn: true,
        run: () => {
          closeSpotlight();
          window.location.href = _spUrl('/knowledge');
        },
      });
    }

    if (actionItems.length) {
      sections.push({ heading: 'Actions', items: actionItems });
    }

    return sections;
  }

  function renderResults() {
    const container = document.getElementById('poly-spotlight-results');
    const input = document.getElementById('poly-spotlight-input');
    const manageLink = document.getElementById('poly-spotlight-manage-link');
    if (!container || !input) return;

    const routeInfo = PAGE_ROUTES[state.activeTab];
    if (manageLink) {
      if (routeInfo) {
        manageLink.textContent = routeInfo.label;
        manageLink.setAttribute('href', routeInfo.href);
        manageLink.classList.remove('poly-hidden');
      } else {
        manageLink.classList.add('poly-hidden');
      }
    }

    const sections = buildSections(input.value);
    const flatItems = [];
    sections.forEach((sec) => {
      sec.items.forEach((it) => flatItems.push(it));
    });
    state.renderedItems = flatItems;

    if (state.selectedIndex >= flatItems.length) {
      state.selectedIndex = Math.max(0, flatItems.length - 1);
    }

    container.textContent = '';

    if (!flatItems.length) {
      const empty = document.createElement('div');
      empty.className = 'poly-spotlight-empty';
      empty.textContent = state.loading ? 'Loading workspace items...' : 'No matching items found.';
      container.appendChild(empty);
      return;
    }

    let globalIdx = 0;
    sections.forEach((sec) => {
      const groupEl = document.createElement('div');
      groupEl.className = 'poly-spotlight-group';

      const headingEl = document.createElement('div');
      headingEl.className = 'poly-spotlight-group-title';
      headingEl.textContent = sec.heading;
      groupEl.appendChild(headingEl);

      sec.items.forEach((item) => {
        const idx = globalIdx;
        globalIdx += 1;

        const row = document.createElement('div');
        row.className = 'poly-spotlight-row' + (idx === state.selectedIndex ? ' active' : '');
        row.setAttribute('role', 'option');
        row.setAttribute('aria-selected', idx === state.selectedIndex ? 'true' : 'false');
        row.dataset.index = String(idx);

        const mainBtn = document.createElement('button');
        mainBtn.type = 'button';
        mainBtn.className = 'poly-spotlight-row-btn';

        const iconSpan = document.createElement('span');
        iconSpan.className = 'poly-spotlight-row-icon';
        iconSpan.appendChild(makeSvgIcon(item.icon));

        const textWrap = document.createElement('span');
        textWrap.className = 'poly-spotlight-row-text';

        const titleSpan = document.createElement('span');
        titleSpan.className = 'poly-spotlight-row-title';
        titleSpan.textContent = item.title;
        textWrap.appendChild(titleSpan);

        if (item.meta) {
          const metaSpan = document.createElement('span');
          metaSpan.className = 'poly-spotlight-row-meta';
          metaSpan.textContent = item.meta;
          textWrap.appendChild(metaSpan);
        }

        mainBtn.append(iconSpan, textWrap);
        mainBtn.addEventListener('click', () => item.run());
        row.appendChild(mainBtn);

        if (item.canRename) {
          const renBtn = document.createElement('button');
          renBtn.type = 'button';
          renBtn.className = 'poly-spotlight-row-edit';
          renBtn.title = 'Rename chat';
          renBtn.setAttribute('aria-label', `Rename ${item.title}`);
          renBtn.textContent = '✎';
          renBtn.addEventListener('click', async (ev) => {
            ev.stopPropagation();
            if (!window.PolyUI || !window.PolyUI.promptInput) return;
            const nextTitle = await window.PolyUI.promptInput({
              title: 'Rename conversation',
              message: 'Enter a new conversation title:',
              placeholder: 'Conversation title',
              defaultValue: item.title,
              confirmText: 'Save',
            });
            const trimmed = (nextTitle || '').trim();
            if (!trimmed || trimmed === item.title) return;
            try {
              const res = await fetch(`/api/conversations/${encodeURIComponent(item.id)}`, {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ title: trimmed }),
              });
              if (!res.ok) throw new Error('Failed to rename conversation');
              const sidebarItem = document.querySelector(`#conversation-list .conv-item[data-id="${CSS.escape(item.id)}"] .conv-title`);
              if (sidebarItem) sidebarItem.textContent = trimmed;
              window.PolyUI.toast('Conversation renamed.', 'success', 2000);
              await refreshSpotlightData();
              const spInp = document.getElementById('poly-spotlight-input');
              if (spInp) spInp.focus();
            } catch (err) {
              window.PolyUI.toast(err.message || 'Rename failed.', 'error');
            }
          });
          row.appendChild(renBtn);
        } else if (item.hintReturn || idx === state.selectedIndex) {
          const enterGlyph = document.createElement('span');
          enterGlyph.className = 'poly-spotlight-row-return';
          enterGlyph.setAttribute('aria-hidden', 'true');
          enterGlyph.textContent = '↵';
          row.appendChild(enterGlyph);
        }

        row.addEventListener('mouseenter', () => {
          if (state.selectedIndex !== idx) {
            state.selectedIndex = idx;
            updateActiveHighlight();
          }
        });

        groupEl.appendChild(row);
      });

      container.appendChild(groupEl);
    });
  }

  function updateActiveHighlight() {
    const container = document.getElementById('poly-spotlight-results');
    if (!container) return;
    const rows = container.querySelectorAll('.poly-spotlight-row');
    rows.forEach((row) => {
      const idx = parseInt(row.dataset.index || '-1', 10);
      const isAct = idx === state.selectedIndex;
      row.classList.toggle('active', isAct);
      row.setAttribute('aria-selected', isAct ? 'true' : 'false');
      if (isAct) {
        row.scrollIntoView({ block: 'nearest' });
      }
    });
  }

  function setTab(tab) {
    const clean = TABS.includes(tab) ? tab : 'all';
    state.activeTab = clean;
    state.selectedIndex = 0;

    document.querySelectorAll('#poly-spotlight-modal .poly-spotlight-tab').forEach((btn) => {
      const active = btn.dataset.tab === clean;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });

    const input = document.getElementById('poly-spotlight-input');
    if (input) {
      const placeholders = {
        all: 'Search',
        chats: 'Search chats',
        projects: 'Search projects',
        prompts: 'Search prompts',
        knowledge: 'Search knowledge',
      };
      input.placeholder = placeholders[clean] || 'Search';
    }

    renderResults();
  }

  function openSpotlight(initialTab) {
    const modal = document.getElementById('poly-spotlight-modal');
    const input = document.getElementById('poly-spotlight-input');
    if (!modal || !input) return;

    seedChatsFromSidebar();
    input.value = '';
    setTab(initialTab || 'all');

    if (window.PolyUI && window.PolyUI.openModal) {
      window.PolyUI.openModal(modal);
    } else {
      modal.classList.remove('poly-hidden');
    }
    setTimeout(() => input.focus(), 15);
    refreshSpotlightData();
  }

  document.addEventListener('DOMContentLoaded', () => {
    const modal = document.getElementById('poly-spotlight-modal');
    const input = document.getElementById('poly-spotlight-input');
    if (!modal || !input) return;

    modal.querySelectorAll('.poly-spotlight-tab').forEach((tabBtn) => {
      tabBtn.addEventListener('click', () => {
        setTab(tabBtn.dataset.tab || 'all');
        input.focus();
      });
    });

    input.addEventListener('input', () => {
      state.selectedIndex = 0;
      renderResults();
    });

    modal.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (state.renderedItems.length) {
          state.selectedIndex = (state.selectedIndex + 1) % state.renderedItems.length;
          updateActiveHighlight();
        }
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (state.renderedItems.length) {
          state.selectedIndex = (state.selectedIndex - 1 + state.renderedItems.length) % state.renderedItems.length;
          updateActiveHighlight();
        }
      } else if (e.key === 'ArrowRight' && (!input.value || document.activeElement !== input)) {
        e.preventDefault();
        const nextIdx = (TABS.indexOf(state.activeTab) + 1) % TABS.length;
        setTab(TABS[nextIdx]);
        input.focus();
      } else if (e.key === 'ArrowLeft' && (!input.value || document.activeElement !== input)) {
        e.preventDefault();
        const prevIdx = (TABS.indexOf(state.activeTab) - 1 + TABS.length) % TABS.length;
        setTab(TABS[prevIdx]);
        input.focus();
      } else if (e.key === 'Enter') {
        const picked = state.renderedItems[state.selectedIndex];
        if (picked) {
          e.preventDefault();
          picked.run();
        }
      } else if (e.key === '/' && document.activeElement !== input) {
        e.preventDefault();
        input.focus();
      }
    });
  });

  window.PolySpotlight = { open: openSpotlight, close: closeSpotlight, setTab };
})();
