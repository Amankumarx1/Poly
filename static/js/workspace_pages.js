/**
 * Poly AI — Shared client logic for Workspace Pages (/projects, /prompts, /knowledge)
 */
(function () {
  'use strict';

  function initProjectsPage() {
    if (!document.getElementById('btn-create-project') && !document.getElementById('project-modal')) return;

    function filterProjects(q) {
      const query = (q || '').trim().toLowerCase();
      let shown = 0;
      const cards = document.querySelectorAll('.project-card-item');
      cards.forEach((el) => {
        const ok = !query || el.textContent.toLowerCase().includes(query);
        el.classList.toggle('poly-hidden', !ok);
        if (ok) shown += 1;
      });
      const emptyEl = document.getElementById('projects-filter-empty');
      if (emptyEl) emptyEl.classList.toggle('poly-hidden', !(cards.length > 0 && shown === 0));
      if (window.PolyUI && window.PolyUI.announceFilter) window.PolyUI.announceFilter(shown, cards.length, 'projects');
    }

    function openProjectModal() {
      document.getElementById('proj-modal-title').textContent = 'Create Project';
      document.getElementById('proj-id-input').value = '';
      document.getElementById('proj-name-input').value = '';
      document.getElementById('proj-desc-input').value = '';
      document.getElementById('proj-sp-input').value = '';
      window.PolyUI.openModal('project-modal');
      document.getElementById('proj-name-input').focus();
    }

    function editProjectModal(btn) {
      document.getElementById('proj-modal-title').textContent = 'Edit Project';
      document.getElementById('proj-id-input').value = btn.dataset.id;
      document.getElementById('proj-name-input').value = btn.dataset.name;
      document.getElementById('proj-desc-input').value = btn.dataset.desc;
      document.getElementById('proj-sp-input').value = btn.dataset.sp;
      window.PolyUI.openModal('project-modal');
      document.getElementById('proj-name-input').focus();
    }

    async function saveProjectModal() {
      const id = document.getElementById('proj-id-input').value.trim();
      const name = document.getElementById('proj-name-input').value.trim();
      const description = document.getElementById('proj-desc-input').value.trim();
      const system_prompt = document.getElementById('proj-sp-input').value.trim();
      if (!name) {
        window.PolyUI.toast('Project name is required.', 'warning');
        return;
      }
      const btn = document.getElementById('btn-save-project');
      if (btn) btn.disabled = true;
      try {
        const url = id ? `/api/projects/${id}` : '/api/projects';
        const method = id ? 'PATCH' : 'POST';
        const res = await fetch(url, {
          method,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name, description, system_prompt }),
        });
        if (res.ok) window.location.reload();
        else {
          const err = await res.json().catch(() => ({}));
          window.PolyUI.toast(err.error || 'Failed to save project.', 'error');
        }
      } catch (err) {
        window.PolyUI.toast('Error saving project: ' + err.message, 'error');
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function deleteProjectItem(id, name) {
      const ok = await window.PolyUI.confirm({
        title: 'Delete project?',
        message: `Delete "${name || 'this project'}"? Existing conversations remain intact, but shared project instructions are removed.`,
        confirmText: 'Delete Project',
        dangerous: true,
      });
      if (!ok) return;
      const res = await fetch(`/api/projects/${id}`, { method: 'DELETE' });
      if (res.ok) window.location.reload();
      else window.PolyUI.toast('Failed to delete project.', 'error');
    }

    const cBtn = document.getElementById('btn-create-project');
    if (cBtn) cBtn.addEventListener('click', openProjectModal);
    const ecBtn = document.getElementById('btn-empty-create-project');
    if (ecBtn) ecBtn.addEventListener('click', openProjectModal);
    const sBtn = document.getElementById('btn-save-project');
    if (sBtn) sBtn.addEventListener('click', saveProjectModal);
    const qs = document.getElementById('global-quick-search');
    if (qs) qs.addEventListener('input', () => filterProjects(qs.value));
    document.querySelectorAll('.btn-edit-project').forEach((b) => b.addEventListener('click', () => editProjectModal(b)));
    document.querySelectorAll('.btn-delete-project').forEach((b) => b.addEventListener('click', () => deleteProjectItem(b.dataset.id, b.dataset.name)));
  }

  function initPromptsPage() {
    if (!document.getElementById('btn-new-prompt') && !document.getElementById('prompt-modal')) return;

    function filterPrompts(q) {
      const query = (q || '').trim().toLowerCase();
      let shown = 0;
      const cards = document.querySelectorAll('.prompt-card-item');
      cards.forEach((el) => {
        const ok = !query || el.textContent.toLowerCase().includes(query);
        el.classList.toggle('poly-hidden', !ok);
        if (ok) shown += 1;
      });
      const emptyEl = document.getElementById('prompts-filter-empty');
      if (emptyEl) emptyEl.classList.toggle('poly-hidden', !(cards.length > 0 && shown === 0));
      if (window.PolyUI && window.PolyUI.announceFilter) window.PolyUI.announceFilter(shown, cards.length, 'prompt templates');
    }

    function usePromptInChat(text) {
      localStorage.setItem('poly_pending_prompt', text);
      window.location.href = window.polyUrl ? window.polyUrl('/chat?new=1') : '/chat?new=1';
    }

    function openPromptModal() {
      document.getElementById('tpl-modal-title').textContent = 'New Prompt Template';
      document.getElementById('tpl-id-input').value = '';
      document.getElementById('tpl-name-input').value = '';
      document.getElementById('tpl-cat-input').value = 'coding';
      document.getElementById('tpl-desc-input').value = '';
      document.getElementById('tpl-content-input').value = '';
      window.PolyUI.openModal('prompt-modal');
      document.getElementById('tpl-name-input').focus();
    }

    function editPromptModal(btn) {
      document.getElementById('tpl-modal-title').textContent = 'Edit Prompt Template';
      document.getElementById('tpl-id-input').value = btn.dataset.id;
      document.getElementById('tpl-name-input').value = btn.dataset.name;
      document.getElementById('tpl-cat-input').value = btn.dataset.cat;
      document.getElementById('tpl-desc-input').value = btn.dataset.desc;
      document.getElementById('tpl-content-input').value = btn.dataset.content;
      window.PolyUI.openModal('prompt-modal');
      document.getElementById('tpl-name-input').focus();
    }

    async function savePromptModal() {
      const id = document.getElementById('tpl-id-input').value.trim();
      const payload = {
        name: document.getElementById('tpl-name-input').value.trim(),
        category: document.getElementById('tpl-cat-input').value,
        description: document.getElementById('tpl-desc-input').value.trim(),
        content: document.getElementById('tpl-content-input').value.trim(),
      };
      if (!payload.name || !payload.content) {
        window.PolyUI.toast('Name and prompt content are required.', 'warning');
        return;
      }
      const btn = document.getElementById('btn-save-prompt');
      if (btn) btn.disabled = true;
      try {
        const res = await fetch(id ? `/api/prompts/${id}` : '/api/prompts', {
          method: id ? 'PATCH' : 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        if (res.ok) window.location.reload();
        else {
          const err = await res.json().catch(() => ({}));
          window.PolyUI.toast(err.error || 'Failed to save prompt.', 'error');
        }
      } catch (err) {
        window.PolyUI.toast('Error saving prompt: ' + err.message, 'error');
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function deletePromptItem(id, name) {
      const ok = await window.PolyUI.confirm({
        title: 'Delete prompt template?',
        message: `Remove "${name || 'this template'}" from your Prompt Library?`,
        confirmText: 'Delete Template',
        dangerous: true,
      });
      if (!ok) return;
      const res = await fetch(`/api/prompts/${id}`, { method: 'DELETE' });
      if (res.ok) window.location.reload();
      else window.PolyUI.toast('Failed to delete template.', 'error');
    }

    const newBtn = document.getElementById('btn-new-prompt');
    if (newBtn) newBtn.addEventListener('click', openPromptModal);
    const emptyNewBtn = document.getElementById('btn-empty-new-prompt');
    if (emptyNewBtn) emptyNewBtn.addEventListener('click', openPromptModal);
    const saveBtn = document.getElementById('btn-save-prompt');
    if (saveBtn) saveBtn.addEventListener('click', savePromptModal);
    const qs = document.getElementById('global-quick-search');
    if (qs) qs.addEventListener('input', () => filterPrompts(qs.value));
    document.querySelectorAll('.btn-use-prompt').forEach((b) => b.addEventListener('click', () => usePromptInChat(b.dataset.content)));
    document.querySelectorAll('.btn-edit-prompt').forEach((b) => b.addEventListener('click', () => editPromptModal(b)));
    document.querySelectorAll('.btn-delete-prompt').forEach((b) => b.addEventListener('click', () => deletePromptItem(b.dataset.id, b.dataset.name)));
  }

  function initKnowledgePage() {
    if (!document.getElementById('btn-upload-knowledge') && !document.getElementById('k-search-results')) return;

    async function uploadKnowledgeDoc(btn) {
      const fileInput = document.getElementById('k-file-input');
      const title = document.getElementById('k-title-input').value.trim();
      const projectId = document.getElementById('k-project-select').value;
      const text = document.getElementById('k-text-input').value.trim();
      btn.disabled = true;
      try {
        let res;
        if (fileInput.files && fileInput.files[0]) {
          const fd = new FormData();
          fd.append('file', fileInput.files[0]);
          fd.append('title', title || fileInput.files[0].name);
          fd.append('project_id', projectId);
          res = await fetch('/api/knowledge', { method: 'POST', body: fd });
        } else if (text) {
          res = await fetch('/api/knowledge', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ title: title || 'Workspace Note', content: text, project_id: projectId }),
          });
        } else {
          window.PolyUI.toast('Select a file or paste text first.', 'warning');
          btn.disabled = false;
          return;
        }
        const data = await res.json();
        if (res.ok) window.location.reload();
        else window.PolyUI.toast(data.error || 'Failed to index document.', 'error');
      } finally {
        btn.disabled = false;
      }
    }

    function filterKnowledgeDocs(q) {
      const query = (q || '').trim().toLowerCase();
      const rows = document.querySelectorAll('.k-doc-row');
      let shown = 0;
      rows.forEach((tr) => {
        const ok = !query || tr.textContent.toLowerCase().includes(query);
        tr.classList.toggle('poly-hidden', !ok);
        if (ok) shown += 1;
      });
      const emptyEl = document.getElementById('k-filter-empty');
      if (emptyEl) emptyEl.classList.toggle('poly-hidden', !(rows.length > 0 && shown === 0));
      if (window.PolyUI && window.PolyUI.announceFilter) window.PolyUI.announceFilter(shown, rows.length, 'documents');
    }

    async function runKnowledgeSearch(q) {
      const clean = q.trim();
      const box = document.getElementById('k-search-results');
      if (!clean) {
        box.classList.add('poly-hidden');
        return;
      }
      try {
        const res = await fetch('/api/knowledge/search?q=' + encodeURIComponent(clean));
        const data = await res.json();
        if (!res.ok) {
          window.PolyUI.toast(data.error || 'Knowledge search failed.', 'error');
          return;
        }
        const body = document.getElementById('k-search-results-body');
        box.classList.remove('poly-hidden');
        const hits = data.hits || [];
        body.textContent = '';
        if (!hits.length) {
          const p = document.createElement('p');
          p.className = 'text-muted';
          p.textContent = 'No matching chunks found.';
          body.appendChild(p);
          return;
        }
        hits.forEach((h) => {
          const card = document.createElement('div');
          card.className = 'poly-callout-box poly-mb-10';
          const titleEl = document.createElement('strong');
          titleEl.className = 'poly-callout-title poly-text-12';
          titleEl.textContent = `${h.title} (${h.filename})`;
          const pre = document.createElement('pre');
          pre.className = 'poly-prompt-pre poly-mt-6';
          pre.textContent = h.content;
          card.append(titleEl, pre);
          body.appendChild(card);
        });
      } catch (err) {
        window.PolyUI.toast('Search error: ' + err.message, 'error');
      }
    }

    async function deleteKnowledgeDoc(id, title, btn) {
      const ok = await window.PolyUI.confirm({
        title: 'Delete knowledge document?',
        message: `Remove "${title || 'this document'}" from the local Knowledge FTS5 index?`,
        confirmText: 'Remove Document',
        dangerous: true,
      });
      if (!ok) return;
      if (btn) btn.disabled = true;
      try {
        const res = await fetch(`/api/knowledge/${id}`, { method: 'DELETE' });
        if (res.ok) window.location.reload();
        else window.PolyUI.toast('Failed to delete document.', 'error');
      } catch (err) {
        window.PolyUI.toast('Delete error: ' + err.message, 'error');
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    const upBtn = document.getElementById('btn-upload-knowledge');
    if (upBtn) upBtn.addEventListener('click', () => uploadKnowledgeDoc(upBtn));
    const qs = document.getElementById('global-quick-search');
    if (qs) {
      qs.addEventListener('input', () => filterKnowledgeDocs(qs.value));
      qs.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') runKnowledgeSearch(qs.value);
      });
      const initialQ = new URLSearchParams(window.location.search).get('q');
      if (initialQ) {
        qs.value = initialQ;
        filterKnowledgeDocs(initialQ);
      }
    }
    document.querySelectorAll('.btn-delete-kdoc').forEach((b) => b.addEventListener('click', () => deleteKnowledgeDoc(b.dataset.id, b.dataset.title, b)));
  }

  document.addEventListener('DOMContentLoaded', () => {
    initProjectsPage();
    initPromptsPage();
    initKnowledgePage();
  });
})();
