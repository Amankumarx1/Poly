(function () {
  'use strict';

  function bindEvents() {
    const searchInput = document.getElementById('admin-user-search');
    if (searchInput) {
      searchInput.addEventListener('input', () => {
        const q = searchInput.value.trim().toLowerCase();
        document.querySelectorAll('#admin-users-tbody tr[data-user-id]').forEach((tr) => {
          const hay = tr.getAttribute('data-search') || '';
          tr.classList.toggle('poly-hidden', Boolean(q && !hay.includes(q)));
        });
      });
    }

    const createBtn = document.getElementById('btn-admin-open-create');
    if (createBtn) {
      createBtn.addEventListener('click', () => window.PolyUI.openModal('admin-create-user-modal', '#admin-new-email'));
    }

    const submitCreateBtn = document.getElementById('btn-admin-submit-create');
    if (submitCreateBtn) {
      submitCreateBtn.addEventListener('click', async () => {
        const email = (document.getElementById('admin-new-email') || {}).value.trim();
        const name = (document.getElementById('admin-new-name') || {}).value.trim();
        const password = (document.getElementById('admin-new-password') || {}).value || '';
        const role = (document.getElementById('admin-new-role') || {}).value || 'user';
        if (!email || password.length < 10) {
          window.PolyUI.toast('Provide a valid email and strong password (10+ characters).', 'warning');
          return;
        }
        submitCreateBtn.disabled = true;
        try {
          const res = await fetch('/api/admin/users', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, name, password, role }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || 'Failed to create user');
          window.PolyUI.toast('User created successfully.', 'success', 1800);
          window.location.reload();
        } catch (err) {
          window.PolyUI.toast(err.message, 'error');
        } finally {
          submitCreateBtn.disabled = false;
        }
      });
    }

    document.querySelectorAll('.chk-admin-user-active').forEach((chk) => {
      chk.addEventListener('change', async () => {
        const uid = chk.dataset.userId;
        const email = chk.dataset.email || 'user';
        try {
          const res = await fetch(`/api/admin/users/${encodeURIComponent(uid)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ is_active: chk.checked }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || 'Failed to update status');
          window.PolyUI.toast(chk.checked ? `Activated ${email}` : `Suspended ${email}`, 'info', 2000);
        } catch (err) {
          chk.checked = !chk.checked;
          window.PolyUI.toast(err.message, 'error');
        }
      });
    });

    document.querySelectorAll('.sel-admin-user-role').forEach((sel) => {
      let prev = sel.value;
      sel.addEventListener('change', async () => {
        const uid = sel.dataset.userId;
        const email = sel.dataset.email || 'user';
        try {
          const res = await fetch(`/api/admin/users/${encodeURIComponent(uid)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ role: sel.value }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || 'Failed to update role');
          prev = sel.value;
          window.PolyUI.toast(`Updated ${email} role to ${sel.value.toUpperCase()}`, 'success', 2000);
        } catch (err) {
          sel.value = prev;
          window.PolyUI.toast(err.message, 'error');
        }
      });
    });

    document.querySelectorAll('.btn-admin-reset-pw').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const uid = btn.dataset.userId;
        const email = btn.dataset.email || 'user';
        const newPw = await window.PolyUI.promptInput({
          title: `Reset Password (${email})`,
          message: 'Enter a strong temporary password (10+ characters):',
          placeholder: 'New strong password...',
          confirmText: 'Set Password',
        });
        if (!newPw) return;
        btn.disabled = true;
        try {
          const res = await fetch(`/api/admin/users/${encodeURIComponent(uid)}/reset-password`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ new_password: newPw }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || 'Password reset failed');
          window.PolyUI.toast(data.message || 'Password updated.', 'success', 2600);
        } catch (err) {
          window.PolyUI.toast(err.message, 'error');
        } finally {
          btn.disabled = false;
        }
      });
    });

    document.querySelectorAll('.btn-admin-delete-user').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const uid = btn.dataset.userId;
        const email = btn.dataset.email || 'this user';
        const ok = await window.PolyUI.confirm({
          title: 'Delete user account?',
          message: `Remove sign-up account "${email}"? Other user records and chats will not be removed.`,
          confirmText: 'Delete User',
          dangerous: true,
        });
        if (!ok) return;
        btn.disabled = true;
        try {
          const res = await fetch(`/api/admin/users/${encodeURIComponent(uid)}`, { method: 'DELETE' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || 'Failed to delete user');
          const row = document.querySelector(`#admin-users-tbody tr[data-user-id="${CSS.escape(uid)}"]`);
          if (row) row.remove();
          const cntEl = document.getElementById('admin-stat-users');
          if (cntEl) cntEl.textContent = String(document.querySelectorAll('#admin-users-tbody tr[data-user-id]').length);
          window.PolyUI.toast(data.message || 'User deleted.', 'success', 2200);
        } catch (err) {
          window.PolyUI.toast(err.message, 'error');
          btn.disabled = false;
        }
      });
    });

    const revokeBtn = document.getElementById('btn-admin-revoke-global');
    if (revokeBtn) {
      revokeBtn.addEventListener('click', async () => {
        const ok = await window.PolyUI.confirm({
          title: 'Revoke all sessions globally?',
          message: 'Every user across all devices will be required to sign in again immediately.',
          confirmText: 'Revoke All Sessions',
          dangerous: true,
        });
        if (!ok) return;
        revokeBtn.disabled = true;
        try {
          const res = await fetch('/api/auth/logout-all', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ scope: 'global' }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || 'Failed to revoke sessions');
          window.PolyUI.toast('Global session epoch rotated.', 'success', 2600);
        } catch (err) {
          window.PolyUI.toast(err.message, 'error');
        } finally {
          revokeBtn.disabled = false;
        }
      });
    }

    const backupBtn = document.getElementById('btn-admin-backup-db');
    if (backupBtn) {
      backupBtn.addEventListener('click', async () => {
        backupBtn.disabled = true;
        try {
          const res = await fetch('/api/database/backup', { method: 'POST' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || 'Backup failed');
          window.PolyUI.toast(`Encrypted snapshot created: ${data.file || 'backups/'}`, 'success', 3200);
        } catch (err) {
          window.PolyUI.toast(err.message, 'error');
        } finally {
          backupBtn.disabled = false;
        }
      });
    }

    const refreshBtn = document.getElementById('btn-admin-refresh-audit');
    if (refreshBtn) {
      refreshBtn.addEventListener('click', async () => {
        refreshBtn.disabled = true;
        try {
          const res = await fetch('/api/admin/audit-logs');
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || 'Failed to load audit logs');
          const tbody = document.getElementById('admin-audit-tbody');
          if (tbody) {
            tbody.innerHTML = '';
            const entries = data.entries || [];
            if (!entries.length) {
              const tr = document.createElement('tr');
              tr.innerHTML = '<td colspan="5" class="text-center text-muted poly-p-24">No security audit events recorded yet.</td>';
              tbody.appendChild(tr);
            } else {
              entries.forEach((item) => {
                const tr = document.createElement('tr');
                const c1 = document.createElement('td');
                const code = document.createElement('code');
                code.textContent = `#${item.seq || ''}`;
                c1.appendChild(code);
                const c2 = document.createElement('td');
                c2.className = 'text-muted poly-text-12';
                c2.textContent = item.ts || '-';
                const c3 = document.createElement('td');
                const badge = document.createElement('span');
                badge.className = 'badge badge-model';
                badge.textContent = item.event || '';
                c3.appendChild(badge);
                const c4 = document.createElement('td');
                c4.textContent = item.actor || '-';
                const c5 = document.createElement('td');
                c5.className = 'poly-text-12';
                c5.textContent = item.detail || '-';
                tr.append(c1, c2, c3, c4, c5);
                tbody.appendChild(tr);
              });
            }
          }
          window.PolyUI.toast(data.chain_ok ? 'Audit log chain verified.' : 'Audit log chain warning.', data.chain_ok ? 'success' : 'warning', 2200);
        } catch (err) {
          window.PolyUI.toast(err.message, 'error');
        } finally {
          refreshBtn.disabled = false;
        }
      });
    }
  }

  document.addEventListener('DOMContentLoaded', bindEvents);
})();
