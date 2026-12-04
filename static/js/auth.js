/**
 * auth.js — CSP-compliant interactions for Poly Authentication (/login)
 * Handles mode transitions (Sign in / Create local account / Forgot password),
 * password visibility toggles, and Auth0 setup guidance toggle.
 */
(function () {
  function setMode(mode) {
    const valid = ['login', 'register', 'forgot', 'reset'].includes(mode) ? mode : 'login';
    document.querySelectorAll('[data-auth-view]').forEach((el) => {
      el.classList.toggle('poly-hidden', el.getAttribute('data-auth-view') !== valid);
    });
    const heading = document.getElementById('poly-auth-heading');
    const sub = document.getElementById('poly-auth-sub');
    if (heading && sub) {
      if (valid === 'register') {
        heading.textContent = 'Create local account';
        sub.textContent = 'Start your personal Poly AI workspace.';
      } else if (valid === 'reset') {
        heading.textContent = 'Choose new password';
        sub.textContent = 'Set a strong password to regain access to your workspace.';
      } else if (valid === 'forgot') {
        heading.textContent = 'Reset password';
        sub.textContent = 'Enter your email for a single-use recovery link.';
      } else {
        heading.textContent = 'Welcome back';
        sub.textContent = 'Sign in to continue to your Poly workspace.';
      }
    }
    if (valid !== 'reset') {
      try {
        const url = new URL(window.location.href);
        if (valid === 'login') {
          url.searchParams.delete('mode');
        } else {
          url.searchParams.set('mode', valid);
        }
        window.history.replaceState({}, '', url.toString());
      } catch (_) {}
    }
    const focusTarget = document.querySelector(`[data-auth-view="${valid}"] input:not([type="hidden"])`);
    if (focusTarget) setTimeout(() => focusTarget.focus(), 20);
  }

  document.addEventListener('DOMContentLoaded', () => {
    const initialMode = (document.getElementById('poly-auth-card')?.dataset.initialMode || 'login').trim();
    if (initialMode && initialMode !== 'login') {
      setMode(initialMode);
    }

    document.querySelectorAll('[data-auth-switch]').forEach((btn) => {
      btn.addEventListener('click', () => {
        setMode(btn.getAttribute('data-auth-switch') || 'login');
      });
    });

    document.querySelectorAll('[data-toggle-password]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const targetId = btn.getAttribute('data-toggle-password');
        const input = targetId ? document.getElementById(targetId) : null;
        if (!input) return;
        const isMasked = input.type === 'password';
        input.type = isMasked ? 'text' : 'password';
        btn.setAttribute('aria-pressed', isMasked ? 'true' : 'false');
        btn.setAttribute('aria-label', isMasked ? 'Hide password' : 'Show password');
      });
    });

    const googleSetupBtn = document.getElementById('btn-google-setup-toggle');
    const googleSetupPanel = document.getElementById('poly-google-setup-panel');
    if (googleSetupBtn && googleSetupPanel) {
      googleSetupBtn.addEventListener('click', () => {
        const isHidden = googleSetupPanel.classList.toggle('poly-hidden');
        googleSetupBtn.setAttribute('aria-expanded', isHidden ? 'false' : 'true');
      });
    }
  });
})();
