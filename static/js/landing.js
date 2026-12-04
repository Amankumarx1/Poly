/**
 * Poly Landing Page Interactions (Strict CSP-compliant, zero inline scripts/styles)
 * Handles mobile menu, prompt composer launch hook, feature preview tabs, FAQ accordion,
 * smooth scrolling, and subtle IntersectionObserver reveals.
 */
(function () {
  'use strict';

  const scroller = document.querySelector('.poly-landing-page');
  const nav = document.querySelector('.poly-land-nav');
  const menuBtn = document.getElementById('poly-land-menu-btn');
  const mobileMenu = document.getElementById('poly-land-mobile-menu');
  const navLinks = Array.from(document.querySelectorAll('.poly-land-links a[href^="#"], .poly-land-mobile-links a[href^="#"]'));
  const revealEls = Array.from(document.querySelectorAll('[data-reveal]'));

  function setMenuOpen(open) {
    if (!menuBtn || !mobileMenu) return;
    menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    mobileMenu.classList.toggle('poly-hidden', !open);
  }

  if (menuBtn && mobileMenu) {
    menuBtn.addEventListener('click', function () {
      setMenuOpen(menuBtn.getAttribute('aria-expanded') !== 'true');
    });

    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape' && menuBtn.getAttribute('aria-expanded') === 'true') {
        setMenuOpen(false);
        menuBtn.focus();
      }
    });
  }

  // Smooth anchor scrolling within .poly-landing-page
  document.querySelectorAll('.poly-landing-page a[href^="#"]').forEach(function (anchor) {
    anchor.addEventListener('click', function (ev) {
      const id = anchor.getAttribute('href');
      if (!id || id === '#') return;
      const target = document.querySelector(id);
      if (!target) return;
      ev.preventDefault();
      setMenuOpen(false);
      const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      target.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'start' });
    });
  });

  // Hero Prompt Composer: hand off prompt into Poly workspace via localStorage
  const promptInput = document.getElementById('poly-land-prompt-input');
  const promptGoBtn = document.getElementById('poly-land-prompt-go');
  const routerToggleBtn = document.getElementById('poly-land-router-toggle');
  let smartRouterOn = true;

  if (routerToggleBtn) {
    routerToggleBtn.addEventListener('click', function () {
      smartRouterOn = !smartRouterOn;
      routerToggleBtn.setAttribute('aria-pressed', smartRouterOn ? 'true' : 'false');
      routerToggleBtn.classList.toggle('is-active', smartRouterOn);
      const label = routerToggleBtn.querySelector('.poly-router-state');
      if (label) label.textContent = smartRouterOn ? 'Auto-Route On' : 'Manual Model';
    });
  }

  function launchWorkspaceWithPrompt(explicitText) {
    const val = (explicitText !== undefined ? explicitText : (promptInput ? promptInput.value : '')).trim();
    try {
      localStorage.setItem('poly_pending_router', smartRouterOn ? 'auto' : 'manual');
      if (val) {
        localStorage.setItem('poly_pending_prompt', val);
      }
    } catch (_) {}
    const fallbackChat = window.polyUrl('/chat');
    const targetUrl = (promptGoBtn && promptGoBtn.dataset.chatUrl) || fallbackChat;
    window.location.href = targetUrl;
  }

  if (promptGoBtn) {
    promptGoBtn.addEventListener('click', function () {
      launchWorkspaceWithPrompt();
    });
  }

  if (promptInput) {
    promptInput.addEventListener('keydown', function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter') {
        ev.preventDefault();
        launchWorkspaceWithPrompt();
      }
    });
  }

  document.querySelectorAll('[data-land-preset]').forEach(function (chip) {
    chip.addEventListener('click', function () {
      const txt = chip.getAttribute('data-land-preset') || '';
      if (promptInput) {
        promptInput.value = txt;
        promptInput.focus();
      }
    });
  });

  // Feature 01 interactive mockup tabs (Auto-Router | Slash Intents | 5h Pool)
  const previewTabs = Array.from(document.querySelectorAll('[data-preview-tab]'));
  const previewPanes = Array.from(document.querySelectorAll('[data-preview-pane]'));
  previewTabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      const target = tab.getAttribute('data-preview-tab');
      previewTabs.forEach(function (t) {
        const active = t === tab;
        t.classList.toggle('is-active', active);
        t.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      previewPanes.forEach(function (pane) {
        pane.classList.toggle('poly-hidden', pane.getAttribute('data-preview-pane') !== target);
      });
    });
  });

  // FAQ Accordion
  const faqBtns = Array.from(document.querySelectorAll('[data-faq-toggle]'));
  faqBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      const item = btn.closest('.poly-hz-faq-item');
      const ansId = btn.getAttribute('aria-controls');
      const ans = ansId ? document.getElementById(ansId) : null;
      const isOpen = btn.getAttribute('aria-expanded') === 'true';

      faqBtns.forEach(function (otherBtn) {
        if (otherBtn !== btn) {
          otherBtn.setAttribute('aria-expanded', 'false');
          const oItem = otherBtn.closest('.poly-hz-faq-item');
          if (oItem) oItem.classList.remove('is-open');
          const oId = otherBtn.getAttribute('aria-controls');
          const oAns = oId ? document.getElementById(oId) : null;
          if (oAns) oAns.classList.add('poly-hidden');
        }
      });

      btn.setAttribute('aria-expanded', isOpen ? 'false' : 'true');
      if (item) item.classList.toggle('is-open', !isOpen);
      if (ans) ans.classList.toggle('poly-hidden', isOpen);
    });
  });

  // Sticky navbar scroll state + active nav highlight
  const sectionIds = ['features', 'showcase', 'deployment', 'faq', 'security'];
  const sections = sectionIds.map(function (id) { return document.getElementById(id); }).filter(Boolean);

  function syncScrollState() {
    if (!scroller) return;
    if (nav) {
      nav.classList.toggle('is-scrolled', scroller.scrollTop > 20);
    }
    const anchorOffset = 200;
    let activeId = '';
    for (let i = 0; i < sections.length; i++) {
      if (sections[i].getBoundingClientRect().top <= anchorOffset) {
        activeId = sections[i].id;
      }
    }
    navLinks.forEach(function (link) {
      link.classList.toggle('is-active', link.getAttribute('href') === '#' + activeId);
    });
  }

  if (scroller) {
    scroller.addEventListener('scroll', syncScrollState, { passive: true });
    syncScrollState();
  }

  // Low-end device / reduced-motion detection + IntersectionObserver scroll reveal
  const prefersReduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const lowHardware = (typeof navigator.hardwareConcurrency === 'number' && navigator.hardwareConcurrency > 0 && navigator.hardwareConcurrency <= 2) ||
    (typeof navigator.deviceMemory === 'number' && navigator.deviceMemory > 0 && navigator.deviceMemory <= 2) ||
    Boolean(navigator.connection && navigator.connection.saveData);
  const lowPowerMode = prefersReduced || lowHardware;
  if (lowPowerMode) {
    document.documentElement.classList.add('poly-low-power');
  }
  if (lowPowerMode || typeof IntersectionObserver === 'undefined') {
    revealEls.forEach(function (el) { el.classList.add('is-visible'); });
  } else if (revealEls.length) {
    const observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          observer.unobserve(entry.target);
        }
      });
    }, { root: scroller || null, threshold: 0.08 });
    revealEls.forEach(function (el) { observer.observe(el); });
  }
})();
