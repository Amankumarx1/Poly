/**
 * Poly Landing Page Interactions (Strict CSP-compliant, zero inline scripts)
 * Handles mobile hamburger navigation, smooth section scrolling, active nav state,
 * and subtle scroll-reveal transitions while honoring prefers-reduced-motion.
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
      const isOpen = menuBtn.getAttribute('aria-expanded') === 'true';
      setMenuOpen(!isOpen);
    });

    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape' && menuBtn.getAttribute('aria-expanded') === 'true') {
        setMenuOpen(false);
        menuBtn.focus();
      }
    });
  }

  // Smooth anchor scrolling within the .poly-landing-page scroll container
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

  // Update sticky navbar backdrop state & active anchor highlight on scroll
  const sectionIds = ['features', 'models', 'how-it-works', 'security'];
  const sections = sectionIds.map(function (id) { return document.getElementById(id); }).filter(Boolean);

  function syncScrollState() {
    if (!scroller) return;
    if (nav) {
      nav.classList.toggle('is-scrolled', scroller.scrollTop > 16);
    }
    const anchorOffset = 180;
    let activeId = '';
    for (let i = 0; i < sections.length; i++) {
      const rect = sections[i].getBoundingClientRect();
      if (rect.top <= anchorOffset) {
        activeId = sections[i].id;
      }
    }
    navLinks.forEach(function (link) {
      const isActive = link.getAttribute('href') === '#' + activeId;
      link.classList.toggle('is-active', isActive);
    });
  }

  if (scroller) {
    scroller.addEventListener('scroll', syncScrollState, { passive: true });
    syncScrollState();
  }

  // Gentle IntersectionObserver scroll reveal (instant when reduced-motion is preferred)
  const prefersReduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (prefersReduced || typeof IntersectionObserver === 'undefined') {
    revealEls.forEach(function (el) { el.classList.add('is-visible'); });
  } else if (revealEls.length) {
    const observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          observer.unobserve(entry.target);
        }
      });
    }, { root: scroller || null, threshold: 0.1 });

    revealEls.forEach(function (el) { observer.observe(el); });
  }
})();
