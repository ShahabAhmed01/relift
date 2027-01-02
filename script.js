/* ==========================================================================
   Relift — Website behavior
   Clean, minimal, no gimmick animations
   ========================================================================== */

(function () {
  'use strict';

  /* --- Theme toggle --- */
  const themeToggle = document.getElementById('theme-toggle');
  const htmlEl = document.documentElement;

  function applyTheme(theme) {
    htmlEl.setAttribute('data-theme', theme);
    const isLight = theme === 'light';
    themeToggle.setAttribute('aria-pressed', isLight);
    themeToggle.querySelectorAll('.theme-icon').forEach(function (icon) {
      icon.setAttribute('data-active', (isLight && icon.classList.contains('sun')) ||
                                     (!isLight && icon.classList.contains('moon')));
    });
    localStorage.setItem('relift-theme', theme);
  }

  const savedTheme = localStorage.getItem('relift-theme');
  const prefersLight = window.matchMedia('(prefers-color-scheme: light)').matches;
  const initialTheme = savedTheme || (prefersLight ? 'light' : 'dark');
  applyTheme(initialTheme);

  themeToggle.addEventListener('click', function () {
    const current = htmlEl.getAttribute('data-theme');
    applyTheme(current === 'light' ? 'dark' : 'light');
  });

  /* --- Mobile navigation --- */
  const toggle = document.getElementById('nav-toggle');
  const nav = document.getElementById('main-nav');

  if (toggle && nav) {
    let open = false;

    toggle.addEventListener('click', function () {
      open = !open;
      toggle.setAttribute('aria-expanded', open);
      nav.classList.toggle('open', open);
    });

    nav.querySelectorAll('a').forEach(function (a) {
      a.addEventListener('click', function () {
        open = false;
        toggle.setAttribute('aria-expanded', 'false');
        nav.classList.remove('open');
      });
    });
  }

  /* --- Header shadow + scroll progress on scroll --- */
  const header = document.getElementById('header');
  const progress = document.querySelector('.scroll-progress');

  function onScroll() {
    const scrolled = window.pageYOffset;
    const winHeight = document.documentElement.scrollHeight - window.innerHeight;
    const pct = winHeight ? (scrolled / winHeight) * 100 : 0;
    if (progress) progress.style.width = pct + '%';

    if (header) {
      header.style.boxShadow = scrolled > 20
        ? '0 4px 20px -6px rgba(0, 0, 0, 0.45)'
        : 'none';
    }

    const btt = document.getElementById('back-to-top');
    if (btt) {
      if (scrolled > 300) btt.classList.add('visible');
      else btt.classList.remove('visible');
    }
  }

  window.addEventListener('scroll', onScroll, { passive: true });
  onScroll();

  /* --- Back to top click --- */
  const btt = document.getElementById('back-to-top');
  if (btt) {
    btt.addEventListener('click', function () {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });
  }

  /* --- Active nav link by section --- */
  const sections = document.querySelectorAll('section[id]');
  const navLinks = document.querySelectorAll('.nav-link[href^="#"]');

  function setActiveLink() {
    let current = '';
    const scrollY = window.pageYOffset;

    sections.forEach(function (section) {
      const sectionTop = section.offsetTop - 140;
      const sectionBottom = sectionTop + section.offsetHeight;
      if (scrollY >= sectionTop && scrollY < sectionBottom) {
        current = section.getAttribute('id');
      }
    });

    navLinks.forEach(function (link) {
      link.classList.toggle('active', link.getAttribute('href') === '#' + current);
    });
  }

  window.addEventListener('scroll', setActiveLink, { passive: true });
  setActiveLink();

  /* --- Copy-to-clipboard for playground --- */
  document.querySelectorAll('.copy-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const text = btn.getAttribute('data-clip');
      navigator.clipboard.writeText(text).then(function () {
        btn.classList.add('copied');
        btn.textContent = 'Copied!';
        setTimeout(function () {
          btn.classList.remove('copied');
          btn.textContent = 'Copy';
        }, 2000);
      });
    });
  });

  /* --- Subtle reveal on scroll --- */
  const observer = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (entry.isIntersecting) {
        entry.target.classList.add('visible');
        observer.unobserve(entry.target);
      }
    });
  }, { threshold: 0.1, rootMargin: '0 0 -50px 0' });

  document.querySelectorAll('.feature-card, .step, .download-card, .trust-card, .faq-item, .section-head, .play-card').forEach(function (el) {
    el.classList.add('reveal');
    observer.observe(el);
  });

})();
