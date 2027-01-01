/* ==========================================================================
   Relift — Website behavior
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

    /* Back to top visibility */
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

  /* --- Reveal on scroll --- */
  const observer = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (entry.isIntersecting) {
        entry.target.classList.add('visible');
        observer.unobserve(entry.target);
      }
    });
  }, { threshold: 0.12, rootMargin: '0 0 -60px 0' });

  document.querySelectorAll('.feature-card, .step, .download-card, .trust-card, .faq-item, .section-head, .play-card').forEach(function (el) {
    el.classList.add('reveal');
    observer.observe(el);
  });

  /* --- Count-up animation for hero stats --- */
  const countEls = document.querySelectorAll('.count-up');
  const countObserver = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (entry.isIntersecting) {
        const el = entry.target;
        const target = +el.getAttribute('data-target');
        let start = 0;
        const duration = 1200;
        const startTime = performance.now();

        function count(now) {
          const elapsed = now - startTime;
          const progress = Math.min(elapsed / duration, 1);
          const value = Math.floor(progress * target);
          el.textContent = value;
          if (progress < 1) {
            requestAnimationFrame(count);
          } else {
            el.textContent = target;
          }
        }

        requestAnimationFrame(count);
        countObserver.unobserve(el);
      }
    });
  }, { threshold: 0.6 });

  countEls.forEach(function (el) {
    countObserver.observe(el);
  });

  /* --- Three.js 3D background --- */
  function init3DBackground() {
    const canvas = document.getElementById('hero-canvas');
    if (!canvas) return;

    let scene, camera, renderer, groups = [];
    let mouseX = 0, mouseY = 0;
    let windowHalfX = window.innerWidth / 2;
    let windowHalfY = window.innerHeight / 2;

    function init() {
      scene = new THREE.Scene();

      camera = new THREE.PerspectiveCamera(55, window.innerWidth / window.innerHeight, 0.1, 1000);
      camera.position.z = 55;

      const clusterCount = 5;
      for (let i = 0; i < clusterCount; i++) {
        const group = new THREE.Group();
        const count = 10 + Math.floor(Math.random() * 12);
        const geometry = new THREE.IcosahedronGeometry(0.4, 1);
        const material = new THREE.MeshStandardMaterial({
          color: 0x6366f1,
          emissive: 0x2d2d5a,
          emissiveIntensity: 0.6,
          roughness: 0.35,
          metalness: 0.35,
          transparent: true,
          opacity: 0.7
        });

        for (let j = 0; j < count; j++) {
          const mesh = new THREE.Mesh(geometry, material);
          mesh.position.set(
            (Math.random() - 0.5) * 70,
            (Math.random() - 0.5) * 70,
            (Math.random() - 0.5) * 70
          );
          mesh.rotation.set(Math.random() * Math.PI, Math.random() * Math.PI, 0);
          mesh.scale.setScalar(0.4 + Math.random() * 0.8);
          mesh.userData = {
            rotX: (Math.random() - 0.5) * 0.015,
            rotY: (Math.random() - 0.5) * 0.015,
            floatY: (Math.random() - 0.5) * 0.012,
            baseY: mesh.position.y,
            driftX: (Math.random() - 0.5) * 0.008
          };
          group.add(mesh);
        }

        group.position.set(
          (Math.random() - 0.5) * 90,
          (Math.random() - 0.5) * 70,
          0
        );
        scene.add(group);
        groups.push(group);
      }

      // Lights
      const ambient = new THREE.AmbientLight(0xffffff, 0.4);
      scene.add(ambient);

      const pointLight = new THREE.PointLight(0x6366f1, 2, 120);
      pointLight.position.set(12, 12, 18);
      scene.add(pointLight);

      const pointLight2 = new THREE.PointLight(0xa855f7, 1.6, 120);
      pointLight2.position.set(-12, -12, 18);
      scene.add(pointLight2);

      renderer = new THREE.WebGLRenderer({ canvas: canvas, alpha: true, antialias: true });
      renderer.setSize(window.innerWidth, window.innerHeight);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
      renderer.toneMapping = THREE.ReinhardToneMapping;

      window.addEventListener('resize', onWindowResize, false);
      window.addEventListener('mousemove', onMouseMove, { passive: true });

      animate();
    }

    function onWindowResize() {
      windowHalfX = window.innerWidth / 2;
      windowHalfY = window.innerHeight / 2;
      camera.aspect = window.innerWidth / window.innerHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(window.innerWidth, window.innerHeight);
    }

    function onMouseMove(event) {
      mouseX = (event.clientX - windowHalfX) / 500;
      mouseY = (event.clientY - windowHalfY) / 500;
    }

    function animate() {
      requestAnimationFrame(animate);

      const time = Date.now() * 0.001;

      groups.forEach(function (group) {
        group.rotation.x += 0.006;
        group.rotation.y += 0.004;
        group.position.y += Math.sin(time + group.position.x) * 0.018;
        group.position.x += Math.cos(time * 0.7 + group.position.y) * 0.01;
      });

      camera.position.x += (mouseX * 2 - camera.position.x) * 0.04;
      camera.position.y += (-mouseY * 2 - camera.position.y) * 0.04;
      camera.lookAt(scene.position);

      renderer.render(scene, camera);
    }

    init();
  }

  window.addEventListener('load', function () {
    init3DBackground();
  });

})();
