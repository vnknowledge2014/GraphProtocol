/* Obsidian Keynote Interactive Controller — GAP v2.3.0
 * Drives: Hero Canvas2D 3D supergraph, 2-tier cinema theaters (0:42 keynote + chaptered demo),
 * 4-tab porcelain showcase, live router simulator with Undo (Ctrl+Z) & Reset, CTA command builder,
 * and self-hosted GSAP ScrollTrigger reveals (graceful static fallback without JS / reduced-motion).
 */
(() => {
  const dataEl = document.getElementById('gap-landing-data');
  if (!dataEl) return;
  const DATA = JSON.parse(dataEl.textContent || '{}');
  const L = DATA.labels || {};
  const SEP = L.sep || ',';
  const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const fmtInt = (n) => String(Math.round(n)).replace(/\B(?=(\d{3})+(?!\d))/g, SEP);
  const fmtTime = (sec) => {
    const s = Math.max(0, Math.floor(sec || 0));
    const m = Math.floor(s / 60);
    return `${m}:${String(s % 60).padStart(2, '0')}`; // taste-skill-ignore
  };

  // 1. Subtle interactive Canvas2D 3D optical supergraph behind Hero
  const canvas = document.getElementById('hero-graph-canvas');
  if (canvas) {
    const ctx = canvas.getContext('2d');
    const nodes = Array.from({ length: 18 }, (_, i) => ({
      a: (i / 18) * Math.PI * 2,
      r: 0.22 + (i % 3) * 0.13,
      z: (i % 4) * 0.18 + 0.35,
    }));
    let width = 0;
    let height = 0;
    let mx = 0;
    let my = 0;
    let active = true;
    let frame = 0;

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = Math.max(1, rect.width);
      height = Math.max(1, rect.height);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const draw = (t) => {
      ctx.clearRect(0, 0, width, height);
      const cx = width * 0.5 + mx * 22;
      const cy = Math.min(height * 0.28, 280) + my * 16;
      const rx = Math.min(width * 0.44, 560);
      const ry = Math.min(height * 0.26, 220);

      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        const ang = n.a + t * 0.00018 * (i % 2 === 0 ? 1 : -0.7);
        const px = cx + Math.cos(ang) * rx * n.r * 2.1;
        const py = cy + Math.sin(ang) * ry * n.r * 2.2;
        ctx.strokeStyle = 'rgba(99, 179, 255, 0.14)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(px, py);
        ctx.stroke();

        ctx.fillStyle = i % 5 === 0 ? 'rgba(52, 211, 153, 0.55)' : 'rgba(99, 179, 255, 0.52)';
        ctx.beginPath();
        ctx.arc(px, py, 2.2 + n.z * 1.4, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.strokeStyle = 'rgba(99, 179, 255, 0.20)';
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      for (let k = 0; k < 6; k++) {
        const a = (k / 6) * Math.PI * 2 - Math.PI / 2 + t * 0.00012;
        const px = cx + Math.cos(a) * 66;
        const py = cy + Math.sin(a) * 66;
        if (k === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();
      ctx.stroke();
    };

    const tick = (now) => {
      if (!active) return;
      draw(now);
      frame = requestAnimationFrame(tick);
    };

    resize();
    draw(0);
    window.addEventListener('resize', resize, { passive: true });
    if (!prefersReduced) {
      window.addEventListener('pointermove', (e) => {
        mx = (e.clientX / Math.max(1, window.innerWidth) - 0.5) * 2;
        my = (e.clientY / Math.max(1, window.innerHeight) - 0.5) * 2;
      }, { passive: true });
      const io = new IntersectionObserver((entries) => {
        active = entries.some((en) => en.isIntersecting);
        if (active) {
          cancelAnimationFrame(frame);
          frame = requestAnimationFrame(tick);
        }
      });
      io.observe(canvas);
      frame = requestAnimationFrame(tick);
    }
  }

  // 2. Tier 1: Apple-style Keynote Commercial Player (0:42)
  const knVideo = document.getElementById('gap-keynote-video');
  const knPlay = document.getElementById('kn-play-btn');
  const knMute = document.getElementById('kn-mute-btn');
  const knFs = document.getElementById('kn-fs-btn');
  const knTime = document.getElementById('kn-time');
  const heroWatch = document.getElementById('hero-watch-btn');
  const knLangBtns = document.querySelectorAll('[data-kn-lang]');

  if (knVideo && knPlay) {
    const syncKnUi = () => {
      const span = knPlay.querySelector('span');
      if (span) span.textContent = knVideo.paused ? L.play : L.pause;
      if (knMute) knMute.textContent = knVideo.muted ? L.unmute : L.mute;
      if (knTime) {
        const dur = Number.isFinite(knVideo.duration) && knVideo.duration > 0 ? knVideo.duration : 42;
        knTime.textContent = `${fmtTime(knVideo.currentTime)} / ${fmtTime(dur)}`;
      }
    };
    const togglePlay = () => {
      if (knVideo.paused) knVideo.play().catch(() => {});
      else knVideo.pause();
    };
    knPlay.addEventListener('click', togglePlay);
    knVideo.addEventListener('click', togglePlay);
    knVideo.addEventListener('play', syncKnUi);
    knVideo.addEventListener('pause', syncKnUi);
    knVideo.addEventListener('timeupdate', syncKnUi);
    knVideo.addEventListener('loadedmetadata', syncKnUi);
    if (knMute) {
      knMute.addEventListener('click', () => {
        knVideo.muted = !knVideo.muted;
        syncKnUi();
      });
    }
    if (knFs) {
      knFs.addEventListener('click', () => {
        if (knVideo.requestFullscreen) knVideo.requestFullscreen().catch(() => {});
      });
    }
    if (heroWatch) {
      heroWatch.addEventListener('click', () => {
        knVideo.play().catch(() => {});
      });
    }
    knLangBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        const langKey = btn.dataset.knLang;
        const spec = DATA.keynote && DATA.keynote[langKey];
        if (!spec) return;
        const wasPlaying = !knVideo.paused;
        const cur = knVideo.currentTime || 0;
        knLangBtns.forEach((b) => b.classList.toggle('is-active', b === btn));
        knVideo.poster = spec.poster;
        knVideo.src = spec.src;
        knVideo.currentTime = Math.min(cur, 41);
        if (wasPlaying) knVideo.play().catch(() => {});
        syncKnUi();
      });
    });
    syncKnUi();
  }

  // 3. Tier 2: Detailed Feature Walkthrough Demo Theater
  const demoVideo = document.getElementById('gap-promo-video');
  const demoLangBtns = document.querySelectorAll('[data-demo-lang]');
  const chapBtns = document.querySelectorAll('.chap-btn');
  if (demoVideo) {
    demoLangBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        const langKey = btn.dataset.demoLang;
        const spec = DATA.demo && DATA.demo[langKey];
        if (!spec) return;
        const wasPlaying = !demoVideo.paused;
        demoLangBtns.forEach((b) => b.classList.toggle('is-active', b === btn));
        demoVideo.poster = spec.poster;
        demoVideo.src = spec.src;
        demoVideo.currentTime = 0;
        if (wasPlaying) demoVideo.play().catch(() => {});
      });
    });
    chapBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        const sec = Number(btn.dataset.seek || 0);
        demoVideo.currentTime = sec;
        demoVideo.play().catch(() => {});
      });
    });
  }

  // 4. Porcelain 4-Tab Architecture Showcase
  const scTabs = document.querySelectorAll('.sc-tab');
  const scTitle = document.getElementById('showcase-title');
  const scBody = document.getElementById('showcase-body');
  const scMeta = document.getElementById('showcase-meta');
  const scImg = document.getElementById('showcase-plate-img');

  if (scTabs.length && Array.isArray(DATA.tabs)) {
    scTabs.forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.dataset.tabIdx || 0);
        const item = DATA.tabs[idx];
        if (!item) return;
        scTabs.forEach((t, i) => {
          const active = i === idx;
          t.classList.toggle('is-active', active);
          t.setAttribute('aria-selected', String(active));
        });
        if (scImg) scImg.style.opacity = '0.35';
        if (scTitle) scTitle.textContent = item.title;
        if (scBody) scBody.textContent = item.body;
        if (scMeta) scMeta.textContent = item.meta;
        if (scImg) {
          scImg.src = item.img;
          scImg.alt = item.alt;
          requestAnimationFrame(() => { scImg.style.opacity = '1'; });
        }
      });
    });
  }

  // 5. Live Supergraph Router Simulator with Undo (Ctrl+Z) & Reset
  const suiteEl = document.getElementById('router-suite');
  const scaleEl = document.getElementById('router-scale');
  const scaleVal = document.getElementById('router-scale-val');
  const cachedEl = document.getElementById('router-cached');
  const undoBtn = document.getElementById('router-undo');
  const resetBtn = document.getElementById('router-reset');
  const rawEl = document.getElementById('router-raw');
  const gapEl = document.getElementById('router-gap');
  const saveEl = document.getElementById('router-save');
  const meterGap = document.getElementById('router-meter-gap');
  const tomlEl = document.getElementById('router-toml');
  const copyTomlBtn = document.getElementById('router-copy-btn');

  if (suiteEl && scaleEl && cachedEl && tomlEl && Array.isArray(DATA.suites)) {
    const initial = { suite: 0, scale: 250, cached: true };
    let history = [];
    let current = { ...initial };

    const renderRouter = () => {
      const s = DATA.suites[current.suite] || DATA.suites[0];
      const raw = s.rawPerBranch * current.scale;
      const gap = 651;
      const pct = Math.max(0, ((raw - gap) / Math.max(1, raw)) * 100);
      if (scaleVal) scaleVal.textContent = fmtInt(current.scale);
      if (rawEl) rawEl.textContent = fmtInt(raw);
      if (gapEl) gapEl.textContent = fmtInt(gap);
      if (saveEl) saveEl.textContent = `${pct.toFixed(1)}%`;
      if (meterGap) meterGap.style.width = `${Math.max(1.8, (gap / Math.max(1, raw)) * 100).toFixed(2)}%`;
      tomlEl.textContent =
        `[transport_modes]\nenabled = ${s.modes}\n\n[gateway]\nbranches = ${current.scale}\nsnapshot_cache = ${current.cached}\nlmax_rings = ${current.cached}\n${s.extra}\n\n[security]\ncedar_default_deny = true\n`;
      if (undoBtn) undoBtn.disabled = history.length === 0;
    };

    const pushState = (next) => {
      history.push({ ...current });
      if (history.length > 24) history.shift();
      current = next;
      renderRouter();
    };

    suiteEl.addEventListener('change', () => pushState({ ...current, suite: Number(suiteEl.value) }));
    scaleEl.addEventListener('input', () => {
      current = { ...current, scale: Number(scaleEl.value) };
      renderRouter();
    });
    scaleEl.addEventListener('change', () => pushState({ ...current, scale: Number(scaleEl.value) }));
    cachedEl.addEventListener('change', () => pushState({ ...current, cached: cachedEl.checked }));

    const doUndo = () => {
      const prev = history.pop();
      if (!prev) return;
      current = prev;
      suiteEl.value = String(current.suite);
      scaleEl.value = String(current.scale);
      cachedEl.checked = current.cached;
      renderRouter();
    };

    if (undoBtn) undoBtn.addEventListener('click', doUndo);
    if (resetBtn) {
      resetBtn.addEventListener('click', () => {
        history.push({ ...current });
        current = { ...initial };
        suiteEl.value = String(current.suite);
        scaleEl.value = String(current.scale);
        cachedEl.checked = current.cached;
        renderRouter();
      });
    }
    window.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z' && history.length > 0) {
        const tag = (document.activeElement && document.activeElement.tagName) || '';
        if (tag !== 'INPUT' && tag !== 'TEXTAREA') {
          e.preventDefault();
          doUndo();
        }
      }
    });
    if (copyTomlBtn) {
      copyTomlBtn.addEventListener('click', () => {
        if (navigator.clipboard) navigator.clipboard.writeText(tomlEl.textContent || '').catch(() => {});
        copyTomlBtn.textContent = L.copiedToml || 'Copied';
        setTimeout(() => { copyTomlBtn.textContent = L.copyToml || 'Copy TOML'; }, 1500);
      });
    }
    renderRouter();
  }

  // 6. Quickstart CTA command builder
  const ctaInput = document.getElementById('cta-proj-name');
  const ctaPreview = document.getElementById('cta-cmd-preview');
  const ctaBtn = document.getElementById('cta-copy-btn');
  if (ctaInput && ctaPreview && ctaBtn) {
    const cleanName = () => (ctaInput.value || 'my-supergraph').replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 48) || 'my-supergraph';
    const syncCmd = () => {
      ctaPreview.textContent = `gap init ${cleanName()} && cd ${cleanName()} && gap doctor`;
    };
    ctaInput.addEventListener('input', syncCmd);
    ctaBtn.addEventListener('click', () => {
      syncCmd();
      if (navigator.clipboard) navigator.clipboard.writeText(ctaPreview.textContent || '').catch(() => {});
      ctaBtn.textContent = L.copied || 'Copied';
      setTimeout(() => { ctaBtn.textContent = L.copy || 'Copy command'; }, 1500);
    });
  }

  // 7. GSAP ScrollTrigger reveals (graceful static fallback if absent or reduced motion)
  if (!prefersReduced && window.gsap && window.ScrollTrigger) {
    window.gsap.registerPlugin(window.ScrollTrigger);
    window.gsap.utils.toArray('.reveal-item').forEach((el, idx) => {
      window.gsap.fromTo(
        el,
        { opacity: 0.25, y: 24 },
        {
          opacity: 1,
          y: 0,
          duration: 0.65,
          delay: (idx % 3) * 0.05,
          ease: 'power3.out',
          scrollTrigger: {
            trigger: el,
            start: 'top 92%',
            once: true,
          },
        },
      );
    });
    window.gsap.fromTo(
      '.cinema-shell',
      { y: 18, scale: 0.985 },
      { y: 0, scale: 1, duration: 0.85, ease: 'power3.out', clearProps: 'transform' },
    );
  }
})();
