/* GAP Flagship Landing Page interactive logic (EN / VI)
 * - IntersectionObserver reveal motion (transform + opacity only)
 * - Showcase 4-tab switcher with plate crossfade
 * - Live Supergraph Router & Token Calculator with exact Undo (Ctrl+Z) & Reset
 * - Index-with-preview motion switcher
 * - Film Play/Pause + Mute controls
 * - Open CTA dialog live command generator + copy feedback
 */
"use strict";

(function () {
  const lang = document.body?.dataset.lang === "vi" ? "vi" : "en";
  const liveStatus = document.getElementById("live-status");

  function announce(msg) {
    if (liveStatus) {
      liveStatus.textContent = msg;
    }
  }

  // 1. Staggered reveal motion (never stays hidden on reduced motion or no-JS)
  const revealEls = Array.from(document.querySelectorAll("[data-reveal]"));
  const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
  if (reduced || !("IntersectionObserver" in window)) {
    revealEls.forEach((el) => el.classList.add("is-in"));
  } else {
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-in");
            io.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.08, rootMargin: "0px 0px -32px 0px" }
    );
    revealEls.forEach((el) => {
      const r = el.getBoundingClientRect();
      if (r.top < window.innerHeight * 0.96) {
        el.classList.add("is-in");
      } else {
        io.observe(el);
      }
    });
  }

  // 2. Showcase 4-tab switcher
  const scDataNode = document.getElementById("showcase-data");
  const scImg = document.getElementById("showcase-plate-img");
  const scTitle = document.getElementById("showcase-title");
  const scDesc = document.getElementById("showcase-desc");
  const scSpec = document.getElementById("showcase-spec");
  const scTabs = Array.from(document.querySelectorAll("[data-showcase-tab]"));

  if (scDataNode && scImg && scTitle && scDesc && scSpec && scTabs.length) {
    const scItems = JSON.parse(scDataNode.textContent || "[]");
    function selectShowcase(idx) {
      const item = scItems[idx];
      if (!item) return;
      scTabs.forEach((btn, i) => {
        btn.setAttribute("aria-selected", i === idx ? "true" : "false");
      });
      scImg.classList.add("is-swapping");
      window.setTimeout(() => {
        scImg.src = item.img;
        scImg.alt = item.alt;
        scImg.classList.remove("is-swapping");
      }, reduced ? 0 : 120);
      scTitle.textContent = item.title;
      scDesc.textContent = item.desc;
      scSpec.textContent = item.spec;
      announce(item.title);
    }
    scTabs.forEach((btn, i) => {
      btn.addEventListener("click", () => selectShowcase(i));
    });
  }

  // 3. Live Supergraph Router & Token Calculator with exact Undo (Ctrl+Z) & Reset
  const PRESETS = {
    rust_fp: {
      suite: "cross_branch_join",
      n: 1000,
      cached: false,
      toml: `[[branches]]\nid = "repo_ast"\nprotocol = "code"\ntrust = "T0"\n[branches.code]\nretrieval_mode = "vectorless" # 40 langs (incl. 10 FP)`,
    },
    uno_live: {
      suite: "cross_branch_join",
      n: 200,
      cached: false,
      toml: `[[branches]]\nid = "office_uno"\nprotocol = "docs"\ntrust = "T1"\n[branches.docs.uno_bridge]\nendpoint = "http://127.0.0.1:2080"\nallow_loopback_http = true`,
    },
    video_ai: {
      suite: "discovery_scaling",
      n: 500,
      cached: false,
      toml: `[[branches]]\nid = "media_gen"\nprotocol = "media"\ntrust = "T1"\n[branches.media]\nmax_cost_micros = 500000\nrequire_approval_above_micros = 250000`,
    },
    omni_mcp: {
      suite: "api_lookup",
      n: 50,
      cached: true,
      toml: `[[branches]]\nid = "omni_rust"\nprotocol = "mcp"\ntrust = "T1"\n[branches.mcp]\ntransport = "stdio" # CMP-010 version negotiation`,
    },
  };

  function calcMetrics(suite, n, cached) {
    const directSchema = Math.round(n * 203.421);
    const gapSchema = 651;
    let directTok = directSchema;
    let gapTok = gapSchema;
    if (suite === "cross_branch_join") {
      directTok = Math.round(directSchema * 4 * (cached ? 0.1 : 1) + 4600);
      gapTok = Math.round((gapSchema + 2800) * (cached ? 0.15 : 1) + 900);
    } else if (suite === "api_lookup") {
      directTok = Math.round(directSchema * (cached ? 0.1 : 1) + 180);
      gapTok = Math.round((gapSchema + 1900) * (cached ? 0.18 : 1) + 210);
    } else {
      directTok = Math.round(directSchema * (cached ? 0.1 : 1));
      gapTok = Math.round(gapSchema * (cached ? 0.1 : 1));
    }
    if (suite === "discovery_scaling") {
      gapTok = cached ? Math.max(65, Math.round(gapSchema * 0.1)) : gapSchema;
    }
    const savingsPct = ((1 - gapTok / Math.max(1, directTok)) * 100);
    return { directTok, gapTok, savingsPct };
  }

  const rSuite = document.getElementById("router-suite");
  const rScale = document.getElementById("router-scale");
  const rScaleVal = document.getElementById("router-scale-val");
  const rCached = document.getElementById("router-cached");
  const rUndo = document.getElementById("router-undo");
  const rReset = document.getElementById("router-reset");
  const rGapOut = document.getElementById("router-gap-tok");
  const rDirectOut = document.getElementById("router-direct-tok");
  const rGainOut = document.getElementById("router-gain");
  const rBarGap = document.getElementById("router-bar-gap");
  const rBarDirect = document.getElementById("router-bar-direct");
  const rToml = document.getElementById("router-toml");
  const presetBtns = Array.from(document.querySelectorAll("[data-preset]"));

  if (rSuite && rScale && rScaleVal && rCached && rGapOut && rDirectOut && rGainOut && rToml) {
    const INITIAL = { suite: "cross_branch_join", n: 1000, cached: false, preset: "rust_fp" };
    let state = { ...INITIAL };
    const undoStack = [];

    function fmt(num) {
      return num.toLocaleString(lang === "vi" ? "vi-VN" : "en-US");
    }

    function renderRouter() {
      rSuite.value = state.suite;
      rScale.value = String(state.n);
      rScaleVal.textContent = fmt(state.n);
      rCached.checked = state.cached;
      presetBtns.forEach((b) => {
        b.setAttribute("aria-pressed", b.dataset.preset === state.preset ? "true" : "false");
      });
      if (rUndo) rUndo.disabled = undoStack.length === 0;

      const { directTok, gapTok, savingsPct } = calcMetrics(state.suite, state.n, state.cached);
      rGapOut.textContent = `${fmt(gapTok)} tok`;
      rDirectOut.textContent = `${fmt(directTok)} tok`;
      if (savingsPct >= 0) {
        rGainOut.textContent = `-${savingsPct.toFixed(1)}%`;
      } else {
        rGainOut.textContent = lang === "vi" ? `Direct +${Math.abs(savingsPct).toFixed(0)}%` : `Direct wins`;
      }
      const maxVal = Math.max(gapTok, directTok, 1);
      if (rBarDirect) rBarDirect.style.width = `${Math.max(4, (directTok / maxVal) * 100).toFixed(1)}%`;
      if (rBarGap) rBarGap.style.width = `${Math.max(3, (gapTok / maxVal) * 100).toFixed(1)}%`;
      const preset = PRESETS[state.preset] || PRESETS.rust_fp;
      rToml.textContent = preset.toml;
    }

    function updateState(patch) {
      undoStack.push({ ...state });
      if (undoStack.length > 40) undoStack.shift();
      state = { ...state, ...patch };
      renderRouter();
    }

    rSuite.addEventListener("change", () => updateState({ suite: rSuite.value }));
    rScale.addEventListener("change", () => updateState({ n: Number(rScale.value) }));
    rScale.addEventListener("input", () => {
      rScaleVal.textContent = fmt(Number(rScale.value));
      const { directTok, gapTok, savingsPct } = calcMetrics(state.suite, Number(rScale.value), state.cached);
      rGapOut.textContent = `${fmt(gapTok)} tok`;
      rDirectOut.textContent = `${fmt(directTok)} tok`;
      rGainOut.textContent = savingsPct >= 0 ? `-${savingsPct.toFixed(1)}%` : (lang === "vi" ? `Direct +${Math.abs(savingsPct).toFixed(0)}%` : "Direct wins");
      const maxVal = Math.max(gapTok, directTok, 1);
      if (rBarDirect) rBarDirect.style.width = `${Math.max(4, (directTok / maxVal) * 100).toFixed(1)}%`;
      if (rBarGap) rBarGap.style.width = `${Math.max(3, (gapTok / maxVal) * 100).toFixed(1)}%`;
    });
    rCached.addEventListener("change", () => updateState({ cached: rCached.checked }));
    presetBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.preset;
        const p = PRESETS[key];
        if (!p) return;
        updateState({ suite: p.suite, n: p.n, cached: p.cached, preset: key });
        announce(btn.textContent || key);
      });
    });

    function undo() {
      if (undoStack.length === 0) return;
      state = undoStack.pop();
      renderRouter();
      announce(lang === "vi" ? "Đã hoàn tác" : "Undone");
    }

    if (rUndo) rUndo.addEventListener("click", undo);
    if (rReset) {
      rReset.addEventListener("click", () => {
        undoStack.push({ ...state });
        state = { ...INITIAL };
        renderRouter();
        announce(lang === "vi" ? "Đã đặt lại" : "Reset to default");
      });
    }

    document.addEventListener("keydown", (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "z" && !e.shiftKey) {
        const tag = (document.activeElement?.tagName || "").toLowerCase();
        if (tag !== "input" && tag !== "textarea") {
          if (undoStack.length > 0) {
            e.preventDefault();
            undo();
          }
        }
      }
    });

    renderRouter();
  }

  // 4. Signature motion: Index with preview + 4-plate gallery
  const idxRows = Array.from(document.querySelectorAll("[data-preview-img]"));
  const galBtns = Array.from(document.querySelectorAll("[data-gal-idx]"));
  const idxImg = document.getElementById("index-preview-img");
  const idxCap = document.getElementById("index-preview-cap");

  if (idxRows.length && idxImg && idxCap) {
    function activateIdx(i) {
      const btn = idxRows[i];
      if (!btn) return;
      idxRows.forEach((b, k) => b.setAttribute("aria-pressed", k === i ? "true" : "false"));
      galBtns.forEach((g, k) => g.setAttribute("aria-pressed", k === i ? "true" : "false"));
      idxImg.style.opacity = reduced ? "1" : "0.35";
      window.setTimeout(() => {
        idxImg.src = btn.dataset.previewImg || idxImg.src;
        idxImg.alt = btn.dataset.previewAlt || idxImg.alt;
        idxCap.textContent = btn.dataset.previewCap || "";
        idxImg.style.opacity = "1";
      }, reduced ? 0 : 90);
    }
    idxRows.forEach((btn, i) => {
      btn.addEventListener("mouseenter", () => activateIdx(i));
      btn.addEventListener("focus", () => activateIdx(i));
      btn.addEventListener("click", () => activateIdx(i));
    });
    galBtns.forEach((g, i) => {
      g.addEventListener("click", () => activateIdx(i));
    });
  }

  // 5. Film controls
  const film = document.getElementById("gap-promo-video");
  const filmPlay = document.getElementById("film-play-btn");
  const filmMute = document.getElementById("film-mute-btn");
  if (film && filmPlay && filmMute) {
    filmPlay.addEventListener("click", () => {
      if (film.paused) {
        film.play().catch(() => {});
        filmPlay.textContent = lang === "vi" ? "Tạm dừng" : "Pause film";
      } else {
        film.pause();
        filmPlay.textContent = lang === "vi" ? "Phát video" : "Play film";
      }
    });
    filmMute.addEventListener("click", () => {
      film.muted = !film.muted;
      filmMute.setAttribute("aria-pressed", film.muted ? "true" : "false");
      filmMute.textContent = film.muted
        ? (lang === "vi" ? "Bật tiếng" : "Unmute")
        : (lang === "vi" ? "Tắt tiếng" : "Mute");
    });
  }

  // 6. CTA open dialog command generator
  const ctaName = document.getElementById("cta-proj-name");
  const ctaCmd = document.getElementById("cta-cmd-out");
  const ctaCopy = document.getElementById("cta-copy-btn");
  const segBtns = Array.from(document.querySelectorAll("[data-cta-mode]"));
  if (ctaName && ctaCmd && ctaCopy && segBtns.length) {
    let mode = "cli";
    function sanitizeName(v) {
      return (v || "shop-gw").trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "shop-gw";
    }
    function renderCta() {
      const slug = sanitizeName(ctaName.value);
      segBtns.forEach((b) => b.setAttribute("aria-pressed", b.dataset.ctaMode === mode ? "true" : "false"));
      if (mode === "cli") {
        ctaCmd.textContent = `cargo install --git https://github.com/vnknowledge2014/GraphProtocol gap-cli --locked\ngap init ${slug} && gap doctor --config ${slug}/gap.toml`;
      } else {
        ctaCmd.textContent = `mkdir -p ${slug}/.agent/skills\ncurl -sSL https://vnknowledge2014.github.io/GraphProtocol/skills/gap-protocol.zip -o gap-skill.zip\nunzip gap-skill.zip -d ${slug}/.agent/skills/`;
      }
    }
    segBtns.forEach((b) => b.addEventListener("click", () => {
      mode = b.dataset.ctaMode || "cli";
      renderCta();
    }));
    ctaName.addEventListener("input", renderCta);
    ctaCopy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(ctaCmd.textContent || "");
        const prev = ctaCopy.textContent;
        ctaCopy.textContent = lang === "vi" ? "Đã sao chép lệnh" : "Command copied";
        announce(ctaCopy.textContent);
        window.setTimeout(() => { ctaCopy.textContent = prev; }, 1600);
      } catch (_err) {
        announce(lang === "vi" ? "Chọn lệnh để sao chép" : "Select command to copy");
      }
    });
    renderCta();
  }
})();
