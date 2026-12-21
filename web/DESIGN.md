# DESIGN.md — Graph Agent Protocol (GAP) Web & Portal Design System

Canonical visual, typographic, component, and accessibility specification for the GAP GitHub Pages Portal (`web/`), aligned with [`VoltAgent/awesome-design-md`](https://github.com/VoltAgent/awesome-design-md), `taste-skill`, and Modern Web Guidance baselines.

---

## 1. Visual Theme & Atmosphere

- **Design Archetype:** **Precision Architectural Monolith** (systems-engineering precision inspired by Linear, Vercel, and Stripe technical developer documentation).
- **Atmosphere:** High-craft engineering workbench. Clean drafting surfaces with hairline `1px` structural borders, calibrated monospace telemetry, crisp inline geometric diagrams, and calm surface stepping instead of decorative neon glows or gradient AI tropes.
- **Bilingual Support:** English (`en`, root `/`) and Vietnamese (`vi`, `/vi/`) share identical spacing grids, asymmetric proportions, and strict diacritic-safe line-height (`1.68` body, `1.14` display).

---

## 2. Color Palette & Roles

All neutrals use cool architectural Zinc/Carbon steps interpolated in `oklab` (`in oklab` for CSS gradients/mixing) to eliminate muddy gray or magenta low-chroma shifts. **Purple/violet (`#6366F1`..`#A855F7`), pure `#000000`, and neon cyan (`#00FFFF`) are strictly banned.**

### Dark Mode (Obsidian Studio — Default Theme)

| Role | Hex / Value | Usage | WCAG Contrast vs Base |
|---|---|---|---|
| `--bg` (Canvas Base) | `#09090B` | Main page canvas (`color-scheme: dark`) | — |
| `--surface` (Elevated Card / Console) | `#111113` | Hero terminal panel, Bento modules, panels | — |
| `--surface-alt` (Secondary Recessed) | `#18181B` | Code wells, table headers, interactive tracks | — |
| `--ink` (Primary Ink) | `#F4F4F5` | Headings, body copy, metric readouts | `17.9:1` on `#09090B` (AAA) |
| `--muted` (Secondary Ink) | `#A1A1AA` | Subtitles, metadata, secondary nav items | `7.9:1` on `#09090B` (AAA) |
| `--accent` (Calibrated Emerald-Teal) | `#2DD4BF` | Active borders, interactive controls, key highlights | `10.4:1` on `#09090B` (AAA) |
| `--accent-ink` (Ink on Solid Accent) | `#042F2E` | Primary CTA button text on `--accent` | `10.2:1` on `#2DD4BF` |
| `--border` (Hairline Grid Line) | `rgba(255, 255, 255, 0.10)` | Structural dividers and cell frames | — |
| `--border-refract` (Top Highlight) | `rgba(255, 255, 255, 0.08)` | `1px` `inset` liquid-glass specular rim | — |

### Light Mode (Architectural Daylight Paper)

| Role | Hex / Value | Usage | WCAG Contrast vs Base |
|---|---|---|---|
| `--bg` (Canvas Base) | `#FAFAFA` | Daylight architectural drafting canvas | — |
| `--surface` (Elevated Surface) | `#FFFFFF` | Bento cells, inspector panels, sidebar cards | — |
| `--surface-alt` (Recessed Surface) | `#F4F4F5` | Secondary tiles, pill tracks, table stripes | — |
| `--ink` (Primary Ink) | `#18181B` | Primary headings & body copy | `16.8:1` on `#FAFAFA` (AAA) |
| `--muted` (Secondary Ink) | `#52525B` | Subtitles, timestamps, captions | `6.8:1` on `#FAFAFA` (AAA) |
| `--accent` (Calibrated Emerald-Teal) | `#0F766E` | Links, focus rings, active chips, CTAs | `5.3:1` on `#FFFFFF` (AA+) |
| `--accent-ink` (Ink on Solid Accent) | `#FFFFFF` | Primary button label on `#0F766E` | `5.5:1` on `#0F766E` (AA+) |
| `--border` (Hairline Grid Line) | `#E4E4E7` | Crisp architectural borders | — |

### Semantic Status Tokens (`in oklab` Soft Fills)

- `--ok`: `#15803D` (light) / `#4ADE80` (dark)
- `--warn`: `#B45309` (light) / `#FBBF24` (dark)
- `--danger`: `#B91C1C` (light) / `#F87171` (dark)

---

## 3. Typography Rules

- **Sans / Display Stack (Bans `Inter` explicitly):**
  `'Geist', 'Plus Jakarta Sans', 'Outfit', -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif`
- **Monospace / Telemetry Stack:**
  `'Geist Mono', 'JetBrains Mono', ui-monospace, 'SFMono-Regular', Menlo, monospace`
- **Numeric Discipline:** `font-variant-numeric: tabular-nums` MUST be applied to all KPI metrics, token counts, latency benchmarks, tables, step counters, and version badges (`v2.0.0`, `1,830+`, `90.4 µs`, `59/59`).
- **Fluid Scale & Ratio Guardrail (WCAG 1.4.4):**
  - Display Hero `h1`: `clamp(2.05rem, 1.4rem + 2.4vw, 3.1rem)` (`line-height: 1.12`, `letter-spacing: -0.03em`, max <= 1.52x min so 500% zoom always reaches >= 200%).
  - Section `h2`: `clamp(1.38rem, 1.18rem + 0.65vw, 1.78rem)` (`line-height: 1.24`, `letter-spacing: -0.02em`).
  - Body prose: `1rem` (`16px` root relative), `line-height: 1.65`, constrained to `max-inline-size: 68ch`, `text-wrap: pretty`; headlines use `text-wrap: balance`.
  - Fixed `height` / `block-size` on text-bearing controls is forbidden; use `min-block-size` + padding (`36px+` interactive targets).

---

## 4. Component Stylings

- **Liquid-Glass Topbar (`.topbar`):** Sticky `62px` min-block-size header with `backdrop-filter: blur(16px)`, `color-mix(in oklab, var(--bg) 84%, transparent)`, and `inset 0 -1px 0 var(--border)`. Contains geometric brand crest (`svg`), `/` / `Ctrl+K` live search popover, EN/VI language switcher, `DESIGN.md` reference link, and geometric SVG light/dark toggle.
- **Asymmetric Split Architectural Hero (`.hero-split`):** Left `1.15fr` engineering manifesto (release badge, crisp `h1`, high-density value proposition, dual CTA actions, and 4-column hairline `border-inline-start` telemetry strip); Right `0.85fr` interactive Obsidian **Supergraph Console** card showing progressive GraphQL/MCP/Bend tree-fold execution flow.
- **Asymmetric Bento 2.0 Grid (`.bento-grid`):** 12-column responsive Bento mosaic (`8 + 4` and `4 + 8` asymmetrical spans on desktop; clean `1fr` single-column stack on `< 960px`) pairing domain tracks with live interactive telemetry previews.
- **Tactile Buttons & Chips:** `min-block-size: 2.35rem`, `border-radius: 8px`, GPU-composited `transform`/`border-color`/`background-color` hover micro-lift (`translateY(-1px)`), and tactile `:active { transform: scale(0.98); }` detent.
- **Glossary Toggletips (`.gloss-wrap`, `.gloss-trigger`, `.gloss-pop`):** Inline `button[interestfor][popovertarget][popover="hint"]` toggletips with calibrated `@supports (position-area: top)` placement and bounded viewport positioning fallback (`wireGlossaryToggletips()` in `web/app.js`).
- **Editorial Diagrams (`.diagram-scroll`, `diagram-design`):** Strict `4px` layout grid, orthogonal right-angle connectors drawn beneath entity boxes, opaque edge-label masks, `<title>` + `<desc>` + `aria-labelledby`, and horizontal `.diagram-scroll` wrapping without shrinking prose readability.
- **Interactive Visual Primer Stage (`.primer-stage`):** Off-screen rendered conservatively via `content-visibility: auto; contain-intrinsic-size: auto 620px;`, featuring discrete timeline buttons, clickable `[data-node]` SVG components, Wire Packet Inspector (`<pre><code>`), and automatic timer pausing (`contentvisibilityautostatechange` + `IntersectionObserver`).
- **Interactive Tour of GAP Split-Pane (`.tour-workspace`):** `290px` curriculum list beside live query/variables sandbox + WAI-ARIA output tabs (`Response JSON`, `Packet Trace`, `Check Result`), collapsing cleanly to single-column stack at `<= 960px`.
- **AI Agent Skill Download Hub (`.skill-hub-box`, `.skill-hub-stats`):** Self-contained `agentskills.io` bundle summary (`gap-protocol.zip` + live `SKILL.md` preview) adhering strictly to tabular stats and Zinc/Emerald surface hierarchy.
- **Interactive Deep-Wiki (`.wiki-toolbar`, `.wiki-concept-grid`, `#wiki-graph-svg`):** Keyboard-accessible Knowledge Graph SVG filter nodes (`[data-wiki-topic]`), A–Z concept cards with clickable backlinks (`.wiki-backlink`), and client-side live filtering across all 59 ADRs and 49 `GAP_*` error codes.
- **Deferred Heavy Sections (`.heavy-section-deferred`):** Below-the-fold promo videos and large interactive frames use `content-visibility: auto` and `preload="none"` for fast initial paint (`LCP`).
- **Focus Visibility (WCAG 2.4.7 / 1.4.11):** `:where(a, button, input, select, summary, [tabindex]):focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }` with `@media (forced-colors: active)` fallback.

---

## 5. Layout Principles

- **Outer Shell:** `max-inline-size: 1460px` centered workspace.
- **Documentation 3-Zone Grid:** `268px` sticky left sidebar (`calc(100svh - 62px)`), fluid center reading lane (`min(100%, 920px)` with `68ch` prose measure), and `220px` sticky right `On This Page` TOC rail.
- **Viewport Safety:** Strictly uses `min-block-size: 100svh` and `100%` inline sizing (`100vh` and `100vw` are prohibited to eliminate mobile scrollbar overflow).
- **Root Document Scroll:** `scrollbar-gutter: stable` and `accent-color` set natively; `scrollbar-color` uses `light-dark()` / theme tokens and is never animated.

---

## 6. Depth & Elevation

- **Dark Surface Elevation:** Uses controlled luminance steps (`#09090B` -> `#111113` -> `#18181B`) + `1px` specular top inner highlight (`inset 0 1px 0 var(--border-refract)`) instead of heavy opaque drop shadows.
- **Light Surface Elevation:** Subtle two-layer ambient occlusion (`0 1px 2px rgba(24, 24, 27, 0.05), 0 8px 24px -10px rgba(24, 24, 27, 0.08)`), rising softly only on interactive hover inside `@media (prefers-reduced-motion: no-preference)`.

---

## 7. Do's and Don'ts (`taste-skill` Guardrails)

| Do | Don't (Banned Anti-Patterns) |
|---|---|
| Use **1** primary accent (`#0F766E` / `#2DD4BF`) + Zinc neutral hierarchy | Never use purple/indigo neon glows (`#6366F1`..`#A855F7`), multi-color gradients on cards, or pure `#000000` voids |
| Use `'Geist'` / `'Plus Jakarta Sans'` / `'JetBrains Mono'` + `tabular-nums` | Never declare `'Inter'` in CSS or SVG typography |
| Use inline `<svg aria-hidden="true">` geometric icons | Never render raw Unicode emojis (`🚀`, `✨`, `☽`, `☀`, `⚠`) in UI chrome or content cards |
| Use Asymmetric Split Hero + Bento `8/4` Grid + hairline telemetry | Never render centered generic heroes above 3 identical bordered cards |
| Animate only `transform` and `opacity` inside `prefers-reduced-motion: no-preference` | Never animate `width`, `height`, `top`, `left`, `margin`, or `scrollbar-color` |
| Enforce `Content-Security-Policy` + `rel="noopener noreferrer"` + `esc()` DOM sanitization | Never embed unescaped dynamic values or inline third-party CDN runtime scripts |

---

## 8. Responsive Behavior

- **`> 1240px`:** Full 3-column docs workspace (`268px` sidebar + main + `220px` TOC); Home Bento spans `8 / 4` and `4 / 8`.
- **`<= 1240px`:** Right TOC collapses cleanly above content; main lane widens.
- **`<= 960px`:** Sticky left sidebar converts to accessible slide-over navigation drawer; `.hero-split` and `.bento-grid` collapse cleanly into single-column (`grid-template-columns: 1fr`) vertical flow with `padding: 1.35rem`.
- **`<= 480px` & `320px` (WCAG 1.4.10 Reflow):** Zero horizontal scrolling; telemetry strips stack cleanly (`repeat(auto-fit, minmax(130px, 1fr))`), and `@media (pointer: coarse)` expands interactive button/chip targets to `min-block-size: 44px`.

---

## 9. Agent Prompt Guide

When prompting an AI coding agent to add or modify pages/components in `web/`:

> *Follow `DESIGN.md` ("Precision Architectural Monolith"). Build on `@layer` stylesheets in `web/styles.css` with Zinc/Carbon surfaces (`#09090B` / `#FAFAFA`), calibrated Emerald-Teal accent (`#2DD4BF` / `#0F766E`), `'Geist'` + `'JetBrains Mono'` typography (never `Inter`), `tabular-nums` on all numbers, inline `<svg aria-hidden="true">` icons (zero emojis), Asymmetric Split or Bento `8/4` layouts, `min-block-size` buttons (no fixed text-container height), static CSP + `rel="noopener noreferrer"` on external links, and validate every edit with `python3 web/build_site.py && python3 web/build_site.py --check`.*
