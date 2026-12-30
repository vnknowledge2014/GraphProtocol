# DESIGN.md — Graph Agent Protocol (GAP v2.3.0)

## Overview
GAP's chamfered supergraph snapshot boundary (18 protocols, 40 AST langs, 651 fixed tokens) drives a `one-motif` showcase on flat `Sky and sand` fields.

## Colors
- Light: canvas `#cbe4f2`, surface `#bcdcee`, sunk `#f1e3b5`, ink `#0a0a0a`, ink-2 `#1f2f38`, muted `#2b4754`, accent `#8f1d73`, link `#8f1d73`, ok `#0e5c3a`, warn `#7d4900`, amber `#ffc013`.
- Dark: canvas `#0a0a0a`, surface `#16191d`, sunk `#111316`, ink `#f2f2f2`, ink-2 `#d8e2e8`, muted `#a8c0cd`, accent `#f08ad4`, link `#f08ad4`, ok `#5dd39e`, warn `#ffc013`.

## Typography
- Display & Body: `Bricolage Grotesque` (400/500/600, `display=swap`, zero `Inter`).
- Scale: small `clamp(0.8125rem,0.79rem+0.1vw,0.875rem)`, body `clamp(1.0625rem,1rem+0.25vw,1.1875rem)`, lead `clamp(1.25rem,1.1rem+0.7vw,1.625rem)`, head `clamp(2rem,1.3rem+3.2vw,4rem)`, hero `clamp(2.8rem,7.2vw,6.8rem)`.
- Mono strictly inside `<code>`/`<pre>` (`tabular-nums`).

## Layout
- `4px` grid; gutters `clamp(16px,2.5vw,32px)`; max `1440px`.
- Full-bleed flat bands (`#0a0a0a`, `#cbe4f2`, `#f1e3b5`, `#ffc013`, `#8f1d73`).
- Mobile (`<=768px`): single stack, `>=44px` taps, zero horizontal overflow.

## Elevation & Depth
- Flat tonal steps only; zero resting shadows, gradients, or `backdrop-filter`.
- Only open dialogs (`[data-ui]`) cast crisp elevation.

## Shapes
- One motif: 14px top-right chamfer (`clip-path: polygon(0 0,calc(100% - 14px) 0,100% 14px,100% 100%,0 100%)`) on plates, folders, tiles, and primary buttons.

## Components
- Tabbed folder hero, 50/50 Showcase + 4 tabs, 4-field request strip, stepped figure tiles, live Supergraph Router (`Undo Ctrl+Z` + `Reset`), `Index with preview` rows, `<details name="gap-faq">` accordion, open CTA dialog, monumental SVG block footer.

## Motion & Game-Feel
- Ease-out `cubic-bezier(0.22,1,0.36,1)`; `150ms` card rise, `240ms` crossfade, `IntersectionObserver` reveals.
- Transform/opacity only; honours `prefers-reduced-motion`; readable without JS.

## Do's and Don'ts
- Do: single accent (`#8f1d73`), `>=4.5:1` contrast, `<=2`-line headings, SVGs with `<title>`.
- Don't: emojis, eyebrows, `01/02/03` numbering, `1px` hairlines, violet glow, mono prose, or `Inter`.
