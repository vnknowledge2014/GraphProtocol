# DESIGN.md — Graph Agent Protocol (GAP v2.3.0)

## Overview
Obsidian Keynote visual system for GAP: Space Black titanium, Apple Porcelain contrast, optical prism plates, and a 2-tier cinema hierarchy (0:42 commercial then full feature demo).

## Colors
- Light: canvas `#f5f6f8`, surface `#ffffff`, sunk `#eaedf2`, ink `#0b0e14`, ink-2 `#222938`, muted `#4c576b`, accent `#0a58ca`, link `#0a58ca`, ok `#0b6b50`, warn `#8a5300`.
- Dark: canvas `#05060a`, surface `#0d1018`, sunk `#131824`, ink `#f4f6fa`, ink-2 `#cfd7e6`, muted `#92a0b8`, accent `#63b3ff`, link `#63b3ff`, ok `#34d399`, warn `#f6b73c`.

## Typography
- Display & Body: `Be Vietnam Pro` (400/500/600/700/800, Latin + Vietnamese, `display=swap`).
- Scale: small `clamp(0.8125rem,0.79rem+0.1vw,0.875rem)`, body `clamp(1.0625rem,1rem+0.2vw,1.1875rem)`, head `clamp(2rem,1.3rem+3vw,3.75rem)`, hero `clamp(2.75rem,7vw,6.25rem)`.
- Mono only in `<code>`/`<pre>` (`tabular-nums`).

## Layout
- `4px` grid; gutters `clamp(16px,2.5vw,32px)`; max `1440px`.
- Alternating bands: Obsidian `#05060a`, Titanium `#0d1018`, Porcelain `#f5f6f8`, Cobalt `#0a58ca`.
- Mobile (`<=768px`): single stack, `>=44px` taps, zero overflow.

## Elevation & Depth
- Flat tonal planes, studio-lit optical plates, and Canvas2D light refraction; zero CSS gradients or resting shadows.
- Subtle elevation only on modals, sticky bar, and `[data-ui]` frames.

## Shapes
- 14px top-right chamfer on brand mark and primary CTAs; 20px machined radius on cinema stages and bento tiles.

## Components
- Interactive 3D supergraph hero canvas, 2-tier cinema theaters (0:42 HyperFrames keynote + chaptered demo), 4-tab porcelain showcase, asymmetric chip-spec bento, live router simulator (`Undo Ctrl+Z` / `Reset`), `<details name="gap-faq">`, CTA copy strip, `G A P` SVG footer.

## Motion & Game-Feel
- Self-hosted GSAP 3.15 + ScrollTrigger; ease `cubic-bezier(0.22,1,0.36,1)`, spring feel `damping 15.35 / stiffness 115`.
- Transform/opacity only; honours `prefers-reduced-motion`; readable without JS.

## Do's and Don'ts
- Do: cobalt accent (`#0a58ca`/`#63b3ff`), `>=4.5:1` contrast, `<=2`-line headings, SVGs with `<title>`.
- Don't: emojis, eyebrows, `01/02/03` numbering, `1px` hairlines, purple glow, mono prose, or `Inter`.