#!/usr/bin/env node
/**
 * Generate bilingual Apple-Keynote HyperFrames projects (en/ and vi/) at 1920x1080 @ 30fps, 42.5s.
 * Every visual motion is strictly seekable from window.__timelines["main"] (zero Date.now / unseeded random).
 */
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..');
const SHARED = join(ROOT, 'shared-assets');
const DURATION = 42.5;

const PROTOCOL_CHIPS = [
  'REST', 'GraphQL', 'gRPC', 'SQL', 'CLI', 'AST',
  'Vector', 'Peer', 'NDC', 'OLAP', 'SurrealDB', 'MCP',
  'A2A', 'AG-UI', 'Browser', 'Desktop', 'LSP', 'UNO / Video',
];

const COPY = {
  en: {
    lang: 'en',
    title: 'Graph Agent Protocol v2.3 — Keynote Film (EN)',
    s1Badge: 'THE PROBLEM',
    s1Line1: '18 protocols.',
    s1Line2: '203,421 tokens.',
    s1Unit: 'tokens loaded per prompt',
    s2Line1: 'Too heavy.',
    s2Line2: 'For every prompt.',
    s3Sub: 'fixed tokens. Always.',
    s3Tag: '99.68% smaller than raw tool schemas',
    s4Label: 'GAP-QL · SINGLE ROUND TRIP',
    s4Cmd: '{ gap_search(q: "orders") { id }\n  gap_query(batch: "@join(orders, refunds)") }',
    s4Result: '5 fixed tools  ·  0 N+1 joins  ·  Cedar T0  ·  4.1 ms',
    s4Caption: 'Typed. Batched. Deterministic.',
    s5Title: 'One architecture. Every surface.',
    s5Cards: [
      { k: '18', t: 'Unified Protocols', s: 'REST · gRPC · SQL · MCP · A2A' },
      { k: '40', t: 'AST Languages + WASM', s: '10 FP built-in · wasmi sandbox' },
      { k: '0', t: 'N+1 Joins', s: 'Compiler-batched @join plans' },
      { k: '0–3', t: 'Hot-Toggle Modes', s: 'CLI · IPC · HTTP/3 · LAN' },
      { k: 'UNO', t: 'Obsidian & LibreOffice', s: 'Live .oxt bridge + PDF/Office' },
      { k: '4', t: 'AI Video Providers', s: 'ComfyUI · Veo · Kling · Omni' },
    ],
    s6Title: 'Built for zero trust.',
    s6Rows: [
      { v: '54.9 ns', l: 'Cedar default-deny policy check' },
      { v: '43 / 43', l: 'Rust crates forbid(unsafe_code)' },
      { v: 'PQC TLS 1.3', l: 'X25519MLKEM768 key exchange' },
      { v: 'W3C VC v2', l: 'Ed25519 + ML-DSA-65 receipts' },
    ],
    s7Metric: '5,013',
    s7Unit: 'req / s  ·  HTTP/3 + LMAX Disruptor',
    s7Sub: '0.031 ms cached WASM sandbox',
    s7Title: 'Zero ML on the hot path.',
    s8Words: ['One Graph.', '18 Protocols.', '40 Languages.', '651 Tokens.'],
    s9Name: 'Graph Agent Protocol',
    s9Tag: 'v2.3  ·  Apache-2.0  ·  One Graph. Every Tool.',
  },
  vi: {
    lang: 'vi',
    title: 'Graph Agent Protocol v2.3 — Phim Ra Mắt (VI)',
    s1Badge: 'VẤN ĐỀ',
    s1Line1: '18 giao thức.',
    s1Line2: '203.421 token.',
    s1Unit: 'token nạp vào mỗi câu lệnh',
    s2Line1: 'Quá nặng.',
    s2Line2: 'Cho mọi câu lệnh.',
    s3Sub: 'token cố định. Mãi mãi.',
    s3Tag: 'Nhỏ hơn 99,68% so với nạp đủ schema',
    s4Label: 'GAP-QL · MỘT VÒNG GỌI DUY NHẤT',
    s4Cmd: '{ gap_search(q: "don_hang") { id }\n  gap_query(batch: "@join(don_hang, hoan_tien)") }',
    s4Result: '5 công cụ cố định  ·  0 N+1 join  ·  Cedar T0  ·  4,1 ms',
    s4Caption: 'Định kiểu. Gom lô. Tất định.',
    s5Title: 'Một kiến trúc. Mọi bề mặt.',
    s5Cards: [
      { k: '18', t: 'Giao thức hợp nhất', s: 'REST · gRPC · SQL · MCP · A2A' },
      { k: '40', t: 'Ngôn ngữ AST + WASM', s: '10 FP tích hợp · sandbox wasmi' },
      { k: '0', t: 'Truy vấn N+1', s: 'Trình biên dịch tự gom @join' },
      { k: '0–3', t: 'Chế độ bật/tắt nóng', s: 'CLI · IPC · HTTP/3 · LAN' },
      { k: 'UNO', t: 'Obsidian & LibreOffice', s: 'Cầu nối .oxt + PDF/Office' },
      { k: '4', t: 'Nền tảng Video AI', s: 'ComfyUI · Veo · Kling · Omni' },
    ],
    s6Title: 'Thiết kế không tin cậy.',
    s6Rows: [
      { v: '54,9 ns', l: 'Kiểm tra quyền Cedar mặc định từ chối' },
      { v: '43 / 43', l: 'Crate Rust cấm mã unsafe' },
      { v: 'PQC TLS 1.3', l: 'Trao đổi khóa hậu lượng tử X25519MLKEM768' },
      { v: 'W3C VC v2', l: 'Biên lai ký Ed25519 + ML-DSA-65' },
    ],
    s7Metric: '5.013',
    s7Unit: 'req / s  ·  HTTP/3 + LMAX Disruptor',
    s7Sub: '0,031 ms sandbox WASM có cache',
    s7Title: 'Không ML trên luồng nóng.',
    s8Words: ['Một Đồ thị.', '18 Giao thức.', '40 Ngôn ngữ.', '651 Token.'],
    s9Name: 'Graph Agent Protocol',
    s9Tag: 'v2.3  ·  Apache-2.0  ·  Một đồ thị. Mọi công cụ.',
  },
};

function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function buildHtml(locale) {
  const c = COPY[locale];
  const sep = locale === 'vi' ? '.' : ',';
  const fontsCss = readFileSync(join(SHARED, 'fonts', 'fonts.css'), 'utf8');

  const chipsHtml = PROTOCOL_CHIPS.map(
    (name, idx) => `<div class="proto-chip" id="proto-chip-${idx}">${esc(name)}</div>`,
  ).join('\n      ');

  const bentoHtml = c.s5Cards
    .map(
      (card, i) => `
        <div class="bento-tile" id="bento-tile-${i}">
          <div class="bento-k">${esc(card.k)}</div>
          <div class="bento-t">${esc(card.t)}</div>
          <div class="bento-s">${esc(card.s)}</div>
        </div>`,
    )
    .join('\n');

  const secRowsHtml = c.s6Rows
    .map(
      (row, i) => `
        <div class="sec-row" id="sec-row-${i}">
          <div class="sec-val">${esc(row.v)}</div>
          <div class="sec-lbl">${esc(row.l)}</div>
        </div>`,
    )
    .join('\n');

  return `<!doctype html>
<html lang="${c.lang}">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=1920, height=1080" />
    <title>${esc(c.title)}</title>
    <script src="assets/gsap.min.js"></script>
    <style>
${fontsCss}
      * { box-sizing: border-box; margin: 0; padding: 0; }
      html, body {
        width: 1920px;
        height: 1080px;
        overflow: hidden;
        background: #05060a;
        color: #f4f6fa;
        font-family: 'Be Vietnam Pro', sans-serif;
        -webkit-font-smoothing: antialiased;
      }
      #root {
        position: relative;
        width: 1920px;
        height: 1080px;
        overflow: hidden;
        background: #05060a;
      }
      #stage-canvas {
        position: absolute;
        inset: 0;
        width: 1920px;
        height: 1080px;
        display: block;
        z-index: 1;
      }
      .clip {
        position: absolute;
        inset: 0;
        width: 1920px;
        height: 1080px;
        pointer-events: none;
      }
      .scene-inner {
        position: absolute;
        inset: 0;
        width: 1920px;
        height: 1080px;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        text-align: center;
        padding: 80px 120px;
      }

      /* Optical flash overlay */
      #flash-layer { z-index: 40; }
      #flash-fill {
        position: absolute;
        inset: 0;
        background: radial-gradient(circle at 50% 50%, #ffffff 0%, #9ad0ff 42%, rgba(10,102,214,0) 78%);
        opacity: 0;
      }

      /* Scene 1 */
      #s1 { z-index: 10; }
      .k-pill {
        font-size: 24px;
        font-weight: 700;
        letter-spacing: 0.16em;
        color: #63b3ff;
        padding: 10px 26px;
        border-radius: 999px;
        background: rgba(10, 102, 214, 0.14);
        border: 1px solid rgba(99, 179, 255, 0.32);
        margin-bottom: 34px;
      }
      .k-headline {
        font-size: 112px;
        font-weight: 800;
        letter-spacing: -0.04em;
        line-height: 1.06;
        color: #f4f6fa;
      }
      .k-headline-sub {
        font-size: 112px;
        font-weight: 800;
        letter-spacing: -0.04em;
        line-height: 1.08;
        color: #ff6b6b;
      }
      .s1-meter {
        margin-top: 44px;
        display: inline-flex;
        align-items: baseline;
        gap: 20px;
        padding: 20px 38px;
        border-radius: 22px;
        background: rgba(13, 16, 24, 0.84);
        border: 1px solid rgba(255, 255, 255, 0.14);
      }
      #s1-counter {
        font-size: 56px;
        font-weight: 800;
        letter-spacing: -0.03em;
        color: #ff8080;
        font-variant-numeric: tabular-nums;
        min-width: 280px;
        text-align: right;
      }
      .s1-unit {
        font-size: 28px;
        font-weight: 500;
        color: #9fb0c9;
      }
      .proto-chip {
        position: absolute;
        left: 960px;
        top: 540px;
        padding: 12px 24px;
        border-radius: 14px;
        background: rgba(19, 24, 36, 0.82);
        border: 1px solid rgba(148, 178, 224, 0.24);
        color: #dbe7fa;
        font-size: 22px;
        font-weight: 600;
        white-space: nowrap;
        z-index: 6;
      }

      /* Scene 2 */
      #s2 { z-index: 12; }
      #s2-l1 {
        font-size: 122px;
        font-weight: 800;
        letter-spacing: -0.04em;
        line-height: 1.05;
        color: #f4f6fa;
      }
      #s2-l2 {
        font-size: 106px;
        font-weight: 700;
        letter-spacing: -0.035em;
        line-height: 1.1;
        color: #8ab4f8;
        margin-top: 12px;
      }

      /* Scene 3 */
      #s3 { z-index: 14; }
      #s3-ring {
        padding: 58px 110px 64px;
        border-radius: 40px;
        background: rgba(10, 14, 24, 0.82);
        border: 1.5px solid rgba(99, 179, 255, 0.36);
        box-shadow: 0 36px 120px rgba(10, 102, 214, 0.28);
      }
      #s3-num {
        font-size: 236px;
        font-weight: 800;
        letter-spacing: -0.055em;
        line-height: 0.94;
        color: #ffffff;
        font-variant-numeric: tabular-nums;
      }
      #s3-sub {
        font-size: 56px;
        font-weight: 700;
        letter-spacing: -0.025em;
        color: #63b3ff;
        margin-top: 14px;
      }
      #s3-tag {
        font-size: 28px;
        font-weight: 500;
        color: #b7c6de;
        margin-top: 26px;
      }

      /* Scene 4 */
      #s4 { z-index: 16; }
      #s4-console {
        position: relative;
        width: 1320px;
        border-radius: 30px;
        background: #0d1018;
        border: 1.5px solid rgba(99, 179, 255, 0.28);
        box-shadow: 0 40px 110px rgba(0, 0, 0, 0.65);
        padding: 44px 56px 52px;
        text-align: left;
        overflow: hidden;
      }
      #s4-sheen {
        position: absolute;
        top: -25%;
        left: -260px;
        width: 240px;
        height: 150%;
        background: linear-gradient(90deg, rgba(99,179,255,0) 0%, rgba(160,215,255,0.22) 50%, rgba(99,179,255,0) 100%);
        pointer-events: none;
      }
      .console-top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 36px;
      }
      .console-dots { display: flex; gap: 12px; }
      .console-dots span {
        width: 14px; height: 14px; border-radius: 999px; background: #2c3547;
      }
      .console-label {
        font-size: 24px;
        font-weight: 700;
        letter-spacing: 0.14em;
        color: #63b3ff;
      }
      #s4-query-text {
        font-family: 'Source Code Pro', ui-monospace, monospace;
        font-size: 36px;
        font-weight: 600;
        line-height: 1.55;
        color: #f4f6fa;
        white-space: pre-wrap;
        min-height: 120px;
      }
      #s4-result-pill {
        margin-top: 38px;
        display: inline-flex;
        align-items: center;
        gap: 16px;
        padding: 18px 34px;
        border-radius: 16px;
        background: rgba(16, 185, 129, 0.16);
        border: 1.5px solid rgba(52, 211, 153, 0.48);
        color: #6ee7b7;
        font-size: 28px;
        font-weight: 700;
      }
      .ok-dot {
        width: 14px; height: 14px; border-radius: 999px; background: #34d399;
      }
      #s4-cap {
        margin-top: 44px;
        font-size: 62px;
        font-weight: 800;
        letter-spacing: -0.03em;
        color: #f4f6fa;
      }

      /* Scene 5 */
      #s5 { z-index: 18; }
      #s5-title {
        font-size: 72px;
        font-weight: 800;
        letter-spacing: -0.035em;
        margin-bottom: 54px;
        color: #f4f6fa;
      }
      .bento-grid {
        width: 1680px;
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 28px;
      }
      .bento-tile {
        background: rgba(13, 16, 24, 0.90);
        border: 1.5px solid rgba(148, 178, 224, 0.22);
        border-radius: 28px;
        padding: 38px 34px;
        text-align: left;
      }
      .bento-k {
        font-size: 76px;
        font-weight: 800;
        letter-spacing: -0.045em;
        line-height: 1.0;
        color: #63b3ff;
        font-variant-numeric: tabular-nums;
      }
      .bento-t {
        font-size: 34px;
        font-weight: 700;
        color: #f4f6fa;
        margin-top: 16px;
        line-height: 1.18;
      }
      .bento-s {
        font-size: 28px;
        font-weight: 500;
        color: #a6b6cf;
        margin-top: 10px;
        line-height: 1.25;
      }

      /* Scene 6 */
      #s6 { z-index: 20; }
      #s6-title {
        font-size: 78px;
        font-weight: 800;
        letter-spacing: -0.035em;
        margin-bottom: 56px;
        color: #f4f6fa;
      }
      .sec-grid {
        width: 1480px;
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 26px;
      }
      .sec-row {
        display: flex;
        flex-direction: column;
        align-items: flex-start;
        background: #0d1018;
        border: 1.5px solid rgba(99, 179, 255, 0.28);
        border-radius: 26px;
        padding: 40px 44px;
        text-align: left;
      }
      .sec-val {
        font-size: 62px;
        font-weight: 800;
        letter-spacing: -0.04em;
        color: #63b3ff;
        font-variant-numeric: tabular-nums;
      }
      .sec-lbl {
        font-size: 28px;
        font-weight: 500;
        color: #dbe4f3;
        margin-top: 10px;
      }

      /* Scene 7 */
      #s7 { z-index: 22; }
      #s7-num {
        font-size: 210px;
        font-weight: 800;
        letter-spacing: -0.055em;
        line-height: 0.96;
        color: #ffffff;
        font-variant-numeric: tabular-nums;
      }
      #s7-unit {
        font-size: 42px;
        font-weight: 700;
        color: #34d399;
        margin-top: 18px;
      }
      #s7-sub {
        font-size: 30px;
        font-weight: 500;
        color: #a9b8cf;
        margin-top: 16px;
      }
      #s7-title {
        font-size: 68px;
        font-weight: 800;
        letter-spacing: -0.03em;
        color: #f4f6fa;
        margin-top: 44px;
      }

      /* Scene 8 Rapid Recap */
      #s8a, #s8b, #s8c, #s8d { z-index: 24; }
      .recap-bg {
        width: 1920px;
        height: 1080px;
        display: flex;
        align-items: center;
        justify-content: center;
      }
      .recap-word {
        font-size: 148px;
        font-weight: 800;
        letter-spacing: -0.045em;
        line-height: 1.05;
      }
      #s8a-bg { background: #05060a; color: #f4f6fa; }
      #s8b-bg { background: #0a58ca; color: #ffffff; }
      #s8c-bg { background: #f5f6f8; color: #05060a; }
      #s8d-bg { background: #0d1018; color: #63b3ff; }

      /* Scene 9 Closing Logo Lockup */
      #s9 { z-index: 30; }
      #s9-mark {
        width: 188px;
        height: 188px;
        margin-bottom: 34px;
      }
      #s9-name {
        font-size: 100px;
        font-weight: 800;
        letter-spacing: -0.04em;
        line-height: 1.06;
        color: #ffffff;
      }
      #s9-tag {
        font-size: 34px;
        font-weight: 500;
        color: #93c5fd;
        margin-top: 20px;
      }
    </style>
  </head>
  <body>
    <div id="root" data-composition-id="main" data-start="0" data-duration="${DURATION}" data-fps="30" data-width="1920" data-height="1080">
      <canvas id="stage-canvas" class="clip" data-start="0" data-duration="${DURATION}" data-track-index="1" data-layout-allow-overlap width="1920" height="1080" aria-hidden="true"></canvas>

      <!-- 18 Scattered protocol chips for Scenes 1-2 -->
      <div id="chips-layer" class="clip" data-start="0" data-duration="8.0" data-track-index="2" data-layout-allow-overlap data-layout-allow-overflow>
        ${chipsHtml}
      </div>

      <!-- Scene 1: Problem (0.0 - 4.0s) -->
      <div id="s1" class="clip" data-start="0" data-duration="4.0" data-track-index="3" data-layout-allow-overlap>
        <div class="scene-inner" id="s1-inner">
          <div class="k-pill" id="s1-pill">${esc(c.s1Badge)}</div>
          <div class="k-headline" id="s1-l1">${esc(c.s1Line1)}</div>
          <div class="k-headline-sub" id="s1-l2">${esc(c.s1Line2)}</div>
          <div class="s1-meter" id="s1-meter">
            <span id="s1-counter">0</span>
            <span class="s1-unit">${esc(c.s1Unit)}</span>
          </div>
        </div>
      </div>

      <!-- Scene 2: Convergence Vortex (4.0 - 8.0s) -->
      <div id="s2" class="clip" data-start="4.0" data-duration="4.0" data-track-index="3" data-layout-allow-overlap>
        <div class="scene-inner" id="s2-inner">
          <div id="s2-l1">${esc(c.s2Line1)}</div>
          <div id="s2-l2">${esc(c.s2Line2)}</div>
        </div>
      </div>

      <!-- Scene 3: Beat 16 Drop — 651 Tokens (8.0 - 13.0s) -->
      <div id="s3" class="clip" data-start="8.0" data-duration="5.0" data-track-index="3" data-layout-allow-overlap>
        <div class="scene-inner" id="s3-inner">
          <div id="s3-ring">
            <div id="s3-num">651</div>
            <div id="s3-sub">${esc(c.s3Sub)}</div>
            <div id="s3-tag">${esc(c.s3Tag)}</div>
          </div>
        </div>
      </div>

      <!-- Scene 4: Titanium Console UI (13.0 - 18.5s) -->
      <div id="s4" class="clip" data-start="13.0" data-duration="5.5" data-track-index="3" data-layout-allow-overlap>
        <div class="scene-inner" id="s4-inner">
          <div id="s4-console">
            <div id="s4-sheen"></div>
            <div class="console-top">
              <div class="console-dots"><span></span><span></span><span></span></div>
              <div class="console-label">${esc(c.s4Label)}</div>
            </div>
            <div id="s4-query-text">${esc(c.s4Cmd)}</div>
            <div id="s4-result-pill"><span class="ok-dot"></span><span>${esc(c.s4Result)}</span></div>
          </div>
          <div id="s4-cap">${esc(c.s4Caption)}</div>
        </div>
      </div>

      <!-- Scene 5: Apple Chip-Spec Bento (18.5 - 24.0s) -->
      <div id="s5" class="clip" data-start="18.5" data-duration="5.5" data-track-index="3" data-layout-allow-overlap>
        <div class="scene-inner" id="s5-inner">
          <div id="s5-title">${esc(c.s5Title)}</div>
          <div class="bento-grid">${bentoHtml}</div>
        </div>
      </div>

      <!-- Scene 6: Quiet Precision Zero-Trust Break (24.0 - 29.5s) -->
      <div id="s6" class="clip" data-start="24.0" data-duration="5.5" data-track-index="3" data-layout-allow-overlap>
        <div class="scene-inner" id="s6-inner">
          <div id="s6-title">${esc(c.s6Title)}</div>
          <div class="sec-grid">${secRowsHtml}</div>
        </div>
      </div>

      <!-- Scene 7: LMAX Disruptor & Zero-ML Speed (29.5 - 34.5s) -->
      <div id="s7" class="clip" data-start="29.5" data-duration="5.0" data-track-index="3" data-layout-allow-overlap>
        <div class="scene-inner" id="s7-inner">
          <div id="s7-num">${esc(c.s7Metric)}</div>
          <div id="s7-unit">${esc(c.s7Unit)}</div>
          <div id="s7-sub">${esc(c.s7Sub)}</div>
          <div id="s7-title">${esc(c.s7Title)}</div>
        </div>
      </div>

      <!-- Scene 8: Rapid Beat Recap (34.5 - 40.0s, 1.375s each) -->
      <div id="s8a" class="clip" data-start="34.5" data-duration="1.375" data-track-index="4" data-layout-allow-overlap>
        <div class="recap-bg" id="s8a-bg"><div class="recap-word" id="s8a-w">${esc(c.s8Words[0])}</div></div>
      </div>
      <div id="s8b" class="clip" data-start="35.875" data-duration="1.375" data-track-index="4" data-layout-allow-overlap>
        <div class="recap-bg" id="s8b-bg"><div class="recap-word" id="s8b-w">${esc(c.s8Words[1])}</div></div>
      </div>
      <div id="s8c" class="clip" data-start="37.25" data-duration="1.375" data-track-index="4" data-layout-allow-overlap>
        <div class="recap-bg" id="s8c-bg"><div class="recap-word" id="s8c-w">${esc(c.s8Words[2])}</div></div>
      </div>
      <div id="s8d" class="clip" data-start="38.625" data-duration="1.375" data-track-index="4" data-layout-allow-overlap>
        <div class="recap-bg" id="s8d-bg"><div class="recap-word" id="s8d-w">${esc(c.s8Words[3])}</div></div>
      </div>

      <!-- Scene 9: Beat 80 Closing Impact & Chamfered GAP Lockup (40.0 - 42.5s) -->
      <div id="s9" class="clip" data-start="40.0" data-duration="2.5" data-track-index="5" data-layout-allow-overlap>
        <div class="scene-inner" id="s9-inner">
          <svg id="s9-mark" viewBox="0 0 180 180" fill="none" aria-hidden="true">
            <polygon id="s9-poly-fill" points="0,0 132,0 180,48 180,180 0,180" fill="#0a66d6" opacity="0" />
            <polygon id="s9-poly-stroke" points="2,2 131,2 178,49 178,178 2,178" stroke="#63b3ff" stroke-width="5" stroke-dasharray="720" stroke-dashoffset="720" />
            <path id="s9-glyph" d="M48 56h72v24H76v44h44V98H96V76h50v70H48V56z" fill="#ffffff" opacity="0" />
          </svg>
          <div id="s9-name">${esc(c.s9Name)}</div>
          <div id="s9-tag">${esc(c.s9Tag)}</div>
        </div>
      </div>

      <!-- Optical prism flash layer for Beat 16 & Beat 80 -->
      <div id="flash-layer" class="clip" data-start="0" data-duration="${DURATION}" data-track-index="6" data-layout-allow-overlap>
        <div id="flash-fill"></div>
      </div>

      <!-- Mastered -17.4 LUFS Music Bed + Frame-Aligned Spatial SFX -->
      <audio id="music-bed" data-start="0" data-duration="${DURATION}" data-track-index="20" data-volume="0.92" src="assets/audio/music.wav"></audio>
      <audio id="sfx-riser-1" data-start="5.8" data-duration="2.2" data-track-index="21" data-volume="0.45" src="assets/audio/riser.wav"></audio>
      <audio id="sfx-riser-2" data-start="37.8" data-duration="2.2" data-track-index="21" data-volume="0.46" src="assets/audio/riser.wav"></audio>
      <audio id="sfx-whoosh-drop" data-start="8.033" data-duration="0.46" data-track-index="22" data-volume="0.56" src="assets/audio/whoosh-a.wav"></audio>
      <audio id="sfx-pop-651" data-start="8.60" data-duration="0.095" data-track-index="22" data-volume="0.45" src="assets/audio/pop-a.wav"></audio>
      <audio id="sfx-swish-console" data-start="13.033" data-duration="0.24" data-track-index="22" data-volume="0.42" src="assets/audio/swish.wav"></audio>
      <audio id="sfx-tick-query" data-start="14.20" data-duration="0.028" data-track-index="22" data-volume="0.38" src="assets/audio/tick.wav"></audio>
      <audio id="sfx-pop-verified" data-start="16.10" data-duration="0.095" data-track-index="22" data-volume="0.48" src="assets/audio/pop-b.wav"></audio>
      <audio id="sfx-whoosh-bento" data-start="18.533" data-duration="0.42" data-track-index="22" data-volume="0.46" src="assets/audio/whoosh-b.wav"></audio>
      <audio id="sfx-pop-b1" data-start="19.10" data-duration="0.095" data-track-index="22" data-volume="0.32" src="assets/audio/pop-a.wav"></audio>
      <audio id="sfx-pop-b2" data-start="19.55" data-duration="0.095" data-track-index="22" data-volume="0.32" src="assets/audio/pop-b.wav"></audio>
      <audio id="sfx-swish-sec" data-start="24.033" data-duration="0.24" data-track-index="22" data-volume="0.38" src="assets/audio/swish.wav"></audio>
      <audio id="sfx-whoosh-lmax" data-start="29.533" data-duration="0.46" data-track-index="22" data-volume="0.48" src="assets/audio/whoosh-a.wav"></audio>
      <audio id="sfx-tick-r1" data-start="34.533" data-duration="0.028" data-track-index="22" data-volume="0.42" src="assets/audio/tick.wav"></audio>
      <audio id="sfx-tick-r2" data-start="35.908" data-duration="0.028" data-track-index="22" data-volume="0.42" src="assets/audio/tick.wav"></audio>
      <audio id="sfx-tick-r3" data-start="37.283" data-duration="0.028" data-track-index="22" data-volume="0.42" src="assets/audio/tick.wav"></audio>
      <audio id="sfx-impact-end" data-start="40.033" data-duration="2.2" data-track-index="22" data-volume="0.62" src="assets/audio/impact.wav"></audio>
    </div>

    <script>
      window.__timelines = window.__timelines || {};
      const SEP = ${JSON.stringify(sep)};
      const fmtInt = (n) => String(Math.round(n)).replace(/\\B(?=(\\d{3})+(?!\\d))/g, SEP);

      // Deterministic 3D Optical Prism & Supergraph Canvas2D Engine (pure function of t)
      const canvas = document.getElementById('stage-canvas');
      const ctx = canvas.getContext('2d');
      const W = 1920, H = 1080, CX = 960, CY = 540;

      const STAR_COUNT = 90;
      const STARS = Array.from({ length: STAR_COUNT }, (_, i) => {
        const a = Math.sin(i * 127.1 + 31.7) * 43758.5453;
        const b = Math.sin(i * 269.5 + 17.3) * 43758.5453;
        const c = Math.sin(i * 419.2 + 9.1) * 43758.5453;
        return {
          x: (a - Math.floor(a)) * W,
          y: (b - Math.floor(b)) * H,
          r: 0.9 + (c - Math.floor(c)) * 1.9,
          p: (i * 0.618) % 1,
        };
      });

      const NODES = Array.from({ length: 18 }, (_, i) => ({
        angle: (i / 18) * Math.PI * 2,
        ring: i % 3,
        speed: 0.16 + (i % 4) * 0.045,
        radius: 260 + (i % 3) * 145,
      }));

      function drawPrism(cx, cy, size, rot, glowAlpha, strokeColor) {
        ctx.save();
        ctx.translate(cx, cy);
        ctx.rotate(rot);
        const pts = [];
        for (let k = 0; k < 6; k++) {
          const ang = (k / 6) * Math.PI * 2 - Math.PI / 2;
          pts.push([Math.cos(ang) * size, Math.sin(ang) * size]);
        }
        ctx.beginPath();
        pts.forEach(([x, y], idx) => (idx === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y)));
        ctx.closePath();
        ctx.strokeStyle = strokeColor;
        ctx.globalAlpha = glowAlpha;
        ctx.lineWidth = 2.5;
        ctx.stroke();

        // Inner chamfer rays
        ctx.lineWidth = 1;
        ctx.globalAlpha = glowAlpha * 0.45;
        for (let k = 0; k < 6; k++) {
          ctx.beginPath();
          ctx.moveTo(0, 0);
          ctx.lineTo(pts[k][0], pts[k][1]);
          ctx.stroke();
        }
        ctx.restore();
      }

      function renderStage(t) {
        ctx.clearRect(0, 0, W, H);
        ctx.fillStyle = '#05060a';
        ctx.fillRect(0, 0, W, H);

        // Ambient optical halo
        const dropBoost = t >= 8 && t < 13 ? Math.max(0, 1 - (t - 8) * 0.45) : 0;
        const vortexBoost = t >= 4 && t < 8 ? (t - 4) / 4 : 0;
        const endBoost = t >= 40 ? Math.max(0.2, 1 - (t - 40) * 0.25) : 0;
        const haloR = 520 + dropBoost * 340 + endBoost * 240;
        const halo = ctx.createRadialGradient(CX, CY, 40, CX, CY, haloR);
        if (t >= 29.5 && t < 34.5) {
          halo.addColorStop(0, 'rgba(52, 211, 153, 0.20)');
          halo.addColorStop(0.5, 'rgba(10, 102, 214, 0.12)');
          halo.addColorStop(1, 'rgba(5, 6, 10, 0)');
        } else if (t >= 24 && t < 29.5) {
          halo.addColorStop(0, 'rgba(10, 102, 214, 0.14)');
          halo.addColorStop(1, 'rgba(5, 6, 10, 0)');
        } else {
          halo.addColorStop(0, \`rgba(99, 179, 255, \${0.18 + dropBoost * 0.28 + vortexBoost * 0.18})\`);
          halo.addColorStop(0.48, \`rgba(10, 102, 214, \${0.10 + endBoost * 0.12})\`);
          halo.addColorStop(1, 'rgba(5, 6, 10, 0)');
        }
        ctx.fillStyle = halo;
        ctx.fillRect(0, 0, W, H);

        // Starlight depth particles
        for (let i = 0; i < STAR_COUNT; i++) {
          const s = STARS[i];
          const px = (s.x + t * 8 * (0.4 + s.p)) % W;
          const py = (s.y + Math.sin(t * 0.6 + i) * 6 + H) % H;
          ctx.fillStyle = \`rgba(180, 215, 255, \${0.09 + 0.14 * Math.sin(t * 1.4 + i)})\`;
          ctx.beginPath();
          ctx.arc(px, py, s.r, 0, Math.PI * 2);
          ctx.fill();
        }

        // Scene-adaptive optical geometry
        if (t < 8.0) {
          const collapse = t >= 4 ? Math.pow((t - 4) / 4, 2.2) : 0;
          const spin = t * (0.4 + vortexBoost * 2.2);
          for (let i = 0; i < 18; i++) {
            const n = NODES[i];
            const ang = n.angle + spin * n.speed;
            const rad = n.radius * (1 - collapse * 0.92);
            const nx = CX + Math.cos(ang) * rad * 1.45;
            const ny = CY + Math.sin(ang) * rad * 0.85;
            ctx.strokeStyle = collapse > 0.2 ? 'rgba(99, 179, 255, 0.42)' : 'rgba(255, 107, 107, 0.18)';
            ctx.lineWidth = 1.4 + collapse * 1.4;
            ctx.beginPath();
            ctx.moveTo(CX, CY);
            ctx.lineTo(nx, ny);
            ctx.stroke();
            ctx.fillStyle = collapse > 0.2 ? '#63b3ff' : '#ff8080';
            ctx.beginPath();
            ctx.arc(nx, ny, 4 + collapse * 2, 0, Math.PI * 2);
            ctx.fill();
          }
          drawPrism(CX, CY, 110 + vortexBoost * 260, t * 0.35, 0.28 + vortexBoost * 0.55, '#63b3ff');
        } else if (t < 13.0) {
          // Beat 16 expansion shockwave + 18 rays converging cleanly into 651
          const age = t - 8.0;
          const wave = Math.min(1, age / 1.3);
          const waveR = 90 + wave * 960;
          ctx.strokeStyle = \`rgba(99, 179, 255, \${Math.max(0, 0.72 * (1 - wave))})\`;
          ctx.lineWidth = 5 * (1 - wave * 0.7);
          ctx.beginPath();
          ctx.arc(CX, CY, waveR, 0, Math.PI * 2);
          ctx.stroke();
          drawPrism(CX, CY, 340 + age * 18, age * 0.18, 0.26, '#63b3ff');
          drawPrism(CX, CY, 440 - age * 10, -age * 0.12, 0.14, '#ffffff');
        } else if (t < 24.0) {
          // Subtle orbital prism lattice behind UI / Bento
          drawPrism(CX, CY, 520, (t - 13) * 0.06, 0.12, '#63b3ff');
          drawPrism(CX, CY, 380, -(t - 13) * 0.09, 0.09, '#93c5fd');
        } else if (t < 29.5) {
          // Quiet concentric titanium vault rings for Zero-Trust
          for (let k = 0; k < 4; k++) {
            const rr = 260 + k * 140;
            ctx.strokeStyle = \`rgba(99, 179, 255, \${0.16 - k * 0.03})\`;
            ctx.lineWidth = 1.5;
            ctx.beginPath();
            ctx.arc(CX, CY, rr, (t * 0.25 + k), (t * 0.25 + k) + Math.PI * 1.45);
            ctx.stroke();
          }
        } else if (t < 34.5) {
          // Deterministic LMAX ring-buffer wave streams
          const lt = t - 29.5;
          for (let lane = 0; lane < 5; lane++) {
            ctx.strokeStyle = lane % 2 === 0 ? 'rgba(52, 211, 153, 0.34)' : 'rgba(99, 179, 255, 0.26)';
            ctx.lineWidth = 2.4;
            ctx.beginPath();
            const baseY = 180 + lane * 180;
            for (let x = 0; x <= W; x += 24) {
              const y = baseY + Math.sin(x * 0.0045 - lt * (5.2 + lane * 0.7) + lane) * (28 + lane * 5);
              if (x === 0) ctx.moveTo(x, y);
              else ctx.lineTo(x, y);
            }
            ctx.stroke();
          }
          drawPrism(CX, CY, 420, lt * 0.24, 0.14, '#34d399');
        } else if (t >= 40.0) {
          const et = t - 40.0;
          const r = 120 + Math.min(1, et / 1.4) * 760;
          ctx.strokeStyle = \`rgba(99, 179, 255, \${Math.max(0, 0.55 * (1 - et / 1.6))})\`;
          ctx.lineWidth = 3;
          ctx.beginPath();
          ctx.arc(CX, CY, r, 0, Math.PI * 2);
          ctx.stroke();
          drawPrism(CX, CY, 360 + et * 24, et * 0.14, 0.22, '#63b3ff');
        }
      }

      // Position 18 protocol chips deterministically along orbiting vortex paths
      const chipEls = Array.from({ length: 18 }, (_, i) => document.getElementById('proto-chip-' + i));
      const chipState = { t: 0 };
      const counterEl = document.getElementById('s1-counter');
      const s1Obj = { n: 0 };

      function updateChips(t) {
        if (t > 8.1) return;
        const vortex = t >= 4 ? Math.pow((t - 4) / 4, 2.0) : 0;
        for (let i = 0; i < 18; i++) {
          const el = chipEls[i];
          if (!el) continue;
          const row = Math.floor(i / 6);
          const col = i % 6;
          const baseX = (col - 2.5) * 285 + (row === 1 ? 65 : -35);
          const baseY = (row - 1) * 320 + (col % 2 === 0 ? -38 : 38);
          const ang = (i / 18) * Math.PI * 2 + t * 0.28 + vortex * 3.8;
          const x = baseX * (1 - vortex * 0.94) + Math.cos(ang) * (vortex * 180);
          const y = baseY * (1 - vortex * 0.94) + Math.sin(ang) * (vortex * 110);
          const sc = 1 - vortex * 0.72;
          const op = t < 0.2 ? t / 0.2 : t > 7.6 ? Math.max(0, (8.0 - t) / 0.4) : 0.46 - (row === 1 ? 0.14 : 0);
          el.style.transform = \`translate(-50%, -50%) translate3d(\${x.toFixed(1)}px, \${y.toFixed(1)}px, 0) scale(\${sc.toFixed(3)})\`;
          el.style.opacity = Math.max(0, op).toFixed(3);
        }
      }

      const tl = gsap.timeline({ paused: true });

      // Master clock driving Canvas2D + chips purely from timeline time
      tl.to(chipState, {
        t: ${DURATION},
        duration: ${DURATION},
        ease: 'none',
        onUpdate: () => {
          renderStage(chipState.t);
          updateChips(chipState.t);
        },
      }, 0);

      // Scene 1: Problem (0.0 - 4.0s)
      tl.fromTo('#s1-inner', { opacity: 0, scale: 0.94, y: 24 }, { opacity: 1, scale: 1, y: 0, duration: 0.7, ease: 'power4.out' }, 0.05);
      tl.fromTo('#s1-pill', { opacity: 0, y: 12 }, { opacity: 1, y: 0, duration: 0.45, ease: 'power3.out' }, 0.12);
      tl.fromTo('#s1-l2', { opacity: 0, y: 22 }, { opacity: 1, y: 0, duration: 0.6, ease: 'power4.out' }, 0.5);
      tl.to(s1Obj, {
        n: 203421,
        duration: 2.35,
        ease: 'power2.out',
        onUpdate: () => { if (counterEl) counterEl.textContent = fmtInt(s1Obj.n); },
      }, 0.55);
      tl.to('#s1-inner', { opacity: 0, scale: 1.06, duration: 0.35, ease: 'power2.in' }, 3.65);

      // Scene 2: Vortex build (4.0 - 8.0s)
      tl.fromTo('#s2-inner', { opacity: 0, scale: 0.95 }, { opacity: 1, scale: 1, duration: 0.55, ease: 'power4.out' }, 4.05);
      tl.fromTo('#s2-l2', { opacity: 0, y: 20 }, { opacity: 1, y: 0, duration: 0.55, ease: 'power4.out' }, 4.55);
      tl.to('#s2-inner', { opacity: 0, scale: 0.76, duration: 0.45, ease: 'power3.in' }, 7.55);

      // Optical Flash on Beat 16 (8.0s) & Beat 80 (40.0s)
      tl.fromTo('#flash-fill', { opacity: 0, scale: 0.6 }, { opacity: 0.95, scale: 1.5, duration: 0.12, ease: 'power2.out' }, 7.94);
      tl.to('#flash-fill', { opacity: 0, scale: 2.1, duration: 0.65, ease: 'power3.out' }, 8.06);
      tl.fromTo('#flash-fill', { opacity: 0, scale: 0.7 }, { opacity: 0.78, scale: 1.4, duration: 0.10, ease: 'power2.out', immediateRender: false }, 39.95);
      tl.to('#flash-fill', { opacity: 0, scale: 2.0, duration: 0.55, ease: 'power3.out' }, 40.05);

      // Scene 3: Beat 16 Drop — 651 Fixed Tokens (8.0 - 13.0s)
      tl.fromTo('#s3-ring', { opacity: 0, scale: 0.88, y: 30 }, { opacity: 1, scale: 1, y: 0, duration: 0.75, ease: 'power4.out' }, 8.05);
      tl.fromTo('#s3-sub', { opacity: 0, y: 18 }, { opacity: 1, y: 0, duration: 0.5, ease: 'power3.out' }, 8.65);
      tl.fromTo('#s3-tag', { opacity: 0, y: 12 }, { opacity: 1, y: 0, duration: 0.5, ease: 'power3.out' }, 9.15);
      tl.to('#s3-ring', { opacity: 0, scale: 1.04, duration: 0.35, ease: 'power2.in' }, 12.65);

      // Scene 4: Titanium Console UI (13.0 - 18.5s)
      tl.fromTo('#s4-console', { opacity: 0, y: 40, scale: 0.94 }, { opacity: 1, y: 0, scale: 1, duration: 0.65, ease: 'power4.out' }, 13.05);
      tl.fromTo('#s4-sheen', { x: 0 }, { x: 1820, duration: 1.15, ease: 'power2.inOut' }, 13.95);
      tl.fromTo('#s4-result-pill', { opacity: 0, y: 16, scale: 0.95 }, { opacity: 1, y: 0, scale: 1, duration: 0.5, ease: 'power4.out' }, 16.05);
      tl.fromTo('#s4-cap', { opacity: 0, y: 20 }, { opacity: 1, y: 0, duration: 0.55, ease: 'power4.out' }, 16.45);
      tl.to('#s4-inner', { opacity: 0, y: -24, duration: 0.35, ease: 'power2.in' }, 18.15);

      // Scene 5: Apple Chip-Spec Bento (18.5 - 24.0s)
      tl.fromTo('#s5-title', { opacity: 0, y: 24 }, { opacity: 1, y: 0, duration: 0.55, ease: 'power4.out' }, 18.55);
      for (let i = 0; i < 6; i++) {
        tl.fromTo(
          '#bento-tile-' + i,
          { opacity: 0, y: 36, scale: 0.94 },
          { opacity: 1, y: 0, scale: 1, duration: 0.58, ease: 'power4.out' },
          18.85 + i * 0.14,
        );
      }
      tl.to('#s5-inner', { opacity: 0, scale: 0.96, duration: 0.35, ease: 'power2.in' }, 23.65);

      // Scene 6: Zero-Trust Quiet Break (24.0 - 29.5s)
      tl.fromTo('#s6-title', { opacity: 0, y: 22 }, { opacity: 1, y: 0, duration: 0.65, ease: 'power4.out' }, 24.05);
      for (let i = 0; i < 4; i++) {
        tl.fromTo(
          '#sec-row-' + i,
          { opacity: 0, y: 26, scale: 0.96 },
          { opacity: 1, y: 0, scale: 1, duration: 0.6, ease: 'power4.out' },
          24.55 + i * 0.22,
        );
      }
      tl.to('#s6-inner', { opacity: 0, y: -20, duration: 0.35, ease: 'power2.in' }, 29.15);

      // Scene 7: LMAX Speed Proof (29.5 - 34.5s)
      tl.fromTo('#s7-num', { opacity: 0, scale: 0.88, y: 24 }, { opacity: 1, scale: 1, y: 0, duration: 0.65, ease: 'power4.out' }, 29.55);
      tl.fromTo('#s7-unit', { opacity: 0, y: 16 }, { opacity: 1, y: 0, duration: 0.5, ease: 'power3.out' }, 30.05);
      tl.fromTo('#s7-sub', { opacity: 0, y: 14 }, { opacity: 1, y: 0, duration: 0.5, ease: 'power3.out' }, 30.45);
      tl.fromTo('#s7-title', { opacity: 0, y: 22 }, { opacity: 1, y: 0, duration: 0.55, ease: 'power4.out' }, 30.95);
      tl.to('#s7-inner', { opacity: 0, scale: 1.05, duration: 0.3, ease: 'power2.in' }, 34.2);

      // Scene 8: Rapid Beat Recap (34.5 - 40.0s)
      tl.fromTo('#s8a-w', { scale: 1.12, opacity: 0 }, { scale: 1, opacity: 1, duration: 0.36, ease: 'power4.out' }, 34.52);
      tl.fromTo('#s8b-w', { scale: 1.12, opacity: 0 }, { scale: 1, opacity: 1, duration: 0.36, ease: 'power4.out' }, 35.895);
      tl.fromTo('#s8c-w', { scale: 1.12, opacity: 0 }, { scale: 1, opacity: 1, duration: 0.36, ease: 'power4.out' }, 37.27);
      tl.fromTo('#s8d-w', { scale: 1.12, opacity: 0 }, { scale: 1, opacity: 1, duration: 0.36, ease: 'power4.out' }, 38.645);

      // Scene 9: Beat 80 Closing Logo Lockup (40.0 - 42.5s)
      tl.fromTo('#s9-poly-stroke', { strokeDashoffset: 720 }, { strokeDashoffset: 0, duration: 0.72, ease: 'power3.out' }, 40.04);
      tl.to('#s9-poly-fill', { opacity: 1, duration: 0.42, ease: 'power2.out' }, 40.42);
      tl.to('#s9-glyph', { opacity: 1, duration: 0.35, ease: 'power2.out' }, 40.55);
      tl.fromTo('#s9-name', { opacity: 0, y: 18 }, { opacity: 1, y: 0, duration: 0.42, ease: 'power4.out' }, 40.04);
      tl.fromTo('#s9-tag', { opacity: 0, y: 10 }, { opacity: 1, y: 0, duration: 0.36, ease: 'power3.out' }, 40.06);

      window.__timelines['main'] = tl;
      renderStage(0);
      updateChips(0);
      tl.seek(0);
    </script>
  </body>
</html>
`;
}

function buildLocale(locale) {
  const dir = join(ROOT, locale);
  const assetsDir = join(dir, 'assets');
  mkdirSync(dir, { recursive: true });
  if (existsSync(assetsDir)) rmSync(assetsDir, { recursive: true, force: true });
  mkdirSync(assetsDir, { recursive: true });
  cpSync(join(SHARED, 'gsap.min.js'), join(assetsDir, 'gsap.min.js'));
  cpSync(join(SHARED, 'fonts'), join(assetsDir, 'fonts'), { recursive: true });
  cpSync(join(SHARED, 'audio'), join(assetsDir, 'audio'), { recursive: true });
  writeFileSync(join(dir, 'index.html'), buildHtml(locale), 'utf8');
  console.log(`Built HyperFrames project: ${dir}/index.html`);
}

buildLocale('en');
buildLocale('vi');
