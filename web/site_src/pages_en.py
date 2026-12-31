"""English documentation pages 1..7 following Apollo GraphQL Docs pedagogical structure."""
from __future__ import annotations

from .diagrams import (
    svg_batch_join,
    svg_execution_dataflow,
    svg_mental_model,
    svg_progressive_levels,
    svg_three_planes,
)
from .nav import link_to_asset, link_to_mirror, link_to_page
from .render import (
    callout,
    code_block,
    data_table,
    esc,
    glossary_term,
    going_deeper,
    metric_bar_chart,
    steps_list,
)


def _ctx(slug: str):
    u = lambda target: link_to_page(slug, target, "en")
    a = lambda asset: link_to_asset(slug, "en", asset)
    m = link_to_mirror(slug, "en")
    return u, a, m


def build_en_part1() -> dict[str, dict]:
    pages: dict[str, dict] = {}

    # 1. HOME
    u, a, _ = _ctx("home")
    chevron_svg = (
        '<svg class="bento-arrow" width="15" height="15" viewBox="0 0 24 24" fill="none" '
        'stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" '
        'aria-hidden="true"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>'
    )
    pages["home"] = {
        "lead": (
            "One typed gateway for APIs, SQL, gRPC, CLIs, codebases, MCP, and peer agents — fixed at 651 tokens."
        ),
        "learn_bullets": [
            "5 tiny discovery tools (651 tokens) instead of dumping 200k+ schema tokens.",
            "Auto-batch N+1 loops and enforce permissions with deterministic Rust rules.",
            "Try the 5 animated primers or edit queries live in the Tour sandbox.",
        ],
        "home_hero_html": f"""<header class="home-hero">
  <div class="home-hero-top">
    <span class="hero-eyebrow"><span class="hero-status-dot" aria-hidden="true"></span>GAP v2.2.0 · M23 Live UNO, AI Video &amp; 40-Lang AST/WASM</span>
    __COPY_MD_SLOT__
  </div>
  <h1 id="article-title" tabindex="-1">One typed supergraph for every AI tool.</h1>
  <p class="article-lead home-hero-lead">Discover hundreds of REST, SQL, gRPC, CLI, MCP, and A2A tools via {glossary_term('progressive-discovery', '3-drawer loading', 'en', 'home-disc')} fixed at 651 tokens, auto-batch N+1 joins, and enforce {glossary_term('cedar', 'Cedar rules', 'en', 'home-cedar')}.</p>
  <div class="hero-cta-row">
    <a class="btn btn-primary" href="{esc(u('primers'))}">See 5 Visual Primers</a>
    <a class="btn" href="{esc(u('tour'))}">Start 15-Min Tour</a>
    <a class="btn btn-ghost" href="{esc(u('agent-skill'))}">AI Agent Skill (.zip)</a>
  </div>
  <div class="home-kpi-bar" aria-label="Measured GAP benchmarks">
    <div class="home-kpi-cell"><span class="stat-num">651</span><span class="stat-label">tokens vs 203,421</span></div>
    <div class="home-kpi-cell"><span class="stat-num">91.27%</span><span class="stat-label">vectorless AST token savings</span></div>
    <div class="home-kpi-cell"><span class="stat-num">99.92%</span><span class="stat-label">ArtifactRef vs base64</span></div>
    <div class="home-kpi-cell"><span class="stat-num">43/43</span><span class="stat-label">forbid(unsafe_code)</span></div>
  </div>
  <div class="hero-console" aria-label="Quick CLI verification preview">
    <div class="hero-console-bar">
      <div class="hero-console-left">
        <span class="console-dots" aria-hidden="true"><span></span><span></span><span></span></span>
        <span>gap-cli v2.2.0</span>
      </div>
      <span>M23 · 18 Protocols · 40-Lang AST</span>
    </div>
    <pre><code><span class="t-prompt">$</span> <span class="t-cmd">gap init my-shop-gw &amp;&amp; cd my-shop-gw</span>
<span class="t-prompt">$</span> <span class="t-cmd">gap doctor --config gap.toml</span>
<span class="t-ok">[ok]</span> config.parse     2 branches · SnapshotCache BLAKE3 warm
<span class="t-ok">[ok]</span> cedar.policy     default-deny rules compiled (0-ML)
<span class="t-ok">[ok]</span> egress.guard     SSRF rules active · IMDS blocked
<span class="t-ok">[ok]</span> transport.modes  <span class="t-val">local_ipc</span> · <span class="t-val">offline_lan (PQC)</span> · <span class="t-val">http_server</span>
<span class="t-ok">[ok]</span> engine.adaptive  simd=Avx2 · bloom=ok · 0 unsafe (43/43)
<span class="t-ok">[ok]</span> mesh.ready       18 protocols · <span class="t-val">651 tokens</span> fixed</code></pre>
    <div class="hero-console-foot">
      <span><strong>651</strong> schema tokens</span>
      <span><strong>16</strong> NGC adapters</span>
      <span><strong>99.2%</strong> ResponseCache DB offload</span>
      <span><strong>0</strong> SSRF leaks</span>
    </div>
  </div>
</header>""",
        "sections": [
            {
                "id": "get-started-paths",
                "h2": "Start Exploring",
                "subheadings": [],
                "html": f"""<div class="bento-grid">
  <a class="track-card bento-card track-card--beginner" href="{esc(u('primers'))}">
    <div class="bento-card-head"><span class="track-badge track-badge--beginner">Visual · 5 Min</span>{chevron_svg}</div>
    <h3>Interactive Visual Primers</h3>
    <p>Step through 5 clickable animations covering 651-token discovery, DataLoader batching, safety gates, zero-ML routing, and embedded mesh.</p>
  </a>
  <a class="track-card bento-card track-card--intermediate" href="{esc(u('tour'))}">
    <div class="bento-card-head"><span class="track-badge track-badge--intermediate">Hands-On · 15 Min</span>{chevron_svg}</div>
    <h3>Tour of GAP Sandbox</h3>
    <p>Edit ShopOps queries directly in your browser and inspect live JSON + Packet Trace output.</p>
  </a>
  <a class="track-card bento-card track-card--beginner" href="{esc(u('learn-graphql-and-gap'))}">
    <div class="bento-card-head"><span class="track-badge track-badge--beginner">Basics &amp; Academy</span>{chevron_svg}</div>
    <h3>Learn GraphQL &amp; 16-Lesson Academy</h3>
    <p>Master GAP-QL with an interactive 1:1 Query Builder and 4 guided ShopOps courses.</p>
  </a>
  <a class="track-card bento-card track-card--expert" href="{esc(u('install-and-rust-sdk'))}">
    <div class="bento-card-head"><span class="track-badge track-badge--expert">v2.2.0 · Dev &amp; Ops</span>{chevron_svg}</div>
    <h3>CLI Hub, Embed SDK &amp; Multi-Mode</h3>
    <p>Configure <code>embed-ipc</code>, local UDS or PQC LAN hubs, caches, and Cedar policies.</p>
  </a>
</div>""",
            },
            {
                "id": "token-calculator",
                "h2": "Interactive Token Calculator (N = 10..1,000)",
                "subheadings": [],
                "html": """<p>Drag from <code>10</code> to <code>1,000</code> tools to compare flat GAP discovery against full raw tool definitions:</p>
<div class="subcard home-calc-card">
  <div class="home-calc-controls">
    <div class="control-row">
      <label for="home-tok-suite"><strong>Workload:</strong></label>
      <select id="home-tok-suite">
        <option value="cross_branch_join" selected>Cross-Branch Join (4 turns Direct vs 2 turns GAP)</option>
        <option value="discovery_scaling">Schema-Only tools/list Prompt Tax</option>
        <option value="api_lookup">Single-Step API Lookup (Honest Small-N Tradeoff)</option>
      </select>
      <label class="home-tok-check" for="home-tok-cached">
        <input id="home-tok-cached" type="checkbox" />
        <span>0.10x Prompt Cache</span>
      </label>
    </div>
    <div class="tok-slider-wrap">
      <label for="home-tok-n"><strong>Tool Catalog Scale (N):</strong></label>
      <input id="home-tok-n" type="range" min="10" max="1000" step="10" value="1000" aria-valuetext="1,000 tools" />
      <output id="home-tok-n-val" for="home-tok-n" class="pill">1,000</output>
    </div>
    <div class="chip-group tok-presets" role="group" aria-label="Measured benchmark presets">
      <span class="tok-presets-lbl">Measured points:</span>
      <button type="button" class="chip home-tok-preset" data-n="10" aria-pressed="false">N = 10</button>
      <button type="button" class="chip home-tok-preset" data-n="50" aria-pressed="false">N = 50</button>
      <button type="button" class="chip home-tok-preset" data-n="200" aria-pressed="false">N = 200</button>
      <button type="button" class="chip home-tok-preset" data-n="1000" aria-pressed="true">N = 1,000</button>
    </div>
  </div>
  <div class="home-calc-grid">
    <div id="home-tok-output" class="home-tok-output" aria-live="polite">
      <div class="tok-meta-row">
        <span class="pill tok-anchor-pill">Measured GAPBench anchor</span>
        <span class="tok-suite-note">Cross-branch join (customer + orders + notes): GAP uses @join DataLoader batching (2 turns vs 4).</span>
      </div>
      <div class="bar-row">
        <span>Direct-MCP:</span>
        <div class="bar-track"><div class="bar-fill direct" style="inline-size:100%"></div></div>
        <strong>814,959.8 tok</strong>
      </div>
      <div class="bar-row">
        <span>GAP Facade:</span>
        <div class="bar-track"><div class="bar-fill" style="inline-size:2.5%"></div></div>
        <strong>8,547.9 tok</strong>
      </div>
      <div class="tok-stats-row">
        <span><strong>Token savings:</strong> <strong style="color:var(--ok);">99.0% (95.3x fewer)</strong></span>
        <span><strong>tools/list schema:</strong> 203,421 vs <strong>651 tok</strong></span>
        <span><strong>Agent turns:</strong> 4 vs <strong>2</strong></span>
      </div>
    </div>
    <figure class="diagram-frame tok-chart-frame">
      <svg id="home-tok-chart" class="tok-curve-svg" role="img" aria-label="Token scaling curve from N=10 to N=1,000 comparing Direct-MCP and GAP" viewBox="0 0 560 210" width="560" height="210" xmlns="http://www.w3.org/2000/svg">
        <title>Token Scaling Curve (N = 10 to 1,000)</title>
        <desc>Line chart showing Direct-MCP steep linear token growth versus flat GAP token usage from 10 to 1,000 tools.</desc>
        <line x1="64" y1="28" x2="536" y2="28" stroke="var(--border)" stroke-dasharray="3 3"/>
        <line x1="64" y1="100" x2="536" y2="100" stroke="var(--border)" stroke-dasharray="3 3"/>
        <line x1="64" y1="172" x2="536" y2="172" stroke="var(--border)" stroke-width="1.5"/>
        <line x1="64" y1="28" x2="64" y2="172" stroke="var(--border)" stroke-width="1.5"/>
        <text id="home-tok-ymax" x="58" y="32" text-anchor="end" fill="var(--muted)" font-size="10">815k</text>
        <text id="home-tok-ymid" x="58" y="104" text-anchor="end" fill="var(--muted)" font-size="10">407k</text>
        <text x="58" y="175" text-anchor="end" fill="var(--muted)" font-size="10">0</text>
        <text x="64" y="192" text-anchor="start" fill="var(--muted)" font-size="10">N=10</text>
        <text x="177" y="192" text-anchor="middle" fill="var(--muted)" font-size="10">250</text>
        <text x="298" y="192" text-anchor="middle" fill="var(--muted)" font-size="10">500</text>
        <text x="418" y="192" text-anchor="middle" fill="var(--muted)" font-size="10">750</text>
        <text x="536" y="192" text-anchor="end" fill="var(--muted)" font-size="10">N=1,000</text>
        <line x1="68" y1="13" x2="86" y2="13" stroke="var(--warn)" stroke-width="3"/>
        <text x="92" y="17" fill="var(--warn)" font-size="11" font-weight="700">Direct-MCP</text>
        <line x1="184" y1="13" x2="202" y2="13" stroke="var(--ok)" stroke-width="3"/>
        <text x="208" y="17" fill="var(--ok)" font-size="11" font-weight="700">GAP Facade</text>
        <path id="home-tok-path-direct" d="M 64.0 170.4 L 83.1 164.7 L 154.6 143.1 L 536.0 28.0" fill="none" stroke="var(--warn)" stroke-width="2.5" stroke-linejoin="round"/>
        <path id="home-tok-path-gap" d="M 64.0 170.5 L 83.1 170.5 L 154.6 170.5 L 536.0 170.5" fill="none" stroke="var(--ok)" stroke-width="2.75" stroke-linejoin="round"/>
        <line id="home-tok-cursor" x1="536" y1="28" x2="536" y2="172" stroke="var(--accent)" stroke-width="1.5" stroke-dasharray="4 3"/>
        <circle id="home-tok-dot-direct" cx="536.0" cy="28.0" r="5" fill="var(--warn)" stroke="var(--surface)" stroke-width="1.5"/>
        <circle id="home-tok-dot-gap" cx="536.0" cy="170.5" r="5" fill="var(--ok)" stroke="var(--surface)" stroke-width="1.5"/>
      </svg>
      <figcaption class="diagram-caption">Piecewise linear scaling curve across measured N = 10, 50, 200, and 1,000 anchors.</figcaption>
    </figure>
  </div>
</div>""",
            },
            {
                "id": "execution-dataflow",
                "h2": "How Every Request Flows Safely (Zero ML on Hot Path)",
                "subheadings": [],
                "html": f"""<p>Once a request arrives, no AI model decides permissions or touches live backends. Every query passes four predictable Rust checks—pin a {glossary_term('snapshot', 'sealed snapshot', 'en', 'home-snap')}, verify Cedar permissions, batch upstream calls cleanly, and return exact JSON.</p>
<div class="df-toolbar">
  <button type="button" id="home-dataflow-toggle" class="btn btn-sm" data-pause="Pause animation" data-play="Play animation">Pause animation</button>
</div>"""
                + svg_execution_dataflow("en")
                + """<div class="df-legend" aria-label="Execution flow stage summary">
  <span class="pill">1. Pin Snapshot (~15 ns)</span>
  <span class="pill df-pill-ok">2. Cedar Permit (Zero-ML)</span>
  <span class="pill">3. BatchJoin + EgressGuard</span>
  <span class="pill df-pill-ok">4. 1:1 JSON + Audit Log</span>
</div>""",
            },
            {
                "id": "progressive-query-runner",
                "h2": "Try Progressive Discovery Inline (L0 → L1 → L2 → Execute)",
                "subheadings": [],
                "html": f"""<p>Step through how an AI client discovers and calls tools without loading all schemas upfront. Want animated packet inspection? Open the full <a href="{esc(u("primers"))}">5 Visual Primers</a>.</p>"""
                + """
<div id="home-l-runner" class="l-runner">
  <div class="l-runner-bar">
    <div id="home-l-tablist" class="tablist" role="tablist" aria-label="Progressive disclosure steps L0 through L3">
      <button type="button" role="tab" id="home-l-tab-0" data-step="0" aria-selected="true">L0: Map</button>
      <button type="button" role="tab" id="home-l-tab-1" data-step="1" aria-selected="false" tabindex="-1">L1: Search</button>
      <button type="button" role="tab" id="home-l-tab-2" data-step="2" aria-selected="false" tabindex="-1">L2: One Type</button>
      <button type="button" role="tab" id="home-l-tab-3" data-step="3" aria-selected="false" tabindex="-1">L3: Execute</button>
    </div>
    <div class="l-runner-actions">
      <button type="button" id="home-l-prev" class="btn btn-sm" disabled>Previous</button>
      <button type="button" id="home-l-next" class="btn btn-sm btn-primary">Next Step</button>
      <button type="button" id="home-l-reset" class="btn btn-sm">Reset</button>
    </div>
  </div>
  <div id="home-l-panel" class="tabpanel-card l-runner-panel" role="tabpanel" aria-labelledby="home-l-tab-0" tabindex="0">
    <div class="l-panel-head">
      <h3 id="home-l-title">Level L0 — Compact Branch Directory</h3>
      <div class="l-panel-pills">
        <span id="home-l-endpoint" class="pill">POST /mcp</span>
        <span id="home-l-tokens" class="pill l-tok-pill">~58 tokens (2 branches)</span>
      </div>
    </div>
    <p id="home-l-meta" class="l-meta" aria-live="polite">Step 1 of 4 · Fixed 651-token tools/list</p>
    <p id="home-l-summary" class="l-summary">Start by reading a tiny directory listing available branches without dumping full JSON schemas.</p>
    <div class="qb-panes">
      <figure class="code-figure">
        <div class="code-toolbar">
          <div class="code-meta">
            <span class="code-lang">json</span>
            <span class="code-title">Request Payload</span>
          </div>
          <span class="copy">
            <button type="button" class="copy-button" command="--copy" commandfor="home-l-req" aria-label="Copy request payload">
              <span class="icon" aria-hidden="true"></span>
            </button>
            <span class="tip" role="status"></span>
          </span>
        </div>
        <pre role="region" aria-label="Request Payload" tabindex="0"><code id="home-l-req" class="language-json">{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "gap_describe",
    "arguments": { "overview": true }
  }
}</code></pre>
      </figure>
      <figure class="code-figure">
        <div class="code-toolbar">
          <div class="code-meta">
            <span class="code-lang">json</span>
            <span class="code-title">Canned Gateway Response</span>
          </div>
          <span class="copy">
            <button type="button" class="copy-button" command="--copy" commandfor="home-l-resp" aria-label="Copy response payload">
              <span class="icon" aria-hidden="true"></span>
            </button>
            <span class="tip" role="status"></span>
          </span>
        </div>
        <pre role="region" aria-label="Canned Gateway Response" tabindex="0"><code id="home-l-resp" class="language-json">{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "structuredContent": {
      "data": {
        "overview": {
          "generation": 1,
          "tokensEstimate": 58,
          "branches": [
            { "id": "notes", "protocol": "MCP", "trust": "T1", "status": "ACTIVE", "operationCount": 1 },
            { "id": "shop", "protocol": "REST", "trust": "T1", "status": "ACTIVE", "operationCount": 4 }
          ]
        }
      }
    }
  }
}</code></pre>
      </figure>
    </div>
  </div>
</div>""",
            },
            {
                "id": "core-capabilities",
                "h2": "Why Teams Adopt GAP",
                "subheadings": [],
                "html": f"""<div class="problem-grid">
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">01</div>
    <h3>Fixed 651 Tokens</h3>
    <p><strong>651 tokens</strong> flat vs 203,421 at 1,000 tools.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">02</div>
    <h3>No N+1 Loops</h3>
    <p>Join keys coalesce into batched backend calls.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">03</div>
    <h3>Rug-Pull Defense</h3>
    <p>Pinned hashes freeze drift; DNS checks block SSRF.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">04</div>
    <h3>Code-Only Auth</h3>
    <p>Deterministic Cedar rules replace prompt guessing.</p>
  </div>
</div>
<div class="pillar-grid" style="margin-top:1.1rem;">
  <a class="pillar-card" href="{esc(u('architecture'))}">
    <h3>Three-Plane Engine</h3>
    <p>Discovery, 0-ML execution, and signed snapshots.</p>
  </a>
  <a class="pillar-card" href="{esc(u('connectors-overview'))}">
    <h3>15 Protocols</h3>
    <p>REST, SQL, GraphQL, gRPC, CLI, Vector, SurrealDB, MCP, A2A.</p>
  </a>
  <a class="pillar-card" href="{esc(u('zero-trust'))}">
    <h3>Zero-Trust &amp; PQC</h3>
    <p>Cedar, W3C receipts, EgressGuard, PQC TLS 1.3.</p>
  </a>
  <a class="pillar-card" href="{esc(u('releases-and-benchmarks'))}">
    <h3>Releases &amp; Benchmarks</h3>
    <p>v1.1–v2.2.0 changelog, M23 Live UNO/AI Video/WASM, M22 Vectorless &amp; M21 Adaptive Engine.</p>
  </a>
</div>""",
            },
            {
                "id": "gap-v11-m8",
                "h2": "Latest Release: GAP v2.2.0 (M23 Live LibreOffice UNO, AI Video Providers & 40-Lang AST/WASM)",
                "subheadings": [],
                "html": f"""<ul>
  <li><strong>GAP <code>v2.2.0</code> (<code>M23</code>, <code>2026-12-30</code>, <code>18</code> protocols, <code>43/43</code> <code>#![forbid(unsafe_code)]</code>, <code>67</code> ADRs, <code>198/198</code> WPs, <code>40</code> AST languages):</strong> Adds <strong>Live LibreOffice UNO <code>.oxt</code> Extension &amp; Bridge Client</strong> (<code>ADR-065</code>, <code>DOC-013</code>..<code>016</code>), <strong>AI Video/Film Provider Connectors</strong> (<code>ComfyUI</code>, <code>Veo</code>, <code>Kling</code>, <code>OmniStudio</code> over <code>gap-net</code> L2, <code>ADR-066</code>, <code>MED-009</code>..<code>014</code>), and <strong><code>lang-extended</code> (17) + <code>lang-fp</code> (10 FP incl. pure-Rust Clojure) for 40 built-in languages (default in <code>gap</code> CLI via <code>code-all-grammars</code>) + safe-Rust <code>wasmi</code> WASM grammar sandbox &amp; <code>examples/wasm-grammar-pack/</code></strong> (<code>ADR-067</code>, <code>KGR-013</code>..<code>016</code>).</li>
  <li><strong>Measured M23 Release Benchmarks (<code>bench/results/m23/</code>, <code>3/3 PASS</code>):</strong> <code>G-M23-1</code> UNO <code>p50 = 0.202 ms / p95 = 0.681 ms</code> (<code>3/3</code> approval/replay, <code>spotlighting_ok = true</code>); <code>G-M23-2</code> <strong>4/4</strong> media providers (<code>0</code> unauthorized, <strong>99.99%</strong> byte reduction <code>296 B</code> vs <code>5,592,536 B</code>, <code>p50 = 20.855 ms</code>); <code>G-M23-3</code> <strong>5/5</strong> grammars + cached <code>wasmi</code> <code>p50 = 0.031 ms</code> (cold <code>p95 = 0.434 ms</code>, <strong>5/5</strong> traps blocked).</li>
  <li><strong>GAP <code>v2.1.1</code> (<code>M22</code>, <code>2026-12-29</code>, <code>64</code> ADRs, <code>190/190</code> WPs):</strong> Adds <strong>A2A Dual-Tier Profiles &amp; opt-in <code>T0/T1</code> Fleet Introspection</strong> (<code>ADR-060</code>, <code>PROF-001</code>..<code>008</code>), <strong>Tree-sitter <code>0.27.1</code> AST + <code>BLAKE3</code> delta + Vectorless <code>HierarchicalTreeIndex</code></strong> (<code>ADR-061</code>, <code>KGR-001</code>..<code>012</code>), <strong><code>gap-ngc-lsp</code></strong> lazy sandboxed LSP bridge with <code>gap-approval-v2</code> replay guard (<code>ADR-062</code>), <strong><code>gap-ngc-docs</code></strong> Obsidian / 2-tier pure-Rust PDF &amp; Office adapter (<code>ADR-063</code>), and <strong><code>ArtifactRef</code> + <code>gap-ngc-media</code></strong> resumable cost-capped timelines (<code>ADR-064</code>).</li>
  <li><strong>Measured M22 Release Benchmarks (<code>bench/results/m22/</code>, <code>4/4 PASS</code>):</strong> <code>G-M22-1</code> <strong>91.27%</strong> token reduction (<code>48</code> files, <code>57,718 &rarr; 5,037</code> tokens, <code>max_dirty = 0</code>, <code>p50 = 4.93 ms</code>, <code>p99 = 5.78 ms &lt; 15.0 ms</code>); <code>G-M22-2</code> <strong>59/59</strong> adversarial rejected &amp; <strong>4/4 (100.0%)</strong> fleet denials (<code>0</code> leaks, <code>p50 = 0.015 ms</code>, <code>p99 = 0.037 ms</code>); <code>G-M22-3</code> <strong>0</strong> Obsidian/<code>.canvas</code> leaks (<code>full_index = 5.16 ms</code>, <code>p50 = 2.08 ms</code>, <code>p99 = 2.59 ms</code>); <code>G-M22-4</code> <strong>99.92%</strong> byte reduction vs base64 (<code>349,592 &rarr; 284 B</code>, <code>p99 = 1.36 ms</code>, <strong>6/6</strong> cost/approval matrix exact).</li>
  <li><strong>Security Patch <code>v2.0.1</code> (<code>M20 r7–r12</code>) &amp; Adaptive Engine <code>v2.0.0</code> (<code>M21</code>, <code>ADR-057</code>..<code>059</code>, <code>OPT-001</code>..<code>016</code>):</strong> Zero-<code>unsafe</code> workspace, fragment/<code>submitTask</code>/<code>@skip</code> hardening (<code>m20_security_hardening</code> <code>14/14</code>), Aho-Corasick <code>Redactor</code> <strong>8.19x</strong>, Cedar eq-class bitsets <strong>61.51x</strong> (20 pol.), Block-Max WAND BM25 <strong>58.11x</strong>, CSR-HNSW <strong>90.4 us</strong> (<code>R@10 1.0000</code>), Bloom semi-join <strong>-94.24%</strong> wire, SoA <strong>-70.49%</strong> RAM, SQLite shield <strong>100.00%</strong> bypass, and <code>SlotPoolRing</code> <strong>4.8 M ops/s</strong>.</li>
  <li><strong>Hardening, Computer Use &amp; System-1 v2 (<code>M20</code> <code>v1.5.1</code> / <code>M19</code> <code>v1.5.0</code> / <code>M18</code> <code>v1.4.1</code>, <code>ADR-054</code>..<code>056</code>):</strong> Zero <code>unsafe</code> across 100% of production crates, <code>gap-approval-v2</code>, <code>gap-ngc-browser</code> &amp; <code>gap-ngc-computer</code> (<code>15</code> protocols, W3C WebMCP, <code>typeSecret</code>, <code>KillSwitch</code>), plus <code>gemini_decisions</code> (<code>gemini-decision-2</code>), TypeSafe <code>Jev 1.16.0 LTSafe</code>, and <code>laya_serve</code> (Laya <code>0.6.0</code> / <code>Vega-U</code>) over native <code>gap-net</code> <code>https://</code> TLS.</li>
  <li><strong>Safe-Rust LMAX Disruptor, <code>GAPB</code> v1 IPC &amp; <code>ThreadPerCore</code> (<code>M17</code>, <code>ADR-051</code>..<code>053</code>):</strong> <code>SpmcBroadcastRing</code> hits <strong>7,610,179.0 ops/s</strong>; <code>NonBlockingAuditSequencer</code> hits <strong>748,157.2 ops/s</strong> enqueue / <strong>125.0x</strong> SQLite WAL <code>fsync</code> batching; pre-parse <code>ResponseCache</code> reaches <strong>8.8 us</strong> p50 / <strong>102,921.4 ops/s</strong>; pipelined <code>"GAPB"</code> v1 hits <strong>47,147.3 ops/s</strong>; <code>MicroBatchCoalescer</code> collapses <code>128 &rarr; 8</code> (<strong>93.75%</strong>).</li>
</ul>
<div class="hero-actions">
  <a class="btn btn-primary" href="{esc(u('install-and-rust-sdk'))}">Install CLI &amp; Embed SDK</a>
  <a class="btn" href="{esc(u('agent-skill'))}">AI Agent Skill (.zip)</a>
  <a class="btn" href="{esc(u('wiki-hub'))}">GAP Wiki</a>
  <a class="btn" href="{esc(u('production-config'))}">Production &amp; Embeddings</a>
  <a class="btn" href="{esc(u('releases-and-benchmarks'))}">Releases &amp; Benchmarks</a>
  <a class="btn" href="https://github.com/vnknowledge2014/omni-graph-protocol" target="_blank" rel="noopener noreferrer">GitHub</a>
</div>"""
                + code_block(
                    "cargo install --git https://github.com/vnknowledge2014/omni-graph-protocol gap-cli --locked\ngap init my-gateway && cd my-gateway\ngap doctor --config gap.toml",
                    "terminal",
                    "home-init",
                    "en",
                    title="Try GAP in 30 seconds",
                ),
            },
            {
                "id": "launch-videos",
                "h2": "Product Launch Overview Videos (1080p)",
                "subheadings": [],
                "html": f"""<p>Watch the human-fluent 1080p launch overview videos for <strong>GAP v2.2.0 (M23)</strong> — narrated locally with <code>Kokoro-82M af_heart</code> (EN, 87s) and <code>VieNeu-TTS v3 Turbo Hải Đăng</code> (VI, 70s), covering 18 unified protocols, 43/43 zero-unsafe Rust crates, 40 AST languages (incl. 10 FP) + <code>wasmi</code> WASM sandbox, Obsidian + live LibreOffice UNO <code>.oxt</code>, and 4 AI video providers (see <a href="{esc(u('releases-and-benchmarks'))}">Releases &amp; Benchmarks</a> for full tables):</p>
<div class="lab-grid videos-grid heavy-section-deferred">
  <div class="subcard">
    <h3 class="video-heading">GAP v2.2.0 Product Launch Overview (English · 1080p)</h3>
    <video class="promo-video" controls preload="none" playsinline width="1920" height="1080">
      <source src="{esc(a('media/gap-promo-en.mp4'))}" type="video/mp4" />
      Your browser does not support MP4 playback (<a href="{esc(a('media/gap-promo-en.mp4'))}">download English MP4</a>).
    </video>
    <p class="diagram-caption">18 Protocols · 40 AST (10 FP) + WASM · Live UNO · 4 AI Video Providers · 43/43 Zero-Unsafe Rust.</p>
  </div>
  <div class="subcard">
    <h3 class="video-heading">GAP v2.2.0 Product Launch Overview (Vietnamese · 1080p)</h3>
    <video class="promo-video" controls preload="none" playsinline width="1920" height="1080">
      <source src="{esc(a('media/gap-promo-vi.mp4'))}" type="video/mp4" />
      Your browser does not support MP4 playback (<a href="{esc(a('media/gap-promo-vi.mp4'))}">download Vietnamese MP4</a>).
    </video>
    <p class="diagram-caption">18 giao thức · 40 AST (10 FP) + WASM · UNO trực tiếp · 4 provider Video AI · 43/43 crate không <code>unsafe</code>.</p>
  </div>
</div>""",
            },
        ],
        "markdown": """# GAP Documentation Hub

Graph Agent Protocol (GAP v2.2.0 / M23) gives AI agents one safe, typed GraphQL-profile gateway unifying 18 backend protocols across 43/43 zero-unsafe Rust crates (67 ADRs, 198/198 WPs, 40 built-in AST languages incl. 10 FP `lang-fp` + wasmi WASM sandbox & `examples/wasm-grammar-pack/`): live LibreOffice UNO .oxt bridge (p50 0.202 ms), ComfyUI/Veo/Kling/OmniStudio AI video providers (0 unauthorized, 99.99% byte reduction), A2A dual-tier profiles, Tree-sitter 0.27.1 vectorless AST (91.27% token savings), gap-ngc-lsp, gap-ngc-docs (Obsidian/PDF/Office, 0 leaks), ArtifactRef + gap-ngc-media, M21 Adaptive Engine, System-1 Decision v2, LMAX Disruptor rings, GAPB v1 IPC/LAN, and 0-3 hot-toggle transport modes.

- **Visual Primers:** See all 5 interactive flows in `getting-started/visual-primers.html`.
- **Tour of GAP:** Run ShopOps queries in `getting-started/tour-of-gap.html`.
- **CLI, Embed SDK & Config:** Read `getting-started/install-and-rust-sdk.html` and `getting-started/production-config.html`.
- **Releases & Benchmarks:** Full M8–M23 changelog and tables in `reference/releases-and-benchmarks.html`.
""",
    }

    # 1B. INSTALL, EMBED SDK & ISOMORPHIC SDKS (SPLIT CLEANLY FROM PRODUCTION CONFIG)
    u, a, _ = _ctx("install-and-rust-sdk")
    pages["install-and-rust-sdk"] = {
        "lead": (
            "Install the `gap` CLI binary, embed only the lightweight core engine (`embed-minimal`) directly inside Rust apps with dynamic branch hot-swap, or call a gateway from browsers, Edge runtimes, and Python."
        ),
        "learn_bullets": [
            "Install the standalone `gap` CLI binary on Rust `1.98.1+` or build offline from `.local/vendor/`.",
            "Embed `EmbeddedGatewayBuilder` (`embed-minimal`) in process with explicit routing and zero child spawns.",
            "Call `execute`, `decide`, and A2A v1.0 from browser-isomorphic TypeScript (`WebCrypto` / zero `node:*`) and Python.",
        ],
        "sections": [
            {
                "id": "install-cli",
                "h2": "1. Installing the `gap` CLI Binary",
                "subheadings": [],
                "html": """<p>Install the single static gateway binary straight from Git on <strong>Rust <code>1.98.1+</code></strong> (<code>edition = "2024"</code>):</p>"""
                + code_block(
                    "cargo install --git https://github.com/vnknowledge2014/omni-graph-protocol gap-cli --locked\ngap --version\ngap --help",
                    "terminal",
                    "sdk-install-cli",
                    "en",
                    title="Terminal — Install Unified gap CLI",
                )
                + """<p>Or build completely offline using the checked-in vendor directory:</p>"""
                + code_block(
                    "git clone https://github.com/vnknowledge2014/omni-graph-protocol.git && cd omni-graph-protocol\ncargo build --release --offline --locked -p gap-cli\n./target/release/gap config check examples/walking-skeleton/gap.toml",
                    "terminal",
                    "sdk-build-offline",
                    "en",
                    title="Terminal — Offline Build",
                ),
            },
            {
                "id": "cargo-toml-crates",
                "h2": "2. Choosing GAP Crates for Your Rust Workspace",
                "subheadings": [],
                "html": f"""<p>Every workspace crate cleanly separates layers with zero unsafe blocks outside optional <code>gap-s1</code>, and zero BSL dependencies in <code>Cargo.lock</code>:</p>"""
                + data_table(
                    "Recommended GAP Crates by Use Case",
                    ["Crate", "Role", "When to Pull It"],
                    [
                        ["<code>gap-server</code> (<code>embed-minimal</code> / <code>embed-ipc</code>)", "Embeddable Engine", f"Embed pure in-process {glossary_term('in-process', 'mesh', 'en', 'inst-inproc')} (<code>790</code> normal deps vs <code>1,069</code> full) or add <code>embed-ipc</code> for local UDS/npipe/stdio IPC without HTTP/3 or WAN adapters (<code>OPS-055</code>)."],
                        ["<code>gap-core</code>", "Types & Config", "Shared AST, branch specs, and persistent AVL snapshots."],
                        ["<code>gap-sec</code>", "Cedar & PQC Security", "Default-deny rules, secret redactor, and hybrid Ed25519 + ML-DSA-65 receipts."],
                        ["<code>gap-net</code>", "Hardened HTTP/TLS", f"{glossary_term('egress-guard', 'SSRF-safe client', 'en', 'inst-eg')} with post-quantum X25519MLKEM768 TLS 1.3."],
                        ["<code>gap-ngc-sdk</code>", "Custom Connectors", "Write custom Rust connectors implementing <code>Connector</code> with batched key execution."],
                    ],
                ),
            },
            {
                "id": "embed-mesh-v2",
                "h2": "3. Embedding `embed-minimal` / `embed-ipc` & Multi-Mode Hub in Rust",
                "subheadings": [],
                "html": """<p>Mount GAP routes cleanly alongside your existing Axum app without overriding your SPA fallback, toggle <code>0</code>–<code>3</code> transport modes at runtime via <code>TransportModeController</code>, warm-start from <code>SnapshotCache</code>, or drive the local IPC hub via <code>gap {exec, ls, search, schema, decide, hub}</code>:</p>"""
                + code_block(
                    '[dependencies]\ngap-core = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }\ngap-ngc-sdk = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }\n# Add "embed-ipc" to include unix://, npipe://, and stdio:// IPC without HTTP/3 or WAN adapters:\ngap-server = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main", default-features = false, features = ["embed-minimal", "embed-ipc"] }',
                    "toml",
                    "sdk-cargo-toml",
                    "en",
                    title="Cargo.toml — Lightweight embed-minimal & embed-ipc Dependencies",
                )
                + code_block(
                    'let gw = EmbeddedGatewayBuilder::from_config(cfg)\n    .with_branch("catalog", TrustTier::T1, catalog_connector)?\n    .with_a2a_text_agent(agent_handler)\n    .build().await?;\n\n// Toggle local IPC or offline PQC LAN hot without dropping in-flight requests (OPS-050)\nlet _mode = gw.enable_local_ipc(local_ipc_cfg).await?;\n\n// Add or swap branches dynamically at runtime (lock-free ArcSwap)\nlet next_gen = gw.register_branch("notes", notes_connector, TrustTier::T1).await?;\n\n// Direct in-memory execution without HTTP loopback\nlet resp = gw.execute(ctx.clone(), "{ catalog_items { id } }", serde_json::Value::Null, None).await;\n\n// Mount routes without hijacking your host .fallback(...) route\nlet app = Router::new().merge(gw.into_routes_explicit()).fallback(host_spa);',
                    "rust",
                    "sdk-embed-mesh-v2",
                    "en",
                    title="Rust Embed SDK — embed-minimal, embed-ipc, Dynamic Mesh & Hot-Toggle Modes",
                )
                + code_block(
                    '# Start auto-hibernating local hub socket (~/.gap/run/hub.sock)\ngap hub start --config gap.toml --idle-timeout 300\n# Ergonomic single-shot queries (auto-connects to hub.sock or runs --no-daemon over SnapshotCache)\ngap ls --operations --json\ngap search "catalog" --first 5 --json\ngap schema --type-name shop_CustomersResult --json\ngap decide --question "Approve?" --candidate yes --candidate no --kind choice --json\ngap exec \'{ customer(id: 1) { id name } }\' --json',
                    "terminal",
                    "sdk-cli-hub-exec",
                    "en",
                    title="Terminal — Local IPC Hub & Single-Shot CLI Commands (OPS-053)",
                )
                + going_deeper(
                    "Going deeper: Modular feature flags & architecture guarantees",
                    "<p>Enable only what your app uses: <code>embed-minimal</code>, <code>embed-ipc</code>, <code>http3</code>, <code>s1</code>, per-adapter <code>adapter-*</code> flags, or <code>full</code>. Requests hold zero locks across <code>.await</code> points (<code>INV-02</code>), stamp <code>TransportOrigin</code> provenance (<code>OPS-056</code>), and run identical GAP-QL semantics across all 0–3 active modes (<code>OPS-051</code>, <code>ADR-047</code>, <code>ADR-048</code>).</p>",
                ),
            },
            {
                "id": "isomorphic-sdks",
                "h2": "4. Browser-Isomorphic TypeScript & Python SDKs",
                "subheadings": [],
                "html": """<p>Call your GAP gateway uniformly from browsers, Cloudflare Workers/Edge runtimes, Node.js, or Python services:</p>"""
                + code_block(
                    'import { GapClient, computePersistedSha256Async } from "@gap-protocol/sdk";\n\nconst client = new GapClient({ endpoint: "https://gw.example.com", token: userToken });\nconst hash = await computePersistedSha256Async("{ customer(id: 1) { id name } }");\nconst verdict = await client.decide({ choices: [{ key: "refund", prompt: "Refund under $25?" }] });\nconst task = await client.sendA2aMessage({ text: "Summarize latest ticket", branch: "support" });',
                    "typescript",
                    "sdk-ts-iso",
                    "en",
                    title="TypeScript SDK — Zero node:* Imports (Browser & Edge Ready)",
                )
                + code_block(
                    'from gap_sdk import GapClient\n\nwith GapClient("http://127.0.0.1:8080", token=dev_token, allow_insecure=True) as client:\n    res = client.decide([{"key": "refund", "prompt": "Approve small refund?"}])\n    card = client.agent_card()\n    task = client.send_a2a_message(text="Check shipment status")',
                    "python",
                    "sdk-py-iso",
                    "en",
                    title="Python SDK — Sync Client Parity for decide & A2A v1.0",
                ),
            },
            {
                "id": "agent-skill-install",
                "h2": "5. Attach the Agent Skill & Configure Production Features",
                "subheadings": [],
                "html": f"""<p>Teach coding assistants (Antigravity, Claude Code, Cursor, Codex, OpenCode, Pi) GAP patterns automatically via <a href="https://agentskills.io" target="_blank" rel="noopener noreferrer"><code>agentskills.io</code></a> — <a href="{esc(u('agent-skill'))}">open the AI Agent Skill Hub</a> or <a href="{esc(a('skills/gap-protocol.zip'))}" download>download <code>gap-protocol.zip</code> directly</a>:</p>"""
                + code_block(
                    "mkdir -p .agent/skills\ncp -R /path/to/omni-graph-protocol/skills/gap-protocol .agent/skills/gap-protocol\npython3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py",
                    "terminal",
                    "sdk-skill-install",
                    "en",
                    title="Terminal — Install & Validate skills/gap-protocol/",
                )
                + callout(
                    "tip",
                    "Next Step: Configure Embeddings, LLM Enricher & Post-Quantum Security",
                    f"<p>Need Ollama / OpenAI / Gemini <code>[embeddings]</code>, optional schema enrichment (<code>[ingest.enricher]</code>), pure-Rust PQC TLS 1.3, or BSL-free SurrealDB v4? Continue to <a href=\"{esc(u('production-config'))}\">Embeddings, Enricher &amp; PQC Config</a>.</p>",
                ),
            },
        ],
        "markdown": """# Install, Embed Mesh & SDKs (GAP v2.2.0)

1. **CLI Install (`22` subcommands):** `cargo install --git https://github.com/vnknowledge2014/omni-graph-protocol gap-cli --locked` (incl. `exec`, `ls`, `search`, `schema`, `decide`, `hub`).
2. **Rust Embed Mesh (`embed-minimal` / `embed-ipc`):** Embed `EmbeddedGatewayBuilder` with `routes_explicit()`, direct `execute()` / `decide()`, hot `register_branch()`, hot-toggle `enable_local_ipc()` / `set_transport_modes()`, and warm `SnapshotCache`.
3. **Isomorphic SDKs:** Browser/Edge TypeScript SDK (WebCrypto + pure-JS SHA-256) and Python SDK with `decide` and A2A v1.0 methods.
4. **Next:** See `getting-started/production-config.html` for `[transport_modes]`, `[gateway.response_cache]`, `[limits.cluster_quota]`, `[embeddings]`, `[ingest.enricher]`, PQC, and SurrealDB v4.
""",
    }

    # 2. WHAT IS GAP?
    u, _, _ = _ctx("what-is-gap")
    pages["what-is-gap"] = {
        "lead": (
            "GAP gives AI agents one safe, typed entry point to call REST APIs, SQL databases, gRPC services, GraphQL subgraphs, CLIs, and code repositories—without stuffing thousands of JSON tool definitions into the LLM context window."
        ),
        "learn_bullets": [
            "Why loading flat tool catalogs directly into prompts breaks down as your system grows.",
            "Core GAP vocabulary: Gateway, Branch, Connector, Snapshot, and Principal.",
            "Exact crossover boundary: when to use Direct-MCP vs. when GAP dominates.",
        ],
        "sections": [
            {
                "id": "the-four-problems",
                "h2": "Why Flat Agent Tooling Hits a Wall",
                "subheadings": [],
                "html": """<div class="will-learn">
  <h3>What you'll understand after this page</h3>
  <ul>
    <li>Why loading full tool catalogs into every prompt breaks at scale (the 203,421-token wall)</li>
    <li>Four production failure modes: token explosion, N+1 waterfalls, rug-pull injections, probabilistic auth</li>
    <li>Exact crossover: when Direct-MCP is simpler vs. when GAP dominates</li>
  </ul>
</div>
<p>Most agent integrations connect an LLM directly to individual MCP or HTTP endpoints. That works cleanly for 5–10 small tools, then fails in four predictable ways in production:</p>
<div class="problem-grid">
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">01</div>
    <h3>Context Explosion</h3>
    <p>Serializing 1,000 flat JSON Schema tools up front consumes <strong>203,421 tokens</strong> before the user even asks a question.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">02</div>
    <h3>N+1 Agent Waterfalls</h3>
    <p>Without a shared join planner, the model fetches customer → loops orders turn-by-turn → queries notes separately, wasting latency.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">03</div>
    <h3>Mutable Descriptions (Rug Pulls)</h3>
    <p>If an untrusted upstream edits a tool description after approval to inject hidden instructions, flat clients forward poisoned text straight to the LLM.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">04</div>
    <h3>Probabilistic Auth Leaks</h3>
    <p>Letting an LLM or neural classifier enforce access control introduces bypass risk. Access decisions must be deterministic code.</p>
  </div>
</div>""" + svg_mental_model("en"),
            },
            {
                "id": "key-terminology",
                "h2": "Five Terms You Need to Know",
                "subheadings": [],
                "html": f"""<p>Hover or tap any underlined term for a plain-language definition:</p>"""
                + data_table(
                    "Core Graph Agent Protocol concepts mapped cleanly",
                    ["Term", "Plain Meaning", "Real Counterpart in Repo"],
                    [
                        [glossary_term("supergraph", "supergraph", "en", "wig-sg"), "Unified typed menu sitting in front of every backend.", "Compiled by <code>gap-ingest</code>"],
                        [glossary_term("branch", "branch", "en", "wig-br"), "One upstream backend source (REST API, DB, CLI, codebase, or MCP).", "Declared via <code>[[branches]]</code> in <code>gap.toml</code>"],
                        [glossary_term("connector", "connector (NGC)", "en", "wig-ngc"), "Built-in translator projecting any protocol into typed GraphQL fields.", "16 shipped NGC adapters (+ MCP &amp; A2A = 18 protocols) under <code>adapters/</code>"],
                        [glossary_term("snapshot", "snapshot", "en", "wig-snap"), "Immutable compiled bundle of schemas, indexes, and Cedar rules pinned per request.", "<code>gap-snapshot</code> (<code>ArcSwap</code>)"],
                        [glossary_term("cedar", "Cedar principal policy", "en", "wig-cedar"), "Authenticated human, agent, or service caller checked by default-deny rules.", "<code>gap-sec</code> + <code>policies/default.cedar</code>"],
                    ],
                ),
            },
            {
                "id": "when-not-to-use",
                "h2": "When Direct-MCP Is Still Simpler (Honest Crossover)",
                "subheadings": [],
                "html": callout(
                    "tradeoff",
                    "Transparent Benchmark Result (ADR-021)",
                    f"""<p>If your agent has <strong>50 or fewer simple read tools</strong> and your LLM provider keeps <strong>0.10x prompt prefix caching</strong> warm, Direct-MCP uses fewer tokens on single-step lookups (<code>547.2</code> vs. <code>4,691.9</code> tokens at <code>N=10</code>).</p>
<p>Adopt GAP immediately once you exceed ~200 tools, need cross-backend joins, navigate code ASTs, or require zero-trust security guarantees (Cedar approvals, SSRF EgressGuard, rug-pull freeze). Explore exact numbers in the <a href="{esc(u('playground'))}">Crossover Calculator</a>.</p>""",
                ),
            },
        ],
        "markdown": """# What is GAP?

GAP gives AI agents one safe, typed entry point to REST APIs, SQL databases, gRPC services, GraphQL subgraphs, CLIs, and code repositories without prompt bloat.

## Core Terminology
- **Gateway**: Single Rust binary serving `/graphql`, `/mcp`, `/ag-ui`, and A2A `v1.0`.
- **Branch**: Registered upstream source (`shop`, `notes`, `billing_sql`, etc.).
- **Connector (NGC)**: Translates external protocols into one typed GraphQL profile.
- **Snapshot**: Immutable compiled supergraph + search indexes + Cedar policy bundle.
- **Principal**: Authenticated caller evaluated by default-deny Cedar rules.

## Honest Tradeoff (ADR-021)
At N <= 50 flat lookups with prompt caching warm, Direct-MCP uses fewer raw tokens. GAP dominates once N >= 200, across multi-branch joins, code-graph traversal, or zero-trust deployments.
""",
    }

    # 3. QUICKSTART
    u, _, _ = _ctx("quickstart")
    pages["quickstart"] = {
        "lead": (
            "Follow these four steps to run the Walking Skeleton supergraph—combining a REST OpenAPI store (`shop`) and an MCP server (`notes`)—and query both in one typed request."
        ),
        "learn_bullets": [
            "Validate configuration files fail-closed with `gap config check` and `gap doctor`.",
            "Boot the local REST + MCP sample fixtures alongside `gap serve`.",
            "Send your first cross-branch GraphQL query joining both upstream sources.",
        ],
        "sections": [
            {
                "id": "prerequisites",
                "h2": "Prerequisites",
                "subheadings": [],
                "html": """<ul>
  <li>Built <code>gap</code> binary (from release assets or <code>./dist/build-reproducible.sh --offline</code> at <code>./target/dist/gap</code>).</li>
  <li>Python 3.10+ (for the built-in sample REST and MCP fixtures under <code>examples/walking-skeleton/fixtures/</code>).</li>
</ul>""" + callout(
                    "tip",
                    "Zero-Setup Browser Shortcut",
                    f"<p>Already running <code>python3 web/serve.py --port 8787</code>? You can boot these exact fixtures with one click inside the <a href=\"{esc(u('playground'))}\">Interactive Lab</a>.</p>",
                ) + callout(
                    "note",
                    "Starting a Fresh Project?",
                    "<p>You can also scaffold a starter 5-file workspace anywhere using <code>./target/dist/gap init my-gateway</code> before customizing <code>gap.toml</code>.</p>",
                ),
            },
            {
                "id": "step-by-step",
                "h2": "Step-by-Step Setup",
                "subheadings": [],
                "html": steps_list([
                    (
                        "Inspect and validate the configuration",
                        """<p>Run static validation against <code>examples/walking-skeleton/gap.toml</code> before starting listeners. Unknown keys, unreferenced inline secrets, or missing spec files fail closed immediately:</p>"""
                        + code_block(
                            "./target/dist/gap config check examples/walking-skeleton/gap.toml\n./target/dist/gap doctor --config examples/walking-skeleton/gap.toml",
                            "terminal",
                            "qs-check",
                            "en",
                            title="Terminal — Validate gap.toml",
                        )
                        + code_block(
                            "ok: `examples/walking-skeleton/gap.toml` valid (2 branches)\n[ok] config.parse: parsed examples/walking-skeleton/gap.toml (profile=dev)\n[ok] security.sandbox: OS sandbox operational\n[ok] security.egress_guard: egress SSRF self-test matrix passed\n[warn] models.s1: model cache incomplete offline; degrades safely to baseline (RTE-044)\nsummary: 11 ok, 1 warn, 0 fail, 0 skip",
                            "text",
                            "qs-check-out",
                            "en",
                            title="Expected Output (Exit 0 · OPS-044)",
                        )
                        + """<ul><li><strong>Notice:</strong> Both commands exit <code>0</code> (<code>OPS-044</code>), and the <code>dev-agent</code> API key is hashed with BLAKE3 in TOML—no plaintext secret is ever persisted.</li></ul>""",
                    ),
                    (
                        "Start both upstream fixtures",
                        """<p>Open two terminal tabs (or run in background) to launch the mock REST API on port <code>9101</code> and the MCP server on port <code>9102</code>:</p>"""
                        + code_block(
                            "python3 examples/walking-skeleton/fixtures/rest_fixture.py --port 9101 &\npython3 examples/walking-skeleton/fixtures/mcp_fixture.py --port 9102 &",
                            "terminal",
                            "qs-fixtures",
                            "en",
                            title="Terminal — Mock OpenAPI + MCP Upstreams",
                        ),
                    ),
                    (
                        "Boot the GAP Gateway",
                        """<p>Start <code>gap serve</code> pointing at the walking-skeleton configuration:</p>"""
                        + code_block(
                            "./target/dist/gap serve --config examples/walking-skeleton/gap.toml",
                            "terminal",
                            "qs-serve",
                            "en",
                            title="Terminal — Start Gateway",
                        )
                        + """<ul><li><strong>Readiness probe:</strong> <code>GET http://127.0.0.1:8080/readyz</code> returns HTTP <code>200</code> (<code>{"status":"ready","generation":1}</code>) once snapshot generation <code>1</code> is pinned.</li></ul>""",
                    ),
                    (
                        "Execute your first cross-branch query",
                        """<p>Fetch customer profile and order rows from OpenAPI <code>shop</code> alongside the JSON notes payload from MCP <code>notes</code> (note: <code>customer_notes</code> returns a <code>JSON</code> scalar leaf, so select it without subfields):</p>"""
                        + code_block(
                            'curl -sS -X POST http://127.0.0.1:8080/graphql \\\n  -H "Content-Type: application/json" \\\n  -H "Accept: application/graphql-response+json" \\\n  -H "Authorization: Bearer gap_dev_skeleton_key_01" \\\n  -d \'{"query": "{ customer(id: 1) { id name tier } orders(customer_id: 1) { id total_cents status } customer_notes(customer_id: 1) }"}\' | python3 -m json.tool',
                            "terminal",
                            "qs-curl",
                            "en",
                            title="Terminal — Federated GraphQL Query",
                        )
                        + code_block(
                            '{\n  "data": {\n    "customer": { "id": 1, "name": "Ada Lovelace", "tier": "vip" },\n    "orders": [\n      { "id": 101, "total_cents": 4200, "status": "paid" },\n      { "id": 103, "total_cents": 8500, "status": "pending" }\n    ],\n    "customer_notes": {\n      "customer_id": 1,\n      "notes": [{ "note_id": "n-1", "customer_id": 1, "summary": "Prefers consolidated monthly invoice" }]\n    }\n  },\n  "extensions": {\n    "gap": { "cost": { "actual": 7, "planned": 306 }, "generation": 1, "partial": false }\n  }\n}',
                            "json",
                            "qs-curl-out",
                            "en",
                            title="Expected Output — HTTP 200 JSON",
                        ),
                    ),
                ]),
            },
            {
                "id": "connect-ai-host",
                "h2": "Step 5: Connect MCP Hosts or Stream AG-UI Events",
                "subheadings": [],
                "html": f"""<p>Rather than exposing every REST endpoint individually, attach your AI client to GAP's fixed 5-tool MCP <code>2026-07-28</code> server over stdio or HTTP, or stream AG-UI <code>v1.0</code> events over SSE. Read full host details on <a href="{esc(u('facades-and-hosts'))}">MCP, A2A &amp; AG-UI Facades</a>.</p>"""
                + code_block(
                    '{\n  "mcpServers": {\n    "gap-gateway": {\n      "command": "/path/to/omni-graph-protocol/target/dist/gap",\n      "args": ["serve", "--config", "examples/walking-skeleton/gap.toml", "--stdio"]\n    }\n  }\n}',
                    "json",
                    "qs-mcp-cfg",
                    "en",
                    title="mcp_servers.json — Stdio Client Config",
                )
                + code_block(
                    'curl -sS -N -X POST http://127.0.0.1:8080/ag-ui \\\n  -H "Content-Type: application/json" \\\n  -H "Accept: text/event-stream" \\\n  -H "Authorization: Bearer gap_dev_skeleton_key_01" \\\n  -d \'{"threadId":"t1","runId":"r1","messages":[],"forwardedProps":{"graphql":{"query":"{ customer(id: 1) { id name } customer_notes(customer_id: 1) }"}}}\'',
                    "terminal",
                    "qs-agui-curl",
                    "en",
                    title="Terminal — Live AG-UI v1.0 SSE Stream",
                ),
            },
        ],
        "markdown": """# 10-Minute Quickstart

Run the Walking Skeleton supergraph combining a REST OpenAPI backend (`shop`) and an MCP backend (`notes`).

## 1. Validate Configuration
```bash
./target/dist/gap config check examples/walking-skeleton/gap.toml
./target/dist/gap doctor --config examples/walking-skeleton/gap.toml
```

## 2. Start Upstream Fixtures & Gateway
```bash
python3 examples/walking-skeleton/fixtures/rest_fixture.py --port 9101 &
python3 examples/walking-skeleton/fixtures/mcp_fixture.py --port 9102 &
./target/dist/gap serve --config examples/walking-skeleton/gap.toml
```

## 3. Run Cross-Branch Query
Query `customer`, `orders` (OpenAPI) and `customer_notes` (MCP) in one HTTP call to `POST /graphql`.
""",
    }

    # 4. ARCHITECTURE
    u, _, _ = _ctx("architecture")
    pages["architecture"] = {
        "lead": (
            "GAP guarantees sub-microsecond snapshot swaps and deterministic security by strictly prohibiting machine-learning dependencies on its execution plane (`ARC-002`)."
        ),
        "learn_bullets": [
            "How Plane 1 (Execution), Plane 2 (Discovery), and Plane 3 (Control) isolate responsibilities.",
            "Why every request stays pinned to one immutable snapshot via `ArcSwap` and pure-Rust AVL `OrdMap`.",
            "Explore every component interactively using the 10-Node Architecture Inspector.",
        ],
        "sections": [
            {
                "id": "three-planes-diagram",
                "h2": "Strict Plane Separation",
                "subheadings": [],
                "html": svg_three_planes("en")
                + """<p>Notice the hard compiler boundary enforced by <code>tools/check_layers.py</code> across all <strong>43 crates</strong>: execution-plane crates (<code>gap-exec</code>, <code>gap-plan</code>, <code>gap-net</code>, <code>gap-transport</code>, <code>gap-snapshot</code>, <code>gap-balance</code>, <code>gap-ngc-vector</code>, <code>gap-ngc-peer</code>, <code>gap-ngc-ndc</code>, <code>gap-ngc-olap</code>, <code>gap-ngc-surreal</code>, <code>gap-ngc-browser</code>, <code>gap-ngc-computer</code>, <code>gap-ngc-lsp</code>, <code>gap-ngc-docs</code>, <code>gap-ngc-media</code>) fail CI immediately if any ML crate ever enters their dependency tree. Outbound network calls route exclusively through L2 <code>gap-net</code> (<code>ADR-033</code>, verified by <code>tools/check_egress.py</code>), and transport framing across all <code>0</code>–<code>3</code> active modes stays strictly isolated at Layer <code>L4</code> (<code>OPS-051</code>).</p>""",
            },
            {
                "id": "interactive-inspector",
                "h2": "Interactive 10-Node Architecture Explorer",
                "subheadings": [],
                "html": """<p>Select any block below to inspect its exact invariants, measured latency, and owning Rust source modules:</p>
<div id="planes-grid" class="planes-grid"></div>
<div id="arch-inspector" class="inspector-panel" aria-live="polite"></div>""",
            },
            {
                "id": "lock-free-snapshots",
                "h2": "Wait-Free Request Pinning & Memory Control",
                "subheadings": [],
                "html": """<ul>
  <li><strong>Zero Lock Across <code>.await</code> (INV-02):</strong> Inbound requests execute one atomic <code>ArcSwap::load</code> (~15 ns) and hold that immutable <code>Arc&lt;Snapshot&gt;</code> until completion.</li>
  <li><strong>Owned Pure-Rust AVL <code>OrdMap</code>:</strong> Replaced the unmaintained <code>im</code> crate (<code>RUSTSEC-2026-0097</code> ecosystem risk), eliminating 100% of <code>unsafe</code> blocks in snapshot state structures and delivering <code>0</code> RUSTSEC advisories.</li>
  <li><strong>Warm BLAKE3 <code>SnapshotCache</code> &amp; Cedar-Scoped <code>ResponseCache</code> (<code>OPS-054</code>, <code>RUN-097</code>):</strong> Compiled metadata warms cold starts from disk after full BLAKE3 digest verification, while opt-in Moka <code>ResponseCache</code> isolates read-only queries by tenant, snapshot, policy version, visibility hash, and <code>transport_origin</code> (auto-invalidating on branch mutations).</li>
  <li><strong>Automatic 60s RollbackWatcher (INV-16):</strong> Publication swaps pre-warm top-100 plans, drop old snapshots on a background thread, and revert automatically if error rates spike across 200+ samples.</li>
</ul>""",
            },
        ],
        "markdown": """# Three-Plane Architecture

GAP divides gateway execution into three non-overlapping planes enforced in CI via `tools/check_layers.py`:
1. **Plane 1 — Deterministic Execution (Zero-ML, `ARC-002`):** AuthN, Cedar default-deny policies, tenant-keyed `PlanCache`, `ArcSwap` + pure-Rust AVL `OrdMap` immutable snapshots, `DataLoader` batching, `EgressGuard` SSRF defense.
2. **Plane 2 — Progressive Discovery:** L0 `__metaGraph`, L1 `__search` (visibility-filtered BM25 + HNSW), L2 `__type`, plus optional calibrated System-1 routers with deterministic `BASELINE_FALLBACK` (`INV-17`).
3. **Plane 3 — Zero-Trust Control:** Propose-Not-Activate ingestion, sampled `@join` data gates, `DriftMonitor` `desc_hash` rug-pull freeze, and auto `RollbackWatcher`.
""",
    }

    # 5. PROGRESSIVE DISCLOSURE
    u, _, _ = _ctx("progressive-disclosure")
    pages["progressive-disclosure"] = {
        "lead": (
            "Instead of streaming up to 203,421 JSON schema tokens into the prompt upfront, GAP holds MCP `tools/list` at a fixed 651 tokens and reveals schemas across three progressive levels (`L0 -> L1 -> L2`)."
        ),
        "learn_bullets": [
            "How Level 0 (`__metaGraph`), Level 1 (`__search`), and Level 2 (`__type`) work step-by-step.",
            "Why permission filtering happens BEFORE search scoring (`INV-05`).",
            "Inspect real payload sizes returned at each discovery hop.",
        ],
        "sections": [
            {
                "id": "three-levels-walkthrough",
                "h2": "Walkthrough: From Intent to Typed Query",
                "subheadings": [],
                "html": svg_progressive_levels("en")
                + steps_list([
                    (
                        "L0 — Branch Overview (`gap_describe{overview: true}` / `__metaGraph`)",
                        "<p>Agents start by inspecting a compact directory capped at &lt;= 24 tokens per branch over MCP <code>POST /mcp</code> (or inspect the <code>spec/02-gap-ql.md</code> <code>MetaGraph</code> contract):</p>"
                        + code_block(
                            '{\n  "jsonrpc": "2.0",\n  "id": 1,\n  "method": "tools/call",\n  "params": {\n    "name": "gap_describe",\n    "arguments": { "overview": true }\n  }\n}',
                            "json",
                            "pd-l0",
                            "en",
                            title="MCP 2026-07-28 — L0 Overview Call",
                        )
                        + code_block(
                            "# Spec 02 MetaGraph SDL contract:\nquery { __metaGraph { generation groupCount tokensEstimate branches { id protocol trust status synopsis operationCount } } }",
                            "graphql",
                            "pd-l0-sdl",
                            "en",
                            title="GAP-QL Spec Reference (spec/02-gap-ql.md)",
                        )
                        + """<ul><li><strong>Returned summary:</strong> <code>shop (REST, T1, 4 ops)</code> and <code>notes (MCP, T1, 1 op)</code>—hundreds of upstream services fit comfortably in a few hundred tokens.</li></ul>""",
                    ),
                    (
                        "L1 — Authorized Hybrid Search (`gap_search` / `__search`)",
                        "<p>Next, search top-k matching operations via hybrid BM25 + HNSW. GAP applies the caller's Cedar visibility bitset <strong>first</strong> (<code>INV-05</code>), so forbidden operations never appear in candidate lists or token counts:</p>"
                        + code_block(
                            '{\n  "jsonrpc": "2.0",\n  "id": 2,\n  "method": "tools/call",\n  "params": {\n    "name": "gap_search",\n    "arguments": { "query": "customer order notes", "limit": 5 }\n  }\n}',
                            "json",
                            "pd-l1",
                            "en",
                            title="MCP 2026-07-28 — L1 Authorized Search",
                        )
                        + code_block(
                            'query { __search(query: "customer order notes", first: 5) { tokensEstimate abstained hits { score kind name path branch sdl } } }',
                            "graphql",
                            "pd-l1-sdl",
                            "en",
                            title="GAP-QL SearchResult SDL (spec/02-gap-ql.md)",
                        ),
                    ),
                    (
                        "L2 — On-Demand Type Hydration (`gap_describe{types: [...]}` / `__type`)",
                        "<p>Finally, hydrate only the composed types needed for the query (in Walking Skeleton, OpenAPI ingestion compiles <code>shop_CustomersResult</code> and <code>shop_OrdersResult</code>):</p>"
                        + code_block(
                            '{\n  "jsonrpc": "2.0",\n  "id": 3,\n  "method": "tools/call",\n  "params": {\n    "name": "gap_describe",\n    "arguments": { "types": ["shop_CustomersResult", "shop_OrdersResult"], "depth": 1 }\n  }\n}',
                            "json",
                            "pd-l2",
                            "en",
                            title="MCP 2026-07-28 — L2 Composed Type Lookup",
                        )
                        + code_block(
                            'query { __type(name: "shop_CustomersResult") { name fields { name type { name kind } } } }',
                            "graphql",
                            "pd-l2-sdl",
                            "en",
                            title="GAP-QL Introspection Shape (spec/02-gap-ql.md)",
                        ),
                    ),
                ]),
            },
            {
                "id": "visibility-before-rank",
                "h2": "Security Guarantee: Visibility Filtering Before Ranking (`INV-05`) & Scaling Curve",
                "subheadings": [],
                "html": callout(
                    "important",
                    "No Existence Leakage",
                    "<p>If a restricted tenant or unprivileged agent queries <code>__search</code>, restricted branches and operations are masked out via the per-principal visibility bitset <em>before</em> scoring, ranking, or returning total counts.</p>",
                )
                + metric_bar_chart(
                    "pd-scaling",
                    "MCP tools/list Prompt Tax by Catalog Scale (N = 10 to 1,000)",
                    "Measured schema tokens sent to LLM before user prompt arrives (ADR-021)",
                    [
                        ("<code>GAP Static 5-Tool (All N)</code>", 651, "651 tok (constant)", "ok"),
                        ("Direct-MCP (N = 10)", 1904, "1,904 tok", "warn"),
                        ("Direct-MCP (N = 50)", 10066, "10,066 tok", "warn"),
                        ("Direct-MCP (N = 200)", 40586, "40,586 tok", "warn"),
                        ("Direct-MCP (N = 1,000)", 203421, "203,421 tok (312x larger)", "warn"),
                    ],
                    203421,
                    "en",
                )
                + data_table(
                    "MCP tools/list schema overhead comparison (N = 10 to 1,000)",
                    ["Scale N", "Direct-MCP tools/list", "GAP Static tools/list", "Schema Token Reduction"],
                    [
                        ["N = 10 tools", "1,904 tokens", "<strong>651 tokens</strong>", "65.8%"],
                        ["N = 50 tools", "10,066 tokens", "<strong>651 tokens</strong>", "93.5%"],
                        ["N = 200 tools", "40,586 tokens", "<strong>651 tokens</strong>", "98.4%"],
                        ["N = 1,000 tools", "203,421 tokens", "<strong>651 tokens</strong>", "<strong>99.7% (312x)</strong>"],
                    ],
                ),
            },
        ],
        "markdown": """# Progressive Disclosure (651 Tokens)

GAP keeps MCP `tools/list` fixed at 651 tokens regardless of whether 10 or 1,000 upstream tools exist:
- **L0 (`__metaGraph`):** Compact branch directory (<= 24 tokens/branch).
- **L1 (`__search`):** Visibility-filtered BM25 + HNSW search (`INV-05`).
- **L2 (`__type`):** Hydrate exact SDL types only for chosen operations.
""",
    }

    # 6. GAP-QL & JOINS
    u, _, _ = _ctx("gap-ql-and-joins")
    pages["gap-ql-and-joins"] = {
        "lead": (
            "GAP-QL compiles strictly valid GraphQL parsed by `apollo-compiler` and eliminates N+1 client round-trips with bounded `DataLoader` key batching (`INV-18`)."
        ),
        "learn_bullets": [
            "Why modeling discovery as `__metaGraph`/`__search`/`__type` preserves GraphQL parser compatibility.",
            "How GAP deduplicates join keys to dispatch `ceil(unique_keys / max_batch)` upstream calls (`INV-18`).",
            "Full `GAP-Bench` token matrix across `N in {10, 50, 200, 1000}`.",
        ],
        "sections": [
            {
                "id": "valid-graphql-profile",
                "h2": "Zero Custom Keywords (`GQL-001`)",
                "subheadings": [],
                "html": """<p>Instead of inventing non-standard GraphQL syntax like <code>traverse { ... }</code>, GAP exposes discovery and federation via standard schema root fields and validated directives from <code>spec/02-gap-ql.md</code> §5 (<code>@join</code>, <code>@sideEffect</code>, <code>@auth</code>, <code>@pii</code>). Every query passes <code>apollo-compiler</code> validation and differential testing against <code>graphql-js 16.13.2</code>.</p>"""
                + code_block(
                    "directive @join(to: String!, on: [JoinKey!]!, cardinality: Cardinality!,\n                strategy: JoinStrategy = FOREACH_BATCH, status: JoinStatus = PROPOSED,\n                evidence: JSON) on FIELD_DEFINITION\ndirective @sideEffect(level: SideEffectLevel!, idempotent: Boolean = false, dryRun: Boolean = false) on FIELD_DEFINITION\ndirective @auth(policy: String, scopes: [String!]) on OBJECT | FIELD_DEFINITION\ndirective @pii(kind: String!) on FIELD_DEFINITION",
                    "graphql",
                    "gql-dirs",
                    "en",
                    title="spec/02-gap-ql.md §5 — Built-in Directives",
                ),
            },
            {
                "id": "dataloader-batching",
                "h2": "Preventing N+1 Waterfalls (`INV-18`)",
                "subheadings": [],
                "html": """<p>Suppose a cross-branch query fetches 50 customers and joins their notes from an external MCP or SQL branch. Flat RPC loops fire 50 separate network requests. GAP extracts unique keys, enforces bounded chunks via shared <code>SlotRows</code> + <code>ForeachCollector</code> (<code>ADR-035</code>), and sends at most <code>ceil(unique_keys / max_batch)</code> <code>BatchQuery</code> frames—validated on every CI run (<code>VER-040</code>).</p>"""
                + svg_batch_join("en")
                + metric_bar_chart(
                    "gapbench-highlight",
                    "GAP-Bench Total Workload Tokens (Uncached Join & Cached Code Graph)",
                    "Measured against Direct-MCP across multi-turn joins and AST code navigation",
                    [
                        ("Join N=1,000 · Direct-MCP", 814959.8, "814,959.8 tok (4 turns)", "warn"),
                        ("<code>Join N=1,000 · GAP BatchJoin</code>", 8547.9, "8,547.9 tok (-99.0% · 2 turns)", "ok"),
                        ("Code Graph (24) · Direct-MCP", 137810.4, "137,810.4 tok (11 turns)", "warn"),
                        ("<code>Code Graph (24) · GAP AST</code>", 660.4, "660.4 tok (208.7x · 1 turn)", "accent"),
                    ],
                    814959.8,
                    "en",
                )
                + data_table(
                    "GAP-Bench Measured Tokens (Uncached vs 0.10x Prompt Cache, N=10..1,000)",
                    ["Suite / Scale N", "Direct-MCP (Uncached)", "GAP (Uncached)", "Direct-MCP (Cached)", "GAP (Cached)", "Turns (Direct -> GAP)"],
                    [
                        ["<code>cross_branch_join</code> · N=10", "8,891.8", "<strong>8,517.9</strong>", "<strong>2,200.5</strong>", "7,383.7", "4 -> 2"],
                        ["<code>cross_branch_join</code> · N=50", "41,539.8", "<strong>8,547.9</strong>", "<strong>6,740.7</strong>", "7,413.7", "4 -> 2"],
                        ["<code>cross_branch_join</code> · N=200", "163,619.8", "<strong>8,547.9</strong>", "23,717.4", "<strong>7,413.7</strong>", "4 -> 2"],
                        ["<code>cross_branch_join</code> · N=1,000", "814,959.8", "<strong>8,547.9 (-99.0%)</strong>", "114,294.4", "<strong>7,413.7 (-93.5%)</strong>", "4 -> 2"],
                        ["<code>code_graph</code> · 24 symbols", "141,681.3", "<strong>1,187.4 (119.3x)</strong>", "137,810.4", "<strong>660.4 (208.7x)</strong>", "11 -> 1"],
                    ],
                ),
            },
            {
                "id": "static-dataflow-pipelines",
                "h2": "GraphQL-Native Static Dataflow Pipelines (`ADR-031`, `FLOW-001`..`012`)",
                "subheadings": [],
                "html": """<p>GAP <code>v1.1</code> extends <code>builtin.graphql</code> with bounded, acyclic static DAGs—<code>GapQuery.pipeline</code>, <code>GapMutation.runPipeline</code>, and <code>TaskStepInput.bindings</code>—using RFC 6901 JSON Pointer bindings with zero embedded scripting or loops (<code>ADR-019</code>). All requests validate upfront before any side effect and fold every step through one <code>ResponseAccumulator</code> (<code>GQL-051</code>, <code>ADR-035</code>):</p>
<ul>
  <li><strong><code>FOREACH_ITEM</code> Batching (<code>FLOW-006</code>, <code>INV-18</code>):</strong> Compresses <code>200</code> unbatched calls to <code>8</code> calls in <code>1</code> round-trip at <strong>73,744.6 ops/s</strong> (<code>2.540 ms</code> p50, release profile, <code>bench/results/m8/m8_suites.json</code>).</li>
  <li><strong>Cross-Step Security (<code>FLOW-007</code>..<code>FLOW-009</code>):</strong> Pre-step Cedar evaluation runs before step 1, static Rule-of-Two taint propagates monotonically across steps (immune to <code>contextId</code> rotation), optional <code>saga: true</code> runs reverse compensation, and <code>REC-009</code> emits composite pipeline receipts.</li>
</ul>""",
            },
        ],
        "markdown": """# GAP-QL & Batched Joins

GAP-QL is a strict GraphQL profile parsed by `apollo-compiler` and differentially tested against `graphql-js 16.13.2`.
- Eliminates N+1 loops: joins dispatch at most `ceil(unique_keys / max_batch)` upstream frames (`INV-18`).
- At `N=1,000` cross-branch joins, GAP reduces tokens by **99.0%** uncached and **93.5%** cached while halving agent turns (`4 -> 2`).
- On `code_graph` (24 symbols), GAP achieves **119.3x** (uncached) to **208.7x** (cached) token savings (`11 -> 1` turn).
""",
    }

    # 7. CONNECTORS OVERVIEW
    u, _, _ = _ctx("connectors-overview")
    pages["connectors-overview"] = {
        "lead": (
            "Native Graph Connectors (NGC) let you project existing REST APIs, SQL databases, gRPC services, GraphQL subgraphs, CLIs, and AST codebases into one unified graph without hand-writing glue resolvers."
        ),
        "learn_bullets": [
            "Walk through connecting an OpenAPI REST endpoint declaratively using `x-gap-in-param`.",
            "Compare all 16 shipped NGC adapters (covering 18 unified backend protocols with MCP & A2A) and their batching/sandbox rules.",
            "How Propose-Not-Activate validates joins before any live traffic sees a new schema.",
        ],
        "sections": [
            {
                "id": "rest-to-gap-walkthrough",
                "h2": "How a REST API Becomes a Graph Branch",
                "subheadings": [],
                "html": """<p>Given an upstream REST endpoint like <code>GET /customers/{id}</code> paired with list batching <code>GET /customers?ids=1,2,3</code>, declare the <code>"x-gap-in-param"</code> extension inside your OpenAPI operation (verbatim from <code>examples/walking-skeleton/shop.openapi.json</code>):</p>"""
                + code_block(
                    '"/customers/{id}": {\n  "get": {\n    "operationId": "customer",\n    "x-gap-in-param": {\n      "path": "/customers",\n      "param": "ids",\n      "key_field": "id",\n      "max_batch_size": 50\n    }\n  }\n}',
                    "json",
                    "ngc-json",
                    "en",
                    title="examples/walking-skeleton/shop.openapi.json",
                )
                + """<p>Then wire the OpenAPI file into <code>gap.toml</code>:</p>"""
                + code_block(
                    '[[branches]]\nid = "shop"\nprotocol = "openapi"\ntrust = "T1"\n\n[branches.openapi]\nspec = "shop.openapi.json"\nbase_url = "http://127.0.0.1:9101"',
                    "toml",
                    "ngc-toml",
                    "en",
                    title="gap.toml — OpenAPI Branch",
                )
                + """<ul>
  <li><strong><code>id = "shop"</code>:</strong> Stable branch identifier scoping generated GraphQL types (<code>shop_CustomersResult</code>, <code>shop_OrdersResult</code>) and audit logs.</li>
  <li><strong><code>trust = "T1"</code>:</strong> Admin-approved branch whose OpenAPI <code>spec_hash</code> and operation <code>desc_hash</code> are cryptographically pinned against silent mutations.</li>
</ul>""",
            },
            {
                "id": "six-connectors",
                "h2": "All 16 Shipped NGC Adapters (18 Unified Protocols)",
                "subheadings": [],
                "html": data_table(
                    "Capabilities of the 16 reference Native Graph Connectors (18 protocols with MCP & A2A)",
                    ["Adapter Crate", "Backend Source", "Batching & Safety Mechanism"],
                    [
                        ["<code>gap-ngc-openapi</code>", "OpenAPI 3.0 / REST JSON", "Supports <code>x-gap-in-param</code> key batching + <code>gap-net</code> DNS/IP pinning."],
                        ["<code>gap-ngc-sql</code>", "SQLite / PostgreSQL schemas", "Projects foreign keys into joinable graph edges with <code>IN (...)</code> parameterized batches."],
                        ["<code>gap-ngc-graphql</code>", "GraphQL subgraphs, Fed v2, Hasura, Prisma", "Hasura <code>_in</code> <code>foreach</code>, bounded SSE streams + <code>@pii</code>, Apollo Fed v2 / Prisma ingestion over <code>gap-net</code>."],
                        ["<code>gap-ngc-grpc</code>", "gRPC / Protobuf services", "Pure-Rust <code>protox</code> compilation with <code>gap-net</code> TLS/mTLS &amp; deadline propagation."],
                        ["<code>gap-ngc-cli</code>", "Local CLI executables", "Runs strictly under Bubblewrap/Seatbelt OS sandbox with allowlisted env vars."],
                        ["<code>gap-ngc-code</code>", "Source codebases", "Uses <code>tree-sitter</code> AST (<code>40</code> built-in langs: <code>lang-core</code> 9, <code>lang-extended</code> 17, <code>lang-fp</code> 10 FP, 4 structured; <code>code-all-grammars</code> default in <code>gap</code> CLI) + safe-Rust <code>wasmi</code> WASM grammar sandbox &amp; <code>examples/wasm-grammar-pack/</code> (<code>ADR-061</code>, <code>ADR-067</code>)."],
                        ["<strong><code>gap-ngc-vector</code></strong>", "Qdrant, <code>pgvector</code>, Chroma", "Zero-ML driver pushing mandatory Cedar <code>EmbeddingSpace</code> + <code>tenant_id</code> pre-filters before ANN + <code>foreach</code> (<strong>11,044 ops/s</strong>, <code>8/200</code> calls)."],
                        ["<strong><code>gap-ngc-peer</code></strong>", "Remote GAP nodes (<code>NGC-042</code>)", "Supergraph federation with <code>&lt;peer_id&gt;_&lt;branch&gt;_*</code> prefixing, tenant-salted <code>Sketch</code>, mTLS SPIFFE + RFC 8693 + dual Cedar + <code>INV-20</code> (<strong>19,575 ops/s</strong>)."],
                        ["<strong><code>gap-ngc-ndc</code></strong>", "Hasura NDC v0.2 / OpenDD", "1-RT <code>variables[]</code> <code>foreach</code> (<strong>183.0k ops/s</strong>), alias-collision guard, nested/array tenant injection &amp; raw-row <code>verify_rows_tenant</code>."],
                        ["<strong><code>gap-ngc-olap</code></strong>", "ClickHouse HTTP / Analytical SQL", "Defaults strictly to <code>read_only = true</code> + opt-in partition-keyed append-only <code>INSERT</code> (no OLTP mutations/updates/deletes) to protect merge-tree parts."],
                        ["<strong><code>gap-ngc-surreal</code></strong>", "SurrealDB 3.x &amp; 4.x HTTP/SQL", "Zero BSL crates; v3 <code>/sql</code> &amp; v4 <code>path_scoped_v4</code> (<code>/ns/{ns}/db/{db}/sql</code>), <code>read_only_strict</code> + staleness cap <code>&lt;= 60s</code>, <code>INSIDE $ids</code> <code>foreach</code> (<strong>161.0k ops/s</strong>), BLAKE3 cursors &amp; row tenant verify."],
                        ["<strong><code>gap-ngc-browser</code></strong>", "Browser CDP AXTree &amp; WebMCP", "Zero-ML pinned CDP WS, WebMCP <code>Permissions-Policy</code>, <code>typeSecret</code> &amp; <code>KillSwitch</code> (<code>ADR-055</code>)."],
                        ["<strong><code>gap-ngc-computer</code></strong>", "Desktop Accessibility (AX)", "Fixed-argv non-shell OS drivers, app allowlist &amp; <code>gap-approval-v2</code> (<code>ADR-056</code>)."],
                        ["<strong><code>gap-ngc-lsp</code></strong>", "Lazy sandboxed LSP bridge", "On-demand spawn, <code>sha256</code>-pinned binary, root-confined <code>file://</code>, <code>gap-approval-v2</code> refactor + replay guard (<code>ADR-062</code>)."],
                        ["<strong><code>gap-ngc-docs</code></strong>", "Obsidian, Docs, PDF, Office &amp; Live UNO", "Vectorless default; pure-Rust <code>lopdf</code> &amp; OOXML; filtered <code>.canvas</code> &amp; <code>denied_globs</code>/<code>denied_tags</code>; Live LibreOffice UNO <code>.oxt</code> bridge (<code>ADR-063</code>, <code>ADR-065</code>)."],
                        ["<strong><code>gap-ngc-media</code></strong>", "Media timelines, <code>ArtifactRef</code> &amp; AI Video", "Zero inline base64, checkpoints, Cedar cost-cap, <code>ffmpeg</code>/<code>remotion</code> &amp; <code>ComfyUI</code>/<code>Veo</code>/<code>Kling</code>/<code>OmniStudio</code> over <code>gap-net</code> (<code>ADR-064</code>, <code>ADR-066</code>)."],
                    ],
                )
                + """<p>All outbound HTTP/gRPC adapters dial exclusively through Layer L2 <code>gap-net</code> (<code>ADR-033</code>, enforced by <code>tools/check_egress.py</code>) and stream bounded <code>SlotRows</code> through shared <code>ForeachCollector</code> validation (<code>ADR-035</code>). Ready-to-run reference blueprints live under <code>examples/walking-skeleton/</code>, <code>examples/lsp-serena-mount/</code>, <code>examples/film-pipeline/</code>, and <code>examples/omni-rust-mount/</code> (zero-coupling 4-branch <code>omni-rust</code> MCP + <code>rust-analyzer</code> LSP + vectorless AST + docs supergraph).</p>""",
            },
            {
                "id": "propose-not-activate",
                "h2": "Safe Activation: Propose-Not-Activate & @join Verification",
                "subheadings": [],
                "html": """<p>Newly ingested schemas never auto-publish directly into request execution. Instead, <code>gap ingest once</code> compiles a Candidate Intermediate Schema Graph (CISG), runs sample data verification on proposed <code>@join</code> edges (checking containment &amp; null rates, never LLM guesswork), and queues a Proposal for operator review:</p>"""
                + code_block(
                    "./target/dist/gap ingest once --config examples/walking-skeleton/gap.toml --tenant default\n./target/dist/gap proposals list\n./target/dist/gap snapshot show --config examples/walking-skeleton/gap.toml\n./target/dist/gap snapshot diff --before gap.toml --after gap.next.toml\n./target/dist/gap proposals approve <proposal-id>",
                    "terminal",
                    "ngc-propose",
                    "en",
                    title="Terminal — Ingest, Diff & Proposal Approval",
                ),
            },
        ],
        "markdown": """# Native Graph Connectors (NGC)

All backends—OpenAPI, SQL, GraphQL, gRPC, CLI, and Code AST—implement `proto/gap/ngc/v1/ngc.proto` (`Describe`, `BatchQuery`, `Mutate`, `StreamEvents`, `Ping`).
- **Batching**: OpenAPI `x-gap-in-param` and SQL `IN (...)` eliminate N+1 fanout (`INV-18`).
- **Propose-Not-Activate**: `gap ingest` queues proposals and checks `@join` candidates against sampled data before an operator runs `gap proposals approve`.
""",
    }

    return pages
