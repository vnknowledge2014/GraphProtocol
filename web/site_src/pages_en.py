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
from .render import callout, code_block, data_table, esc, metric_bar_chart, steps_list


def _ctx(slug: str):
    u = lambda target: link_to_page(slug, target, "en")
    a = lambda asset: link_to_asset(slug, "en", asset)
    m = link_to_mirror(slug, "en")
    return u, a, m


def build_en_part1() -> dict[str, dict]:
    pages: dict[str, dict] = {}

    # 1. HOME
    u, a, _ = _ctx("home")
    pages["home"] = {
        "lead": (
            "Graph Agent Protocol (GAP v1.2.6) is an open-source, typed GraphQL-profile gateway and zero-trust governance runtime "
            "built in Rust across 38 layered crates. Unify 13 backend protocols—OpenAPI REST, SQL, GraphQL/Fed v2/Prisma/Hasura, gRPC, "
            "CLI, codebases, Vector stores, GAP peer supergraphs, Hasura NDC v0.2, guarded OLAP, BSL-free SurrealDB 3.x & 4.x, MCP, and A2A v1.0 (`[branches.a2a]`)—with modular `embed-minimal` + wait-free dynamic mesh `EmbeddedGateway` v2 (`FED-014`), dual-mode `with_a2a_text_agent` (`CMP-029`, `ADR-047`), browser-isomorphic TS & Python SDKs, zero-output-token System-1 `Query.gap.decide` (`GQL-025`, `RTE-050`), universal local & cloud `[embeddings]` (`ADR-045`), pure-Rust post-quantum cryptography (X25519MLKEM768 + ML-DSA-65/87, zero RSA-2048), Caido/schema anti-harvesting defaults (`ADR-043`), Bend-inspired confluent tree-fold execution (`ADR-044`), and optional Local + Cloud control-plane `[ingest.enricher]` (`ADR-042`)."
        ),
        "learn_bullets": [
            "Connect heterogeneous tools without dumping 200k+ schema tokens into every LLM prompt.",
            "Eliminate agent N+1 round-trips using DataLoader join batching, static pipelines (`ADR-031`), Bend-inspired confluent tree-fold batches (`FLOW-013`), and wait-free ArcSwap snapshots.",
            "Enforce default-deny Cedar authz, W3C VC v2.0 receipts (`ADR-029`), production anti-harvesting (`GQL-063`/`GQL-064`), unified `gap-net` SPIFFE/SSRF (`ADR-033`), and shared `Arc<Redactor>` (`ADR-034`).",
        ],
        "sections": [
            {
                "id": "get-started-paths",
                "h2": "Overview & Learning Tracks",
                "subheadings": [],
                "html": f"""<div class="hero-split">
  <div class="hero-manifesto">
    <div class="hero-manifesto-copy">
      <span class="hero-eyebrow">GAP v1.2.6 · RUST REFERENCE GATEWAY</span>
      <h3>One deterministic typed supergraph. Zero ML on the execution path.</h3>
      <p>Replace 200k-token tool dumps with 651-token progressive discovery, universal local/cloud embeddings, confluent binary tree-fold batching, post-quantum TLS/QUIC, and Cedar zero-trust enforcement.</p>
    </div>
    <div class="hero-telemetry">
      <div class="hero-metric"><span class="stat-num">651</span><span class="stat-label">tokens constant vs 203,421</span></div>
      <div class="hero-metric"><span class="stat-num">99%</span><span class="stat-label">token savings at N=1,000</span></div>
      <div class="hero-metric"><span class="stat-num">5,013</span><span class="stat-label">req/s QUIC throughput</span></div>
      <div class="hero-metric"><span class="stat-num">0</span><span class="stat-label">egress guard violations</span></div>
    </div>
  </div>
  <div class="hero-console" aria-label="Quick CLI verification preview">
    <div class="hero-console-bar">
      <span>gap-cli v1.2.6 · offline-ready</span>
      <span>prod · X25519MLKEM768</span>
    </div>
    <pre><code>$ gap init my-gw &amp;&amp; cd my-gw
$ gap doctor --config gap.toml
[ok] gateway.anti_recon (GQL-063/064)
[ok] embeddings.provider (ADR-045 · INV-17)
[ok] pqc_tls_mode = hybrid_preferred
[ok] 13 protocols · A2A &amp; S1 decide</code></pre>
    <div class="hero-console-foot">
      <span><strong>651</strong> MCP tokens</span>
      <span><strong>38</strong> crates</span>
      <span><strong>0</strong> RUSTSEC</span>
    </div>
  </div>
</div>
<p>Pick the track that fits your goal. Each path is self-contained—theory first, then real repo commands.</p>
<div class="bento-grid">
  <a class="track-card bento-card bento-span-8 track-card--beginner" href="{esc(u('learn-graphql-and-gap'))}">
    <span class="track-badge track-badge--beginner">Beginner · 8 min</span>
    <h3>Learn GraphQL &amp; GAP Basics</h3>
    <p>Zero-jargon foundations: Supergraph analogy, Types &amp; Scalars, <code>!</code> guarantees, and an interactive Query-to-JSON Builder.</p>
  </a>
  <a class="track-card bento-card bento-span-4 track-card--expert" href="{esc(u('install-and-rust-sdk'))}#universal-embeddings">
    <span class="track-badge track-badge--expert">v1.2.6 · M15 Embed Mesh &amp; SDKs</span>
    <h3>Universal Embeddings, Query.gap.decide &amp; Embed SDK</h3>
    <p>5 embedding dialects (<code>INV-17</code> BM25 fallback), zero-output-token <code>Query.gap.decide</code>, <code>[branches.a2a]</code>, and <code>EmbeddedGatewayBuilder</code>.</p>
  </a>
  <a class="track-card bento-card bento-span-6 track-card--intermediate" href="{esc(u('academy-hub'))}">
    <span class="track-badge track-badge--intermediate">Intermediate · 4 Courses</span>
    <h3>GAP Academy (16 Lessons)</h3>
    <p>Hands-on Odyssey-style courses: Lift-Off Supergraph, MCP/AG-UI Assistants, REST/SQL Batching, and Enterprise Zero-Trust.</p>
  </a>
  <a class="track-card bento-card bento-span-6 track-card--expert" href="{esc(u('architecture'))}">
    <span class="track-badge track-badge--expert">Expert · Deep Dive</span>
    <h3>Architecture, Tree-Fold &amp; Spec</h3>
    <p>Three-plane internals, <code>FLOW-013</code> Bend confluent tree-fold, ArcSwap snapshots, HTTP/3 QUIC, and all 20 invariants.</p>
  </a>
</div>
<p style="margin-top:0.5rem;">Already know the basics? Jump straight to the <a href="{esc(u('quickstart'))}">10-minute Quickstart</a> or the <a href="{esc(u('playground'))}">Interactive Lab &amp; Calculator</a>.</p>""",
            },
            {
                "id": "token-calculator",
                "h2": "Interactive Token Calculator (N = 10..1,000)",
                "subheadings": [],
                "html": """<p>Drag the catalog scale slider from <code>N=10</code> to <code>N=1,000</code> tools to compare flat GAP token usage against Direct-MCP schema explosion using measured <code>ADR-021</code> <code>GAPBench</code> anchors.</p>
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
    <div class="chip-group tok-presets" role="group" aria-label="Measured ADR-021 tool-scale presets">
      <span class="tok-presets-lbl">ADR-021 anchors:</span>
      <button type="button" class="chip home-tok-preset" data-n="10" aria-pressed="false">N = 10</button>
      <button type="button" class="chip home-tok-preset" data-n="50" aria-pressed="false">N = 50</button>
      <button type="button" class="chip home-tok-preset" data-n="200" aria-pressed="false">N = 200</button>
      <button type="button" class="chip home-tok-preset" data-n="1000" aria-pressed="true">N = 1,000</button>
    </div>
  </div>
  <div class="home-calc-grid">
    <div id="home-tok-output" class="home-tok-output" aria-live="polite">
      <div class="tok-meta-row">
        <span class="pill tok-anchor-pill">Measured ADR-021 anchor</span>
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
      <figcaption class="diagram-caption">Piecewise linear scaling curve across ADR-021 anchors (N = 10, 50, 200, 1,000).</figcaption>
    </figure>
  </div>
</div>""",
            },
            {
                "id": "execution-dataflow",
                "h2": "Zero-ML Hot-Path Execution Flow",
                "subheadings": [],
                "html": """<p>Every gateway request traverses four strictly deterministic stages on Plane 1: <strong>Request</strong> pinning via <code>ArcSwap</code>, <strong>Cedar Permit</strong> policy check (<code>&lt; 0.1 ms</code>, <code>INV-04</code>), <strong>Execute Branch</strong> with <code>BatchJoin</code> and <code>EgressGuard</code>, and 1:1 <strong>Response</strong> with <code>BLAKE3</code> audit append. Zero ML runs on this hot path (<code>ARC-002</code> / <code>INV-03</code>).</p>
<div class="df-toolbar">
  <button type="button" id="home-dataflow-toggle" class="btn btn-sm" data-pause="Pause animation" data-play="Play animation">Pause animation</button>
</div>"""
                + svg_execution_dataflow("en")
                + """<div class="df-legend" aria-label="Execution flow stage summary">
  <span class="pill">1. Request (ArcSwap ~15 ns)</span>
  <span class="pill df-pill-ok">2. Cedar Permit (Zero-ML · &lt;0.1 ms)</span>
  <span class="pill">3. Execute Branch (BatchJoin + SSRF Guard)</span>
  <span class="pill df-pill-ok">4. Response (1:1 JSON + BLAKE3)</span>
</div>""",
            },
            {
                "id": "progressive-query-runner",
                "h2": "Try Progressive Discovery Inline (L0 → L1 → L2 → L3)",
                "subheadings": [],
                "html": """<p>Step through GAP's progressive disclosure lifecycle directly in your browser using verified Walking Skeleton payloads (100% client-side, zero server calls).</p>
<div id="home-l-runner" class="l-runner">
  <div class="l-runner-bar">
    <div id="home-l-tablist" class="tablist" role="tablist" aria-label="Progressive disclosure steps L0 through L3">
      <button type="button" role="tab" id="home-l-tab-0" data-step="0" aria-selected="true">L0: __metaGraph</button>
      <button type="button" role="tab" id="home-l-tab-1" data-step="1" aria-selected="false" tabindex="-1">L1: __search</button>
      <button type="button" role="tab" id="home-l-tab-2" data-step="2" aria-selected="false" tabindex="-1">L2: __type</button>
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
      <h3 id="home-l-title">Level L0 — Compact Branch Directory (gap_describe { overview: true })</h3>
      <div class="l-panel-pills">
        <span id="home-l-endpoint" class="pill">POST /mcp</span>
        <span id="home-l-tokens" class="pill l-tok-pill">~58 tokens (2 branches, &lt;= 24 tok/branch)</span>
      </div>
    </div>
    <p id="home-l-meta" class="l-meta" aria-live="polite">Step 1 of 4 · GQL-022 · Fixed 651-token tools/list</p>
    <p id="home-l-summary" class="l-summary">Start by listing registered branches without dumping full JSON schemas. Each branch synopsis stays capped at &lt;= 24 tokens.</p>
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
                "h2": "The 4 Problems GAP Solves",
                "subheadings": [],
                "html": f"""<div class="problem-grid">
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">01</div>
    <h3>Context Explosion</h3>
    <p>1,000 flat JSON tools = <strong>203,421 tokens</strong> before the user asks anything. GAP holds constant at <strong>651 tokens</strong>.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">02</div>
    <h3>N+1 Agent Waterfalls</h3>
    <p>Without a join planner, agents loop per-row: fetch customer → loop orders → fetch notes. Each loop burns latency and tokens.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">03</div>
    <h3>Mutable Descriptions (Rug Pulls)</h3>
    <p>Upstream edits a tool description after approval to inject hidden instructions. Flat clients forward poisoned text to the LLM.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">04</div>
    <h3>Probabilistic Auth Leaks</h3>
    <p>Neural classifiers on the access-control path introduce bypass risk. Authorization must be deterministic code, not ML.</p>
  </div>
</div>
<h3 style="margin:2rem 0 1rem;font-size:1.1rem;">Core Platform Capabilities</h3>
<div class="pillar-grid">
  <a class="pillar-card" href="{esc(u('architecture'))}">
    <h3>Three-Plane Architecture</h3>
    <p>Zero-ML hot execution (<code>15 ns</code> ArcSwap pinning, own pure-Rust AVL <code>OrdMap</code>) separated cleanly from discovery and control.</p>
  </a>
  <a class="pillar-card" href="{esc(u('progressive-disclosure'))}">
    <h3>Progressive Disclosure (651 Tokens)</h3>
    <p>Replace linear schema growth (<code>203,421</code> tokens at <code>N=1,000</code>) with constant 5-tool MCP discovery (<code>L0 -&gt; L1 -&gt; L2</code>).</p>
  </a>
  <a class="pillar-card" href="{esc(u('connectors-overview'))}">
    <h3>11 Native Graph Connectors (12 Protocols)</h3>
    <p>OpenAPI, SQL, GraphQL (Relay/Fed v2/Prisma/Hasura), gRPC, sandboxed CLI, Code AST, Vector, Peer, <strong>NDC v0.2</strong>, <strong>OLAP</strong> (read-mostly), and <strong>SurrealDB 3.x &amp; 4.x</strong> over <code>gap-net</code>.</p>
  </a>
  <a class="pillar-card" href="{esc(u('facades-and-hosts'))}">
    <h3>MCP, A2A, AG-UI &amp; Agent Skill</h3>
    <p>Serve MCP <code>2026-07-28</code>, A2A <code>v1.0</code>, static pipelines (<code>GapQuery.pipeline</code>), live SSE, AG-UI <code>v1.0</code>, plus our <strong><code>agentskills.io</code> skill &amp; Rust SDK</strong>.</p>
  </a>
  <a class="pillar-card" href="{esc(u('zero-trust'))}">
    <h3>Zero-Trust, PQC &amp; Hardening</h3>
    <p>Pure-Rust <code>X25519MLKEM768</code> TLS/QUIC + <code>ML-DSA-65/87</code> receipts, zero RSA-2048, Cedar default-deny, unified <code>gap-net</code> SPIFFE/SSRF, and shared <code>Arc&lt;Redactor&gt;</code>.</p>
  </a>
  <a class="pillar-card" href="{esc(u('routers-and-http3'))}">
    <h3>HTTP/3 QUIC &amp; System-1 Routing</h3>
    <p>5,013 req/s multiplexed QUIC (<code>2.36 ms</code> p95, <code>0-RTT</code> off) alongside <code>95.24%</code> top-1 baseline routing and <code>INV-17</code> fallback.</p>
  </a>
</div>""",
            },
            {
                "id": "gap-v11-m8",
                "h2": "What's New in GAP v1.2.6 (M15), v1.2.5 (M14), v1.2.4 (M13), v1.2.3 (M12), v1.2.2 (M11), v1.2.1 (M10), v1.2a (M9) & v1.1 (M8)",
                "subheadings": [],
                "html": f"""<p><strong>GAP v1.2.6 (Milestone M15, <code>ADR-047</code>, <code>FED-014</code>, <code>CMP-029</code>)</strong> adds modular Cargo feature gates (<code>embed-minimal</code>, <code>http3</code>, <code>s1</code>, 11 <code>adapter-*</code> crates, <code>rusqlite 0.43.0</code> with <code>rustls 0.23.46</code> preserved), upgrades <a href="{esc(u('install-and-rust-sdk'))}#embed-mesh-v2"><code>EmbeddedGateway</code> v2</a> with zero-spawn <code>InProcess</code> / <code>InProcessTaskTransport</code>, lock-free <code>ConnectorRegistryHandle</code> (<code>ArcSwap</code>), <code>routes_explicit()</code> / <code>into_routes_explicit()</code> preserving host SPA <code>.fallback(...)</code>, direct <code>execute()</code> / <code>decide()</code>, transactional control-plane <code>register_branch()</code> / <code>unregister_branch()</code>, and dual-mode <code>with_a2a_text_agent()</code> (stamping <code>INV-20</code> trace metadata while keeping <code>{{ gapql }}</code> on <code>TaskEngine</code>), removes all <code>node:*</code> / <code>process.*</code> runtime imports from <code>sdks/typescript/src/</code> via pure-JS FIPS 180-4 SHA-256 + WebCrypto <code>computePersistedSha256Async</code> paired with TS/Python <code>decide</code> &amp; A2A v1.0 parity, and closes all <code>5</code> open <code>LOW</code> items in <code>docs/known-issues.md</code>.</p>
<p><strong>GAP v1.2.5 (Milestone M14, <code>ADR-046</code>, <code>FED-002</code>, <code>FED-013</code>, <code>CMP-024</code>, <code>GQL-025</code>, <code>RTE-050</code>)</strong> completes full production <strong>A2A v1.0</strong> runtime wiring as the 13th unified protocol (<code>[branches.a2a]</code>, legacy JSON-RPC v0.2/v0.3 aliases, <code>GapNetA2aTransport</code> with zero caller bearer passthrough <code>INV-15</code>, <code>ServerA2aTaskBackend</code> &amp; <code>ConnectorDelegatedStepClient</code> on <code>TaskEngine</code>, <code>OpKind::Task</code> composition, and <code>POST /gap/ngc/v1/{{rpc}}</code>), adds the non-generative <code>Query.gap.decide</code> System-1 primitive (<code>CHOICE</code>/<code>SCORE</code>/<code>NOUL</code>, <code>outputTokens == 0</code>, keeping MCP <code>tools/list</code> invariant), and ships the <a href="{esc(u('install-and-rust-sdk'))}"><code>gap_server::embed::EmbeddedGatewayBuilder</code></a> Rust SDK with fail-closed peer inbound and loopback Master↔Child E2E verification.</p>
<p><strong>GAP v1.2.4 (Milestone M13, <code>ADR-045</code>, <code>RTE-007</code>..<code>RTE-009</code>, <code>ING-039</code>)</strong> ships a universal local &amp; cloud <a href="{esc(u('install-and-rust-sdk'))}#universal-embeddings"><code>[embeddings]</code></a> architecture across <strong>5 canonical dialects</strong> (<code>in_process</code> pure-Rust SafeTensors + <code>tokenizer.json</code> &amp; deterministic <code>bge-small-en-v1.5</code>, <code>openai_compatible</code>, native <code>ollama</code> <code>/api/embed</code>, native <code>gemini</code> <code>:batchEmbedContents</code>, native <code>cohere</code> <code>/v2/embed</code>) with 26+ built-in presets, arbitrary custom models, Matryoshka <code>truncate_dimensions</code>, canonical <code>&lt;model_id&gt;@&lt;effective_dim&gt;</code> pinning in ML-free <code>gap-snapshot</code>, DNS-pinned <code>allow_cloud_embeddings = false</code> privacy lock + PQC TLS 1.3 via <code>gap-net</code>, <code>CachedResilientEmbedder</code> + <code>INV-17</code> BM25 fallback, <code>gap doctor</code> <code>embeddings.provider</code> diagnostics, and <strong>zero new external crates</strong> in <code>Cargo.lock</code>.</p>
<p><strong>GAP v1.2.3 (Milestone M12, <code>ADR-043</code> &amp; <code>ADR-044</code>)</strong> reconciles all Dependabot/offline vendor updates (<code>rusqlite 0.41.1</code>, <code>tonic 0.14.9</code>, <code>prost 0.14.6</code>, <code>uuid 1.29.3</code>, <code>0</code> RUSTSEC), SHA-pins GitHub Actions workflows (<code>SEC-114</code>), hardens production against GraphQL schema harvesting / Caido MCP probes (<code>GQL-063</code> suggestion suppression, <code>GQL-064</code> batch array rejection &amp; optional <code>__schema</code>/<code>__type</code> lock, <code>gap doctor</code> check), implements a lock-free Bend-inspired confluent binary tree-fold combinator in <code>gap-exec</code> (<code>FLOW-013</code>, <code>INV-02</code>), and redesigns the bilingual portal around a canonical <a href="{esc(a('DESIGN.md'))}"><code>DESIGN.md</code></a> system.</p>
<p><strong>GAP v1.2.2 (Milestone M11, <code>ADR-042</code>, <code>ING-036</code>..<code>ING-038</code>)</strong> adds built-in Local + Cloud control-plane schema enrichment under <a href="{esc(u('install-and-rust-sdk'))}#control-plane-llm-enricher"><code>[ingest.enricher]</code></a> (<code>openai_compatible</code> for Ollama, LAN vLLM/<code>llama.cpp</code>, OpenAI/OpenRouter, Azure OpenAI, AWS Bedrock via LiteLLM, and <code>anthropic</code> <code>/v1/messages</code> with forced JSON-schema <code>tool_choice</code>) with zero new crates in <code>Cargo.lock</code>, DNS-pinned locality classification via <code>gap-net</code>, <code>X25519MLKEM768</code> PQC TLS 1.3, unconditional <code>Redactor</code> secret scrubbing, and strict <code>ARC-002</code> isolation keeping <code>gap-s1</code> and the hot execution plane 100% deterministic.</p>
<p><strong>GAP v1.2.1 (Milestone M10, <code>ADR-040</code> &amp; <code>ADR-041</code>)</strong> upgrades transport &amp; signing to pure-Rust post-quantum cryptography (FIPS 203 <code>X25519MLKEM768</code> + FIPS 204 <code>ML-DSA-65/87</code>, eliminating <code>RSA-2048</code> unconditionally with zero <code>aws-lc-rs</code>), adds SurrealDB <code>v4.0+</code> support (<code>path_scoped_v4</code> &amp; read-only freshness bounds), ships an <a href="https://agentskills.io" target="_blank" rel="noopener noreferrer"><code>agentskills.io</code></a> skill (<code>skills/gap-protocol/</code>), and expands this hub to <strong>42 bilingual pages</strong> with Cargo CLI/SDK install tutorials—building on Milestones M8 (<code>ADR-029..032</code>), hardening (<code>ADR-033..036</code>), and M9 (<code>ADR-037..040</code>):</p>"""
                + data_table(
                    "GAP v1.1 (M8) & v1.2a (M9) Measured Release Benchmarks (bench/results/m8/ & m9/)",
                    ["Capability Suite", "Specs & ADRs", "Measured p50 (N=200 unless noted)", "Throughput", "Batching / Gate"],
                    [
                        ["<strong>Execution Receipts (VC v2.0 + Merkle v2)</strong>", "<code>REC-001..010</code> · <code>ADR-029</code>", "2.537 ms (sync) · <strong>0.035 ms</strong> (<code>BATCHED_ASYNC</code>)", "390.2 ops/s · <strong>26,674.5 ops/s</strong>", "1 vs 200 flushes · <strong>PASS</strong>"],
                        ["<strong>Vector NGC (Qdrant / pgvector / Chroma)</strong>", "<code>VEC-001..012</code> · <code>ADR-030</code>", "18.249 ms (Cedar pre-filter before ANN)", "<strong>11,043.6 ops/s</strong>", "8 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>Static Dataflow Pipelines (DAG)</strong>", "<code>FLOW-001..012</code> · <code>ADR-031</code>", "<strong>2.540 ms</strong> (<code>FOREACH_ITEM</code> + Rule-of-Two)", "<strong>73,744.6 ops/s</strong>", "8 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>Multi-Node Supergraph Federation</strong>", "<code>FED-001..012</code> · <code>ADR-032</code>", "9.889 ms (mTLS SPIFFE + <code>Sketch</code> + <code>INV-20</code>)", "<strong>19,574.6 ops/s</strong>", "8 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>M9 Columnar Analytics (<code>@format</code>)</strong>", "<code>GQL-073</code> · <code>DATA-005</code> · <code>ADR-037</code>", "0.277 ms (N=200) · 1.398 ms (N=1000)", "<strong>431.5k–450.0k ops/s</strong>", "<strong>51.5%–52.2%</strong> savings · <strong>PASS</strong>"],
                        ["<strong>M9 Hasura / NDC / OLAP / Surreal <code>foreach</code></strong>", "<code>ADR-037..040</code> · <code>INV-18</code>", "0.758 / 1.085 / 97.828 / 1.095 ms", "<strong>261.2k / 183.0k / 2.1k / 161.0k ops/s</strong>", "1–4 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>M9 Live GraphQL SSE Subscriptions</strong>", "<code>GQLX-009</code> · <code>SEC-050</code> · <code>INV-12</code>", "0.247 ms (N=10) · <strong>2.626 ms</strong> (N=200)", "<strong>72,373.6 ops/s</strong>", "Per-event authz + @pii · <strong>PASS</strong>"],
                    ],
                )
                + """<ul>
  <li><strong>Unified L2 <code>gap-net</code> &amp; Single Egress Guard (<code>ADR-033</code>):</strong> All outbound HTTP/gRPC traffic runs over <code>hyper</code> + <code>tokio-rustls</code> (<code>ring</code>) + <code>x509-parser</code> in-handshake SPIFFE pinning with <code>0</code> violations across <code>415</code> production files (<code>tools/check_egress.py</code>).</li>
  <li><strong>12-Protocol Config, Shared <code>Redactor</code> &amp; M9 Hardening Gate (<code>ADR-034</code>..<code>ADR-040</code>):</strong> Gateway-wide <code>Arc&lt;Redactor&gt;</code> + <code>RedactingVault</code> scrub all 12 protocols, data envelopes, and SSE frames (<code>KI-M8-08</code> resolved); independent Round 2 verification (<code>docs/gates/M9-hardening.md</code>) confirmed <strong>0 open CRITICAL/HIGH/MEDIUM</strong> across <strong>20 fuzz targets</strong> (<code>60</code> checked-in corpus seeds) and <code>0</code> new third-party crates.</li>
</ul>""",
            },
            {
                "id": "measured-highlights",
                "h2": "Measured Performance & Security Highlights",
                "subheadings": [],
                "html": f"""<div class="compare-row">
  <div class="compare-before">
    <h3>Without GAP (Direct-MCP)</h3>
    <ul style="margin:0;padding-left:1.25rem;font-size:0.9rem;">
      <li><strong>203,421 tokens</strong> just to list 1,000 tools</li>
      <li>Agent loops N+1 per customer/order/note</li>
      <li>Tool descriptions mutable after approval</li>
      <li>Neural classifier on the auth hot-path</li>
    </ul>
  </div>
  <div class="compare-after">
    <h3>With GAP (Supergraph)</h3>
    <ul style="margin:0;padding-left:1.25rem;font-size:0.9rem;">
      <li><strong>651 tokens</strong> constant (5 static tools)</li>
      <li>Declarative <code>@join</code> + DataLoader batching</li>
      <li>BLAKE3 <code>desc_hash</code> pinning freezes drift</li>
      <li>Deterministic Cedar default-deny policies</li>
    </ul>
  </div>
</div>
<p>Per <code>ADR-021</code>, every metric below comes directly from committed workspace test suites, <code>bench/results/gapbench/baseline.json</code>, and <code>bench/results/ga_local/report.json</code>.</p>
<div class="kpi-grid">
  <div class="kpi"><div class="val">651 tokens</div><div class="lbl">Constant MCP <code>tools/list</code> schema from N=10 to 1,000 tools (vs. 203,421 Direct-MCP)</div></div>
  <div class="kpi"><div class="val">99.0% / 208.7x</div><div class="lbl">Cross-branch join token savings at N=1,000 uncached &amp; 24-symbol code-graph efficiency</div></div>
  <div class="kpi"><div class="val">5,013 req/s</div><div class="lbl">HTTP/3 QUIC throughput (2.36 ms p95, 0 errors, 0-RTT off) alongside 1,064 req/s TCP HTTP/2</div></div>
  <div class="kpi"><div class="val">28.86 ms</div><div class="lbl">/readyz recovery after SIGKILL (kill -9) · 9.32 MiB idle RSS · 28.1 MB reproducible binary</div></div>
  <div class="kpi"><div class="val">M0–M15</div><div class="lbl">38 crates · embed-minimal · Dynamic Mesh · Dual-Mode A2A · Isomorphic SDKs · Query.gap.decide · Universal [embeddings] · PQC · 0 RUSTSEC</div></div>
</div>
<div class="hero-actions">
  <a class="btn btn-primary" href="{esc(u('install-and-rust-sdk'))}">Install CLI, Rust SDK &amp; Tutorials</a>
  <a class="btn" href="{esc(u('quickstart'))}">10-Min Quickstart</a>
  <a class="btn" href="{esc(a('paper/gap-paper.html'))}" target="_blank" rel="noopener noreferrer">Read Academic Paper (HTML)</a>
  <a class="btn" href="{esc(a('paper/gap-paper.pdf'))}" target="_blank" rel="noopener noreferrer">Download Camera-Ready PDF</a>
  <a class="btn" href="https://github.com/vnknowledge2014/GraphProtocol" target="_blank" rel="noopener noreferrer">GitHub Repository</a>
</div>"""
                + code_block(
                    "./target/dist/gap init my-gateway\n./target/dist/gap config check my-gateway/gap.toml\n./target/dist/gap doctor --config my-gateway/gap.toml",
                    "terminal",
                    "home-init",
                    "en",
                    title="Try GAP in 30 seconds — Scaffold & Doctor",
                ),
            },
            {
                "id": "launch-videos",
                "h2": "Product Walkthrough Videos (1080p)",
                "subheadings": [],
                "html": f"""<div class="lab-grid videos-grid">
  <div class="subcard">
    <h3 class="video-heading">Product Launch Overview (English Audio · 1080p)</h3>
    <video class="promo-video" controls preload="metadata" playsinline width="1920" height="1080">
      <source src="{esc(a('media/gap-promo-en.mp4'))}" type="video/mp4" />
      Your browser does not support MP4 playback (<a href="{esc(a('media/gap-promo-en.mp4'))}">download English MP4</a>).
    </video>
  </div>
  <div class="subcard">
    <h3 class="video-heading">Product Launch Overview (Vietnamese Audio · 1080p)</h3>
    <video class="promo-video" controls preload="metadata" playsinline width="1920" height="1080">
      <source src="{esc(a('media/gap-promo-vi.mp4'))}" type="video/mp4" />
      Your browser does not support MP4 playback (<a href="{esc(a('media/gap-promo-vi.mp4'))}">download Vietnamese MP4</a>).
    </video>
  </div>
</div>""",
            },
        ],
        "markdown": """# GAP Documentation Hub

Graph Agent Protocol (GAP v1.2.6) is an open-source (Apache-2.0), typed GraphQL-profile gateway and zero-trust governance layer for AI agents implemented across 38 layered Rust crates (modular `embed-minimal` features, 11 NGC adapters, 13 unified `gap.toml` protocols incl. `[branches.a2a]`, wait-free `register_branch`/`unregister_branch` dynamic mesh, dual-mode `with_a2a_text_agent`, browser-isomorphic TS + Python SDKs, zero-output-token `Query.gap.decide` per `GQL-025`/`RTE-050`, universal 5-dialect `[embeddings]` per `ADR-045`, `[ingest.enricher]` Local + Cloud LLM enrichment per `ADR-042`, GraphQL anti-harvesting per `ADR-043`, Bend-inspired confluent tree-fold per `ADR-044`, pure-Rust `X25519MLKEM768` + `ML-DSA-65/87` PQC, zero `< 4096`-bit RSA, SurrealDB 3.x & 4.x without BSL, `skills/gap-protocol/` Agent Skill, and 16 CLI commands).

## Measured Highlights (ADR-021, M8 & M9 Release)
- Constant MCP `tools/list` schema: **651 tokens** from N=10 to 1,000 tools (vs. 203,421 in Direct-MCP)
- Token reduction at N=1,000 cross-branch joins: **99.0%** uncached (**93.5%** cached), turns 4 -> 2
- Code-graph efficiency (24 symbols): **119.32x** uncached / **208.68x** cached, turns 11 -> 1
- GAP v1.1 (M8, N=200 release): Static Pipelines **73,745 ops/s** (2.54 ms p50), `BATCHED_ASYNC` Receipts **26,675 ops/s** (0.035 ms p50), Peer Supergraph Federation **19,575 ops/s**, Vector Cedar Pre-Filter **11,044 ops/s** (all 200 -> 8 calls, 1 RT)
- GAP v1.2a (M9 release): Opt-in `@format(as: COLUMNAR)` **51.5%–52.2%** compact JSON savings (**417.2k–450.0k ops/s**); Live SSE subscriptions **72,374 ops/s** (N=200); Hasura `_in` **261,194 ops/s**, NDC `variables[]` **183,033 ops/s**, OLAP `IN` **2,133 ops/s**, Surreal `INSIDE $ids` **161,033 ops/s** (`1`–`4` vs `200` calls)
- Dual-stack transport: **5,013 req/s** HTTP/3 QUIC (2.36 ms p95, 0-RTT disabled) & **1,064 req/s** TCP HTTP/2 (11.54 ms p95)
- Hardening & resilience: **0 confirmed CRITICAL/HIGH/MEDIUM** (`docs/gates/M9-hardening.md`), **28.86 ms** SIGKILL recovery, **9.32 MiB** idle RSS, **0** RUSTSEC advisories

## Start Here
- [Install, Rust SDK &amp; Tutorials](getting-started/install-and-rust-sdk.html)
- [What is GAP?](getting-started/what-is-gap.html)
- [10-Minute Quickstart](getting-started/quickstart.html)
- [Three-Plane Architecture](concepts/architecture.html)
- [Progressive Disclosure (651 Tokens)](concepts/progressive-disclosure.html)
""",
    }

    # 1B. INSTALL, RUST SDK & TUTORIALS
    u, a, _ = _ctx("install-and-rust-sdk")
    pages["install-and-rust-sdk"] = {
        "lead": (
            "Install the `gap` CLI binary from Git, pull GAP workspace crates cleanly into your own Rust `Cargo.toml`, attach the `agentskills.io` Agent Skill (`skills/gap-protocol/`), configure universal local & cloud `[embeddings]` (`ADR-045`) and the control-plane LLM enricher (`[ingest.enricher]`), and work through PQC TLS 1.3 + ML-DSA Receipts and BSL-free SurrealDB v4 tutorials."
        ),
        "learn_bullets": [
            "Install `gap` directly via `cargo install --git ... gap-cli --locked` on Rust 1.98.1+ (Edition 2024).",
            "Choose the right `L0`–`L5` GAP crates (`gap-core`, `gap-sec`, `gap-net`, `gap-ngc-sdk`, `gap-transport`, `gap-server`) for your Rust workspace.",
            "Configure `[embeddings]` (5 dialects: `in_process` SafeTensors, `openai_compatible`, `ollama`, `gemini`, `cohere`) and `[ingest.enricher]` while keeping `gap-s1` and hot execution 100% deterministic (`ARC-002`).",
        ],
        "sections": [
            {
                "id": "install-cli",
                "h2": "1. Installing the `gap` CLI Binary (Git Distribution)",
                "subheadings": [],
                "html": """<p>GAP targets <strong>Rust <code>1.98.1+</code></strong> (<code>edition = "2024"</code>) and distributes directly from the Git repository while crates are pre-<code>crates.io</code>:</p>"""
                + code_block(
                    "cargo install --git https://github.com/vnknowledge2014/GraphProtocol gap-cli --locked\ngap --version\ngap --help",
                    "terminal",
                    "sdk-install-cli",
                    "en",
                    title="Terminal — Install Unified gap CLI",
                )
                + """<p>Or clone and build offline using checked-in <code>.local/vendor/</code> sources:</p>"""
                + code_block(
                    "git clone https://github.com/vnknowledge2014/GraphProtocol.git && cd GraphProtocol\ncargo build --release --offline --locked -p gap-cli\n./target/release/gap config check examples/walking-skeleton/gap.toml",
                    "terminal",
                    "sdk-build-offline",
                    "en",
                    title="Terminal — Reproducible Offline Build",
                ),
            },
            {
                "id": "cargo-toml-crates",
                "h2": "2. Pulling GAP Crates into Your Rust `Cargo.toml`",
                "subheadings": [],
                "html": """<p>Every non-test GAP crate enforces <code>#![forbid(unsafe_code)]</code> (outside optional <code>gap-s1</code>), compiles without <code>aws-lc-rs</code> or <code>webpki-roots</code>, and keeps BSL <code>surrealdb</code> crates completely out of <code>Cargo.lock</code>:</p>"""
                + code_block(
                    '[package]\nname = "my-agent-gateway"\nversion = "0.1.0"\nedition = "2024"\nrust-version = "1.98.1"\n\n[dependencies]\n# L0: Config schema (PqcTlsMode, SurrealBranchSpec), IDs, AVL Snapshot\ngap-core = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }\n# L1: FIPS 203 ML-KEM + FIPS 204 ML-DSA, Hybrid JWK/JWT, Cedar authz, VC receipts\ngap-sec = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }\n# L2: Unified EgressGuard HTTP/2 + pure-Rust X25519MLKEM768 TLS 1.3 client\ngap-net = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }\n# L2: Native Graph Connector SDK (Connector, ForeachRun, ForeachCollector)\ngap-ngc-sdk = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }\n# L4-L5 (optional): Dual-stack HTTP/2 + HTTP/3 QUIC transport & full server wiring\ngap-transport = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }\ngap-server = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }',
                    "toml",
                    "sdk-cargo-toml",
                    "en",
                    title="Cargo.toml — External Rust Project Dependencies",
                )
                + data_table(
                    "Recommended GAP Workspace Crates for External Consumers",
                    ["Crate", "Layer", "Primary Responsibility"],
                    [
                        ["<code>gap-core</code>", "<code>L0</code>", "<code>ServerConfig</code>, <code>PqcTlsMode</code>, 13-protocol <code>gap.toml</code> AST (incl. <code>[branches.a2a]</code>), <code>TenantScope</code>, persistent AVL <code>OrdMap</code>"],
                        ["<code>gap-sec</code>", "<code>L1</code>", "Pure-Rust <code>fips203</code>/<code>fips204</code> PQC, Hybrid <code>Ed25519+ML-DSA-65</code> receipts &amp; JWKs, <code>MIN_RSA_MODULUS_BITS = 4096</code>, Cedar, <code>EgressPolicy</code>, <code>Redactor</code>"],
                        ["<code>gap-net</code>", "<code>L2</code>", "<code>gap_pqc_crypto_provider</code> (<code>X25519MLKEM768</code> + 256-bit AEAD), <code>HttpClient</code>, in-handshake SPIFFE SAN pin"],
                        ["<code>gap-ngc-sdk</code>", "<code>L2</code>", "<code>Connector</code> trait, <code>SlotRows</code>, shared <code>ForeachCollector</code> contract (<code>INV-18</code>, <code>ADR-035</code>)"],
                        ["<code>gap-transport</code> / <code>gap-server</code>", "<code>L4–L5</code>", "Dual-stack HTTP/2 + HTTP/3 QUIC (<code>RFC 9114</code>, <code>0-RTT</code> off), <code>gap_server::embed</code> SDK &amp; full 13-protocol gateway runtime"],
                    ],
                ),
            },
            {
                "id": "agent-skill-install",
                "h2": "3. Installing the `agentskills.io` Agent Skill (`skills/gap-protocol/`)",
                "subheadings": [],
                "html": """<p>Coding agents (Antigravity, Claude Code, Cursor, Codex, OpenCode) load concise progressive-disclosure instructions and starter templates from <code>skills/gap-protocol/</code> following the open <a href="https://agentskills.io" target="_blank" rel="noopener noreferrer"><code>agentskills.io</code></a> specification:</p>"""
                + code_block(
                    "mkdir -p .agent/skills\ncp -R /path/to/GraphProtocol/skills/gap-protocol .agent/skills/gap-protocol\npython3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py\ngap config check .agent/skills/gap-protocol/assets/gap.starter.toml",
                    "terminal",
                    "sdk-skill-install",
                    "en",
                    title="Terminal — Install & Validate skills/gap-protocol/",
                ),
            },
            {
                "id": "tutorials-pqc-surreal",
                "h2": "4. Step-by-Step Tutorials (PQC Gateway, Rust SDK, SurrealDB v4)",
                "subheadings": [],
                "html": steps_list([
                    (
                        "Tutorial 1 — Zero-Trust PQC Gateway & Hybrid Receipt Verification",
                        """<p>Scaffold a gateway, enforce <code>pqc_tls_mode = "hybrid_preferred"</code> (or <code>"strict_pqc_only"</code>) in <code>gap.toml</code>, export a post-quantum <code>ML-DSA-65</code> JWK key, and verify W3C VC v2.0 dual-proof receipts (<code>eddsa-jcs-2022</code> + <code>mldsa65-jcs-2026</code>) offline:</p>"""
                        + code_block(
                            "gap init my-pqc-gw && cd my-pqc-gw\ngap config check gap.toml\ngap receipt pubkey export --pqc --key pqc.seed --kid gw-pqc-1 --out pqc.jwk\ngap receipt verify receipt.json --pubkey gateway.pub.pem --pqc-pubkey pqc.jwk --require-pqc",
                            "terminal",
                            "tut-pqc-cli",
                            "en",
                            title="Tutorial 1 — PQC Gateway & Offline Receipt Verification",
                        ),
                    ),
                    (
                        "Tutorial 2 — Configure Strict Pure-Rust `X25519MLKEM768` in Rust SDK",
                        """<p>Build a zero-<code>unsafe</code>, zero-<code>aws-lc-rs</code> outbound HTTP client requiring <code>X25519MLKEM768</code> + 256-bit AEADs via <code>gap_net</code>:</p>"""
                        + code_block(
                            'use gap_net::{GapNetError, HttpClient, PqcTlsMode, TlsClientConfig};\nuse gap_sec::egress::EgressPolicy;\n\nfn build_strict_pqc_client(ca_pem: &[u8]) -> Result<HttpClient, GapNetError> {\n    let policy = EgressPolicy::default();\n    let tls = TlsClientConfig::from_pem(ca_pem, None, None)?\n        .with_pqc_mode(PqcTlsMode::StrictPqcOnly)?;\n    Ok(HttpClient::new(policy).with_tls(tls))\n}',
                            "rust",
                            "tut-pqc-rust",
                            "en",
                            title="src/lib.rs — Strict Pure-Rust PQC Client via gap-net",
                        ),
                    ),
                    (
                        "Tutorial 3 — Connect SurrealDB v4 (`path_scoped_v4`) Without BSL Crates",
                        """<p>Mount SurrealDB <code>v4.0+</code> via <code>gap-ngc-surreal</code> using validated path-scoped <code>/ns/{ns}/db/{db}/sql</code> URLs, strict read-only headers (<code>x-surreal-read-only: true</code>), and bounded staleness (<code>&lt;= 60_000 ms</code> per <code>DATA-015</code>):</p>"""
                        + code_block(
                            '[[branches]]\nid = "graph"\nprotocol = "surreal"\ntrust = "T1"\n\n[branches.surreal]\nendpoint = "https://surreal.internal:8000"\nnamespace = "prod"\ndatabase = "agent_graph"\nsql_endpoint_mode = "path_scoped_v4"\ncompatibility_version = "v4"\ntenant_field = "tenant_id"\nread_only = true\nread_only_strict = true\nread_only_max_staleness_ms = 5000\ntls_ca_secret = "file:///etc/gap/secrets/surreal-ca.pem"',
                            "toml",
                            "tut-surreal-v4",
                            "en",
                            title="gap.toml — SurrealDB v4 path_scoped_v4 Branch",
                        ),
                    ),
                ]),
            },
            {
                "id": "control-plane-llm-enricher",
                "h2": "5. Control-Plane LLM Enricher (`[ingest.enricher]`, `ADR-042`)",
                "subheadings": [],
                "html": callout(
                    "important",
                    "Why gap-s1 and the Hot Execution Plane Stay 100% Deterministic (ARC-002, ADR-028, ADR-042)",
                    "<p><code>gap-s1</code> (<code>Layer L3</code>) hosts only non-generative, zero-output-token System-1 routing classifiers (<code>Laya</code>, <code>Jev</code>, <code>Gemini Decision 1</code>) with automatic <code>INV-17</code> deterministic fallback. Generative <code>LlmEnricher</code> wire codecs (<code>openai_compatible</code>, <code>anthropic</code>) and <code>GapNetEnricherTransport</code> live strictly in the ingestion control plane (<code>gap-ingest</code>, <code>gap-server</code>, <code>gap-cli</code>) and MUST NOT be imported by <code>gap-s1</code>, <code>gap-route</code>, <code>gap-plan</code>, or <code>gap-exec</code> (<code>ING-038</code>, enforced by <code>tools/check_layers.py</code>), with zero new crates in <code>Cargo.lock</code>.</p>",
                )
                + data_table(
                    "[ingest.enricher] Configuration Schema (GAP_INGEST__ENRICHER__* env overrides)",
                    ["Field", "Default", "Purpose / Validation Rules"],
                    [
                        ["<code>provider</code>", "<code>\"null\"</code>", "<code>\"null\"</code> | <code>\"heuristic\"</code> | <code>\"openai_compatible\"</code> | <code>\"anthropic\"</code>."],
                        ["<code>endpoint</code> / <code>model</code>", "unset", "Required for LLM providers; valid <code>http(s)://</code> URL without embedded <code>user:pass@</code>."],
                        ["<code>api_key_secret</code>", "unset", "<code>SecretRef</code> (<code>env://...</code>, <code>file://...</code>); required for cloud <code>anthropic</code> (<code>ING-036</code>)."],
                        ["<code>auth_header</code> / <code>azure_api_version</code>", "<code>\"bearer\"</code> / unset", "<code>\"bearer\"</code> or <code>\"api_key\"</code> (Azure <code>api-key</code> header) + optional <code>?api-version=...</code>."],
                        ["<code>anthropic_version</code>", "<code>\"2023-06-01\"</code>", "Sent in <code>anthropic-version</code> header to <code>/v1/messages</code>."],
                        ["<code>allow_cloud_enrichment</code> / <code>redact_before_cloud</code>", "<code>false</code> / <code>true</code>", "Privacy default (<code>ING-033</code>); vault secrets scrub unconditionally (<code>SEC-041</code>/<code>SEC-042</code>)."],
                        ["<code>allow_insecure_http</code> / <code>local_cidrs</code>", "<code>false</code> / <code>[]</code>", "Cleartext <code>http://</code> ONLY for <code>Local</code> DNS-pinned endpoints; private loopback/RFC1918/RFC4193/RFC6598 CIDRs only."],
                        ["<code>use_response_format</code>", "<code>true</code>", "Requests JSON object mode on <code>openai_compatible</code> endpoints."],
                        ["<code>pqc_tls_mode</code> / <code>tls_ca_secret</code>", "<code>\"hybrid_preferred\"</code> / unset", "<code>\"hybrid_preferred\"</code> | <code>\"hybrid_strict\"</code> | <code>\"classical_only\"</code> + optional PEM CA / mTLS <code>SecretRef</code>s."],
                    ],
                )
                + steps_list([
                    (
                        "Local Ollama (Loopback HTTP, Zero Cloud Egress)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "http://127.0.0.1:11434/v1"\nmodel = "qwen2.5-coder:7b"\nallow_cloud_enrichment = false\nallow_insecure_http = true\nuse_response_format = true',
                            "toml",
                            "enrich-ollama",
                            "en",
                            title="gap.toml — Local Ollama Enricher",
                        ),
                    ),
                    (
                        "Local LAN vLLM or `llama.cpp` (`local_cidrs` Private Allow-List)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "http://vllm.internal.lan:8000/v1"\nmodel = "Qwen/Qwen2.5-Coder-7B-Instruct"\nlocal_cidrs = ["10.20.0.0/16"]\nallow_cloud_enrichment = false\nallow_insecure_http = true\nredact_before_cloud = true\nuse_response_format = true',
                            "toml",
                            "enrich-lan-vllm",
                            "en",
                            title="gap.toml — Private LAN vLLM / llama.cpp Enricher",
                        ),
                    ),
                    (
                        "Cloud OpenAI / OpenRouter (`https://` + PQC TLS 1.3)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "https://api.openai.com/v1" # or "https://openrouter.ai/api/v1"\nmodel = "gpt-4o-mini"\napi_key_secret = "env://OPENAI_API_KEY"\nauth_header = "bearer"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\nuse_response_format = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "enrich-openai",
                            "en",
                            title="gap.toml — Cloud OpenAI / OpenRouter Enricher",
                        ),
                    ),
                    (
                        "Cloud Anthropic Claude (`/v1/messages` + Forced `tool_choice`)",
                        code_block(
                            '[ingest.enricher]\nprovider = "anthropic"\nendpoint = "https://api.anthropic.com"\nmodel = "claude-sonnet-4-5"\napi_key_secret = "env://ANTHROPIC_API_KEY"\nanthropic_version = "2023-06-01"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "enrich-anthropic",
                            "en",
                            title="gap.toml — Cloud Anthropic Claude Enricher",
                        ),
                    ),
                    (
                        "Cloud Azure OpenAI (`api_key` Header + `?api-version=`)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "https://my-resource.openai.azure.com/openai/deployments/gpt-4o-mini"\nmodel = "gpt-4o-mini"\napi_key_secret = "env://AZURE_OPENAI_API_KEY"\nauth_header = "api_key"\nazure_api_version = "2024-10-21"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\nuse_response_format = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "enrich-azure",
                            "en",
                            title="gap.toml — Cloud Azure OpenAI Enricher",
                        ),
                    ),
                    (
                        "AWS Bedrock via LiteLLM Proxy (`https://` Mandatory for Cloud)",
                        """<p>Cloud proxies MUST use <code>https://</code> (<code>http(s)://...</code> &rarr; <code>https://</code> per <code>ING-037</code>) and optionally pin an enterprise CA via <code>tls_ca_secret</code>:</p>"""
                        + code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "https://litellm.example.com/v1"\nmodel = "bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0"\napi_key_secret = "env://LITELLM_API_KEY"\nauth_header = "bearer"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\nuse_response_format = false\npqc_tls_mode = "hybrid_preferred"\ntls_ca_secret = "file:///etc/gap/secrets/litellm-ca.pem"',
                            "toml",
                            "enrich-bedrock-litellm",
                            "en",
                            title="gap.toml — AWS Bedrock via LiteLLM Proxy",
                        )
                        + code_block(
                            "gap config check gap.toml\ngap doctor --json --config gap.toml\ngap ingest once --config gap.toml --spec examples/walking-skeleton/shop.openapi.json --json",
                            "terminal",
                            "enrich-verify-cli",
                            "en",
                            title="Terminal — Validate [ingest.enricher] & Run Ingestion",
                        ),
                    ),
                ]),
            },
            {
                "id": "universal-embeddings",
                "h2": "6. Universal Local & Cloud Embeddings (`[embeddings]`, `ADR-045`)",
                "subheadings": [],
                "html": callout(
                    "important",
                    "Three-Plane Isolation, Zero New External Crates & INV-17 BM25 Fallback (ARC-002, RTE-007..009, ING-039)",
                    "<p>Universal <code>[embeddings]</code> runs across the Control Plane (batch-embedding <code>RTE-020</code>-sanitized descriptions into ML-free <code>gap-snapshot</code>) and Discovery Plane (<code>gap-route</code> <code>__search</code> / <code>gap.resolve</code> via <code>CachedResilientEmbedder</code>). Execution-plane crates (<code>gap-ql</code>, <code>gap-plan</code>, <code>gap-exec</code>, <code>gap-balance</code>, <code>gap-transport</code>, <code>gap-snapshot</code>, <code>gap-ngc-*</code>) stay <strong>100% ML-free</strong> with <strong>0 new external crates</strong> in <code>Cargo.lock</code>. Privacy ships locked (<code>allow_cloud_embeddings = false</code>), and any backend timeout, outage, or model mismatch degrades cleanly to BM25-only search with <code>GAP_DISCOVERY_DEGRADED</code> (<code>INV-17</code>).</p>",
                )
                + data_table(
                    "Universal 5-Dialect Embedding Coverage (26+ Presets + Custom Models)",
                    ["provider", "Wire / Runtime Contract", "Supported Model Families", "Asymmetry &amp; MRL"],
                    [
                        ["<code>in_process</code>", "Pure-Rust <code>#![forbid(unsafe_code)]</code> SafeTensors (<code>F32</code>/<code>F16</code>/<code>BF16</code>) + <code>tokenizer.json</code> (<code>SEC-102</code> SHA-256) + zero-file <code>bge-small-en-v1.5</code>", "<code>bge-*</code>, <code>bge-m3</code>, <code>multilingual-e5-*</code>, <code>all-MiniLM-L6-v2</code>, <code>snowflake-arctic-embed-*</code>", "<code>query_prefix</code>/<code>passage_prefix</code>, <code>mean</code>/<code>cls</code>/<code>last_token</code>, L2 + <code>truncate_dimensions</code>"],
                        ["<code>openai_compatible</code>", "<code>POST .../embeddings</code> (Bearer or Azure <code>api-key</code> + <code>?api-version=</code>), sorted by <code>data[].index</code>", "<strong>Local:</strong> Ollama <code>/v1</code>, vLLM, TEI, <code>llama.cpp</code>, LM Studio · <strong>Cloud:</strong> OpenAI <code>text-embedding-3-*</code>, Azure, Voyage, Jina v3, OpenRouter, LiteLLM/Bedrock", "Native <code>dimensions</code> + client-side Matryoshka slice &amp; L2 norm"],
                        ["<code>ollama</code>", "Native <code>POST .../api/embed</code> (<code>{\"model\",\"input\":[...],\"truncate\":true}</code>)", "<code>nomic-embed-text-v1.5</code>, <code>mxbai-embed-large-v1</code>, <code>bge-m3</code>, <code>qwen3-embedding</code>", "Native <code>dimensions</code>, chunked <code>batch_size</code>, preset prefixes"],
                        ["<code>gemini</code>", "Native <code>POST .../models/{model}:batchEmbedContents</code> (<code>x-goog-api-key</code> header, never in URL)", "<code>gemini-embedding-001</code>, <code>text-embedding-004</code>", "Native <code>RETRIEVAL_QUERY</code> vs <code>RETRIEVAL_DOCUMENT</code> &amp; <code>outputDimensionality</code>"],
                        ["<code>cohere</code>", "Native <code>POST .../v2/embed</code> (Bearer, <code>embedding_types = [\"float\"]</code>)", "<code>embed-english-v3.0</code>, <code>embed-multilingual-v3.0</code>, <code>embed-v4.0</code>", "Native <code>search_query</code> vs <code>search_document</code> &amp; <code>output_dimension</code>"],
                    ],
                )
                + data_table(
                    "[embeddings] Configuration Reference (GAP_EMBEDDINGS__* env overrides)",
                    ["Field", "Default", "Purpose / Validation Rules"],
                    [
                        ["<code>provider</code> / <code>model</code>", "<code>\"disabled\"</code> / <code>\"bge-small-en-v1.5\"</code>", "5 dialects + <code>disabled</code>; 26 built-in presets or any custom model ID."],
                        ["<code>dimension</code> / <code>truncate_dimensions</code>", "auto / unset", "<code>&gt; 0</code> (required for unknown custom models); Matryoshka <code>truncate_dimensions &lt;= dimension</code> + L2 renorm (<code>RTE-008</code>)."],
                        ["<code>query_prefix</code> / <code>passage_prefix</code> / <code>pooling</code>", "auto / <code>\"model_default\"</code>", "Asymmetric encoding prefixes; pooling: <code>model_default</code> | <code>mean</code> | <code>cls</code> | <code>last_token</code>."],
                        ["<code>endpoint</code> / <code>api_key_secret</code> / <code>auth_header</code>", "unset / <code>\"bearer\"</code>", "<code>http(s)://</code> (no <code>user:pass@</code>); <code>SecretRef</code> required in <code>prod</code> for cloud; <code>bearer</code> | <code>api_key</code> | <code>x_goog_api_key</code>."],
                        ["<code>allow_cloud_embeddings</code> / <code>local_cidrs</code> / <code>allow_insecure_http</code>", "<code>false</code> / <code>[]</code> / <code>false</code>", "Fail-closed privacy default (<code>ING-039</code>); <code>http://</code> permitted ONLY for <code>Local</code> DNS-pinned IPs."],
                        ["<code>pqc_tls_mode</code> / <code>ca_cert_path</code>", "inherit / unset", "<code>gap-net</code> TLS 1.3 PQC mode (<code>hybrid_preferred</code> | <code>strict_pqc_only</code>) + optional custom PEM CA."],
                        ["<code>timeout_ms</code> / <code>discovery_timeout_ms</code>", "<code>5000</code> / <code>150</code>", "<code>50..=120_000</code> ms (control plane) / <code>10..=10_000</code> ms (discovery preemption &rarr; BM25 fallback, <code>RTE-009</code>)."],
                        ["<code>batch_size</code> / <code>max_concurrency</code> / <code>cache_entries</code> / <code>cache_ttl_secs</code>", "<code>64</code> / <code>4</code> / <code>4096</code> / <code>600</code>", "Bounded batching (<code>1..=512</code>), semaphore permits, and LRU+TTL query cache."],
                        ["<code>weights_path</code> / <code>tokenizer_path</code>", "unset", "SafeTensors weights + <code>tokenizer.json</code> for offline <code>in_process</code> Transformer encoding."],
                    ],
                )
                + steps_list([
                    (
                        "Local Ollama Native (`/api/embed`, Zero Cloud Egress + Matryoshka 512-d)",
                        code_block(
                            '[embeddings]\nprovider = "ollama"\nendpoint = "http://127.0.0.1:11434/api/embed"\nmodel = "bge-m3"\ntruncate_dimensions = 512\nallow_cloud_embeddings = false\nallow_insecure_http = true',
                            "toml",
                            "embed-ollama",
                            "en",
                            title="gap.toml — Local Ollama Native Embeddings",
                        ),
                    ),
                    (
                        "Offline In-Process SafeTensors (`in_process`, Zero Network)",
                        code_block(
                            '[embeddings]\nprovider = "in_process"\nmodel = "multilingual-e5-small"\nweights_path = "models/multilingual-e5-small/model.safetensors"\ntokenizer_path = "models/multilingual-e5-small/tokenizer.json"',
                            "toml",
                            "embed-inprocess",
                            "en",
                            title="gap.toml — Offline Pure-Rust SafeTensors Embeddings",
                        ),
                    ),
                    (
                        "Opt-In Cloud Google Gemini (`:batchEmbedContents` + `x-goog-api-key` + PQC TLS 1.3)",
                        code_block(
                            '[embeddings]\nprovider = "gemini"\nendpoint = "https://generativelanguage.googleapis.com/v1beta"\nmodel = "gemini-embedding-001"\ntruncate_dimensions = 768\napi_key_secret = "env://GEMINI_API_KEY"\nauth_header = "x_goog_api_key"\nallow_cloud_embeddings = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "embed-gemini",
                            "en",
                            title="gap.toml — Cloud Gemini Embeddings (PQC TLS 1.3)",
                        ),
                    ),
                    (
                        "Cloud OpenAI / Azure / Cohere or Custom Fine-Tuned Model + `gap doctor` Check",
                        code_block(
                            '# OpenAI / Azure (use auth_header = "api_key" & api_version = "2024-10-21" for Azure) or Cohere (provider = "cohere")\n[embeddings]\nprovider = "openai_compatible"\nendpoint = "https://api.openai.com/v1"\nmodel = "text-embedding-3-small"\ntruncate_dimensions = 512\napi_key_secret = "env://OPENAI_API_KEY"\nallow_cloud_embeddings = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "embed-openai",
                            "en",
                            title="gap.toml — Cloud OpenAI / Cohere / Custom Model",
                        )
                        + code_block(
                            "gap config check gap.toml\ngap doctor --json --config gap.toml # checks embeddings.provider\ngap ingest once --config gap.toml --spec examples/walking-skeleton/shop.openapi.json --json",
                            "terminal",
                            "embed-verify-cli",
                            "en",
                            title="Terminal — Verify embeddings.provider & Ingest Telemetry",
                        ),
                    ),
                ]),
            },
            {
                "id": "embed-mesh-v2",
                "h2": "8. Embedded Mesh v2 (`embed-minimal`), Dynamic Branches & Isomorphic SDKs (`ADR-047`)",
                "subheadings": [],
                "html": """<p>GAP v1.2.6 lets Rust applications embed only the execution core with <code>default-features = false, features = ["embed-minimal"]</code>, mount explicit routes via <code>routes_explicit()</code> / <code>into_routes_explicit()</code> without hijacking host SPA <code>.fallback(...)</code> routes, invoke <code>execute()</code> / <code>decide()</code> directly in process, hot-swap connectors atomically via wait-free <code>ArcSwap</code> (<code>register_branch()</code> / <code>unregister_branch()</code>), and delegate natural-language <code>{ text }</code> A2A prompts via <code>with_a2a_text_agent()</code> while keeping structured <code>{ gapql }</code> on <code>TaskEngine</code>.</p>"""
                + code_block(
                    'gap-server = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main", default-features = false, features = ["embed-minimal"] }\n\nlet gw = EmbeddedGatewayBuilder::from_config(cfg)\n    .with_branch("catalog", TrustTier::T1, catalog_connector)?\n    .with_a2a_text_agent(agent_handler)\n    .build().await?;\nlet next_gen = gw.register_branch("notes", notes_connector, TrustTier::T1).await?;\nlet resp = gw.execute(ctx.clone(), "{ catalog_items { id } }", serde_json::Value::Null, None).await;\nlet app = Router::new().merge(gw.into_routes_explicit()).fallback(host_spa);',
                    "rust",
                    "sdk-embed-mesh-v2",
                    "en",
                    title="Rust Embed SDK — embed-minimal, Dynamic Mesh & Dual-Mode A2A Hook",
                )
                + """<p><strong>Isomorphic TypeScript &amp; Python SDK Parity (<code>CMP-029</code>):</strong> <code>sdks/typescript/src/</code> uses pure-JS FIPS 180-4 SHA-256 (<code>computePersistedSha256</code>) and WebCrypto <code>SubtleCrypto</code> (<code>computePersistedSha256Async</code>) with zero <code>node:*</code> imports alongside <code>decide()</code>, <code>agentCard()</code>, <code>sendA2aMessage()</code>, <code>getA2aTask()</code>, <code>listA2aTasks()</code>, and <code>cancelA2aTask()</code> (plus matching methods in <code>sdks/python/</code>).</p>""",
            },
        ],
        "markdown": """# Install, Rust SDK & Tutorials (GAP v1.2.6)

1. **CLI Install:** `cargo install --git https://github.com/vnknowledge2014/GraphProtocol gap-cli --locked` (Rust `1.98.1+`, Edition `2024`).
2. **Rust Crates & Modular Embed Mesh v2 (`FED-014`, `CMP-029`):** Add `gap-core`, `gap-sec`, `gap-net`, `gap-ngc-sdk`, and `gap-server` (`default-features = false, features = ["embed-minimal"]`) using `EmbeddedGatewayBuilder::with_branch` / `with_a2a_text_agent`, `routes_explicit` / `into_routes_explicit`, direct `execute` / `decide`, and hot `register_branch` / `unregister_branch`.
3. **Browser-Isomorphic TypeScript & Python SDKs (`CMP-029`):** `sdks/typescript/` removes all `node:*`/`process.*` imports via pure-JS FIPS 180-4 + WebCrypto SHA-256 and ships `decide` + A2A v1.0 methods alongside `sdks/python/`.
4. **Agent Skill (`agentskills.io`):** Copy `skills/gap-protocol/` and verify via `python3 skills/gap-protocol/scripts/validate-gap-skill.py`.
5. **Tutorials:** PQC Gateway + `ML-DSA-65` Receipt verification (`SEC-112`, `REC-011`), Strict `X25519MLKEM768` Rust client, SurrealDB v4 `path_scoped_v4` (`DATA-015`), `[branches.a2a]` v1.0 & `EmbeddedGatewayBuilder` (`CMP-024`, `CMP-029`, `FED-013`, `FED-014`), `Query.gap.decide` (`GQL-025`, `RTE-050`), Control-Plane `[ingest.enricher]` (`ADR-042`, `ING-036`..`ING-038`), and Universal Local & Cloud `[embeddings]` (`ADR-045`, `RTE-007`..`RTE-009`, `ING-039`: `in_process` SafeTensors, `openai_compatible`, `ollama`, `gemini`, `cohere`, 26+ presets, Matryoshka `truncate_dimensions`, `allow_cloud_embeddings = false`, `INV-17` BM25 fallback, `gap doctor` `embeddings.provider`) while keeping `gap-s1` and the hot execution plane 100% deterministic (`ARC-002`). Full markdown guide in `docs/guides/install-and-rust-sdk.md`.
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
                "html": data_table(
                    "Core Graph Agent Protocol concepts mapped cleanly",
                    ["Term", "Plain Meaning", "Real Counterpart in Repo"],
                    [
                        ["<code>gateway</code>", "Single HTTP/3 QUIC, HTTP/2, or stdio server binary that agents call.", "<code>gap-cli</code> / <code>gap-server</code>"],
                        ["<code>branch</code>", "One upstream backend source (an API, DB, CLI, codebase, or MCP server).", "Configured via <code>[[branches]]</code> in <code>gap.toml</code>"],
                        ["<code>connector (NGC)</code>", "Adapter projecting any backend into one typed protobuf + GraphQL schema.", "8 shipped adapters under <code>adapters/gap-ngc-*</code> (incl. Vector &amp; Peer)"],
                        ["<code>snapshot</code>", "Immutable compiled bundle of schemas, indexes, and Cedar rules pinned per request.", "<code>gap-snapshot</code> (<code>ArcSwap</code>)"],
                        ["<code>principal</code>", "Authenticated human, agent, or service caller evaluated by Cedar default-deny policy.", "<code>gap-sec</code> + <code>policies/default.cedar</code>"],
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
                    '{\n  "mcpServers": {\n    "gap-gateway": {\n      "command": "/path/to/GraphProtocol/target/dist/gap",\n      "args": ["serve", "--config", "examples/walking-skeleton/gap.toml", "--stdio"]\n    }\n  }\n}',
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
                + """<p>Notice the hard compiler boundary enforced by <code>tools/check_layers.py</code> across all <strong>38 crates</strong>: execution-plane crates (<code>gap-exec</code>, <code>gap-plan</code>, <code>gap-net</code>, <code>gap-transport</code>, <code>gap-snapshot</code>, <code>gap-balance</code>, <code>gap-ngc-vector</code>, <code>gap-ngc-peer</code>, <code>gap-ngc-ndc</code>, <code>gap-ngc-olap</code>, <code>gap-ngc-surreal</code>) fail CI immediately if any ML crate ever enters their dependency tree. Outbound network calls route exclusively through L2 <code>gap-net</code> (<code>ADR-033</code>, verified across <code>415</code> production Rust files by <code>tools/check_egress.py</code>).</p>""",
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
            "Compare all 6 shipped NGC adapters and their batching/sandbox behavior.",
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
                "h2": "All 11 Shipped NGC Adapters (`ADR-030`, `ADR-032`..`040`)",
                "subheadings": [],
                "html": data_table(
                    "Capabilities of the 11 reference Native Graph Connectors (12 protocols with MCP)",
                    ["Adapter Crate", "Backend Source", "Batching & Safety Mechanism"],
                    [
                        ["<code>gap-ngc-openapi</code>", "OpenAPI 3.0 / REST JSON", "Supports <code>x-gap-in-param</code> key batching + <code>gap-net</code> DNS/IP pinning."],
                        ["<code>gap-ngc-sql</code>", "SQLite / PostgreSQL schemas", "Projects foreign keys into joinable graph edges with <code>IN (...)</code> parameterized batches."],
                        ["<code>gap-ngc-graphql</code>", "GraphQL subgraphs, Fed v2, Hasura, Prisma", "Hasura <code>_in</code> <code>foreach</code>, bounded SSE streams + <code>@pii</code>, Apollo Fed v2 / Prisma ingestion over <code>gap-net</code>."],
                        ["<code>gap-ngc-grpc</code>", "gRPC / Protobuf services", "Pure-Rust <code>protox</code> compilation with <code>gap-net</code> TLS/mTLS &amp; deadline propagation."],
                        ["<code>gap-ngc-cli</code>", "Local CLI executables", "Runs strictly under Bubblewrap/Seatbelt OS sandbox with allowlisted env vars."],
                        ["<code>gap-ngc-code</code>", "Source codebases", "Uses <code>tree-sitter</code> AST indexing (calls, imports, symbols) for 208x token savings."],
                        ["<strong><code>gap-ngc-vector</code></strong>", "Qdrant, <code>pgvector</code>, Chroma", "Zero-ML driver pushing mandatory Cedar <code>EmbeddingSpace</code> + <code>tenant_id</code> pre-filters before ANN + <code>foreach</code> (<strong>11,044 ops/s</strong>, <code>8/200</code> calls)."],
                        ["<strong><code>gap-ngc-peer</code></strong>", "Remote GAP nodes (<code>NGC-042</code>)", "Supergraph federation with <code>&lt;peer_id&gt;_&lt;branch&gt;_*</code> prefixing, tenant-salted <code>Sketch</code>, mTLS SPIFFE + RFC 8693 + dual Cedar + <code>INV-20</code> (<strong>19,575 ops/s</strong>)."],
                        ["<strong><code>gap-ngc-ndc</code></strong>", "Hasura NDC v0.2 / OpenDD", "1-RT <code>variables[]</code> <code>foreach</code> (<strong>183.0k ops/s</strong>), alias-collision guard, nested/array tenant injection &amp; raw-row <code>verify_rows_tenant</code>."],
                        ["<strong><code>gap-ngc-olap</code></strong>", "ClickHouse HTTP / Analytical SQL", "Defaults strictly to <code>read_only = true</code> + opt-in partition-keyed append-only <code>INSERT</code> (no OLTP mutations/updates/deletes) to protect merge-tree parts."],
                        ["<strong><code>gap-ngc-surreal</code></strong>", "SurrealDB 3.x &amp; 4.x HTTP/SQL", "Zero BSL crates; v3 <code>/sql</code> &amp; v4 <code>path_scoped_v4</code> (<code>/ns/{ns}/db/{db}/sql</code>), <code>read_only_strict</code> + staleness cap <code>&lt;= 60s</code>, <code>INSIDE $ids</code> <code>foreach</code> (<strong>161.0k ops/s</strong>), BLAKE3 cursors &amp; row tenant verify."],
                    ],
                )
                + """<p>All outbound HTTP/gRPC adapters dial exclusively through Layer L2 <code>gap-net</code> (<code>ADR-033</code>, enforced by <code>tools/check_egress.py</code>) and stream bounded <code>SlotRows</code> through shared <code>ForeachCollector</code> validation (<code>ADR-035</code>).</p>""",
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
