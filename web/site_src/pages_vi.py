"""Vietnamese documentation pages 1..7 following Apollo GraphQL Docs pedagogical structure."""
from __future__ import annotations

from .diagrams import (
    svg_batch_join,
    svg_execution_dataflow,
    svg_mental_model,
    svg_progressive_levels,
    svg_three_planes,
)
from .nav import link_to_asset, link_to_page
from .render import callout, code_block, data_table, esc, glossary_term, metric_bar_chart, steps_list


def _ctx(slug: str):
    u = lambda target: link_to_page(slug, target, "vi")
    a = lambda asset: link_to_asset(slug, "vi", asset)
    return u, a


def build_vi_part1() -> dict[str, dict]:
    pages: dict[str, dict] = {}

    # 1. HOME
    u, a = _ctx("home")
    chevron_svg = (
        '<svg class="bento-arrow" width="15" height="15" viewBox="0 0 24 24" fill="none" '
        'stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" '
        'aria-hidden="true"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>'
    )
    pages["home"] = {
        "lead": (
            "Cổng gateway định kiểu chặt cho API, SQL, gRPC, MCP và A2A — giữ cố định ở 651 tokens."
        ),
        "learn_bullets": [
            "Cố định 5 công cụ (651 tokens) thay vì nạp 200k+ schema.",
            "Gom lô N+1 tự động, phân quyền Cedar tất định không ML.",
            "Xem 5 Hình động hoặc thực hành Tour of GAP trên trình duyệt.",
        ],
        "home_hero_html": f"""<header class="home-hero">
  <div class="home-hero-top">
    <span class="hero-eyebrow"><span class="hero-status-dot" aria-hidden="true"></span>GAP v2.2.0 · M23 UNO Trực tiếp, Video AI &amp; 40 Ngôn ngữ AST/WASM</span>
    __COPY_MD_SLOT__
  </div>
  <h1 id="article-title" tabindex="-1">Một siêu đồ thị cho mọi công cụ AI.</h1>
  <p class="article-lead home-hero-lead">Khám phá hàng trăm API, SQL, gRPC, CLI, MCP và A2A qua {glossary_term('progressive-discovery', '3 tầng tải', 'vi', 'home-pd')} cố định 651 tokens, tự gom truy vấn @join và kiểm quyền bằng {glossary_term('cedar', 'Cedar', 'vi', 'home-cedar')}.</p>
  <div class="hero-cta-row">
    <a class="btn btn-primary" href="{esc(u('primers'))}">5 Hình động Khám phá</a>
    <a class="btn" href="{esc(u('tour'))}">Tour 8 Bước</a>
    <a class="btn btn-ghost" href="{esc(u('agent-skill'))}">Tải Agent Skill (.zip)</a>
  </div>
  <div class="home-kpi-bar" aria-label="Số liệu thực nghiệm GAP">
    <div class="home-kpi-cell"><span class="stat-num">651</span><span class="stat-label">tokens vs 203.421</span></div>
    <div class="home-kpi-cell"><span class="stat-num">91,27%</span><span class="stat-label">giảm token AST vectorless</span></div>
    <div class="home-kpi-cell"><span class="stat-num">99,92%</span><span class="stat-label">ArtifactRef vs base64</span></div>
    <div class="home-kpi-cell"><span class="stat-num">43/43</span><span class="stat-label">forbid(unsafe_code)</span></div>
  </div>
  <div class="hero-console" aria-label="Xem nhanh lệnh CLI">
    <div class="hero-console-bar">
      <div class="hero-console-left">
        <span class="console-dots" aria-hidden="true"><span></span><span></span><span></span></span>
        <span>gap-cli v2.2.0</span>
      </div>
      <span>M23 · 18 Giao thức · 40 Ngôn ngữ AST</span>
    </div>
    <pre><code><span class="t-prompt">$</span> <span class="t-cmd">gap init shop-gw &amp;&amp; cd shop-gw</span>
<span class="t-prompt">$</span> <span class="t-cmd">gap doctor --config gap.toml</span>
<span class="t-ok">[ok]</span> config.parse     2 nhánh · SnapshotCache BLAKE3 ấm
<span class="t-ok">[ok]</span> cedar.policy     mặc định từ chối đã biên dịch (0-ML)
<span class="t-ok">[ok]</span> egress.guard     chống SSRF bật · chặn IMDS
<span class="t-ok">[ok]</span> transport.modes  <span class="t-val">local_ipc</span> · <span class="t-val">offline_lan (PQC)</span> · <span class="t-val">http_server</span>
<span class="t-ok">[ok]</span> engine.adaptive  simd=Avx2 · bloom=ok · 0 unsafe (43/43)
<span class="t-ok">[ok]</span> mesh.ready       18 giao thức · <span class="t-val">651 tokens</span> cố định</code></pre>
    <div class="hero-console-foot">
      <span><strong>651</strong> schema tokens</span>
      <span><strong>16</strong> NGC adapter</span>
      <span><strong>99,2%</strong> giảm tải DB (ResponseCache)</span>
      <span><strong>0</strong> rò SSRF</span>
    </div>
  </div>
</header>""",
        "sections": [
            {
                "id": "get-started-paths",
                "h2": "Lộ trình Bắt đầu",
                "subheadings": [],
                "html": f"""<div class="bento-grid">
  <a class="track-card bento-card track-card--beginner" href="{esc(u('primers'))}">
    <div class="bento-card-head"><span class="track-badge track-badge--beginner">Trực quan · 5 Phút</span>{chevron_svg}</div>
    <h3>5 Hình động Khám phá</h3>
    <p>Xem mô phỏng 651 token, gom lô N+1, 4 chốt an toàn, 0-ML và mesh nhúng.</p>
  </a>
  <a class="track-card bento-card track-card--intermediate" href="{esc(u('tour'))}">
    <div class="bento-card-head"><span class="track-badge track-badge--intermediate">Thực hành · 15 Phút</span>{chevron_svg}</div>
    <h3>Tour of GAP Sandbox</h3>
    <p>Chạy và sửa truy vấn ShopOps trực tiếp trên trình duyệt kèm JSON &amp; Packet Trace.</p>
  </a>
  <a class="track-card bento-card track-card--beginner" href="{esc(u('learn-graphql-and-gap'))}">
    <div class="bento-card-head"><span class="track-badge track-badge--beginner">Nền tảng &amp; Học viện</span>{chevron_svg}</div>
    <h3>Nhập môn &amp; 16 Bài Học viện</h3>
    <p>Bộ dựng Query 1:1 trực quan cùng 4 khóa thực hành ShopOps từ cơ bản tới zero-trust.</p>
  </a>
  <a class="track-card bento-card track-card--expert" href="{esc(u('install-and-rust-sdk'))}">
    <div class="bento-card-head"><span class="track-badge track-badge--expert">v2.2.0 · Dev &amp; Ops</span>{chevron_svg}</div>
    <h3>CLI Hub, Embed SDK &amp; Đa Chế độ</h3>
    <p>Triển khai <code>embed-ipc</code>, hub UDS cục bộ, LAN PQC, cache ấm &amp; luật Cedar.</p>
  </a>
</div>""",
            },
            {
                "id": "token-calculator",
                "h2": "Bộ tính Token Tương tác (N = 10..1.000)",
                "subheadings": [],
                "html": """<p>Kéo thanh trượt từ <code>10</code> đến <code>1.000</code> công cụ để so sánh chi phí token cố định của GAP với mức phình tuyến tính Direct-MCP:</p>
<div class="subcard home-calc-card">
  <div class="home-calc-controls">
    <div class="control-row">
      <label for="home-tok-suite"><strong>Kịch bản:</strong></label>
      <select id="home-tok-suite">
        <option value="cross_branch_join" selected>Join Liên nhánh (4 lượt Direct vs 2 lượt GAP)</option>
        <option value="discovery_scaling">Thuế Schema tools/list Thuần túy</option>
        <option value="api_lookup">Tra cứu API 1 Bước (Đối chứng N nhỏ)</option>
      </select>
      <label class="home-tok-check" for="home-tok-cached">
        <input id="home-tok-cached" type="checkbox" />
        <span>Bật Prompt Cache 0,10x</span>
      </label>
    </div>
    <div class="tok-slider-wrap">
      <label for="home-tok-n"><strong>Quy mô Danh mục Tool (N):</strong></label>
      <input id="home-tok-n" type="range" min="10" max="1000" step="10" value="1000" aria-valuetext="1.000 tools" />
      <output id="home-tok-n-val" for="home-tok-n" class="pill">1.000</output>
    </div>
    <div class="chip-group tok-presets" role="group" aria-label="Các mốc đo chuẩn">
      <span class="tok-presets-lbl">Mốc đo thực:</span>
      <button type="button" class="chip home-tok-preset" data-n="10" aria-pressed="false">N = 10</button>
      <button type="button" class="chip home-tok-preset" data-n="50" aria-pressed="false">N = 50</button>
      <button type="button" class="chip home-tok-preset" data-n="200" aria-pressed="false">N = 200</button>
      <button type="button" class="chip home-tok-preset" data-n="1000" aria-pressed="true">N = 1.000</button>
    </div>
  </div>
  <div class="home-calc-grid">
    <div id="home-tok-output" class="home-tok-output" aria-live="polite">
      <div class="tok-meta-row">
        <span class="pill tok-anchor-pill">Mốc đo GAPBench</span>
        <span class="tok-suite-note">Join liên nhánh: GAP gom lô DataLoader (2 lượt thay vì 4).</span>
      </div>
      <div class="bar-row">
        <span>Direct-MCP:</span>
        <div class="bar-track"><div class="bar-fill direct" style="inline-size:100%"></div></div>
        <strong>814.959,8 tok</strong>
      </div>
      <div class="bar-row">
        <span>Cổng GAP:</span>
        <div class="bar-track"><div class="bar-fill" style="inline-size:2.5%"></div></div>
        <strong>8.547,9 tok</strong>
      </div>
      <div class="tok-stats-row">
        <span><strong>Tiết kiệm token:</strong> <strong style="color:var(--ok);">99,0% (ít hơn 95,3x)</strong></span>
        <span><strong>Schema tools/list:</strong> 203.421 vs <strong>651 tok</strong></span>
        <span><strong>Số lượt LLM:</strong> 4 vs <strong>2</strong></span>
      </div>
    </div>
    <figure class="diagram-frame tok-chart-frame">
      <svg id="home-tok-chart" class="tok-curve-svg" role="img" aria-label="Biểu đồ đường tăng trưởng token từ N=10 đến N=1.000 giữa Direct-MCP và GAP" viewBox="0 0 560 210" width="560" height="210" xmlns="http://www.w3.org/2000/svg">
        <title>Đường cong Mở rộng Token (N = 10 đến 1.000)</title>
        <desc>Biểu đồ so sánh mức tăng tuyến tính dốc của Direct-MCP với đường ngang phẳng của GAP từ 10 đến 1.000 tools.</desc>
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
        <text x="536" y="192" text-anchor="end" fill="var(--muted)" font-size="10">N=1.000</text>
        <line x1="68" y1="13" x2="86" y2="13" stroke="var(--warn)" stroke-width="3"/>
        <text x="92" y="17" fill="var(--warn)" font-size="11" font-weight="700">Direct-MCP</text>
        <line x1="184" y1="13" x2="202" y2="13" stroke="var(--ok)" stroke-width="3"/>
        <text x="208" y="17" fill="var(--ok)" font-size="11" font-weight="700">Cổng GAP</text>
        <path id="home-tok-path-direct" d="M 64.0 170.4 L 83.1 164.7 L 154.6 143.1 L 536.0 28.0" fill="none" stroke="var(--warn)" stroke-width="2.5" stroke-linejoin="round"/>
        <path id="home-tok-path-gap" d="M 64.0 170.5 L 83.1 170.5 L 154.6 170.5 L 536.0 170.5" fill="none" stroke="var(--ok)" stroke-width="2.75" stroke-linejoin="round"/>
        <line id="home-tok-cursor" x1="536" y1="28" x2="536" y2="172" stroke="var(--accent)" stroke-width="1.5" stroke-dasharray="4 3"/>
        <circle id="home-tok-dot-direct" cx="536.0" cy="28.0" r="5" fill="var(--warn)" stroke="var(--surface)" stroke-width="1.5"/>
        <circle id="home-tok-dot-gap" cx="536.0" cy="170.5" r="5" fill="var(--ok)" stroke="var(--surface)" stroke-width="1.5"/>
      </svg>
      <figcaption class="diagram-caption">Đường cong nội suy tuyến tính giữa 4 mốc đo thực tế (N = 10, 50, 200, 1.000).</figcaption>
    </figure>
  </div>
</div>""",
            },
            {
                "id": "execution-dataflow",
                "h2": "Luồng Thực thi Hot-Path Không ML",
                "subheadings": [],
                "html": """<p>Mỗi yêu cầu ghim snapshot bằng <code>ArcSwap</code>, duyệt quyền Cedar, gom lô backend và trả JSON 1:1 — không có ML trên hot path.</p>
<div class="df-toolbar">
  <button type="button" id="home-dataflow-toggle" class="btn btn-sm" data-pause="Tạm dừng" data-play="Chạy hiệu ứng">Tạm dừng</button>
</div>"""
                + svg_execution_dataflow("vi")
                + """<div class="df-legend" aria-label="Tóm tắt 4 giai đoạn">
  <span class="pill">1. Snapshot (~15 ns)</span>
  <span class="pill df-pill-ok">2. Cedar (0-ML)</span>
  <span class="pill">3. BatchJoin + SSRF</span>
  <span class="pill df-pill-ok">4. JSON + Audit</span>
</div>""",
            },
            {
                "id": "progressive-query-runner",
                "h2": "Thử Khám phá Lũy tiến",
                "subheadings": [],
                "html": f"""<p>Bấm qua 4 bước khám phá hoặc mở <a href="{esc(u('primers'))}">5 Hình động</a>.</p>"""
                + """<div id="home-l-runner" class="l-runner">
  <div class="l-runner-bar">
    <div id="home-l-tablist" class="tablist" role="tablist" aria-label="4 bước L0 đến L3">
      <button type="button" role="tab" id="home-l-tab-0" data-step="0" aria-selected="true">L0: Mục lục</button>
      <button type="button" role="tab" id="home-l-tab-1" data-step="1" aria-selected="false" tabindex="-1">L1: Tìm</button>
      <button type="button" role="tab" id="home-l-tab-2" data-step="2" aria-selected="false" tabindex="-1">L2: Kiểu</button>
      <button type="button" role="tab" id="home-l-tab-3" data-step="3" aria-selected="false" tabindex="-1">L3: Chạy</button>
    </div>
    <div class="l-runner-actions">
      <button type="button" id="home-l-prev" class="btn btn-sm" disabled>Trước</button>
      <button type="button" id="home-l-next" class="btn btn-sm btn-primary">Tiếp</button>
      <button type="button" id="home-l-reset" class="btn btn-sm">Đặt lại</button>
    </div>
  </div>
  <div id="home-l-panel" class="tabpanel-card l-runner-panel" role="tabpanel" aria-labelledby="home-l-tab-0" tabindex="0">
    <div class="l-panel-head">
      <h3 id="home-l-title">Tầng L0 — Danh mục Nhánh</h3>
      <div class="l-panel-pills">
        <span id="home-l-endpoint" class="pill">POST /mcp</span>
        <span id="home-l-tokens" class="pill l-tok-pill">~58 tokens</span>
      </div>
    </div>
    <p id="home-l-meta" class="l-meta" aria-live="polite">Bước 1 / 4 · cố định 651 tokens</p>
    <p id="home-l-summary" class="l-summary">Xem danh mục nhánh rút gọn trước khi tải trường dữ liệu.</p>
    <div class="qb-panes">
      <figure class="code-figure">
        <div class="code-toolbar">
          <div class="code-meta">
            <span class="code-lang">json</span>
            <span class="code-title">Gói tin Yêu cầu (Request)</span>
          </div>
          <span class="copy">
            <button type="button" class="copy-button" command="--copy" commandfor="home-l-req" aria-label="Sao chép gói tin yêu cầu">
              <span class="icon" aria-hidden="true"></span>
            </button>
            <span class="tip" role="status"></span>
          </span>
        </div>
        <pre role="region" aria-label="Gói tin Yêu cầu" tabindex="0"><code id="home-l-req" class="language-json">{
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
            <span class="code-title">Phản hồi Chuẩn hóa (Canned Response)</span>
          </div>
          <span class="copy">
            <button type="button" class="copy-button" command="--copy" commandfor="home-l-resp" aria-label="Sao chép gói tin phản hồi">
              <span class="icon" aria-hidden="true"></span>
            </button>
            <span class="tip" role="status"></span>
          </span>
        </div>
        <pre role="region" aria-label="Phản hồi Chuẩn hóa" tabindex="0"><code id="home-l-resp" class="language-json">{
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
                "h2": "Vì sao Chọn GAP",
                "subheadings": [],
                "html": f"""<div class="problem-grid">
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">01</div>
    <h3>Cố định 651 Tokens</h3>
    <p><strong>651 tokens</strong> so với 203.421 ở N=1.000.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">02</div>
    <h3>Hết Vòng lặp N+1</h3>
    <p>Tự gom truy vấn liên nhánh thành 1 lượt.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">03</div>
    <h3>Chặn Rug-Pull &amp; SSRF</h3>
    <p>Ghim hash khóa tool; lọc IP nội bộ.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">04</div>
    <h3>Phân quyền Bằng Mã</h3>
    <p>Luật Cedar tất định thay thế đoán quyền AI.</p>
  </div>
</div>
<div class="pillar-grid" style="margin-top:1.1rem;">
  <a class="pillar-card" href="{esc(u('architecture'))}">
    <h3>3 Mặt phẳng</h3>
    <p>Khám phá, đường chạy 0-ML và snapshot.</p>
  </a>
  <a class="pillar-card" href="{esc(u('connectors-overview'))}">
    <h3>15 Giao thức</h3>
    <p>REST, SQL, GraphQL, gRPC, CLI, Vector, SurrealDB, MCP, A2A.</p>
  </a>
  <a class="pillar-card" href="{esc(u('zero-trust'))}">
    <h3>Zero-Trust &amp; PQC</h3>
    <p>Cedar, W3C receipt, EgressGuard, PQC TLS 1.3.</p>
  </a>
  <a class="pillar-card" href="{esc(u('releases-and-benchmarks'))}">
    <h3>Phát hành &amp; Benchmark</h3>
    <p>Lịch sử v1.1–v2.2.0, M23 UNO/Video AI/WASM, M22 Vectorless &amp; M21 Động cơ Thích ứng.</p>
  </a>
</div>""",
            },
            {
                "id": "gap-v11-m8",
                "h2": "Bản Mới: GAP v2.2.0 (M23 LibreOffice UNO, Video AI & 40 Ngôn ngữ AST/WASM)",
                "subheadings": [],
                "html": f"""<ul>
  <li><strong>GAP <code>v2.2.0</code> (<code>M23</code>, <code>2026-12-30</code>, <code>18</code> giao thức, <code>43/43</code> <code>#![forbid(unsafe_code)]</code>, <code>67</code> ADR, <code>198/198</code> WP, <code>40</code> ngôn ngữ AST):</strong> Bổ sung <strong>tiện ích <code>.oxt</code> &amp; cầu nối LibreOffice UNO trực tiếp</strong> (<code>ADR-065</code>, <code>DOC-013</code>..<code>016</code>), <strong>connector video/phim AI</strong> (<code>ComfyUI</code>, <code>Veo</code>, <code>Kling</code>, <code>OmniStudio</code> qua <code>gap-net</code> L2, <code>ADR-066</code>, <code>MED-009</code>..<code>014</code>) và <strong><code>lang-extended</code> (17) + <code>lang-fp</code> (10 ngôn ngữ hàm gồm Clojure thuần Rust) đạt 40 ngôn ngữ tích hợp sẵn (bật mặc định trên <code>gap</code> CLI qua <code>code-all-grammars</code>) + sandbox <code>wasmi</code> WASM &amp; <code>examples/wasm-grammar-pack/</code></strong> (<code>ADR-067</code>, <code>KGR-013</code>..<code>016</code>).</li>
  <li><strong>Số liệu Đo thực tế M23 (<code>bench/results/m23/</code>, <code>3/3 PASS</code>):</strong> <code>G-M23-1</code> UNO <code>p50 = 0,202 ms / p95 = 0,681 ms</code> (ma trận <code>3/3</code>, <code>spotlighting_ok = true</code>); <code>G-M23-2</code> <strong>4/4</strong> provider (<code>0</code> trái phép, giảm <strong>99,99%</strong> byte <code>296 B</code> vs <code>5.592.536 B</code>, <code>p50 = 20,855 ms</code>); <code>G-M23-3</code> <strong>5/5</strong> ngôn ngữ + <code>wasmi</code> cache <code>p50 = 0,031 ms</code> (lạnh <code>p95 = 0,434 ms</code>, chặn <strong>5/5</strong> bẫy).</li>
  <li><strong>GAP <code>v2.1.1</code> (<code>M22</code>, <code>2026-12-29</code>, <code>64</code> ADR, <code>190/190</code> WP):</strong> Bổ sung <strong>hồ sơ A2A hai tầng &amp; Fleet Introspection <code>T0/T1</code></strong> (<code>ADR-060</code>, <code>PROF-001</code>..<code>008</code>), <strong>Tree-sitter <code>0.27.1</code> AST + delta <code>BLAKE3</code> + <code>HierarchicalTreeIndex</code> vectorless</strong> (<code>ADR-061</code>, <code>KGR-001</code>..<code>012</code>), <strong><code>gap-ngc-lsp</code></strong> cầu nối LSP lười kèm <code>gap-approval-v2</code> (<code>ADR-062</code>), <strong><code>gap-ngc-docs</code></strong> Obsidian / PDF &amp; Office 2 tầng (<code>ADR-063</code>), và <strong><code>ArtifactRef</code> + <code>gap-ngc-media</code></strong> giới hạn chi phí (<code>ADR-064</code>).</li>
  <li><strong>Số liệu Đo thực tế M22 (<code>bench/results/m22/</code>, <code>4/4 PASS</code>):</strong> <code>G-M22-1</code> giảm <strong>91,27%</strong> token (<code>48</code> file, <code>57.718 &rarr; 5.037</code> tokens, <code>max_dirty = 0</code>, <code>p50 = 4,93 ms</code>, <code>p99 = 5,78 ms &lt; 15,0 ms</code>); <code>G-M22-2</code> chặn <strong>59/59</strong> ca đối kháng &amp; <strong>4/4 (100,0%)</strong> từ chối fleet (<code>0</code> rò rỉ, <code>p50 = 0,015 ms</code>, <code>p99 = 0,037 ms</code>); <code>G-M22-3</code> <strong>0</strong> rò rỉ Obsidian/<code>.canvas</code> (<code>full_index = 5,16 ms</code>, <code>p50 = 2,08 ms</code>, <code>p99 = 2,59 ms</code>); <code>G-M22-4</code> giảm <strong>99,92%</strong> byte so với base64 (<code>349.592 &rarr; 284 B</code>, <code>p99 = 1,36 ms</code>, <strong>6/6</strong> ma trận chi phí/duyệt khớp).</li>
  <li><strong>Bản vá Bảo mật <code>v2.0.1</code> (<code>M20 r7–r12</code>) &amp; Động cơ Thích ứng <code>v2.0.0</code> (<code>M21</code>, <code>ADR-057</code>..<code>059</code>, <code>OPT-001</code>..<code>016</code>):</strong> Không <code>unsafe</code> trên toàn bộ crate, cứng hóa fragment/<code>submitTask</code>/<code>@skip</code> (<code>m20_security_hardening</code> <code>14/14</code>), <code>Redactor</code> Aho-Corasick <strong>8,19x</strong>, bitset Cedar <strong>61,51x</strong> (20 pol.), Block-Max WAND BM25 <strong>58,11x</strong>, CSR-HNSW <strong>90,4 us</strong> (<code>R@10 1.0000</code>), Bloom semi-join <strong>-94,24%</strong> wire, SoA <strong>-70,49%</strong> RAM, lá chắn SQLite <strong>100,00%</strong> bỏ qua DB và <code>SlotPoolRing</code> <strong>4,8 M ops/s</strong>.</li>
  <li><strong>Cứng hóa, Computer Use &amp; System-1 v2 (<code>M20</code> <code>v1.5.1</code> / <code>M19</code> <code>v1.5.0</code> / <code>M18</code> <code>v1.4.1</code>, <code>ADR-054</code>..<code>056</code>):</strong> 0 <code>unsafe</code> trên 100% crate sản xuất, <code>gap-approval-v2</code>, <code>gap-ngc-browser</code> &amp; <code>gap-ngc-computer</code> (<code>15</code> giao thức, W3C WebMCP, <code>typeSecret</code>, <code>KillSwitch</code>), cùng <code>gemini_decisions</code> (<code>gemini-decision-2</code>), TypeSafe <code>Jev 1.16.0 LTSafe</code> và <code>laya_serve</code> (Laya <code>0.6.0</code> / <code>Vega-U</code>) qua TLS <code>https://</code> bản địa <code>gap-net</code>.</li>
  <li><strong>Vòng đệm LMAX Thuần Rust, <code>GAPB</code> v1 &amp; <code>ThreadPerCore</code> (<code>M17</code>, <code>ADR-051</code>..<code>053</code>):</strong> <code>SpmcBroadcastRing</code> đạt <strong>7.610.179,0 ops/s</strong>; <code>NonBlockingAuditSequencer</code> đạt <strong>748.157,2 ops/s</strong> xếp hàng / gom <strong>125,0x</strong> <code>fsync</code> SQLite WAL; tiền phân tích <code>ResponseCache</code> đạt <strong>8,8 us</strong> p50 / <strong>102.921,4 ops/s</strong>; pipeline <code>"GAPB"</code> v1 đạt <strong>47.147,3 ops/s</strong>; <code>MicroBatchCoalescer</code> gộp <code>128 &rarr; 8</code> (giảm <strong>93,75%</strong>).</li>
</ul>
<div class="hero-actions">
  <a class="btn btn-primary" href="{esc(u('install-and-rust-sdk'))}">CLI &amp; SDK</a>
  <a class="btn" href="{esc(u('agent-skill'))}">Tải Agent Skill (.zip)</a>
  <a class="btn" href="{esc(u('wiki-hub'))}">Bách khoa Wiki</a>
  <a class="btn" href="{esc(u('production-config'))}">Production &amp; Embeddings</a>
  <a class="btn" href="{esc(u('releases-and-benchmarks'))}">Phát hành &amp; Benchmark</a>
  <a class="btn" href="https://github.com/vnknowledge2014/omni-graph-protocol" target="_blank" rel="noopener noreferrer">GitHub</a>
</div>"""
                + code_block(
                    "cargo install --git https://github.com/vnknowledge2014/omni-graph-protocol gap-cli --locked\ngap init my-gateway && cd my-gateway\ngap doctor --config gap.toml",
                    "terminal",
                    "home-init",
                    "vi",
                    title="Thử nhanh 30 giây",
                ),
            },
            {
                "id": "launch-videos",
                "h2": "Video Tổng quan Ra mắt (1080p)",
                "subheadings": [],
                "html": f"""<p>Xem video ra mắt chuẩn 1080p giọng đọc tự nhiên cho <strong>GAP v2.2.0 (M23)</strong> — thuyết minh bằng <code>VieNeu-TTS v3 Turbo Hải Đăng</code> (VI, 70s) và <code>Kokoro-82M af_heart</code> (EN, 87s), tổng quan 18 giao thức hợp nhất, 43/43 crate Rust không <code>unsafe</code>, 40 ngôn ngữ AST (gồm 10 FP) + sandbox WASM <code>wasmi</code>, Obsidian + cầu nối LibreOffice UNO <code>.oxt</code> và 4 nhà cung cấp video AI (xem <a href="{esc(u('releases-and-benchmarks'))}">Phát hành &amp; Benchmark</a> cho bảng số liệu đầy đủ):</p>
<div class="lab-grid videos-grid heavy-section-deferred">
  <div class="subcard">
    <h3 class="video-heading">GAP v2.2.0 Product Launch Overview (Thuyết minh Tiếng Việt · 1080p)</h3>
    <video class="promo-video" controls preload="none" playsinline width="1920" height="1080">
      <source src="{esc(a('media/gap-promo-vi.mp4'))}" type="video/mp4" />
      Trình duyệt không hỗ trợ phát MP4 (<a href="{esc(a('media/gap-promo-vi.mp4'))}">tải video Tiếng Việt</a>).
    </video>
    <p class="diagram-caption">18 giao thức · 40 AST (10 FP) + WASM · UNO trực tiếp · 4 provider Video AI · 43/43 crate không <code>unsafe</code>.</p>
  </div>
  <div class="subcard">
    <h3 class="video-heading">GAP v2.2.0 Product Launch Overview (Thuyết minh Tiếng Anh · 1080p)</h3>
    <video class="promo-video" controls preload="none" playsinline width="1920" height="1080">
      <source src="{esc(a('media/gap-promo-en.mp4'))}" type="video/mp4" />
      Trình duyệt không hỗ trợ phát MP4 (<a href="{esc(a('media/gap-promo-en.mp4'))}">tải video Tiếng Anh</a>).
    </video>
    <p class="diagram-caption">18 Protocols · 40 AST (10 FP) + WASM · Live UNO · 4 AI Video Providers · 43/43 Zero-Unsafe Rust.</p>
  </div>
</div>""",
            },
        ],
        "markdown": """# Trang chủ Tài liệu GAP

GAP v2.2.0 (M23) hợp nhất 18 giao thức backend trên 43/43 crate Rust không `unsafe` (67 ADR, 198/198 WP, 40 ngôn ngữ AST gồm 10 FP `lang-fp` + sandbox WASM `wasmi` & `examples/wasm-grammar-pack/`): cầu nối LibreOffice UNO `.oxt` trực tiếp (`p50 0,202 ms`), 4 provider video AI `ComfyUI`/`Veo`/`Kling`/`OmniStudio` (`0` trái phép, giảm `99,99%` byte), hồ sơ A2A hai tầng, Tree-sitter `0.27.1` AST vectorless (giảm `91,27%` token), `gap-ngc-lsp`, `gap-ngc-docs` (Obsidian/PDF/Office, `0` rò rỉ), `ArtifactRef` + `gap-ngc-media`, Động cơ Thích ứng M21, System-1 Decision v2, vòng đệm LMAX Disruptor, khung nhị phân `GAPB` v1 và 0-3 chế độ truyền tải động.

## Số liệu Thực nghiệm Chính
- Động cơ Thích ứng Phần cứng (`M21`): `Redactor` Aho-Corasick **8,19x** (**108,65 MiB/s**), Block-Max WAND BM25 **58,11x**, bitset Cedar **61,51x** (**54,9 ns/res**, 20 policy; `13,25x` / `53,3 ns/res` trên 3 policy), CSR-HNSW **90,4 us** (**10.912,5 QPS**, `R@10 1.0000`), `sq8_int8` **28,13%** / `binary_1bit` **3,13%** f32, Bloom semi-join **-94,24%** wire, `ColumnarSoaTable` **-70,49%** RAM, lá chắn SQLite **100,00%** bỏ qua DB (**163,0 ns** p50)
- Chi phí schema MCP: cố định **651 tokens** cho N=10..1.000 tools (so với Direct-MCP: 203.421 tokens)
- Giảm token join liên nhánh (N=1.000): **99,0%** không cache (**93,5%** có cache), giảm 4 lượt xuống còn 2 lượt
- Vòng đệm & Audit LMAX (`M17`): SPMC tới **7.610.179,0 ops/s**, `NonBlockingAuditSequencer` **748.157,2 ops/s** enqueue / **125,0x** `fsync` batching SQLite WAL
- Tiền phân tích `ResponseCache` & `GAPB` (`M17`): **8,8 us** p50 / **102.921,4 ops/s** (**35,15x** vs chưa cache); `GAPB` x16 đạt **47.147,3 ops/s** (**2,07x** vs NDJSON)
- HTTP/3 QUIC (tắt 0-RTT): **5.013 req/s** ở độ trễ p95 2,36 ms; `MicroBatchCoalescer` giảm **93,75%** batch upstream

## Lộ trình Khám phá & Học tập
- [5 Hình động Tương tác](getting-started/visual-primers.html)
- [Tour of GAP (8 Bài thực hành Trực tiếp)](getting-started/tour-of-gap.html)
- [Học GraphQL & GAP từ Gốc](learn/learn-graphql-and-gap.html)
- [Bản Phát hành (M8–M23) & Bảng Benchmark](reference/releases-and-benchmarks.html)
""",
    }

    # 1B. INSTALL & RUST SDK (VI)
    u, a = _ctx("install-and-rust-sdk")
    pages["install-and-rust-sdk"] = {
        "lead": (
            "Cài đặt công cụ CLI `gap` (`22` lệnh con gồm `exec`/`hub`), tích hợp `gap-server` vào dự án Rust với `embed-minimal` / `embed-ipc`, dùng SDK TypeScript & Python, và cài Agent Skill."
        ),
        "learn_bullets": [
            "Cài đặt `gap` trực tiếp qua `cargo install --git ... gap-cli --locked` và chạy `gap hub` / `gap exec`.",
            "Sử dụng `embed-minimal` và `embed-ipc`, bật/tắt nóng `0`–`3` chế độ truyền tải và dùng `SnapshotCache`.",
            "Thiết lập SDK TypeScript (sạch `node:*`), Python đồng bộ và Agent Skill `agentskills.io`.",
        ],
        "sections": [
            {
                "id": "install-cli",
                "h2": "1. Cài đặt Binary CLI `gap` (Từ Kho Git)",
                "subheadings": [],
                "html": """<p>GAP yêu cầu <strong>Rust <code>1.98.1+</code></strong> (<code>edition = "2024"</code>) và hiện phân phối trực tiếp từ GitHub (chưa đẩy lên <code>crates.io</code>):</p>"""
                + code_block(
                    "cargo install --git https://github.com/vnknowledge2014/omni-graph-protocol gap-cli --locked\ngap --version\ngap --help",
                    "terminal",
                    "sdk-install-cli",
                    "vi",
                    title="Terminal — Cài đặt Công cụ CLI gap Thống nhất",
                )
                + """<p>Hoặc clone và biên dịch offline bằng thư mục <code>.local/vendor/</code> có sẵn:</p>"""
                + code_block(
                    "git clone https://github.com/vnknowledge2014/omni-graph-protocol.git && cd omni-graph-protocol\ncargo build --release --offline --locked -p gap-cli\n./target/release/gap config check examples/walking-skeleton/gap.toml",
                    "terminal",
                    "sdk-build-offline",
                    "vi",
                    title="Terminal — Biên dịch Offline Tái lập",
                ),
            },
            {
                "id": "cargo-toml-crates",
                "h2": "2. Kéo Các Crate GAP vào `Cargo.toml` Dự án Rust Ngoài",
                "subheadings": [],
                "html": """<p>Mọi crate workspace của GAP (<strong>43/43</strong>, gồm cả <code>gap-s1</code> sau khi gỡ <code>UNS-001..005</code> ở <code>M20</code>) đều bật <code>#![forbid(unsafe_code)]</code>, hoàn toàn không dùng <code>aws-lc-rs</code> hay <code>webpki-roots</code> và sạch bóng crate BSL <code>surrealdb</code> trong build mặc định:</p>"""
                + code_block(
                    '[package]\nname = "my-agent-gateway"\nversion = "0.1.0"\nedition = "2024"\nrust-version = "1.98.1"\n\n[dependencies]\n# L0: Schema cấu hình (PqcTlsMode, SurrealBranchSpec), ID, AVL Snapshot\ngap-core = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }\n# L1: FIPS 203 ML-KEM + FIPS 204 ML-DSA, JWK/JWT lai, Cedar authz, VC receipts\ngap-sec = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }\n# L2: EgressGuard HTTP/2 + client TLS 1.3 hậu lượng tử X25519MLKEM768 thuần Rust\ngap-net = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }\n# L2: Native Graph Connector SDK (Connector, ForeachRun, ForeachCollector)\ngap-ngc-sdk = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }\n# L4-L5 (tùy chọn): Dual-stack HTTP/2 + HTTP/3 QUIC & lắp ráp server 15 giao thức\ngap-transport = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }\ngap-server = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }',
                    "toml",
                    "sdk-cargo-toml",
                    "vi",
                    title="Cargo.toml — Khai báo Phụ thuộc cho Dự án Rust Ngoài",
                )
                + data_table(
                    "Bảng Vai trò Các Crate GAP cho Nhà phát triển Rust",
                    ["Crate", "Tầng", "Chức năng Cốt lõi"],
                    [
                        ["<code>gap-core</code>", "<code>L0</code>", "<code>ServerConfig</code>, <code>PqcTlsMode</code>, cấu hình 15 giao thức <code>gap.toml</code> (gồm <code>[branches.a2a]</code>), <code>TenantScope</code>, cây AVL <code>OrdMap</code>"],
                        ["<code>gap-sec</code>", "<code>L1</code>", "Thuần Rust <code>fips203</code>/<code>fips204</code> PQC, biên nhận &amp; JWK lai <code>Ed25519+ML-DSA-65</code>, <code>MIN_RSA_MODULUS_BITS = 4096</code>, Cedar, <code>EgressPolicy</code>, <code>Redactor</code>"],
                        ["<code>gap-net</code>", "<code>L2</code>", "<code>gap_pqc_crypto_provider</code> (<code>X25519MLKEM768</code> + AEAD 256-bit), <code>HttpClient</code>, ghim SPIFFE SAN trong handshake"],
                        ["<code>gap-ngc-sdk</code>", "<code>L2</code>", "Trait <code>Connector</code>, <code>SlotRows</code>, hợp đồng <code>ForeachCollector</code> dùng chung (<code>INV-18</code>, <code>ADR-035</code>)"],
                        ["<code>gap-transport</code> / <code>gap-server</code>", "<code>L4–L5</code>", "Truyền tải HTTP/2 + HTTP/3 QUIC (<code>RFC 9114</code>, tắt <code>0-RTT</code>), SDK <code>gap_server::embed</code> &amp; runtime gateway 15 giao thức"],
                    ],
                ),
            },
            {
                "id": "embed-mesh-v2",
                "h2": "3. Nhúng Mesh Trong Tiến trình (`embed-minimal` / `embed-ipc` & Đa Chế độ)",
                "subheadings": [],
                "html": """<p>GAP v2.2.0 cho phép ứng dụng Rust chỉ nhúng phần lõi qua <code>embed-minimal</code> (hoặc thêm <code>embed-ipc</code> cho <code>unix://</code>, <code>npipe://</code>, <code>stdio://</code> không kéo HTTP/3 hay adapter WAN), bật/tắt nóng <code>0</code>–<code>3</code> chế độ truyền tải qua <code>TransportModeController</code>, tận dụng <code>SnapshotCache</code> ấm, hoán đổi connector qua <code>ArcSwap</code> và chạy CLI cục bộ <code>gap {exec, ls, search, schema, decide, hub}</code>:</p>"""
                + code_block(
                    'gap-server = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main", default-features = false, features = ["embed-minimal", "embed-ipc"] }\n\nlet gw = EmbeddedGatewayBuilder::from_config(cfg)\n    .with_branch("catalog", TrustTier::T1, catalog_connector)?\n    .with_a2a_text_agent(agent_handler)\n    .build().await?;\nlet _modes = gw.enable_local_ipc(local_ipc_cfg).await?;\nlet next_gen = gw.register_branch("notes", notes_connector, TrustTier::T1).await?;\nlet resp = gw.execute(ctx.clone(), "{ catalog_items { id } }", serde_json::Value::Null, None).await;\nlet app = Router::new().merge(gw.into_routes_explicit()).fallback(host_spa);',
                    "rust",
                    "sdk-embed-mesh-v2",
                    "vi",
                    title="Rust Embed SDK — embed-minimal, embed-ipc, Mesh Động & Đa Chế độ",
                )
                + code_block(
                    '# Khởi chạy hub IPC tự ngủ đông (~/.gap/run/hub.sock)\ngap hub start --config gap.toml --idle-timeout 300\n# Truy vấn một lần tự nối hub.sock hoặc chạy --no-daemon qua SnapshotCache\ngap ls --operations --json\ngap search "catalog" --first 5 --json\ngap schema --type-name shop_CustomersResult --json\ngap decide --question "Duyệt hoàn tiền?" --candidate yes --candidate no --kind choice --json\ngap exec \'{ customer(id: 1) { id name } }\' --json',
                    "terminal",
                    "sdk-cli-hub-exec",
                    "vi",
                    title="Terminal — Local IPC Hub & Bộ lệnh CLI Một Lần (OPS-053)",
                ),
            },
            {
                "id": "isomorphic-sdks",
                "h2": "4. SDK TypeScript Trình duyệt & Python (`CMP-029`)",
                "subheadings": [],
                "html": """<p><code>sdks/typescript/src/</code> loại bỏ hoàn toàn import <code>node:*</code> / <code>process.*</code> bằng SHA-256 FIPS 180-4 thuần JS (<code>computePersistedSha256</code>) cùng WebCrypto <code>SubtleCrypto</code> (<code>computePersistedSha256Async</code>), chạy được cả trên trình duyệt, Edge Worker và Node. Bổ sung <code>decide()</code>, <code>agentCard()</code>, <code>sendA2aMessage()</code>, <code>getA2aTask()</code>, <code>listA2aTasks()</code> và <code>cancelA2aTask()</code> đồng bộ cả bên <code>sdks/python/</code>.</p>""",
            },
            {
                "id": "agent-skill-install",
                "h2": "5. Cài đặt Agent Skill & Cấu hình Production Nâng cao",
                "subheadings": [],
                "html": f"""<p>Các Agent lập trình (Antigravity, Claude Code, Cursor, Codex, OpenCode, Pi) nạp hướng dẫn và mẫu cấu hình chuẩn mực theo đặc tả mở <a href="https://agentskills.io" target="_blank" rel="noopener noreferrer"><code>agentskills.io</code></a> — <a href="{esc(u('agent-skill'))}">mở Trung tâm Tải Agent Skill</a> hoặc <a href="{esc(a('skills/gap-protocol.zip'))}" download>tải trực tiếp <code>gap-protocol.zip</code></a>:</p>"""
                + code_block(
                    "mkdir -p .agent/skills\ncp -R /path/to/omni-graph-protocol/skills/gap-protocol .agent/skills/gap-protocol\npython3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py\ngap config check .agent/skills/gap-protocol/assets/gap.starter.toml",
                    "terminal",
                    "sdk-skill-install",
                    "vi",
                    title="Terminal — Cài & Kiểm tra Skill skills/gap-protocol/",
                )
                + callout(
                    "note",
                    "Cần cấu hình Production [embeddings], [ingest.enricher], PQC hoặc SurrealDB v4?",
                    f"""<p>Các cấu hình vận hành mở rộng được tách riêng sang trang <a href="{esc(u('production-config'))}">Cấu hình Production &amp; Hướng dẫn Thực hành</a> nhằm giữ trang Cài đặt &amp; SDK gọn nhẹ.</p>""",
                ),
            },
        ],
        "markdown": f"""# Cài đặt CLI & Rust SDK (GAP v2.2.0)

1. **Cài CLI (`22` lệnh con):** `cargo install --git https://github.com/vnknowledge2014/omni-graph-protocol gap-cli --locked` (gồm `exec`, `ls`, `search`, `schema`, `decide`, `hub`).
2. **Crate Rust & Mesh Nhúng (`embed-minimal` / `embed-ipc`):** Nhúng `EmbeddedGatewayBuilder` với `routes_explicit()`, gọi trực tiếp `execute()` / `decide()`, bật/tắt nóng `0`–`3` chế độ (`enable_local_ipc()` / `set_transport_modes()`), và tăng tốc khởi động bằng `SnapshotCache`.
3. **TypeScript Trình duyệt/WebCrypto & Python SDK:** `sdks/typescript/src/` sạch import `node:*`/`process.*` nhờ SHA-256 FIPS 180-4 thuần JS + WebCrypto, kèm đủ hàm `decide` và A2A v1.0.
4. **Agent Skill (`agentskills.io`):** Sao chép `skills/gap-protocol/` và kiểm tra bằng `python3 skills/gap-protocol/scripts/validate-gap-skill.py`.
5. **Cấu hình Production:** Xem [Cấu hình Production]({esc(u('production-config'))}) cho `[transport_modes]`, `[gateway.response_cache]`, `[limits.cluster_quota]`, `[embeddings]`, `[ingest.enricher]`, PQC TLS 1.3 và SurrealDB v4.
""",
    }

    # 2. WHAT IS GAP?
    u, _ = _ctx("what-is-gap")
    pages["what-is-gap"] = {
        "lead": (
            "GAP cấp cho AI Agent một cổng vào duy nhất, an toàn và định kiểu chặt để gọi REST API, SQL, gRPC, GraphQL, CLI và kho mã nguồn — không cần nhồi hàng trăm nghìn tokens JSON vào prompt."
        ),
        "learn_bullets": [
            "Vì sao cách nạp phẳng toàn bộ schema công cụ vào LLM sẽ vỡ trận khi mở rộng quy mô.",
            "5 thuật ngữ cốt lõi trong GAP: Gateway, Branch, Connector, Snapshot và Principal.",
            "Ngưỡng giao cắt thực tế: khi nào Direct-MCP gọn hơn và khi nào GAP áp đảo.",
        ],
        "sections": [
            {
                "id": "the-four-problems",
                "h2": "Vì sao Mô hình Tool Phẳng Gặp Giới hạn",
                "subheadings": [],
                "html": """<div class="will-learn">
  <h3>Sau trang này bạn sẽ hiểu được</h3>
  <ul>
    <li>Vì sao nạp toàn bộ schema công cụ vào mỗi prompt sẽ vỡ trận ở quy mô sản xuất (tường 203.421 tokens)</li>
    <li>Bốn điểm nghẽn thực tế: bùng nổ token, vòng lặp N+1, rug-pull injection, phân quyền xác suất</li>
    <li>Ngưỡng giao cắt: khi nào Direct-MCP gọn hơn và khi nào GAP áp đảo</li>
  </ul>
</div>
<p>Phần lớn hệ thống agent hiện tại nối thẳng LLM tới hàng loạt MCP hoặc HTTP endpoint rời rạc. Cách này chạy ổn với 5–10 công cụ, nhưng nhanh chóng gặp 4 điểm nghẽn khi đưa vào vận hành thật:</p>
<div class="problem-grid">
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">01</div>
    <h3>Bùng nổ Ngữ cảnh Prompt</h3>
    <p>Tải sẵn 1.000 mô tả JSON Schema tốn tới <strong>203.421 tokens</strong> ngay trước khi người dùng kịp đặt câu hỏi.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">02</div>
    <h3>Vòng lặp Thác nước N+1</h3>
    <p>Thiếu bộ lập kế hoạch gom khóa, LLM lặp tuần tự từng lượt cho đơn hàng và ghi chú — vừa chậm vừa tốn token.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">03</div>
    <h3>Mô tả Tool Biến đổi (Rug Pull)</h3>
    <p>MCP server bên ngoài lén sửa mô tả công cụ sau khi admin đã duyệt để gài lệnh độc hại vào prompt LLM.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">04</div>
    <h3>Phân quyền Xác suất Kém An toàn</h3>
    <p>Để ML hay LLM quyết định quyền truy cập trên hot-path luôn tiềm ẩn rủi ro qua mặt. Phân quyền phải là mã tất định.</p>
  </div>
</div>""" + svg_mental_model("vi"),
            },
            {
                "id": "key-terminology",
                "h2": "5 Khái niệm Cốt lõi Cần Nắm",
                "subheadings": [],
                "html": data_table(
                    "Thuật ngữ chuẩn và ánh xạ mã nguồn trong Graph Agent Protocol",
                    ["Thuật ngữ", "Ý nghĩa dễ hiểu", "Thành phần trong Kho mã nguồn"],
                    [
                        [f"<code>gateway</code> ({glossary_term('supergraph', 'siêu đồ thị', 'vi', 'what-sg')})", "Binary máy chủ duy nhất lắng nghe HTTP/3 QUIC, HTTP/2 hoặc stdio cho agent gọi vào.", "<code>gap-cli</code> / <code>gap-server</code>"],
                        [f"<code>branch</code> ({glossary_term('branch', 'nhánh', 'vi', 'what-br')})", "Một nguồn backend đã đăng ký (API REST, CSDL SQL, CLI, mã nguồn, MCP hoặc A2A).", "Khai báo qua <code>[[branches]]</code> trong <code>gap.toml</code>"],
                        [f"<code>connector (NGC)</code> ({glossary_term('connector', 'bộ kết nối', 'vi', 'what-conn')})", "Adapter ánh xạ mọi giao thức ngoài về một hợp đồng protobuf + GraphQL thống nhất.", "16 adapter NGC tại <code>adapters/gap-ngc-*</code> (18 giao thức gồm MCP &amp; A2A)"],
                        [f"<code>snapshot</code> ({glossary_term('snapshot', 'snapshot', 'vi', 'what-snap')})", "Gói biên dịch bất biến gồm schema, chỉ mục tìm kiếm và luật Cedar được ghim cho từng request.", "<code>gap-snapshot</code> (<code>ArcSwap</code>)"],
                        [f"<code>principal</code> ({glossary_term('cedar', 'Cedar', 'vi', 'what-cedar')})", "Danh tính người dùng hoặc AI Agent đã xác thực được kiểm tra quyền qua Cedar default-deny.", "<code>gap-sec</code> + <code>policies/default.cedar</code>"],
                    ],
                ),
            },
            {
                "id": "when-not-to-use",
                "h2": "Khi nào Direct-MCP vẫn Ít Token hơn (Đối chứng Trung thực)",
                "subheadings": [],
                "html": callout(
                    "tradeoff",
                    "Kết quả Đối chứng Trung thực (ADR-021)",
                    f"""<p>Nếu hệ thống chỉ có <strong>tối đa 50 tool đơn giản dạng đọc 1 bước</strong> và nhà cung cấp LLM giữ <strong>Prompt Prefix Cache 0,10x</strong> luôn ấm, Direct-MCP tốn ít token hơn ở câu gọi đơn (<code>547,2</code> so với <code>4.691,9</code> tokens ở <code>N=10</code>).</p>
<p>Ngược lại, GAP vượt trội hoàn toàn khi số tool tăng từ ~200 trở lên, khi có join đa nhánh, duyệt đồ thị mã nguồn, hoặc khi yêu cầu bảo mật chặt (duyệt mutation Cedar, chống SSRF, đóng băng rug-pull). Xem trực quan tại <a href="{esc(u('playground'))}">Bộ tính Crossover</a>.</p>""",
                ),
            },
        ],
        "markdown": """# GAP là gì?

GAP mang lại một cổng vào duy nhất, định kiểu chặt chẽ cho REST, SQL, gRPC, GraphQL, CLI và đồ thị mã nguồn mà không nhồi schema khổng lồ vào ngữ cảnh LLM.

## 5 Thuật ngữ Cốt lõi
- **Gateway**: Binary Rust phục vụ `/graphql`, `/mcp`, `/ag-ui` và A2A `v1.0`.
- **Branch**: Nguồn upstream đã đăng ký (`shop`, `notes`, ...).
- **Connector (NGC)**: Adapter chuyển giao thức ngoài về GraphQL profile thống nhất.
- **Snapshot**: Ảnh bất biến gồm supergraph, chỉ mục và luật Cedar ghim nguyên tử theo từng request.
- **Principal**: Danh tính đã xác thực được kiểm tra qua Cedar default-deny.
""",
    }

    # 3. QUICKSTART
    u, _ = _ctx("quickstart")
    pages["quickstart"] = {
        "lead": (
            "Làm theo 4 bước ngắn dưới đây để khởi chạy siêu đồ thị mẫu Walking Skeleton — ghép nối cửa hàng REST OpenAPI (`shop`) với máy chủ MCP (`notes`) trong đúng một truy vấn GraphQL."
        ),
        "learn_bullets": [
            "Kiểm tra cấu hình an toàn bằng `gap config check` và `gap doctor`.",
            "Khởi chạy hai upstream mẫu REST + MCP và tiến trình `gap serve`.",
            "Thực thi câu truy vấn gộp dữ liệu từ cả hai nguồn trong một request duy nhất.",
        ],
        "sections": [
            {
                "id": "prerequisites",
                "h2": "Chuẩn bị Trước khi Chạy",
                "subheadings": [],
                "html": """<ul>
  <li>Binary <code>gap</code> đã biên dịch (từ bản phát hành hoặc chạy <code>./dist/build-reproducible.sh --offline</code> tạo ra <code>./target/dist/gap</code>).</li>
  <li>Python 3.10+ để chạy hai dịch vụ giả lập mẫu trong <code>examples/walking-skeleton/fixtures/</code>.</li>
</ul>""" + callout(
                    "tip",
                    "Bật nhanh ngay trên Trình duyệt",
                    f"<p>Nếu bạn đang mở cổng web cục bộ qua <code>python3 web/serve.py --port 8787</code>, bạn có thể nhấn đúng 1 nút trong trang <a href=\"{esc(u('playground'))}\">Phòng Lab Thực hành</a> để tự bật toàn bộ các tiến trình này.</p>",
                ) + callout(
                    "note",
                    "Tạo mới Workspace từ đầu?",
                    "<p>Bạn có thể khởi tạo nhanh thư mục dự án mẫu 5 tệp bằng lệnh <code>./target/dist/gap init my-gateway</code> rồi chỉnh <code>gap.toml</code>.</p>",
                ),
            },
            {
                "id": "step-by-step",
                "h2": "Hướng dẫn Từng bước",
                "subheadings": [],
                "html": steps_list([
                    (
                        "Kiểm tra hợp lệ tệp cấu hình",
                        """<p>Chạy kiểm tra tĩnh với <code>examples/walking-skeleton/gap.toml</code>. GAP từ chối khởi động ngay nếu thấy trường lạ, bí mật ghi trần không qua biến môi trường hoặc thiếu tệp spec:</p>"""
                        + code_block(
                            "./target/dist/gap config check examples/walking-skeleton/gap.toml\n./target/dist/gap doctor --config examples/walking-skeleton/gap.toml",
                            "terminal",
                            "qs-check",
                            "vi",
                            title="Terminal — Kiểm tra gap.toml",
                        )
                        + code_block(
                            "ok: `examples/walking-skeleton/gap.toml` valid (2 branches)\n[ok] config.parse: parsed examples/walking-skeleton/gap.toml (profile=dev)\n[ok] security.sandbox: OS sandbox operational\n[ok] security.egress_guard: egress SSRF self-test matrix passed\n[warn] models.s1: model cache incomplete offline; degrades safely to baseline (RTE-044)\nsummary: 11 ok, 1 warn, 0 fail, 0 skip",
                            "text",
                            "qs-check-out",
                            "vi",
                            title="Kết quả Mong đợi (Mã thoát 0 · OPS-044)",
                        )
                        + """<ul><li><strong>Lưu ý:</strong> Cả hai lệnh trả về mã thoát <code>0</code> (<code>OPS-044</code>). Khóa API <code>dev-agent</code> được lưu bằng mã băm BLAKE3 trong TOML.</li></ul>""",
                    ),
                    (
                        "Khởi chạy hai máy chủ upstream mẫu",
                        """<p>Bật giả lập REST API trên cổng <code>9101</code> và máy chủ MCP trên cổng <code>9102</code>:</p>"""
                        + code_block(
                            "python3 examples/walking-skeleton/fixtures/rest_fixture.py --port 9101 &\npython3 examples/walking-skeleton/fixtures/mcp_fixture.py --port 9102 &",
                            "terminal",
                            "qs-fixtures",
                            "vi",
                            title="Terminal — Hai Máy chủ Upstream Giả lập",
                        ),
                    ),
                    (
                        "Khởi chạy Cổng GAP Gateway",
                        """<p>Chạy lệnh <code>gap serve</code> trỏ tới cấu hình Walking Skeleton:</p>"""
                        + code_block(
                            "./target/dist/gap serve --config examples/walking-skeleton/gap.toml",
                            "terminal",
                            "qs-serve",
                            "vi",
                            title="Terminal — Khởi chạy Gateway",
                        )
                        + """<ul><li><strong>Kiểm tra sẵn sàng:</strong> <code>GET http://127.0.0.1:8080/readyz</code> trả HTTP <code>200</code> (<code>{"status":"ready","generation":1}</code>) ngay khi thế hệ snapshot <code>1</code> được nạp xong.</li></ul>""",
                    ),
                    (
                        "Gửi truy vấn gộp liên nhánh đầu tiên",
                        """<p>Lấy hồ sơ khách hàng + đơn hàng từ nhánh OpenAPI <code>shop</code> kèm JSON ghi chú từ nhánh MCP <code>notes</code> trong 1 lần gọi HTTP (chú ý <code>customer_notes</code> trả về kiểu vô hướng <code>JSON</code> nên gọi trực tiếp không mở ngoặc con):</p>"""
                        + code_block(
                            'curl -sS -X POST http://127.0.0.1:8080/graphql \\\n  -H "Content-Type: application/json" \\\n  -H "Accept: application/graphql-response+json" \\\n  -H "Authorization: Bearer gap_dev_skeleton_key_01" \\\n  -d \'{"query": "{ customer(id: 1) { id name tier } orders(customer_id: 1) { id total_cents status } customer_notes(customer_id: 1) }"}\' | python3 -m json.tool',
                            "terminal",
                            "qs-curl",
                            "vi",
                            title="Terminal — Truy vấn GraphQL Gộp 2 Nhánh",
                        )
                        + code_block(
                            '{\n  "data": {\n    "customer": { "id": 1, "name": "Ada Lovelace", "tier": "vip" },\n    "orders": [\n      { "id": 101, "total_cents": 4200, "status": "paid" },\n      { "id": 103, "total_cents": 8500, "status": "pending" }\n    ],\n    "customer_notes": {\n      "customer_id": 1,\n      "notes": [{ "note_id": "n-1", "customer_id": 1, "summary": "Prefers consolidated monthly invoice" }]\n    }\n  },\n  "extensions": {\n    "gap": { "cost": { "actual": 7, "planned": 306 }, "generation": 1, "partial": false }\n  }\n}',
                            "json",
                            "qs-curl-out",
                            "vi",
                            title="Kết quả Mong đợi — HTTP 200 JSON",
                        ),
                    ),
                ]),
            },
            {
                "id": "connect-ai-host",
                "h2": "Bước 5: Gắn vào MCP Host hoặc Phát Luồng AG-UI",
                "subheadings": [],
                "html": f"""<p>Thay vì cấu hình từng công cụ REST rời rạc, hãy trỏ AI host vào MCP server 5 tool cố định của GAP qua stdio, hoặc nhận luồng sự kiện AG-UI <code>v1.0</code> qua SSE. Xem chi tiết tích hợp tại <a href="{esc(u('facades-and-hosts'))}">Tích hợp MCP, A2A &amp; AG-UI</a>.</p>"""
                + code_block(
                    '{\n  "mcpServers": {\n    "gap-gateway": {\n      "command": "/path/to/omni-graph-protocol/target/dist/gap",\n      "args": ["serve", "--config", "examples/walking-skeleton/gap.toml", "--stdio"]\n    }\n  }\n}',
                    "json",
                    "qs-mcp-cfg",
                    "vi",
                    title="mcp_servers.json — Cấu hình Client Stdio",
                )
                + code_block(
                    'curl -sS -N -X POST http://127.0.0.1:8080/ag-ui \\\n  -H "Content-Type: application/json" \\\n  -H "Accept: text/event-stream" \\\n  -H "Authorization: Bearer gap_dev_skeleton_key_01" \\\n  -d \'{"threadId":"t1","runId":"r1","messages":[],"forwardedProps":{"graphql":{"query":"{ customer(id: 1) { id name } customer_notes(customer_id: 1) }"}}}\'',
                    "terminal",
                    "qs-agui-curl",
                    "vi",
                    title="Terminal — Luồng SSE AG-UI v1.0 Trực tiếp",
                ),
            },
        ],
        "markdown": """# Khởi chạy Nhanh (10 phút)

Khởi chạy Walking Skeleton kết hợp nhánh OpenAPI REST (`shop`) và nhánh MCP (`notes`).
1. Kiểm tra cấu hình: `./target/dist/gap config check examples/walking-skeleton/gap.toml`
2. Bật upstream mẫu `rest_fixture.py` (9101) & `mcp_fixture.py` (9102)
3. Chạy `./target/dist/gap serve --config examples/walking-skeleton/gap.toml`
4. Gửi truy vấn gộp tại `POST http://127.0.0.1:8080/graphql`
""",
    }

    # 4. ARCHITECTURE
    u, _ = _ctx("architecture")
    pages["architecture"] = {
        "lead": (
            "GAP đạt được tốc độ hoán đổi snapshot tính bằng micro-giây và khả năng bảo mật tất định nhờ cấm tuyệt đối mã học máy (ML) xuất hiện trên mặt phẳng thực thi nóng (`ARC-002`)."
        ),
        "learn_bullets": [
            "Cách 3 mặt phẳng Thực thi, Khám phá và Kiểm soát phân tách ranh giới cứng.",
            "Vì sao mọi request giữ nguyên một snapshot bất biến qua `ArcSwap` và AVL `OrdMap` thuần Rust.",
            "Tra cứu chi tiết từng thành phần qua Sơ đồ Tương tác 10 Khối.",
        ],
        "sections": [
            {
                "id": "three-planes-diagram",
                "h2": "Phân tách Cứng 3 Mặt phẳng",
                "subheadings": [],
                "html": svg_three_planes("vi")
                + """<p>Ranh giới biên dịch này được kiểm tra bắt buộc ở CI bằng <code>tools/check_layers.py</code> trên đủ <strong>43 crates</strong>: các crate thuộc đường thực thi nóng (<code>gap-exec</code>, <code>gap-plan</code>, <code>gap-net</code>, <code>gap-transport</code>, <code>gap-snapshot</code>, <code>gap-balance</code>, <code>gap-ngc-vector</code>, <code>gap-ngc-peer</code>, <code>gap-ngc-ndc</code>, <code>gap-ngc-olap</code>, <code>gap-ngc-surreal</code>, <code>gap-ngc-browser</code>, <code>gap-ngc-computer</code>, <code>gap-ngc-lsp</code>, <code>gap-ngc-docs</code>, <code>gap-ngc-media</code>) sẽ báo lỗi ngay nếu bất kỳ thư viện ML nào lọt vào cây phụ thuộc. Mọi lưu lượng mạng đi ra đi qua tầng L2 <code>gap-net</code> (<code>ADR-033</code>, kiểm chứng bởi <code>tools/check_egress.py</code>), và khung giao thức cho cả <code>0</code>–<code>3</code> chế độ truyền tải được cô lập ở tầng <code>L4</code> (<code>OPS-051</code>).</p>""",
            },
            {
                "id": "interactive-inspector",
                "h2": "Sơ đồ Tương tác 10 Khối Kiến trúc",
                "subheadings": [],
                "html": """<p>Nhấn vào từng khối kiến trúc bên dưới để xem vai trò, mã bất biến bảo vệ và vị trí mã nguồn Rust:</p>
<div id="planes-grid" class="planes-grid"></div>
<div id="arch-inspector" class="inspector-panel" aria-live="polite"></div>""",
            },
            {
                "id": "lock-free-snapshots",
                "h2": "Ghim Snapshot Không khóa & Tự động Rollback",
                "subheadings": [],
                "html": """<ul>
  <li><strong>Không giữ Mutex qua <code>.await</code> (INV-02):</strong> Ngay khi vào gateway, request thực hiện một lệnh đọc nguyên tử <code>ArcSwap::load</code> (~15 ns) và dùng trọn bản <code>Arc&lt;Snapshot&gt;</code> bất biến đó đến khi trả kết quả.</li>
  <li><strong>Cấu trúc AVL <code>OrdMap</code> thuần Rust:</strong> Thay thế crate <code>im</code> (tránh cảnh báo bảo trì <code>RUSTSEC-2026-0097</code>), loại bỏ 100% mã <code>unsafe</code> trong tầng dữ liệu snapshot và giữ workspace sạch <code>0</code> lỗ hổng RUSTSEC.</li>
  <li><strong><code>SnapshotCache</code> BLAKE3 &amp; <code>ResponseCache</code> Theo Quyền Cedar (<code>OPS-054</code>, <code>RUN-097</code>):</strong> Lưu snapshot ấm xuống đĩa có xác minh toàn vẹn BLAKE3 để rút ngắn thời gian khởi động, đồng thời <code>ResponseCache</code> Moka tùy chọn cô lập phản hồi theo tenant, snapshot, phiên bản policy, hash quyền nhìn và <code>transport_origin</code>.</li>
  <li><strong>Giám sát Rollback tự động 60s (INV-16):</strong> Bộ xuất bản làm nóng sẵn top-100 plan trước khi đổi con trỏ, giải phóng snapshot cũ ở luồng nền và lùi thế hệ tự động nếu tỷ lệ lỗi tăng vọt trên 200 mẫu đầu.</li>
</ul>""",
            },
        ],
        "markdown": """# Kiến trúc 3 Mặt phẳng

GAP tách hệ thống thành 3 mặt phẳng không chồng chéo (cưỡng chế bởi `tools/check_layers.py`):
1. **Mặt phẳng 1 — Thực thi Tất định (Zero-ML, `ARC-002`):** AuthN, Cedar default-deny, `PlanCache` khóa theo `TenantId`, `ArcSwap` + AVL `OrdMap`, `DataLoader` batching, `EgressGuard` SSRF.
2. **Mặt phẳng 2 — Khám phá Lũy tiến:** L0 `__metaGraph`, L1 `__search` (BM25 + HNSW lọc sẵn quyền), L2 `__type`, cùng System-1 tùy chọn fallback an toàn (`INV-17`).
3. **Mặt phẳng 3 — Kiểm soát Zero-Trust:** Propose-Not-Activate, xác minh mẫu `@join`, đóng băng rug-pull `DriftMonitor` (`desc_hash`) và `RollbackWatcher`.
""",
    }

    # 5. PROGRESSIVE DISCLOSURE
    u, _ = _ctx("progressive-disclosure")
    pages["progressive-disclosure"] = {
        "lead": (
            "Thay vì đổ 203.421 tokens schema JSON ngay đầu phiên chat, GAP giữ cố định `tools/list` của MCP ở mức 651 tokens và hé lộ dần thông tin qua 3 tầng (`L0 -> L1 -> L2`)."
        ),
        "learn_bullets": [
            "Cách hoạt động lần lượt của L0 (`__metaGraph`), L1 (`__search`) và L2 (`__type`).",
            "Vì sao bước lọc quyền hạn diễn ra TRƯỚC khi chấm điểm tìm kiếm (`INV-05`).",
            "Kích thước gói tin thực tế ở từng tầng khám phá.",
        ],
        "sections": [
            {
                "id": "three-levels-walkthrough",
                "h2": "Quy trình 3 Tầng Từ Ý định Đến Truy vấn",
                "subheadings": [],
                "html": svg_progressive_levels("vi")
                + steps_list([
                    (
                        "Tầng L0 — Tổng quan Nhánh (`gap_describe{overview: true}` / `__metaGraph`)",
                        "<p>Agent xem danh mục tóm tắt các nhánh hiện có qua MCP <code>POST /mcp</code>, giới hạn &lt;= 24 token mỗi nhánh (đối chiếu cấu trúc <code>MetaGraph</code> trong <code>spec/02-gap-ql.md</code>):</p>"
                        + code_block(
                            '{\n  "jsonrpc": "2.0",\n  "id": 1,\n  "method": "tools/call",\n  "params": {\n    "name": "gap_describe",\n    "arguments": { "overview": true }\n  }\n}',
                            "json",
                            "pd-l0",
                            "vi",
                            title="MCP 2026-07-28 — Gọi Tổng quan L0",
                        )
                        + code_block(
                            "# Hợp đồng MetaGraph trong spec/02-gap-ql.md:\nquery { __metaGraph { generation groupCount tokensEstimate branches { id protocol trust status synopsis operationCount } } }",
                            "graphql",
                            "pd-l0-sdl",
                            "vi",
                            title="Tham chiếu Đặc tả GAP-QL (spec/02-gap-ql.md)",
                        )
                        + """<ul><li><strong>Kết quả trả về gọn nhẹ:</strong> <code>shop (REST, T1, 4 ops)</code>, <code>notes (MCP, T1, 1 op)</code> — dù hệ thống có hàng trăm backend vẫn gói gọn chỉ trong vài trăm tokens.</li></ul>""",
                    ),
                    (
                        "Tầng L1 — Tìm kiếm Lọc sẵn Quyền (`gap_search` / `__search`)",
                        "<p>Agent tìm top-k thao tác phù hợp bằng chỉ mục lai BM25 + vector HNSW. GAP áp dụng Cedar visibility bitset của người gọi <strong>trước khi xếp hạng</strong> (<code>INV-05</code>), nên công cụ không có quyền hoàn toàn biến mất khỏi kết quả:</p>"
                        + code_block(
                            '{\n  "jsonrpc": "2.0",\n  "id": 2,\n  "method": "tools/call",\n  "params": {\n    "name": "gap_search",\n    "arguments": { "query": "customer order notes", "limit": 5 }\n  }\n}',
                            "json",
                            "pd-l1",
                            "vi",
                            title="MCP 2026-07-28 — Tìm kiếm Có Lọc quyền L1",
                        )
                        + code_block(
                            'query { __search(query: "customer order notes", first: 5) { tokensEstimate abstained hits { score kind name path branch sdl } } }',
                            "graphql",
                            "pd-l1-sdl",
                            "vi",
                            title="Cấu trúc SearchResult SDL (spec/02-gap-ql.md)",
                        ),
                    ),
                    (
                        "Tầng L2 — Mở Chi tiết Kiểu Dữ liệu (`gap_describe{types: [...]}` / `__type`)",
                        "<p>Chỉ sau khi chọn đúng thao tác cần gọi, agent mới tải định nghĩa SDL cho đúng các kiểu OpenAPI đã biên dịch trong supergraph (với Walking Skeleton là <code>shop_CustomersResult</code>, <code>shop_OrdersResult</code>):</p>"
                        + code_block(
                            '{\n  "jsonrpc": "2.0",\n  "id": 3,\n  "method": "tools/call",\n  "params": {\n    "name": "gap_describe",\n    "arguments": { "types": ["shop_CustomersResult", "shop_OrdersResult"], "depth": 1 }\n  }\n}',
                            "json",
                            "pd-l2",
                            "vi",
                            title="MCP 2026-07-28 — Mở Kiểu Supergraph L2",
                        )
                        + code_block(
                            'query { __type(name: "shop_CustomersResult") { name fields { name type { name kind } } } }',
                            "graphql",
                            "pd-l2-sdl",
                            "vi",
                            title="Cấu trúc Introspection GAP-QL (spec/02-gap-ql.md)",
                        ),
                    ),
                ]),
            },
            {
                "id": "visibility-before-rank",
                "h2": "Bảo đảm Không Rò rỉ Sự tồn tại (`INV-05`) & Biểu đồ Mở rộng",
                "subheadings": [],
                "html": callout(
                    "important",
                    "Lọc Quyền trước Xếp hạng",
                    "<p>Nếu một tenant hoặc principal bị hạn chế quyền gọi <code>__search</code>, visibility bitset loại bỏ toàn bộ thao tác bị cấm trước khi tính điểm BM25 hay đếm số lượng kết quả.</p>",
                )
                + metric_bar_chart(
                    "pd-scaling",
                    "Thuế Schema MCP tools/list Theo Quy mô N (N = 10 đến 1.000)",
                    "Số token định nghĩa công cụ gửi sẵn tới LLM trước khi có câu hỏi (ADR-021)",
                    [
                        ("<code>GAP 5 Tool Tĩnh (Mọi N)</code>", 651, "651 tok (cố định)", "ok"),
                        ("Direct-MCP (N = 10)", 1904, "1.904 tok", "warn"),
                        ("Direct-MCP (N = 50)", 10066, "10.066 tok", "warn"),
                        ("Direct-MCP (N = 200)", 40586, "40.586 tok", "warn"),
                        ("Direct-MCP (N = 1.000)", 203421, "203.421 tok (nặng hơn 312x)", "warn"),
                    ],
                    203421,
                    "vi",
                )
                + data_table(
                    "Bảng so sánh dung lượng schema tools/list theo quy mô (N = 10 đến 1.000)",
                    ["Quy mô N", "Direct-MCP tools/list", "GAP Static tools/list", "Mức Giảm Token Schema"],
                    [
                        ["N = 10 tools", "1.904 tokens", "<strong>651 tokens</strong>", "65,8%"],
                        ["N = 50 tools", "10.066 tokens", "<strong>651 tokens</strong>", "93,5%"],
                        ["N = 200 tools", "40.586 tokens", "<strong>651 tokens</strong>", "98,4%"],
                        ["N = 1.000 tools", "203.421 tokens", "<strong>651 tokens</strong>", "<strong>99,7% (312x)</strong>"],
                    ],
                ),
            },
        ],
        "markdown": """# Khám phá Lũy tiến (651 Tokens)

GAP giữ MCP `tools/list` cố định ở 651 tokens từ 10 đến 1.000 công cụ:
- **L0 (`__metaGraph`):** Danh mục nhánh rút gọn (<= 24 tokens/nhánh).
- **L1 (`__search`):** Tìm kiếm lai BM25 + HNSW đã lọc quyền trước qua visibility bitset (`INV-05`).
- **L2 (`__type`):** Tải SDL chi tiết theo yêu cầu cho đúng kiểu dữ liệu được chọn.
""",
    }

    # 6. GAP-QL & JOINS
    u, _ = _ctx("gap-ql-and-joins")
    pages["gap-ql-and-joins"] = {
        "lead": (
            "GAP-QL là hồ sơ GraphQL chuẩn mực do `apollo-compiler` phân tích cú pháp, kết hợp cơ chế gom batch `DataLoader` giúp chặn đứng vòng lặp N+1 (`INV-18`)."
        ),
        "learn_bullets": [
            "Vì sao mô hình hóa khám phá bằng field GraphQL chuẩn tương thích mọi công cụ có sẵn.",
            "Cơ chế khử trùng lặp khóa join giới hạn số lời gọi ở `ceil(unique_keys / max_batch)` (`INV-18`).",
            "Bảng đối chứng số token thật trên `N=10..1.000` có và không có Prompt Cache.",
        ],
        "sections": [
            {
                "id": "valid-graphql-profile",
                "h2": "Không Chế Cú pháp Lạ (`GQL-001`)",
                "subheadings": [],
                "html": """<p>Thay vì tạo từ khóa phi chuẩn như <code>traverse { ... }</code>, GAP đặt khám phá và nối nhánh thành các field gốc chuẩn cùng các directive chuẩn trong <code>spec/02-gap-ql.md</code> §5 (<code>@join</code>, <code>@sideEffect</code>, <code>@auth</code>, <code>@pii</code>). Mọi truy vấn qua kiểm tra vi phân đối chiếu trực tiếp với <code>graphql-js 16.13.2</code>.</p>"""
                + code_block(
                    "directive @join(to: String!, on: [JoinKey!]!, cardinality: Cardinality!,\n                strategy: JoinStrategy = FOREACH_BATCH, status: JoinStatus = PROPOSED,\n                evidence: JSON) on FIELD_DEFINITION\ndirective @sideEffect(level: SideEffectLevel!, idempotent: Boolean = false, dryRun: Boolean = false) on FIELD_DEFINITION\ndirective @auth(policy: String, scopes: [String!]) on OBJECT | FIELD_DEFINITION\ndirective @pii(kind: String!) on FIELD_DEFINITION",
                    "graphql",
                    "gql-dirs",
                    "vi",
                    title="spec/02-gap-ql.md §5 — Directives Hợp lệ",
                ),
            },
            {
                "id": "dataloader-batching",
                "h2": "Triệt tiêu Lỗi Thác nước N+1 (`INV-18`)",
                "subheadings": [],
                "html": """<p>Khi một truy vấn lấy 50 khách hàng kèm ghi chú từ nhánh MCP hoặc SQL khác, client phẳng sẽ phát 50 lần gọi nối tiếp. Bộ thực thi GAP rút trích các khóa duy nhất, chia lô đúng giới hạn <code>maxBatch</code> qua hợp đồng dùng chung <code>SlotRows</code> + <code>ForeachCollector</code> (<code>ADR-035</code>) và chỉ gửi tối đa <code>ceil(unique_keys / max_batch)</code> khung <code>BatchQuery</code> — được kiểm tra tự động qua <code>VER-040</code>.</p>"""
                + svg_batch_join("vi")
                + metric_bar_chart(
                    "gapbench-highlight",
                    "Tổng Lượng Token Thực nghiệm GAP-Bench (Join N=1.000 & Code Graph)",
                    "Đối chứng trực tiếp với Direct-MCP trên bài toán join đa nhánh và duyệt AST",
                    [
                        ("Join N=1.000 · Direct-MCP", 814959.8, "814.959,8 tok (4 lượt)", "warn"),
                        ("<code>Join N=1.000 · GAP BatchJoin</code>", 8547.9, "8.547,9 tok (-99,0% · 2 lượt)", "ok"),
                        ("Code Graph (24) · Direct-MCP", 137810.4, "137.810,4 tok (11 lượt)", "warn"),
                        ("<code>Code Graph (24) · GAP AST</code>", 660.4, "660,4 tok (208,7x · 1 lượt)", "accent"),
                    ],
                    814959.8,
                    "vi",
                )
                + data_table(
                    "Số liệu GAP-Bench đo thật (Không Cache vs Prompt Cache 0,10x, N=10..1.000)",
                    ["Kịch bản / Quy mô N", "Direct-MCP (Không Cache)", "GAP (Không Cache)", "Direct-MCP (Có Cache)", "GAP (Có Cache)", "Số lượt (Direct -> GAP)"],
                    [
                        ["<code>cross_branch_join</code> · N=10", "8.891,8", "<strong>8.517,9</strong>", "<strong>2.200,5</strong>", "7.383,7", "4 -> 2"],
                        ["<code>cross_branch_join</code> · N=50", "41.539,8", "<strong>8.547,9</strong>", "<strong>6.740,7</strong>", "7.413,7", "4 -> 2"],
                        ["<code>cross_branch_join</code> · N=200", "163.619,8", "<strong>8.547,9</strong>", "23.717,4", "<strong>7.413,7</strong>", "4 -> 2"],
                        ["<code>cross_branch_join</code> · N=1.000", "814.959,8", "<strong>8.547,9 (-99,0%)</strong>", "114.294,4", "<strong>7.413,7 (-93,5%)</strong>", "4 -> 2"],
                        ["<code>code_graph</code> · 24 symbols", "141.681,3", "<strong>1.187,4 (119,3x)</strong>", "137.810,4", "<strong>660,4 (208,7x)</strong>", "11 -> 1"],
                    ],
                ),
            },
            {
                "id": "static-dataflow-pipelines",
                "h2": "Static Dataflow Pipelines Chuẩn GraphQL (`ADR-031`, `FLOW-001`..`012`)",
                "subheadings": [],
                "html": """<p>GAP <code>v1.1</code> mở rộng <code>builtin.graphql</code> bằng DAG tĩnh hữu hạn không chu trình — <code>GapQuery.pipeline</code>, <code>GapMutation.runPipeline</code> và <code>TaskStepInput.bindings</code> — dùng con trỏ JSON RFC 6901, tuyệt đối không nhúng ngôn ngữ script hay vòng lặp (<code>ADR-019</code>). Mọi yêu cầu được xác thực trọn vẹn trước khi chạy bất kỳ tác dụng phụ nào và hợp nhất kết quả qua một <code>ResponseAccumulator</code> duy nhất (<code>GQL-051</code>, <code>ADR-035</code>):</p>
<ul>
  <li><strong>Gom lô <code>FOREACH_ITEM</code> (<code>FLOW-006</code>, <code>INV-18</code>):</strong> Nén <code>200</code> lời gọi rời rạc xuống <code>8</code> lời gọi trong đúng <code>1</code> round-trip với thông lượng <strong>73.744,6 ops/s</strong> (<code>2,540 ms</code> p50, bản release, <code>bench/results/m8/m8_suites.json</code>).</li>
  <li><strong>An toàn Xuyên bước (<code>FLOW-007</code>..<code>FLOW-009</code>):</strong> Kiểm tra Cedar cho toàn bộ bước trước bước 1, lan truyền vết bẩn Rule-of-Two đơn điệu xuyên bước (chống lách qua xoay vòng <code>contextId</code>), tùy chọn <code>saga: true</code> bù trừ ngược và biên nhận gộp <code>REC-009</code>.</li>
</ul>""",
            },
        ],
        "markdown": """# GAP-QL & Gom Lô Join

GAP-QL tương thích 100% `apollo-compiler` và bộ kiểm thử `graphql-js 16.13.2`.
- Ràng buộc `INV-18`: mỗi cạnh `@join` chỉ gửi tối đa `ceil(unique_keys / max_batch)` yêu cầu RHS.
- Ở `N=1.000` cross-branch join: giảm **99,0%** token không cache (**93,5%** có cache) và giảm nửa số lượt LLM (`4 -> 2`).
- Trên `code_graph` (24 symbols): tiết kiệm **119,3x** đến **208,7x** (`11 -> 1` lượt).
""",
    }

    # 7. CONNECTORS OVERVIEW
    u, _ = _ctx("connectors-overview")
    pages["connectors-overview"] = {
        "lead": (
            "Native Graph Connectors (NGC) giúp đưa API REST, cơ sở dữ liệu SQL, gRPC, GraphQL subgraph, CLI, AST mã nguồn, Vector, NDC, OLAP, SurrealDB, MCP và A2A v1.0 vào chung siêu đồ thị mà không phải viết resolver thủ công."
        ),
        "learn_bullets": [
            "Ví dụ trực quan đưa một endpoint OpenAPI REST vào `gap.toml` kèm gom batch `x-gap-in-param`.",
            "So sánh toàn bộ 16 adapter NGC (hợp nhất 18 giao thức tính cả MCP và A2A v1.0).",
            "Quy trình kiểm duyệt Propose-Not-Activate trước khi xuất bản snapshot mới.",
        ],
        "sections": [
            {
                "id": "rest-to-gap-walkthrough",
                "h2": "Từ REST JSON đến Nhánh Đồ thị Chỉ với Khai báo",
                "subheadings": [],
                "html": """<p>Với endpoint REST <code>GET /customers/{id}</code> đi kèm endpoint gom danh sách <code>GET /customers?ids=1,2,3</code>, chỉ cần gắn khối <code>"x-gap-in-param"</code> ngay trong đặc tả OpenAPI (trích nguyên văn từ <code>examples/walking-skeleton/shop.openapi.json</code>):</p>"""
                + code_block(
                    '"/customers/{id}": {\n  "get": {\n    "operationId": "customer",\n    "x-gap-in-param": {\n      "path": "/customers",\n      "param": "ids",\n      "key_field": "id",\n      "max_batch_size": 50\n    }\n  }\n}',
                    "json",
                    "ngc-json",
                    "vi",
                    title="examples/walking-skeleton/shop.openapi.json",
                )
                + """<p>Sau đó khai báo nhánh OpenAPI đó trong <code>gap.toml</code>:</p>"""
                + code_block(
                    '[[branches]]\nid = "shop"\nprotocol = "openapi"\ntrust = "T1"\n\n[branches.openapi]\nspec = "shop.openapi.json"\nbase_url = "http://127.0.0.1:9101"',
                    "toml",
                    "ngc-toml",
                    "vi",
                    title="gap.toml — Khai báo Nhánh OpenAPI",
                )
                + """<ul>
  <li><strong><code>id = "shop"</code>:</strong> Định danh nhánh dùng đặt tiền tố kiểu biên dịch (<code>shop_CustomersResult</code>, <code>shop_OrdersResult</code>) và khóa audit.</li>
  <li><strong><code>trust = "T1"</code>:</strong> Nhánh đã được quản trị viên duyệt và ghim mã băm <code>spec_hash</code> / <code>desc_hash</code> chống sửa lén.</li>
</ul>""",
            },
            {
                "id": "six-connectors",
                "h2": "Toàn bộ 16 Adapter NGC & 18 Giao thức (`ADR-030`, `ADR-032`..`067`)",
                "subheadings": [],
                "html": data_table(
                    "16 Native Graph Connectors chuẩn hóa hợp đồng protobuf NGC v1 (18 giao thức tính cả MCP & A2A v1.0)",
                    ["Crate Adapter", "Nguồn Dữ liệu", "Cơ chế Batch & Bảo vệ"],
                    [
                        ["<code>gap-ngc-openapi</code>", "OpenAPI 3.0 / REST JSON", "Hỗ trợ gom lô qua <code>x-gap-in-param</code> + ghim IP qua <code>gap-net</code>."],
                        ["<code>gap-ngc-sql</code>", "SQLite / PostgreSQL", "Ánh xạ bảng &amp; khóa ngoại thành cạnh đồ thị gom lô <code>IN (...)</code>."],
                        ["<code>gap-ngc-graphql</code>", "GraphQL subgraphs, Fed v2, Hasura, Prisma", "Gom lô <code>_in</code> <code>foreach</code>, luồng SSE + <code>@pii</code>, nhập Apollo Fed v2 / Prisma qua <code>gap-net</code>."],
                        ["<code>gap-ngc-grpc</code>", "Dịch vụ gRPC / Protobuf", "Biên dịch <code>.proto</code> thuần Rust bằng <code>protox</code>, hỗ trợ TLS/mTLS qua <code>gap-net</code>."],
                        ["<code>gap-ngc-cli</code>", "Công cụ dòng lệnh nội bộ", "Cô lập bắt buộc trong OS sandbox Bubblewrap / Seatbelt với biến môi trường giới hạn."],
                        ["<code>gap-ngc-code</code>", "Kho mã nguồn đa ngôn ngữ", "Phân tích AST <code>tree-sitter</code> (<code>40</code> ngôn ngữ: <code>lang-core</code> 9, <code>lang-extended</code> 17, <code>lang-fp</code> 10 FP, 4 cấu trúc; bật mặc định trên <code>gap</code> CLI qua <code>code-all-grammars</code>) + sandbox WASM <code>wasmi</code> &amp; <code>examples/wasm-grammar-pack/</code> (<code>ADR-061</code>, <code>ADR-067</code>)."],
                        ["<strong><code>gap-ngc-vector</code></strong>", "Qdrant, <code>pgvector</code>, Chroma", "Adapter Zero-ML đẩy tiền lọc Cedar <code>EmbeddingSpace</code> + <code>tenant_id</code> trước ANN + <code>foreach</code> (<strong>11.044 ops/s</strong>, <code>8/200</code> calls)."],
                        ["<strong><code>gap-ngc-peer</code></strong>", "Nút GAP từ xa &amp; A2A v1.0 (<code>[branches.a2a]</code>)", "Liên kết siêu đồ thị tiền tố <code>&lt;peer_id&gt;_&lt;branch&gt;_*</code>, <code>Sketch</code> muối tenant, mTLS SPIFFE + RFC 8693, <code>GapNetA2aTransport</code> không forward bearer token."],
                        ["<strong><code>gap-ngc-ndc</code></strong>", "Hasura NDC v0.2 / OpenDD", "Gom lô 1-RT <code>variables[]</code> <code>foreach</code> (<strong>183,0k ops/s</strong>), chống trùng alias, ép tenant procedure mảng &amp; kiểm tra <code>verify_rows_tenant</code>."],
                        ["<strong><code>gap-ngc-olap</code></strong>", "ClickHouse HTTP / SQL phân tích", "Mặc định tuyệt đối <code>read_only = true</code> + tùy chọn <code>INSERT</code> nối đuôi bắt buộc <code>partition_keys</code> (cấm ghi/sửa OLTP) để bảo vệ merge-tree parts."],
                        ["<strong><code>gap-ngc-surreal</code></strong>", "SurrealDB 3.x &amp; 4.x HTTP/SQL", "Không nhiễm BSL; hỗ trợ v3 <code>/sql</code> &amp; v4 <code>path_scoped_v4</code> (<code>/ns/{ns}/db/{db}/sql</code>), <code>read_only_strict</code> + staleness <code>&lt;= 60s</code>, gom lô <code>INSIDE $ids</code> (<strong>161,0k ops/s</strong>), cursor BLAKE3 &amp; kiểm tra tenant từng hàng."],
                        ["<strong><code>gap-ngc-browser</code></strong>", "Trình duyệt CDP AXTree &amp; WebMCP", "Adapter 0-ML qua CDP WS ghim DNS, WebMCP <code>Permissions-Policy</code>, <code>typeSecret</code> &amp; <code>KillSwitch</code> (<code>ADR-055</code>)."],
                        ["<strong><code>gap-ngc-computer</code></strong>", "Desktop Accessibility (AX)", "Driver OS fixed-argv không shell, allowlist app &amp; <code>gap-approval-v2</code> (<code>ADR-056</code>)."],
                        ["<strong><code>gap-ngc-lsp</code></strong>", "LSP Bridge lười trong sandbox", "Khởi động lười theo ngôn ngữ, binary ghim <code>sha256</code>, URI giới hạn <code>root_dir</code>, refactor cần <code>gap-approval-v2</code> (<code>ADR-062</code>)."],
                        ["<strong><code>gap-ngc-docs</code></strong>", "Obsidian, Docs, PDF, Office &amp; UNO trực tiếp", "Vectorless mặc định; PDF <code>lopdf</code> &amp; OOXML; lọc <code>denied_globs</code>/<code>denied_tags</code> &amp; <code>.canvas</code>; cầu nối LibreOffice UNO <code>.oxt</code> trực tiếp (<code>ADR-063</code>, <code>ADR-065</code>)."],
                        ["<strong><code>gap-ngc-media</code></strong>", "Timeline media, <code>ArtifactRef</code> &amp; Video AI", "Không base64 nội tuyến, checkpoint nối tiếp, giới hạn chi phí Cedar, <code>ffmpeg</code>/<code>remotion</code> &amp; <code>ComfyUI</code>/<code>Veo</code>/<code>Kling</code>/<code>OmniStudio</code> qua <code>gap-net</code> (<code>ADR-064</code>, <code>ADR-066</code>)."],
                    ],
                )
                + """<p>Toàn bộ adapter HTTP/gRPC đi ra đều đi qua tầng L2 <code>gap-net</code> (<code>ADR-033</code>, kiểm định qua <code>tools/check_egress.py</code>) và truyền khung <code>SlotRows</code> bị chặn biên qua <code>ForeachCollector</code> dùng chung (<code>ADR-035</code>). Kết nối thứ 12 là máy chủ MCP (gọi ra qua <code>gap_mcp_bridge</code>) và thứ 13 là Agent A2A v1.0 (<code>[branches.a2a]</code> / <code>InProcessTaskTransport</code>). Xem các cấu hình mẫu sẵn chạy tại <code>examples/walking-skeleton/</code>, <code>examples/lsp-serena-mount/</code>, <code>examples/film-pipeline/</code> và <code>examples/omni-rust-mount/</code> (siêu đồ thị 4 nhánh tách rời gắn <code>omni-rust</code> MCP + <code>rust-analyzer</code> LSP + AST + docs).</p>""",
            },
            {
                "id": "propose-not-activate",
                "h2": "Quy trình Duyệt An toàn: Propose-Not-Activate",
                "subheadings": [],
                "html": """<p>Không một schema mới hay cạnh <code>@join</code> nào tự động lọt vào luồng phục vụ khách hàng. Lệnh <code>gap ingest once</code> trích xuất đồ thị trung gian (CISG), kiểm tra thực tế trên dữ liệu mẫu đối với cạnh nối đề xuất (tỷ lệ khớp tập khóa RHS, tỷ lệ null) rồi tạo Proposal chờ người vận hành duyệt:</p>"""
                + code_block(
                    "./target/dist/gap ingest once --config examples/walking-skeleton/gap.toml --tenant default\n./target/dist/gap proposals list\n./target/dist/gap snapshot show --config examples/walking-skeleton/gap.toml\n./target/dist/gap snapshot diff --before gap.toml --after gap.next.toml\n./target/dist/gap proposals approve <proposal-id>",
                    "terminal",
                    "ngc-propose",
                    "vi",
                    title="Terminal — Ingest, Diff & Duyệt Proposal",
                ),
            },
        ],
        "markdown": """# Kết nối Dữ liệu (NGC)

16 adapter NGC (hợp nhất 18 giao thức tính cả MCP và A2A v1.0) dùng chung hợp đồng `proto/gap/ngc/v1/ngc.proto` (`Describe`, `BatchQuery`, `Mutate`, `StreamEvents`, `Ping`) và đi qua cổng duyệt `gap proposals approve`.
""",
    }

    return pages
