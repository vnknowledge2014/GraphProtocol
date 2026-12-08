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
from .render import callout, code_block, data_table, esc, metric_bar_chart, steps_list


def _ctx(slug: str):
    u = lambda target: link_to_page(slug, target, "vi")
    a = lambda asset: link_to_asset(slug, "vi", asset)
    return u, a


def build_vi_part1() -> dict[str, dict]:
    pages: dict[str, dict] = {}

    # 1. HOME
    u, a = _ctx("home")
    pages["home"] = {
        "lead": (
            "Graph Agent Protocol (GAP v1.2.6) là cổng gateway GraphQL định kiểu chặt chẽ kèm tầng quản trị zero-trust viết bằng Rust (38 crates phân tầng). "
            "Hợp nhất 13 giao thức backend — OpenAPI REST, SQL, GraphQL/Fed v2/Prisma/Hasura, gRPC, CLI, đồ thị AST, kho Vector, siêu đồ thị GAP liên kết, Hasura NDC v0.2, kho OLAP có chốt chặn, SurrealDB 3.x & 4.x sạch BSL, MCP và A2A v1.0 (`[branches.a2a]`) — kèm feature mô-đun hóa `embed-minimal` & `EmbeddedGateway` v2 đăng ký nhánh động không khóa (`FED-014`), hook A2A hai chế độ `with_a2a_text_agent` (`CMP-029`, `ADR-047`), SDK TypeScript WebCrypto sạch `node:*` & Python đồng bộ, nguyên thủy System-1 không sinh token `Query.gap.decide` (`GQL-025`, `RTE-050`), kiến trúc `[embeddings]` đa nhà cung cấp Local & Cloud (`ADR-045`), mật mã hậu lượng tử thuần Rust (X25519MLKEM768 + ML-DSA-65/87, cấm RSA < 4096-bit), phòng vệ chống vét schema (`ADR-043`), cây gộp hợp lưu kiểu Bend (`ADR-044`) và `[ingest.enricher]` Local + Cloud (`ADR-042`)."
        ),
        "learn_bullets": [
            "Kết nối hàng trăm công cụ mà không làm phình ngữ cảnh LLM (chỉ 651 tokens thay vì 203.421 tokens).",
            "Dập tắt lỗi vòng lặp N+1 qua gom lô DataLoader (INV-18), static pipeline (`ADR-031`), cây gộp nhị phân hợp lưu kiểu Bend (`FLOW-013`) và snapshot bất biến ArcSwap.",
            "Cưỡng chế bảo mật mặc định từ chối Cedar, biên nhận W3C VC v2.0 (`ADR-029`), chống vét lược đồ (`GQL-063`/`GQL-064`), tầng mạng `gap-net` SPIFFE/SSRF (`ADR-033`) và `Arc<Redactor>` (`ADR-034`).",
        ],
        "sections": [
            {
                "id": "get-started-paths",
                "h2": "Tổng quan & Chọn Lộ trình Học",
                "subheadings": [],
                "html": f"""<div class="hero-split">
  <div class="hero-manifesto">
    <div class="hero-manifesto-copy">
      <span class="hero-eyebrow">GAP v1.2.6 · RUST REFERENCE GATEWAY</span>
      <h3>Một siêu đồ thị định kiểu chặt. Không ML trên đường thực thi.</h3>
      <p>Thay thế khối mô tả 200k+ token bằng khám phá lũy tiến 651 tokens, embedding đa nhà cung cấp Local/Cloud, gộp lô cây nhị phân hợp lưu, HTTP/3 QUIC hậu lượng tử và phân quyền tất định Cedar.</p>
    </div>
    <div class="hero-telemetry">
      <div class="hero-metric"><span class="stat-num">651</span><span class="stat-label">tokens cố định vs 203.421</span></div>
      <div class="hero-metric"><span class="stat-num">99%</span><span class="stat-label">tiết kiệm ở N=1.000</span></div>
      <div class="hero-metric"><span class="stat-num">5.013</span><span class="stat-label">req/s HTTP/3 QUIC</span></div>
      <div class="hero-metric"><span class="stat-num">0</span><span class="stat-label">vi phạm egress CI</span></div>
    </div>
  </div>
  <div class="hero-console" aria-label="Xem nhanh lệnh CLI kiểm tra GAP">
    <div class="hero-console-bar">
      <span>gap-cli v1.2.6 · offline-ready</span>
      <span>prod · X25519MLKEM768</span>
    </div>
    <pre><code>$ gap init my-gw &amp;&amp; cd my-gw
$ gap doctor --config gap.toml
[ok] gateway.anti_recon (GQL-063/064)
[ok] embeddings.provider (ADR-045 · INV-17)
[ok] pqc_tls_mode = hybrid_preferred
[ok] 13 giao thức · A2A &amp; S1 decide</code></pre>
    <div class="hero-console-foot">
      <span><strong>651</strong> MCP tokens</span>
      <span><strong>38</strong> crates</span>
      <span><strong>0</strong> RUSTSEC</span>
    </div>
  </div>
</div>
<p>Chọn điểm khởi đầu phù hợp với nhu cầu. Mỗi lộ trình tập trung lý thuyết trước, thực hành sau với lệnh chạy được ngay từ kho mã nguồn.</p>
<div class="bento-grid">
  <a class="track-card bento-card bento-span-8 track-card--beginner" href="{esc(u('learn-graphql-and-gap'))}">
    <span class="track-badge track-badge--beginner">Người mới · 8 phút</span>
    <h3>Học GraphQL &amp; GAP Cơ bản</h3>
    <p>Trực giác từ gốc: ẩn dụ Supergraph, Kiểu &amp; Scalar, quy tắc <code>!</code> và Bộ dựng Truy vấn tương tác 1:1.</p>
  </a>
  <a class="track-card bento-card bento-span-4 track-card--expert" href="{esc(u('install-and-rust-sdk'))}#universal-embeddings">
    <span class="track-badge track-badge--expert">v1.2.6 · M15 Embed Mesh &amp; SDK</span>
    <h3>Embeddings, Query.gap.decide &amp; SDK Nhúng</h3>
    <p>5 dialect embedding (fallback BM25 <code>INV-17</code>), <code>Query.gap.decide</code> 0 output token, <code>[branches.a2a]</code> &amp; <code>EmbeddedGatewayBuilder</code>.</p>
  </a>
  <a class="track-card bento-card bento-span-6 track-card--intermediate" href="{esc(u('academy-hub'))}">
    <span class="track-badge track-badge--intermediate">Trung cấp · 4 Khóa học</span>
    <h3>Học viện GAP (16 Bài thực chiến)</h3>
    <p>Siêu đồ thị đầu tiên, MCP/AG-UI, Gom lô REST/SQL N+1 và Bảo mật Zero-Trust Enterprise.</p>
  </a>
  <a class="track-card bento-card bento-span-6 track-card--expert" href="{esc(u('architecture'))}">
    <span class="track-badge track-badge--expert">Chuyên sâu · Kiến trúc</span>
    <h3>Kiến trúc, Tree-Fold &amp; Đặc tả</h3>
    <p>Ba mặt phẳng nội bộ, cây gộp hợp lưu <code>FLOW-013</code>, ArcSwap snapshot, HTTP/3 QUIC và 20 bất biến.</p>
  </a>
</div>
<p style="margin-top:0.5rem;">Đã nắm cơ bản? Nhảy thẳng vào <a href="{esc(u('quickstart'))}">Khởi chạy Nhanh 10 phút</a> hoặc <a href="{esc(u('playground'))}">Phòng Lab &amp; Bộ tính Crossover</a>.</p>""",
            },
            {
                "id": "token-calculator",
                "h2": "Bộ tính Token Tương tác (N = 10..1.000)",
                "subheadings": [],
                "html": """<p>Kéo thanh trượt quy mô từ <code>N=10</code> đến <code>N=1.000</code> công cụ để so sánh lượng token cố định của GAP với mức phình tuyến tính của Direct-MCP dựa trên số liệu đo <code>ADR-021</code> <code>GAPBench</code>.</p>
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
    <div class="chip-group tok-presets" role="group" aria-label="Các mốc đo thực tế ADR-021">
      <span class="tok-presets-lbl">Mốc đo ADR-021:</span>
      <button type="button" class="chip home-tok-preset" data-n="10" aria-pressed="false">N = 10</button>
      <button type="button" class="chip home-tok-preset" data-n="50" aria-pressed="false">N = 50</button>
      <button type="button" class="chip home-tok-preset" data-n="200" aria-pressed="false">N = 200</button>
      <button type="button" class="chip home-tok-preset" data-n="1000" aria-pressed="true">N = 1.000</button>
    </div>
  </div>
  <div class="home-calc-grid">
    <div id="home-tok-output" class="home-tok-output" aria-live="polite">
      <div class="tok-meta-row">
        <span class="pill tok-anchor-pill">Mốc đo thực ADR-021</span>
        <span class="tok-suite-note">Join liên nhánh (customer + orders + notes): GAP gom lô @join DataLoader (2 lượt thay vì 4).</span>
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
      <figcaption class="diagram-caption">Đường cong nội suy tuyến tính giữa 4 mốc đo ADR-021 (N = 10, 50, 200, 1.000).</figcaption>
    </figure>
  </div>
</div>""",
            },
            {
                "id": "execution-dataflow",
                "h2": "Luồng Thực thi Hot-Path Zero-ML",
                "subheadings": [],
                "html": """<p>Mỗi request đi qua đúng 4 giai đoạn tất định trên Mặt phẳng 1: <strong>Yêu cầu</strong> ghim snapshot qua <code>ArcSwap</code>, <strong>Duyệt Cedar</strong> (<code>&lt; 0,1 ms</code>, <code>INV-04</code>), <strong>Thực thi Nhánh</strong> với <code>BatchJoin</code> và <code>EgressGuard</code>, và <strong>Phản hồi</strong> JSON 1:1 kèm chuỗi băm <code>BLAKE3</code>. Tuyệt đối không có ML trên hot path (<code>ARC-002</code> / <code>INV-03</code>).</p>
<div class="df-toolbar">
  <button type="button" id="home-dataflow-toggle" class="btn btn-sm" data-pause="Tạm dừng chuyển động" data-play="Phát chuyển động">Tạm dừng chuyển động</button>
</div>"""
                + svg_execution_dataflow("vi")
                + """<div class="df-legend" aria-label="Tóm tắt 4 giai đoạn thực thi">
  <span class="pill">1. Yêu cầu (ArcSwap ~15 ns)</span>
  <span class="pill df-pill-ok">2. Duyệt Cedar (Zero-ML · &lt;0,1 ms)</span>
  <span class="pill">3. Thực thi Nhánh (BatchJoin + SSRF Guard)</span>
  <span class="pill df-pill-ok">4. Phản hồi (JSON 1:1 + BLAKE3)</span>
</div>""",
            },
            {
                "id": "progressive-query-runner",
                "h2": "Thử Truy vấn Lũy tiến Trực tiếp (L0 → L1 → L2 → L3)",
                "subheadings": [],
                "html": """<p>Đi từng bước qua quy trình khám phá lũy tiến của GAP ngay trên trình duyệt bằng dữ liệu mẫu Walking Skeleton (100% phía client, không gọi máy chủ).</p>
<div id="home-l-runner" class="l-runner">
  <div class="l-runner-bar">
    <div id="home-l-tablist" class="tablist" role="tablist" aria-label="Các bước khám phá lũy tiến từ L0 đến L3">
      <button type="button" role="tab" id="home-l-tab-0" data-step="0" aria-selected="true">L0: __metaGraph</button>
      <button type="button" role="tab" id="home-l-tab-1" data-step="1" aria-selected="false" tabindex="-1">L1: __search</button>
      <button type="button" role="tab" id="home-l-tab-2" data-step="2" aria-selected="false" tabindex="-1">L2: __type</button>
      <button type="button" role="tab" id="home-l-tab-3" data-step="3" aria-selected="false" tabindex="-1">L3: Thực thi</button>
    </div>
    <div class="l-runner-actions">
      <button type="button" id="home-l-prev" class="btn btn-sm" disabled>Bước trước</button>
      <button type="button" id="home-l-next" class="btn btn-sm btn-primary">Bước tiếp theo</button>
      <button type="button" id="home-l-reset" class="btn btn-sm">Đặt lại</button>
    </div>
  </div>
  <div id="home-l-panel" class="tabpanel-card l-runner-panel" role="tabpanel" aria-labelledby="home-l-tab-0" tabindex="0">
    <div class="l-panel-head">
      <h3 id="home-l-title">Tầng L0 — Danh mục Nhánh Rút gọn (gap_describe { overview: true })</h3>
      <div class="l-panel-pills">
        <span id="home-l-endpoint" class="pill">POST /mcp</span>
        <span id="home-l-tokens" class="pill l-tok-pill">~58 tokens (2 nhánh, &lt;= 24 tok/nhánh)</span>
      </div>
    </div>
    <p id="home-l-meta" class="l-meta" aria-live="polite">Bước 1 / 4 · GQL-022 · tools/list cố định 651 tokens</p>
    <p id="home-l-summary" class="l-summary">Bắt đầu bằng danh mục tóm tắt các nhánh đã đăng ký mà không tải toàn bộ JSON Schema. Mỗi nhánh chỉ tốn &lt;= 24 tokens.</p>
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
                "h2": "4 Vấn đề GAP Giải quyết",
                "subheadings": [],
                "html": f"""<div class="problem-grid">
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">01</div>
    <h3>Bùng nổ Ngữ cảnh Prompt</h3>
    <p>1.000 tools JSON = <strong>203.421 tokens</strong> trước khi người dùng kịp đặt câu hỏi. GAP giữ cố định ở <strong>651 tokens</strong>.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">02</div>
    <h3>Vòng lặp N+1 Thác nước</h3>
    <p>Không có bộ lập kế hoạch gom khóa, agent lặp từng hàng: lấy khách → lặp đơn hàng → lấy ghi chú. Lãng phí latency và tokens.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">03</div>
    <h3>Mô tả Tool Biến đổi (Rug Pull)</h3>
    <p>MCP server bên ngoài sửa mô tả sau khi admin duyệt để gài lệnh độc hại. Client phẳng chuyển thẳng cho LLM.</p>
  </div>
  <div class="problem-card">
    <div class="prob-icon" aria-hidden="true">04</div>
    <h3>Phân quyền Xác suất Kém An toàn</h3>
    <p>Neural classifier trên đường phân quyền luôn tiềm ẩn rủi ro qua mặt. Phân quyền bắt buộc phải là mã tất định.</p>
  </div>
</div>
<h3 style="margin:2rem 0 1rem;font-size:1.1rem;">Các Trụ cột Kỹ thuật Cốt lõi</h3>
<div class="pillar-grid">
  <a class="pillar-card" href="{esc(u('architecture'))}">
    <h3>Kiến trúc 3 Mặt phẳng</h3>
    <p>Đường thực thi nóng không ML (<code>15 ns</code> ghim <code>ArcSwap</code>, AVL <code>OrdMap</code> tự chủ) tách bạch hoàn toàn khỏi khám phá và kiểm soát.</p>
  </a>
  <a class="pillar-card" href="{esc(u('progressive-disclosure'))}">
    <h3>Khám phá Lũy tiến (651 Tokens)</h3>
    <p>Thay thế việc tải tuyến tính <code>203.421</code> token bằng đúng 5 MCP tool tĩnh qua 3 tầng (<code>L0 -&gt; L1 -&gt; L2</code>).</p>
  </a>
  <a class="pillar-card" href="{esc(u('connectors-overview'))}">
    <h3>11 Native Graph Connectors (12 Giao thức)</h3>
    <p>OpenAPI, SQL, GraphQL (Relay/Fed v2/Prisma/Hasura), gRPC, CLI sandbox, Code AST, Vector, Peer, <strong>NDC v0.2</strong>, <strong>OLAP</strong> (chủ yếu chỉ đọc) và <strong>SurrealDB 3.x &amp; 4.x</strong> qua <code>gap-net</code>.</p>
  </a>
  <a class="pillar-card" href="{esc(u('facades-and-hosts'))}">
    <h3>Facade MCP, A2A, AG-UI &amp; Agent Skill</h3>
    <p>Phục vụ đồng thời MCP <code>2026-07-28</code>, tác vụ A2A <code>v1.0</code>, static pipeline (<code>GapQuery.pipeline</code>), live SSE, AG-UI <code>v1.0</code> cùng <strong>Skill <code>agentskills.io</code> &amp; Rust SDK</strong>.</p>
  </a>
  <a class="pillar-card" href="{esc(u('zero-trust'))}">
    <h3>Zero-Trust, Hậu lượng tử PQC &amp; Cứng hóa</h3>
    <p><code>X25519MLKEM768</code> TLS/QUIC + chữ ký lai <code>ML-DSA-65/87</code> thuần Rust, cấm RSA-2048, luật Cedar, tầng mạng <code>gap-net</code> SPIFFE/SSRF và <code>Arc&lt;Redactor&gt;</code>.</p>
  </a>
  <a class="pillar-card" href="{esc(u('routers-and-http3'))}">
    <h3>HTTP/3 QUIC &amp; Định tuyến System-1</h3>
    <p>5.013 req/s HTTP/3 QUIC (<code>2,36 ms</code> p95, tắt <code>0-RTT</code>) cùng bộ định tuyến nền <code>95,24%</code> và fallback <code>INV-17</code>.</p>
  </a>
</div>""",
            },
            {
                "id": "gap-v11-m8",
                "h2": "Điểm Mới ở GAP v1.2.6 (M15), v1.2.5 (M14), v1.2.4 (M13), v1.2.3 (M12), v1.2.2 (M11), v1.2.1 (M10), v1.2a (M9) & v1.1 (M8)",
                "subheadings": [],
                "html": f"""<p><strong>GAP v1.2.6 (Cột mốc M15, <code>ADR-047</code>, <code>FED-014</code>, <code>CMP-029</code>)</strong> bổ sung feature Cargo mô-đun hóa (<code>embed-minimal</code>, <code>http3</code>, <code>s1</code>, 11 crate <code>adapter-*</code>, đồng bộ <code>rusqlite 0.43.0</code> giữ nguyên <code>rustls 0.23.46</code>), nâng cấp <a href="{esc(u('install-and-rust-sdk'))}#embed-mesh-v2"><code>EmbeddedGateway</code> v2</a> với truyền tải <code>InProcess</code> / <code>InProcessTaskTransport</code> không spawn tiến trình, <code>ConnectorRegistryHandle</code> không khóa (<code>ArcSwap</code>), <code>routes_explicit()</code> / <code>into_routes_explicit()</code> nhường <code>.fallback(...)</code> cho host SPA, gọi trực tiếp <code>execute()</code> / <code>decide()</code>, đăng ký/gỡ nhánh nóng <code>register_branch()</code> / <code>unregister_branch()</code> kèm rollback, và hook <code>with_a2a_text_agent()</code> (gắn <code>INV-20</code> trace và lưu qua <code>record_task</code> trong khi giữ <code>{{ gapql }}</code> trên <code>TaskEngine</code>); loại bỏ hoàn toàn import <code>node:*</code> / <code>process.*</code> khỏi <code>sdks/typescript/src/</code> bằng SHA-256 FIPS 180-4 thuần JS + WebCrypto <code>computePersistedSha256Async</code> cùng API <code>decide</code> &amp; A2A v1.0 trên TS/Python SDK, và đóng gọn toàn bộ <code>5</code> mục <code>LOW</code> tại <code>docs/known-issues.md</code>.</p>
<p><strong>GAP v1.2.5 (Cột mốc M14, <code>ADR-046</code>, <code>FED-002</code>, <code>FED-013</code>, <code>CMP-024</code>, <code>GQL-025</code>, <code>RTE-050</code>)</strong> hoàn thiện nối dây sản xuất <strong>A2A v1.0</strong> thành giao thức hợp nhất thứ 13 (<code>[branches.a2a]</code>, tương thích alias JSON-RPC v0.2/v0.3, <code>GapNetA2aTransport</code> không forward bearer client <code>INV-15</code>, <code>ServerA2aTaskBackend</code> &amp; <code>ConnectorDelegatedStepClient</code> trên <code>TaskEngine</code>, biên dịch <code>OpKind::Task</code> và <code>POST /gap/ngc/v1/{{rpc}}</code>), bổ sung nguyên thủy System-1 <code>Query.gap.decide</code> không sinh token (<code>CHOICE</code>/<code>SCORE</code>/<code>NOUL</code>, <code>outputTokens == 0</code>, giữ nguyên <code>tools/list</code> MCP), và phát hành SDK Rust <a href="{esc(u('install-and-rust-sdk'))}"><code>gap_server::embed::EmbeddedGatewayBuilder</code></a> mặc định fail-closed <code>403</code> kèm kiểm chứng loopback Master↔Child E2E.</p>
<p><strong>GAP v1.2.4 (Cột mốc M13, <code>ADR-045</code>, <code>RTE-007</code>..<code>RTE-009</code>, <code>ING-039</code>)</strong> bổ sung kiến trúc <a href="{esc(u('install-and-rust-sdk'))}#universal-embeddings"><code>[embeddings]</code></a> toàn diện Local &amp; Cloud qua <strong>5 dialect chuẩn</strong> (<code>in_process</code> SafeTensors thuần Rust + <code>tokenizer.json</code> &amp; <code>bge-small-en-v1.5</code> tất định, <code>openai_compatible</code>, <code>ollama</code> bản địa <code>/api/embed</code>, <code>gemini</code> bản địa <code>:batchEmbedContents</code>, <code>cohere</code> bản địa <code>/v2/embed</code>) kèm 26+ preset có sẵn, cấu hình mô hình tùy biến bất kỳ, cắt chiều Matryoshka <code>truncate_dimensions</code>, ghim định danh chuẩn <code>&lt;model_id&gt;@&lt;effective_dim&gt;</code> vào <code>gap-snapshot</code> không ML, khóa riêng tư mặc định <code>allow_cloud_embeddings = false</code> + PQC TLS 1.3 qua <code>gap-net</code>, <code>CachedResilientEmbedder</code> + hạ cấp BM25 <code>INV-17</code>, kiểm tra <code>embeddings.provider</code> trong <code>gap doctor</code> và <strong>0 crate ngoài mới</strong> trong <code>Cargo.lock</code>.</p>
<p><strong>GAP v1.2.3 (Cột mốc M12, <code>ADR-043</code> &amp; <code>ADR-044</code>)</strong> cập nhật đồng bộ toàn bộ thư viện Dependabot/offline vendor (<code>rusqlite 0.41.1</code>, <code>tonic 0.14.9</code>, <code>prost 0.14.6</code>, <code>uuid 1.29.3</code>, <code>0</code> RUSTSEC), ghim SHA toàn bộ workflow CI (<code>SEC-114</code>), bổ sung phòng vệ chống vét lược đồ GraphQL / Caido MCP (<code>GQL-063</code> tắt gợi ý <em>Did-you-mean</em> ở <code>prod</code>, <code>GQL-064</code> chặn array batch &amp; khóa tùy chọn <code>__schema</code>/<code>__type</code>, kiểm tra qua <code>gap doctor</code>), triển khai bộ gộp cây nhị phân hợp lưu không khóa kiểu Bend trong <code>gap-exec</code> (<code>FLOW-013</code>, <code>INV-02</code>) và tái thiết kế cổng web song ngữ theo chuẩn <a href="{esc(a('DESIGN.md'))}"><code>DESIGN.md</code></a>.</p>
<p><strong>GAP v1.2.2 (Cột mốc M11, <code>ADR-042</code>, <code>ING-036</code>..<code>ING-038</code>)</strong> bổ sung bộ làm giàu schema mặt phẳng điều khiển Local + Cloud qua <a href="{esc(u('install-and-rust-sdk'))}#control-plane-llm-enricher"><code>[ingest.enricher]</code></a> (<code>openai_compatible</code> cho Ollama, vLLM/<code>llama.cpp</code> nội bộ, OpenAI/OpenRouter, Azure OpenAI, AWS Bedrock qua LiteLLM, và <code>anthropic</code> <code>/v1/messages</code> ép schema JSON qua <code>tool_choice</code>) mà không thêm crate nào vào <code>Cargo.lock</code>, phân loại cục bộ ghim DNS qua <code>gap-net</code>, TLS 1.3 hậu lượng tử <code>X25519MLKEM768</code>, lọc bí mật vô điều kiện qua <code>Redactor</code> và giữ <code>gap-s1</code> cùng đường thực thi nóng 100% tất định (<code>ARC-002</code>).</p>
<p><strong>GAP v1.2.1 (Cột mốc M10, <code>ADR-040</code> &amp; <code>ADR-041</code>)</strong> nâng cấp toàn bộ tầng mật mã lên chuẩn hậu lượng tử thuần Rust (FIPS 203 <code>X25519MLKEM768</code> + FIPS 204 <code>ML-DSA-65/87</code>, cấm tuyệt đối <code>RSA-2048</code> với 0 <code>aws-lc-rs</code>), bổ sung SurrealDB <code>v4.0+</code> (<code>path_scoped_v4</code> &amp; giới hạn freshness chỉ đọc), phát hành Agent Skill chuẩn <a href="https://agentskills.io" target="_blank" rel="noopener noreferrer"><code>agentskills.io</code></a> (<code>skills/gap-protocol/</code>), và mở rộng cổng tài liệu lên <strong>42 trang song ngữ</strong> kèm hướng dẫn cài CLI / Rust Cargo SDK — kế thừa trọn vẹn M8 (<code>ADR-029..032</code>), cứng hóa (<code>ADR-033..036</code>) và M9 (<code>ADR-037..040</code>):</p>"""
                + data_table(
                    "Số liệu Đo Thực tế GAP v1.1 (M8) & v1.2a (M9) bản Release (bench/results/m8/ & m9/)",
                    ["Bộ Năng lực", "Đặc tả & ADR", "Độ trễ p50 (N=200 trừ khi ghi rõ)", "Thông lượng", "Gom lô / Cổng"],
                    [
                        ["<strong>Biên nhận Thực thi (VC v2.0 + Merkle v2)</strong>", "<code>REC-001..010</code> · <code>ADR-029</code>", "2,537 ms (đồng bộ) · <strong>0,035 ms</strong> (<code>BATCHED_ASYNC</code>)", "390,2 ops/s · <strong>26.674,5 ops/s</strong>", "1 vs 200 flushes · <strong>PASS</strong>"],
                        ["<strong>Vector NGC (Qdrant / pgvector / Chroma)</strong>", "<code>VEC-001..012</code> · <code>ADR-030</code>", "18,249 ms (tiền lọc Cedar trước ANN)", "<strong>11.043,6 ops/s</strong>", "8 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>Static Dataflow Pipelines (DAG)</strong>", "<code>FLOW-001..012</code> · <code>ADR-031</code>", "<strong>2,540 ms</strong> (<code>FOREACH_ITEM</code> + Rule-of-Two)", "<strong>73.744,6 ops/s</strong>", "8 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>Liên kết Siêu đồ thị Đa nút</strong>", "<code>FED-001..012</code> · <code>ADR-032</code>", "9,889 ms (mTLS SPIFFE + <code>Sketch</code> + <code>INV-20</code>)", "<strong>19.574,6 ops/s</strong>", "8 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>M9 Columnar Analytics (<code>@format</code>)</strong>", "<code>GQL-073</code> · <code>DATA-005</code> · <code>ADR-037</code>", "0,277 ms (N=200) · 1,398 ms (N=1000)", "<strong>431,5k–450,0k ops/s</strong>", "Tiết kiệm <strong>51,5%–52,2%</strong> · <strong>PASS</strong>"],
                        ["<strong>M9 Hasura / NDC / OLAP / Surreal <code>foreach</code></strong>", "<code>ADR-037..040</code> · <code>INV-18</code>", "0,758 / 1,085 / 97,828 / 1,095 ms", "<strong>261,2k / 183,0k / 2,1k / 161,0k ops/s</strong>", "1–4 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>M9 Live GraphQL SSE Subscriptions</strong>", "<code>GQLX-009</code> · <code>SEC-050</code> · <code>INV-12</code>", "0,247 ms (N=10) · <strong>2,626 ms</strong> (N=200)", "<strong>72.373,6 ops/s</strong>", "Cedar + @pii từng event · <strong>PASS</strong>"],
                    ],
                )
                + """<ul>
  <li><strong>Tầng mạng L2 <code>gap-net</code> &amp; Bộ chặn Egress duy nhất (<code>ADR-033</code>):</strong> Mọi kết nối HTTP/gRPC đi ra dùng <code>hyper</code> + <code>tokio-rustls</code> (<code>ring</code>) + <code>x509-parser</code> ghim SPIFFE ngay trong handshake với <code>0</code> vi phạm trên <code>415</code> tệp Rust sản xuất (<code>tools/check_egress.py</code>).</li>
  <li><strong>Cấu hình 12 Giao thức, Redactor Dùng chung &amp; Cổng Bảo mật M9 (<code>ADR-034</code>..<code>ADR-040</code>):</strong> <code>Arc&lt;Redactor&gt;</code> + <code>RedactingVault</code> lọc sạch xuyên 12 giao thức, payload <code>data</code> và luồng SSE (<code>KI-M8-08</code> đã đóng hoàn toàn); vòng kiểm định độc lập thứ 2 (<code>docs/gates/M9-hardening.md</code>) xác nhận <strong>0 lỗi CRITICAL/HIGH/MEDIUM</strong> qua <strong>20 fuzz targets</strong> (<code>60</code> seed files) với <code>0</code> third-party crate mới.</li>
</ul>""",
            },
            {
                "id": "measured-highlights",
                "h2": "Số liệu Thực nghiệm Đã Kiểm chứng (`ADR-021`)",
                "subheadings": [],
                "html": f"""<div class="compare-row">
  <div class="compare-before">
    <h3>Không có GAP (Direct-MCP)</h3>
    <ul style="margin:0;padding-left:1.25rem;font-size:0.9rem;">
      <li><strong>203.421 tokens</strong> chỉ để liệt kê 1.000 tools</li>
      <li>Agent lặp N+1 cho từng khách hàng/đơn hàng/ghi chú</li>
      <li>Mô tả tool có thể bị sửa đổi sau khi duyệt</li>
      <li>Neural classifier trên đường phân quyền hot-path</li>
    </ul>
  </div>
  <div class="compare-after">
    <h3>Với GAP (Supergraph)</h3>
    <ul style="margin:0;padding-left:1.25rem;font-size:0.9rem;">
      <li><strong>651 tokens</strong> cố định (5 tool tĩnh)</li>
      <li>Khai báo <code>@join</code> + gom lô DataLoader</li>
      <li>BLAKE3 <code>desc_hash</code> pinning đóng băng drift</li>
      <li>Cedar default-deny tất định, không xác suất</li>
    </ul>
  </div>
</div>
<p>Toàn bộ thông số dưới đây trích trực tiếp từ các bộ test trong kho mã nguồn, <code>bench/results/gapbench/baseline.json</code> và <code>bench/results/ga_local/report.json</code>.</p>
<div class="kpi-grid">
  <div class="kpi"><div class="val">651 tokens</div><div class="lbl">Schema MCP <code>tools/list</code> cố định từ N=10 tới 1.000 tools (Direct-MCP: 203.421)</div></div>
  <div class="kpi"><div class="val">99,0% / 208,7x</div><div class="lbl">Tiết kiệm token join liên nhánh ở N=1.000 &amp; duyệt Code Graph (24 symbols)</div></div>
  <div class="kpi"><div class="val">5.013 req/s</div><div class="lbl">HTTP/3 QUIC đa luồng (2,36 ms p95, 0 lỗi, tắt 0-RTT) kèm 1.064 req/s TCP HTTP/2</div></div>
  <div class="kpi"><div class="val">28,86 ms</div><div class="lbl">Phục hồi /readyz sau SIGKILL (kill -9) · 9,32 MiB idle RSS · binary 28,1 MB tái lập</div></div>
  <div class="kpi"><div class="val">M0–M15</div><div class="lbl">38 crates · embed-minimal · Mesh Động · A2A Hai Chế độ · SDK Trình duyệt · Query.gap.decide · [embeddings] · PQC · 0 RUSTSEC</div></div>
</div>
<div class="hero-actions">
  <a class="btn btn-primary" href="{esc(u('install-and-rust-sdk'))}">Cài đặt CLI, Rust SDK &amp; Thực hành</a>
  <a class="btn" href="{esc(u('quickstart'))}">Khởi chạy Nhanh (10 phút)</a>
  <a class="btn" href="{esc(a('paper/gap-paper.html'))}" target="_blank" rel="noopener noreferrer">Đọc Bài báo Khoa học (HTML)</a>
  <a class="btn" href="{esc(a('paper/gap-paper.pdf'))}" target="_blank" rel="noopener noreferrer">Tải Bài báo PDF</a>
  <a class="btn" href="https://github.com/vnknowledge2014/GraphProtocol" target="_blank" rel="noopener noreferrer">Kho mã nguồn GitHub</a>
</div>"""
                + code_block(
                    "./target/dist/gap init my-gateway\n./target/dist/gap config check my-gateway/gap.toml\n./target/dist/gap doctor --config my-gateway/gap.toml",
                    "terminal",
                    "home-init",
                    "vi",
                    title="Thử GAP trong 30 giây — Khởi tạo & Chẩn đoán",
                ),
            },
            {
                "id": "launch-videos",
                "h2": "Video Giới thiệu Dự án (1080p)",
                "subheadings": [],
                "html": f"""<div class="lab-grid videos-grid">
  <div class="subcard">
    <h3 class="video-heading">Video Giới thiệu (Thuyết minh Tiếng Việt · 1080p)</h3>
    <video class="promo-video" controls preload="metadata" playsinline width="1920" height="1080">
      <source src="{esc(a('media/gap-promo-vi.mp4'))}" type="video/mp4" />
      Trình duyệt không hỗ trợ phát MP4 (<a href="{esc(a('media/gap-promo-vi.mp4'))}">tải video Tiếng Việt</a>).
    </video>
  </div>
  <div class="subcard">
    <h3 class="video-heading">Video Giới thiệu (Thuyết minh Tiếng Anh · 1080p)</h3>
    <video class="promo-video" controls preload="metadata" playsinline width="1920" height="1080">
      <source src="{esc(a('media/gap-promo-en.mp4'))}" type="video/mp4" />
      Trình duyệt không hỗ trợ phát MP4 (<a href="{esc(a('media/gap-promo-en.mp4'))}">tải video Tiếng Anh</a>).
    </video>
  </div>
</div>""",
            },
        ],
        "markdown": """# Trang chủ Tài liệu GAP

Graph Agent Protocol (GAP v1.2.6) là cổng gateway GraphQL định kiểu chặt chẽ kèm tầng quản trị zero-trust viết bằng Rust (38 crates phân tầng, feature mô-đun hóa `embed-minimal`, 11 adapter NGC, 13 giao thức thống nhất trong `gap.toml` gồm `[branches.a2a]`, đăng ký nhánh nóng không khóa `register_branch`/`unregister_branch`, hook `with_a2a_text_agent`, SDK TS WebCrypto/Python, nguyên thủy `Query.gap.decide` theo `GQL-025`/`RTE-050`, kiến trúc `[embeddings]` 5 dialect theo `ADR-045`, `[ingest.enricher]` Local + Cloud theo `ADR-042`, chống vét schema `ADR-043`, cây gộp hợp lưu kiểu Bend `ADR-044`, mật mã hậu lượng tử `X25519MLKEM768` + `ML-DSA-65/87`, cấm RSA `< 4096`-bit, SurrealDB 3.x & 4.x sạch BSL, Agent Skill `skills/gap-protocol/`, và 16 lệnh CLI).

## Số liệu Thực nghiệm (ADR-021, M8 & M9 Release)
- Chi phí schema MCP tĩnh: cố định **651 tokens** cho N=10..1.000 tools (Direct-MCP: 203.421 tokens)
- Giảm token join liên nhánh (N=1.000): **99,0%** không cache (**93,5%** có cache), rút 4 lượt -> 2 lượt
- Duyệt đồ thị mã nguồn (24 symbols): **119,32x** không cache / **208,68x** có cache, rút 11 lượt -> 1 lượt
- GAP v1.1 (M8, N=200 release): Static Pipelines **73.745 ops/s** (2,54 ms p50), Biên nhận `BATCHED_ASYNC` **26.675 ops/s** (0,035 ms p50), Liên kết Peer **19.575 ops/s**, Vector tiền lọc Cedar **11.044 ops/s** (200 -> 8 calls, 1 RT)
- GAP v1.2a (M9 release): `@format(as: COLUMNAR)` tiết kiệm **51,5%–52,2%** JSON (**417,2k–450,0k ops/s**); Live SSE subscriptions **72.374 ops/s** (N=200); Hasura `_in` **261.194 ops/s**, NDC `variables[]` **183.033 ops/s**, OLAP `IN` **2.133 ops/s**, Surreal `INSIDE $ids` **161.033 ops/s** (`1`–`4` vs `200` calls)
- HTTP/3 QUIC (RFC 9114, tắt 0-RTT): **5.013 req/s** (2,36 ms p95) kèm **1.064 req/s** TCP HTTP/2
- Cứng hóa & phục hồi: **0 lỗi CRITICAL/HIGH/MEDIUM** (`docs/gates/M9-hardening.md`), **28,86 ms** sau SIGKILL, **9,32 MiB** idle RSS, **0** lỗ hổng RUSTSEC

## Bắt đầu tại đây
- [Cài đặt CLI, Rust SDK &amp; Hướng dẫn](getting-started/install-and-rust-sdk.html)
- [GAP là gì?](getting-started/what-is-gap.html)
- [Khởi chạy Nhanh (10 phút)](getting-started/quickstart.html)
""",
    }

    # 1B. INSTALL, RUST SDK & TUTORIALS (VI)
    u, a = _ctx("install-and-rust-sdk")
    pages["install-and-rust-sdk"] = {
        "lead": (
            "Cài đặt công cụ CLI `gap` trực tiếp từ Git, kéo các crate GAP vào `Cargo.toml` của dự án Rust ngoài, tích hợp Agent Skill chuẩn `agentskills.io` (`skills/gap-protocol/`), cấu hình kiến trúc `[embeddings]` Local & Cloud (`ADR-045`) cùng bộ làm giàu LLM mặt phẳng điều khiển (`[ingest.enricher]`), và thực hành PQC TLS 1.3 + Biên nhận ML-DSA cũng như SurrealDB v4 sạch BSL."
        ),
        "learn_bullets": [
            "Cài `gap` trực tiếp bằng `cargo install --git ... gap-cli --locked` trên Rust 1.98.1+ (Edition 2024).",
            "Chọn đúng các crate tầng `L0`–`L5` (`gap-core`, `gap-sec`, `gap-net`, `gap-ngc-sdk`, `gap-transport`, `gap-server`) cho dự án Rust.",
            "Cấu hình `[embeddings]` (5 dialect: `in_process` SafeTensors, `openai_compatible`, `ollama`, `gemini`, `cohere`) và `[ingest.enricher]` mà vẫn giữ `gap-s1` và đường thực thi nóng 100% tất định (`ARC-002`).",
        ],
        "sections": [
            {
                "id": "install-cli",
                "h2": "1. Cài đặt Binary CLI `gap` (Từ Kho Git)",
                "subheadings": [],
                "html": """<p>GAP yêu cầu <strong>Rust <code>1.98.1+</code></strong> (<code>edition = "2024"</code>) và hiện phân phối trực tiếp từ GitHub (chưa đẩy lên <code>crates.io</code>):</p>"""
                + code_block(
                    "cargo install --git https://github.com/vnknowledge2014/GraphProtocol gap-cli --locked\ngap --version\ngap --help",
                    "terminal",
                    "sdk-install-cli",
                    "vi",
                    title="Terminal — Cài đặt Công cụ CLI gap Thống nhất",
                )
                + """<p>Hoặc clone và biên dịch offline bằng thư mục <code>.local/vendor/</code> có sẵn:</p>"""
                + code_block(
                    "git clone https://github.com/vnknowledge2014/GraphProtocol.git && cd GraphProtocol\ncargo build --release --offline --locked -p gap-cli\n./target/release/gap config check examples/walking-skeleton/gap.toml",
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
                "html": """<p>Mọi crate không phải test của GAP đều bật <code>#![forbid(unsafe_code)]</code> (trừ <code>gap-s1</code> tùy chọn), hoàn toàn không dùng <code>aws-lc-rs</code> hay <code>webpki-roots</code> và sạch bóng crate BSL <code>surrealdb</code> trong <code>Cargo.lock</code>:</p>"""
                + code_block(
                    '[package]\nname = "my-agent-gateway"\nversion = "0.1.0"\nedition = "2024"\nrust-version = "1.98.1"\n\n[dependencies]\n# L0: Schema cấu hình (PqcTlsMode, SurrealBranchSpec), ID, AVL Snapshot\ngap-core = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }\n# L1: FIPS 203 ML-KEM + FIPS 204 ML-DSA, JWK/JWT lai, Cedar authz, VC receipts\ngap-sec = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }\n# L2: EgressGuard HTTP/2 + client TLS 1.3 hậu lượng tử X25519MLKEM768 thuần Rust\ngap-net = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }\n# L2: Native Graph Connector SDK (Connector, ForeachRun, ForeachCollector)\ngap-ngc-sdk = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }\n# L4-L5 (tùy chọn): Dual-stack HTTP/2 + HTTP/3 QUIC & lắp ráp server 12 giao thức\ngap-transport = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }\ngap-server = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }',
                    "toml",
                    "sdk-cargo-toml",
                    "vi",
                    title="Cargo.toml — Khai báo Phụ thuộc cho Dự án Rust Ngoài",
                )
                + data_table(
                    "Bảng Vai trò Các Crate GAP cho Nhà phát triển Rust",
                    ["Crate", "Tầng", "Chức năng Cốt lõi"],
                    [
                        ["<code>gap-core</code>", "<code>L0</code>", "<code>ServerConfig</code>, <code>PqcTlsMode</code>, cấu hình 13 giao thức <code>gap.toml</code> (gồm <code>[branches.a2a]</code>), <code>TenantScope</code>, cây AVL <code>OrdMap</code>"],
                        ["<code>gap-sec</code>", "<code>L1</code>", "Thuần Rust <code>fips203</code>/<code>fips204</code> PQC, biên nhận &amp; JWK lai <code>Ed25519+ML-DSA-65</code>, <code>MIN_RSA_MODULUS_BITS = 4096</code>, Cedar, <code>EgressPolicy</code>, <code>Redactor</code>"],
                        ["<code>gap-net</code>", "<code>L2</code>", "<code>gap_pqc_crypto_provider</code> (<code>X25519MLKEM768</code> + AEAD 256-bit), <code>HttpClient</code>, ghim SPIFFE SAN trong handshake"],
                        ["<code>gap-ngc-sdk</code>", "<code>L2</code>", "Trait <code>Connector</code>, <code>SlotRows</code>, hợp đồng <code>ForeachCollector</code> dùng chung (<code>INV-18</code>, <code>ADR-035</code>)"],
                        ["<code>gap-transport</code> / <code>gap-server</code>", "<code>L4–L5</code>", "Truyền tải HTTP/2 + HTTP/3 QUIC (<code>RFC 9114</code>, tắt <code>0-RTT</code>), SDK <code>gap_server::embed</code> &amp; runtime gateway 13 giao thức"],
                    ],
                ),
            },
            {
                "id": "agent-skill-install",
                "h2": "3. Tích hợp Agent Skill Chuẩn `agentskills.io` (`skills/gap-protocol/`)",
                "subheadings": [],
                "html": """<p>Các Agent lập trình (Antigravity, Claude Code, Cursor, Codex, OpenCode) nạp hướng dẫn và mẫu cấu hình chuẩn mực theo đặc tả mở <a href="https://agentskills.io" target="_blank" rel="noopener noreferrer"><code>agentskills.io</code></a> từ <code>skills/gap-protocol/</code>:</p>"""
                + code_block(
                    "mkdir -p .agent/skills\ncp -R /path/to/GraphProtocol/skills/gap-protocol .agent/skills/gap-protocol\npython3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py\ngap config check .agent/skills/gap-protocol/assets/gap.starter.toml",
                    "terminal",
                    "sdk-skill-install",
                    "vi",
                    title="Terminal — Cài & Kiểm tra Skill skills/gap-protocol/",
                ),
            },
            {
                "id": "tutorials-pqc-surreal",
                "h2": "4. Thực hành Từng bước (PQC Gateway, Rust SDK, SurrealDB v4)",
                "subheadings": [],
                "html": steps_list([
                    (
                        "Bài 1 — Khởi tạo PQC Gateway & Kiểm chứng Biên nhận Lai Hậu lượng tử",
                        """<p>Khởi tạo dự án mẫu, bật <code>pqc_tls_mode = "hybrid_preferred"</code> (hoặc <code>"strict_pqc_only"</code>) trong <code>gap.toml</code>, xuất khóa JWK <code>ML-DSA-65</code> và kiểm chứng biên nhận W3C VC v2.0 hai chữ ký (<code>eddsa-jcs-2022</code> + <code>mldsa65-jcs-2026</code>) hoàn toàn offline:</p>"""
                        + code_block(
                            "gap init my-pqc-gw && cd my-pqc-gw\ngap config check gap.toml\ngap receipt pubkey export --pqc --key pqc.seed --kid gw-pqc-1 --out pqc.jwk\ngap receipt verify receipt.json --pubkey gateway.pub.pem --pqc-pubkey pqc.jwk --require-pqc",
                            "terminal",
                            "tut-pqc-cli",
                            "vi",
                            title="Bài 1 — Gateway PQC & Kiểm chứng Biên nhận Offline",
                        ),
                    ),
                    (
                        "Bài 2 — Dùng Pure-Rust `X25519MLKEM768` Trong Rust SDK",
                        """<p>Tạo HTTP client không dùng <code>unsafe</code>, không dùng <code>aws-lc-rs</code> và bắt buộc trao đổi khóa hậu lượng tử <code>X25519MLKEM768</code> + AEAD 256-bit qua <code>gap_net</code>:</p>"""
                        + code_block(
                            'use gap_net::{GapNetError, HttpClient, PqcTlsMode, TlsClientConfig};\nuse gap_sec::egress::EgressPolicy;\n\nfn build_strict_pqc_client(ca_pem: &[u8]) -> Result<HttpClient, GapNetError> {\n    let policy = EgressPolicy::default();\n    let tls = TlsClientConfig::from_pem(ca_pem, None, None)?\n        .with_pqc_mode(PqcTlsMode::StrictPqcOnly)?;\n    Ok(HttpClient::new(policy).with_tls(tls))\n}',
                            "rust",
                            "tut-pqc-rust",
                            "vi",
                            title="src/lib.rs — Client PQC Nghiêm ngặt với gap-net",
                        ),
                    ),
                    (
                        "Bài 3 — Kết nối SurrealDB v4 (`path_scoped_v4`) Sạch BSL",
                        """<p>Gắn nhánh SurrealDB <code>v4.0+</code> qua <code>gap-ngc-surreal</code> với URL có phạm vi đường dẫn <code>/ns/{ns}/db/{db}/sql</code> kiểm định an toàn, ép đọc <code>read_only_strict = true</code> và giới hạn độ trễ replica (<code>&lt;= 60_000 ms</code> theo <code>DATA-015</code>):</p>"""
                        + code_block(
                            '[[branches]]\nid = "graph"\nprotocol = "surreal"\ntrust = "T1"\n\n[branches.surreal]\nendpoint = "https://surreal.internal:8000"\nnamespace = "prod"\ndatabase = "agent_graph"\nsql_endpoint_mode = "path_scoped_v4"\ncompatibility_version = "v4"\ntenant_field = "tenant_id"\nread_only = true\nread_only_strict = true\nread_only_max_staleness_ms = 5000\ntls_ca_secret = "file:///etc/gap/secrets/surreal-ca.pem"',
                            "toml",
                            "tut-surreal-v4",
                            "vi",
                            title="gap.toml — Nhánh SurrealDB v4 path_scoped_v4",
                        ),
                    ),
                ]),
            },
            {
                "id": "control-plane-llm-enricher",
                "h2": "5. Bộ Làm giàu LLM Mặt phẳng Điều khiển (`[ingest.enricher]`, `ADR-042`)",
                "subheadings": [],
                "html": callout(
                    "important",
                    "Vì sao gap-s1 và Đường Thực thi Nóng Giữ 100% Tất định (ARC-002, ADR-028, ADR-042)",
                    "<p><code>gap-s1</code> (<code>Layer L3</code>) chỉ chạy các bộ phân loại định tuyến System-1 không sinh token (<code>Laya</code>, <code>Jev</code>, <code>Gemini Decision 1</code>) có cơ chế fallback tất định <code>INV-17</code>. Các codec <code>LlmEnricher</code> (<code>openai_compatible</code>, <code>anthropic</code>) và <code>GapNetEnricherTransport</code> nằm hoàn toàn trong mặt phẳng điều khiển ingestion (<code>gap-ingest</code>, <code>gap-server</code>, <code>gap-cli</code>), bị cấm tuyệt đối không được import bởi <code>gap-s1</code>, <code>gap-route</code>, <code>gap-plan</code> hay <code>gap-exec</code> (<code>ING-038</code>, kiểm định qua <code>tools/check_layers.py</code>), và không thêm bất kỳ crate mới nào vào <code>Cargo.lock</code>.</p>",
                )
                + data_table(
                    "Bảng Cấu hình [ingest.enricher] (hỗ trợ biến môi trường GAP_INGEST__ENRICHER__*)",
                    ["Trường", "Mặc định", "Chức năng / Ràng buộc Kiểm định"],
                    [
                        ["<code>provider</code>", "<code>\"null\"</code>", "<code>\"null\"</code> | <code>\"heuristic\"</code> | <code>\"openai_compatible\"</code> | <code>\"anthropic\"</code>."],
                        ["<code>endpoint</code> / <code>model</code>", "trống", "Bắt buộc khi chọn provider LLM; URL <code>http(s)://</code> hợp lệ, cấm <code>user:pass@</code>."],
                        ["<code>api_key_secret</code>", "trống", "<code>SecretRef</code> (<code>env://...</code>, <code>file://...</code>); bắt buộc cho cloud <code>anthropic</code> (<code>ING-036</code>)."],
                        ["<code>auth_header</code> / <code>azure_api_version</code>", "<code>\"bearer\"</code> / trống", "<code>\"bearer\"</code> hoặc <code>\"api_key\"</code> (header <code>api-key</code> của Azure) + <code>?api-version=...</code>."],
                        ["<code>anthropic_version</code>", "<code>\"2023-06-01\"</code>", "Giá trị header <code>anthropic-version</code> gửi tới <code>/v1/messages</code>."],
                        ["<code>allow_cloud_enrichment</code> / <code>redact_before_cloud</code>", "<code>false</code> / <code>true</code>", "Mặc định riêng tư (<code>ING-033</code>); bí mật vault luôn bị che vô điều kiện (<code>SEC-041</code>/<code>SEC-042</code>)."],
                        ["<code>allow_insecure_http</code> / <code>local_cidrs</code>", "<code>false</code> / <code>[]</code>", "Cho phép <code>http://</code> CHỈ cho endpoint <code>Local</code> ghim DNS; chỉ nhận CIDR loopback/RFC1918/RFC4193/RFC6598."],
                        ["<code>use_response_format</code>", "<code>true</code>", "Bật chế độ xuất JSON object cho <code>openai_compatible</code>."],
                        ["<code>pqc_tls_mode</code> / <code>tls_ca_secret</code>", "<code>\"hybrid_preferred\"</code> / trống", "<code>\"hybrid_preferred\"</code> | <code>\"hybrid_strict\"</code> | <code>\"classical_only\"</code> + CA PEM / mTLS <code>SecretRef</code> tùy chọn."],
                    ],
                )
                + steps_list([
                    (
                        "Local Ollama (HTTP Loopback, Không Ra Mạng Ngoài)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "http://127.0.0.1:11434/v1"\nmodel = "qwen2.5-coder:7b"\nallow_cloud_enrichment = false\nallow_insecure_http = true\nuse_response_format = true',
                            "toml",
                            "enrich-ollama",
                            "vi",
                            title="gap.toml — Local Ollama Enricher",
                        ),
                    ),
                    (
                        "vLLM hoặc `llama.cpp` Mạng LAN Nội bộ (Dải `local_cidrs` Riêng tư)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "http://vllm.internal.lan:8000/v1"\nmodel = "Qwen/Qwen2.5-Coder-7B-Instruct"\nlocal_cidrs = ["10.20.0.0/16"]\nallow_cloud_enrichment = false\nallow_insecure_http = true\nredact_before_cloud = true\nuse_response_format = true',
                            "toml",
                            "enrich-lan-vllm",
                            "vi",
                            title="gap.toml — vLLM / llama.cpp Mạng Nội bộ",
                        ),
                    ),
                    (
                        "Cloud OpenAI / OpenRouter (`https://` + PQC TLS 1.3)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "https://api.openai.com/v1" # hoặc "https://openrouter.ai/api/v1"\nmodel = "gpt-4o-mini"\napi_key_secret = "env://OPENAI_API_KEY"\nauth_header = "bearer"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\nuse_response_format = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "enrich-openai",
                            "vi",
                            title="gap.toml — Cloud OpenAI / OpenRouter Enricher",
                        ),
                    ),
                    (
                        "Cloud Anthropic Claude (`/v1/messages` + Ép Schema `tool_choice`)",
                        code_block(
                            '[ingest.enricher]\nprovider = "anthropic"\nendpoint = "https://api.anthropic.com"\nmodel = "claude-sonnet-4-5"\napi_key_secret = "env://ANTHROPIC_API_KEY"\nanthropic_version = "2023-06-01"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "enrich-anthropic",
                            "vi",
                            title="gap.toml — Cloud Anthropic Claude Enricher",
                        ),
                    ),
                    (
                        "Cloud Azure OpenAI (Header `api_key` + `?api-version=`)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "https://my-resource.openai.azure.com/openai/deployments/gpt-4o-mini"\nmodel = "gpt-4o-mini"\napi_key_secret = "env://AZURE_OPENAI_API_KEY"\nauth_header = "api_key"\nazure_api_version = "2024-10-21"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\nuse_response_format = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "enrich-azure",
                            "vi",
                            title="gap.toml — Cloud Azure OpenAI Enricher",
                        ),
                    ),
                    (
                        "AWS Bedrock qua LiteLLM Proxy (Bắt buộc `https://` cho Cloud)",
                        """<p>Các proxy đám mây bắt buộc dùng <code>https://</code> (<code>http(s)://...</code> &rarr; <code>https://</code> theo <code>ING-037</code>) và có thể ghim chứng chỉ CA nội bộ qua <code>tls_ca_secret</code>:</p>"""
                        + code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "https://litellm.example.com/v1"\nmodel = "bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0"\napi_key_secret = "env://LITELLM_API_KEY"\nauth_header = "bearer"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\nuse_response_format = false\npqc_tls_mode = "hybrid_preferred"\ntls_ca_secret = "file:///etc/gap/secrets/litellm-ca.pem"',
                            "toml",
                            "enrich-bedrock-litellm",
                            "vi",
                            title="gap.toml — AWS Bedrock qua LiteLLM Proxy",
                        )
                        + code_block(
                            "gap config check gap.toml\ngap doctor --json --config gap.toml\ngap ingest once --config gap.toml --spec examples/walking-skeleton/shop.openapi.json --json",
                            "terminal",
                            "enrich-verify-cli",
                            "vi",
                            title="Terminal — Kiểm tra [ingest.enricher] & Chạy Ingest",
                        ),
                    ),
                ]),
            },
            {
                "id": "universal-embeddings",
                "h2": "6. Mô hình Embedding Local & Cloud Toàn diện (`[embeddings]`, `ADR-045`)",
                "subheadings": [],
                "html": callout(
                    "important",
                    "Tách Biệt 3 Mặt Phẳng, 0 Crate Ngoài Mới & Hạ Cấp BM25 INV-17 (ARC-002, RTE-007..009, ING-039)",
                    "<p>Khối <code>[embeddings]</code> chạy trên Mặt phẳng Điều khiển (tính vector theo lô cho mô tả đã lọc <code>RTE-020</code> rồi bơm vào <code>gap-snapshot</code> hoàn toàn không ML) và Mặt phẳng Khám phá (<code>gap-route</code> <code>__search</code> / <code>gap.resolve</code> qua <code>CachedResilientEmbedder</code>). Toàn bộ các crate đường thực thi (<code>gap-ql</code>, <code>gap-plan</code>, <code>gap-exec</code>, <code>gap-balance</code>, <code>gap-transport</code>, <code>gap-snapshot</code>, <code>gap-ngc-*</code>) giữ <strong>0% ML</strong> với <strong>0 crate ngoài mới</strong> trong <code>Cargo.lock</code>. Mặc định khóa riêng tư (<code>allow_cloud_embeddings = false</code>), mọi lỗi mạng, timeout hay lệch model đều tự hạ cấp sang BM25 kèm cảnh báo <code>GAP_DISCOVERY_DEGRADED</code> (<code>INV-17</code>).</p>",
                )
                + data_table(
                    "5 Dialect Embedding Chuẩn (26+ Preset Có Sẵn + Mô hình Tùy biến Bất kỳ)",
                    ["provider", "Hợp đồng Wire / Runtime", "Các họ Mô hình Được Hỗ trợ", "Bất đối xứng &amp; Matryoshka"],
                    [
                        ["<code>in_process</code>", "Bộ mã hóa SafeTensors (<code>F32</code>/<code>F16</code>/<code>BF16</code>) + <code>tokenizer.json</code> thuần Rust <code>#![forbid(unsafe_code)]</code> (SHA-256 <code>SEC-102</code>) + <code>bge-small-en-v1.5</code> không cần file", "<code>bge-*</code>, <code>bge-m3</code>, <code>multilingual-e5-*</code>, <code>all-MiniLM-L6-v2</code>, <code>snowflake-arctic-embed-*</code>", "<code>query_prefix</code>/<code>passage_prefix</code>, <code>mean</code>/<code>cls</code>/<code>last_token</code>, L2 + <code>truncate_dimensions</code>"],
                        ["<code>openai_compatible</code>", "<code>POST .../embeddings</code> (Bearer hoặc Azure <code>api-key</code> + <code>?api-version=</code>), sắp xếp theo <code>data[].index</code>", "<strong>Local:</strong> Ollama <code>/v1</code>, vLLM, TEI, <code>llama.cpp</code>, LM Studio · <strong>Cloud:</strong> OpenAI <code>text-embedding-3-*</code>, Azure, Voyage, Jina v3, OpenRouter, LiteLLM/Bedrock", "Hỗ trợ <code>dimensions</code> bản địa + cắt Matryoshka phía client &amp; chuẩn hóa L2"],
                        ["<code>ollama</code>", "Bản địa <code>POST .../api/embed</code> (<code>{\"model\",\"input\":[...],\"truncate\":true}</code>)", "<code>nomic-embed-text-v1.5</code>, <code>mxbai-embed-large-v1</code>, <code>bge-m3</code>, <code>qwen3-embedding</code>", "<code>dimensions</code> bản địa, tự chia lô <code>batch_size</code>, tự gán tiền tố preset"],
                        ["<code>gemini</code>", "Bản địa <code>POST .../models/{model}:batchEmbedContents</code> (header <code>x-goog-api-key</code>, không đưa lên URL)", "<code>gemini-embedding-001</code>, <code>text-embedding-004</code>", "<code>RETRIEVAL_QUERY</code> vs <code>RETRIEVAL_DOCUMENT</code> &amp; <code>outputDimensionality</code>"],
                        ["<code>cohere</code>", "Bản địa <code>POST .../v2/embed</code> (Bearer, <code>embedding_types = [\"float\"]</code>)", "<code>embed-english-v3.0</code>, <code>embed-multilingual-v3.0</code>, <code>embed-v4.0</code>", "<code>search_query</code> vs <code>search_document</code> &amp; <code>output_dimension</code>"],
                    ],
                )
                + data_table(
                    "Bảng Cấu hình [embeddings] (hỗ trợ biến môi trường GAP_EMBEDDINGS__*)",
                    ["Trường", "Mặc định", "Chức năng / Ràng buộc Kiểm định"],
                    [
                        ["<code>provider</code> / <code>model</code>", "<code>\"disabled\"</code> / <code>\"bge-small-en-v1.5\"</code>", "5 dialect + <code>disabled</code>; 26 preset có sẵn hoặc tên mô hình tùy biến bất kỳ."],
                        ["<code>dimension</code> / <code>truncate_dimensions</code>", "tự động / trống", "<code>&gt; 0</code> (bắt buộc cho model lạ ngoài preset); cắt Matryoshka <code>truncate_dimensions &lt;= dimension</code> + chuẩn hóa L2 (<code>RTE-008</code>)."],
                        ["<code>query_prefix</code> / <code>passage_prefix</code> / <code>pooling</code>", "tự động / <code>\"model_default\"</code>", "Tiền tố truy vấn/tài liệu bất đối xứng; pooling: <code>model_default</code> | <code>mean</code> | <code>cls</code> | <code>last_token</code>."],
                        ["<code>endpoint</code> / <code>api_key_secret</code> / <code>auth_header</code>", "trống / <code>\"bearer\"</code>", "<code>http(s)://</code> (cấm <code>user:pass@</code>); <code>SecretRef</code> bắt buộc ở <code>prod</code> cho cloud; <code>bearer</code> | <code>api_key</code> | <code>x_goog_api_key</code>."],
                        ["<code>allow_cloud_embeddings</code> / <code>local_cidrs</code> / <code>allow_insecure_http</code>", "<code>false</code> / <code>[]</code> / <code>false</code>", "Khóa riêng tư mặc định (<code>ING-039</code>); <code>http://</code> CHỈ cho phép endpoint <code>Local</code> ghim DNS."],
                        ["<code>pqc_tls_mode</code> / <code>ca_cert_path</code>", "kế thừa / trống", "Chế độ PQC TLS 1.3 trên <code>gap-net</code> (<code>hybrid_preferred</code> | <code>strict_pqc_only</code>) + chứng chỉ CA PEM tùy chọn."],
                        ["<code>timeout_ms</code> / <code>discovery_timeout_ms</code>", "<code>5000</code> / <code>150</code>", "<code>50..=120_000</code> ms (control plane) / <code>10..=10_000</code> ms (ngắt discovery &rarr; hạ cấp BM25, <code>RTE-009</code>)."],
                        ["<code>batch_size</code> / <code>max_concurrency</code> / <code>cache_entries</code> / <code>cache_ttl_secs</code>", "<code>64</code> / <code>4</code> / <code>4096</code> / <code>600</code>", "Chia lô (<code>1..=512</code>), giới hạn đồng thời semaphore và bộ nhớ đệm truy vấn LRU+TTL."],
                        ["<code>weights_path</code> / <code>tokenizer_path</code>", "trống", "Đường dẫn SafeTensors + <code>tokenizer.json</code> cho mã hóa nội tuyến <code>in_process</code> không mạng."],
                    ],
                )
                + steps_list([
                    (
                        "Local Ollama Bản địa (`/api/embed`, Không Ra Cloud + Matryoshka 512-d)",
                        code_block(
                            '[embeddings]\nprovider = "ollama"\nendpoint = "http://127.0.0.1:11434/api/embed"\nmodel = "bge-m3"\ntruncate_dimensions = 512\nallow_cloud_embeddings = false\nallow_insecure_http = true',
                            "toml",
                            "embed-ollama",
                            "vi",
                            title="gap.toml — Local Ollama Native Embeddings",
                        ),
                    ),
                    (
                        "Offline Nội tuyến SafeTensors (`in_process`, Không Mạng)",
                        code_block(
                            '[embeddings]\nprovider = "in_process"\nmodel = "multilingual-e5-small"\nweights_path = "models/multilingual-e5-small/model.safetensors"\ntokenizer_path = "models/multilingual-e5-small/tokenizer.json"',
                            "toml",
                            "embed-inprocess",
                            "vi",
                            title="gap.toml — SafeTensors Thuần Rust Offline",
                        ),
                    ),
                    (
                        "Cloud Google Gemini Opt-In (`:batchEmbedContents` + `x-goog-api-key` + PQC TLS 1.3)",
                        code_block(
                            '[embeddings]\nprovider = "gemini"\nendpoint = "https://generativelanguage.googleapis.com/v1beta"\nmodel = "gemini-embedding-001"\ntruncate_dimensions = 768\napi_key_secret = "env://GEMINI_API_KEY"\nauth_header = "x_goog_api_key"\nallow_cloud_embeddings = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "embed-gemini",
                            "vi",
                            title="gap.toml — Cloud Gemini Embeddings (PQC TLS 1.3)",
                        ),
                    ),
                    (
                        "Cloud OpenAI / Azure / Cohere hoặc Mô hình Tùy biến + Kiểm tra `gap doctor`",
                        code_block(
                            '# OpenAI / Azure (thêm auth_header = "api_key" & api_version = "2024-10-21" cho Azure) hoặc Cohere (provider = "cohere")\n[embeddings]\nprovider = "openai_compatible"\nendpoint = "https://api.openai.com/v1"\nmodel = "text-embedding-3-small"\ntruncate_dimensions = 512\napi_key_secret = "env://OPENAI_API_KEY"\nallow_cloud_embeddings = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "embed-openai",
                            "vi",
                            title="gap.toml — Cloud OpenAI / Cohere / Mô hình Tùy biến",
                        )
                        + code_block(
                            "gap config check gap.toml\ngap doctor --json --config gap.toml # kiểm tra embeddings.provider\ngap ingest once --config gap.toml --spec examples/walking-skeleton/shop.openapi.json --json",
                            "terminal",
                            "embed-verify-cli",
                            "vi",
                            title="Terminal — Kiểm tra embeddings.provider & Thông số Ingest",
                        ),
                    ),
                ]),
            },
            {
                "id": "embed-mesh-v2",
                "h2": "8. Mesh Nhúng v2 (`embed-minimal`), Nhánh Động & SDK Đa Môi trường (`ADR-047`)",
                "subheadings": [],
                "html": """<p>GAP v1.2.6 cho phép ứng dụng Rust chỉ nhúng phần lõi qua <code>default-features = false, features = ["embed-minimal"]</code>, gắn tuyến tường minh bằng <code>routes_explicit()</code> / <code>into_routes_explicit()</code> mà không đè <code>.fallback(...)</code> SPA của host, gọi thẳng <code>execute()</code> / <code>decide()</code> trong tiến trình, hoán đổi connector nguyên tử không khóa qua <code>ArcSwap</code> (<code>register_branch()</code> / <code>unregister_branch()</code>), và ủy quyền prompt tự nhiên <code>{ text }</code> qua <code>with_a2a_text_agent()</code> trong khi vẫn chạy tất định <code>{ gapql }</code> qua <code>TaskEngine</code>.</p>"""
                + code_block(
                    'gap-server = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main", default-features = false, features = ["embed-minimal"] }\n\nlet gw = EmbeddedGatewayBuilder::from_config(cfg)\n    .with_branch("catalog", TrustTier::T1, catalog_connector)?\n    .with_a2a_text_agent(agent_handler)\n    .build().await?;\nlet next_gen = gw.register_branch("notes", notes_connector, TrustTier::T1).await?;\nlet resp = gw.execute(ctx.clone(), "{ catalog_items { id } }", serde_json::Value::Null, None).await;\nlet app = Router::new().merge(gw.into_routes_explicit()).fallback(host_spa);',
                    "rust",
                    "sdk-embed-mesh-v2",
                    "vi",
                    title="Rust Embed SDK — embed-minimal, Mesh Động & Hook A2A Hai Chế độ",
                )
                + """<p><strong>Đồng bộ TypeScript Trình duyệt/WebCrypto &amp; Python SDK (<code>CMP-029</code>):</strong> <code>sdks/typescript/src/</code> sử dụng SHA-256 FIPS 180-4 thuần JS (<code>computePersistedSha256</code>) cùng WebCrypto <code>SubtleCrypto</code> (<code>computePersistedSha256Async</code>), không import <code>node:*</code>, bổ sung <code>decide()</code>, <code>agentCard()</code>, <code>sendA2aMessage()</code>, <code>getA2aTask()</code>, <code>listA2aTasks()</code> và <code>cancelA2aTask()</code> (cùng API tương ứng bên <code>sdks/python/</code>).</p>""",
            },
        ],
        "markdown": """# Cài đặt, Rust SDK & Hướng dẫn (GAP v1.2.6)

1. **Cài CLI:** `cargo install --git https://github.com/vnknowledge2014/GraphProtocol gap-cli --locked` (Rust `1.98.1+`, Edition `2024`).
2. **Crate Rust & Mesh Nhúng v2 (`FED-014`, `CMP-029`):** Dùng `gap-server` (`default-features = false, features = ["embed-minimal"]`) cùng `EmbeddedGatewayBuilder::with_branch` / `with_a2a_text_agent`, `routes_explicit` / `into_routes_explicit`, gọi trực tiếp `execute` / `decide`, và đăng ký nhánh nóng `register_branch` / `unregister_branch`.
3. **TypeScript Trình duyệt/WebCrypto & Python SDK (`CMP-029`):** `sdks/typescript/src/` sạch import `node:*`/`process.*` nhờ SHA-256 FIPS 180-4 thuần JS + WebCrypto, kèm đủ hàm `decide` và A2A v1.0 bên cạnh `sdks/python/`.
4. **Agent Skill (`agentskills.io`):** Sao chép `skills/gap-protocol/` và kiểm tra bằng `python3 skills/gap-protocol/scripts/validate-gap-skill.py`.
5. **Thực hành:** Gateway PQC + Biên nhận `ML-DSA-65` (`SEC-112`, `REC-011`), Client Rust SDK `X25519MLKEM768`, SurrealDB v4 `path_scoped_v4` (`DATA-015`), `[branches.a2a]` v1.0 & `EmbeddedGatewayBuilder` (`CMP-024`, `CMP-029`, `FED-013`, `FED-014`), `Query.gap.decide` (`GQL-025`, `RTE-050`), `[ingest.enricher]` mặt phẳng điều khiển (`ADR-042`, `ING-036`..`ING-038`), và `[embeddings]` Local & Cloud (`ADR-045`, `RTE-007`..`RTE-009`, `ING-039`: `in_process` SafeTensors, `openai_compatible`, `ollama`, `gemini`, `cohere`, 26+ preset, cắt chiều Matryoshka `truncate_dimensions`, khóa `allow_cloud_embeddings = false`, hạ cấp BM25 `INV-17`, kiểm tra `embeddings.provider`) — đồng thời giữ `gap-s1` và đường thực thi nóng 100% tất định (`ARC-002`). Tài liệu markdown đầy đủ tại `docs/guides/install-and-rust-sdk.md`.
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
                        ["<code>gateway</code>", "Binary máy chủ duy nhất lắng nghe HTTP/3 QUIC, HTTP/2 hoặc stdio cho agent gọi vào.", "<code>gap-cli</code> / <code>gap-server</code>"],
                        ["<code>branch</code>", "Một nguồn backend đã đăng ký (API REST, CSDL SQL, CLI, mã nguồn hoặc MCP server).", "Khai báo qua <code>[[branches]]</code> trong <code>gap.toml</code>"],
                        ["<code>connector (NGC)</code>", "Adapter ánh xạ mọi giao thức ngoài về một hợp đồng protobuf + GraphQL thống nhất.", "8 adapter mẫu tại <code>adapters/gap-ngc-*</code> (gồm Vector &amp; Peer)"],
                        ["<code>snapshot</code>", "Gói biên dịch bất biến gồm schema, chỉ mục tìm kiếm và luật Cedar được ghim cho từng request.", "<code>gap-snapshot</code> (<code>ArcSwap</code>)"],
                        ["<code>principal</code>", "Danh tính người dùng hoặc AI Agent đã xác thực được kiểm tra quyền qua Cedar default-deny.", "<code>gap-sec</code> + <code>policies/default.cedar</code>"],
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
                    '{\n  "mcpServers": {\n    "gap-gateway": {\n      "command": "/path/to/GraphProtocol/target/dist/gap",\n      "args": ["serve", "--config", "examples/walking-skeleton/gap.toml", "--stdio"]\n    }\n  }\n}',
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
                + """<p>Ranh giới biên dịch này được kiểm tra bắt buộc ở CI bằng <code>tools/check_layers.py</code> trên đủ <strong>38 crates</strong>: các crate thuộc đường thực thi nóng (<code>gap-exec</code>, <code>gap-plan</code>, <code>gap-net</code>, <code>gap-transport</code>, <code>gap-snapshot</code>, <code>gap-balance</code>, <code>gap-ngc-vector</code>, <code>gap-ngc-peer</code>, <code>gap-ngc-ndc</code>, <code>gap-ngc-olap</code>, <code>gap-ngc-surreal</code>) sẽ báo lỗi ngay nếu bất kỳ thư viện ML nào lọt vào cây phụ thuộc. Mọi lưu lượng mạng đi ra đi qua tầng L2 <code>gap-net</code> (<code>ADR-033</code>, kiểm chứng trên <code>415</code> tệp Rust sản xuất bởi <code>tools/check_egress.py</code>).</p>""",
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
            "Native Graph Connectors (NGC) giúp đưa API REST, cơ sở dữ liệu SQL, gRPC, GraphQL subgraph, CLI và AST mã nguồn vào chung đồ thị mà không phải viết resolver thủ công."
        ),
        "learn_bullets": [
            "Ví dụ trực quan đưa một endpoint OpenAPI REST vào `gap.toml` kèm gom batch `x-gap-in-param`.",
            "So sánh 6 adapter NGC chính thức được đóng gói sẵn trong dự án.",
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
                "h2": "Toàn bộ 11 Adapter NGC Đóng gói Sẵn (`ADR-030`, `ADR-032`..`040`)",
                "subheadings": [],
                "html": data_table(
                    "11 Native Graph Connectors chuẩn hóa hợp đồng protobuf NGC v1 (12 giao thức tính cả MCP)",
                    ["Crate Adapter", "Nguồn Dữ liệu", "Cơ chế Batch & Bảo vệ"],
                    [
                        ["<code>gap-ngc-openapi</code>", "OpenAPI 3.0 / REST JSON", "Hỗ trợ gom lô qua <code>x-gap-in-param</code> + ghim IP qua <code>gap-net</code>."],
                        ["<code>gap-ngc-sql</code>", "SQLite / PostgreSQL", "Ánh xạ bảng &amp; khóa ngoại thành cạnh đồ thị gom lô <code>IN (...)</code>."],
                        ["<code>gap-ngc-graphql</code>", "GraphQL subgraphs, Fed v2, Hasura, Prisma", "Gom lô <code>_in</code> <code>foreach</code>, luồng SSE + <code>@pii</code>, nhập Apollo Fed v2 / Prisma qua <code>gap-net</code>."],
                        ["<code>gap-ngc-grpc</code>", "Dịch vụ gRPC / Protobuf", "Biên dịch <code>.proto</code> thuần Rust bằng <code>protox</code>, hỗ trợ TLS/mTLS qua <code>gap-net</code>."],
                        ["<code>gap-ngc-cli</code>", "Công cụ dòng lệnh nội bộ", "Cô lập bắt buộc trong OS sandbox Bubblewrap / Seatbelt với biến môi trường giới hạn."],
                        ["<code>gap-ngc-code</code>", "Kho mã nguồn đa ngôn ngữ", "Phân tích AST qua <code>tree-sitter</code> giúp giảm tới 208x token đọc mã nguồn."],
                        ["<strong><code>gap-ngc-vector</code></strong>", "Qdrant, <code>pgvector</code>, Chroma", "Adapter Zero-ML đẩy tiền lọc Cedar <code>EmbeddingSpace</code> + <code>tenant_id</code> trước ANN + <code>foreach</code> (<strong>11.044 ops/s</strong>, <code>8/200</code> calls)."],
                        ["<strong><code>gap-ngc-peer</code></strong>", "Nút GAP từ xa (<code>NGC-042</code>)", "Liên kết siêu đồ thị tiền tố <code>&lt;peer_id&gt;_&lt;branch&gt;_*</code>, <code>Sketch</code> muối tenant, mTLS SPIFFE + RFC 8693 + Cedar kép + <code>INV-20</code> (<strong>19.575 ops/s</strong>)."],
                        ["<strong><code>gap-ngc-ndc</code></strong>", "Hasura NDC v0.2 / OpenDD", "Gom lô 1-RT <code>variables[]</code> <code>foreach</code> (<strong>183,0k ops/s</strong>), chống trùng alias, ép tenant procedure mảng &amp; kiểm tra <code>verify_rows_tenant</code>."],
                        ["<strong><code>gap-ngc-olap</code></strong>", "ClickHouse HTTP / SQL phân tích", "Mặc định tuyệt đối <code>read_only = true</code> + tùy chọn <code>INSERT</code> nối đuôi bắt buộc <code>partition_keys</code> (cấm ghi/sửa OLTP) để bảo vệ merge-tree parts."],
                        ["<strong><code>gap-ngc-surreal</code></strong>", "SurrealDB 3.x &amp; 4.x HTTP/SQL", "Không nhiễm BSL; hỗ trợ v3 <code>/sql</code> &amp; v4 <code>path_scoped_v4</code> (<code>/ns/{ns}/db/{db}/sql</code>), <code>read_only_strict</code> + staleness <code>&lt;= 60s</code>, gom lô <code>INSIDE $ids</code> (<strong>161,0k ops/s</strong>), cursor BLAKE3 &amp; kiểm tra tenant từng hàng."],
                    ],
                )
                + """<p>Toàn bộ adapter HTTP/gRPC đi ra đều đi qua tầng L2 <code>gap-net</code> (<code>ADR-033</code>, kiểm định qua <code>tools/check_egress.py</code>) và truyền khung <code>SlotRows</code> bị chặn biên qua <code>ForeachCollector</code> dùng chung (<code>ADR-035</code>).</p>""",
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

Cả 6 adapter (`OpenAPI`, `SQL`, `GraphQL`, `gRPC`, `CLI`, `Code AST`) đều dùng chung hợp đồng `proto/gap/ngc/v1/ngc.proto` (`Describe`, `BatchQuery`, `Mutate`, `StreamEvents`, `Ping`) và đi qua cổng duyệt `gap proposals approve`.
""",
    }

    return pages
