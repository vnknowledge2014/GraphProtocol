"""Editorial localized inline SVG diagrams compliant with diagram-design and DESIGN.md."""
from __future__ import annotations

from .render import esc, render_svg_figure


def _arrow_defs(prefix: str) -> str:
    return f"""<defs>
      <marker id="{esc(prefix)}-arr-muted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--muted)"/>
      </marker>
      <marker id="{esc(prefix)}-arr-accent" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--accent)"/>
      </marker>
      <marker id="{esc(prefix)}-arr-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--ok)"/>
      </marker>
      <marker id="{esc(prefix)}-arr-warn" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--warn)"/>
      </marker>
    </defs>"""


def svg_mental_model(lang: str) -> str:
    """Editorial before/after comparison: Flat Direct-MCP vs Unified GAP Supergraph."""
    if lang == "vi":
        title = "So sánh Direct-MCP phẳng và Cổng GAP hợp nhất"
        desc = "So sánh trực quan cách nạp 1.000 tool làm phình 203.421 tokens với 5 công cụ tĩnh 651 tokens qua GAP."
        b_tag, b_head = "CÁCH CŨ", "Direct-MCP phẳng (Tự nối rời)"
        b_box1, b_box2 = "203.421 tokens schema nạp sẵn", "Đẩy toàn bộ 1.000 công cụ mỗi lượt hỏi"
        b_arr = "Vòng lặp N+1 qua LLM (4 lượt)"
        b_box3, b_sub = "Mô tả dễ bị sửa lén (Rug Pull)", "Thiếu lớp kiểm soát Cedar tập trung"
        g_tag, g_head = "VỚI GAP", "Siêu đồ thị Thống nhất (5 tool)"
        g_box1, g_box2 = "Cố định 651 tokens (L0 -> L1 -> L2)", "Chỉ mở đúng 1 schema khi cần gọi"
        g_arr = "Gom lô DataLoader + ArcSwap (2 lượt)"
        g_box3, g_sub = "13 giao thức · 11 NGC Connectors", "Cedar mặc định từ chối + EgressGuard"
    else:
        title = "Flat Direct-MCP vs Unified GAP Supergraph"
        desc = "Side-by-side comparison showing 203,421-token prompt bloat in Direct-MCP versus fixed 651-token discovery in GAP."
        b_tag, b_head = "WITHOUT GAP", "Flat Direct-MCP Wiring"
        b_box1, b_box2 = "203,421 tokens dumped up front", "1,000 raw schemas resent every turn"
        b_arr = "Agent N+1 loop (4 turns)"
        b_box3, b_sub = "Mutable descriptions (Rug Pull risk)", "No shared Cedar policy boundary"
        g_tag, g_head = "WITH GAP", "Typed Supergraph (5 static tools)"
        g_box1, g_box2 = "Fixed 651 tokens (L0 -> L1 -> L2)", "Hydrate only 1 schema on demand"
        g_arr = "DataLoader Batch + ArcSwap (2 turns)"
        g_box3, g_sub = "13 protocols · 11 NGC Connectors", "Cedar default-deny + EgressGuard"

    inner = f"""{_arrow_defs("mm")}
    <!-- Zones drawn before connectors and nodes -->
    <rect x="16" y="16" width="400" height="272" rx="6" fill="var(--surface-alt)" stroke="var(--border)" stroke-width="1.5"/>
    <rect x="444" y="16" width="400" height="272" rx="6" fill="var(--surface-alt)" stroke="var(--accent)" stroke-width="2"/>

    <!-- Orthogonal connectors BEFORE boxes -->
    <line x1="216" y1="116" x2="216" y2="176" stroke="var(--warn)" stroke-width="2" stroke-dasharray="5 4" marker-end="url(#mm-arr-warn)"/>
    <line x1="644" y1="116" x2="644" y2="176" stroke="var(--ok)" stroke-width="2" marker-end="url(#mm-arr-ok)"/>

    <!-- Arrow label masks sized strictly above 2px padding -->
    <rect x="52" y="132" width="328" height="24" rx="2" fill="var(--surface)"/>
    <text x="216" y="148" text-anchor="middle" fill="var(--warn)" font-size="11.5" font-weight="700">{esc(b_arr)}</text>
    <rect x="480" y="132" width="328" height="24" rx="2" fill="var(--surface)"/>
    <text x="644" y="148" text-anchor="middle" fill="var(--ok)" font-size="11.5" font-weight="700">{esc(g_arr)}</text>

    <!-- Left zone nodes -->
    <rect x="32" y="28" width="96" height="20" rx="2" fill="var(--surface)" stroke="var(--warn)"/>
    <text x="80" y="42" text-anchor="middle" fill="var(--warn)" font-size="10.5" font-weight="700">{esc(b_tag)}</text>
    <text x="140" y="43" fill="var(--text)" font-size="13" font-weight="700">{esc(b_head)}</text>

    <rect x="32" y="60" width="368" height="56" rx="6" fill="var(--surface)" stroke="var(--border)"/>
    <text x="216" y="84" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="700">{esc(b_box1)}</text>
    <text x="216" y="103" text-anchor="middle" fill="var(--muted)" font-size="11.5">{esc(b_box2)}</text>

    <rect x="32" y="180" width="368" height="88" rx="6" fill="var(--surface)" stroke="var(--border)"/>
    <text x="216" y="216" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="600">{esc(b_box3)}</text>
    <text x="216" y="242" text-anchor="middle" fill="var(--muted)" font-size="11.5">{esc(b_sub)}</text>

    <!-- Right zone nodes -->
    <rect x="460" y="28" width="96" height="20" rx="2" fill="var(--accent-soft)" stroke="var(--accent)"/>
    <text x="508" y="42" text-anchor="middle" fill="var(--accent)" font-size="10.5" font-weight="700">{esc(g_tag)}</text>
    <text x="568" y="43" fill="var(--accent)" font-size="13" font-weight="700">{esc(g_head)}</text>

    <rect x="460" y="60" width="368" height="56" rx="6" fill="var(--surface)" stroke="var(--accent)"/>
    <text x="644" y="84" text-anchor="middle" fill="var(--accent)" font-size="13" font-weight="700">{esc(g_box1)}</text>
    <text x="644" y="103" text-anchor="middle" fill="var(--muted)" font-size="11.5">{esc(g_box2)}</text>

    <rect x="460" y="180" width="368" height="88" rx="6" fill="var(--surface)" stroke="var(--ok)"/>
    <text x="644" y="216" text-anchor="middle" fill="var(--ok)" font-size="13" font-weight="700">{esc(g_box3)}</text>
    <text x="644" y="242" text-anchor="middle" fill="var(--muted)" font-size="11.5">{esc(g_sub)}</text>"""
    return render_svg_figure(
        f"mental-model-{lang}", title, desc, "0 0 860 304", 860, 304, inner, title
    )


def svg_three_planes(lang: str) -> str:
    """Layer stack separating Discovery, Zero-ML Execution, and Control planes."""
    if lang == "vi":
        title = "Kiến trúc 3 Mặt phẳng tách biệt hoàn toàn trong GAP"
        desc = "Sơ đồ phân tầng giữa Mặt phẳng Khám phá, Mặt phẳng Thực thi Zero-ML và Mặt phẳng Kiểm soát."
        p2, p2s = "Mặt phẳng 2: Khám phá Ý định Lũy tiến", "Tìm công cụ theo nhu cầu (L0/L1/L2) · Lọc quyền trước · System-1 tùy chọn"
        p1, p1s = "Mặt phẳng 1: Thực thi Tất định (0% ML — Hot Path)", "Cedar Policy -> PlanCache -> ArcSwap Snapshot (~15 ns) -> BatchJoin -> EgressGuard"
        p3, p3s = "Mặt phẳng 3: Kiểm soát & Ingest Zero-Trust", "Duyệt đề xuất trước khi chạy · Kiểm băm chống Rug-Pull · Tự lùi nếu có lỗi"
        l21, l31 = "TRUY VẤN ĐÃ CHỌN", "HOÁN ĐỔI NGUYÊN TỬ"
    else:
        title = "GAP Three-Plane Strict Architectural Separation"
        desc = "Layered diagram separating Intent Discovery, Zero-ML Deterministic Execution, and Zero-Trust Control."
        p2, p2s = "Plane 2: Progressive Intent Discovery", "On-demand tool lookup (L0/L1/L2) · Visibility filter first · Optional System-1"
        p1, p1s = "Plane 1: Deterministic Execution (Zero-ML Hot Path)", "Cedar Policy -> PlanCache -> ArcSwap Snapshot (~15 ns) -> BatchJoin -> EgressGuard"
        p3, p3s = "Plane 3: Zero-Trust Control & Ingestion", "Propose-Not-Activate · BLAKE3 Drift Guard · Automatic RollbackWatcher"
        l21, l31 = "SELECTED QUERY", "ARCSWAP PUBLISH"

    inner = f"""{_arrow_defs("tp")}
    <line x1="256" y1="92" x2="256" y2="128" stroke="var(--accent)" stroke-width="2" marker-end="url(#tp-arr-accent)"/>
    <line x1="256" y1="244" x2="256" y2="208" stroke="var(--warn)" stroke-width="2" marker-end="url(#tp-arr-warn)"/>

    <rect x="272" y="98" width="180" height="22" rx="2" fill="var(--surface)" stroke="var(--border)"/>
    <text x="362" y="113" text-anchor="middle" fill="var(--accent)" font-size="10.5" font-weight="700">{esc(l21)}</text>

    <rect x="272" y="214" width="188" height="22" rx="2" fill="var(--surface)" stroke="var(--border)"/>
    <text x="366" y="229" text-anchor="middle" fill="var(--warn)" font-size="10.5" font-weight="700">{esc(l31)}</text>

    <rect x="16" y="16" width="828" height="76" rx="6" fill="var(--surface-alt)" stroke="var(--accent)" stroke-width="1.5"/>
    <text x="36" y="44" fill="var(--accent)" font-size="14" font-weight="700">{esc(p2)}</text>
    <text x="36" y="70" fill="var(--text)" font-size="12.5">{esc(p2s)}</text>

    <rect x="16" y="128" width="828" height="80" rx="6" fill="var(--surface)" stroke="var(--ok)" stroke-width="2"/>
    <text x="36" y="156" fill="var(--ok)" font-size="14" font-weight="700">{esc(p1)}</text>
    <text x="36" y="184" fill="var(--text)" font-size="12.5">{esc(p1s)}</text>

    <rect x="16" y="244" width="828" height="76" rx="6" fill="var(--surface-alt)" stroke="var(--warn)" stroke-width="1.5"/>
    <text x="36" y="272" fill="var(--warn)" font-size="14" font-weight="700">{esc(p3)}</text>
    <text x="36" y="298" fill="var(--text)" font-size="12.5">{esc(p3s)}</text>"""
    return render_svg_figure(
        f"three-planes-{lang}", title, desc, "0 0 860 336", 860, 336, inner, title
    )


def svg_progressive_levels(lang: str) -> str:
    """Orthogonal 2-row flow showing L0 -> L1 -> L2 -> Execution at fixed 651 tokens."""
    if lang == "vi":
        title = "Quy trình Khám phá Lũy tiến 3 tầng (cố định 651 tokens)"
        desc = "AI Agent đi qua 4 bước từ mục lục tĩnh 651 tokens đến khi thực thi truy vấn định kiểu."
        s0, s0b = "0. tools/list tĩnh", "Chỉ 5 công cụ (651 tok)"
        s1, s1b = "1. L0: gap_describe", "Mục lục nhánh (<=24 tok)"
        s2, s2b = "2. L1: gap_search", "Tìm kiếm lọc Cedar trước"
        s3, s3b = "3. L2: gap_describe", "Mở đúng kiểu dữ liệu cần"
        s4, s4b = "4. gap_query / mutate", "Thực thi gộp lô an toàn"
    else:
        title = "Progressive Discovery L0 to L2 Flow (Fixed 651 Tokens)"
        desc = "Four-step path from a 5-tool static surface to on-demand type hydration and typed execution."
        s0, s0b = "0. Static tools/list", "5 static tools (651 tok)"
        s1, s1b = "1. L0: gap_describe", "Branch map (<=24 tok)"
        s2, s2b = "2. L1: gap_search", "BM25 + Cedar bitset first"
        s3, s3b = "3. L2: gap_describe", "Hydrate 1 exact return type"
        s4, s4b = "4. gap_query / mutate", "Typed batched execution"

    inner = f"""{_arrow_defs("pl")}
    <!-- Orthogonal connectors before boxes -->
    <line x1="272" y1="56" x2="300" y2="56" stroke="var(--accent)" stroke-width="2" marker-end="url(#pl-arr-accent)"/>
    <line x1="560" y1="56" x2="588" y2="56" stroke="var(--accent)" stroke-width="2" marker-end="url(#pl-arr-accent)"/>
    <path d="M 716 96 L 716 112 Q 716 120 708 120 L 220 120 Q 212 120 212 128 L 212 140" fill="none" stroke="var(--accent)" stroke-width="2" marker-end="url(#pl-arr-accent)"/>
    <line x1="408" y1="184" x2="448" y2="184" stroke="var(--ok)" stroke-width="2" marker-end="url(#pl-arr-ok)"/>

    <rect x="16" y="16" width="256" height="80" rx="6" fill="var(--surface)" stroke="var(--accent)" stroke-width="1.5"/>
    <text x="144" y="48" text-anchor="middle" fill="var(--accent)" font-size="13" font-weight="700">{esc(s0)}</text>
    <text x="144" y="72" text-anchor="middle" fill="var(--muted)" font-size="11.5">{esc(s0b)}</text>

    <rect x="304" y="16" width="256" height="80" rx="6" fill="var(--surface-alt)" stroke="var(--border)" stroke-width="1.5"/>
    <text x="432" y="48" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="700">{esc(s1)}</text>
    <text x="432" y="72" text-anchor="middle" fill="var(--muted)" font-size="11.5">{esc(s1b)}</text>

    <rect x="592" y="16" width="252" height="80" rx="6" fill="var(--surface-alt)" stroke="var(--warn)" stroke-width="1.5"/>
    <text x="718" y="48" text-anchor="middle" fill="var(--warn)" font-size="13" font-weight="700">{esc(s2)}</text>
    <text x="718" y="72" text-anchor="middle" fill="var(--muted)" font-size="11.5">{esc(s2b)}</text>

    <rect x="16" y="144" width="392" height="80" rx="6" fill="var(--surface-alt)" stroke="var(--border)" stroke-width="1.5"/>
    <text x="212" y="176" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="700">{esc(s3)}</text>
    <text x="212" y="200" text-anchor="middle" fill="var(--muted)" font-size="12">{esc(s3b)}</text>

    <rect x="452" y="144" width="392" height="80" rx="6" fill="var(--surface)" stroke="var(--ok)" stroke-width="2"/>
    <text x="648" y="176" text-anchor="middle" fill="var(--ok)" font-size="13" font-weight="700">{esc(s4)}</text>
    <text x="648" y="200" text-anchor="middle" fill="var(--muted)" font-size="12">{esc(s4b)}</text>"""
    return render_svg_figure(
        f"progressive-levels-{lang}", title, desc, "0 0 860 240", 860, 240, inner, title
    )


def svg_batch_join(lang: str) -> str:
    """N+1 LLM waterfall vs DataLoader BatchJoin comparison."""
    if lang == "vi":
        title = "So sánh thác nước N+1 qua LLM và gom lô DataLoader"
        desc = "Minh họa việc gom 50 lệnh gọi rời rạc thành 1 khung gộp duy nhất."
        left_h = "Cách cũ: Vòng lặp N+1 (4 lượt)"
        left_s1 = "LLM gọi danh sách -> nhận 50 ID"
        left_s2 = "LLM tự gọi rời 50 lần: /orders?c=1..50"
        right_h = "GAP @join: Gom lô (2 lượt)"
        right_s1 = "gap-exec khử trùng lặp tập khóa {1..50}"
        right_s2 = "Gửi 1 lô BatchQuery duy nhất"
    else:
        title = "LLM N+1 Waterfall vs GAP DataLoader BatchJoin"
        desc = "Comparing 50 sequential HTTP lookups against deduplicated batch execution."
        left_h = "Direct-MCP: N+1 Loop (4 turns)"
        left_s1 = "LLM calls customers -> gets 50 IDs"
        left_s2 = "Agent fires 50 sequential HTTP calls"
        right_h = "GAP @join: Batched (2 turns)"
        right_s1 = "gap-exec deduplicates keys {1..50}"
        right_s2 = "Single BatchQuery call (max_batch)"

    inner = f"""{_arrow_defs("bj")}
    <rect x="16" y="12" width="400" height="176" rx="6" fill="var(--surface-alt)" stroke="var(--border)" stroke-width="1.5"/>
    <rect x="444" y="12" width="400" height="176" rx="6" fill="var(--surface-alt)" stroke="var(--ok)" stroke-width="2"/>

    <line x1="216" y1="96" x2="216" y2="128" stroke="var(--warn)" stroke-width="2" stroke-dasharray="5 4" marker-end="url(#bj-arr-warn)"/>
    <line x1="644" y1="96" x2="644" y2="128" stroke="var(--ok)" stroke-width="2" marker-end="url(#bj-arr-ok)"/>

    <text x="216" y="38" text-anchor="middle" fill="var(--warn)" font-size="13" font-weight="700">{esc(left_h)}</text>
    <rect x="32" y="56" width="368" height="40" rx="6" fill="var(--surface)" stroke="var(--border)"/>
    <text x="216" y="81" text-anchor="middle" fill="var(--text)" font-size="12">{esc(left_s1)}</text>
    <rect x="32" y="132" width="368" height="40" rx="6" fill="var(--surface)" stroke="var(--warn)"/>
    <text x="216" y="157" text-anchor="middle" fill="var(--warn)" font-size="12" font-weight="600">{esc(left_s2)}</text>

    <text x="644" y="38" text-anchor="middle" fill="var(--ok)" font-size="13" font-weight="700">{esc(right_h)}</text>
    <rect x="460" y="56" width="368" height="40" rx="6" fill="var(--surface)" stroke="var(--border)"/>
    <text x="644" y="81" text-anchor="middle" fill="var(--text)" font-size="12">{esc(right_s1)}</text>
    <rect x="460" y="132" width="368" height="40" rx="6" fill="var(--surface)" stroke="var(--ok)"/>
    <text x="644" y="157" text-anchor="middle" fill="var(--ok)" font-size="12" font-weight="700">{esc(right_s2)}</text>"""
    return render_svg_figure(
        f"batch-join-{lang}", title, desc, "0 0 860 200", 860, 200, inner, title
    )


def svg_facade_flow(lang: str) -> str:
    """Three-axis host integration (MCP, A2A, AG-UI) + 13 Protocols / 11 NGC flow."""
    if lang == "vi":
        title = "Luồng kết nối AI Host qua MCP, A2A, AG-UI và 13 Giao thức"
        desc = "Sơ đồ kết nối các trợ lý AI qua tầng truyền tải bảo mật vào 11 connector NGC."
        hosts, h1, h2, h3 = "AI Hosts & UI", "Claude · Cursor", "Antigravity", "Web AG-UI"
        trans, t1 = "HTTP/2 + HTTP/3 QUIC", "TLS 1.3 (tắt 0-RTT)"
        gw1, gw2, gwl1, gwl2 = "Cổng GAP", "(gap-server)", "Cedar · ArcSwap", "DataLoader · BLAKE3"
        ngc, n1, n2, n3 = "11 NGC (13 Giao thức)", "REST · SQL · GraphQL", "gRPC · CLI · Code AST", "Vector · Surreal · A2A"
    else:
        title = "AI Host Integration via MCP, A2A, AG-UI, and 13 Protocols"
        desc = "Connecting desktop/web AI clients over encrypted transport into 11 NGC adapters covering 13 protocols."
        hosts, h1, h2, h3 = "AI Hosts & UI", "Claude · Cursor", "Antigravity", "AG-UI Clients"
        trans, t1 = "HTTP/2 + HTTP/3 QUIC", "TLS 1.3 (0-RTT off)"
        gw1, gw2, gwl1, gwl2 = "GAP Gateway", "(gap-server)", "Cedar · ArcSwap", "DataLoader · BLAKE3"
        ngc, n1, n2, n3 = "11 NGC (13 Protocols)", "REST · SQL · GraphQL", "gRPC · CLI · Code AST", "Vector · Surreal · A2A"

    inner = f"""{_arrow_defs("ff")}
    <line x1="204" y1="100" x2="224" y2="100" stroke="var(--accent)" stroke-width="2" marker-end="url(#ff-arr-accent)"/>
    <line x1="416" y1="100" x2="436" y2="100" stroke="var(--ok)" stroke-width="2" marker-end="url(#ff-arr-ok)"/>
    <line x1="628" y1="100" x2="648" y2="100" stroke="var(--ok)" stroke-width="2" marker-end="url(#ff-arr-ok)"/>

    <rect x="16" y="20" width="188" height="160" rx="6" fill="var(--surface-alt)" stroke="var(--border)"/>
    <text x="110" y="54" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="700">{esc(hosts)}</text>
    <text x="110" y="88" text-anchor="middle" fill="var(--muted)" font-size="12">{esc(h1)}</text>
    <text x="110" y="112" text-anchor="middle" fill="var(--muted)" font-size="12">{esc(h2)}</text>
    <text x="110" y="138" text-anchor="middle" fill="var(--accent)" font-size="12" font-weight="600">{esc(h3)}</text>

    <rect x="228" y="20" width="188" height="160" rx="6" fill="var(--surface)" stroke="var(--accent)"/>
    <text x="322" y="54" text-anchor="middle" fill="var(--accent)" font-size="13" font-weight="700">{esc(trans)}</text>
    <text x="322" y="88" text-anchor="middle" fill="var(--text)" font-size="12">{esc(t1)}</text>
    <text x="322" y="112" text-anchor="middle" fill="var(--muted)" font-size="12">/graphql · /mcp</text>
    <text x="322" y="138" text-anchor="middle" fill="var(--muted)" font-size="12">/ag-ui · A2A v1.0</text>

    <rect x="440" y="20" width="188" height="160" rx="6" fill="var(--surface)" stroke="var(--ok)" stroke-width="2"/>
    <text x="534" y="48" text-anchor="middle" fill="var(--ok)" font-size="13" font-weight="700">{esc(gw1)}</text>
    <text x="534" y="66" text-anchor="middle" fill="var(--ok)" font-size="11.5" font-weight="600">{esc(gw2)}</text>
    <text x="534" y="98" text-anchor="middle" fill="var(--text)" font-size="12">{esc(gwl1)}</text>
    <text x="534" y="122" text-anchor="middle" fill="var(--text)" font-size="12">{esc(gwl2)}</text>
    <text x="534" y="148" text-anchor="middle" fill="var(--muted)" font-size="11">5,013 req/s · 28.86ms</text>

    <rect x="652" y="20" width="192" height="160" rx="6" fill="var(--surface-alt)" stroke="var(--border)"/>
    <text x="748" y="54" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="700">{esc(ngc)}</text>
    <text x="748" y="88" text-anchor="middle" fill="var(--muted)" font-size="11.5">{esc(n1)}</text>
    <text x="748" y="112" text-anchor="middle" fill="var(--muted)" font-size="11.5">{esc(n2)}</text>
    <text x="748" y="138" text-anchor="middle" fill="var(--accent)" font-size="11.5" font-weight="600">{esc(n3)}</text>"""
    return render_svg_figure(
        f"facade-flow-{lang}", title, desc, "0 0 860 200", 860, 200, inner, title
    )


def svg_query_mirror(lang: str) -> str:
    """Visual diagram showing a GraphQL/GAP-QL query mirroring the exact returned JSON shape 1:1."""
    if lang == "vi":
        title = "Truy vấn GAP-QL phản chiếu đúng 1:1 cấu trúc JSON nhận về"
        desc = "Trường nào được hỏi trong truy vấn GraphQL sẽ trả về đúng cấu trúc JSON tương ứng."
        left_h, mid_l, right_h = "1. Truy vấn bạn viết", "Thực thi song song", "2. Kết quả JSON 1:1"
    else:
        title = "A GAP-QL Query Mirrors Its Returned JSON Shape 1:1"
        desc = "Fields asked in the query return in the exact nested JSON structure."
        left_h, mid_l, right_h = "1. Query Shape", "Parallel Fetch", "2. 1:1 JSON Output"

    inner = f"""{_arrow_defs("qm")}
    <line x1="352" y1="112" x2="504" y2="112" stroke="var(--accent)" stroke-width="2" marker-end="url(#qm-arr-accent)"/>
    <rect x="356" y="76" width="144" height="24" rx="2" fill="var(--surface)" stroke="var(--accent)"/>
    <text x="428" y="92" text-anchor="middle" fill="var(--accent)" font-size="11" font-weight="700">{esc(mid_l)}</text>
    <text x="428" y="132" text-anchor="middle" fill="var(--muted)" font-size="11">1 HTTP Request</text>

    <rect x="16" y="16" width="336" height="192" rx="6" fill="var(--surface)" stroke="var(--accent)" stroke-width="1.5"/>
    <text x="32" y="42" fill="var(--accent)" font-size="13" font-weight="700">{esc(left_h)}</text>
    <text x="32" y="68" fill="var(--text)" font-size="11.5" font-family="ui-monospace,monospace">query {{</text>
    <text x="48" y="90" fill="var(--text)" font-size="11.5" font-family="ui-monospace,monospace">customer(id: 1) {{</text>
    <text x="64" y="112" fill="var(--accent)" font-size="11.5" font-weight="700" font-family="ui-monospace,monospace">id   name   tier</text>
    <text x="48" y="134" fill="var(--text)" font-size="11.5" font-family="ui-monospace,monospace">}}</text>
    <text x="48" y="156" fill="var(--ok)" font-size="11.5" font-weight="700" font-family="ui-monospace,monospace">customer_notes(customer_id: 1)</text>
    <text x="32" y="178" fill="var(--text)" font-size="11.5" font-family="ui-monospace,monospace">}}</text>

    <rect x="508" y="16" width="336" height="192" rx="6" fill="var(--surface)" stroke="var(--ok)" stroke-width="1.5"/>
    <text x="524" y="42" fill="var(--ok)" font-size="13" font-weight="700">{esc(right_h)}</text>
    <text x="524" y="68" fill="var(--text)" font-size="11.5" font-family="ui-monospace,monospace">{{ "data": {{</text>
    <text x="540" y="90" fill="var(--text)" font-size="11.5" font-family="ui-monospace,monospace">"customer": {{</text>
    <text x="556" y="112" fill="var(--accent)" font-size="11.5" font-weight="700" font-family="ui-monospace,monospace">"id": 1, "name": "Ada", "tier": "vip"</text>
    <text x="540" y="134" fill="var(--text)" font-size="11.5" font-family="ui-monospace,monospace">}},</text>
    <text x="540" y="156" fill="var(--ok)" font-size="11.5" font-weight="700" font-family="ui-monospace,monospace">"customer_notes": {{ "notes": [...] }}</text>
    <text x="524" y="178" fill="var(--text)" font-size="11.5" font-family="ui-monospace,monospace">}} }}</text>"""
    return render_svg_figure(
        f"query-mirror-{lang}", title, desc, "0 0 860 224", 860, 224, inner, title
    )


def svg_execution_dataflow(lang: str) -> str:
    """Editorial 4-stage execution pipeline preserving `#home-dataflow-svg` animation hooks."""
    if lang == "vi":
        title = "Luồng thực thi Hot-Path 4 chặng (Zero-ML)"
        desc = "Mỗi request đi qua 4 chặng: Nhận yêu cầu, Kiểm tra Cedar, Thực thi nhánh gộp lô và Trả JSON kèm nhật ký băm."
        s1_t, s1_a, s1_b, s1_i = "1. Nhận yêu cầu", "POST /graphql · /mcp", "Ghim snapshot (~15 ns)", "CHẶNG NHẬN"
        s2_t, s2_a, s2_b, s2_i = "2. Duyệt quyền Cedar", "Luật mặc định từ chối", "Thuần code · < 0,1 ms", "CHẶNG DUYỆT"
        s3_t, s3_a, s3_b, s3_i = "3. Gọi Nhánh Đích", "Gom lô BatchJoin", "Chặn SSRF EgressGuard", "CHẶNG CHẠY"
        s4_t, s4_a, s4_b, s4_i = "4. Trả Kết quả", "JSON chuẩn hóa 1:1", "Ghi audit + Bọc T2", "CHẶNG TRẢ"
        banner = "Đường thực thi nóng (Plane 1): 0% ML — tốc độ ổn định và bảo mật tất định"
        caption = "Luồng 4 chặng khi xử lý mỗi yêu cầu (tự động tĩnh khi bật prefers-reduced-motion)."
    else:
        title = "4-Stage Hot-Path Execution Flow (Zero-ML)"
        desc = "Four deterministic execution steps: Pin Snapshot, Cedar Permit, Batch & EgressGuard, and Audited 1:1 Response."
        s1_t, s1_a, s1_b, s1_i = "1. Pin Request", "POST /graphql · /mcp", "Lock-free ArcSwap", "INGRESS"
        s2_t, s2_a, s2_b, s2_i = "2. Cedar Policy", "Default-deny check", "Zero-ML · < 0.1 ms", "POLICY"
        s3_t, s3_a, s3_b, s3_i = "3. Fetch & Batch", "DataLoader BatchJoin", "SSRF EgressGuard pin", "UPSTREAM"
        s4_t, s4_a, s4_b, s4_i = "4. Return & Audit", "Exact 1:1 JSON shape", "BLAKE3 log + T2 wrap", "EGRESS"
        banner = "Plane 1 Hot Path: Zero-ML deterministic execution (< 0.1 ms policy checks)"
        caption = "Four-stage execution flow (automatically static under prefers-reduced-motion: reduce)."

    inner = f"""{_arrow_defs("df")}
    <!-- Static connector arrows drawn before nodes -->
    <line x1="204" y1="76" x2="224" y2="76" stroke="var(--accent)" stroke-width="2" marker-end="url(#df-arr-accent)"/>
    <line x1="416" y1="76" x2="436" y2="76" stroke="var(--ok)" stroke-width="2" marker-end="url(#df-arr-ok)"/>
    <line x1="628" y1="76" x2="648" y2="76" stroke="var(--accent)" stroke-width="2" marker-end="url(#df-arr-accent)"/>

    <!-- Animated dashed track behind cards -->
    <line class="df-flow-track" x1="108" y1="76" x2="752" y2="76" stroke="var(--accent)" stroke-width="2" stroke-opacity="0.35"/>

    <g class="df-stage df-stage-1">
      <rect class="df-box" x="16" y="20" width="188" height="112" rx="6" fill="var(--surface)" stroke="var(--accent)" stroke-width="1.75"/>
      <text x="110" y="46" text-anchor="middle" fill="var(--accent)" font-size="13" font-weight="700">{esc(s1_t)}</text>
      <text x="110" y="70" text-anchor="middle" fill="var(--text)" font-size="11">{esc(s1_a)}</text>
      <text x="110" y="92" text-anchor="middle" fill="var(--muted)" font-size="11">{esc(s1_b)}</text>
      <text x="110" y="116" text-anchor="middle" fill="var(--accent)" font-size="10.5" font-weight="600">{esc(s1_i)}</text>
    </g>

    <g class="df-stage df-stage-2">
      <rect class="df-box df-box-cedar" x="228" y="20" width="188" height="112" rx="6" fill="var(--surface)" stroke="var(--ok)" stroke-width="2"/>
      <text x="322" y="46" text-anchor="middle" fill="var(--ok)" font-size="13" font-weight="700">{esc(s2_t)}</text>
      <text x="322" y="70" text-anchor="middle" fill="var(--text)" font-size="11">{esc(s2_a)}</text>
      <text x="322" y="92" text-anchor="middle" fill="var(--ok)" font-size="11" font-weight="700">{esc(s2_b)}</text>
      <text x="322" y="116" text-anchor="middle" fill="var(--ok)" font-size="10.5" font-weight="600">{esc(s2_i)}</text>
    </g>

    <g class="df-stage df-stage-3">
      <rect class="df-box" x="440" y="20" width="188" height="112" rx="6" fill="var(--surface)" stroke="var(--accent)" stroke-width="1.75"/>
      <text x="534" y="46" text-anchor="middle" fill="var(--accent)" font-size="13" font-weight="700">{esc(s3_t)}</text>
      <text x="534" y="70" text-anchor="middle" fill="var(--text)" font-size="11">{esc(s3_a)}</text>
      <text x="534" y="92" text-anchor="middle" fill="var(--muted)" font-size="11">{esc(s3_b)}</text>
      <text x="534" y="116" text-anchor="middle" fill="var(--accent)" font-size="10.5" font-weight="600">{esc(s3_i)}</text>
    </g>

    <g class="df-stage df-stage-4">
      <rect class="df-box" x="652" y="20" width="192" height="112" rx="6" fill="var(--surface)" stroke="var(--ok)" stroke-width="1.75"/>
      <text x="748" y="46" text-anchor="middle" fill="var(--ok)" font-size="13" font-weight="700">{esc(s4_t)}</text>
      <text x="748" y="70" text-anchor="middle" fill="var(--text)" font-size="11">{esc(s4_a)}</text>
      <text x="748" y="92" text-anchor="middle" fill="var(--muted)" font-size="11">{esc(s4_b)}</text>
      <text x="748" y="116" text-anchor="middle" fill="var(--ok)" font-size="10.5" font-weight="600">{esc(s4_i)}</text>
    </g>

    <circle class="df-packet" cx="110" cy="12" r="5" fill="var(--ok)" stroke="var(--surface)" stroke-width="1.5"/>

    <rect x="16" y="156" width="828" height="48" rx="6" fill="var(--surface-alt)" stroke="var(--ok)" stroke-width="1.5"/>
    <text x="430" y="185" text-anchor="middle" fill="var(--ok)" font-size="12.5" font-weight="700">{esc(banner)}</text>"""
    return render_svg_figure(
        f"exec-dataflow-{lang}",
        title,
        desc,
        "0 0 860 220",
        860,
        220,
        inner,
        caption,
        extra_cls="dataflow-svg",
        svg_id="home-dataflow-svg",
    )
