"""Vietnamese Deep-Wiki pages: Knowledge Hub (Concepts & 67 ADRs) + Error Codes & Crates Matrix."""
from __future__ import annotations

from .nav import link_to_page
from .render import callout, esc
from .wiki_shared import (
    render_adr_ledger_table,
    render_error_catalog,
    render_protocol_and_crate_matrices,
    render_wiki_concept_explorer,
    render_wiki_graph_svg,
)


def build_wiki_vi() -> dict[str, dict]:
    u_hub = lambda target: link_to_page("wiki-hub", target, "vi")
    u_err = lambda target: link_to_page("wiki-errors-and-crates", target, "vi")

    prot_html, crate_html = render_protocol_and_crate_matrices("vi")

    wiki_hub = {
        "lead": (
            "Bách khoa toàn thư tương tác của Graph Agent Protocol: khám phá trực quan 6 trụ cột qua đồ thị tri thức, tìm nhanh khái niệm A-Z kèm backlinks (gồm OPT-001..016 và M22–M23 ADR-060..067), và tra cứu toàn bộ 67 Quyết định Kiến trúc (ADR-001 tới ADR-067)."
        ),
        "learn_bullets": [
            "Nhấn từng khối trên Đồ thị Tri thức SVG để lọc đồng thời mục khái niệm và các ADR liên quan.",
            "Đọc bộ thẻ khái niệm A-Z kèm liên kết ngược (backlinks) trỏ thẳng tới bài hướng dẫn và phòng Lab.",
            "Tra cứu đầy đủ 67 ADR trích xuất tự động từ docs/01-DECISIONS.md mỗi lần build tài liệu.",
        ],
        "sections": [
            {
                "id": "knowledge-graph",
                "h2": "1. Đồ Thị Tri Thức Kiến Trúc Tương Tác",
                "subheadings": [],
                "html": """<p>Chọn bất kỳ miền kiến trúc nào bên dưới (hoặc dùng phím Tab + Enter) để lọc đồng bộ các thẻ khái niệm và bảng 67 ADR theo đúng trụ cột đó:</p>"""
                + render_wiki_graph_svg("vi"),
            },
            {
                "id": "concepts-az",
                "h2": "2. Từ Điển Khái Niệm A-Z & Liên Kết Ngược (Backlinks)",
                "subheadings": [],
                "html": f"""<p>Mỗi mục từ tóm tắt quy tắc chuẩn tắc từ bộ đặc tả <code>spec/</code> và gắn liên kết trỏ thẳng về bài giải thích chi tiết. Cần tra bảng mã lỗi hoặc 43 crate Rust? Mở <a href="{esc(u_hub('wiki-errors-and-crates'))}">Wiki: 49 Mã lỗi &amp; 43 Crates</a>.</p>"""
                + render_wiki_concept_explorer("vi"),
            },
            {
                "id": "adr-ledger",
                "h2": "3. Bảng Tra Toàn Bộ 67 ADR (ADR-001..ADR-067)",
                "subheadings": [],
                "html": """<p>Phân tích trực tiếp từ tệp gốc <code>docs/01-DECISIONS.md</code> khi dựng trang tĩnh — đảm bảo 0 sai lệch so với mã nguồn hiện tại:</p>"""
                + render_adr_ledger_table("vi")
                + callout(
                    "note",
                    "Trang Tra cứu Bổ trợ Trong Wiki",
                    f"<p>Xem chi tiết ngữ nghĩa lỗi và cây phụ thuộc Rust tại <a href=\"{esc(u_hub('wiki-errors-and-crates'))}\">49 Mã lỗi &amp; 43 Crates</a>, hoặc tải gói hướng dẫn cho AI Agent ở <a href=\"{esc(u_hub('agent-skill'))}\">Trung tâm Tải Agent Skill</a>.</p>",
                ),
            },
        ],
        "markdown": """# GAP Wiki — Khái Niệm & 67 ADR

Bách khoa tương tác song ngữ trích xuất trực tiếp từ `docs/01-DECISIONS.md`, `spec/00..23` và `tools/layers.toml`:

- **Mục 1:** Đồ thị Tri thức Tương tác (`#wiki-graph-svg`).
- **Mục 2:** Bộ thẻ Khái niệm A-Z kèm liên kết ngược (backlinks) tới mọi trang hướng dẫn (gồm `OPT-001..016` và `ADR-060..067`).
- **Mục 3:** Đầy đủ 67 ADR từ `ADR-001` tới `ADR-067`.
- **Trang song hành:** `vi/wiki/errors-and-crates.html` (49 mã lỗi `GAP_*`, 18 giao thức, 43 crate Rust).
""",
    }

    wiki_errors = {
        "lead": (
            "Bảng tra cứu bách khoa trích trực tiếp từ mã nguồn Rust: lọc nhanh toàn bộ 49 mã lỗi chuẩn GAP_*, 12 nhóm ErrorClass, 18 giao thức backend hợp nhất và ma trận 43 crate phân tầng."
        ),
        "learn_bullets": [
            "Lọc 49 mã lỗi GAP_* theo nhóm ErrorClass, mã trạng thái HTTP tầng vận chuyển, cờ retry hay từ khóa.",
            "Đối chiếu cả 18 biến thể BranchProtocol qua 16 adapter NGC, MCP và A2A v1.0.",
            "Kiểm tra cấu trúc phân tầng L0..L6/Dev và nhãn 0-ML ARC-002 của toàn bộ 43 crate trích từ tools/layers.toml.",
        ],
        "sections": [
            {
                "id": "error-codes",
                "h2": "1. Toàn Bộ 49 Mã Lỗi Chuẩn Wire (`ErrorCode`)",
                "subheadings": [],
                "html": """<p>Trích nguyên bản từ <code>crates/gap-core/src/error.rs</code> (<code>ADR-023</code>). Lưu ý: lỗi ở cấp trường GraphQL trả về HTTP 200 kèm <code>errors[].extensions.code</code>, còn lỗi chặn sớm ở cấp request trả thẳng mã HTTP tương ứng:</p>"""
                + render_error_catalog("vi"),
            },
            {
                "id": "protocol-matrix",
                "h2": "2. 18 Giao Thức Hợp Nhất Trên 16 Adapter NGC + MCP & A2A",
                "subheadings": [],
                "html": f"""<p>16 crate adapter độc lập (<code>adapters/gap-ngc-*</code>, bổ sung <code>lsp</code>, <code>docs</code> và <code>media</code> ở bản <code>v2.2.0</code>) kết hợp cùng <code>gap-mcp</code> và <code>gap-a2a</code> cung cấp đầy đủ 18 giao thức <code>BranchProtocol</code> trong <code>gap-core</code>. Xem hướng dẫn tích hợp tại <a href="{esc(u_err('connectors-overview'))}">Tổng quan Kết nối Dữ liệu</a>.</p>"""
                + prot_html,
            },
            {
                "id": "crate-matrix",
                "h2": "3. Ma Trận Phân Tầng 43 Crate Rust (`ARC-001` & `ARC-002`)",
                "subheadings": [],
                "html": f"""<p>Được CI kiểm tra tự động qua <code>python3 tools/check_layers.py</code> trên <code>tools/layers.toml</code>: mọi crate chỉ được phụ thuộc tầng thấp hơn, và các crate đường nóng <code>no_ml</code> tuyệt đối không kéo thư viện ML hay trọng số khám phá. Quay lại <a href="{esc(u_err('wiki-hub'))}">GAP Wiki Khái niệm &amp; 67 ADR</a>.</p>"""
                + crate_html,
            },
        ],
        "markdown": """# Wiki — 49 Mã Lỗi, 18 Giao Thức & 43 Crates

1. **49 Mã Lỗi Chuẩn `GAP_*`:** Trích trực tiếp từ `crates/gap-core/src/error.rs` theo 12 nhóm `ErrorClass`.
2. **18 Giao Thức Hợp Nhất:** Gồm 16 `gap-ngc-*` adapter kèm `gap-mcp` và `gap-a2a`.
3. **43 Crates Rust (`tools/layers.toml`):** Phân tầng nghiêm ngặt `L0..L6` và cách ly `ARC-002` `0-ML`.
""",
    }

    return {
        "wiki-hub": wiki_hub,
        "wiki-errors-and-crates": wiki_errors,
    }
