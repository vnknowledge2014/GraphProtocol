"""Vietnamese Visual Primers page (5 interactive animations for non-specialists and builders)."""
from __future__ import annotations

from .nav import link_to_page
from .primers_shared import render_primer_widget
from .render import esc, glossary_term


def build_primers_vi() -> dict[str, dict]:
    u = lambda target: link_to_page("primers", target, "vi")
    pages: dict[str, dict] = {}

    pages["primers"] = {
        "lead": (
            "Hiểu GAP không cần đọc hàng trăm dòng đặc tả khô khan: bấm qua 5 mô hình tương tác để tận mắt thấy vì sao 1.000 công cụ chỉ tốn 651 tokens, vòng lặp N+1 biến mất thế nào, 4 chốt bảo mật hoạt động ra sao và đường chạy 0-ML nhanh đến mức nào."
        ),
        "learn_bullets": [
            "Bấm trực tiếp vào từng khối trong sơ đồ hoặc nhấn Tự động chạy để xem gói tin đi qua từng bước.",
            "Chuyển đổi quy mô N = 10 đến 1.000 và mô phỏng các kịch bản lỗi (Rug Pull, SSRF, timeout INV-17).",
            "Sau khi xem xong, nhảy sang Tour of GAP Tương tác để gõ và chạy thử truy vấn ShopOps ngay trên trình duyệt.",
        ],
        "sections": [
            {
                "id": "primer-discovery",
                "h2": "1. Khám phá Lũy tiến: Vì sao 1.000 Công cụ chỉ tốn 651 Tokens",
                "subheadings": [],
                "html": render_primer_widget(
                    "discovery",
                    "vi",
                    {
                        "intro_html": (
                            f"Hãy hình dung {glossary_term('progressive-discovery', 'khám phá lũy tiến', 'vi', 'pr-pd')} giống như tra mục lục thư viện trước khi mượn đúng cuốn sách cần đọc, thay vì ôm cả nghìn cuốn đặt lên bàn."
                        ),
                        "scenarios_aria": "Chọn quy mô N công cụ",
                        "scenarios": [
                            ("n1000", "N = 1.000 tools"),
                            ("n200", "N = 200 tools"),
                            ("n10", "N = 10 tools"),
                        ],
                        "step_labels": ["5 Tool Cố định", "L0 Tổng quan", "L1 Tìm kiếm", "L2 Kiểu + Chạy"],
                        "step_badge_default": "Bước 1 / 4",
                        "badge_default": "Direct-MCP: 203.421 tok | GAP: 651 tok (-99,7%)",
                        "init_title": "tools/list chỉ gửi đúng 5 công cụ tìm kiếm gọn nhẹ (651 tokens)",
                        "init_desc": "Dù ShopOps nối 10 hay 1.000 dịch vụ phía sau, danh sách MCP khởi đầu vẫn giữ nguyên không đổi.",
                        "init_req": '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                        "init_resp": '{"tools":["gap_search","gap_describe","gap_query","gap_mutate","gap_task"],"totalTokens":651}',
                        "svg": {
                            "title": "Sơ đồ Tương tác Khám phá Lũy tiến 651 Tokens",
                            "desc": "Sơ đồ so sánh Direct-MCP tăng tuyến tính với mô hình nạp 5 công cụ cố định của GAP.",
                            "meter_default": "Direct: 203.421 tok  vs  GAP: 651 tok",
                            "nodes": {
                                "agent": ("Trợ lý AI", "Ngữ cảnh khởi đầu"),
                                "tools_list": ("5 MCP Tool Cố định", "Luôn 651 tokens"),
                                "search_idx": ("gap_search (L1)", "Lọc Cedar + BM25"),
                                "schema_types": ("gap_describe (L2)", "Chỉ tải kiểu cần"),
                                "gateway_exec": ("ShopOps Thực thi", "1 truy vấn duy nhất"),
                            },
                            "edges": {
                                "e0": "tools/list",
                                "e1": "tìm L1",
                                "e2": "kiểu khớp",
                                "e3": "chạy L3",
                            },
                        },
                    },
                ),
            },
            {
                "id": "primer-batching",
                "h2": "2. Dập tắt Vòng lặp N+1 bằng Gom lô DataLoader `@join`",
                "subheadings": [],
                "html": render_primer_widget(
                    "batching",
                    "vi",
                    {
                        "intro_html": (
                            f"Thay vì để AI chạy đi chạy lại 50 lần cho từng khách hàng, bộ {glossary_term('dataloader', 'gom lô DataLoader', 'vi', 'pr-dl')} của GAP gom toàn bộ khóa liên kết và gửi đúng 1 yêu cầu hàng loạt."
                        ),
                        "scenarios_aria": "So sánh chiến lược thực thi",
                        "scenarios": [
                            ("with_gap", "Với GAP (Gom lô @join)"),
                            ("without_gap", "Không GAP (Vòng lặp N+1)"),
                        ],
                        "step_labels": ["Lấy Khách hàng", "Gom & Lọc Khóa", "1 Lệnh Batch", "Ghép JSON 1:1"],
                        "step_badge_default": "Bước 1 / 4",
                        "badge_default": "GAP: 2 lượt | 8.548 tok (N=1.000)",
                        "init_title": "Bước 1: Lấy 50 hồ sơ khách hàng chỉ trong một lần gọi",
                        "init_desc": "Bộ lập kế hoạch thực thi vế trái của @join trước mà không trả lượt dở dang về cho LLM.",
                        "init_req": 'query { shop_customers(limit: 50) { id name orders { total } notes } }',
                        "init_resp": '{"plan":"parent(shop_customers) -> collect(id) -> join(orders, notes)","status":"planning"}',
                        "svg": {
                            "title": "Sơ đồ Tương tác Gom lô DataLoader Triệt tiêu N+1",
                            "desc": "Sơ đồ đối chiếu vòng lặp tuần tự N+1 của agent với gom khóa hàng loạt của GAP.",
                            "nodes": {
                                "agent": ("Trợ lý ShopOps", "Gửi 1 query gộp"),
                                "planner": ("Bộ lập kế hoạch", "Tách nhánh @join"),
                                "dataloader": ("Hàng đợi Khóa", "Khử trùng [101..150]"),
                                "shop_api": ("REST /orders", "?ids=101,102,..."),
                                "notes_db": ("SQL / MCP Notes", "WHERE id IN (...)"),
                                "response": ("Cây JSON 1:1", "Không tốn lượt thêm"),
                            },
                            "edges": {
                                "b0": "1 truy vấn",
                                "b1": "50 khóa duy nhất",
                                "b2": "1 GET hàng loạt",
                                "b3": "1 SQL IN (...)",
                                "b5": "ghép kết quả",
                            },
                        },
                    },
                ),
            },
            {
                "id": "primer-checkpoints",
                "h2": "3. Bốn Chốt Chặn Bảo mật Tất định",
                "subheadings": [],
                "html": render_primer_widget(
                    "checkpoints",
                    "vi",
                    {
                        "intro_html": (
                            f"Mọi mô tả công cụ ngoài và kết nối mạng đi ra đều phải vượt qua các chốt khóa tất định — từ ghim băm {glossary_term('rug-pull', 'chống rug-pull', 'vi', 'pr-rp')} tới luật {glossary_term('cedar', 'Cedar', 'vi', 'pr-cedar')} và {glossary_term('egress-guard', 'chặn SSRF', 'vi', 'pr-eg')}."
                        ),
                        "scenarios_aria": "Kịch bản tấn công mô phỏng",
                        "scenarios": [
                            ("normal", "Đọc Dữ liệu Chuẩn"),
                            ("rug_pull", "Đổi Mô tả Rug Pull"),
                            ("cedar_deny", "Hoàn tiền Chưa duyệt"),
                            ("ssrf", "SSRF 169.254.169.254"),
                        ],
                        "step_labels": ["DriftMonitor", "Bọc Untrusted", "Luật Cedar", "EgressGuard"],
                        "step_badge_default": "Bước 1 / 4",
                        "badge_default": "Trạng thái: 4/4 CHỐT AN TOÀN",
                        "init_title": "Chốt 1 — DriftMonitor kiểm tra mã băm mô tả công cụ",
                        "init_desc": "Trước khi chạy tool T1/T2, GAP tính lại băm BLAKE3 và đóng băng ngay nếu upstream lén sửa mô tả.",
                        "init_req": '{"branch":"notes","expected_desc_hash":"blake3:9a4f...c12"}',
                        "init_resp": '{"gate":"DriftMonitor","status":"MATCH","branchStatus":"ACTIVE"}',
                        "svg": {
                            "title": "Sơ đồ Tương tác Bốn Chốt Chặn Bảo mật Tất định",
                            "desc": "Sơ đồ minh họa DriftMonitor, thẻ cách ly <gap:untrusted>, Cedar default-deny và EgressGuard chống SSRF.",
                            "status_default": "Kịch bản: Đọc Chuẩn -> Đang kiểm tra Chốt 1 (Nhấn Bước tiếp hoặc chọn kịch bản lỗi)",
                            "nodes": {
                                "drift": ("1. DriftMonitor", "So mã băm BLAKE3"),
                                "untrusted": ("2. Bọc Dữ liệu Lạ", "Thoát <gap:untrusted>"),
                                "cedar": ("3. Động cơ Cedar", "forbid thắng permit"),
                                "egress": ("4. EgressGuard", "Ghim DNS, chặn nội bộ"),
                            },
                            "edges": {
                                "c0": "khớp băm",
                                "c1": "đã bọc",
                                "c2": "cho phép",
                            },
                        },
                    },
                ),
            },
            {
                "id": "primer-zero-ml",
                "h2": "4. Hai Bộ não, Đường chạy Nóng 0-ML (Hạ cấp `INV-17`)",
                "subheadings": [],
                "html": render_primer_widget(
                    "zero-ml",
                    "vi",
                    {
                        "intro_html": (
                            f"Các bộ trợ giúp neural ({glossary_term('system-1', 'System-1', 'vi', 'pr-s1')} / embedding) hỗ trợ tìm kiếm ở tầng ngoài, nhưng tách ly hoàn toàn khỏi {glossary_term('zero-ml', 'đường thực thi không ML', 'vi', 'pr-zml')}."
                        ),
                        "scenarios_aria": "Trạng thái bộ định tuyến",
                        "scenarios": [
                            ("degraded", "Lỗi / Timeout (Hạ cấp INV-17)"),
                            ("healthy", "System-1 + Vector Hoạt động"),
                        ],
                        "step_labels": ["Biên dịch Snapshot", "Bật S1 / Embed", "Rơi êm về BM25", "Đường chạy 0-ML"],
                        "step_badge_default": "Bước 1 / 4",
                        "badge_default": "Đường chạy chính: 0% ML | Dự phòng: BM25",
                        "init_title": "Mặt phẳng Điều khiển biên dịch Snapshot bất biến không chứa ML",
                        "init_desc": "Nếu bật embedding, vector được tính ở Mặt phẳng 3 và ghim vào snapshot ArcSwap.",
                        "init_req": '{"plane":"Control","action":"compile_snapshot","ml_in_snapshot":false}',
                        "init_resp": '{"snapshot_generation":42,"arc_swap_ns":15,"ml_crates":0}',
                        "svg": {
                            "title": "Sơ đồ Tương tác Đường chạy Không ML và Dự phòng BM25 INV-17",
                            "desc": "Minh họa sự tách bạch giữa Mặt phẳng Điều khiển, tìm kiếm System-1 có fallback BM25 và Mặt phẳng Thực thi 0% ML.",
                            "nodes": {
                                "control": ("Mặt phẳng Điều khiển", "Biên dịch & chỉ mục"),
                                "discovery": ("Bật kèm [embeddings]", "Giới hạn 150ms"),
                                "bm25": ("Chỉ mục BM25", "GAP_DISCOVERY_DEGRADED"),
                                "snapshot": ("Snapshot Đã ghim", "ArcSwap (~15ns)"),
                                "hotpath": ("Mặt phẳng Thực thi (Plane 1)", "Cedar + BatchJoin + Phản hồi · 0% ML"),
                            },
                            "edges": {
                                "z0": "gọi tùy chọn",
                                "z1": "timeout -> hạ cấp",
                                "z2": "phát hành gen=N",
                                "z3": "không khóa",
                            },
                        },
                    },
                ),
            },
            {
                "id": "primer-mesh",
                "h2": "5. Mesh Nhúng, IPC Cục bộ (`embed-ipc`) & A2A Hai Chế độ (`v2.0.0`)",
                "subheadings": [],
                "html": render_primer_widget(
                    "mesh",
                    "vi",
                    {
                        "intro_html": (
                            f"Ứng dụng Rust của bạn có thể nhúng thẳng GAP ngay trong cùng tiến trình ({glossary_term('in-process', 'không spawn process con', 'vi', 'pr-inp')}), chuyển lời nhắc cho {glossary_term('a2a', 'agent A2A', 'vi', 'pr-a2a')} và thay nhánh nóng không khóa."
                        ),
                        "scenarios_aria": "Chế độ chạy nhúng",
                        "scenarios": [
                            ("inprocess", "Gọi InProcess GapQL"),
                            ("a2a_dual", "A2A { text } vs { gapql }"),
                            ("hot_swap", "Đổi Nhánh Nóng ArcSwap"),
                        ],
                        "step_labels": ["Khởi động Gọn", "Gọi Trong Tiến trình", "Hook A2A Hai Chế độ", "Hoán đổi Nguyên tử"],
                        "step_badge_default": "Bước 1 / 4",
                        "badge_default": "Tiến trình con: 0 | ArcSwap Không Khóa",
                        "init_title": "Bước 1: Gắn tuyến GAP gọn nhẹ vào router HTTP có sẵn",
                        "init_desc": "Với features = [\"embed-minimal\"] và routes_explicit(), GAP chỉ gắn /graphql, /mcp, /a2a mà giữ nguyên fallback SPA của app gốc.",
                        "init_req": 'let app = Router::new().merge(gw.into_routes_explicit()).fallback(host_spa);',
                        "init_resp": '{"mounted":["/graphql","/mcp","/a2a","/readyz"],"fallback_preserved":true}',
                        "svg": {
                            "title": "Sơ đồ Tương tác Mesh Nhúng v2 và Hook A2A Hai Chế độ",
                            "desc": "Minh họa tích hợp embed-minimal, gọi InProcess, hook A2A hai chế độ và hoán đổi nhánh nguyên tử bằng ArcSwap.",
                            "nodes": {
                                "host_app": ("Ứng dụng Rust Gốc", "Giữ nguyên .fallback()"),
                                "embed_gw": ("EmbeddedGateway", "Gọi thẳng gw.execute()"),
                                "task_engine": ("A2A TaskEngine", "with_a2a_text_agent"),
                                "arcswap_reg": ("ConnectorRegistry", "Hoán đổi ArcSwap"),
                                "branches": ("Nhánh Đang chạy", "catalog, notes, a2a"),
                            },
                            "edges": {
                                "m0": "gọi trực tiếp",
                                "m1": "{ text } / { gapql }",
                                "m2": "đọc snapshot",
                                "m3": "dấu vết INV-20",
                                "m4": "điều phối",
                            },
                        },
                    },
                )
                + f"""<div class="callout callout-tip"><div class="callout-title">Sẵn sàng tự viết truy vấn?</div><p>Đi thẳng tới <a href="{esc(u('tour'))}">Tour of GAP Tương tác (8 Bước ShopOps)</a> hoặc bắt đầu <a href="{esc(u('academy-hub'))}">Học viện GAP</a>.</p></div>""",
            },
        ],
        "markdown": """# 5 Hình động Tương tác (Visual Primers)

5 mô phỏng tương tác trực tiếp trên trình duyệt:
1. Khám phá Lũy tiến (`651 tokens` so với `203.421 tokens`)
2. Gom lô DataLoader `@join` (triệt tiêu vòng lặp N+1)
3. Bốn Chốt Chặn Bảo mật Tất định (`DriftMonitor`, `<gap:untrusted>`, Cedar, `EgressGuard`)
4. Hai Bộ não, Đường chạy Nóng 0-ML (hạ cấp `INV-17` về BM25)
5. Mesh Nhúng v2 & Hook A2A Hai Chế độ (`embed-minimal`, `ArcSwap`, `with_a2a_text_agent`)
""",
    }
    return pages
