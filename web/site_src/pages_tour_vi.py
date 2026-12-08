"""Vietnamese Interactive Tour of GAP page (8 guided ShopOps micro-lessons)."""
from __future__ import annotations

from .nav import link_to_page
from .render import esc, glossary_term
from .tour_shared import render_tour_workspace


def build_tour_vi() -> dict[str, dict]:
    u = lambda target: link_to_page("tour", target, "vi")
    pages: dict[str, dict] = {}

    tour_copy = {
        "progress_label": "Tiến độ Tour ShopOps:",
        "steps_nav_aria": "8 Bài học Tour",
        "step_prefix": "Bước",
        "task_label": "Nhiệm vụ thực hành:",
        "hint_title": "Gợi ý Bước này",
        "prev_step": "Bài trước",
        "next_step": "Bài tiếp",
        "editor_label": "Trình soạn Truy vấn / Gói tin",
        "vars_label": "Biến Variables / Tùy chọn (JSON)",
        "run_btn": "Chạy Thử",
        "check_btn": "Kiểm tra",
        "hint_btn": "Xem Gợi ý",
        "reset_btn": "Đặt lại",
        "output_tabs_aria": "Kết quả trả về từ Gateway",
        "tab_json": "Phản hồi JSON",
        "tab_trace": "Vết Gói tin (Trace)",
        "tab_check": "Kết quả Chấm",
        "check_idle": "Chỉnh sửa truy vấn phía trên rồi nhấn Chạy Thử hoặc Kiểm tra.",
        "steps": [
            {
                "title": "Truy vấn Phản chiếu 1:1",
                "heading": "1. Xin chào Siêu đồ thị (Truy vấn Định kiểu 1:1)",
                "goal": "Chỉ chọn đúng các trường khách hàng cần dùng — GAP trả JSON khớp chính xác cấu trúc truy vấn 1:1.",
                "task": "Thêm `tier` vào bên trong `shop_customer(id: 1) { ... }`, nhấn Chạy Thử rồi bấm Kiểm tra.",
                "hint": "Sửa khối `shop_customer(id: 1)` thành `{ id name tier }` để nhận thêm hạng thành viên của Alice.",
                "code": "query {\n  shop_customer(id: 1) {\n    id\n    name\n  }\n}",
                "vars": "{}",
                "init_json": '{\n  "data": {\n    "shop_customer": {\n      "id": 1,\n      "name": "Alice Nguyen"\n    }\n  }\n}',
                "init_trace": '{\n  "snapshotGeneration": 1,\n  "arcSwapPinNs": 15,\n  "cedarDecision": "PERMIT (Read, <0,1ms)",\n  "connectorCalls": [{ "branch": "shop", "protocol": "REST", "call": "GET /customers/1" }],\n  "mlInvokedOnHotPath": 0\n}',
            },
            {
                "title": "Hai Backend Trong 1 Lệnh",
                "heading": "2. Truy vấn Liên nhánh (REST `shop` + MCP `notes`)",
                "goal": "Gọi gộp một đối tượng OpenAPI với một trường lá scalar `JSON` từ MCP chỉ trong một request duy nhất.",
                "task": "Thêm `customer_notes(customer_id: 1)` vào trong `query { ... }` (lưu ý KHÔNG mở ngoặc nhọn `{ ... }` vì đó là kiểu scalar JSON!).",
                "hint": "Viết dòng `customer_notes(customer_id: 1)` không có dấu ngoặc nhọn ngay bên dưới `shop_customer(...)`.",
                "code": "query {\n  shop_customer(id: 1) {\n    id\n    name\n    tier\n  }\n}",
                "vars": "{}",
                "init_json": '{\n  "data": {\n    "shop_customer": {\n      "id": 1,\n      "name": "Alice Nguyen",\n      "tier": "VIP"\n    }\n  }\n}',
                "init_trace": '{\n  "snapshotGeneration": 1,\n  "branchesTouched": ["shop (OpenAPI)"],\n  "hint": "Thêm customer_notes(customer_id: 1) để gọi đồng thời cả REST và MCP"\n}',
            },
            {
                "title": "Biến & PlanCache Nóng",
                "heading": "3. Tham số Hóa Bằng Variables & PlanCache (`INV-09`)",
                "goal": "Tách dữ liệu nhập khỏi cú pháp bằng `$cid: Int!` để GAP tái sử dụng kế hoạch thực thi đã biên dịch sẵn.",
                "task": "Đổi hộp Variables JSON từ `{ \"cid\": 1 }` thành `{ \"cid\": 2 }` rồi nhấn Chạy Thử & Kiểm tra.",
                "hint": "Thay `{\"cid\": 2}` trong ô Variables phía dưới để lấy hồ sơ của Bob mà không sửa câu query.",
                "code": "query GetCustomer($cid: Int!) {\n  shop_customer(id: $cid) {\n    id\n    name\n    tier\n  }\n  customer_notes(customer_id: $cid)\n}",
                "vars": "{\n  \"cid\": 1\n}",
                "init_json": '{\n  "data": {\n    "shop_customer": { "id": 1, "name": "Alice Nguyen", "tier": "VIP" },\n    "customer_notes": { "vipPriority": true, "lastTicket": "fast-ship" }\n  }\n}',
                "init_trace": '{\n  "planCacheKey": "(tenant=default, gen=1, hash=0x4a9c)",\n  "planCacheHit": true,\n  "cedarDecision": "PERMIT"\n}',
            },
            {
                "title": "Gom lô DataLoader @join",
                "heading": "4. Dập tắt Vòng lặp N+1 Bằng `@join` (`INV-18`)",
                "goal": "Lấy danh sách khách hàng kèm `orders { id total }` lồng nhau mà chỉ tốn 1 yêu cầu gom lô xuống backend.",
                "task": "Thêm khối lồng `orders { id total }` vào bên trong `shop_customers(limit: 3)` rồi nhấn Chạy Thử.",
                "hint": "Viết `orders { id total }` bên trong `shop_customers(limit: 3) { ... }`.",
                "code": "query ShopOpsCustomers {\n  shop_customers(limit: 3) {\n    id\n    name\n  }\n}",
                "vars": "{}",
                "init_json": '{\n  "data": {\n    "shop_customers": [\n      { "id": 1, "name": "Alice Nguyen" },\n      { "id": 2, "name": "Bob Tran" },\n      { "id": 3, "name": "Clara Do" }\n    ]\n  }\n}',
                "init_trace": '{\n  "batchJoinActive": false,\n  "upstreamRequests": 1,\n  "note": "Chọn thêm orders { id total } để xem DataLoader gom khóa [1,2,3]"\n}',
            },
            {
                "title": "Khám phá 651 Tokens",
                "heading": "5. Khám phá Lũy tiến MCP (`L0 -> L1 -> L2`)",
                "goal": "Tìm kiếm hàng trăm công cụ bằng `gap_search` thay vì đổ 203.421 JSON tokens làm phình prompt.",
                "task": "Đổi `\"name\": \"gap_describe\"` thành `\"name\": \"gap_search\"` kèm `\"query\": \"refund\"` trong `arguments` rồi nhấn Chạy Thử.",
                "hint": "Sửa thành `\"name\": \"gap_search\"` và `\"arguments\": { \"query\": \"refund\", \"limit\": 3 }`.",
                "code": '{\n  "jsonrpc": "2.0",\n  "id": 5,\n  "method": "tools/call",\n  "params": {\n    "name": "gap_describe",\n    "arguments": { "overview": true }\n  }\n}',
                "vars": "{}",
                "init_json": '{\n  "toolsCatalogTokens": 651,\n  "overview": {\n    "branches": [\n      { "id": "shop", "protocol": "REST", "ops": 4 },\n      { "id": "notes", "protocol": "MCP", "ops": 1 }\n    ]\n  }\n}',
                "init_trace": '{\n  "mcpSurface": "5 tool tĩnh cố định (651 tokens)",\n  "discoveryLevel": "L0 tổng quan"\n}',
            },
            {
                "title": "Thao tác An toàn dry_run",
                "heading": "6. Kiểm duyệt Thao tác (`dry_run` & Luật Cedar 2 Người)",
                "goal": "Chạy nháp thao tác `IRREVERSIBLE` bằng `dry_run: true`, và xem vì sao chạy thật thiếu người duyệt thứ 2 sẽ bị chặn `403`.",
                "task": "Đặt `\"dry_run\": true` trong hộp Variables JSON rồi nhấn Chạy Thử & Kiểm tra.",
                "hint": "Đặt `\"dry_run\": true` ở hộp Variables để mô phỏng an toàn trước khi hoàn tiền thật.",
                "code": "mutation IssueRefund {\n  shop_issue_refund(order_id: 101, amountCents: 4500) {\n    ok\n    refundId\n    sideEffect\n  }\n}",
                "vars": "{\n  \"dry_run\": false,\n  \"approverIsDifferent\": false\n}",
                "init_json": '{\n  "errors": [\n    {\n      "message": "403 GAP_FORBIDDEN: Thao tác IRREVERSIBLE cần dry_run: true hoặc người duyệt thứ 2",\n      "extensions": { "code": "CEDAR_FORBID", "policy": "forbid-mutate-irreversible-or-unknown-unapproved" }\n    }\n  ]\n}',
                "init_trace": '{\n  "cedarEvalMs": 0.06,\n  "decision": "DENY (forbid thắng permit)",\n  "sideEffect": "IRREVERSIBLE",\n  "mlInvolved": false\n}',
            },
            {
                "title": "Quyết định 0-Token decide",
                "heading": "7. Phân loại 0-Output-Token (`Query.gap.decide`)",
                "goal": "Thực hiện phân loại nhanh `CHOICE` qua `Query.gap.decide` với `outputTokens == 0` (`GQL-025`, `RTE-050`).",
                "task": "Thêm lựa chọn `\"refund\"` vào danh sách `options` (vd: `[\"refund\", \"shipping\", \"billing\"]`) và nhấn Chạy Thử.",
                "hint": "Sửa tham số `options` thành `[\"refund\", \"shipping\", \"billing\"]`.",
                "code": 'query {\n  gap {\n    decide(task: "Khách yêu cầu hoàn tiền hàng lỗi", options: ["shipping", "billing"]) {\n      choice\n      confidence\n      degraded\n      outputTokens\n    }\n  }\n}',
                "vars": "{}",
                "init_json": '{\n  "data": {\n    "gap": {\n      "decide": {\n        "choice": "billing",\n        "confidence": 0.71,\n        "degraded": false,\n        "outputTokens": 0\n      }\n    }\n  }\n}',
                "init_trace": '{\n  "primitive": "Query.gap.decide (GQL-025 / RTE-050)",\n  "mode": "CHOICE",\n  "generativeOutputTokens": 0\n}',
            },
            {
                "title": "Mesh Nhúng v2",
                "heading": "8. Nhúng Trong Tiến trình & Đổi Nhánh Nóng (`v1.2.6`)",
                "goal": "Dùng `EmbeddedGatewayBuilder` với feature `embed-minimal`, đăng ký nhánh nóng không khóa qua `ArcSwap` mà vẫn giữ `.fallback()` SPA.",
                "task": "Bổ sung lời gọi `register_branch(` cùng `into_routes_explicit()` vào đoạn mã và bấm Kiểm tra.",
                "hint": "Gọi `gw.register_branch(\"loyalty\", loyalty_conn, TrustTier::T1).await?;` trước `into_routes_explicit()`.",
                "code": 'let gw = EmbeddedGatewayBuilder::from_config(cfg)\n    .with_branch("shop", TrustTier::T1, shop_conn)?\n    .with_a2a_text_agent(shopops_helper)\n    .build().await?;\n// Bổ sung gọi register_branch ở dưới trước khi gắn router:\nlet app = Router::new().merge(gw.into_routes_explicit()).fallback(host_spa);',
                "vars": "{}",
                "init_json": '{\n  "embedded": true,\n  "feature": "embed-minimal",\n  "activeBranches": ["shop"],\n  "hostSpaFallback": "preserved"\n}',
                "init_trace": '{\n  "transport": "InProcess (0 tiến trình con)",\n  "arcSwapGeneration": 1,\n  "a2aHook": "with_a2a_text_agent (đã ghi trace INV-20)"\n}',
            },
        ],
    }

    pages["tour"] = {
        "lead": (
            "Viết và chạy thử truy vấn GAP ngay trên trình duyệt. Trải nghiệm 8 bước thực hành cùng kịch bản ShopOps AI Assistant — từ câu truy vấn 1:1 đầu tiên, gom lô @join, chạy thử dry_run đến định tuyến System-1 không sinh token."
        ),
        "learn_bullets": [
            "Chỉnh sửa trực tiếp truy vấn GraphQL, MCP JSON-RPC và đoạn mã Embedded Mesh v2 để xem phản hồi cùng vết gói tin.",
            "Thử nghiệm biến GraphQL, gom lô DataLoader @join, luật duyệt 2 người Cedar và nguyên thủy Query.gap.decide.",
            "Hoàn thành 8 / 8 bước được lưu cục bộ trước khi bước vào 16 bài CLI thực chiến tại Học viện GAP.",
        ],
        "sections": [
            {
                "id": "interactive-sandbox",
                "h2": "Sân chơi Thực hành ShopOps (100% Trình duyệt)",
                "subheadings": [],
                "html": f"""<p>Chọn bài học ở cột trái, chỉnh sửa gói tin thử nghiệm ({glossary_term('supergraph', 'siêu đồ thị ShopOps', 'vi', 'tour-sg')}, {glossary_term('cedar', 'Cedar', 'vi', 'tour-cedar')}, {glossary_term('dataloader', 'DataLoader', 'vi', 'tour-dl')}), rồi nhấn <strong>Chạy Thử</strong> để xem <strong>Phản hồi JSON</strong> và <strong>Vết Gói tin</strong>. Muốn xem minh họa trước? Mở <a href="{esc(u('primers'))}">5 Hình động Tương tác</a>.</p>"""
                + render_tour_workspace("vi", tour_copy)
                + f"""<div class="callout callout-tip" style="margin-top:1.25rem;"><div class="callout-title">Đã xong trọn 8 bước Tour?</div><p>Cài đặt và chạy gateway Rust thật trong <a href="{esc(u('academy-hub'))}">Học viện GAP (16 Bài học)</a> hoặc <a href="{esc(u('quickstart'))}">Khởi chạy Nhanh 10 phút</a>.</p></div>""",
            },
        ],
        "markdown": """# Tour of GAP Tương tác (8 Bước)

Sân chơi trình duyệt gồm 8 bài:
1. Truy vấn định kiểu 1:1 (`shop_customer`)
2. Gọi gộp REST + MCP (`customer_notes`)
3. Tham số Hóa & `PlanCache`
4. Gom lô `@join` + `INV-18` DataLoader
5. Khám phá lũy tiến MCP (`gap_search` / `651` tokens)
6. Mutation an toàn (`dry_run` + Cedar 2 người)
7. Quyết định 0-Token (`Query.gap.decide`)
8. Mesh Nhúng v2 (`embed-minimal`, `register_branch`, `into_routes_explicit`)
""",
    }
    return pages
