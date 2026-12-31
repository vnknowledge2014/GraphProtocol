"""Vietnamese documentation pages 8..13 (Tích hợp Agent, HTTP/3 + S1, Bảo mật, Lab, CLI/Ops, Tra cứu)."""
from __future__ import annotations

from .diagrams import svg_facade_flow
from .nav import link_to_asset, link_to_page
from .render import callout, code_block, data_table, esc, glossary_term, going_deeper, metric_bar_chart, steps_list


def _ctx(slug: str):
    u = lambda target: link_to_page(slug, target, "vi")
    a = lambda asset: link_to_asset(slug, "vi", asset)
    return u, a


def build_vi_part2() -> dict[str, dict]:
    pages: dict[str, dict] = {}

    # 8. FACADES AND HOSTS
    u, _ = _ctx("facades-and-hosts")
    pages["facades-and-hosts"] = {
        "lead": (
            "Một tiến trình máy chủ GAP duy nhất phục vụ đồng thời 3 chuẩn giao tiếp AI mở — MCP 2026-07-28, Agent2Agent (A2A v1.0) và AG-UI v1.0 SSE — giúp các client hiện hữu dùng ngay không cần viết lại giao thức."
        ),
        "learn_bullets": [
            "Cách 5 công cụ MCP tĩnh ánh xạ xuống quy trình khám phá lũy tiến và đột biến được kiểm duyệt.",
            "Xuất Agent Card chuẩn A2A v1.0 với lưu trữ SQLite bền vững và chống vòng lặp hop (`INV-20`).",
            "Phát luồng sự kiện AG-UI `v1.0` (`/ag-ui` SSE) kèm tạm dừng xin phê duyệt con người.",
        ],
        "sections": [
            {
                "id": "three-axis-flow",
                "h2": "Kiến trúc Tương tác 3 Trục",
                "subheadings": [],
                "html": svg_facade_flow("vi")
                + """<p>Hãy hình dung các facade của GAP như tầng phiên dịch đặt trước một động cơ lõi duy nhất: AI host dọc dùng MCP, mạng tác vụ ngang hàng dùng A2A và giao diện web tương tác dùng AG-UI — tất cả dùng chung bản snapshot bất biến và luật kiểm soát Cedar.</p>""",
            },
            {
                "id": "mcp-facade",
                "h2": "Facade Công cụ Dọc: MCP 2026-07-28 (`651` Tokens)",
                "subheadings": [],
                "html": data_table(
                    "5 meta-tool MCP tĩnh trong adapters/gap-mcp",
                    ["Tên Tool", "Chức năng", "Cơ chế Bảo vệ / Chính sách"],
                    [
                        ["<code>gap_search</code>", "Tìm kiếm lai BM25 + HNSW xuyên suốt các nhánh (<code>L1</code>).", "Lọc sẵn theo visibility bitset từ Cedar (<code>INV-05</code>)."],
                        ["<code>gap_describe</code>", "Xem tổng quan nhánh (<code>L0</code>) hoặc bung SDL chi tiết (<code>L2</code>).", "Chỉ trả về mô tả khớp <code>desc_hash</code> đã duyệt (<code>INV-08</code>)."],
                        ["<code>gap_query</code>", "Thực thi truy vấn đọc <code>GAP-QL</code> có gom batch.", "Kiểm tra nhãn read-only + khóa PlanCache theo <code>TenantId</code>."],
                        ["<code>gap_mutate</code>", "Thực thi thao tác ghi/thay đổi trạng thái.", "Bắt buộc <code>@sideEffect</code> + duyệt 2 người trên Cedar nếu không thể hoàn tác."],
                        ["<code>gap_task</code>", "Khởi tạo, theo dõi hoặc hủy tác vụ A2A dài hạn.", "Lưu chuyển trạng thái FSM vào SQLite trước khi phát sự kiện (<code>INV-13</code>)."],
                    ],
                )
                + """<p>Cấu hình Claude Desktop, Cursor, Codex hoặc Antigravity dùng chế độ stdio (<code>gap serve --stdio</code>), gọi trực tiếp qua HTTP (<code>POST /mcp</code>), hoặc nạp skill chuẩn <a href="https://agentskills.io" target="_blank" rel="noopener noreferrer"><code>agentskills.io</code></a> tại <code>skills/gap-protocol/</code>:</p>"""
                + code_block(
                    '{\n  "mcpServers": {\n    "gap-gateway": {\n      "command": "/usr/local/bin/gap",\n      "args": ["serve", "--config", "/etc/gap/gap.toml", "--stdio"]\n    }\n  }\n}',
                    "json",
                    "host-mcp-stdio",
                    "vi",
                    title="mcp_servers.json — Cấu hình Client Stdio",
                )
                + code_block(
                    'curl -sS -X POST http://127.0.0.1:8080/mcp \\\n  -H "Content-Type: application/json" \\\n  -H "Accept: application/json, text/event-stream" \\\n  -H "MCP-Protocol-Version: 2026-07-28" \\\n  -H "Mcp-Method: tools/call" \\\n  -H "Mcp-Name: gap_query" \\\n  -H "Authorization: Bearer gap_dev_skeleton_key_01" \\\n  -d \'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"gap_query","arguments":{"query":"{ customer(id: 2) { id name } customer_notes(customer_id: 2) }"}}}\'',
                    "terminal",
                    "host-mcp-http",
                    "vi",
                    title="Terminal — Gọi MCP 2026-07-28 qua HTTP",
                )
                + """<p><strong>Đàm phán Phiên bản MCP Outbound (<code>CMP-010</code>):</strong> Khi gắn MCP server bên ngoài (như <code>omni-rust serve-mcp</code>, <code>serena</code>, <code>cocoindex-code</code>) qua <code>stdio://</code> ghim <code>sha256</code> hoặc HTTP, GAP dò bản không trạng thái <code>2026-07-28</code> trước rồi tự động lùi về các bản có trạng thái đã công bố (<code>2025-11-25</code>, <code>2025-06-18</code>, <code>2025-03-26</code>, <code>2024-11-05</code>), phản hồi đúng header <code>MCP-Protocol-Version</code> và từ chối mọi phiên bản lạ (fail-closed). Xem <code>examples/omni-rust-mount/</code> và <code>examples/lsp-serena-mount/</code>.</p>""",
            },
            {
                "id": "a2a-and-agui",
                "h2": "Liên thông A2A v1.0 & Luồng Giao diện AG-UI v1.0",
                "subheadings": [],
                "html": """<ul>
  <li><strong>Chuẩn ngang hàng A2A v1.0 (<code>adapters/gap-a2a</code>):</strong> Quản lý vòng đời tác vụ 8 trạng thái trên SQLite kèm bộ đếm hop tăng đơn điệu, ngắt ngay vòng lặp chuyển tiếp (<code>GAP_LOOP_DETECTED</code>, <code>INV-20</code>).</li>
  <li><strong>Luồng sự kiện AG-UI v1.0 (<code>adapters/gap-agui</code>):</strong> Mở <code>POST /ag-ui</code> SSE phát chuẩn <code>RUN_STARTED</code>, <code>STEP_STARTED</code>, <code>TOOL_CALL_*</code>, <code>STATE_SNAPSHOT</code>, <code>RUN_FINISHED</code>. Khi Cedar yêu cầu con người duyệt mutation <code>IRREVERSIBLE</code>, luồng dừng lại qua <code>RUN_FINISHED</code> interrupt và chạy tiếp khi có xác nhận.</li>
</ul>"""
                + code_block(
                    'curl -sS -N -X POST http://127.0.0.1:8080/ag-ui \\\n  -H "Content-Type: application/json" \\\n  -H "Accept: text/event-stream" \\\n  -H "Authorization: Bearer gap_dev_skeleton_key_01" \\\n  -d \'{"threadId":"demo-1","runId":"r-1","messages":[],"forwardedProps":{"graphql":{"query":"{ customer(id: 1) { id name tier } customer_notes(customer_id: 1) }"}}}\'',
                    "terminal",
                    "host-agui-curl",
                    "vi",
                    title="Terminal — Nhận Luồng SSE AG-UI v1.0",
                )
                + code_block(
                    'data: {"type":"RUN_STARTED","threadId":"demo-1","runId":"r-1","metadata":{"generation":1,"tenant":"default"}}\ndata: {"type":"TOOL_CALL_RESULT","toolCallName":"gap_query",...}\ndata: {"type":"STATE_SNAPSHOT","snapshot":{"generation":1,"lastData":{"customer":{"id":1,"name":"Ada Lovelace","tier":"vip"},...}}}\ndata: {"type":"RUN_FINISHED","outcome":{"type":"success"}}',
                    "text",
                    "host-agui-out",
                    "vi",
                    title="Chuỗi Sự kiện SSE Mong đợi",
                ),
            },
        ],
        "markdown": """# Tích hợp MCP, A2A & AG-UI

Một gateway GAP duy nhất đồng thời phục vụ:
1. **MCP `2026-07-28` (`gap-mcp`):** 5 static tools cố định (`651` tokens) qua HTTP hoặc `--stdio`.
2. **A2A `v1.0` (`gap-a2a`):** AgentCard 8 trạng thái, SQLite task leases (`INV-13`) và chống vòng lặp (`INV-20`).
3. **AG-UI `v1.0` (`gap-agui`):** `POST /ag-ui` SSE, `StateDelta`, human-in-the-loop interrupts và thẻ `<gap:untrusted>`.
""",
    }

    # 9. ROUTERS & HTTP/3
    u, _ = _ctx("routers-and-http3")
    pages["routers-and-http3"] = {
        "lead": (
            "GAP tách biệt các bộ phân loại quyết định System-1 khỏi đường thực thi nóng, đồng thời phục vụ song song HTTP/2 và HTTP/3 QUIC với TLS 1.3 hậu lượng tử và tắt 0-RTT chống phát lại."
        ),
        "learn_bullets": [
            "Vì sao GAP vận hành mặc định bằng tìm kiếm từ vựng + cấu trúc tất định (`G-S1`).",
            "Cách cấu hình `[router]` tùy chọn luôn tự động hạ cấp êm về BM25 (`INV-17`).",
            "Cách bật HTTP/3 QUIC (`RFC 9114`) an toàn với chế độ `prod` fail-closed TLS.",
        ],
        "sections": [
            {
                "id": "baseline-vs-s1",
                "h2": "Định tuyến System-1 & Phương án Dự phòng (`G-S1`)",
                "subheadings": [],
                "html": f"""<p>Hãy hình dung tầng tìm kiếm như bảng chỉ dẫn thang máy: bộ chỉ mục tất định xử lý nhanh gần như mọi yêu cầu, nên GAP chỉ bật bộ phân loại {glossary_term('system-1', 'System-1', 'vi', 'rt-s1')} khi nó thực sự chính xác hơn bản mặc định trên dữ liệu kiểm định:</p>"""
                + data_table(
                    "So sánh Thực nghiệm trên RouteBench (G-S1)",
                    ["Bộ định tuyến", "Top-1 (Held-Out / Test)", "Top-1 Debiased", "Độ trễ p95", "Trạng thái Mặc định"],
                    [
                        ["<strong>Baseline (BM25 + Cấu trúc)</strong>", "<strong>97,22% / 95,24%</strong>", "Mốc chuẩn", "<strong>0,887 ms</strong>", "<strong>Bật mặc định</strong>"],
                        ["<code>laya-candle:f32</code> (zero-shot)", "Không đạt cổng G-S1", "14,29%", "73,85 ms", "Chỉ bật khi chọn trong <code>[router]</code> (<code>INV-17</code>)"],
                    ],
                )
                + callout(
                    "important",
                    "An toàn Dự phòng INV-17, TLS & Tách Biệt Mặt phẳng",
                    f"<p>Nếu bất kỳ provider System-1 nào (<code>@receptron/laya</code>, TypeSafe <code>jev</code> <code>/v1/systemone</code> gồm <code>Jev 1.16.0 LTSafe</code> <code>jev-1.16.0</code>, hoặc Google <code>gemini_decisions</code> <code>gemini-decision-2</code> / <code>gemini_decision_1</code>) hoặc nhà cung cấp embedding (<a href=\"{esc(u('production-config'))}#universal-embeddings\"><code>[embeddings]</code></a>, <code>ADR-045</code>) quá hạn, thiếu chứng chỉ CA cho <code>https://</code> (<code>router.tls_ca_secret</code> / <code>router.use_system_ca_bundle</code>), hay lệch model trên snapshot, GAP tự rơi êm về tìm kiếm BM25 tất định (<code>BASELINE_FALLBACK</code>) kèm cảnh báo <code>GAP_DISCOVERY_DEGRADED</code> mà không ảnh hưởng Cedar. Tiền tố <code>model_id()</code> tách biệt tự xóa <code>CalibrationTable</code> (<code>RTE-067</code>) và <code>gap doctor</code> cảnh báo ở <code>prod</code> với <code>jev-latest</code> hoặc <code>gemini_decision_1</code> (<code>RTE-051</code>).</p>",
                )
                + going_deeper(
                    "Chi tiết đặc tả: [router] v2, tiêu chí NOUL, HTTPS TLS gap-net & lý do gap-s1 không chứa adapter chat LLM (ADR-028, ADR-042, ADR-054)",
                    f"""<p>Theo <code>spec/01-architecture.md</code> (Mục 1 Non-goals), <code>ADR-028</code>, <code>ADR-042</code> và <code>ADR-054</code>, <code>gap-s1</code> chủ đích không chứa adapter chat/streaming tới OpenAI/Anthropic/Ollama. <code>gemini_decisions</code> (alias <code>gemini_decision_2</code>, mặc định <code>gemini-decision-2</code>) hỗ trợ xác suất <code>noul</code> đầy đủ <code>[0.0, 1.0]</code>, <code>score.confidence</code> theo độ trải và <code>usage.total_input_tokens</code> (<code>total_output_tokens == 0</code>), còn TypeSafe <code>jev</code> hỗ trợ <code>jev-1.16.0</code> LTSafe, tiêu chí <code>NOUL</code> 2 khóa <code>{{"true","false"}}</code> (<code>DecisionQuestion::NoulWithCriteria</code>) và <code>score.legend</code> dạng object hoặc chuỗi. Bộ làm giàu schema (<a href="{esc(u('production-config'))}#control-plane-llm-enricher"><code>[ingest.enricher]</code></a>) nằm trọn trong mặt phẳng điều khiển ingestion.</p>"""
                    + code_block(
                        '[router]\n# disabled | laya_candle | laya_ort | http_sidecar | receptron_laya | jev | gemini_decision_1 | gemini_decisions (alias gemini_decision_2)\nprovider = "gemini_decisions"\nendpoint = "https://generativelanguage.googleapis.com"\nmodel = "gemini-decision-2"   # hoặc provider = "jev", model = "jev-1.16.0" (LTSafe)\napi_key_secret = "env://GEMINI_API_KEY"\ntimeout_ms = 400\nuse_system_ca_bundle = true\npqc_tls_mode = "hybrid_preferred" # "hybrid_preferred" | "hybrid_strict" | "classical_only"\n# tls_ca_secret = "file:///etc/gap/secrets/router-ca.pem"',
                        "toml",
                        "rt-s1-toml",
                        "vi",
                        title="gap.toml — Cấu hình [router] v2 & HTTPS TLS qua gap-net",
                    ),
                ),
            },
            {
                "id": "http3-dual-stack",
                "h2": "0–3 Chế độ Truyền tải Động, IPC Cục bộ, LAN PQC & HTTP/3 (`OPS-050`, `ADR-026`, `ADR-048`, `ADR-049`)",
                "subheadings": [],
                "html": """<p>GAP <code>v1.3.0</code> bổ sung <code>TransportModeController</code> qua <code>[transport_modes]</code> hỗ trợ bật/tắt nóng đồng thời <code>0</code>, <code>1</code>, <code>2</code> hoặc <code>3</code> chế độ — <code>local_ipc</code> (UDS <code>0700/0600</code> kèm <code>SO_PEERCRED</code>/<code>LOCAL_PEERCRED</code>, Windows named pipe chủ sở hữu, <code>stdio://</code> sandbox có idle-TTL, <code>ssh://</code> fixed-argv), <code>offline_lan</code> (<code>lan+pqc://</code> lai <code>ML-DSA-65 + Ed25519</code> qua <code>X25519MLKEM768</code> kèm ghép cặp RFC 10073 SAS/QR TOFU) và <code>http_server</code> (TCP <code>HTTP/1.1</code>+<code>HTTP/2</code> kèm <code>Alt-Svc: h3=":8443"; ma=86400</code> và UDP QUIC <code>h3</code>) — tất cả chạy chung một lõi GAP-QL và luật Cedar (<code>OPS-051</code>):</p>"""
                + code_block(
                    'profile = "prod"\n\n[server]\nlisten = "0.0.0.0:8443"\nhttp3_listen = "0.0.0.0:8443"\npqc_tls_mode = "hybrid_preferred" # hoặc "strict_pqc_only"\ntls_cert_secret = "file:///etc/gap/cert.pem"\ntls_key_secret = "file:///etc/gap/key.pem"',
                    "toml",
                    "rt-h3-toml",
                    "vi",
                    title="gap.toml — Dual-Stack HTTP/2 + HTTP/3 Kèm PQC X25519MLKEM768",
                )
                + """<ul>
  <li><strong>Chống Replay Attack:</strong> Thiết lập <code>max_early_data_size = 0</code> để tắt hoàn toàn TLS 1.3 <code>0-RTT</code> trên QUIC, ngăn chặn phát lại các thao tác thay đổi dữ liệu.</li>
  <li><strong>Fail-Closed ở <code>prod</code>:</strong> Nếu chạy <code>profile = "prod"</code> có <code>http3_listen</code> nhưng thiếu chứng chỉ <code>tls_cert_secret</code> / <code>tls_key_secret</code>, cổng từ chối khởi động ngay; ở <code>profile = "dev"</code>, hệ thống tự sinh chứng chỉ TLS 1.3 tự ký tạm thời nếu chưa truyền file chứng chỉ.</li>
  <li><strong>Hiệu năng đo thực tế:</strong> Đạt <strong>5.013,1 req/s</strong> qua kết nối QUIC đa luồng (<strong>1,626 ms</strong> p50 / <strong>2,364 ms</strong> p95 / <code>0</code> lỗi) song hành cùng <strong>1.063,6 req/s</strong> qua TCP HTTP/1.1+2 (<code>11,544 ms</code> p95).</li>
  <li><strong>Đo đạc Đa chế độ &amp; Chuyển nóng M16 (<code>bench/results/m16/m16_suites.json</code>):</strong> Kênh stdio liên tục đạt <strong>2.894,8 ops/s</strong> (<code>319,9 us</code> p50 / <code>539,9 us</code> p95), kênh nội tiến trình đạt <strong>690,7 ops/s</strong> (<code>1.345,2 us</code> p50), IPC cục bộ qua UDS đạt <strong>672,6 ops/s</strong> (<code>1.385,9 us</code> p50), HTTP/1.1 keepalive đạt <strong>588,2 ops/s</strong> (<code>1.614,2 us</code> p50), và bài chuyển nóng 3 vòng đồng thời nhiều cửa đạt <strong>2.516,2 ops/s</strong> qua <code>300</code> request với <strong>0 lỗi đứt gãy</strong> (rút tải tối đa <code>1,871 ms</code>).</li>
</ul>"""
                + metric_bar_chart(
                    "transport-throughput",
                    "Thông lượng Truyền tải Dual-Stack (HTTP/3 QUIC so với TCP HTTP/1.1+2)",
                    "Đo trực tiếp trên binary release (bench/results/ga_local/report.json)",
                    [
                        ("<code>HTTP/3 QUIC (h3, tắt 0-RTT)</code>", 5013.1, "5.013,1 req/s (2,364 ms p95)", "ok"),
                        ("TCP HTTP/1.1 + HTTP/2", 1063.6, "1.063,6 req/s (11,544 ms p95)", "accent"),
                    ],
                    5013.1,
                    "vi",
                )
                + data_table(
                    "Tổng hợp đo tải cục bộ dual-stack (bench/results/ga_local/report.json)",
                    ["Giao thức Truyền tải", "Thông lượng Ổn định", "Độ trễ p50 / p95", "Lỗi / Chính sách 0-RTT"],
                    [
                        ["<strong>UDP HTTP/3 QUIC (<code>h3</code>)</strong>", "<strong>5.013,1 req/s</strong>", "1,626 ms / <strong>2,364 ms</strong>", "0 lỗi · Đã tắt 0-RTT"],
                        ["<strong>TCP HTTP/1.1 + HTTP/2</strong>", "1.063,6 req/s", "Đo TCP / 11,544 ms", "0 lỗi · Kèm Alt-Svc h3"],
                    ],
                ),
            },
        ],
        "markdown": """# Định tuyến System-1 & HTTP/3 QUIC

## System-1 so với Baseline (`G-S1`, `INV-17`)
- Baseline từ vựng + cấu trúc đạt **97,22%** held-out / **95,24%** test top-1 ở **0,887 ms** p95 (mặc định).
- Các adapter `[router]` tùy chọn (`laya_candle`, `laya_ort`, `http_sidecar`, `receptron_laya`, `jev` gồm `jev-1.16.0` LTSafe, `gemini_decisions` `gemini-decision-2`, `gemini_decision_1`) đi qua `gap-net` `https://` (`tls_ca_secret`, `use_system_ca_bundle`, `pqc_tls_mode`), tự xóa `CalibrationTable` khi đổi model (`RTE-067`) và fail-closed về `BaselineRouter` (`INV-17`).

## HTTP/3 QUIC (`OPS-005`, `ADR-026`)
- Chạy song song TCP HTTP/1.1+2 (`Alt-Svc`) và UDP QUIC `h3` (`quinn` + `h3`).
- Tắt hoàn toàn `0-RTT` (`max_early_data_size = 0`) chống replay mutation.
""",
    }

    # 10. ZERO-TRUST SECURITY
    u, _ = _ctx("zero-trust")
    pages["zero-trust"] = {
        "lead": (
            "GAP coi mọi mô tả công cụ và URL bên ngoài đều cần kiểm chứng — áp dụng luật Cedar mặc định từ chối, ghim băm chống rug-pull, bộ lọc chặn SSRF và TLS hậu lượng tử."
        ),
        "learn_bullets": [
            "Phân loại nhánh vào 3 bậc tin cậy `T0`, `T1`, `T2` và ép quy tắc phê duyệt 2 người.",
            "Chặn sửa lén mô tả tool bằng ghim hash và bọc payload ngoài trong `<gap:untrusted>`.",
            "Ngăn SSRF, rò rỉ token và quét vét schema qua các cổng bảo vệ hợp nhất.",
        ],
        "sections": [
            {
                "id": "trust-tiers-cedar",
                "h2": "Phân bậc Tin cậy & Luật Truy cập Tất định",
                "subheadings": [],
                "html": f"""<p>Mỗi backend được xếp vào một {glossary_term('trust-tier', 'bậc tin cậy', 'vi', 'zt-tt')} rõ ràng, kết hợp ghim băm chống {glossary_term('rug-pull', 'rug-pull', 'vi', 'zt-rp')}, bộ lọc {glossary_term('egress-guard', 'chặn SSRF', 'vi', 'zt-eg')} và TLS {glossary_term('pqc', 'hậu lượng tử', 'vi', 'zt-pqc')}:</p>
<ul>
  <li><strong><code>T0</code> (Chữ ký nội bộ):</strong> Đã xác minh chữ ký Ed25519 trong <code>branch.manifest.json</code>. Lệch chữ ký tự động hạ nhánh về <code>T2</code>.</li>
  <li><strong><code>T1</code> (Admin duyệt):</strong> Đã được kiểm duyệt và chốt băm lược đồ (<code>spec_hash</code>) cùng mô tả công cụ (<code>desc_hash</code>).</li>
  <li><strong><code>T2</code> (Chưa tin cậy / Bên ngoài):</strong> Chạy cô lập trong OS sandbox (<code>Bubblewrap</code>/<code>nsjail</code> trên Linux, <code>Seatbelt</code> trên macOS) và cấm nối chéo miền tin cậy.</li>
</ul>
<p>Quyết định cho phép hay từ chối chạy qua hàm thuần {glossary_term('cedar', 'Cedar', 'vi', 'zt-cedar')} nơi <code>forbid</code> luôn thắng <code>permit</code> — không mô hình AI nào có thể tự nới lỏng chốt duyệt hai người:</p>"""
                + code_block(
                    '@id("forbid-mutate-irreversible-or-unknown-unapproved")\nforbid (\n    principal,\n    action == Action::"Mutate",\n    resource\n) when {\n    (resource.sideEffect == "IRREVERSIBLE" || resource.sideEffect == "UNKNOWN")\n        && !(context.approved && context.approverIsDifferent)\n};',
                    "cedar",
                    "sec-cedar",
                    "vi",
                    title="policies/default.cedar — Luật Duyệt 2 Người",
                )
                + going_deeper(
                    "Lệnh kiểm tra CLI & chi tiết bất biến (INV-04, INV-07, INV-11)",
                    """<p>Các cờ tự khai báo như <code>readOnlyHint: true</code> từ MCP ngoài bị bỏ qua hoàn toàn (<code>INV-04</code>, <code>INV-11</code>). Kiểm tra luật và chuỗi audit bằng CLI:</p>"""
                    + code_block(
                        "./target/dist/gap policy check --dir policies\n./target/dist/gap audit verify --nightly",
                        "terminal",
                        "sec-cli-verify",
                        "vi",
                        title="Terminal — Kiểm tra Cedar & Chuỗi BLAKE3",
                    ),
                ),
            },
            {
                "id": "anti-rugpull-ssrf",
                "h2": "Chống Rug-Pull, Bọc Dữ liệu T2 & Phòng vệ SSRF",
                "subheadings": [],
                "html": """<p>Vì mô tả MCP và phản hồi API từ bên ngoài đi qua ranh giới tin cậy, GAP khóa chặt nội dung đã duyệt theo băm và kiểm tra từng địa chỉ IP phân giải được trước khi nối socket đi ra:</p>"""
                + data_table(
                    "Các cơ chế bảo mật cấp giao thức được kiểm thử trong tests/security/",
                    ["Mối đe dọa", "Cơ chế Bảo vệ trong GAP", "Hành vi Cô lập Tất định"],
                    [
                        ["<strong>MCP Tool Rug Pull</strong>", "<code>DriftMonitor</code> (<code>SEC-082</code>, <code>INV-08</code>)", "Tính lại JCS BLAKE3 <code>desc_hash</code>; sai lệch lập tức đóng băng nhánh sang <code>BranchStatus::Drift</code> và giữ nguyên mô tả đã ghim."],
                        ["<strong>Prompt Injection Gián tiếp</strong>", "<code>&lt;gap:untrusted&gt;</code> (<code>SEC-080</code>)", "Bọc mọi chuỗi từ nhánh T1/T2 và escape HTML các thẻ đóng giả mạo bên trong payload."],
                        ["<strong>SSRF / DNS Rebinding &amp; LAN Giới hạn</strong>", "<code>gap-net</code> + <code>gap_sec::egress</code> (<code>SEC-075</code>, <code>FED-026</code>)", "Bảng chặn IANA duy nhất + <code>tokio-rustls</code> ghim SPIFFE (<code>0/464</code> vi phạm CI); <code>offline_lan</code> chỉ mở tới dải <code>lan_allow_cidrs</code> khớp peer đã ghép cặp, vẫn chặn tuyệt đối IMDS."],
                        ["<strong>IPC Cục bộ &amp; Chống Tiêm Lệnh</strong>", "<code>EndpointUri</code> + Peercred + Fixed Argv (<code>OPS-052</code>, <code>FED-020</code>..<code>022</code>)", "9 scheme hợp lệ chặn ký tự shell/<code>..</code>/<code>user:pass@</code>/dấu <code>-</code> đầu; UDS <code>0700/0600</code> + UID, npipe DACL, stdio sandbox, SSH fixed-argv, gắn <code>TransportOrigin</code> từ server."],
                        ["<strong>Ghép Cặp LAN PQC &amp; Cô Lập Cache</strong>", "RFC 10073 SAS/QR TOFU + <code>ResponseCache</code> (<code>FED-024</code>, <code>RUN-097</code>..<code>099</code>)", "Khóa lai <code>ML-DSA-65 + Ed25519</code> SAS/QR mặc định hạ peer mới về <code>T2</code> (chỉ đọc, <code>&lt;gap:untrusted&gt;</code>); <code>ResponseCache</code> Moka khóa theo tenant/snapshot/policy/quyền nhìn/<code>transport_origin</code> và chặn lỗi/<code>T2</code>."],
                        ["<strong>Rò rỉ Token / Bí mật</strong>", "Bộ che <code>SEC-041</code> + Vault <code>0600</code> (<code>ADR-034</code>)", "Bộ che tuyến tính lũy đẳng gắn vào mọi log, trace OTel, lỗi, metrics, Enricher và kiểm tra điểm bất động <code>REC-005</code>; đọc tệp bí mật <code>0600</code>."],
                        ["<strong>Quét Lược đồ GraphQL (Caido MCP / Array Batch)</strong>", "<code>GQL-063</code> / <code>GQL-064</code> / <code>SEC-114</code> (<code>ADR-043</code>)", "Tắt gợi ý <em>Did-you-mean</em>/template mặc định ở <code>prod</code>, bác bỏ JSON array batch (<code>422</code>), tùy chọn khóa <code>__schema</code>/<code>__type</code> với quyền <code>admin:schema</code>."],
                        ["<strong>Rò rỉ Cloud Embedding &amp; Trộn Không gian Vector</strong>", "<code>ING-039</code> / <code>RTE-008</code> / <code>RTE-009</code> (<code>ADR-045</code>)", "Mặc định <code>allow_cloud_embeddings = false</code>, ghim DNS qua <code>EgressGuard</code> + PQC TLS 1.3, khóa chuẩn <code>&lt;model_id&gt;@&lt;effective_dim&gt;</code> và hạ cấp BM25 khi lỗi/lệch model (<code>INV-17</code>)."],
                        ["<strong>Mối đe dọa Phá mã Lượng tử / Thu gom Trước</strong>", "<code>FIPS 203</code> / <code>204</code> &amp; Cấm RSA-2048 (<code>SEC-112</code>, <code>SEC-113</code>, <code>ADR-041</code>)", "Thuần Rust <code>X25519MLKEM768</code> (<code>0x11EC</code>) + AEAD 256-bit cho TLS 1.3 &amp; HTTP/3 QUIC, <code>ML-DSA-65/87</code> + lai <code>Ed25519+ML-DSA-65</code> cho JWK/biên nhận/anchor, tắt mặc định <code>RS256</code> và ép <code>MIN_RSA_MODULUS_BITS = 4096</code>."],
                        ["<strong>Giả mạo Audit &amp; Kiểm chứng Offline</strong>", "Chuỗi BLAKE3 + Biên nhận Lai W3C VC v2.0 (<code>INV-14</code>, <code>ADR-029</code>, <code>REC-011</code>)", "Chuỗi băm BLAKE3 + biên nhận <code>eddsa-jcs-2022</code> / <code>mldsa65-jcs-2026</code> &amp; bằng chứng Merkle <code>AuditAnchor</code> v2 kiểm chứng offline qua <code>gap receipt verify --require-pqc</code>."],
                    ],
                ),
            },
            {
                "id": "m8-receipts-hardening",
                "h2": "Biên nhận Thực thi Di động & Xác minh Audit",
                "subheadings": [],
                "html": """<p>Bật biên nhận W3C Verifiable Credentials v2.0 theo từng truy vấn để bên kiểm toán thứ ba xác minh ngoại tuyến không cần đọc cơ sở dữ liệu gateway. Hàng đợi bất đồng bộ <code>BATCHED_ASYNC</code> chỉ tốn <strong>0,035 ms</strong> p50.</p>"""
                + going_deeper(
                    "Lệnh kiểm chứng biên nhận offline & kết quả cổng cứng hóa M9/M12 (ADR-029, ADR-036, ADR-043)",
                    code_block(
                        "./target/dist/gap receipt pubkey export --config examples/walking-skeleton/gap.toml --out gateway.pub.pem\n./target/dist/gap receipt pubkey export --pqc --key pqc.seed --kid gw-pqc-1 --out pqc.jwk\n./target/dist/gap receipt verify receipt.json --pubkey gateway.pub.pem --pqc-pubkey pqc.jwk --require-pqc --anchor anchor-v2.json\npython3 tools/check_egress.py",
                        "terminal",
                        "sec-m8-receipt-cli",
                        "vi",
                        title="Terminal — Kiểm chứng Biên nhận Lai Hậu lượng tử & Cổng CI Egress",
                    )
                    + callout(
                        "important",
                        "Cổng Cứng hóa M9 & Bảo mật M12: PASS (ADR-036, ADR-043)",
                        "<p>Vòng kiểm định độc lập thứ 2 (<code>docs/gates/M9-hardening.md</code> &amp; <code>docs/gates/M8-hardening.md</code>) xác nhận <strong>0 lỗi CRITICAL/HIGH/MEDIUM</strong> xuyên suốt mọi giao thức và luồng che SSE, cùng <strong>20 fuzz targets</strong> (<code>60</code> file seed) và bộ chặn vét schema M12.</p>",
                    ),
                ),
            },
            {
                "id": "enricher-security-posture",
                "h2": "Bảo mật Bộ Làm giàu LLM Mặt phẳng Điều khiển (`ADR-042`)",
                "subheadings": [],
                "html": """<p>Bộ làm giàu schema tùy chọn (<code>[ingest.enricher]</code>) chỉ chạy lúc nạp cấu hình trên mặt phẳng điều khiển, khóa gửi cloud theo mặc định (<code>allow_cloud_enrichment = false</code>) và che bí mật vô điều kiện.</p>"""
                + going_deeper(
                    "Chi tiết đặc tả: ghim DNS cục bộ, dải local_cidrs & fail-closed (ING-033..ING-038)",
                    """<ul>
  <li><strong>Riêng tư Mặc định (<code>ING-033</code>):</strong> Mặc định <code>provider = "null"</code> và <code>allow_cloud_enrichment = false</code>. Prompt cô lập dữ liệu nhánh trong <code>&lt;untrusted_branch_data&gt;...&lt;/untrusted_branch_data&gt;</code> và loại bỏ bí mật/URI thô (<code>ING-032</code>).</li>
  <li><strong>Ghim DNS &amp; Siết <code>local_cidrs</code> (<code>ING-037</code>):</strong> <code>GapNetEnricherTransport</code> ghim DNS qua <code>EgressGuard::check_and_pin</code> (<code>max_redirects = 0</code>), bác bỏ metadata cloud (<code>169.254.169.254/32</code>...) và chỉ chấp nhận CIDR riêng tư hợp lệ.</li>
  <li><strong>Bắt buộc Cloud <code>https://</code> + TLS 1.3 PQC (<code>ING-037</code>, <code>SEC-112</code>):</strong> Endpoint cloud bắt buộc dùng <code>https://</code> qua <code>gap-net</code> TLS 1.3; <code>http://</code> chỉ hợp lệ cho endpoint <code>Local</code> khi bật <code>allow_insecure_http = true</code>.</li>
  <li><strong><code>SecretRef</code> + <code>Redactor</code> Vô điều kiện (<code>INV-15</code>, <code>SEC-041</code>):</strong> Mọi khóa nạp từ <code>RedactingVault</code> được lọc sạch khỏi prompt và log; vi phạm chính sách <code>CloudEnrichmentDisabled</code> fail-closed ngay lập tức.</li>
</ul>""",
                ),
            },
            {
                "id": "embeddings-security-posture",
                "h2": "Bảo mật Hệ thống Embedding Đa nhà cung cấp (`ADR-045`)",
                "subheadings": [],
                "html": """<p>Hệ thống embedding (<code>[embeddings]</code>) chỉ phục vụ tìm kiếm khám phá và nạp schema — giữ đường thực thi nóng 100% không ML — và tự hạ cấp êm sang BM25 khi quá hạn hay lệch model.</p>"""
                + going_deeper(
                    "Chi tiết đặc tả: ghim DNS, khóa model-space & dự phòng BM25 INV-17 (RTE-007..009, ING-039)",
                    """<ul>
  <li><strong>Khóa Riêng tư Mặc định &amp; Ghim DNS (<code>ING-039</code>, <code>SEC-075</code>):</strong> Mặc định <code>provider = "disabled"</code> và <code>allow_cloud_embeddings = false</code>. <code>GapNetEmbeddingTransport</code> ghim DNS qua <code>EgressGuard::check_and_pin</code> và fail-closed <code>CloudEmbeddingsDisabled</code> nếu IP trỏ ra ngoài khi chưa bật opt-in.</li>
  <li><strong>Bắt buộc Cloud <code>https://</code> + TLS 1.3 PQC:</strong> Endpoint cloud bắt buộc dùng <code>https://</code> qua <code>gap-net</code> TLS 1.3 (<code>X25519MLKEM768</code>) và nạp khóa qua <code>SecretRef</code> (Gemini dùng header <code>x-goog-api-key</code>, không đưa lên URL).</li>
  <li><strong>Ghim Không gian Vector &amp; SHA-256 SafeTensors (<code>RTE-002</code>, <code>RTE-008</code>, <code>SEC-102</code>):</strong> Bác bỏ <code>NaN/Inf</code>, kiểm tra <code>truncate_dimensions &lt;= raw_dim</code> + chuẩn hóa L2, ghim <code>&lt;model_id&gt;@&lt;effective_dim&gt;</code> và kiểm băm SHA-256 SafeTensors nội tuyến.</li>
  <li><strong>Fail-Closed Chính sách vs Hạ cấp BM25 <code>INV-17</code> (<code>RTE-009</code>):</strong> Lỗi chính sách chặn ở <code>gap doctor</code>; lỗi mạng tạm thời hay quá hạn <code>discovery_timeout_ms</code> tự hạ cấp sang BM25 kèm cảnh báo <code>GAP_DISCOVERY_DEGRADED</code>.</li>
</ul>""",
                ),
            },
        ],
        "markdown": """# Bảo mật Zero-Trust & Cedar

- **Cedar Default-Deny (`INV-04`, `INV-11`):** Luật `forbid` luôn thắng; thao tác `IRREVERSIBLE` bắt buộc `approverIsDifferent == true`.
- **Chống Rug-Pull (`SEC-082`, `INV-08`):** `DriftMonitor` đóng băng nhánh về `BranchStatus::Drift` khi mô tả bị sửa lén.
- **EgressGuard (`SEC-075`):** Ghim IP sau 1 lần phân giải DNS, chặn `169.254.169.254` và HTTP redirect.
- **Bảo mật LLM Enricher (`ADR-042`):** Mặc định `allow_cloud_enrichment = false`, ghim DNS cục bộ và ép `https://` + PQC TLS 1.3 cho cloud.
- **Bảo mật Embedding (`ADR-045`):** Mặc định `allow_cloud_embeddings = false`, ghim `<model_id>@<effective_dim>` và hạ cấp BM25 `INV-17`.
- **Chống Vét Lược đồ (`GQL-063`, `GQL-064`, `ADR-043`):** Strip gợi ý sửa lỗi ở `prod`, bác bỏ batch JSON array (`422`) và tùy chọn khóa `__schema`/`__type`.
""",
    }

    # 11. PLAYGROUND
    u, _ = _ctx("playground")
    pages["playground"] = {
        "lead": (
            "Thử nghiệm trực quan biểu đồ đối chứng token `GAP-Bench`, gửi truy vấn GraphQL & MCP thật tới tiến trình `gap serve`, lưu tiến độ tự học 6 cấp độ và kiểm tra kiến thức với bộ câu hỏi 6 câu."
        ),
        "learn_bullets": [
            "So sánh lượng token tiêu thụ Direct-MCP với GAP theo từng tác vụ và quy mô `N=10..1.000`.",
            "Chuyển từ chế độ mô phỏng sang gọi socket `gap serve` thật qua `python3 web/serve.py`.",
            "Lưu tự động tiến độ 18 đầu mục thực hành trong trình duyệt (dùng chung cho bản Anh & Việt).",
        ],
        "sections": [
            {
                "id": "interactive-lab-suite",
                "h2": "Bộ tính Crossover & Playground Tương tác",
                "subheadings": [],
                "html": """<div class="lab-grid">
  <div class="subcard">
    <h3>3A. Bộ tính Hiệu quả Token (Số liệu đo thật ADR-021)</h3>
    <div class="control-row">
      <label for="calc-suite">Tác vụ:</label>
      <select id="calc-suite">
        <option value="cross_branch_join">cross_branch_join (Truy vấn gộp liên nhánh)</option>
        <option value="api_lookup">api_lookup (Gọi 1 API đơn lẻ)</option>
        <option value="code_graph">code_graph (Hiểu kho mã nguồn, 24 symbols)</option>
      </select>
    </div>
    <div class="control-row">
      <label for="calc-n">Quy mô N:</label>
      <select id="calc-n">
        <option value="10">N = 10 tools (2 nhánh)</option>
        <option value="50">N = 50 tools (5 nhánh)</option>
        <option value="200">N = 200 tools (20 nhánh)</option>
        <option value="1000" selected>N = 1000 tools (100 nhánh)</option>
      </select>
      <label for="calc-cached"><input id="calc-cached" type="checkbox" checked /> Bật Prompt Cache (0.10x)</label>
    </div>
    <div id="calc-output"></div>
  </div>

  <div class="subcard">
    <h3>3B. Playground GAP-QL &amp; MCP 2026-07-28</h3>
    <div class="control-row">
      <button id="btn-toggle-demo" type="button" class="btn btn-primary">Bật Lab Thực Hành (gap serve)</button>
      <span id="demo-badge" class="pill">Mô phỏng sẵn</span>
    </div>
    <div class="control-row">
      <label for="play-scenario">Kịch bản:</label>
      <select id="play-scenario"></select>
    </div>
    <p id="play-note" class="section-lead"></p>
    <figure class="code-figure">
      <div class="code-toolbar">
        <div class="code-meta">
          <span class="code-lang">request</span>
          <span class="code-title"><code id="play-endpoint"></code></span>
        </div>
        <span class="copy">
          <button type="button" class="copy-button" command="--copy" commandfor="play-request" aria-label="Sao chép payload request mẫu">
            <span class="icon" aria-hidden="true"></span>
          </button>
          <span class="tip" role="status"></span>
        </span>
      </div>
      <pre role="region" aria-label="Payload request mẫu" tabindex="0"><code id="play-request" class="language-json"></code></pre>
    </figure>
    <div class="control-row">
      <button id="btn-run-play" type="button" class="btn btn-primary">Chạy thử kịch bản</button>
      <span id="play-meta" class="section-lead"></span>
    </div>
    <figure class="code-figure">
      <div class="code-toolbar">
        <div class="code-meta">
          <span class="code-lang">response</span>
          <span class="code-title">Kết quả JSON / SSE</span>
        </div>
        <span class="copy">
          <button type="button" class="copy-button" command="--copy" commandfor="play-response" aria-label="Sao chép kết quả phản hồi">
            <span class="icon" aria-hidden="true"></span>
          </button>
          <span class="tip" role="status"></span>
        </span>
      </div>
      <pre role="region" aria-label="Kết quả phản hồi" tabindex="0"><code id="play-response" class="language-json"></code></pre>
    </figure>
  </div>
</div>""",
            },
            {
                "id": "curriculum-checklist",
                "h2": "Lộ trình 6 Cấp độ (Novice đến Master)",
                "subheadings": [],
                "html": """<p>Dùng phím mũi tên trái/phải (<code>focusgroup</code>) hoặc nhấn từng tab bên dưới. Tiến độ của bạn được lưu tự động trên trình duyệt.</p>
<div class="progress-box progress-inline">
  <div><strong>Tiến độ thực hành:</strong> <span id="progress-text">0 / 18</span> bài</div>
  <div class="progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="18" aria-valuenow="0" aria-label="Tiến độ thực hành" id="progress-bar-wrap">
    <div id="progress-fill" class="progress-fill"></div>
  </div>
</div>
<div id="levels-tablist" class="tablist" focusgroup="tablist nomemory" aria-label="6 cấp độ học GAP"></div>
<div id="levels-tabpanels" class="tabpanels"></div>""",
            },
            {
                "id": "knowledge-quiz",
                "h2": "Tự kiểm tra Kiến thức (6 Câu hỏi Cốt lõi)",
                "subheadings": [],
                "html": """<div id="quiz-container"></div>
<div id="quiz-score" class="pill">Điểm hiện tại: 0 / 6</div>""",
            },
        ],
        "markdown": """# Phòng Lab & Bộ tính Token

Trang thực hành tương tác (`vi/lab/playground.html`) giúp bạn:
- Thử nghiệm bộ tính Crossover (`GAP-Bench`, `N=10..1.000`, bật/tắt Prompt Cache)
- Chạy truy vấn sống tới `gap serve` khi bật `python3 web/serve.py --port 8787`
- Theo dõi 18 bước tự luyện từ Novice đến Master
- Kiểm tra kiến thức qua 6 câu hỏi cốt lõi
""",
    }

    # 12. CLI & OPS
    u, _ = _ctx("cli-and-ops")
    pages["cli-and-ops"] = {
        "lead": (
            "Vận hành GAP bằng một file binary duy nhất gồm 22 lệnh con CLI (có `exec`, `ls`, `search`, `schema`, `decide`, `hub` và `gap receipt verify`), bảng mã thoát chuẩn hóa (`OPS-044`), 9 runbook xử lý cảnh báo Prometheus và bản đồ 43 crate Rust phân tầng."
        ),
        "learn_bullets": [
            "Tra cứu trọn bộ 22 lệnh con `gap` (gồm `exec`, `ls`, `search`, `schema`, `decide`, `hub`, `receipt`) và chạy thử `--help` trực tiếp khi dùng `serve.py`.",
            "Xem 9 Runbook xử lý sự cố Prometheus Alerts kèm nút Mở/Thu gọn tất cả.",
            "Lọc bản đồ 43 crate Rust (43/43 forbid(unsafe_code), gồm `gap-ngc-browser`, `gap-ngc-computer`, `gap-ngc-lsp`, `gap-ngc-docs`, `gap-ngc-media`) theo từng tầng kiến trúc (`L0` đến `L6` và `Dev`).",
        ],
        "sections": [
            {
                "id": "cli-and-runbooks",
                "h2": "22 Lệnh CLI & 9 Runbooks Xử lý Sự cố",
                "subheadings": [],
                "html": """<p>Mã thoát chuẩn của binary <code>gap</code> (<code>OPS-044</code>): <code>0</code> thành công · <code>1</code> lỗi runtime · <code>2</code> sai cấu hình · <code>3</code> từ chối bảo mật/audit · <code>4</code> không tìm thấy.</p>
<div class="lab-grid">
  <div class="subcard">
    <h3>22 Lệnh con của Binary <code>gap</code></h3>
    <div id="cli-list" class="accordion"></div>
  </div>
  <div class="subcard">
    <div class="accordion-header">
      <h3>9 Runbooks Vận hành (Prometheus Alerts)</h3>
      <button id="btn-toggle-all-runbooks" type="button" class="btn btn-sm" commandfor="runbooks-accordion" command="--toggle-all" aria-expanded="false">
        <span class="expand">Mở tất cả</span>
        <span class="collapse">Thu gọn tất cả</span>
      </button>
    </div>
    <section id="runbooks-accordion" class="accordion" aria-label="Danh sách 9 Runbook xử lý sự cố"></section>
  </div>
</div>""",
            },
            {
                "id": "crate-layer-map",
                "h2": "Bản đồ Kiến trúc 43 Crates Rust (Phân tầng L0-L6)",
                "subheadings": [],
                "html": """<p>Mỗi crate ở tầng cao hơn chỉ được phụ thuộc xuống tầng thấp hơn (<code>tools/check_layers.py</code> trên 43 crates; cổng egress kiểm định bởi <code>tools/check_egress.py</code>). Bấm vào từng tầng để lọc nhanh:</p>
<div id="layer-chips" class="chip-group" role="group" aria-label="Lọc crate theo tầng kiến trúc"></div>
<div id="crates-grid" class="crates-grid"></div>""",
            },
        ],
        "markdown": """# Tra cứu CLI, Runbooks & 43 Crates

## Bảng Mã thoát Chuẩn (`OPS-044`)
- `0`: thành công
- `1`: lỗi runtime
- `2`: lỗi cấu hình / tham số
- `3`: từ chối bảo mật hoặc sai lệch chuỗi audit
- `4`: không tìm thấy tài nguyên

Xem danh sách tương tác toàn bộ 22 lệnh con CLI (`serve`, `init`, `doctor`, `config`, `models`, `proposals`, `snapshot`, `policy`, `audit`, `receipt`, `calibrate`, `bench`, `ingest`, `tasks`, `purge`, `exec`, `ls`, `search`, `schema`, `decide`, `hub`, `completions`), 9 runbook và 43 crate trong `vi/reference/cli-and-ops.html`.
""",
    }

    # 13. INVARIANTS & GLOSSARY
    u, a = _ctx("invariants-and-glossary")
    pages["invariants-and-glossary"] = {
        "lead": (
            "Tra cứu trọn bộ 20 bất biến kiến trúc (`INV-01..20`), từ điển kiểm soát thuật ngữ chuẩn ASD-STE100, trích dẫn BibTeX và toàn văn bài báo khoa học bản PDF/HTML."
        ),
        "learn_bullets": [
            "Kiểm chứng từng bất biến `INV-01..20` gắn với mã test truy vết tự động trong kho.",
            "Áp dụng từ điển thuật ngữ ASD-STE100 (`dist/check-ste100.py`) khi viết đặc tả hay prompt.",
            "Tải bài báo PDF, đọc bản HTML hoặc sao chép trích dẫn BibTeX chính thức.",
        ],
        "sections": [
            {
                "id": "invariants-matrix",
                "h2": "Bảng 20 Bất biến Kiến trúc (`INV-01` – `INV-20`)",
                "subheadings": [],
                "html": """<div tabindex="0" role="region" aria-labelledby="cap-inv" class="table-wrapper">
  <table class="data-table inv-table">
    <caption id="cap-inv">20 bất biến chuẩn tắc được kiểm tra tự động trong GAP</caption>
    <thead>
      <tr>
        <th scope="col">Mã</th>
        <th scope="col">Tên &amp; Yêu cầu</th>
        <th scope="col">Mặt phẳng / Crate thực thi</th>
        <th scope="col">Trạng thái kiểm chứng</th>
      </tr>
    </thead>
    <tbody id="inv-tbody"></tbody>
  </table>
</div>""",
            },
            {
                "id": "opt-rules-matrix",
                "h2": "Quy tắc Động cơ Thích ứng M21 (`OPT-001` – `OPT-016`, `spec/20-adaptive-engine.md`)",
                "subheadings": [],
                "html": """<p>Mười sáu yêu cầu chuẩn tắc điều phối bộ lọc xác suất, lựa chọn thích ứng theo phần cứng và tăng tốc thực thi zero-trust của GAP <code>v2.0.0</code> (<code>13</code> <code>MUST</code> / <code>3</code> <code>SHOULD</code>, <code>74</code> marker kiểm thử, <code>0</code> <code>MUST</code> thiếu test):</p>"""
                + data_table(
                    "Bảng OPT-001..OPT-016 Động cơ Thích ứng Phần cứng (spec/20-adaptive-engine.md)",
                    ["Mã", "Nghĩa vụ", "ADR / Bất biến", "Tóm tắt & Kiểm chứng Thực tế"],
                    [
                        ["<code>OPT-001</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>INV-04</code>, <code>INV-09</code>", "Kỷ luật bộ lọc chỉ phủ định zero-trust: 0% FN, không cấp <code>Allow</code>, khóa theo tenant."],
                        ["<code>OPT-002</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>INV-02</code>", "<code>SplitBlockBloomFilter</code> 256-bit theo block cache, giới hạn wire cứng <code>4 MiB</code>."],
                        ["<code>OPT-003</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>INV-02</code>", "<code>BinaryFuse8Filter</code> 3-wise bất biến, tự quay về SBBF nếu peeling kẹt."],
                        ["<code>OPT-004</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>INV-15</code>", "<code>CountMinSketch</code> 4 hàng băm CSPRNG (<code>u32</code> bão hòa, không ước lượng thấp)."],
                        ["<code>OPT-005</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>OPS-020</code>", "<code>HyperLogLog</code> 10-bit (<code>1024</code> thanh ghi byte) kèm hiệu chỉnh đếm tuyến tính."],
                        ["<code>OPT-006</code>", "<code>MUST</code>", "<code>ADR-058</code> · <code>ARC-002</code>", "<code>HardwareProfile::detect()</code> lúc khởi động &amp; <code>AdaptiveSelector</code> tất định 0-ML."],
                        ["<code>OPT-007</code>", "<code>MUST</code>", "<code>ADR-058</code> · <code>RUN-100</code>", "<code>SlotPoolRing&lt;T&gt;</code> không cấp phát (<code>4,8 M ops/s</code>, ổn định <code>100,00%</code>) &amp; <code>[engine]</code>."],
                        ["<code>OPT-008</code>", "<code>MUST</code>", "<code>ADR-059</code> · <code>SEC-042</code>", "<code>Redactor</code> Aho-Corasick không khóa (<code>8,19x</code>, <code>108,65 MiB/s</code>, khớp 100%)."],
                        ["<code>OPT-009</code>", "<code>MUST</code>", "<code>ADR-059</code> · <code>INV-04</code>", "Bitset lớp tương đương Cedar (<code>61,51x</code> 20-pol. / <code>13,25x</code> 3-pol., <code>0</code> sai lệch)."],
                        ["<code>OPT-010</code>", "<code>MUST</code>", "<code>ADR-059</code> · <code>VEC-001</code>", "SQ8 (<code>28,13%</code>), Binary (<code>3,13%</code>), CSR-HNSW (<code>90,4 us</code>, <code>R@10 1.0000</code>), WAND (<code>58,11x</code>)."],
                        ["<code>OPT-011</code>", "<code>MUST</code>", "<code>ADR-059</code> · <code>INV-01</code>", "Bảng ký hiệu MPHF <code>SnapshotSymbolTable</code> ghim snapshot tra cứu O(1) không khóa."],
                        ["<code>OPT-012</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>INV-18</code>", "Bloom semi-join (<code>-94,24%</code> wire, <code>0</code> FN) &amp; lá chắn SQLite (<code>100,00%</code> bypass, <code>163,0 ns</code>)."],
                        ["<code>OPT-013</code>", "<code>SHOULD</code>", "<code>ADR-058</code> · <code>INV-18</code>", "<code>ColumnarSoaTable</code> dạng cột định kiểu (<code>-70,49%</code> RAM, bảo toàn 100%)."],
                        ["<code>OPT-014</code>", "<code>SHOULD</code>", "<code>ADR-058</code> · <code>RUN-101</code>", "Tự điều chỉnh <code>WaitStrategy</code> &amp; backoff qua <code>AdaptiveSelector</code>."],
                        ["<code>OPT-015</code>", "<code>SHOULD</code>", "<code>ADR-002</code> · <code>ARC-003</code>", "<code>0</code> crate ngoài mới trong <code>Cargo.lock</code> &amp; <code>40/40</code> <code>#![forbid(unsafe_code)]</code>."],
                        ["<code>OPT-016</code>", "<code>MUST</code>", "<code>ADR-021</code> · <code>OPS-044</code>", "<code>gap doctor</code> <code>engine.adaptive</code> (<code>check_adaptive_engine</code>) &amp; <code>gapbench --m21-out</code>."],
                    ],
                ),
            },
            {
                "id": "ste100-dictionary",
                "h2": "Từ điển Kiểm soát Chuẩn ASD-STE100",
                "subheadings": [],
                "html": """<p>Để tránh LLM tự bịa từ đồng nghĩa khi đọc/viết tài liệu kỹ thuật, bộ <code>docs/ste100/</code> và <code>dist/check-ste100.py</code> quy định mỗi khái niệm mang một tên chuẩn duy nhất và giới hạn câu thủ tục tối đa 20 từ:</p>
<div tabindex="0" role="region" aria-labelledby="cap-dict" class="table-wrapper">
  <table class="data-table dict-table">
    <caption id="cap-dict">Thuật ngữ chuẩn ASD-STE100 trong GAP</caption>
    <thead>
      <tr>
        <th scope="col">Thuật ngữ chuẩn</th>
        <th scope="col">Nghĩa trong GAP</th>
        <th scope="col">Từ cấm (không dùng thay thế)</th>
      </tr>
    </thead>
    <tbody id="dict-tbody"></tbody>
  </table>
</div>""",
            },
            {
                "id": "paper-and-citation",
                "h2": "Bài báo Khoa học & Trích dẫn Học thuật",
                "subheadings": [],
                "html": f"""<div class="hero-actions">
  <a class="btn btn-primary" href="{esc(a('paper/gap-paper.html'))}" target="_blank" rel="noopener noreferrer">Đọc Bài báo (HTML)</a>
  <a class="btn" href="{esc(a('paper/gap-paper.pdf'))}" target="_blank" rel="noopener noreferrer">Tải Bài báo PDF</a>
  <a class="btn" href="{esc(a('CITATION.cff'))}" target="_blank" rel="noopener noreferrer">CITATION.cff</a>
</div>"""
                + code_block(
                    '@article{nguyen2026gap,\n  author  = {Nguy{\\~e}n, Duy {\\DH}{\\\'u}c},\n  title   = {Graph Agent Protocol (GAP): Unifying Typed Discovery, Batched Federation, and Zero-Trust Governance for AI Agents},\n  year    = {2026},\n  note    = {Reference Release v2.2.0 (Milestone M23: 18 protocols, 43/43 forbid(unsafe_code) crates, 67 ADRs, 40 AST languages incl. 10 FP + wasmi WASM sandbox ADR-067, Live LibreOffice UNO .oxt ADR-065, AI Video Providers ComfyUI/Veo/Kling/OmniStudio ADR-066; M22 A2A Dual-Tier Profiles ADR-060, Tree-sitter 0.27.1 Vectorless AST ADR-061, gap-ngc-lsp ADR-062, gap-ngc-docs ADR-063, ArtifactRef + gap-ngc-media ADR-064; M21 Adaptive Engine; M20 Zero-Unsafe & Hardening; M19 Computer Use; M18 System-1 Decision v2; M17 LMAX & GAPB v1; M16 Multi-Mode Transports); Infinite Agent Labs; ORCID: 0009-0009-4741-5637},\n  url     = {https://github.com/vnknowledge2014/omni-graph-protocol}\n}',
                    "bibtex",
                    "ref-bibtex",
                    "vi",
                ),
            },
        ],
        "markdown": """# 20 Bất biến, ASD-STE100 & Bài báo Khoa học

- **20 Bất biến Kiến trúc (`INV-01..20`):** Được kiểm chứng liên tục qua `tools/spec_trace.py --strict`, 20 fuzz targets và `tools/check_egress.py`.
- **Từ điển Chuẩn ASD-STE100:** Kiểm tra tự động qua `python3 dist/check-ste100.py`.
- **Tác giả:** Duy Đức Nguyễn (Infinite Agent Labs, ORCID `0009-0009-4741-5637`).
- **Kho mã nguồn:** `https://github.com/vnknowledge2014/omni-graph-protocol`
""",
    }

    # 14. PRODUCTION CONFIG & EMBEDDINGS (VI)
    u, _ = _ctx("production-config")
    pages["production-config"] = {
        "lead": (
            "Hướng dẫn cấu hình production hoàn chỉnh cho 0-3 chế độ truyền tải (`[transport_modes]`), ghép cặp LAN PQC `lan+pqc://`, `SnapshotCache` & `ResponseCache` theo quyền Cedar, hạn mức cụm, PQC TLS 1.3, SurrealDB v4, `[ingest.enricher]` và `[embeddings]`."
        ),
        "learn_bullets": [
            "Cấu hình `[transport_modes]` (`local_ipc`, `offline_lan`, `http_server`), `[gateway.response_cache]` và `[limits.cluster_quota]` (`ADR-048`..`050`).",
            "Ghép cặp peer LAN ngoại tuyến qua `gap hub pair` (RFC 10073 SAS / QR mặc định `T2`) và dùng `gap {exec,ls,search,schema,decide}`.",
            "Thiết lập PQC `X25519MLKEM768`, SurrealDB v4 `path_scoped_v4`, `[ingest.enricher]` và 5 dialect `[embeddings]` (`INV-17`).",
        ],
        "sections": [
            {
                "id": "tutorials-pqc-surreal",
                "h2": "1. Thực hành Từng bước (PQC Gateway, Rust SDK, SurrealDB v4)",
                "subheadings": [],
                "html": steps_list([
                    (
                        "Bài 1 — Khởi tạo PQC Gateway & Kiểm chứng Biên nhận Lai Hậu lượng tử",
                        """<p>Bật <code>pqc_tls_mode = "hybrid_preferred"</code> (hoặc <code>"strict_pqc_only"</code>) trong <code>gap.toml</code>, xuất khóa JWK <code>ML-DSA-65</code> và kiểm chứng biên nhận W3C VC v2.0 hai chữ ký (<code>eddsa-jcs-2022</code> + <code>mldsa65-jcs-2026</code>) hoàn toàn offline:</p>"""
                        + code_block(
                            "gap init my-pqc-gw && cd my-pqc-gw\ngap config check gap.toml\ngap receipt pubkey export --pqc --key pqc.seed --kid gw-pqc-1 --out pqc.jwk\ngap receipt verify receipt.json --pubkey gateway.pub.pem --pqc-pubkey pqc.jwk --require-pqc",
                            "terminal",
                            "tut-pqc-cli",
                            "vi",
                            title="Bài 1 — Gateway PQC & Kiểm chứng Biên nhận Offline",
                        ),
                    ),
                    (
                        "Bài 2 — Dùng Pure-Rust X25519MLKEM768 Trong Rust SDK",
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
                        "Bài 3 — Kết nối SurrealDB v4 (path_scoped_v4) Sạch BSL",
                        """<p>Gắn nhánh SurrealDB <code>v4.0+</code> qua <code>gap-ngc-surreal</code> với URL có phạm vi đường dẫn <code>/ns/{ns}/db/{db}/sql</code> kiểm định an toàn, ép đọc <code>read_only_strict = true</code> và giới hạn độ trễ replica (<code>&lt;= 60_000 ms</code>):</p>"""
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
                "h2": "2. Bộ Làm giàu LLM Mặt phẳng Điều khiển (`[ingest.enricher]`, `ADR-042`)",
                "subheadings": [],
                "html": callout(
                    "important",
                    "Vì sao gap-s1 và Đường Thực thi Nóng Giữ 100% Tất định (ARC-002, ADR-042)",
                    "<p><code>gap-s1</code> chỉ chạy các bộ phân loại định tuyến không sinh token với cơ chế dự phòng <code>INV-17</code>. Toàn bộ codec <code>LlmEnricher</code> (<code>openai_compatible</code>, <code>anthropic</code>) và <code>GapNetEnricherTransport</code> nằm hoàn toàn trong mặt phẳng điều khiển ingestion (<code>gap-ingest</code>, <code>gap-server</code>, <code>gap-cli</code>) và không thêm bất kỳ crate nào vào <code>Cargo.lock</code>.</p>",
                )
                + data_table(
                    "Bảng Cấu hình [ingest.enricher] (hỗ trợ biến môi trường GAP_INGEST__ENRICHER__*)",
                    ["Trường", "Mặc định", "Chức năng / Ràng buộc Kiểm định"],
                    [
                        ["<code>provider</code>", "<code>\"null\"</code>", "<code>\"null\"</code> | <code>\"heuristic\"</code> | <code>\"openai_compatible\"</code> | <code>\"anthropic\"</code>."],
                        ["<code>endpoint</code> / <code>model</code>", "trống", "Bắt buộc khi chọn provider LLM; URL <code>http(s)://</code> hợp lệ, cấm <code>user:pass@</code>."],
                        ["<code>api_key_secret</code>", "trống", "<code>SecretRef</code> (<code>env://...</code>, <code>file://...</code>); bắt buộc cho cloud <code>anthropic</code>."],
                        ["<code>auth_header</code> / <code>azure_api_version</code>", "<code>\"bearer\"</code> / trống", "<code>\"bearer\"</code> hoặc <code>\"api_key\"</code> (header Azure) + <code>?api-version=...</code>."],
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
                        "vLLM hoặc llama.cpp Mạng LAN Nội bộ (Dải local_cidrs Riêng tư)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "http://vllm.internal.lan:8000/v1"\nmodel = "Qwen/Qwen2.5-Coder-7B-Instruct"\nlocal_cidrs = ["10.20.0.0/16"]\nallow_cloud_enrichment = false\nallow_insecure_http = true\nredact_before_cloud = true\nuse_response_format = true',
                            "toml",
                            "enrich-lan-vllm",
                            "vi",
                            title="gap.toml — vLLM / llama.cpp Mạng Nội bộ",
                        ),
                    ),
                    (
                        "Cloud OpenAI / OpenRouter (https:// + PQC TLS 1.3)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "https://api.openai.com/v1"\nmodel = "gpt-4o-mini"\napi_key_secret = "env://OPENAI_API_KEY"\nauth_header = "bearer"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\nuse_response_format = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "enrich-openai",
                            "vi",
                            title="gap.toml — Cloud OpenAI / OpenRouter Enricher",
                        ),
                    ),
                    (
                        "Cloud Anthropic Claude (/v1/messages + Ép Schema tool_choice)",
                        code_block(
                            '[ingest.enricher]\nprovider = "anthropic"\nendpoint = "https://api.anthropic.com"\nmodel = "claude-sonnet-4-5"\napi_key_secret = "env://ANTHROPIC_API_KEY"\nanthropic_version = "2023-06-01"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "enrich-anthropic",
                            "vi",
                            title="gap.toml — Cloud Anthropic Claude Enricher",
                        ),
                    ),
                    (
                        "Cloud Azure OpenAI / AWS Bedrock qua LiteLLM Proxy",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "https://litellm.example.com/v1"\nmodel = "bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0"\napi_key_secret = "env://LITELLM_API_KEY"\nauth_header = "bearer"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\nuse_response_format = false\npqc_tls_mode = "hybrid_preferred"\ntls_ca_secret = "file:///etc/gap/secrets/litellm-ca.pem"',
                            "toml",
                            "enrich-bedrock-litellm",
                            "vi",
                            title="gap.toml — Proxy Cloud (LiteLLM / Azure)",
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
                "h2": "3. Mô hình Embedding Local & Cloud Toàn diện (`[embeddings]`, `ADR-045`)",
                "subheadings": [],
                "html": callout(
                    "important",
                    "Tách Biệt 3 Mặt Phẳng, 0 Crate Ngoài Mới & Hạ Cấp BM25 INV-17 (ARC-002, RTE-007..009)",
                    "<p>Khối <code>[embeddings]</code> chạy trên Mặt phẳng Điều khiển (tính vector theo lô cho mô tả đã lọc <code>RTE-020</code> rồi bơm vào <code>gap-snapshot</code> không ML) và Mặt phẳng Khám phá (<code>__search</code> qua <code>CachedResilientEmbedder</code>). Đường thực thi nóng giữ <strong>0% ML</strong> và <strong>0 crate ngoài mới</strong>. Mặc định khóa gửi cloud (<code>allow_cloud_embeddings = false</code>) và tự hạ cấp sang BM25 (<code>GAP_DISCOVERY_DEGRADED</code>) nếu quá hạn hoặc lệch model.</p>",
                )
                + data_table(
                    "5 Dialect Embedding Chuẩn (26+ Preset Có Sẵn + Mô hình Tùy biến Bất kỳ)",
                    ["provider", "Hợp đồng Wire / Runtime", "Các họ Mô hình Được Hỗ trợ", "Bất đối xứng &amp; Matryoshka"],
                    [
                        ["<code>in_process</code>", "Bộ mã hóa SafeTensors (<code>F32</code>/<code>F16</code>/<code>BF16</code>) + <code>tokenizer.json</code> thuần Rust (SHA-256 <code>SEC-102</code>) + <code>bge-small-en-v1.5</code> không cần file", "<code>bge-*</code>, <code>bge-m3</code>, <code>multilingual-e5-*</code>, <code>all-MiniLM-L6-v2</code>, <code>snowflake-arctic-embed-*</code>", "<code>query_prefix</code>/<code>passage_prefix</code>, <code>mean</code>/<code>cls</code>/<code>last_token</code>, L2 + <code>truncate_dimensions</code>"],
                        ["<code>openai_compatible</code>", "<code>POST .../embeddings</code> (Bearer hoặc Azure <code>api-key</code> + <code>?api-version=</code>), sắp xếp theo <code>data[].index</code>", "<strong>Local:</strong> Ollama <code>/v1</code>, vLLM, TEI, <code>llama.cpp</code> · <strong>Cloud:</strong> OpenAI <code>text-embedding-3-*</code>, Azure, Voyage, Jina v3, OpenRouter, LiteLLM", "Hỗ trợ <code>dimensions</code> bản địa + cắt Matryoshka phía client &amp; chuẩn hóa L2"],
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
                        "Local Ollama Bản địa (/api/embed, Không Ra Cloud + Matryoshka 512-d)",
                        code_block(
                            '[embeddings]\nprovider = "ollama"\nendpoint = "http://127.0.0.1:11434/api/embed"\nmodel = "bge-m3"\ntruncate_dimensions = 512\nallow_cloud_embeddings = false\nallow_insecure_http = true',
                            "toml",
                            "embed-ollama",
                            "vi",
                            title="gap.toml — Local Ollama Native Embeddings",
                        ),
                    ),
                    (
                        "Offline Nội tuyến SafeTensors (in_process, Không Mạng)",
                        code_block(
                            '[embeddings]\nprovider = "in_process"\nmodel = "multilingual-e5-small"\nweights_path = "models/multilingual-e5-small/model.safetensors"\ntokenizer_path = "models/multilingual-e5-small/tokenizer.json"',
                            "toml",
                            "embed-inprocess",
                            "vi",
                            title="gap.toml — SafeTensors Thuần Rust Offline",
                        ),
                    ),
                    (
                        "Cloud Google Gemini Opt-In (:batchEmbedContents + x-goog-api-key + PQC TLS 1.3)",
                        code_block(
                            '[embeddings]\nprovider = "gemini"\nendpoint = "https://generativelanguage.googleapis.com/v1beta"\nmodel = "gemini-embedding-001"\ntruncate_dimensions = 768\napi_key_secret = "env://GEMINI_API_KEY"\nauth_header = "x_goog_api_key"\nallow_cloud_embeddings = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "embed-gemini",
                            "vi",
                            title="gap.toml — Cloud Gemini Embeddings (PQC TLS 1.3)",
                        ),
                    ),
                    (
                        "Cloud OpenAI / Azure / Cohere + Kiểm tra gap doctor",
                        code_block(
                            '# OpenAI / Azure (thêm auth_header = "api_key" & api_version = "2024-10-21") hoặc Cohere (provider = "cohere")\n[embeddings]\nprovider = "openai_compatible"\nendpoint = "https://api.openai.com/v1"\nmodel = "text-embedding-3-small"\ntruncate_dimensions = 512\napi_key_secret = "env://OPENAI_API_KEY"\nallow_cloud_embeddings = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "embed-openai",
                            "vi",
                            title="gap.toml — Cloud OpenAI / Cohere / Mô hình Tùy biến",
                        )
                        + code_block(
                            "gap config check gap.toml\ngap doctor --json --config gap.toml\ngap ingest once --config gap.toml --spec examples/walking-skeleton/shop.openapi.json --json",
                            "terminal",
                            "embed-verify-cli",
                            "vi",
                            title="Terminal — Kiểm tra embeddings.provider & Thông số Ingest",
                        ),
                    ),
                ]),
            },
            {
                "id": "multimode-and-scale",
                "h2": "4. Truyền tải Đa Chế độ, LAN PQC Ngoại tuyến & Scale Cụm (`ADR-048`..`ADR-050`)",
                "subheadings": [],
                "html": """<p>Bật đồng thời <code>0</code>, <code>1</code>, <code>2</code> hoặc <code>3</code> cổng truyền tải trên cùng <code>AppState</code> và quy tắc GAP-QL/Cedar thống nhất (<code>OPS-050</code>, <code>OPS-051</code>), tăng tốc khởi động bằng <code>SnapshotCache</code> xác minh BLAKE3 (<code>OPS-054</code>), và mở rộng cụm không khóa với <code>ResponseCache</code> Moka + hạn mức <code>cluster_replicas</code> (<code>RUN-096</code>..<code>099</code>):</p>"""
                + code_block(
                    '[transport_modes.local_ipc]\nenabled = true\nunix_socket = "/run/user/1000/gap/hub.sock"\nstdio_idle_ttl_ms = 300000\n\n[transport_modes.offline_lan]\nenabled = true\nlisten = "192.168.10.5:9444"\npqc_tls_mode = "hybrid_preferred"\ndefault_peer_trust = "T2"\nlan_allow_cidrs = ["192.168.10.0/24"]\nrequire_sas_pairing = true\n\n[transport_modes.http_server]\nenabled = true\n\n[gateway.response_cache]\nenabled = true\nmax_entries = 10000\nttl_secs = 60\nmax_entry_bytes = 262144\n\n[limits.cluster_quota]\ncluster_replicas = 4',
                    "toml",
                    "prod-m16-toml",
                    "vi",
                    title="gap.toml — Đa Chế độ Truyền tải, ResponseCache & Hạn mức Cụm",
                )
                + """<p>Một Supergraph <code>gap-server</code> có thể gắn khai báo các subgraph cục bộ qua <code>[branches.peer]</code> hoặc <code>[[federation.peers]]</code> với <code>transport = "unix" | "stdio" | "ssh"</code> (bên cạnh <code>"grpc"</code> và <code>"http"</code>) mà ứng dụng con không cần mở cổng HTTP/TCP. Các peer <code>stdio://</code> và <code>ssh://</code> mới mặc định cách ly <code>T2</code> (<code>FED-025</code>), không forward bearer token (<code>FED-027</code>), bắt buộc ghim <code>sha256</code> 64-hex cho <code>stdio</code> (<code>SEC-062</code>), hỗ trợ <code>idle_ttl_ms</code> (<code>1_000..=86_400_000</code>) và <code>ssh_identity_file</code> / <code>ssh_known_hosts_file</code>:</p>"""
                + code_block(
                    '[[branches]]\nid = "notes_app"\nprotocol = "peer"\ntrust = "T2"\n\n[branches.peer]\ntransport = "unix"\nendpoint = "unix:///run/user/1000/notes-app/gap.sock"\n\n[[branches]]\nid = "inventory_cli"\nprotocol = "peer"\ntrust = "T2"\n\n[branches.peer]\ntransport = "stdio"\nendpoint = "stdio:///opt/gap-subgraphs/inventory-peer"\nargs = ["--serve-stdio"]\nsha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"\nidle_ttl_ms = 300000\n\n[[federation.peers]]\nid = "edge_host"\ntransport = "ssh"\nendpoint = "ssh://gap@192.168.10.20:22/usr/local/bin/edge-gap-peer"\nssh_identity_file = "/etc/gap/keys/id_ed25519"\nssh_known_hosts_file = "/etc/gap/keys/known_hosts"\nidle_ttl_ms = 300000',
                    "toml",
                    "prod-local-peers-toml",
                    "vi",
                    title="gap.toml — Khai báo Subgraph Peer unix://, stdio:// & ssh:// (FED-020..022)",
                )
                + code_block(
                    '# Khởi chạy hub tự ngủ đông kèm IPC cục bộ + LAN PQC ngoại tuyến\ngap hub start --config gap.toml --idle-timeout 300 --lan\n\n# Ghép cặp peer qua RFC 10073 BLAKE3 SAS hoặc mã QR (mặc định mức T2)\ngap hub pair --peer-id edge-1 --endpoint lan+pqc://192.168.10.12:9444 \\\n  --peer-public-key <b64url_1984B> --confirm 482-913 --nonce <64_hex>\ngap hub peers --json\ngap hub unpair edge-1',
                    "terminal",
                    "prod-m16-hub",
                    "vi",
                    title="Terminal — Vòng đời Hub Cục bộ & Ghép cặp LAN PQC (FED-024)",
                ),
            },
        ],
        "markdown": """# Đa Chế độ, Cache, Embeddings, `[router]` & PQC (GAP v2.2.0)

- **`[router]` System-1 v2 & HTTPS TLS (`ADR-054`, `RTE-047`..`051`):** Hỗ trợ `provider = "gemini_decisions"` (`gemini-decision-2`), `jev` (`jev-1.16.0` LTSafe), tiêu chí `NOUL` 2 khóa `{"true","false"}`, `score.legend` object/string, `[router]` `tls_ca_secret` / `use_system_ca_bundle` / `pqc_tls_mode`, hạ cấp fail-closed `INV-17`, xóa hiệu chuẩn `RTE-067` và kiểm tra `gap doctor`.

- **Đa Chế độ & Scale Cụm (`ADR-048`..`050`):** `[transport_modes]` (`local_ipc`, `offline_lan`, `http_server`), khai báo `[branches.peer]` / `[[federation.peers]]` (`transport = "grpc" | "http" | "unix" | "stdio" | "ssh"`, bắt buộc ghim `sha256` 64-hex cho `stdio`, `FED-020`..`022`, `FED-025`, `FED-027`), 9 scheme `EndpointUri`, `SnapshotCache` khởi động ấm, `[gateway.response_cache]` (Moka theo quyền Cedar, tự xóa khi mutate nhánh), `[limits.cluster_quota]` (`cluster_replicas`), và `DistributedStore` 4 trait CAS / `store-surreal`.
- **PQC & SurrealDB v4:** `pqc_tls_mode = "hybrid_preferred" | "strict_pqc_only"`, `gap receipt verify --require-pqc` và SurrealDB v4 `path_scoped_v4` (`DATA-015`).
- **`[ingest.enricher]` (`ADR-042`):** Bộ làm giàu schema chỉ chạy ở mặt phẳng điều khiển cho Ollama/vLLM cục bộ và OpenAI/Anthropic/Azure/Bedrock cloud qua PQC TLS 1.3.
- **`[embeddings]` (`ADR-045`):** 5 dialect (`in_process`, `openai_compatible`, `ollama`, `gemini`, `cohere`), khóa `allow_cloud_embeddings = false`, cắt chiều Matryoshka và dự phòng BM25 `INV-17`.
""",
    }

    # 15. RELEASES & BENCHMARKS (VI)
    u, _ = _ctx("releases-and-benchmarks")
    pages["releases-and-benchmarks"] = {
        "lead": (
            "Lịch sử phát hành qua các cột mốc M8 đến M23 (GAP v1.1 đến v2.2.0) và bảng số liệu benchmark đo thực tế trên binary release tại bench/results/."
        ),
        "learn_bullets": [
            "Theo dõi từng nâng cấp từ M8 (v1.1) đến v2.2.0 (M23 LibreOffice UNO, Video AI & 40 Ngôn ngữ AST/WASM) kèm mã ADR, OPT và bất biến tương ứng.",
            "Tra cứu thông lượng, mức tiết kiệm RAM/wire và độ trễ p50/p95/p99 trên toàn bộ M23, M22, M21 Động cơ Thích ứng, M17 LMAX, M16, M9 và M8.",
            "Xem các cổng kiểm định egress, che bí mật, 0 FN, 43/43 forbid(unsafe_code) và giới hạn chi phí.",
        ],
        "sections": [
            {
                "id": "m8-m15-history",
                "h2": "1. Nhật ký Phát hành: GAP v1.1 (M8) đến v2.2.0 (M23)",
                "subheadings": [],
                "html": f"""<ul>
  <li><strong>GAP v2.2.0 (Cột mốc M23 · <code>2026-12-30</code> · <code>43/43</code> không <code>unsafe</code> · <code>18</code> giao thức · <code>67</code> ADR · <code>198/198</code> WP · <code>40</code> ngôn ngữ AST):</strong> Bổ sung <strong>tiện ích <code>.oxt</code> &amp; cầu nối LibreOffice UNO trực tiếp</strong> (<code>ADR-065</code>, <code>DOC-013</code>..<code>016</code>), <strong>connector video/phim AI</strong> (<code>ComfyUI</code>, <code>Veo</code>, <code>Kling</code>, <code>OmniStudio</code> qua <code>gap-net</code> L2, <code>ADR-066</code>, <code>MED-009</code>..<code>014</code>) và <strong><code>lang-extended</code> (17) + <code>lang-fp</code> (10 ngôn ngữ hàm gồm Clojure thuần Rust) đạt 40 ngôn ngữ tích hợp sẵn (<code>code-all-grammars</code> mặc định trong <code>gap</code> CLI) + sandbox <code>wasmi</code> WASM &amp; <code>examples/wasm-grammar-pack/</code></strong> (<code>ADR-067</code>, <code>KGR-013</code>..<code>016</code>). Đo thực tế <code>bench/results/m23/</code> (<code>3/3 PASS</code>): UNO <code>p50 = 0,202 ms / p95 = 0,681 ms</code> (ma trận <code>3/3</code>, spotlighting ok), <strong>4/4</strong> provider (<code>0</code> trái phép, giảm <strong>99,99%</strong> byte <code>296 B</code> vs <code>5.592.536 B</code>), <strong>5/5</strong> ngôn ngữ nền M23 + <code>wasmi</code> cache <code>p50 = 0,031 ms</code> (chặn <strong>5/5</strong> bẫy).</li>
  <li><strong>GAP v2.1.1 (Cột mốc M22 · <code>2026-12-29</code> · <code>43/43</code> không <code>unsafe</code> · <code>18</code> giao thức · <code>64</code> ADR · <code>190/190</code> WP):</strong> Bổ sung <strong>hồ sơ A2A hai tầng &amp; Fleet Introspection <code>T0/T1</code></strong> (<code>ADR-060</code>, <code>PROF-001</code>..<code>008</code>), <strong>Tree-sitter <code>0.27.1</code> AST + delta <code>BLAKE3</code> + <code>HierarchicalTreeIndex</code> vectorless</strong> (<code>ADR-061</code>, <code>KGR-001</code>..<code>012</code>, <code>try_patch_same_topology</code>), <strong><code>gap-ngc-lsp</code></strong> cầu nối LSP lười kèm <code>gap-approval-v2</code> (<code>ADR-062</code>), <strong><code>gap-ngc-docs</code></strong> tài liệu vectorless / Obsidian (lọc <code>.canvas</code>) / PDF &amp; Office 2 tầng (<code>ADR-063</code>), và <strong><code>ArtifactRef</code> + <code>gap-ngc-media</code></strong> giới hạn chi phí (<code>ADR-064</code>). Đo thực tế <code>bench/results/m22/</code> (<code>4/4 PASS</code>): giảm <strong>91,27%</strong> token AST (<code>p50 = 4,93 ms</code>, <code>p99 = 5,78 ms &lt; 15,0 ms</code>, <code>max_dirty = 0</code>), chặn <strong>59/59</strong> đối kháng / <strong>4/4</strong> từ chối fleet (<code>p99 = 0,037 ms</code>), <strong>0</strong> rò rỉ Obsidian (<code>full_index = 5,16 ms</code>, <code>p99 = 2,59 ms</code>), và giảm <strong>99,92%</strong> byte media (<code>p99 = 1,36 ms</code>, <strong>6/6</strong> ma trận khớp).</li>
  <li><strong>GAP v2.0.1 (Bản vá Bảo mật · <code>M20 r7–r12</code> · <code>2026-12-22</code> · <code>40/40</code> không <code>unsafe</code> · <code>0</code> crate mới):</strong> Hoàn thiện 6 vòng cứng hóa M20 bổ sung ngay trên đỉnh bất biến <code>v2.0.0</code> (<code>9dde231</code>) trên <code>gap-ql</code>, <code>gap-plan</code>, <code>gap-transport</code>, <code>gap-mcp</code>, <code>gap-agui</code>, <code>gap-a2a</code> và <code>gap-server</code> (<code>m20_security_hardening</code> <strong>14/14</strong>): chặn bom fragment chưa định nghĩa/vòng lặp và bom GAP-QL nhúng trong <code>submitTask</code>, vá vượt quyền đa hình <code>@skip</code>/<code>@include</code>, cứng hóa giá trị mặc định biến <code>submitTask</code>, giới hạn biến explain độ sâu 4 và <code>foreach</code> persisted operation, truyền <code>LimitsConfig</code> xuống MCP/AG-UI/A2A, và sửa các lỗi amplification/shadowing/false-positive.</li>
  <li><strong>GAP v2.0.0 (Cột mốc M21 · <code>2026-12-22</code> · <code>40/40</code> không <code>unsafe</code> · <code>0</code> crate mới · <code>ADR-057</code>..<code>059</code>, <code>OPT-001</code>..<code>016</code>):</strong> Phát hành <strong>Động cơ Thích ứng Cộng sinh Phần cứng</strong> (<code>spec/20-adaptive-engine.md</code>, <code>180/180</code> WP, <code>59</code> ADR): bộ lọc chỉ phủ định zero-trust <code>SplitBlockBloomFilter</code>, <code>BinaryFuse8Filter</code> (tự quay về SBBF), <code>CountMinSketch</code> CSPRNG, <code>HyperLogLog</code> và <code>RotatingNegativeShield</code>; <code>HardwareProfile</code> &amp; <code>AdaptiveSelector</code> tất định 0-ML; <code>SlotPoolRing</code> không cấp phát (<strong>4,8 M ops/s</strong>, ổn định <strong>100,00%</strong>); <code>Redactor</code> Aho-Corasick không khóa (<strong>8,19x</strong>, <strong>108,65 MiB/s</strong>); bitset lớp tương đương Cedar (<strong>61,51x</strong> / <strong>54,9 ns/res</strong> trên 20 policy; <code>13,25x</code> / <code>53,3 ns/res</code> trên fixture 3 policy); SQ8 (<strong>28,13%</strong> f32), Binary chuẩn hóa trung bình (<strong>3,13%</strong> f32), CSR-HNSW (<strong>90,4 us</strong>, <strong>10.912,5 QPS</strong>, <code>R@10 1.0000</code>), Block-Max WAND BM25 (<strong>58,11x</strong>, <code>0</code> sai lệch) và MPHF <code>SnapshotSymbolTable</code>; Bloom semi-join (<strong>-94,24%</strong> wire) &amp; <code>ColumnarSoaTable</code> (<strong>-70,49%</strong> RAM); lá chắn SQLite <code>IdempotencyStore</code> (<strong>100,00%</strong> bỏ qua DB ở khóa mới, <strong>163,0 ns</strong> p50, <code>0</code> FN); cùng <code>[engine]</code> và <code>gap doctor</code> <code>engine.adaptive</code> (<code>check_adaptive_engine</code>).</li>
  <li><strong>GAP v1.5.1 (Cột mốc M20 · <code>2026-12-20</code> · <code>40</code> crate · <code>ADR-002</code>, <code>ARC-003</code>):</strong> Cứng hóa bảo mật, zero-day và hợp đồng toàn workspace: gỡ bỏ <code>UNS-001</code>..<code>UNS-005</code> trong <code>gap-s1</code> để đạt <strong>0 <code>unsafe</code> trên 100% crate sản xuất</strong>; bổ sung <code>gap-approval-v2</code> ràng buộc tenant/branch/TTL; vá bypass IMDS <code>EgressGuard</code>, fail-closed mTLS, DoS no-quarantine peer LAN, quy tắc macOS Seatbelt <code>(literal &quot;/&quot;)</code>, JWT claim/float <code>NumericDate</code>/Ed25519/PQC receipt anchor, <code>grpc::serve_uds</code>, lọc ngữ cảnh <code>NgcPeerService</code> và cancel-safety <code>stdio</code>; chặn billion-laughs, chiếm quyền <code>extend type</code> <code>T2</code>, <code>FED-005</code>, giả mạo <code>__typename</code>, <code>max_response_bytes</code> (<code>RUN-060</code>), khóa cursor CSPRNG, sửa panic <code>first &gt;= 65</code> &amp; <code>NaN</code> fail-open trong <code>gap-route</code> và cô lập BM25/HNSW theo tenant; hoàn thiện <code>gap-ngc-computer</code> (SDL/wire đa dòng, <code>AxNode</code> camelCase, screenshot <code>data</code>, Ed25519 <code>ApprovalProof</code>), <code>gap-ngc-browser</code> (<code>Chunk::Complete</code>, SDL đầy đủ, WebMCP <code>Permissions-Policy</code>, chặn bí mật <code>file://</code>) và sửa panic cắt UTF-8 trong OLAP; cứng hóa <code>gap-store</code> (SQLite <code>0o700</code>/<code>0o600</code>, ghi blob nguyên tử, conflict/persistence Surreal), <code>gap-ingest</code>, <code>gap-transport</code>, <code>gap-server</code> (<code>snapshot.tenant_id</code> cross-tenant, gRPC <code>inbound_enabled=false</code>, TCP TLS/HTTP/3, <code>GatewayAdmission</code>, <code>Idempotency-Key</code>) và <code>gap-cli</code> (<code>doctor_full</code>, CSPRNG Windows).</li>
  <li><strong>GAP v1.5.0 (Cột mốc M19 · <code>ADR-055</code>, <code>ADR-056</code>, <code>CUA-001</code>..<code>CUA-016</code>):</strong> Phát hành Computer Use &amp; Browser UI Graph ưu tiên ngữ nghĩa trên <code>40</code> crate và <code>15</code> giao thức: <code>gap-ngc-browser</code> (CDP WS ghim, AXTree, W3C WebMCP), <code>gap-ngc-computer</code> (driver OS fixed-argv trong sandbox), <code>typeSecret(SecretRef)</code>, <code>ApprovalProof</code> + Rule-of-Two, <code>KillSwitch</code>, loại trừ <code>ResponseCache</code>, ưu tiên <code>CUA-015</code> trong <code>gap-route</code> và <code>check_cua_branches</code> trong <code>gap doctor</code>.</li>
  <li><strong>GAP v1.4.1 (Cột mốc M18 · <code>ADR-054</code>, <code>RTE-047</code>..<code>051</code>, <code>RTE-067</code>):</strong> Bổ sung Google <code>provider = "gemini_decisions"</code> (alias <code>"gemini_decision_2"</code> &rarr; <code>gemini-decision-2</code>, xác suất <code>noul</code> đầy đủ <code>[0.0, 1.0]</code>, <code>score.confidence</code> theo độ trải và <code>usage.total_input_tokens</code> / <code>total_output_tokens == 0</code>) kèm tương thích <code>gemini_decision_1</code>; hỗ trợ TypeSafe <code>Jev 1.16.0 LTSafe</code> (<code>jev-1.16.0</code>) + tiêu chí <code>NOUL</code> 2 khóa <code>{{"true","false"}}</code> tùy chọn (<code>DecisionQuestion::NoulWithCriteria</code>) và <code>score.legend</code> dạng object/string; truyền tải <code>https://</code> bản địa qua <code>gap-net</code> TLS (<code>router.tls_ca_secret</code>, <code>router.use_system_ca_bundle</code>, <code>router.pqc_tls_mode</code>) kèm hạ cấp fail-closed <code>INV-17</code> (<code>GAP_DISCOVERY_DEGRADED</code>), tự xóa <code>CalibrationTable</code> (<code>RTE-067</code>) khi đổi phiên bản model và cảnh báo deprecation trong <code>gap doctor</code> cho <code>prod</code>.</li>
  <li><strong>GAP v1.4.0 (Cột mốc M17 · <code>ADR-051</code>..<code>ADR-053</code>, <code>spec/18-lmax-high-throughput.md</code>):</strong> Phát hành <strong>vòng đệm LMAX Disruptor 100% Rust an toàn</strong> (<code>SpscRing</code>, <code>MpscRing</code> Smart Batching, <code>SpmcBroadcastRing</code>, <code>SequenceCursor</code>, <code>WaitStrategy</code>), tái thiết kế <code>NonBlockingAuditSequencer</code> qua ring cô lập giúp gom SQLite WAL <code>fsync</code> tới <strong>125,0x</strong> kèm chuỗi băm BLAKE3 nguyên vẹn, thêm đường nhanh tiền phân tích <code>ResponseCache</code> + <code>OperationCache</code> cô lập Cedar (<strong>8,8 us</strong> p50 / <strong>102.921,4 ops/s</strong>), hỗ trợ khung nhị phân tự thương lượng <code>"GAPB"</code> v1 pipelining &amp; batch trên <code>unix://</code>, <code>stdio://</code> và <code>lan+pqc://</code> (<strong>47.147,3 ops/s</strong>, <strong>2,07x</strong> vs NDJSON, kèm cờ <code>gap exec --framing auto|json|binary</code>), bổ sung bộ gom vi lô <code>MicroBatchCoalescer</code> (giảm <strong>93,75%</strong> batch upstream) &amp; <code>DisruptorSubscriptionHub</code>, cùng mô hình <code>ThreadPerCore</code> <code>SO_REUSEPORT</code> (<code>23.544,5 ops/s</code> 4 shard / <code>53.867,6 ops/s</code> single-listener, <code>0</code> lỗi).</li>
  <li><strong>GAP v1.3.0 (Cột mốc M16 · <code>ADR-048</code>..<code>ADR-050</code>, <code>spec/17-local-lan-and-scale.md</code>):</strong> Phát hành kiến trúc <strong>0–3 chế độ truyền tải động <code>[transport_modes]</code></strong> (<code>TransportModeController</code>, GAP-QL/Cedar đồng nhất trên mọi cổng), bộ phân tích 9 scheme chuẩn <code>EndpointUri</code> + gắn thuộc tính nguồn <code>TransportOrigin</code>, IPC cục bộ cứng hóa (UDS <code>0700/0600</code> + <code>SO_PEERCRED</code>/<code>LOCAL_PEERCRED</code>, Windows named pipe chủ sở hữu, <code>StdioPeerTransport</code> idle-TTL, <code>SshPeerTransport</code> fixed-argv và profile feature <code>embed-ipc</code>), lưới LAN PQC ngoại tuyến (<code>lan+pqc://</code> lai <code>ML-DSA-65 + Ed25519</code> qua <code>X25519MLKEM768</code>, ghép cặp RFC 10073 SAS/QR TOFU mặc định <code>T2</code> và <code>EgressGuard</code> giới hạn LAN), <code>SnapshotCache</code> BLAKE3 khởi động ấm, <code>ResponseCache</code> Moka theo quyền Cedar + chia hạn mức <code>cluster_replicas</code> + store phân tán 4 trait CAS (<code>DistributedStore</code> / <code>store-surreal</code>), và bộ lệnh CLI cục bộ <code>gap {{exec, ls, search, schema, decide, hub}}</code> (tổng cộng <code>22</code> lệnh con).</li>
  <li><strong>GAP v1.2.6 (Cột mốc M15 · <code>ADR-047</code>, <code>FED-014</code>, <code>CMP-029</code>):</strong> Bổ sung feature Cargo mô-đun hóa (<code>embed-minimal</code>, <code>http3</code>, <code>s1</code>, 11 crate <code>adapter-*</code>, đồng bộ <code>rusqlite 0.43.0</code> giữ nguyên <code>rustls 0.23.46</code>), nâng cấp <a href="{esc(u('install-and-rust-sdk'))}#embed-mesh-v2"><code>EmbeddedGateway</code> v2</a> với <code>InProcess</code> / <code>InProcessTaskTransport</code> không spawn tiến trình, <code>ConnectorRegistryHandle</code> không khóa (<code>ArcSwap</code>), <code>routes_explicit()</code> / <code>into_routes_explicit()</code> nhường fallback cho host SPA, gọi trực tiếp <code>execute()</code> / <code>decide()</code>, đăng ký nhánh nóng <code>register_branch()</code> / <code>unregister_branch()</code>, và hook <code>with_a2a_text_agent()</code>; loại bỏ import <code>node:*</code> / <code>process.*</code> khỏi <code>sdks/typescript/src/</code> bằng SHA-256 FIPS 180-4 + WebCrypto, đồng bộ Python SDK và đóng gọn toàn bộ <code>5</code> mục <code>LOW</code> tại <code>docs/known-issues.md</code>.</li>
  <li><strong>GAP v1.2.5 (Cột mốc M14 · <code>ADR-046</code>, <code>FED-002</code>, <code>FED-013</code>, <code>CMP-024</code>, <code>GQL-025</code>, <code>RTE-050</code>):</strong> Hoàn thiện nối dây sản xuất <strong>A2A v1.0</strong> thành giao thức hợp nhất thứ 13 (<code>[branches.a2a]</code>, tương thích alias JSON-RPC v0.2/v0.3, <code>GapNetA2aTransport</code> không forward bearer client <code>INV-15</code>, <code>ServerA2aTaskBackend</code> &amp; <code>ConnectorDelegatedStepClient</code> trên <code>TaskEngine</code>, biên dịch <code>OpKind::Task</code> và <code>POST /gap/ngc/v1/{{rpc}}</code>), bổ sung nguyên thủy System-1 <code>Query.gap.decide</code> (<code>outputTokens == 0</code>) và phát hành <code>gap_server::embed::EmbeddedGatewayBuilder</code> mặc định fail-closed <code>403</code>.</li>
  <li><strong>GAP v1.2.4 (Cột mốc M13 · <code>ADR-045</code>, <code>RTE-007</code>..<code>RTE-009</code>, <code>ING-039</code>):</strong> Bổ sung kiến trúc <a href="{esc(u('production-config'))}#universal-embeddings"><code>[embeddings]</code></a> qua <strong>5 dialect chuẩn</strong> (<code>in_process</code> SafeTensors thuần Rust + <code>tokenizer.json</code>, <code>openai_compatible</code>, <code>ollama</code> <code>/api/embed</code>, <code>gemini</code> <code>:batchEmbedContents</code>, <code>cohere</code> <code>/v2/embed</code>), 26+ preset có sẵn, cắt chiều Matryoshka <code>truncate_dimensions</code>, ghim <code>&lt;model_id&gt;@&lt;effective_dim&gt;</code>, khóa riêng tư mặc định <code>allow_cloud_embeddings = false</code>, hạ cấp BM25 <code>INV-17</code> và <strong>0 crate ngoài mới</strong> trong <code>Cargo.lock</code>.</li>
  <li><strong>GAP v1.2.3 (Cột mốc M12 · <code>ADR-043</code>, <code>ADR-044</code>):</strong> Cập nhật thư viện vendor/Dependabot (<code>rusqlite 0.41.1</code>, <code>tonic 0.14.9</code>, <code>prost 0.14.6</code>, <code>uuid 1.29.3</code>, <code>0</code> RUSTSEC), ghim SHA workflow CI (<code>SEC-114</code>), chống vét schema (<code>GQL-063</code>/<code>GQL-064</code>), triển khai cây gộp nhị phân hợp lưu không khóa trong <code>gap-exec</code> (<code>FLOW-013</code>) và làm mới giao diện web theo chuẩn <code>DESIGN.md</code>.</li>
  <li><strong>GAP v1.2.2 (Cột mốc M11 · <code>ADR-042</code>, <code>ING-036</code>..<code>ING-038</code>):</strong> Bổ sung bộ làm giàu schema mặt phẳng điều khiển <a href="{esc(u('production-config'))}#control-plane-llm-enricher"><code>[ingest.enricher]</code></a> hỗ trợ <code>openai_compatible</code> và <code>anthropic</code> với phân loại cục bộ ghim DNS, ép cloud <code>https://</code> + PQC TLS 1.3 và lọc bí mật vô điều kiện.</li>
  <li><strong>GAP v1.2.1 (Cột mốc M10 · <code>ADR-040</code>, <code>ADR-041</code>):</strong> Nâng cấp tầng mật mã lên hậu lượng tử thuần Rust <code>X25519MLKEM768</code> + <code>ML-DSA-65/87</code> (cấm RSA &lt; 4096-bit), bổ sung SurrealDB v4 (<code>path_scoped_v4</code>) và phát hành gói Agent Skill chuẩn <code>agentskills.io</code>.</li>
  <li><strong>GAP v1.2a (Cột mốc M9 · <code>ADR-033</code>..<code>040</code>) &amp; GAP v1.1 (Cột mốc M8 · <code>ADR-029</code>..<code>032</code>):</strong> Hoàn thiện tầng mạng L2 <code>gap-net</code> (<code>0</code> vi phạm egress CI), bộ che <code>Arc&lt;Redactor&gt;</code> dùng chung, biên nhận W3C VC v2.0, Vector NGC, Static Dataflow Pipelines, Liên kết Peer đa nút, Columnar <code>@format</code>, NDC v0.2, OLAP, SurrealDB 3.x, Live SSE subscriptions, vượt qua kiểm định bảo mật vòng 2 với <strong>0 lỗi CRITICAL/HIGH/MEDIUM</strong> qua <strong>20 fuzz targets</strong>.</li>
</ul>""",
            },
            {
                "id": "m23-benchmarks",
                "h2": "2. Số liệu Benchmark GAP v2.2.0 (M23) (`bench/results/m23/`)",
                "subheadings": [],
                "html": """<p>Đo trực tiếp trên binary release đã biên dịch (<code>bench/results/m23/*.json</code>, <code>Darwin 25.6.0 x86_64</code>, <code>Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz</code>, <code>16</code> lõi, <code>rustc 1.98.1</code>, commit gốc <code>ef50c87</code>, <code>schema_version: &quot;gapbench-m23/v1&quot;</code>, <code>all_m23_gates_pass: true</code>):</p>"""
                + data_table(
                    "Bộ 3 Benchmark Phát hành GAP v2.2.0 (M23) (bench/results/m23/)",
                    ["Cổng M23", "Đặc tả & ADR", "Độ trễ p50 / p95", "Mức giảm / Tỷ lệ đạt", "An toàn / Kết luận"],
                    [
                        ["<strong><code>G-M23-1</code> Cầu nối LibreOffice UNO Trực tiếp</strong> (<code>.oxt</code> + loopback/UDS)", "<code>DOC-013..016</code> · <code>ADR-065</code>", "<code>0,202 ms / 0,681 ms</code> (<code>20</code> mẫu)", "Ma trận duyệt/replay <strong>3/3</strong>", "<code>spotlighting_ok = true</code> · <strong>PASS</strong>"],
                        ["<strong><code>G-M23-2</code> Nhà cung cấp Video/Phim AI</strong> (<code>ComfyUI</code>, <code>Veo</code>, <code>Kling</code>, <code>OmniStudio</code>)", "<code>MED-009..014</code> · <code>ADR-066</code>", "<code>20,855 ms / 23,485 ms</code> (<code>4</code> mẫu)", "<strong>4/4</strong> thành công · <strong>99,99%</strong> byte (<code>5.592.536 &rarr; 296 B</code>)", "<code>0</code> lệnh trái phép · <strong>PASS</strong>"],
                        ["<strong><code>G-M23-3</code> 5 Ngôn ngữ AST Mở rộng &amp; Sandbox <code>wasmi</code></strong>", "<code>KGR-013..016</code> · <code>ADR-067</code>", "<code>wasmi</code>: <code>0,031 ms / 0,434 ms</code> (<code>15</code> mẫu)", "<strong>5/5</strong> ngữ pháp (<code>swift</code>, <code>kotlin</code>, <code>sql</code>, <code>protobuf</code>, <code>graphql</code>)", "Chặn <strong>5/5</strong> bẫy · <strong>PASS</strong>"],
                    ],
                ),
            },
            {
                "id": "m22-benchmarks",
                "h2": "3. Số liệu Benchmark GAP v2.1.1 (M22) (`bench/results/m22/`)",
                "subheadings": [],
                "html": """<p>Đo trực tiếp trên binary release đã biên dịch (<code>bench/results/m22/*.json</code>, <code>Darwin 25.6.0 x86_64</code>, <code>Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz</code>, <code>16</code> lõi, <code>rustc 1.100.1</code>, commit gốc <code>5709eee</code> / <code>c120911</code>, <code>schema_version: &quot;gapbench-m22/v1&quot;</code>, <code>all_m22_gates_pass: true</code>):</p>"""
                + data_table(
                    "Bộ 4 Benchmark Phát hành GAP v2.1.1 (M22) (bench/results/m22/)",
                    ["Cổng M22", "Đặc tả & ADR", "Độ trễ p50 / p99", "Mức giảm / Tỷ lệ đạt", "An toàn / Kết luận"],
                    [
                        ["<strong><code>G-M22-1</code> Code Vectorless AST &amp; Delta</strong> (<code>48</code> file)", "<code>KGR-001..007</code> · <code>ADR-061</code>", "<code>4,932 ms / 5,782 ms</code> (<code>21</code> mẫu)", "<strong>91,27%</strong> token (<code>57.718 &rarr; 5.037</code>)", "<code>max_dirty = 0</code> (&lt; 15 ms) · <strong>PASS</strong>"],
                        ["<strong><code>G-M22-2</code> Hồ sơ A2A &amp; Fleet Introspection</strong>", "<code>PROF-001..008</code> · <code>ADR-060</code>", "<code>0,015 ms / 0,037 ms</code> (<code>100</code> mẫu)", "<strong>59/59</strong> đối kháng · <strong>4/4 (100,0%)</strong> từ chối", "<code>0</code> rò rỉ T2/tenant/secret · <strong>PASS</strong>"],
                        ["<strong><code>G-M22-3</code> Docs &amp; Obsidian Privacy</strong> (<code>20</code> công khai / <code>5</code> riêng)", "<code>DOC-001..012</code> · <code>ADR-063</code>", "<code>2,076 ms / 2,588 ms</code> (full <code>5,164 ms</code>)", "<code>21</code> tài liệu hiển thị", "<strong>0</strong> rò rỉ outline/search/backlink/task/canvas · <strong>PASS</strong>"],
                        ["<strong><code>G-M22-4</code> Media <code>ArtifactRef</code> &amp; Cost-Cap</strong> (<code>262.144 B</code>)", "<code>MED-001..008</code> · <code>ADR-064</code>", "<code>1,218 ms / 1,357 ms</code> (<code>20</code> mẫu)", "<strong>99,92%</strong> byte (<code>349.592 &rarr; 284 B</code>)", "<strong>6/6 (100,0%)</strong> ma trận khớp · <strong>PASS</strong>"],
                    ],
                ),
            },
            {
                "id": "m21-benchmarks",
                "h2": "4. Số liệu Benchmark Động cơ Thích ứng GAP v2.0.0 (M21) (`bench/results/m21/`)",
                "subheadings": [],
                "html": """<p>Đo trực tiếp trên binary release đã biên dịch (<code>bench/results/m21/m21-results.json</code>, commit <code>b38feda</code>, <code>macos x86_64</code>, SIMD <code>Avx2</code> / <code>16</code> lõi / cache line <code>64 B</code>, seed <code>5134473342663852033</code>, <code>all_m21_gates_pass: true</code>):</p>"""
                + data_table(
                    "Bộ 6 Benchmark Phát hành Động cơ Thích ứng GAP v2.0.0 (M21) (bench/results/m21/m21-results.json)",
                    ["Bộ Năng lực M21", "Đặc tả & ADR", "Độ trễ p50 / p99", "Thông lượng / Giảm tải / Tăng tốc", "An toàn / Cổng"],
                    [
                        ["<strong>Suite 1: <code>redactor_aho_corasick</code></strong> (<code>1.000</code> bí mật, <code>16.384 B</code>)", "<code>OPT-008</code> · <code>ADR-059</code>", "Automaton: <strong>181,7 / 192,3 us</strong> (vs 1234,3 / 1273,7 us)", "Nhanh <strong>8,19x</strong> · <strong>108,65 MiB/s</strong> (vs 13,26 MiB/s)", "Khớp 100% · <strong>PASS</strong>"],
                        ["<strong>Suite 2: <code>vector_quantized_and_csr_hnsw</code></strong> (<code>25k x 128d</code>, top-10)", "<code>OPT-010</code> · <code>ADR-059</code>", "<code>hnsw_csr</code>: <strong>90,4 / 129,9 us</strong> · <code>sq8</code>: 1137,3 / 1286,3 us · <code>bin</code>: 1251,8 / 27736,0 us", "<code>hnsw_csr</code>: <strong>10.912,5 QPS</strong> · <code>sq8</code>: <strong>28,13%</strong> f32 (868,7 QPS) · <code>bin</code>: <strong>3,13%</strong> f32 (553,7 QPS)", "<code>R@10 1.0000</code> · <strong>PASS</strong>"],
                        ["<strong>Suite 3: <code>bm25_block_max_wand</code></strong> (<code>50.000</code> tài liệu, <code>4.674</code> block)", "<code>OPT-010</code> · <code>ADR-059</code>", "BMW: <strong>224,7 / 569,5 us</strong> (vs 12951,5 / 21872,8 us)", "Nhanh <strong>58,11x</strong>", "<code>0</code> sai lệch · <strong>PASS</strong>"],
                        ["<strong>Suite 4: <code>cedar_equivalence_bitset</code></strong> (<code>20</code> pol., <code>50k</code> res, <code>32</code> lớp)", "<code>OPT-009</code> · <code>ADR-059</code>", "<strong>2744,2 us/round</strong> (vs 168789,9 us/round)", "Nhanh <strong>61,51x</strong> · <strong>54,9 ns/res</strong> (<strong>18,22M evals/s</strong>)", "<code>0</code> sai lệch · <strong>PASS</strong>"],
                        ["<strong>Suite 5: <code>bloom_semi_join_and_soa</code></strong> (<code>20.000</code> dòng, <code>5%</code> sel.)", "<code>OPT-012..013</code> · <code>ADR-057</code>", "Lọc Bloom: <code>1.595.775,0 rows/s</code>", "Bloom: <strong>-94,24%</strong> wire (27.646 B SBBF / 24.576 B Fuse8) · SoA: <strong>-70,49%</strong> RAM (758.632 B)", "<code>0</code> FN, FPR <code>0,0080</code>, lossless · <strong>PASS</strong>"],
                        ["<strong>Suite 6: <code>idempotency_shield_and_slot_pool</code></strong>", "<code>OPT-007</code>, <code>OPT-012</code> · <code>ADR-058</code>", "Shield: <strong>163,0 / 293,0 ns</strong> (vs 10812,0 ns SQLite) · Pool: <strong>153,0 / 188,0 ns</strong>", "Bỏ qua <strong>100,00%</strong> DB (<code>10k/10k</code>) · Pool: <strong>4,79M ops/s</strong> (<code>4,8 M</code>)", "<code>0</code> FN, ổn định <strong>100,00%</strong> · <strong>PASS</strong>"],
                    ],
                )
                + """<p class="diagram-caption"><em>Ghi chú minh bạch Suite 4 (ADR-021):</em> Trên fixture tối thiểu 3 policy đo trước đó tại commit <code>b38feda</code>, <code>evaluate_decisions_by_class</code> đạt <strong>13,25x</strong> (<code>2666,2 us</code> vs <code>35319,7 us</code> mỗi vòng, <strong>53,3 ns/res</strong>, <code>0</code> sai lệch). Bộ 20 policy trên phản ánh chi phí đánh giá thực tế đa nhánh trong khi vẫn dưới 100 ns/res.</p>""",
            },
            {
                "id": "m17-benchmarks",
                "h2": "5. Số liệu Benchmark LMAX & Nhị phân GAPB GAP v1.4.0 (M17) (`bench/results/m17/`)",
                "subheadings": [],
                "html": """<p>Đo trực tiếp trên binary release đã biên dịch (<code>bench/results/m17/m17_suites.json</code>, <code>macos/x86_64</code>, seed <code>0x4741504D31370001</code>, <code>all_m17_gates_pass: true</code>):</p>"""
                + data_table(
                    "Bộ 6 Benchmark Phát hành GAP v1.4.0 (M17) (bench/results/m17/m17_suites.json)",
                    ["Bộ Năng lực M17", "Đặc tả & ADR", "Độ trễ p50 / p95", "Thông lượng / Tăng tốc", "An toàn / Cổng"],
                    [
                        ["<strong>Suite 1: Vòng đệm LMAX</strong> (<code>1P-1C / 4P-1C / 1P-4C</code>)", "<code>RUN-100..102</code> · <code>ADR-051</code>", "SPMC: <strong>354 / 487 ns</strong> · SPSC: <strong>306 / 428 ns</strong> · MPSC Adapt/Spin: 1.174 / 1.211 ns p50", "SPMC: <strong>7.610.179,0 ops/s</strong> (<strong>2,67x</strong> vs Mutex) · SPSC: <strong>2.600.810,4 ops/s</strong>", "Kiểm chứng checksum 100% · <strong>PASS</strong>"],
                        ["<strong>Suite 2: Audit Sequencer Kim cương</strong> (<code>4P</code> Async WAL)", "<code>RUN-103</code> · <code>INV-14</code>", "Caller xếp hàng: <strong>3,80 / 6,39 us</strong> (23,50 us p99) · Priv đồng bộ: 548,0 / 675,6 us", "Enqueue: <strong>748.157,2 ops/s</strong> · Ghi WAL: <strong>98.593,5 ops/s</strong> (gom <strong>125,0x</strong> <code>fsync</code>)", "Chuỗi 4.004 BLAKE3 Nguyên vẹn · <strong>PASS</strong>"],
                        ["<strong>Suite 3: Đường Nhanh Fast-Path</strong> (<code>400q</code>)", "<code>RUN-106..108</code> · <code>ADR-052</code>", "OpCache: 239,4 / 368,7 us (vs 324,0 us) · Tiền phân tích RespCache: <strong>8,8 / 9,0 us</strong>", "OpCache: <strong>3.883,9 ops/s</strong> (<strong>1,33x</strong>) · Pre-parse: <strong>102.921,4 ops/s</strong> (<strong>35,15x</strong> vs chưa cache; <strong>58,5x</strong> vs M16)", "Chặn chéo Tenant Cedar · <strong>PASS</strong>"],
                        ["<strong>Suite 4: IPC Nhị phân <code>GAPB</code> v1 vs NDJSON</strong>", "<code>OPS-057..058</code> · <code>FED-029</code>", "<code>GAPB</code> Pipe x16: <strong>20,1 / 23,7 us</strong> · Batch x16: 21,3 / 29,4 us · NDJSON seq: 41,2 / 47,6 us", "<code>GAPB</code> Pipe x16: <strong>47.147,3 ops/s</strong> (<strong>2,07x</strong> vs NDJSON; <strong>70,1x</strong> vs M16 UDS) · Batch x16: <strong>43.345,8 ops/s</strong>", "Đúng Data &amp; Giới hạn · <strong>PASS</strong>"],
                        ["<strong>Suite 5: MicroBatch &amp; SPMC Hub</strong>", "<code>RUN-104..105</code> · <code>INV-18</code>", "SPMC phát: <strong>1,0 / 1,2 us</strong> · Nhịp gộp batch: 2.554,9 us", "<strong>128 &rarr; 8</strong> lệnh upstream (giảm <strong>93,75%</strong>) · SPMC <strong>123.744,1 ops/s</strong>", "Cô lập Tenant &amp; <code>GAP_OVERLOADED</code> · <strong>PASS</strong>"],
                        ["<strong>Suite 6: HTTP/1.1 Keep-Alive</strong> (<code>8</code> client song song)", "<code>OPS-059..060</code> · <code>RUN-090</code>", "Single listener: <strong>124,4 / 188,8 us</strong> · <code>SO_REUSEPORT</code> 4 shards: 319,9 / 387,9 us", "Single: <strong>53.867,6 ops/s</strong> (0,06 ms drain) · 4-shard ThreadPerCore: <strong>23.544,5 ops/s</strong> (<strong>40,0x</strong> vs M16 HTTP; 0,29 ms drain)", "<strong>1.200 / 1.200</strong> OK (<strong>0 lỗi</strong>) · <strong>PASS</strong>"],
                    ],
                ),
            },
            {
                "id": "m16-benchmarks",
                "h2": "6. Số liệu Benchmark GAP v1.3.0 (M16) (`bench/results/m16/`)",
                "subheadings": [],
                "html": """<p>Đo trực tiếp trên binary release đã biên dịch (<code>bench/results/m16/m16_suites.json</code>, seed tất định <code>0x4741504D31360001</code>, <code>all_m16_gates_pass: true</code>; HTTP/3 QUIC hai ngăn xếp tiếp tục được xác minh qua <code>crates/gap-transport/tests/http3.rs</code> và <code>crates/gap-server/tests/http3_dual_stack.rs</code>):</p>"""
                + data_table(
                    "Bộ 5 Benchmark Phát hành GAP v1.3.0 (M16) (bench/results/m16/m16_suites.json)",
                    ["Bộ Năng lực M16", "Đặc tả & ADR", "Độ trễ p50 / p95", "Thông lượng / Tăng tốc", "An toàn / Cổng"],
                    [
                        ["<strong>Suite 1: Ma trận Đa Chế độ Truyền tải (500 ops)</strong>", "<code>OPS-050..051</code> · <code>FED-020..021</code>", "Stdio: <strong>319,9 / 539,9 us</strong> · UDS: 1.385,9 / 2.325,8 us · In-Proc: 1.345,2 / 2.334,9 us · HTTP/1.1: 1.614,2 / 2.647,4 us", "<strong>2.894,8</strong> (0,24x) · <strong>672,6</strong> · <strong>690,7</strong> · <strong>588,2 ops/s</strong>", "GAP-QL đồng nhất · <strong>PASS</strong>"],
                        ["<strong>Suite 2: Khởi động Ấm <code>SnapshotCache</code></strong>", "<code>OPS-054</code> · <code>ADR-050</code>", "16 ops: <strong>1.373,3 / 2.249,6 us</strong> (so với 4.790,9 / 6.126,8 live) · 64 ops: 4.864,5 / 6.723,9 us", "<strong>3,5x</strong> (16 ops, 14.231 B) · <strong>1,5x</strong> (64 ops, 53.442 B)", "BLAKE3 Fail-Closed · <strong>PASS</strong>"],
                        ["<strong>Suite 3: Giảm tải DB <code>ResponseCache</code> (1.000q)</strong>", "<code>RUN-097..099</code> · <code>OPS-056</code>", "Có cache <strong>468,9 / 977,4 us</strong> so với 1.445,4 / 2.302,0 us", "<strong>2,68x</strong> (<strong>1.758,0</strong> vs 655,2 ops/s) · <strong>2,36x</strong> p95 · giảm tải DB <strong>99,2%</strong>", "Cô lập Origin &amp; Hủy cache · <strong>PASS</strong>"],
                        ["<strong>Suite 4: Store Phân tán 4-Trait CAS (4 / 8 replicas)</strong>", "<code>RUN-092..095</code> · <code>ADR-050</code>", "p50: Idemp <strong>17,8</strong> / 74,0 us · Lease 21,3 / 109,6 us · Audit 14,5 / 14,5 us · Ctx 2.301,0 / 8.991,4 us", "Idemp: <strong>90.534,2</strong> / <strong>77.838,9</strong> · Lease: <strong>79.549,3</strong> / <strong>58.058,0</strong> · Audit: <strong>49.478,7</strong> / <strong>55.825,1 ops/s</strong>", "Dedup &amp; Chuỗi băm Audit · <strong>PASS</strong>"],
                        ["<strong>Suite 5: Chuyển nóng Đa cửa 3 Vòng</strong>", "<code>OPS-050</code> · <code>RUN-090</code>", "2.091,0 / 3.432,7 us (p99 4.054,8 us) trên 126 In-Proc / 100 UDS / 74 HTTP", "<strong>2.516,2 ops/s</strong> · Rút tải tối đa <strong>1,871 ms</strong>", "<strong>300 / 300</strong> OK (<strong>0 đứt gãy</strong>) · <strong>PASS</strong>"],
                    ],
                ),
            },
            {
                "id": "m8-m9-benchmarks",
                "h2": "7. Số liệu Benchmark M8 & M9 (`bench/results/m8/` & `m9/`)",
                "subheadings": [],
                "html": data_table(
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
                ),
            },
            {
                "id": "measured-benchmarks",
                "h2": "8. Đo Đạt Ngưỡng Token, Truyền tải & Phục hồi (`ADR-021`)",
                "subheadings": [],
                "html": """<p>Trích trực tiếp từ binary release đã biên dịch (<code>bench/results/gapbench/baseline.json</code>, <code>bench/results/ga_local/report.json</code>, <code>bench/results/m16/m16_suites.json</code> và <code>bench/results/m17/m17_suites.json</code>):</p>
<div class="kpi-grid">
  <div class="kpi"><div class="val">651 tokens</div><div class="lbl">Chi phí schema MCP cố định từ N=10 tới 1.000 tools (vs Direct-MCP: 203.421)</div></div>
  <div class="kpi"><div class="val">8,8 us / 102,9k/s</div><div class="lbl">Tiền phân tích ResponseCache p50 &amp; ops/s (35,15x vs chưa cache, 58,5x vs M16)</div></div>
  <div class="kpi"><div class="val">7,61M / 748k/s</div><div class="lbl">Phát tán SPMC thuần Rust &amp; ghi Audit WAL kim cương (gom 125x fsync)</div></div>
  <div class="kpi"><div class="val">47,1k / 53,9k/s</div><div class="lbl">GAPB v1 pipelined UDS IPC (20,1 us p50) &amp; Keep-Alive HTTP (4-shard 23,5k/s)</div></div>
  <div class="kpi"><div class="val">93,75% / 99,0%</div><div class="lbl">MicroBatch giảm batch upstream (128&rarr;8) &amp; tiết kiệm join liên nhánh</div></div>
  <div class="kpi"><div class="val">28,86 ms</div><div class="lbl">Phục hồi /readyz sau SIGKILL (kill -9) · 9,32 MiB idle RSS · 0 rò IP qua file Rust</div></div>
</div>""",
            },
        ],
        "markdown": """# Lịch sử Phát hành (M8-M23) & Benchmark Thực nghiệm

- **v2.2.0 (M23):** `18` giao thức, `43/43` `#![forbid(unsafe_code)]`, `67` ADR, `198/198` WP, `40` ngôn ngữ AST (`lang-core` 9, `lang-extended` 17, `lang-fp` 10 FP, 4 cấu trúc; `code-all-grammars` mặc định trong `gap` CLI; `examples/wasm-grammar-pack/`, `ADR-065`..`067`). Đo thực tế `bench/results/m23/` (`all_m23_gates_pass = true`): `G-M23-1` UNO `p50 = 0,202 ms / p95 = 0,681 ms` (ma trận `3/3`), `G-M23-2` **4/4** provider (`0` trái phép, giảm **99,99%** byte `296 B` vs `5.592.536 B`), `G-M23-3` **5/5** ngôn ngữ nền M23 + `wasmi` cache `p50 = 0,031 ms` (chặn **5/5** bẫy).
- **v2.1.1 (M22):** `18` giao thức (`16` NGC + MCP + A2A), `43/43` `#![forbid(unsafe_code)]`, `64` ADR, `190/190` WP (`spec/21`..`23`, `ADR-060`..`064`). Đo thực tế `bench/results/m22/` (`all_m22_gates_pass = true`): `G-M22-1` giảm **91,27%** token (`p50 = 4,93 ms`, `p99 = 5,78 ms < 15,0 ms`, `max_dirty = 0`), `G-M22-2` chặn **59/59** đối kháng / **4/4 (100,0%)** từ chối fleet (`0` rò rỉ, `p99 = 0,037 ms`), `G-M22-3` **0** rò rỉ Obsidian/`.canvas` (`full_index = 5,16 ms`, `p50 = 2,08 ms`, `p99 = 2,59 ms`), `G-M22-4` giảm **99,92%** byte (`349.592 -> 284 B`, `p99 = 1,36 ms`, **6/6** ma trận khớp).

- **v2.0.1 (Bản vá Bảo mật M20 r7–r12):** Sáu vòng cứng hóa bảo mật bổ sung ngay trên đỉnh bất biến `v2.0.0` (`9dde231`) qua `gap-ql`, `gap-plan`, `gap-transport`, `gap-mcp`, `gap-agui`, `gap-a2a` và `gap-server` (`m20_security_hardening` `14/14`, `0` crate mới, `40/40` `#![forbid(unsafe_code)]`): chặn bom fragment chưa định nghĩa/vòng lặp, bom GAP-QL nhúng `submitTask`, vượt quyền đa hình `@skip`/`@include`, truyền `LimitsConfig` xuống MCP/AG-UI/A2A, giới hạn biến explain độ sâu 4 & `foreach` persisted operation, và sửa amplification/shadowing/false-positive.

- **v2.0.0 (M21):** Động cơ Thích ứng Cộng sinh Phần cứng (`spec/20-adaptive-engine.md`, `ADR-057`..`059`, `OPT-001`..`016`, `40/40` `#![forbid(unsafe_code)]`, `0` crate mới, `180/180` WP): `Redactor` Aho-Corasick (**8,19x**, **108,65 MiB/s**), `sq8_int8` (**28,13%** f32) / `binary_1bit` (**3,13%** f32) / CSR-HNSW (**90,4 us**, **10.912,5 QPS**, `R@10 1.0000`), Block-Max WAND BM25 (**58,11x**, `0` sai lệch), bitset lớp tương đương Cedar (**61,51x** / **54,9 ns/res** trên 20 policy; `13,25x` / `53,3 ns/res` trên 3 policy), Bloom semi-join (**-94,24%** wire, `0` FN) & `ColumnarSoaTable` (**-70,49%** RAM), lá chắn SQLite `IdempotencyStore` (**100,00%** bỏ qua DB, **163,0 ns** p50), `SlotPoolRing` (**4,8 M ops/s**, ổn định **100,00%**), `[engine]` và `gap doctor` `engine.adaptive`.

- **v1.5.1 (M20):** Cứng hóa bảo mật, zero-day và hợp đồng toàn workspace trên `40` crate: 0 `unsafe` trên 100% crate sản xuất (`UNS-001`..`UNS-005` gỡ bỏ trong `gap-s1`), `gap-approval-v2`, vá IMDS/mTLS/Seatbelt `(literal "/")`/JWT/PQC, chặn billion-laughs/`extend type`/`FED-005`/`__typename`/`RUN-060`, sửa panic/`NaN` trong `gap-route` & cô lập index theo tenant, SDL/wire đa dòng `gap-ngc-computer` & `Chunk::Complete`/WebMCP `Permissions-Policy` `gap-ngc-browser`, quyền SQLite `0o700`/`0o600` nguyên tử và khóa cross-tenant/gRPC/`GatewayAdmission`/`Idempotency-Key`.
- **v1.5.0 (M19):** Computer Use & Browser UI Graph ưu tiên ngữ nghĩa (`ADR-055`, `ADR-056`, `CUA-001`..`CUA-016`): `gap-ngc-browser`, `gap-ngc-computer`, W3C WebMCP, `typeSecret(SecretRef)`, `KillSwitch`, loại trừ `ResponseCache` và `check_cua_branches`.
- **v1.4.1 (M18):** System-1 Decision v2 (`ADR-054`, `RTE-047`..`051`, `RTE-067`): `gemini_decisions` (`gemini-decision-2`, `noul` đầy đủ `[0, 1]`, `score.confidence` theo phân bố, `usage.total_input_tokens`), TypeSafe `Jev 1.16.0 LTSafe` (`jev-1.16.0`), tiêu chí `NOUL` 2 khóa `{"true","false"}` (`NoulWithCriteria`), `score.legend` object/string, HTTPS TLS qua `gap-net` (`tls_ca_secret`, `use_system_ca_bundle`, `pqc_tls_mode`), hạ cấp fail-closed `INV-17`, xóa hiệu chuẩn `CalibrationTable` và kiểm tra `[router]` trong `gap doctor`.

- **v1.4.0 (M17):** Vòng đệm LMAX Disruptor thuần Rust (`SpmcBroadcastRing` **7.610.179,0 ops/s**, `SpscRing` **2.600.810,4 ops/s**), `NonBlockingAuditSequencer` (**748.157,2 ops/s** enqueue / **98.593,5 ops/s** SQLite WAL, **125,0x** gom `fsync`), `OperationCache` + tiền phân tích `ResponseCache` (**8,8 us** p50 / **102.921,4 ops/s**, **35,15x** vs chưa cache), khung nhị phân `"GAPB"` v1 pipelined (**47.147,3 ops/s**, **2,07x** vs NDJSON), `MicroBatchCoalescer` (giảm **93,75%** batch) và `ThreadPerCore` `SO_REUSEPORT` (`23.544,5 ops/s` 4 shard / `53.867,6 ops/s` single-listener, **0** lỗi).
- **v1.3.0 (M16):** 0-3 chế độ động `[transport_modes]`, `embed-ipc`, `lan+pqc://` ghép cặp SAS/QR TOFU, `SnapshotCache` (**3,5x** khởi động ở 16 ops), `ResponseCache` Moka theo quyền Cedar (giảm tải DB **99,2%**, **2,68x** thông lượng), `DistributedStore` 4 trait CAS (**90.534,2 ops/s** dedup 4-replica), `gap {exec, ls, search, schema, decide, hub}` (`22` lệnh con) và **2.516,2 ops/s** chuyển nóng (**0/300** đứt gãy).
- **v1.2.6 (M15):** `embed-minimal`, `EmbeddedGateway` v2 đăng ký nhánh động, `with_a2a_text_agent()`, SDK TS/Python trình duyệt sạch `node:*`.
- **v1.2.5 (M14):** A2A v1.0 (`[branches.a2a]`), nguyên thủy `Query.gap.decide` không sinh token, `EmbeddedGatewayBuilder` fail-closed.
- **v1.2.4 (M13):** `[embeddings]` 5 dialect (`in_process`, `openai_compatible`, `ollama`, `gemini`, `cohere`) + dự phòng BM25 `INV-17`.
- **v1.2.3 (M12):** Chống vét schema (`GQL-063`/`GQL-064`), cây gộp nhị phân hợp lưu (`FLOW-013`), làm mới `DESIGN.md`.
- **v1.2.2 (M11):** Bộ làm giàu schema mặt phẳng điều khiển `[ingest.enricher]` (`ADR-042`).
- **v1.2.1 (M10):** Hậu lượng tử thuần Rust `X25519MLKEM768` + `ML-DSA-65/87`, SurrealDB v4 `path_scoped_v4`, Agent Skill.
- **v1.1 / v1.2a (M8/M9):** Biên nhận (`26.674,5 ops/s`), Vector (`11.043,6 ops/s`), Static Pipelines (`73.744,6 ops/s`), Liên kết Peer (`19.574,6 ops/s`), Columnar (`450,0k ops/s`), Live SSE (`72.373,6 ops/s`).
""",
    }

    return pages
