"""Flagship bilingual landing page renderer (Obsidian Keynote x 2-Tier Cinema x GSAP)."""
from __future__ import annotations

import json

from .nav import PAGES_BY_SLUG, link_to_asset, link_to_mirror, link_to_page
from .render import esc, inline_code

GAP_VERSION = "2.3.0"


def _brand_svg(size: int = 28) -> str:
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 32 32" fill="none" aria-hidden="true">'
        '<polygon points="0,0 24,0 32,8 32,32 0,32" fill="#0a58ca"/>'
        '<path d="M9 11h11v4h-7v6h7v-3h-3v-3h7v10H9V11z" fill="#ffffff"/>'
        "</svg>"
    )


def _play_svg() -> str:
    return (
        '<svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">'
        '<path d="M4 2.5L13.5 8 4 13.5z"/>'
        "</svg>"
    )


def _footer_wordmark_svg() -> str:
    return (
        '<svg class="footer-mark" viewBox="0 0 960 220" role="img" aria-label="GAP">'
        "<title>Graph Agent Protocol</title>"
        "<desc>Monumental chamfered GAP display wordmark</desc>"
        '<g fill="#f4f6fa">'
        '<polygon points="20,20 260,20 300,60 300,200 20,200" fill="#0a58ca"/>'
        '<path d="M84 68h146v36h-94v44h56v-20h-28V96h80v82H84V68z" fill="#ffffff"/>'
        '<path d="M352 200L446 20h66l94 180h-54l-18-38h-110l-18 38h-54zm95-78h66l-33-68-33 68z"/>'
        '<path d="M648 20h180l48 48v38l-48 46H704v48h-56V20zm56 46v42h104l14-14V80l-14-14H704z"/>'
        "</g>"
        "</svg>"
    )


def _copy_en() -> dict:
    return {
        "title": f"Graph Agent Protocol (GAP v{GAP_VERSION}) — One Graph. Every Tool.",
        "desc": (
            f"GAP v{GAP_VERSION} is a zero-unsafe Rust supergraph gateway uniting 18 protocols and 40 AST languages "
            "behind 651 fixed discovery tokens, Cedar default-deny, LMAX rings, and post-quantum TLS 1.3."
        ),
        "nav": [
            ("Docs", "what-is-gap"),
            ("Primers", "primers"),
            ("Tour", "tour"),
            ("Academy", "academy-hub"),
            ("Skill", "agent-skill"),
        ],
        "lang_label": "VI",
        "nav_cta": f"Install v{GAP_VERSION}",
        "h1_l1": "One graph.",
        "h1_l2": "Every tool.",
        "lead": "Zero-unsafe Rust gateway unifying 18 protocols and 40 AST languages behind 651 fixed tokens.",
        "cta_watch": "Watch Keynote Film (0:42)",
        "cta_tour": "Start 15-Min Tour",
        "meta_line": "Apache-2.0 · Linux, macOS (Intel & ARM64), Windows · PQC TLS 1.3 · 43/43 zero-unsafe crates",
        "keynote_heading": "Keynote Film",
        "keynote_sub": "A 42-second commercial showing how 203,421 raw schema tokens collapse into 651 fixed tokens with Apple-calibrated motion and a mastered -17.4 LUFS soundtrack.",
        "film_en": "EN Film (0:42)",
        "film_vi": "VI Film (0:42)",
        "btn_play": "Play",
        "btn_pause": "Pause",
        "btn_mute": "Mute",
        "btn_unmute": "Unmute",
        "btn_fs": "Fullscreen",
        "showcase_title": "Four engineered layers.",
        "showcase_lead": "Switch layers to inspect the precision architecture powering local CLI, embedded IPC, LAN mesh, and WAN HTTP/3 gateways.",
        "tabs": [
            {
                "id": "supergraph",
                "tab": "18 Protocols",
                "title": "One typed supergraph",
                "body": "REST, GraphQL, gRPC, SQL, CLI, Code AST, Vector, Peer, NDC, OLAP, SurrealDB, MCP, A2A v1.0, AG-UI, Browser AXTree, Desktop Computer Use, LSP, Obsidian/LibreOffice UNO, and AI Video mount behind 5 fixed discovery tools.",
                "meta": "651 fixed tokens · 99.68% context reduction",
                "plate": "plate-supergraph.webp",
                "alt": "Space Black anodized titanium optical prism converging eighteen light beams into one cobalt beam",
            },
            {
                "id": "ast-wasm",
                "tab": "40 AST + WASM",
                "title": "Vectorless code intelligence",
                "body": "Built-in Tree-sitter grammars span lang-core (9), lang-extended (17), lang-fp (10 functional languages including pure-Rust Clojure), and 4 structured formats. Custom grammars run in a safe-Rust wasmi sandbox.",
                "meta": "0.031 ms cached WASM · 91.27% fewer code tokens",
                "plate": "plate-ast-wasm.webp",
                "alt": "Two-tier isometric lattice of smoked glass and dark titanium micro-wafers on obsidian",
            },
            {
                "id": "zero-trust",
                "tab": "Zero-Trust Cedar",
                "title": "Deterministic authorization",
                "body": "Every call passes Cedar default-deny before hitting any backend. Hybrid X25519MLKEM768 TLS 1.3 protects transport while Ed25519 and ML-DSA-65 sign verifiable W3C VC v2.0 execution receipts.",
                "meta": "54.9 ns Cedar check · 43/43 forbid(unsafe_code)",
                "plate": "plate-zero-trust.webp",
                "alt": "Matte obsidian titanium security monolith cube with recessed sapphire-cobalt optical ring",
            },
            {
                "id": "local-mesh",
                "tab": "Local-to-LAN Mesh",
                "title": "Zero to three live modes",
                "body": "Run serverless as a CLI, embed in-process over unix://, npipe://, or stdio:// via GAPB v1 binary framing, or toggle HTTP/3 and LAN federation live without restarting the gateway.",
                "meta": "5,013 req/s HTTP/3 · LMAX Disruptor rings",
                "plate": "plate-local-mesh.webp",
                "alt": "Three anodized titanium hexagonal optical nodes linked by emerald and cobalt fiber grooves",
            },
        ],
        "bento_heading": "Engineered numbers.",
        "bento_lead": "Every figure comes from reproducible workspace checks and release benchmarks in bench/results/.",
        "bento": {
            "tokens_k": "651",
            "tokens_t": "Fixed discovery tokens",
            "tokens_s": "Down from 203,421 raw schema tokens when serving 1,000 branches. Your prompt stays constant as tools scale.",
            "cedar_k": "54.9 ns",
            "cedar_t": "Cedar policy check",
            "cedar_s": "Default-deny per resource with deterministic rule evaluation and zero LLM inference on the auth path.",
            "crates_k": "43 / 43",
            "crates_t": "Zero-unsafe Rust crates",
            "crates_s": "Every workspace crate enforces forbid(unsafe_code) across Linux, macOS (Intel & ARM64), and Windows.",
            "ast_k": "40",
            "ast_t": "AST languages + WASM",
            "ast_s": "10 functional languages built in plus wasmi sandbox for custom grammar packs.",
            "lmax_k": "5,013",
            "lmax_t": "req/s HTTP/3 + LMAX",
            "lmax_s": "Lock-free ring buffers and hot-swappable ArcSwap snapshots keep latency flat.",
            "join_k": "0",
            "join_t": "N+1 backend joins",
            "join_s": "Compiler-batched @join execution resolves cross-branch graphs in one round trip.",
            "modes_k": "0–3",
            "modes_t": "Hot-toggle modes + UNO & Video",
            "modes_s": "CLI, IPC (unix/npipe/stdio), HTTP/3, and LAN peer mesh alongside live LibreOffice UNO .oxt, Obsidian vaults, PDF/Office, and 4 cost-capped AI video providers.",
        },
        "router_heading": "Test token savings live.",
        "router_lead": "Pick a workload, adjust branch count, and inspect the exact TOML snippet and context savings with Undo (Ctrl+Z).",
        "router_suite_lbl": "Workload profile",
        "router_scale_lbl": "Connected branches",
        "router_cached_lbl": "Warm snapshot cache + LMAX",
        "router_undo": "Undo Ctrl+Z",
        "router_reset": "Reset",
        "router_copy": "Copy TOML",
        "router_copied": "Copied",
        "router_raw_lbl": "Raw schema tokens",
        "router_gap_lbl": "GAP fixed tokens",
        "router_save_lbl": "Saved per prompt",
        "suites": [
            {"id": "commerce", "name": "Commerce (REST + SQL + gRPC)", "rawPerBranch": 203, "modes": '["cli", "http3"]', "extra": "protocols = [\"openapi\", \"sql\", \"grpc\"]"},
            {"id": "coding", "name": "Code + LSP + Docs (40 AST)", "rawPerBranch": 240, "modes": '["cli", "ipc"]', "extra": "features = [\"code-all-grammars\", \"lsp\", \"docs\"]"},
            {"id": "studio", "name": "Media + UNO + Obsidian", "rawPerBranch": 215, "modes": '["ipc", "http3", "lan"]', "extra": "protocols = [\"docs\", \"media\", \"a2a\"]"},
            {"id": "zero", "name": "Zero-Trust Enterprise Mesh", "rawPerBranch": 265, "modes": '["http3", "lan"]', "extra": "pqc_tls = \"X25519MLKEM768\""},
        ],
        "demo_heading": "Feature walkthrough.",
        "demo_lead": "After the 42-second commercial, watch the narrated 1080p technical demo covering architecture, 40 AST grammars, UNO bridge, AI video providers, and zero-trust execution.",
        "demo_en": "English Demo (1:27 · Kokoro)",
        "demo_vi": "Vietnamese Demo (1:10 · VieNeu)",
        "demo_chapters": [
            ("0:00", 0, "Why 651 tokens"),
            ("0:20", 20, "18 protocols & @join"),
            ("0:38", 38, "40 AST & WASM"),
            ("0:52", 52, "UNO, Video & PQC"),
        ],
        "flow_heading": "Zero ML on the hot path.",
        "flow_steps": [
            ("Discover", "Agent searches 5 fixed tools using calibrated BM25 and vectorless AST maps."),
            ("Plan & Batch", "GAP-QL compiler fuses cross-branch @join directives into one batched execution plan."),
            ("Cedar Guard", "Deterministic default-deny checks every field, tenant, budget, and approval proof."),
            ("Execute & Sign", "ArcSwap snapshot executes over LMAX rings and emits an Ed25519 + ML-DSA-65 receipt."),
        ],
        "faq_heading": "Questions engineers ask.",
        "faqs": [
            ("Does GAP require running a separate server for every local app?", "No. Turn on zero to three transport modes dynamically: serverless CLI (`gap exec`), in-process IPC (`unix://`, `npipe://`, `stdio://`), HTTP/3, or LAN mesh using identical GraphQL syntax."),
            ("How does GAP keep prompts at 651 tokens with 1,000 branches?", "Agents see only five progressive-disclosure meta-tools instead of every raw endpoint schema. They search, describe only the needed slice, and execute batched GraphQL queries."),
            ("Are the 40 AST grammars and WASM sandbox safe to run locally?", "Yes. All 43 workspace crates enforce `#![forbid(unsafe_code)]`, and external grammar packs run inside a metered, deterministic pure-Rust `wasmi` sandbox."),
            ("Where do I download the AI Agent Skill for Claude, Cursor, or Antigravity?", "Open the Agent Skill Hub to grab `gap-protocol.zip` (95-line `SKILL.md` with references, starter TOML, Cedar policy, and validator) compatible with `agentskills.io`."),
        ],
        "cta_heading": "Start your first supergraph.",
        "cta_lead": "Enter a folder name to copy the exact init and health-check command.",
        "cta_placeholder": "my-supergraph",
        "cta_copy": "Copy command",
        "cta_copied": "Copied",
        "footer_cols": [
            ("Learn", [("What is GAP", "what-is-gap"), ("5 Visual Primers", "primers"), ("15-Min Tour", "tour"), ("GAP Academy", "academy-hub")]),
            ("Build", [("Quickstart", "quickstart"), ("Install & Rust SDK", "install-and-rust-sdk"), ("Connectors", "connectors-overview"), ("Zero-Trust Security", "zero-trust")]),
            ("Reference", [("Agent Skill Hub", "agent-skill"), ("GAP Wiki", "wiki-hub"), ("CLI & Ops", "cli-and-ops"), ("Releases & Benchmarks", "releases-and-benchmarks")]),
        ],
        "footer_copy": "Graph Agent Protocol · Apache-2.0 · Built in Rust with zero unsafe crates.",
    }


def _copy_vi() -> dict:
    return {
        "title": f"Graph Agent Protocol (GAP v{GAP_VERSION}) — Một đồ thị. Mọi công cụ.",
        "desc": (
            f"GAP v{GAP_VERSION} là cổng siêu đồ thị Rust không mã unsafe hợp nhất 18 giao thức và 40 ngôn ngữ AST "
            "sau 651 token cố định, phân quyền Cedar, vòng đệm LMAX và TLS 1.3 hậu lượng tử."
        ),
        "nav": [
            ("Tài liệu", "what-is-gap"),
            ("Primers", "primers"),
            ("Tour 15p", "tour"),
            ("Học viện", "academy-hub"),
            ("Skill", "agent-skill"),
        ],
        "lang_label": "EN",
        "nav_cta": f"Cài đặt v{GAP_VERSION}",
        "h1_l1": "Một đồ thị.",
        "h1_l2": "Mọi công cụ.",
        "lead": "Gateway Rust không unsafe hợp nhất 18 giao thức và 40 ngôn ngữ AST trong 651 token cố định.",
        "cta_watch": "Xem Phim Ra Mắt (0:42)",
        "cta_tour": "Mở Tour 15 phút",
        "meta_line": "Apache-2.0 · Linux, macOS (Intel & ARM64), Windows · PQC TLS 1.3 · 43/43 crate không unsafe",
        "keynote_heading": "Phim quảng cáo sản phẩm",
        "keynote_sub": "TVC 42 giây phong cách Apple Keynote mô tả 203.421 token schema nén gọn còn 651 token cố định kèm nhạc nền chuẩn -17,4 LUFS và hiệu ứng không gian.",
        "film_en": "Bản EN (0:42)",
        "film_vi": "Bản VI (0:42)",
        "btn_play": "Phát",
        "btn_pause": "Tạm dừng",
        "btn_mute": "Tắt tiếng",
        "btn_unmute": "Bật tiếng",
        "btn_fs": "Toàn màn hình",
        "showcase_title": "Bốn lớp kỹ thuật lõi.",
        "showcase_lead": "Chuyển đổi từng lớp để xem kiến trúc đằng sau chế độ CLI, IPC nhúng, mesh LAN và cổng HTTP/3.",
        "tabs": [
            {
                "id": "supergraph",
                "tab": "18 Giao thức",
                "title": "Một siêu đồ thị định kiểu",
                "body": "REST, GraphQL, gRPC, SQL, CLI, Code AST, Vector, Peer, NDC, OLAP, SurrealDB, MCP, A2A v1.0, AG-UI, Browser AXTree, Computer Use, LSP, Obsidian/LibreOffice UNO và AI Video gom sau 5 công cụ khám phá cố định.",
                "meta": "651 token cố định · giảm 99,68% ngữ cảnh",
                "plate": "plate-supergraph.webp",
                "alt": "Lăng kính quang học titan đen hội tụ mười tám tia sáng thành một chùm tia xanh cobalt",
            },
            {
                "id": "ast-wasm",
                "tab": "40 AST + WASM",
                "title": "Trí tuệ mã nguồn vectorless",
                "body": "Bộ ngữ pháp Tree-sitter tích hợp gồm lang-core (9), lang-extended (17), lang-fp (10 ngôn ngữ hàm gồm Clojure thuần Rust) và 4 định dạng cấu trúc. Gói mở rộng chạy an toàn trong sandbox wasmi.",
                "meta": "0,031 ms cache WASM · giảm 91,27% token mã",
                "plate": "plate-ast-wasm.webp",
                "alt": "Mạng lưới tinh thể hai tầng bằng kính khói và titan đen trên nền obsidian",
            },
            {
                "id": "zero-trust",
                "tab": "Zero-Trust Cedar",
                "title": "Phân quyền tất định tuyệt đối",
                "body": "Mọi lệnh đi qua chính sách Cedar mặc định từ chối trước khi chạm tới backend. Kết nối được bảo vệ bởi X25519MLKEM768 TLS 1.3 và biên lai W3C VC v2.0 ký bằng Ed25519 + ML-DSA-65.",
                "meta": "54,9 ns kiểm tra Cedar · 43/43 không unsafe",
                "plate": "plate-zero-trust.webp",
                "alt": "Khối lập phương bảo mật bằng titan obsidian với vòng quang học xanh sapphire lõm chính giữa",
            },
            {
                "id": "local-mesh",
                "tab": "Mesh Local–LAN",
                "title": "Bật tắt nóng 0 đến 3 chế độ",
                "body": "Chạy không cần server qua CLI, nhúng trực tiếp qua unix://, npipe://, stdio:// bằng khung nhị phân GAPB v1, hoặc bật HTTP/3 và liên kết LAN tức thì mà không cần khởi động lại.",
                "meta": "5.013 req/s HTTP/3 · vòng đệm LMAX Disruptor",
                "plate": "plate-local-mesh.webp",
                "alt": "Ba nút lục giác titan đen nối bằng sợi quang xanh ngọc lục bảo và xanh băng trên nền obsidian",
            },
        ],
        "bento_heading": "Thông số đo thực tế.",
        "bento_lead": "Mọi con số đều đến từ bài kiểm tra tự động và benchmark phát hành trong thư mục bench/results/.",
        "bento": {
            "tokens_k": "651",
            "tokens_t": "Token khám phá cố định",
            "tokens_s": "Thay vì 203.421 token schema thô khi nối 1.000 nhánh. Câu lệnh giữ nguyên kích thước khi hệ thống mở rộng.",
            "cedar_k": "54,9 ns",
            "cedar_t": "Kiểm tra quyền Cedar",
            "cedar_s": "Cơ chế mặc định từ chối tất định trên từng tài nguyên, không gọi LLM trong luồng bảo mật.",
            "crates_k": "43 / 43",
            "crates_t": "Crate Rust không unsafe",
            "crates_s": "Toàn bộ workspace ép buộc forbid(unsafe_code) trên Linux, macOS (Intel & ARM64) và Windows.",
            "ast_k": "40",
            "ast_t": "Ngôn ngữ AST + WASM",
            "ast_s": "10 ngôn ngữ lập trình hàm tích hợp sẵn cùng sandbox wasmi cho gói ngữ pháp tùy biến.",
            "lmax_k": "5.013",
            "lmax_t": "req/s HTTP/3 + LMAX",
            "lmax_s": "Vòng đệm không khóa và snapshot ArcSwap giữ độ trễ phẳng khi tải cao.",
            "join_k": "0",
            "join_t": "Truy vấn N+1 giữa nhánh",
            "join_s": "Trình biên dịch tự gom chỉ thị @join thành một vòng gọi duy nhất.",
            "modes_k": "0–3",
            "modes_t": "Chế độ nóng + UNO & Video AI",
            "modes_s": "CLI, IPC (unix/npipe/stdio), HTTP/3 và LAN mesh cùng cầu nối LibreOffice UNO .oxt, Obsidian, PDF/Office và 4 nhà cung cấp video AI có trần chi phí.",
        },
        "router_heading": "Thử mức tiết kiệm token.",
        "router_lead": "Chọn cấu hình tác vụ, kéo số nhánh kết nối để xem ngay cấu hình TOML và mức giảm token kèm Hoàn tác (Ctrl+Z).",
        "router_suite_lbl": "Hồ sơ tác vụ",
        "router_scale_lbl": "Số nhánh kết nối",
        "router_cached_lbl": "Snapshot cache ấm + vòng LMAX",
        "router_undo": "Hoàn tác Ctrl+Z",
        "router_reset": "Đặt lại",
        "router_copy": "Chép TOML",
        "router_copied": "Đã chép",
        "router_raw_lbl": "Token schema thô",
        "router_gap_lbl": "Token cố định GAP",
        "router_save_lbl": "Tiết kiệm mỗi lệnh",
        "suites": [
            {"id": "commerce", "name": "Thương mại (REST + SQL + gRPC)", "rawPerBranch": 203, "modes": '["cli", "http3"]', "extra": 'protocols = ["openapi", "sql", "grpc"]'},
            {"id": "coding", "name": "Code + LSP + Docs (40 AST)", "rawPerBranch": 240, "modes": '["cli", "ipc"]', "extra": 'features = ["code-all-grammars", "lsp", "docs"]'},
            {"id": "studio", "name": "Media + UNO + Obsidian", "rawPerBranch": 215, "modes": '["ipc", "http3", "lan"]', "extra": 'protocols = ["docs", "media", "a2a"]'},
            {"id": "zero", "name": "Mesh Doanh nghiệp Zero-Trust", "rawPerBranch": 265, "modes": '["http3", "lan"]', "extra": 'pqc_tls = "X25519MLKEM768"'},
        ],
        "demo_heading": "Video demo từng tính năng.",
        "demo_lead": "Sau phim quảng cáo 42 giây, xem bản thuyết minh kỹ thuật 1080p chi tiết về kiến trúc, 40 ngôn ngữ AST, cầu nối UNO, video AI và cơ chế zero-trust.",
        "demo_en": "Bản Tiếng Anh (1:27 · Kokoro)",
        "demo_vi": "Bản Tiếng Việt (1:10 · VieNeu)",
        "demo_chapters": [
            ("0:00", 0, "Vì sao 651 token"),
            ("0:20", 20, "18 giao thức & @join"),
            ("0:38", 38, "40 AST & WASM"),
            ("0:52", 52, "UNO, Video & PQC"),
        ],
        "flow_heading": "Không ML trên luồng nóng.",
        "flow_steps": [
            ("Khám phá", "Agent tìm trong 5 công cụ cố định bằng BM25 chuẩn hóa và chỉ mục AST không vector."),
            ("Lập kế hoạch", "Trình biên dịch GAP-QL gộp các chỉ thị @join xuyên nhánh vào một kế hoạch duy nhất."),
            ("Chốt Cedar", "Chính sách mặc định từ chối kiểm tra từng trường, tenant, ngân sách và chữ ký duyệt."),
            ("Thực thi & Ký", "Snapshot ArcSwap chạy qua vòng đệm LMAX và phát hành biên lai Ed25519 + ML-DSA-65."),
        ],
        "faq_heading": "Câu hỏi kỹ sư thường gặp.",
        "faqs": [
            ("GAP có bắt mỗi ứng dụng cục bộ phải chạy một server riêng không?", "Không. Bạn có thể bật tắt nóng từ 0 đến 3 chế độ: CLI không server (`gap exec`), IPC trong tiến trình (`unix://`, `npipe://`, `stdio://`), HTTP/3 hoặc mesh LAN cùng một cú pháp GraphQL."),
            ("Làm sao GAP giữ cố định 651 token dù nối 1.000 nhánh?", "Agent chỉ thấy 5 meta-tool khám phá lũy tiến thay vì toàn bộ schema thô. Nó tìm kiếm, mở đúng phần cần dùng rồi gọi truy vấn GraphQL gom lô."),
            ("40 ngữ pháp AST và sandbox WASM có an toàn khi chạy cục bộ?", "Có. Toàn bộ 43 crate Rust đều cấm mã `unsafe` (`#![forbid(unsafe_code)]`), còn gói ngữ pháp ngoài chạy trong sandbox `wasmi` thuần Rust có giới hạn tài nguyên."),
            ("Tải bộ AI Agent Skill cho Antigravity, Claude Code hay Cursor ở đâu?", "Vào mục Agent Skill Hub để tải `gap-protocol.zip` (tệp `SKILL.md` 95 dòng kèm tài liệu tham chiếu, TOML mẫu, policy Cedar và script kiểm chứng) chuẩn `agentskills.io`."),
        ],
        "cta_heading": "Khởi tạo siêu đồ thị đầu tiên.",
        "cta_lead": "Nhập tên thư mục để sao chép ngay lệnh khởi tạo và kiểm tra sức khỏe gateway.",
        "cta_placeholder": "my-supergraph",
        "cta_copy": "Chép lệnh",
        "cta_copied": "Đã chép",
        "footer_cols": [
            ("Học tập", [("GAP là gì?", "what-is-gap"), ("5 Hình động Primer", "primers"), ("Tour 15 phút", "tour"), ("Học viện GAP", "academy-hub")]),
            ("Xây dựng", [("Khởi chạy nhanh", "quickstart"), ("Cài đặt & Rust SDK", "install-and-rust-sdk"), ("Bộ kết nối", "connectors-overview"), ("Bảo mật Zero-Trust", "zero-trust")]),
            ("Tra cứu", [("Agent Skill Hub", "agent-skill"), ("Bách khoa Wiki", "wiki-hub"), ("CLI & Vận hành", "cli-and-ops"), ("Phát hành & Benchmark", "releases-and-benchmarks")]),
        ],
        "footer_copy": "Graph Agent Protocol · Apache-2.0 · Xây dựng bằng Rust không mã unsafe.",
    }


def render_landing_page(lang: str) -> str:
    """Render the full Obsidian Keynote HTML document for `en` or `vi`."""
    c = _copy_en() if lang == "en" else _copy_vi()
    u = lambda slug: link_to_page("home", slug, lang)
    a = lambda rel: link_to_asset("home", lang, rel)
    alt_lang_href = link_to_mirror("home", lang)

    canonical_base = "https://vnknowledge2014.github.io/omni-graph-protocol/"
    canonical_url = canonical_base if lang == "en" else f"{canonical_base}vi/"

    css_href = a("landing.css")
    js_href = a("landing.js")
    gsap_href = a("vendor/gsap.min.js")
    st_href = a("vendor/ScrollTrigger.min.js")
    keynote_en_src = a("media/gap-keynote-en.mp4")
    keynote_vi_src = a("media/gap-keynote-vi.mp4")
    keynote_poster_en = a("images/keynote-poster-en.jpg")
    keynote_poster_vi = a("images/keynote-poster-vi.jpg")
    demo_en_src = a("media/gap-promo-en.mp4")
    demo_vi_src = a("media/gap-promo-vi.mp4")
    demo_poster_en = a("images/promo-poster-en.jpg")
    demo_poster_vi = a("images/promo-poster-vi.jpg")

    active_keynote_src = keynote_en_src if lang == "en" else keynote_vi_src
    active_keynote_poster = keynote_poster_en if lang == "en" else keynote_poster_vi
    active_demo_src = demo_en_src if lang == "en" else demo_vi_src
    active_demo_poster = demo_poster_en if lang == "en" else demo_poster_vi

    tabs_payload = [
        {
            "id": t["id"],
            "tab": t["tab"],
            "title": t["title"],
            "body": t["body"],
            "meta": t["meta"],
            "img": a(f"images/{t['plate']}"),
            "alt": t["alt"],
        }
        for t in c["tabs"]
    ]
    first_tab = tabs_payload[0]

    nav_links_html = "".join(
        f'<a href="{esc(u(slug))}">{esc(label)}</a>' for label, slug in c["nav"]
    )
    tabs_buttons_html = "".join(
        f'<button type="button" class="sc-tab{" is-active" if i == 0 else ""}" role="tab" '
        f'aria-selected="{"true" if i == 0 else "false"}" data-tab-idx="{i}">{esc(t["tab"])}</button>'
        for i, t in enumerate(tabs_payload)
    )
    suite_opts_html = "".join(
        f'<option value="{i}">{esc(s["name"])}</option>' for i, s in enumerate(c["suites"])
    )
    demo_chapters_html = "".join(
        f'<button type="button" class="chap-btn" data-seek="{sec}">'
        f'<span class="chap-time">{esc(ts)}</span><span>{esc(label)}</span></button>'
        for ts, sec, label in c["demo_chapters"]
    )
    flow_html = "".join(
        f'<div class="flow-item reveal-item"><h3 class="flow-h">{esc(t)}</h3><p class="flow-p">{esc(d)}</p></div>'
        for t, d in c["flow_steps"]
    )
    faq_html = "".join(
        f'<details class="faq-item reveal-item" name="gap-faq"{ " open" if i == 0 else "" }>'
        f"<summary>{esc(q)}</summary><p>{inline_code(ans)}</p></details>"
        for i, (q, ans) in enumerate(c["faqs"])
    )
    footer_cols_html = "".join(
        f'<div class="ft-col"><h3>{esc(title)}</h3><ul>'
        + "".join(f'<li><a href="{esc(u(slug))}">{esc(lbl)}</a></li>' for lbl, slug in items)
        + "</ul></div>"
        for title, items in c["footer_cols"]
    )

    data_payload = {
        "lang": lang,
        "tabs": tabs_payload,
        "suites": c["suites"],
        "keynote": {
            "en": {"src": keynote_en_src, "poster": keynote_poster_en},
            "vi": {"src": keynote_vi_src, "poster": keynote_poster_vi},
        },
        "demo": {
            "en": {"src": demo_en_src, "poster": demo_poster_en},
            "vi": {"src": demo_vi_src, "poster": demo_poster_vi},
        },
        "labels": {
            "play": c["btn_play"],
            "pause": c["btn_pause"],
            "mute": c["btn_mute"],
            "unmute": c["btn_unmute"],
            "copy": c["cta_copy"],
            "copied": c["cta_copied"],
            "copyToml": c["router_copy"],
            "copiedToml": c["router_copied"],
            "tokensWord": "token" if lang == "vi" else "tokens",
            "sep": "." if lang == "vi" else ",",
        },
    }
    json_blob = json.dumps(data_payload, ensure_ascii=False).replace("</", "<\\/")

    install_href = u("install-and-rust-sdk")
    tour_href = u("tour")
    home_href = "./"
    design_href = a("DESIGN.md")
    llms_href = a("llms.txt")
    # Resolve repo metadata safely for pages check
    _ = PAGES_BY_SLUG

    b = c["bento"]
    en_alt = canonical_base
    vi_alt = f"{canonical_base}vi/"
    head_html = (
        f'<meta charset="UTF-8">\n'
        f'<meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
        f'<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\' https://fonts.googleapis.com; font-src \'self\' https://fonts.gstatic.com; img-src \'self\' data:; media-src \'self\'; connect-src \'self\'; object-src \'none\'; base-uri \'self\'; form-action \'none\'">\n'
        f'<title>{esc(c["title"])}</title>\n'
        f'<meta name="description" content="{esc(c["desc"])}">\n'
        f'<link rel="canonical" href="{esc(canonical_url)}">\n'
        f'<link rel="alternate" hreflang="en" href="{esc(en_alt)}">\n'
        f'<link rel="alternate" hreflang="vi" href="{esc(vi_alt)}">\n'
        f'<link rel="alternate" hreflang="x-default" href="{esc(en_alt)}">\n'
        f'<meta property="og:type" content="website">\n'
        f'<meta property="og:title" content="{esc(c["title"])}">\n'
        f'<meta property="og:description" content="{esc(c["desc"])}">\n'
        f'<meta property="og:image" content="{canonical_base}images/keynote-poster-{lang}.jpg">\n'
        f'<link rel="preconnect" href="https://fonts.googleapis.com">\n'
        f'<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n'
        f'<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Be+Vietnam+Pro:wght@400;500;600;700;800&display=swap">\n'
        f'<link rel="stylesheet" href="{esc(css_href)}">\n'
        f'<script src="{esc(gsap_href)}" defer></script>\n'
        f'<script src="{esc(st_href)}" defer></script>\n'
        f'<script src="{esc(js_href)}" defer></script>\n'
    )

    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
{head_html}</head>
<body>
  <header class="site-header" id="site-header">
    <div class="wrap header-inner">
      <a class="brand" href="{esc(home_href)}">{_brand_svg(28)}<span>Graph Agent Protocol</span></a>
      <nav class="site-nav" aria-label="Primary">{nav_links_html}</nav>
      <div class="header-actions">
        <a class="lang-switch" href="{esc(alt_lang_href)}" hreflang="{"vi" if lang == "en" else "en"}">{esc(c["lang_label"])}</a>
        <a class="btn-chamfer btn-sm" href="{esc(install_href)}">{esc(c["nav_cta"])}</a>
      </div>
    </div>
  </header>

  <main id="main-content">
    <section class="hero-band" id="hero">
      <canvas id="hero-graph-canvas" aria-hidden="true"></canvas>
      <div class="wrap hero-inner">
        <h1 class="hero-title">{esc(c["h1_l1"])}<br>{esc(c["h1_l2"])}</h1>
        <p class="hero-lead">{esc(c["lead"])}</p>
        <div class="hero-ctas">
          <a class="btn-chamfer" href="#keynote-cinema" id="hero-watch-btn">{_play_svg()}<span>{esc(c["cta_watch"])}</span></a>
          <a class="btn-ghost" href="{esc(tour_href)}">{esc(c["cta_tour"])}</a>
        </div>
        <p class="hero-meta">{esc(c["meta_line"])}</p>

        <div class="cinema-shell" id="keynote-cinema">
          <div class="cinema-frame">
            <video id="gap-keynote-video" src="{esc(active_keynote_src)}" poster="{esc(active_keynote_poster)}" preload="metadata" playsinline width="1920" height="1080"></video>
          </div>
          <div class="cinema-bar">
            <div class="cinema-bar-left">
              <button type="button" class="ctrl-btn ctrl-primary" id="kn-play-btn">{_play_svg()}<span>{esc(c["btn_play"])}</span></button>
              <button type="button" class="ctrl-btn" id="kn-mute-btn">{esc(c["btn_mute"])}</button>
              <button type="button" class="ctrl-btn" id="kn-fs-btn">{esc(c["btn_fs"])}</button>
              <span class="cinema-time" id="kn-time">0:00 / 0:42</span>
            </div>
            <div class="cinema-lang" role="group" aria-label="Commercial film language">
              <button type="button" class="seg-btn{" is-active" if lang == "en" else ""}" data-kn-lang="en">{esc(c["film_en"])}</button>
              <button type="button" class="seg-btn{" is-active" if lang == "vi" else ""}" data-kn-lang="vi">{esc(c["film_vi"])}</button>
            </div>
          </div>
          <div class="cinema-caption">
            <h2 class="sr-only">{esc(c["keynote_heading"])}</h2>
            <p>{esc(c["keynote_sub"])}</p>
          </div>
        </div>
      </div>
    </section>

    <section class="porcelain-band" id="architecture-showcase">
      <div class="wrap">
        <div class="sec-head">
          <h2>{esc(c["showcase_title"])}</h2>
          <p>{esc(c["showcase_lead"])}</p>
        </div>
        <div class="sc-tablist" role="tablist" aria-label="Architecture layers">{tabs_buttons_html}</div>
        <div class="sc-split reveal-item">
          <div class="sc-copy" id="sc-copy-panel">
            <h3 id="showcase-title">{esc(first_tab["title"])}</h3>
            <p class="sc-body" id="showcase-body">{esc(first_tab["body"])}</p>
            <p class="sc-meta" id="showcase-meta">{esc(first_tab["meta"])}</p>
          </div>
          <div class="sc-media">
            <img id="showcase-plate-img" src="{esc(first_tab["img"])}" alt="{esc(first_tab["alt"])}" width="960" height="960" loading="lazy" decoding="async">
          </div>
        </div>
      </div>
    </section>

    <section class="obsidian-band" id="chip-specs">
      <div class="wrap">
        <div class="sec-head">
          <h2>{esc(c["bento_heading"])}</h2>
          <p>{esc(c["bento_lead"])}</p>
        </div>
        <div class="bento-grid">
          <article class="bento-card b-span-7 b-hero-num reveal-item">
            <p class="b-num b-cobalt">{esc(b["tokens_k"])}</p>
            <h3>{esc(b["tokens_t"])}</h3>
            <p>{esc(b["tokens_s"])}</p>
          </article>
          <article class="bento-card b-span-5 reveal-item">
            <p class="b-num">{esc(b["cedar_k"])}</p>
            <h3>{esc(b["cedar_t"])}</h3>
            <p>{esc(b["cedar_s"])}</p>
          </article>
          <article class="bento-card b-span-4 reveal-item">
            <p class="b-num">{esc(b["crates_k"])}</p>
            <h3>{esc(b["crates_t"])}</h3>
            <p>{esc(b["crates_s"])}</p>
          </article>
          <article class="bento-card b-span-4 reveal-item">
            <p class="b-num b-cobalt">{esc(b["ast_k"])}</p>
            <h3>{esc(b["ast_t"])}</h3>
            <p>{esc(b["ast_s"])}</p>
          </article>
          <article class="bento-card b-span-4 reveal-item">
            <p class="b-num b-emerald">{esc(b["lmax_k"])}</p>
            <h3>{esc(b["lmax_t"])}</h3>
            <p>{esc(b["lmax_s"])}</p>
          </article>
          <article class="bento-card b-span-5 reveal-item">
            <p class="b-num">{esc(b["join_k"])}</p>
            <h3>{esc(b["join_t"])}</h3>
            <p>{esc(b["join_s"])}</p>
          </article>
          <article class="bento-card b-span-7 reveal-item">
            <p class="b-num b-cobalt">{esc(b["modes_k"])}</p>
            <h3>{esc(b["modes_t"])}</h3>
            <p>{esc(b["modes_s"])}</p>
          </article>
        </div>
      </div>
    </section>

    <section class="titanium-band" id="live-router">
      <div class="wrap">
        <div class="sec-head">
          <h2>{esc(c["router_heading"])}</h2>
          <p>{esc(c["router_lead"])}</p>
        </div>
        <div class="router-card" data-ui>
          <div class="router-controls">
            <div class="field-group">
              <label for="router-suite">{esc(c["router_suite_lbl"])}</label>
              <select id="router-suite">{suite_opts_html}</select>
            </div>
            <div class="field-group">
              <label for="router-scale">{esc(c["router_scale_lbl"])}: <strong id="router-scale-val">250</strong></label>
              <input id="router-scale" type="range" min="10" max="1000" step="10" value="250">
            </div>
            <label class="toggle-row" for="router-cached">
              <input id="router-cached" type="checkbox" checked>
              <span>{esc(c["router_cached_lbl"])}</span>
            </label>
            <div class="router-btns">
              <button type="button" class="ctrl-btn" id="router-undo">{esc(c["router_undo"])}</button>
              <button type="button" class="ctrl-btn" id="router-reset">{esc(c["router_reset"])}</button>
            </div>
          </div>
          <div class="router-output">
            <div class="stat-trio">
              <div><span class="stat-lbl">{esc(c["router_raw_lbl"])}</span><strong class="stat-val stat-muted" id="router-raw">50,750</strong></div>
              <div><span class="stat-lbl">{esc(c["router_gap_lbl"])}</span><strong class="stat-val stat-cobalt" id="router-gap">651</strong></div>
              <div><span class="stat-lbl">{esc(c["router_save_lbl"])}</span><strong class="stat-val stat-emerald" id="router-save">98.7%</strong></div>
            </div>
            <div class="meter-track" aria-hidden="true">
              <div class="meter-raw"></div>
              <div class="meter-gap" id="router-meter-gap"></div>
            </div>
            <div class="toml-wrap">
              <pre><code id="router-toml"></code></pre>
              <button type="button" class="ctrl-btn toml-copy" id="router-copy-btn">{esc(c["router_copy"])}</button>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="obsidian-band" id="feature-demo">
      <div class="wrap">
        <div class="sec-head">
          <h2>{esc(c["demo_heading"])}</h2>
          <p>{esc(c["demo_lead"])}</p>
        </div>
        <div class="cinema-shell cinema-demo reveal-item">
          <div class="cinema-frame">
            <video id="gap-promo-video" src="{esc(active_demo_src)}" poster="{esc(active_demo_poster)}" preload="metadata" controls playsinline width="1280" height="720"></video>
          </div>
          <div class="demo-toolbar">
            <div class="cinema-lang" role="group" aria-label="Feature walkthrough language">
              <button type="button" class="seg-btn{" is-active" if lang == "en" else ""}" data-demo-lang="en">{esc(c["demo_en"])}</button>
              <button type="button" class="seg-btn{" is-active" if lang == "vi" else ""}" data-demo-lang="vi">{esc(c["demo_vi"])}</button>
            </div>
            <div class="chapter-strip">{demo_chapters_html}</div>
          </div>
        </div>
      </div>
    </section>

    <section class="porcelain-band" id="zero-ml-flow">
      <div class="wrap">
        <div class="sec-head">
          <h2>{esc(c["flow_heading"])}</h2>
        </div>
        <div class="flow-strip">{flow_html}</div>
      </div>
    </section>

    <section class="obsidian-band" id="faq">
      <div class="wrap faq-wrap">
        <div class="sec-head">
          <h2>{esc(c["faq_heading"])}</h2>
        </div>
        <div class="faq-list">{faq_html}</div>
      </div>
    </section>

    <section class="cobalt-band" id="quickstart-cta">
      <div class="wrap cta-inner">
        <div>
          <h2>{esc(c["cta_heading"])}</h2>
          <p>{esc(c["cta_lead"])}</p>
        </div>
        <div class="cta-box" data-ui>
          <label for="cta-proj-name" class="sr-only">Project name</label>
          <input id="cta-proj-name" type="text" value="my-supergraph" placeholder="{esc(c["cta_placeholder"])}" spellcheck="false" autocomplete="off">
          <pre><code id="cta-cmd-preview">gap init my-supergraph &amp;&amp; cd my-supergraph &amp;&amp; gap doctor</code></pre>
          <button type="button" class="btn-dark" id="cta-copy-btn">{esc(c["cta_copy"])}</button>
        </div>
      </div>
    </section>
  </main>

  <footer class="site-footer" id="site-footer">
    <div class="wrap">
      <div class="ft-top">
        <div class="ft-cols">{footer_cols_html}</div>
        <div class="ft-meta">
          <a href="{esc(design_href)}">DESIGN.md</a>
          <a href="{esc(llms_href)}">llms.txt</a>
          <a href="https://github.com/vnknowledge2014/omni-graph-protocol" target="_blank" rel="noopener noreferrer">GitHub</a>
        </div>
      </div>
      <div class="ft-mark-wrap">{_footer_wordmark_svg()}</div>
      <p class="ft-copy">{esc(c["footer_copy"])}</p>
    </div>
  </footer>

  <script id="gap-landing-data" type="application/json">{json_blob}</script>
  <span class="sr-only" id="index-preview-img" aria-hidden="true"></span>
</body>
</html>
"""
