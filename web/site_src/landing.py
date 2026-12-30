"""Flagship bilingual landing page renderer (Taste Skill one-motif x Sky and sand x Bricolage Grotesque)."""
from __future__ import annotations

import json

from .nav import PAGES_BY_SLUG, link_to_asset, link_to_mirror, link_to_page
from .render import esc

GAP_VERSION = "2.3.0"


def _brand_svg() -> str:
    return (
        '<svg width="28" height="28" viewBox="0 0 32 32" fill="none" aria-hidden="true">'
        '<polygon points="0,0 24,0 32,8 32,32 0,32" fill="#8f1d73"/>'
        '<path d="M9 11h11v4h-7v6h7v-3h-3v-3h7v10H9V11z" fill="#ffffff"/>'
        "</svg>"
    )


def _footer_big_mark_svg(lang: str) -> str:
    title = "Graph Agent Protocol block mark" if lang == "en" else "Biểu trưng khối Graph Agent Protocol"
    desc = (
        "Monumental chamfered geometric G A P block construction closing the page."
        if lang == "en"
        else "Cấu trúc hình học vát cạnh G A P ở cuối trang."
    )
    return (
        f'<svg viewBox="0 0 1200 220" role="img" aria-labelledby="gap-mark-title gap-mark-desc">'
        f'<title id="gap-mark-title">{esc(title)}</title>'
        f'<desc id="gap-mark-desc">{esc(desc)}</desc>'
        '<polygon points="0,24 348,24 388,64 388,220 0,220" fill="#cbe4f2"/>'
        '<path d="M84,78 H292 V114 H136 V166 H254 V142 H200 V116 H292 V194 H84 Z" fill="#0a0a0a"/>'
        '<polygon points="404,0 756,0 796,40 796,220 404,220" fill="#f1e3b5"/>'
        '<path d="M494,194 L568,48 H632 L706,194 H654 L640,164 H560 L546,194 Z M575,130 H625 L600,76 Z" fill="#0a0a0a"/>'
        '<polygon points="812,44 1160,44 1200,84 1200,220 812,220" fill="#8f1d73"/>'
        '<path d="M902,88 H1084 V156 H950 V194 H902 Z M950,122 V126 H1036 V122 Z" fill="#ffffff"/>'
        "</svg>"
    )


def _copy(lang: str) -> dict:
    if lang == "vi":
        return {
            "title": f"GAP v{GAP_VERSION} — Đồ thị Hợp nhất 18 Giao thức & 40 Ngôn ngữ AST",
            "desc": (
                f"Graph Agent Protocol (GAP v{GAP_VERSION}): gateway Rust không unsafe hợp nhất 18 giao thức "
                "(MCP, A2A, AG-UI, SQL, gRPC, LSP, Obsidian/LibreOffice UNO, Video AI) và 40 ngôn ngữ AST "
                "cố định ở 651 token."
            ),
            "skip": "Chuyển tới nội dung chính",
            "nav": [
                ("docs", "what-is-gap", "Tài liệu"),
                ("primers", "primers", "Primers"),
                ("tour", "tour", "Tour 15p"),
                ("academy", "academy-hub", "Học viện"),
                ("skill", "agent-skill", "Agent Skill"),
            ],
            "other_lang": "EN",
            "install_btn": f"Cài đặt v{GAP_VERSION}",
            "hero_h1": "Một đồ thị.<br>Mọi công cụ.",
            "hero_sub": "Gateway Rust hợp nhất 18 giao thức và 40 ngôn ngữ AST trong 651 token cố định.",
            "folders": [
                ("651 Token", "#showcase", "18 giao thức sau 5 tool cố định"),
                ("Luồng 4 bước", "#how-it-works", "Cedar 54.9 ns, gom @join, ký VC"),
                ("Số đo thật", "#stats", "43/43 crate Rust không unsafe"),
                ("Bộ định tuyến", "#features", "Thử ngay mức tiết kiệm token"),
                ("Bắt đầu", "#cta", "Cài CLI hoặc tải gói Skill chuẩn agentskills.io"),
            ],
            "cta_primary": "Xem 5 Visual Primers",
            "cta_secondary": "Mở Tour 15 phút",
            "hero_proof": "Apache-2.0 · Linux, macOS (Intel & ARM64), Windows · PQC TLS 1.3",
            "showcase_items": [
                {
                    "tab": "Mesh 651 token",
                    "img": "images/plate-supergraph.webp",
                    "alt": "Khối lăng kính định tuyến vát cạnh hội tụ 18 ống kính trên nền xanh trời",
                    "title": "651 token cố định",
                    "desc": "Thay vì nhồi 203.421 token schema, agent gọi 5 meta-tool và chỉ nạp đúng kiểu dữ liệu cần dùng.",
                    "spec": "Giảm 99,7% schema ở N = 1.000 công cụ",
                },
                {
                    "tab": "40 AST & WASM",
                    "img": "images/plate-ast-wasm.webp",
                    "alt": "Cấu trúc tinh thể cú pháp đặt cạnh buồng cát tính toán thuần vát cạnh màu cát và vàng hổ phách",
                    "title": "40 ngôn ngữ tích hợp",
                    "desc": "Bật sẵn 9 lang-core, 17 lang-extended, 10 ngôn ngữ hàm lang-fp và 4 định dạng cấu trúc trên gap CLI.",
                    "spec": "Tiết kiệm 91,27% token vectorless + sandbox wasmi",
                },
                {
                    "tab": "UNO & Video AI",
                    "img": "images/plate-local-mesh.webp",
                    "alt": "Ba khối nút nhôm cục bộ nối bằng cáp vàng hổ phách và cuộn phim 35mm trên nền cát",
                    "title": "Tài liệu sống & phim AI",
                    "desc": "Điều khiển LibreOffice UNO trực tiếp qua .oxt và gọi ComfyUI, Veo, Kling, OmniStudio qua ArtifactRef.",
                    "spec": "UNO p50 0,202 ms · Giảm 99,99% byte video",
                },
                {
                    "tab": "Cedar & PQC",
                    "img": "images/plate-zero-trust.webp",
                    "alt": "Xi lanh khóa đá obsidian vát cạnh với chốt màu tím mận và đĩa gốm hiệu chuẩn",
                    "title": "Phân quyền không ML",
                    "desc": "Mọi lệnh đọc/ghi đều qua Cedar default-deny, chặn SSRF egress và ký biên nhận lai Ed25519 + ML-DSA-65.",
                    "spec": "Cedar 54,9 ns/res · 43/43 forbid(unsafe_code)",
                },
            ],
            "showcase_btn1": "Mở Tour 15 phút",
            "showcase_btn2": "Đọc toàn bộ Tài liệu",
            "flow_heading": "Một yêu cầu, bốn chặng",
            "flow_steps": [
                ("Chặng đầu", "Khám phá 3 ngăn", "tools/list -> 651 tok", "gap_search lọc theo quyền Cedar", "Trước tiên nó tìm đúng kiểu."),
                ("Chặng hai", "Kiểm quyền Cedar", "Permit (54.9 ns, 0-ML)", "Chặn mặc định, tách tenant chặt", "Rồi chốt quyền tất định."),
                ("Chặng ba", "Gom lô @join", "50 ids -> 1 lệnh gọi", "Xóa hẳn vòng lặp N+1 chậm", "Tiếp theo gom batch một lượt."),
                ("Chặng bốn", "Biên nhận hậu lượng tử", "Ed25519 + ML-DSA-65", "W3C VC v2.0 lưu chuỗi băm BLAKE3", "Cuối cùng ký biên nhận chuẩn."),
            ],
            "stats_heading": "Số đo bản release",
            "stats": [
                ("651", "token schema cố định dù kết nối 10 hay 1.000 công cụ (Direct-MCP tốn 203.421 token)."),
                ("40", "ngôn ngữ AST tích hợp sẵn gồm 10 ngôn ngữ hàm lang-fp và gói mẫu WASM wasmi."),
                ("43/43", "crate Rust bật nghiêm ngặt #![forbid(unsafe_code)] cùng 0 vi phạm egress."),
            ],
            "features_heading": "Định tuyến trực tiếp",
            "features_lead": "Thử thay đổi quy mô công cụ, chọn preset thực tế, hoàn tác bằng Ctrl+Z và xem ngay cấu hình gap.toml.",
            "router_title": "Bộ mô phỏng Supergraph & Token",
            "undo": "Hoàn tác",
            "reset": "Đặt lại",
            "presets": [
                ("rust_fp", "Rust + 10 FP AST"),
                ("uno_live", "LibreOffice UNO"),
                ("video_ai", "ComfyUI Video AI"),
                ("omni_mcp", "omni-rust MCP"),
            ],
            "lbl_workload": "Kịch bản tải",
            "workloads": [
                ("cross_branch_join", "Join liên nhánh (4 vs 2 lượt)"),
                ("discovery_scaling", "Chỉ schema tools/list"),
                ("api_lookup", "Tra cứu đơn (N nhỏ)"),
            ],
            "lbl_scale": "Quy mô công cụ (N)",
            "lbl_cache": "Bật Prompt Cache 0,10x",
            "m_gap": "GAP Supergraph",
            "m_direct": "Direct-MCP",
            "m_gain": "Chênh lệch",
            "index_items": [
                ("18 giao thức hợp nhất", "REST, GraphQL, gRPC, SQL, CLI, Code, Vector, Peer, NDC, OLAP, Surreal, MCP, A2A, Browser, Computer, LSP, Docs, Media.", "images/plate-supergraph.webp", "Lăng kính định tuyến 18 giao thức", "16 NGC adapter + MCP + A2A sau một cổng GraphQL định kiểu chặt chẽ."),
                ("40 AST & sandbox WASM", "9 lang-core, 17 lang-extended, 10 lang-fp (Haskell, OCaml, F#, Elm, Elixir, Erlang, Gleam, Scala, Clojure, Nix) và 4 cấu trúc.", "images/plate-ast-wasm.webp", "Tinh thể AST và buồng sandbox WASM", "Gói mẫu starlark.wasm và scheme.wasm không WASI, ghim SHA-256."),
                ("Cedar & hậu lượng tử", "TLS 1.3 lai X25519MLKEM768, chữ ký ML-DSA-65, lọc Aho-Corasick không khóa và lá chắn Bloom âm tính.", "images/plate-zero-trust.webp", "Khối khóa obsidian Cedar và PQC", "Không dùng aws-lc-rs, không webpki-roots, không ML trên luồng thực thi."),
                ("0–3 chế độ cục bộ / LAN", "Chạy nội tiến trình embed-ipc, hub Unix/stdio/SSH, mạng LAN ngoại tuyến lan+pqc:// hoặc HTTP/3 QUIC.", "images/plate-local-mesh.webp", "Cụm node nhôm cục bộ và cuộn phim", "Ghép cặp SAS/QR RFC 10073 TOFU, tự động gom lô với vòng đệm LMAX."),
            ],
            "film_title": "Xem tổng quan 70 giây",
            "film_desc": "Video thuyết minh tiếng Việt (VieNeu-TTS v3 Turbo Hải Đăng) giới thiệu kiến trúc GAP, cầu nối LibreOffice UNO và 4 provider Video AI.",
            "film_play": "Phát video",
            "film_unmute": "Bật tiếng",
            "film_src": "media/gap-promo-vi.mp4",
            "film_poster": "images/promo-poster-vi.jpg",
            "faq_heading": "Câu hỏi thường gặp",
            "faq_sub": "Những điểm kỹ sư hay hỏi nhất trước khi gắn GAP vào hệ thống.",
            "faqs": [
                ("GAP có thay thế MCP hay A2A không?", "Không. GAP bọc cả MCP, A2A, REST, gRPC, SQL, LSP, Docs và Media sau một đồ thị kiểu mạnh duy nhất để agent không bị phình context."),
                ("Khi nào Direct-MCP vẫn ít token hơn GAP?", "Với tác vụ phẳng rất nhỏ có Prompt Cache (N = 10 hoặc N = 50), gọi thẳng Direct-MCP vẫn gọn hơn. GAP vượt trội rõ rệt khi join liên nhánh hoặc catalog lớn."),
                ("40 ngôn ngữ AST có làm nặng thư viện nhúng không?", "Không. Chỉ gap-cli bật mặc định code-all-grammars (lang-extended + lang-fp + wasm-grammars). Profile nhúng embed-minimal và embed-ipc của gap-server vẫn giữ cực gọn."),
                ("Có bắt buộc chạy model System-1 hay GPU không?", "Không. Mọi luật phân quyền Cedar, định tuyến cơ sở (INV-17) và truy xuất vectorless đều chạy 0-ML bằng Rust thuần trên CPU."),
                ("GAP chạy được trên macOS Intel và Apple Silicon không?", "Có. Pipeline release xuất bản binary tái lập cho cả x86_64-apple-darwin, aarch64-apple-darwin, Universal macOS, Linux x86_64/ARM64 và Windows MSVC."),
                ("Cài đặt và cập nhật cho AI coding assistant ra sao?", "Chỉ cần tải gói gap-protocol.zip (chuẩn agentskills.io, 9 tệp) từ trang Agent Skill và đặt vào thư mục skills của Claude, Cursor, Antigravity, Codex hoặc Pi."),
                ("Kiểm chứng chữ ký release bằng cách nào?", "Mỗi bản phát hành v*.*.* đi kèm SBOM CycloneDX, SHA256SUMS.txt, gói chữ ký Sigstore Cosign keyless và chứng thực SLSA v1.0."),
            ],
            "cta_title": "Khởi tạo đồ thị đầu tiên",
            "cta_desc": "Đặt tên dự án để lấy ngay lệnh cài gap CLI hoặc gói Agent Skill tương thích chuẩn agentskills.io.",
            "cta_dialog_title": "Tạo cấu hình khởi đầu",
            "cta_label_name": "Tên thư mục dự án",
            "cta_mode_cli": "gap CLI",
            "cta_mode_skill": "Agent Skill",
            "cta_copy": "Sao chép lệnh",
            "footer_cols": [
                ("Bắt đầu", [("what-is-gap", "GAP là gì?"), ("primers", "5 Visual Primers"), ("tour", "Tour 15 phút"), ("quickstart", "Quickstart 10 phút")]),
                ("Học & Thực hành", [("learn-graphql-and-gap", "Nhập môn GraphQL"), ("academy-hub", "Học viện 16 bài"), ("playground", "Phòng Lab"), ("install-and-rust-sdk", "Rust & TS SDK")]),
                ("Kiến trúc", [("architecture", "3 Mặt phẳng"), ("connectors-overview", "18 Giao thức NGC"), ("security-model", "Cedar & PQC"), ("wiki-hub", "Bách khoa Wiki")]),
                ("Vận hành", [("releases-and-benchmarks", "Phát hành & Benchmark"), ("agent-skill", "Tải Agent Skill"), ("cli-and-ops", "CLI & Runbooks"), ("invariants-and-glossary", "20 Bất biến & Từ điển")]),
            ],
            "footer_contact_title": "Kho mã & chuẩn",
            "footer_copy": "Bản quyền 2026 Nguyễn Duy Đức · Infinite Agent Labs · Apache-2.0",
            "footer_btn": "Mở Tài liệu Đầy đủ",
        }

    return {
        "title": f"GAP v{GAP_VERSION} — Typed Supergraph for 18 Protocols & 40 AST Languages",
        "desc": (
            f"Graph Agent Protocol (GAP v{GAP_VERSION}): zero-unsafe Rust gateway unifying 18 protocols "
            "(MCP, A2A, AG-UI, SQL, gRPC, LSP, Obsidian/LibreOffice UNO, AI Video) and 40 AST languages "
            "at 651 fixed tokens."
        ),
        "skip": "Skip to main content",
        "nav": [
            ("docs", "what-is-gap", "Docs"),
            ("primers", "primers", "Primers"),
            ("tour", "tour", "Tour"),
            ("academy", "academy-hub", "Academy"),
            ("skill", "agent-skill", "Skill"),
        ],
        "other_lang": "VI",
        "install_btn": f"Install v{GAP_VERSION}",
        "hero_h1": "One graph.<br>Every tool.",
        "hero_sub": "Zero-unsafe Rust gateway unifying 18 protocols and 40 AST languages at 651 fixed tokens.",
        "folders": [
            ("651 Tokens", "#showcase", "18 protocols behind 5 fixed tools"),
            ("4-Stage Flow", "#how-it-works", "Cedar 54.9 ns, @join, VC receipt"),
            ("Benchmarks", "#stats", "43/43 zero-unsafe Rust crates"),
            ("Live Router", "#features", "Test token savings live with Undo"),
            ("Start Here", "#cta", "Install CLI or grab the agentskills.io bundle"),
        ],
        "cta_primary": "See 5 Visual Primers",
        "cta_secondary": "Start 15-Min Tour",
        "hero_proof": "Apache-2.0 · Linux, macOS (Intel & ARM64), Windows · PQC TLS 1.3",
        "showcase_items": [
            {
                "tab": "651-Token Mesh",
                "img": "images/plate-supergraph.webp",
                "alt": "Chamfered matte-black routing prism converging 18 glass conduits on pale sky-blue drafting surface",
                "title": "651 fixed tokens",
                "desc": "Instead of dumping 203,421 schema tokens, agents call 5 meta-tools and load only requested types.",
                "spec": "99.7% smaller schema at N = 1,000 tools",
            },
            {
                "tab": "40 AST & WASM",
                "img": "images/plate-ast-wasm.webp",
                "alt": "Chamfered syntax lattice structure beside a sealed warm-sand and amber pure-compute chamber",
                "title": "40 built-in languages",
                "desc": "Ships 9 lang-core, 17 lang-extended, 10 functional lang-fp, and 4 structured parsers in gap CLI.",
                "spec": "91.27% vectorless token cut + wasmi sandbox",
            },
            {
                "tab": "UNO & AI Video",
                "img": "images/plate-local-mesh.webp",
                "alt": "Three chamfered aluminum node blocks linked by amber cable and 35mm cinema film on sand mat",
                "title": "Live docs and film",
                "desc": "Drive LibreOffice UNO via .oxt and route ComfyUI, Veo, Kling, and OmniStudio through ArtifactRef.",
                "spec": "UNO p50 0.202 ms · 99.99% fewer video bytes",
            },
            {
                "tab": "Cedar & PQC",
                "img": "images/plate-zero-trust.webp",
                "alt": "Chamfered matte-obsidian vault cylinder with plum-magenta locking pin on sky-blue studio table",
                "title": "Zero-ML governance",
                "desc": "Every call passes default-deny Cedar rules, SSRF egress guards, and hybrid Ed25519 + ML-DSA-65 receipts.",
                "spec": "Cedar 54.9 ns/res · 43/43 forbid(unsafe_code)",
            },
        ],
        "showcase_btn1": "Start 15-Min Tour",
        "showcase_btn2": "Read Full Docs",
        "flow_heading": "One request, four fields",
        "flow_steps": [
            ("Step one", "3-drawer search", "tools/list -> 651 tok", "gap_search filtered by Cedar", "First it finds the exact type."),
            ("Step two", "Cedar decision", "Permit (54.9 ns, 0-ML)", "Default-deny, tenant isolated", "Then deterministic rules gate it."),
            ("Step three", "Batched @join", "50 ids -> 1 lookup", "No sequential N+1 waterfalls", "Next keys batch in one trip."),
            ("Step four", "PQ receipt", "Ed25519 + ML-DSA-65", "W3C VC v2.0 + BLAKE3 chain", "Last it signs verifiable proof."),
        ],
        "stats_heading": "Measured in release",
        "stats": [
            ("651", "schema tokens fixed whether mounting 10 or 1,000 tools (vs 203,421 in Direct-MCP)."),
            ("40", "built-in AST languages including 10 functional lang-fp grammars plus wasmi WASM packs."),
            ("43/43", "Rust workspace crates enforcing #![forbid(unsafe_code)] with 0 egress violations."),
        ],
        "features_heading": "Route live",
        "features_lead": "Adjust catalog scale, swap real protocol presets, undo with Ctrl+Z, and copy working gap.toml blocks.",
        "router_title": "Supergraph Token & Config Simulator",
        "undo": "Undo",
        "reset": "Reset",
        "presets": [
            ("rust_fp", "Rust + 10 FP AST"),
            ("uno_live", "LibreOffice UNO"),
            ("video_ai", "ComfyUI Video AI"),
            ("omni_mcp", "omni-rust MCP"),
        ],
        "lbl_workload": "Workload",
        "workloads": [
            ("cross_branch_join", "Cross-branch join (4 vs 2 turns)"),
            ("discovery_scaling", "Schema-only tools/list tax"),
            ("api_lookup", "Single lookup (small-N tradeoff)"),
        ],
        "lbl_scale": "Tool Catalog Scale (N)",
        "lbl_cache": "Enable 0.10x Prompt Cache",
        "m_gap": "GAP Supergraph",
        "m_direct": "Direct-MCP",
        "m_gain": "Difference",
        "index_items": [
            ("18 unified protocols", "REST, GraphQL, gRPC, SQL, CLI, Code, Vector, Peer, NDC, OLAP, Surreal, MCP, A2A, Browser, Computer, LSP, Docs, Media.", "images/plate-supergraph.webp", "Chamfered prism converging 18 glass conduits", "16 NGC adapters + MCP + A2A behind one typed GraphQL gateway."),
            ("40 AST & WASM sandbox", "9 lang-core, 17 lang-extended, 10 lang-fp (Haskell, OCaml, F#, Elm, Elixir, Erlang, Gleam, Scala, Clojure, Nix) and 4 structured.", "images/plate-ast-wasm.webp", "Crystalline AST lattice beside amber sandbox chamber", "Ships reproducible starlark.wasm and scheme.wasm with zero WASI imports."),
            ("Cedar & post-quantum", "Hybrid X25519MLKEM768 TLS 1.3, ML-DSA-65 receipts, lock-free Aho-Corasick redactor, and negative-only Bloom shields.", "images/plate-zero-trust.webp", "Obsidian vault mechanism and geometric steel seals", "Zero aws-lc-rs, zero webpki-roots, zero ML on the execution hot path."),
            ("0–3 local / LAN modes", "Run in-process embed-ipc, local Unix/stdio/SSH hub, offline lan+pqc:// mesh, or HTTP/3 QUIC.", "images/plate-local-mesh.webp", "Local aluminum node blocks and 35mm film strip", "RFC 10073 SAS/QR TOFU pairing backed by safe-Rust LMAX Disruptor rings."),
        ],
        "film_title": "Watch 87s overview",
        "film_desc": "Human-fluent launch walkthrough (Kokoro-82M af_heart) covering GAP architecture, live LibreOffice UNO, and 4 AI video providers.",
        "film_play": "Play film",
        "film_unmute": "Unmute",
        "film_src": "media/gap-promo-en.mp4",
        "film_poster": "images/promo-poster-en.jpg",
        "faq_heading": "Common questions",
        "faq_sub": "Straight answers engineers ask before adopting GAP.",
        "faqs": [
            ("Does GAP replace MCP or A2A?", "No. GAP unifies MCP, A2A, REST, gRPC, SQL, LSP, Docs, and Media behind one typed graph so agents avoid schema bloat."),
            ("When is Direct-MCP cheaper than GAP?", "On tiny flat workloads with prompt caching (N = 10 or N = 50), Direct-MCP uses fewer tokens. GAP pulls far ahead on joins and large catalogs."),
            ("Do 40 AST languages bloat embedded builds?", "No. Only gap-cli enables code-all-grammars by default. gap-server embed-minimal and embed-ipc profiles stay lean."),
            ("Are System-1 models or GPUs required?", "No. Cedar authorization, baseline routing (INV-17), and vectorless retrieval run zero-ML in pure Rust on CPU."),
            ("Does GAP ship for both Intel and Apple Silicon Macs?", "Yes. Release pipelines publish reproducible binaries for x86_64-apple-darwin, aarch64-apple-darwin, Universal macOS, Linux x86_64/ARM64, and Windows MSVC."),
            ("How do I teach my AI coding assistant GAP?", "Download gap-protocol.zip (agentskills.io standard, 9 files) from the Agent Skill page and drop it into Claude, Cursor, Antigravity, Codex, or Pi."),
            ("How are release binaries verified?", "Every v*.*.* tag ships CycloneDX SBOM, SHA256SUMS.txt, keyless Sigstore Cosign bundles, and SLSA v1.0 build provenance."),
        ],
        "cta_title": "Mount your first graph",
        "cta_desc": "Name a project to generate the exact gap CLI or agentskills.io install command.",
        "cta_dialog_title": "Name your workspace",
        "cta_label_name": "Project folder name",
        "cta_mode_cli": "gap CLI",
        "cta_mode_skill": "Agent Skill",
        "cta_copy": "Copy command",
        "footer_cols": [
            ("Start", [("what-is-gap", "What is GAP?"), ("primers", "5 Visual Primers"), ("tour", "15-Min Tour"), ("quickstart", "Quickstart")]),
            ("Learn", [("learn-graphql-and-gap", "GraphQL Basics"), ("academy-hub", "16-Lesson Academy"), ("playground", "Interactive Lab"), ("install-and-rust-sdk", "Rust & TS SDK")]),
            ("Architecture", [("architecture", "Three Planes"), ("connectors-overview", "18 NGC Protocols"), ("security-model", "Cedar & PQC"), ("wiki-hub", "Deep-Wiki")]),
            ("Reference", [("releases-and-benchmarks", "Releases & Benchmarks"), ("agent-skill", "Agent Skill Pack"), ("cli-and-ops", "CLI & Runbooks"), ("invariants-and-glossary", "Invariants & Glossary")]),
        ],
        "footer_contact_title": "Source & Standards",
        "footer_copy": "Copyright 2026 Duy Duc Nguyen · Infinite Agent Labs · Apache-2.0",
        "footer_btn": "Open Full Docs",
    }


def render_landing_page(lang: str) -> str:
    """Render flagship `web/index.html` or `web/vi/index.html`."""
    c = _copy(lang)
    u = lambda target: link_to_page("home", target, lang)
    a = lambda asset: link_to_asset("home", lang, asset)
    mirror = link_to_mirror("home", lang)
    en_alt = "https://vnknowledge2014.github.io/GraphProtocol/index.html"
    vi_alt = "https://vnknowledge2014.github.io/GraphProtocol/vi/index.html"
    canon = en_alt if lang == "en" else vi_alt
    favicon_uri = (
        "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
        "%3Cpolygon points='0,0 24,0 32,8 32,32 0,32' fill='%238f1d73'/%3E"
        "%3Cpath d='M9 11h11v4h-7v6h7v-3h-3v-3h7v10H9V11z' fill='%23ffffff'/%3E%3C/svg%3E"
    )

    nav_items = "".join(
        f'<li><a href="{esc(u(slug))}">{esc(label)}</a></li>'
        for _id, slug, label in c["nav"]
    )

    folder_html = []
    for i, (tab, href, desc) in enumerate(c["folders"], start=1):
        if i < 5:
            folder_html.append(
                f'<a class="folder-band folder-{i}" href="{esc(href)}" data-reveal style="--delay:{i * 50}ms">'
                f'<span class="folder-tab">{esc(tab)}</span>'
                f'<div class="folder-summary"><span>{esc(desc)}</span><span class="folder-meta">{esc(tab)}</span></div>'
                "</a>"
            )
        else:
            folder_html.append(
                f'<div class="folder-band folder-5" data-reveal style="--delay:{i * 50}ms">'
                f'<span class="folder-tab">{esc(tab)}</span>'
                f'<div class="folder-front-row">'
                f'<div class="folder-actions">'
                f'<a class="btn-motif" href="{esc(u("primers"))}">{esc(c["cta_primary"])}</a>'
                f'<a class="btn-ink" href="{esc(u("tour"))}">{esc(c["cta_secondary"])}</a>'
                f"</div>"
                f'<p class="folder-proof">{esc(c["hero_proof"])}</p>'
                f"</div></div>"
            )

    sc_items_json = json.dumps(
        [
            {
                "img": a(item["img"]),
                "alt": item["alt"],
                "title": item["title"],
                "desc": item["desc"],
                "spec": item["spec"],
            }
            for item in c["showcase_items"]
        ],
        ensure_ascii=False,
    )
    sc0 = c["showcase_items"][0]
    sc_tabs_html = "".join(
        f'<button type="button" role="tab" class="showcase-tab" data-showcase-tab="{idx}" '
        f'aria-selected="{"true" if idx == 0 else "false"}">{esc(item["tab"])}</button>'
        for idx, item in enumerate(c["showcase_items"])
    )

    flow_cards = []
    for idx, (stage, title, code, foot, clause) in enumerate(c["flow_steps"], start=1):
        head_html = (
            f'<h2 class="flow-head">{esc(c["flow_heading"])}</h2>'
            if idx == 1
            else '<div class="flow-head-spacer" aria-hidden="true"></div>'
        )
        flow_cards.append(
            f'<article class="flow-field flow-field--{idx}" data-reveal style="--delay:{idx * 60}ms">'
            f"{head_html}"
            f'<div class="req-card" data-ui>'
            f'<p class="req-stage">{esc(stage)}</p>'
            f'<p class="req-title">{esc(title)}</p>'
            f'<code class="req-code">{esc(code)}</code>'
            f'<p class="req-foot">{esc(foot)}</p>'
            f"</div>"
            f'<p class="flow-clause">{esc(clause)}</p>'
            f"</article>"
        )
    flow_html = "".join(flow_cards)

    preset_html = "".join(
        f'<button type="button" class="preset-btn" data-preset="{esc(k)}" aria-pressed="{"true" if i == 0 else "false"}">{esc(lbl)}</button>'
        for i, (k, lbl) in enumerate(c["presets"])
    )
    workload_opts = "".join(
        f'<option value="{esc(k)}">{esc(lbl)}</option>'
        for k, lbl in c["workloads"]
    )

    index_html = "".join(
        f'<button type="button" class="index-row" data-idx="{i}" '
        f'data-preview-img="{esc(a(img))}" data-preview-alt="{esc(alt)}" data-preview-cap="{esc(cap)}" '
        f'aria-pressed="{"true" if i == 1 else "false"}" data-reveal style="--delay:{i * 45}ms">'
        f'<span class="index-row-title">{esc(title)}</span>'
        f'<span class="index-row-desc">{esc(desc)}</span>'
        f"</button>"
        for i, (title, desc, img, alt, cap) in enumerate(c["index_items"])
    )
    gallery_html = "".join(
        f'<button type="button" class="plate-gal-btn" data-gal-idx="{i}" '
        f'aria-label="{esc(title)}" aria-pressed="{"true" if i == 1 else "false"}">'
        f'<img src="{esc(a(img))}" alt="{esc(alt)}" width="960" height="960" loading="lazy">'
        f"</button>"
        for i, (title, _desc, img, alt, _cap) in enumerate(c["index_items"])
    )
    idx0 = c["index_items"][1]

    faq_html = "".join(
        f'<details class="faq-item" name="gap-faq"{" open" if i == 0 else ""} data-reveal style="--delay:{i * 35}ms">'
        f'<summary><span>{esc(q)}</span><span class="faq-plus" aria-hidden="true"></span></summary>'
        f'<p class="faq-answer">{esc(ans)}</p>'
        f"</details>"
        for i, (q, ans) in enumerate(c["faqs"])
    )

    footer_cols_html = "".join(
        '<div>'
        f'<p class="footer-col-title">{esc(head)}</p>'
        '<ul class="footer-links">'
        + "".join(
            f'<li><a href="{esc(u(slug))}">{esc(label)}</a></li>'
            for slug, label in items
            if slug in PAGES_BY_SLUG
        )
        + "</ul></div>"
        for head, items in c["footer_cols"]
    )

    return f"""<!DOCTYPE html>
<html lang="{esc(lang)}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; media-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none'">
  <script>document.documentElement.classList.add("has-js");</script>
  <title>{esc(c['title'])}</title>
  <meta name="description" content="{esc(c['desc'])}">
  <meta property="og:type" content="website">
  <meta property="og:title" content="{esc(c['title'])}">
  <meta property="og:description" content="{esc(c['desc'])}">
  <meta property="og:url" content="{esc(canon)}">
  <link rel="canonical" href="{esc(canon)}">
  <link rel="alternate" hreflang="en" href="{esc(en_alt)}">
  <link rel="alternate" hreflang="vi" href="{esc(vi_alt)}">
  <link rel="icon" type="image/svg+xml" href="{esc(favicon_uri)}">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@400;500;600&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="{esc(a('landing.css'))}">
</head>
<body data-slug="home" data-lang="{esc(lang)}">
  <a class="skip-link" href="#main">{esc(c['skip'])}</a>
  <div id="live-status" class="sr-only" aria-live="polite"></div>

  <div class="hero-zone dark-zone">
    <header class="site-header">
      <a class="wordmark" href="{esc(u('home'))}">
        {_brand_svg()}
        <span>Graph Agent Protocol</span>
      </a>
      <nav class="nav-row" aria-label="Primary">
        <ul class="nav-links">
          {nav_items}
        </ul>
        <a class="lang-switch" href="{esc(mirror)}" hreflang="{"vi" if lang == "en" else "en"}" lang="{"vi" if lang == "en" else "en"}">{esc(c['other_lang'])}</a>
        <a class="btn-motif" href="#cta">{esc(c['install_btn'])}</a>
      </nav>
    </header>

    <div class="hero-head-block">
      <h1 class="hero-title" id="article-title" tabindex="-1">{c['hero_h1']}</h1>
      <p class="hero-sub">{esc(c['hero_sub'])}</p>
    </div>

    <div class="folder-stack" aria-label="Jump to sections">
      {"".join(folder_html)}
    </div>
  </div>

  <main id="main">
    <section class="showcase-section" id="showcase" aria-labelledby="showcase-title">
      <div class="wrap showcase-split">
        <div class="plate-frame" data-reveal>
          <img id="showcase-plate-img" src="{esc(a(sc0['img']))}" alt="{esc(sc0['alt'])}" width="960" height="960">
        </div>
        <div class="showcase-right" data-reveal style="--delay:80ms">
          <div class="showcase-tabs" role="tablist" aria-label="Core capabilities">
            {sc_tabs_html}
          </div>
          <div class="showcase-copy">
            <h2 id="showcase-title" class="showcase-title">{esc(sc0['title'])}</h2>
            <p id="showcase-desc" class="showcase-desc">{esc(sc0['desc'])}</p>
            <p id="showcase-spec" class="showcase-spec">{esc(sc0['spec'])}</p>
          </div>
          <div class="showcase-actions">
            <a class="cell-action cell-action--ink" href="{esc(u('tour'))}">{esc(c['showcase_btn1'])}</a>
            <a class="cell-action cell-action--tone" href="{esc(u('what-is-gap'))}">{esc(c['showcase_btn2'])}</a>
          </div>
        </div>
      </div>
      <script id="showcase-data" type="application/json">{sc_items_json}</script>
    </section>

    <section class="flow-section" id="how-it-works" aria-label="{esc(c['flow_heading'])}">
      <div class="flow-strip">
        {flow_html}
      </div>
    </section>

    <section class="stats-section" id="stats" aria-labelledby="stats-heading">
      <div class="wrap stats-grid">
        <div class="stats-heading-notch" data-reveal>
          <h2 id="stats-heading" class="sec-heading">{esc(c['stats_heading'])}</h2>
        </div>
        <article class="stat-tile stat-tile--tall" data-reveal style="--delay:40ms">
          <p class="stat-figure">{esc(c['stats'][0][0])}</p>
          <p class="stat-caption">{esc(c['stats'][0][1])}</p>
        </article>
        <article class="stat-tile stat-tile--mid" data-reveal style="--delay:100ms">
          <p class="stat-figure">{esc(c['stats'][1][0])}</p>
          <p class="stat-caption">{esc(c['stats'][1][1])}</p>
        </article>
        <article class="stat-tile stat-tile--low" data-reveal style="--delay:160ms">
          <p class="stat-figure">{esc(c['stats'][2][0])}</p>
          <p class="stat-caption">{esc(c['stats'][2][1])}</p>
        </article>
      </div>
    </section>

    <section class="features-section" id="features" aria-labelledby="features-heading">
      <div class="wrap">
        <div class="features-head-row" data-reveal>
          <h2 id="features-heading" class="sec-heading">{esc(c['features_heading'])}</h2>
          <p class="features-lead">{esc(c['features_lead'])}</p>
        </div>

        <div class="router-panel" id="live-router" data-ui data-reveal>
          <div class="router-top">
            <h3 class="router-title">{esc(c['router_title'])}</h3>
            <div class="router-history-btns">
              <button type="button" class="ctl-btn" id="router-undo" disabled>{esc(c['undo'])} (Ctrl+Z)</button>
              <button type="button" class="ctl-btn" id="router-reset">{esc(c['reset'])}</button>
            </div>
          </div>
          <div class="preset-row" role="group" aria-label="Presets">
            {preset_html}
          </div>
          <div class="router-grid">
            <div class="router-controls">
              <div class="field-group">
                <label for="router-suite">{esc(c['lbl_workload'])}</label>
                <select id="router-suite" class="field-select">{workload_opts}</select>
              </div>
              <div class="field-group">
                <label for="router-scale">{esc(c['lbl_scale'])}</label>
                <div class="range-wrap">
                  <input id="router-scale" type="range" min="10" max="1000" step="10" value="1000">
                  <span id="router-scale-val" class="range-val">1,000</span>
                </div>
              </div>
              <label class="toggle-line" for="router-cached">
                <input id="router-cached" type="checkbox">
                <span>{esc(c['lbl_cache'])}</span>
              </label>
            </div>
            <div class="router-output">
              <div class="router-metrics">
                <div class="rm-cell"><span id="router-gap-tok" class="rm-num rm-num--accent">3,451 tok</span><span class="rm-lbl">{esc(c['m_gap'])}</span></div>
                <div class="rm-cell"><span id="router-direct-tok" class="rm-num">818,284 tok</span><span class="rm-lbl">{esc(c['m_direct'])}</span></div>
                <div class="rm-cell"><span id="router-gain" class="rm-num">-99.6%</span><span class="rm-lbl">{esc(c['m_gain'])}</span></div>
              </div>
              <div class="bar-compare">
                <div class="bar-row"><span>{esc(c['m_direct'])}</span><div class="bar-track"><div id="router-bar-direct" class="bar-fill bar-fill--direct" style="width:100%"></div></div></div>
                <div class="bar-row"><span>{esc(c['m_gap'])}</span><div class="bar-track"><div id="router-bar-gap" class="bar-fill bar-fill--gap" style="width:4%"></div></div></div>
              </div>
              <pre class="router-snippet"><code id="router-toml"></code></pre>
            </div>
          </div>
        </div>

        <div class="index-preview-wrap">
          <div class="index-list">
            {index_html}
          </div>
          <div class="preview-stage" data-reveal>
            <div class="preview-frame">
              <img id="index-preview-img" src="{esc(a(idx0[2]))}" alt="{esc(idx0[3])}" width="960" height="960" loading="lazy">
            </div>
            <p id="index-preview-cap" class="preview-caption">{esc(idx0[4])}</p>
            <div class="plate-gallery" role="group" aria-label="Architecture plates">
              {gallery_html}
            </div>
          </div>
        </div>

        <div class="film-block" data-reveal>
          <div class="film-copy">
            <h3>{esc(c['film_title'])}</h3>
            <p>{esc(c['film_desc'])}</p>
            <div class="film-controls">
              <button type="button" class="btn-ink" id="film-play-btn">{esc(c['film_play'])}</button>
              <button type="button" class="btn-motif" id="film-mute-btn" aria-pressed="true">{esc(c['film_unmute'])}</button>
            </div>
          </div>
          <div class="film-frame">
            <video id="gap-promo-video" muted loop playsinline preload="metadata" poster="{esc(a(c['film_poster']))}" width="1280" height="720">
              <source src="{esc(a(c['film_src']))}" type="video/mp4">
            </video>
          </div>
        </div>
      </div>
    </section>

    <section class="faq-section" id="faq" aria-labelledby="faq-heading">
      <div class="wrap faq-grid">
        <div class="faq-heading-col" data-reveal>
          <h2 id="faq-heading" class="sec-heading">{esc(c['faq_heading'])}</h2>
          <p class="faq-sub">{esc(c['faq_sub'])}</p>
        </div>
        <div class="faq-list">
          {faq_html}
        </div>
      </div>
    </section>

    <section class="cta-section dark-zone" id="cta" aria-labelledby="cta-title">
      <div class="wrap cta-split">
        <div data-reveal>
          <h2 id="cta-title" class="cta-title">{esc(c['cta_title'])}</h2>
          <p class="cta-desc">{esc(c['cta_desc'])}</p>
        </div>
        <div class="cta-dialog" data-ui data-reveal style="--delay:80ms">
          <h3>{esc(c['cta_dialog_title'])}</h3>
          <div class="field-group">
            <label for="cta-proj-name">{esc(c['cta_label_name'])}</label>
            <input id="cta-proj-name" class="field-input" type="text" value="shop-gw" autocomplete="off">
          </div>
          <div class="seg-switch" role="group" aria-label="Install mode">
            <button type="button" class="seg-btn" data-cta-mode="cli" aria-pressed="true">{esc(c['cta_mode_cli'])}</button>
            <button type="button" class="seg-btn" data-cta-mode="skill" aria-pressed="false">{esc(c['cta_mode_skill'])}</button>
          </div>
          <pre class="cta-cmd"><code id="cta-cmd-out"></code></pre>
          <button type="button" class="btn-motif" id="cta-copy-btn">{esc(c['cta_copy'])}</button>
        </div>
      </div>
    </section>
  </main>

  <footer class="site-footer dark-zone">
    <div class="wrap">
      <div class="big-mark-wrap" data-reveal>
        {_footer_big_mark_svg(lang)}
      </div>
      <div class="footer-grid">
        {footer_cols_html}
        <div>
          <p class="footer-col-title">{esc(c['footer_contact_title'])}</p>
          <ul class="footer-links">
            <li><a href="https://github.com/vnknowledge2014/GraphProtocol" rel="noopener noreferrer">GitHub Repository</a></li>
            <li><a href="{esc(a('DESIGN.md'))}">DESIGN.md</a></li>
            <li><a href="{esc(a('llms.txt'))}">llms.txt</a></li>
            <li><a href="{esc(a('skills/gap-protocol.zip'))}">gap-protocol.zip</a></li>
          </ul>
        </div>
      </div>
      <div class="footer-bottom">
        <span>{esc(c['footer_copy'])}</span>
        <a class="btn-sand" href="{esc(u('what-is-gap'))}">{esc(c['footer_btn'])}</a>
      </div>
    </div>
  </footer>

  <script defer src="{esc(a('landing.js'))}"></script>
</body>
</html>
"""
