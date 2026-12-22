"""Vietnamese AI Agent Skill download and integration hub."""
from __future__ import annotations

from .nav import link_to_page
from .render import callout, code_block, esc, steps_list
from .skill_shared import render_skill_download_hub, render_skill_md_viewer


def build_skill_vi() -> dict[str, dict]:
    u = lambda target: link_to_page("agent-skill", target, "vi")

    page = {
        "lead": (
            "Cung cấp ngay cho AI Coding Assistant toàn bộ tri thức chuẩn mực về GAP v2.0.1 — gồm bản vá bảo mật M20 r7–r12 và Động cơ Thích ứng Cộng sinh Phần cứng M21 ([engine] AdaptiveEngineConfig, check_adaptive_engine, OPT-001..016, bộ lọc xác suất chỉ phủ định, Redactor Aho-Corasick, bitset Cedar, SQ8/Binary/CSR-HNSW, Block-Max WAND, Bloom semi-join, SoA, lá chắn SQLite, SlotPoolRing), 40/40 crate không unsafe & 0 crate mới, Computer Use & Browser UI Graph, System-1 Decision v2, vòng đệm LMAX Disruptor, khung nhị phân GAPB v1, 0-3 chế độ truyền tải động, 15 giao thức trong gap.toml tới Query.gap.decide — chỉ trong một gói agentskills.io duy nhất."
        ),
        "learn_bullets": [
            "Tải trọn gói gap-protocol.zip hoặc tải lẻ từng tệp SKILL.md, tài liệu tham chiếu, file cấu hình mẫu và script kiểm chứng.",
            "Cài đặt vào Antigravity IDE, Claude Code, Cursor, OpenCode, Codex CLI hoặc Pi chỉ bằng một lệnh copy hoặc curl.",
            "Dùng ngay prompt khởi động mẫu và xem toàn văn tệp SKILL.md mới nhất đồng bộ trực tiếp từ mã nguồn.",
        ],
        "sections": [
            {
                "id": "download-bundle",
                "h2": "1. Tải Gói AI Agent Skill Đã Kiểm Chứng (.zip & Tệp Rời)",
                "subheadings": [],
                "html": f"""<p>Thay vì phải giải thích lại từ đầu trong mỗi phiên chat, hãy cài trực tiếp bộ skill chuẩn <a href="https://agentskills.io" target="_blank" rel="noopener noreferrer"><code>agentskills.io</code></a> từ <code>skills/gap-protocol/</code>. AI Agent chỉ nạp mục lục <code>SKILL.md</code> ngắn gọn (~98 dòng) và tự tra cứu các file tham chiếu khi cần viết cấu hình hoặc mã Rust. Kết hợp cùng <a href="{esc(u('wiki-hub'))}">Bách khoa GAP Wiki</a> để tra nhanh khái niệm và 59 ADR.</p>"""
                + render_skill_download_hub("agent-skill", "vi"),
            },
            {
                "id": "host-install",
                "h2": "2. Cài Nhanh Theo Từng Công Cụ AI Coding",
                "subheadings": [],
                "html": """<p>Tải và giải nén trực tiếp từ GitHub Pages vào thư mục skill của dự án hoặc thư mục người dùng, hoặc sao chép từ repo cục bộ và chạy script kiểm tra đi kèm:</p>"""
                + steps_list(
                    [
                        (
                            "Cài qua curl & unzip (Không Cần Clone Repo)",
                            code_block(
                                "# Cài vào thư mục dự án (Antigravity / host hỗ trợ .agent/skills):\nmkdir -p .agent/skills && curl -fsSL https://vnknowledge2014.github.io/GraphProtocol/skills/gap-protocol.zip -o /tmp/gap-skill.zip\nunzip -o /tmp/gap-skill.zip -d .agent/skills && rm /tmp/gap-skill.zip\npython3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py",
                                "terminal",
                                "skill-curl-install",
                                "vi",
                                title="Tải và cài đặt gap-protocol.zip từ GitHub Pages",
                            ),
                        ),
                        (
                            "Thư mục Đích Chuẩn Cho Từng AI Host",
                            code_block(
                                "# Antigravity IDE (toàn cục): ~/.gemini/config/skills/gap-protocol\n# Antigravity (theo dự án):   .agent/skills/gap-protocol\n# Claude Code:                .claude/skills/gap-protocol\n# Cursor:                     .cursor/skills/gap-protocol\n# OpenCode / Codex CLI / Pi:  .agents/skills/gap-protocol\n\n# Sao chép từ bản clone GraphProtocol:\ncp -R /path/to/GraphProtocol/skills/gap-protocol .agent/skills/gap-protocol\npython3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py",
                                "terminal",
                                "skill-host-paths",
                                "vi",
                                title="Thư mục đặt Skill cho các AI Coding Agent phổ biến",
                            ),
                        ),
                        (
                            "Phân biệt Skill Lập trình và Giao thức Khi Chạy Thật",
                            f"<p>Khi ứng dụng đã nhúng GAP xong, ở môi trường chạy thật bạn kết nối Agent thông qua <a href=\"{esc(u('facades-and-hosts'))}\">MCP, A2A v1.0 &amp; AG-UI</a> để Agent gọi công cụ chỉ tốn 651 tokens cố định thay vì nhồi tài liệu vào prompt.</p>",
                        ),
                    ]
                ),
            },
            {
                "id": "starter-prompt",
                "h2": "3. Prompt Mẫu Kích Hoạt Agent Làm Việc Ngay",
                "subheadings": [],
                "html": """<p>Sau khi cài gói skill (hoặc chép <code>SKILL.md</code> vào hướng dẫn hệ thống), bạn có thể giao việc ngay cho AI Agent bằng mẫu sau:</p>"""
                + code_block(
                    "Hãy đọc skill gap-protocol và khảo sát kho mã nguồn hiện tại.\nDựa theo assets/gap.starter.toml và assets/policy.starter.cedar, hãy cấu hình cổng gateway GAP v2.0.1 (kèm [engine] AdaptiveEngineConfig, [router] System-1 v2/TLS, [server.runtime], [gateway.fast_path], [transport_modes], SnapshotCache, tùy chọn [gateway.response_cache], hoặc nhúng embed-minimal/embed-ipc trong Rust), kiểm tra qua gap config check && gap doctor (xác minh engine.adaptive / check_adaptive_engine), và xác minh gap hub / gap exec --framing auto / Query.gap.decide mà vẫn giữ nguyên nguyên tắc Cedar default-deny.",
                    "text",
                    "skill-starter-prompt",
                    "vi",
                    title="Prompt mẫu sao chép nhanh cho AI Coding Agent",
                )
                + callout(
                    "tip",
                    "Tối ưu Ngữ cảnh Khi Chạy Thật",
                    "<p>Gói skill này phục vụ <strong>lập trình viên &amp; AI Coding Agent</strong> khi tích hợp <code>gap.toml</code>, chính sách Cedar hoặc Rust <code>EmbeddedGatewayBuilder</code>. Khi vận hành thực tế, GAP phơi bày đúng 5 công cụ khám phá MCP (<code>651</code> tokens) để Agent tự tìm schema từng bước.</p>",
                ),
            },
            {
                "id": "skill-md-source",
                "h2": "4. Xem Toàn Văn SKILL.md Trực Tiếp",
                "subheadings": [],
                "html": """<p>Tự động trích xuất nguyên văn từ <code>skills/gap-protocol/SKILL.md</code> lúc build trang web để luôn khớp hoàn toàn với CI:</p>"""
                + render_skill_md_viewer("vi"),
            },
        ],
        "markdown": """# Tải Skill cho AI Agent (`gap-protocol`)

Tải gói skill chuẩn `agentskills.io` cho các trợ lý AI lập trình:

- **Tải trực tiếp ZIP:** `skills/gap-protocol.zip`
- **Tệp gốc:** `skills/gap-protocol/SKILL.md`
- **Tài nguyên đi kèm:** `gap.starter.toml`, `policy.starter.cedar`, `Cargo.snippet.toml`, 4 tài liệu tham chiếu và `scripts/validate-gap-skill.py`.
- **Thư mục cài đặt:** Antigravity (`.agent/skills/gap-protocol` hoặc `~/.gemini/config/skills/gap-protocol`), Claude Code (`.claude/skills/gap-protocol`), Cursor (`.cursor/skills/gap-protocol`), OpenCode/Codex/Pi (`.agents/skills/gap-protocol`).
""",
    }
    return {"agent-skill": page}
