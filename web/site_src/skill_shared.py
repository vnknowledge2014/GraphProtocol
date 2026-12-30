"""Shared live data loader, deterministic ZIP packager, and components for the AI Agent Skill Hub."""
from __future__ import annotations

import io
from pathlib import Path
import zipfile

from .nav import link_to_asset
from .render import code_block, data_table, esc

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SKILL_SRC_DIR = REPO_ROOT / "skills" / "gap-protocol"
ZIP_FIXED_DT = (2026, 1, 1, 0, 0, 0)

FILE_PURPOSES = {
    "SKILL.md": (
        "Core `agentskills.io` entrypoint: 3-step setup, golden path defaults, and progressive discovery rules.",
        "Điểm vào chuẩn `agentskills.io`: quy trình cài 3 bước, cấu hình mặc định an toàn và quy tắc khám phá lũy tiến.",
    ),
    "assets/Cargo.snippet.toml": (
        "Ready-to-paste Cargo dependencies for `gap-core`, `gap-server` (`embed-minimal`, `embed-ipc`, or `full`), and SDK clients.",
        "Đoạn cấu hình Cargo mẫu cho `gap-core`, `gap-server` (`embed-minimal`, `embed-ipc` hoặc `full`) và thư viện SDK.",
    ),
    "assets/gap.starter.toml": (
        "Baseline production/dev `gap.toml` wiring gateway ports, `[transport_modes]`, caches, REST/SQL/MCP/A2A branches, and telemetry.",
        "Mẫu cấu hình `gap.toml` chuẩn mực cho cổng gateway, `[transport_modes]`, bộ nhớ đệm, các nhánh REST/SQL/MCP/A2A và đo lường.",
    ),
    "assets/policy.starter.cedar": (
        "Default-deny Cedar policy template granting `read`/`search` queries and blocking mutating or P0 scopes by default.",
        "Mẫu chính sách Cedar mặc định từ chối (default-deny), cho phép đọc/tìm kiếm và khóa các thao tác ghi nhạy cảm.",
    ),
    "references/config-12-protocols.md": (
        "Complete field guide for all 18 unified protocols (incl. `lsp`, `docs`, `media`), `[a2a]` profiles, `[router]` System-1 v2/TLS, `[transport_modes]`, `[gateway.response_cache]`, and `[limits.cluster_quota]`.",
        "Hướng dẫn cấu hình chi tiết cả 18 giao thức backend (gồm `lsp`, `docs`, `media`), `[a2a]` 2 tầng, `[router]` System-1 v2/TLS, `[transport_modes]`, `[gateway.response_cache]` và `[limits.cluster_quota]`.",
    ),
    "references/mcp-a2a-agui-integration.md": (
        "How hosts wire MCP 2026-07-28, A2A v1.0, AG-UI SSE, `Query.gap.decide` (Gemini Decision 2 / Jev 1.16.0 LTSafe), uniform GAP-QL across 0-3 modes, and `gap hub` CLI.",
        "Cách tích hợp MCP 2026-07-28, A2A v1.0, AG-UI SSE, `Query.gap.decide` (Gemini Decision 2 / Jev 1.16.0 LTSafe), GAP-QL đồng nhất qua 0-3 chế độ và `gap hub` CLI.",
    ),
    "references/rust-crates-and-sdk.md": (
        "Layer-by-layer guide to `embed-minimal`, `embed-ipc`, `SnapshotCache`, `DistributedStore` 4-trait parity, and TS/Python SDKs.",
        "Hướng dẫn nhúng `embed-minimal`, `embed-ipc`, `SnapshotCache`, `DistributedStore` 4 trait và SDK TS/Python theo đúng tầng crate.",
    ),
    "references/security-pqc-and-cedar.md": (
        "Pure-Rust PQC TLS 1.3 (`X25519MLKEM768`, `ML-DSA-65`), RFC 10073 SAS/QR TOFU pairing, peercred/UDS, `EndpointUri`, and Cedar rules.",
        "Thiết lập PQC TLS 1.3 thuần Rust (`X25519MLKEM768`, `ML-DSA-65`), ghép cặp RFC 10073 SAS/QR TOFU, peercred/UDS, `EndpointUri` và Cedar.",
    ),
    "scripts/validate-gap-skill.py": (
        "Zero-dependency CI check enforcing frontmatter limits, relative links, TOML syntax, and secret hygiene.",
        "Script kiểm tra không phụ thuộc ngoài xác thực frontmatter, liên kết tương đối, cú pháp TOML và rà soát rò rỉ bí mật.",
    ),
}


def load_skill_files() -> list[tuple[str, bytes]]:
    """Return sorted `(rel_path_from_skill_root, raw_bytes)` pairs for `skills/gap-protocol/`."""
    items: list[tuple[str, bytes]] = []
    if not SKILL_SRC_DIR.is_dir():
        return items
    for p in sorted(SKILL_SRC_DIR.rglob("*")):
        if not p.is_file() or p.name == ".DS_Store" or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(SKILL_SRC_DIR).as_posix()
        items.append((rel, p.read_bytes()))
    return items


def read_skill_md() -> str:
    """Read verbatim contents of `skills/gap-protocol/SKILL.md`."""
    p = SKILL_SRC_DIR / "SKILL.md"
    return p.read_text(encoding="utf-8") if p.is_file() else ""


def build_skill_zip_bytes() -> bytes:
    """Build a reproducible `gap-protocol.zip` archive rooted at `gap-protocol/`."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel, payload in load_skill_files():
            zi = zipfile.ZipInfo(f"gap-protocol/{rel}", date_time=ZIP_FIXED_DT)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (0o755 if rel.endswith(".py") else 0o644) << 16
            zf.writestr(zi, payload)
    return buf.getvalue()


def _fmt_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    return f"{n / 1024.0:.1f} KB"


def render_skill_download_hub(slug: str, lang: str) -> str:
    """Render the interactive skill bundle download card and manifest table."""
    a = lambda asset: link_to_asset(slug, lang, asset)
    files = load_skill_files()
    zip_bytes = build_skill_zip_bytes()
    skill_md_text = read_skill_md()
    skill_lines = len(skill_md_text.splitlines())

    if lang == "en":
        badge = "agentskills.io · Verified Bundle"
        title = "Download gap-protocol Skill Bundle"
        desc = (
            "Package everything an AI coding assistant needs to configure, embed, secure, and query "
            f"GAP v2.3.0 in one self-contained archive ({len(files)} files, {_fmt_bytes(len(zip_bytes))})."
        )
        dl_zip_lbl = f"Download gap-protocol.zip ({_fmt_bytes(len(zip_bytes))})"
        dl_md_lbl = f"Download raw SKILL.md ({skill_lines} lines)"
        cap = "Included files inside skills/gap-protocol/"
        headers = ["File", "Size", "Role for AI Agents"]
        purpose_idx = 0
    else:
        badge = "agentskills.io · Gói Đã Xác Thực"
        title = "Tải Gói Skill gap-protocol cho AI Agent"
        desc = (
            "Đóng gói đầy đủ tài liệu hướng dẫn, file cấu hình mẫu, luật Cedar và script kiểm chứng để mọi "
            f"AI Coding Agent nắm vững GAP v2.3.0 ({len(files)} tệp, {_fmt_bytes(len(zip_bytes))})."
        )
        dl_zip_lbl = f"Tải gap-protocol.zip ({_fmt_bytes(len(zip_bytes))})"
        dl_md_lbl = f"Tải bản gốc SKILL.md ({skill_lines} dòng)"
        cap = "Danh sách tệp trong gói skills/gap-protocol/"
        headers = ["Tệp", "Dung lượng", "Vai trò với AI Agent"]
        purpose_idx = 1

    rows: list[list[str]] = []
    for rel, payload in files:
        href = a(f"skills/gap-protocol/{rel}")
        purpose = FILE_PURPOSES.get(rel, ("Skill bundle resource.", "Tài nguyên trong gói skill."))[purpose_idx]
        # Convert lightweight backticks in purpose into <code> tags cleanly
        import re

        purpose_html = re.sub(r"`([^`]+)`", r"<code>\1</code>", esc(purpose))
        rows.append(
            [
                f'<a href="{esc(href)}" download="{esc(Path(rel).name)}"><code>{esc(rel)}</code></a>',
                f"<code>{esc(_fmt_bytes(len(payload)))}</code>",
                purpose_html,
            ]
        )

    return f"""<div id="skill-download-hub" class="skill-hub-box">
  <div class="skill-hub-top">
    <div>
      <span class="path-tag">{esc(badge)}</span>
      <h3>{esc(title)}</h3>
      <p>{esc(desc)}</p>
    </div>
    <div class="skill-hub-stats">
      <div class="skill-stat"><strong>{len(files)}</strong><span>{"Files" if lang == "en" else "Tệp"}</span></div>
      <div class="skill-stat"><strong>{skill_lines}</strong><span>{"SKILL.md lines" if lang == "en" else "Dòng SKILL.md"}</span></div>
      <div class="skill-stat"><strong>0</strong><span>{"Secrets / network deps" if lang == "en" else "Bí mật / phụ thuộc"}</span></div>
    </div>
  </div>
  <div class="hero-actions">
    <a class="btn btn-primary" href="{esc(a('skills/gap-protocol.zip'))}" download="gap-protocol.zip">{esc(dl_zip_lbl)}</a>
    <a class="btn" href="{esc(a('skills/gap-protocol/SKILL.md'))}" download="SKILL.md">{esc(dl_md_lbl)}</a>
  </div>
</div>
{data_table(cap, headers, rows)}"""


def render_skill_md_viewer(lang: str) -> str:
    """Render full live `SKILL.md` with copy button (`id="skill-md-preview"`)."""
    skill_md_text = read_skill_md()
    title = (
        "SKILL.md — Full agentskills.io Definition (Copyable)"
        if lang == "en"
        else "SKILL.md — Toàn văn Chuẩn agentskills.io (Sao chép nhanh)"
    )
    return code_block(skill_md_text, "markdown", "skill-md-preview", lang, title=title)
