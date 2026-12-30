"""Live repository parsers and shared bilingual Wiki renderers (67 ADRs, OPT-001..016, 49 errors, 18 protocols, 43 crates)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import tomllib

from .nav import link_to_page
from .render import esc, inline_code, render_svg_figure

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DECISIONS_MD = REPO_ROOT / "docs" / "01-DECISIONS.md"
ERROR_RS = REPO_ROOT / "crates" / "gap-core" / "src" / "error.rs"
LAYERS_TOML = REPO_ROOT / "tools" / "layers.toml"
CARGO_TOML = REPO_ROOT / "Cargo.toml"


@dataclass(frozen=True)
class AdrEntry:
    num: int
    id: str
    title: str
    status: str
    summary: str
    topic: str


@dataclass(frozen=True)
class ErrorEntry:
    variant: str
    code: str
    error_class: str
    http_status: str
    retryable: bool
    doc: str


def _md_inline_to_html(raw: str) -> str:
    """Convert plain Markdown (`backticks` + **bold**) safely into HTML without leaving stray backticks."""
    # Escape HTML + turn `x` into <code>x</code> via inline_code, then convert **bold** outside code spans.
    s = inline_code(raw)
    parts = re.split(r"(<code>.*?</code>)", s, flags=re.S)
    out = []
    for p in parts:
        if p.startswith("<code>"):
            out.append(p)
        else:
            p_clean = p.replace("`", "")
            out.append(re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", p_clean))
    return "".join(out)


def _classify_adr_topic(num: int, title: str) -> str:
    t = title.lower()
    if num in (1, 3, 6, 9, 10, 20, 23, 24, 31, 35, 44, 50, 51, 58):
        return "plane"
    if num in (4, 5, 7, 8, 17, 28, 42, 45, 52, 54, 59, 61):
        return "discovery"
    if num in (13, 14, 15, 18, 29, 33, 34, 36, 41, 43, 49, 57):
        return "security"
    if num in (12, 30, 37, 38, 39, 40, 55, 56, 62, 63, 64):
        return "connectors"
    if num in (16, 26, 27, 32, 46, 47, 48, 53, 60):
        return "federation"
    if "security" in t or "ssrf" in t or "redaction" in t or "pqc" in t:
        return "security"
    if "federat" in t or "embed" in t or "a2a" in t or "ag-ui" in t or "http/3" in t:
        return "federation"
    if "adapter" in t or "connector" in t or "surreal" in t or "olap" in t or "ndc" in t:
        return "connectors"
    return "decisions"


def _safe_truncate(raw: str, limit: int) -> str:
    """Truncate text cleanly without leaving unmatched Markdown backticks or asterisks."""
    s = re.sub(r"\s+", " ", raw).strip()
    if len(s) <= limit:
        return s
    cut = s[: limit - 3]
    if cut.count("**") % 2 == 1:
        cut = cut.rsplit("**", 1)[0]
    if cut.count("`") % 2 == 1:
        next_bt = s.find("`", len(cut))
        if next_bt != -1 and next_bt < limit + 32:
            cut = s[: next_bt + 1]
        else:
            cut = cut.rsplit("`", 1)[0]
    return cut.rstrip(" ,;(") + "..."


def parse_adrs() -> list[AdrEntry]:
    """Parse all `## ADR-NNN — Title` entries dynamically from `docs/01-DECISIONS.md`."""
    text = DECISIONS_MD.read_text(encoding="utf-8")
    pattern = re.compile(r"^## (ADR-(\d+)) — (.+)$", flags=re.M)
    matches = list(pattern.finditer(text))
    entries: list[AdrEntry] = []
    for idx, m in enumerate(matches):
        adr_id = m.group(1)
        num = int(m.group(2))
        title = m.group(3).strip()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        body = text[start:end]

        st_m = re.search(r"\*\*Status:\*\*\s*(.+)", body)
        status = st_m.group(1).strip() if st_m else "Accepted"
        status_short = _safe_truncate(status.split("·")[0].strip(), 68)

        dec_m = re.search(r"\*\*Decision:\*\*\s*(.+?)(?=\n\*\*(?:Consequences|Verification|Status|Context):|\Z)", body, flags=re.S)
        raw_sum = ""
        if dec_m:
            raw_sum = dec_m.group(1).strip()
        else:
            ctx_m = re.search(r"\*\*Context:\*\*\s*(.+?)(?=\n\*\*|\Z)", body, flags=re.S)
            if ctx_m:
                raw_sum = ctx_m.group(1).strip()
        raw_sum = _safe_truncate(raw_sum, 220)
        entries.append(
            AdrEntry(
                num=num,
                id=adr_id,
                title=title,
                status=status_short,
                summary=raw_sum,
                topic=_classify_adr_topic(num, title),
            )
        )
    assert len(entries) == 67, f"Expected 67 ADRs in docs/01-DECISIONS.md, got {len(entries)}"
    return entries


def parse_error_codes() -> tuple[dict[str, str], list[ErrorEntry]]:
    """Parse `ErrorClass` and all 49 `ErrorCode` variants dynamically from `crates/gap-core/src/error.rs`."""
    src = ERROR_RS.read_text(encoding="utf-8")

    # 1. ErrorClass docstrings
    class_block_m = re.search(r"pub enum ErrorClass \{(.*?)\n\}", src, flags=re.S)
    assert class_block_m, "Missing ErrorClass enum in error.rs"
    class_docs: dict[str, str] = {}
    for cm in re.finditer(
        r"(?:^\s*///\s*(.+)\n)+\s*(?:#\[serde\(rename\s*=\s*\"([^\"]+)\"\)\]\s*)?([A-Za-z0-9_]+),",
        class_block_m.group(1),
        flags=re.M,
    ):
        var_name = cm.group(3)
        doc_line = cm.group(1).strip()
        class_docs[var_name] = doc_line

    # 2. ErrorCode variants + docstrings + serde code
    code_block_m = re.search(r"pub enum ErrorCode \{(.*?)\n\}", src, flags=re.S)
    assert code_block_m, "Missing ErrorCode enum in error.rs"
    variants: list[tuple[str, str, str]] = []
    for vm in re.finditer(
        r"^\s*///\s*(.+?)\n\s*#\[serde\(rename\s*=\s*\"(GAP_[A-Z0-9_]+)\"\)\]\s*\n\s*([A-Za-z0-9_]+),",
        code_block_m.group(1),
        flags=re.M,
    ):
        doc, code_str, var_name = vm.group(1).strip(), vm.group(2), vm.group(3)
        variants.append((var_name, code_str, doc))

    # 3. class(self) mapping
    class_fn_m = re.search(r"pub const fn class\(self\) -> ErrorClass \{(.*?)\n    \}", src, flags=re.S)
    assert class_fn_m, "Missing ErrorCode::class in error.rs"
    var_to_class: dict[str, str] = {}
    for arm_m in re.finditer(r"(Self::[A-Za-z0-9_]+(?:\s*\|\s*Self::[A-Za-z0-9_]+)*)\s*=>\s*\{?\s*ErrorClass::([A-Za-z0-9_]+)", class_fn_m.group(1)):
        cls_name = arm_m.group(2)
        for v in re.findall(r"Self::([A-Za-z0-9_]+)", arm_m.group(1)):
            var_to_class[v] = cls_name

    # 4. request_level_http_status(self) mapping
    http_fn_m = re.search(r"pub const fn request_level_http_status\(self\) -> u16 \{(.*?)\n    \}", src, flags=re.S)
    assert http_fn_m, "Missing ErrorCode::request_level_http_status in error.rs"
    var_to_http: dict[str, str] = {}
    for arm_m in re.finditer(r"(Self::[A-Za-z0-9_]+(?:\s*\|\s*Self::[A-Za-z0-9_]+)*)\s*=>\s*(\d+)", http_fn_m.group(1)):
        status_code = arm_m.group(2)
        for v in re.findall(r"Self::([A-Za-z0-9_]+)", arm_m.group(1)):
            var_to_http[v] = status_code

    # 5. default_retryable
    retry_fn_m = re.search(r"pub const fn default_retryable\(self\) -> bool \{(.*?)\n    \}", src, flags=re.S)
    retry_vars = set(re.findall(r"Self::([A-Za-z0-9_]+)", retry_fn_m.group(1))) if retry_fn_m else {"RateLimited", "Overloaded"}

    entries: list[ErrorEntry] = []
    for var_name, code_str, doc in variants:
        cls = var_to_class.get(var_name, "Unknown")
        http_s = var_to_http.get(var_name, "200")
        entries.append(
            ErrorEntry(
                variant=var_name,
                code=code_str,
                error_class=cls,
                http_status=http_s,
                retryable=(var_name in retry_vars),
                doc=doc,
            )
        )

    assert len(entries) == 49, f"Expected 49 ErrorCode variants in error.rs, got {len(entries)}"
    return class_docs, entries


CRATE_ROLES: dict[str, tuple[str, str]] = {
    "gap-core": ("Shared types, 49 ErrorCodes, TenantScope, LMAX ring buffers, RuntimeProfileConfig, EndpointUri, Snapshot", "Kiểu lõi, 49 mã lỗi, TenantScope, vòng đệm LMAX, RuntimeProfileConfig, EndpointUri, Snapshot"),
    "gap-proto": ("Rust prost/protox contracts + 10-byte GAPB v1 binary wire framing", "Hợp đồng Protobuf thuần Rust + khung nhị phân GAPB v1 10-byte"),
    "gap-ql": ("GAP-QL validator (apollo-compiler), static pipeline AST, builtin SDL", "Trình phân tích/kiểm tra GAP-QL (apollo-compiler) và SDL nội tại"),
    "gap-index": ("Hybrid BM25 + flat/HNSW index + Cedar visibility bitset (zero ML)", "Chỉ mục lai BM25 + HNSW kèm visibility bitset Cedar (không ML)"),
    "gap-store": ("Non-blocking WAL audit sequencer, DistributedStore 4-trait CAS & store-surreal", "Audit sequencer WAL không khóa, DistributedStore 4-trait CAS & store-surreal"),
    "gap-sec": ("Cedar policies, scoped LAN EgressGuard, RFC 10073 SAS/QR TOFU & W3C receipts", "Luật Cedar, EgressGuard LAN, ghép cặp RFC 10073 SAS/QR TOFU & biên nhận W3C"),
    "gap-balance": ("Wait-free EWMA CAS, P2C load balancer, Circuit Breaker & retry budget", "Cân bằng tải P2C, EWMA không khóa, Circuit Breaker & hạn mức thử lại"),
    "gap-models": ("SHA-256 ModelManager & SafeTensors / cloud embedding dialects", "Quản lý mô hình SHA-256 & 5 chuẩn provider [embeddings]"),
    "gap-route": ("Discovery plane router, split-conformal abstention & calibration", "Bộ định tuyến khám phá, ngưỡng từ chối split-conformal & hiệu chuẩn"),
    "gap-plan": ("Deterministic Query & Pipeline Planner + tenant-keyed PlanCache", "Bộ lập kế hoạch truy vấn tất định & PlanCache khóa theo tenant"),
    "gap-ingest": ("Ingestion worker pool, CISG linter, Sketch @join verification & Enricher", "Luồng ingestion, kiểm tra CISG, chứng minh @join Sketch & Enricher"),
    "gap-net": ("Unified outbound HTTP/gRPC stack (PQC X25519MLKEM768 + SPIFFE pin)", "Ngăn xếp mạng đi ra duy nhất (TLS 1.3 PQC + ghim SPIFFE/DNS)"),
    "gap-ngc-sdk": ("Authoring SDK for connectors: SlotRows, ForeachCollector & bounded streams", "SDK viết NGC connector: SlotRows, ForeachCollector & luồng giới hạn"),
    "gap-snapshot": ("Wait-free ArcSwap SnapshotHandle, BLAKE3 SnapshotCache & RollbackWatcher", "ArcSwap SnapshotHandle không khóa, SnapshotCache BLAKE3 & hoàn tác tự động"),
    "gap-exec": ("Deterministic executor, INV-18 DataLoader joins, MicroBatchCoalescer, SPMC hub & bend_fold", "Bộ thực thi tất định, gom lô DataLoader INV-18, MicroBatchCoalescer, SPMC hub & bend_fold"),
    "gap-s1": ("System-1 single-pass decision models (Laya, Jev 1.16.0 LTSafe, Gemini Decision 1 & 2, native gap-net HTTPS TLS)", "Mô hình System-1 1 lượt (Laya, Jev 1.16.0 LTSafe, Gemini Decision 1 & 2, HTTPS TLS qua gap-net)"),
    "gap-transport": ("HTTP/1.1+2, ThreadPerCore SO_REUSEPORT, HTTP/3 QUIC, embed-ipc (NDJSON+GAPB) & pre-parse caches", "HTTP/1.1+2, ThreadPerCore SO_REUSEPORT, HTTP/3 QUIC, embed-ipc (NDJSON+GAPB) & pre-parse caches"),
    "gap-mcp": ("Inbound MCP 2026-07-28 five-tool facade & outbound MCP connector", "Giao diện MCP 2026-07-28 cố định 5 tool & adapter gọi MCP ngoài"),
    "gap-a2a": ("A2A v1.0 + slash aliases, AgentCard, durable tasks & INV-20 hop guard", "A2A v1.0 (+ alias v0.2), AgentCard, task bền vững & chặn vòng lặp INV-20"),
    "gap-agui": ("AG-UI v1.0 /ag-ui SSE streams, human interrupts & <gap:untrusted> fence", "Luồng sự kiện AG-UI v1.0 /ag-ui SSE, chốt duyệt người dùng & vỏ untrusted"),
    "gap-ngc-openapi": ("OpenAPI 3.x REST connector with batched lookup pushdown", "Connector OpenAPI 3.x REST hỗ trợ đẩy tìm kiếm theo lô"),
    "gap-ngc-grpc": ("Dynamic gRPC & Protobuf reflection connector over gap-net", "Connector gRPC/Protobuf reflection chạy qua gap-net"),
    "gap-ngc-graphql": ("Federated GraphQL subgraph connector over gap-net", "Connector siêu đồ thị nhánh GraphQL từ xa chạy qua gap-net"),
    "gap-ngc-ndc": ("Hasura v3 OpenDD / NDC v0.2 bridge with tenant injection", "Cầu nối Hasura OpenDD / NDC v0.2 có tiêm TenantId & gom batch"),
    "gap-ngc-olap": ("Read-only default analytical connector with opt-in partition append", "Connector phân tích OLAP mặc định chỉ đọc kèm ghi nối phân vùng"),
    "gap-ngc-sql": ("Relational SQL schema projector & foreign-key @join batcher", "Connector SQL ánh xạ khóa ngoại & gom truy vấn @join"),
    "gap-ngc-surreal": ("BSL-free SurrealDB 3.x/4.x HTTP REST connector & INSIDE $ids foreach", "Connector SurrealDB 3.x/4.x sạch BSL qua HTTP & INSIDE $ids foreach"),
    "gap-ngc-cli": ("Sandboxed local CLI runner connector (zero shell injection)", "Connector chạy lệnh CLI trong sandbox cách ly an toàn"),
    "gap-ngc-code": ("40-language tree-sitter AST (incl. 10 FP lang-fp), vectorless graph & safe-Rust wasmi sandbox (ADR-061, ADR-067)", "Đồ thị AST 40 ngôn ngữ tree-sitter (gồm 10 FP lang-fp), vectorless & sandbox wasmi (ADR-061, ADR-067)"),
    "gap-ngc-vector": ("Zero-ML vector store connector (Qdrant/pgvector/Chroma) + Cedar pushdown", "Connector vector 0-ML (Qdrant/pgvector/Chroma) đẩy lọc Cedar trước ANN"),
    "gap-ngc-peer": ("Zero-ML NGC-042 multi-node peer connector with Sketch & hop trace", "Connector liên kết nhiều node GAP (NGC-042) với Sketch & vết hop INV-20"),
    "gap-ngc-browser": ("Zero-ML semantic-first browser AXTree & W3C WebMCP connector over pinned CDP WS", "Connector trình duyệt 0-ML ngữ nghĩa AXTree & W3C WebMCP qua CDP WS ghim DNS"),
    "gap-ngc-computer": ("Zero-ML sandboxed desktop accessibility connector (fixed-argv non-shell OS drivers)", "Connector desktop 0-ML cô lập theo AX tree (driver OS argv cố định không dùng shell)"),
    "gap-ngc-lsp": ("Zero-ML lazy sandboxed LSP bridge & guarded symbolic refactoring (ADR-062)", "Cầu nối LSP lười trong sandbox 0-ML & refactor ký hiệu có bảo vệ (ADR-062)"),
    "gap-ngc-docs": ("Zero-ML universal vectorless docs, Obsidian, 2-tier PDF/Office & live UNO .oxt (ADR-063, ADR-065)", "Adapter tài liệu vectorless 0-ML: Obsidian, PDF/Office 2 tầng & UNO .oxt (ADR-063, ADR-065)"),
    "gap-ngc-media": ("Zero-ML ArtifactRef timelines, cost-cap & AI video providers (ADR-064, ADR-066)", "Adapter media ArtifactRef 0-ML, giới hạn chi phí & video AI (ADR-064, ADR-066)"),
    "gap-server": ("Gateway assembler, TransportModeController (0-3 modes), embed-minimal & embed-ipc", "Bộ lắp ráp gateway, TransportModeController (0-3 chế độ), embed-minimal & embed-ipc"),
    "gap-cli": ("Unified `gap` binary (22 subcommands incl. `exec`, `ls`, `search`, `schema`, `decide`, `hub`)", "Binary `gap` hợp nhất (22 lệnh con gồm `exec`, `ls`, `search`, `schema`, `decide`, `hub`)"),
    "gap-conformance": ("Multi-protocol conformance harness & NGC certification kit", "Bộ kiểm tra tuân thủ đa giao thức & chứng nhận NGC"),
    "routebench": ("Discovery router quality, split-conformal ECE & calibration suite", "Bộ đo chất lượng định tuyến khám phá & độ hiệu chuẩn split-conformal"),
    "gapbench": ("GAP-Bench token savings & deterministic M8/M9/M16/M17 release benchmark suite", "Bộ đo tiết kiệm token GAP-Bench & bộ đo release M8/M9/M16/M17 xác thực"),
    "enrichment-bench": ("Control-plane schema extraction & LLM enrichment evaluation suite", "Bộ đo chất lượng trích xuất schema & làm giàu metadata"),
    "gap-testkit": ("Shared chaos injectors & mock servers (prohibited from prod binaries)", "Thư viện chaos test & mock dùng chung (cấm nhúng vào bản production)"),
}


def parse_crates_matrix() -> list[dict]:
    """Read workspace crate layering dynamically from `tools/layers.toml` & `Cargo.toml`."""
    layers_cfg = tomllib.loads(LAYERS_TOML.read_text(encoding="utf-8"))
    cargo_cfg = tomllib.loads(CARGO_TOML.read_text(encoding="utf-8"))
    layers: dict[str, int] = layers_cfg["layers"]
    exempt_dev = set(layers_cfg.get("exempt_dev", {}).get("crates", []))
    no_ml = set(layers_cfg["forbidden"]["no_ml"])
    ml_crates = set(layers_cfg["forbidden"]["ml_crates"])
    deps_tbl = cargo_cfg["workspace"]["dependencies"]

    # Include bench/* crates too
    ws_paths: dict[str, str] = {}
    for k, v in deps_tbl.items():
        if k.startswith("gap-") and isinstance(v, dict) and "path" in v:
            ws_paths[k] = str(v["path"])
    ws_paths["routebench"] = "bench/routebench"
    ws_paths["gapbench"] = "bench/gapbench"
    ws_paths["enrichment-bench"] = "bench/enrichment"

    rows = []
    for name in list(layers.keys()) + sorted(exempt_dev):
        if name in exempt_dev:
            lvl_num = 99
            lvl_lbl = "Dev"
        else:
            lvl_num = layers[name]
            lvl_lbl = f"L{lvl_num}"
        if name in exempt_dev:
            arc_tag = "dev-only"
        elif name in no_ml:
            arc_tag = "0-ML (ARC-002)"
        elif name in ml_crates:
            arc_tag = "ML / S1"
        else:
            arc_tag = "infra / facade"
        role_en, role_vi = CRATE_ROLES.get(name, ("Workspace crate.", "Crate trong workspace."))
        rows.append(
            {
                "name": name,
                "layer_num": lvl_num,
                "layer": lvl_lbl,
                "path": ws_paths.get(name, name),
                "arc": arc_tag,
                "role_en": role_en,
                "role_vi": role_vi,
            }
        )
    rows.sort(key=lambda r: (r["layer_num"], r["name"]))
    assert len(rows) == 43, f"Expected 43 workspace crates, got {len(rows)}"
    return rows


# 18 unified backend protocols across 16 NGC crates + MCP + A2A (gap-core/src/config.rs + ADR-040..067)
PROTOCOL_MATRIX = [
    ("OpenAPI 3.x REST", "`openapi`", "`gap-ngc-openapi`", "T0 / T1 / T2", "`x-gap-in-param` batching, OAuth/API key"),
    ("GraphQL Subgraph", "`graphql`", "`gap-ngc-graphql`", "T0 / T1 / T2", "Federation v2 ingest + batched entity/root fetch"),
    ("Relational SQL", "`sql`", "`gap-ngc-sql`", "T0 / T1", "Foreign-key projector + bounded `IN (...)` joins"),
    ("gRPC / Protobuf", "`grpc`", "`gap-ngc-grpc`", "T0 / T1", "Server reflection + deadline propagation (`INV-12`)"),
    ("Sandboxed CLI", "`cli`", "`gap-ngc-cli`", "T1 / T2", "Argv allowlist, zero shell interpolation, timeout"),
    ("Code / Tree-Sitter AST", "`code`", "`gap-ngc-code`", "T0 / T1", "24-lang AST (`lang-extended`) + safe-Rust `wasmi` sandbox (`ADR-061`, `ADR-067`)"),
    ("Vector Store", "`vector`", "`gap-ngc-vector`", "T0 / T1", "Qdrant/pgvector/Chroma + Cedar filter before ANN (`ADR-030`)"),
    ("Hasura NDC v0.2", "`ndc`", "`gap-ngc-ndc`", "T0 / T1", "Tenant injection + 1-RT `variables[]` foreach (`ADR-038`)"),
    ("Analytical OLAP", "`olap`", "`gap-ngc-olap`", "T0 / T1", "Read-only default + `GAP_PARTITION_KEY_REQUIRED` (`ADR-039`)"),
    ("SurrealDB 3.x & 4.x", "`surreal`", "`gap-ngc-surreal`", "T0 / T1", "BSL-free HTTP REST + `INSIDE $ids` batching (`ADR-040`)"),
    ("Federated Peer GAP", "`peer`", "`gap-ngc-peer`", "T2 default", "mTLS/SPIFFE + zero token passthrough + `INV-20` (`ADR-032`)"),
    ("Model Context Protocol", "`mcp`", "`gap-mcp`", "T1 / T2", "Outbound MCP client + inbound 651-token 5-tool server"),
    ("Agent2Agent (A2A v1.0)", "`a2a`", "`gap-a2a`", "T2 default", "JSON-RPC v1.0 & v0.2 slash aliases + AgentCard (`ADR-046`)"),
    ("Browser AXTree & WebMCP", "`browser`", "`gap-ngc-browser`", "T2 default", "Pinned RFC 6455 CDP WS, WebMCP hints, `typeSecret` (`ADR-055`)"),
    ("Desktop Accessibility", "`computer`", "`gap-ngc-computer`", "T2 default", "Sandboxed default, non-shell AX drivers, denylist (`ADR-056`)"),
    ("Sandboxed LSP Bridge", "`lsp`", "`gap-ngc-lsp`", "T1 / T2", "Lazy spawn, pinned non-shell binary, `gap-approval-v2` refactor (`ADR-062`)"),
    ("Vectorless Docs / Obsidian / PDF / Office", "`docs`", "`gap-ngc-docs`", "T1 / T2", "Obsidian `.canvas`, pure-Rust PDF/OOXML, live LibreOffice UNO `.oxt` (`ADR-063`, `ADR-065`)"),
    ("Media Artifacts & Timeline", "`media`", "`gap-ngc-media`", "T1 / T2", "`ArtifactRef`, cost-cap, `ComfyUI`/`Veo`/`Kling`/`OmniStudio` (`ADR-064`, `ADR-066`)"),
]


CONCEPT_ENTRIES = [
    {
        "id": "concept-three-planes",
        "topic": "plane",
        "cat_en": "Architecture Plane",
        "cat_vi": "Mặt phẳng Kiến trúc",
        "title_en": "Three-Plane Separation (Execution / Discovery / Control)",
        "title_vi": "Tách Biệt 3 Mặt Phẳng (Thực thi / Khám phá / Kiểm soát)",
        "body_en": "Typed GAP-QL execution stays 100% deterministic with zero ML crates (ARC-002), while Discovery serves advisory L0/L1/L2 suggestions and Control compiles shadow snapshots offline before atomic swap (ADR-003).",
        "body_vi": "Đường thực thi GAP-QL hoàn toàn tất định và sạch ML (ARC-002), mặt phẳng Khám phá chỉ đưa gợi ý xếp hạng, còn mặt phẳng Kiểm soát biên dịch snapshot ngầm trước khi tráo nguyên tử (ADR-003).",
        "specs": ["ARC-001", "ARC-002", "ADR-003", "INV-03"],
        "backlinks": [
            ("architecture", "three-planes-diagram", "Three-Plane Architecture", "Kiến trúc 3 Mặt phẳng"),
            ("wiki-errors-and-crates", "crate-matrix", "43-Crate Layer Matrix", "Ma trận 43 Crate"),
        ],
    },
    {
        "id": "concept-arcswap-snapshot",
        "topic": "plane",
        "cat_en": "Runtime State",
        "cat_vi": "Trạng thái Runtime",
        "title_en": "Wait-Free ArcSwap Snapshots & Generation Pinning",
        "title_vi": "Snapshot ArcSwap Không Khóa & Ghim Thế Hệ Request",
        "body_en": "Every incoming request pins one immutable SnapshotHandle generation (~15 ns) from AuthN to completion (INV-01). No Mutex or RwLock guard ever crosses .await on hot read paths (INV-02), and RollbackWatcher reverts unhealthy swaps automatically.",
        "body_vi": "Mọi request ghim một thế hệ Snapshot bất biến (~15 ns) suốt vòng đời từ AuthN đến khi trả kết quả (INV-01). Không bao giờ giữ Mutex/RwLock qua .await trên đường đọc nóng (INV-02).",
        "specs": ["INV-01", "INV-02", "INV-16", "ADR-009"],
        "backlinks": [
            ("architecture", "lock-free-snapshots", "Lock-Free Snapshots", "Cơ chế ArcSwap Không Khóa"),
            ("cli-and-ops", "cli-and-runbooks", "AutoRollback Runbook", "Runbook Hoàn tác Snapshot"),
        ],
    },
    {
        "id": "concept-progressive-disclosure",
        "topic": "discovery",
        "cat_en": "Token Economics",
        "cat_vi": "Kinh tế Token",
        "title_en": "Progressive Disclosure (651-Token Ceiling: L0 / L1 / L2)",
        "title_vi": "Khám Phá Lũy Tiến (Trần 651 Tokens: L0 / L1 / L2)",
        "body_en": "Instead of dumping 200k+ tool tokens into LLM prompts, MCP tools/list exposes 5 fixed meta-tools (651 tokens) so agents inspect L0 __metaGraph, run L1 __search, and hydrate L2 __type SDL on demand.",
        "body_vi": "Thay vì nhồi hàng trăm nghìn token schema vào prompt, MCP tools/list khóa cứng ở 5 meta-tool (651 tokens) để Agent xem L0 __metaGraph, tìm kiếm L1 __search và tải kiểu L2 __type đúng lúc cần.",
        "specs": ["ADR-010", "GQL-022", "INV-05"],
        "backlinks": [
            ("progressive-disclosure", "three-levels-walkthrough", "L0 -> L1 -> L2 Walkthrough", "Quy trình L0 -> L1 -> L2"),
            ("what-is-gap", "the-four-problems", "Why Flat Tool Lists Break", "Vì sao Danh sách Phẳng Vỡ trận"),
        ],
    },
    {
        "id": "concept-visibility-before-rank",
        "topic": "discovery",
        "cat_en": "Discovery Security",
        "cat_vi": "Bảo mật Khám phá",
        "title_en": "Visibility-Before-Rank (Cedar Bitset + Universal [embeddings])",
        "title_vi": "Lọc Quyền Trước Xếp Hạng (Bitset Cedar & [embeddings])",
        "body_en": "Discovery never reveals unauthorized fields: caller visibility bitsets filter candidate operations before BM25 + HNSW scoring (INV-05). Local/cloud [embeddings] sanitize inputs, lock dimensions, and degrade to BM25 cleanly (INV-17).",
        "body_vi": "Bộ tìm kiếm luôn lọc theo quyền Cedar của người gọi trước khi tính điểm BM25 + HNSW (INV-05). Khối [embeddings] khóa chiều vector, ghim DNS và tự hạ cấp về BM25 mượt mà nếu lỗi (INV-17).",
        "specs": ["INV-05", "INV-17", "ADR-045", "ING-039"],
        "backlinks": [
            ("progressive-disclosure", "visibility-before-rank", "Visibility-Before-Rank", "Lọc Quyền Trước Xếp hạng"),
            ("zero-trust", "embeddings-security-posture", "Embeddings Security", "Bảo mật [embeddings]"),
        ],
    },
    {
        "id": "concept-system1-decide",
        "topic": "discovery",
        "cat_en": "Zero-Prose AI",
        "cat_vi": "Quyết định 0-Token",
        "title_en": "System-1 Decision Models v2 & Query.gap.decide",
        "title_vi": "Mô Hình Quyết Định System-1 v2 & Query.gap.decide",
        "body_en": "Single-pass non-generative classifiers (Laya, TypeSafe Jev 1.16.0 LTSafe jev-1.16.0, Google gemini_decisions / gemini-decision-2 + gemini-decision-1 compat) power routing abstention (ADR-008) and Query.gap.decide with optional 2-key {true, false} NOUL criteria, object/string score.legend, full [0, 1] noul, spread-aware score.confidence, usage.total_input_tokens (0 output tokens), native gap-net HTTPS TLS (tls_ca_secret, use_system_ca_bundle, pqc_tls_mode), fail-closed INV-17 fallback, RTE-067 CalibrationTable invalidation, and gap doctor checks.",
        "body_vi": "Các bộ phân loại System-1 không sinh chữ (Laya, TypeSafe Jev 1.16.0 LTSafe jev-1.16.0, Google gemini_decisions / gemini-decision-2 kèm tương thích gemini-decision-1) phục vụ điểm dừng split-conformal (ADR-008) và API Query.gap.decide với tiêu chí NOUL 2 khóa {true, false}, score.legend dạng object/string, noul đầy đủ [0, 1], score.confidence theo phân bố, usage.total_input_tokens (0 token sinh chữ), HTTPS TLS qua gap-net (tls_ca_secret, use_system_ca_bundle, pqc_tls_mode), hạ cấp fail-closed INV-17, xóa CalibrationTable RTE-067 và chẩn đoán gap doctor.",
        "specs": ["ADR-008", "ADR-028", "ADR-046", "ADR-054"],
        "backlinks": [
            ("routers-and-http3", "baseline-vs-s1", "System-1 Routers", "Định tuyến System-1"),
            ("facades-and-hosts", "a2a-and-agui", "A2A & Decision Bridge", "Cầu nối A2A & Quyết định"),
        ],
    },
    {
        "id": "concept-gapql-joins-fold",
        "topic": "plane",
        "cat_en": "Query Planning",
        "cat_vi": "Lập Kế hoạch Truy vấn",
        "title_en": "DataLoader @join Batching & Confluent Tree-Fold (bend_fold)",
        "title_vi": "Gom Lô DataLoader @join & Cây Thu Gọn Hợp Lưu (bend_fold)",
        "body_en": "Every cross-branch @join dispatches at most ceil(unique_keys / max_batch) calls per RHS branch to eliminate N+1 waterfalls (INV-18), while pure-read foreach batches fold chunks concurrently without locks (ADR-044).",
        "body_vi": "Mỗi liên kết @join liên nhánh chỉ gửi tối đa ceil(unique_keys / max_batch) batch tới nhánh đích (INV-18), còn batch thuần đọc được xử lý song song theo cây hợp lưu không khóa (ADR-044).",
        "specs": ["INV-18", "INV-06", "ADR-012", "ADR-044"],
        "backlinks": [
            ("gap-ql-and-joins", "dataloader-batching", "DataLoader Batching", "Cơ chế Gom lô DataLoader"),
            ("gap-ql-and-joins", "static-dataflow-pipelines", "Static Pipelines & bend_fold", "Pipeline Tĩnh & bend_fold"),
        ],
    },
    {
        "id": "concept-cedar-trust-tiers",
        "topic": "security",
        "cat_en": "Authorization",
        "cat_vi": "Phân quyền Tất định",
        "title_en": "Trust Tiers (T0/T1/T2) & Deterministic Cedar Policies",
        "title_vi": "Phân Hạng Tin Cậy (T0/T1/T2) & Chính Sách Cedar Mặc Định Từ Chối",
        "body_en": "Authorization is a pure mathematical function of (principal, action, resource, context, policy_ver) evaluated after planning (INV-04). T2 peer/untrusted branches execute sandboxed and cannot cross-trust join (INV-07).",
        "body_vi": "Phân quyền là hàm thuần code dựa trên (principal, action, resource, context, policy_ver) sau bước lập kế hoạch (INV-04). Nhánh T2 bị cô lập trong sandbox và cấm join chéo vùng tin cậy (INV-07).",
        "specs": ["INV-04", "INV-07", "ADR-013", "ADR-014"],
        "backlinks": [
            ("zero-trust", "trust-tiers-cedar", "Trust Tiers & Cedar", "T0/T1/T2 & Luật Cedar"),
            ("agent-skill", "download-bundle", "Starter Cedar Policy", "Mẫu Chính sách Cedar"),
        ],
    },
    {
        "id": "concept-pqc-and-receipts",
        "topic": "security",
        "cat_en": "Post-Quantum Crypto",
        "cat_vi": "Mật mã Hậu lượng tử",
        "title_en": "Pure-Rust PQC TLS 1.3 (X25519MLKEM768), W3C Receipts & Anti-Harvesting",
        "title_vi": "TLS 1.3 Hậu Lượng Tử Thuần Rust, Biên Nhận W3C VC & Chống Vét Schema",
        "body_en": "gap-sec and gap-net enforce pure-Rust FIPS 203/204 cryptography, minimum 4096-bit RSA blocks, DNS-pinned EgressGuard SSRF checks, SEC-041 secret redaction, offline W3C VC v2.0 receipts (ADR-041), and production anti-typo recon (GQL-063/064).",
        "body_vi": "gap-sec và gap-net triển khai mật mã PQC FIPS 203/204 thuần Rust, chặn RSA < 4096-bit, EgressGuard ghim DNS chống SSRF, che bí mật SEC-041, biên nhận W3C VC v2.0 ký ML-DSA-65 (ADR-041) và khóa dò schema (ADR-043).",
        "specs": ["ADR-041", "ADR-043", "SEC-112", "REC-011"],
        "backlinks": [
            ("zero-trust", "m8-receipts-hardening", "PQC & Receipts Hardening", "Cứng hóa PQC & Biên nhận"),
            ("production-config", "tutorials-pqc-surreal", "PQC Config Tutorial", "Hướng dẫn Cấu hình PQC"),
        ],
    },
    {
        "id": "concept-13-protocols-ngc",
        "topic": "connectors",
        "cat_en": "Connectivity",
        "cat_vi": "Kết nối Dữ liệu",
        "title_en": "18 Unified Protocols across 16 NGC Adapters + MCP & A2A",
        "title_vi": "18 Giao Thức Hợp Nhất Qua 16 Adapter NGC, MCP & A2A",
        "body_en": "Every backend protocol—OpenAPI, GraphQL, SQL, gRPC, sandboxed CLI, Code AST, Vector, Hasura NDC v0.2, OLAP, BSL-free SurrealDB 3/4, Federated Peer, Browser AXTree/WebMCP, Desktop AX, LSP, Docs/Obsidian/PDF/Office, Media, MCP, and A2A v1.0—streams bounded frames over L2 gap-net with zero ML on the request path (ARC-002).",
        "body_vi": "Mọi nguồn dữ liệu—OpenAPI, GraphQL, SQL, gRPC, CLI sandbox, AST mã nguồn, Vector, Hasura NDC, OLAP, SurrealDB 3/4, Peer GAP, Browser AXTree/WebMCP, Desktop AX, LSP, Docs/Obsidian/PDF/Office, Media, MCP và A2A v1.0—đều chạy không ML trên đường thực thi (ARC-002).",
        "specs": ["ADR-030", "ADR-055", "ADR-062", "ADR-063", "ADR-064", "ADR-065", "ADR-066", "ADR-067"],
        "backlinks": [
            ("connectors-overview", "six-connectors", "NGC Connectors Overview", "Tổng quan 16 NGC Adapter"),
            ("wiki-errors-and-crates", "protocol-matrix", "18-Protocol Comparison Matrix", "Ma trận 18 Giao thức"),
        ],
    },
    {
        "id": "concept-embed-mesh",
        "topic": "federation",
        "cat_en": "App Embedding",
        "cat_vi": "Nhúng Ứng dụng Native",
        "title_en": "EmbeddedGatewayBuilder (embed-minimal), Direct InProcess & Hot Registration",
        "title_vi": "Nhúng In-Process (embed-minimal), Route Tường Minh & Đăng Ký Nhánh Nóng",
        "body_en": "Rust/Tauri hosts embed GAP with minimal crates (embed-minimal), compose Axum routers safely via routes_explicit(), invoke execute()/decide() in-process with zero gRPC duplex hop, swap branches atomically (INV-02), and wire text-agent handlers on /a2a (ADR-047).",
        "body_vi": "Ứng dụng Rust/Tauri nhúng GAP gọn nhẹ qua feature embed-minimal, ghép router an toàn bằng routes_explicit(), gọi trực tiếp execute()/decide(), thêm/gỡ nhánh nóng không khóa và gắn agent xử lý văn bản lên /a2a (ADR-047).",
        "specs": ["ADR-046", "ADR-047", "FED-013", "FED-014"],
        "backlinks": [
            ("install-and-rust-sdk", "embed-mesh-v2", "Embed Mesh & SDK Guide", "Hướng dẫn Nhúng Mesh v2"),
            ("facades-and-hosts", "a2a-and-agui", "A2A & AG-UI Facades", "Giao diện A2A & AG-UI"),
        ],
    },
    {
        "id": "concept-canonical-errors",
        "topic": "decisions",
        "cat_en": "Protocol Contract",
        "cat_vi": "Hợp đồng Lỗi",
        "title_en": "49 Canonical GAP_* Wire Error Codes & 12 Error Classes",
        "title_vi": "49 Mã Lỗi Chuẩn GAP_* & 12 Nhóm Phân Loại",
        "body_en": "All runtime errors map cleanly from gap_core::error::ErrorCode to extensions.code (GAP_*) across 12 ErrorClasses (Request, Limits, Load, Time, Security, Discovery, Execution, Joins, Mutation, TasksPeers, Composition, Internal) without leaking raw internal panics or stack traces.",
        "body_vi": "Mọi lỗi vận hành đều chuẩn hóa qua gap_core::error::ErrorCode (extensions.code) thuộc 12 ErrorClass, giúp agent và client xử lý retry/abstention nhất quán mà không bao giờ lộ chi tiết nội bộ.",
        "specs": ["ADR-023", "INV-20", "GQL-063", "DATA-003"],
        "backlinks": [
            ("wiki-errors-and-crates", "error-codes", "All 49 GAP_* Error Codes", "Tra cứu Trọn bộ 49 Mã lỗi"),
            ("invariants-and-glossary", "invariants-matrix", "20 Normative Invariants", "20 Bất biến Hệ thống"),
        ],
    },
    {
        "id": "concept-multimode-ipc-lan",
        "topic": "federation",
        "cat_en": "Transports & LAN",
        "cat_vi": "Truyền tải & LAN",
        "title_en": "0-3 Hot-Toggle Modes, Local IPC & Offline PQC LAN (lan+pqc://)",
        "title_vi": "0-3 Chế độ Truyền tải Động, IPC Cục bộ & LAN PQC Ngoại tuyến",
        "body_en": "TransportModeController toggles local_ipc (0700/0600 UDS + peercred, npipe, idle-TTL stdio, fixed-argv ssh), offline_lan (ML-DSA-65 + Ed25519 over X25519MLKEM768 with RFC 10073 SAS/QR TOFU defaulting to T2), and http_server over uniform GAP-QL and TransportOrigin provenance (ADR-048, ADR-049).",
        "body_vi": "TransportModeController bật/tắt nóng 0-3 chế độ local_ipc (UDS 0700/0600 + peercred, npipe, stdio, ssh), offline_lan (ML-DSA-65 + Ed25519 qua X25519MLKEM768 cùng ghép cặp RFC 10073 SAS/QR mặc định T2) và http_server trên cùng một lõi GAP-QL và thuộc tính TransportOrigin (ADR-048, ADR-049).",
        "specs": ["ADR-048", "ADR-049", "OPS-050", "FED-024"],
        "backlinks": [
            ("install-and-rust-sdk", "embed-mesh-v2", "embed-ipc & Multi-Mode SDK", "SDK embed-ipc & Đa chế độ"),
            ("production-config", "multimode-and-scale", "Multi-Mode & Scale Config", "Cấu hình Đa chế độ & Scale"),
        ],
    },
    {
        "id": "concept-scale-caches-distributed",
        "topic": "plane",
        "cat_en": "Caches & Scale",
        "cat_vi": "Bộ nhớ đệm & Scale",
        "title_en": "Warm SnapshotCache, Cedar-Scoped ResponseCache & 4-Trait Distributed Store",
        "title_vi": "SnapshotCache Ấm, ResponseCache Theo Quyền Cedar & Store Phân tán 4-Trait",
        "body_en": "SnapshotCache persists BLAKE3-verified snapshots atomically for fast cold starts (OPS-054). Opt-in Moka ResponseCache isolates reads by tenant/snapshot/policy/visibility/transport_origin and invalidates on branch mutations (RUN-097..099), alongside cluster_replicas quotas and 4-trait CAS DistributedStore parity (ADR-050).",
        "body_vi": "SnapshotCache lưu snapshot đã kiểm băm BLAKE3 để khởi động nhanh (OPS-054). ResponseCache Moka tùy chọn cô lập theo tenant/snapshot/policy/quyền nhìn/transport_origin và tự xóa theo nhánh khi mutate (RUN-097..099), đi kèm hạn mức cluster_replicas và 4 trait CAS DistributedStore (ADR-050).",
        "specs": ["ADR-048", "ADR-050", "OPS-054", "RUN-097"],
        "backlinks": [
            ("architecture", "lock-free-snapshots", "Snapshots & Warm Cache", "Snapshot & Cache Khởi động"),
            ("production-config", "multimode-and-scale", "ResponseCache & Quotas", "ResponseCache & Hạn mức Cụm"),
        ],
    },
    {
        "id": "concept-agent-skill-pack",
        "topic": "federation",
        "cat_en": "Developer DX",
        "cat_vi": "Công cụ Cho AI Agent",
        "title_en": "agentskills.io Developer Skill Bundle (gap-protocol.zip)",
        "title_vi": "Gói Skill Cho AI Coding Agent (gap-protocol.zip)",
        "body_en": "A validated 9-file agentskills.io bundle teaching Antigravity, Claude Code, Cursor, OpenCode, Codex, and Pi exact GAP v2.3.0 starter configs (18 protocols, 40 AST langs incl. 10 FP + wasmi sandbox & examples/wasm-grammar-pack/, live LibreOffice UNO .oxt, AI video providers, [a2a] dual-tier profiles, lsp/docs/media, [engine] AdaptiveEngineConfig, OPT-001..016), zero-unsafe 43/43 workspace notes, [router] System-1 v2 / TLS settings, LMAX runtime/cache profiles, Cedar templates, and Rust embed patterns—distinct from the slim 651-token runtime MCP catalog.",
        "body_vi": "Bộ skill 9 tệp chuẩn agentskills.io giúp các trợ lý AI viết đúng cấu hình gap.toml v2.3.0 (18 giao thức, 40 ngôn ngữ AST gồm 10 FP + wasmi sandbox & examples/wasm-grammar-pack/, LibreOffice UNO .oxt, provider video AI, [a2a] 2 tầng, lsp/docs/media, [engine] AdaptiveEngineConfig, OPT-001..016), lưu ý 43/43 crate không unsafe, [router] System-1 v2 / TLS, chế độ truyền tải/LMAX/cache, chính sách Cedar và mã nhúng Rust—tách biệt rạch ròi với 5 tool MCP gọn nhẹ (651 tokens) lúc chạy thật.",
        "specs": ["CMP-029", "SEC-114", "OPS-053", "OPT-016"],
        "backlinks": [
            ("agent-skill", "download-bundle", "Download AI Agent Skill", "Tải Gói Agent Skill (.zip)"),
            ("install-and-rust-sdk", "agent-skill-install", "CLI & SDK Installation", "Hướng dẫn Cài đặt CLI & SDK"),
        ],
    },
    {
        "id": "concept-adaptive-filters-m21",
        "topic": "security",
        "cat_en": "Adaptive Engine (M21)",
        "cat_vi": "Động cơ Thích ứng (M21)",
        "title_en": "Negative-Only Probabilistic Filters & Idempotency Shield (OPT-001..005, OPT-012)",
        "title_vi": "Bộ lọc Xác suất Chỉ Phủ định & Lá chắn Idempotency (OPT-001..005, OPT-012)",
        "body_en": "SplitBlockBloomFilter (256-bit blocks, 4 MiB cap), BinaryFuse8Filter (auto-fallback to SBBF), CSPRNG-salted CountMinSketch, 10-bit HyperLogLog, and dual-window RotatingNegativeShield strictly prove absence (0% FN) and never emit Allow or bypass Cedar (INV-04, INV-09). Fronts SQLite IdempotencyStore (100.00% fresh DB bypass, 163.0 ns p50) and Bloom semi-joins (-94.24% wire bytes).",
        "body_vi": "SplitBlockBloomFilter (block 256-bit, tối đa 4 MiB), BinaryFuse8Filter (tự quay về SBBF), CountMinSketch băm CSPRNG, HyperLogLog 10-bit và RotatingNegativeShield cửa sổ kép chỉ chứng minh sự vắng mặt (0% FN), tuyệt đối không tự cấp Allow hay bỏ qua Cedar (INV-04, INV-09). Đứng trước SQLite IdempotencyStore (bỏ qua 100,00% DB ở khóa mới, 163,0 ns p50) và Bloom semi-join (-94,24% wire).",
        "specs": ["ADR-057", "OPT-001", "OPT-002", "OPT-012"],
        "backlinks": [
            ("invariants-and-glossary", "opt-rules-matrix", "OPT-001..016 Rules", "Bảng OPT-001..016"),
            ("releases-and-benchmarks", "m21-benchmarks", "M21 Benchmark Tables", "Bảng Đo M21"),
        ],
    },
    {
        "id": "concept-hw-profile-slot-pool",
        "topic": "plane",
        "cat_en": "Adaptive Engine (M21)",
        "cat_vi": "Động cơ Thích ứng (M21)",
        "title_en": "HardwareProfile, Zero-Alloc SlotPoolRing & Columnar SoA (OPT-006, OPT-007, OPT-013)",
        "title_vi": "HardwareProfile, SlotPoolRing Không Cấp phát & Bảng SoA (OPT-006, OPT-007, OPT-013)",
        "body_en": "HardwareProfile::detect() probes SIMD tier, cores, and cache-line width once at startup to feed deterministic zero-ML AdaptiveSelector decisions and [engine] config (checked by gap doctor engine.adaptive). SlotPoolRing recycles Arc buffers in safe Rust (4.8 M ops/s, 100.00% pointer stability), while ColumnarSoaTable cuts RAM 70.49% losslessly.",
        "body_vi": "HardwareProfile::detect() nhận diện SIMD, số lõi và cache line một lần lúc khởi động cho bộ chọn tất định AdaptiveSelector và cấu hình [engine] (kiểm tra qua gap doctor engine.adaptive). SlotPoolRing tái sử dụng Arc trong Rust an toàn (4,8 M ops/s, ổn định 100,00%), còn ColumnarSoaTable giảm 70,49% RAM không mất mát.",
        "specs": ["ADR-058", "OPT-006", "OPT-007", "OPT-013"],
        "backlinks": [
            ("invariants-and-glossary", "opt-rules-matrix", "OPT-001..016 Rules", "Bảng OPT-001..016"),
            ("releases-and-benchmarks", "m21-benchmarks", "M21 Benchmark Tables", "Bảng Đo M21"),
        ],
    },
    {
        "id": "concept-m21-hotpaths",
        "topic": "discovery",
        "cat_en": "Adaptive Engine (M21)",
        "cat_vi": "Động cơ Thích ứng (M21)",
        "title_en": "Aho-Corasick Redactor, Cedar Bitsets, SQ8/CSR-HNSW, WAND & MPHF (OPT-008..011)",
        "title_vi": "Redactor Aho-Corasick, Bitset Cedar, SQ8/CSR-HNSW, WAND & MPHF (OPT-008..011)",
        "body_en": "Immutable lock-free Aho-Corasick Redactor hits 8.19x (108.65 MiB/s); Cedar equivalence-class bitsets hit 61.51x (54.9 ns/res, 20 policies; 13.25x / 53.3 ns/res on 3-policy fixture) with zero mismatches; SQ8 (28.13% f32), mean-centered Binary (3.13% f32), and CSR-HNSW (90.4 us, 10,912.5 QPS) preserve R@10 1.0000; Block-Max WAND BM25 hits 58.11x; SnapshotSymbolTable MPHF gives wait-free O(1) lookup.",
        "body_vi": "Redactor Aho-Corasick không khóa đạt 8,19x (108,65 MiB/s); bitset lớp tương đương Cedar đạt 61,51x (54,9 ns/res trên 20 policy; 13,25x / 53,3 ns/res trên fixture 3 policy) không sai lệch; SQ8 (28,13% f32), Binary chuẩn hóa trung bình (3,13% f32) và CSR-HNSW (90,4 us, 10.912,5 QPS) giữ nguyên R@10 1.0000; Block-Max WAND BM25 nhanh 58,11x; SnapshotSymbolTable MPHF tra cứu O(1) không khóa.",
        "specs": ["ADR-059", "OPT-008", "OPT-009", "OPT-010", "OPT-011"],
        "backlinks": [
            ("invariants-and-glossary", "opt-rules-matrix", "OPT-001..016 Rules", "Bảng OPT-001..016"),
            ("releases-and-benchmarks", "m21-benchmarks", "M21 Benchmark Tables", "Bảng Đo M21"),
        ],
    },
]


def render_wiki_graph_svg(lang: str) -> str:
    """Render an interactive 6-hub Knowledge Graph SVG (`#wiki-graph-svg`) with strict 4px geometry."""
    if lang == "en":
        title = "GAP Interactive Knowledge Graph (Click any node to filter Wiki)"
        desc = "Six linked architecture hubs: Execution Plane, Discovery Plane, Zero-Trust Security, 18 Protocols, Multi-Mode & Embed Mesh, and 67 ADRs / 49 Errors / 43 Crates."
        cap = "Interactive Knowledge Graph: click any domain node (or press Enter) to filter both Concepts and Architecture Decision Records below."
        nodes = [
            ("plane", 24, 20, "1. Execution Plane", "M21 Pool · LMAX · ArcSwap"),
            ("discovery", 328, 20, "2. Discovery (651 tok)", "AST Tree · WAND · S1 v2"),
            ("security", 632, 20, "3. Zero-Trust & PQC", "AC Redact · Bloom · Cedar"),
            ("connectors", 24, 196, "4. 18 Protocols (16 NGC)", "LSP · Docs · Media · Surreal"),
            ("federation", 328, 196, "5. Multi-Mode & A2A", "Profiles · GAPB · Thread/Core"),
            ("decisions", 632, 196, "6. 67 ADRs · 49 Errors", "43 Crates · OPT-001..016"),
        ]
        reset_lbl = "Reset Filter (Show All)"
    else:
        title = "Đồ Thị Tri Thức Tương Tác GAP (Bấm nút để lọc Wiki)"
        desc = "Sáu trụ cột kiến trúc liên kết: Mặt phẳng Thực thi, Mặt phẳng Khám phá, Bảo mật Zero-Trust, 18 Giao thức, Đa Chế độ & A2A, và 67 ADR / 49 Mã lỗi / 43 Crates."
        cap = "Đồ thị Tri thức Tương tác: nhấn vào từng khối miền kiến trúc để lọc đồng thời Mục từ Khái niệm và Bảng 67 ADR bên dưới."
        nodes = [
            ("plane", 24, 20, "1. Thực thi (0-ML)", "M21 Pool · LMAX · ArcSwap"),
            ("discovery", 328, 20, "2. Khám phá (651 tok)", "AST Tree · WAND · S1 v2"),
            ("security", 632, 20, "3. Bảo mật & PQC", "AC Redact · Bloom · Cedar"),
            ("connectors", 24, 196, "4. 18 Giao thức (16 NGC)", "LSP · Docs · Media · Surreal"),
            ("federation", 328, 196, "5. Đa Chế độ & A2A", "Profiles · GAPB · Thread/Core"),
            ("decisions", 632, 196, "6. 67 ADR · 49 Mã lỗi", "43 Crates · OPT-001..016"),
        ]
        reset_lbl = "Bỏ lọc (Hiện tất cả)"

    edges = """
      <g stroke="var(--border)" stroke-width="2" fill="none">
        <path d="M 288 64 L 328 64" />
        <path d="M 592 64 L 632 64" />
        <path d="M 156 108 L 156 196" />
        <path d="M 460 108 L 460 196" />
        <path d="M 764 108 L 764 196" />
        <path d="M 288 240 L 328 240" />
        <path d="M 592 240 L 632 240" />
        <path d="M 288 88 L 328 212" stroke-dasharray="4 4" />
        <path d="M 632 88 L 592 212" stroke-dasharray="4 4" />
      </g>
    """
    node_svg = []
    for topic, rx, ry, heading, sub in nodes:
        cx = rx + 132
        node_svg.append(
            f'<g class="wiki-graph-node" tabindex="0" role="button" data-wiki-topic="{esc(topic)}" aria-label="{esc(heading)}">'
            f'<rect class="wiki-node-box" x="{rx}" y="{ry}" width="264" height="88" rx="12" fill="var(--surface)" stroke="var(--accent)" stroke-width="1.5" />'
            f'<text x="{cx}" y="{ry + 36}" text-anchor="middle" font-size="13" font-weight="700" fill="var(--text)">{esc(heading)}</text>'
            f'<text x="{cx}" y="{ry + 62}" text-anchor="middle" font-size="11" fill="var(--muted)">{esc(sub)}</text>'
            f"</g>"
        )

    inner = edges + "".join(node_svg)
    fig = render_svg_figure(
        slug="wiki-graph",
        title=title,
        desc=desc,
        viewbox="0 0 920 308",
        width=920,
        height=308,
        inner_svg=inner,
        caption=cap,
        extra_cls="wiki-graph-figure",
        svg_id="wiki-graph-svg",
    )
    return fig + f'<div class="wiki-graph-reset-wrap"><button type="button" class="btn btn-sm wiki-topic-reset" data-wiki-topic="all">{esc(reset_lbl)}</button></div>'


def render_wiki_concept_explorer(lang: str) -> str:
    """Render searchable filter controls + A-Z concept cards with backlinks (`#wiki-concept-grid`)."""
    adrs = parse_adrs()
    if lang == "en":
        lbl_search = "Filter concepts & 67 ADRs by keyword, spec ID, or crate"
        placeholder = "Filter e.g. ADR-060, LSP, Obsidian, ArtifactRef, OPT-008..."
        topics = [
            ("all", "All Domains"),
            ("plane", "Execution & Caches"),
            ("discovery", "Discovery & S1"),
            ("security", "Security & PQC"),
            ("connectors", "18 Protocols"),
            ("federation", "Multi-Mode & Skill"),
            ("decisions", "Errors & Contracts"),
        ]
        count_tpl = f"Showing {len(CONCEPT_ENTRIES)} concepts & {len(adrs)} ADRs"
        links_lbl = "Explore linked pages:"
        title_key, cat_key, body_key, back_idx = "title_en", "cat_en", "body_en", 2
    else:
        lbl_search = "Lọc mục từ khái niệm & 67 ADR theo từ khóa, mã đặc tả hoặc crate"
        placeholder = "Tìm nhanh ví dụ: ADR-060, LSP, Obsidian, ArtifactRef, OPT-008..."
        topics = [
            ("all", "Tất cả Miền"),
            ("plane", "Thực thi & Cache"),
            ("discovery", "Khám phá & S1"),
            ("security", "Bảo mật & PQC"),
            ("connectors", "18 Giao thức"),
            ("federation", "Đa Chế độ & Skill"),
            ("decisions", "Mã lỗi & Hợp đồng"),
        ]
        count_tpl = f"Đang hiện {len(CONCEPT_ENTRIES)} mục khái niệm & {len(adrs)} ADR"
        links_lbl = "Trang liên kết ngược:"
        title_key, cat_key, body_key, back_idx = "title_vi", "cat_vi", "body_vi", 3

    chips_html = "".join(
        f'<button type="button" class="chip wiki-topic-chip{" is-active" if tid == "all" else ""}" '
        f'data-wiki-topic="{esc(tid)}" aria-pressed="{"true" if tid == "all" else "false"}">{esc(tlbl)}</button>'
        for tid, tlbl in topics
    )

    cards_html = []
    for entry in CONCEPT_ENTRIES:
        specs_html = "".join(f'<span class="wiki-spec-pill">{esc(sp)}</span>' for sp in entry["specs"])
        backlinks_html = []
        for to_slug, anchor, lbl_en, lbl_vi in entry["backlinks"]:
            href = link_to_page("wiki-hub", to_slug, lang) + f"#{anchor}"
            lbl = lbl_en if back_idx == 2 else lbl_vi
            backlinks_html.append(f'<a class="wiki-backlink" href="{esc(href)}">{esc(lbl)} &rarr;</a>')
        cards_html.append(
            f'<article id="{esc(entry["id"])}" class="wiki-card" data-wiki-topic="{esc(entry["topic"])}">'
            f'<div class="wiki-card-head"><span class="path-tag">{esc(entry[cat_key])}</span>'
            f'<div class="wiki-spec-row">{specs_html}</div></div>'
            f'<h3>{esc(entry[title_key])}</h3>'
            f'<p>{_md_inline_to_html(entry[body_key])}</p>'
            f'<div class="wiki-backlinks"><span class="wiki-back-lbl">{esc(links_lbl)}</span>{"".join(backlinks_html)}</div>'
            f"</article>"
        )

    return f"""<div class="wiki-toolbar">
  <div class="wiki-search-box">
    <label class="visually-hidden" for="wiki-filter-input">{esc(lbl_search)}</label>
    <input id="wiki-filter-input" type="search" class="wiki-input" placeholder="{esc(placeholder)}" autocomplete="off" />
    <span id="wiki-filter-count" class="wiki-count" role="status" aria-live="polite">{esc(count_tpl)}</span>
  </div>
  <div class="wiki-chip-row" role="group" aria-label="{esc(lbl_search)}">
    {chips_html}
  </div>
</div>
<div id="wiki-concept-grid" class="wiki-concept-grid">
  {"".join(cards_html)}
</div>"""


def render_adr_ledger_table(lang: str) -> str:
    """Render filterable `<table id="wiki-adr-table">` covering all 67 ADRs."""
    adrs = parse_adrs()
    if lang == "en":
        cap = "Complete Architecture Decision Records Ledger (ADR-001 to ADR-067)"
        headers = ["ADR", "Title", "Status", "Key Architecture Decision"]
    else:
        cap = "Toàn bộ 67 Quyết định Kiến trúc Chính thức (ADR-001 tới ADR-067)"
        headers = ["ADR", "Tiêu đề (Nhân bản từ 01-DECISIONS.md)", "Trạng thái", "Quyết định Kiến trúc Chính"]

    col_vars = " ".join(
        f'--col-{idx + 2}: "{h.replace(chr(34), chr(92)+chr(34))}";' for idx, h in enumerate(headers[1:])
    )
    rows = []
    for a in adrs:
        rows.append(
            f'<tr data-wiki-topic="{esc(a.topic)}">'
            f'<th scope="row"><code>{esc(a.id)}</code></th>'
            f"<td>{_md_inline_to_html(a.title)}</td>"
            f'<td><span class="wiki-status-badge">{_md_inline_to_html(a.status)}</span></td>'
            f"<td>{_md_inline_to_html(a.summary)}</td>"
            f"</tr>"
        )
    ths = "".join(f'<th scope="col">{esc(h)}</th>' for h in headers)
    return f"""<div tabindex="0" role="region" aria-labelledby="cap-adr-all" class="table-wrapper">
  <table id="wiki-adr-table" class="data-table" style="{esc(col_vars)}">
    <caption id="cap-adr-all">{esc(cap)}</caption>
    <thead><tr>{ths}</tr></thead>
    <tbody>{"".join(rows)}</tbody>
  </table>
</div>"""


def render_error_catalog(lang: str) -> str:
    """Render searchable, class-filterable `<table id="wiki-error-table">` for all 49 `GAP_*` codes."""
    class_docs, entries = parse_error_codes()
    classes = list(class_docs.keys())
    if lang == "en":
        lbl = "Filter all 49 GAP_* error codes by code, ErrorClass, HTTP status, or description"
        ph = "Search e.g. GAP_LOOP_DETECTED, Security, 403, GAP_PARTIAL_RESULT..."
        all_lbl = f"All 49 Codes ({len(classes)} Classes)"
        cap = "Canonical 49 Wire Error Codes (crates/gap-core/src/error.rs)"
        headers = ["Wire Code", "Class", "Req HTTP", "Retry", "Description"]
    else:
        lbl = "Lọc toàn bộ 49 mã lỗi GAP_* theo tên mã, nhóm ErrorClass, HTTP status hoặc mô tả"
        ph = "Tìm nhanh ví dụ: GAP_LOOP_DETECTED, Security, 403, GAP_PARTIAL_RESULT..."
        all_lbl = f"Tất cả 49 Mã ({len(classes)} Nhóm)"
        cap = "Bảng 49 Mã Lỗi Chuẩn Tắc từ Mã Nguồn (crates/gap-core/src/error.rs)"
        headers = ["Mã Wire", "Nhóm Class", "HTTP Y/C", "Retry", "Ý nghĩa & Cơ chế"]

    chips = [
        f'<button type="button" class="chip wiki-err-chip is-active" data-err-class="all" aria-pressed="true">{esc(all_lbl)}</button>'
    ]
    for c_name in classes:
        chip_title = class_docs.get(c_name, "").replace("`", "")
        chips.append(
            f'<button type="button" class="chip wiki-err-chip" data-err-class="{esc(c_name)}" aria-pressed="false" title="{esc(chip_title)}">{esc(c_name)}</button>'
        )

    col_vars = " ".join(
        f'--col-{idx + 2}: "{h.replace(chr(34), chr(92)+chr(34))}";' for idx, h in enumerate(headers[1:])
    )
    rows = []
    for e in entries:
        retry_str = "yes" if e.retryable else "no"
        rows.append(
            f'<tr data-err-class="{esc(e.error_class)}">'
            f'<th scope="row"><code>{esc(e.code)}</code></th>'
            f'<td><span class="wiki-spec-pill">{esc(e.error_class)}</span></td>'
            f"<td><code>{esc(e.http_status)}</code></td>"
            f"<td><code>{retry_str}</code></td>"
            f"<td>{_md_inline_to_html(e.doc)}</td>"
            f"</tr>"
        )
    ths = "".join(f'<th scope="col">{esc(h)}</th>' for h in headers)
    count_txt = f"{len(entries)} / {len(entries)}"
    return f"""<div class="wiki-toolbar">
  <div class="wiki-search-box">
    <label class="visually-hidden" for="wiki-error-filter">{esc(lbl)}</label>
    <input id="wiki-error-filter" type="search" class="wiki-input" placeholder="{esc(ph)}" autocomplete="off" />
    <span id="wiki-error-count" class="wiki-count" role="status" aria-live="polite">{esc(count_txt)}</span>
  </div>
  <div id="wiki-class-chips" class="wiki-chip-row" role="group" aria-label="{esc(lbl)}">
    {"".join(chips)}
  </div>
</div>
<div tabindex="0" role="region" aria-labelledby="cap-err-49" class="table-wrapper">
  <table id="wiki-error-table" class="data-table" style="{esc(col_vars)}">
    <caption id="cap-err-49">{esc(cap)}</caption>
    <thead><tr>{ths}</tr></thead>
    <tbody>{"".join(rows)}</tbody>
  </table>
</div>"""


def render_protocol_and_crate_matrices(lang: str) -> tuple[str, str]:
    """Return `(protocols_table_html, crates_matrix_html)` dynamically grounded in `tools/layers.toml`."""
    from .render import data_table

    if lang == "en":
        pcap = "18 Unified Backend Protocols across 16 NGC Adapters + MCP & A2A"
        pheaders = ["Protocol", "Config Kind", "Adapter Crate", "Default Trust", "Key Capabilities"]
    else:
        pcap = "18 Giao thức Hợp nhất Trên 16 Adapter NGC, MCP & A2A"
        pheaders = ["Giao thức", "Mã Cấu hình", "Crate Adapter", "Mức Tin cậy", "Năng lực Chính"]
    prows = [[esc(p[0]), _md_inline_to_html(p[1]), _md_inline_to_html(p[2]), esc(p[3]), _md_inline_to_html(p[4])] for p in PROTOCOL_MATRIX]
    prot_html = data_table(pcap, pheaders, prows)

    crates = parse_crates_matrix()
    if lang == "en":
        ccap = "43 Workspace Rust Crates & Dependency Layering (tools/layers.toml)"
        cheaders = ["Crate", "Layer", "ARC-002", "Path", "Role"]
        layer_lbls = [("all", f"All {len(crates)} Crates"), ("L0", "L0"), ("L1", "L1"), ("L2", "L2"), ("L3", "L3"), ("L4", "L4"), ("L5", "L5/L6"), ("no_ml", "0-ML Execution")]
    else:
        ccap = "Ma trận Phân tầng 43 Crate Rust Trong Workspace (tools/layers.toml)"
        cheaders = ["Crate", "Tầng", "ARC-002", "Đường dẫn", "Vai trò Cốt lõi"]
        layer_lbls = [("all", f"Cả {len(crates)} Crates"), ("L0", "L0"), ("L1", "L1"), ("L2", "L2"), ("L3", "L3"), ("L4", "L4"), ("L5", "L5/L6"), ("no_ml", "0-ML Hot-Path")]

    lchips = "".join(
        f'<button type="button" class="chip wiki-layer-chip{" is-active" if lid == "all" else ""}" '
        f'data-crate-filter="{esc(lid)}" aria-pressed="{"true" if lid == "all" else "false"}">{esc(llbl)}</button>'
        for lid, llbl in layer_lbls
    )
    col_vars = " ".join(
        f'--col-{idx + 2}: "{h.replace(chr(34), chr(92)+chr(34))}";' for idx, h in enumerate(cheaders[1:])
    )
    crows = []
    for c in crates:
        role_txt = c["role_en"] if lang == "en" else c["role_vi"]
        crows.append(
            f'<tr data-crate-layer="{esc(c["layer"])}" data-crate-arc="{esc(c["arc"])}">'
            f'<th scope="row"><code>{esc(c["name"])}</code></th>'
            f'<td><span class="wiki-spec-pill">{esc(c["layer"])}</span></td>'
            f"<td><code>{esc(c['arc'])}</code></td>"
            f"<td><code>{esc(c['path'])}</code></td>"
            f"<td>{_md_inline_to_html(role_txt)}</td>"
            f"</tr>"
        )
    ths = "".join(f'<th scope="col">{esc(h)}</th>' for h in cheaders)
    crate_html = f"""<div id="wiki-layer-chips" class="wiki-chip-row" role="group" aria-label="{esc(ccap)}">
  {lchips}
</div>
<div tabindex="0" role="region" aria-labelledby="cap-crates-38" class="table-wrapper">
  <table id="wiki-crate-table" class="data-table" style="{esc(col_vars)}">
    <caption id="cap-crates-38">{esc(ccap)}</caption>
    <thead><tr>{ths}</tr></thead>
    <tbody>{"".join(crows)}</tbody>
  </table>
</div>"""
    return prot_html, crate_html
