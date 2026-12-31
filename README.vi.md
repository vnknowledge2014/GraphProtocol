# GAP — Graph Agent Protocol

> **Ngôn ngữ:** [English (README.md)](README.md) · **Tiếng Việt**

**Graph Agent Protocol (GAP v2.3.0)** là cổng gateway định kiểu chặt chẽ theo profile GraphQL kèm tầng quản trị an toàn zero-trust viết bằng Rust (giấy phép Apache-2.0, `Copyright 2026 Nguyễn Duy Đức (Infinite Agent Labs)`), hợp nhất **`18` giao thức đầu cuối trong một cấu hình `gap.toml`** (`16` adapter NGC + MCP + A2A: OpenAPI REST, GraphQL subgraph / Federation v2 / Prisma PSL / Hasura-style, gRPC, SQL, CLI sandbox, đồ thị mã nguồn AST Tree-sitter `0.27.1` với **`40` ngôn ngữ tích hợp sẵn (`lang-core` 9 + `lang-extended` 17 + `lang-fp` 10 ngôn ngữ hàm + 4 định dạng cấu trúc) + sandbox WASM `wasmi`** bật mặc định trên `gap` CLI qua `code-all-grammars`, kho Vector, siêu đồ thị nút GAP liên kết, Hasura NDC v0.2, kho phân tích OLAP, SurrealDB 3.x & 4.x sạch BSL, MCP server, tác vụ ngang hàng `[branches.a2a]` v1.0 hai tầng, trình duyệt AXTree & W3C WebMCP `[branches.browser]` [`ADR-055`], Desktop Accessibility sandbox `[branches.computer]` [`ADR-056`], cầu nối LSP sandbox lười `[branches.lsp]` [`ADR-062`], tài liệu vectorless / Obsidian / PDF & Office 2 tầng + **cầu nối LibreOffice UNO `.oxt` trực tiếp** `[branches.docs]` [`ADR-063`, `ADR-065`], timeline Media `ArtifactRef` giới hạn chi phí với **`ComfyUI`/`Veo`/`Kling`/`OmniStudio`** `[branches.media]` [`ADR-064`, `ADR-066`], và giao diện AG-UI v1.0) trên **`43/43` crate workspace `#![forbid(unsafe_code)]`** (`67` ADR, `spec/00`–`spec/23`).

**Trạng thái hiện tại (`v2.3.0` · `2026-12-31`):** Phát triển trên nền **`v2.2.0` / `M23`** (`198/198` WP, `67` ADR, `43/43` crate không `unsafe`), bổ sung **40 ngôn ngữ AST tích hợp sẵn (`lang-fp` 10 FP + `lang-extended` 17 + `code-all-grammars` mặc định trong `gap-cli`)**, gói mẫu [`examples/wasm-grammar-pack/`](examples/wasm-grammar-pack/) (`starlark.wasm`, `scheme.wasm`), tích hợp `omni-rust` zero-coupling & `CMP-010` MCP (`2024-11-05..2025-11-25`), **trang GitHub Pages song ngữ thiết kế bằng Taste Skill × Primer Craft** (Lighthouse mobile `99 / 100 / 100 / 100 / 100`, `0 FAIL`), cùng tự động hóa `.github/workflows/{pages,release}.yml` (Cosign + SLSA v1.0 + SBOM + gói Skill & WASM). Trang chủ & Tài liệu: [Tiếng Việt](https://vnknowledge2014.github.io/omni-graph-protocol/vi/) · [English](https://vnknowledge2014.github.io/omni-graph-protocol/) · [Wiki](https://vnknowledge2014.github.io/omni-graph-protocol/vi/wiki/) · [Tải Agent Skill (`gap-protocol.zip`)](https://vnknowledge2014.github.io/omni-graph-protocol/vi/agents/agent-skill.html) · [`/llms.txt`](https://vnknowledge2014.github.io/omni-graph-protocol/llms.txt).

**Trạng thái (`v2.2.0` / `M23` · `2026-12-30`):** **`v2.2.0` / Cột mốc `M23`** (`WP-M23-01`..`WP-M23-08`, `198/198` gói công việc, `67` ADR, **`43/43`** crate workspace `#![forbid(unsafe_code)]`, `596` yêu cầu / `297` `MUST` / `5.878` marker / `0` `MUST` chưa kiểm thử) bổ sung **tiện ích mở rộng `.oxt` & cầu nối LibreOffice UNO trực tiếp (`ADR-065`, `DOC-013`..`016`)**, **connector tạo video/phim AI (`ComfyUI`, `Veo`, `Kling`, `OmniStudio`, `ADR-066`, `MED-009`..`014`)**, **mở rộng 5 ngôn ngữ AST (`Swift`, `Kotlin`, `SQL`, `Protobuf`, `GraphQL`) & sandbox `wasmi` WASM (`ADR-067`, `KGR-013`..`016`)** cùng video ra mắt 1080p giọng đọc tự nhiên (`Kokoro-82M af_heart` EN + `VieNeu-TTS v3 Turbo Hải Đăng` VI). Đủ 3 bộ benchmark `--release` M23 đều PASS ([`bench/results/m23/README.md`](bench/results/m23/README.md), [`docs/gates/M23.md`](docs/gates/M23.md), `Darwin 25.6.0 x86_64`, `i9-9980HK`, `rustc 1.98.1`, base `ef50c87`): `G-M23-1` cầu nối UNO `p50 = 0,202 ms`, `p95 = 0,681 ms`, ma trận duyệt `3/3`, `spotlighting_ok = true`; `G-M23-2` `4/4` nhà cung cấp video, `0` lệnh gọi trái phép, giảm **`99,99%`** byte (`296 B` vs `5.592.536 B` inline base64), `p50 = 20,855 ms`; và `G-M23-3` `5/5` ngôn ngữ mở rộng, `wasmi` cache `p50 = 0,031 ms` (`p95 = 0,434 ms` lạnh), chặn **`5/5`** bẫy đối kháng. Các bản trước: `v2.1.1` (`M22` đa nền tảng, [`docs/gates/M22.md`](docs/gates/M22.md), [`bench/results/m22/README.md`](bench/results/m22/README.md)), `v2.1.0` (chỉ có tag), **`v2.0.1`** (`M20 r7–r12`), **`v2.0.0`** (`M21`, [`bench/results/m21/README.md`](bench/results/m21/README.md)), `v1.5.1` (`M20`), `v1.5.0` (`M19`), `v1.4.1` (`M18`), `v1.4.0` (`M17`), `v1.3.0` (`M16`), `v1.2.6` (`M15`), `v1.2.5` (`M14`), `v1.2.4` (`M13`), `v1.2.3` (`M12`), `v1.2.2` (`M11`), `v1.2.1` (`M10`). Cổng tài liệu (VI / EN, 56 trang): [Tài liệu Tiếng Việt](https://vnknowledge2014.github.io/omni-graph-protocol/vi/) · [English Docs](https://vnknowledge2014.github.io/omni-graph-protocol/) · [Bách khoa Wiki](https://vnknowledge2014.github.io/omni-graph-protocol/vi/wiki/) · [Tải Agent Skill (`gap-protocol.zip`)](https://vnknowledge2014.github.io/omni-graph-protocol/vi/agents/agent-skill.html) · [`/llms.txt`](https://vnknowledge2014.github.io/omni-graph-protocol/llms.txt).

---

## Cài đặt Nhanh (CLI, Rust Crate `Cargo.toml` & Agent Skill)

GAP yêu cầu **Rust `1.98.1+`** (`edition = "2024"`). Hiện các crate được kéo trực tiếp từ Git (chưa phát hành lên `crates.io`):

```bash
# 1. Cài đặt công cụ CLI `gap` trực tiếp từ GitHub
cargo install --git https://github.com/vnknowledge2014/omni-graph-protocol gap-cli --locked
gap --version

# 2. Hoặc cài đặt Skill cho AI Agent (chuẩn agentskills.io)
mkdir -p .agent/skills && cp -R skills/gap-protocol .agent/skills/gap-protocol
python3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py
```

Nhúng trực tiếp vào dự án Rust khác trong `Cargo.toml`:

```toml
[dependencies]
gap-core = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-sec = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-net = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-ngc-sdk = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-transport = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-server = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
```

Xem đầy đủ 3 bài hướng dẫn từng bước (Gateway PQC + Biên nhận VC, nhúng Rust SDK, kết nối SurrealDB v4 không BSL) tại [`docs/guides/install-and-rust-sdk.md`](docs/guides/install-and-rust-sdk.md).

---

## Điểm Mới trong GAP `v2.2.0` (`M23`, `ADR-065`..`ADR-067`)

1. **Tiện ích `.oxt` & Cầu nối LibreOffice UNO Trực tiếp (`WP-M23-02`, `ADR-065`, `DOC-013`..`016`):** Extension Python UNO (`extensions/gap-libreoffice-uno/`, 5/5 test) + client loopback-HTTP / Unix socket (`0600`, chặn symlink) (`adapters/gap-ngc-docs/src/uno.rs`, 3/3 test) kèm chữ ký `gap-approval-v2`, chống replay và `<gap:untrusted>` (`G-M23-1`: `p50 = 0,202 ms`, `p95 = 0,681 ms`, ma trận duyệt `3/3`).
2. **Connector Tạo Video/Phim AI (`WP-M23-03`, `ADR-066`, `MED-009`..`014`):** Tích hợp `ComfyUI`, `Veo`, `Kling` và `OmniStudio` qua `gap-net` L2 (`adapters/gap-ngc-media/src/providers/`, 13/13 test) với trần chi phí `CostBudgetCap`, duyệt Ed25519, checkpoint phục hồi, hủy job, kiểm tra magic-byte MIME và `ArtifactRef` tách tenant (`G-M23-2`: `4/4` provider, `0` lệnh gọi trái phép, giảm `99,99%` dung lượng `296 B` vs `5.592.536 B`).
3. **40 Ngôn ngữ AST Mở rộng (gồm 10 FP) & Sandbox `wasmi` WASM (`WP-M23-04`, `ADR-067`, `KGR-013`..`016`):** Hỗ trợ **`40` ngôn ngữ tích hợp sẵn** — `9` `lang-core`, **`17` `lang-extended`** (thêm `Swift`, `Kotlin`, `SQL`, `Protobuf`, `GraphQL`, `Dart`, `Zig`, `Lua`, `HCL`/Terraform, `Dockerfile`/`Containerfile`, `Solidity`), **`10` `lang-fp` lập trình hàm** (`Haskell`, `OCaml` `.ml`/`.mli`, `F#`, `Elm`, `Elixir`, `Erlang`, `Gleam`, `Scala`, `Nix` và `Clojure` thuần Rust), cùng `4` định dạng cấu trúc (`Markdown`, `JSON`, `TOML`, `YAML`) — bật mặc định trong `gap-cli` (`code-all-grammars`) nhưng giữ gọn profile thư viện `gap-server`. Kèm trình nạp `wasmi` `gap_wasm_grammar_v1` có chặn TOCTOU `dev`/`ino`, cache 64 mục, trần fuel/memory/timeout/output, ghim `sha256`, cấm WASI và gói mẫu tái lập [`examples/wasm-grammar-pack/`](examples/wasm-grammar-pack/) (`starlark.wasm`, `scheme.wasm`) (`G-M23-3`: `5/5` ngôn ngữ nền M23, `wasmi` cache `p50 = 0,031 ms`, chặn `5/5` bẫy).
4. **Cứng hóa, CI & Video Ra Mắt (`WP-M23-05`..`08`):** Audit bảo mật độc lập sửa sạch `3/3` HIGH, `11/11` MEDIUM, `L2`–`L8` (`0` CRITICAL, `0` unsafe, `0` vi phạm egress, `L1` được giảm thiểu ở `gap-server`); `m23_wiring` `3/3`, `doctor_full` `4/4`, `gapbench` release `14/14`; CI kiểm tra đủ `extensions/`, `--features lang-extended,lang-fp,wasm-grammars` và cấu hình lõi tắt feature.

## Điểm Mới trong GAP `v2.1.1` (`M22`, `ADR-060`..`ADR-064`, `spec/21`..`spec/23`)

Mở rộng GAP lên **`18` giao thức hợp nhất** (`16` adapter NGC + MCP + A2A), **`43/43` crate workspace `#![forbid(unsafe_code)]`** (gồm cả `gap-s1`), **`64` ADR** và **`190/190` gói công việc** (`582` yêu cầu, `5.836` marker, `0` `MUST` chưa kiểm thử):

1. **Hồ sơ A2A 2 tầng & Fleet Introspection `T0/T1` tùy chọn (`WP-M22-02`, `ADR-060`, `PROF-001`..`008`):** `[a2a]` mặc định `runtime_profile = "lite"` (ẩn toàn bộ endpoint fleet). Chế độ `enterprise` + `fleet_introspection.enabled = true` bắt buộc mTLS/IPC (`require_mtls_or_ipc = true`, ép bật trong `prod`), trần `max_trust_tier <= T1`, Cedar `AdminSchema`, cô lập tenant, dùng chung `Arc<Redactor>`, `<gap:untrusted>` 1 lớp và chặn vòng lặp `INV-20` (`59/59` ca đối kháng bị chặn, **`4/4` / `100,0%`** từ chối fleet, `0` rò rỉ).
2. **Tree-Sitter `0.27.1` AST, Delta `BLAKE3` & `HierarchicalTreeIndex` Vectorless (`WP-M22-03`, `ADR-061`, `KGR-001`..`012`):** Ngữ pháp ABI-14/15 tách thành `lang-core` và `lang-extended`, parser thuần Rust cho JSON/TOML/Markdown/YAML, plugin ngoài ghim `sha256` (dừng ngay khi vượt trần stdout/stderr), và `try_patch_same_topology` (giảm **`91,27%`** token trên `48` file đa ngôn ngữ, `57.718 -> 5.037` tokens, `max_dirty = 0`, `p50 = 4,93 ms`, `p99 = 5,78 ms < 15,0 ms`).
3. **`gap-ngc-lsp` Cầu nối LSP Lười trong Sandbox (`WP-M22-04`, `ADR-062`, `LSP-001`..`008`):** Tầng `L4` (`no_ml`), khởi tạo lười theo ngôn ngữ kèm thu hồi idle TTL, binary cố định ghim `sha256` (không shell, env sạch), giới hạn `file://` trong `root_dir`, mặc định chỉ đọc (`allow_writes = false`), refactor dùng `gap-approval-v2` có giới hạn replay theo `(tenant_id, approval_id)`.
4. **`gap-ngc-docs` Tài liệu Vectorless, Obsidian, PDF & Office 2 Tầng (`WP-M22-05`, `ADR-063`, `DOC-001`..`012`):** Hỗ trợ `obsidian` (lọc đồng nhất `.canvas`), `docs`, PDF thuần Rust (`lopdf`, cờ `needs_ocr`), và Office (`DOCX`/`XLSX`/`PPTX` qua `zip`/`quick-xml`/`calamine`/`rust_xlsxwriter`; LibreOffice tùy chọn, `allow_office_write = false`). Chặn symlink mọi cấp tổ tiên, zip-bomb/XXE, `denied_globs`/`denied_tags` không phân biệt hoa thường (`total_leaks = 0`, `full_index = 5,16 ms`, `p50 = 2,08 ms`, `p99 = 2,59 ms`), và chặn đủ 6 op ghi trên `Connector::query` (`ADR-015`).
5. **`ArtifactRef` & `gap-ngc-media` Timeline Giới hạn Chi phí (`WP-M22-06`, `WP-M22-07`, `ADR-064`, `MED-001`..`008`):** Chặn `data:`/`javascript:`/`about:`/`@`/`?`/`#`/`%2e`/`%00`/`%5c`/`..` (giảm **`99,92%`** byte so với base64, `349.592 -> 284 B`), theo dõi `cost_spent_micros` phía server kèm `ct_eq` resume token, `CostBudgetCap` (`6/6` ma trận khớp 100%), thư mục tách tenant `renders/{t-blake3[..16]}/{project}/{job}/` và gọi `ffmpeg`/`ffprobe`/`remotion` fixed-argv an toàn.

## Điểm Mới trong GAP `v2.0.1` (Bản vá Bảo mật `M20 r7–r12`)

Phát hành ngay trên đỉnh bất biến **`v2.0.0`** (`9dde231`, giữ nguyên không sửa) với **`0` crate ngoài mới** (`Cargo.lock` không đổi) và **`40/40`** crate workspace bật nghiêm ngặt `#![forbid(unsafe_code)]`:

1. **Cứng hóa GraphQL, MCP, AG-UI, A2A & `submitTask` (`r7`–`r12`, `m20_security_hardening` `14/14`):** Chặn bom fragment chưa định nghĩa/đệ quy trên GraphQL, AG-UI và MCP; giới hạn tài liệu/biến GAP-QL nhúng trong `submitTask` và payload biến giải thích độ sâu 4; vá lỗ hổng vượt phân quyền đa hình qua `@skip`/`@include`; siết xử lý operation/biến mặc định của `submitTask` và giới hạn persisted-operation cho `foreach`; sửa lỗi khuếch đại truy vấn, shadowing biến/trường và false-positive.
2. **Truyền `LimitsConfig` & Chất lượng Mã:** Truyền đồng bộ `LimitsConfig` vào MCP (`McpFacade`), AG-UI (`AgUiFacade`) và A2A (`ServerA2aTaskBackend`) tại `crates/gap-server/src/assemble.rs`, xử lý sạch `16` cảnh báo `clippy::collapsible_if`, đạt **6/6 CI xanh** (`ubuntu-latest`, `macos-15-intel`).

## Điểm Mới trong GAP `v2.0.0` (`M21`, `ADR-057`..`ADR-059`, `spec/20-adaptive-engine.md`)

1. **Bộ lọc Xác suất Chỉ Phủ định Zero-Trust (`WP-M21-01`, `eedb6bb`, `ADR-057`, `OPT-001`..`OPT-005`):** Bổ sung `gap-core::filters` gồm `SplitBlockBloomFilter` 256-bit (giới hạn `4 MiB`), `BinaryFuse8Filter` 3-wise bất biến (tự hạ cấp về SBBF nếu peeling kẹt), `CountMinSketch` 4 hàng băm CSPRNG, `HyperLogLog` 10-bit và `RotatingNegativeShield` cửa sổ kép — tuyệt đối chỉ phủ định (`0%` FN, không bao giờ tự cấp `Allow` hay bỏ qua Cedar `INV-04`).
2. **`HardwareProfile`, `SlotPoolRing` Không Cấp phát & `[engine]` (`WP-M21-01`, `WP-M21-05`, `1af64ae`, `ADR-058`, `OPT-006`, `OPT-007`, `OPT-014`..`OPT-016`):** Tự phát hiện SIMD (`Scalar`/`Neon`/`NeonDotProd`/`Avx2`/`Avx512Vnni`), số lõi, kích thước cache line lúc khởi động; bộ chọn tất định `AdaptiveSelector` không ML; `SlotPoolRing<T>` (**`4,8 M ops/s`**, `153,0 ns` p50, **`100,00%`** ổn định con trỏ); cấu hình `[engine]` (`AdaptiveEngineConfig`) + `gap doctor` `engine.adaptive` (`check_adaptive_engine`); **`40/40`** crate `#![forbid(unsafe_code)]` và **`0` crate ngoài mới**.
3. **`Redactor` Aho-Corasick Không Khóa & Bitset Lớp Tương đương Cedar (`WP-M21-02`, `4f8c7e0`, `f0f6b74`, `b38feda`, `ADR-059`, `OPT-008`, `OPT-009`):** Tự động hóa Aho-Corasick bất biến đạt **`8,19x`** (**`108,65 MiB/s`**, `181,7 us` p50 vs `1234,3 us`, `exact_parity = true`). Bitset Cedar (`DecisionKind` batching + cache FxHash 256 slot) đạt **`61,51x`** (**`54,9 ns/res`**, `2744,2 us` vs `168789,9 us`, `0` sai lệch) trên 20 policy (fixture tối thiểu 3 policy đo sớm tại `b38feda`: `13,25x` / `53,3 ns/res`).
4. **Vector Lượng tử, CSR-HNSW, Block-Max WAND, MPHF, Bloom Semi-Join, SoA & Lá chắn SQLite (`WP-M21-03`, `WP-M21-04`, `8ec56d7`, `41cc3c9`, `3ffbe32`, `OPT-010`..`OPT-013`):** Trên `25k x 128d`, `sq8_int8` còn **`28,13%`** f32 (`868,7 QPS`, `R@10 1.0000`), `binary_1bit` còn **`3,13%`** (`553,7 QPS`, `R@10 1.0000`), CSR-HNSW đạt **`90,4 us` p50 / `10.912,5 QPS`** (`R@10 1.0000`); Block-Max WAND BM25 (`50k` tài liệu) nhanh **`58,11x`** (`224,7 us` p50, `0` sai lệch); `BloomSemiJoinFilter` giảm **`94,24%`** wire (`27.646 B` SBBF / `24.576 B` Fuse8, `0` FN, FPR `0,0080`); `ColumnarSoaTable` giảm **`70,49%`** RAM (không mất dữ liệu); và `RotatingNegativeShield` bỏ qua **`100,00%`** lượt đọc SQLite trên khóa mới (`163,0 ns` p50 vs `10812,0 ns`, `0` FN).

## Điểm Mới trong GAP `v1.4.1` (`M18`, `ADR-054`, `spec/04-routing.md`)

1. **Google `Gemini Decision 2` & Tương thích Codec Đa Đầu (`WP-M18-01`..`WP-M18-03`, `ADR-054`, `RTE-048`, `GQL-025`):** Bổ sung `RouterProviderConfig::GeminiDecisions` (`"gemini_decisions"`, alias `"gemini_decision_2"`, mặc định `GEMINI_DECISION_2_DEFAULT_MODEL = "gemini-decision-2"`) đồng thời giữ tương thích `gemini_decision_1` (`gemini-decision-1`); nhận xác suất `noul` đầy đủ `[0.0, 1.0]` qua `prob_to_logit`, giữ nguyên `score.confidence` theo độ trải, đọc `usage.total_input_tokens` / `total_output_tokens` (ép `0` token sinh chữ), và phân tách tiền tố `model_id()` giúp `CalibrationTable` (`RTE-067`) cùng cache S1 (`RTE-046`) vô hiệu hóa tất định.
2. **TypeSafe `Jev 1.16.0 LTSafe`, Tiêu chí `NOUL` & `score.legend` (`WP-M18-02`, `WP-M18-03`, `RTE-047`, `RTE-051`):** Bổ sung `JevConfig::{strict_lts, loopback_lts}` mặc định `JEV_LTS_DEFAULT_MODEL = "jev-1.16.0"` (chính sách 24 tháng / deprecation 12 tháng bên cạnh `jev-latest`); thêm `DecisionQuestion::NoulWithCriteria` (`noul_with_criteria`) chấp nhận bỏ qua/rỗng hoặc đúng 2 khóa `{"true","false"}` cho `NOUL` xuyên suốt `Query.gap.decide`, `LayaCandle`, `HttpSidecar` và codec HTTP; đồng thời chấp nhận `score.legend` dạng JSON object hoặc chuỗi mức đã chọn.
3. **TLS `https://` PQC Bản địa Qua `gap-net` & Chẩn đoán `gap doctor` (`WP-M18-01`..`WP-M18-03`, `RTE-049`, `RTE-051`, `SEC-112`, `INV-17`):** Thêm `ParsedEndpoint::parse_http_or_https` và cấu hình `[router]` (`tls_ca_secret`, `use_system_ca_bundle = true`, `pqc_tls_mode = "hybrid_preferred" | "hybrid_strict" | "classical_only"`) nối `gap_net::HttpClient::with_tls` cho toàn bộ backend từ xa (`ReceptronLaya`, `Jev`, `GeminiDecision1`, `GeminiDecisions`). Endpoint `https://` thiếu CA tin cậy hoặc lỗi TLS sẽ fail-closed về `BaselineRouter` / `StartupDegradedDecisionService` (`GAP_DISCOVERY_DEGRADED`, `INV-17`), và `gap doctor` kiểm tra CA/PQC cùng cảnh báo `prod` khi dùng `jev-latest` hoặc `gemini_decision_1`.

## Điểm Mới trong GAP `v1.4.0` (`M17`, `ADR-051`..`ADR-053`, `spec/18-lmax-high-throughput.md`)

1. **Vòng đệm LMAX Disruptor Thuần Rust Không `unsafe` & Chiến lược Chờ (`WP-M17-01`, `ADR-051`, `RUN-100`..`102`):** Bổ sung `gap-core::ring` (`#![forbid(unsafe_code)]`, `CachePadded` + `ArcSwapOption`) với `SpscRing` (**`2,60M ops/s`**, `306 ns` p50), `MpscRing` (**`1,68M ops/s`** nhờ Smart Batching `drain_batch`), `SpmcBroadcastRing` (**`7,61M ops/s`**, nhanh **`2,67x`** so với `Mutex<VecDeque>`), `SequenceCursor` và `WaitStrategy` (`Blocking`, `Adaptive`, `Yield`, `BusySpin`).
2. **Audit Sequencer Kim cương Không Khóa, Hub SPMC & Bộ Gom Vi Lô `MicroBatchCoalescer` (`WP-M17-03`, `RUN-103`..`105`, `INV-18`):** Tái kiến trúc `NonBlockingAuditSequencer` (`gap-store`) qua các ring cô lập đạt **`748.157,2 ops/s`** lúc caller ghi nhận (`3,80 us` p50) và **`98.593,5 ops/s`** ghi SQLite WAL bền vững (gom **`125,0x`** lượt `fsync`, chuỗi băm BLAKE3 nguyên vẹn); bổ sung `DisruptorSubscriptionHub` (cô lập subscriber chậm bằng lỗi `GAP_OVERLOADED`) và `MicroBatchCoalescer` tách riêng từng tenant (giảm **`93,75%`** batch gọi upstream qua `128` đọc đồng thời).
3. **Đường Nhanh Tiền Phân tích `ResponseCache` & `OperationCache` Cô lập Cedar (`WP-M17-04`, `ADR-052`, `RUN-106`..`108`):** `OperationCache` tăng **`1,33x`** cho đọc chưa cache (`239,4 us` / `3.883,9 ops/s` vs `324,0 us` / `2.928,2 ops/s`), còn `ResponseCache` tiền phân tích đạt **`8,8 us` p50 / `102.921,4 ops/s`** (nhanh **`35,15x`** so với chưa cache, p50 giảm **`14,8x`** so với hậu phân tích `130,4 us`, thông lượng **`58,5x`** so với M16 `1.758,0 ops/s`) kèm fail-closed Cedar theo tenant (`INV-04`, `INV-09`).
4. **Đóng khung Nhị phân `GAPB` v1 Tự Thương lượng & `ThreadPerCore` `SO_REUSEPORT` (`WP-M17-02`, `WP-M17-05`, `ADR-053`, `OPS-057`..`061`, `FED-028`..`029`):** Hỗ trợ khung `"GAPB"` v1 (`10`-byte header + `prost`, pipelining & `GapWireBatchRequest`) trên `unix://`, `stdio://` và `lan+pqc://` đạt **`47.147,3 ops/s`** (`20,1 us` p50, **`2,07x`** vs NDJSON, **`70,1x`** vs M16 UDS `672,6 ops/s`), cùng cờ `gap exec --framing auto|json|binary`, `serve_thread_per_core` `SO_REUSEPORT` (`23.544,5 ops/s` qua 4 shard với `0` lỗi và rút tải `0,29 ms`; single-listener đạt `53.867,6 ops/s`) và báo cáo đo đạc `--release` tại [`bench/results/m17/README.md`](bench/results/m17/README.md).

## Điểm Mới trong GAP `v1.3.0` (`M16`, `ADR-048`..`ADR-050`, `spec/17-local-lan-and-scale.md`)

1. **0–3 Chế độ Truyền tải Bật/Tắt Nóng, IPC Cục bộ & `embed-ipc` (`WP-M16-01`, `WP-M16-04`, `WP-M16-05`, `ADR-048`, `OPS-050`..`056`):** Bổ sung `[transport_modes]` (`local_ipc`, `offline_lan`, `http_server`) và `TransportModeController` chuyển đổi nóng `0`–`3` chế độ kèm kiểm tra xung đột cổng và giữ nguyên GAP-QL/Cedar (`OPS-051`); bộ phân tích 9 scheme `EndpointUri` + thuộc tính `TransportOrigin` (`OPS-056`); UDS `0700/0600` + `SO_PEERCRED`/`LOCAL_PEERCRED`, Windows named pipe DACL, `StdioPeerTransport` idle-TTL sandbox, `SshPeerTransport` fixed-argv (`FED-020`..`022`); cùng profile `embed-ipc` (`OPS-055`) và `SnapshotCache` BLAKE3 khởi động ấm (`OPS-054`).
2. **Lưới LAN PQC Ngoại tuyến & Ghép Cặp RFC 10073 SAS/QR TOFU (`WP-M16-03`, `ADR-049`, `FED-023`..`027`):** Xác thực nút `lan+pqc://` bằng khóa lai `ML-DSA-65 + Ed25519` trên TLS 1.3 / QUIC `X25519MLKEM768` (không phụ thuộc internet/CA ngoài); kiểm tra mã BLAKE3 SAS hoặc token QR `gap-pair://v1/...` trước khi ghim TOFU; mặc định đưa peer mới (`lan+pqc://`/`ssh://`/`stdio://`) vào vùng cách ly `T2` (`<gap:untrusted>`); giới hạn `EgressGuard` theo `lan_allow_cidrs` + peer đã ghép cặp (vẫn chặn IMDS); và thu hồi tức thì qua `gap hub unpair`.
3. **Store Phân tán 4 Trait CAS, Hạn mức Cụm & `ResponseCache` Theo Quyền Cedar (`WP-M16-02`, `ADR-050`, `RUN-092`..`099`):** Hoàn thiện đủ 4 trait lưu trữ (`ContextStore`, `TaskStore` CAS lease, `IdempotencyStore` 3 trạng thái CAS + lấy lại lease treo, và `AuditLog` chuỗi băm BLAKE3) trên `DistributedStore<T>` và `--features store-surreal`; thêm chia hạn mức `limits.cluster_quota.cluster_replicas`; và bổ sung `ResponseCache` Moka tùy chọn khóa theo `(tenant, snapshot_gen, policy_version, principal_visibility_hash, operation_hash, canonical_variables_hash, transport_origin)` loại bỏ lỗi/partial/`T2` và tự xóa nhánh qua `invalidate_branch` khi mutate.
4. **Bộ Lệnh CLI Hub Cục bộ (`WP-M16-06`, `OPS-053`):** Bổ sung `gap {exec, ls, search, schema, decide, hub}` (tổng cộng `22` lệnh con) hỗ trợ đầu ra `--json` tất định, tự ngủ đông `~/.gap/run/hub.sock` (`--idle-timeout`), chạy đơn `--no-daemon` qua `SnapshotCache` và lọc bí mật (`INV-15`).
5. **Khai báo Subgraph Peer Cục bộ/IPC/SSH (`[branches.peer]` / `[[federation.peers]]`, `FED-020`..`FED-022`):** Một Supergraph `gap-server` có thể gắn trực tiếp các subgraph cục bộ qua `transport = "unix" | "stdio" | "ssh"` (bên cạnh `"grpc"` và `"http"`) mà ứng dụng con không cần mở cổng HTTP/TCP — mặc định `T2` (`FED-025`), không forward bearer (`FED-027`), bắt buộc ghim `sha256` 64-hex cho `stdio` (`SEC-062`), tùy chọn `idle_ttl_ms` (`1_000..=86_400_000`), cùng `ssh_identity_file` / `ssh_known_hosts_file`:

```toml
[[branches]]
id = "notes_app"
protocol = "peer"
trust = "T2"
[branches.peer]
transport = "unix"
endpoint = "unix:///run/user/1000/notes-app/gap.sock"

[[branches]]
id = "inventory_cli"
protocol = "peer"
trust = "T2"
[branches.peer]
transport = "stdio"
endpoint = "stdio:///opt/gap-subgraphs/inventory-peer"
args = ["--serve-stdio"]
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
idle_ttl_ms = 300000

# Peer SSH từ xa (fixed argv, không qua shell): transport = "ssh", endpoint = "ssh://gap@host:22/path/bin",
# tùy chọn ssh_identity_file = "/etc/gap/keys/id_ed25519" & ssh_known_hosts_file = "/etc/gap/keys/known_hosts"
```

## Điểm Mới trong GAP `v1.2.6` (`M15`, `ADR-047`, `FED-014`, `CMP-029`)

1. **Feature Mô-đun Hóa `embed-minimal` & Đồng bộ Offline (`WP-M15-01`, `FED-014`, `SEC-112`):** Tách `http3`, `s1` và toàn bộ `11` crate adapter sau feature gate (`embed-minimal`, `adapter-*`, `full`) trong khi vẫn vendor `rusqlite 0.43.0` và giữ nguyên `rustls = "=0.23.46"`, `0` `aws-lc-rs`, `0` `webpki-roots` và `0` `surrealdb` BSL.
2. **Embedded Mesh v2 (`WP-M15-02`, `FED-014`, `INV-01`, `INV-02`):** Bổ sung truyền tải nội tiến trình không spawn `InProcess<C>` + `InProcessTaskTransport<C>`, `ConnectorRegistryHandle` không khóa (`ArcSwap`), `routes_explicit()` / `into_routes_explicit()` nhường `.fallback(...)` cho host SPA, gọi trực tiếp `execute()` / `decide()`, và đăng ký/gỡ nhánh nóng `register_branch()` / `unregister_branch()` có rollback.
3. **Hook A2A Text-Agent Hai Chế độ & Đóng Toàn bộ 5 Mục `LOW` (`WP-M15-03`, `CMP-029`, `INV-20`):** Bổ sung `A2aTaskBackend::handle_text_message`, `A2aTextAgentHandler` và `EmbeddedGatewayBuilder::with_a2a_text_agent` cho yêu cầu `{ text }` (gắn `TraceExtension` `INV-20` và lưu qua `record_task`, đồng thời giữ `{ gapql }` chạy tất định qua `TaskEngine`), và xử lý gọn toàn bộ `5` mục `LOW` còn lại (`KI-M8-01`, `KI-M9-01`..`04`) tại `docs/known-issues.md`.
4. **SDK TypeScript WebCrypto/Trình duyệt & Python SDK Đồng bộ (`WP-M15-04`, `CMP-029`, `GQL-025`):** Loại bỏ hoàn toàn `node:*` / `process.*` khỏi `sdks/typescript/src/` nhờ SHA-256 pure-JS FIPS 180-4 + `SubtleCrypto` (`computePersistedSha256Async`), đồng thời bổ sung `decide()` + bộ API A2A v1.0 (`agentCard`, `sendA2aMessage`, `getA2aTask`, `listA2aTasks`, `cancelA2aTask` và tương đương bên Python).

## Điểm Mới trong GAP `v1.2.5` (`M14`, `ADR-046`, `FED-002`, `FED-013`, `CMP-024`, `GQL-025`, `RTE-050`)

1. **Giao thức thứ 13 `[branches.a2a]` & Nối dây `A2A v1.0` Toàn diện (`WP-M14-01`, `CMP-024`, `FED-002`, `ADR-046`):** Gắn nhánh `protocol = "a2a"` (mặc định `T2`, TLS/mTLS + `SecretRef`), `GapNetA2aTransport` (không bao giờ forward bearer của client `INV-15`), `ServerA2aTaskBackend` nối `TaskEngine`, `ConnectorDelegatedStepClient` cho bước `submitTask` `delegate` (`INV-20`), tương thích alias JSON-RPC v0.2/v0.3 (`message/send`, `message/stream`, `tasks/*`), và biên dịch `OpKind::Task` trong `gap-snapshot` (`RUN-009`).
2. **Nguyên thủy System-1 `Query.gap.decide` Không Sinh Token (`WP-M14-02`, `GQL-025`, `RTE-050`, `INV-17`):** Mở `GapQuery.decide(input: DecideInput!): DecisionBatch!` hỗ trợ `CHOICE` / `SCORE` / `NOUL` (`outputTokens == 0`, cờ `yes`) trên cả 5 backend `gap-s1` mà vẫn giữ các crate thực thi 100% không phụ thuộc ML (`ARC-002`) và bất biến MCP `tools/list` (`GQL-022`).
3. **SDK Rust Nhúng `gap_server::embed::EmbeddedGatewayBuilder` (`WP-M14-03`, `FED-013`, `NGC-030`):** Cho phép nhúng trực tiếp nút GAP con/chủ bằng `axum::Router` trong cùng tiến trình Rust (`into_router`, `with_branch`, `with_peer_inbound` mặc định fail-closed `403`, cảnh báo `FED-013`/`NGC-030` khi nhánh ghi không idempotent), kiểm chứng loopback Master↔Child E2E đầy đủ.

## Điểm Mới trong GAP `v1.2.4` (`M13`, `ADR-045`, `RTE-007`..`RTE-009`, `ING-039`)

1. **Hệ sinh thái 5 Dialect Embedding & 26 Preset Có Sẵn (`WP-M13-01`, `WP-M13-02`, `RTE-007`, `ADR-045`):**
   - Bổ sung cấu hình thống nhất `[embeddings]` (hỗ trợ biến môi trường `GAP_EMBEDDINGS__*`) phủ đủ 5 dialect: **`in_process`** (bộ mã hóa SafeTensors `F32`/`F16`/`BF16` + `tokenizer.json` thuần Rust `#![forbid(unsafe_code)]`, xác minh SHA-256 qua `ModelManager` `SEC-102`, kèm chế độ tất định không cần file `bge-small-en-v1.5`), **`openai_compatible`** (Ollama `/v1`, vLLM, HuggingFace TEI, `llama.cpp`, LM Studio, OpenAI `text-embedding-3-*`, Azure OpenAI `api-key` + `?api-version=`, Voyage AI, Jina v3, OpenRouter, LiteLLM/Bedrock), **`ollama`** bản địa (`/api/embed`), **`gemini`** bản địa (`:batchEmbedContents` gửi header `x-goog-api-key`, phân tách `RETRIEVAL_QUERY`/`RETRIEVAL_DOCUMENT`), và **`cohere`** bản địa (`/v2/embed` với `search_query`/`search_document`), cùng 26+ preset và cấu hình tùy biến bất kỳ — **`0` crate bên ngoài mới** trong `Cargo.lock`.
2. **Cắt chiều Matryoshka, Ghim Không gian Vector & Hạ cấp BM25 `INV-17` (`WP-M13-02`, `WP-M13-03`, `RTE-008`, `RTE-009`):**
   - Kiểm tra chặt giá trị `f32` hữu hạn, hỗ trợ cắt chiều Matryoshka (`truncate_dimensions <= raw_dim`) + chuẩn hóa L2 và ghim định danh chuẩn `<model_id>@<effective_dim>` vào `gap-snapshot` hoàn toàn không ML (`BoundedElementIndex::build_from_branches_with_embeddings`, bảo toàn tuyệt đối `ARC-002` trên `gap-ql`, `gap-plan`, `gap-exec`, `gap-snapshot`).
   - Thêm phương thức bất đối xứng `Embedder::embed_queries` và `CachedResilientEmbedder` (bộ nhớ đệm LRU+TTL, semaphore giới hạn đồng thời, ngắt `discovery_timeout_ms`, cầu dao trượt) cùng cơ chế kiểm khớp model trong `gap-route`: mọi lỗi mạng, timeout hay lệch model đều hạ cấp êm sang BM25 kèm cảnh báo `GAP_DISCOVERY_DEGRADED` (`INV-17`).
3. **Khóa Riêng tư Mặc định, Ghim DNS, TLS 1.3 PQC & Chẩn đoán CLI (`WP-M13-04`, `WP-M13-05`, `ING-039`, `SEC-041`, `SEC-075`, `SEC-112`):**
   - Mặc định `provider = "disabled"` và `allow_cloud_embeddings = false`; `GapNetEmbeddingTransport` đi hoàn toàn qua `gap-net` (`EgressGuard::check_and_pin`, `max_redirects = 0`, `localhost` chỉ cho loopback, chặn tuyệt đối IP metadata/link-local/IPv6 nhúng, bắt buộc `https://` + `X25519MLKEM768` TLS 1.3 cho cloud), đăng ký `SecretRef` vào `Arc<Redactor>` dùng chung, lọc văn bản bằng `RTE-020` `sanitize()` trước khi mã hóa và bổ sung kiểm tra `embeddings.provider` vào `gap doctor` cùng báo cáo số vector trong `gap ingest`.

## Điểm Mới trong GAP `v1.2.3` (`M12`, `ADR-043`, `ADR-044`, `GQL-063`, `GQL-064`, `SEC-114`, `FLOW-013`)

1. **Chuỗi cung ứng Dependabot & Cứng hóa CI (`WP-M12-01`, `SEC-114`):** Đồng bộ toàn bộ gói Dependabot (`rusqlite 0.41.1`, `tonic 0.14.9`, `prost 0.14.6`, `uuid 1.29.3`) vào `.local/vendor/` kèm SHA-256 kiểm chứng và `0` lỗ hổng `cargo deny`; ghim toàn bộ GitHub Actions về SHA 40 ký tự (`persist-credentials: false`), thu gọn quyền ghi theo từng job, chạy `npm install --ignore-scripts` và bật `check_egress.py`, `spec_trace.py --strict`, `web/build_site.py --check`.
2. **Kiểm toán Bảo mật & Phòng vệ Chống Vét Lược đồ GraphQL (`WP-M12-02`, `ADR-043`, `GQL-063`, `GQL-064`):** Kiểm toán 5 miền `safe-anything` kết hợp đối phó kịch bản Caido MCP GraphQL recon ([`docs/audits/2026-12-06-m12-security-audit.md`](docs/audits/2026-12-06-m12-security-audit.md)); mặc định stripping gợi ý `"Did you mean ...?"` và template gợi mở ở `profile = "prod"` (giữ `GQL-070` ở `dev`), chặn top-level batch JSON array (`422`), hỗ trợ `[gateway].graphql_disable_introspection = true` (`403` cho chủ thể thiếu `admin:schema`, vẫn mở `__typename`) và kiểm định qua `gap doctor` (`gateway.anti_recon`).
3. **Bộ Gộp Cây Nhị Phân Hợp Lưu Kiểu Bend (`WP-M12-03`, `ADR-044`, `FLOW-013`, `INV-02`):** Đánh giá kiến trúc `bendlang/bend` ([`docs/decisions/2026-12-06-bend-interaction-nets-analysis.md`](docs/decisions/2026-12-06-bend-interaction-nets-analysis.md)) và triển khai `bend_tree_map_reduce` thuần Rust (`#![forbid(unsafe_code)]`, không khóa, chặn gas ngay từ đầu, hủy hợp tác khi `fail_fast`) vào luồng thực thi nhiều chunk `FOREACH_ITEM` trong `gap-exec`.
4. **Chuẩn Thiết kế `DESIGN.md` & Tái thiết kế Cổng Web Song ngữ (`WP-M12-04`):** Bổ sung [`DESIGN.md`](DESIGN.md), thiết kế lại `web/styles.css` (`@layer`, `oklab`, Obsidian/Zinc + Emerald-Teal `#0F766E`, `Geist`/`JetBrains Mono`, Asymmetric Split Hero, Bento 2.0, `100svh`, `<dialog>` mobile drawer) cùng header CSP tĩnh và kiểm định tự động trong `web/build_site.py --check`.

## Điểm Mới trong GAP `v1.2.2` (`M11`, `ADR-042`, `ING-036`..`ING-038`)

1. **Bộ Làm giàu LLM Mặt phẳng Điều khiển Local & Cloud (`[ingest.enricher]`, `ING-036`..`ING-038`, `ADR-042`):**
   - Bổ sung codec L2 thuần trong `gap-ingest` hỗ trợ `openai_compatible` (`/chat/completions`, `temperature = 0`, Bearer hoặc Azure `api-key` + `?api-version=`, Ollama, vLLM/`llama.cpp` mạng nội bộ, OpenRouter, LiteLLM/Bedrock proxy) và `anthropic` (`/v1/messages` ép schema JSON qua `tool_choice` `emit_cisg_enrichment` kèm text fallback) với **`0` crate mới** trong `Cargo.lock`.
   - **Phân loại Cục bộ Ghim DNS, TLS 1.3 PQC & Lọc Bí mật (`ING-033`, `ING-037`, `SEC-041`, `SEC-042`, `SEC-112`):** Mọi kết nối HTTP từ enricher đi qua `GapNetEnricherTransport` (`gap-net` `EgressGuard`, `max_redirects = 0`), kiểm tra toàn bộ IP sau phân giải DNS trước khi kết nối, giữ mặc định `allow_cloud_enrichment = false` và kiểm định dải riêng tư `local_cidrs`, bắt buộc `https://` + TLS 1.3 hậu lượng tử (`X25519MLKEM768` `pqc_tls_mode`) cho cloud, che mọi `SecretRef` qua `Redactor` dùng chung, tự hạ cấp về `NullEnricher` (`Degraded`, `auto_activate_allowed = false`, `ING-035`) khi gặp lỗi tạm thời và chặn cứng (`CloudEnrichmentDisabled`) nếu vi phạm chính sách (`gap ingest` / `gap doctor`).
   - **Tuyệt đối Không đưa LLM vào `gap-s1` hay Đường Thực thi Nóng (`ARC-002`, `ADR-028`, `ADR-042`):** Bộ làm giàu LLM chỉ tồn tại trên mặt phẳng điều khiển ingestion (`gap-ingest`, `gap-server`, `gap-cli`), không bao giờ được import bởi `gap-s1`, `gap-route`, `gap-plan`, hay `gap-exec`.

## Điểm Mới trong GAP `v1.2.1` (`M10`, `ADR-040`, `ADR-041`)

1. **Mật mã Hậu lượng tử Thuần Rust & Cấm RSA-2048 (`SEC-112`, `SEC-113`, `REC-011`, `ADR-041`):**
   - Bổ sung NIST FIPS 203 (`ML-KEM-768`/`1024`) và FIPS 204 (`ML-DSA-65`/`87`) thuần Rust (`#![forbid(unsafe_code)]`, 0 `aws-lc-rs`, 0 `webpki-roots`), hỗ trợ khóa lai **`Ed25519 + ML-DSA-65`** cho JWT/JWKS (`kty: "AKP"` / `"GAP-HYBRID"`), W3C VC v2.0 execution receipts (`mldsa65-jcs-2026` + `[eddsa-jcs-2022, mldsa65-jcs-2026]`), `HybridAuditAnchorV2`, `HybridBranchManifest`, A2A `AgentCard`, và CLI `gap receipt pubkey export --pqc` / `gap receipt verify --require-pqc`.
   - Cấm hoàn toàn khóa RSA dưới **`4096` bit** (`MIN_RSA_MODULUS_BITS = 4096`) và **tắt mặc định `RS256`**.
   - Tích hợp thuần Rust **`X25519MLKEM768` (`0x11EC`)** + mã hóa 256-bit (gỡ `TLS13_AES_128_GCM_SHA256`) cho TLS 1.3 (`gap-net`) và HTTP/3 QUIC (`gap-transport`) qua cấu hình `[server] pqc_tls_mode = "hybrid_preferred" | "strict_pqc_only"`.
2. **Hỗ trợ SurrealDB v4 Sạch BSL (`DATA-015`, `ADR-040`):** Hỗ trợ đồng thời SurrealDB 3.x (`/sql`) và SurrealDB 4.x (`path_scoped_v4` `/ns/{ns}/db/{db}/sql` kiểm định an toàn đường dẫn, `compatibility_version`, `read_only_strict`, `read_only_max_staleness_ms <= 60_000`) mà vẫn giữ **`0` crate BSL** trong `Cargo.lock`.
3. **Agent Skill (`skills/gap-protocol/`), Cổng Hướng dẫn Cài đặt & Rust SDK:** Chuẩn hóa bộ skill [`agentskills.io`](https://agentskills.io) và mở rộng tài liệu/cổng web lên **`42` trang song ngữ** kèm tutorial từng bước.

---

## Điểm Mới trong GAP `v1.2a` (`M9`, `ADR-037`..`ADR-040`)

1. **Hệ sinh thái GraphQL v2 (`spec/14-graphql-ecosystem.md`, `GQL-073`, `GQLX-001`..`GQLX-009`, `ADR-037`):**
   - **Live GraphQL Subscriptions & Relay Cursor (`GQLX-001`..`GQLX-002`):** Ghép luồng SSE có chặn bộ nhớ (`SseFrameParser`), phân quyền Cedar trên từng event, che trường `@pii` theo tên gốc (chống lách qua alias `M9-F-04`), bọc `<gap:untrusted>` và hủy upstream ngay khi drop (`0,247–2,626 ms` p50).
   - **Dialect kiểu Hasura SQL, Apollo Federation v2 & Prisma PSL (`GQLX-004`..`GQLX-009`):** Gom lô `_in` qua `foreach` đạt **`261.193,6 ops/s`** (`N=200`), nhập trực tiếp supergraph SDL (`@key`, `@shareable`, `@inaccessible`, `@join__field` siết chống tiêm nhiễm SDL `M9-F-06`), và nhập `.prisma` không cần Node.js (`redact_dsn_credentials`).
   - **`@format(as: COLUMNAR)` tùy chọn (`GQL-073`):** Nén payload JSON phân tích theo đường dẫn phản hồi, đo được **giảm `51,5%`–`52,2%` kích thước byte** (**`417,2k–450,0k ops/s`**, `bench/results/m9/m9_suites.json`).
2. **Cầu nối Hasura NDC v0.2 (`spec/15-ndc-bridge.md`, `NDC-001`..`NDC-008`, `ADR-038`, `adapters/gap-ngc-ndc`):** Thương lượng `/capabilities` & `/schema` OpenDD, chặn alias trùng `tenant_column`, ép kiểm tra tenant ở cả procedure mảng và hàng thô `verify_rows_tenant` (`M9-F-07`), gom lô `variables[]` trong 1 round-trip (**`183.033,2 ops/s`** ở `N=200`).
3. **Adapter OLAP Có Chốt Chặn (`spec/16-data-adapters.md`, `DATA-001`..`DATA-006`, `ADR-039`, `adapters/gap-ngc-olap`):** Mặc định tuyệt đối **`read_only = true`** (chỉ cấp chế độ `INSERT` nối đuôi theo lô khi bật opt-in kèm khóa `partition_keys` bắt buộc và kiểm kiểu chặt `Date`/`DateTime`/`Int64`, cấm mọi truy vấn mutating OLTP/DDL) để bảo vệ cấu trúc merge-tree columnar khỏi phình *parts*, cùng gom lô `IN` `1` vs `200` lời gọi.
4. **Adapter SurrealDB 3.x Sạch BSL (`spec/16-data-adapters.md`, `DATA-007`..`DATA-011`, `ADR-040`, `adapters/gap-ngc-surreal`):** Giao tiếp HTTP/REST thuần qua `gap-net` (`0` crate BSL/Surreal trong `Cargo.lock`), tham số hóa truy vấn (`INSIDE $ids`, **`161.032,9 ops/s`**), cursor xác thực BLAKE3 MAC (`M9-F-02`), mutation bắt buộc `idempotency_key` + chữ ký Ed25519 `ApprovalProof` (`M9-F-03`), và ép kiểm tra `tenant_field` trên từng hàng (`M9-F-09`).
5. **Cấu hình Hợp nhất 12 Giao thức, Redactor Dùng chung & Cứng hóa Bảo mật (`DATA-012`..`DATA-013`, `WP-M9-09`, `WP-M9-11`):** Đóng gói `Arc<Redactor>` / `RedactingVault` dùng chung xuyên 12 giao thức, payload `data` và SSE (`KI-M8-08` đã đóng hoàn toàn), TLS fail-closed cho HTTPS (`M9-F-05`), mở rộng fuzzing từ `16 -> 20` mục tiêu (`60` seed corpus) và đạt cổng bảo mật **`PASS`** tại [`docs/gates/M9-hardening.md`](docs/gates/M9-hardening.md).
6. **Chuyển sang `GAP v1.2b`:** Arrow Flight/IPC (`gap-ngc-olap`), GraphQL-over-WS, DuckDB embedded, Neo4j/Bolt và bộ xuất OTel OTLP qua seam truyền tải L0 (`KI-M8-01`).

---

## Kết quả Thực nghiệm Nổi bật (`1.0-RC`, `M8`, `M9`, `M16`, `M17` & `M21`, `ADR-021`)

| Hạng mục đo đạc | Giá trị thực nghiệm | Bằng chứng đối chiếu |
|---|---|---|
| M21 `Redactor` Aho-Corasick (`1.000` bí mật, `16 KiB`) | Nhanh **`8,19x`** (**`108,65 MiB/s`**, `181,7 / 192,3 us` vs `1234,3 / 1273,7 us`, khớp 100%) | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
| M21 Vector Lượng tử & CSR-HNSW (`25k x 128d`, `R@10 1.0000`) | `sq8_int8`: **`28,13%`** f32 (`868,7 QPS`) · `binary_1bit`: **`3,13%`** f32 (`553,7 QPS`) · `hnsw_csr`: **`90,4 / 129,9 us`**, **`10.912,5 QPS`** | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
| M21 Block-Max WAND BM25 (`50k` tài liệu, `4.674` block) | Nhanh **`58,11x`** (**`224,7 / 569,5 us`** vs `12951,5 / 21872,8 us`, `0` sai lệch) | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
| M21 Bitset Lớp Tương đương Cedar (`50k` res, `32` lớp) | 20 policy: **`61,51x`** (**`54,9 ns/res`**, `2744,2 us/round`, `0` sai lệch) · fixture 3 policy: `13,25x` (`53,3 ns/res`) | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
| M21 Bloom Semi-Join & `ColumnarSoaTable` (`20k` dòng) | Wire Bloom: **`-94,24%`** (`27.646 B` SBBF / `24.576 B` Fuse8, `0` FN, FPR `0,0080`) · RAM SoA: **`-70,49%`** (lossless) | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
| M21 Lá chắn SQLite `IdempotencyStore` & `SlotPoolRing` | Bỏ qua DB **`100,00%`** (`163,0 ns` p50 vs `10812,0 ns`, `0` FN) · `SlotPoolRing`: **`4,8 M ops/s`** (`153,0 ns`, ổn định **`100,00%`**) | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
|---|---|---|
| Chi phí schema MCP tĩnh `2026-07-28` | Cố định **`651` token** cho `N trong {10..1.000}` (so với `203.421` của Direct-MCP ở `N=1.000`) | [`docs/benchmarks/REPORT.md`](docs/benchmarks/REPORT.md) |
| Giảm token khi join liên nhánh (`N=1.000`) | **`99,0%`** không cache (`95,34x`) · **`93,5%`** có cache (`15,42x`) · số lượt `4 -> 2` | [`bench/results/gapbench/baseline.json`](bench/results/gapbench/baseline.json) |
| Duyệt đồ thị mã nguồn (`24` symbols) | **`119,32x`** không cache · **`208,68x`** có cache · số lượt `11 -> 1` | [`bench/results/gapbench/baseline.json`](bench/results/gapbench/baseline.json) |
| Ngưỡng đối chứng trung thực (`ADR-017`) | Direct-MCP vẫn ít token hơn ở tập phẳng nhỏ có cache: `N=10` (`547` vs `4.692`) và `N=50` (`2.385` vs `4.728`) | [`docs/benchmarks/REPORT.md`](docs/benchmarks/REPORT.md) |
| Bộ định tuyến tất định so với System-1 (`G-S1`) | Baseline đạt **`95,24%`** tập test / **`97,22%`** tập held-out top-1 ở **`0,887 ms`** p95 (dự phòng `INV-17`) | [`docs/decisions/G-S1.md`](docs/decisions/G-S1.md) |
| M8 Receipts, Vector, Pipelines, Peer (`N=200`) | Pipelines: **`73.744,6 ops/s`** · `BATCHED_ASYNC`: **`26.674,5 ops/s`** (`0,035 ms`) · Peer: **`19.574,6 ops/s`** · Vector: **`11.043,6 ops/s`** | [`bench/results/m8/m8_suites.json`](bench/results/m8/m8_suites.json) |
| M9 Columnar & SSE Relay (`release`) | `@format(as: COLUMNAR)`: giảm **`51,5%–52,2%`** JSON (`417,2k–450,0k ops/s`) · Live SSE (`N=200`): **`2,626 ms`** p50 (**`72.373,6 ops/s`**) | [`bench/results/m9/m9_suites.json`](bench/results/m9/m9_suites.json) |
| M9 Hasura / NDC / OLAP / Surreal `foreach` (`N=200`) | Hasura `_in`: **`261.193,6 ops/s`** · NDC `variables[]`: **`183.033,2 ops/s`** · OLAP `IN`: **`2.132,7 ops/s`** · Surreal `INSIDE $ids`: **`161.032,9 ops/s`** | [`bench/results/m9/m9_suites.json`](bench/results/m9/m9_suites.json) |
| M16 Truyền tải Đa chế độ & Chuyển nóng (`500` ops) | Stdio: **`2.894,8 ops/s`** (`319,9 us` p50) · In-Proc: **`690,7 ops/s`** (`1.345,2 us`) · UDS: **`672,6 ops/s`** (`1.385,9 us`) · HTTP/1.1: **`588,2 ops/s`** (`1.614,2 us`) · 3 vòng chuyển nóng: **`2.516,2 ops/s`** (**`0/300`** đứt gãy, `1,871 ms` max) | [`bench/results/m16/m16_suites.json`](bench/results/m16/m16_suites.json) |
| M16 `SnapshotCache` & `ResponseCache` (`release`) | `SnapshotCache` ấm: **`3,5x`** (`16` ops) / **`1,5x`** (`64` ops) · `ResponseCache`: giảm tải DB **`99,2%`** (`1.000 -> 8`), **`2,68x`** ops/s (`1.758,0` vs `655,2`), **`2,36x`** p95 | [`bench/results/m16/m16_suites.json`](bench/results/m16/m16_suites.json) |
| M16 `DistributedStore` CAS (`4` / `8` replicas) | Idempotency: **`90.534,2`** / **`77.838,9 ops/s`** · Task lease: **`79.549,3`** / **`58.058,0 ops/s`** · Audit chain: **`49.478,7`** / **`55.825,1 ops/s`** · Context: **`1.180,9`** / **`618,3 ops/s`** | [`bench/results/m16/m16_suites.json`](bench/results/m16/m16_suites.json) |
| Cold start / RSS / TCP + HTTP/3 QUIC / `SIGKILL` | **`1.055 ms`** khởi động · **`9,32 MiB`** idle RSS · **`1.064 req/s`** TCP (`11,54 ms` p95) · **`5.013 req/s`** HTTP/3 QUIC (`2,36 ms` p95, tắt `0-RTT`, `0` lỗi) · **`28,86 ms`** phục hồi sau `kill -9` | [`bench/results/ga_local/report.json`](bench/results/ga_local/report.json) |

---

## Khởi chạy Nhanh & Kiểm chứng Cục bộ

```bash
# 1. Chạy thử Walking Skeleton 5 phút (REST shop + MCP notes + gateway GraphQL/MCP/AG-UI)
./target/dist/gap config check examples/walking-skeleton/gap.toml
python3 examples/walking-skeleton/fixtures/rest_fixture.py --port 9101 &
python3 examples/walking-skeleton/fixtures/mcp_fixture.py --port 9102 &
./target/dist/gap serve --config examples/walking-skeleton/gap.toml

# 2. Siêu đồ thị toolchain Rust tách rời không phụ thuộc (`omni-rust` MCP + `rust-analyzer` LSP + AST + Docs)
./target/dist/gap config check examples/omni-rust-mount/gap.toml
./target/dist/gap policy check --schema policies/schema.cedarschema --policy examples/omni-rust-mount/policy.cedar
just omni-rust-audit   # audit chỉ đọc tùy chọn (loại trừ `.local/vendor/`)

# 2b. Gói plugin ngữ pháp WASM `gap_wasm_grammar_v1` tái lập cho Starlark & Scheme/Racket
gap config check examples/wasm-grammar-pack/gap.toml

# 3. Kiểm tra biên nhận W3C VC v2.0 ngoại tuyến (REC-010)
./target/dist/gap receipt pubkey export --config examples/walking-skeleton/gap.toml --out gateway.pub.pem
./target/dist/gap receipt verify receipt.json --pubkey gateway.pub.pem --anchor anchor-v2.json

# 3. Tái lập GAP-Bench (gồm suite M8, M9, M16) & các bài kiểm tra runtime cục bộ
./bench/results/gapbench/reproduce.sh
cargo run --release -p gapbench --offline --locked -- --verify-results bench/results/m8
cargo run --release -p gapbench --offline --locked -- --verify-m16 bench/results/m16
cargo test --offline --release -p gapbench -- --test-threads=1

# 4. Kiểm tra đặc tả, phân tầng 43 crates, egress hygiene (0/525), ma trận truy vết và bài báo
python3 tools/wp.py validate && python3 tools/check_layers.py && python3 tools/check_egress.py && python3 tools/spec_trace.py --strict
./paper/build-arxiv-bundle.sh
```

---

## Tài liệu, Đặc tả & Bài báo Khoa học

| Hạng mục | Đường dẫn |
|---|---|
| **Cổng Tài liệu, Kiến thức Nền & Học viện Song ngữ (56 trang VI/EN)** | [`web/README.vi.md`](web/README.vi.md) · [`web/vi/index.html`](web/vi/index.html) (VI) · [`web/vi/learn/graphql-and-gap-basics.html`](web/vi/learn/graphql-and-gap-basics.html) · [`web/vi/academy/index.html`](web/vi/academy/index.html) · [`web/index.html`](web/index.html) (EN) · [`web/llms.txt`](web/llms.txt) · `python3 web/build_site.py` · `python3 web/serve.py --port 8787` |
| **Hướng dẫn Cài đặt CLI, Rust SDK & `agentskills.io` Skill** | [`docs/guides/install-and-rust-sdk.md`](docs/guides/install-and-rust-sdk.md) · [`skills/gap-protocol/SKILL.md`](skills/gap-protocol/SKILL.md) · `python3 skills/gap-protocol/scripts/validate-gap-skill.py` |
| **Bài báo Khoa học (LaTeX / HTML / PDF / Markdown)** | [`paper/main.tex`](paper/main.tex) · [`paper/gap-paper.pdf`](paper/gap-paper.pdf) · [`paper/gap-paper.html`](paper/gap-paper.html) · [`docs/paper/GAP-PAPER.md`](docs/paper/GAP-PAPER.md) |
| **Sổ tay Kỹ thuật Chuẩn ASD-STE100 (Kèm Linter)** | [`docs/ste100/README.md`](docs/ste100/README.md) · `python3 dist/check-ste100.py` |
| **Hướng dẫn Nộp arXiv / Zenodo DOI & Chạy GA Linux** | [`docs/paper/PUBLICATION-AND-GA-PLAYBOOK.md`](docs/paper/PUBLICATION-AND-GA-PLAYBOOK.md) · [`dist/set-author.py`](dist/set-author.py) |
| **Cổng Kiểm định Phát hành (`1.0-RC`, `M8`–`M23` & Cứng hóa)** | [`docs/gates/M23.md`](docs/gates/M23.md) · [`docs/gates/M22.md`](docs/gates/M22.md) · [`docs/gates/M21.md`](docs/gates/M21.md) · [`docs/gates/M19.md`](docs/gates/M19.md) · [`docs/gates/M18.md`](docs/gates/M18.md) · [`docs/gates/M17.md`](docs/gates/M17.md) · [`docs/gates/M16.md`](docs/gates/M16.md) · [`docs/gates/M15.md`](docs/gates/M15.md) · [`docs/gates/M14.md`](docs/gates/M14.md) · [`docs/gates/M13.md`](docs/gates/M13.md) · [`docs/gates/M12.md`](docs/gates/M12.md) · [`docs/gates/M11.md`](docs/gates/M11.md) · [`docs/gates/M10.md`](docs/gates/M10.md) · [`docs/gates/M9.md`](docs/gates/M9.md) · [`docs/gates/M9-hardening.md`](docs/gates/M9-hardening.md) · [`docs/gates/M8.md`](docs/gates/M8.md) · [`docs/gates/M8-hardening.md`](docs/gates/M8-hardening.md) · [`docs/known-issues.md`](docs/known-issues.md) · [`docs/gates/RC.md`](docs/gates/RC.md) · [`docs/traceability.md`](docs/traceability.md) |
| **Cấu hình Mẫu Tham chiếu (`examples/`)** | [`walking-skeleton/`](examples/walking-skeleton/) · [`lsp-serena-mount/`](examples/lsp-serena-mount/) · [`film-pipeline/`](examples/film-pipeline/) · [`omni-rust-mount/`](examples/omni-rust-mount/) (gắn `omni-rust` MCP + `rust-analyzer` + AST + docs không phụ thuộc vòng) · [`wasm-grammar-pack/`](examples/wasm-grammar-pack/) (`starlark.wasm` + `scheme.wasm`) |
| **Thiết kế, Cài đặt, SDK, Khái niệm & Bảo mật** | [`DESIGN.md`](DESIGN.md) · [`docs/guides/install-and-rust-sdk.md`](docs/guides/install-and-rust-sdk.md) · [`docs/guides/quickstart.md`](docs/guides/quickstart.md) · [`docs/guides/concepts.md`](docs/guides/concepts.md) · [`docs/guides/connector-authoring.md`](docs/guides/connector-authoring.md) · [`docs/guides/security-hardening.md`](docs/guides/security-hardening.md) · [`docs/guides/operations.md`](docs/guides/operations.md) · [`docs/guides/migration.md`](docs/guides/migration.md) |
| **Đặc tả Chuẩn (`00`–`23`), Quyết định Kiến trúc (`001`–`067`) & Rà soát** | [`spec/`](spec/) · [`docs/01-DECISIONS.md`](docs/01-DECISIONS.md) · [`docs/00-REVIEW.md`](docs/00-REVIEW.md) |
| **Hợp đồng Wire Proto & Gói Công việc (`M0`–`M23`, `198/198`)** | [`proto/`](proto/) · [`work/work-packages.toml`](work/work-packages.toml) · [`work/status.toml`](work/status.toml) |

---

## Trích dẫn Học thuật

Siêu dữ liệu trích dẫn chuẩn cho phần mềm và bài báo nằm trong [`CITATION.cff`](CITATION.cff) và [`.zenodo.json`](.zenodo.json). Có thể kiểm tra tính đồng nhất thông tin tác giả và URL kho mã nguồn bằng lệnh:

```bash
python3 dist/set-author.py --check
```

`Copyright 2026 Nguyễn Duy Đức (Infinite Agent Labs)` · Giấy phép: [Apache-2.0](LICENSE) · Thông báo Bản quyền & Thành phần Bên thứ ba: [`NOTICE`](NOTICE)
