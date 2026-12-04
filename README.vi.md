# GAP — Graph Agent Protocol

> **Ngôn ngữ:** [English (README.md)](README.md) · **Tiếng Việt**

**Graph Agent Protocol (GAP)** là cổng gateway định kiểu chặt chẽ theo profile GraphQL kèm tầng quản trị an toàn zero-trust (giấy phép Apache-2.0, `Copyright 2026 Nguyễn Duy Đức (Infinite Agent Labs)`), hợp nhất **`12` giao thức đầu cuối trong một cấu hình `gap.toml`** (OpenAPI REST, GraphQL subgraph / Federation v2 / Prisma PSL / Hasura-style, gRPC, SQL, CLI sandbox, đồ thị mã nguồn AST, kho Vector, siêu đồ thị nút GAP liên kết, Hasura NDC v0.2, kho phân tích OLAP, SurrealDB 3.x không nhiễm BSL, MCP server, tác vụ ngang hàng A2A và giao diện AG-UI v1.0) phía sau **khám phá lũy tiến (progressive disclosure)**, **liên kết gom lô (batched federation)**, **static dataflow pipelines**, **biên nhận thực thi di động W3C VC v2.0**, **tầng truyền tải dual-stack HTTP/2 + HTTP/3 (QUIC)**, **mô hình quyết định System-1 đa nhà cung cấp (`Laya`, `Jev`, `gemini-decision-1`)**, **phân quyền tất định Cedar**, và **bản chụp snapshot bất biến không khóa**.

**Trạng thái (`v1.2a` / Cột mốc M9 + Cứng hóa · `2026-12-04`):** **`122 / 122` work packages hoàn tất (`M0`–`M9`, `R1`)**, kiểm chứng đầu-cuối (`441` yêu cầu đặc tả / `148` MUST / `4.805` test markers trên `spec/00`–`spec/16`, `38` crates Rust phân tầng với **`0` third-party crate mới** trong `Cargo.lock`, `11` Native Graph Connectors, `16` lệnh CLI, `20` fuzz targets, `415` tệp Rust sản xuất với `0` vi phạm egress, `0` lỗ hổng `CRITICAL`/`HIGH`/`MEDIUM` còn mở tại [`docs/gates/M9-hardening.md`](docs/gates/M9-hardening.md), và `0` lỗ hổng `RUSTSEC`). Kho mã nguồn: [`github.com/vnknowledge2014/GraphProtocol`](https://github.com/vnknowledge2014/GraphProtocol) · Tài liệu & Lab (VI / EN), video & bài báo: [Tài liệu Tiếng Việt](https://vnknowledge2014.github.io/GraphProtocol/vi/) ([`/vi.html`](https://vnknowledge2014.github.io/GraphProtocol/vi.html)) · [English Docs](https://vnknowledge2014.github.io/GraphProtocol/) · [`/llms.txt`](https://vnknowledge2014.github.io/GraphProtocol/llms.txt) · [Bài báo HTML](https://vnknowledge2014.github.io/GraphProtocol/paper/gap-paper.html) · [Video Tiếng Việt](web/media/gap-promo-vi.mp4) · [Video Tiếng Anh](web/media/gap-promo-en.mp4).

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

## Kết quả Thực nghiệm Nổi bật (`1.0-RC`, `M8` & `M9`, `ADR-021`)

| Hạng mục đo đạc | Giá trị thực nghiệm | Bằng chứng đối chiếu |
|---|---|---|
| Chi phí schema MCP tĩnh `2026-07-28` | Cố định **`651` token** cho `N trong {10..1.000}` (so với `203.421` của Direct-MCP ở `N=1.000`) | [`docs/benchmarks/REPORT.md`](docs/benchmarks/REPORT.md) |
| Giảm token khi join liên nhánh (`N=1.000`) | **`99,0%`** không cache (`95,34x`) · **`93,5%`** có cache (`15,42x`) · số lượt `4 -> 2` | [`bench/results/gapbench/baseline.json`](bench/results/gapbench/baseline.json) |
| Duyệt đồ thị mã nguồn (`24` symbols) | **`119,32x`** không cache · **`208,68x`** có cache · số lượt `11 -> 1` | [`bench/results/gapbench/baseline.json`](bench/results/gapbench/baseline.json) |
| Ngưỡng đối chứng trung thực (`ADR-017`) | Direct-MCP vẫn ít token hơn ở tập phẳng nhỏ có cache: `N=10` (`547` vs `4.692`) và `N=50` (`2.385` vs `4.728`) | [`docs/benchmarks/REPORT.md`](docs/benchmarks/REPORT.md) |
| Bộ định tuyến tất định so với System-1 (`G-S1`) | Baseline đạt **`95,24%`** tập test / **`97,22%`** tập held-out top-1 ở **`0,887 ms`** p95 (dự phòng `INV-17`) | [`docs/decisions/G-S1.md`](docs/decisions/G-S1.md) |
| M8 Receipts, Vector, Pipelines, Peer (`N=200`) | Pipelines: **`73.744,6 ops/s`** · `BATCHED_ASYNC`: **`26.674,5 ops/s`** (`0,035 ms`) · Peer: **`19.574,6 ops/s`** · Vector: **`11.043,6 ops/s`** | [`bench/results/m8/m8_suites.json`](bench/results/m8/m8_suites.json) |
| M9 Columnar & SSE Relay (`release`) | `@format(as: COLUMNAR)`: giảm **`51,5%–52,2%`** JSON (`417,2k–450,0k ops/s`) · Live SSE (`N=200`): **`2,626 ms`** p50 (**`72.373,6 ops/s`**) | [`bench/results/m9/m9_suites.json`](bench/results/m9/m9_suites.json) |
| M9 Hasura / NDC / OLAP / Surreal `foreach` (`N=200`) | Hasura `_in`: **`261.193,6 ops/s`** · NDC `variables[]`: **`183.033,2 ops/s`** · OLAP `IN`: **`2.132,7 ops/s`** · Surreal `INSIDE $ids`: **`161.032,9 ops/s`** | [`bench/results/m9/m9_suites.json`](bench/results/m9/m9_suites.json) |
| Cold start / RSS / TCP + HTTP/3 QUIC / `SIGKILL` | **`1.055 ms`** khởi động · **`9,32 MiB`** idle RSS · **`1.064 req/s`** TCP (`11,54 ms` p95) · **`5.013 req/s`** HTTP/3 QUIC (`2,36 ms` p95, tắt `0-RTT`, `0` lỗi) · **`28,86 ms`** phục hồi sau `kill -9` | [`bench/results/ga_local/report.json`](bench/results/ga_local/report.json) |

---

## Khởi chạy Nhanh & Kiểm chứng Cục bộ

```bash
# 1. Chạy thử Walking Skeleton 5 phút (REST shop + MCP notes + gateway GraphQL/MCP/AG-UI)
./target/dist/gap config check examples/walking-skeleton/gap.toml
python3 examples/walking-skeleton/fixtures/rest_fixture.py --port 9101 &
python3 examples/walking-skeleton/fixtures/mcp_fixture.py --port 9102 &
./target/dist/gap serve --config examples/walking-skeleton/gap.toml

# 2. Kiểm tra biên nhận W3C VC v2.0 ngoại tuyến (REC-010)
./target/dist/gap receipt pubkey export --config examples/walking-skeleton/gap.toml --out gateway.pub.pem
./target/dist/gap receipt verify receipt.json --pubkey gateway.pub.pem --anchor anchor-v2.json

# 3. Tái lập GAP-Bench (gồm suite M8, M9) & các bài kiểm tra runtime cục bộ
./bench/results/gapbench/reproduce.sh
cargo run --release -p gapbench --offline --locked -- --verify-results bench/results/m8
cargo test --offline --release -p gapbench -- --test-threads=1

# 4. Kiểm tra đặc tả, phân tầng 38 crates, egress hygiene (0/415), ma trận truy vết và bài báo
python3 tools/wp.py validate && python3 tools/check_layers.py && python3 tools/check_egress.py && python3 tools/spec_trace.py --strict
./paper/build-arxiv-bundle.sh
```

---

## Tài liệu, Đặc tả & Bài báo Khoa học

| Hạng mục | Đường dẫn |
|---|---|
| **Cổng Tài liệu, Kiến thức Nền & Học viện Song ngữ (40 trang VI/EN)** | [`web/README.vi.md`](web/README.vi.md) · [`web/vi/index.html`](web/vi/index.html) (VI) · [`web/vi/learn/graphql-and-gap-basics.html`](web/vi/learn/graphql-and-gap-basics.html) · [`web/vi/academy/index.html`](web/vi/academy/index.html) · [`web/index.html`](web/index.html) (EN) · [`web/llms.txt`](web/llms.txt) · `python3 web/build_site.py` · `python3 web/serve.py --port 8787` |
| **Bài báo Khoa học (LaTeX / HTML / PDF / Markdown)** | [`paper/main.tex`](paper/main.tex) · [`paper/gap-paper.pdf`](paper/gap-paper.pdf) · [`paper/gap-paper.html`](paper/gap-paper.html) · [`docs/paper/GAP-PAPER.md`](docs/paper/GAP-PAPER.md) |
| **Sổ tay Kỹ thuật Chuẩn ASD-STE100 (Kèm Linter)** | [`docs/ste100/README.md`](docs/ste100/README.md) · `python3 dist/check-ste100.py` |
| **Hướng dẫn Nộp arXiv / Zenodo DOI & Chạy GA Linux** | [`docs/paper/PUBLICATION-AND-GA-PLAYBOOK.md`](docs/paper/PUBLICATION-AND-GA-PLAYBOOK.md) · [`dist/set-author.py`](dist/set-author.py) |
| **Cổng Kiểm định Phát hành (`1.0-RC`, `M8`, `M9` & Cứng hóa)** | [`docs/gates/M9.md`](docs/gates/M9.md) · [`docs/gates/M9-hardening.md`](docs/gates/M9-hardening.md) · [`docs/gates/M8.md`](docs/gates/M8.md) · [`docs/gates/M8-hardening.md`](docs/gates/M8-hardening.md) · [`docs/known-issues.md`](docs/known-issues.md) · [`docs/gates/RC.md`](docs/gates/RC.md) · [`docs/traceability.md`](docs/traceability.md) |
| **Hướng dẫn Bắt đầu Nhanh, Khái niệm, Connector & Bảo mật** | [`docs/guides/quickstart.md`](docs/guides/quickstart.md) · [`docs/guides/concepts.md`](docs/guides/concepts.md) · [`docs/guides/connector-authoring.md`](docs/guides/connector-authoring.md) · [`docs/guides/security-hardening.md`](docs/guides/security-hardening.md) · [`docs/guides/operations.md`](docs/guides/operations.md) · [`docs/guides/migration.md`](docs/guides/migration.md) |
| **Đặc tả Chuẩn (`00`–`16`), Quyết định Kiến trúc (`001`–`040`) & Rà soát** | [`spec/`](spec/) · [`docs/01-DECISIONS.md`](docs/01-DECISIONS.md) · [`docs/00-REVIEW.md`](docs/00-REVIEW.md) |
| **Hợp đồng Wire Proto & Gói Công việc (`122/122` hoàn tất)** | [`proto/`](proto/) · [`work/work-packages.toml`](work/work-packages.toml) · [`work/status.toml`](work/status.toml) |

---

## Trích dẫn Học thuật

Siêu dữ liệu trích dẫn chuẩn cho phần mềm và bài báo nằm trong [`CITATION.cff`](CITATION.cff) và [`.zenodo.json`](.zenodo.json). Có thể kiểm tra tính đồng nhất thông tin tác giả và URL kho mã nguồn bằng lệnh:

```bash
python3 dist/set-author.py --check
```

`Copyright 2026 Nguyễn Duy Đức (Infinite Agent Labs)` · Giấy phép: [Apache-2.0](LICENSE) · Thông báo Bản quyền & Thành phần Bên thứ ba: [`NOTICE`](NOTICE)
