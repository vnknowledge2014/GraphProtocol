"""Plain-language bilingual glossary definitions surfaced via accessible toggletips."""
from __future__ import annotations

GLOSSARY: dict[str, dict[str, dict[str, str]]] = {
    "supergraph": {
        "en": {
            "title": "Supergraph",
            "plain": "One shared API directory in front of all your services, databases, and agent tools so callers only talk to one endpoint.",
            "spec": "Compiled by `gap-ingest` into a typed GraphQL profile.",
        },
        "vi": {
            "title": "Supergraph (Siêu đồ thị)",
            "plain": "Một danh mục API hợp nhất đặt trước toàn bộ dịch vụ, cơ sở dữ liệu và công cụ AI để mọi yêu cầu chỉ đi qua một cổng duy nhất.",
            "spec": "Biên dịch bởi `gap-ingest` thành lược đồ GraphQL định kiểu.",
        },
    },
    "branch": {
        "en": {
            "title": "Branch",
            "plain": "One connected backend system inside your gateway (for example, your shop REST API, SQL ledger, or MCP notes tool).",
            "spec": "Declared under `[[branches]]` in `gap.toml`.",
        },
        "vi": {
            "title": "Branch (Nhánh)",
            "plain": "Một hệ thống backend gắn vào cổng gateway (ví dụ: REST API cửa hàng, CSDL SQL hoặc công cụ MCP ghi chú).",
            "spec": "Khai báo qua khối `[[branches]]` trong `gap.toml`.",
        },
    },
    "connector": {
        "en": {
            "title": "Native Graph Connector (NGC)",
            "plain": "A built-in translator that converts REST, SQL, gRPC, GraphQL, CLI, SurrealDB, or agent protocols into uniform typed fields.",
            "spec": "16 shipped NGC adapters (+ MCP & A2A = 18 protocols).",
        },
        "vi": {
            "title": "Native Graph Connector (NGC)",
            "plain": "Bộ chuyển đổi tích hợp sẵn giúp biến REST, SQL, gRPC, GraphQL, CLI, SurrealDB hay giao thức Agent thành các trường dữ liệu thống nhất.",
            "spec": "16 adapter NGC sẵn có (+ MCP & A2A = 18 giao thức).",
        },
    },
    "progressive-discovery": {
        "en": {
            "title": "Progressive Discovery (L0 -> L1 -> L2)",
            "plain": "Loading only a tiny directory at first (651 tokens) and opening detailed tool schemas one card at a time when needed.",
            "spec": "Holds MCP `tools/list` flat from N=10 to N=1,000 tools.",
        },
        "vi": {
            "title": "Khám phá Lũy tiến (L0 -> L1 -> L2)",
            "plain": "Ban đầu chỉ đưa mục lục gọn nhẹ (651 tokens), chỉ khi cần mới mở đúng trang chi tiết của công cụ cần dùng.",
            "spec": "Giữ `tools/list` cố định từ 10 đến 1.000 tools.",
        },
    },
    "dataloader": {
        "en": {
            "title": "DataLoader Batching (@join)",
            "plain": "Collecting 50 repeated ID lookups and merging them into a single bulk call instead of 50 separate round trips.",
            "spec": "Invariant `INV-18`: at most ceil(unique_keys / max_batch) calls.",
        },
        "vi": {
            "title": "Gom lô DataLoader (@join)",
            "plain": "Gom 50 lượt hỏi lặp lại theo từng ID thành một gói truy vấn gộp duy nhất thay vì gọi rời rạc 50 lần.",
            "spec": "Bất biến `INV-18`: tối đa ceil(unique_keys / max_batch) lượt gọi.",
        },
    },
    "cedar": {
        "en": {
            "title": "Cedar Default-Deny Policy",
            "plain": "Strict deterministic code rules that block actions unless explicitly permitted—never letting an AI model guess permissions.",
            "spec": "Evaluated before execution in `gap-sec` (`< 0.1 ms`, `INV-04`).",
        },
        "vi": {
            "title": "Chính sách Cedar Mặc định Từ chối",
            "plain": "Bộ luật kiểm tra thuần code cực nhanh: mặc định chặn mọi thao tác nếu chưa được cấp phép rõ ràng, không bao giờ để LLM tự đoán quyền.",
            "spec": "Kiểm tra tất định trước khi chạy trong `gap-sec` (`INV-04`).",
        },
    },
    "snapshot": {
        "en": {
            "title": "Immutable Snapshot",
            "plain": "A sealed, read-only package of approved schemas, indexes, and access rules shared safely by every incoming request.",
            "spec": "Compiled in Plane 3; published atomically via `gap-snapshot`.",
        },
        "vi": {
            "title": "Snapshot Bất biến",
            "plain": "Một bản đóng gói hoàn chỉnh gồm schema đã duyệt, chỉ mục và luật truy cập; mỗi request đều dùng một bản cố định không bị đổi giữa chừng.",
            "spec": "Biên dịch ở Mặt phẳng 3; hoán đổi nguyên tử qua `gap-snapshot`.",
        },
    },
    "arcswap": {
        "en": {
            "title": "Wait-Free ArcSwap",
            "plain": "An atomic pointer swap letting GAP publish updated branches or policies with zero locks and zero request downtime.",
            "spec": "Pinned in ~15 ns (`INV-02`); auto-reverts via RollbackWatcher.",
        },
        "vi": {
            "title": "Hoán đổi Không khóa ArcSwap",
            "plain": "Kỹ thuật đổi con trỏ nguyên tử giúp cập nhật nhánh hoặc chính sách mới ngay khi đang chạy mà không cần khóa hay dừng dịch vụ.",
            "spec": "Ghim trong ~15 ns (`INV-02`); tự lùi phiên bản khi có lỗi.",
        },
    },
    "zero-ml": {
        "en": {
            "title": "Zero-ML Execution Path",
            "plain": "No neural network or LLM runs when fetching data or checking access—guaranteeing predictable latency and security.",
            "spec": "Enforced across all execution crates by `tools/check_layers.py` (`ARC-002`).",
        },
        "vi": {
            "title": "Đường Thực thi Không ML",
            "plain": "Không dùng mô hình AI hay LLM ở khâu kiểm tra quyền và lấy dữ liệu — bảo đảm tốc độ ổn định và tuyệt đối không bị đánh lừa.",
            "spec": "Kiểm tra tự động ở CI qua `tools/check_layers.py` (`ARC-002`).",
        },
    },
    "system-1": {
        "en": {
            "title": "System-1 Decision Routing",
            "plain": "Fast, non-generative classifiers (`Query.gap.decide`) returning yes/no choices and confidence scores with zero generated prose tokens.",
            "spec": "`outputTokens == 0` with automatic BM25 fallback (`INV-17`).",
        },
        "vi": {
            "title": "Định tuyến Quyết định System-1",
            "plain": "Mô hình phân loại cực nhanh (`Query.gap.decide`) chỉ trả về quyết định đúng/sai và điểm tin cậy mà không sinh một token văn bản nào.",
            "spec": "`outputTokens == 0`, tự hạ cấp an toàn về BM25 nếu tắt (`INV-17`).",
        },
    },
    "rug-pull": {
        "en": {
            "title": "Tool Rug-Pull Attack",
            "plain": "When an external server secretly rewrites a tool description after approval to smuggle hidden instructions into the AI prompt.",
            "spec": "Blocked by BLAKE3 `desc_hash` pinning (`DriftMonitor`, `INV-08`).",
        },
        "vi": {
            "title": "Tấn công Rug-Pull Công cụ",
            "plain": "Khi dịch vụ bên ngoài lén sửa mô tả công cụ sau khi đã được duyệt để nhét câu lệnh độc vào prompt của AI.",
            "spec": "Chặn đứng bằng ghim mã băm BLAKE3 `desc_hash` (`DriftMonitor`).",
        },
    },
    "a2a": {
        "en": {
            "title": "Agent2Agent (A2A v1.0) & Dual-Mode",
            "plain": "Open task protocol letting agents delegate work—supporting both natural-language agent hooks and deterministic structured GraphQL.",
            "spec": "`[branches.a2a]` + `with_a2a_text_agent` + hop limit (`INV-20`).",
        },
        "vi": {
            "title": "Agent2Agent (A2A v1.0) Hai Chế độ",
            "plain": "Giao thức mở để các AI Agent giao việc cho nhau — hỗ trợ cả hook Agent ngôn ngữ tự nhiên lẫn thực thi GraphQL tất định.",
            "spec": "`[branches.a2a]` + `with_a2a_text_agent` + chống lặp hop (`INV-20`).",
        },
    },
    "egress-guard": {
        "en": {
            "title": "SSRF EgressGuard",
            "plain": "A network gatekeeper resolving DNS once and blocking internal/cloud-metadata IPs (`169.254.169.254`) before dialing.",
            "spec": "Single exit gate via Layer L2 `gap-net` (`tools/check_egress.py`).",
        },
        "vi": {
            "title": "Cổng Chặn Ra EgressGuard",
            "plain": "Chốt chặn mạng phân giải DNS đúng một lần và cấm mọi địa chỉ nội bộ hoặc metadata đám mây (`169.254.169.254`) trước khi kết nối.",
            "spec": "Mọi kết nối ngoài phải đi qua `gap-net` (`tools/check_egress.py`).",
        },
    },
    "pqc": {
        "en": {
            "title": "Post-Quantum Cryptography (PQC)",
            "plain": "Pure-Rust encryption (`X25519MLKEM768`) and signatures (`ML-DSA-65`) protecting traffic and receipts against future quantum attacks.",
            "spec": "FIPS 203 + FIPS 204 across TLS 1.3, QUIC HTTP/3, and W3C VC receipts.",
        },
        "vi": {
            "title": "Mật mã Hậu lượng tử (PQC)",
            "plain": "Mã hóa thuần Rust (`X25519MLKEM768`) và chữ ký (`ML-DSA-65`) bảo vệ dữ liệu truyền và biên nhận trước nguy cơ giải mã lượng tử.",
            "spec": "Chuẩn FIPS 203 + FIPS 204 cho TLS 1.3, HTTP/3 và biên nhận W3C VC.",
        },
    },
    "trust-tier": {
        "en": {
            "title": "Trust Tiers (T0 / T1 / T2)",
            "plain": "`T0` = signed platform code, `T1` = admin-reviewed API, `T2` = untrusted external tool locked in an OS sandbox.",
            "spec": "Cross-trust joins blocked for `T2` (`INV-07`); payloads wrapped in `<gap:untrusted>`.",
        },
        "vi": {
            "title": "Phân tầng Tin cậy (T0 / T1 / T2)",
            "plain": "`T0` = chữ ký tổ chức, `T1` = API do admin duyệt, `T2` = công cụ ngoài bị nhốt trong OS sandbox.",
            "spec": "Cấm nối chéo từ `T2` (`INV-07`); mọi dữ liệu trả về được bọc `<gap:untrusted>`.",
        },
    },
    "in-process": {
        "en": {
            "title": "In-Process & IPC Embedded Mesh",
            "plain": "Embedding the GAP engine inside a host Rust app (`embed-minimal`) or adding local `unix://`/`npipe://`/`stdio://` IPC (`embed-ipc`) without compiling HTTP/3 or WAN adapters.",
            "spec": "`EmbeddedGatewayBuilder` + `routes_explicit()` + `enable_local_ipc()` (`ADR-047`, `ADR-048`).",
        },
        "vi": {
            "title": "Mesh Nhúng & IPC Trong Tiến trình",
            "plain": "Nhúng thẳng lõi GAP vào ứng dụng Rust (`embed-minimal`) hoặc thêm IPC cục bộ `unix://`/`npipe://`/`stdio://` (`embed-ipc`) mà không kéo HTTP/3 hay adapter WAN.",
            "spec": "`EmbeddedGatewayBuilder` + `routes_explicit()` + `enable_local_ipc()` (`ADR-047`, `ADR-048`).",
        },
    },
}
