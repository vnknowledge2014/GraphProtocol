# GAP Specification — 18 LMAX Disruptor Engine, Zero-Copy Fast-Path, Binary `GAPB` Pipelining & Thread-per-Core Runtime

Normative IDs `RUN-100`..`RUN-108`, `OPS-057`..`OPS-061`, `FED-028`..`FED-029`. Rationale: `ADR-051`, `ADR-052`, `ADR-053`. Related: `ADR-002`, `ADR-021`, `ADR-024`, `ADR-033`, `ADR-041`, `ADR-048`..`ADR-050`.

---

## 1. Safe-Rust LMAX Disruptor Ring Engine (`RUN-100`..`RUN-102`)

- **RUN-100 (Safe-Rust Cache-Line-Padded Disruptor Rings — `#![forbid(unsafe_code)]`, `INV-02`).**
  - `gap-core::ring` (`L0`) MUST provide pre-allocated power-of-two (`>= 2`) lock-free ring buffers — `SpscRing<T>`, `MpscRing<T>`, and `SpmcBroadcastRing<T>` — implemented with 100% safe Rust (`#![forbid(unsafe_code)]`) using cache-line-padded sequence cursors (`crossbeam_utils::CachePadded<AtomicU64>`) and lock-free `arc_swap::ArcSwapOption<T>` slots (`INV-02`).
  - Ring constructors MUST reject non-power-of-two or `< 2` capacities fail-closed, never acquire blocking `Mutex`/`RwLock` guards on enqueue/dequeue hot paths, and release remaining slot entries cleanly on `close()` / `Drop`.

- **RUN-101 (Selectable Power-Safe `WaitStrategy` — `ParkSignal` & `Waiter`).**
  - `gap-core::ring::wait` MUST expose `WaitStrategy` with four serde/config-compatible modes: `Blocking`, `Adaptive` (default — brief spin + thread yield before bounded condvar park), `Yield`, and `BusySpin` (opt-in low-latency profile).
  - Blocking/adaptive ring waits MUST use edge-triggered wakeups via `ParkSignal` and honor explicit bounded timeouts without busy-looping when `WaitStrategy::Adaptive` or `WaitStrategy::Blocking` is active.

- **RUN-102 (Consumer Smart Batching & `SequenceBarrier` Stage Coordination).**
  - `SpscRing::drain_batch`, `MpscRing::drain_batch`, and `SpmcSubscriber::try_recv_batch` MUST support LMAX Smart Batching — draining up to `max` available sequential slots per consumer wakeup — and `gap-core::ring::barrier` MUST expose `SequenceCursor` and `SequenceBarrier` tracking the minimum upstream sequence (`wait_for`) for multi-stage diamond pipelines.

---

## 2. Staged Audit Pipeline, SPMC Subscriptions & Cross-Request Micro-Batching (`RUN-103`..`RUN-105`)

- **RUN-103 (`NonBlockingAuditSequencer` Disruptor MPSC Ring & Staged Receipt Commits — `REC-007`, `INV-02`, `INV-14`, `SEC-090`).**
  - `gap-store::audit::sequencer::NonBlockingAuditSequencer` MUST enqueue `Privileged`, `sync_read_receipts`, and `BATCHED_ASYNC` audit operations over disjoint bounded `MpscRing` queues configured with `AuditSequencerConfig::wait_strategy`, committing ready batches using Smart Batching within a single SQLite WAL batch transaction and advancing a monotonic `SequenceCursor` after durable commit without altering `INV-14` hash-chain integrity or backpressure errors.

- **RUN-104 (`DisruptorSubscriptionHub` SPMC Fan-Out, Lag Detection & Cancel-on-Drop — `GQLX-009`, `SEC-083`, `INV-12`).**
  - `gap-exec::subscribe` MUST provide `DisruptorSubscriptionHub` backed by `SpmcBroadcastRing`, allowing independent concurrent subscribers to advance lock-free per-subscriber cursors via Smart Batching while isolating slow subscribers (reporting explicit lag overflow errors without blocking faster subscribers), applying per-event Cedar field authorization + `@pii` masking + `<gap:untrusted>` taint spotlighting (`SEC-083`), and cancelling downstream delivery promptly on drop (`INV-12`).

- **RUN-105 (Opt-In Tenant-Isolated `MicroBatchCoalescer` — `INV-09`, `INV-18`).**
  - `gap-exec::micro_batch::MicroBatchCoalescer` (`[exec.micro_batch]`, `enabled = false` default) MUST enqueue concurrent read items over a bounded `MpscRing`, coalesce ready items arriving within `window_us` (up to `max_batch`) strictly keyed by `MicroBatchKey { tenant, snapshot_gen, branch_id, operation_name, selection_hash }`, dispatch ONE batched `foreach` upstream call per distinct key (`INV-18`), demultiplex responses/errors cleanly per caller index, and MUST NEVER batch mutations or merge items across tenants, snapshot generations, or branches (`INV-09`).

---

## 3. Zero-Copy Execution, `OperationCache` & Pre-Parse `ResponseCache` Fast-Path (`RUN-106`..`RUN-108`)

- **RUN-106 (Zero-Copy Direct `TransportEngine` Execution — `OPS-051`, `ARC-002`).**
  - `gap-transport` (`TransportEngine`, `OperationLayer`, `PipelineOutput::Assembled`) MUST support direct `OperationPayload::Direct(ParsedHttpGraphqlRequest)` inputs and structured `Arc<ExecResponse>` outputs alongside raw wire JSON `Bytes`, avoiding redundant JSON encode/decode round-trips on in-process and binary IPC paths while keeping `OPS-051`, redaction, `REC-001` receipts, and HTTP/SSE byte parity unchanged.

- **RUN-107 (Cedar-Isolated `OperationCache` — `INV-01`, `INV-04`, `INV-09`, `TM-22`).**
  - `gap-transport` MUST provide a bounded `OperationCache` (`[gateway.fast_path]`) keying validated GraphQL `ValidatedOperation` templates strictly by `(tenant, snapshot_gen, policy_version, principal_visibility_hash, query_blake3, operation_name, operation_mode, is_registered, is_sse, promote_vars_hash)`.
  - `OperationCache` hits MUST STILL coerce per-request incoming variables, enforce variable/complexity limits, and evaluate authorization cleanly, and MUST NEVER share entries across tenants (`INV-09`), snapshot generations (`INV-01`), Cedar policy reloads (`TM-22`), or callers with differing `principal_visibility_hash` (`INV-04`).

- **RUN-108 (Lock-Free `ArcSwap` Branch Epochs, Pre-Serialized Wire Bytes & Pre-Parse `ResponseCache` Fast-Path — `RUN-097`..`RUN-099`, `INV-02`).**
  - `ResponseCache` MUST track per-`(tenant, branch)` mutation epochs via wait-free `ArcSwap` on the read path (eliminating `RwLock` read locks during cache hits, `INV-02`) and store pre-serialized response wire `Bytes` matching `transport_origin` alongside structured `Arc<ExecResponse>`.
  - When both `gateway.response_cache.enabled` and `gateway.fast_path.pre_parse_response_cache` are enabled, the pipeline MAY satisfy repeat read queries directly from `ResponseCache` prior to GraphQL AST parsing (`apollo-compiler`) and full Cedar entity construction ONLY when keyed by `(tenant, snapshot_gen, policy_version, principal_visibility_hash, query_or_persisted_digest, operation_name, canonical_variables_hash, transport_origin, operation_mode, is_registered)`, with intact lock-free branch epochs, and bypassing fail-closed whenever `is_sse`, `requires_receipt`, `request_receipt`, `dry_run == Some(true)`, `tainted_dataflow`, `idempotency_key.is_some()`, `!promote_non_null_vars.is_empty()`, or HTTP `GET` non-registered query applies.

---

## 4. `GAPB` v1 Binary Pipelined Framing & Thread-per-Core `SO_REUSEPORT` Runtime (`OPS-057`..`OPS-061`, `FED-028`..`FED-029`)

- **OPS-057 (`GAPB` v1 Binary Protobuf Wire Framing & Fail-Closed Header Validation).**
  - `gap-proto::wire` (`L1`) MUST provide pure-Rust `prost` binary wire framing (`GapWireFrame`, `GapWireRequest`, `GapWireResponse`, `GapWireBatchRequest`, `GapWireBatchResponse`) prefixed by a fixed 10-byte big-endian header: 4-byte magic `"GAPB"`, 1-byte protocol version `1` (`GAPB_VERSION_V1`), 1-byte bitflags, and 4-byte payload byte length.
  - Decoders MUST fail closed on bad magic, unsupported protocol version, reserved/corrupt frame sizes (`payload_len == 0` or `> max_frame_bytes`), truncated payloads, or malformed Protobuf bytes, while keeping compiled `.proto` descriptors (`ADR-024`) unchanged.

- **OPS-058 (Auto-Negotiated Dual `{`/NDJSON + `GAPB` Binary Framing & `stream_id` Pipelining on `unix://` and `stdio://`).**
  - `gap-transport::local_ipc` (`unix://`) and `gap-ngc-sdk::stdio` (`stdio://`) MUST support auto-negotiated dual framing inspecting incoming frame prefixes: existing JSON/NDJSON (`{`) and JSON-RPC transports MUST continue working with 100% backwards compatibility, while `GAPB` binary connections MUST support bounded concurrent `stream_id` request pipelining over a single persistent socket/pipe without response interleaving corruption or unbounded per-connection task growth.

- **OPS-059 (`[server.runtime]`, `[gateway.fast_path]`, `[exec.micro_batch]` Config & Validation).**
  - `gap-core::runtime_profile` (`L0`) MUST expose `RuntimeTopology` (`work_stealing` default, `thread_per_core`), `RuntimeProfileConfig` (`topology`, `shards`, `wait_strategy`, `tcp_nodelay`, `listen_backlog`), `FastPathConfig`, and `MicroBatchConfig` integrated under `GapConfig` with `#[serde(default)]` backwards compatibility.
  - `GapConfig::validate` MUST fail closed on `shards == Some(0)`, `listen_backlog == 0`, zero `max_entries` when `operation_cache_enabled = true`, zero `window_us`/`max_batch` when `micro_batch.enabled = true`, or invalid ring capacities (`< 2` or non-power-of-two).

- **OPS-060 (Thread-per-Core `SO_REUSEPORT` Share-Nothing Server Runtime — `ADR-033`, `RUN-090`).**
  - `gap-net::listener` (`L2`, allowlisted under `check_egress.py`) MUST encapsulate `socket2` listener creation (`SO_REUSEADDR`, `SO_REUSEPORT` when enabled, configurable backlog, and `TCP_NODELAY`) so higher crates never import raw socket dialers/listeners directly (`ADR-033`).
  - `gap-transport::serve::serve_thread_per_core` and `gap-server` (`L5`) MUST spawn `shards` dedicated OS worker threads running `current_thread` Tokio runtimes over distinct `SO_REUSEPORT` listeners sharing `Arc<AppState>` (`ArcSwap<Snapshot>`, wait-free metrics/epochs) and draining in-flight connections cleanly within `shutdown_grace` on cancellation (`RUN-090`).

- **OPS-061 (GAP-Bench M17 Deterministic Before/After Performance Gate — `ADR-021`).**
  - `bench/gapbench` MUST execute deterministic `--release` M17 benchmark suites (`bench/results/m17/`) measuring: (1) safe Disruptor ring throughput (`SpscRing`, `MpscRing`, `SpmcBroadcastRing`), (2) `NonBlockingAuditSequencer` 4/8-producer p99 latency & intact BLAKE3 chains, (3) `TransportEngine` zero-copy + `OperationCache` + pre-parse `ResponseCache` fast-path vs M16 baselines, (4) `unix://` `GAPB` binary pipelined/batched vs NDJSON, (5) `MicroBatchCoalescer` call reduction + `DisruptorSubscriptionHub` SPMC fan-out, and (6) `WorkStealing` vs `ThreadPerCore` `SO_REUSEPORT` HTTP throughput and graceful drain.

- **FED-028 (`GAPB` Binary Pipelined Framing over `lan+pqc://` Offline PQC Mesh — `FED-023`..`FED-027`, `INV-20`).**
  - `gap-net::lan_peer` and `gap-server::transport_controller` MUST support auto-negotiated `GAPB` binary Protobuf frames alongside HTTP/1.1 inside authenticated hybrid `X25519MLKEM768` + `ML-DSA-65` RFC 10073 pinned `lan+pqc://` tunnels, enforcing zero caller bearer token passthrough (`SEC-011`), `TransportOrigin::OfflineLanPqc` (`OPS-056`), default `T2` quarantine (`FED-025`), and `INV-20` hop/trace checks.

- **FED-029 (Bounded `GapWireBatch` Multi-Operation Isolation — `INV-04`, `INV-09`).**
  - When processing `GapWireBatchRequest` frames across `unix://`, `stdio://`, or `lan+pqc://`, each batch MUST stay bounded (`requests.len() <= max_batch`, defaulting to `limits.max_root_fields` / safe cap) and execute every sub-request independently through full `Principal`, `TenantId`, and Cedar authorization (`INV-04`, `INV-09`), never escalating privileges or sharing results across distinct sub-request headers or principals.
