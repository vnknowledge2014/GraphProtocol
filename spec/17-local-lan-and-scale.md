# GAP Specification — 17 Local IPC, Offline PQC LAN & Horizontal Scale

Normative IDs `OPS-050`..`OPS-056`, `FED-020`..`FED-027`, `RUN-092`..`RUN-099`. Rationale: `ADR-048`, `ADR-049`, `ADR-050`. Related: `ADR-009`, `ADR-013`, `ADR-020`, `ADR-024`, `ADR-026`, `ADR-029`, `ADR-033`, `ADR-041`, `ADR-045`, `ADR-046`, `ADR-047`.

---

## 1. Multi-Mode Transport Matrix, Uniform GAP-QL, CLI & Snapshot Cache (`OPS-050`..`OPS-056`)

- **OPS-050 (`TransportModesConfig` — 0–3 Hot-Toggle Modes & Listener Collision Validation).**
  - `gap-core` (`L0`) MUST expose `TransportModesConfig` under `[transport_modes]` supporting `0`, `1`, `2`, or `3` concurrently active runtime transport modes: `local_ipc` (Unix domain sockets, Windows named pipes, stdio, exec, ssh), `offline_lan` (`lan+pqc://` peer mesh without internet access), and `http_server` (TCP HTTP/1.1 + HTTP/2, optional HTTP/3 QUIC, and gRPC listeners).
  - Running with `0` enabled listener modes MUST remain valid for in-process `EmbeddedGateway` (`FED-014`) and single-shot CLI execution; toggling modes across reload boundaries (`spec/06-runtime.md` §9) MUST leave L0–L3 snapshot, planner, and Cedar semantics unchanged.
  - Configuration validation (`GapConfig::validate` / `TransportModesConfig::validate_against_server`) MUST reject any `(ip, port)` listener collision across active modes (including wildcard `0.0.0.0` / `::` overlapping specific bind addresses on the same non-zero port, while preserving TCP `server.listen` + UDP `server.http3_listen` dual-stack coexistence per `OPS-005` / `ADR-026`) and duplicate socket paths with `ConfigError::Validation`.

- **OPS-051 (Uniform GAP-QL Syntax & Execution Plane Across All Modes).**
  - Every transport mode (`local_ipc`, `offline_lan`, `http_server`, and in-process `EmbeddedGateway`) MUST execute the identical GraphQL `September 2025` GAP-QL profile (`GQL-001`), persisted operation safelist/hybrid checks (`GQL-060`), `ArcSwap<Snapshot>` request pinning (`INV-01`), zero-lock request path (`INV-02`), zero-ML typed execution (`ARC-002`, `INV-03`), deterministic Cedar authorization (`INV-04`), `PlanLayer`, `ExecLayer`, and `REC-001` receipts (`ADR-029`).
  - Transport framing MUST stay strictly isolated at Layer `L4` (`ARC-001`) and MUST NOT introduce mode-specific query syntax or authorization shortcuts.

- **OPS-052 (`EndpointUri` Canonical Scheme Parser & Injection/Traversal Rejection).**
  - `gap-core` (`L0`) MUST provide a typed `EndpointUri` parser supporting the 9 canonical schemes: `exec://`, `stdio://`, `unix://`, `npipe://`, `ssh://`, `lan+pqc://`, `https://`, `h3://`, and `grpc://`.
  - `EndpointUri::parse` MUST fail closed on empty or whitespace-containing inputs, ASCII control characters (`\0`, `\r`, `\n`), shell metacharacters (`;`, `|`, `&`, `$`, `` ` ``, `<`, `>`, `(`, `)`, `{`, `}`, `*`, `?`, `!`, `~`, `'`, `"`, `\`), path traversal segments (`..` or percent-encoded `%2e`/`%2f`/`%5c`/`%00`), embedded password/userinfo (`user:pass@`, `INV-15`), leading-hyphen option injection in `exec://`/`stdio://`/`ssh://` targets (`TM-08`), and out-of-range ports (`0` or `> 65535`).

- **OPS-053 (`gap` Local-IPC & Peer Hub CLI Contract).**
  - `gap-cli` (`OPS-044`) MUST expose local-IPC and peer-hub commands: `gap exec` (single-shot GAP-QL query/mutation or persisted operation against a local IPC socket, stdio peer, or local `gap.toml`), `gap ls` (list visible L0 branches/operations filtered by Cedar `Discover`, `INV-05`), `gap search` (L1 progressive-disclosure `__search`), `gap schema` (L2 `__type` / SDL projection), `gap decide` (public `Query.gap.decide` batch evaluation `GQL-025`, `RTE-050`, `INV-17`), and `gap hub` (inspect, pair, and revoke `local_ipc` / `offline_lan` peers).
  - Every command MUST support deterministic `--json` output, validate target endpoints via `EndpointUri` (`OPS-052`), and redact secrets in all outputs (`INV-15`, `SEC-041`).

- **OPS-054 (`SnapshotCache` On-Disk Integrity & Cold-Start Contract).**
  - Control-plane snapshot persistence (`SnapshotCache`) MAY cache compiled supergraph metadata and precomputed index artifacts on disk to accelerate cold starts (`OPS-003`), keyed by `tenant_id` (`INV-09`), `format_version` (`ADR-024`), `branch_set_hash`, and pinned `embedding_model_id` (`RTE-002`, `ADR-045`).
  - Loading a cached snapshot MUST verify a full-payload BLAKE3 integrity digest (and gateway signature when configured in `prod`), reject version or `embedding_model_id` mismatches cleanly (falling back to live composition without corrupting state), and persist cache entries atomically (`temp` + `fsync` + `rename`) under `0700` directory / `0600` file permissions.

- **OPS-055 (`embed-ipc` Modular Feature Profile).**
  - `gap-transport` and `gap-server` MUST support an `embed-ipc` feature profile (extending `FED-014` `embed-minimal`) enabling local IPC listeners and connectors (`unix://`, `npipe://`, `stdio://`) alongside direct in-process `EmbeddedGateway` execution without compiling TCP `http_server`, `http3` QUIC, or external WAN adapters.
  - `embed-ipc` builds MUST uphold `#![forbid(unsafe_code)]`, `ARC-002` ML-free execution paths, and `SEC-112` `rustls` pinning whenever TLS/HTTP3 features are co-enabled.

- **OPS-056 (`TransportOrigin` Provenance Attributes & Deterministic Cedar Visibility).**
  - Transport and authentication layers MUST stamp each caller's `Principal.attrs` via `Principal::with_transport_origin` with `ATTR_TRANSPORT_ORIGIN` (`"transport_origin"`), optional OS peer UID `ATTR_TRANSPORT_UID` (`"transport_uid"`), and optional peer cryptographic fingerprint `ATTR_TRANSPORT_FINGERPRINT` (`"transport_fingerprint"`).
  - Transport origin attributes MUST be derived solely from the server-side socket/handshake/process boundary (`SEC-010`), MUST overwrite or discard any untrusted client header/claim attempting to spoof transport provenance, and MUST be available deterministically to Cedar policies (`INV-04`, `SEC-022`) and audit records (`SEC-024`).

---

## 2. Local IPC & Offline PQC LAN Federation (`FED-020`..`FED-027`)

- **FED-020 (Local Socket Permissions & OS Peer Credential Authentication).**
  - Unix domain socket (`unix://`) listeners MUST create parent runtime directories with mode `0700`, bind the socket file with mode `0600`, refuse symlinked paths, and authenticate connecting peers via kernel `SO_PEERCRED` (Linux) or `LOCAL_PEERCRED` / `getpeereid` (macOS/BSD).
  - Windows named pipe (`npipe://`) listeners MUST apply an owner-only DACL restricting access to the owning OS user SID.
  - Peer connections whose OS UID is neither the server process UID nor explicitly present in `transport_modes.local_ipc.allowed_peer_uids` MUST fail closed with `GAP_UNAUTHENTICATED` (`SEC-003`).
  - Declarative `[branches.peer]` and `[[federation.peers]]` entries in `gap.toml` accept `transport = "unix"` (alongside `"grpc"` and `"http"`) with an `EndpointUri`-validated `unix://` endpoint (`OPS-052`), rejecting mTLS/SPIFFE and stdio/SSH-only fields (`args`, `sha256`, `idle_ttl_ms`, `ssh_identity_file`, `ssh_known_hosts_file`).

- **FED-021 (Sandboxed `StdioPeerTransport` with Bounded Framing & Idle-TTL Reaping).**
  - `StdioPeerTransport` (`stdio://` / `exec://`) MUST launch only binaries listed in `trust.exec_allowlist` with verified absolute path + `sha256` (`SEC-062`), scrubbed environment, and OS sandbox isolation (`SEC-070`, `SEC-071`), enforcing `limits.max_request_body_bytes` and `limits.max_response_body_bytes` on line/length-prefixed frames.
  - Idle child transports MUST be reaped after `stdio_idle_ttl_ms` (closing pipes and waiting without zombies) and drained cleanly within `shutdown_grace_ms` (`RUN-090`).
  - Declarative `[branches.peer]` and `[[federation.peers]]` entries accept `transport = "stdio"` with an absolute-path `stdio://` or `exec://` `EndpointUri` (`OPS-052`), mandatory 64-hex `sha256` binary pinning (`SEC-062`), optional `args` (rejecting `\0`, `\r`, `\n`), and optional `idle_ttl_ms` (`1_000..=86_400_000`), rejecting mTLS/SPIFFE and SSH-only fields.

- **FED-022 (Fixed-Argv `SshPeerTransport` Without Shell Interpolation).**
  - `SshPeerTransport` (`ssh://`) MUST spawn `ssh` strictly via fixed `Command` argv arrays and MUST NEVER invoke a shell (`sh -c`, `cmd /c`, `TM-08`).
  - `SshPeerTransport` MUST pass `-o BatchMode=yes`, `-o StrictHostKeyChecking=yes`, explicit `-p <port>`, and `--` before remote target arguments, using validated `EndpointUri` fields (`OPS-052`) that forbid leading `-` option injection and `user:pass@` credentials (`INV-15`).
  - Declarative `[branches.peer]` and `[[federation.peers]]` entries accept `transport = "ssh"` with an `ssh://` `EndpointUri` (`OPS-052`), a remote path or non-empty validated `args` (rejecting whitespace, control chars, shell metacharacters, `..`, and leading `-` option injection per `TM-08`), optional `idle_ttl_ms` (`1_000..=86_400_000`), and optional absolute `ssh_identity_file` / `ssh_known_hosts_file` (no `,` in `ssh_known_hosts_file`), rejecting mTLS/SPIFFE and `sha256` fields.

- **FED-023 (Offline LAN PQC Mutual Identity & Key Exchange — `SEC-112`, `SEC-113`, `ADR-041`).**
  - `offline_lan` (`lan+pqc://`) MUST operate with zero public internet, external DNS, or external PKI dependencies, authenticating nodes with hybrid `ML-DSA-65 + Ed25519` identity keys (`SEC-113`) over TLS 1.3 / QUIC negotiating `X25519MLKEM768` (`0x11EC`) and 256-bit AEAD cipher suites (`SEC-112`).

- **FED-024 (RFC 10073 Hybrid TOFU Pinning & BLAKE3 SAS / QR Pairing).**
  - Peer pairing (`gap hub pair`) MUST compute a canonical `blake3` fingerprint over the peer's RFC 10073 hybrid `ML-DSA-65 + Ed25519` public identity key and verify a BLAKE3 Short Authentication String (SAS) or signed QR pairing token bound to both peers' public keys before committing a Trust-On-First-Use (TOFU) pin.
  - Subsequent `lan+pqc://` handshakes MUST verify the pinned hybrid fingerprint in constant time; any mismatch MUST reject the connection and mark the peer branch `DRIFT` / `QUARANTINED` (`ING-053`, `INV-08`).

- **FED-025 (Default `T2` Quarantine for Newly Paired TOFU & Local Peers).**
  - Every newly paired `lan+pqc://`, `ssh://`, or `stdio://` peer MUST default to Trust Tier `T2` (`FED-005`, `ADR-013`, `SEC-061`): mutations forbidden (`Forbid` on `Mutate`), outputs spotlighted with `<gap:untrusted>` (`SEC-083`), hidden unless `expose_t2 = true`, and excluded from cross-trust `@join` until explicitly promoted to `T1` or verified via signed `T0` manifest (`SEC-060`).

- **FED-026 (Scoped LAN `EgressGuard` Extending `SEC-075`).**
  - When `transport_modes.offline_lan.enabled = true`, `EgressGuard` (`gap_sec::egress`, `SEC-075`, `TM-06`) MAY permit outbound `lan+pqc://`, `https://`, or `h3://` dials to RFC 1918 / RFC 4193 / RFC 6598 private LAN addresses ONLY when the DNS-pinned target IP lies strictly inside `transport_modes.offline_lan.lan_allow_cidrs` AND matches an explicitly paired peer endpoint.
  - Scoped LAN egress MUST unconditionally continue blocking cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`), unspecified ranges (`0.0.0.0/8`, `::/128`), multicast ranges, unpinned link-local targets, and HTTP redirects (`ADR-033`).

- **FED-027 (Zero Bearer Passthrough, Hop Loops & Peer Revocation Across Local/LAN Links).**
  - All `local_ipc` and `offline_lan` peer links MUST enforce zero caller bearer token passthrough (`SEC-011`, `TM-04`), preserve `INV-20` `trace_path` cycle rejection and `max_hops` limits (`FED-009`, `TM-20`), and support immediate peer revocation (`gap hub unpair`) purging pinned TOFU fingerprints and invalidating cached plans/responses for that peer.

---

## 3. Distributed Store Parity, Cluster Quotas & Cedar-Scoped Response Cache (`RUN-092`..`RUN-099`)

- **RUN-092 (Full 4-Trait Distributed `gap-store` & `store-surreal` Parity — `ADR-020`, `ADR-033`, `ARC-007`).**
  - `gap-store` (`L1`) MUST provide `DistributedStore<T>` over an injected async `DistributedStoreTransport` trait (with an atomic multi-replica `InMemoryClusterEngine` test backend) implementing all 4 storage traits: `ContextStore`, `TaskStore`, `IdempotencyStore`, and `AuditLog`, partitioned by `TenantScope` (`INV-09`) with zero direct socket or HTTP client imports inside `gap-store` (`ADR-033`, `ARC-007`).
  - Under `--features store-surreal`, `gap-store` MUST likewise implement all 4 traits (`SurrealContextStore`, `SurrealTaskStore`, `SurrealIdempotencyStore`, `SurrealAuditLog`) over `SurrealTransport` (`DATA-007`).

- **RUN-093 (Distributed `TaskStore` CAS Lease Claim, Renewal & Expired-Lease Reclaim — `RUN-081`, `INV-02`).**
  - Distributed `TaskStore` implementations MUST execute atomic Compare-And-Swap (CAS) worker lease claims, lease heartbeat renewals (`lease_expires_at`), and expired-lease reclaims across concurrent gateway replicas without holding `Mutex` or `RwLock` guards across `.await` (`INV-02`), guaranteeing single-owner step execution (`RUN-081`).

- **RUN-094 (3-State CAS `IdempotencyStore` & Stuck-Lease TTL Takeover — `RUN-072`).**
  - Distributed `IdempotencyStore` implementations MUST implement a 3-state CAS state machine (`InProgress`, `Completed`, `Failed`), verify the 32-byte BLAKE3 request fingerprint on every transition (returning `IdempotencyOutcome::Conflict` -> `GAP_IDEMPOTENCY_CONFLICT` on mismatch), and allow deterministic stuck-lease takeover when an `InProgress` reservation exceeds its lease TTL so crashed replicas never permanently wedge retryable mutations.

- **RUN-095 (Distributed Monotonic Hash-Chained `AuditLog` Append & Verify — `SEC-090`, `SEC-092`, `INV-14`).**
  - Distributed `AuditLog` implementations MUST serialize appends per chain (`AuditChain::Tenant` and `AuditChain::System`) via monotonic sequence and digest CAS (`seq = prev_seq + 1`, `prev_hash == head_hash`) computing `blake3(prev_hash || canonical_json(record_without_hash))`, so concurrent replicas never fork or reorder audit history and `verify_chain` detects any break (`TM-17`).

- **RUN-096 (Cluster Quota Divisor — `RUN-050`, `SEC-050`).**
  - `ClusterQuotaConfig` (`limits.cluster_quota.cluster_replicas: u32 >= 1`, default `1`) and `RateLimitConfig::cluster_replicas` MUST divide per-subject RPS and planned cost-unit-per-minute limits across stateless replicas (`effective_limit = max(1, global_limit / cluster_replicas)`) without introducing cross-replica synchronous locks on the request path (`INV-02`).

- **RUN-097 (Opt-In Cedar-Scoped `ResponseCache` Keying — `INV-01`, `INV-04`, `INV-09`, `TM-22`).**
  - `ResponseCacheConfig` (`[gateway.response_cache]`) MUST default to `enabled = false`. When enabled, `ResponseCache` MUST key cached GraphQL query responses strictly by `(tenant, snapshot_gen, policy_version, principal_visibility_hash, operation_hash, canonical_variables_hash, transport_origin)` (`ResponseCacheKey`) so entries remain isolated across tenants (`INV-09`), snapshot generations (`INV-01`), Cedar policy reloads (`TM-22`), caller visibility projections (`INV-04`, `GQL-062`), and transport origins (`OPS-056`).

- **RUN-098 (`ResponseCache` Read-Only, No-Error, No-Taint & Byte-Cap Safety — `SEC-083`, `GQL-051`).**
  - `ResponseCache` MUST cache ONLY completed `OpKind::Query` responses with empty `errors[]`, `partial == false`, zero `T2`/tainted branch provenance (`SEC-083`), and byte size `<= max_entry_bytes`. Mutations, subscriptions, tasks, errors, partial responses, and `T2`/tainted outputs MUST NEVER be stored in or served from `ResponseCache`.

- **RUN-099 (`ResponseCache` Branch Mutation Invalidation & Bounded Metrics — `OPS-020`).**
  - Each `ResponseCache` entry MUST record its contributing `BranchId` set; any successful mutation touching a branch MUST immediately call `invalidate_branch(&TenantId, &BranchId)` for that tenant, while snapshot promotion and policy reload isolate prior generations by key. Cache operations (`hit`, `miss`, `store`, `skip`, `invalidate`) MUST emit bounded-cardinality Prometheus metrics (`gap_response_cache_total`, `OPS-020`).

---

## 4. Security & Verification Summary

- **No ML on Execution Path (`ARC-002`, `INV-03`):** `transport_modes`, `EndpointUri`, `ResponseCache`, `ClusterQuotaConfig`, and `DistributedStore` remain 100% deterministic and free of `gap-s1` / `gap-models` dependencies.
- **No Unmeasured Performance Claims (`ADR-021`):** Latency/throughput numbers for `local_ipc`, `offline_lan`, `SnapshotCache`, and `ResponseCache` are benchmarked in `bench/gapbench/` before release gates rather than asserted as marketing figures.
- **Zero New Unvendored Crates (`ADR-002`):** `m16` adds zero unvendored crates to `Cargo.lock`, preserves `#![forbid(unsafe_code)]` outside `gap-s1`, and retains `rustls = "=0.23.46"` (`SEC-112`).
