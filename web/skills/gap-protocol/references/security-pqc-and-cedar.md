# Post-Quantum Security (`ADR-041`), Cedar & Zero-Trust Checklist

## 1. Post-Quantum Cryptography & Key Deprecations (`SEC-112`, `SEC-113`, `REC-011`)

GAP `v2.2.0` ships **`43/43` workspace crates enforcing `#![forbid(unsafe_code)]`** (including `gap-s1`, which retired `UNS-001`..`UNS-005` in `M20`), `67` ADRs, `18` unified protocols, negative-only zero-trust probabilistic filters (`OPT-001`, `ADR-057`), lock-free Aho-Corasick `Redactor` (`OPT-008`, `8.19x`), Cedar equivalence-class bitsets (`OPT-009`, `61.51x` on 20-policy / `13.25x` on 3-policy, authoritative Cedar verification before any `Allow`), `gap-approval-v2` tenant/branch/TTL-bound destructive approvals, and pure-Rust (`#![forbid(unsafe_code)]`, zero `aws-lc-rs`, zero `webpki-roots`) NIST post-quantum primitives via `fips203` (`ML-KEM-768`/`1024`) and `fips204` (`ML-DSA-65`/`87`):

- **RSA-2048 Banned:** `MIN_RSA_MODULUS_BITS = 4096`. `RS256` JWT validation is **disabled by default** in `JwtValidationConfig::new()`; opt-in legacy `RS256` requires `>= 4096`-bit RSA modulus via `JwtValidationConfig::with_legacy_rsa4096_rs256(...)`.
- **PQ & Hybrid JWT/JWKS (`gap-sec::authn`):** Supports `ML-DSA-65`, `ML-DSA-87`, and hybrid `Ed25519+ML-DSA-65` tokens with IETF `kty: "AKP"` and `kty: "GAP-HYBRID"` JWKs, or `JwtValidationConfig::strict_pqc(...)`.
- **PQ TLS 1.3 & HTTP/3 QUIC (`gap-net::pqc`):** `gap_pqc_crypto_provider(mode)` configures `NamedGroup::X25519MLKEM768` (`0x11EC`) and strips 128-bit cipher suites (`TLS13_AES_128_GCM_SHA256` disabled). Set `[server] pqc_tls_mode = "hybrid_preferred"` (default, keeps `X25519` fallback) or `"strict_pqc_only"` (requires `X25519MLKEM768` + TLS 1.3 256-bit AEADs; classical-only peers fail closed). Remote `[router]` System-1 endpoints also traverse `gap-net` native `https://` TLS via `router.tls_ca_secret`, `router.use_system_ca_bundle`, and `router.pqc_tls_mode` (`hybrid_preferred` | `hybrid_strict` | `classical_only`), failing closed to `BaselineRouter` (`INV-17`) if `https://` lacks trusted CA roots (`RTE-049`).
- **W3C VC v2.0 Receipts (`gap-sec::audit`, `REC-011`):** Sign with `sign_execution_receipt_mldsa65` (`mldsa65-jcs-2026`) or `sign_execution_receipt_hybrid` (`proof: [eddsa-jcs-2022, mldsa65-jcs-2026]`). Verify offline via CLI:
  ```bash
  gap receipt pubkey export --pqc --key pqc.seed --kid gw-pqc --out pqc.jwk
  gap receipt verify receipt.json --pubkey ed25519.pem --pqc-pubkey pqc.jwk --require-pqc
  ```
- **A2A AgentCard (`gap-a2a`):** Sign & verify peer `AgentCard` payloads with `sign_agent_card_mldsa65` / `verify_agent_card_mldsa65_signatures`.

## 2. Cedar Authorization & Tenant Isolation (`INV-04`, `INV-09`, `INV-15`)

- **Default-Deny:** Every `forbid` rule overrides `permit`. Unmatched operations fail closed before touching any downstream connector.
- **Rule of Two & Four-Eyes:** `IRREVERSIBLE` or `UNKNOWN` mutations require `context.approved && context.approverIsDifferent` unless `context.isCompensation`.
- **Tenant Isolation (`INV-09`):** `TenantId` enters PlanCache keys, Discovery index keys, `AuditLog`, `Sketch`, and downstream connector filters.
- **Secret Handling (`INV-15`, `SEC-040`, `SEC-041`):** Resolve upstream secrets only via `SecretRef` / `Vault` (`0600` non-symlink files, env vars, etc.), register secrets in gateway `Arc<Redactor>`, and never forward client bearer tokens upstream.

## 3. GraphQL Anti-Harvesting & Supply-Chain Hardening (`ADR-043`, `GQL-063`, `GQL-064`, `SEC-114`)

- **Suggestion-Oracle Defense (`GQL-063`):** In `profile = "prod"` (`[gateway].graphql_field_suggestions` unset or `false`), the gateway strips `"Did you mean ...?"` suffixes and clears `didYouMean` / `template` / `alternative` from `extensions.suggestion`, stopping automated Caido/proxy schema reconstruction from typo probes.
- **Batch & Introspection Defense (`GQL-064`):** `POST /graphql` rejects top-level JSON arrays (`[...]`) with `422 GAP_VALIDATION_ERROR`; setting `[gateway].graphql_disable_introspection = true` restricts `__schema` and `__type` to callers with `admin:schema` while keeping `__typename` intact.
- **CI & Host Hygiene (`SEC-114`):** All workflow actions are pinned to 40-char commit SHAs with `persist-credentials: false`, job-scoped write permissions, `--ignore-scripts`, `spec_trace.py --strict`, and strict static CSP + `rel="noopener noreferrer"` on portal links.
- **Embeddings Privacy Lock (`ING-039`, `ADR-045`):** `[embeddings]` ships with `provider = "disabled"` and `allow_cloud_embeddings = false`; `GapNetEmbeddingTransport` pins DNS via `EgressGuard`, requires `https://` + PQC TLS 1.3 for cloud endpoints, verifies SafeTensors SHA-256 (`SEC-102`), and degrades cleanly to BM25 (`INV-17`).


## 4. Multi-Mode IPC, Offline PQC LAN & `ResponseCache` Isolation (`ADR-048`, `ADR-049`, `ADR-050`)

- **Local IPC Peer Credentials (`FED-020`..`FED-022`):** Unix domain sockets (`unix://`) enforce `0700` parent dirs, `0600` socket permissions, symlink rejection, and kernel `SO_PEERCRED` / `LOCAL_PEERCRED` UID matching (`allowed_peer_uids`). Windows named pipes (`npipe://`) apply an owner-only DACL. `StdioPeerTransport` executes only `trust.exec_allowlist` binaries (`sha256` verified) inside OS sandboxes with `stdio_idle_ttl_ms` reaping; `SshPeerTransport` uses fixed argv arrays (`-o BatchMode=yes`, `-o StrictHostKeyChecking=yes`, `--`) with zero shell interpolation (`TM-08`).
- **Transport Provenance (`OPS-056`):** Server boundaries stamp `transport_origin`, `transport_uid`, and `transport_fingerprint` onto `Principal.attrs` via `Principal::with_transport_origin`, discarding any spoofed client headers/claims.
- **Offline PQC LAN Pairing & `T2` Quarantine (`FED-023`..`FED-027`):** `lan+pqc://` authenticates peers with hybrid `ML-DSA-65 + Ed25519` identity keys over TLS 1.3 / QUIC `X25519MLKEM768`. `gap hub pair` verifies a canonical RFC 10073 BLAKE3 Short Authentication String (SAS) or signed `gap-pair://v1/...` QR token before TOFU pinning. Fingerprint mismatch quarantines the peer (`DRIFT`, `INV-08`); newly paired `lan+pqc://`, `ssh://`, and `stdio://` peers default strictly to `T2` (read-only, `<gap:untrusted>`, no cross-trust `@join`) until explicit promotion (`gap hub unpair` revokes immediately).
- **Scoped LAN `EgressGuard` (`FED-026`):** When `offline_lan.enabled = true`, outbound private dials are allowed ONLY when the DNS-pinned IP lies inside `lan_allow_cidrs` AND matches a paired peer endpoint, while cloud metadata (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`), unspecified, multicast, unpinned link-local, and HTTP redirects stay blocked.
- **Cedar-Scoped `ResponseCache` (`RUN-097`..`RUN-099`):** Keys on `(tenant, snapshot_gen, policy_version, principal_visibility_hash, operation_hash, canonical_variables_hash, transport_origin)`; never caches mutations, errors, `partial == true`, `T2`/tainted responses, or payloads `> max_entry_bytes`; invalidates immediately on branch mutations (`invalidate_branch`).

## 5. Security Patch `v2.0.1`: `M20 r7–r12` Hardening Summary

Built on immutable `v2.0.0` (`9dde231`) with `0` new external crates and `40/40` `#![forbid(unsafe_code)]` crates (verified by `crates/gap-server/tests/m20_security_hardening.rs`, **`14/14` passing**):

- **Undefined & Cyclic Fragment Bombs (`r7`, `r9`, `r10`):** Rejected across GraphQL, AG-UI, and MCP facades before execution.
- **`@skip`/`@include` Polymorphic Authz (`r8`, `r10`):** Closed polymorphic authorization bypasses gated by conditional directives.
- **`submitTask`, Explain-Var & `foreach` Bounds (`r7`–`r10`):** Hardened `submitTask` embedded GAP-QL document/variable and variable-default handling, bounded depth-4 explain-variable payloads, and enforced `foreach` persisted-operation limits.
- **Amplification, Shadowing & FP Regressions (`r11`, `r12`):** Fixed query amplification, variable/field shadowing, and false-positive regressions across `gap-ql`, `gap-plan`, and `gap-transport`.
- **`LimitsConfig` Propagation (`assemble.rs`):** Propagated configured `LimitsConfig` to MCP `McpFacade::builder().limits(...)`, AG-UI `AgUiFacade::with_limits(...)`, and A2A `ServerA2aTaskBackend::with_limits(...)`, mapping A2A `ComplexityExceeded`/`DepthExceeded` to HTTP `400 INVALID_ARGUMENT`.

## 6. GAP `v2.1.1`–`v2.2.0` (`M22`–`M23`) Confinement, Privacy & Cost-Cap Hardening

- **A2A Fleet Introspection (`PROF-001`..`008`):** `runtime_profile = "lite"` default; `enterprise` + `fleet_introspection.enabled` requires mTLS or local Unix IPC (`require_mtls_or_ipc = false` rejected in `Profile::Prod`), `max_trust_tier <= T1`, Cedar `AdminSchema`, shared `Arc<Redactor>`, single-pass `<gap:untrusted>` spotlighting, and `INV-20` loop guards.
- **`gap-ngc-code` Plugins (`KGR-008`, `KGR-010`):** Symlink-confined root walks; external grammar plugins require absolute paths + 64-hex `sha256` pin and kill/reap immediately on stdout/stderr byte-cap breach.
- **`gap-ngc-lsp` (`LSP-003`, `LSP-004`, `LSP-007`):** Fixed-argv scrubbed-env pinned binaries, canonical `file://` confinement, read-only default (`allow_writes = false`), length-prefixed `gap-approval-v2`, and bounded per-`(tenant_id, approval_id)` replay guard.
- **`gap-ngc-docs` (`DOC-005`..`DOC-010`):** Rejects symlinks across every ancestor under `root_dir`, re-checks `is_hard_excluded_path` after canonicalization, enforces case-insensitive `denied_globs`/`denied_tags` uniformly (including `.canvas` graphs & summaries), blocks zip-bombs/zip-slip/XXE, denies all 6 mutating ops on `Connector::query` (`ADR-015`), and runs opt-in LibreOffice headless with drained pipes & canonical non-symlink checks.
- **`gap-ngc-media` & `ArtifactRef` (`MED-001`..`MED-007`):** Rejects `data:`, `javascript:`, `about:`, `@`, `?`, `#`, `%2e`, `%00`, `%5c`, and `..`; registers artifacts and tracks `cost_spent_micros` server-side per tenant inside `renders/{t-blake3[..16]}/{project}/{job}/`; validates resume tokens in constant time (`ct_eq`).
- **M23 Live UNO Bridge (`gap-ngc-docs`, `DOC-013`..`016`, `ADR-065`):** Loopback-HTTP / Unix-socket (`0600`) `.oxt` bridge enforces `gap-approval-v2`, replay protection, and `<gap:untrusted>` spotlighting on live LibreOffice GUI mutations.
- **M23 AI Video/Film Providers (`gap-ngc-media`, `MED-009`..`014`, `ADR-066`):** `ComfyUI`, `Veo`, `Kling`, and `OmniStudio` dial exclusively through `gap-net` L2 with pre-dispatch `CostBudgetCap`, Ed25519 approval, resumable checkpoints, cancellation, magic-byte MIME verification, and tenant-scoped `ArtifactRef` outputs.
- **M23 `wasmi` Grammar Sandbox (`gap-ngc-code`, `KGR-013`..`016`, `ADR-067`):** `gap_wasm_grammar_v1` runs in safe-Rust `wasmi` with `no_wasi`, 64-hex `sha256` pin, 64-entry `(Engine, Module)` cache, and deterministic fuel/memory/output caps.
