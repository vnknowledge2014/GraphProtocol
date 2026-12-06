# Security Hardening Guide

Normative specification: [07 — Security, Policy, and Audit](../../spec/07-security.md) (`SEC-001`..`SEC-113`), [05 — Ingestion](../../spec/05-ingestion.md) (`ING-033`, `ING-035`..`ING-038`), [09 — Compatibility Facades](../../spec/09-compat.md) (`CMP-006`, `CMP-007`), [10 — Portable Execution Receipts](../../spec/10-receipts.md) (`REC-001`..`REC-011`), `ADR-028`..`ADR-042`, `INV-04`, `INV-09`, `INV-15`.

## 1. Production Profile Defaults (`OPS-001`)

Always set `profile = "prod"` in production `gap.toml` deployments. In `prod` profile, `gap doctor` and startup config validation enforce:

- `auth.allow_anonymous = false` (`INV-04`, `CMP-006`)
- API keys stored exclusively as 64-character lowercase `BLAKE3` hex digests (`key_hash`), never plaintext secrets
- Explicit `tls_cert` and `tls_key` secrets required fail-closed whenever `server.http3_listen` is configured in `prod`, with TLS 1.3 `0-RTT` (`max_early_data_size = 0`) disabled against replay (`OPS-005`, `ADR-026`)
- Pure-Rust post-quantum hybrid TLS 1.3 / HTTP/3 QUIC key exchange (`X25519MLKEM768`, `0x11EC`, `SEC-112`, `ADR-041`) configurable via `[server] pqc_tls_mode = "hybrid_preferred"` (default) or `"strict_pqc_only"`, stripping 128-bit cipher suites and banning RSA `< 4096` bits (`MIN_RSA_MODULUS_BITS = 4096`, `RS256` disabled by default)
- Portable W3C VC v2.0 execution receipts supporting `ML-DSA-65` (`mldsa65-jcs-2026`) and hybrid dual proofs (`[eddsa-jcs-2022, mldsa65-jcs-2026]`, `REC-011`) alongside `gap receipt pubkey export --pqc` and `gap receipt verify --require-pqc`
- TLS / mTLS enabled on downstream production connectors where configured, with in-handshake SPIFFE URI-SAN pinning via `gap-net` (`ADR-033`, `FED-008`)
- Single declarative SSRF egress guard (`gap_sec::egress`, `SEC-075`, `ADR-033`) blocking IANA special-purpose IPv4/IPv6 ranges plus embedded-IPv4 forms (IPv4-mapped/-compatible, SIIT, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, 6to4, Teredo, ISATAP), cloud metadata (`169.254.169.254`), DNS rebinding, and sensitive redirect headers; enforced across all `387` production Rust files by `python3 tools/check_egress.py`
- Strict secret file hygiene (`SEC-040`): `FileVault`, `ServerFile::resolve_secret`, and gateway signing-key loads reject symlinks/non-regular files and enforce Unix `0600` (`mode & 0o077 == 0`) via `read_secret_file_strict`
- Bounded, linear-time `SEC-041` redactor (`ADR-034`) wired into every production sink (tracing JSON/compact logs via `RedactingMakeWriter`, OTel spans via `RedactingSpanProcessor`, upstream/HTTP/AG-UI/MCP error envelopes, Prometheus labels, `LlmEnricher` inputs, and `RedactingVault`)
- Fail-closed behavior on policy compile errors or unverified pinned S1/embedding model digests (`SEC-102`)

```bash
gap doctor --json --config gap.toml
```

## 2. Authentication & RFC 9728 OAuth Challenge (`CMP-006`)

HTTP clients present `Authorization: Bearer <token>` on `/graphql`, `/graphql/stream`, and `/mcp`. Unauthenticated requests in `prod` receive `HTTP 401` with `WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource"`. Upstream connector credentials live only in the GAP vault/config and are NEVER forwarded from the client's incoming bearer token (`INV-15`, Rule 5).

## 3. Deterministic Cedar Policies & Side-Effect Approvals (`ADR-015`, `INV-04`)

Authorization runs deterministically in `gap-sec` before execution planning reaches connectors:

- Read queries require matching tenant + operation scope.
- Field-level `@pii` redaction strips sensitive scalar fields (`customer.email`, `customer.phone`) when the caller lacks PII scopes (`RUN-061`).
- High-impact `@sideEffect` mutations transition through dry-run preview and durable `INPUT_REQUIRED` human approval tasks (`ADR-015`, `ADR-016`, `gap_task(action: "decide")`) rather than executing irreversibly inside an unconfirmed tool call.

Hot-reload and verify Cedar policies without restarting `gap`:

```bash
gap policy check --policy policies.cedar --config gap.toml
```

## 4. Untrusted Data & Rug-Pull Protection (`SEC-020`, `CMP-007`, `ING-070`)

- **Stdio MCP Allow-List (`SEC-072`):** Stdio child-process branches MUST match configured allowed binary paths and environment scrubs; relative `PATH` lookups are rejected in `prod`.
- **Anti-Rug-Pull Gates (`ING-070`):** Downstream connector descriptor changes (new parameters, widened descriptions, escalated `@sideEffect` annotations) do NOT go live silently. They enter deterministic validation gates and human/policy approval proposals (`gap proposals list`) before publishing a new snapshot.
- **`<gap:untrusted>` Envelopes (`CMP-007`):** Outputs from `T2` branches are sanitized and bracketed in `<gap:untrusted source="...">…</gap:untrusted>`.

## 5. Tamper-Evident Audit Hash Chains, Portable Receipts & Supply Chain (`SEC-092`, `REC-001`..`REC-010`, `SEC-100`, `SEC-102`)

Every tenant maintains an append-only BLAKE3 hash chain linking `(seq, prev_hash, timestamp_ms, actor, action, outcome)` into `entry_hash`. Periodically verify audit integrity (`AuditVerifyFail` alert triggers on any mismatch), and verify portable W3C VC v2.0 (`eddsa-jcs-2022`) execution receipts + `AuditAnchor` v2 BLAKE3 Merkle inclusion proofs completely offline (`REC-005` fixed-point redaction parity via `ADR-034`):

```bash
gap audit verify --chain system --json
gap audit export --chain system --format json-ld
gap receipt pubkey export --config gap.toml --out gateway.pub.pem
gap receipt verify receipt.json --pubkey gateway.pub.pem --anchor anchor-v2.json --require-anchor
python3 tools/check_egress.py
```

The M8 two-round adversarial security review (`ADR-036`) verified `0` open confirmed `CRITICAL` or `HIGH` findings across all `35` crates and audited all `16` parser/state-machine fuzz targets (`docs/gates/M8-hardening.md`; triaged non-blocking items in `docs/known-issues.md`).

Model artifacts (S1 router, embeddings) MUST carry pinned SHA-256/BLAKE3 hashes verified before loading (`SEC-102`):

```rust
fn check_sha256_pin(expected_hex: &str, actual_hex: &str) -> Result<(), &'static str> {
    if expected_hex.len() != 64 || expected_hex != actual_hex {
        return Err("SEC-102 digest mismatch");
    }
    Ok(())
}

fn main() {
    let valid = "a".repeat(64);
    assert!(check_sha256_pin(&valid, &valid).is_ok());
    assert!(check_sha256_pin(&valid, &"b".repeat(64)).is_err());
}
```

## 6. Control-Plane LLM Enricher Security (`[ingest.enricher]`, `ING-033`..`ING-038`, `ADR-042`)

Optional LLM enrichment operates strictly in the ingestion control plane (`gap-ingest`, `gap-server`, `gap-cli`) and NEVER on `gap-s1` or the hot execution plane (`ARC-002`, `ADR-028`, `ING-038`):

- **Privacy by Default (`ING-033`):** `provider = "null"` and `allow_cloud_enrichment = false` ship as defaults. Prompt construction (`build_isolated_enrichment_prompt_with_redactor`) isolates untrusted branch metadata inside `<untrusted_branch_data>...</untrusted_branch_data>`, omits raw `default_value` literals, `examples`, endpoint URIs, and auth configs (`ING-032`), and scrubs internal hostnames (`localhost`, `*.internal`, `*.local`, `*.corp`, `*.lan`) plus RFC 1918 IPv4 literals when `redact_before_cloud = true` (default).
- **DNS-Pinned Locality Classification (`ING-037`):** `GapNetEnricherTransport` routes outbound enricher requests exclusively through `gap-net` (`EgressGuard::check_and_pin`, `max_redirects = 0`, bounded `max_response_bytes`, per-call timeout). Locality (`EndpointLocality::Local` vs `EndpointLocality::Cloud`) is classified across **every** DNS-resolved pinned IP before dialing—stopping DNS-rebinding bypasses where an internal-looking hostname resolves to a public IP and fails closed with `EnrichError::CloudEnrichmentDisabled` before any socket connects.
- **Strict Private-Range `local_cidrs` Validation (`ING-037`):** `GapConfig::validate()` enforces that every IPv4/IPv6 CIDR in `local_cidrs` is strictly contained in loopback (`127.0.0.0/8`, `::1/128`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 4193 (`fc00::/7`), or RFC 6598 (`100.64.0.0/10`) and **rejects** any overlap with cloud metadata IPs (`169.254.169.254/32`, `169.254.170.2/32`, `100.100.100.200/32`, `fd00:ec2::254/128`), link-local (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0/8`, `::/128`), multicast (`224.0.0.0/4`, `ff00::/8`), or public ranges.
- **Mandatory HTTPS & `gap-net` PQC TLS 1.3 (`ING-037`, `SEC-112`):** `Cloud` endpoints MUST use `https://` (cleartext `http://` fails closed with `CloudRequiresHttps` even if `allow_insecure_http = true`). Cleartext `http://` is permitted ONLY for `Local` endpoints with `allow_insecure_http = true`. Outbound HTTPS uses `gap-net` TLS 1.3 (`TlsClientConfig::from_pem_with_pqc` / `from_pem_bundle_with_pqc`) with `pqc_tls_mode` (`"hybrid_preferred"` negotiating `X25519MLKEM768`, `"hybrid_strict"` requiring `X25519MLKEM768`, or `"classical_only"`), custom `tls_ca_secret` / `use_system_ca_bundle`, and optional paired mTLS (`tls_client_cert_secret` + `tls_client_key_secret`).
- **`SecretRef` + Shared `Redactor` Scrubbing (`INV-15`, `SEC-041`, `SEC-042`):** Enricher API keys (`api_key_secret`) and TLS secrets MUST use `SecretRef`, resolve through `RedactingVault` (`0600` non-symlink files), and register into the gateway's shared `Arc<Redactor>`. `Redactor::sanitize_enricher_input` scrubs registered secrets and `SEC-041` credential patterns from prompts **unconditionally** (even if `redact_before_cloud = false`), `extra_headers` forbids reserved auth/framing headers (`authorization`, `x-api-key`, `api-key`, `host`, etc.), outbound auth headers mark `HeaderValue::set_sensitive(true)`, and error envelopes/warnings redact secrets before emission.
- **Degraded `NullEnricher` Fallback vs Fail-Closed Policy Denial (`ING-035`, `ING-038`):** Transient provider, HTTP, timeout, or schema failures retry up to `max_retries` (default `2`) and fall back to `NullEnricher` (`status = Degraded`, `enrichment_label = "degraded"`, `auto_activate_allowed = false`). Policy denials (`EnrichError::CloudEnrichmentDisabled`) fail closed immediately with **no** retry or fallback (`gap ingest` returns `EXIT_CONFIG_ERROR`, exit code `2` per `OPS-044`). Verify your live posture anytime with `gap doctor --json --config gap.toml` (check `"ingest.enricher"`).
