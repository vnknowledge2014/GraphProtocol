# Post-Quantum Security (`ADR-041`), Cedar & Zero-Trust Checklist

## 1. Post-Quantum Cryptography & Key Deprecations (`SEC-112`, `SEC-113`, `REC-011`)

GAP `v1.2.6` ships pure-Rust (`#![forbid(unsafe_code)]`, zero `aws-lc-rs`, zero `webpki-roots`) NIST post-quantum primitives via `fips203` (`ML-KEM-768`/`1024`) and `fips204` (`ML-DSA-65`/`87`):

- **RSA-2048 Banned:** `MIN_RSA_MODULUS_BITS = 4096`. `RS256` JWT validation is **disabled by default** in `JwtValidationConfig::new()`; opt-in legacy `RS256` requires `>= 4096`-bit RSA modulus via `JwtValidationConfig::with_legacy_rsa4096_rs256(...)`.
- **PQ & Hybrid JWT/JWKS (`gap-sec::authn`):** Supports `ML-DSA-65`, `ML-DSA-87`, and hybrid `Ed25519+ML-DSA-65` tokens with IETF `kty: "AKP"` and `kty: "GAP-HYBRID"` JWKs, or `JwtValidationConfig::strict_pqc(...)`.
- **PQ TLS 1.3 & HTTP/3 QUIC (`gap-net::pqc`):** `gap_pqc_crypto_provider(mode)` configures `NamedGroup::X25519MLKEM768` (`0x11EC`) and strips 128-bit cipher suites (`TLS13_AES_128_GCM_SHA256` disabled). Set `[server] pqc_tls_mode = "hybrid_preferred"` (default, keeps `X25519` fallback) or `"strict_pqc_only"` (requires `X25519MLKEM768` + TLS 1.3 256-bit AEADs; classical-only peers fail closed).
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
