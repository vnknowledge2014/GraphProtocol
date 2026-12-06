# GAP v1.2.3 Security & Vulnerability Audit Report (`M12` / `WP-M12-02`)

**Date:** 2026-12-06  
**Scope:** Full workspace (`crates/`, `adapters/`, `bench/`, `fuzz/`), `.github/workflows/`, `Dockerfile`, `.cargo/` + `.local/vendor/`, `docs/hosts/`, `skills/gap-protocol/`, and `web/` static portal  
**Methodologies Applied:**
1. **`erkamyaman/safe-anything` 5-Domain Audit Framework** (Source Code Vulnerabilities, Secrets/Credentials, Infrastructure/CI/Docker, Dependency Lockfiles, AI Agent & MCP Setups `agent.*`).
2. **Defensive GraphQL Reconnaissance Countermeasures** derived from *Hackers-Arise Part 33: GraphQL Recon & Schema Harvesting with Caido MCP*.

---

## Executive Summary

| Domain | Audit Result | Key Findings | Remediation Status |
|---|---|---|---|
| **1. Source Code Vulnerabilities & GraphQL Anti-Recon** | Hardened (`GQL-063`, `GQL-064`) | Only `gap-s1/src/candle/mmap.rs` uses `unsafe` (`#![forbid(unsafe_code)]` everywhere else); zero `danger_accept_invalid*` TLS bypasses; all subprocess launches use fixed binaries + SHA-256 verification. Identified GraphQL schema-harvesting oracle (`Did you mean ...?` + `didYouMean`/`template`) active even in `Profile::Prod`. | **Fixed (`ADR-043`)**: `[gateway].graphql_field_suggestions` defaults `false` in `prod`, stripping suggestion/template hints; `[gateway].graphql_disable_introspection` + `gap doctor` warning added; batch JSON arrays confirmed rejected `422`. |
| **2. Secrets & Credentials** | Clean (`INV-15`, `SEC-041`) | Zero live credentials in Git history or fixtures; `SecretRef` blocks inline secrets in `gap.toml`; `ApiKeyRecord` uses constant-time `BLAKE3` comparison; `RedactingVault` registers resolved secrets into shared `Arc<Redactor>`. | **Verified Clean** |
| **3. Infrastructure, CI/CD & Docker** | Hardened (`SEC-114`) | Found mutable tags (`dtolnay/rust-toolchain@master`, `@v4`, `@v2`, `@nextest`, `@v6`), workflow-wide write permissions in `release.yml`, missing `persist-credentials: false`, missing `--ignore-scripts` on `npm install`, `spec_trace.py --warn` in `ci.yml`, and missing `noreferrer`/CSP on `web/`. | **Fixed**: Pinned all workflow actions to 40-char SHAs; scoped `release.yml` writes per job; enabled `spec_trace.py --strict`, `check_egress.py`, `validate-gap-skill.py`, `web/build_site.py --check`; added CSP & `rel="noopener noreferrer"` to all 42 HTML pages. `Dockerfile` uses pinned toolchain + `distroless:nonroot`. |
| **4. Dependency Lockfiles & PRs** | Clean + Updated (`WP-M12-01`) | 5 open Dependabot Cargo PRs (`rusqlite 0.41.1`, `tonic-prost-build 0.14.9` failing on stale base, `tonic 0.14.9`, `prost 0.14.6`, `uuid 1.29.3`) risked breaking offline `.local/vendor/` builds. | **Fixed**: Re-vendored all 11 updated crates (+ `prettyplease 0.3.0`), grouped Cargo updates in `.github/dependabot.yml`, `cargo deny --offline --locked check` green (`0` advisories, `0` banned crates, single `axum`/`hyper`/`prost`/`tower`). |
| **5. AI Agent & MCP Setups (`agent.*`)** | Hardened (`SEC-114`) | `docs/hosts/{claude-code,cursor,antigravity}.md` omitted explicit off-localhost `https://`, `${ENV}` token warnings, and anti-`bypassPermissions` notes. | **Fixed**: Added Production Security Checklist (`SEC-114`, `GQL-063`, `GQL-064`) across host guides & `skills/gap-protocol/references/security-pqc-and-cedar.md`. |

---

## Detailed GraphQL Anti-Harvesting Mitigations (Hackers-Arise Part 33 / Caido MCP Defense)

| Recon Technique | Previous Behavior | Hardened M12 Behavior |
|---|---|---|
| **Validation Error Typo Probing (`{ ordr }`, `{ invoce }`)** | Even in `Profile::Prod`, validation errors returned `extensions.suggestion.didYouMean` and `template`, letting an automated proxy + LLM assistant enumerate accessible field/type names without `__schema`. | **`GQL-063`:** `Profile::Prod` defaults `graphql_field_suggestions = false`; `strip_did_you_mean_suggestions` and `scrub_gap_error_suggestions` remove `"Did you mean ...?"` suffixes as well as `didYouMean`, `template`, and `alternative`. |
| **Introspection (`__schema`, `__type`)** | Filtered per caller (`GQL-062`), always enabled for visible elements. | **`GQL-064`:** Added `[gateway].graphql_disable_introspection = true` option rejecting root `__schema`/`__type` with `403 GAP_FORBIDDEN` unless the caller holds `admin:schema`, while keeping `__typename` working. |
| **HTTP Array Batching (`[ {...}, {...} ]`)** | Checked in `operation.rs` (`parse_post_json_body`). | **Verified & Tested (`GQL-064`):** Explicitly rejects top-level JSON arrays with `422 GAP_VALIDATION_ERROR` before parsing GraphQL ASTs. |
| **Static Web Portal XSS / Tabnabbing (`web/`)** | `app.js` used `esc()` on dynamic strings, but HTML `<head>` had no CSP meta header and `target="_blank"` omitted `noreferrer`. | **`SEC-114`:** Added `<meta http-equiv="Content-Security-Policy" ...>` (`object-src 'none'`, `base-uri 'self'`, `form-action 'none'`), `rel="noopener noreferrer"`, and automated enforcement in `web/build_site.py --check`. |
