# GAP Specification — 21 A2A Dual-Tier Runtime Profiles & Fleet Introspection

Normative IDs `PROF-001`..`PROF-008`. Rationale: `ADR-060`. Related: `ADR-013`, `ADR-016`, `ADR-033`, `ADR-046`, `ADR-047`, `ARC-002`, `CMP-020`, `CMP-024`, `CMP-029`, `FED-008`, `INV-01`, `INV-04`, `INV-09`, `INV-15`, `INV-20`, `SEC-020`, `SEC-083`.

---

## 1. Dual-Tier Runtime Profiles (`PROF-001`..`PROF-004`)

- **PROF-001 (Dual-Tier Runtime Profile Model — `ADR-060`, `CMP-020`).**
  - GAP A2A runtime configuration (`[a2a]` in `gap.toml`) MUST declare a bounded dual-tier profile model separating `lite` (default, single-node minimal surface, zero fleet endpoints) and `enterprise` (opt-in multi-tenant / fleet-capable posture) profiles.
  - Selecting `profile = "lite"` MUST keep fleet introspection and cross-node topology disclosure disabled even if individual sub-flags are toggled unless explicitly upgraded to `profile = "enterprise"`.

- **PROF-002 (Fail-Closed Default Posture — `INV-04`, `SEC-020`).**
  - Absent an explicit `[a2a]` section in `gap.toml`, GAP MUST default to `runtime_profile = "lite"`, `fleet_introspection.enabled = false`, `fleet_introspection.require_mtls_or_ipc = true`, and `fleet_introspection.max_trust_tier = T1`.
  - Unknown fields in `[a2a]` or `[a2a.fleet_introspection]` MUST be rejected during configuration parsing (`#[serde(deny_unknown_fields)]`).

- **PROF-003 (AgentCard Profile Scoping — `CMP-020`, `ADR-013`).**
  - Public `AgentCard` generation (`/.well-known/agent-card.json`) MUST reflect the active profile without advertising `T2` branches, fleet peers, or disabled introspection capabilities.
  - Profile-gated extension URIs declared under `AgentCard.capabilities.extensions[]` MUST be omitted when the corresponding profile or opt-in flag is inactive.

- **PROF-004 (Profile Transition Determinism & Snapshot Pinning — `INV-01`, `ARC-002`).**
  - The effective A2A runtime profile MUST be pinned per immutable snapshot generation (`INV-01`) with zero ML evaluation or mutable hot-path locks (`ARC-002`, `INV-02`).
  - Changes to `[a2a]` profile settings MUST take effect strictly through snapshot reload / restart rather than per-request mutation.

---

## 2. Opt-In `T0/T1` Fleet Introspection (`PROF-005`..`PROF-008`)

- **PROF-005 (Explicit Opt-In & Transport Gate — `FED-008`, `ADR-033`).**
  - Fleet introspection MUST remain disabled unless both `a2a.runtime_profile = "enterprise"` and `a2a.fleet_introspection.enabled = true` are set explicitly.
  - When `require_mtls_or_ipc = true` (default), fleet introspection requests arriving over plain unauthenticated HTTP or non-mTLS TCP MUST be rejected fail-closed with an authorization/transport error; only verified mTLS peer certificates or local Unix IPC peer credentials are accepted.

- **PROF-006 (Trust-Tier Ceiling & Tenant Isolation — `ADR-013`, `INV-09`, `INV-04`).**
  - Fleet introspection MUST only enumerate nodes and branches whose effective trust tier is at or below `fleet_introspection.max_trust_tier` (default `T1`, rejecting `T2` as a ceiling in configuration validation).
  - Every introspection response MUST be scoped strictly to the caller's `TenantId` (`INV-09`) and pass deterministic Cedar authorization (`INV-04`) before returning node metadata; cross-tenant node names, branch IDs, and counts MUST remain indistinguishable from absent entries.

- **PROF-007 (Secret Redaction & Spotlighting — `INV-15`, `SEC-083`).**
  - Fleet introspection payloads MUST NEVER expose bearer tokens, `SecretRef` values, private keys, internal DSNs with credentials, or raw environment variables (`INV-15`).
  - Any free-form description originating from a `T1` peer branch MUST be sanitized and spotlighted before inclusion in caller-facing responses (`SEC-083`).

- **PROF-008 (Hop & Loop Guards on Fleet Queries — `INV-20`).**
  - Recursive or fan-out fleet introspection queries MUST stamp and enforce `hop_count` and `trace_path` (`INV-20`), reject cycles deterministically, and bound total returned entries to prevent amplification DoS.
