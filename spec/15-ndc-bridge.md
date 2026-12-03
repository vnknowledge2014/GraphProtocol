# GAP Specification — 15 Hasura v3 OpenDD / NDC v0.2 Bridge

Normative IDs `NDC-*`. Rationale: ADR-038, ADR-033, ADR-035, INV-09, INV-18.

## 1. Capability & Schema Discovery
- **NDC-001** `gap-ngc-ndc` MUST discover upstream NDC v0.2 connectors by requesting `GET /capabilities` and `GET /schema` through `gap_net::HttpClient`, validate capability compatibility, and map NDC collections, object types, scalar types, functions, and procedures into GAP `BranchSchema` and `OperationDescriptor` definitions cleanly in safe Rust (`#![forbid(unsafe_code)]`).

## 2. Mandatory Tenant Isolation & Native `foreach` Batching
- **NDC-002** Every collection query and mutation in `gap-ngc-ndc` MUST verify that the configured `tenant_column` (default `"tenant_id"`) is declared on the target collection unless explicitly marked `global_read_only = true`, and MUST inject a mandatory top-level `binary_comparison_operator` equality predicate `tenant_column == CallScope.tenant_id` (`INV-09`, `SEC-050`). Requests missing `tenant_id` scope or targeting unisolated collections without explicit opt-in MUST fail closed prior to egress.
- **NDC-003** `foreach` joins executed by `gap-ngc-ndc` MUST compile to a single batched `POST /query` payload carrying native NDC `variables: [...]` bindings bounded by configured batch size and MUST emit indexed rows strictly through `SlotRows` and `ForeachRun::into_bounded_query_stream` (`NGC-020`, `NGC-027`, `ADR-035`, `INV-18`).

## 3. Guarded Mutations, Bounding, Sketching, Explain & Egress
- **NDC-004** Mutation procedures in `gap-ngc-ndc` (`POST /mutation`) MUST declare explicit `@sideEffect` levels, MUST reject writes when branch config sets `read_only = true`, and MUST require a verified `ApprovalProof` (`NGC-032`, `RUN-071`, `REC-001`) before dispatching non-reversible procedures.
- **NDC-005** `POST /query` payloads built by `gap-ngc-ndc` MUST clamp `limit` to configured `max_rows` (`<= 1_000`, `GQL-040`) and project only requested fields plus mandatory keys and tenant guard columns (`INV-18`).
- **NDC-006** `gap-ngc-ndc` `Describe` MUST produce deterministic schema and capability BLAKE3 digests and populate bounded bottom-k BLAKE3 `Sketch` fingerprints over visible collection identifiers (`NGC-050`).
- **NDC-007** When `POST /explain` is advertised in `/capabilities`, `gap-ngc-ndc` MUST translate `Explain` requests to `POST /explain`, scrub untrusted upstream plan diagnostics through `Redactor` (`SEC-041`, `GQL-072`), and never execute mutations during explain.
- **NDC-008** All HTTP communication in `gap-ngc-ndc` MUST traverse `gap_net::HttpClient` with `EgressPolicy` SSRF/private-IP validation, pinned sockets (`SEC-075`, `ADR-033`), and shared `Redactor` header/error scrubbing (`SEC-041`, `INV-15`).
