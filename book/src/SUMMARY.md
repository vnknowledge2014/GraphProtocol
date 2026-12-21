# Summary

[Introduction](introduction.md)

# User & Operator Guides

- [Installation, Rust SDK & Tutorials](../../docs/guides/install-and-rust-sdk.md)
- [Concepts and Architecture](../../docs/guides/concepts.md)
- [5-Minute Quickstart](../../docs/guides/quickstart.md)
- [Connector Authoring (NGC)](../../docs/guides/connector-authoring.md)
- [Security Hardening](../../docs/guides/security-hardening.md)
- [Operations and Monitoring](../../docs/guides/operations.md)
- [Migration Guide](../../docs/guides/migration.md)

# Host Integration and Operations

- [MCP Host Integration Guides](../../docs/hosts/README.md)
  - [Claude Code](../../docs/hosts/claude-code.md)
  - [Antigravity IDE](../../docs/hosts/antigravity.md)
  - [Cursor](../../docs/hosts/cursor.md)
- [Operational Runbooks Index](../../docs/runbooks/README.md)
  - [SwapStuck](../../docs/runbooks/swap-stuck.md)
  - [AutoRollback](../../docs/runbooks/auto-rollback.md)
  - [BreakerFlapping](../../docs/runbooks/breaker-flapping.md)
  - [BranchDrift](../../docs/runbooks/branch-drift.md)
  - [S1Drift](../../docs/runbooks/s1-drift.md)
  - [IngestBacklog](../../docs/runbooks/ingest-backlog.md)
  - [AuditVerifyFail](../../docs/runbooks/audit-verify-fail.md)
  - [TaskLeaseExpiry](../../docs/runbooks/task-lease-expiry.md)
  - [OverloadShedding](../../docs/runbooks/overload-shedding.md)

# Normative Specification

- [00 — Conventions](../../spec/00-conventions.md)
- [01 — Architecture](../../spec/01-architecture.md)
- [02 — GAP-QL Profile](../../spec/02-gap-ql.md)
- [03 — Native Graph Connector (NGC)](../../spec/03-ngc.md)
- [04 — Discovery, Routing, and Load Balancing](../../spec/04-routing.md)
- [05 — Schema Ingestion and Join Verification](../../spec/05-ingestion.md)
- [06 — Runtime, Execution, and Tasks](../../spec/06-runtime.md)
- [07 — Security, Policy, and Audit](../../spec/07-security.md)
- [08 — Operations, Observability, and Release Engineering](../../spec/08-operations.md)
- [09 — Compatibility Facades and Reference Connectors](../../spec/09-compat.md)
- [10 — Portable Execution Receipts](../../spec/10-receipts.md)
- [11 — Vector Store NGC Adapter](../../spec/11-vector.md)
- [12 — GraphQL Dataflow Pipelines](../../spec/12-pipeline.md)
- [13 — Multi-Node Supergraph Federation](../../spec/13-federation.md)
- [14 — GraphQL Ecosystem v2](../../spec/14-graphql-ecosystem.md)
- [15 — Hasura NDC v0.2 Bridge](../../spec/15-ndc-bridge.md)
- [16 — Guarded OLAP & SurrealDB Data Adapters](../../spec/16-data-adapters.md)
- [17 — Local IPC, Offline PQC LAN & Horizontal Scale](../../spec/17-local-lan-and-scale.md)
- [18 — LMAX High-Throughput Runtime](../../spec/18-lmax-high-throughput.md)
- [19 — Semantic-First Computer Use & Browser UI Graph](../../spec/19-computer-use.md)
- [20 — Adaptive Hardware-Symbiotic Engine](../../spec/20-adaptive-engine.md)

# Architecture, Plan, and Verification

- [00 — Design Review](../../docs/00-REVIEW.md)
- [01 — Architecture Decision Records](../../docs/01-DECISIONS.md)
- [02 — Implementation Plan](../../docs/02-PLAN.md)
- [03 — Verification Strategy and Release Gates](../../docs/03-VERIFICATION.md)
- [Agent Guide](../../docs/AGENT-GUIDE.md)
- [Release Engineering and Error-Budget Policy](../../docs/RELEASE.md)
- [Unsafe Code Ledger](../../docs/UNSAFE.md)

# Feature Decisions, Benchmarks & Paper

- [HTTP/3 QUIC Transport Design](../../docs/decisions/2026-11-16-http3-quic-transport.md)
- [AG-UI v1.0 & System-1 Decision Models](../../docs/decisions/2026-11-17-agui-and-decision-models.md)
- [M8 Portable Execution Receipts Design](../../docs/decisions/2026-11-21-m8-execution-receipts.md)
- [M8 Vector Store NGC Adapter Design](../../docs/decisions/2026-11-21-m8-ngc-vector.md)
- [M8 GraphQL Dataflow Pipelines Design](../../docs/decisions/2026-11-21-m8-graphql-dataflow-pipeline.md)
- [M8 Multi-Node Supergraph Federation Design](../../docs/decisions/2026-11-21-m8-supergraph-federation.md)
- [Gate G-S1 Calibration Decision](../../docs/decisions/G-S1.md)
- [GAP-Bench Benchmark Report](../../docs/benchmarks/REPORT.md)
- [1.0-RC Readiness Gate](../../docs/gates/RC.md)
- [M8 Hardening Gate Report](../../docs/gates/M8-hardening.md)
- [M8 Release Gate Report](../../docs/gates/M8.md)
- [M9 Hardening Gate Report](../../docs/gates/M9-hardening.md)
- [M9 Release Gate Report](../../docs/gates/M9.md)
- [M10 Release Gate Report](../../docs/gates/M10.md)
- [M11 Release Gate Report](../../docs/gates/M11.md)
- [M12 Release Gate Report](../../docs/gates/M12.md)
- [M13 Release Gate Report](../../docs/gates/M13.md)
- [M14 Release Gate Report](../../docs/gates/M14.md)
- [M15 Release Gate Report](../../docs/gates/M15.md)
- [M16 Release Gate Report](../../docs/gates/M16.md)
- [M17 Release Gate Report](../../docs/gates/M17.md)
- [M18 Release Gate Report](../../docs/gates/M18.md)
- [M19 Release Gate Report](../../docs/gates/M19.md)
- [M21 Release Gate Report (`v2.0.0`)](../../docs/gates/M21.md)
- [Known Issues Register](../../docs/known-issues.md)
- [GAP Architecture Paper](../../docs/paper/GAP-PAPER.md)

# ASD-STE100 Aircraft Manual

- [Overview and Linter](../../docs/ste100/README.md)
  - [00 — Controlled Vocabulary](../../docs/ste100/00-DICTIONARY.md)
  - [01 — System Architecture and Operating Limits](../../docs/ste100/01-SYSTEM-OVERVIEW.md)
  - [02 — Standard Operating Procedures](../../docs/ste100/02-OPERATING-PROCEDURES.md)
  - [03 — Connectors, Proposals, and Snapshots](../../docs/ste100/03-CONNECTORS-AND-INGESTION.md)
  - [04 — Security and Fault Recovery Procedures](../../docs/ste100/04-SECURITY-AND-FAULT-PROCEDURES.md)
