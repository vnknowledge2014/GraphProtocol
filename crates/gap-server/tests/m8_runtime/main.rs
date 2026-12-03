//! Genuine M8 runtime wiring tests for `gap-server`, `gap-transport`, `gap-mcp`, and `gap-agui`
//! (`WP-M8-10`, `OPS-001`, `SEC-021`, `SEC-023`, `SEC-040`, `REC-006`, `REC-007`, `FLOW-007`,
//! `FLOW-012`, `RUN-086`, `FED-002`, `FED-008`, `VEC-011`, `CMP-025`..`CMP-028`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod approvals_and_r5_r6;
mod core_and_drift;
mod discovery_and_federation;
mod facades_and_tainted_sagas;
mod helpers;
mod peer_cedar_and_expiry;
mod pipelines_and_sagas;
mod quarantine_and_peer_sub_receipts;
mod r16_and_r31_regressions;
mod r32_to_r34_regressions;
mod r35_and_mtls_federation;
mod r7_and_peer_headers;
mod tasks_and_direct_mutations;
