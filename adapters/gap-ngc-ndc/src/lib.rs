//! Hasura v3 OpenDD / Native Data Connector (NDC v0.2) `NativeGraphConnector` adapter (`L4`, `NDC-001`..`NDC-008`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

/// Canonical custom protocol identifier emitted on `gap.toml` `ndc` branches (`DATA-012`).
pub const NDC_CUSTOM_PROTOCOL_NAME: &str = "ndc";

/// Placeholder capability descriptor pre-implementation stub (`WP-M9-01`).
#[must_use]
pub fn ndc_adapter_protocol_name() -> &'static str {
    NDC_CUSTOM_PROTOCOL_NAME
}
