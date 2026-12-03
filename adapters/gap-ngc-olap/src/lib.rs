//! Guarded analytical OLAP (`ClickHouse` HTTP) `NativeGraphConnector` adapter (`L4`, `DATA-001`..`DATA-006`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

/// Canonical custom protocol identifier emitted on `gap.toml` `olap` branches (`DATA-012`).
pub const OLAP_CUSTOM_PROTOCOL_NAME: &str = "olap";

/// Placeholder protocol identifier pre-implementation stub (`WP-M9-01`).
#[must_use]
pub fn olap_adapter_protocol_name() -> &'static str {
    OLAP_CUSTOM_PROTOCOL_NAME
}
