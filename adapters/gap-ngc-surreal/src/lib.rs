//! BSL-free SurrealDB 3.x HTTP `/sql` `NativeGraphConnector` adapter (`L4`, `DATA-007`..`DATA-011`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

/// Canonical custom protocol identifier emitted on `gap.toml` `surreal` branches (`DATA-012`).
pub const SURREAL_CUSTOM_PROTOCOL_NAME: &str = "surreal";

/// Placeholder protocol identifier pre-implementation stub (`WP-M9-01`).
#[must_use]
pub fn surreal_adapter_protocol_name() -> &'static str {
    SURREAL_CUSTOM_PROTOCOL_NAME
}
