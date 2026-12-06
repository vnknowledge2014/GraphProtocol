//! BSL-free SurrealDB 3.x HTTP `/sql` `NativeGraphConnector` adapter (`L4`, `DATA-007`..`DATA-011`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod config;
pub mod connector;
pub mod error;
pub mod query;
pub mod schema;
pub mod transport;

pub use config::{
    DEFAULT_MAX_BATCH_SIZE, DEFAULT_MAX_DEPTH, DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_ROWS, DEFAULT_MAX_UPSTREAM_BODY_BYTES, DEFAULT_REQUEST_TIMEOUT,
    DEFAULT_TENANT_FIELD, HARD_MAX_DEPTH, MAX_READ_ONLY_STALENESS_MS, MAX_ROWS_CAP,
    ResolvedSurrealAuth, SurrealAuthConfig, SurrealConfig, SurrealConfigError,
    SurrealSqlEndpointMode, is_valid_surreal_ident, resolve_endpoint_sql_url, resolve_vault_secret,
    validate_surreal_ident, validate_surreal_path_ident,
};
pub use connector::SurrealConnector;
pub use query::{
    BoundSurrealQuery, RelateTraversalRequest, SurrealQuery, TraverseDirection, decode_cursor,
    encode_cursor,
};
pub use schema::{SurrealField, SurrealFieldType, SurrealSchema, SurrealTable, SurrealTableKind};
pub use transport::{
    GapNetSurrealTransport, MockSurrealTransport, RecordedSurrealCall, SurrealHttpTransport,
    SurrealStatementResult, SurrealTransport, SurrealWireEncoding,
};

/// Canonical custom protocol identifier emitted on `gap.toml` `surreal` branches (`DATA-012`).
pub const SURREAL_CUSTOM_PROTOCOL_NAME: &str = "surreal";

/// Canonical custom protocol identifier helper (`DATA-012`).
#[must_use]
pub fn surreal_adapter_protocol_name() -> &'static str {
    SURREAL_CUSTOM_PROTOCOL_NAME
}
