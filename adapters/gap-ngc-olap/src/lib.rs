//! Guarded analytical OLAP (`ClickHouse` HTTP) `NativeGraphConnector` adapter (`L4`, `DATA-001`..`DATA-006`).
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
pub mod guard;
pub mod schema;
pub mod transport;

pub use config::{
    DEFAULT_MAX_BYTES_TO_READ, DEFAULT_MAX_ROWS_TO_READ, DEFAULT_OLAP_TENANT_COLUMN,
    MAX_INSERT_BATCH_ROWS_CAP, MAX_RESULT_ROWS_CAP, OlapAuthConfig, OlapColumnSpec, OlapConfig,
    OlapConfigError, OlapEngine, OlapScalarType, OlapTableSpec, validate_olap_ident,
};
pub use connector::OlapConnector;
pub use error::{
    map_http_status_error, map_net_error, partition_key_required_error, sanitize_message,
};
pub use guard::{
    CompiledOlapInsert, CompiledOlapRead, compile_append_insert, compile_foreach_read,
    compile_read_query, enforce_unconditional_sql_ban,
};
pub use schema::{
    build_olap_sdl, build_operation_descriptors, compute_spec_hash, insert_op_name, read_op_name,
};
pub use transport::{
    GapNetOlapTransport, MockOlapTransport, OlapDnsResolver, OlapTransport, RecordedOlapCall,
};

/// Canonical custom protocol identifier emitted on `gap.toml` `olap` branches (`DATA-012`).
pub const OLAP_CUSTOM_PROTOCOL_NAME: &str = "olap";

/// Returns `"olap"` as the custom protocol identifier for `Protocol::CUSTOM`.
#[must_use]
pub fn olap_adapter_protocol_name() -> &'static str {
    OLAP_CUSTOM_PROTOCOL_NAME
}
