//! Local IPC (`unix://` / NDJSON) GraphQL-over-IPC server (`OPS-050`, `OPS-051`, `OPS-055`, `OPS-056`, `FED-020`).
//!
//! Serves 100% standard GraphQL (`GAP-QL`) `{ "query", "variables", "operationName", "extensions" }`
//! NDJSON frames directly through [`crate::AppState`] and [`crate::TransportEngine`], binding
//! Unix domain sockets with `0700` parent directories and `0600` socket permissions, verifying kernel
//! `peer_cred()` (`SO_PEERCRED` / `LOCAL_PEERCRED`), rejecting spoofed provenance fields, and
//! stamping `Principal::with_transport_origin(TransportOrigin::LocalUnixSocket, Some(uid), None)`.

mod server;

#[cfg(test)]
mod tests;

pub use gap_ngc_sdk::uds::{GAP_UNAUTHENTICATED_CODE, UdsAuthPolicy};
pub use server::{
    DEFAULT_LOCAL_IPC_MAX_CONNECTIONS, DEFAULT_LOCAL_IPC_SHUTDOWN_GRACE, LocalIpcClient,
    LocalIpcServeOptions, serve_ndjson_stream,
};
#[cfg(unix)]
pub use server::{serve_unix, serve_unix_listener};
