//! Lazy sandboxed LSP bridge Native Graph Connector adapter (`L4`, `spec/22-knowledge-graph.md`,
//! `LSP-001`..`LSP-008`, `ADR-062`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod client;
pub mod connector;
pub mod edges;
pub mod error;
pub mod framing;
pub mod manager;
pub mod refactor;
pub mod security;

pub use client::{LspClient, LspSpawnConfig};
pub use connector::{LSP_SCHEMA_SDL, LspConnector};
pub use edges::{
    EDGE_CALLS, EDGE_EXTENDS, EDGE_IMPLEMENTS, EDGE_REFERENCES, EXACT_CONFIDENCE, LspSemanticEdge,
    edges_from_call_hierarchy, edges_from_references,
};
pub use error::{FALLBACK_CODE_CONNECTOR, LspError};
pub use framing::{MAX_HEADER_LINE_BYTES, MAX_HEADER_LINES, encode_frame, read_frame, write_frame};
pub use manager::{
    DEFAULT_IDLE_TTL_MS, DEFAULT_MAX_CONCURRENT_SERVERS, DEFAULT_MAX_FRAME_BYTES,
    DEFAULT_MAX_IN_FLIGHT, DEFAULT_REQUEST_TIMEOUT_MS, LspInstanceKey, LspManager,
    LspManagerConfig, ReaperGuard,
};
pub use refactor::{
    EditOutcome, IdempotencyCache, TextEditItem, blake3_hex, execute_guarded_edits,
    parse_workspace_edit, render_unified_diff, replace_symbol_body_edit,
};
pub use security::{
    ApprovalReplayGuard, SAFE_BASE_ENV_KEYS, WorkspaceBoundary, approval_proof_signing_bytes_v2,
    canonical_args_hash, is_forbidden_or_sensitive_env_key, scrub_env, scrubbed_process_env,
    spotlight_untrusted, verify_lsp_approval, verify_server_binary,
};

/// Canonical `Protocol::Custom` tag for `BranchProtocol::Lsp` (`LSP-001`).
pub const LSP_PROTOCOL_TAG: &str = "lsp";
