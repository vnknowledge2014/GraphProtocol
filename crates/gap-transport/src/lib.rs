//! Deterministic transport stack (`GraphQL-over-HTTP`, `graphql-sse`, gRPC, stdio), rate limiting, and load shedding (`L4`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod admission;
pub mod app;
pub mod config;
pub mod engine;
pub mod gateway;
pub mod health;
#[cfg(feature = "http3")]
pub mod http3;
#[cfg(feature = "embed-ipc")]
pub mod local_ipc;
pub mod m8_runtime;
pub mod metrics;
pub mod modules;
pub mod operation;
pub mod pipeline;
pub mod ratelimit;
pub mod response_cache;
pub mod serve;
pub mod shed;
pub mod sse;
mod tls_evidence;

pub use admission::{AdmissionConfigError, GatewayAdmission};
pub use app::{
    AppState, AsyncReceiptSpec, AuditRecordMeta, AuditSequencerHook, BuiltinDispatcherHook,
    BuiltinExecRequest, PeerInboundHandler, RequestCorrelation, router, router_without_fallback,
};
pub use config::{
    ApiKeyRecord, ApiKeyVerifier, Blake3ApiKeyVerifier, ConfigValidationError, DEFAULT_DEADLINE,
    DEFAULT_MAX_DEADLINE, DEFAULT_MAX_JSON_DEPTH, DEFAULT_SSE_CHANNEL_CAPACITY, Profile,
    ReceiptRuntimeConfig, TransportConfig, VerificationStats,
};
pub use engine::TransportEngine;
pub use gateway::{
    AdmissionGuard, AdmissionOutcome, AdmissionPermit, AdmissionPolicy, AllowAllAdmission,
};
#[cfg(feature = "http3")]
pub use http3::{DEFAULT_HTTP3_MAX_BODY_BYTES, Http3ServeOptions, Http3TlsConfig, serve_http3};
#[cfg(feature = "embed-ipc")]
pub use local_ipc::{
    DEFAULT_LOCAL_IPC_MAX_CONNECTIONS, DEFAULT_LOCAL_IPC_SHUTDOWN_GRACE, LocalIpcClient,
    LocalIpcServeOptions, UdsAuthPolicy, serve_ndjson_stream,
};
#[cfg(all(feature = "embed-ipc", unix))]
pub use local_ipc::{serve_unix, serve_unix_listener};
pub use m8_runtime::RuntimeExecAttribution;
pub use metrics::{DURATION_BUCKETS_SECS, InFlightGuard, RouteLabel, TransportMetrics};
pub use operation::{NegotiatedMedia, ParsedHttpGraphqlRequest, retry_after_seconds};
pub use pipeline::{
    AssembledPayload, AuthzLayer, AuthzRequest, AuthzService, ExecStageRequest, GatewayLayer,
    GatewayRequest, GatewayService, GraphqlPipelineService, OperationLayer, OperationRequest,
    OperationService, PipelineError, PipelineOutput, PlanLayer, PlanService, PlanStageRequest,
    TransportExecService, TransportMuxLayer, TransportMuxRequest, TransportMuxService,
    build_graphql_pipeline,
};
pub use response_cache::{
    BranchEpochSnapshot, DEFAULT_RESPONSE_CACHE_MAX_ENTRIES,
    DEFAULT_RESPONSE_CACHE_MAX_ENTRY_BYTES, DEFAULT_RESPONSE_CACHE_MAX_WEIGHT_BYTES,
    DEFAULT_RESPONSE_CACHE_TTL, ResponseCache, ResponseCacheConfig, ResponseCacheEntryMeta,
    ResponseCacheKey, ResponseCacheStats, ResponseCacheStatus,
};
pub use serve::{
    ServeOptions, TcpTlsConfig, ThreadPerCoreHandle, serve, serve_thread_per_core, serve_tls,
};
pub use sse::{SseBodyStream, SseStreamHandle, format_sse_complete, format_sse_next};
