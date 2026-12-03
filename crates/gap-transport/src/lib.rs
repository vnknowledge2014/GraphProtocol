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
pub mod http3;
pub mod m8_runtime;
pub mod metrics;
pub mod modules;
pub mod operation;
pub mod pinned_tls;
pub mod pipeline;
pub mod ratelimit;
pub mod serve;
pub mod shed;
pub mod sse;
mod tls_evidence;

pub use admission::{AdmissionConfigError, GatewayAdmission};
pub use app::{
    AppState, AsyncReceiptSpec, AuditRecordMeta, AuditSequencerHook, BuiltinDispatcherHook,
    BuiltinExecRequest, PeerInboundHandler, RequestCorrelation, router,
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
pub use http3::{
    DEFAULT_HTTP3_MAX_BODY_BYTES, Http3Client, Http3ResponseStream, Http3ServeOptions,
    Http3TlsConfig, serve_http3,
};
pub use m8_runtime::RuntimeExecAttribution;
pub use metrics::{DURATION_BUCKETS_SECS, InFlightGuard, RouteLabel, TransportMetrics};
pub use operation::{NegotiatedMedia, ParsedHttpGraphqlRequest, retry_after_seconds};
pub use pinned_tls::{
    PinnedIoStream, PinnedTlsClientConfig, SyncTlsClientStream, connect_pinned_hyper_io,
    connect_pinned_stream, connect_pinned_sync_tls_stream,
};
pub use pipeline::{
    AssembledPayload, AuthzLayer, AuthzRequest, AuthzService, ExecStageRequest, GatewayLayer,
    GatewayRequest, GatewayService, GraphqlPipelineService, OperationLayer, OperationRequest,
    OperationService, PipelineError, PipelineOutput, PlanLayer, PlanService, PlanStageRequest,
    TransportExecService, TransportMuxLayer, TransportMuxRequest, TransportMuxService,
    build_graphql_pipeline,
};
pub use serve::{ServeOptions, TcpTlsConfig, serve, serve_tls};
pub use sse::{SseBodyStream, SseStreamHandle, format_sse_complete, format_sse_next};
