use std::collections::{BTreeSet, HashMap};
use std::io;
#[cfg(unix)]
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{BufMut as _, Bytes, BytesMut};
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::error::{ErrorCode, GapError};
use gap_core::ids::{IdempotencyKey, TenantId};
use gap_core::traits::{GraphqlEngine as _, GraphqlRequest, GraphqlResponse};
use gap_core::transport_mode::TransportOrigin;
use gap_ngc_sdk::stdio::{BoundedLine, read_bounded_line};
pub use gap_ngc_sdk::uds::UdsAuthPolicy;
#[cfg(unix)]
use gap_ngc_sdk::uds::{
    authenticate_uds_peer, bind_secure_uds, socket_owner_uid, validate_existing_uds_path,
};
use gap_proto::wire::{
    DEFAULT_MAX_FRAME_BYTES, GAPB_HEADER_LEN, GAPB_MAGIC, GapWireBatchRequest,
    GapWireBatchResponse, GapWireError, GapWireFrame, GapWireHeader, GapWireRequest,
    GapWireResponse, WireFrameError, decode_frame, encode_frame, gap_wire_frame, is_gapb_magic,
    parse_frame_header,
};
use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use serde_json::{Map, Value};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite,
    AsyncWriteExt as _, BufReader,
};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::app::AppState;
use crate::engine::TransportEngine;
use crate::gateway::{
    AdmissionOutcome, authenticate_headers, check_json_depth, compute_request_deadline,
};
use crate::operation::{
    CONTENT_TYPE_GRAPHQL_RESPONSE_JSON, ParsedHttpGraphqlRequest, extract_gap_request_extensions,
    parse_post_json_body,
};
use crate::pipeline::PipelineError;

/// Default maximum concurrent local IPC client connections.
pub const DEFAULT_LOCAL_IPC_MAX_CONNECTIONS: usize = 64;

/// Default graceful drain timeout for local IPC shutdown (`RUN-090`).
pub const DEFAULT_LOCAL_IPC_SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

const MAX_BOUNDED_LINE_CEILING: usize = 16 * 1024 * 1024;
const MIN_BOUNDED_LINE_BYTES: usize = 1024;
const MAX_BINARY_INFLIGHT: usize = 64;
const MAX_BINARY_BATCH_CAP: usize = 64;

/// Configuration knobs for local IPC NDJSON GAP-QL listeners (`OPS-051`, `OPS-056`, `FED-020`).
#[derive(Debug, Clone)]
pub struct LocalIpcServeOptions {
    /// UDS peer credential policy (owner UID + explicit `allowed_peer_uids`).
    pub auth: UdsAuthPolicy,
    /// Maximum concurrent client connections accepted by the listener semaphore.
    pub max_connections: usize,
    /// Optional explicit max NDJSON request line cap (defaults to `config.limits.max_request_body_bytes`).
    pub max_request_bytes: Option<usize>,
    /// Optional explicit partial-line read timeout (defaults to `config.default_deadline`).
    pub line_timeout: Option<Duration>,
    /// Maximum time to drain in-flight requests after cancellation (`RUN-090`).
    pub shutdown_grace: Duration,
    /// Default tenant attached to kernel-authenticated local principals (`None` uses `config.default_tenant`).
    pub default_tenant: Option<TenantId>,
    /// Scopes granted to kernel-authenticated local principals (`read`, `read:all` by default).
    pub local_scopes: BTreeSet<String>,
    /// Provenance origin stamped onto [`Principal::with_transport_origin`] (`OPS-056`).
    pub origin: TransportOrigin,
    /// Prefix used to synthesize kernel-authenticated principal IDs (`<prefix>:<uid>`).
    pub principal_id_prefix: String,
}

impl Default for LocalIpcServeOptions {
    fn default() -> Self {
        let mut local_scopes = BTreeSet::new();
        local_scopes.insert("read".to_owned());
        local_scopes.insert("read:all".to_owned());
        Self {
            auth: UdsAuthPolicy::owner_only(),
            max_connections: DEFAULT_LOCAL_IPC_MAX_CONNECTIONS,
            max_request_bytes: None,
            line_timeout: None,
            shutdown_grace: DEFAULT_LOCAL_IPC_SHUTDOWN_GRACE,
            default_tenant: None,
            local_scopes,
            origin: TransportOrigin::LocalUnixSocket,
            principal_id_prefix: "local-uid".to_owned(),
        }
    }
}

impl LocalIpcServeOptions {
    /// Sets explicit authorization scopes granted to kernel-authenticated local UID peers.
    #[must_use]
    pub fn with_local_scopes(mut self, scopes: impl IntoIterator<Item = String>) -> Self {
        self.local_scopes = scopes.into_iter().collect();
        self
    }

    /// Sets the [`UdsAuthPolicy`] for Unix socket peer authentication.
    #[must_use]
    pub fn with_auth(mut self, auth: UdsAuthPolicy) -> Self {
        self.auth = auth;
        self
    }

    /// Overrides the stamped [`TransportOrigin`] (for example [`TransportOrigin::LocalStdio`]).
    #[must_use]
    pub const fn with_origin(mut self, origin: TransportOrigin) -> Self {
        self.origin = origin;
        self
    }
}

fn graphql_error_response(err: GapError) -> GraphqlResponse {
    GraphqlResponse {
        data: None,
        errors: vec![err],
        extensions: Map::new(),
    }
}

fn pipeline_error_to_graphql_response(err: PipelineError, state: &AppState) -> GraphqlResponse {
    match err {
        PipelineError::GraphqlRequest { errors, .. } => GraphqlResponse {
            data: None,
            errors: errors
                .into_iter()
                .map(|e| redact_gap_error(e, &state.secret_redactor))
                .collect(),
            extensions: Map::new(),
        },
        PipelineError::Transport { error, .. } => {
            graphql_error_response(redact_gap_error(error, &state.secret_redactor))
        }
    }
}

fn redact_gap_error(err: GapError, redactor: &gap_sec::vault::Redactor) -> GapError {
    let scrubbed = redactor.redact_error_message(err.message());
    if scrubbed == err.message() {
        return err;
    }
    let mut out = GapError::new(err.extensions.code, scrubbed);
    out.locations = err.locations;
    out.path = err.path;
    out.extensions = err.extensions;
    out
}

fn is_spoofed_origin_key(raw_key: &str) -> bool {
    let norm = raw_key.trim().to_ascii_lowercase().replace('-', "_");
    matches!(
        norm.as_str(),
        "transport_origin"
            | "transportorigin"
            | "transport_uid"
            | "transportuid"
            | "transport_fingerprint"
            | "transportfingerprint"
            | "x_transport_origin"
            | "x_transport_uid"
            | "x_transport_fingerprint"
            | "gap_transport_origin"
            | "gap_transport_uid"
            | "gap_transport_fingerprint"
            | "x_gap_transport_origin"
            | "x_gap_transport_uid"
            | "x_gap_transport_fingerprint"
            | "peer_uid"
            | "peeruid"
    )
}

fn has_spoofed_origin_key_recursive(val: &Value) -> bool {
    match val {
        Value::Object(map) => map.iter().any(|(k, v)| {
            is_spoofed_origin_key(k)
                || (k.eq_ignore_ascii_case("origin") && v.is_string())
                || has_spoofed_origin_key_recursive(v)
        }),
        Value::Array(items) => items.iter().any(has_spoofed_origin_key_recursive),
        _ => false,
    }
}

fn reject_spoofed_origin_attributes(root: &Map<String, Value>) -> Result<(), GapError> {
    for (k, v) in root {
        if is_spoofed_origin_key(k) {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("spoofed transport provenance attribute `{k}` is forbidden on local IPC"),
            ));
        }
        let check_nested = k.eq_ignore_ascii_case("extensions")
            || k.eq_ignore_ascii_case("headers")
            || k.eq_ignore_ascii_case("principal")
            || k.eq_ignore_ascii_case("transport")
            || k.eq_ignore_ascii_case("auth");
        if check_nested && has_spoofed_origin_key_recursive(v) {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "spoofed transport provenance attribute inside `{k}` is forbidden on local IPC"
                ),
            ));
        }
    }
    Ok(())
}

fn extract_auth_headers(root: &Map<String, Value>) -> Result<HeaderMap, GapError> {
    let mut headers = HeaderMap::new();

    if let Some(hdr_val) = root.get("headers") {
        let Some(hdr_obj) = hdr_val.as_object() else {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "`headers` must be a JSON object when provided",
            ));
        };
        for (name, val) in hdr_obj {
            let Some(val_str) = val.as_str() else {
                return Err(GapError::new(
                    ErrorCode::Unauthenticated,
                    "local IPC header values must be strings",
                ));
            };
            let h_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                GapError::new(ErrorCode::ValidationError, "invalid local IPC header name")
            })?;
            let h_val = HeaderValue::from_str(val_str).map_err(|_| {
                GapError::new(ErrorCode::Unauthenticated, "invalid local IPC header value")
            })?;
            headers.insert(h_name, h_val);
        }
    }

    for (key, hdr_name) in [
        ("authorization", http::header::AUTHORIZATION),
        ("x-api-key", HeaderName::from_static("x-api-key")),
    ] {
        if let Some(val) = root.get(key) {
            let Some(s) = val.as_str() else {
                return Err(GapError::new(
                    ErrorCode::Unauthenticated,
                    format!("`{key}` must be a string"),
                ));
            };
            let h_val = HeaderValue::from_str(s).map_err(|_| {
                GapError::new(ErrorCode::Unauthenticated, format!("invalid `{key}` value"))
            })?;
            headers.insert(hdr_name, h_val);
        }
    }

    Ok(headers)
}

fn resolve_local_principal(
    headers: &HeaderMap,
    state: &AppState,
    options: &LocalIpcServeOptions,
    verified_peer_uid: Option<u32>,
) -> Result<Principal, GapError> {
    let has_explicit_creds =
        headers.contains_key("authorization") || headers.contains_key("x-api-key");

    let base_principal = if has_explicit_creds {
        authenticate_headers(headers, &state.config, &*state.api_key_verifier)?
    } else if let Some(uid) = verified_peer_uid {
        let tenant = options
            .default_tenant
            .clone()
            .unwrap_or_else(|| state.config.default_tenant.clone());
        let mut p = Principal::new(
            format!("{}:{uid}", options.principal_id_prefix),
            PrincipalKind::Agent,
            tenant,
        );
        p.scopes.extend(options.local_scopes.iter().cloned());
        p
    } else {
        authenticate_headers(headers, &state.config, &*state.api_key_verifier)?
    };

    // Unconditionally overwrite transport provenance attributes after authentication (`OPS-056`).
    Ok(base_principal.with_transport_origin(options.origin, verified_peer_uid, None))
}

#[allow(clippy::too_many_arguments)]
async fn run_local_engine_request(
    parsed: ParsedHttpGraphqlRequest,
    headers: &HeaderMap,
    explicit_idempotency_key: Option<&str>,
    state: &Arc<AppState>,
    engine: &TransportEngine,
    options: &LocalIpcServeOptions,
    verified_peer_uid: Option<u32>,
) -> GraphqlResponse {
    if state.config.draining.load(Ordering::Acquire) {
        return graphql_error_response(GapError::new(
            ErrorCode::Overloaded,
            "server is draining and rejecting new local IPC requests",
        ));
    }

    let principal = match resolve_local_principal(headers, state, options, verified_peer_uid) {
        Ok(p) => p,
        Err(err) => return graphql_error_response(err),
    };

    let admit_guard = match state.admission.admit(&principal, headers) {
        Ok(g) => g,
        Err(err) => return graphql_error_response(err),
    };

    let gap_ext = match extract_gap_request_extensions(parsed.extensions.as_ref()) {
        Ok(ext) => ext,
        Err(err) => {
            admit_guard.set_outcome(AdmissionOutcome::Ignore);
            return graphql_error_response(err);
        }
    };

    let idempotency_key = match (explicit_idempotency_key, gap_ext.idempotency_key.as_deref()) {
        (Some(wire_k), Some(ext_k)) if wire_k != ext_k => {
            admit_guard.set_outcome(AdmissionOutcome::Ignore);
            return graphql_error_response(GapError::new(
                ErrorCode::IdempotencyConflict,
                "GAPB idempotency_key conflicts with extensions.gap.idempotencyKey",
            ));
        }
        (Some(k), _) | (None, Some(k)) => match IdempotencyKey::new(k) {
            Ok(valid_k) => Some(valid_k),
            Err(_) => {
                admit_guard.set_outcome(AdmissionOutcome::Ignore);
                return graphql_error_response(GapError::new(
                    ErrorCode::ValidationError,
                    "extensions.gap.idempotencyKey must be 1..=128 [A-Za-z0-9._:-] chars",
                ));
            }
        },
        (None, None) => None,
    };

    let deadline = compute_request_deadline(
        tokio::time::Instant::from_std(state.clock.now_instant()),
        gap_ext.client_deadline_ms,
        state.config.default_deadline,
        state.config.max_deadline,
    )
    .into_std();

    let snapshot = crate::engine::scope_snapshot_to_tenant(state.snapshot.pin(), &principal.tenant);
    let budget = Budget::new(state.config.limits.max_cost_units);
    let ctx = match RequestContext::try_new(
        Uuid::now_v7(),
        principal.tenant.clone(),
        principal,
        deadline,
        budget,
        TraceCtx::generate_root(true),
        0,
        idempotency_key,
        snapshot,
    ) {
        Ok(c) => c,
        Err(err) => {
            admit_guard.set_outcome(AdmissionOutcome::Ignore);
            return graphql_error_response(err);
        }
    };

    let graphql_req = GraphqlRequest {
        query: parsed.query,
        operation_name: parsed.operation_name,
        variables: parsed.variables.unwrap_or_default(),
        extensions: parsed.extensions.unwrap_or_default(),
    };

    let response = engine.execute(&ctx, graphql_req).await;
    if response.errors.is_empty() {
        admit_guard.set_outcome(AdmissionOutcome::Success);
    } else if response.errors.iter().any(|e| {
        matches!(
            e.code(),
            ErrorCode::Overloaded | ErrorCode::DeadlineExceeded
        )
    }) {
        admit_guard.set_outcome(AdmissionOutcome::Dropped);
    } else {
        admit_guard.set_outcome(AdmissionOutcome::Ignore);
    }
    admit_guard.release();

    response
}

async fn execute_ndjson_request(
    line_bytes: &[u8],
    state: &Arc<AppState>,
    engine: &TransportEngine,
    options: &LocalIpcServeOptions,
    verified_peer_uid: Option<u32>,
) -> GraphqlResponse {
    if state.config.draining.load(Ordering::Acquire) {
        return graphql_error_response(GapError::new(
            ErrorCode::Overloaded,
            "server is draining and rejecting new local IPC requests",
        ));
    }

    if let Err(err) = check_json_depth(line_bytes, state.config.max_json_depth) {
        return graphql_error_response(err);
    }

    let root_val: Value = match serde_json::from_slice(line_bytes) {
        Ok(v) => v,
        Err(_) => {
            return graphql_error_response(GapError::new(
                ErrorCode::ParseError,
                "malformed JSON request line",
            ));
        }
    };
    let Some(root_obj) = root_val.as_object() else {
        return graphql_error_response(GapError::new(
            ErrorCode::ValidationError,
            "local IPC NDJSON frame must be a JSON object",
        ));
    };

    if let Err(err) = reject_spoofed_origin_attributes(root_obj) {
        return graphql_error_response(err);
    }

    let parsed = match parse_post_json_body(line_bytes, state.config.max_json_depth) {
        Ok(p) => p,
        Err(err) => return pipeline_error_to_graphql_response(err, state),
    };

    let headers = match extract_auth_headers(root_obj) {
        Ok(h) => h,
        Err(err) => return graphql_error_response(err),
    };

    run_local_engine_request(
        parsed,
        &headers,
        None,
        state,
        engine,
        options,
        verified_peer_uid,
    )
    .await
}

fn map_response_status_code(resp: &GraphqlResponse) -> u32 {
    let Some(err) = resp.errors.first() else {
        return 200;
    };
    match err.code() {
        ErrorCode::Unauthenticated => 401,
        ErrorCode::Forbidden => 403,
        ErrorCode::Overloaded => 429,
        ErrorCode::DeadlineExceeded | ErrorCode::BranchTimeout => 504,
        ErrorCode::ParseError => 400,
        ErrorCode::Internal => 500,
        _ => 422,
    }
}

fn encode_graphql_wire_response(
    stream_id: u64,
    resp: &GraphqlResponse,
    max_response_bytes: usize,
) -> GapWireResponse {
    let mut encoded = serde_json::to_vec(resp).unwrap_or_else(|_| {
        br#"{"errors":[{"message":"failed serializing GraphQL response","extensions":{"code":"GAP_INTERNAL"}}]}"#
            .to_vec()
    });
    let status_code = if encoded.len() > max_response_bytes {
        let too_large = graphql_error_response(GapError::new(
            ErrorCode::ResponseTooLarge,
            "GraphQL response exceeds max_response_body_bytes",
        ));
        encoded = serde_json::to_vec(&too_large).unwrap_or_else(|_| {
            br#"{"errors":[{"message":"response too large","extensions":{"code":"GAP_RESPONSE_TOO_LARGE"}}]}"#
                .to_vec()
        });
        413
    } else {
        map_response_status_code(resp)
    };
    GapWireResponse {
        stream_id,
        status_code,
        body_json: Bytes::from(encoded),
        content_type: CONTENT_TYPE_GRAPHQL_RESPONSE_JSON.to_owned(),
        cache_hit: false,
    }
}

fn extract_wire_request_headers(raw: &[GapWireHeader]) -> Result<HeaderMap, GapError> {
    let mut headers = HeaderMap::new();
    for hdr in raw {
        if is_spoofed_origin_key(&hdr.key) {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "spoofed transport provenance header `{}` is forbidden on local IPC",
                    hdr.key
                ),
            ));
        }
        let h_name = HeaderName::from_bytes(hdr.key.trim().as_bytes())
            .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid GAPB header name"))?;
        let h_val = HeaderValue::from_str(&hdr.value)
            .map_err(|_| GapError::new(ErrorCode::Unauthenticated, "invalid GAPB header value"))?;
        headers.insert(h_name, h_val);
    }
    Ok(headers)
}

fn parse_wire_json_object(
    bytes: &[u8],
    field_name: &str,
    max_json_depth: usize,
    reject_spoofed_origin: bool,
) -> Result<Option<Map<String, Value>>, GapError> {
    if bytes.is_empty() {
        return Ok(None);
    }
    check_json_depth(bytes, max_json_depth)?;
    let val: Value = serde_json::from_slice(bytes).map_err(|_| {
        GapError::new(
            ErrorCode::ParseError,
            format!("malformed JSON in GAPB `{field_name}` payload"),
        )
    })?;
    let Some(obj) = val.as_object() else {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!("GAPB `{field_name}` must decode to a JSON object"),
        ));
    };
    if reject_spoofed_origin && has_spoofed_origin_key_recursive(&val) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "spoofed transport provenance attribute inside `{field_name}` is forbidden on local IPC"
            ),
        ));
    }
    Ok(Some(obj.clone()))
}

async fn execute_binary_wire_request(
    wire_req: GapWireRequest,
    state: &Arc<AppState>,
    engine: &TransportEngine,
    options: &LocalIpcServeOptions,
    verified_peer_uid: Option<u32>,
    max_response_bytes: usize,
) -> GapWireResponse {
    let stream_id = wire_req.stream_id;
    let headers = match extract_wire_request_headers(&wire_req.headers) {
        Ok(h) => h,
        Err(err) => {
            return encode_graphql_wire_response(
                stream_id,
                &graphql_error_response(err),
                max_response_bytes,
            );
        }
    };
    let variables = match parse_wire_json_object(
        &wire_req.variables_json,
        "variables_json",
        state.config.max_json_depth,
        false,
    ) {
        Ok(v) => v,
        Err(err) => {
            return encode_graphql_wire_response(
                stream_id,
                &graphql_error_response(err),
                max_response_bytes,
            );
        }
    };
    let extensions = match parse_wire_json_object(
        &wire_req.extensions_json,
        "extensions_json",
        state.config.max_json_depth,
        true,
    ) {
        Ok(e) => e,
        Err(err) => {
            return encode_graphql_wire_response(
                stream_id,
                &graphql_error_response(err),
                max_response_bytes,
            );
        }
    };
    let query = (!wire_req.query.is_empty()).then_some(wire_req.query);
    let operation_name = (!wire_req.operation_name.is_empty()).then_some(wire_req.operation_name);
    let raw_bytes = query.as_ref().map_or(0, String::len)
        + wire_req.variables_json.len()
        + wire_req.extensions_json.len();
    let parsed = ParsedHttpGraphqlRequest {
        query,
        operation_name,
        variables,
        extensions,
        raw_bytes,
        is_get: false,
    };
    let explicit_idem =
        (!wire_req.idempotency_key.is_empty()).then_some(wire_req.idempotency_key.as_str());
    let resp = run_local_engine_request(
        parsed,
        &headers,
        explicit_idem,
        state,
        engine,
        options,
        verified_peer_uid,
    )
    .await;
    encode_graphql_wire_response(stream_id, &resp, max_response_bytes)
}

enum NextWireFrame {
    Eof,
    Frame(GapWireFrame),
    Fatal(GapWireError),
}

async fn read_next_binary_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_request_bytes: usize,
    timeout: Duration,
) -> io::Result<NextWireFrame> {
    let peek = match tokio::time::timeout(timeout, reader.fill_buf()).await {
        Ok(Ok(buf)) => buf,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            return Ok(NextWireFrame::Fatal(GapWireError {
                stream_id: 0,
                status_code: 408,
                code: "DEADLINE_EXCEEDED".to_owned(),
                message: "timed out waiting for GAPB local IPC frame".to_owned(),
            }));
        }
    };
    if peek.is_empty() {
        return Ok(NextWireFrame::Eof);
    }

    let mut hdr = [0_u8; GAPB_HEADER_LEN];
    match tokio::time::timeout(timeout, reader.read_exact(&mut hdr)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
            return Ok(NextWireFrame::Fatal(GapWireError {
                stream_id: 0,
                status_code: 400,
                code: "PARSE_ERROR".to_owned(),
                message: "truncated GAPB local IPC frame header".to_owned(),
            }));
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Ok(NextWireFrame::Fatal(GapWireError {
                stream_id: 0,
                status_code: 408,
                code: "DEADLINE_EXCEEDED".to_owned(),
                message: "timed out waiting for complete GAPB header".to_owned(),
            }));
        }
    }

    let parsed_hdr = match parse_frame_header(&hdr, max_request_bytes) {
        Ok(h) => h,
        Err(WireFrameError::FrameTooLarge { len, max }) => {
            return Ok(NextWireFrame::Fatal(GapWireError {
                stream_id: 0,
                status_code: 413,
                code: "COMPLEXITY_EXCEEDED".to_owned(),
                message: format!("GAPB frame length {len} exceeds max_request_bytes ({max})"),
            }));
        }
        Err(err) => {
            return Ok(NextWireFrame::Fatal(GapWireError {
                stream_id: 0,
                status_code: 400,
                code: "PARSE_ERROR".to_owned(),
                message: format!("invalid GAPB header: {err}"),
            }));
        }
    };

    let mut full = Vec::with_capacity(GAPB_HEADER_LEN + parsed_hdr.payload_len.min(64 * 1024));
    full.extend_from_slice(&hdr);
    let mut remaining = parsed_hdr.payload_len;
    let mut chunk = [0_u8; 8192];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        match tokio::time::timeout(timeout, reader.read(&mut chunk[..want])).await {
            Ok(Ok(0)) => {
                return Ok(NextWireFrame::Fatal(GapWireError {
                    stream_id: 0,
                    status_code: 400,
                    code: "PARSE_ERROR".to_owned(),
                    message: "truncated GAPB local IPC frame payload".to_owned(),
                }));
            }
            Ok(Ok(n)) => {
                full.extend_from_slice(&chunk[..n]);
                remaining -= n;
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Ok(NextWireFrame::Fatal(GapWireError {
                    stream_id: 0,
                    status_code: 408,
                    code: "DEADLINE_EXCEEDED".to_owned(),
                    message: "timed out reading GAPB local IPC payload".to_owned(),
                }));
            }
        }
    }

    match decode_frame(&full, max_request_bytes) {
        Ok((frame, _)) => Ok(NextWireFrame::Frame(frame)),
        Err(err) => Ok(NextWireFrame::Fatal(GapWireError {
            stream_id: 0,
            status_code: 400,
            code: "PARSE_ERROR".to_owned(),
            message: format!("invalid GAPB Protobuf frame: {err}"),
        })),
    }
}

fn encode_frame_or_error(
    frame: &GapWireFrame,
    stream_id: u64,
    max_frame_out: usize,
) -> Option<Bytes> {
    match encode_frame(frame, max_frame_out) {
        Ok(encoded) => Some(encoded),
        Err(err) => {
            let err_frame = GapWireFrame {
                payload: Some(gap_wire_frame::Payload::Error(GapWireError {
                    stream_id,
                    status_code: 413,
                    code: "RESPONSE_TOO_LARGE".to_owned(),
                    message: format!("failed encoding GAPB response frame: {err}"),
                })),
            };
            encode_frame(&err_frame, max_frame_out.max(1024)).ok()
        }
    }
}

async fn write_frame_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    flush: bool,
    timeout: Duration,
) -> io::Result<()> {
    match tokio::time::timeout(timeout, writer.write_all(bytes)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out writing GAPB local IPC frame",
            ));
        }
    }
    if flush {
        match tokio::time::timeout(timeout, writer.flush()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out flushing GAPB local IPC frame",
                ));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn serve_binary_wire_stream<R, W>(
    mut reader: R,
    mut writer: W,
    state: Arc<AppState>,
    options: LocalIpcServeOptions,
    verified_peer_uid: Option<u32>,
    shutdown: CancellationToken,
    max_request_bytes: usize,
    max_response_bytes: usize,
    line_timeout: Duration,
) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let engine = TransportEngine::new(Arc::clone(&state));
    let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(MAX_BINARY_INFLIGHT * 2);
    let inflight_permits = Arc::new(Semaphore::new(MAX_BINARY_INFLIGHT));
    let mut tasks: JoinSet<()> = JoinSet::new();
    let max_frame_out = max_response_bytes.max(DEFAULT_MAX_FRAME_BYTES);
    let max_batch = usize::try_from(state.config.limits.max_root_fields)
        .unwrap_or(MAX_BINARY_BATCH_CAP)
        .clamp(1, MAX_BINARY_BATCH_CAP);
    let mut reader_eof = false;

    loop {
        if (reader_eof || shutdown.is_cancelled()) && tasks.is_empty() && out_rx.is_empty() {
            break;
        }
        tokio::select! {
            biased;
            maybe_out = out_rx.recv() => {
                match maybe_out {
                    Some(bytes) => {
                        write_frame_with_timeout(&mut writer, &bytes, out_rx.is_empty(), line_timeout).await?;
                    }
                    None if tasks.is_empty() => break,
                    None => {}
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            () = shutdown.cancelled(), if !reader_eof => {
                reader_eof = true;
            }
            frame_res = read_next_binary_frame(&mut reader, max_request_bytes, line_timeout),
                if !reader_eof && tasks.len() < MAX_BINARY_INFLIGHT =>
            {
                match frame_res? {
                    NextWireFrame::Eof => {
                        reader_eof = true;
                    }
                    NextWireFrame::Fatal(err) => {
                        let sid = err.stream_id;
                        let f = GapWireFrame {
                            payload: Some(gap_wire_frame::Payload::Error(err)),
                        };
                        if let Some(encoded) = encode_frame_or_error(&f, sid, max_frame_out) {
                            let _ = write_frame_with_timeout(&mut writer, &encoded, true, line_timeout).await;
                        }
                        break;
                    }
                    NextWireFrame::Frame(frame) => {
                        match frame.payload {
                            Some(gap_wire_frame::Payload::Ping(ctrl)) => {
                                let pong = GapWireFrame {
                                    payload: Some(gap_wire_frame::Payload::Pong(ctrl)),
                                };
                                if let Some(encoded) = encode_frame_or_error(&pong, 0, max_frame_out) {
                                    let _ = out_tx.send(encoded).await;
                                }
                            }
                            Some(gap_wire_frame::Payload::Request(wire_req)) => {
                                let permit = tokio::select! {
                                    biased;
                                    () = shutdown.cancelled() => {
                                        reader_eof = true;
                                        continue;
                                    }
                                    p = Arc::clone(&inflight_permits).acquire_owned() => match p {
                                        Ok(p) => p,
                                        Err(_) => break,
                                    },
                                };
                                let st = Arc::clone(&state);
                                let eng = engine.clone();
                                let opts = options.clone();
                                let tx = out_tx.clone();
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    let sid = wire_req.stream_id;
                                    let resp = execute_binary_wire_request(
                                        wire_req,
                                        &st,
                                        &eng,
                                        &opts,
                                        verified_peer_uid,
                                        max_response_bytes,
                                    )
                                    .await;
                                    let f = GapWireFrame {
                                        payload: Some(gap_wire_frame::Payload::Response(resp)),
                                    };
                                    if let Some(encoded) = encode_frame_or_error(&f, sid, max_frame_out) {
                                        let _ = tx.send(encoded).await;
                                    }
                                });
                            }
                            Some(gap_wire_frame::Payload::BatchRequest(batch)) => {
                                if batch.requests.len() > max_batch {
                                    let bid = batch.batch_id;
                                    let f = GapWireFrame {
                                        payload: Some(gap_wire_frame::Payload::Error(GapWireError {
                                            stream_id: bid,
                                            status_code: 422,
                                            code: "COMPLEXITY_EXCEEDED".to_owned(),
                                            message: format!(
                                                "GAPB batch size {} exceeds cap ({max_batch})",
                                                batch.requests.len()
                                            ),
                                        })),
                                    };
                                    if let Some(encoded) = encode_frame_or_error(&f, bid, max_frame_out) {
                                        let _ = out_tx.send(encoded).await;
                                    }
                                } else {
                                    let st = Arc::clone(&state);
                                    let eng = engine.clone();
                                    let opts = options.clone();
                                    let tx = out_tx.clone();
                                    let permits = Arc::clone(&inflight_permits);
                                    let shutdown_child = shutdown.clone();
                                    tasks.spawn(async move {
                                        let bid = batch.batch_id;
                                        let futs = batch.requests.into_iter().map(|req_item| {
                                            let st_c = Arc::clone(&st);
                                            let eng_c = eng.clone();
                                            let opts_c = opts.clone();
                                            let permits_c = Arc::clone(&permits);
                                            let shut_c = shutdown_child.clone();
                                            async move {
                                                let sid = req_item.stream_id;
                                                let _permit = tokio::select! {
                                                    biased;
                                                    () = shut_c.cancelled() => {
                                                        return encode_graphql_wire_response(
                                                            sid,
                                                            &graphql_error_response(GapError::new(
                                                                ErrorCode::Overloaded,
                                                                "server shutting down",
                                                            )),
                                                            max_response_bytes,
                                                        );
                                                    }
                                                    p = permits_c.acquire_owned() => match p {
                                                        Ok(p) => p,
                                                        Err(_) => {
                                                            return encode_graphql_wire_response(
                                                                sid,
                                                                &graphql_error_response(GapError::new(
                                                                    ErrorCode::Overloaded,
                                                                    "local IPC inflight capacity closed",
                                                                )),
                                                                max_response_bytes,
                                                            );
                                                        }
                                                    },
                                                };
                                                execute_binary_wire_request(
                                                    req_item,
                                                    &st_c,
                                                    &eng_c,
                                                    &opts_c,
                                                    verified_peer_uid,
                                                    max_response_bytes,
                                                )
                                                .await
                                            }
                                        });
                                        let responses = futures_util::future::join_all(futs).await;
                                        let f = GapWireFrame {
                                            payload: Some(gap_wire_frame::Payload::BatchResponse(
                                                GapWireBatchResponse {
                                                    batch_id: bid,
                                                    responses,
                                                },
                                            )),
                                        };
                                        if let Some(encoded) = encode_frame_or_error(&f, bid, max_frame_out) {
                                            let _ = tx.send(encoded).await;
                                        }
                                    });
                                }
                            }
                            _ => {
                                let f = GapWireFrame {
                                    payload: Some(gap_wire_frame::Payload::Error(GapWireError {
                                        stream_id: 0,
                                        status_code: 400,
                                        code: "VALIDATION_ERROR".to_owned(),
                                        message: "unsupported GAPB frame payload for server stream"
                                            .to_owned(),
                                    })),
                                };
                                if let Some(encoded) = encode_frame_or_error(&f, 0, max_frame_out) {
                                    let _ = out_tx.send(encoded).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    drop(out_tx);
    let drain_deadline = tokio::time::sleep(options.shutdown_grace);
    tokio::pin!(drain_deadline);
    loop {
        if tasks.is_empty() && out_rx.is_empty() {
            break;
        }
        tokio::select! {
            biased;
            maybe_out = out_rx.recv() => {
                if let Some(bytes) = maybe_out {
                    let _ = write_frame_with_timeout(&mut writer, &bytes, false, line_timeout).await;
                } else if tasks.is_empty() {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            () = &mut drain_deadline => {
                tasks.abort_all();
                break;
            }
        }
    }
    let _ = tokio::time::timeout(line_timeout, writer.flush()).await;
    let _ = tokio::time::timeout(line_timeout, writer.shutdown()).await;
    Ok(())
}

async fn write_response_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &GraphqlResponse,
    max_response_bytes: usize,
) -> io::Result<()> {
    let mut encoded = serde_json::to_string(resp).unwrap_or_else(|_| {
        r#"{"errors":[{"message":"failed serializing GraphQL response","extensions":{"code":"GAP_INTERNAL"}}]}"#
            .to_owned()
    });
    if encoded.len() > max_response_bytes {
        let too_large = graphql_error_response(GapError::new(
            ErrorCode::ResponseTooLarge,
            "GraphQL response exceeds max_response_body_bytes",
        ));
        encoded = serde_json::to_string(&too_large).unwrap_or_else(|_| {
            r#"{"errors":[{"message":"response too large","extensions":{"code":"GAP_RESPONSE_TOO_LARGE"}}]}"#
                .to_owned()
        });
    }
    encoded.push('\n');
    writer.write_all(encoded.as_bytes()).await?;
    writer.flush().await
}

/// Serves 100% standard GraphQL (`GAP-QL`) JSON NDJSON frames over an arbitrary async stream pair
/// (`OPS-051`, `OPS-056`, `FED-020`).
///
/// Each request line is parsed cleanly (`{ "query", "variables", "operationName", "extensions" }`),
/// checked against spoofed origin attributes, authenticated (from kernel `verified_peer_uid` or
/// explicit credentials), stamped via [`Principal::with_transport_origin`], pinned to the active
/// snapshot (`INV-01`), and executed directly through [`TransportEngine`].
///
/// # Errors
/// Returns an `io::Error` if reading from `reader` or writing response lines to `writer` fails.
pub async fn serve_ndjson_stream<R, W>(
    reader: R,
    mut writer: W,
    state: Arc<AppState>,
    options: LocalIpcServeOptions,
    verified_peer_uid: Option<u32>,
    shutdown: CancellationToken,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let cfg_req_bytes = usize::try_from(state.config.limits.max_request_body_bytes)
        .unwrap_or(MAX_BOUNDED_LINE_CEILING);
    let max_request_bytes = options
        .max_request_bytes
        .unwrap_or(cfg_req_bytes)
        .clamp(MIN_BOUNDED_LINE_BYTES, MAX_BOUNDED_LINE_CEILING);
    let max_response_bytes = usize::try_from(state.config.limits.max_response_body_bytes)
        .unwrap_or(4_194_304)
        .max(MIN_BOUNDED_LINE_BYTES);
    let line_timeout = options
        .line_timeout
        .unwrap_or(state.config.default_deadline);

    let mut buf_reader = BufReader::new(reader);

    let initial_peek = tokio::select! {
        biased;
        () = shutdown.cancelled() => {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        res = tokio::time::timeout(line_timeout, buf_reader.fill_buf()) => res,
    };
    let initial_bytes = match initial_peek {
        Ok(Ok(buf)) => buf,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            let err_resp = graphql_error_response(GapError::new(
                ErrorCode::DeadlineExceeded,
                "timed out waiting for complete local IPC request",
            ));
            let _ = write_response_line(&mut writer, &err_resp, max_response_bytes).await;
            let _ = writer.shutdown().await;
            return Ok(());
        }
    };
    if initial_bytes.is_empty() {
        let _ = writer.shutdown().await;
        return Ok(());
    }

    if is_gapb_magic(initial_bytes) {
        return serve_binary_wire_stream(
            buf_reader,
            writer,
            state,
            options,
            verified_peer_uid,
            shutdown,
            max_request_bytes,
            max_response_bytes,
            line_timeout,
        )
        .await;
    }

    if initial_bytes.len() < GAPB_MAGIC.len() && GAPB_MAGIC.starts_with(initial_bytes) {
        let mut head = [0_u8; 4];
        let mut read_len = initial_bytes.len();
        head[..read_len].copy_from_slice(initial_bytes);
        buf_reader.consume(read_len);
        while read_len < 4 {
            let n = tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(()),
                res = tokio::time::timeout(line_timeout, buf_reader.read(&mut head[read_len..read_len + 1])) => {
                    match res {
                        Ok(Ok(n)) => n,
                        Ok(Err(e)) => return Err(e),
                        Err(_) => return Ok(()),
                    }
                }
            };
            if n == 0 {
                break;
            }
            read_len += n;
            if head[read_len - 1] == b'\n' || !GAPB_MAGIC.starts_with(&head[..read_len]) {
                break;
            }
        }
        let chained =
            BufReader::new(std::io::Cursor::new(head[..read_len].to_vec()).chain(buf_reader));
        if read_len == 4 && is_gapb_magic(&head) {
            return serve_binary_wire_stream(
                chained,
                writer,
                state,
                options,
                verified_peer_uid,
                shutdown,
                max_request_bytes,
                max_response_bytes,
                line_timeout,
            )
            .await;
        }
        return serve_legacy_ndjson_loop(
            chained,
            writer,
            state,
            options,
            verified_peer_uid,
            shutdown,
            max_request_bytes,
            max_response_bytes,
            line_timeout,
        )
        .await;
    }

    serve_legacy_ndjson_loop(
        buf_reader,
        writer,
        state,
        options,
        verified_peer_uid,
        shutdown,
        max_request_bytes,
        max_response_bytes,
        line_timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_legacy_ndjson_loop<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    mut buf_reader: R,
    mut writer: W,
    state: Arc<AppState>,
    options: LocalIpcServeOptions,
    verified_peer_uid: Option<u32>,
    shutdown: CancellationToken,
    max_request_bytes: usize,
    max_response_bytes: usize,
    line_timeout: Duration,
) -> io::Result<()> {
    let engine = TransportEngine::new(Arc::clone(&state));

    loop {
        let next = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            res = read_bounded_line(&mut buf_reader, max_request_bytes, line_timeout) => res,
        };

        let bytes = match next {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::Oversized) => {
                let err_resp = graphql_error_response(GapError::new(
                    ErrorCode::ValidationError,
                    "local IPC NDJSON request line exceeded max_request_body_bytes",
                ));
                let _ = write_response_line(&mut writer, &err_resp, max_response_bytes).await;
                break;
            }
            Ok(BoundedLine::TimedOut) => {
                let err_resp = graphql_error_response(GapError::new(
                    ErrorCode::DeadlineExceeded,
                    "timed out waiting for complete local IPC NDJSON request line",
                ));
                let _ = write_response_line(&mut writer, &err_resp, max_response_bytes).await;
                break;
            }
            Ok(BoundedLine::Line(bytes)) => bytes,
            Err(err) => return Err(err),
        };

        if bytes.iter().all(u8::is_ascii_whitespace) {
            continue;
        }

        let response =
            execute_ndjson_request(&bytes, &state, &engine, &options, verified_peer_uid).await;
        write_response_line(&mut writer, &response, max_response_bytes).await?;
    }

    let _ = writer.shutdown().await;
    Ok(())
}

/// Binds `socket_path` securely (`0700` dir, `0600` socket, symlink refusal, stale cleanup) and
/// serves NDJSON GraphQL-over-UDS requests until `shutdown` cancels (`OPS-051`, `OPS-055`, `FED-020`).
///
/// # Errors
/// Returns an `io::Error` if binding fails or the accept loop encounters an unrecoverable error.
#[cfg(unix)]
pub async fn serve_unix(
    socket_path: &Path,
    state: Arc<AppState>,
    options: LocalIpcServeOptions,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let listener = bind_secure_uds(socket_path)?;
    let owner_uid = socket_owner_uid(socket_path)?;
    let res = serve_unix_listener(listener, owner_uid, state, options, shutdown).await;
    let _ = std::fs::remove_file(socket_path);
    res
}

/// Serves NDJSON GraphQL-over-UDS requests on an existing [`UnixListener`] with kernel
/// `peer_cred()` enforcement, bounded concurrency `Semaphore`, and graceful shutdown drain.
///
/// # Errors
/// Returns an `io::Error` only on fatal runtime failures.
#[cfg(unix)]
pub async fn serve_unix_listener(
    listener: UnixListener,
    owner_uid: u32,
    state: Arc<AppState>,
    options: LocalIpcServeOptions,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let max_connections = options.max_connections.max(1);
    let semaphore = Arc::new(Semaphore::new(max_connections));
    let mut tasks = JoinSet::new();
    let conn_root_shutdown = CancellationToken::new();

    loop {
        while let Some(res) = tasks.try_join_next() {
            if let Err(err) = res {
                tracing::warn!(error = %err, "local_ipc UDS task aborted");
            }
        }

        let permit = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            acquired = Arc::clone(&semaphore).acquire_owned() => {
                match acquired {
                    Ok(p) => p,
                    Err(_) => break,
                }
            }
        };

        let accepted = tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                drop(permit);
                break;
            }
            res = listener.accept() => res,
        };

        let (stream, _) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                drop(permit);
                tracing::warn!(error = %err, "local_ipc UDS accept error");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };

        let task_state = Arc::clone(&state);
        let task_options = options.clone();
        let task_shutdown = conn_root_shutdown.child_token();

        tasks.spawn(async move {
            let _permit = permit;
            let peer = match authenticate_uds_peer(&stream, owner_uid, &task_options.auth) {
                Ok(p) => p,
                Err(unauth_err) => {
                    let (_, mut write_half) = stream.into_split();
                    let err_resp = graphql_error_response(GapError::new(
                        ErrorCode::Unauthenticated,
                        unauth_err.message().to_owned(),
                    ));
                    let _ = write_response_line(&mut write_half, &err_resp, 64 * 1024).await;
                    let _ = write_half.shutdown().await;
                    return;
                }
            };

            let (read_half, write_half) = stream.into_split();
            let _ = serve_ndjson_stream(
                read_half,
                write_half,
                task_state,
                task_options,
                Some(peer.uid),
                task_shutdown,
            )
            .await;
        });
    }

    drop(listener);
    let drain = async {
        while let Some(res) = tasks.join_next().await {
            if let Err(err) = res {
                tracing::warn!(error = %err, "local_ipc UDS task aborted during drain");
            }
        }
    };
    tokio::select! {
        () = drain => {}
        () = tokio::time::sleep(options.shutdown_grace) => {
            tracing::warn!(grace = ?options.shutdown_grace, "local_ipc shutdown grace elapsed");
            conn_root_shutdown.cancel();
        }
    }
    Ok(())
}

type BoxedRead = Pin<Box<dyn AsyncRead + Send>>;
type BoxedWrite = Pin<Box<dyn AsyncWrite + Send>>;

/// Sequential NDJSON client for local IPC (`unix://` or any async read/write stream pair).
pub struct LocalIpcClient {
    reader: BufReader<BoxedRead>,
    writer: BoxedWrite,
    max_response_bytes: usize,
    line_timeout: Duration,
    next_stream_id: AtomicU64,
}

impl std::fmt::Debug for LocalIpcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalIpcClient")
            .field("max_response_bytes", &self.max_response_bytes)
            .field("line_timeout", &self.line_timeout)
            .finish_non_exhaustive()
    }
}

impl LocalIpcClient {
    /// Connects to a local IPC Unix domain socket at `socket_path`, refusing symlinks.
    ///
    /// # Errors
    /// Returns an `io::Error` if path validation fails or connecting to the socket fails.
    #[cfg(unix)]
    pub async fn connect_unix(socket_path: &Path) -> io::Result<Self> {
        validate_existing_uds_path(socket_path)?;
        let stream = UnixStream::connect(socket_path).await?;
        let (read_half, write_half) = stream.into_split();
        Ok(Self::from_io(read_half, write_half))
    }

    /// Wraps an arbitrary async stream pair for local IPC NDJSON GraphQL communication.
    #[must_use]
    pub fn from_io<R, W>(reader: R, writer: W) -> Self
    where
        R: AsyncRead + Send + 'static,
        W: AsyncWrite + Send + 'static,
    {
        Self {
            reader: BufReader::new(Box::pin(reader)),
            writer: Box::pin(writer),
            max_response_bytes: MAX_BOUNDED_LINE_CEILING,
            line_timeout: DEFAULT_LOCAL_IPC_SHUTDOWN_GRACE,
            next_stream_id: AtomicU64::new(1),
        }
    }

    /// Executes a standard [`GraphqlRequest`] over the local IPC NDJSON stream.
    ///
    /// # Errors
    /// Returns an `io::Error` if encoding, transport I/O, or response decoding fails.
    pub async fn execute(&mut self, request: &GraphqlRequest) -> io::Result<GraphqlResponse> {
        let line = serde_json::to_string(request).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("failed encoding GraphQL request: {err}"),
            )
        })?;
        self.execute_raw_json(&line).await
    }

    /// Sends a raw JSON line (without embedded newlines) and reads the JSON [`GraphqlResponse`].
    ///
    /// Even if writing encounters a broken pipe because the server closed early after writing an
    /// error frame (e.g., `GAP_UNAUTHENTICATED` on `peer_cred` mismatch), this still drains any
    /// available response line first so callers receive the structured GraphQL error.
    ///
    /// # Errors
    /// Returns an `io::Error` if the line contains a newline, the stream hits EOF without a
    /// response, or the response is invalid/oversized JSON.
    pub async fn execute_raw_json(&mut self, json_line: &str) -> io::Result<GraphqlResponse> {
        if json_line.contains(['\n', '\r']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "local IPC NDJSON frame must be single-line",
            ));
        }

        let mut payload = String::with_capacity(json_line.len() + 1);
        payload.push_str(json_line);
        payload.push('\n');

        let write_err = match self.writer.write_all(payload.as_bytes()).await {
            Ok(()) => self.writer.flush().await.err(),
            Err(err) => Some(err),
        };

        match read_bounded_line(&mut self.reader, self.max_response_bytes, self.line_timeout).await
        {
            Ok(BoundedLine::Line(bytes)) => serde_json::from_slice(&bytes).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid local IPC GraphqlResponse JSON: {err}"),
                )
            }),
            Ok(BoundedLine::Oversized) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "local IPC response line exceeded max_response_bytes",
            )),
            Ok(BoundedLine::TimedOut) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for local IPC response line",
            )),
            Ok(BoundedLine::Eof) => Err(write_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "local IPC server closed connection before sending response",
                )
            })),
            Err(read_err) => Err(write_err.unwrap_or(read_err)),
        }
    }

    /// Executes a single [`GraphqlRequest`] using `GAPB` v1 binary Protobuf framing (`OPS-058`).
    ///
    /// # Errors
    /// Returns an `io::Error` if encoding, transport I/O, or response decoding fails.
    pub async fn execute_binary(
        &mut self,
        request: &GraphqlRequest,
    ) -> io::Result<GraphqlResponse> {
        self.execute_binary_with_headers(request, Vec::new(), None)
            .await
    }

    /// Executes a single [`GraphqlRequest`] over `GAPB` v1 binary Protobuf framing with explicit
    /// request headers and idempotency key (`OPS-058`).
    ///
    /// # Errors
    /// Returns an `io::Error` if encoding, transport I/O, or response decoding fails.
    pub async fn execute_binary_with_headers(
        &mut self,
        request: &GraphqlRequest,
        headers: Vec<GapWireHeader>,
        idempotency_key: Option<&str>,
    ) -> io::Result<GraphqlResponse> {
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let wire_req = build_gap_wire_request(stream_id, request, headers, idempotency_key)?;
        let frame = GapWireFrame {
            payload: Some(gap_wire_frame::Payload::Request(wire_req)),
        };
        let encoded = encode_frame(&frame, self.max_response_bytes.max(DEFAULT_MAX_FRAME_BYTES))
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;

        let write_err = match self.writer.write_all(&encoded).await {
            Ok(()) => self.writer.flush().await.err(),
            Err(err) => Some(err),
        };

        let resp_frame = self.read_wire_frame(write_err).await?;
        match resp_frame.payload {
            Some(gap_wire_frame::Payload::Response(r)) if r.stream_id == stream_id => {
                decode_wire_graphql_response(&r.body_json)
            }
            Some(gap_wire_frame::Payload::Error(err)) => Ok(graphql_error_response(GapError::new(
                ErrorCode::ValidationError,
                err.message,
            ))),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected GAPB response frame: {other:?}"),
            )),
        }
    }

    /// Sends multiple independent [`GraphqlRequest`]s pipelined concurrently over this single
    /// persistent connection and correlates responses by `stream_id` (`OPS-058`).
    ///
    /// # Errors
    /// Returns an `io::Error` on I/O, protocol framing, or JSON decoding errors.
    pub async fn execute_binary_pipelined(
        &mut self,
        requests: Vec<(GraphqlRequest, Vec<GapWireHeader>)>,
    ) -> io::Result<Vec<GraphqlResponse>> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let max_cap = self.max_response_bytes.max(DEFAULT_MAX_FRAME_BYTES);
        let mut expected_ids = Vec::with_capacity(requests.len());
        let mut send_buf = BytesMut::new();

        for (req, headers) in &requests {
            let sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
            expected_ids.push(sid);
            let wire_req = build_gap_wire_request(sid, req, headers.clone(), None)?;
            let frame = GapWireFrame {
                payload: Some(gap_wire_frame::Payload::Request(wire_req)),
            };
            let encoded = encode_frame(&frame, max_cap)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
            send_buf.put_slice(&encoded);
        }

        self.writer.write_all(&send_buf).await?;
        self.writer.flush().await?;

        let mut by_id: HashMap<u64, GraphqlResponse> = HashMap::with_capacity(expected_ids.len());
        while by_id.len() < expected_ids.len() {
            let frame = self.read_wire_frame(None).await?;
            match frame.payload {
                Some(gap_wire_frame::Payload::Response(r)) => {
                    let parsed = decode_wire_graphql_response(&r.body_json)?;
                    by_id.insert(r.stream_id, parsed);
                }
                Some(gap_wire_frame::Payload::Error(err)) if err.stream_id != 0 => {
                    by_id.insert(
                        err.stream_id,
                        graphql_error_response(GapError::new(
                            ErrorCode::ValidationError,
                            err.message,
                        )),
                    );
                }
                Some(gap_wire_frame::Payload::Error(err)) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, err.message));
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected pipelined GAPB frame: {other:?}"),
                    ));
                }
            }
        }

        expected_ids
            .into_iter()
            .map(|id| {
                by_id.remove(&id).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("missing pipelined GAPB response for stream_id {id}"),
                    )
                })
            })
            .collect()
    }

    /// Executes a bounded [`GapWireBatchRequest`] carrying per-item authz headers over one binary
    /// frame (`FED-029`).
    ///
    /// # Errors
    /// Returns an `io::Error` if encoding, transport I/O, or batch correlation fails.
    pub async fn execute_binary_batch(
        &mut self,
        requests: Vec<(GraphqlRequest, Vec<GapWireHeader>)>,
    ) -> io::Result<Vec<GraphqlResponse>> {
        let batch_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let max_cap = self.max_response_bytes.max(DEFAULT_MAX_FRAME_BYTES);
        let mut wire_reqs = Vec::with_capacity(requests.len());
        for (idx, (req, headers)) in requests.into_iter().enumerate() {
            let item_id = u64::try_from(idx + 1).unwrap_or(1);
            wire_reqs.push(build_gap_wire_request(item_id, &req, headers, None)?);
        }
        let frame = GapWireFrame {
            payload: Some(gap_wire_frame::Payload::BatchRequest(GapWireBatchRequest {
                batch_id,
                requests: wire_reqs,
            })),
        };
        let encoded = encode_frame(&frame, max_cap)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        let write_err = match self.writer.write_all(&encoded).await {
            Ok(()) => self.writer.flush().await.err(),
            Err(err) => Some(err),
        };
        let resp_frame = self.read_wire_frame(write_err).await?;
        match resp_frame.payload {
            Some(gap_wire_frame::Payload::BatchResponse(batch)) if batch.batch_id == batch_id => {
                batch
                    .responses
                    .iter()
                    .map(|r| decode_wire_graphql_response(&r.body_json))
                    .collect()
            }
            Some(gap_wire_frame::Payload::Error(err)) => {
                Err(io::Error::new(io::ErrorKind::InvalidData, err.message))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected GAPB batch response: {other:?}"),
            )),
        }
    }

    async fn read_wire_frame(&mut self, write_err: Option<io::Error>) -> io::Result<GapWireFrame> {
        let cap = self.max_response_bytes.max(DEFAULT_MAX_FRAME_BYTES);
        let mut hdr = [0_u8; GAPB_HEADER_LEN];
        match tokio::time::timeout(self.line_timeout, self.reader.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(write_err.unwrap_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "local IPC server closed connection before sending GAPB header",
                    )
                }));
            }
            Ok(Err(e)) => return Err(write_err.unwrap_or(e)),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for GAPB response header",
                ));
            }
        }
        let parsed_hdr = parse_frame_header(&hdr, cap)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        let mut full = Vec::with_capacity(GAPB_HEADER_LEN + parsed_hdr.payload_len);
        full.extend_from_slice(&hdr);
        full.resize(GAPB_HEADER_LEN + parsed_hdr.payload_len, 0);
        match tokio::time::timeout(
            self.line_timeout,
            self.reader.read_exact(&mut full[GAPB_HEADER_LEN..]),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for GAPB response payload",
                ));
            }
        }
        let (frame, _) = decode_frame(&full, cap)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        Ok(frame)
    }
}

fn build_gap_wire_request(
    stream_id: u64,
    request: &GraphqlRequest,
    headers: Vec<GapWireHeader>,
    idempotency_key: Option<&str>,
) -> io::Result<GapWireRequest> {
    let variables_json = if request.variables.is_empty() {
        Bytes::new()
    } else {
        Bytes::from(serde_json::to_vec(&request.variables).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("variables JSON: {err}"),
            )
        })?)
    };
    let extensions_json = if request.extensions.is_empty() {
        Bytes::new()
    } else {
        Bytes::from(serde_json::to_vec(&request.extensions).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("extensions JSON: {err}"),
            )
        })?)
    };
    Ok(GapWireRequest {
        stream_id,
        query: request.query.clone().unwrap_or_default(),
        operation_name: request.operation_name.clone().unwrap_or_default(),
        variables_json,
        extensions_json,
        idempotency_key: idempotency_key.unwrap_or_default().to_owned(),
        headers,
        media_type: CONTENT_TYPE_GRAPHQL_RESPONSE_JSON.to_owned(),
    })
}

fn decode_wire_graphql_response(bytes: &[u8]) -> io::Result<GraphqlResponse> {
    serde_json::from_slice(bytes).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid GAPB GraphqlResponse JSON: {err}"),
        )
    })
}
