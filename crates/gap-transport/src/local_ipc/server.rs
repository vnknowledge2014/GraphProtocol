use std::collections::BTreeSet;
use std::io;
#[cfg(unix)]
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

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
use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use serde_json::{Map, Value};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::app::AppState;
use crate::engine::TransportEngine;
use crate::gateway::{
    AdmissionOutcome, authenticate_headers, check_json_depth, compute_request_deadline,
};
use crate::operation::{extract_gap_request_extensions, parse_post_json_body};
use crate::pipeline::PipelineError;

/// Default maximum concurrent local IPC client connections.
pub const DEFAULT_LOCAL_IPC_MAX_CONNECTIONS: usize = 64;

/// Default graceful drain timeout for local IPC shutdown (`RUN-090`).
pub const DEFAULT_LOCAL_IPC_SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

const MAX_BOUNDED_LINE_CEILING: usize = 16 * 1024 * 1024;
const MIN_BOUNDED_LINE_BYTES: usize = 1024;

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

    let principal = match resolve_local_principal(&headers, state, options, verified_peer_uid) {
        Ok(p) => p,
        Err(err) => return graphql_error_response(err),
    };

    let admit_guard = match state.admission.admit(&principal, &headers) {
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

    let idempotency_key = match gap_ext.idempotency_key.as_deref() {
        Some(raw) => match IdempotencyKey::new(raw) {
            Ok(k) => Some(k),
            Err(_) => {
                admit_guard.set_outcome(AdmissionOutcome::Ignore);
                return graphql_error_response(GapError::new(
                    ErrorCode::ValidationError,
                    "extensions.gap.idempotencyKey must be 1..=128 [A-Za-z0-9._:-] chars",
                ));
            }
        },
        None => None,
    };

    let deadline = compute_request_deadline(
        tokio::time::Instant::from_std(state.clock.now_instant()),
        gap_ext.client_deadline_ms,
        state.config.default_deadline,
        state.config.max_deadline,
    )
    .into_std();

    let snapshot = state.snapshot.pin();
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
}
