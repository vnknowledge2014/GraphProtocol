//! Transport abstraction (`PeerTransport`), `GrpcPeerTransport` (`GrpcClient`), and `EgressGuard`-pinned `HttpPeerTransport` (`FED-002`, `FED-007`, `FED-008`, `SEC-075`, `INV-12`).

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, NgcResult};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::grpc::GrpcClient;
use gap_ngc_sdk::json::{ProtoMessage, from_json_slice, from_json_value, to_json_vec};
use gap_proto::ngc::v1::{
    CancelTaskRequest, DescribeRequest, DescribeResponse, Event, ExplainResponse, GetTaskRequest,
    HealthRequest, HealthResponse, MutateRequest, MutateResponse, NgcError, QueryRequest,
    QueryResponse, SketchRequest, SketchResponse, StartTaskRequest, SubscribeRequest, TaskStatus,
    WatchTaskRequest,
};
use gap_sec::egress::{DnsResolver, EgressGuard, PinnedEndpoint, Scheme, StdDnsResolver};
use gap_sec::vault::Redactor;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until};

use crate::config::PeerConnectorConfig;
use crate::error::{
    MAX_PROTO_STRUCT_DEPTH, map_http_status_error, sanitize_json_value, sanitize_message,
    sanitize_ngc_error,
};
use crate::namespace::normalize_describe_payload;
use crate::security::{
    build_egress_policy, egress_allows_localhost, is_framing_or_hop_by_hop_header,
    is_safe_header_name, is_safe_header_val, pin_url_strict,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Transport abstraction decoupling [`crate::PeerConnector`] from gRPC (`GrpcClient`) and
/// `EgressGuard`-pinned HTTP/1.1 + NDJSON (`FED-002`).
pub trait PeerTransport: Send + Sync + 'static {
    /// Invokes `Describe` on the peer.
    fn describe(
        &self,
        request: DescribeRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<DescribeResponse>> + Send;

    /// Invokes `Health` on the peer.
    fn health(
        &self,
        request: HealthRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<HealthResponse>> + Send;

    /// Invokes `Query` on the peer, returning a stream of [`QueryResponse`] items.
    fn query(
        &self,
        request: QueryRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<BoxStream<QueryResponse>>> + Send;

    /// Invokes `Mutate` on the peer.
    fn mutate(
        &self,
        request: MutateRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<MutateResponse>> + Send;

    /// Invokes `Sketch` on the peer.
    fn sketch(
        &self,
        request: SketchRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<SketchResponse>> + Send;

    /// Invokes `Explain` on the peer.
    fn explain(
        &self,
        request: QueryRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<ExplainResponse>> + Send;

    /// Invokes `Subscribe` on the peer.
    fn subscribe(
        &self,
        request: SubscribeRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<BoxStream<Event>>> + Send;

    /// Invokes `StartTask` on the peer.
    fn start_task(
        &self,
        request: StartTaskRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<TaskStatus>> + Send;

    /// Invokes `GetTask` on the peer.
    fn get_task(
        &self,
        request: GetTaskRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<TaskStatus>> + Send;

    /// Invokes `CancelTask` on the peer.
    fn cancel_task(
        &self,
        request: CancelTaskRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<TaskStatus>> + Send;

    /// Invokes `WatchTask` on the peer.
    fn watch_task(
        &self,
        request: WatchTaskRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<BoxStream<TaskStatus>>> + Send;

    /// Returns `true` only when this transport already normalized a flat `id -> name` `Describe`
    /// payload locally (so `gap.peer.remote_operation` was constructed locally rather than trusted
    /// from an upstream peer).
    fn preserves_normalized_remote_op(&self) -> bool {
        false
    }
}

/// gRPC peer transport wrapping [`GrpcClient`] (`FED-002`, `NGC-001`).
///
/// Passes sanitized outbound metadata (never caller bearer tokens) on `describe_with_metadata`,
/// `query_with_metadata`, `mutate_with_metadata`, and `subscribe_with_metadata`.
#[derive(Clone)]
pub struct GrpcPeerTransport {
    client: GrpcClient,
    redactor: Arc<Redactor>,
    endpoint_hint: Option<String>,
}

impl std::fmt::Debug for GrpcPeerTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcPeerTransport").finish_non_exhaustive()
    }
}

impl GrpcPeerTransport {
    /// Wraps an existing [`GrpcClient`] (constructed via mTLS channel in `gap-server` or `in_memory_grpc` in tests).
    #[must_use]
    pub fn new(client: GrpcClient) -> Self {
        Self {
            client,
            redactor: Arc::new(Redactor::new()),
            endpoint_hint: None,
        }
    }

    /// Attaches a custom [`Redactor`] and endpoint hint for error scrubbing (`INV-15`).
    #[must_use]
    pub fn with_redactor(mut self, redactor: Arc<Redactor>, endpoint_hint: Option<String>) -> Self {
        self.redactor = redactor;
        self.endpoint_hint = endpoint_hint;
        self
    }
}

async fn run_grpc_scoped<T, F>(
    scope: &CallScope,
    redactor: &Redactor,
    hint: Option<&str>,
    fut: F,
) -> NgcResult<T>
where
    F: Future<Output = NgcResult<T>>,
{
    if scope.cancel.is_cancelled() {
        return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
    }
    if Instant::now() >= scope.deadline {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            "call deadline exceeded",
        ));
    }
    tokio::select! {
        biased;
        () = scope.cancel.cancelled() => Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled")),
        () = sleep_until(scope.deadline) => Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded")),
        res = fut => res.map_err(|e| sanitize_ngc_error(e, redactor, hint)),
    }
}

fn wrap_scoped_stream<T: Send + 'static>(
    inner: BoxStream<T>,
    scope: CallScope,
    redactor: Arc<Redactor>,
    hint: Option<String>,
) -> BoxStream<T> {
    struct State<T> {
        inner: BoxStream<T>,
        scope: CallScope,
        redactor: Arc<Redactor>,
        hint: Option<String>,
        done: bool,
    }
    let init = State {
        inner,
        scope,
        redactor,
        hint,
        done: false,
    };
    Box::pin(stream::unfold(init, |mut st| async move {
        if st.done {
            return None;
        }
        if st.scope.cancel.is_cancelled() {
            st.done = true;
            return Some((
                Err(NgcErrorInfo::new(
                    NgcErrorCode::Cancelled,
                    "stream cancelled",
                )),
                st,
            ));
        }
        if Instant::now() >= st.scope.deadline {
            st.done = true;
            return Some((
                Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "stream deadline exceeded",
                )),
                st,
            ));
        }
        let next = tokio::select! {
            biased;
            () = st.scope.cancel.cancelled() => {
                st.done = true;
                return Some((Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "stream cancelled")), st));
            }
            () = sleep_until(st.scope.deadline) => {
                st.done = true;
                return Some((Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "stream deadline exceeded")), st));
            }
            item = st.inner.next() => item,
        };
        match next {
            None => None,
            Some(Ok(val)) => Some((Ok(val), st)),
            Some(Err(err)) => {
                st.done = true;
                let clean = sanitize_ngc_error(err, &st.redactor, st.hint.as_deref());
                Some((Err(clean), st))
            }
        }
    }))
}

impl PeerTransport for GrpcPeerTransport {
    async fn describe(
        &self,
        request: DescribeRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<DescribeResponse> {
        run_grpc_scoped(
            scope,
            &self.redactor,
            self.endpoint_hint.as_deref(),
            self.client.describe_with_metadata(request, &metadata),
        )
        .await
    }

    async fn health(
        &self,
        request: HealthRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<HealthResponse> {
        run_grpc_scoped(
            scope,
            &self.redactor,
            self.endpoint_hint.as_deref(),
            self.client.health_with_metadata(request, &metadata),
        )
        .await
    }

    async fn query(
        &self,
        request: QueryRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        let (stream, resp_meta) = run_grpc_scoped(
            scope,
            &self.redactor,
            self.endpoint_hint.as_deref(),
            self.client
                .query_with_metadata_and_response_metadata(request, &metadata),
        )
        .await?;
        if let Some(raw) = resp_meta.get(gap_ngc_sdk::peer::HDR_PEER_RECEIPT) {
            gap_ngc_sdk::peer::record_collected_peer_receipt_json(raw);
        }
        Ok(wrap_scoped_stream(
            stream,
            scope.clone(),
            Arc::clone(&self.redactor),
            self.endpoint_hint.clone(),
        ))
    }

    async fn mutate(
        &self,
        request: MutateRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<MutateResponse> {
        let (resp, resp_meta) = run_grpc_scoped(
            scope,
            &self.redactor,
            self.endpoint_hint.as_deref(),
            self.client
                .mutate_with_metadata_and_response_metadata(request, &metadata),
        )
        .await?;
        if let Some(raw) = resp_meta.get(gap_ngc_sdk::peer::HDR_PEER_RECEIPT) {
            gap_ngc_sdk::peer::record_collected_peer_receipt_json(raw);
        }
        Ok(resp)
    }

    async fn sketch(
        &self,
        request: SketchRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<SketchResponse> {
        run_grpc_scoped(
            scope,
            &self.redactor,
            self.endpoint_hint.as_deref(),
            self.client.sketch_with_metadata(request, &metadata),
        )
        .await
    }

    async fn explain(
        &self,
        request: QueryRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<ExplainResponse> {
        run_grpc_scoped(
            scope,
            &self.redactor,
            self.endpoint_hint.as_deref(),
            self.client.explain_with_metadata(request, &metadata),
        )
        .await
    }

    async fn subscribe(
        &self,
        request: SubscribeRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<BoxStream<Event>> {
        let stream = run_grpc_scoped(
            scope,
            &self.redactor,
            self.endpoint_hint.as_deref(),
            self.client.subscribe_with_metadata(request, &metadata),
        )
        .await?;
        Ok(wrap_scoped_stream(
            stream,
            scope.clone(),
            Arc::clone(&self.redactor),
            self.endpoint_hint.clone(),
        ))
    }

    async fn start_task(
        &self,
        request: StartTaskRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<TaskStatus> {
        run_grpc_scoped(
            scope,
            &self.redactor,
            self.endpoint_hint.as_deref(),
            self.client.start_task_with_metadata(request, &metadata),
        )
        .await
    }

    async fn get_task(
        &self,
        request: GetTaskRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<TaskStatus> {
        run_grpc_scoped(
            scope,
            &self.redactor,
            self.endpoint_hint.as_deref(),
            self.client.get_task_with_metadata(request, &metadata),
        )
        .await
    }

    async fn cancel_task(
        &self,
        request: CancelTaskRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<TaskStatus> {
        run_grpc_scoped(
            scope,
            &self.redactor,
            self.endpoint_hint.as_deref(),
            self.client.cancel_task_with_metadata(request, &metadata),
        )
        .await
    }

    async fn watch_task(
        &self,
        request: WatchTaskRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<BoxStream<TaskStatus>> {
        let stream = run_grpc_scoped(
            scope,
            &self.redactor,
            self.endpoint_hint.as_deref(),
            self.client.watch_task_with_metadata(request, &metadata),
        )
        .await?;
        Ok(wrap_scoped_stream(
            stream,
            scope.clone(),
            Arc::clone(&self.redactor),
            self.endpoint_hint.clone(),
        ))
    }
}

/// Async bidirectional stream for [`HttpPeerTransport`] (plain TCP or TLS-wrapped) (`FED-002`, `FED-008`).
pub trait AsyncPeerStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncPeerStream for T {}

/// Boxed async bidirectional stream used by [`HttpPeerTransport`].
pub type BoxedPeerStream = Box<dyn AsyncPeerStream>;

/// Optional TLS/mTLS stream connector for `https://` endpoints in [`HttpPeerTransport`]
/// (`FED-002`, `FED-008`, `SEC-075`).
///
/// Allows higher layers (`gap-server` / `gap-transport`) to inject `rustls` TLS/mTLS dialing
/// over an [`EgressGuard`]-pinned [`PinnedEndpoint`].
pub trait PinnedTlsConnector: Send + Sync {
    /// Dials `pinned` over TLS/mTLS within `timeout`, returning an authenticated stream.
    fn connect_tls<'a>(
        &'a self,
        pinned: &'a PinnedEndpoint,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = NgcResult<BoxedPeerStream>> + Send + 'a>>;
}

/// `EgressGuard`-pinned HTTP/1.1 + canonical Protobuf-JSON/NDJSON peer transport (`FED-002`, `SEC-075`, `NGC-002`).
///
/// Fails closed on raw `https://` endpoints unless a [`PinnedTlsConnector`] is attached via
/// [`HttpPeerTransport::with_tls_connector`] (or callers use [`GrpcPeerTransport`]).
pub struct HttpPeerTransport<R: DnsResolver = StdDnsResolver> {
    base_url: String,
    peer_alias: String,
    peer_branch: String,
    fallback_node_id: String,
    guard: EgressGuard<R>,
    redactor: Arc<Redactor>,
    request_timeout: Duration,
    max_upstream_body_bytes: usize,
    require_loopback_for_localhost: bool,
    tls_connector: Option<Arc<dyn PinnedTlsConnector>>,
}

impl HttpPeerTransport<StdDnsResolver> {
    /// Builds an [`HttpPeerTransport`] from [`PeerConnectorConfig`] using [`StdDnsResolver`].
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if `egress_allow` fails egress policy validation.
    pub fn from_config(cfg: &PeerConnectorConfig) -> NgcResult<Self> {
        Self::from_config_with_redactor(cfg, Arc::new(Redactor::new()))
    }

    /// Builds an [`HttpPeerTransport`] from [`PeerConnectorConfig`] sharing `redactor`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if `egress_allow` fails egress policy validation.
    pub fn from_config_with_redactor(
        cfg: &PeerConnectorConfig,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        Self::with_resolver(cfg, StdDnsResolver, redactor)
    }
}

impl<R: DnsResolver + 'static> HttpPeerTransport<R> {
    /// Builds an [`HttpPeerTransport`] with a custom [`DnsResolver`] (e.g. `SequenceResolver`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if `egress_allow` fails egress policy validation.
    pub fn with_resolver(
        cfg: &PeerConnectorConfig,
        resolver: R,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        let policy = build_egress_policy(&cfg.endpoint, cfg.allow_insecure, &cfg.egress_allow)?;
        let require_loopback_for_localhost = !egress_allows_localhost(&cfg.egress_allow);
        let base_url = cfg.endpoint.trim_end_matches('/').to_owned();
        let peer_branch = cfg
            .peer_branch_prefix
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let fallback_node_id = cfg
            .remote_node_id
            .clone()
            .unwrap_or_else(|| cfg.connector_id.clone());
        Ok(Self {
            base_url,
            peer_alias: cfg.connector_id.clone(),
            peer_branch,
            fallback_node_id,
            guard: EgressGuard::with_resolver(policy, resolver),
            redactor,
            request_timeout: cfg.request_timeout,
            max_upstream_body_bytes: cfg.max_upstream_body_bytes,
            require_loopback_for_localhost,
            tls_connector: None,
        })
    }

    /// Attaches a [`PinnedTlsConnector`] enabling `https://` TLS/mTLS peer calls (`FED-002`, `FED-008`, `SEC-075`).
    #[must_use]
    pub fn with_tls_connector(mut self, connector: Arc<dyn PinnedTlsConnector>) -> Self {
        self.tls_connector = Some(connector);
        self
    }

    fn rpc_url(&self, rpc_name: &str) -> String {
        format!("{}/gap/ngc/v1/{rpc_name}", self.base_url)
    }

    async fn open_pinned_rpc(
        &self,
        rpc_name: &str,
        metadata: &BTreeMap<String, String>,
        body_bytes: &[u8],
        accept: &str,
        scope: &CallScope,
    ) -> NgcResult<(BoxedPeerStream, Instant)> {
        let url = self.rpc_url(rpc_name);
        let pinned = pin_url_strict(
            &self.guard,
            &url,
            self.require_loopback_for_localhost,
            &self.redactor,
            Some(&self.base_url),
        )?;

        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        let deadline = scope.deadline.min(Instant::now() + self.request_timeout);
        if Instant::now() >= deadline {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            ));
        }

        let mut req_head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: {accept}\r\nContent-Length: {}\r\n",
            pinned.path_and_query,
            pinned.host_header,
            body_bytes.len()
        );
        for (k, v) in metadata {
            if !is_framing_or_hop_by_hop_header(k)
                && is_safe_header_name(k)
                && is_safe_header_val(v)
            {
                req_head.push_str(k);
                req_head.push_str(": ");
                req_head.push_str(v);
                req_head.push_str("\r\n");
            }
        }
        req_head.push_str("\r\n");

        let mut stream: BoxedPeerStream = if pinned.scheme == Scheme::Https {
            let Some(ref connector) = self.tls_connector else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::FailedPrecondition,
                    "https:// peer endpoint requires TLS-configured GrpcClient or custom PeerTransport (tokio-rustls not enabled)",
                ));
            };
            let rem = deadline.saturating_duration_since(Instant::now());
            tokio::select! {
                biased;
                () = scope.cancel.cancelled() => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
                }
                () = sleep_until(deadline) => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "peer TLS connection timed out"));
                }
                res = connector.connect_tls(&pinned, rem) => {
                    res.map_err(|e| sanitize_ngc_error(e, &self.redactor, Some(&self.base_url)))?
                }
            }
        } else {
            let tcp = connect_pinned_addrs(
                &pinned.pinned_addrs,
                scope,
                deadline,
                &self.redactor,
                &self.base_url,
            )
            .await?;
            Box::new(tcp)
        };

        write_all_scoped(
            &mut *stream,
            req_head.as_bytes(),
            scope,
            deadline,
            &self.redactor,
            &self.base_url,
        )
        .await?;
        if !body_bytes.is_empty() {
            write_all_scoped(
                &mut *stream,
                body_bytes,
                scope,
                deadline,
                &self.redactor,
                &self.base_url,
            )
            .await?;
        }
        flush_scoped(
            &mut *stream,
            scope,
            deadline,
            &self.redactor,
            &self.base_url,
        )
        .await?;
        Ok((stream, deadline))
    }

    async fn post_unary_bytes(
        &self,
        rpc_name: &str,
        body_bytes: &[u8],
        metadata: &BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<Vec<u8>> {
        let (_head, resp_body) = self
            .post_unary_bytes_with_head(rpc_name, body_bytes, metadata, scope)
            .await?;
        Ok(resp_body)
    }

    async fn post_unary_bytes_with_head(
        &self,
        rpc_name: &str,
        body_bytes: &[u8],
        metadata: &BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<(ParsedHttpHead, Vec<u8>)> {
        let (mut stream, deadline) = self
            .open_pinned_rpc(rpc_name, metadata, body_bytes, "application/json", scope)
            .await?;

        let (head, initial_body) = read_http_head_scoped(
            &mut *stream,
            scope,
            deadline,
            &self.redactor,
            &self.base_url,
        )
        .await?;

        if (300..400).contains(&head.status) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "outbound HTTP redirect denied by peer egress policy (SEC-075)",
            ));
        }

        let resp_body = read_http_body_capped(
            &mut *stream,
            &head,
            initial_body,
            self.max_upstream_body_bytes,
            scope,
            deadline,
            &self.redactor,
            &self.base_url,
        )
        .await?;

        if !(200..300).contains(&head.status) {
            let text = String::from_utf8_lossy(&resp_body);
            return Err(map_http_status_error(
                head.status,
                &text,
                &self.redactor,
                Some(&self.base_url),
                head.retry_after_ms,
            ));
        }
        Ok((head, resp_body))
    }

    async fn post_proto_unary<Req: ProtoMessage, Resp: ProtoMessage>(
        &self,
        rpc_name: &str,
        req: &Req,
        metadata: &BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<Resp> {
        let req_bytes = to_json_vec(req)?;
        let resp_bytes = self
            .post_unary_bytes(rpc_name, &req_bytes, metadata, scope)
            .await?;
        from_json_slice::<Resp>(&resp_bytes)
            .map_err(|e| sanitize_ngc_error(e, &self.redactor, Some(&self.base_url)))
    }
}

impl<R: DnsResolver + 'static> PeerTransport for HttpPeerTransport<R> {
    async fn describe(
        &self,
        request: DescribeRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<DescribeResponse> {
        let req_bytes = to_json_vec(&request)?;
        let resp_bytes = self
            .post_unary_bytes("Describe", &req_bytes, &metadata, scope)
            .await?;
        normalize_describe_payload(
            &resp_bytes,
            &self.peer_alias,
            &self.peer_branch,
            &self.fallback_node_id,
        )
        .map_err(|e| sanitize_ngc_error(e, &self.redactor, Some(&self.base_url)))
    }

    async fn health(
        &self,
        request: HealthRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<HealthResponse> {
        self.post_proto_unary("Health", &request, &metadata, scope)
            .await
    }

    async fn query(
        &self,
        request: QueryRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        let req_bytes = to_json_vec(&request)?;
        let (mut stream, deadline) = self
            .open_pinned_rpc(
                "Query",
                &metadata,
                &req_bytes,
                "application/x-ndjson, application/json",
                scope,
            )
            .await?;

        let (head, initial_body) = read_http_head_scoped(
            &mut *stream,
            scope,
            deadline,
            &self.redactor,
            &self.base_url,
        )
        .await?;

        if (300..400).contains(&head.status) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "outbound HTTP redirect denied by peer egress policy (SEC-075)",
            ));
        }

        if !(200..300).contains(&head.status) {
            let err_body = read_http_body_capped(
                &mut *stream,
                &head,
                initial_body,
                self.max_upstream_body_bytes,
                scope,
                deadline,
                &self.redactor,
                &self.base_url,
            )
            .await?;
            let text = String::from_utf8_lossy(&err_body);
            return Err(map_http_status_error(
                head.status,
                &text,
                &self.redactor,
                Some(&self.base_url),
                head.retry_after_ms,
            ));
        }

        if let Some(ref raw) = head.peer_receipt_raw {
            gap_ngc_sdk::peer::record_collected_peer_receipt_json(raw);
        }

        let ndjson_stream = build_ndjson_query_stream(
            stream,
            head,
            initial_body,
            scope.clone(),
            deadline,
            Arc::clone(&self.redactor),
            self.base_url.clone(),
            self.max_upstream_body_bytes,
        );
        Ok(ndjson_stream)
    }

    async fn mutate(
        &self,
        request: MutateRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<MutateResponse> {
        let req_bytes = to_json_vec(&request)?;
        let (head, resp_bytes) = self
            .post_unary_bytes_with_head("Mutate", &req_bytes, &metadata, scope)
            .await?;
        if let Some(ref raw) = head.peer_receipt_raw {
            gap_ngc_sdk::peer::record_collected_peer_receipt_json(raw);
        } else if let Ok(val) = serde_json::from_slice::<Value>(&resp_bytes)
            && let Some(receipt_val) = val.get("peer_receipt").or_else(|| val.get("peerReceipt"))
        {
            gap_ngc_sdk::peer::record_collected_peer_receipt_json(&receipt_val.to_string());
        }
        from_json_slice::<MutateResponse>(&resp_bytes)
            .map_err(|e| sanitize_ngc_error(e, &self.redactor, Some(&self.base_url)))
    }

    async fn sketch(
        &self,
        request: SketchRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<SketchResponse> {
        self.post_proto_unary("Sketch", &request, &metadata, scope)
            .await
    }

    async fn explain(
        &self,
        request: QueryRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<ExplainResponse> {
        let req_bytes = to_json_vec(&request)?;
        let resp_bytes = self
            .post_unary_bytes("Explain", &req_bytes, &metadata, scope)
            .await?;
        let mut resp = from_json_slice::<ExplainResponse>(&resp_bytes)
            .map_err(|e| sanitize_ngc_error(e, &self.redactor, Some(&self.base_url)))?;
        if resp.native_query.is_empty()
            && resp.details.is_none()
            && let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&resp_bytes)
            && !obj.is_empty()
        {
            let sanitized = sanitize_json_value(
                Value::Object(obj),
                &self.redactor,
                Some(self.base_url.as_str()),
            );
            if !json_depth_within_limit(&sanitized, 0, MAX_PROTO_STRUCT_DEPTH) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "peer Explain response nesting exceeds maximum depth",
                ));
            }
            if let Value::Object(map) = sanitized {
                if let Some(nq) = map.get("native_query").and_then(Value::as_str) {
                    resp.native_query = nq.to_owned();
                }
                resp.details = Some(json_map_to_prost_struct(&map));
            }
        }
        Ok(resp)
    }

    async fn subscribe(
        &self,
        _request: SubscribeRequest,
        _metadata: BTreeMap<String, String>,
        _scope: &CallScope,
    ) -> NgcResult<BoxStream<Event>> {
        Err(NgcErrorInfo::new(
            NgcErrorCode::Unimplemented,
            "SSE Subscribe over HttpPeerTransport is not supported; use GrpcPeerTransport",
        ))
    }

    async fn start_task(
        &self,
        request: StartTaskRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<TaskStatus> {
        self.post_proto_unary("StartTask", &request, &metadata, scope)
            .await
    }

    async fn get_task(
        &self,
        request: GetTaskRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<TaskStatus> {
        self.post_proto_unary("GetTask", &request, &metadata, scope)
            .await
    }

    async fn cancel_task(
        &self,
        request: CancelTaskRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<TaskStatus> {
        self.post_proto_unary("CancelTask", &request, &metadata, scope)
            .await
    }

    async fn watch_task(
        &self,
        _request: WatchTaskRequest,
        _metadata: BTreeMap<String, String>,
        _scope: &CallScope,
    ) -> NgcResult<BoxStream<TaskStatus>> {
        Err(NgcErrorInfo::new(
            NgcErrorCode::Unimplemented,
            "SSE WatchTask over HttpPeerTransport is not supported; use GrpcPeerTransport",
        ))
    }

    fn preserves_normalized_remote_op(&self) -> bool {
        true
    }
}

fn json_depth_within_limit(val: &Value, depth: usize, max_depth: usize) -> bool {
    if depth > max_depth {
        return false;
    }
    match val {
        Value::Array(items) => items
            .iter()
            .all(|item| json_depth_within_limit(item, depth + 1, max_depth)),
        Value::Object(map) => map
            .values()
            .all(|v| json_depth_within_limit(v, depth + 1, max_depth)),
        _ => true,
    }
}

struct ParsedHttpHead {
    status: u16,
    content_length: Option<usize>,
    is_chunked: bool,
    retry_after_ms: Option<u32>,
    peer_receipt_raw: Option<String>,
}

async fn connect_pinned_addrs(
    addrs: &[std::net::SocketAddr],
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<TcpStream> {
    let mut last_err = String::new();
    for addr in addrs {
        tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            () = sleep_until(deadline) => {
                return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "peer connection timed out"));
            }
            res = TcpStream::connect(addr) => {
                match res {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last_err = e.to_string(),
                }
            }
        }
    }
    Err(NgcErrorInfo::new(
        NgcErrorCode::Unavailable,
        sanitize_message(
            &format!("peer connection failed: {last_err}"),
            redactor,
            Some(endpoint_hint),
        ),
    ))
}

async fn write_all_scoped<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    bytes: &[u8],
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<()> {
    let mut offset = 0_usize;
    while offset < bytes.len() {
        tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            () = sleep_until(deadline) => {
                return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "peer write timed out"));
            }
            res = stream.write(&bytes[offset..]) => {
                match res {
                    Ok(0) => {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "peer closed connection while writing request",
                        ));
                    }
                    Ok(n) => offset += n,
                    Err(err) => {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            sanitize_message(&format!("peer write error: {err}"), redactor, Some(endpoint_hint)),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

async fn flush_scoped<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<()> {
    tokio::select! {
        biased;
        () = scope.cancel.cancelled() => Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled")),
        () = sleep_until(deadline) => Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "peer flush timed out")),
        res = stream.flush() => res.map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                sanitize_message(&format!("peer flush error: {err}"), redactor, Some(endpoint_hint)),
            )
        }),
    }
}

async fn read_chunk_scoped<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    buf: &mut [u8],
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<usize> {
    tokio::select! {
        biased;
        () = scope.cancel.cancelled() => Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled")),
        () = sleep_until(deadline) => Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "peer response timed out")),
        res = stream.read(buf) => {
            res.map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    sanitize_message(&format!("peer read error: {err}"), redactor, Some(endpoint_hint)),
                )
            })
        }
    }
}

async fn read_http_head_scoped<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<(ParsedHttpHead, Vec<u8>)> {
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0_u8; 8192];
    let header_end;
    loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "peer HTTP response headers exceeded 64 KiB cap",
            ));
        }
        let n =
            read_chunk_scoped(stream, &mut tmp, scope, deadline, redactor, endpoint_hint).await?;
        if n == 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "peer closed connection before completing HTTP headers",
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
    }

    let head_str = std::str::from_utf8(&raw[..header_end]).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "peer HTTP headers are not valid UTF-8",
        )
    })?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| {
        NgcErrorInfo::new(NgcErrorCode::UpstreamError, "missing peer HTTP status line")
    })?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "malformed peer HTTP status line",
            )
        })?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut retry_after_ms: Option<u32> = None;
    let mut peer_receipt_raw: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            let tv = v.trim();
            if lk == "content-length" {
                content_length = Some(tv.parse::<usize>().map_err(|_| {
                    NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "invalid Content-Length header from peer",
                    )
                })?);
            } else if lk == "transfer-encoding" && tv.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if lk == "retry-after"
                && let Ok(secs) = tv.parse::<u64>()
            {
                retry_after_ms = Some(u32::try_from(secs.saturating_mul(1000)).unwrap_or(u32::MAX));
            } else if lk == gap_ngc_sdk::peer::HDR_PEER_RECEIPT && !tv.is_empty() {
                peer_receipt_raw = Some(tv.to_owned());
            }
        }
    }

    let initial_body = raw[(header_end + 4)..].to_vec();
    Ok((
        ParsedHttpHead {
            status,
            content_length,
            is_chunked,
            retry_after_ms,
            peer_receipt_raw,
        },
        initial_body,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn read_http_body_capped<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    head: &ParsedHttpHead,
    mut body_buf: Vec<u8>,
    max_body_bytes: usize,
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<Vec<u8>> {
    let mut tmp = [0_u8; 8192];
    if head.is_chunked {
        while !chunked_body_complete(&body_buf) {
            if body_buf.len() > max_body_bytes.saturating_add(64 * 1024) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    format!("peer response body exceeds cap of {max_body_bytes} bytes"),
                ));
            }
            let n = read_chunk_scoped(stream, &mut tmp, scope, deadline, redactor, endpoint_hint)
                .await?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        return decode_chunked_body(&body_buf, max_body_bytes);
    }

    if let Some(expected) = head.content_length {
        if expected > max_body_bytes {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                format!("peer response body exceeds cap of {max_body_bytes} bytes"),
            ));
        }
        while body_buf.len() < expected {
            let n = read_chunk_scoped(stream, &mut tmp, scope, deadline, redactor, endpoint_hint)
                .await?;
            if n == 0 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "peer closed connection before sending full Content-Length body",
                ));
            }
            if body_buf.len().saturating_add(n) > max_body_bytes {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    format!("peer response body exceeds cap of {max_body_bytes} bytes"),
                ));
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        body_buf.truncate(expected);
        return Ok(body_buf);
    }

    loop {
        if body_buf.len() > max_body_bytes {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                format!("peer response body exceeds cap of {max_body_bytes} bytes"),
            ));
        }
        let n =
            read_chunk_scoped(stream, &mut tmp, scope, deadline, redactor, endpoint_hint).await?;
        if n == 0 {
            break;
        }
        body_buf.extend_from_slice(&tmp[..n]);
    }
    Ok(body_buf)
}

fn chunked_body_complete(buf: &[u8]) -> bool {
    buf.ends_with(b"\r\n\r\n") && decode_chunked_body(buf, usize::MAX).is_ok()
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> NgcResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    let mut saw_zero_terminator = false;
    while pos < raw.len() {
        let Some(rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "truncated HTTP chunk header from peer",
            ));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel]).map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::UpstreamError, "invalid HTTP chunk header")
        })?;
        let hex_str = size_line.split(';').next().unwrap_or("").trim();
        let sz = usize::from_str_radix(hex_str, 16).map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::UpstreamError, "invalid HTTP chunk length")
        })?;
        pos += rel + 2;
        if sz == 0 {
            loop {
                let Some(trailer_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "truncated HTTP chunked trailer terminator from peer",
                    ));
                };
                if trailer_rel == 0 {
                    saw_zero_terminator = true;
                    break;
                }
                pos += trailer_rel + 2;
            }
            break;
        }
        if out.len().saturating_add(sz) > max_bytes {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                format!("peer chunked response exceeds cap of {max_bytes} bytes"),
            ));
        }
        let end = pos.checked_add(sz).ok_or_else(|| {
            NgcErrorInfo::new(NgcErrorCode::UpstreamError, "HTTP chunk length overflow")
        })?;
        let after_crlf = end.checked_add(2).ok_or_else(|| {
            NgcErrorInfo::new(NgcErrorCode::UpstreamError, "HTTP chunk length overflow")
        })?;
        if after_crlf > raw.len() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "truncated HTTP chunked response from peer",
            ));
        }
        if &raw[end..after_crlf] != b"\r\n" {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "malformed HTTP chunk terminator from peer",
            ));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = after_crlf;
    }
    if !saw_zero_terminator {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "truncated HTTP chunked response missing 0-length terminator",
        ));
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkReadState {
    NeedSize,
    NeedData { remaining: usize },
    NeedCrlfAfterData,
    NeedTrailers,
    Done,
}

#[allow(clippy::too_many_arguments)]
fn build_ndjson_query_stream(
    stream: BoxedPeerStream,
    head: ParsedHttpHead,
    mut initial_body: Vec<u8>,
    scope: CallScope,
    deadline: Instant,
    redactor: Arc<Redactor>,
    endpoint_hint: String,
    max_total_bytes: usize,
) -> BoxStream<QueryResponse> {
    struct NdjsonState {
        stream: BoxedPeerStream,
        raw_buf: Vec<u8>,
        decoded_buf: Vec<u8>,
        pending_lines: VecDeque<NgcResult<QueryResponse>>,
        initial_error: Option<NgcErrorInfo>,
        is_chunked: bool,
        chunk_state: ChunkReadState,
        remaining_content_len: Option<usize>,
        total_read: usize,
        max_total_bytes: usize,
        scope: CallScope,
        deadline: Instant,
        redactor: Arc<Redactor>,
        endpoint_hint: String,
        eof: bool,
        done: bool,
    }

    if !head.is_chunked
        && let Some(len) = head.content_length
        && initial_body.len() > len
    {
        initial_body.truncate(len);
    }

    let remaining_content_len = if head.is_chunked {
        None
    } else {
        head.content_length
            .map(|len| len.saturating_sub(initial_body.len()))
    };

    let initial_len = initial_body.len();
    let initial_error = if initial_len > max_total_bytes
        || (!head.is_chunked && head.content_length.is_some_and(|len| len > max_total_bytes))
    {
        Some(NgcErrorInfo::new(
            NgcErrorCode::ResourceExhausted,
            "peer NDJSON stream exceeded max_upstream_body_bytes",
        ))
    } else {
        None
    };

    let mut init = NdjsonState {
        stream,
        raw_buf: initial_body,
        decoded_buf: Vec::new(),
        pending_lines: VecDeque::new(),
        initial_error,
        is_chunked: head.is_chunked,
        chunk_state: ChunkReadState::NeedSize,
        remaining_content_len,
        total_read: initial_len,
        max_total_bytes,
        scope,
        deadline,
        redactor,
        endpoint_hint,
        eof: false,
        done: false,
    };

    if !init.is_chunked {
        init.decoded_buf = std::mem::take(&mut init.raw_buf);
    }

    Box::pin(stream::unfold(init, |mut st| async move {
        if st.done {
            return None;
        }
        if let Some(err) = st.initial_error.take() {
            st.done = true;
            return Some((Err(err), st));
        }
        loop {
            if let Some(item) = st.pending_lines.pop_front() {
                if item.is_err() {
                    st.done = true;
                }
                return Some((item, st));
            }

            if st.is_chunked {
                match drain_chunked_into_decoded(
                    &mut st.raw_buf,
                    &mut st.decoded_buf,
                    &mut st.chunk_state,
                ) {
                    Ok(()) => {}
                    Err(e) => {
                        st.done = true;
                        return Some((Err(e), st));
                    }
                }
                if st.chunk_state == ChunkReadState::Done {
                    st.eof = true;
                }
            }

            while let Some(nl_pos) = st.decoded_buf.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = st.decoded_buf.drain(..=nl_pos).collect();
                let trimmed = trim_ascii_line(&line_bytes);
                if !trimmed.is_empty() {
                    let parsed = decode_ndjson_line(trimmed, &st.redactor, &st.endpoint_hint);
                    st.pending_lines.push_back(parsed);
                }
            }

            if let Some(item) = st.pending_lines.pop_front() {
                if item.is_err() {
                    st.done = true;
                }
                return Some((item, st));
            }

            if st.eof || st.remaining_content_len == Some(0) {
                if st.is_chunked && st.chunk_state != ChunkReadState::Done {
                    st.done = true;
                    return Some((
                        Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "truncated HTTP chunked NDJSON stream from peer",
                        )),
                        st,
                    ));
                }
                if !st.is_chunked && st.remaining_content_len.is_some_and(|rem| rem > 0) {
                    st.done = true;
                    return Some((
                        Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "truncated HTTP Content-Length NDJSON stream from peer",
                        )),
                        st,
                    ));
                }
                let tail = trim_ascii_line(&st.decoded_buf);
                if !tail.is_empty() {
                    let parsed = decode_ndjson_line(tail, &st.redactor, &st.endpoint_hint);
                    st.decoded_buf.clear();
                    st.done = true;
                    return Some((parsed, st));
                }
                return None;
            }

            let mut tmp = [0_u8; 8192];
            match read_chunk_scoped(
                &mut *st.stream,
                &mut tmp,
                &st.scope,
                st.deadline,
                &st.redactor,
                &st.endpoint_hint,
            )
            .await
            {
                Ok(0) => {
                    st.eof = true;
                }
                Ok(n) => {
                    st.total_read = st.total_read.saturating_add(n);
                    if st.total_read > st.max_total_bytes {
                        st.done = true;
                        return Some((
                            Err(NgcErrorInfo::new(
                                NgcErrorCode::ResourceExhausted,
                                "peer NDJSON stream exceeded max_upstream_body_bytes",
                            )),
                            st,
                        ));
                    }
                    if st.is_chunked {
                        st.raw_buf.extend_from_slice(&tmp[..n]);
                    } else if let Some(rem) = st.remaining_content_len.as_mut() {
                        let take = n.min(*rem);
                        st.decoded_buf.extend_from_slice(&tmp[..take]);
                        *rem -= take;
                    } else {
                        st.decoded_buf.extend_from_slice(&tmp[..n]);
                    }
                }
                Err(e) => {
                    st.done = true;
                    return Some((Err(e), st));
                }
            }
        }
    }))
}

fn drain_chunked_into_decoded(
    raw: &mut Vec<u8>,
    decoded: &mut Vec<u8>,
    state: &mut ChunkReadState,
) -> NgcResult<()> {
    loop {
        match *state {
            ChunkReadState::Done => return Ok(()),
            ChunkReadState::NeedSize => {
                let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") else {
                    return Ok(());
                };
                let size_str = std::str::from_utf8(&raw[..pos]).map_err(|_| {
                    NgcErrorInfo::new(NgcErrorCode::UpstreamError, "invalid HTTP chunk size UTF-8")
                })?;
                let hex_part = size_str.split(';').next().unwrap_or("").trim();
                let sz = usize::from_str_radix(hex_part, 16).map_err(|_| {
                    NgcErrorInfo::new(NgcErrorCode::UpstreamError, "invalid HTTP chunk size hex")
                })?;
                raw.drain(..pos + 2);
                if sz == 0 {
                    *state = ChunkReadState::NeedTrailers;
                    continue;
                }
                *state = ChunkReadState::NeedData { remaining: sz };
            }
            ChunkReadState::NeedData { remaining } => {
                if raw.is_empty() {
                    return Ok(());
                }
                let take = remaining.min(raw.len());
                decoded.extend(raw.drain(..take));
                let left = remaining - take;
                if left == 0 {
                    *state = ChunkReadState::NeedCrlfAfterData;
                } else {
                    *state = ChunkReadState::NeedData { remaining: left };
                    return Ok(());
                }
            }
            ChunkReadState::NeedCrlfAfterData => {
                if raw.len() < 2 {
                    return Ok(());
                }
                if &raw[..2] != b"\r\n" {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "malformed HTTP chunk framing (expected CRLF)",
                    ));
                }
                raw.drain(..2);
                *state = ChunkReadState::NeedSize;
            }
            ChunkReadState::NeedTrailers => {
                let Some(line_end) = raw.windows(2).position(|w| w == b"\r\n") else {
                    return Ok(());
                };
                raw.drain(..line_end + 2);
                if line_end == 0 {
                    *state = ChunkReadState::Done;
                    return Ok(());
                }
            }
        }
    }
}

fn trim_ascii_line(line: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    let mut end = line.len();
    while start < end && line[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && line[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &line[start..end]
}

fn decode_ndjson_line(
    line: &[u8],
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<QueryResponse> {
    let mut val: Value = serde_json::from_slice(line).map_err(|e| {
        NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            sanitize_message(
                &format!("malformed NDJSON line from peer: {e}"),
                redactor,
                Some(endpoint_hint),
            ),
        )
    })?;
    if let Some(obj) = val.as_object_mut() {
        if let Some(err_val) = obj.get("error") {
            let proto_err =
                from_json_value::<NgcError>(err_val.clone()).unwrap_or_else(|_| NgcError {
                    code: i32::from(NgcErrorCode::UpstreamError),
                    message: err_val.to_string(),
                    retryable: false,
                    retry_after_ms: 0,
                    details: None,
                });
            let ngc_err = gap_ngc_sdk::error::ngc_error_from_proto(&proto_err);
            return Err(sanitize_ngc_error(ngc_err, redactor, Some(endpoint_hint)));
        }
        // Normalize MockNgcPeerServer's `{"chunk": {...}}` wrapper to Protobuf `oneof chunk { RowSetChunk rows = 1; }`
        if !obj.contains_key("rows")
            && let Some(chunk_val) = obj.remove("chunk")
        {
            obj.insert("rows".to_owned(), chunk_val);
        }
    }
    from_json_value::<QueryResponse>(val)
        .map_err(|e| sanitize_ngc_error(e, redactor, Some(endpoint_hint)))
}
