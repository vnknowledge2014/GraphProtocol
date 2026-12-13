//! Transport abstraction (`PeerTransport`), `GrpcPeerTransport` (`GrpcClient`), and `gap-net`
//! (`EgressGuard`-pinned `hyper` + `tokio-rustls`) `HttpPeerTransport` (`ADR-033`, `FED-002`,
//! `FED-007`, `FED-008`, `SEC-075`, `INV-12`).

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use futures_util::stream;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_net::{HttpClient, HttpRequest, HttpStreamingResponse, TlsClientConfig};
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
use gap_sec::egress::{DnsResolver, StdDnsResolver};
use gap_sec::vault::Redactor;
use http::HeaderMap;
use http::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue, RETRY_AFTER};
use serde_json::Value;
use tokio::time::{Instant, sleep_until};

use crate::config::PeerConnectorConfig;
use crate::error::{
    MAX_PROTO_STRUCT_DEPTH, map_http_status_error, sanitize_json_value, sanitize_message,
    sanitize_ngc_error,
};
use crate::namespace::normalize_describe_payload;
use crate::security::{
    build_egress_policy, is_framing_or_hop_by_hop_header, is_safe_header_name, is_safe_header_val,
};

/// Transport abstraction decoupling [`crate::PeerConnector`] from gRPC (`GrpcClient`) and
/// `gap-net`-backed HTTP/1.1 & HTTP/2 + NDJSON (`ADR-033`, `FED-002`).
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

pub(crate) async fn run_grpc_scoped<T, F>(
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

pub(crate) fn wrap_scoped_stream<T: Send + 'static>(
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

/// `gap-net`-backed (`EgressGuard` + `hyper` + `tokio-rustls`) HTTP/1.1 & HTTP/2 canonical
/// Protobuf-JSON/NDJSON peer transport (`ADR-033`, `FED-002`, `FED-008`, `SEC-075`, `NGC-002`).
///
/// Fails closed on `https://` endpoints unless a [`TlsClientConfig`] is configured via
/// [`HttpPeerTransport::with_tls_config`].
pub struct HttpPeerTransport<R: DnsResolver = StdDnsResolver> {
    base_url: String,
    peer_alias: String,
    peer_branch: String,
    fallback_node_id: String,
    client: HttpClient<R>,
    redactor: Arc<Redactor>,
    request_timeout: Duration,
    max_upstream_body_bytes: usize,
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
        let base_url = cfg.endpoint.trim_end_matches('/').to_owned();
        let peer_branch = cfg
            .peer_branch_prefix
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let fallback_node_id = cfg
            .remote_node_id
            .clone()
            .unwrap_or_else(|| cfg.connector_id.clone());
        let client = HttpClient::with_resolver(policy, resolver)
            .with_timeout(cfg.request_timeout)
            .with_max_response_bytes(cfg.max_upstream_body_bytes)
            .with_max_redirects(0);
        Ok(Self {
            base_url,
            peer_alias: cfg.connector_id.clone(),
            peer_branch,
            fallback_node_id,
            client,
            redactor,
            request_timeout: cfg.request_timeout,
            max_upstream_body_bytes: cfg.max_upstream_body_bytes,
        })
    }

    /// Configures a `gap-net` [`TlsClientConfig`] enabling `https://` TLS/mTLS + in-handshake
    /// SPIFFE ID pinning for peer calls (`ADR-033`, `FED-002`, `FED-008`, `SEC-075`).
    #[must_use]
    pub fn with_tls_config(mut self, tls: TlsClientConfig) -> Self {
        self.client = self.client.with_tls(tls);
        self
    }

    /// Configures an optional `gap-net` [`TlsClientConfig`].
    #[must_use]
    pub fn with_optional_tls_config(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.client = self.client.with_optional_tls(tls);
        self
    }

    fn rpc_url(&self, rpc_name: &str) -> String {
        format!("{}/gap/ngc/v1/{rpc_name}", self.base_url)
    }

    async fn send_rpc_streaming(
        &self,
        rpc_name: &str,
        metadata: &BTreeMap<String, String>,
        body_bytes: &[u8],
        accept: &str,
        scope: &CallScope,
    ) -> NgcResult<(HttpStreamingResponse, Instant)> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        let deadline = scope.deadline.min(Instant::now() + self.request_timeout);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            ));
        }

        let accept_val = HeaderValue::from_str(accept).map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "invalid Accept header")
        })?;
        let mut req = HttpRequest::post(self.rpc_url(rpc_name), Bytes::copy_from_slice(body_bytes))
            .with_header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .with_header(ACCEPT, accept_val)
            .with_timeout(remaining)
            .with_max_response_bytes(self.max_upstream_body_bytes)
            .with_max_redirects(0);

        for (k, v) in metadata {
            if !is_framing_or_hop_by_hop_header(k)
                && is_safe_header_name(k)
                && is_safe_header_val(v)
                && let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                )
            {
                req.headers.append(name, val);
            }
        }

        let resp = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            () = sleep_until(deadline) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "peer HTTP request timed out",
                ));
            }
            res = self.client.send_streaming(req) => {
                res.map_err(|err| {
                    sanitize_ngc_error(err.into_ngc_error(), &self.redactor, Some(&self.base_url))
                })?
            }
        };
        Ok((resp, deadline))
    }

    async fn post_unary_bytes(
        &self,
        rpc_name: &str,
        body_bytes: &[u8],
        metadata: &BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<Vec<u8>> {
        let (_headers, resp_body) = self
            .post_unary_bytes_with_headers(rpc_name, body_bytes, metadata, scope)
            .await?;
        Ok(resp_body)
    }

    async fn post_unary_bytes_with_headers(
        &self,
        rpc_name: &str,
        body_bytes: &[u8],
        metadata: &BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<(HeaderMap, Vec<u8>)> {
        let (streaming, deadline) = self
            .send_rpc_streaming(rpc_name, metadata, body_bytes, "application/json", scope)
            .await?;
        let status = streaming.status.as_u16();
        let headers = streaming.headers.clone();
        let retry_after_ms = parse_retry_after_ms(&headers);

        let resp_body =
            collect_streaming_scoped(streaming, scope, deadline, &self.redactor, &self.base_url)
                .await?;

        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&resp_body);
            return Err(map_http_status_error(
                status,
                &text,
                &self.redactor,
                Some(&self.base_url),
                retry_after_ms,
            ));
        }
        Ok((headers, resp_body))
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
        let (streaming, deadline) = self
            .send_rpc_streaming(
                "Query",
                &metadata,
                &req_bytes,
                "application/x-ndjson, application/json",
                scope,
            )
            .await?;

        let status = streaming.status.as_u16();
        let retry_after_ms = parse_retry_after_ms(&streaming.headers);
        let peer_receipt_raw = extract_peer_receipt_header(&streaming.headers);

        if !(200..300).contains(&status) {
            let err_body = collect_streaming_scoped(
                streaming,
                scope,
                deadline,
                &self.redactor,
                &self.base_url,
            )
            .await?;
            let text = String::from_utf8_lossy(&err_body);
            return Err(map_http_status_error(
                status,
                &text,
                &self.redactor,
                Some(&self.base_url),
                retry_after_ms,
            ));
        }

        if let Some(ref raw) = peer_receipt_raw {
            gap_ngc_sdk::peer::record_collected_peer_receipt_json(raw);
        }

        Ok(build_ndjson_query_stream(
            streaming,
            scope.clone(),
            deadline,
            Arc::clone(&self.redactor),
            self.base_url.clone(),
        ))
    }

    async fn mutate(
        &self,
        request: MutateRequest,
        metadata: BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<MutateResponse> {
        let req_bytes = to_json_vec(&request)?;
        let (headers, resp_bytes) = self
            .post_unary_bytes_with_headers("Mutate", &req_bytes, &metadata, scope)
            .await?;
        if let Some(raw) = extract_peer_receipt_header(&headers) {
            gap_ngc_sdk::peer::record_collected_peer_receipt_json(&raw);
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

fn parse_retry_after_ms(headers: &HeaderMap) -> Option<u32> {
    let secs = headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())?;
    Some(u32::try_from(secs.saturating_mul(1000)).unwrap_or(u32::MAX))
}

fn extract_peer_receipt_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(gap_ngc_sdk::peer::HDR_PEER_RECEIPT)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

async fn collect_streaming_scoped(
    streaming: HttpStreamingResponse,
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<Vec<u8>> {
    tokio::select! {
        biased;
        () = scope.cancel.cancelled() => {
            Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"))
        }
        () = sleep_until(deadline) => {
            Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "peer response timed out"))
        }
        res = streaming.collect_bytes() => {
            res.map(|b| b.to_vec())
                .map_err(|err| sanitize_ngc_error(err.into_ngc_error(), redactor, Some(endpoint_hint)))
        }
    }
}

fn build_ndjson_query_stream(
    resp: HttpStreamingResponse,
    scope: CallScope,
    deadline: Instant,
    redactor: Arc<Redactor>,
    endpoint_hint: String,
) -> BoxStream<QueryResponse> {
    struct NdjsonState {
        resp: HttpStreamingResponse,
        decoded_buf: Vec<u8>,
        pending_lines: VecDeque<NgcResult<QueryResponse>>,
        scope: CallScope,
        deadline: Instant,
        redactor: Arc<Redactor>,
        endpoint_hint: String,
        eof: bool,
        done: bool,
    }

    let init = NdjsonState {
        resp,
        decoded_buf: Vec::new(),
        pending_lines: VecDeque::new(),
        scope,
        deadline,
        redactor,
        endpoint_hint,
        eof: false,
        done: false,
    };

    Box::pin(stream::unfold(init, |mut st| async move {
        if st.done {
            return None;
        }
        loop {
            if let Some(item) = st.pending_lines.pop_front() {
                if item.is_err() {
                    st.done = true;
                }
                return Some((item, st));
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

            if st.eof {
                let tail = trim_ascii_line(&st.decoded_buf);
                if !tail.is_empty() {
                    let parsed = decode_ndjson_line(tail, &st.redactor, &st.endpoint_hint);
                    st.decoded_buf.clear();
                    st.done = true;
                    return Some((parsed, st));
                }
                return None;
            }

            let next = tokio::select! {
                biased;
                () = st.scope.cancel.cancelled() => {
                    st.done = true;
                    return Some((Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled")), st));
                }
                () = sleep_until(st.deadline) => {
                    st.done = true;
                    return Some((Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "peer response timed out")), st));
                }
                chunk = st.resp.next_chunk() => chunk,
            };

            match next {
                None => {
                    st.eof = true;
                }
                Some(Ok(chunk)) => {
                    st.decoded_buf.extend_from_slice(&chunk);
                }
                Some(Err(err)) => {
                    st.done = true;
                    let clean = sanitize_ngc_error(
                        err.into_ngc_error(),
                        &st.redactor,
                        Some(&st.endpoint_hint),
                    );
                    return Some((Err(clean), st));
                }
            }
        }
    }))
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
