//! `gap-net`-backed `EgressGuard`-pinned HTTP/1.1+HTTP/2 transport and `Vault` credential
//! resolution for NDC v0.2 (`ADR-033`, `NDC-008`, `SEC-041`, `SEC-075`, `INV-15`).

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_net::{HttpClient, HttpRequest as NetHttpRequest};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_sec::egress::{
    AllowRule, DnsResolver, EgressPolicy, PinnedEndpoint, Scheme, StdDnsResolver,
};
use gap_sec::vault::{Redactor, SecretString, Vault};
use http::Method;
use http::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue, RETRY_AFTER};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::time::Instant;
use url::Url;

use crate::config::NdcConfig;
use crate::error::{
    map_egress_error, map_http_status_error, map_net_error_counted, sanitize_message,
    sanitize_upstream_error,
};
use crate::query::{
    NdcExplainResponse, NdcMutationRequest, NdcMutationResponse, NdcQueryRequest, NdcRowSet,
};
use crate::schema::{NdcCapabilitiesResponse, NdcSchemaResponse};

/// Outbound NDC v0.2 transport abstraction (`NDC-001`, `NDC-008`).
pub trait NdcTransport: Send + Sync + 'static {
    /// Returns the shared [`Redactor`] used to scrub secrets across errors, logs, and diagnostics.
    fn redactor(&self) -> &Arc<Redactor>;

    /// Returns a redacted endpoint hint for error sanitization.
    fn endpoint_hint(&self) -> &str;

    /// Executes `GET /capabilities`.
    fn get_capabilities(
        &self,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<NdcCapabilitiesResponse>> + Send;

    /// Executes `GET /schema`.
    fn get_schema(
        &self,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<NdcSchemaResponse>> + Send;

    /// Executes `POST /query`.
    fn post_query(
        &self,
        payload: &NdcQueryRequest,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<Vec<NdcRowSet>>> + Send;

    /// Executes `POST /mutation`.
    fn post_mutation(
        &self,
        payload: &NdcMutationRequest,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<NdcMutationResponse>> + Send;

    /// Executes `POST /explain`.
    fn post_explain(
        &self,
        payload: &NdcQueryRequest,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<NdcExplainResponse>> + Send;

    /// Executes upstream readiness check (`GET /health`, falling back to `GET /capabilities` on 404).
    fn health_check(&self, scope: &CallScope) -> impl Future<Output = NgcResult<()>> + Send;
}

/// Static socket-address [`DnsResolver`] used when [`NdcConfig::pinned_addr`] is configured.
///
/// Still passes through [`gap_sec::egress::EgressGuard`] so private/metadata IPs are rejected
/// unless explicitly allow-listed by [`EgressPolicy`] (`SEC-075`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticPinnedResolver {
    addr: SocketAddr,
}

impl StaticPinnedResolver {
    /// Creates a [`StaticPinnedResolver`] returning `addr`.
    #[must_use]
    pub const fn new(addr: SocketAddr) -> Self {
        Self { addr }
    }
}

impl DnsResolver for StaticPinnedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, String> {
        Ok(vec![self.addr])
    }
}

/// Either the standard OS resolver or an explicitly pinned socket address.
#[derive(Debug, Clone)]
pub enum NdcDnsResolver {
    /// Standard OS DNS resolution (`StdDnsResolver`).
    Standard(StdDnsResolver),
    /// Static pre-pinned address (`NdcConfig::pinned_addr`).
    Pinned(StaticPinnedResolver),
}

impl DnsResolver for NdcDnsResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        match self {
            Self::Standard(r) => r.resolve(host, port),
            Self::Pinned(r) => r.resolve(host, port),
        }
    }
}

/// `gap-net`-backed `EgressGuard`-pinned HTTP/1.1+HTTP/2 transport (`ADR-033`, `SEC-075`, `NDC-008`).
pub struct GapNetNdcTransport<R: DnsResolver = NdcDnsResolver> {
    http_client: HttpClient<R>,
    redactor: Arc<Redactor>,
    base_url: Url,
    endpoint_hint: String,
    request_timeout: Duration,
    max_upstream_body_bytes: usize,
    auth_header: Option<(String, SecretString)>,
    require_loopback_for_localhost: bool,
}

impl<R: DnsResolver> fmt::Debug for GapNetNdcTransport<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GapNetNdcTransport")
            .field("endpoint_hint", &self.endpoint_hint)
            .field("request_timeout", &self.request_timeout)
            .field("max_upstream_body_bytes", &self.max_upstream_body_bytes)
            .field("has_auth", &self.auth_header.is_some())
            .finish_non_exhaustive()
    }
}

impl GapNetNdcTransport<NdcDnsResolver> {
    /// Constructs a [`GapNetNdcTransport`] from `config`, resolving credentials through `vault` and
    /// registering every resolved secret with the shared `redactor` (`ADR-033`, `NDC-008`, `SEC-041`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if `config` validation, URL parsing, `EgressPolicy` construction, or
    /// `Vault` credential resolution fails.
    pub fn from_config(
        config: &NdcConfig,
        vault: &dyn Vault,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        config.validate().map_err(|e| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                sanitize_message(&e.to_string(), &redactor, Some(&config.endpoint)),
            )
        })?;
        let policy = config.effective_egress_policy().map_err(|e| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                sanitize_message(&e.to_string(), &redactor, Some(&config.endpoint)),
            )
        })?;
        let resolver = match config.pinned_addr {
            Some(addr) => NdcDnsResolver::Pinned(StaticPinnedResolver::new(addr)),
            None => NdcDnsResolver::Standard(StdDnsResolver),
        };
        let auth_header = config.auth.resolve_header(vault, &redactor)?;
        let allow_localhost_override = egress_allows_localhost(&config.egress_allow);
        let transport = Self::with_resolver(
            config,
            policy,
            resolver,
            redactor,
            auth_header,
            allow_localhost_override,
        )?;
        Ok(transport)
    }
}

impl<R: DnsResolver> GapNetNdcTransport<R> {
    /// Constructs a [`GapNetNdcTransport`] with an explicit [`DnsResolver`] (e.g. for DNS
    /// rebinding tests with `SequenceResolver`).
    pub fn with_resolver(
        config: &NdcConfig,
        policy: EgressPolicy,
        resolver: R,
        redactor: Arc<Redactor>,
        auth_header: Option<(String, SecretString)>,
        allow_non_loopback_localhost: bool,
    ) -> NgcResult<Self> {
        let base_url = Url::parse(&config.endpoint).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                sanitize_message(
                    &format!("invalid NDC endpoint URL: {err}"),
                    &redactor,
                    Some(&config.endpoint),
                ),
            )
        })?;
        if let Some((_, ref secret)) = auth_header {
            redactor.register_secret(secret);
        }
        let mut http_client = HttpClient::with_resolver(policy, resolver)
            .with_timeout(config.timeout)
            .with_max_response_bytes(config.max_upstream_body_bytes)
            .with_max_redirects(0);
        if let Some(ref tls) = config.tls {
            http_client = http_client.with_tls(tls.clone());
        }
        let endpoint_hint = sanitize_message(&config.endpoint, &redactor, None);
        Ok(Self {
            http_client,
            redactor,
            base_url,
            endpoint_hint,
            request_timeout: config.timeout,
            max_upstream_body_bytes: config.max_upstream_body_bytes,
            auth_header,
            require_loopback_for_localhost: !allow_non_loopback_localhost,
        })
    }

    /// Returns the URL constructed for an NDC sub-path (`capabilities`, `schema`, `query`, etc.).
    pub fn endpoint_url(&self, segment: &str) -> NgcResult<String> {
        let mut url = self.base_url.clone();
        let trimmed_base = url.path().trim_end_matches('/');
        let seg = segment.trim_start_matches('/');
        let joined = if trimmed_base.is_empty() {
            format!("/{seg}")
        } else {
            format!("{trimmed_base}/{seg}")
        };
        url.set_path(&joined);
        Ok(url.into())
    }

    fn ip_allowed_by_cidr_rule(&self, ip: IpAddr) -> bool {
        self.http_client
            .guard()
            .policy()
            .allow_rules
            .iter()
            .any(|rule| matches!(rule, AllowRule::Cidr(cidr) if cidr.contains(ip)))
    }

    fn pin_url(&self, full_url: &str) -> NgcResult<PinnedEndpoint> {
        let pinned = self
            .http_client
            .guard()
            .check_and_pin(full_url)
            .map_err(|e| map_egress_error(e, &self.redactor, Some(&self.endpoint_hint)))?;
        if self.require_loopback_for_localhost && pinned.tls_sni_host == "localhost" {
            for addr in &pinned.pinned_addrs {
                if !is_loopback_ip(addr.ip()) && !self.ip_allowed_by_cidr_rule(addr.ip()) {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "egress blocked `localhost` resolved to non-loopback address",
                    ));
                }
            }
        }
        Ok(pinned)
    }

    async fn send_raw(
        &self,
        method: Method,
        segment: &str,
        body_bytes: Option<Vec<u8>>,
        scope: &CallScope,
    ) -> NgcResult<(u16, Option<u32>, Bytes)> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        let full_url = self.endpoint_url(segment)?;
        let pinned = self.pin_url(&full_url)?;
        if pinned.scheme == Scheme::Https && self.http_client.tls().is_none() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "https:// NDC endpoint requires configured TLS client config",
            ));
        }

        let deadline = scope.deadline.min(Instant::now() + self.request_timeout);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            ));
        }

        let has_body = body_bytes.is_some();
        let mut net_req = NetHttpRequest::new(method, &full_url)
            .with_header(ACCEPT, HeaderValue::from_static("application/json"))
            .with_timeout(remaining)
            .with_max_response_bytes(self.max_upstream_body_bytes)
            .with_max_redirects(0);
        if let Some(bytes) = body_bytes {
            net_req.body = Bytes::from(bytes);
        }
        if has_body {
            net_req =
                net_req.with_header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }

        // Propagate correlation headers only; NEVER forward caller `authorization` or `cookie` (`SEC-011`).
        if !scope.traceparent.is_empty()
            && is_safe_header_val(&scope.traceparent)
            && let Ok(updated) = net_req
                .clone()
                .with_header_str("traceparent", &scope.traceparent)
        {
            net_req = updated;
        }
        if !scope.request_id.is_empty()
            && is_safe_header_val(&scope.request_id)
            && let Ok(updated) = net_req
                .clone()
                .with_header_str("x-request-id", &scope.request_id)
        {
            net_req = updated;
        }

        if let Some((ref hdr_name, ref secret_val)) = self.auth_header {
            let name = HeaderName::from_bytes(hdr_name.as_bytes()).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "invalid NDC auth header name",
                )
            })?;
            let mut val = HeaderValue::from_str(secret_val.expose_secret()).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "invalid NDC auth header value",
                )
            })?;
            val.set_sensitive(true);
            net_req = net_req.with_header(name, val);
        }

        tracing::debug!(
            request_id = %self.redactor.redact_log(&scope.request_id),
            segment = %self.redactor.redact_log(segment),
            "dispatching pinned NDC v0.2 HTTP request"
        );

        let resp_res = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            res = self.http_client.send_pinned(&pinned, net_req) => res,
        };

        match resp_res {
            Ok(resp) => {
                let retry_after_ms = resp
                    .headers
                    .get(RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .map(|secs| u32::try_from(secs.saturating_mul(1000)).unwrap_or(u32::MAX));
                Ok((resp.status.as_u16(), retry_after_ms, resp.body))
            }
            Err(err) => {
                let (info, _) =
                    map_net_error_counted(err, &self.redactor, Some(&self.endpoint_hint));
                Err(info)
            }
        }
    }

    async fn get_json<Resp: DeserializeOwned>(
        &self,
        segment: &str,
        scope: &CallScope,
    ) -> NgcResult<Resp> {
        let (status, retry_after_ms, body) =
            self.send_raw(Method::GET, segment, None, scope).await?;
        decode_2xx_json(
            status,
            retry_after_ms,
            &body,
            &self.redactor,
            &self.endpoint_hint,
        )
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        segment: &str,
        payload: &Req,
        scope: &CallScope,
    ) -> NgcResult<Resp> {
        let body_bytes = serde_json::to_vec(payload).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                sanitize_message(
                    &format!("failed to serialize NDC request: {err}"),
                    &self.redactor,
                    Some(&self.endpoint_hint),
                ),
            )
        })?;
        let (status, retry_after_ms, body) = self
            .send_raw(Method::POST, segment, Some(body_bytes), scope)
            .await?;
        decode_2xx_json(
            status,
            retry_after_ms,
            &body,
            &self.redactor,
            &self.endpoint_hint,
        )
    }
}

impl<R: DnsResolver + 'static> NdcTransport for GapNetNdcTransport<R> {
    fn redactor(&self) -> &Arc<Redactor> {
        &self.redactor
    }

    fn endpoint_hint(&self) -> &str {
        &self.endpoint_hint
    }

    async fn get_capabilities(&self, scope: &CallScope) -> NgcResult<NdcCapabilitiesResponse> {
        self.get_json("capabilities", scope).await
    }

    async fn get_schema(&self, scope: &CallScope) -> NgcResult<NdcSchemaResponse> {
        self.get_json("schema", scope).await
    }

    async fn post_query(
        &self,
        payload: &NdcQueryRequest,
        scope: &CallScope,
    ) -> NgcResult<Vec<NdcRowSet>> {
        self.post_json("query", payload, scope).await
    }

    async fn post_mutation(
        &self,
        payload: &NdcMutationRequest,
        scope: &CallScope,
    ) -> NgcResult<NdcMutationResponse> {
        self.post_json("mutation", payload, scope).await
    }

    async fn post_explain(
        &self,
        payload: &NdcQueryRequest,
        scope: &CallScope,
    ) -> NgcResult<NdcExplainResponse> {
        self.post_json("explain", payload, scope).await
    }

    async fn health_check(&self, scope: &CallScope) -> NgcResult<()> {
        let (status, retry_after_ms, body) =
            self.send_raw(Method::GET, "health", None, scope).await?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        if status == 404 {
            let (cap_status, cap_retry, cap_body) = self
                .send_raw(Method::GET, "capabilities", None, scope)
                .await?;
            if (200..300).contains(&cap_status) {
                return Ok(());
            }
            let body_text = String::from_utf8_lossy(&cap_body);
            return Err(map_http_status_error(
                cap_status,
                &body_text,
                &self.redactor,
                Some(&self.endpoint_hint),
                cap_retry,
            ));
        }
        let body_text = String::from_utf8_lossy(&body);
        Err(map_http_status_error(
            status,
            &body_text,
            &self.redactor,
            Some(&self.endpoint_hint),
            retry_after_ms,
        ))
    }
}

fn decode_2xx_json<Resp: DeserializeOwned>(
    status: u16,
    retry_after_ms: Option<u32>,
    body: &[u8],
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<Resp> {
    if !(200..300).contains(&status) {
        let body_text = String::from_utf8_lossy(body);
        return Err(map_http_status_error(
            status,
            &body_text,
            redactor,
            Some(endpoint_hint),
            retry_after_ms,
        ));
    }
    serde_json::from_slice(body).map_err(|err| {
        sanitize_upstream_error(
            NgcErrorCode::UpstreamError,
            &format!("invalid JSON response from NDC connector: {err}"),
            redactor,
            Some(endpoint_hint),
        )
    })
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn egress_allows_localhost(egress_allow: &[String]) -> bool {
    egress_allow.iter().any(|e| {
        e.trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost")
    })
}

fn is_safe_header_val(val: &str) -> bool {
    !val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

// ---------------------------------------------------------------------------
// Deterministic offline mock transport (`#[cfg(test)]`)
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod mock {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use gap_core::error::{NgcErrorCode, NgcErrorInfo};
    use gap_ngc_sdk::connector::{CallScope, NgcResult};
    use gap_sec::vault::Redactor;

    use crate::query::{
        NdcExplainResponse, NdcMutationRequest, NdcMutationResponse, NdcQueryRequest, NdcRowSet,
    };
    use crate::schema::{NdcCapabilitiesResponse, NdcSchemaResponse};
    use crate::transport::NdcTransport;

    /// Recorded outbound call observed on [`MockNdcTransport`].
    #[derive(Debug, Clone, PartialEq)]
    pub enum RecordedNdcCall {
        /// `GET /capabilities`.
        GetCapabilities,
        /// `GET /schema`.
        GetSchema,
        /// `POST /query`.
        PostQuery(NdcQueryRequest),
        /// `POST /mutation`.
        PostMutation(NdcMutationRequest),
        /// `POST /explain`.
        PostExplain(NdcQueryRequest),
        /// `GET /health`.
        HealthCheck,
    }

    struct MockState {
        capabilities: NgcResult<NdcCapabilitiesResponse>,
        schema: NgcResult<NdcSchemaResponse>,
        query_queue: VecDeque<NgcResult<Vec<NdcRowSet>>>,
        default_query: Option<NgcResult<Vec<NdcRowSet>>>,
        mutation_queue: VecDeque<NgcResult<NdcMutationResponse>>,
        default_mutation: Option<NgcResult<NdcMutationResponse>>,
        explain_queue: VecDeque<NgcResult<NdcExplainResponse>>,
        default_explain: Option<NgcResult<NdcExplainResponse>>,
        health_result: NgcResult<()>,
        calls: Vec<RecordedNdcCall>,
    }

    /// Deterministic offline mock [`NdcTransport`] for unit tests (`NDC-008`).
    #[derive(Clone)]
    pub struct MockNdcTransport {
        state: Arc<Mutex<MockState>>,
        redactor: Arc<Redactor>,
        endpoint_hint: String,
    }

    impl MockNdcTransport {
        /// Creates a [`MockNdcTransport`] with scripted `/capabilities` and `/schema`.
        #[must_use]
        pub fn new(capabilities: NdcCapabilitiesResponse, schema: NdcSchemaResponse) -> Self {
            Self::with_redactor(capabilities, schema, Arc::new(Redactor::new()))
        }

        /// Creates a [`MockNdcTransport`] sharing an explicit [`Redactor`].
        #[must_use]
        pub fn with_redactor(
            capabilities: NdcCapabilitiesResponse,
            schema: NdcSchemaResponse,
            redactor: Arc<Redactor>,
        ) -> Self {
            Self {
                state: Arc::new(Mutex::new(MockState {
                    capabilities: Ok(capabilities),
                    schema: Ok(schema),
                    query_queue: VecDeque::new(),
                    default_query: None,
                    mutation_queue: VecDeque::new(),
                    default_mutation: None,
                    explain_queue: VecDeque::new(),
                    default_explain: None,
                    health_result: Ok(()),
                    calls: Vec::new(),
                })),
                redactor,
                endpoint_hint: "https://mock-ndc.local".to_owned(),
            }
        }

        /// Replaces `/capabilities` result (for version-incompatibility or error tests).
        pub fn set_capabilities_result(&self, res: NgcResult<NdcCapabilitiesResponse>) {
            if let Ok(mut g) = self.state.lock() {
                g.capabilities = res;
            }
        }

        /// Replaces `/schema` result.
        #[allow(dead_code)]
        pub fn set_schema_result(&self, res: NgcResult<NdcSchemaResponse>) {
            if let Ok(mut g) = self.state.lock() {
                g.schema = res;
            }
        }

        /// Pushes a scripted `POST /query` response onto the FIFO queue.
        pub fn push_query_result(&self, res: NgcResult<Vec<NdcRowSet>>) {
            if let Ok(mut g) = self.state.lock() {
                g.query_queue.push_back(res);
            }
        }

        /// Sets a fallback `POST /query` response when the FIFO queue is empty.
        #[allow(dead_code)]
        pub fn set_default_query_result(&self, res: NgcResult<Vec<NdcRowSet>>) {
            if let Ok(mut g) = self.state.lock() {
                g.default_query = Some(res);
            }
        }

        /// Pushes a scripted `POST /mutation` response onto the FIFO queue.
        pub fn push_mutation_result(&self, res: NgcResult<NdcMutationResponse>) {
            if let Ok(mut g) = self.state.lock() {
                g.mutation_queue.push_back(res);
            }
        }

        /// Pushes a scripted `POST /explain` response onto the FIFO queue.
        pub fn push_explain_result(&self, res: NgcResult<NdcExplainResponse>) {
            if let Ok(mut g) = self.state.lock() {
                g.explain_queue.push_back(res);
            }
        }

        /// Sets the health check response.
        #[allow(dead_code)]
        pub fn set_health_result(&self, res: NgcResult<()>) {
            if let Ok(mut g) = self.state.lock() {
                g.health_result = res;
            }
        }

        /// Returns all recorded outbound calls in chronological order.
        #[must_use]
        pub fn recorded_calls(&self) -> Vec<RecordedNdcCall> {
            self.state
                .lock()
                .map(|g| g.calls.clone())
                .unwrap_or_default()
        }

        /// Clears the recorded calls log.
        #[allow(dead_code)]
        pub fn clear_calls(&self) {
            if let Ok(mut g) = self.state.lock() {
                g.calls.clear();
            }
        }

        /// Returns the number of `POST /query` calls recorded.
        #[must_use]
        pub fn query_call_count(&self) -> usize {
            self.recorded_calls()
                .into_iter()
                .filter(|c| matches!(c, RecordedNdcCall::PostQuery(_)))
                .count()
        }

        /// Returns the number of `POST /mutation` calls recorded.
        #[must_use]
        pub fn mutation_call_count(&self) -> usize {
            self.recorded_calls()
                .into_iter()
                .filter(|c| matches!(c, RecordedNdcCall::PostMutation(_)))
                .count()
        }
    }

    impl NdcTransport for MockNdcTransport {
        fn redactor(&self) -> &Arc<Redactor> {
            &self.redactor
        }

        fn endpoint_hint(&self) -> &str {
            &self.endpoint_hint
        }

        async fn get_capabilities(&self, _scope: &CallScope) -> NgcResult<NdcCapabilitiesResponse> {
            let mut g = self.state.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "mock transport mutex poisoned")
            })?;
            g.calls.push(RecordedNdcCall::GetCapabilities);
            g.capabilities.clone()
        }

        async fn get_schema(&self, _scope: &CallScope) -> NgcResult<NdcSchemaResponse> {
            let mut g = self.state.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "mock transport mutex poisoned")
            })?;
            g.calls.push(RecordedNdcCall::GetSchema);
            g.schema.clone()
        }

        async fn post_query(
            &self,
            payload: &NdcQueryRequest,
            _scope: &CallScope,
        ) -> NgcResult<Vec<NdcRowSet>> {
            let mut g = self.state.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "mock transport mutex poisoned")
            })?;
            g.calls.push(RecordedNdcCall::PostQuery(payload.clone()));
            if let Some(next) = g.query_queue.pop_front() {
                return next;
            }
            if let Some(ref def) = g.default_query {
                return def.clone();
            }
            Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "no scripted mock query response",
            ))
        }

        async fn post_mutation(
            &self,
            payload: &NdcMutationRequest,
            _scope: &CallScope,
        ) -> NgcResult<NdcMutationResponse> {
            let mut g = self.state.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "mock transport mutex poisoned")
            })?;
            g.calls.push(RecordedNdcCall::PostMutation(payload.clone()));
            g.mutation_queue.pop_front().unwrap_or_else(|| {
                g.default_mutation.clone().unwrap_or_else(|| {
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "no scripted mock mutation response",
                    ))
                })
            })
        }

        async fn post_explain(
            &self,
            payload: &NdcQueryRequest,
            _scope: &CallScope,
        ) -> NgcResult<NdcExplainResponse> {
            let mut g = self.state.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "mock transport mutex poisoned")
            })?;
            g.calls.push(RecordedNdcCall::PostExplain(payload.clone()));
            g.explain_queue.pop_front().unwrap_or_else(|| {
                g.default_explain.clone().unwrap_or_else(|| {
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "no scripted mock explain response",
                    ))
                })
            })
        }

        async fn health_check(&self, _scope: &CallScope) -> NgcResult<()> {
            let mut g = self.state.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "mock transport mutex poisoned")
            })?;
            g.calls.push(RecordedNdcCall::HealthCheck);
            g.health_result.clone()
        }
    }
}
