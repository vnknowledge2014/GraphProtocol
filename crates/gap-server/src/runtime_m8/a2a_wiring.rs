//! Production `A2A v1.0` outbound connector transport, `TaskEngine`-backed inbound
//! `A2aTaskBackend`, and `DelegatedStepClient` wiring (`CMP-021`, `CMP-022`, `CMP-024`,
//! `INV-09`, `INV-15`, `INV-20`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gap_a2a::card::{
    AgentCard, AgentCardConfig, AgentInterface, AgentProtocolBinding, CostTier, ExecutionClass,
    LocalityClass, RuntimeCapabilities, RuntimeProfile,
};
use gap_a2a::inbound::{
    A2aFacadeConfig, A2aTaskBackend, FleetAuthorizer, FleetHardwareLoad, FleetRuntimeDescriptor,
    FleetRuntimeProvider, InboundSendRequest,
};
use gap_a2a::outbound::{
    A2aOutboundEnvelope, A2aPeerConfig, A2aPeerConnector, A2aPeerTransport, SCOPE_HOP_HEADER,
    SCOPE_TRACE_PATH_HEADER,
};
use gap_a2a::wire::{
    A2A_CONTENT_TYPE, A2A_PROTOCOL_VERSION, A2A_VERSION_HEADER, A2aArtifact, A2aMessage, A2aPart,
    A2aRole, A2aStreamEvent, A2aTask, A2aTaskState, A2aTaskStatus, DEFAULT_A2A_MAX_HOPS,
    GAP_FLEET_INTROSPECTION_EXT_URI, GAP_RUNTIME_PROFILE_EXT_URI, GAP_TRACE_EXT_URI,
    TraceExtension,
};
use gap_core::clock::Clock;
use gap_core::config::{A2aBranchSpec, A2aRuntimeProfile, BranchAuthKind, GapConfig};
use gap_core::context::RequestContext;
use gap_core::error::{ErrorCode, GapError, GapResult, NgcErrorCode, NgcErrorInfo};

fn percent_encode_path_segment(raw: &str) -> NgcResult<String> {
    if raw.is_empty() || raw.len() > 256 || raw == "." || raw == ".." {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "invalid A2A task_id path segment",
        ));
    }
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hex = gap_sec::crypto::hex_encode(&[b]).to_ascii_uppercase();
            out.push_str(&hex);
        }
    }
    Ok(out)
}
use gap_core::ids::TenantId;
use gap_core::traits::BoxFuture;
use gap_exec::tasks::{
    DelegateStartResult, DelegatedStepClient, SubmitTaskInput, TaskArtifactView, TaskEngine,
    TaskErrorView, TaskFuture, TaskListFilter, TaskStatus, TaskStepSpec, TaskStrategy, TaskView,
};
use gap_net::{HttpClient, HttpRequest, TlsClientConfig};
use gap_ngc_sdk::connector::{Connector, NgcResult};
use gap_ngc_sdk::core::ServerCore;
use gap_ngc_sdk::grpc::GrpcClient;
use gap_ngc_sdk::json::{
    from_json_value as proto_from_json_value, to_json_value as proto_to_json_value,
};
use gap_proto::ngc::v1::{
    CallContext, CancelTaskRequest, GetTaskRequest, StartTaskRequest, TaskState as ProtoTaskState,
    TaskStatus as ProtoTaskStatus,
};
use gap_sec::egress::EgressPolicy;
use gap_sec::json::JsonValue;
use gap_sec::vault::{Redactor, SecretString as VaultSecretString};
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
use tokio_util::sync::CancellationToken;

use crate::assemble::{BranchBuildError, BranchRuntime, ServerFile, wrap_connector_with_redactor};

const DEFAULT_A2A_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const FORBIDDEN_A2A_AUTH_HEADERS: &[&str] =
    &["host", "content-length", "transfer-encoding", "connection"];

/// Egress-guarded HTTP/HTTPS/mTLS transport backing [`A2aPeerConnector`] (`CMP-022`, `CMP-024`, `INV-15`).
pub struct GapNetA2aTransport {
    client: HttpClient,
    tls: Option<TlsClientConfig>,
    allow_loopback: bool,
    timeout: Duration,
    auth_header: Option<(HeaderName, HeaderValue)>,
    redactor: Arc<Redactor>,
    rpc_seq: AtomicU64,
}

impl fmt::Debug for GapNetA2aTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GapNetA2aTransport")
            .field("allow_loopback", &self.allow_loopback)
            .field("timeout", &self.timeout)
            .field("has_tls", &self.tls.is_some())
            .field("has_auth", &self.auth_header.is_some())
            .finish_non_exhaustive()
    }
}

impl GapNetA2aTransport {
    /// Builds an egress-guarded transport for `spec` with TLS/mTLS and service-level auth resolved
    /// from `server_file` (`CMP-024`, `INV-15`).
    ///
    /// # Errors
    ///
    /// Returns [`BranchBuildError`] if egress policy construction, TLS material, or service
    /// authentication resolution fails.
    pub fn from_branch_spec(
        server_file: &ServerFile,
        branch_index: usize,
        branch_id: &gap_core::ids::BranchId,
        spec: &A2aBranchSpec,
    ) -> Result<Self, BranchBuildError> {
        let policy = EgressPolicy::for_branch(&spec.url, spec.allow_loopback, &[] as &[&str])
            .map_err(|err| BranchBuildError::ConnectorInit {
                branch_id: branch_id.clone(),
                reason: format!("branches[{branch_index}].a2a invalid egress policy: {err}"),
            })?;

        let tls = build_a2a_tls_config(server_file, branch_index, branch_id, spec)?;
        let auth_header = build_a2a_auth_header(server_file, branch_index, branch_id, spec)?;
        let timeout = Duration::from_millis(spec.timeout_ms.max(1));

        let client = HttpClient::new(policy)
            .with_optional_tls(tls.clone())
            .with_timeout(timeout)
            .with_max_response_bytes(DEFAULT_A2A_MAX_RESPONSE_BYTES)
            .with_max_redirects(0);

        Ok(Self {
            client,
            tls,
            allow_loopback: spec.allow_loopback,
            timeout,
            auth_header,
            redactor: Arc::clone(server_file.secret_redactor()),
            rpc_seq: AtomicU64::new(1),
        })
    }

    fn client_for_url(&self, url: &str) -> NgcResult<HttpClient> {
        let policy =
            EgressPolicy::for_branch(url, self.allow_loopback, &[] as &[&str]).map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::FailedPrecondition,
                    self.redactor.redact_error_message(&format!(
                        "A2A egress policy rejected `{url}`: {err}"
                    )),
                )
            })?;
        Ok(HttpClient::new(policy)
            .with_optional_tls(self.tls.clone())
            .with_timeout(self.timeout)
            .with_max_response_bytes(DEFAULT_A2A_MAX_RESPONSE_BYTES)
            .with_max_redirects(0))
    }

    fn apply_headers(
        &self,
        mut req: HttpRequest,
        extra_headers: &BTreeMap<String, String>,
    ) -> NgcResult<HttpRequest> {
        let mut saw_version = false;
        for (raw_k, raw_v) in extra_headers {
            // Never forward caller authorization credentials (`INV-15`).
            if raw_k.eq_ignore_ascii_case("authorization")
                || raw_k.eq_ignore_ascii_case("cookie")
                || raw_k.eq_ignore_ascii_case("x-api-key")
            {
                continue;
            }
            if raw_k.eq_ignore_ascii_case(A2A_VERSION_HEADER) {
                saw_version = true;
            }
            let name = HeaderName::from_bytes(raw_k.as_bytes()).map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("invalid outbound A2A header `{raw_k}`: {err}"),
                )
            })?;
            let value = HeaderValue::from_str(raw_v).map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("invalid outbound A2A header value for `{raw_k}`: {err}"),
                )
            })?;
            req = req.with_header(name, value);
        }
        if !saw_version {
            req = req.with_header(
                HeaderName::from_static("a2a-version"),
                HeaderValue::from_static(A2A_PROTOCOL_VERSION),
            );
        }
        if let Some((ref name, ref value)) = self.auth_header {
            req = req.with_header(name.clone(), value.clone());
        }
        Ok(req)
    }

    async fn send_json_request(
        &self,
        client: &HttpClient,
        req: HttpRequest,
    ) -> NgcResult<(u16, JsonValue)> {
        let resp = client.send(req).await.map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                self.redactor
                    .redact_error_message(&format!("A2A transport request failed: {err}")),
            )
        })?;
        let status = resp.status.as_u16();
        let body_str = std::str::from_utf8(&resp.body).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "A2A endpoint returned non-UTF-8 response body",
            )
        })?;
        let parsed = JsonValue::parse(body_str).map_err(|err| {
            NgcErrorInfo::new(
                if (200..300).contains(&status) {
                    NgcErrorCode::Internal
                } else {
                    http_status_to_ngc_code(status)
                },
                self.redactor.redact_error_message(&format!(
                    "A2A HTTP {status} invalid JSON response: {}",
                    err.message()
                )),
            )
        })?;
        Ok((status, parsed))
    }

    fn decode_http_error(&self, status: u16, json: &JsonValue) -> NgcErrorInfo {
        let reason = json
            .get("details")
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|d| d.get_str("reason"))
            .unwrap_or_default();
        let message = json.get_str("message").unwrap_or("A2A peer error");
        let code = match reason {
            "GAP_LOOP_DETECTED" | "GAP_HOP_LIMIT" => NgcErrorCode::FailedPrecondition,
            _ => http_status_to_ngc_code(status),
        };
        let full_msg = if reason.is_empty() {
            format!("A2A peer HTTP {status}: {message}")
        } else {
            format!("{reason}: {message}")
        };
        NgcErrorInfo::new(code, self.redactor.redact_error_message(&full_msg))
    }

    fn decode_jsonrpc_task(&self, status: u16, json: &JsonValue) -> NgcResult<A2aTask> {
        if !(200..300).contains(&status) {
            return Err(self.decode_http_error(status, json));
        }
        if let Some(err_obj) = json.get("error") {
            let rpc_code = err_obj.get_i64("code").unwrap_or(-32000);
            let gap_code = err_obj
                .get("data")
                .and_then(|d| d.get_str("gapCode"))
                .unwrap_or_default();
            let msg = err_obj.get_str("message").unwrap_or("A2A JSON-RPC error");
            let code = match (rpc_code, gap_code) {
                (_, "GAP_LOOP_DETECTED" | "GAP_HOP_LIMIT") | (-32020, _) => {
                    NgcErrorCode::FailedPrecondition
                }
                (-32602 | -32700, _) => NgcErrorCode::InvalidArgument,
                (-32601, _) => NgcErrorCode::Unimplemented,
                (-32001, _) => NgcErrorCode::NotFound,
                _ => NgcErrorCode::Internal,
            };
            let full_msg = if gap_code.is_empty() {
                msg.to_owned()
            } else {
                format!("{gap_code}: {msg}")
            };
            return Err(NgcErrorInfo::new(
                code,
                self.redactor.redact_error_message(&full_msg),
            ));
        }
        let result = json.get("result").ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "A2A JSON-RPC response missing `result`",
            )
        })?;
        let task_val = result.get("task").unwrap_or(result);
        A2aTask::from_json_value(task_val)
            .map_err(|err| NgcErrorInfo::new(NgcErrorCode::Internal, err.message().to_owned()))
    }
}

impl A2aPeerTransport for GapNetA2aTransport {
    fn fetch_agent_card<'a>(&'a self, url: &'a str) -> BoxFuture<'a, NgcResult<AgentCard>> {
        Box::pin(async move {
            let client = self.client_for_url(url)?;
            let mut req = HttpRequest::get(url)
                .with_header(
                    HeaderName::from_static("accept"),
                    HeaderValue::from_static("application/json"),
                )
                .with_header(
                    HeaderName::from_static("a2a-version"),
                    HeaderValue::from_static(A2A_PROTOCOL_VERSION),
                )
                .with_timeout(self.timeout)
                .with_max_response_bytes(DEFAULT_A2A_MAX_RESPONSE_BYTES)
                .with_max_redirects(0);
            if let Some((ref name, ref value)) = self.auth_header {
                req = req.with_header(name.clone(), value.clone());
            }
            let (status, json) = self.send_json_request(&client, req).await?;
            if !(200..300).contains(&status) {
                return Err(self.decode_http_error(status, &json));
            }
            AgentCard::from_json_value(&json).map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    self.redactor.redact_error_message(&format!(
                        "invalid peer AgentCard: {}",
                        err.message()
                    )),
                )
            })
        })
    }

    fn send_message<'a>(
        &'a self,
        envelope: &'a A2aOutboundEnvelope,
    ) -> BoxFuture<'a, NgcResult<A2aTask>> {
        Box::pin(async move {
            let trimmed = envelope.target_url.trim_end_matches('/');
            let endpoint = match envelope.binding {
                AgentProtocolBinding::HttpJson => {
                    if trimmed.ends_with("/message:send") {
                        trimmed.to_owned()
                    } else {
                        format!("{trimmed}/message:send")
                    }
                }
                AgentProtocolBinding::JsonRpc => trimmed.to_owned(),
                AgentProtocolBinding::Grpc => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unimplemented,
                        "gRPC A2A binding is not supported by GapNetA2aTransport",
                    ));
                }
            };

            let body_bytes = envelope.body.to_jcs_string().into_bytes();
            let mut req = HttpRequest::post(endpoint, body_bytes)
                .with_header(CONTENT_TYPE, HeaderValue::from_static(A2A_CONTENT_TYPE))
                .with_header(
                    HeaderName::from_static("accept"),
                    HeaderValue::from_static("application/json"),
                )
                .with_timeout(self.timeout)
                .with_max_response_bytes(DEFAULT_A2A_MAX_RESPONSE_BYTES)
                .with_max_redirects(0);
            req = self.apply_headers(req, &envelope.headers)?;

            let (status, json) = self.send_json_request(&self.client, req).await?;
            match envelope.binding {
                AgentProtocolBinding::JsonRpc => self.decode_jsonrpc_task(status, &json),
                AgentProtocolBinding::HttpJson => {
                    if !(200..300).contains(&status) {
                        return Err(self.decode_http_error(status, &json));
                    }
                    let task_val = json.get("task").unwrap_or(&json);
                    A2aTask::from_json_value(task_val).map_err(|err| {
                        NgcErrorInfo::new(NgcErrorCode::Internal, err.message().to_owned())
                    })
                }
                AgentProtocolBinding::Grpc => Err(NgcErrorInfo::new(
                    NgcErrorCode::Unimplemented,
                    "gRPC A2A binding is not supported",
                )),
            }
        })
    }

    fn get_task<'a>(
        &'a self,
        target_url: &'a str,
        interface_tenant: Option<&'a str>,
        headers: &'a BTreeMap<String, String>,
        task_id: &'a str,
    ) -> BoxFuture<'a, NgcResult<A2aTask>> {
        Box::pin(async move {
            let trimmed = target_url.trim_end_matches('/');
            if trimmed.ends_with("/a2a") {
                let seq = self.rpc_seq.fetch_add(1, Ordering::AcqRel);
                let mut params = BTreeMap::new();
                params.insert("id".to_owned(), JsonValue::String(task_id.to_owned()));
                if let Some(t) = interface_tenant {
                    params.insert("tenant".to_owned(), JsonValue::String(t.to_owned()));
                }
                let mut rpc = BTreeMap::new();
                rpc.insert("jsonrpc".to_owned(), JsonValue::String("2.0".to_owned()));
                rpc.insert(
                    "id".to_owned(),
                    JsonValue::Int(i64::try_from(seq).unwrap_or(i64::MAX)),
                );
                rpc.insert("method".to_owned(), JsonValue::String("GetTask".to_owned()));
                rpc.insert("params".to_owned(), JsonValue::Object(params));
                let body = JsonValue::Object(rpc).to_jcs_string().into_bytes();
                let req = HttpRequest::post(trimmed, body)
                    .with_header(CONTENT_TYPE, HeaderValue::from_static(A2A_CONTENT_TYPE))
                    .with_timeout(self.timeout)
                    .with_max_response_bytes(DEFAULT_A2A_MAX_RESPONSE_BYTES)
                    .with_max_redirects(0);
                let req = self.apply_headers(req, headers)?;
                let (status, json) = self.send_json_request(&self.client, req).await?;
                self.decode_jsonrpc_task(status, &json)
            } else {
                let encoded_id = percent_encode_path_segment(task_id)?;
                let endpoint = format!("{trimmed}/tasks/{encoded_id}");
                let req = HttpRequest::get(endpoint)
                    .with_header(
                        HeaderName::from_static("accept"),
                        HeaderValue::from_static("application/json"),
                    )
                    .with_timeout(self.timeout)
                    .with_max_response_bytes(DEFAULT_A2A_MAX_RESPONSE_BYTES)
                    .with_max_redirects(0);
                let req = self.apply_headers(req, headers)?;
                let (status, json) = self.send_json_request(&self.client, req).await?;
                if !(200..300).contains(&status) {
                    return Err(self.decode_http_error(status, &json));
                }
                let task_val = json.get("task").unwrap_or(&json);
                A2aTask::from_json_value(task_val).map_err(|err| {
                    NgcErrorInfo::new(NgcErrorCode::Internal, err.message().to_owned())
                })
            }
        })
    }

    fn cancel_task<'a>(
        &'a self,
        target_url: &'a str,
        interface_tenant: Option<&'a str>,
        headers: &'a BTreeMap<String, String>,
        task_id: &'a str,
    ) -> BoxFuture<'a, NgcResult<A2aTask>> {
        Box::pin(async move {
            let trimmed = target_url.trim_end_matches('/');
            if trimmed.ends_with("/a2a") {
                let seq = self.rpc_seq.fetch_add(1, Ordering::AcqRel);
                let mut params = BTreeMap::new();
                params.insert("id".to_owned(), JsonValue::String(task_id.to_owned()));
                if let Some(t) = interface_tenant {
                    params.insert("tenant".to_owned(), JsonValue::String(t.to_owned()));
                }
                let mut rpc = BTreeMap::new();
                rpc.insert("jsonrpc".to_owned(), JsonValue::String("2.0".to_owned()));
                rpc.insert(
                    "id".to_owned(),
                    JsonValue::Int(i64::try_from(seq).unwrap_or(i64::MAX)),
                );
                rpc.insert(
                    "method".to_owned(),
                    JsonValue::String("CancelTask".to_owned()),
                );
                rpc.insert("params".to_owned(), JsonValue::Object(params));
                let body = JsonValue::Object(rpc).to_jcs_string().into_bytes();
                let req = HttpRequest::post(trimmed, body)
                    .with_header(CONTENT_TYPE, HeaderValue::from_static(A2A_CONTENT_TYPE))
                    .with_timeout(self.timeout)
                    .with_max_response_bytes(DEFAULT_A2A_MAX_RESPONSE_BYTES)
                    .with_max_redirects(0);
                let req = self.apply_headers(req, headers)?;
                let (status, json) = self.send_json_request(&self.client, req).await?;
                self.decode_jsonrpc_task(status, &json)
            } else {
                let encoded_id = percent_encode_path_segment(task_id)?;
                let endpoint = format!("{trimmed}/tasks/{encoded_id}:cancel");
                let req = HttpRequest::post(endpoint, b"{}".to_vec())
                    .with_header(CONTENT_TYPE, HeaderValue::from_static(A2A_CONTENT_TYPE))
                    .with_timeout(self.timeout)
                    .with_max_response_bytes(DEFAULT_A2A_MAX_RESPONSE_BYTES)
                    .with_max_redirects(0);
                let req = self.apply_headers(req, headers)?;
                let (status, json) = self.send_json_request(&self.client, req).await?;
                if !(200..300).contains(&status) {
                    return Err(self.decode_http_error(status, &json));
                }
                let task_val = json.get("task").unwrap_or(&json);
                A2aTask::from_json_value(task_val).map_err(|err| {
                    NgcErrorInfo::new(NgcErrorCode::Internal, err.message().to_owned())
                })
            }
        })
    }
}

/// Builds an outbound `A2A v1.0` branch via [`A2aPeerConnector`] and [`GapNetA2aTransport`] (`CMP-024`).
///
/// # Errors
///
/// Returns [`BranchBuildError`] when TLS/auth resolution, remote `AgentCard` fetch, or connector
/// `Describe` fails.
pub async fn build_default_a2a_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &gap_core::ids::BranchId,
    spec: &A2aBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let transport = Arc::new(GapNetA2aTransport::from_branch_spec(
        server_file,
        branch_index,
        branch_id,
        spec,
    )?);

    let card = if let Some(ref static_raw) = spec.static_agent_card_json {
        let json = JsonValue::parse(static_raw).map_err(|err| BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: format!(
                "branches[{branch_index}].a2a.static_agent_card_json invalid JSON: {}",
                err.message()
            ),
        })?;
        AgentCard::from_json_value(&json).map_err(|err| BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: format!(
                "branches[{branch_index}].a2a.static_agent_card_json invalid AgentCard: {}",
                err.message()
            ),
        })?
    } else {
        let card_url = match spec.agent_card_url.as_deref() {
            Some(explicit) => explicit.to_owned(),
            None => derive_agent_card_url(&spec.url).map_err(|reason| {
                BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!("branches[{branch_index}].a2a.url invalid: {reason}"),
                }
            })?,
        };
        transport.fetch_agent_card(&card_url).await.map_err(|err| {
            BranchBuildError::ConnectorInit {
                branch_id: branch_id.clone(),
                reason: format!(
                    "branches[{branch_index}].a2a AgentCard discovery from `{card_url}` failed: {}",
                    err.message()
                ),
            }
        })?
    };

    let cfg = server_file.config();
    let mut peer_cfg =
        A2aPeerConfig::new(branch_id.to_string(), cfg.federation.node_id.clone(), card);
    peer_cfg.max_hops = u8::try_from(spec.max_hops)
        .unwrap_or(DEFAULT_A2A_MAX_HOPS)
        .clamp(1, 16);
    peer_cfg.default_timeout_ms = u32::try_from(spec.timeout_ms).unwrap_or(10_000).max(1);

    let egress_policy = EgressPolicy::for_branch(&spec.url, spec.allow_loopback, &[] as &[&str])
        .map_err(|err| BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: format!("branches[{branch_index}].a2a invalid egress policy: {err}"),
        })?;
    let connector = A2aPeerConnector::new(peer_cfg, transport)
        .with_egress_guard(Arc::new(gap_sec::egress::EgressGuard::new(egress_policy)));
    wrap_connector_with_redactor(branch_id, connector, server_file.secret_redactor()).await
}

fn build_a2a_tls_config(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &gap_core::ids::BranchId,
    spec: &A2aBranchSpec,
) -> Result<Option<TlsClientConfig>, BranchBuildError> {
    let has_any = spec.ca_cert_secret.is_some()
        || spec.tls_cert_secret.is_some()
        || spec.tls_key_secret.is_some();
    if !has_any {
        return Ok(None);
    }
    let Some(ref ca_ref) = spec.ca_cert_secret else {
        return Err(BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: format!(
                "branches[{branch_index}].a2a requires `ca_cert_secret` when mTLS credentials are configured"
            ),
        });
    };
    let redactor = server_file.secret_redactor();
    let ca_secret = server_file.resolve_secret(
        ca_ref,
        &format!("branches[{branch_index}].a2a.ca_cert_secret"),
    )?;
    redactor.register_secret(&VaultSecretString::from_slice(ca_secret.expose_secret()));

    let cert_secret = match &spec.tls_cert_secret {
        Some(r) => {
            let s = server_file
                .resolve_secret(r, &format!("branches[{branch_index}].a2a.tls_cert_secret"))?;
            redactor.register_secret(&VaultSecretString::from_slice(s.expose_secret()));
            Some(s)
        }
        None => None,
    };
    let key_secret = match &spec.tls_key_secret {
        Some(r) => {
            let s = server_file
                .resolve_secret(r, &format!("branches[{branch_index}].a2a.tls_key_secret"))?;
            redactor.register_secret(&VaultSecretString::from_slice(s.expose_secret()));
            Some(s)
        }
        None => None,
    };

    let pqc = spec.pqc_tls_mode.unwrap_or_default();
    let tls_cfg = TlsClientConfig::from_pem_with_pqc(
        ca_secret.expose_secret().as_bytes(),
        cert_secret.as_ref().map(|s| s.expose_secret().as_bytes()),
        key_secret.as_ref().map(|s| s.expose_secret().as_bytes()),
        pqc,
    )
    .map_err(|err| BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: format!(
            "branches[{branch_index}].a2a TLS config invalid: {}",
            redactor.redact_error_message(&err.to_string())
        ),
    })?;
    Ok(Some(tls_cfg))
}

fn build_a2a_auth_header(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &gap_core::ids::BranchId,
    spec: &A2aBranchSpec,
) -> Result<Option<(HeaderName, HeaderValue)>, BranchBuildError> {
    let secret_field = format!("branches[{branch_index}].a2a.auth.secret");
    let redactor = server_file.secret_redactor();
    match spec.auth.kind {
        BranchAuthKind::None => Ok(None),
        BranchAuthKind::Bearer => {
            let Some(ref secret_ref) = spec.auth.secret else {
                return Err(BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!("missing `{secret_field}` for bearer auth"),
                });
            };
            let secret = server_file.resolve_secret(secret_ref, &secret_field)?;
            redactor.register_secret(&VaultSecretString::from_slice(secret.expose_secret()));
            let raw = format!("Bearer {}", secret.expose_secret());
            let val = HeaderValue::from_str(&raw).map_err(|_| BranchBuildError::ConnectorInit {
                branch_id: branch_id.clone(),
                reason: "resolved bearer secret contains invalid HTTP header bytes".to_owned(),
            })?;
            Ok(Some((AUTHORIZATION, val)))
        }
        BranchAuthKind::ApiKey => {
            let Some(ref secret_ref) = spec.auth.secret else {
                return Err(BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!("missing `{secret_field}` for api_key auth"),
                });
            };
            let Some(ref raw_header_name) = spec.auth.name else {
                return Err(BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!(
                        "missing `branches[{branch_index}].a2a.auth.name` for api_key auth"
                    ),
                });
            };
            let name = HeaderName::from_bytes(raw_header_name.as_bytes()).map_err(|_| {
                BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: "invalid api_key header name".to_owned(),
                }
            })?;
            if FORBIDDEN_A2A_AUTH_HEADERS.contains(&name.as_str()) {
                return Err(BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!(
                        "header `{}` cannot be overridden by api_key auth",
                        name.as_str()
                    ),
                });
            }
            let secret = server_file.resolve_secret(secret_ref, &secret_field)?;
            redactor.register_secret(&VaultSecretString::from_slice(secret.expose_secret()));
            let val = HeaderValue::from_str(secret.expose_secret()).map_err(|_| {
                BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: "resolved api_key secret contains invalid HTTP header bytes".to_owned(),
                }
            })?;
            Ok(Some((name, val)))
        }
    }
}

fn derive_agent_card_url(endpoint: &str) -> Result<String, String> {
    let uri: http::Uri = endpoint
        .parse()
        .map_err(|err| format!("invalid URL `{endpoint}`: {err}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| format!("URL `{endpoint}` missing scheme"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| format!("URL `{endpoint}` missing host/authority"))?;
    Ok(format!(
        "{scheme}://{}/.well-known/agent-card.json",
        authority.as_str()
    ))
}

fn http_status_to_ngc_code(status: u16) -> NgcErrorCode {
    match status {
        400 | 422 => NgcErrorCode::InvalidArgument,
        401 => NgcErrorCode::Unauthenticated,
        403 => NgcErrorCode::PermissionDenied,
        404 => NgcErrorCode::NotFound,
        429 => NgcErrorCode::ResourceExhausted,
        503 => NgcErrorCode::Unavailable,
        504 => NgcErrorCode::DeadlineExceeded,
        508 => NgcErrorCode::FailedPrecondition,
        _ => NgcErrorCode::Internal,
    }
}

/// Builds an [`A2aFacadeConfig`] anchored on `cfg` and optional runtime base URL (`CMP-020`, `CMP-024`).
#[must_use]
pub fn build_a2a_facade_config(
    cfg: &GapConfig,
    base_url_override: Option<&str>,
) -> A2aFacadeConfig {
    let base_url = match base_url_override {
        Some(raw) => raw.trim_end_matches('/').to_owned(),
        None => {
            let scheme = if cfg.server.tls_cert_secret.is_some() {
                "https"
            } else {
                "http"
            };
            format!("{scheme}://{}", cfg.server.listen.trim())
        }
    };
    let card = AgentCardConfig {
        name: cfg.federation.node_id.clone(),
        description: "Deterministic typed Graph Agent Protocol gateway".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_interfaces: vec![
            AgentInterface {
                url: base_url.clone(),
                protocol_binding: AgentProtocolBinding::HttpJson,
                protocol_version: A2A_PROTOCOL_VERSION.to_owned(),
                tenant: None,
            },
            AgentInterface {
                url: format!("{base_url}/a2a"),
                protocol_binding: AgentProtocolBinding::JsonRpc,
                protocol_version: A2A_PROTOCOL_VERSION.to_owned(),
                tenant: None,
            },
        ],
        provider_organization: Some("Graph Agent Protocol".to_owned()),
        provider_url: None,
    };
    A2aFacadeConfig {
        node_id: cfg.federation.node_id.clone(),
        max_hops: cfg.federation.max_hops.clamp(1, 16),
        resolve_top_k: 8,
        card,
        card_signing: None,
        max_request_bytes: usize::try_from(cfg.limits.max_request_body_bytes)
            .unwrap_or(512 * 1024)
            .min(512 * 1024),
    }
}

/// Object-safe wrapper adapting an arbitrary `Arc<dyn A2aTaskBackend>` for [`gap_a2a::inbound::A2aFacade`].
#[derive(Debug, Clone)]
pub struct DynA2aTaskBackend(Arc<dyn A2aTaskBackend>);

impl DynA2aTaskBackend {
    /// Wraps a dynamic [`A2aTaskBackend`].
    #[must_use]
    pub fn new(inner: Arc<dyn A2aTaskBackend>) -> Self {
        Self(inner)
    }
}

impl A2aTaskBackend for DynA2aTaskBackend {
    fn submit_gapql<'a>(
        &'a self,
        ctx: &'a RequestContext,
        gapql: String,
        variables: Option<JsonValue>,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        self.0.submit_gapql(ctx, gapql, variables, req)
    }

    fn resume_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        self.0.resume_task(ctx, task_id, req)
    }

    fn get_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Option<A2aTask>>> {
        self.0.get_task(ctx, task_id)
    }

    fn list_tasks<'a>(
        &'a self,
        ctx: &'a RequestContext,
        context_id: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, GapResult<Vec<A2aTask>>> {
        self.0.list_tasks(ctx, context_id, limit)
    }

    fn cancel_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        self.0.cancel_task(ctx, task_id)
    }

    fn subscribe_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Vec<A2aStreamEvent>>> {
        self.0.subscribe_task(ctx, task_id)
    }

    fn record_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task: A2aTask,
    ) -> BoxFuture<'a, GapResult<()>> {
        self.0.record_task(ctx, task)
    }

    fn handle_text_message<'a>(
        &'a self,
        ctx: &'a RequestContext,
        intent: &'a str,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<Option<A2aTask>>> {
        self.0.handle_text_message(ctx, intent, req)
    }
}

/// Host-supplied dual-mode text-agent callback invoked for natural-language `{ text }`
/// A2A requests while structured `{ gapql }` requests continue executing deterministically
/// through [`TaskEngine`] (`CMP-029`, `ADR-047`).
///
/// Returning `Ok(None)` preserves the default `CMP-021` `gap.resolve` flow. Returning
/// `Ok(Some(task))` instructs [`gap_a2a::inbound::A2aFacade`] to stamp `INV-20` trace
/// metadata and persist `task` in [`ServerA2aTaskBackend`] for `GetTask`/`ListTasks` and
/// continuation via `message.taskId`.
pub trait A2aTextAgentHandler: Send + Sync + fmt::Debug {
    /// Handles a natural-language `{ text }` A2A request, optionally producing an [`A2aTask`].
    fn handle_text_message<'a>(
        &'a self,
        ctx: &'a RequestContext,
        intent: &'a str,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<Option<A2aTask>>>;
}

/// Production [`A2aTaskBackend`] delegating `data.gapql` tasks to [`TaskEngine`] and storing
/// resolution/clarification tasks partitioned by `ctx.tenant_scope()` (`CMP-021`, `CMP-024`, `CMP-029`, `INV-09`).
pub struct ServerA2aTaskBackend {
    task_engine: Arc<TaskEngine>,
    clock: Arc<dyn Clock>,
    recorded: Mutex<BTreeMap<(TenantId, String), A2aTask>>,
    text_agent: Option<Arc<dyn A2aTextAgentHandler>>,
    limits: gap_core::config::LimitsConfig,
}

impl fmt::Debug for ServerA2aTaskBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerA2aTaskBackend")
            .field("task_engine", &self.task_engine)
            .field("has_text_agent", &self.text_agent.is_some())
            .finish_non_exhaustive()
    }
}

impl ServerA2aTaskBackend {
    /// Creates a [`ServerA2aTaskBackend`] backed by `task_engine`.
    #[must_use]
    pub fn new(task_engine: Arc<TaskEngine>, clock: Arc<dyn Clock>) -> Self {
        Self {
            task_engine,
            clock,
            recorded: Mutex::new(BTreeMap::new()),
            text_agent: None,
            limits: gap_core::config::LimitsConfig::default(),
        }
    }

    /// Overrides the [`gap_core::config::LimitsConfig`] enforced by `submit_gapql` pre-validation.
    #[must_use]
    pub fn with_limits(mut self, limits: gap_core::config::LimitsConfig) -> Self {
        self.limits = limits;
        self
    }

    /// Attaches an optional [`A2aTextAgentHandler`] for natural-language `{ text }` A2A requests
    /// (`CMP-029`, `ADR-047`).
    #[must_use]
    pub fn with_text_agent(mut self, handler: Arc<dyn A2aTextAgentHandler>) -> Self {
        self.text_agent = Some(handler);
        self
    }

    fn task_view_to_a2a(
        view: &TaskView,
        trace: Option<&TraceExtension>,
        history: Vec<A2aMessage>,
    ) -> GapResult<A2aTask> {
        let mut artifacts: Vec<A2aArtifact> = Vec::new();
        for art in &view.artifacts {
            let mut parts = Vec::new();
            if let Some(ref data) = art.data {
                let sec_json = serde_to_sec_json(data)?;
                parts.push(A2aPart::Data {
                    data: sec_json,
                    media_type: art.media_type.clone(),
                    metadata: BTreeMap::new(),
                });
            }
            if parts.is_empty() {
                parts.push(A2aPart::Text {
                    text: art.uri.clone().unwrap_or_else(|| art.id.clone()),
                    metadata: BTreeMap::new(),
                });
            }
            artifacts.push(A2aArtifact {
                artifact_id: art.id.clone(),
                name: art.name.clone(),
                description: None,
                parts,
                metadata: BTreeMap::new(),
                extensions: Vec::new(),
            });
        }
        if artifacts.is_empty() {
            for step in &view.steps {
                if let Some(ref result) = step.result {
                    let sec_json = serde_to_sec_json(result)?;
                    artifacts.push(A2aArtifact {
                        artifact_id: format!("art-{}-{}", view.id, step.id),
                        name: Some(step.id.clone()),
                        description: None,
                        parts: vec![A2aPart::Data {
                            data: sec_json,
                            media_type: "application/json".to_owned(),
                            metadata: BTreeMap::new(),
                        }],
                        metadata: BTreeMap::new(),
                        extensions: Vec::new(),
                    });
                }
            }
        }
        let message = view.error.as_ref().map(|err| A2aMessage {
            message_id: format!("msg-err-{}", view.id),
            context_id: view.context_id.clone(),
            task_id: Some(view.id.to_string()),
            role: A2aRole::Agent,
            parts: vec![A2aPart::Text {
                text: format!("{}: {}", err.code, err.message),
                metadata: BTreeMap::new(),
            }],
            metadata: BTreeMap::new(),
            extensions: Vec::new(),
            reference_task_ids: Vec::new(),
        });
        let mut metadata = BTreeMap::new();
        if let Some(t) = trace {
            t.insert_into(&mut metadata);
        }
        Ok(A2aTask {
            id: view.id.to_string(),
            context_id: view
                .context_id
                .clone()
                .unwrap_or_else(|| format!("a2a-ctx-{}", view.id)),
            status: A2aTaskStatus {
                state: task_status_to_a2a_state(view.state),
                message,
                timestamp: Some(view.updated_at),
            },
            artifacts,
            history,
            metadata,
        })
    }
}

impl A2aTaskBackend for ServerA2aTaskBackend {
    fn submit_gapql<'a>(
        &'a self,
        ctx: &'a RequestContext,
        gapql: String,
        variables: Option<JsonValue>,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        Box::pin(async move {
            let vars_serde = match variables {
                Some(ref v) => sec_json_to_serde(v)?,
                None => serde_json::Value::Null,
            };
            gap_ql::check_raw_gapql_with_vars_pre_validation_limits_at_depth(
                &gapql,
                vars_serde.as_object(),
                &self.limits,
                1,
            )?;
            let input = SubmitTaskInput {
                context_id: req.message.context_id.clone(),
                goal: None,
                strategy: TaskStrategy::Single,
                steps: vec![TaskStepSpec::gapql("step-0", gapql, vars_serde)],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            };
            let view = if req.return_immediately {
                self.task_engine.gap_submit_task(ctx, input)?
            } else {
                self.task_engine.submit_and_run(ctx, input).await?
            };
            Self::task_view_to_a2a(&view, Some(&req.trace), vec![req.message.clone()])
        })
    }

    fn resume_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        Box::pin(async move {
            let tenant = ctx.tenant_scope().tenant().clone();
            let mut guard = self
                .recorded
                .lock()
                .map_err(|_| GapError::new(ErrorCode::Internal, "A2A recorded store poisoned"))?;
            let task = guard
                .get_mut(&(tenant, task_id.to_owned()))
                .ok_or_else(|| {
                    GapError::new(
                        ErrorCode::TaskNotFound,
                        format!("task `{task_id}` not found"),
                    )
                })?;
            if task.status.state != A2aTaskState::InputRequired {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "task `{task_id}` is in state {} and cannot accept continuation input",
                        task.status.state.as_wire_str()
                    ),
                ));
            }
            if let Some(ref cid) = req.message.context_id
                && *cid != task.context_id
            {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "continuation message.contextId does not match task contextId",
                ));
            }
            task.history.push(req.message.clone());
            req.trace.insert_into(&mut task.metadata);
            task.status = A2aTaskStatus {
                state: A2aTaskState::Completed,
                message: Some(A2aMessage {
                    message_id: format!("msg-resume-{}", req.message.message_id),
                    context_id: Some(task.context_id.clone()),
                    task_id: Some(task.id.clone()),
                    role: A2aRole::Agent,
                    parts: vec![A2aPart::Text {
                        text: "input accepted; task completed".to_owned(),
                        metadata: BTreeMap::new(),
                    }],
                    metadata: BTreeMap::new(),
                    extensions: Vec::new(),
                    reference_task_ids: Vec::new(),
                }),
                timestamp: Some(self.clock.now_timestamp()),
            };
            Ok(task.clone())
        })
    }

    fn get_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Option<A2aTask>>> {
        Box::pin(async move {
            {
                let guard = self.recorded.lock().map_err(|_| {
                    GapError::new(ErrorCode::Internal, "A2A recorded store poisoned")
                })?;
                if let Some(task) =
                    guard.get(&(ctx.tenant_scope().tenant().clone(), task_id.to_owned()))
                {
                    return Ok(Some(task.clone()));
                }
            }
            let Ok(tid) = task_id.parse::<gap_core::ids::TaskId>() else {
                return Ok(None);
            };
            match self.task_engine.gap_task(ctx, tid)? {
                Some(view) => Ok(Some(Self::task_view_to_a2a(&view, None, Vec::new())?)),
                None => Ok(None),
            }
        })
    }

    fn list_tasks<'a>(
        &'a self,
        ctx: &'a RequestContext,
        context_id: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, GapResult<Vec<A2aTask>>> {
        Box::pin(async move {
            let mut out = Vec::new();
            let tenant = ctx.tenant_scope().tenant().clone();
            {
                let guard = self.recorded.lock().map_err(|_| {
                    GapError::new(ErrorCode::Internal, "A2A recorded store poisoned")
                })?;
                for ((t, _), task) in guard.iter() {
                    if *t == tenant && context_id.is_none_or(|cid| task.context_id == cid) {
                        out.push(task.clone());
                        if out.len() >= limit {
                            return Ok(out);
                        }
                    }
                }
            }
            let filter = TaskListFilter {
                states: None,
                context_id: context_id.map(ToOwned::to_owned),
                first: Some(limit.saturating_sub(out.len()).max(1)),
                after: None,
            };
            let conn = self.task_engine.gap_tasks(ctx, &filter)?;
            for view in conn.nodes {
                if out.len() >= limit {
                    break;
                }
                out.push(Self::task_view_to_a2a(&view, None, Vec::new())?);
            }
            Ok(out)
        })
    }

    fn cancel_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        Box::pin(async move {
            {
                let mut guard = self.recorded.lock().map_err(|_| {
                    GapError::new(ErrorCode::Internal, "A2A recorded store poisoned")
                })?;
                if let Some(task) =
                    guard.get_mut(&(ctx.tenant_scope().tenant().clone(), task_id.to_owned()))
                {
                    if !task.status.state.is_terminal() {
                        task.status = A2aTaskStatus {
                            state: A2aTaskState::Canceled,
                            message: None,
                            timestamp: Some(self.clock.now_timestamp()),
                        };
                    }
                    return Ok(task.clone());
                }
            }
            let tid = task_id.parse::<gap_core::ids::TaskId>().map_err(|_| {
                GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                )
            })?;
            match self
                .task_engine
                .gap_cancel_task(ctx, tid, Some("a2a cancel"))
                .await
            {
                Ok(view) => Self::task_view_to_a2a(&view, None, Vec::new()),
                Err(err) if err.code() == ErrorCode::TaskInvalidState => {
                    match self.task_engine.gap_task(ctx, tid)? {
                        Some(view) => Self::task_view_to_a2a(&view, None, Vec::new()),
                        None => Err(GapError::new(
                            ErrorCode::TaskNotFound,
                            format!("task `{task_id}` not found"),
                        )),
                    }
                }
                Err(err) => Err(err),
            }
        })
    }

    fn subscribe_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Vec<A2aStreamEvent>>> {
        Box::pin(async move {
            let Some(task) = self.get_task(ctx, task_id).await? else {
                return Err(GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                ));
            };
            let mut events = vec![
                A2aStreamEvent::Task(task.clone()),
                A2aStreamEvent::StatusUpdate {
                    task_id: task.id.clone(),
                    context_id: task.context_id.clone(),
                    status: task.status.clone(),
                    metadata: BTreeMap::new(),
                },
            ];
            for (idx, artifact) in task.artifacts.iter().enumerate() {
                events.push(A2aStreamEvent::ArtifactUpdate {
                    task_id: task.id.clone(),
                    context_id: task.context_id.clone(),
                    artifact: artifact.clone(),
                    append: false,
                    last_chunk: idx + 1 == task.artifacts.len(),
                    metadata: BTreeMap::new(),
                });
            }
            Ok(events)
        })
    }

    fn record_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task: A2aTask,
    ) -> BoxFuture<'a, GapResult<()>> {
        Box::pin(async move {
            let mut guard = self
                .recorded
                .lock()
                .map_err(|_| GapError::new(ErrorCode::Internal, "A2A recorded store poisoned"))?;
            const MAX_RECORDED_A2A_TASKS: usize = 4_096;
            while guard.len() >= MAX_RECORDED_A2A_TASKS {
                if let Some(oldest_key) = guard.keys().next().cloned() {
                    guard.remove(&oldest_key);
                } else {
                    break;
                }
            }
            guard.insert((ctx.tenant_scope().tenant().clone(), task.id.clone()), task);
            Ok(())
        })
    }

    fn handle_text_message<'a>(
        &'a self,
        ctx: &'a RequestContext,
        intent: &'a str,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<Option<A2aTask>>> {
        Box::pin(async move {
            let Some(ref agent) = self.text_agent else {
                return Ok(None);
            };
            agent.handle_text_message(ctx, intent, req).await
        })
    }
}

/// Object-safe transport for delegated branch task RPCs (`start_task`, `get_task`, `cancel_task`)
/// supporting both gRPC [`GrpcClient`] and zero-spawn [`InProcessTaskTransport`] (`FED-014`, `CMP-024`).
pub trait TaskStepTransport: Send + Sync + fmt::Debug {
    /// Starts a remote or in-process long-running branch task.
    fn start_task<'a>(
        &'a self,
        request: StartTaskRequest,
        metadata: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, NgcResult<ProtoTaskStatus>>;

    /// Polls the status of a delegated branch task.
    fn get_task<'a>(
        &'a self,
        request: GetTaskRequest,
        metadata: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, NgcResult<ProtoTaskStatus>>;

    /// Requests cooperative cancellation of a delegated branch task.
    fn cancel_task<'a>(
        &'a self,
        request: CancelTaskRequest,
        metadata: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, NgcResult<ProtoTaskStatus>>;
}

impl TaskStepTransport for GrpcClient {
    fn start_task<'a>(
        &'a self,
        request: StartTaskRequest,
        metadata: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, NgcResult<ProtoTaskStatus>> {
        Box::pin(self.start_task_with_metadata(request, metadata))
    }

    fn get_task<'a>(
        &'a self,
        request: GetTaskRequest,
        metadata: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, NgcResult<ProtoTaskStatus>> {
        Box::pin(self.get_task_with_metadata(request, metadata))
    }

    fn cancel_task<'a>(
        &'a self,
        request: CancelTaskRequest,
        metadata: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, NgcResult<ProtoTaskStatus>> {
        Box::pin(self.cancel_task_with_metadata(request, metadata))
    }
}

/// Zero-spawn direct in-process [`TaskStepTransport`] dispatching task RPCs directly to
/// [`ServerCore`] without tonic/HTTP2 framing (`FED-014`, `ADR-047`).
pub struct InProcessTaskTransport<C: Connector> {
    core: Arc<ServerCore<C>>,
}

impl<C: Connector> Clone for InProcessTaskTransport<C> {
    fn clone(&self) -> Self {
        Self {
            core: Arc::clone(&self.core),
        }
    }
}

impl<C: Connector> fmt::Debug for InProcessTaskTransport<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InProcessTaskTransport")
            .finish_non_exhaustive()
    }
}

impl<C: Connector> InProcessTaskTransport<C> {
    /// Wraps an initialized [`ServerCore`] for direct in-process delegated task execution.
    #[must_use]
    pub fn new(core: Arc<ServerCore<C>>) -> Self {
        Self { core }
    }
}

impl<C: Connector + 'static> TaskStepTransport for InProcessTaskTransport<C> {
    fn start_task<'a>(
        &'a self,
        request: StartTaskRequest,
        metadata: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, NgcResult<ProtoTaskStatus>> {
        Box::pin(
            self.core
                .start_task(request, metadata.clone(), CancellationToken::new()),
        )
    }

    fn get_task<'a>(
        &'a self,
        request: GetTaskRequest,
        metadata: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, NgcResult<ProtoTaskStatus>> {
        Box::pin(
            self.core
                .get_task(request, metadata.clone(), CancellationToken::new()),
        )
    }

    fn cancel_task<'a>(
        &'a self,
        request: CancelTaskRequest,
        metadata: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, NgcResult<ProtoTaskStatus>> {
        Box::pin(
            self.core
                .cancel_task(request, metadata.clone(), CancellationToken::new()),
        )
    }
}

/// [`DelegatedStepClient`] dispatching `TaskStepKind::Delegate` steps to registered branch
/// [`TaskStepTransport`] instances (`CMP-024`, `RUN-082`, `INV-15`, `INV-20`, `FED-014`).
#[derive(Debug, Clone, Default)]
pub struct ConnectorDelegatedStepClient {
    clients: Arc<arc_swap::ArcSwap<BTreeMap<String, Arc<dyn TaskStepTransport>>>>,
}

impl ConnectorDelegatedStepClient {
    /// Builds a [`ConnectorDelegatedStepClient`] keyed by branch ID from [`GrpcClient`] instances.
    #[must_use]
    pub fn new(clients: BTreeMap<String, GrpcClient>) -> Self {
        let wrapped = clients
            .into_iter()
            .map(|(k, v)| (k, Arc::new(v) as Arc<dyn TaskStepTransport>))
            .collect();
        Self {
            clients: Arc::new(arc_swap::ArcSwap::from_pointee(wrapped)),
        }
    }

    /// Builds a [`ConnectorDelegatedStepClient`] keyed by branch ID from erased [`TaskStepTransport`]s.
    #[must_use]
    pub fn from_transports(transports: BTreeMap<String, Arc<dyn TaskStepTransport>>) -> Self {
        Self {
            clients: Arc::new(arc_swap::ArcSwap::from_pointee(transports)),
        }
    }

    /// Atomically inserts or replaces a branch delegated task transport (`FED-014`).
    pub fn upsert(&self, branch_id: impl Into<String>, transport: Arc<dyn TaskStepTransport>) {
        let key = branch_id.into();
        self.clients.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(key.clone(), Arc::clone(&transport));
            next
        });
    }

    /// Looks up the active [`TaskStepTransport`] for `branch_id` without locking (`FED-014`).
    #[must_use]
    pub fn get(&self, branch_id: &str) -> Option<Arc<dyn TaskStepTransport>> {
        self.clients.load_full().get(branch_id).cloned()
    }

    /// Atomically removes a branch delegated task transport (`FED-014`).
    pub fn remove(&self, branch_id: &str) -> Option<Arc<dyn TaskStepTransport>> {
        let mut removed = None;
        self.clients.rcu(|current| {
            let mut next = (**current).clone();
            removed = next.remove(branch_id);
            next
        });
        removed
    }

    fn call_context(ctx: &RequestContext) -> CallContext {
        CallContext {
            tenant_id: ctx.tenant_scope().tenant().as_str().to_owned(),
            request_id: ctx.request_id.to_string(),
            traceparent: ctx.trace.traceparent(),
            deadline_unix_ms: 0,
            remaining_cost_units: ctx.budget.remaining_cost_units,
            principal: None, // Never forward caller credentials downstream (`INV-15`).
            hop_count: u32::from(ctx.hop),
            trace_path: ctx.trace.path.clone(),
            idempotency_key: ctx
                .idempotency_key
                .as_ref()
                .map(|k| k.as_str().to_owned())
                .unwrap_or_default(),
            snapshot_generation: ctx.snapshot.generation,
        }
    }

    fn trace_metadata(ctx: &RequestContext) -> BTreeMap<String, String> {
        let mut meta = BTreeMap::new();
        meta.insert(SCOPE_HOP_HEADER.to_owned(), ctx.hop.to_string());
        if !ctx.trace.path.is_empty() {
            meta.insert(SCOPE_TRACE_PATH_HEADER.to_owned(), ctx.trace.path.join(","));
        }
        meta
    }

    fn proto_status_to_delegate(status: ProtoTaskStatus) -> DelegateStartResult {
        let state =
            match ProtoTaskState::try_from(status.state).unwrap_or(ProtoTaskState::Unspecified) {
                ProtoTaskState::Submitted => TaskStatus::Submitted,
                ProtoTaskState::Working => TaskStatus::Working,
                ProtoTaskState::InputRequired => TaskStatus::InputRequired,
                ProtoTaskState::AuthRequired => TaskStatus::AuthRequired,
                ProtoTaskState::Completed => TaskStatus::Completed,
                ProtoTaskState::Canceled => TaskStatus::Canceled,
                ProtoTaskState::Rejected => TaskStatus::Rejected,
                ProtoTaskState::Failed | ProtoTaskState::Unspecified => TaskStatus::Failed,
            };
        let mut artifacts = Vec::with_capacity(status.artifacts.len());
        let mut primary_data = None;
        for art in status.artifacts {
            let data = art.data.as_ref().and_then(|s| proto_to_json_value(s).ok());
            if primary_data.is_none() {
                primary_data.clone_from(&data);
            }
            artifacts.push(TaskArtifactView {
                id: art.id,
                name: (!art.name.is_empty()).then_some(art.name),
                media_type: art.media_type,
                data,
                uri: (!art.uri.is_empty()).then_some(art.uri),
                sha256: (!art.sha256.is_empty()).then_some(art.sha256),
            });
        }
        let result = if state == TaskStatus::Completed {
            primary_data.or_else(|| {
                if status.message.is_empty() {
                    Some(serde_json::Value::Null)
                } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(&status.message) {
                    Some(v)
                } else {
                    Some(serde_json::Value::String(status.message.clone()))
                }
            })
        } else {
            None
        };
        let error = status.error.map(|e| TaskErrorView {
            code: e.code.to_string(),
            message: e.message,
            retryable: e.retryable,
            reason: None,
        });
        DelegateStartResult {
            remote_task_id: status.task_id,
            status: state,
            result,
            error,
            artifacts,
        }
    }
}

impl DelegatedStepClient for ConnectorDelegatedStepClient {
    fn start_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        branch: &'a str,
        operation: &'a str,
        context_id: Option<&'a str>,
        message: &'a serde_json::Value,
        expect_artifacts: &'a [String],
        cancel: CancellationToken,
    ) -> TaskFuture<'a, DelegateStartResult> {
        Box::pin(async move {
            let clients = self.clients.load_full();
            let Some(client) = clients.get(branch).cloned() else {
                return Err(GapError::new(
                    ErrorCode::BranchUnavailable,
                    format!("no task-capable connector registered for delegated branch `{branch}`"),
                ));
            };
            let struct_val = match message {
                serde_json::Value::Object(_) => Some(
                    proto_from_json_value::<prost_types::Struct>(message.clone())
                        .map_err(ngc_info_to_gap_error)?,
                ),
                serde_json::Value::Null => None,
                other => {
                    let wrapped = serde_json::json!({ "value": other });
                    Some(
                        proto_from_json_value::<prost_types::Struct>(wrapped)
                            .map_err(ngc_info_to_gap_error)?,
                    )
                }
            };
            let req = StartTaskRequest {
                ctx: Some(Self::call_context(ctx)),
                operation: operation.to_owned(),
                message: struct_val,
                context_id: context_id.unwrap_or_default().to_owned(),
                expect_artifacts: expect_artifacts.to_vec(),
            };
            let meta = Self::trace_metadata(ctx);
            let status = tokio::select! {
                () = cancel.cancelled() => {
                    return Err(GapError::new(ErrorCode::Cancelled, "delegated step canceled"));
                }
                res = client.start_task(req, &meta) => res.map_err(ngc_info_to_gap_error)?,
            };
            Ok(Self::proto_status_to_delegate(status))
        })
    }

    fn get_remote_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        branch: &'a str,
        remote_task_id: &'a str,
    ) -> TaskFuture<'a, DelegateStartResult> {
        Box::pin(async move {
            let clients = self.clients.load_full();
            let Some(client) = clients.get(branch).cloned() else {
                return Err(GapError::new(
                    ErrorCode::BranchUnavailable,
                    format!("no task-capable connector registered for delegated branch `{branch}`"),
                ));
            };
            let req = GetTaskRequest {
                ctx: Some(Self::call_context(ctx)),
                task_id: remote_task_id.to_owned(),
            };
            let meta = Self::trace_metadata(ctx);
            let status = client
                .get_task(req, &meta)
                .await
                .map_err(ngc_info_to_gap_error)?;
            Ok(Self::proto_status_to_delegate(status))
        })
    }

    fn cancel_remote_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        branch: &'a str,
        remote_task_id: &'a str,
        reason: Option<&'a str>,
    ) -> TaskFuture<'a, TaskStatus> {
        Box::pin(async move {
            let clients = self.clients.load_full();
            let Some(client) = clients.get(branch).cloned() else {
                return Err(GapError::new(
                    ErrorCode::BranchUnavailable,
                    format!("no task-capable connector registered for delegated branch `{branch}`"),
                ));
            };
            let req = CancelTaskRequest {
                ctx: Some(Self::call_context(ctx)),
                task_id: remote_task_id.to_owned(),
                reason: reason.unwrap_or_default().to_owned(),
            };
            let meta = Self::trace_metadata(ctx);
            let status = client
                .cancel_task(req, &meta)
                .await
                .map_err(ngc_info_to_gap_error)?;
            Ok(Self::proto_status_to_delegate(status).status)
        })
    }
}

fn ngc_info_to_gap_error(err: NgcErrorInfo) -> GapError {
    if err.message().contains("GAP_LOOP_DETECTED") {
        return GapError::new(ErrorCode::LoopDetected, err.message().to_owned());
    }
    if err.message().contains("GAP_HOP_LIMIT") {
        return GapError::new(ErrorCode::HopLimit, err.message().to_owned());
    }
    let code = match err.code {
        NgcErrorCode::InvalidArgument => ErrorCode::ValidationError,
        NgcErrorCode::NotFound => ErrorCode::TaskNotFound,
        NgcErrorCode::PermissionDenied => ErrorCode::Forbidden,
        NgcErrorCode::Unauthenticated => ErrorCode::Unauthenticated,
        NgcErrorCode::ResourceExhausted => ErrorCode::RateLimited,
        NgcErrorCode::FailedPrecondition => ErrorCode::BranchError,
        NgcErrorCode::Unavailable => ErrorCode::Overloaded,
        NgcErrorCode::DeadlineExceeded => ErrorCode::DeadlineExceeded,
        NgcErrorCode::Cancelled => ErrorCode::Cancelled,
        NgcErrorCode::Unimplemented => ErrorCode::UnsupportedFeature,
        NgcErrorCode::Conflict => ErrorCode::IdempotencyConflict,
        NgcErrorCode::UpstreamError | NgcErrorCode::Internal | NgcErrorCode::Unspecified => {
            ErrorCode::BranchError
        }
    };
    GapError::new(code, err.message().to_owned())
}

const fn task_status_to_a2a_state(state: TaskStatus) -> A2aTaskState {
    match state {
        TaskStatus::Submitted => A2aTaskState::Submitted,
        TaskStatus::Working => A2aTaskState::Working,
        TaskStatus::Completed => A2aTaskState::Completed,
        TaskStatus::Failed => A2aTaskState::Failed,
        TaskStatus::Canceled => A2aTaskState::Canceled,
        TaskStatus::InputRequired => A2aTaskState::InputRequired,
        TaskStatus::Rejected => A2aTaskState::Rejected,
        TaskStatus::AuthRequired => A2aTaskState::AuthRequired,
    }
}

fn serde_to_sec_json(val: &serde_json::Value) -> GapResult<JsonValue> {
    let raw = serde_json::to_string(val).map_err(|err| {
        GapError::new(
            ErrorCode::Internal,
            format!("JSON serialization failed: {err}"),
        )
    })?;
    JsonValue::parse(&raw)
}

fn sec_json_to_serde(val: &JsonValue) -> GapResult<serde_json::Value> {
    serde_json::from_str(&val.to_jcs_string()).map_err(|err| {
        GapError::new(
            ErrorCode::Internal,
            format!("JSON conversion failed: {err}"),
        )
    })
}

/// Builds the public, fingerprint-free [`RuntimeProfile`] attached to the served A2A
/// `AgentCard` (`PROF-001`..`PROF-004`, `ADR-060`).
///
/// Omits [`GAP_FLEET_INTROSPECTION_EXT_URI`] whenever `runtime_profile == Lite` or
/// `[a2a.fleet_introspection].enabled == false`, and never includes hostnames, GPU/CPU models,
/// branch paths, or secrets.
#[must_use]
pub fn build_runtime_profile(cfg: &GapConfig) -> RuntimeProfile {
    let mut extensions = vec![
        GAP_TRACE_EXT_URI.to_owned(),
        GAP_RUNTIME_PROFILE_EXT_URI.to_owned(),
    ];
    if cfg.a2a.effective_fleet_introspection_enabled() {
        extensions.push(GAP_FLEET_INTROSPECTION_EXT_URI.to_owned());
    }
    RuntimeProfile {
        profile: cfg.a2a.runtime_profile,
        execution_class: ExecutionClass::Deterministic,
        locality: LocalityClass::LocalOnly,
        cost_tier: CostTier::Free,
        latency_slo_ms: None,
        reliability_bps: None,
        capabilities: RuntimeCapabilities::default(),
        extensions,
        notes: None,
    }
}

/// Fail-closed Cedar [`FleetAuthorizer`] gating `GET /a2a/v1/fleet/runtime` (`PROF-006`, `INV-04`).
///
/// Evaluates `AuthzAction::AdminSchema` against a [`gap_sec::authz::ResourceKind::Element`] resource
/// carrying `id = action` (`"inspect_fleet_runtime"`), `branch = "fleet_runtime"`,
/// `group = "fleet"`, `classification = "fleet_runtime"`, `sideEffect = NONE`,
/// `status = ACTIVE`, `tenant = target_tenant`, and `trust = max_trust_tier`.
/// Returns `Ok(false)` when no [`gap_sec::authz::PolicyStore`] is loaded (fail-closed).
#[derive(Debug, Clone)]
pub struct ServerFleetAuthorizer {
    policy_store: Option<Arc<gap_sec::authz::PolicyStore>>,
    max_trust_tier: gap_core::snapshot::TrustTier,
}

impl ServerFleetAuthorizer {
    /// Constructs a Cedar-backed [`ServerFleetAuthorizer`].
    #[must_use]
    pub fn new(
        policy_store: Option<Arc<gap_sec::authz::PolicyStore>>,
        max_trust_tier: gap_core::snapshot::TrustTier,
    ) -> Self {
        Self {
            policy_store,
            max_trust_tier,
        }
    }
}

impl FleetAuthorizer for ServerFleetAuthorizer {
    fn authorize_inspect_fleet_runtime(
        &self,
        ctx: &RequestContext,
        target_tenant: &TenantId,
        action: &str,
    ) -> GapResult<bool> {
        if self.max_trust_tier == gap_core::snapshot::TrustTier::T2 {
            return Ok(false);
        }
        let Some(ref ps) = self.policy_store else {
            return Ok(false);
        };
        let policy = ps.pin();
        let authz_ctx = gap_sec::authz::AuthzContext::minimal(ctx.principal.tenant.clone());
        let mut res = gap_sec::authz::ResourceAttributes::operation(
            action,
            target_tenant.clone(),
            "fleet_runtime",
            self.max_trust_tier,
            gap_core::snapshot::SideEffectLevel::None,
        );
        res.kind = gap_sec::authz::ResourceKind::Element;
        res.group = "fleet".to_owned();
        res.classification = "fleet_runtime".to_owned();
        res.status = gap_core::snapshot::BranchStatus::Active;
        let eval = policy.evaluate_principal(
            &ctx.principal,
            gap_sec::authz::AuthzAction::AdminSchema,
            &res,
            &authz_ctx,
        );
        Ok(eval.decision == gap_sec::authz::DecisionKind::Allow)
    }
}

/// Default local-node [`FleetRuntimeProvider`] emitting one sanitized `T0` descriptor scoped to
/// `ctx.tenant_scope()` (`PROF-005`..`PROF-007`, `INV-09`).
#[derive(Debug, Clone)]
pub struct ServerFleetRuntimeProvider {
    node_id: String,
    profile: A2aRuntimeProfile,
    redactor: Arc<Redactor>,
}

impl ServerFleetRuntimeProvider {
    /// Constructs a local-node [`ServerFleetRuntimeProvider`].
    #[must_use]
    pub fn new(node_id: impl Into<String>, profile: A2aRuntimeProfile) -> Self {
        Self {
            node_id: node_id.into(),
            profile,
            redactor: Arc::new(Redactor::new()),
        }
    }

    /// Attaches a shared secret [`Redactor`] used when sanitizing the emitted descriptor (`PROF-007`).
    #[must_use]
    pub fn with_redactor(mut self, redactor: Arc<Redactor>) -> Self {
        self.redactor = redactor;
        self
    }
}

impl FleetRuntimeProvider for ServerFleetRuntimeProvider {
    fn collect_fleet_runtimes<'a>(
        &'a self,
        ctx: &'a RequestContext,
    ) -> BoxFuture<'a, GapResult<Vec<FleetRuntimeDescriptor>>> {
        let profile_label = match self.profile {
            A2aRuntimeProfile::Lite => "lite",
            A2aRuntimeProfile::Enterprise => "enterprise",
        };
        let desc = FleetRuntimeDescriptor {
            node_id: self.node_id.clone(),
            tenant_id: ctx.tenant_scope().tenant().clone(),
            trust_tier: gap_core::snapshot::TrustTier::T0,
            provider: "gap-gateway".to_owned(),
            model_family: "deterministic".to_owned(),
            parameter_class: "none".to_owned(),
            quantization: None,
            context_window: 0,
            sampling_bounds: None,
            hardware_load: FleetHardwareLoad::default(),
            description: Some(format!("GAP gateway runtime ({profile_label})")),
        }
        .sanitized_with_redactor(&self.redactor);
        Box::pin(async move { Ok(vec![desc]) })
    }
}
