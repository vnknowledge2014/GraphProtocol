//! Sandboxed, allow-listed CLI [`Connector`] implementation (`CMP-060`, `SEC-061`, `SEC-070`, `NGC-082`).

use std::collections::BTreeMap;
use std::future::{Future, ready};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::foreach::{ForeachConfig, foreach};
use gap_ngc_sdk::json::{from_json_str, to_json_string};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    ApprovalProof, CallContext, Capabilities, ConnectorDescription, DescribeRequest,
    DescribeResponse, HealthRequest, HealthResponse, MutateRequest, MutateResponse,
    MutationOutcome, OpKind, OperationDescriptor, Protocol, QueryRequest, QueryResponse,
    RowSetChunk, ServingStatus, SideEffectHint, VariableSet,
};
use gap_sec::authn::crypto::{
    Ed25519VerifyingKey, base64url_decode, blake3_hash, ct_eq, hex_encode, sha256,
};
use gap_sec::authn::json::JsonValue;
use gap_sec::sandbox::{SandboxError, SandboxLauncher, SandboxProfile};
use gap_sec::vault::Redactor;

use crate::template::ArgvTemplate;

const APPROVAL_PROOF_DOMAIN: &[u8] = b"gap-approval-v1";
const MAX_APPROVAL_AGE_SECS: i64 = 300;
const MAX_BLOCKING_WORKERS: usize = 64;
static ACTIVE_BLOCKING_WORKERS: AtomicUsize = AtomicUsize::new(0);

/// Gateway caller authentication mode enforced by [`CliConnector`] (`NGC-082`).
///
/// `ctx.principal` carried inside protobuf `CallContext` is informational only and MUST NOT be
/// used as the sole authentication of GAP.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CliGatewayAuth {
    /// Permitted only on isolated local stdio / unit test benches where no shared token is configured.
    #[default]
    AllowLocalStdioUnauthenticated,
    /// Requires a matching gateway bearer credential inside [`CallScope::metadata`] (`authorization`).
    RequireBearerToken {
        /// Shared secret token presented as `Bearer <token>` in call metadata.
        expected_token: String,
    },
}

/// Declarative binding from an NGC operation name to a sandboxed CLI binary invocation (`CMP-060`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOperationSpec {
    /// Operation identifier exposed in `Describe`.
    pub name: String,
    /// Query vs Mutation.
    pub kind: OpKind,
    /// Static untrusted description shown in `Describe`.
    pub description: String,
    /// Deterministically declared side-effect classification (`ADR-015`).
    pub side_effect: SideEffectHint,
    /// Whether the CLI command is idempotent.
    pub idempotent: bool,
    /// Whether the template accepts `dry_run` on mutations.
    pub supports_dry_run: bool,
    /// Absolute path to the allow-listed executable (`SEC-061`).
    pub binary_path: PathBuf,
    /// Direct `argv` template (`CMP-060`: never passes through a shell).
    pub template: ArgvTemplate,
    /// Base sandbox profile applied per invocation (`SEC-070`).
    pub sandbox_profile: SandboxProfile,
    /// Host environment source map (only allow-listed keys are copied).
    pub env_source: BTreeMap<String, String>,
}

/// Configuration for [`CliConnector`].
#[derive(Debug, Clone)]
pub struct CliConnectorConfig {
    /// Connector instance identifier.
    pub connector_id: String,
    /// Connector semantic version.
    pub connector_version: String,
    /// GraphQL SDL schema snippet exported in `Describe`.
    pub schema_sdl: String,
    /// Sandbox launcher pre-loaded with [`gap_sec::manifest::ExecAllowList`].
    pub launcher: Arc<SandboxLauncher>,
    /// Gateway authentication rule (`NGC-082`).
    pub auth: CliGatewayAuth,
    /// Operation bindings indexed by operation name.
    pub operations: BTreeMap<String, CliOperationSpec>,
}

/// Allow-listed, sandboxed CLI Native Graph Connector (`CMP-060`, `SEC-070`, `NGC-082`).
#[derive(Clone)]
pub struct CliConnector {
    config: Arc<CliConnectorConfig>,
    spec_hash: String,
    approval_verifying_key: Option<Ed25519VerifyingKey>,
}

impl std::fmt::Debug for CliConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliConnector")
            .field("config", &self.config)
            .field("spec_hash", &self.spec_hash)
            .field(
                "has_approval_verifying_key",
                &self.approval_verifying_key.is_some(),
            )
            .finish()
    }
}

impl CliConnector {
    /// Constructs a [`CliConnector`] and computes its deterministic `spec_hash`.
    #[must_use]
    pub fn new(config: CliConnectorConfig) -> Self {
        let mut sig_input = format!(
            "{}:{}:{}",
            config.connector_id, config.connector_version, config.schema_sdl
        );
        for (name, op) in &config.operations {
            sig_input.push(';');
            sig_input.push_str(name);
            sig_input.push(':');
            sig_input.push_str(&op.binary_path.to_string_lossy());
        }
        let spec_hash = hex_encode(&sha256(sig_input.as_bytes()));
        Self {
            config: Arc::new(config),
            spec_hash,
            approval_verifying_key: None,
        }
    }

    /// Attaches an Ed25519 verifying key required for `SE_IRREVERSIBLE` CLI mutations.
    #[must_use]
    pub fn with_approval_verifying_key(mut self, key: Ed25519VerifyingKey) -> Self {
        self.approval_verifying_key = Some(key);
        self
    }

    /// Validates gateway call authentication metadata strictly independent of `ctx.principal` (`NGC-082`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] with `UNAUTHENTICATED` when gateway credentials are required and missing or invalid.
    pub fn verify_call_auth_metadata(
        &self,
        metadata: &BTreeMap<String, String>,
        _ctx_informational: Option<&CallContext>,
    ) -> NgcResult<()> {
        match &self.config.auth {
            CliGatewayAuth::AllowLocalStdioUnauthenticated => Ok(()),
            CliGatewayAuth::RequireBearerToken { expected_token } => {
                let raw_header = metadata
                    .get("authorization")
                    .or_else(|| metadata.get("Authorization"))
                    .ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::Unauthenticated,
                            "missing gateway authorization metadata (ctx.principal alone is informational, NGC-082)",
                        )
                    })?;
                let presented = raw_header
                    .strip_prefix("Bearer ")
                    .or_else(|| raw_header.strip_prefix("bearer "))
                    .ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::Unauthenticated,
                            "authorization metadata must use Bearer scheme",
                        )
                    })?;
                if !ct_eq(presented.as_bytes(), expected_token.as_bytes()) {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "invalid gateway authorization token",
                    ));
                }
                Ok(())
            }
        }
    }

    /// Synchronous helper implementing `Describe` (`NGC-010`, `NGC-082`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if caller gateway authentication fails.
    pub fn describe_with_metadata(
        &self,
        request: DescribeRequest,
        metadata: &BTreeMap<String, String>,
    ) -> NgcResult<DescribeResponse> {
        self.verify_call_auth_metadata(metadata, None)?;
        if !request.known_spec_hash.is_empty()
            && ct_eq(
                request.known_spec_hash.as_bytes(),
                self.spec_hash.as_bytes(),
            )
        {
            return Ok(DescribeResponse {
                not_modified: true,
                description: None,
            });
        }

        let operations = self
            .config
            .operations
            .values()
            .map(|op| OperationDescriptor {
                name: op.name.clone(),
                kind: op.kind as i32,
                description: op.description.clone(),
                input_schema: None,
                output_schema: None,
                side_effect_hint: op.side_effect as i32,
                idempotent_hint: op.idempotent,
                supports_dry_run: op.supports_dry_run,
                compensation_operation: String::new(),
                examples: Vec::new(),
                cost_weight: 1,
                pagination: 0,
                key_fields: Vec::new(),
                annotations: std::collections::HashMap::new(),
            })
            .collect();

        Ok(DescribeResponse {
            not_modified: false,
            description: Some(ConnectorDescription {
                connector_id: self.config.connector_id.clone(),
                connector_version: self.config.connector_version.clone(),
                ngc_version: NGC_WIRE_VERSION.to_owned(),
                protocol: Protocol::Cli as i32,
                spec_hash: self.spec_hash.clone(),
                capabilities: Some(Capabilities {
                    foreach_batch: true,
                    dry_run: true,
                    ..Capabilities::default()
                }),
                limits: None,
                schema_sdl: self.config.schema_sdl.clone(),
                operations,
                meta: None,
                auth: None,
            }),
        })
    }

    /// Synchronously executes one CLI operation into a parsed [`JsonValue`] (`CMP-060`, `NGC-082`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if auth fails, operation is unknown, arguments violate the template,
    /// or sandbox execution fails/times out/exceeds caps.
    pub fn execute_json_with_metadata(
        &self,
        operation: &str,
        arguments: &BTreeMap<String, JsonValue>,
        metadata: &BTreeMap<String, String>,
        ctx: Option<&CallContext>,
        max_timeout: Option<Duration>,
    ) -> NgcResult<JsonValue> {
        self.verify_call_auth_metadata(metadata, ctx)?;
        let op = self.config.operations.get(operation).ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                format!("unknown CLI operation `{operation}`"),
            )
        })?;
        execute_cli_spec(&self.config.launcher, op, arguments, max_timeout)
    }
}

impl Connector for CliConnector {
    fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> impl Future<Output = NgcResult<DescribeResponse>> + Send {
        ready(self.describe_with_metadata(request, &scope.metadata))
    }

    fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> impl Future<Output = NgcResult<BoxStream<QueryResponse>>> + Send {
        if let Err(err) = self.verify_call_auth_metadata(&scope.metadata, request.ctx.as_ref()) {
            return ready(Err(err));
        }
        if scope.cancel.is_cancelled() {
            return ready(Err(NgcErrorInfo::new(
                NgcErrorCode::Cancelled,
                "CLI query cancelled",
            )));
        }
        let Some(remaining) = scope
            .deadline
            .into_std()
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return ready(Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "CLI query deadline exceeded",
            )));
        };
        let Some(op) = self.config.operations.get(&request.operation).cloned() else {
            return ready(Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                format!("unknown CLI query operation `{}`", request.operation),
            )));
        };
        if op.kind == OpKind::Mutation {
            return ready(Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "operation `{}` is a mutation, use Mutate",
                    request.operation
                ),
            )));
        }

        let launcher = Arc::clone(&self.config.launcher);
        let base_args = match request.arguments.as_ref() {
            Some(st) => match to_json_string(st) {
                Ok(s) => JsonValue::parse(&s)
                    .ok()
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default(),
                Err(err) => return ready(Err(err)),
            },
            None => BTreeMap::new(),
        };
        let sets = if request.foreach.is_empty() {
            vec![VariableSet {
                index: 0,
                values: request.arguments,
            }]
        } else {
            request.foreach
        };

        let run_res = foreach(sets, ForeachConfig::new(16, 4), &scope, move |batch| {
            let launcher = Arc::clone(&launcher);
            let op = op.clone();
            let base_args = base_args.clone();
            async move {
                let mut results = Vec::with_capacity(batch.len());
                for item in batch {
                    let merged = to_json_string(&item).and_then(|json_str| {
                        let parsed = JsonValue::parse(&json_str).map_err(|err| {
                            NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                format!("invalid query argument struct: {err}"),
                            )
                        })?;
                        let mut args_map = base_args.clone();
                        let item_obj = parsed
                            .as_object()
                            .and_then(|root| root.get("values"))
                            .and_then(JsonValue::as_object)
                            .or_else(|| parsed.as_object());
                        if let Some(map) = item_obj {
                            for (k, v) in map {
                                args_map.insert(k.clone(), v.clone());
                            }
                        }
                        Ok(args_map)
                    });
                    let outcome = match merged {
                        Ok(args_map) => {
                            let l = Arc::clone(&launcher);
                            let op_c = op.clone();
                            run_blocking(move || {
                                let json_out =
                                    execute_cli_spec(&l, &op_c, &args_map, Some(remaining))?;
                                let chunk = parse_rows_chunk(&json_out)?;
                                Ok(chunk.rows)
                            })
                            .await
                        }
                        Err(err) => Err(err),
                    };
                    results.push(outcome);
                }
                Ok(results)
            }
        });

        ready(run_res.map(gap_ngc_sdk::foreach::ForeachRun::into_query_stream))
    }

    fn mutate(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> impl Future<Output = NgcResult<MutateResponse>> + Send {
        let this = self.clone();
        async move {
            this.verify_call_auth_metadata(&scope.metadata, request.ctx.as_ref())?;
            if scope.cancel.is_cancelled() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Cancelled,
                    "CLI mutation cancelled",
                ));
            }
            let Some(remaining) = scope
                .deadline
                .into_std()
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "CLI mutation deadline exceeded",
                ));
            };
            let op = this
                .config
                .operations
                .get(&request.operation)
                .cloned()
                .ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::NotFound,
                        format!("unknown CLI mutate operation `{}`", request.operation),
                    )
                })?;
            if op.kind != OpKind::Mutation {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "operation `{}` is not a mutation; refuse Mutate",
                        request.operation
                    ),
                ));
            }
            if request.dry_run && (!op.supports_dry_run || !op.template.has_arg("dry_run")) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "operation `{}` does not declare a `dry_run` template placeholder",
                        request.operation
                    ),
                ));
            }

            let req_json = to_json_string(&request)?;
            let mut args_map = match JsonValue::parse(&req_json) {
                Ok(JsonValue::Object(mut root)) => match root.remove("arguments") {
                    Some(JsonValue::Object(map)) => map,
                    _ => BTreeMap::new(),
                },
                _ => BTreeMap::new(),
            };
            if op.side_effect == SideEffectHint::SeIrreversible && !request.dry_run {
                let idem_key = request
                    .ctx
                    .as_ref()
                    .map_or("", |c| c.idempotency_key.trim());
                let args_canon = JsonValue::Object(args_map.clone()).to_jcs_string();
                let args_hash = blake3_hash(args_canon.as_bytes());
                verify_cli_approval(
                    this.approval_verifying_key.as_ref(),
                    request.approval.as_ref(),
                    &request.operation,
                    args_hash,
                    idem_key,
                )?;
            }
            if request.dry_run {
                args_map.insert("dry_run".to_owned(), JsonValue::Bool(true));
            }

            let launcher = Arc::clone(&this.config.launcher);
            let json_out =
                run_blocking(move || execute_cli_spec(&launcher, &op, &args_map, Some(remaining)))
                    .await?;

            let mut wrapper = BTreeMap::new();
            let result_obj = match json_out {
                JsonValue::Object(map) => JsonValue::Object(map),
                other => {
                    let mut wrap = BTreeMap::new();
                    wrap.insert("value".to_owned(), other);
                    JsonValue::Object(wrap)
                }
            };
            wrapper.insert("result".to_owned(), result_obj);
            let mut resp: MutateResponse =
                from_json_str(&JsonValue::Object(wrapper).to_jcs_string())?;
            resp.outcome = if request.dry_run {
                MutationOutcome::OutcomeDryRun as i32
            } else {
                MutationOutcome::OutcomeApplied as i32
            };
            Ok(resp)
        }
    }

    fn health(
        &self,
        _request: HealthRequest,
        _scope: CallScope,
    ) -> impl Future<Output = NgcResult<HealthResponse>> + Send {
        let report = gap_sec::sandbox::doctor_check();
        let all_allowlisted = self.config.operations.values().all(|op| {
            self.config
                .launcher
                .allow_list()
                .verify_before_launch(&op.binary_path)
                .is_ok()
        });
        let status = if all_allowlisted && report.binary_present {
            ServingStatus::Serving
        } else if all_allowlisted {
            ServingStatus::Degraded
        } else {
            ServingStatus::NotServing
        };
        ready(Ok(HealthResponse {
            status: status as i32,
            version: NGC_WIRE_VERSION.to_owned(),
            details: None,
        }))
    }
}

fn execute_cli_spec(
    launcher: &SandboxLauncher,
    op: &CliOperationSpec,
    arguments: &BTreeMap<String, JsonValue>,
    max_timeout: Option<Duration>,
) -> NgcResult<JsonValue> {
    let argv = op.template.render(arguments)?;
    let mut profile = op.sandbox_profile.clone();
    if let Some(deadline_budget) = max_timeout {
        profile.timeout = profile.timeout.min(deadline_budget);
    }
    let out = launcher
        .launch(&op.binary_path, &argv, &profile, &op.env_source)
        .map_err(map_sandbox_error)?;

    if out.status_code != 0 {
        let stderr_text = String::from_utf8_lossy(&out.stderr);
        let excerpt: String = stderr_text.chars().take(200).collect();
        let redacted = Redactor::new().redact_error_message(&excerpt);
        return Err(NgcErrorInfo::new(
            NgcErrorCode::Unavailable,
            format!(
                "CLI operation `{}` exited {}: {redacted}",
                op.name, out.status_code
            ),
        ));
    }

    let raw_stdout = std::str::from_utf8(&out.stdout).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::Internal,
            "CLI process returned non-UTF-8 stdout",
        )
    })?;
    if raw_stdout.trim().is_empty() {
        return Ok(JsonValue::Array(Vec::new()));
    }
    JsonValue::parse(raw_stdout.trim()).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::Internal,
            format!("CLI stdout was not valid JSON: {err}"),
        )
    })
}

fn parse_rows_chunk(json_out: &JsonValue) -> NgcResult<RowSetChunk> {
    let rows_val = match json_out {
        JsonValue::Array(items) => JsonValue::Array(
            items
                .iter()
                .map(|item| match item {
                    JsonValue::Object(map) => JsonValue::Object(map.clone()),
                    scalar => {
                        let mut row = BTreeMap::new();
                        row.insert("value".to_owned(), scalar.clone());
                        JsonValue::Object(row)
                    }
                })
                .collect(),
        ),
        JsonValue::Object(map) => JsonValue::Array(vec![JsonValue::Object(map.clone())]),
        other => {
            let mut row = BTreeMap::new();
            row.insert("value".to_owned(), other.clone());
            JsonValue::Array(vec![JsonValue::Object(row)])
        }
    };
    let mut root = BTreeMap::new();
    root.insert("rows".to_owned(), rows_val);
    from_json_str::<RowSetChunk>(&JsonValue::Object(root).to_jcs_string())
}

fn verify_cli_approval(
    verifying_key: Option<&Ed25519VerifyingKey>,
    approval: Option<&ApprovalProof>,
    operation: &str,
    args_hash: [u8; 32],
    idempotency_key: &str,
) -> NgcResult<()> {
    let Some(proof) = approval else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "SE_IRREVERSIBLE CLI mutation requires ApprovalProof",
        ));
    };
    let Some(decided_at) = proof.decided_at.as_ref() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "ApprovalProof requires decided_at timestamp",
        ));
    };
    if proof.approval_id.trim().is_empty()
        || proof.decided_by.trim().is_empty()
        || idempotency_key.trim().is_empty()
    {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "incomplete ApprovalProof metadata or idempotency_key",
        ));
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    if now_secs.abs_diff(decided_at.seconds) > MAX_APPROVAL_AGE_SECS.unsigned_abs() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "ApprovalProof decided_at timestamp is stale",
        ));
    }
    let Some(vk) = verifying_key else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "approval_verifying_key is not configured (fail-closed)",
        ));
    };
    let raw_sig = base64url_decode(&proof.signature).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "malformed ApprovalProof signature",
        )
    })?;
    let args_hex = hex_encode(&args_hash);
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(APPROVAL_PROOF_DOMAIN);
    msg.push(0);
    msg.extend_from_slice(proof.approval_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(proof.decided_by.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&decided_at.seconds.to_le_bytes());
    msg.extend_from_slice(&decided_at.nanos.to_le_bytes());
    msg.push(0);
    msg.extend_from_slice(operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(args_hex.as_bytes());
    msg.push(0);
    msg.extend_from_slice(idempotency_key.as_bytes());
    vk.verify(&msg, &raw_sig).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "invalid ApprovalProof Ed25519 signature",
        )
    })
}

struct BlockingWorkerSlot;

impl BlockingWorkerSlot {
    fn acquire() -> NgcResult<Self> {
        let mut cur = ACTIVE_BLOCKING_WORKERS.load(Ordering::Acquire);
        loop {
            if cur >= MAX_BLOCKING_WORKERS {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    "CLI blocking worker pool saturated",
                ));
            }
            match ACTIVE_BLOCKING_WORKERS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Self),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for BlockingWorkerSlot {
    fn drop(&mut self) {
        ACTIVE_BLOCKING_WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

struct SpawnState<T> {
    result: Option<NgcResult<T>>,
    waker: Option<Waker>,
}

struct BlockingTaskFuture<T> {
    state: Arc<Mutex<SpawnState<T>>>,
}

impl<T> Future for BlockingTaskFuture<T> {
    type Output = NgcResult<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Ok(mut guard) = self.state.lock() else {
            return Poll::Ready(Err(NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "CLI blocking worker state poisoned",
            )));
        };
        if let Some(res) = guard.result.take() {
            return Poll::Ready(res);
        }
        guard.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

// Offloads blocking `SandboxLauncher::launch` off the async executor without adding a `tokio`
// dependency to `gap-ngc-cli/Cargo.toml`.
fn run_blocking<F, T>(f: F) -> BlockingTaskFuture<T>
where
    F: FnOnce() -> NgcResult<T> + Send + 'static,
    T: Send + 'static,
{
    let state = Arc::new(Mutex::new(SpawnState {
        result: None,
        waker: None,
    }));
    let slot = match BlockingWorkerSlot::acquire() {
        Ok(s) => s,
        Err(err) => {
            if let Ok(mut g) = state.lock() {
                g.result = Some(Err(err));
            }
            return BlockingTaskFuture { state };
        }
    };
    let state_bg = Arc::clone(&state);
    let spawn_res = std::thread::Builder::new()
        .name("gap-cli-exec".to_owned())
        .spawn(move || {
            let _slot = slot;
            let res = f();
            if let Ok(mut g) = state_bg.lock() {
                g.result = Some(res);
                if let Some(waker) = g.waker.take() {
                    waker.wake();
                }
            }
        });
    if let Err(err) = spawn_res
        && let Ok(mut g) = state.lock()
    {
        g.result = Some(Err(NgcErrorInfo::new(
            NgcErrorCode::Unavailable,
            format!("failed spawning CLI worker thread: {err}"),
        )));
    }
    BlockingTaskFuture { state }
}

fn map_sandbox_error(err: SandboxError) -> NgcErrorInfo {
    match err {
        SandboxError::AllowList(e) => {
            NgcErrorInfo::new(NgcErrorCode::PermissionDenied, e.to_string())
        }
        SandboxError::UnavailableFailClosed { .. } => {
            NgcErrorInfo::new(NgcErrorCode::PermissionDenied, err.to_string())
        }
        SandboxError::TimedOut { .. } => {
            NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, err.to_string())
        }
        SandboxError::OutputLimitExceeded { .. } => {
            NgcErrorInfo::new(NgcErrorCode::ResourceExhausted, err.to_string())
        }
        SandboxError::WorkDirInvalid(_)
        | SandboxError::SpawnFailed(_)
        | SandboxError::NonZeroExit { .. } => {
            NgcErrorInfo::new(NgcErrorCode::Unavailable, err.to_string())
        }
    }
}
