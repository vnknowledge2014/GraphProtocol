//! Durable task execution engine, lease/heartbeat manager, strategy coordinator, cancellation
//! propagator, and startup crash recovery (`RUN-080`..`RUN-086`, `RUN-091`, `INV-02`, `INV-13`).

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gap_core::clock::{Clock, SystemClock, Timestamp};
use gap_core::context::RequestContext;
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::{ApprovalId, IdempotencyKey, TaskId, TenantScope};
use gap_core::snapshot::SideEffectLevel;
use gap_proto::ngc::v1::ApprovalProof;
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_store::StoreError;
use gap_store::idempotency::{
    DEFAULT_IDEMPOTENCY_TTL_MS, IdempotencyOutcome, IdempotencyStatus, IdempotencyStore,
    InMemoryIdempotencyStore,
};
use gap_store::tasks::{
    DEFAULT_APPROVAL_TTL_MS, DEFAULT_TASK_HEARTBEAT_SECS, DEFAULT_TASK_LEASE_SECS,
    DEFAULT_TASK_RETENTION_MS, FsArtifactBlobStore, TaskEventRecord, TaskQueryFilter, TaskRecord,
    TaskStatus, TaskStore, TaskTransitionRequest,
};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::dag::{advance_delegated_hop, validate_submission_steps};
use super::events::{TaskEventHub, TaskEventStream, parse_sse_last_event_id};
use super::types::{
    PendingApprovalView, SubmitTaskInput, TaskArtifactView, TaskConnectionView, TaskErrorView,
    TaskEventPayload, TaskEventView, TaskStatePayload, TaskStepKind, TaskStepSnapshot,
    TaskStepSpec, TaskStrategy, TaskView,
};
use crate::mutate::{PendingApproval, canonical_args_hash, deterministic_approval_summary};

/// Boxed future alias for async task step traits.
pub type TaskFuture<'a, T> = Pin<Box<dyn Future<Output = GapResult<T>> + Send + 'a>>;

/// Approval request returned by [`GapqlStepRunner::run_gapql_for_task_step`] when a task step's
/// mutation requires human approval (`INPUT_REQUIRED`) (`RUN-071`, `RUN-082`, `FLOW-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskStepApprovalRequest {
    /// Target branch slug.
    pub target_branch: String,
    /// Target qualified operation (`<branch>.<op>`).
    pub operation: String,
    /// Verified side-effect classification.
    pub side_effect: SideEffectLevel,
    /// Resolved JSON arguments bound for the mutation.
    pub arguments: serde_json::Value,
    /// Deterministic per-step idempotency key bound into the `ApprovalProof`.
    pub idempotency_key: String,
    /// Whether `four_eyes` distinct-approver enforcement is required.
    pub four_eyes: bool,
}

/// Execution outcome returned by [`GapqlStepRunner::run_gapql_for_task_step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskStepExecutionOutcome {
    /// Step completed with JSON output.
    Completed(serde_json::Value),
    /// Step requires human approval on the owning task (`INPUT_REQUIRED`).
    ApprovalRequired(TaskStepApprovalRequest),
}

/// Executes a `Gapql` task step through the normal GAP execution pipeline as the submitting
/// [`Principal`](gap_core::context::Principal) (`RUN-082`).
pub trait GapqlStepRunner: Send + Sync {
    /// Runs `document` with `variables` under `ctx` and cancellation token `cancel`.
    fn run_gapql<'a>(
        &'a self,
        ctx: &'a RequestContext,
        document: &'a str,
        variables: &'a serde_json::Value,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, serde_json::Value>;

    /// Runs `document` with `variables` and an optional explicit `SessionRiskTracker` `context_id`
    /// (`FLOW-008`, `FLOW-011`).
    fn run_gapql_with_context<'a>(
        &'a self,
        ctx: &'a RequestContext,
        document: &'a str,
        variables: &'a serde_json::Value,
        _context_id: Option<&'a str>,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, serde_json::Value> {
        self.run_gapql(ctx, document, variables, cancel)
    }

    /// Runs a task step's GAP-QL document with optional `ApprovalProof` and surfaces
    /// [`TaskStepExecutionOutcome::ApprovalRequired`] so `TaskEngine` suspends the owning task at
    /// `INPUT_REQUIRED` without leaking orphan approval tasks (`RUN-071`, `RUN-082`, `FLOW-008`).
    #[allow(clippy::too_many_arguments)]
    fn run_gapql_for_task_step<'a>(
        &'a self,
        ctx: &'a RequestContext,
        _task_id: TaskId,
        _step_id: &'a str,
        document: &'a str,
        variables: &'a serde_json::Value,
        context_id: Option<&'a str>,
        _approval_proof: Option<&'a ApprovalProof>,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, TaskStepExecutionOutcome> {
        let fut = self.run_gapql_with_context(ctx, document, variables, context_id, cancel);
        Box::pin(async move { Ok(TaskStepExecutionOutcome::Completed(fut.await?)) })
    }

    /// Runs a task step's GAP-QL document with optional `ApprovalProof` and upstream ancestor step
    /// metadata so `AuthzLayer` enforces cross-step Rule-of-Two dataflow taint
    /// (`T1`/`T2` -> `Mutate`, `FLOW-008`, `SEC-084`).
    #[allow(clippy::too_many_arguments)]
    fn run_gapql_for_task_step_with_ancestors<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: TaskId,
        step_id: &'a str,
        document: &'a str,
        variables: &'a serde_json::Value,
        context_id: Option<&'a str>,
        approval_proof: Option<&'a ApprovalProof>,
        _ancestor_steps: &'a [TaskStepSpec],
        _has_dataflow_binding: bool,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, TaskStepExecutionOutcome> {
        self.run_gapql_for_task_step(
            ctx,
            task_id,
            step_id,
            document,
            variables,
            context_id,
            approval_proof,
            cancel,
        )
    }

    /// Runs a task step whose bound variables (`bound_vars`) have already been resolved by upstream
    /// task steps (`FLOW-003`, `FLOW-004`, `SEC-022`).
    #[allow(clippy::too_many_arguments)]
    fn run_gapql_for_task_step_with_bindings<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: TaskId,
        step_id: &'a str,
        document: &'a str,
        variables: &'a serde_json::Value,
        context_id: Option<&'a str>,
        approval_proof: Option<&'a ApprovalProof>,
        ancestor_steps: &'a [TaskStepSpec],
        _bound_vars: &'a [String],
        has_dataflow_binding: bool,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, TaskStepExecutionOutcome> {
        self.run_gapql_for_task_step_with_ancestors(
            ctx,
            task_id,
            step_id,
            document,
            variables,
            context_id,
            approval_proof,
            ancestor_steps,
            has_dataflow_binding,
            cancel,
        )
    }

    /// Runs a `FOREACH_ITEM`-bound step (`FLOW-001`, `FLOW-003`, `FLOW-006`) using batched
    /// `QueryRequest.foreach` execution over `item_vars`.
    #[allow(clippy::too_many_arguments)]
    fn run_gapql_foreach_with_context<'a>(
        &'a self,
        ctx: &'a RequestContext,
        _step_id: &'a str,
        document: &'a str,
        base_variables: &'a serde_json::Value,
        item_vars: &'a [std::collections::BTreeMap<String, serde_json::Value>],
        context_id: Option<&'a str>,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, serde_json::Value> {
        let base_obj = base_variables.as_object().cloned().unwrap_or_default();
        let doc = document.to_owned();
        let items = item_vars.to_vec();
        let ctx_id = context_id.map(str::to_owned);
        Box::pin(async move {
            let mut results = Vec::with_capacity(items.len());
            for iv in items {
                let mut merged = base_obj.clone();
                for (k, v) in iv {
                    merged.insert(k, v);
                }
                let merged_val = serde_json::Value::Object(merged);
                let out = self
                    .run_gapql_with_context(
                        ctx,
                        &doc,
                        &merged_val,
                        ctx_id.as_deref(),
                        cancel.clone(),
                    )
                    .await?;
                results.push(out);
            }
            Ok(serde_json::Value::Array(results))
        })
    }

    /// Runs a `FOREACH_ITEM`-bound task step with its owning [`TaskId`] (`FLOW-003`, `FLOW-006`,
    /// `REC-009`), allowing runners to record executed runtime step metadata per task.
    #[allow(clippy::too_many_arguments)]
    fn run_gapql_foreach_for_task_step<'a>(
        &'a self,
        ctx: &'a RequestContext,
        _task_id: TaskId,
        step_id: &'a str,
        document: &'a str,
        base_variables: &'a serde_json::Value,
        item_vars: &'a [std::collections::BTreeMap<String, serde_json::Value>],
        context_id: Option<&'a str>,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, serde_json::Value> {
        self.run_gapql_foreach_with_context(
            ctx,
            step_id,
            document,
            base_variables,
            item_vars,
            context_id,
            cancel,
        )
    }

    /// Runs a `FOREACH_ITEM`-bound task step whose bound variable names (`bound_vars`) are
    /// promoted from nullable to non-null when runtime values are non-null (`FLOW-003`, `FLOW-006`).
    #[allow(clippy::too_many_arguments)]
    fn run_gapql_foreach_for_task_step_with_bindings<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: TaskId,
        step_id: &'a str,
        document: &'a str,
        base_variables: &'a serde_json::Value,
        item_vars: &'a [std::collections::BTreeMap<String, serde_json::Value>],
        context_id: Option<&'a str>,
        _bound_vars: &'a [String],
        cancel: CancellationToken,
    ) -> TaskFuture<'a, serde_json::Value> {
        self.run_gapql_foreach_for_task_step(
            ctx,
            task_id,
            step_id,
            document,
            base_variables,
            item_vars,
            context_id,
            cancel,
        )
    }

    /// Returns the runtime execution record captured for `(tenant, task_id, step_id)` if
    /// recorded by the runner (`FLOW-003`, `FLOW-006`, `REC-009`, `INV-15`).
    fn step_runtime_record(
        &self,
        _tenant: &TenantScope,
        _task_id: TaskId,
        _step_id: &str,
    ) -> Option<crate::tasks::types::TaskStepRuntimeRecord> {
        None
    }

    /// Rehydrates a persisted [`crate::tasks::types::TaskStepRuntimeRecord`] into the runner's in-memory tracker after
    /// SQLite reload (`FLOW-006`, `FLOW-008`, `REC-009`, `INV-15`).
    fn rehydrate_step_runtime_record(
        &self,
        _tenant: &TenantScope,
        _task_id: TaskId,
        _step_id: &str,
        _record: &crate::tasks::types::TaskStepRuntimeRecord,
    ) {
    }
}

/// No-op [`GapqlStepRunner`] failing with [`ErrorCode::UnsupportedFeature`] when no GAP-QL runner
/// is wired.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopGapqlStepRunner;

impl GapqlStepRunner for NoopGapqlStepRunner {
    fn run_gapql<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _document: &'a str,
        _variables: &'a serde_json::Value,
        _cancel: CancellationToken,
    ) -> TaskFuture<'a, serde_json::Value> {
        Box::pin(async {
            Err(GapError::new(
                ErrorCode::UnsupportedFeature,
                "no GAP-QL step runner configured for TaskEngine",
            ))
        })
    }
}

/// Result returned by a remote branch `StartTask` / `GetTask` poll (`RUN-082`, `NGC-041`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegateStartResult {
    /// Remote task identifier assigned by the target branch.
    pub remote_task_id: String,
    /// Current remote task FSM status.
    pub status: TaskStatus,
    /// Optional structured output when `Completed`.
    pub result: Option<serde_json::Value>,
    /// Optional error when `Failed` / `Rejected` / `Canceled`.
    pub error: Option<TaskErrorView>,
    /// Optional remote artifacts.
    pub artifacts: Vec<TaskArtifactView>,
}

/// Outbound branch delegation client used by `TaskStepKind::Delegate` (`RUN-082`, `RUN-083`, `RUN-084`).
pub trait DelegatedStepClient: Send + Sync {
    /// Starts a delegated remote task on `branch` carrying hopped `ctx`, `context_id`, and `message`.
    #[allow(clippy::too_many_arguments)]
    fn start_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        branch: &'a str,
        operation: &'a str,
        context_id: Option<&'a str>,
        message: &'a serde_json::Value,
        expect_artifacts: &'a [String],
        cancel: CancellationToken,
    ) -> TaskFuture<'a, DelegateStartResult>;

    /// Polls a non-terminal remote task (`RUN-082`, `CMP-022`).
    fn get_remote_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        branch: &'a str,
        remote_task_id: &'a str,
    ) -> TaskFuture<'a, DelegateStartResult>;

    /// Propagates `CancelTask` to an active delegated remote task (`RUN-084`).
    fn cancel_remote_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        branch: &'a str,
        remote_task_id: &'a str,
        reason: Option<&'a str>,
    ) -> TaskFuture<'a, TaskStatus>;
}

/// No-op [`DelegatedStepClient`] returning [`ErrorCode::UnsupportedFeature`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopDelegatedStepClient;

impl DelegatedStepClient for NoopDelegatedStepClient {
    fn start_task<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _branch: &'a str,
        _operation: &'a str,
        _context_id: Option<&'a str>,
        _message: &'a serde_json::Value,
        _expect_artifacts: &'a [String],
        _cancel: CancellationToken,
    ) -> TaskFuture<'a, DelegateStartResult> {
        Box::pin(async {
            Err(GapError::new(
                ErrorCode::UnsupportedFeature,
                "no delegated step client configured for TaskEngine",
            ))
        })
    }

    fn get_remote_task<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _branch: &'a str,
        _remote_task_id: &'a str,
    ) -> TaskFuture<'a, DelegateStartResult> {
        Box::pin(async {
            Err(GapError::new(
                ErrorCode::UnsupportedFeature,
                "no delegated step client configured for TaskEngine",
            ))
        })
    }

    fn cancel_remote_task<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _branch: &'a str,
        _remote_task_id: &'a str,
        _reason: Option<&'a str>,
    ) -> TaskFuture<'a, TaskStatus> {
        Box::pin(async {
            Err(GapError::new(
                ErrorCode::UnsupportedFeature,
                "no delegated step client configured for TaskEngine",
            ))
        })
    }
}

/// Runtime policy and lease timing configuration for [`TaskEngine`] (`RUN-081`..`RUN-086`).
#[derive(Debug, Clone)]
pub struct TaskEngineConfig {
    /// Stable worker identifier stamped onto task leases.
    pub worker_id: String,
    /// Lease duration on a `WORKING` task (`30 s` default, `RUN-081`).
    pub lease_duration: Duration,
    /// Lease heartbeat renewal interval (`10 s` default, `RUN-081`).
    pub heartbeat_interval: Duration,
    /// Approval expiration window in milliseconds (`24 h` default, `RUN-085`).
    pub approval_ttl_ms: i64,
    /// Terminal task retention window in milliseconds (`30 d` default, `RUN-086`).
    pub retention_ms: i64,
    /// Maximum allowed peer hops (`INV-20`).
    pub max_hops: u8,
    /// Maximum allowed client deadline window in milliseconds (`RUN-030`, `RUN-083`).
    pub max_deadline_ms: u64,
    /// Poll interval while mirroring a non-terminal delegated remote task (`RUN-082`).
    pub delegate_poll_interval: Duration,
}

impl Default for TaskEngineConfig {
    fn default() -> Self {
        Self {
            worker_id: "gap-worker-1".to_owned(),
            lease_duration: Duration::from_secs(
                u64::try_from(DEFAULT_TASK_LEASE_SECS).unwrap_or(30),
            ),
            heartbeat_interval: Duration::from_secs(
                u64::try_from(DEFAULT_TASK_HEARTBEAT_SECS).unwrap_or(10),
            ),
            approval_ttl_ms: DEFAULT_APPROVAL_TTL_MS,
            retention_ms: DEFAULT_TASK_RETENTION_MS,
            max_hops: gap_core::context::DEFAULT_MAX_HOPS,
            max_deadline_ms: 300_000,
            delegate_poll_interval: Duration::from_millis(25),
        }
    }
}

#[derive(Debug)]
struct ActiveTaskControl {
    tenant: String,
    task_id: TaskId,
    retired: AtomicBool,
    cancel: CancellationToken,
    delegated: crate::lockfree::LockFreeLog<(String, String)>,
}

/// Filter options for [`TaskEngine::gap_tasks`].
#[derive(Debug, Clone, Default)]
pub struct TaskListFilter {
    /// Optional subset of states to include.
    pub states: Option<Vec<TaskStatus>>,
    /// Optional context identifier filter.
    pub context_id: Option<String>,
    /// Maximum number of tasks to return (default `20`, capped at `200`).
    pub first: Option<usize>,
    /// Opaque pagination cursor from a previous [`TaskConnectionView::end_cursor`].
    pub after: Option<String>,
}

/// Coordinates durable task persistence, step strategies, heartbeats, cancellation, SSE replay,
/// and startup crash recovery (`RUN-080`..`RUN-086`, `RUN-091`).
#[derive(Clone)]
pub struct TaskEngine {
    store: Arc<dyn TaskStore>,
    blobs: Option<Arc<FsArtifactBlobStore>>,
    clock: Arc<dyn Clock>,
    idempotency: Arc<dyn IdempotencyStore>,
    idempotency_custom: bool,
    gapql_runner: Arc<dyn GapqlStepRunner>,
    delegated_client: Arc<dyn DelegatedStepClient>,
    alert_sink: Arc<dyn crate::saga::SagaAlertSink>,
    hub: TaskEventHub,
    config: TaskEngineConfig,
    controls: Arc<crate::lockfree::LockFreeLog<ActiveTaskControl>>,
}

impl std::fmt::Debug for TaskEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskEngine")
            .field("config", &self.config)
            .field("has_blob_store", &self.blobs.is_some())
            .finish_non_exhaustive()
    }
}

impl TaskEngine {
    /// Constructs a [`TaskEngine`] with default [`SystemClock`] and no-op step runners.
    #[must_use]
    pub fn new(store: Arc<dyn TaskStore>, config: TaskEngineConfig) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let idempotency: Arc<dyn IdempotencyStore> =
            Arc::new(InMemoryIdempotencyStore::with_clock(Arc::clone(&clock)));
        Self {
            store,
            blobs: None,
            clock,
            idempotency,
            idempotency_custom: false,
            gapql_runner: Arc::new(NoopGapqlStepRunner),
            delegated_client: Arc::new(NoopDelegatedStepClient),
            alert_sink: Arc::new(crate::saga::NoopSagaAlertSink),
            hub: TaskEventHub::new(),
            config,
            controls: Arc::new(crate::lockfree::LockFreeLog::new()),
        }
    }

    /// Attaches a filesystem artifact blob store for `> 1 MiB` offloading (`RUN-086`).
    #[must_use]
    pub fn with_blob_store(mut self, blobs: Arc<FsArtifactBlobStore>) -> Self {
        self.blobs = Some(blobs);
        self
    }

    /// Injects a custom [`Clock`] implementation (e.g. `ManualClock` for deterministic lease/TTL tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        if !self.idempotency_custom {
            self.idempotency = Arc::new(InMemoryIdempotencyStore::with_clock(Arc::clone(
                &self.clock,
            )));
        }
        self
    }

    /// Injects the durable [`IdempotencyStore`] used for `submitTask` deduplication (`RUN-072`).
    #[must_use]
    pub fn with_idempotency_store(mut self, idempotency: Arc<dyn IdempotencyStore>) -> Self {
        self.idempotency = idempotency;
        self.idempotency_custom = true;
        self
    }

    /// Injects the [`GapqlStepRunner`] used for `Gapql` steps (`RUN-082`).
    #[must_use]
    pub fn with_gapql_runner(mut self, runner: Arc<dyn GapqlStepRunner>) -> Self {
        self.gapql_runner = runner;
        self
    }

    /// Injects the [`DelegatedStepClient`] used for `Delegate` steps (`RUN-082`, `RUN-084`).
    #[must_use]
    pub fn with_delegated_client(mut self, client: Arc<dyn DelegatedStepClient>) -> Self {
        self.delegated_client = client;
        self
    }

    /// Injects the [`SagaAlertSink`](crate::saga::SagaAlertSink) notified on compensation
    /// failures requiring manual intervention (`RUN-074`, `FLOW-011`).
    #[must_use]
    pub fn with_alert_sink(mut self, alert_sink: Arc<dyn crate::saga::SagaAlertSink>) -> Self {
        self.alert_sink = alert_sink;
        self
    }

    /// Returns a reference to the underlying [`TaskStore`].
    #[must_use]
    pub fn store(&self) -> &dyn TaskStore {
        self.store.as_ref()
    }

    fn register_control(&self, tenant: &TenantScope, task_id: TaskId) -> CancellationToken {
        let tenant_str = tenant.tenant().as_str();
        for ctrl in self.controls.iter() {
            if !ctrl.retired.load(Ordering::Acquire)
                && ctrl.tenant == tenant_str
                && ctrl.task_id == task_id
            {
                ctrl.retired.store(true, Ordering::Release);
            }
        }
        let token = CancellationToken::new();
        self.controls.push(ActiveTaskControl {
            tenant: tenant_str.to_owned(),
            task_id,
            retired: AtomicBool::new(false),
            cancel: token.clone(),
            delegated: crate::lockfree::LockFreeLog::new(),
        });
        token
    }

    fn record_delegated_target(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        branch: String,
        remote_task_id: String,
    ) {
        let tenant_str = tenant.tenant().as_str();
        for ctrl in self.controls.iter() {
            if !ctrl.retired.load(Ordering::Acquire)
                && ctrl.tenant == tenant_str
                && ctrl.task_id == task_id
            {
                let _ = ctrl.delegated.insert_unique((branch, remote_task_id));
                break;
            }
        }
    }

    fn clear_control(&self, tenant: &TenantScope, task_id: TaskId) {
        let tenant_str = tenant.tenant().as_str();
        for ctrl in self.controls.iter() {
            if !ctrl.retired.load(Ordering::Acquire)
                && ctrl.tenant == tenant_str
                && ctrl.task_id == task_id
            {
                ctrl.retired.store(true, Ordering::Release);
            }
        }
    }

    fn lease_expires_at(&self, now: Timestamp) -> Timestamp {
        let lease_ms = i64::try_from(self.config.lease_duration.as_millis()).unwrap_or(30_000);
        add_millis_clamped(now, lease_ms)
    }

    /// Validates, persists (`SUBMITTED`), and spawns asynchronous execution for `input`
    /// (`gap.submitTask`, `RUN-080`, `RUN-082`, `RUN-083`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::CycleUnbounded`] if a `DAG` plan contains a cycle, or
    /// [`ErrorCode::ValidationError`] / [`ErrorCode::IdempotencyConflict`] / [`ErrorCode::Internal`]
    /// on invalid input, idempotency conflict, or store failure.
    pub fn gap_submit_task(
        &self,
        ctx: &RequestContext,
        input: SubmitTaskInput,
    ) -> GapResult<TaskView> {
        match self.prepare_submitted_task(ctx, input, true)? {
            SubmitPreparation::Replay(view) => Ok(view),
            SubmitPreparation::InProgress {
                storage_key,
                req_hash,
            } => {
                let tenant = ctx.tenant_scope();
                for _ in 0..100 {
                    std::thread::sleep(Duration::from_millis(2));
                    match self
                        .idempotency
                        .get(&tenant, &storage_key)
                        .map_err(map_store_err)?
                    {
                        Some(rec) if rec.request_hash != req_hash => {
                            return Err(GapError::new(
                                ErrorCode::IdempotencyConflict,
                                "idempotency key already used with a different submitTask payload",
                            ));
                        }
                        Some(rec)
                            if rec.status == IdempotencyStatus::Completed
                                && rec.result_ref.is_some() =>
                        {
                            if let Some(tid_str) = rec.result_ref {
                                return self.load_replayed_task_view(&tenant, &tid_str);
                            }
                        }
                        None => {
                            return Err(GapError::new(
                                ErrorCode::Internal,
                                "concurrent task submission aborted before persistence",
                            ));
                        }
                        _ => {}
                    }
                }
                Err(GapError::new(
                    ErrorCode::IdempotencyConflict,
                    "concurrent submitTask with same idempotencyKey still in progress",
                ))
            }
            SubmitPreparation::Fresh {
                view,
                task_id,
                waves,
                payload,
                idem_reservation: _,
            } => {
                let engine = self.clone();
                let owned_ctx = ctx.clone();
                tokio::spawn(async move {
                    let _ = engine
                        .run_task_from_state(&owned_ctx, task_id, *payload, waves)
                        .await;
                });
                Ok(view)
            }
        }
    }

    /// Validates, persists (`SUBMITTED`), and executes a task to completion/suspension before
    /// returning (`RUN-082`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::CycleUnbounded`] on cyclic DAGs or step/store/idempotency errors.
    pub async fn submit_and_run(
        &self,
        ctx: &RequestContext,
        input: SubmitTaskInput,
    ) -> GapResult<TaskView> {
        let tenant = ctx.tenant_scope();
        match self.prepare_submitted_task(ctx, input, false)? {
            SubmitPreparation::Replay(view) => Ok(view),
            SubmitPreparation::InProgress {
                storage_key,
                req_hash,
            } => loop {
                if self.clock.now_instant() >= ctx.deadline {
                    return Err(GapError::new(
                        ErrorCode::DeadlineExceeded,
                        "timed out waiting for in-progress idempotent submitTask",
                    ));
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
                match self
                    .idempotency
                    .get(&tenant, &storage_key)
                    .map_err(map_store_err)?
                {
                    Some(rec) if rec.request_hash != req_hash => {
                        return Err(GapError::new(
                            ErrorCode::IdempotencyConflict,
                            "idempotency key already used with a different submitTask payload",
                        ));
                    }
                    Some(rec)
                        if rec.status == IdempotencyStatus::Completed
                            && rec.result_ref.is_some() =>
                    {
                        if let Some(tid_str) = rec.result_ref {
                            return self.load_replayed_task_view(&tenant, &tid_str);
                        }
                    }
                    None => {
                        return Err(GapError::new(
                            ErrorCode::Internal,
                            "concurrent task submission aborted before completion",
                        ));
                    }
                    _ => {}
                }
            },
            SubmitPreparation::Fresh {
                view: _,
                task_id,
                waves,
                payload,
                idem_reservation,
            } => {
                let res = self
                    .run_task_from_state(ctx, task_id, *payload, waves)
                    .await;
                match res {
                    Ok(final_view) => {
                        if let Some((storage_key, req_hash)) = idem_reservation {
                            let tid_str = task_id.to_string();
                            let _ = self.idempotency.complete(
                                &tenant,
                                &storage_key,
                                req_hash,
                                Some(&tid_str),
                            );
                        }
                        Ok(final_view)
                    }
                    Err(err) => {
                        if let Some((storage_key, req_hash)) = idem_reservation {
                            let _ = self.idempotency.release_in_progress(
                                &tenant,
                                &storage_key,
                                req_hash,
                            );
                        }
                        Err(err)
                    }
                }
            }
        }
    }

    fn load_replayed_task_view(
        &self,
        tenant: &TenantScope,
        task_id_str: &str,
    ) -> GapResult<TaskView> {
        let existing_id: TaskId = task_id_str.parse().map_err(|_| {
            GapError::new(ErrorCode::Internal, "corrupt task id in idempotency store")
        })?;
        let rec = self
            .store
            .get_task(tenant, existing_id)
            .map_err(map_store_err)?
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::TaskNotFound,
                    "replayed idempotent task missing from TaskStore",
                )
            })?;
        let mut view = TaskView::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}")))?;
        if view.last_seq == 0
            && let Ok(events) = self.store.events_from(tenant, rec.task_id, 0)
            && let Some(last) = events.last()
        {
            view.last_seq = last.seq;
        }
        Ok(view)
    }

    fn prepare_submitted_task(
        &self,
        ctx: &RequestContext,
        input: SubmitTaskInput,
        complete_on_persist: bool,
    ) -> GapResult<SubmitPreparation> {
        if let Some(ref raw_input_key) = input.idempotency_key {
            let parsed_input = IdempotencyKey::new(raw_input_key).map_err(|_| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "SubmitTaskInput.idempotencyKey must be 1..=128 ASCII `[A-Za-z0-9._:-]` chars",
                )
            })?;
            if let Some(ref ctx_key) = ctx.idempotency_key
                && ctx_key.as_str() != parsed_input.as_str()
            {
                return Err(GapError::new(
                    ErrorCode::IdempotencyConflict,
                    "request Idempotency-Key conflicts with SubmitTaskInput.idempotencyKey",
                ));
            }
        }
        let waves = validate_submission_steps(input.strategy, &input.steps)?;
        let tenant = ctx.tenant_scope();
        let now = self.clock.now_timestamp();

        let effective_key = ctx
            .idempotency_key
            .as_ref()
            .map(|k| k.as_str().to_owned())
            .or_else(|| input.idempotency_key.clone());

        let idem_reservation = if let Some(ref raw_key) = effective_key {
            let storage_key = format!("submitTask:{raw_key}");
            let req_hash = compute_submit_task_request_hash(ctx, &input);
            let expires_at = add_millis_clamped(now, DEFAULT_IDEMPOTENCY_TTL_MS);
            match self
                .idempotency
                .check_or_reserve(&tenant, &storage_key, req_hash, expires_at)
                .map_err(map_store_err)?
            {
                IdempotencyOutcome::Reserved => Some((storage_key, req_hash)),
                IdempotencyOutcome::Conflict => {
                    return Err(GapError::new(
                        ErrorCode::IdempotencyConflict,
                        "idempotency key already used with a different submitTask payload",
                    ));
                }
                IdempotencyOutcome::InProgress => {
                    return Ok(SubmitPreparation::InProgress {
                        storage_key,
                        req_hash,
                    });
                }
                IdempotencyOutcome::Replay { result_ref } => {
                    if let Some(tid_str) = result_ref {
                        let view = self.load_replayed_task_view(&tenant, &tid_str)?;
                        return Ok(SubmitPreparation::Replay(view));
                    }
                    return Err(GapError::new(
                        ErrorCode::IdempotencyConflict,
                        "idempotent submitTask replay missing task reference",
                    ));
                }
            }
        } else {
            None
        };

        let task_id = TaskId::new_v7();

        let ctx_remaining_ms = u64::try_from(
            ctx.deadline
                .saturating_duration_since(self.clock.now_instant())
                .as_millis(),
        )
        .unwrap_or(self.config.max_deadline_ms);
        let bounded_ms = input
            .deadline_ms
            .map_or(ctx_remaining_ms, |ms| ms.min(ctx_remaining_ms))
            .min(self.config.max_deadline_ms);
        let deadline_at = if bounded_ms > 0 {
            Some(add_millis_clamped(
                now,
                i64::try_from(bounded_ms).unwrap_or(i64::MAX),
            ))
        } else {
            Some(now)
        };

        let snapshots = input
            .steps
            .iter()
            .map(|s| TaskStepSnapshot {
                id: s.id.clone(),
                state: TaskStatus::Submitted,
                result: None,
                error: None,
                remote_task_id: None,
                skipped_on_missing: false,
                runtime_record: None,
            })
            .collect();

        let payload = TaskStatePayload {
            context_id: input.context_id,
            goal: input.goal,
            strategy: input.strategy,
            saga: input.saga,
            principal_id: ctx.principal.id.clone(),
            principal: Some(ctx.principal.clone()),
            idempotency_key: effective_key,
            hop_count: ctx.hop,
            trace_path: ctx.trace.path.clone(),
            spec_steps: input.steps,
            steps: snapshots,
            completed_step_order: Vec::new(),
            artifacts: Vec::new(),
            pending_approval: None,
            pending_approval_step_id: None,
            pending_approval_detail: None,
            approval_record: None,
            created_at: now,
            deadline_at,
            error: None,
            last_seq: 1,
        };
        let payload_json = match serialize_json(&payload) {
            Ok(j) => j,
            Err(e) => {
                if let Some((ref storage_key, req_hash)) = idem_reservation {
                    let _ = self
                        .idempotency
                        .release_in_progress(&tenant, storage_key, req_hash);
                }
                return Err(e);
            }
        };
        let evt_payload_json = match serialize_json(&TaskEventPayload {
            step_id: None,
            message: Some("task submitted".to_owned()),
            artifact: None,
            reason: None,
        }) {
            Ok(j) => j,
            Err(e) => {
                if let Some((ref storage_key, req_hash)) = idem_reservation {
                    let _ = self
                        .idempotency
                        .release_in_progress(&tenant, storage_key, req_hash);
                }
                return Err(e);
            }
        };

        let record = TaskRecord {
            task_id,
            status: TaskStatus::Submitted,
            payload_json,
            lease_owner: None,
            lease_expires_at: None,
            updated_at: now,
        };
        let event = TaskEventRecord {
            task_id,
            seq: 1,
            status: TaskStatus::Submitted,
            payload_json: evt_payload_json,
            emitted_at: now,
        };

        // RUN-080: Persist to WAL TaskStore BEFORE publishing/acknowledging.
        if let Err(e) = self.store.put_task(&tenant, &record, &event) {
            if let Some((ref storage_key, req_hash)) = idem_reservation {
                let _ = self
                    .idempotency
                    .release_in_progress(&tenant, storage_key, req_hash);
            }
            return Err(map_store_err(e));
        }
        if complete_on_persist && let Some((ref storage_key, req_hash)) = idem_reservation {
            let tid_str = task_id.to_string();
            let _ = self
                .idempotency
                .complete(&tenant, storage_key, req_hash, Some(&tid_str));
        }
        self.hub
            .publish(&tenant, TaskEventView::from_record(&event));

        let view = TaskView::from_record(&record)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}")))?;
        Ok(SubmitPreparation::Fresh {
            view,
            task_id,
            waves,
            payload: Box::new(payload),
            idem_reservation,
        })
    }

    async fn run_task_from_state(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        payload: TaskStatePayload,
        waves: Vec<Vec<usize>>,
    ) -> GapResult<TaskView> {
        self.run_task_from_state_with_approval(ctx, task_id, payload, waves, None)
            .await
    }

    async fn run_task_from_state_with_approval(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        mut payload: TaskStatePayload,
        waves: Vec<Vec<usize>>,
        mut active_approval: Option<(String, ApprovalProof)>,
    ) -> GapResult<TaskView> {
        let tenant = ctx.tenant_scope();
        let cancel = self.register_control(&tenant, task_id);

        // Move Submitted -> Working and acquire lease before executing any step.
        let now = self.clock.now_timestamp();
        let lease_exp = self.lease_expires_at(now);
        let current_rec = self
            .store
            .get_task(&tenant, task_id)
            .map_err(map_store_err)?
            .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task missing before start"))?;

        if current_rec.status == TaskStatus::Canceled {
            self.clear_control(&tenant, task_id);
            return TaskView::from_record(&current_rec)
                .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt task: {e}")));
        }
        if current_rec.status == TaskStatus::Submitted {
            let view = self.persist_transition(
                &tenant,
                task_id,
                TaskStatus::Working,
                &mut payload,
                Some(Some(self.config.worker_id.clone())),
                Some(Some(lease_exp)),
                TaskEventPayload {
                    step_id: None,
                    message: Some("worker claimed task lease".to_owned()),
                    artifact: None,
                    reason: None,
                },
            )?;
            let _ = view;
        } else if current_rec.status == TaskStatus::Working {
            let claimed = self
                .store
                .claim_lease(&tenant, task_id, &self.config.worker_id, now, lease_exp)
                .map_err(map_store_err)?;
            if !claimed {
                self.clear_control(&tenant, task_id);
                return Err(GapError::new(
                    ErrorCode::TaskInvalidState,
                    "task lease held by another worker",
                ));
            }
        }

        // Spawn periodic lease heartbeat task (INV-02: never holds locks across await).
        let heartbeat_cancel = cancel.child_token();
        let hb_store = Arc::clone(&self.store);
        let hb_clock = Arc::clone(&self.clock);
        let hb_tenant = tenant.clone();
        let hb_worker = self.config.worker_id.clone();
        let hb_interval = self.config.heartbeat_interval.max(Duration::from_millis(5));
        let hb_lease_ms = i64::try_from(self.config.lease_duration.as_millis()).unwrap_or(30_000);
        let hb_cancel = heartbeat_cancel.clone();
        let hb_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(hb_interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    () = hb_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let ts = hb_clock.now_timestamp();
                        let exp = add_millis_clamped(ts, hb_lease_ms);
                        match hb_store.renew_lease(&hb_tenant, task_id, &hb_worker, exp) {
                            Ok(true) => {}
                            Ok(false) | Err(_) => break,
                        }
                    }
                }
            }
        });

        for snap in &payload.steps {
            if let Some(ref rt_rec) = snap.runtime_record {
                self.gapql_runner
                    .rehydrate_step_runtime_record(&tenant, task_id, &snap.id, rt_rec);
            }
        }

        let exec_outcome = self
            .execute_waves(
                ctx,
                &tenant,
                task_id,
                &mut payload,
                &waves,
                &mut active_approval,
                &cancel,
            )
            .await;

        heartbeat_cancel.cancel();
        let _ = hb_handle.await;

        let final_view = match exec_outcome {
            Ok(WaveExecutionOutcome::Completed) => {
                // Re-read store to check whether cancel_task transitioned concurrently while awaiting.
                let latest = self
                    .store
                    .get_task(&tenant, task_id)
                    .map_err(map_store_err)?
                    .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task vanished"))?;
                if latest.status.is_terminal() {
                    TaskView::from_record(&latest).map_err(|e| {
                        GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
                    })?
                } else {
                    self.finalize_completed_task(&tenant, task_id, &mut payload)?
                }
            }
            Ok(WaveExecutionOutcome::InputRequired) => {
                let latest = self
                    .store
                    .get_task(&tenant, task_id)
                    .map_err(map_store_err)?
                    .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task vanished"))?;
                if latest.status.is_terminal() {
                    TaskView::from_record(&latest).map_err(|e| {
                        GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
                    })?
                } else {
                    let msg = payload.pending_approval.as_ref().map(|p| p.summary.clone());
                    let step_id = payload.pending_approval_step_id.clone();
                    self.persist_transition(
                        &tenant,
                        task_id,
                        TaskStatus::InputRequired,
                        &mut payload,
                        Some(None),
                        Some(None),
                        TaskEventPayload {
                            step_id,
                            message: msg,
                            artifact: None,
                            reason: Some("input_required".to_owned()),
                        },
                    )?
                }
            }
            Err(err) => {
                let latest = self
                    .store
                    .get_task(&tenant, task_id)
                    .map_err(map_store_err)?
                    .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task vanished"))?;
                if latest.status.is_terminal() {
                    TaskView::from_record(&latest).map_err(|e| {
                        GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
                    })?
                } else {
                    let reason = if err.code() == ErrorCode::Cancelled {
                        Some("canceled".to_owned())
                    } else if err.code() == ErrorCode::DeadlineExceeded {
                        Some("deadline_exceeded".to_owned())
                    } else if err.message().contains("needs_manual_intervention") {
                        Some("needs_manual_intervention".to_owned())
                    } else {
                        None
                    };
                    let target_status = if err.code() == ErrorCode::Cancelled {
                        TaskStatus::Canceled
                    } else {
                        TaskStatus::Failed
                    };
                    payload.error = Some(TaskErrorView {
                        code: err.code().as_str().to_owned(),
                        message: err.message().to_owned(),
                        retryable: err.retry().retryable,
                        reason: reason.clone(),
                    });
                    self.persist_transition(
                        &tenant,
                        task_id,
                        target_status,
                        &mut payload,
                        Some(None),
                        Some(None),
                        TaskEventPayload {
                            step_id: None,
                            message: Some(err.message().to_owned()),
                            artifact: None,
                            reason,
                        },
                    )?
                }
            }
        };

        self.clear_control(&tenant, task_id);
        Ok(final_view)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn execute_waves(
        &self,
        ctx: &RequestContext,
        tenant: &TenantScope,
        task_id: TaskId,
        payload: &mut TaskStatePayload,
        waves: &[Vec<usize>],
        active_approval: &mut Option<(String, ApprovalProof)>,
        cancel: &CancellationToken,
    ) -> GapResult<WaveExecutionOutcome> {
        for wave in waves {
            if let Err(err) = self.check_deadline_and_cancel(payload, cancel) {
                if payload.saga
                    && let Some(comp_err) = self
                        .compensate_completed_task_steps(ctx, task_id, payload)
                        .await
                {
                    return Err(comp_err);
                }
                return Err(err);
            }

            // Mark pending steps in this wave as WORKING and persist checkpoint before dispatch.
            let mut runnable_indices = Vec::new();
            for &idx in wave {
                if payload.steps[idx].state == TaskStatus::Completed {
                    continue;
                }
                payload.steps[idx].state = TaskStatus::Working;
                runnable_indices.push(idx);
            }
            if runnable_indices.is_empty() {
                continue;
            }
            self.checkpoint_working_payload(tenant, task_id, payload)?;

            if runnable_indices.len() == 1 {
                let idx = runnable_indices[0];
                let mut step_spec = payload.spec_steps[idx].clone();
                let foreach_items = match resolve_task_step_bindings(&mut step_spec, &payload.steps)
                {
                    Ok(ResolvedTaskBindings::Skip(skip_outcome)) => {
                        self.apply_step_outcome(
                            tenant,
                            task_id,
                            idx,
                            &step_spec.id,
                            payload,
                            Ok(skip_outcome),
                            false,
                        )?;
                        self.checkpoint_working_payload(tenant, task_id, payload)?;
                        continue;
                    }
                    Ok(ResolvedTaskBindings::Single) => None,
                    Ok(ResolvedTaskBindings::Foreach(items)) => Some(items),
                    Err(err) => {
                        let _ = self.apply_step_outcome(
                            tenant,
                            task_id,
                            idx,
                            &step_spec.id,
                            payload,
                            Err(err.clone()),
                            false,
                        );
                        if payload.saga
                            && let Some(comp_err) = self
                                .compensate_completed_task_steps(ctx, task_id, payload)
                                .await
                        {
                            return Err(comp_err);
                        }
                        return Err(err);
                    }
                };
                let ancestor_steps =
                    collect_task_step_ancestors(payload.strategy, &payload.spec_steps, idx);
                let step_proof = active_approval
                    .as_ref()
                    .and_then(|(sid, proof)| (sid == &step_spec.id).then(|| proof.clone()));
                if step_proof.is_some() {
                    *active_approval = None;
                }
                let outcome = self
                    .execute_single_step(
                        ctx,
                        tenant,
                        task_id,
                        &step_spec,
                        foreach_items.as_deref(),
                        &ancestor_steps,
                        payload,
                        step_proof.as_ref(),
                        cancel,
                    )
                    .await;
                match outcome {
                    Ok(TaskStepKindOutcome::ApprovalRequired(req)) => {
                        self.record_pending_step_approval(
                            ctx,
                            task_id,
                            idx,
                            &step_spec.id,
                            payload,
                            req,
                        );
                        return Ok(WaveExecutionOutcome::InputRequired);
                    }
                    Ok(TaskStepKindOutcome::Resolved(ok_out)) => {
                        self.apply_step_outcome(
                            tenant,
                            task_id,
                            idx,
                            &step_spec.id,
                            payload,
                            Ok(ok_out),
                            true,
                        )?;
                        self.checkpoint_working_payload(tenant, task_id, payload)?;
                    }
                    Err(err) => {
                        let _ = self.apply_step_outcome(
                            tenant,
                            task_id,
                            idx,
                            &step_spec.id,
                            payload,
                            Err(err.clone()),
                            true,
                        );
                        if payload.saga
                            && let Some(comp_err) = self
                                .compensate_completed_task_steps(ctx, task_id, payload)
                                .await
                        {
                            return Err(comp_err);
                        }
                        return Err(err);
                    }
                }
            } else {
                let mut to_spawn = Vec::with_capacity(runnable_indices.len());
                for &idx in &runnable_indices {
                    let mut step_spec = payload.spec_steps[idx].clone();
                    match resolve_task_step_bindings(&mut step_spec, &payload.steps) {
                        Ok(ResolvedTaskBindings::Skip(skip_outcome)) => {
                            self.apply_step_outcome(
                                tenant,
                                task_id,
                                idx,
                                &step_spec.id,
                                payload,
                                Ok(skip_outcome),
                                false,
                            )?;
                        }
                        Ok(ResolvedTaskBindings::Single) => {
                            let step_proof = active_approval.as_ref().and_then(|(sid, proof)| {
                                (sid == &step_spec.id).then(|| proof.clone())
                            });
                            if step_proof.is_some() {
                                *active_approval = None;
                            }
                            let ancestor_steps = collect_task_step_ancestors(
                                payload.strategy,
                                &payload.spec_steps,
                                idx,
                            );
                            to_spawn.push((idx, step_spec, None, step_proof, ancestor_steps));
                        }
                        Ok(ResolvedTaskBindings::Foreach(items)) => {
                            let ancestor_steps = collect_task_step_ancestors(
                                payload.strategy,
                                &payload.spec_steps,
                                idx,
                            );
                            to_spawn.push((idx, step_spec, Some(items), None, ancestor_steps));
                        }
                        Err(err) => {
                            let _ = self.apply_step_outcome(
                                tenant,
                                task_id,
                                idx,
                                &step_spec.id,
                                payload,
                                Err(err.clone()),
                                false,
                            );
                            for &sib_idx in &runnable_indices {
                                if payload.steps[sib_idx].state == TaskStatus::Working {
                                    payload.steps[sib_idx].state = TaskStatus::Canceled;
                                }
                            }
                            if payload.saga
                                && let Some(comp_err) = self
                                    .compensate_completed_task_steps(ctx, task_id, payload)
                                    .await
                            {
                                return Err(comp_err);
                            }
                            return Err(err);
                        }
                    }
                }

                let wave_cancel = cancel.child_token();
                let mut set = JoinSet::new();
                for (idx, step_spec, foreach_items, step_proof, ancestor_steps) in to_spawn {
                    let engine = self.clone();
                    let ctx_owned = ctx.clone();
                    let tenant_owned = tenant.clone();
                    let payload_ctx_id = payload.context_id.clone();
                    let cancel_child = wave_cancel.child_token();
                    set.spawn(async move {
                        let res = engine
                            .execute_step_kind(
                                &ctx_owned,
                                &tenant_owned,
                                task_id,
                                &step_spec,
                                foreach_items.as_deref(),
                                &ancestor_steps,
                                payload_ctx_id.as_deref(),
                                step_proof.as_ref(),
                                cancel_child,
                            )
                            .await;
                        (idx, step_spec.id, res)
                    });
                }
                let mut first_err: Option<GapError> = None;
                let mut pending_approvals: Vec<(usize, String, TaskStepApprovalRequest)> =
                    Vec::new();
                while let Some(joined) = set.join_next().await {
                    let (idx, step_id, res) = joined.map_err(|e| {
                        GapError::new(ErrorCode::Internal, format!("step task join error: {e}"))
                    })?;
                    match res {
                        Ok(TaskStepKindOutcome::ApprovalRequired(req)) => {
                            payload.steps[idx].state = TaskStatus::Submitted;
                            pending_approvals.push((idx, step_id, req));
                        }
                        Ok(TaskStepKindOutcome::Resolved(ok_out)) => {
                            let _ = self.apply_step_outcome(
                                tenant,
                                task_id,
                                idx,
                                &step_id,
                                payload,
                                Ok(ok_out),
                                true,
                            );
                        }
                        Err(err) => {
                            if let Err(applied_err) = self.apply_step_outcome(
                                tenant,
                                task_id,
                                idx,
                                &step_id,
                                payload,
                                Err(err),
                                true,
                            ) && first_err.is_none()
                            {
                                first_err = Some(applied_err);
                                wave_cancel.cancel();
                            }
                        }
                    }
                }
                if let Some(err) = first_err {
                    if payload.saga
                        && let Some(comp_err) = self
                            .compensate_completed_task_steps(ctx, task_id, payload)
                            .await
                    {
                        return Err(comp_err);
                    }
                    return Err(err);
                }
                if !pending_approvals.is_empty() {
                    pending_approvals.sort_by_key(|(idx, _, _)| *idx);
                    if let Some((idx, step_id, req)) = pending_approvals.into_iter().next() {
                        self.record_pending_step_approval(
                            ctx, task_id, idx, &step_id, payload, req,
                        );
                        return Ok(WaveExecutionOutcome::InputRequired);
                    }
                }
                self.checkpoint_working_payload(tenant, task_id, payload)?;
            }
        }
        Ok(WaveExecutionOutcome::Completed)
    }

    fn record_pending_step_approval(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        idx: usize,
        step_id: &str,
        payload: &mut TaskStatePayload,
        req: TaskStepApprovalRequest,
    ) {
        let now = self.clock.now_timestamp();
        let expires_at = add_millis_clamped(now, self.config.approval_ttl_ms);
        let approval_id = ApprovalId::new_v7();
        let args_hash = canonical_args_hash(&req.operation, &req.arguments);
        let args_hash_hex = hex_encode(&args_hash);
        let summary = deterministic_approval_summary(
            &req.operation,
            &req.target_branch,
            req.side_effect,
            &req.arguments,
        );
        let se_label = match req.side_effect {
            SideEffectLevel::None => "NONE",
            SideEffectLevel::Reversible => "REVERSIBLE",
            SideEffectLevel::Irreversible => "IRREVERSIBLE",
            SideEffectLevel::Unknown => "UNKNOWN",
        };
        payload.steps[idx].state = TaskStatus::InputRequired;
        payload.pending_approval_step_id = Some(step_id.to_owned());
        payload.pending_approval = Some(PendingApprovalView {
            id: approval_id.to_string(),
            action: req.operation.clone(),
            summary: summary.clone(),
            side_effect: se_label.to_owned(),
            expires_at,
        });
        payload.pending_approval_detail = Some(PendingApproval {
            approval_id,
            task_id,
            requester_id: ctx.principal.id.clone(),
            requester_delegation: ctx
                .principal
                .delegation
                .iter()
                .map(|d| d.id.clone())
                .collect(),
            operation: req.operation,
            args_hash_hex,
            idempotency_key: req.idempotency_key,
            summary,
            side_effect: req.side_effect,
            four_eyes: req.four_eyes,
            bound_steps: Vec::new(),
            created_at: now,
            expires_at,
            rejected_reason: None,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_step_outcome(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        idx: usize,
        step_id: &str,
        payload: &mut TaskStatePayload,
        outcome: GapResult<(serde_json::Value, Option<String>, Vec<TaskArtifactView>)>,
        record_executed: bool,
    ) -> GapResult<()> {
        let rt_rec = if record_executed {
            self.gapql_runner
                .step_runtime_record(tenant, task_id, step_id)
        } else {
            None
        };
        match outcome {
            Ok((val, remote_id, artifacts)) => {
                payload.steps[idx].state = TaskStatus::Completed;
                payload.steps[idx].skipped_on_missing = !record_executed;
                payload.steps[idx].result = Some(val);
                payload.steps[idx].error = None;
                payload.steps[idx].runtime_record = rt_rec;
                if remote_id.is_some() {
                    payload.steps[idx].remote_task_id = remote_id;
                }
                if record_executed && !payload.completed_step_order.contains(&idx) {
                    payload.completed_step_order.push(idx);
                }
                payload.artifacts.extend(artifacts);
                Ok(())
            }
            Err(err) => {
                payload.steps[idx].state = if err.code() == ErrorCode::Cancelled {
                    TaskStatus::Canceled
                } else {
                    TaskStatus::Failed
                };
                payload.steps[idx].skipped_on_missing = false;
                payload.steps[idx].runtime_record = rt_rec;
                payload.steps[idx].error = Some(TaskErrorView {
                    code: err.code().as_str().to_owned(),
                    message: format!("step `{step_id}` failed: {}", err.message()),
                    retryable: err.retry().retryable,
                    reason: None,
                });
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_single_step(
        &self,
        ctx: &RequestContext,
        tenant: &TenantScope,
        task_id: TaskId,
        step: &TaskStepSpec,
        foreach_items: Option<&[std::collections::BTreeMap<String, serde_json::Value>]>,
        ancestor_steps: &[TaskStepSpec],
        payload: &TaskStatePayload,
        approval_proof: Option<&ApprovalProof>,
        cancel: &CancellationToken,
    ) -> GapResult<TaskStepKindOutcome> {
        self.execute_step_kind(
            ctx,
            tenant,
            task_id,
            step,
            foreach_items,
            ancestor_steps,
            payload.context_id.as_deref(),
            approval_proof,
            cancel.child_token(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_step_kind(
        &self,
        ctx: &RequestContext,
        tenant: &TenantScope,
        task_id: TaskId,
        step: &TaskStepSpec,
        foreach_items: Option<&[std::collections::BTreeMap<String, serde_json::Value>]>,
        ancestor_steps: &[TaskStepSpec],
        context_id: Option<&str>,
        approval_proof: Option<&ApprovalProof>,
        cancel: CancellationToken,
    ) -> GapResult<TaskStepKindOutcome> {
        let has_dataflow_binding = !step.bindings.is_empty();
        let bound_vars: Vec<String> = step
            .bindings
            .iter()
            .map(|b| b.to_var.trim_start_matches('$').to_owned())
            .collect();
        let scoped_idem = if let Some(ref explicit) = step.idempotency_key {
            IdempotencyKey::new(explicit).ok().unwrap_or_else(|| {
                let base_str = ctx
                    .idempotency_key
                    .as_ref()
                    .map_or("task", IdempotencyKey::as_str);
                scope_raw_step_idempotency_key(base_str, task_id, &step.id)
            })
        } else {
            let base_str = ctx
                .idempotency_key
                .as_ref()
                .map_or("task", IdempotencyKey::as_str);
            scope_raw_step_idempotency_key(base_str, task_id, &step.id)
        };
        let mut step_ctx = ctx.clone();
        step_ctx.idempotency_key = Some(scoped_idem);

        match &step.kind {
            TaskStepKind::Gapql {
                document,
                variables,
            } => {
                if let Some(item_vars) = foreach_items {
                    let res = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_foreach_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            document,
                            variables,
                            item_vars,
                            context_id,
                            &bound_vars,
                            cancel.clone(),
                        ) => r?,
                    };
                    Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                } else {
                    let out = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            document,
                            variables,
                            context_id,
                            approval_proof,
                            ancestor_steps,
                            &bound_vars,
                            has_dataflow_binding,
                            cancel.clone(),
                        ) => r?,
                    };
                    match out {
                        TaskStepExecutionOutcome::Completed(res) => {
                            Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                        }
                        TaskStepExecutionOutcome::ApprovalRequired(req) => {
                            Ok(TaskStepKindOutcome::ApprovalRequired(req))
                        }
                    }
                }
            }
            TaskStepKind::Operation {
                operation,
                variables,
            } => {
                let doc = format!("op:{operation}");
                if let Some(item_vars) = foreach_items {
                    let res = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_foreach_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            &doc,
                            variables,
                            item_vars,
                            context_id,
                            &bound_vars,
                            cancel.clone(),
                        ) => r?,
                    };
                    Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                } else {
                    let out = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            &doc,
                            variables,
                            context_id,
                            approval_proof,
                            ancestor_steps,
                            &bound_vars,
                            has_dataflow_binding,
                            cancel.clone(),
                        ) => r?,
                    };
                    match out {
                        TaskStepExecutionOutcome::Completed(res) => {
                            Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                        }
                        TaskStepExecutionOutcome::ApprovalRequired(req) => {
                            Ok(TaskStepKindOutcome::ApprovalRequired(req))
                        }
                    }
                }
            }
            TaskStepKind::PersistedOperationId {
                persisted_operation_id,
                variables,
            } => {
                let doc = format!("persisted:{persisted_operation_id}");
                if let Some(item_vars) = foreach_items {
                    let res = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_foreach_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            &doc,
                            variables,
                            item_vars,
                            context_id,
                            &bound_vars,
                            cancel.clone(),
                        ) => r?,
                    };
                    Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                } else {
                    let out = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            &doc,
                            variables,
                            context_id,
                            approval_proof,
                            ancestor_steps,
                            &bound_vars,
                            has_dataflow_binding,
                            cancel.clone(),
                        ) => r?,
                    };
                    match out {
                        TaskStepExecutionOutcome::Completed(res) => {
                            Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                        }
                        TaskStepExecutionOutcome::ApprovalRequired(req) => {
                            Ok(TaskStepKindOutcome::ApprovalRequired(req))
                        }
                    }
                }
            }
            TaskStepKind::Delegate {
                branch,
                operation,
                message,
                expect_artifacts,
            } => {
                if foreach_items.is_some() {
                    return Err(GapError::new(
                        ErrorCode::UnsupportedFeature,
                        "FOREACH_ITEM binding is not supported on delegated task steps",
                    ));
                }
                let hopped_ctx = advance_delegated_hop(&step_ctx, branch, self.config.max_hops)?;
                let mut current = self
                    .delegated_client
                    .start_task(
                        &hopped_ctx,
                        branch,
                        operation,
                        context_id,
                        message,
                        expect_artifacts,
                        cancel.clone(),
                    )
                    .await?;
                let remote_id = current.remote_task_id.clone();
                self.record_delegated_target(tenant, task_id, branch.clone(), remote_id.clone());

                while !current.status.is_terminal() {
                    if cancel.is_cancelled() {
                        let _ = self
                            .delegated_client
                            .cancel_remote_task(
                                &hopped_ctx,
                                branch,
                                &remote_id,
                                Some("task canceled"),
                            )
                            .await;
                        return Err(GapError::new(
                            ErrorCode::Cancelled,
                            "delegated step canceled",
                        ));
                    }
                    tokio::select! {
                        () = cancel.cancelled() => {
                            let _ = self
                                .delegated_client
                                .cancel_remote_task(&hopped_ctx, branch, &remote_id, Some("task canceled"))
                                .await;
                            return Err(GapError::new(ErrorCode::Cancelled, "delegated step canceled"));
                        }
                        () = tokio::time::sleep(self.config.delegate_poll_interval) => {}
                    }
                    current = self
                        .delegated_client
                        .get_remote_task(&hopped_ctx, branch, &remote_id)
                        .await?;
                }

                match current.status {
                    TaskStatus::Completed => Ok(TaskStepKindOutcome::Resolved((
                        current.result.unwrap_or(serde_json::Value::Null),
                        Some(remote_id),
                        current.artifacts,
                    ))),
                    TaskStatus::Canceled => Err(GapError::new(
                        ErrorCode::Cancelled,
                        "delegated branch canceled remote task",
                    )),
                    TaskStatus::Rejected => Err(GapError::new(
                        ErrorCode::Forbidden,
                        current
                            .error
                            .map_or_else(|| "delegated step rejected".to_owned(), |e| e.message),
                    )),
                    _ => Err(GapError::new(
                        ErrorCode::BranchError,
                        current
                            .error
                            .map_or_else(|| "delegated step failed".to_owned(), |e| e.message),
                    )),
                }
            }
        }
    }

    fn finalize_completed_task(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        payload: &mut TaskStatePayload,
    ) -> GapResult<TaskView> {
        let result_value = match payload.strategy {
            TaskStrategy::Parallel => {
                // RUN-082: PARALLEL merges step results as an ordered array of step results.
                let merged: Vec<serde_json::Value> = payload
                    .steps
                    .iter()
                    .map(|s| s.result.clone().unwrap_or(serde_json::Value::Null))
                    .collect();
                serde_json::Value::Array(merged)
            }
            TaskStrategy::Single | TaskStrategy::Sequential => payload
                .steps
                .last()
                .and_then(|s| s.result.clone())
                .unwrap_or(serde_json::Value::Null),
            TaskStrategy::Dag => {
                // RUN-082 / FLOW-002: DAG emits terminal sink step(s) (steps with out-degree 0
                // in `depends_on`) in topological wave order, independent of step declaration order.
                let referenced_deps: BTreeSet<&str> = payload
                    .spec_steps
                    .iter()
                    .flat_map(|s| s.depends_on.iter().map(String::as_str))
                    .collect();
                let mut sink_indices: Vec<usize> = if let Ok(waves) =
                    validate_submission_steps(TaskStrategy::Dag, &payload.spec_steps)
                {
                    waves
                        .into_iter()
                        .flatten()
                        .filter(|&idx| {
                            payload
                                .spec_steps
                                .get(idx)
                                .is_some_and(|spec| !referenced_deps.contains(spec.id.as_str()))
                        })
                        .collect()
                } else {
                    payload
                        .spec_steps
                        .iter()
                        .enumerate()
                        .filter_map(|(idx, spec)| {
                            (!referenced_deps.contains(spec.id.as_str())).then_some(idx)
                        })
                        .collect()
                };
                if sink_indices.is_empty()
                    && let Some(&last_completed) = payload.completed_step_order.last()
                {
                    sink_indices.push(last_completed);
                }
                match sink_indices.as_slice() {
                    [] => payload
                        .steps
                        .last()
                        .and_then(|s| s.result.clone())
                        .unwrap_or(serde_json::Value::Null),
                    [single_idx] => payload
                        .steps
                        .get(*single_idx)
                        .and_then(|s| s.result.clone())
                        .unwrap_or(serde_json::Value::Null),
                    many => {
                        let mut map = serde_json::Map::new();
                        for &idx in many {
                            if let Some(step) = payload.steps.get(idx) {
                                map.insert(
                                    step.id.clone(),
                                    step.result.clone().unwrap_or(serde_json::Value::Null),
                                );
                            }
                        }
                        serde_json::Value::Object(map)
                    }
                }
            }
        };

        let artifact = if result_value.is_null() {
            None
        } else {
            let bytes = serde_json::to_vec(&result_value).map_err(|e| {
                GapError::new(ErrorCode::Internal, format!("serialize task output: {e}"))
            })?;
            let art = match &self.blobs {
                Some(blob_store) => {
                    let stored = blob_store
                        .put_artifact(tenant, task_id, "application/json", &bytes)
                        .map_err(map_store_err)?;
                    TaskArtifactView::from_stored(
                        format!("art-{task_id}"),
                        Some("result".to_owned()),
                        stored,
                    )
                }
                None => TaskArtifactView {
                    id: format!("art-{task_id}"),
                    name: Some("result".to_owned()),
                    media_type: "application/json".to_owned(),
                    data: Some(result_value),
                    uri: None,
                    sha256: None,
                },
            };
            payload.artifacts.push(art.clone());
            Some(art)
        };

        self.persist_transition(
            tenant,
            task_id,
            TaskStatus::Completed,
            payload,
            Some(None),
            Some(None),
            TaskEventPayload {
                step_id: None,
                message: Some("task completed".to_owned()),
                artifact,
                reason: None,
            },
        )
    }

    fn check_deadline_and_cancel(
        &self,
        payload: &TaskStatePayload,
        cancel: &CancellationToken,
    ) -> GapResult<()> {
        if cancel.is_cancelled() {
            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
        }
        if let Some(deadline_at) = payload.deadline_at
            && self.clock.now_timestamp() >= deadline_at
        {
            return Err(GapError::new(
                ErrorCode::DeadlineExceeded,
                "task deadline exceeded",
            ));
        }
        Ok(())
    }

    fn checkpoint_working_payload(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        payload: &mut TaskStatePayload,
    ) -> GapResult<()> {
        let now = self.clock.now_timestamp();
        payload.last_seq = payload.last_seq.saturating_add(1);
        let payload_json = serialize_json(payload)?;
        let evt_meta = serialize_json(&TaskEventPayload {
            step_id: payload
                .steps
                .iter()
                .find(|s| s.state == TaskStatus::Working)
                .map(|s| s.id.clone()),
            message: Some("checkpointed task step state".to_owned()),
            artifact: None,
            reason: None,
        })?;
        let (_, evt) = self
            .store
            .checkpoint_progress(
                tenant,
                task_id,
                &self.config.worker_id,
                &payload_json,
                &evt_meta,
                now,
            )
            .map_err(map_store_err)?;
        payload.last_seq = evt.seq;
        self.hub.publish(tenant, TaskEventView::from_record(&evt));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_transition(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        to_status: TaskStatus,
        payload: &mut TaskStatePayload,
        lease_owner: Option<Option<String>>,
        lease_expires_at: Option<Option<Timestamp>>,
        event_meta: TaskEventPayload,
    ) -> GapResult<TaskView> {
        let now = self.clock.now_timestamp();
        let next_seq_est = payload.last_seq.saturating_add(1);
        payload.last_seq = next_seq_est;
        let payload_json = serialize_json(payload)?;
        let event_payload_json = serialize_json(&event_meta)?;

        let (rec, evt) = self
            .store
            .transition_task(
                tenant,
                &TaskTransitionRequest {
                    task_id,
                    to_status,
                    payload_json: Some(payload_json),
                    lease_owner,
                    lease_expires_at,
                    event_payload_json,
                    now,
                },
            )
            .map_err(map_store_err)?;

        payload.last_seq = evt.seq;
        // Persist first (above), then publish to subscribers (RUN-080).
        self.hub.publish(tenant, TaskEventView::from_record(&evt));
        TaskView::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}")))
    }

    /// Reads a single task in the caller's tenant (`Query.gap.task`, `INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] on store/serialization failures.
    pub fn gap_task(&self, ctx: &RequestContext, task_id: TaskId) -> GapResult<Option<TaskView>> {
        let tenant = ctx.tenant_scope();
        let Some(rec) = self
            .store
            .get_task(&tenant, task_id)
            .map_err(map_store_err)?
        else {
            return Ok(None);
        };
        let mut view = TaskView::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}")))?;
        if view.last_seq == 0
            && let Ok(events) = self.store.events_from(&tenant, rec.task_id, 0)
            && let Some(last) = events.last()
        {
            view.last_seq = last.seq;
        }
        Ok(Some(view))
    }

    /// Lists tasks in the caller's tenant with cursor pagination (`Query.gap.tasks`, `INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on invalid `after` cursors or [`ErrorCode::Internal`]
    /// on store errors.
    pub fn gap_tasks(
        &self,
        ctx: &RequestContext,
        filter: &TaskListFilter,
    ) -> GapResult<TaskConnectionView> {
        let tenant = ctx.tenant_scope();
        let all = self
            .store
            .list_tasks(
                &tenant,
                &TaskQueryFilter {
                    status: None,
                    limit: None,
                },
            )
            .map_err(map_store_err)?;

        let after_id = match filter.after.as_deref() {
            Some(cur) if !cur.trim().is_empty() => Some(cur.parse::<TaskId>().map_err(|_| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("invalid task pagination cursor `{cur}`"),
                )
            })?),
            _ => None,
        };

        let page_size = filter.first.unwrap_or(20).clamp(1, 200);
        let mut filtered = Vec::new();
        for rec in &all {
            if let Some(after) = after_id
                && rec.task_id <= after
            {
                continue;
            }
            if let Some(ref states) = filter.states
                && !states.contains(&rec.status)
            {
                continue;
            }
            let mut view = TaskView::from_record(rec).map_err(|e| {
                GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
            })?;
            if view.last_seq == 0
                && let Ok(events) = self.store.events_from(&tenant, rec.task_id, 0)
                && let Some(last) = events.last()
            {
                view.last_seq = last.seq;
            }
            if let Some(ref ctx_id) = filter.context_id
                && view.context_id.as_deref() != Some(ctx_id.as_str())
            {
                continue;
            }
            filtered.push(view);
        }

        let has_next_page = filtered.len() > page_size;
        if has_next_page {
            filtered.truncate(page_size);
        }
        let end_cursor = filtered.last().map(|t| t.id.to_string());
        Ok(TaskConnectionView {
            nodes: filtered,
            has_next_page,
            end_cursor,
        })
    }

    /// Idempotently cancels a task, firing its local [`CancellationToken`] and propagating
    /// `CancelTask` to any active delegated branch tasks (`Mutation.gap.cancelTask`, `RUN-084`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`] if missing or [`ErrorCode::TaskInvalidState`] if the task
    /// already finished in `COMPLETED`, `FAILED`, or `REJECTED`.
    pub async fn gap_cancel_task(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        reason: Option<&str>,
    ) -> GapResult<TaskView> {
        let tenant = ctx.tenant_scope();
        let rec = self
            .store
            .get_task(&tenant, task_id)
            .map_err(map_store_err)?
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                )
            })?;

        if rec.status == TaskStatus::Canceled {
            return TaskView::from_record(&rec).map_err(|e| {
                GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
            });
        }
        if rec.status.is_terminal() {
            return Err(GapError::new(
                ErrorCode::TaskInvalidState,
                format!(
                    "cannot cancel task `{task_id}` in terminal state {:?}",
                    rec.status
                ),
            ));
        }

        let mut payload = TaskStatePayload::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt payload: {e}")))?;

        let mut remote_targets = Vec::new();
        let tenant_str = tenant.tenant().as_str();
        for ctrl in self.controls.iter() {
            if !ctrl.retired.load(Ordering::Acquire)
                && ctrl.tenant == tenant_str
                && ctrl.task_id == task_id
            {
                ctrl.cancel.cancel();
                for item in ctrl.delegated.iter() {
                    remote_targets.push(item.clone());
                }
            }
        }
        for (idx, snap) in payload.steps.iter().enumerate() {
            if !snap.state.is_terminal()
                && let Some(ref remote_id) = snap.remote_task_id
                && let TaskStepKind::Delegate { branch, .. } = &payload.spec_steps[idx].kind
                && !remote_targets
                    .iter()
                    .any(|(b, r)| b == branch && r == remote_id)
            {
                remote_targets.push((branch.clone(), remote_id.clone()));
            }
        }

        for (branch, remote_id) in remote_targets {
            let _ = self
                .delegated_client
                .cancel_remote_task(ctx, &branch, &remote_id, reason)
                .await;
        }

        for step in &mut payload.steps {
            if !step.state.is_terminal() {
                step.state = TaskStatus::Canceled;
            }
        }
        payload.pending_approval = None;
        payload.pending_approval_step_id = None;
        payload.pending_approval_detail = None;
        let comp_err = if payload.saga {
            let comp_ctx = build_task_owner_context(ctx, &payload);
            self.compensate_completed_task_steps(&comp_ctx, task_id, &payload)
                .await
        } else {
            None
        };
        let reason_text = reason.unwrap_or("canceled").to_owned();
        let (target_status, event_reason, event_message) = if let Some(err) = comp_err {
            payload.error = Some(TaskErrorView {
                code: err.code().as_str().to_owned(),
                message: err.message().to_owned(),
                retryable: false,
                reason: Some("needs_manual_intervention".to_owned()),
            });
            (
                TaskStatus::Failed,
                Some("needs_manual_intervention".to_owned()),
                Some(err.message().to_owned()),
            )
        } else {
            payload.error = Some(TaskErrorView {
                code: ErrorCode::Cancelled.as_str().to_owned(),
                message: format!("task canceled: {reason_text}"),
                retryable: false,
                reason: Some("canceled".to_owned()),
            });
            (
                TaskStatus::Canceled,
                Some("canceled".to_owned()),
                Some(reason_text),
            )
        };

        let view = match self.persist_transition(
            &tenant,
            task_id,
            target_status,
            &mut payload,
            Some(None),
            Some(None),
            TaskEventPayload {
                step_id: None,
                message: event_message,
                artifact: None,
                reason: event_reason,
            },
        ) {
            Ok(v) => v,
            Err(err) if err.code() == ErrorCode::TaskInvalidState => {
                // Re-read in case concurrent worker finished or canceled just before transition.
                let latest = self
                    .store
                    .get_task(&tenant, task_id)
                    .map_err(map_store_err)?
                    .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task vanished"))?;
                if latest.status == target_status || latest.status == TaskStatus::Canceled {
                    return TaskView::from_record(&latest).map_err(|e| {
                        GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
                    });
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        self.clear_control(&tenant, task_id);
        Ok(view)
    }

    /// Subscribes to persisted replay (`seq >= effective_from_seq`) followed by live task events
    /// (`Subscription.gapTaskEvents`, `RUN-080`, `INV-13`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] for malformed `Last-Event-ID`,
    /// [`ErrorCode::TaskNotFound`] if missing, or [`ErrorCode::Internal`] on store failures.
    pub fn gap_task_events(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        from_seq: u64,
        sse_last_event_id: Option<&str>,
    ) -> GapResult<TaskEventStream> {
        let tenant = ctx.tenant_scope();
        let effective_from = parse_sse_last_event_id(sse_last_event_id, from_seq.max(1))?;
        self.hub
            .subscribe(self.store.as_ref(), &tenant, task_id, effective_from)
    }

    /// Pauses a `WORKING` task in `INPUT_REQUIRED` awaiting approval (`RUN-071`, `RUN-085`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`] or [`ErrorCode::TaskInvalidState`] on FSM mismatch.
    pub fn pause_for_approval(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        approval: PendingApprovalView,
    ) -> GapResult<TaskView> {
        let tenant = ctx.tenant_scope();
        let rec = self
            .store
            .get_task(&tenant, task_id)
            .map_err(map_store_err)?
            .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task not found"))?;
        let mut payload = TaskStatePayload::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt payload: {e}")))?;
        let msg = approval.summary.clone();
        payload.pending_approval = Some(approval);
        self.persist_transition(
            &tenant,
            task_id,
            TaskStatus::InputRequired,
            &mut payload,
            Some(None),
            Some(None),
            TaskEventPayload {
                step_id: None,
                message: Some(msg),
                artifact: None,
                reason: Some("input_required".to_owned()),
            },
        )
    }

    /// Expires stale `INPUT_REQUIRED` tasks past `approval_ttl_ms` into `REJECTED(reason=approval_expired)`
    /// (`RUN-085`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if the store operation fails.
    pub fn expire_stale_approvals(&self, tenant: &TenantScope) -> GapResult<Vec<TaskView>> {
        let now = self.clock.now_timestamp();
        let expired = self
            .store
            .expire_stale_approvals(tenant, now, self.config.approval_ttl_ms)
            .map_err(map_store_err)?;
        let mut views = Vec::with_capacity(expired.len());
        for (rec, evt) in expired {
            self.hub.publish(tenant, TaskEventView::from_record(&evt));
            let view = TaskView::from_record(&rec).map_err(|e| {
                GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
            })?;
            views.push(view);
        }
        Ok(views)
    }

    /// Expires stale `INPUT_REQUIRED` tasks past `approval_ttl_ms` or their embedded
    /// `expires_at` deadline, running reverse-order `@compensate` rollback for `saga: true`
    /// tasks before transitioning to `REJECTED(reason=approval_expired)` or
    /// `FAILED(reason=needs_manual_intervention)` (`FLOW-011`, `RUN-085`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if store reads or transitions fail.
    pub async fn expire_stale_approvals_with_compensation(
        &self,
        ctx: &RequestContext,
    ) -> GapResult<Vec<TaskView>> {
        let tenant = ctx.tenant_scope();
        let now = self.clock.now_timestamp();
        let cutoff_ms = now
            .unix_millis()
            .saturating_sub(self.config.approval_ttl_ms);
        let waiting = self
            .store
            .list_tasks(
                &tenant,
                &gap_store::tasks::TaskQueryFilter {
                    status: Some(TaskStatus::InputRequired),
                    limit: None,
                },
            )
            .map_err(map_store_err)?;

        let mut views = Vec::new();
        for rec in waiting {
            let Ok(mut payload) = TaskStatePayload::from_record(&rec) else {
                continue;
            };
            let is_expired = payload
                .pending_approval_detail
                .as_ref()
                .is_some_and(|p| now >= p.expires_at)
                || payload
                    .pending_approval
                    .as_ref()
                    .is_some_and(|p| now >= p.expires_at)
                || rec.updated_at.unix_millis() <= cutoff_ms;
            if !is_expired {
                continue;
            }

            let comp_err = if payload.saga {
                self.compensate_rejected_task(ctx, &rec).await
            } else {
                None
            };
            payload.pending_approval = None;
            payload.pending_approval_detail = None;
            payload.pending_approval_step_id = None;

            let (target_status, err_view) = if let Some(err) = comp_err {
                (
                    TaskStatus::Failed,
                    TaskErrorView {
                        code: err.code().as_str().to_owned(),
                        message: err.message().to_owned(),
                        retryable: false,
                        reason: Some("needs_manual_intervention".to_owned()),
                    },
                )
            } else {
                (
                    TaskStatus::Rejected,
                    TaskErrorView {
                        code: "GAP_FORBIDDEN".to_owned(),
                        message: "approval expired".to_owned(),
                        retryable: false,
                        reason: Some("approval_expired".to_owned()),
                    },
                )
            };

            for step in &mut payload.steps {
                if step.state == TaskStatus::InputRequired {
                    step.state = target_status;
                    step.error = Some(err_view.clone());
                }
            }
            payload.error = Some(err_view.clone());

            match self.persist_transition(
                &tenant,
                rec.task_id,
                target_status,
                &mut payload,
                Some(None),
                Some(None),
                TaskEventPayload {
                    step_id: None,
                    message: Some(err_view.message),
                    artifact: None,
                    reason: err_view.reason,
                },
            ) {
                Ok(view) => views.push(view),
                Err(err) if err.code() == ErrorCode::TaskInvalidState => {}
                Err(err) => return Err(err),
            }
        }
        Ok(views)
    }

    /// Prunes terminal tasks older than `retention_ms` (`RUN-086`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] on store errors.
    pub fn prune_retained_tasks(&self, tenant: &TenantScope) -> GapResult<usize> {
        let now = self.clock.now_timestamp();
        self.store
            .prune_terminal_tasks(tenant, now, self.config.retention_ms)
            .map_err(map_store_err)
    }

    /// Runs before gateway readiness (`RUN-081`, `RUN-091`): claims recoverable `SUBMITTED`/`WORKING`
    /// tasks with expired leases (or matching this worker's identity), resumes steps marked
    /// `resumable` (or carrying an `idempotency_key` + `connector_replay_safe`), and marks
    /// non-resumable in-flight tasks `FAILED(code=GAP_INTERNAL, reason=crash)`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] or [`ErrorCode::CycleUnbounded`] on recovery failure.
    pub async fn recover_before_readiness(&self, ctx: &RequestContext) -> GapResult<Vec<TaskView>> {
        let tenant = ctx.tenant_scope();
        let recoverable = self
            .store
            .list_recoverable_tasks(&tenant)
            .map_err(map_store_err)?;
        let now = self.clock.now_timestamp();
        let lease_exp = self.lease_expires_at(now);
        let mut outcomes = Vec::new();

        for rec in recoverable {
            let mut payload: TaskStatePayload = serde_json::from_str(&rec.payload_json)
                .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt payload: {e}")))?;

            if rec.status == TaskStatus::Working {
                let claimed = self
                    .store
                    .claim_lease(&tenant, rec.task_id, &self.config.worker_id, now, lease_exp)
                    .map_err(map_store_err)?;
                if !claimed {
                    continue;
                }
            }

            let mut crash_blocked = false;
            for (idx, snap) in payload.steps.iter_mut().enumerate() {
                if snap.state == TaskStatus::Working {
                    if payload.spec_steps[idx].is_crash_resumable() {
                        snap.state = TaskStatus::Submitted;
                    } else {
                        crash_blocked = true;
                        snap.state = TaskStatus::Failed;
                        snap.error = Some(TaskErrorView {
                            code: ErrorCode::Internal.as_str().to_owned(),
                            message: "in-flight step interrupted by worker crash".to_owned(),
                            retryable: false,
                            reason: Some("crash".to_owned()),
                        });
                    }
                }
            }

            if crash_blocked {
                payload.error = Some(TaskErrorView {
                    code: ErrorCode::Internal.as_str().to_owned(),
                    message: "in-flight non-resumable step interrupted by worker crash".to_owned(),
                    retryable: false,
                    reason: Some("crash".to_owned()),
                });
                let failed_view = self.persist_transition(
                    &tenant,
                    rec.task_id,
                    TaskStatus::Failed,
                    &mut payload,
                    Some(None),
                    Some(None),
                    TaskEventPayload {
                        step_id: None,
                        message: Some("worker crash recovery marked task failed".to_owned()),
                        artifact: None,
                        reason: Some("crash".to_owned()),
                    },
                )?;
                outcomes.push(failed_view);
            } else {
                let waves = validate_submission_steps(payload.strategy, &payload.spec_steps)?;
                let view = self
                    .run_task_from_state(ctx, rec.task_id, payload, waves)
                    .await?;
                outcomes.push(view);
            }
        }

        Ok(outcomes)
    }
    /// Resumes a `submitTask` task after `ApprovalGate::decide_approval` transitioned it from
    /// `INPUT_REQUIRED` back to `WORKING`, supplying `proof` for the approved step and running as
    /// the original submitting principal (`RUN-071`, `RUN-082`, `FLOW-008`, `FLOW-011`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`], [`ErrorCode::CycleUnbounded`], or execution/store errors.
    pub async fn resume_after_approval(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        proof: ApprovalProof,
    ) -> GapResult<TaskView> {
        let tenant = ctx.tenant_scope();
        let rec = self
            .store
            .get_task(&tenant, task_id)
            .map_err(map_store_err)?
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                )
            })?;
        let mut payload = TaskStatePayload::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt payload: {e}")))?;
        let approved_step_id = payload.pending_approval_step_id.take();
        payload.pending_approval = None;
        payload.pending_approval_detail = None;
        let decided_at_str = proof
            .decided_at
            .as_ref()
            .and_then(|ts| {
                let nanos = i128::from(ts.seconds) * 1_000_000_000 + i128::from(ts.nanos);
                Timestamp::from_unix_nanos(nanos).ok()
            })
            .unwrap_or_else(|| self.clock.now_timestamp())
            .to_string();
        payload.approval_record = Some(super::types::TaskApprovalRecord {
            approval_id: proof.approval_id.clone(),
            decided_by: proof.decided_by.clone(),
            decided_at: decided_at_str,
            signature: proof.signature.clone(),
        });
        for step in &mut payload.steps {
            if step.state == TaskStatus::InputRequired {
                step.state = TaskStatus::Submitted;
            }
        }
        let waves = validate_submission_steps(payload.strategy, &payload.spec_steps)?;
        let submit_ctx = build_task_owner_context(ctx, &payload);
        self.run_task_from_state_with_approval(
            &submit_ctx,
            task_id,
            payload,
            waves,
            approved_step_id.map(|sid| (sid, proof)),
        )
        .await
    }

    /// Compensates completed steps of a `saga: true` task that was rejected at `INPUT_REQUIRED`
    /// (`RUN-074`, `FLOW-011`).
    pub async fn compensate_rejected_task(
        &self,
        ctx: &RequestContext,
        task: &TaskRecord,
    ) -> Option<GapError> {
        let Ok(payload) = TaskStatePayload::from_record(task) else {
            return None;
        };
        if !payload.saga {
            return None;
        }
        let submit_ctx = build_task_owner_context(ctx, &payload);
        self.compensate_completed_task_steps(&submit_ctx, task.task_id, &payload)
            .await
    }

    async fn compensate_completed_task_steps(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        payload: &TaskStatePayload,
    ) -> Option<GapError> {
        let reverse_indices: Vec<usize> = if !payload.completed_step_order.is_empty() {
            payload.completed_step_order.iter().copied().rev().collect()
        } else {
            (0..payload.steps.len()).rev().collect()
        };

        let mut comp_failures: Vec<String> = Vec::new();
        for idx in reverse_indices {
            let Some(snap) = payload.steps.get(idx) else {
                continue;
            };
            if snap.state != TaskStatus::Completed {
                continue;
            }
            let Some(ref comp_op) = payload.spec_steps[idx].compensate_operation else {
                continue;
            };
            let comp_vars = serde_json::json!({
                "stepId": payload.spec_steps[idx].id,
                "originalResult": snap.result,
            });
            let comp_doc = format!("compensate:{comp_op}");
            if let Err(comp_err) = self
                .gapql_runner
                .run_gapql_with_context(
                    ctx,
                    &comp_doc,
                    &comp_vars,
                    payload.context_id.as_deref(),
                    CancellationToken::new(),
                )
                .await
            {
                let step_id = &payload.spec_steps[idx].id;
                let msg = comp_err.message().to_owned();
                self.alert_sink.alert_manual_intervention(
                    ctx.snapshot.tenant_id.as_str(),
                    &task_id.to_string(),
                    step_id,
                    &msg,
                );
                comp_failures.push(format!("step `{step_id}`: {msg}"));
            }
        }

        if comp_failures.is_empty() {
            None
        } else {
            let full = format!(
                "saga rollback needs_manual_intervention: {}",
                comp_failures.join("; ")
            );
            let bounded: String = full.chars().take(300).collect();
            Some(GapError::new(ErrorCode::BranchError, bounded))
        }
    }
}

type TaskStepResolvedOutcome = (serde_json::Value, Option<String>, Vec<TaskArtifactView>);

enum TaskStepKindOutcome {
    Resolved(TaskStepResolvedOutcome),
    ApprovalRequired(TaskStepApprovalRequest),
}

enum WaveExecutionOutcome {
    Completed,
    InputRequired,
}

enum SubmitPreparation {
    Replay(TaskView),
    InProgress {
        storage_key: String,
        req_hash: [u8; 32],
    },
    Fresh {
        view: TaskView,
        task_id: TaskId,
        waves: Vec<Vec<usize>>,
        payload: Box<TaskStatePayload>,
        idem_reservation: Option<(String, [u8; 32])>,
    },
}

enum ResolvedTaskBindings {
    Skip(TaskStepResolvedOutcome),
    Single,
    Foreach(Vec<std::collections::BTreeMap<String, serde_json::Value>>),
}

const DEFAULT_TASK_FOREACH_FANOUT: usize = 1_000;

/// Collects all transitive ancestor [`TaskStepSpec`]s for `steps[target_idx]` (`FLOW-008`, `REC-009`).
#[must_use]
pub fn collect_task_step_ancestors(
    strategy: TaskStrategy,
    steps: &[TaskStepSpec],
    target_idx: usize,
) -> Vec<TaskStepSpec> {
    if target_idx >= steps.len() {
        return Vec::new();
    }
    if strategy == TaskStrategy::Sequential {
        return steps[..target_idx].to_vec();
    }

    let id_to_idx: std::collections::BTreeMap<&str, usize> = steps
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.as_str(), i))
        .collect();
    let mut visited = std::collections::BTreeSet::new();
    let mut stack: Vec<usize> = Vec::new();

    for dep in &steps[target_idx].depends_on {
        if let Some(&idx) = id_to_idx.get(dep.as_str())
            && idx != target_idx
            && visited.insert(idx)
        {
            stack.push(idx);
        }
    }
    for b in &steps[target_idx].bindings {
        if let Some(&idx) = id_to_idx.get(b.from_step.as_str())
            && idx != target_idx
            && visited.insert(idx)
        {
            stack.push(idx);
        }
    }

    while let Some(cur) = stack.pop() {
        for dep in &steps[cur].depends_on {
            if let Some(&idx) = id_to_idx.get(dep.as_str())
                && idx != target_idx
                && visited.insert(idx)
            {
                stack.push(idx);
            }
        }
        for b in &steps[cur].bindings {
            if let Some(&idx) = id_to_idx.get(b.from_step.as_str())
                && idx != target_idx
                && visited.insert(idx)
            {
                stack.push(idx);
            }
        }
    }

    visited.into_iter().map(|i| steps[i].clone()).collect()
}

fn build_task_owner_context(ctx: &RequestContext, payload: &TaskStatePayload) -> RequestContext {
    let owner_principal = payload.principal.clone().unwrap_or_else(|| {
        gap_core::context::Principal::new(
            payload.principal_id.clone(),
            gap_core::context::PrincipalKind::Agent,
            ctx.tenant.clone(),
        )
    });
    let owner_idem = payload
        .idempotency_key
        .as_deref()
        .and_then(|k| IdempotencyKey::new(k).ok())
        .or_else(|| ctx.idempotency_key.clone());
    RequestContext::try_new(
        ctx.request_id,
        owner_principal.tenant.clone(),
        owner_principal,
        ctx.deadline,
        ctx.budget,
        ctx.trace.clone(),
        payload.hop_count,
        owner_idem,
        Arc::clone(&ctx.snapshot),
    )
    .unwrap_or_else(|_| ctx.clone())
}

fn compute_submit_task_request_hash(ctx: &RequestContext, input: &SubmitTaskInput) -> [u8; 32] {
    let canonical = serde_json::json!({
        "principal": ctx.principal.id,
        "contextId": input.context_id,
        "goal": input.goal,
        "strategy": input.strategy,
        "saga": input.saga,
        "deadlineMs": input.deadline_ms,
        "steps": input.steps,
    });
    blake3_hash(canonical.to_string().as_bytes())
}

fn scope_raw_step_idempotency_key(base: &str, task_id: TaskId, step_id: &str) -> IdempotencyKey {
    let candidate = format!("{base}:task:{task_id}:step:{step_id}");
    if let Ok(scoped) = IdempotencyKey::new(candidate) {
        return scoped;
    }
    let mut buf = Vec::with_capacity(base.len() + step_id.len() + 38);
    buf.extend_from_slice(base.as_bytes());
    buf.push(0);
    buf.extend_from_slice(task_id.to_string().as_bytes());
    buf.push(0);
    buf.extend_from_slice(step_id.as_bytes());
    let digest = hex_encode(&blake3_hash(&buf));
    let hashed = format!("ts:{task_id}:{}", &digest[..32]);
    IdempotencyKey::new(hashed).unwrap_or_else(|_| {
        IdempotencyKey::new(format!("ts:{task_id}")).unwrap_or_else(|_| {
            IdempotencyKey::new("ts-fallback").unwrap_or_else(|_| IdempotencyKey::generate_v7())
        })
    })
}

fn resolve_task_step_bindings(
    step: &mut TaskStepSpec,
    snapshots: &[TaskStepSnapshot],
) -> GapResult<ResolvedTaskBindings> {
    if step.bindings.is_empty() {
        return Ok(ResolvedTaskBindings::Single);
    }

    let mut bound_map = serde_json::Map::new();
    let mut foreach_lists: Vec<(String, Vec<serde_json::Value>)> = Vec::new();

    for binding in &step.bindings {
        let ptr = gap_ql::SafeJsonPointer::parse(&binding.path)?;
        let upstream = snapshots
            .iter()
            .find(|s| s.id == binding.from_step && s.state == TaskStatus::Completed)
            .and_then(|s| s.result.as_ref());

        match binding.mode {
            gap_ql::BindingMode::ForeachItem => {
                let raw_items: Vec<serde_json::Value> = match upstream {
                    None => Vec::new(),
                    Some(root) => {
                        let (vals, saw_wildcard) =
                            crate::pipeline::bindings::extract_pointer_values(root, ptr.segments());
                        if saw_wildcard {
                            vals
                        } else {
                            match vals.into_iter().next() {
                                Some(serde_json::Value::Array(arr)) => arr,
                                Some(serde_json::Value::Null) | None => Vec::new(),
                                Some(other) => vec![other],
                            }
                        }
                    }
                };
                let unique = crate::pipeline::bindings::jcs_deduplicate_values(raw_items)
                    .map_err(|g| GapError::new(g.extensions.code, g.message))?;
                if unique.is_empty() {
                    match binding.on_missing {
                        gap_ql::MissingBindingPolicy::Skip => {
                            return Ok(ResolvedTaskBindings::Skip((
                                serde_json::Value::Null,
                                None,
                                Vec::new(),
                            )));
                        }
                        gap_ql::MissingBindingPolicy::Fail => {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "task step `{}` missing required FOREACH_ITEM binding `{}` from `{}` at `{}`",
                                    step.id, binding.to_var, binding.from_step, binding.path
                                ),
                            ));
                        }
                        gap_ql::MissingBindingPolicy::PassNull => {
                            foreach_lists
                                .push((binding.to_var.clone(), vec![serde_json::Value::Null]));
                        }
                    }
                } else {
                    foreach_lists.push((binding.to_var.clone(), unique));
                }
            }
            gap_ql::BindingMode::Value => {
                let extracted = upstream.and_then(|root| {
                    let (vals, saw_wildcard) =
                        crate::pipeline::bindings::extract_pointer_values(root, ptr.segments());
                    if saw_wildcard {
                        if vals.is_empty() {
                            None
                        } else {
                            Some(serde_json::Value::Array(vals))
                        }
                    } else {
                        vals.into_iter().next()
                    }
                });

                let is_missing = match &extracted {
                    None => true,
                    Some(serde_json::Value::Null) => true,
                    Some(serde_json::Value::Array(arr)) if arr.is_empty() => true,
                    Some(_) => false,
                };

                if is_missing {
                    match binding.on_missing {
                        gap_ql::MissingBindingPolicy::Skip => {
                            return Ok(ResolvedTaskBindings::Skip((
                                serde_json::Value::Null,
                                None,
                                Vec::new(),
                            )));
                        }
                        gap_ql::MissingBindingPolicy::Fail => {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "task step `{}` missing required binding `{}` from `{}` at `{}`",
                                    step.id, binding.to_var, binding.from_step, binding.path
                                ),
                            ));
                        }
                        gap_ql::MissingBindingPolicy::PassNull => {
                            bound_map.insert(binding.to_var.clone(), serde_json::Value::Null);
                        }
                    }
                } else if let Some(val) = extracted {
                    bound_map.insert(binding.to_var.clone(), val);
                }
            }
        }
    }

    match &mut step.kind {
        TaskStepKind::Gapql { variables, .. }
        | TaskStepKind::Operation { variables, .. }
        | TaskStepKind::PersistedOperationId { variables, .. } => {
            if !variables.is_object() {
                *variables = serde_json::Value::Object(serde_json::Map::new());
            }
            if let Some(obj) = variables.as_object_mut() {
                for (k, v) in bound_map {
                    obj.insert(k, v);
                }
            }
        }
        TaskStepKind::Delegate { message, .. } => {
            if !message.is_object() {
                *message = serde_json::Value::Object(serde_json::Map::new());
            }
            if let Some(obj) = message.as_object_mut() {
                for (k, v) in bound_map {
                    obj.insert(k, v);
                }
            }
        }
    }

    if foreach_lists.is_empty() {
        return Ok(ResolvedTaskBindings::Single);
    }

    let mut combos: Vec<std::collections::BTreeMap<String, serde_json::Value>> =
        vec![std::collections::BTreeMap::new()];
    for (var_name, items) in foreach_lists {
        let projected_count = combos.len().saturating_mul(items.len());
        if projected_count > DEFAULT_TASK_FOREACH_FANOUT {
            return Err(GapError::new(
                ErrorCode::JoinLimitExceeded,
                format!(
                    "task step `{}` FOREACH_ITEM unique batch size {projected_count} exceeds fanout limit {DEFAULT_TASK_FOREACH_FANOUT}",
                    step.id
                ),
            ));
        }
        let mut next = Vec::with_capacity(projected_count);
        for existing in &combos {
            for item in &items {
                let mut merged = existing.clone();
                merged.insert(var_name.clone(), item.clone());
                next.push(merged);
            }
        }
        combos = next;
    }

    Ok(ResolvedTaskBindings::Foreach(combos))
}

fn add_millis_clamped(base: Timestamp, delta_ms: i64) -> Timestamp {
    Timestamp::from_unix_millis(base.unix_millis().saturating_add(delta_ms)).unwrap_or(base)
}

fn serialize_json<T: serde::Serialize>(val: &T) -> GapResult<String> {
    serde_json::to_string(val).map_err(|e| {
        GapError::new(
            ErrorCode::Internal,
            format!("task JSON serialize error: {e}"),
        )
    })
}

fn map_store_err(err: StoreError) -> GapError {
    match err {
        StoreError::NotFound => GapError::new(ErrorCode::TaskNotFound, "task not found"),
        StoreError::Conflict => {
            GapError::new(ErrorCode::TaskInvalidState, "invalid task state transition")
        }
        StoreError::Invalid { field, reason } => GapError::new(
            ErrorCode::ValidationError,
            format!("invalid task store field `{field}`: {reason}"),
        ),
        other => GapError::new(ErrorCode::Internal, format!("task store failure: {other}")),
    }
}
