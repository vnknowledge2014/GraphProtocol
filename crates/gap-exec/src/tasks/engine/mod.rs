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

mod execution;
mod helpers;
mod lifecycle;

pub use helpers::collect_task_step_ancestors;
use helpers::{
    ResolvedTaskBindings, SubmitPreparation, TaskStepKindOutcome, WaveExecutionOutcome,
    add_millis_clamped, build_task_owner_context, compute_submit_task_request_hash, map_store_err,
    resolve_task_step_bindings, scope_raw_step_idempotency_key, serialize_json,
};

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
}
