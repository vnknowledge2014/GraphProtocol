//! Typed GAP-QL Task API models matching `crates/gap-ql/schema/builtin.graphql` (`RUN-080`..`RUN-086`).

use gap_core::clock::Timestamp;
use gap_core::ids::TaskId;
use gap_ql::{BindingMode, MissingBindingPolicy};
use gap_store::tasks::{StoredArtifact, TaskEventRecord, TaskRecord, TaskStatus};
use serde::{Deserialize, Serialize};

/// Execution scheduling strategy for a submitted task (`RUN-082`, `ADR-016`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskStrategy {
    /// Single executable step.
    #[default]
    Single,
    /// Independent steps executed concurrently; results merged into an array.
    Parallel,
    /// Ordered steps where step `i` waits for step `i - 1`.
    Sequential,
    /// Directed acyclic graph defined by explicit `depends_on` edges.
    Dag,
}

const fn default_binding_mode() -> BindingMode {
    BindingMode::Value
}

const fn default_missing_policy() -> MissingBindingPolicy {
    MissingBindingPolicy::Skip
}

/// Declarative inter-step binding inside a [`TaskStepSpec`] (`FLOW-001`, `FLOW-003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskBindingSpec {
    /// Upstream step identifier (must be an ancestor in `depends_on` / sequential order).
    pub from_step: String,
    /// Restricted safe RFC 6901 JSON-Pointer path (`^(/([A-Za-z0-9_.-]+|\[\*\]))+$`).
    pub path: String,
    /// Target GraphQL variable name (without `$`).
    pub to_var: String,
    /// Binding mode (`VALUE` vs `FOREACH_ITEM`).
    #[serde(default = "default_binding_mode")]
    pub mode: BindingMode,
    /// Policy when the extracted value is missing or `null`.
    #[serde(default = "default_missing_policy")]
    pub on_missing: MissingBindingPolicy,
}

/// Kind of work performed by a task step (`RUN-082`, `FLOW-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskStepKind {
    /// Executes a GAP-QL document through the normal execution pipeline *as the submitting principal*.
    Gapql {
        /// GAP-QL query or mutation document.
        document: String,
        /// Optional JSON variable bindings.
        #[serde(default)]
        variables: serde_json::Value,
    },
    /// Executes a named root/persisted operation (`TaskStepInput.operation`, `FLOW-001`).
    Operation {
        /// Operation name or `<branch>.<op>`.
        operation: String,
        /// Optional JSON variable bindings.
        #[serde(default)]
        variables: serde_json::Value,
    },
    /// Executes a registered 64-hex SHA-256 persisted operation (`TaskStepInput.persistedOperationId`, `FLOW-001`).
    PersistedOperationId {
        /// 64-character lowercase hex persisted operation ID.
        persisted_operation_id: String,
        /// Optional JSON variable bindings.
        #[serde(default)]
        variables: serde_json::Value,
    },
    /// Delegates execution to a remote branch (`StartTask`) and mirrors its states.
    Delegate {
        /// Target branch identifier.
        branch: String,
        /// Target operation or skill identifier.
        operation: String,
        /// JSON message payload forwarded to the remote branch.
        #[serde(default)]
        message: serde_json::Value,
        /// Expected artifact media types or names.
        #[serde(default)]
        expect_artifacts: Vec<String>,
    },
}

/// Declarative definition of one step inside a [`SubmitTaskInput`] (`RUN-081`, `RUN-082`, `FLOW-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskStepSpec {
    /// Unique step identifier within the task.
    pub id: String,
    /// Upstream step identifiers that must reach `COMPLETED` before this step runs.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Execution payload (`Gapql`, `Operation`, `PersistedOperationId`, or `Delegate`).
    pub kind: TaskStepKind,
    /// Declarative inter-step data bindings (`FLOW-001`, `FLOW-003`).
    #[serde(default)]
    pub bindings: Vec<TaskBindingSpec>,
    /// Optional `@compensate` operation for `SubmitTaskInput.saga = true` (`FLOW-011`).
    #[serde(default)]
    pub compensate_operation: Option<String>,
    /// Whether this step is checkpointed / idempotent and safe to resume after a worker crash (`RUN-081`).
    #[serde(default)]
    pub resumable: bool,
    /// Optional idempotency key carried by this step (`RUN-081`, `RUN-072`).
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Whether the backing connector guarantees replay-safety for `idempotency_key` (`RUN-081`).
    #[serde(default)]
    pub connector_replay_safe: bool,
}

impl TaskStepSpec {
    /// Constructs a GAP-QL step with default non-resumable crash recovery metadata.
    #[must_use]
    pub fn gapql(
        id: impl Into<String>,
        document: impl Into<String>,
        variables: serde_json::Value,
    ) -> Self {
        Self {
            id: id.into(),
            depends_on: Vec::new(),
            kind: TaskStepKind::Gapql {
                document: document.into(),
                variables,
            },
            bindings: Vec::new(),
            compensate_operation: None,
            resumable: false,
            idempotency_key: None,
            connector_replay_safe: false,
        }
    }

    /// Constructs a named operation step (`FLOW-001`).
    #[must_use]
    pub fn operation(
        id: impl Into<String>,
        operation: impl Into<String>,
        variables: serde_json::Value,
    ) -> Self {
        Self {
            id: id.into(),
            depends_on: Vec::new(),
            kind: TaskStepKind::Operation {
                operation: operation.into(),
                variables,
            },
            bindings: Vec::new(),
            compensate_operation: None,
            resumable: false,
            idempotency_key: None,
            connector_replay_safe: false,
        }
    }

    /// Constructs a persisted operation ID step (`FLOW-001`).
    #[must_use]
    pub fn persisted_operation(
        id: impl Into<String>,
        persisted_operation_id: impl Into<String>,
        variables: serde_json::Value,
    ) -> Self {
        Self {
            id: id.into(),
            depends_on: Vec::new(),
            kind: TaskStepKind::PersistedOperationId {
                persisted_operation_id: persisted_operation_id.into(),
                variables,
            },
            bindings: Vec::new(),
            compensate_operation: None,
            resumable: false,
            idempotency_key: None,
            connector_replay_safe: false,
        }
    }

    /// Constructs a delegated peer/A2A step.
    #[must_use]
    pub fn delegate(
        id: impl Into<String>,
        branch: impl Into<String>,
        operation: impl Into<String>,
        message: serde_json::Value,
    ) -> Self {
        Self {
            id: id.into(),
            depends_on: Vec::new(),
            kind: TaskStepKind::Delegate {
                branch: branch.into(),
                operation: operation.into(),
                message,
                expect_artifacts: Vec::new(),
            },
            bindings: Vec::new(),
            compensate_operation: None,
            resumable: false,
            idempotency_key: None,
            connector_replay_safe: false,
        }
    }

    /// Appends an explicit upstream dependency step ID (`DAG` / `SEQUENTIAL`).
    #[must_use]
    pub fn with_depends_on(mut self, deps: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.depends_on.extend(deps.into_iter().map(Into::into));
        self
    }

    /// Attaches declarative data bindings (`FLOW-001`, `FLOW-003`).
    #[must_use]
    pub fn with_bindings(mut self, bindings: Vec<TaskBindingSpec>) -> Self {
        self.bindings = bindings;
        self
    }

    /// Sets `@compensate` operation name for saga rollback (`FLOW-011`).
    #[must_use]
    pub fn with_compensate(mut self, compensate_operation: impl Into<String>) -> Self {
        self.compensate_operation = Some(compensate_operation.into());
        self
    }

    /// Marks this step as resumable across worker crash recovery (`RUN-081`).
    #[must_use]
    pub const fn with_resumable(mut self, resumable: bool) -> Self {
        self.resumable = resumable;
        self
    }

    /// Attaches an idempotency key and connector replay-safety declaration (`RUN-081`).
    #[must_use]
    pub fn with_idempotent_replay(mut self, key: impl Into<String>, replay_safe: bool) -> Self {
        self.idempotency_key = Some(key.into());
        self.connector_replay_safe = replay_safe;
        self
    }

    /// Returns `true` if a worker crash while this step is `WORKING` can be safely resumed (`RUN-081`).
    #[must_use]
    pub const fn is_crash_resumable(&self) -> bool {
        self.resumable || (self.idempotency_key.is_some() && self.connector_replay_safe)
    }
}

/// Input accepted by `Mutation.gap.submitTask` (`RUN-082`, `RUN-083`, `FLOW-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitTaskInput {
    /// Optional conversation/thread identifier propagated across peer hops (`CMP-023`).
    #[serde(default)]
    pub context_id: Option<String>,
    /// Optional human/agent goal summary.
    #[serde(default)]
    pub goal: Option<String>,
    /// Execution strategy (`SINGLE`, `PARALLEL`, `SEQUENTIAL`, `DAG`).
    #[serde(default)]
    pub strategy: TaskStrategy,
    /// Ordered step declarations.
    pub steps: Vec<TaskStepSpec>,
    /// Relative execution deadline budget in milliseconds from submission (`RUN-083`).
    #[serde(default)]
    pub deadline_ms: Option<u64>,
    /// Optional client idempotency key for task submission / mutation replay (`RUN-072`).
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Enable opt-in reverse `@compensate` saga rollback on step failure (`FLOW-011`).
    #[serde(default)]
    pub saga: bool,
}

/// Structured error attached to a task or step (`spec/02-gap-ql.md`, `RUN-081`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskErrorView {
    /// Canonical `GAP_*` error code string.
    pub code: String,
    /// Sanitized error explanation.
    pub message: String,
    /// Whether the failure is retryable.
    pub retryable: bool,
    /// Optional machine-readable sub-reason (e.g. `"crash"`, `"approval_expired"`, `"canceled"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Output artifact produced by a task (`RUN-086`, `proto/gap/ngc/v1/ngc.proto`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskArtifactView {
    /// Unique artifact identifier.
    pub id: String,
    /// Optional logical name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Declared MIME media type.
    pub media_type: String,
    /// Inline JSON payload when `<= 1 MiB`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    /// External blob URI (`file://...`) when `> 1 MiB` (`RUN-086`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Integrity hex digest paired with `uri` when offloaded (`RUN-086`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl TaskArtifactView {
    /// Builds a [`TaskArtifactView`] from a persisted [`StoredArtifact`] (`RUN-086`).
    #[must_use]
    pub fn from_stored(
        id: impl Into<String>,
        name: Option<String>,
        stored: StoredArtifact,
    ) -> Self {
        match stored {
            StoredArtifact::Inline {
                data, mime_type, ..
            } => {
                let parsed = match serde_json::from_str(&data) {
                    Ok(v) => v,
                    Err(_) => serde_json::Value::String(data),
                };
                Self {
                    id: id.into(),
                    name,
                    media_type: mime_type,
                    data: Some(parsed),
                    uri: None,
                    sha256: None,
                }
            }
            StoredArtifact::Reference(r) => Self {
                id: id.into(),
                name,
                media_type: r.mime_type,
                data: None,
                uri: Some(r.uri),
                sha256: Some(r.sha256),
            },
        }
    }
}

/// Pending human approval descriptor attached when a task enters `INPUT_REQUIRED` (`RUN-071`, `RUN-085`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalView {
    /// Approval request identifier.
    pub id: String,
    /// Operation / action awaiting approval.
    pub action: String,
    /// Deterministic server-generated summary (`RUN-071`, `SEC-085`).
    pub summary: String,
    /// Declared side-effect classification.
    pub side_effect: String,
    /// Expiration instant (`24 h` default TTL, `RUN-085`).
    pub expires_at: Timestamp,
}

/// Persisted branch/operation binding recorded during task step execution (`FLOW-006`, `REC-009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskStepBranchBindingRecord {
    /// Generation-stable branch UUIDv7.
    pub branch_uid: String,
    /// Human-readable branch slug.
    pub branch_id: String,
    /// Trust tier label (`T0`, `T1`, `T2`).
    pub trust_tier: String,
    /// 64-char lowercase hex BLAKE3 digest of branch spec.
    pub spec_hash: String,
    /// 64-char lowercase hex BLAKE3 digest of pinned description (`INV-08`).
    pub pinned_desc_hash: String,
    /// Qualified operation identifier `<branch>.<op>`.
    pub operation_id: String,
    /// 64-char lowercase hex BLAKE3 digest of operation description.
    pub operation_desc_hash: String,
}

/// Persisted taint summary recorded during task step execution (`FLOW-008`, `REC-009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TaskStepTaintRecord {
    /// Whether any untrusted branch input entered dataflow.
    #[serde(default)]
    pub untrusted_input: bool,
    /// Whether sensitive data was accessed.
    #[serde(default)]
    pub sensitive_access: bool,
    /// Whether a side-effecting mutation executed.
    #[serde(default)]
    pub side_effect: bool,
}

/// Persisted authoritative runtime execution record for a single task step (`FLOW-003`, `FLOW-006`, `REC-009`, `INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TaskStepRuntimeRecord {
    /// Executed branch/operation bindings for provenance and VC receipts.
    #[serde(default)]
    pub bindings: Vec<TaskStepBranchBindingRecord>,
    /// Runtime Rule-of-Two taint flags observed for this step.
    #[serde(default)]
    pub taint: TaskStepTaintRecord,
    /// Per-leaf `(TrustTier, classification)` risk metadata executed by this step.
    #[serde(default)]
    pub risk_metadata: Vec<(gap_core::snapshot::TrustTier, String)>,
    /// Whether this step executed a mutation operation.
    #[serde(default)]
    pub has_mutation_op: bool,
}

/// Runtime snapshot of a single step within a [`TaskStatePayload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskStepSnapshot {
    /// Step identifier matching [`TaskStepSpec::id`].
    pub id: String,
    /// Current step FSM state.
    pub state: TaskStatus,
    /// Step output payload when `COMPLETED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// Step error when `FAILED` or `REJECTED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<TaskErrorView>,
    /// Downstream branch remote task ID when `Delegate` (`RUN-082`, `RUN-084`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_task_id: Option<String>,
    /// `true` when this step was skipped via `onMissing: SKIP` (`FLOW-003`, `FLOW-006`, `REC-009`).
    #[serde(default)]
    pub skipped_on_missing: bool,
    /// Authoritative runtime execution record persisted across SQLite reloads (`FLOW-006`, `REC-009`, `INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_record: Option<TaskStepRuntimeRecord>,
}

/// Verified approval proof summary persisted on [`TaskStatePayload`] after `decideApproval`
/// (`REC-003`, `REC-006`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskApprovalRecord {
    /// Approval request identifier.
    pub approval_id: String,
    /// Approving principal identifier.
    pub decided_by: String,
    /// RFC 3339 approval decision timestamp.
    pub decided_at: String,
    /// Base64 Ed25519 signature over the `ApprovalProof`.
    pub signature: String,
}

/// Durable JSON state persisted in [`TaskRecord::payload_json`] (`RUN-080`, `RUN-081`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskStatePayload {
    /// Optional conversation context ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    /// Optional goal description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    /// Execution strategy.
    pub strategy: TaskStrategy,
    /// Whether reverse `@compensate` saga rollback is enabled (`FLOW-011`).
    #[serde(default)]
    pub saga: bool,
    /// Submitting principal identifier (`RUN-082`).
    pub principal_id: String,
    /// Full authenticated submitting principal preserved across `INPUT_REQUIRED` pause/resume (`RUN-082`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<gap_core::context::Principal>,
    /// Client/request base idempotency key preserved across pause/resume (`RUN-072`, `RUN-071`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// Current peer hop count (`RUN-083`, `INV-20`).
    pub hop_count: u8,
    /// Peer trace path (`RUN-083`, `INV-20`).
    #[serde(default)]
    pub trace_path: Vec<String>,
    /// Step definitions retained for crash recovery (`RUN-081`).
    pub spec_steps: Vec<TaskStepSpec>,
    /// Per-step runtime snapshots.
    pub steps: Vec<TaskStepSnapshot>,
    /// Completed step indices recorded in actual execution completion order (`FLOW-011`).
    #[serde(default)]
    pub completed_step_order: Vec<usize>,
    /// Collected task artifacts.
    #[serde(default)]
    pub artifacts: Vec<TaskArtifactView>,
    /// Pending approval descriptor if `INPUT_REQUIRED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval: Option<PendingApprovalView>,
    /// Step identifier awaiting approval when paused in `INPUT_REQUIRED` (`RUN-071`, `RUN-082`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval_step_id: Option<String>,
    /// Detailed pending approval binding (`args_hash`, `idempotency_key`, `four_eyes`) for `ApprovalGate::decide_approval`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval_detail: Option<crate::mutate::PendingApproval>,
    /// Verified approval record preserved after `decideApproval` (`REC-003`, `REC-006`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_record: Option<TaskApprovalRecord>,
    /// Task creation timestamp.
    pub created_at: Timestamp,
    /// Task deadline instant (`RUN-083`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_at: Option<Timestamp>,
    /// Task-level error when `FAILED`, `REJECTED`, or `CANCELED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<TaskErrorView>,
    /// Latest persisted event sequence number (`INV-13`).
    pub last_seq: u64,
}

/// GraphQL/runtime view of a task (`crates/gap-ql/schema/builtin.graphql`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskView {
    /// Task identifier.
    pub id: TaskId,
    /// Optional context ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    /// Current FSM state.
    pub state: TaskStatus,
    /// Execution strategy.
    pub strategy: TaskStrategy,
    /// Per-step execution snapshots.
    pub steps: Vec<TaskStepSnapshot>,
    /// Collected artifacts.
    pub artifacts: Vec<TaskArtifactView>,
    /// Pending approval metadata when `INPUT_REQUIRED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval: Option<PendingApprovalView>,
    /// Submission timestamp.
    pub created_at: Timestamp,
    /// Last transition timestamp.
    pub updated_at: Timestamp,
    /// Deadline instant if bounded (`RUN-083`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_at: Option<Timestamp>,
    /// Highest emitted `TaskEvent` sequence number (`INV-13`).
    pub last_seq: u64,
    /// Task error if failed/rejected/canceled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<TaskErrorView>,
}

impl TaskStatePayload {
    /// Deserializes [`TaskRecord::payload_json`], upgrading [`crate::mutate::PendingApproval`]
    /// payloads produced by `ApprovalGate` into a [`TaskStatePayload`].
    ///
    /// # Errors
    ///
    /// Returns a [`serde_json::Error`] if [`TaskRecord::payload_json`] is neither a
    /// [`TaskStatePayload`] nor a [`crate::mutate::PendingApproval`].
    pub fn from_record(record: &TaskRecord) -> Result<Self, serde_json::Error> {
        match serde_json::from_str::<Self>(&record.payload_json) {
            Ok(payload) => Ok(payload),
            Err(primary_err) => {
                let Ok(pending) =
                    serde_json::from_str::<crate::mutate::PendingApproval>(&record.payload_json)
                else {
                    return Err(primary_err);
                };
                let pending_approval =
                    (record.status == TaskStatus::InputRequired).then(|| PendingApprovalView {
                        id: pending.approval_id.to_string(),
                        action: pending.operation.clone(),
                        summary: pending.summary.clone(),
                        side_effect: format!("{:?}", pending.side_effect).to_ascii_uppercase(),
                        expires_at: pending.expires_at,
                    });
                let rejected_err = (record.status == TaskStatus::Rejected)
                    .then(|| {
                        pending
                            .rejected_reason
                            .as_ref()
                            .map(|reason| TaskErrorView {
                                code: "GAP_FORBIDDEN".to_owned(),
                                message: reason.clone(),
                                retryable: false,
                                reason: Some("approval_rejected".to_owned()),
                            })
                    })
                    .flatten();
                Ok(Self {
                    context_id: None,
                    goal: None,
                    strategy: TaskStrategy::Dag,
                    saga: false,
                    principal_id: pending.requester_id,
                    principal: None,
                    idempotency_key: None,
                    hop_count: 0,
                    trace_path: Vec::new(),
                    spec_steps: Vec::new(),
                    steps: Vec::new(),
                    completed_step_order: Vec::new(),
                    artifacts: Vec::new(),
                    pending_approval,
                    pending_approval_step_id: None,
                    pending_approval_detail: None,
                    approval_record: None,
                    created_at: pending.created_at,
                    deadline_at: None,
                    error: rejected_err,
                    last_seq: 0,
                })
            }
        }
    }
}

impl TaskView {
    /// Materializes a [`TaskView`] from a persisted [`TaskRecord`] and optional highest `seq`.
    ///
    /// # Errors
    ///
    /// Returns a [`serde_json::Error`] if [`TaskRecord::payload_json`] is corrupted.
    pub fn from_record(record: &TaskRecord) -> Result<Self, serde_json::Error> {
        let payload = TaskStatePayload::from_record(record)?;
        let error = match (&payload.error, record.status) {
            (Some(err), _) => Some(err.clone()),
            (None, TaskStatus::Rejected) => Some(TaskErrorView {
                code: "GAP_FORBIDDEN".to_owned(),
                message: "approval expired".to_owned(),
                retryable: false,
                reason: Some("approval_expired".to_owned()),
            }),
            _ => None,
        };
        Ok(Self {
            id: record.task_id,
            context_id: payload.context_id,
            state: record.status,
            strategy: payload.strategy,
            steps: payload.steps,
            artifacts: payload.artifacts,
            pending_approval: payload.pending_approval,
            created_at: payload.created_at,
            updated_at: record.updated_at,
            deadline_at: payload.deadline_at,
            last_seq: payload.last_seq,
            error,
        })
    }
}

/// Paginated list response returned by `Query.gap.tasks` (`builtin.graphql`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskConnectionView {
    /// Page items.
    pub nodes: Vec<TaskView>,
    /// `true` iff more items follow `end_cursor`.
    pub has_next_page: bool,
    /// Opaque pagination cursor for subsequent pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_cursor: Option<String>,
}

/// Compact metadata stored inside [`TaskEventRecord::payload_json`] (`RUN-080`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskEventPayload {
    /// Associated step ID when event tracks step progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    /// Human/log status message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Emitted artifact if this event attached an output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<TaskArtifactView>,
    /// Machine-readable transition reason (e.g. `"approval_expired"`, `"crash"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Streamed or replayed task lifecycle event matching `type TaskEvent` (`RUN-080`, `INV-13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskEventView {
    /// Strictly monotonic per-task sequence number (`INV-13`).
    pub seq: u64,
    /// Owning task ID.
    pub task_id: TaskId,
    /// Emission timestamp.
    pub at: Timestamp,
    /// FSM state resulting from or active during this event.
    pub state: TaskStatus,
    /// Optional associated step ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    /// Optional human-readable message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Optional emitted artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<TaskArtifactView>,
    /// Optional structured reason (`approval_expired`, `crash`, `canceled`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl TaskEventView {
    /// Converts a persisted [`TaskEventRecord`] into a [`TaskEventView`].
    #[must_use]
    pub fn from_record(record: &TaskEventRecord) -> Self {
        let meta: TaskEventPayload = serde_json::from_str(&record.payload_json).unwrap_or_default();
        Self {
            seq: record.seq,
            task_id: record.task_id,
            at: record.emitted_at,
            state: record.status,
            step_id: meta.step_id,
            message: meta.message,
            artifact: meta.artifact,
            reason: meta.reason,
        }
    }
}
