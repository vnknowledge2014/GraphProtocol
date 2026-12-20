//! Lock-free Dataflow Pipeline DAG executor, runtime bindings, Rule-of-Two pre-execution authz,
//! sagas, cancellation, and `REC-009` execution receipts (`FLOW-003`, `FLOW-006`..`FLOW-012`,
//! `REC-009`, `INV-02`, `INV-04`, `INV-11`, `INV-12`, `INV-18`).

pub mod bindings;
pub mod executor;
pub mod receipt;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use gap_core::clock::{Clock, SystemClock, Timestamp};
use gap_core::context::Principal;
use gap_core::ids::TaskId;
use gap_plan::{DataflowPipelineNode, Plan};
use gap_proto::ngc::v1::ApprovalProof;
use gap_ql::PipelineStepStatus;
use gap_sec::authz::{CompiledPolicySet, DecisionLogger};
use gap_sec::crypto::Ed25519SigningKey;
use gap_sec::session_risk::SessionRiskTracker;
use gap_store::ContextStore;
use gap_store::audit::AuditLog;
use gap_store::idempotency::IdempotencyStore;
use gap_store::tasks::TaskStatus;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::connector_layer::ConnectorRegistry;
use crate::exec::assembly::{NoopResponseRedactor, ResponseRedactor};
use crate::exec::{ExecLimits, GraphqlError};
use crate::mutate::{ApprovalGate, ApprovalReplayGuard, BoundStepApprovalGrant};
use crate::saga::{NoopSagaAlertSink, SagaAlertSink};

pub use bindings::{
    BoundStepInput, extract_pointer_values, jcs_deduplicate_values,
    validate_bound_args_against_schema, validate_value_against_gql_type,
};
pub use executor::{CompletedMutationRecord, PipelineExecutor};
pub use receipt::{compose_pipeline_receipt, compose_pipeline_receipt_with_template};

/// Per-step result matching GraphQL `PipelineStepResult` (`spec/02-gap-ql.md` §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelineStepOutcome {
    /// Step identifier matching `PipelineStepInput.id`.
    pub id: String,
    /// Step execution status (`COMPLETED`, `SKIPPED`, `FAILED`, `CANCELED`, `INPUT_REQUIRED`).
    pub status: PipelineStepStatus,
    /// Projected step JSON output (`null` if skipped/failed).
    pub data: Option<serde_json::Value>,
    /// Sanitized errors attributed to this step (including per-index `FOREACH_ITEM` errors).
    #[serde(default)]
    pub errors: Vec<GraphqlError>,
}

/// Approval descriptor returned when a mutating pipeline pauses at `INPUT_REQUIRED` (`FLOW-008`, `FLOW-011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelinePendingApproval {
    /// Approval identifier (`UUIDv7`).
    pub id: String,
    /// Qualified mutation operation awaiting approval.
    pub action: String,
    /// Deterministic redacted approval summary (`RUN-071`, `SEC-085`).
    pub summary: String,
    /// Verified side-effect level (`REVERSIBLE`, `IRREVERSIBLE`, `UNKNOWN`).
    pub side_effect: String,
    /// Approval expiration instant.
    pub expires_at: Timestamp,
}

/// Per-step branch/trust provenance recorded during pipeline execution (`CMP-007`, `CMP-028`, `SEC-083`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelineStepProvenance {
    /// Step identifier matching `PipelineStepInput.id`.
    pub step_id: String,
    /// Branch slug touched by this step.
    pub branch: String,
    /// Operation identifier on the branch.
    pub operation: String,
    /// Trust tier (`"T0"`, `"T1"`, `"T2"`).
    pub trust: String,
}

/// Per-step executed runtime metadata captured by [`PipelineExecutor`] (`FLOW-008`, `REC-009`, `SEC-083`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PipelineStepRuntimeRecord {
    /// Actually executed branch/operation bindings for this step (empty if skipped or all items filtered).
    pub bindings: Vec<gap_sec::audit::receipt::ReceiptBranchBinding>,
    /// Rule-of-Two taint flags contributed by this step's executed operations.
    pub taint: gap_sec::audit::receipt::TaintSummary,
    /// Trust tier and classification metadata contributed by this step's executed operations.
    pub risk_metadata: Vec<(gap_core::snapshot::TrustTier, String)>,
    /// Whether this step executed at least one mutation operation.
    pub has_mutation_op: bool,
}

/// Cached leaf outcome recorded when a multi-leaf step (`PlanNode::Sequence` or
/// `PlanNode::Parallel`) suspends mid-step at `INPUT_REQUIRED` so completed non-idempotent
/// leaves are not re-executed or rejected as `ApprovalProof` replays on resume (`FLOW-008`, `RUN-071`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorLeafOutcome {
    pub(crate) data: Option<serde_json::Value>,
    pub(crate) errors: Vec<GraphqlError>,
    pub(crate) actual_cost: u64,
    pub(crate) completed_mutations: Vec<executor::CompletedMutationRecord>,
    pub(crate) used_approval_proof: Option<ApprovalProof>,
    pub(crate) touched_ops: Vec<gap_sec::audit::receipt::ReceiptBranchBinding>,
}

/// Complete pipeline execution result matching GraphQL `PipelineResult` (`FLOW-001`, `FLOW-009`, `FLOW-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelineExecResult {
    /// Durable task ID populated when suspended at `INPUT_REQUIRED` (`decideApproval`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Overall pipeline state (`COMPLETED`, `FAILED`, `CANCELED`, `INPUT_REQUIRED`).
    pub state: TaskStatus,
    /// Ordered per-step outcomes matching `PipelineStepInput` order or deterministic wave order.
    pub steps: Vec<PipelineStepOutcome>,
    /// `true` when partial errors or skipped steps occurred (`FLOW-009`).
    pub partial: bool,
    /// Pending approval descriptor when `state == INPUT_REQUIRED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval: Option<PipelinePendingApproval>,
    /// Optional `REC-009` W3C VC v2.0 `GapExecutionReceipt` or `PendingReceipt` JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<serde_json::Value>,
    /// Top-level GraphQL execution errors (`GAP_FORBIDDEN`, `GAP_DEADLINE_EXCEEDED`, etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<GraphqlError>,
    /// Accumulated execution cost units.
    pub actual_cost: u64,
    /// Per-step branch/trust provenance (`CMP-007`, `CMP-028`, `SEC-083`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub step_provenance: Vec<PipelineStepProvenance>,
    /// Per-step executed runtime metadata keyed by `step_id` for settled steps (`FLOW-008`, `REC-009`, `SEC-083`).
    #[serde(skip)]
    pub step_runtime_records: BTreeMap<String, PipelineStepRuntimeRecord>,
    /// Step IDs that settled inside an executed wave (`Completed`, `Failed`, or genuinely
    /// `Skipped` inside an executed wave — never placeholder `Skipped` from unreached waves
    /// or `step_zero_precheck` suspension) (`FLOW-008`, `FLOW-009`).
    #[serde(skip)]
    pub settled_step_ids: BTreeSet<String>,
    /// Exact pipeline step ID that produced `pending_approval` when `state == INPUT_REQUIRED`
    /// (`FLOW-008`, `RUN-071`, `RUN-081`).
    #[serde(skip)]
    pub suspended_step_id: Option<String>,
    /// Exact mutation-leaf `approval_proofs` key (`{step_id}:{response_key}`) for
    /// `pending_approval` when `state == INPUT_REQUIRED` (`FLOW-008`, `RUN-071`, `FLOW-011`).
    #[serde(skip)]
    pub suspended_proof_key: Option<String>,
    /// Completed intra-step leaves captured when a step suspends mid-sequence/parallel (`FLOW-008`, `RUN-071`).
    #[serde(skip)]
    pub completed_leaf_outcomes: BTreeMap<String, PriorLeafOutcome>,
    /// Committed forward mutations captured prior to `INPUT_REQUIRED` suspension so `saga: true`
    /// pipelines can suspend, resume, or roll back on rejection/cancellation (`FLOW-008`, `FLOW-011`).
    #[serde(skip)]
    pub completed_mutations: Vec<CompletedMutationRecord>,
    /// Precomputed [`gap_sec::audit::receipt::ReceiptCredentialSubject`] template populated for
    /// standard read pipelines under `BATCHED_ASYNC` (`!sync_read_receipts`) so the transport
    /// layer can register `AsyncReceiptSpec` on `AuditSequencerHook` (`REC-007`, `FLOW-001`).
    #[serde(skip)]
    pub pending_receipt_subject: Option<gap_sec::audit::receipt::ReceiptCredentialSubject>,
    /// `true` when at least one unbatchable `FOREACH_ITEM` step executed per-key fallback (`FLOW-006`).
    #[serde(skip)]
    pub per_key_fallback_used: bool,
}

/// Shared optional runtime services wired into [`PipelineExecutor`].
#[derive(Clone)]
pub struct PipelineRuntimeDeps {
    /// Branch connector registry for `Fetch` and `Mutate` steps.
    pub registry: Arc<ConnectorRegistry>,
    /// Clock used for deadlines, audit timestamps, and approval expiry.
    pub clock: Arc<dyn Clock>,
    /// Field-level response redactor (`RUN-061`).
    pub redactor: Arc<dyn ResponseRedactor>,
    /// Compiled Cedar policy set (`FLOW-007`).
    pub policy: Option<Arc<CompiledPolicySet>>,
    /// Cedar decision logger (`SEC-024`).
    pub decision_logger: Option<Arc<dyn DecisionLogger>>,
    /// Rule-of-Two session risk tracker (`FLOW-008`).
    pub session_risk: Option<Arc<SessionRiskTracker>>,
    /// Local context graph store for `PlanNode::Traverse` steps.
    pub context_store: Option<Arc<dyn ContextStore>>,
    /// Idempotency store for mutating pipeline steps (`FLOW-011`).
    pub idempotency: Option<Arc<dyn IdempotencyStore>>,
    /// Hash-chained audit log (`INV-14`, `REC-007`, `FLOW-011`).
    pub audit: Option<Arc<dyn AuditLog>>,
    /// Human approval gate (`INPUT_REQUIRED` suspension, `RUN-071`).
    pub approval_gate: Option<Arc<ApprovalGate>>,
    /// Anti-replay tracker for `ApprovalProof` consumption.
    pub approval_replay_guard: Arc<ApprovalReplayGuard>,
    /// Auto-approve Cedar policy set (`RUN-070`).
    pub auto_approve_policies: Option<Arc<CompiledPolicySet>>,
    /// Saga alert sink invoked on `@compensate` rollback failure (`RUN-074`).
    pub alert_sink: Arc<dyn SagaAlertSink>,
    /// Gateway Ed25519 signing key for `REC-009` execution receipts.
    pub receipt_signing_key: Option<Ed25519SigningKey>,
    /// Shared gateway secret redactor for connector errors and execution receipts (`SEC-041`, `ADR-034`).
    pub secret_redactor: Arc<gap_sec::vault::Redactor>,
    /// Optional CSPRNG-seeded cursor signing key for `PlanNode::Traverse` steps.
    /// When `None`, a fresh key is generated via `gap_core::csprng_bytes_32()`.
    pub cursor_key: Option<gap_core::cursor::CursorKey>,
}

impl std::fmt::Debug for PipelineRuntimeDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineRuntimeDeps")
            .field("has_policy", &self.policy.is_some())
            .field("has_session_risk", &self.session_risk.is_some())
            .field("has_context_store", &self.context_store.is_some())
            .field("has_idempotency", &self.idempotency.is_some())
            .field("has_audit", &self.audit.is_some())
            .field("has_approval_gate", &self.approval_gate.is_some())
            .field("has_receipt_key", &self.receipt_signing_key.is_some())
            .field("has_cursor_key", &self.cursor_key.is_some())
            .finish_non_exhaustive()
    }
}

impl PipelineRuntimeDeps {
    /// Creates minimal runtime dependencies backed by `registry`.
    #[must_use]
    pub fn new(registry: Arc<ConnectorRegistry>) -> Self {
        Self {
            registry,
            clock: Arc::new(SystemClock),
            redactor: Arc::new(NoopResponseRedactor),
            policy: None,
            decision_logger: None,
            session_risk: None,
            context_store: None,
            idempotency: None,
            audit: None,
            approval_gate: None,
            approval_replay_guard: Arc::new(ApprovalReplayGuard::new()),
            auto_approve_policies: None,
            alert_sink: Arc::new(NoopSagaAlertSink),
            receipt_signing_key: None,
            secret_redactor: Arc::new(gap_sec::vault::Redactor::new()),
            cursor_key: None,
        }
    }
}

/// Per-request inputs for executing a compiled [`DataflowPipelineNode`] (`FLOW-005`..`FLOW-012`).
#[derive(Clone)]
pub struct PipelineExecContext {
    /// Pinned supergraph snapshot (`INV-01`).
    pub snapshot: Arc<gap_core::snapshot::Snapshot>,
    /// Outer compiled plan (used for `planHash` and cost summary).
    pub plan: Arc<Plan>,
    /// Compiled dataflow pipeline node.
    pub pipeline: DataflowPipelineNode,
    /// Caller GraphQL request variables.
    pub variables: serde_json::Map<String, serde_json::Value>,
    /// Overall monotonic request deadline (`RUN-030`).
    pub deadline: Instant,
    /// Request cancellation token (`RUN-031`, `INV-12`).
    pub cancel: CancellationToken,
    /// Execution limits (`max_parallel_fetches`, `max_response_bytes`, margins).
    pub limits: ExecLimits,
    /// Runtime `max_pipeline_fanout` bound for `FOREACH_ITEM` unique keys (`FLOW-006`, default `1000`).
    pub max_pipeline_fanout: usize,
    /// Whether `FOREACH_ITEM` may fall back to per-key calls when `max_batch_size == 0` (`false` default).
    pub allow_per_key_fallback: bool,
    /// Request correlation identifier.
    pub request_id: String,
    /// Authenticated caller principal (`SEC-010`).
    pub principal: Principal,
    /// Delegation chain principals (`SEC-012`).
    pub delegators: Vec<Principal>,
    /// Authenticated session or connection ID used to derive fallback `contextId` (`FLOW-008`).
    pub auth_session_id: String,
    /// Signed `ApprovalProof`s keyed by `step_id` (or `step_id:response_key` / operation name) for approval resumption.
    pub approval_proofs: BTreeMap<String, ApprovalProof>,
    /// Explicit per-step grants for disclosed bound-variable mutation steps approved via `decideApproval` (`FLOW-008`, `FLOW-011`, `NGC-032`).
    pub bound_step_grants: BTreeMap<(String, String, String), BoundStepApprovalGrant>,
    /// Steps already completed in an earlier `INPUT_REQUIRED` suspension wave so multi-stage approval resumes do not re-execute completed steps (`FLOW-001`, `FLOW-008`, `RUN-071`).
    pub prior_completed_steps: BTreeMap<String, PipelineStepOutcome>,
    /// Intra-step leaves already completed before an `INPUT_REQUIRED` suspension inside the same step (`FLOW-008`, `RUN-071`).
    pub prior_completed_leaves: BTreeMap<String, PriorLeafOutcome>,
    /// Forward mutations committed prior to an `INPUT_REQUIRED` suspension so `saga: true`
    /// resume or rejection/cancellation can compensate in reverse order (`FLOW-008`, `FLOW-011`).
    pub prior_completed_mutations: Vec<CompletedMutationRecord>,
    /// Per-step executed runtime metadata captured prior to `INPUT_REQUIRED` suspension (`FLOW-008`, `REC-009`, `SEC-083`).
    pub prior_step_runtime_records: BTreeMap<String, PipelineStepRuntimeRecord>,
    /// Require distinct approver (`four_eyes`) when gating irreversible/tainted mutations (`RUN-071`).
    pub four_eyes: bool,
    /// Client opted into `extensions.gap.features: ["executionReceipt"]` (`REC-006`).
    pub request_receipt: bool,
    /// Isolated synchronous read receipt mode (`REC-007`).
    pub sync_read_receipts: bool,
    /// Tenant privacy salt for `auditChainCommitment` & `actorChain` pseudonymization (`REC-008`).
    pub tenant_salt: [u8; 32],
    /// Gateway issuer DID/URI (`REC-001`).
    pub issuer: String,
    /// Verification method URI (`REC-001`).
    pub verification_method: String,
    /// Whether `auditChainCommitment` is pseudonymous (`REC-008`).
    pub pseudonymous_chain_id: bool,
    /// Optional task ID if executing inside a durable `TaskEngine` task.
    pub task_id: Option<TaskId>,
}

impl std::fmt::Debug for PipelineExecContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineExecContext")
            .field("request_id", &self.request_id)
            .field("tenant", &self.snapshot.tenant_id)
            .field("principal", &self.principal.id)
            .field("is_mutation", &self.pipeline.is_mutation)
            .field("waves", &self.pipeline.waves.len())
            .finish_non_exhaustive()
    }
}

impl PipelineExecContext {
    /// Builds a [`PipelineExecContext`] with safe production defaults.
    #[must_use]
    pub fn new(
        snapshot: Arc<gap_core::snapshot::Snapshot>,
        plan: Arc<Plan>,
        pipeline: DataflowPipelineNode,
        principal: Principal,
        deadline: Instant,
    ) -> Self {
        Self {
            snapshot,
            plan,
            pipeline,
            variables: serde_json::Map::new(),
            deadline,
            cancel: CancellationToken::new(),
            limits: ExecLimits::default(),
            max_pipeline_fanout: 1_000,
            allow_per_key_fallback: false,
            request_id: TaskId::new_v7().to_string(),
            principal,
            delegators: Vec::new(),
            auth_session_id: "default-session".to_owned(),
            approval_proofs: BTreeMap::new(),
            bound_step_grants: BTreeMap::new(),
            prior_completed_steps: BTreeMap::new(),
            prior_completed_leaves: BTreeMap::new(),
            prior_completed_mutations: Vec::new(),
            prior_step_runtime_records: BTreeMap::new(),
            four_eyes: true,
            request_receipt: false,
            sync_read_receipts: false,
            tenant_salt: [0x5Au8; 32],
            issuer: "did:web:gateway.gap.local".to_owned(),
            verification_method: "did:web:gateway.gap.local#gw-ed25519-1".to_owned(),
            pseudonymous_chain_id: true,
            task_id: None,
        }
    }
}
