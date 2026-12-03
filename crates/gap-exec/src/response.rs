//! Canonical `GQL-051` partial-response rule and unified pipeline [`ResponseAccumulator`]
//! (`ADR-035 §2`, `GQL-051`, `FLOW-008`, `FLOW-009`, `FLOW-012`, `REC-009`).
//!
//! Every pipeline step outcome (`Completed`, `Skipped`, `Failed`, `Canceled`, `InputRequired`)
//! passes through [`ResponseAccumulator::apply`], ensuring errors, Rule-of-Two taint flags
//! (`TaintSummary`), receipt branch bindings (`ReceiptBranchBinding`), provenance, risk metadata,
//! actual cost, committed mutations, and consumed `ApprovalProof`s are never skipped on `Failed`
//! or `Canceled` arms.
//!
//! [`ResponseAccumulator::finish`] and the shared helpers [`gql051_partial_flag`],
//! [`gql051_partial`], [`has_populated_data`], and [`refresh_response_partial`] provide the
//! single `GQL-051` partial-response rule across `gap-exec`, `gap-transport`, and `gap-server`.

use std::collections::{BTreeMap, BTreeSet};

use gap_core::error::PathSegment;
use gap_core::snapshot::TrustTier;
use gap_proto::ngc::v1::ApprovalProof;
use gap_ql::PipelineStepStatus;
use gap_sec::audit::receipt::{ReceiptBranchBinding, ReceiptDecision, TaintSummary};
use gap_store::tasks::TaskStatus;

use crate::exec::{ExecResponse, GraphqlError};
use crate::pipeline::{
    CompletedMutationRecord, PipelineExecResult, PipelinePendingApproval, PipelineStepOutcome,
    PipelineStepProvenance, PipelineStepRuntimeRecord, PriorLeafOutcome,
};

/// Returns `true` when `value` contains at least one populated (non-null) leaf or empty list
/// (`GQL-051`).
///
/// - `Value::Null` → `false`
/// - `Value::Object(map)` → `true` iff at least one entry value recursively contains populated data
/// - `Value::Array(items)` → `true` iff the array is empty (a valid populated empty GraphQL list)
///   or at least one element recursively contains populated data
/// - `Value::Bool(_) | Value::Number(_) | Value::String(_)` → `true`
#[must_use]
pub fn value_has_populated_data(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => false,
        serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => true,
        serde_json::Value::Array(items) => {
            items.is_empty() || items.iter().any(value_has_populated_data)
        }
        serde_json::Value::Object(map) => map.values().any(value_has_populated_data),
    }
}

/// Returns `true` when `data` is present and contains at least one populated (non-null) value
/// (`GQL-051`).
#[must_use]
pub fn has_populated_data(data: Option<&serde_json::Value>) -> bool {
    data.is_some_and(value_has_populated_data)
}

/// Canonical `GQL-051` partial-response predicate (`ADR-035 §2`, `GQL-051`, `FLOW-009`).
///
/// Returns `true` iff either a nested execution unit (such as an embedded `PipelineResult`)
/// already reported `partial = true`, OR at least one error occurred alongside populated data.
#[must_use]
pub const fn gql051_partial_flag(
    has_populated_progress: bool,
    has_errors: bool,
    nested_partial: bool,
) -> bool {
    nested_partial || (has_populated_progress && has_errors)
}

/// Computes `extensions.gap.partial` for a GraphQL response envelope using the single canonical
/// `GQL-051` rule (`ADR-035 §2`, `GQL-051`).
#[must_use]
pub fn gql051_partial(
    data: Option<&serde_json::Value>,
    errors: &[GraphqlError],
    nested_partial: bool,
) -> bool {
    gql051_partial_flag(has_populated_data(data), !errors.is_empty(), nested_partial)
}

/// Recomputes and stores `resp.extensions.partial` using the canonical `GQL-051` rule
/// (`ADR-035 §2`, `GQL-051`).
pub fn refresh_response_partial(resp: &mut ExecResponse, nested_partial: bool) {
    resp.extensions.partial = gql051_partial(resp.data.as_ref(), &resp.errors, nested_partial);
}

/// Returns `true` when a [`PipelineExecResult`] carries any populated step/leaf progress
/// or is suspended awaiting human approval (`GQL-051`, `FLOW-009`).
#[must_use]
pub fn pipeline_result_has_populated_progress(pipe_res: &PipelineExecResult) -> bool {
    pipe_res.partial
        || pipe_res.state == TaskStatus::InputRequired
        || pipe_res.steps.iter().any(|s| {
            s.status == PipelineStepStatus::Completed && has_populated_data(s.data.as_ref())
        })
        || pipe_res
            .completed_leaf_outcomes
            .values()
            .any(|l| has_populated_data(l.data.as_ref()))
}

/// Computes the canonical `GQL-051` partial flag for a response embedding a
/// [`PipelineExecResult`] (including optional sibling non-pipeline root fields and top-level
/// errors) (`ADR-035 §2`, `GQL-051`, `FLOW-009`).
#[must_use]
pub fn pipeline_result_partial(
    pipe_res: &PipelineExecResult,
    sibling_has_populated_data: bool,
    has_errors: bool,
) -> bool {
    gql051_partial_flag(
        sibling_has_populated_data || pipeline_result_has_populated_progress(pipe_res),
        has_errors || !pipe_res.errors.is_empty(),
        pipe_res.partial,
    )
}

/// Pending approval metadata attached to a [`StepOutcomeKind::InputRequired`] step outcome
/// (`FLOW-008`, `RUN-071`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingStepApproval {
    /// Durable approval task ID (`UUIDv7`).
    pub task_id: String,
    /// Pending approval descriptor exposed to `decideApproval`.
    pub pending: PipelinePendingApproval,
    /// Optional mutation-leaf approval proof key (`{step_id}:{response_key}`).
    pub proof_key: Option<String>,
}

/// Deterministic taint, receipt-binding, provenance, cost, mutation, and risk accounting produced
/// by a pipeline step (`FLOW-008`, `FLOW-011`, `FLOW-012`, `REC-009`).
///
/// Carried uniformly by every [`StepOutcomeUpdate`] — including `Failed`, `Canceled`, and
/// `InputRequired` outcomes — so [`ResponseAccumulator::apply`] cannot skip accounting on any arm.
#[derive(Debug, Clone, Default)]
pub struct StepExecutionAccounting {
    /// Actually executed/touched branch/operation bindings for `REC-009` `branches[]`.
    pub touched_ops: Vec<ReceiptBranchBinding>,
    /// Fallback provenance entries emitted when `touched_ops` is empty (for failed/canceled steps).
    pub fallback_provenance: Vec<PipelineStepProvenance>,
    /// Optional fallback bindings recorded into `PipelineStepRuntimeRecord.bindings` when
    /// `touched_ops` is empty.
    pub fallback_runtime_bindings: Vec<ReceiptBranchBinding>,
    /// Runtime Rule-of-Two taint flags for session/saga evaluation (`FLOW-008`).
    pub executed_taint: TaintSummary,
    /// Receipt Rule-of-Two taint flags for `REC-009` `taintSummary` (includes `T1` read inputs).
    pub receipt_taint: TaintSummary,
    /// Trust tier and classification metadata recorded into `PipelineStepRuntimeRecord`.
    pub risk_metadata: Vec<(TrustTier, String)>,
    /// Whether this step executed at least one mutation operation.
    pub has_mutation_op: bool,
    /// Actual execution cost units consumed by this step.
    pub actual_cost: u64,
    /// Committed forward mutations for `saga: true` reverse rollback (`FLOW-011`).
    pub completed_mutations: Vec<CompletedMutationRecord>,
    /// Verified `ApprovalProof` consumed by this step, if any (`REC-003`, `FLOW-012`).
    pub used_approval_proof: Option<ApprovalProof>,
}

/// Discriminated step outcome variant fed into [`ResponseAccumulator::apply`] (`ADR-035 §2`).
#[derive(Debug, Clone)]
pub enum StepOutcomeKind {
    /// Step completed execution (possibly with partial field or `FOREACH_ITEM` errors).
    Completed {
        /// Projected step JSON output (`None` if no data).
        data: Option<serde_json::Value>,
    },
    /// Step was skipped (`onMissing: SKIP`, unmet upstream dependency, or unreached wave).
    Skipped {
        /// `true` when settled inside an executed wave; `false` for placeholder unreached waves.
        settled: bool,
    },
    /// Step failed during variable resolution, binding, authz, branch call, or assembly.
    Failed {
        /// `true` when settled inside an executed wave; `false` for wave-level deadline aborts.
        settled: bool,
    },
    /// Step was canceled via request or wave `CancellationToken`.
    Canceled,
    /// Step suspended awaiting human approval (`INPUT_REQUIRED`).
    InputRequired {
        /// Approval task ID and pending descriptor, if this step claimed the approval slot.
        approval: Option<PendingStepApproval>,
        /// Intra-step leaves already completed prior to suspension (`FLOW-008`, `RUN-071`).
        completed_leaf_outcomes: BTreeMap<String, PriorLeafOutcome>,
    },
}

/// Complete step outcome applied to [`ResponseAccumulator::apply`].
#[derive(Debug, Clone)]
pub struct StepOutcomeUpdate {
    /// Pipeline step identifier (`PipelineStepInput.id`).
    pub step_id: String,
    /// Outcome status and payload.
    pub kind: StepOutcomeKind,
    /// Sanitized GraphQL errors attributed to this step.
    pub errors: Vec<GraphqlError>,
    /// Unified cost, taint, receipt, provenance, mutation, and risk accounting.
    pub accounting: StepExecutionAccounting,
}

/// Finalized output returned by [`ResponseAccumulator::finish`] containing the assembled
/// [`PipelineExecResult`] plus deterministic receipt inputs (`FLOW-009`, `FLOW-012`, `REC-009`).
#[derive(Debug, Clone)]
pub struct AccumulatedPipelineResponse {
    /// Assembled pipeline execution result (`partial` computed via canonical `GQL-051` rule).
    pub result: PipelineExecResult,
    /// Deterministic receipt decision (`ALLOW`, `PARTIAL_ALLOW`, `DENY`).
    pub receipt_decision: ReceiptDecision,
    /// Accumulated `REC-009` Rule-of-Two taint summary across all executed steps/leaves.
    pub receipt_taint: TaintSummary,
    /// Deterministically deduplicated branch/operation bindings across all executed steps/leaves.
    pub touched_ops: Vec<ReceiptBranchBinding>,
    /// First verified `ApprovalProof` consumed by any executed step/leaf, if any.
    pub used_approval_proof: Option<ApprovalProof>,
}

/// Single authoritative accumulator for pipeline execution state (`ADR-035 §2`).
///
/// Guarantees that every step outcome (`Completed`, `Skipped`, `Failed`, `Canceled`,
/// `InputRequired`) merges errors, taint, receipt bindings, provenance, risk metadata, actual
/// cost, committed mutations, and approval proofs through one code path ([`Self::apply`]), and
/// computes `partial` in [`Self::finish`] using the single `GQL-051` rule.
#[derive(Debug, Clone)]
pub struct ResponseAccumulator {
    ordered_step_ids: Vec<String>,
    fail_fast: bool,
    saga: bool,
    step_outcomes: BTreeMap<String, PipelineStepOutcome>,
    step_outputs: BTreeMap<String, Option<serde_json::Value>>,
    settled_step_ids: BTreeSet<String>,
    completed_mutations: Vec<CompletedMutationRecord>,
    touched_ops: BTreeMap<(String, String), ReceiptBranchBinding>,
    step_provenance: Vec<PipelineStepProvenance>,
    step_runtime_records: BTreeMap<String, PipelineStepRuntimeRecord>,
    used_approval_proof: Option<ApprovalProof>,
    top_errors: Vec<GraphqlError>,
    actual_cost: u64,
    final_state: TaskStatus,
    pending_approval: Option<PipelinePendingApproval>,
    approval_task_id: Option<String>,
    suspended_step_id: Option<String>,
    suspended_proof_key: Option<String>,
    completed_leaf_outcomes: BTreeMap<String, PriorLeafOutcome>,
    executed_taint: TaintSummary,
    receipt_taint: TaintSummary,
}

impl ResponseAccumulator {
    /// Creates a new empty [`ResponseAccumulator`] for a pipeline with `ordered_step_ids`.
    #[must_use]
    pub fn new(ordered_step_ids: Vec<String>, fail_fast: bool, saga: bool) -> Self {
        Self {
            ordered_step_ids,
            fail_fast,
            saga,
            step_outcomes: BTreeMap::new(),
            step_outputs: BTreeMap::new(),
            settled_step_ids: BTreeSet::new(),
            completed_mutations: Vec::new(),
            touched_ops: BTreeMap::new(),
            step_provenance: Vec::new(),
            step_runtime_records: BTreeMap::new(),
            used_approval_proof: None,
            top_errors: Vec::new(),
            actual_cost: 0,
            final_state: TaskStatus::Completed,
            pending_approval: None,
            approval_task_id: None,
            suspended_step_id: None,
            suspended_proof_key: None,
            completed_leaf_outcomes: BTreeMap::new(),
            executed_taint: TaintSummary::default(),
            receipt_taint: TaintSummary::default(),
        }
    }

    /// Applies a single step outcome to the accumulator (`ADR-035 §2`, `FLOW-008`, `FLOW-009`,
    /// `FLOW-012`, `REC-009`).
    ///
    /// Every outcome variant merges cost, mutations, approval proofs, taint flags, receipt
    /// bindings, provenance, runtime risk records, and top-level errors uniformly before recording
    /// variant-specific step status and output state.
    pub fn apply(&mut self, update: StepOutcomeUpdate) {
        let StepOutcomeUpdate {
            step_id,
            kind,
            errors,
            accounting,
        } = update;

        // 1. Unified accounting (never skipped on `Failed`, `Canceled`, or `InputRequired`).
        self.actual_cost = self.actual_cost.saturating_add(accounting.actual_cost);
        for rec in accounting.completed_mutations {
            push_unique_mutation_record(&mut self.completed_mutations, rec);
        }
        if accounting.used_approval_proof.is_some() && self.used_approval_proof.is_none() {
            self.used_approval_proof = accounting.used_approval_proof;
        }
        merge_taint(&mut self.executed_taint, accounting.executed_taint);
        merge_taint(&mut self.receipt_taint, accounting.receipt_taint);

        let mut step_rt = PipelineStepRuntimeRecord {
            bindings: Vec::new(),
            taint: accounting.receipt_taint,
            risk_metadata: accounting.risk_metadata,
            has_mutation_op: accounting.has_mutation_op,
        };
        if accounting.touched_ops.is_empty() {
            for prov in accounting.fallback_provenance {
                if !self.step_provenance.contains(&prov) {
                    self.step_provenance.push(prov);
                }
            }
            for b in accounting.fallback_runtime_bindings {
                if !step_rt
                    .bindings
                    .iter()
                    .any(|ex| ex.branch_uid == b.branch_uid && ex.operation_id == b.operation_id)
                {
                    step_rt.bindings.push(b);
                }
            }
        } else {
            for b in accounting.touched_ops {
                let prov = PipelineStepProvenance {
                    step_id: step_id.clone(),
                    branch: b.branch_id.clone(),
                    operation: b.operation_id.clone(),
                    trust: b.trust_tier.clone(),
                };
                if !self.step_provenance.contains(&prov) {
                    self.step_provenance.push(prov);
                }
                if !step_rt
                    .bindings
                    .iter()
                    .any(|ex| ex.branch_uid == b.branch_uid && ex.operation_id == b.operation_id)
                {
                    step_rt.bindings.push(b.clone());
                }
                self.touched_ops
                    .entry((b.branch_uid.clone(), b.operation_id.clone()))
                    .or_insert(b);
            }
        }

        // 2. Unified top-level error propagation with step-level path fallback (`GQL-051`, `FLOW-009`).
        for err in &errors {
            let mut copy = err.clone();
            if copy.path.is_none() {
                copy.path = Some(vec![PathSegment::Field(step_id.clone())]);
            }
            self.top_errors.push(copy);
        }

        // 3. Variant-specific status, outputs, settled tracking, and suspension metadata.
        let record_runtime = match &kind {
            StepOutcomeKind::Skipped { settled } => {
                *settled
                    || !step_rt.bindings.is_empty()
                    || step_rt.taint.untrusted_input
                    || step_rt.taint.sensitive_access
                    || step_rt.taint.side_effect
                    || !step_rt.risk_metadata.is_empty()
            }
            StepOutcomeKind::Completed { .. }
            | StepOutcomeKind::Failed { .. }
            | StepOutcomeKind::Canceled
            | StepOutcomeKind::InputRequired { .. } => true,
        };
        if record_runtime {
            self.step_runtime_records.insert(step_id.clone(), step_rt);
        }

        match kind {
            StepOutcomeKind::Completed { data } => {
                self.settled_step_ids.insert(step_id.clone());
                self.step_outputs.insert(step_id.clone(), data.clone());
                self.step_outcomes.insert(
                    step_id.clone(),
                    PipelineStepOutcome {
                        id: step_id,
                        status: PipelineStepStatus::Completed,
                        data,
                        errors,
                    },
                );
            }
            StepOutcomeKind::Skipped { settled } => {
                if settled {
                    self.settled_step_ids.insert(step_id.clone());
                }
                self.step_outputs.insert(step_id.clone(), None);
                self.step_outcomes.insert(
                    step_id.clone(),
                    PipelineStepOutcome {
                        id: step_id,
                        status: PipelineStepStatus::Skipped,
                        data: None,
                        errors,
                    },
                );
            }
            StepOutcomeKind::Failed { settled } => {
                if settled {
                    self.settled_step_ids.insert(step_id.clone());
                }
                self.step_outputs.insert(step_id.clone(), None);
                self.step_outcomes.insert(
                    step_id.clone(),
                    PipelineStepOutcome {
                        id: step_id,
                        status: PipelineStepStatus::Failed,
                        data: None,
                        errors,
                    },
                );
            }
            StepOutcomeKind::Canceled => {
                self.step_outputs.insert(step_id.clone(), None);
                self.step_outcomes.insert(
                    step_id.clone(),
                    PipelineStepOutcome {
                        id: step_id,
                        status: PipelineStepStatus::Canceled,
                        data: None,
                        errors,
                    },
                );
            }
            StepOutcomeKind::InputRequired {
                approval,
                completed_leaf_outcomes,
            } => {
                self.completed_leaf_outcomes.extend(completed_leaf_outcomes);
                self.final_state = TaskStatus::InputRequired;
                if let Some(pending_step) = approval
                    && self.approval_task_id.is_none()
                {
                    self.approval_task_id = Some(pending_step.task_id);
                    self.pending_approval = Some(pending_step.pending);
                    self.suspended_step_id = Some(step_id.clone());
                    self.suspended_proof_key = pending_step.proof_key;
                }
                self.step_outputs.insert(step_id.clone(), None);
                self.step_outcomes.insert(
                    step_id.clone(),
                    PipelineStepOutcome {
                        id: step_id,
                        status: PipelineStepStatus::InputRequired,
                        data: None,
                        errors,
                    },
                );
            }
        }
    }

    /// Merges pre-computed taint summary and touched branch bindings (used on pre-execution
    /// abort / suspension paths where waves did not execute).
    pub fn seed_receipt_metadata(
        &mut self,
        taint: TaintSummary,
        touched_ops: Vec<ReceiptBranchBinding>,
    ) {
        merge_taint(&mut self.receipt_taint, taint);
        for b in touched_ops {
            self.touched_ops
                .entry((b.branch_uid.clone(), b.operation_id.clone()))
                .or_insert(b);
        }
    }

    /// Appends a top-level execution error (such as saga rollback failure or wave-level abort).
    pub fn push_top_error(&mut self, error: GraphqlError) {
        self.top_errors.push(error);
    }

    /// Appends multiple top-level execution errors.
    pub fn extend_top_errors<I: IntoIterator<Item = GraphqlError>>(&mut self, errors: I) {
        self.top_errors.extend(errors);
    }

    /// Sets the overall pipeline terminal or suspended state (`Failed`, `Canceled`, `InputRequired`).
    pub const fn set_state(&mut self, state: TaskStatus) {
        self.final_state = state;
    }

    /// Returns the current pipeline state before finalization.
    #[must_use]
    pub const fn state(&self) -> TaskStatus {
        self.final_state
    }

    /// Returns `true` if `step_id` already has a recorded outcome.
    #[must_use]
    pub fn has_step(&self, step_id: &str) -> bool {
        self.step_outcomes.contains_key(step_id)
    }

    /// Borrows all recorded per-step outcomes keyed by `step_id`.
    #[must_use]
    pub const fn step_outcomes(&self) -> &BTreeMap<String, PipelineStepOutcome> {
        &self.step_outcomes
    }

    /// Borrows all recorded per-step outputs keyed by `step_id`.
    #[must_use]
    pub const fn step_outputs(&self) -> &BTreeMap<String, Option<serde_json::Value>> {
        &self.step_outputs
    }

    /// Borrows settled step IDs from executed waves.
    #[must_use]
    pub const fn settled_step_ids(&self) -> &BTreeSet<String> {
        &self.settled_step_ids
    }

    /// Borrows recorded per-step runtime records keyed by `step_id`.
    #[must_use]
    pub const fn step_runtime_records(&self) -> &BTreeMap<String, PipelineStepRuntimeRecord> {
        &self.step_runtime_records
    }

    /// Borrows all committed forward mutations recorded so far.
    #[must_use]
    pub fn completed_mutations(&self) -> &[CompletedMutationRecord] {
        &self.completed_mutations
    }

    /// Mutably borrows committed forward mutations (for refreshing wave-settled risk metadata).
    #[must_use]
    pub const fn completed_mutations_mut(&mut self) -> &mut Vec<CompletedMutationRecord> {
        &mut self.completed_mutations
    }

    /// Returns the runtime Rule-of-Two taint summary accumulated across executed steps/leaves.
    #[must_use]
    pub const fn executed_taint(&self) -> TaintSummary {
        self.executed_taint
    }

    /// Returns the `REC-009` receipt Rule-of-Two taint summary accumulated across executed steps/leaves.
    #[must_use]
    pub const fn receipt_taint(&self) -> TaintSummary {
        self.receipt_taint
    }

    /// Aborts a pending approval suspension when a sibling step failed in `failFast` or `saga`
    /// mode, converting `InputRequired` step outcomes to `Failed` and returning the pending
    /// `task_id` to reject on the approval gate.
    pub fn abort_pending_approval(&mut self) -> Option<String> {
        let task_id = self.approval_task_id.take();
        self.pending_approval = None;
        self.suspended_step_id = None;
        self.suspended_proof_key = None;
        self.completed_leaf_outcomes.clear();
        for outcome in self.step_outcomes.values_mut() {
            if outcome.status == PipelineStepStatus::InputRequired {
                outcome.status = PipelineStepStatus::Failed;
            }
        }
        self.final_state = TaskStatus::Failed;
        task_id
    }

    /// Fills any remaining unexecuted steps in `ordered_step_ids` via [`Self::apply`]:
    /// `Canceled` when `final_state == TaskStatus::Canceled`, otherwise unsettled `Skipped`.
    pub fn fill_remaining_steps<F>(&mut self, mut canceled_fallback: F)
    where
        F: FnMut(&str) -> (Vec<PipelineStepProvenance>, Vec<ReceiptBranchBinding>),
    {
        let missing: Vec<String> = self
            .ordered_step_ids
            .iter()
            .filter(|id| !self.step_outcomes.contains_key(id.as_str()))
            .cloned()
            .collect();
        let is_canceled = self.final_state == TaskStatus::Canceled;
        for step_id in missing {
            if is_canceled {
                let (fallback_provenance, fallback_runtime_bindings) = canceled_fallback(&step_id);
                self.apply(StepOutcomeUpdate {
                    step_id,
                    kind: StepOutcomeKind::Canceled,
                    errors: Vec::new(),
                    accounting: StepExecutionAccounting {
                        fallback_provenance,
                        fallback_runtime_bindings,
                        ..StepExecutionAccounting::default()
                    },
                });
            } else {
                self.apply(StepOutcomeUpdate {
                    step_id,
                    kind: StepOutcomeKind::Skipped { settled: false },
                    errors: Vec::new(),
                    accounting: StepExecutionAccounting::default(),
                });
            }
        }
    }

    /// Finalizes the accumulated pipeline execution into an [`AccumulatedPipelineResponse`],
    /// computing `partial` via the single canonical `GQL-051` rule (`ADR-035 §2`, `GQL-051`,
    /// `FLOW-009`, `FLOW-012`, `REC-009`).
    #[must_use]
    pub fn finish(mut self, per_key_fallback_used: bool) -> AccumulatedPipelineResponse {
        if self.final_state == TaskStatus::Completed {
            let any_failed = self
                .step_outcomes
                .values()
                .any(|o| o.status == PipelineStepStatus::Failed);
            let any_completed = self
                .step_outcomes
                .values()
                .any(|o| o.status == PipelineStepStatus::Completed);
            if any_failed && (!any_completed || self.fail_fast || self.saga) {
                self.final_state = TaskStatus::Failed;
            }
        }

        let has_populated_steps = self.step_outcomes.values().any(|o| {
            o.status == PipelineStepStatus::Completed && has_populated_data(o.data.as_ref())
        });
        let has_populated_leaves = self
            .completed_leaf_outcomes
            .values()
            .any(|leaf| has_populated_data(leaf.data.as_ref()));
        let has_populated_progress = has_populated_steps
            || has_populated_leaves
            || self.final_state == TaskStatus::InputRequired;
        let has_errors = !self.top_errors.is_empty()
            || self.step_outcomes.values().any(|o| !o.errors.is_empty());
        let partial = gql051_partial_flag(has_populated_progress, has_errors, false);

        let receipt_decision = match self.final_state {
            TaskStatus::Completed if !partial && !has_errors => ReceiptDecision::Allow,
            TaskStatus::Completed if !has_populated_progress && has_errors => ReceiptDecision::Deny,
            TaskStatus::Completed | TaskStatus::InputRequired => ReceiptDecision::PartialAllow,
            _ => ReceiptDecision::Deny,
        };

        let ordered_steps: Vec<PipelineStepOutcome> = self
            .ordered_step_ids
            .iter()
            .filter_map(|id| self.step_outcomes.get(id).cloned())
            .collect();

        let step_order_idx: BTreeMap<&str, usize> = self
            .ordered_step_ids
            .iter()
            .enumerate()
            .map(|(idx, id)| (id.as_str(), idx))
            .collect();
        self.step_provenance.sort_by_key(|p| {
            step_order_idx
                .get(p.step_id.as_str())
                .copied()
                .unwrap_or(usize::MAX)
        });

        let result = PipelineExecResult {
            task_id: self.approval_task_id,
            state: self.final_state,
            steps: ordered_steps,
            partial,
            pending_approval: self.pending_approval,
            receipt: None,
            errors: self.top_errors,
            actual_cost: self.actual_cost,
            step_provenance: self.step_provenance,
            step_runtime_records: self.step_runtime_records,
            settled_step_ids: self.settled_step_ids,
            suspended_step_id: self.suspended_step_id,
            suspended_proof_key: self.suspended_proof_key,
            completed_leaf_outcomes: self.completed_leaf_outcomes,
            completed_mutations: self.completed_mutations,
            pending_receipt_subject: None,
            per_key_fallback_used,
        };

        AccumulatedPipelineResponse {
            result,
            receipt_decision,
            receipt_taint: self.receipt_taint,
            touched_ops: self.touched_ops.into_values().collect(),
            used_approval_proof: self.used_approval_proof,
        }
    }
}

const fn merge_taint(dst: &mut TaintSummary, src: TaintSummary) {
    dst.untrusted_input |= src.untrusted_input;
    dst.sensitive_access |= src.sensitive_access;
    dst.side_effect |= src.side_effect;
}

fn push_unique_mutation_record(
    out: &mut Vec<CompletedMutationRecord>,
    rec: CompletedMutationRecord,
) {
    if !out.iter().any(|existing| {
        existing.step_id == rec.step_id && existing.forward_idem_key == rec.forward_idem_key
    }) {
        out.push(rec);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gap_core::clock::Timestamp;
    use gap_core::error::ErrorCode;
    use serde_json::json;

    fn sample_binding(branch: &str, op: &str, trust: &str) -> ReceiptBranchBinding {
        ReceiptBranchBinding {
            branch_uid: format!("uid-{branch}"),
            branch_id: branch.to_owned(),
            trust_tier: trust.to_owned(),
            spec_hash: "1".repeat(64),
            pinned_desc_hash: "2".repeat(64),
            operation_id: format!("{branch}.{op}"),
            operation_desc_hash: "3".repeat(64),
        }
    }

    // spec: GQL-051
    #[test]
    fn gql051_partial_rule_matches_populated_data_and_error_matrix() {
        let err = vec![GraphqlError::new(ErrorCode::BranchError, "boom")];

        // No errors -> never partial unless nested_partial is true.
        assert!(!gql051_partial(None, &[], false));
        assert!(!gql051_partial(Some(&json!({"a": 1})), &[], false));
        assert!(gql051_partial(Some(&json!({"a": 1})), &[], true));

        // Errors with null / empty / all-null data -> NOT partially populated.
        assert!(!gql051_partial(None, &err, false));
        assert!(!gql051_partial(Some(&json!(null)), &err, false));
        assert!(!gql051_partial(Some(&json!({})), &err, false));
        assert!(!gql051_partial(Some(&json!({"lead": null})), &err, false));
        assert!(!gql051_partial(
            Some(&json!({"gap": {"submitTask": null}})),
            &err,
            false
        ));
        assert!(!gql051_partial(
            Some(&json!({"items": [null, null]})),
            &err,
            false
        ));

        // Errors with at least one populated field, non-null item, or valid empty list -> partial.
        assert!(gql051_partial(
            Some(&json!({"ping": "ok", "lead": null})),
            &err,
            false
        ));
        assert!(gql051_partial(
            Some(&json!({"orders": [], "lead": null})),
            &err,
            false
        ));
        assert!(gql051_partial(
            Some(&json!({"sparse": [{"id": "1"}, null]})),
            &err,
            false
        ));
        assert!(gql051_partial(
            Some(&json!({"lead": {"id": "1", "company": null}})),
            &err,
            false
        ));
    }

    // spec: GQL-051, FLOW-008, FLOW-009, FLOW-012, REC-009
    #[test]
    fn accumulator_propagates_errors_taint_bindings_risk_and_proof_on_failed_and_canceled() {
        let mut acc = ResponseAccumulator::new(
            vec!["s0".to_owned(), "s1".to_owned(), "s2".to_owned()],
            false,
            false,
        );

        let proof = ApprovalProof {
            approval_id: "appr-1".to_owned(),
            decided_by: "human-1".to_owned(),
            decided_at: None,
            signature: "sig-bytes".to_owned(),
        };

        // s0 completes cleanly with T0 data.
        acc.apply(StepOutcomeUpdate {
            step_id: "s0".to_owned(),
            kind: StepOutcomeKind::Completed {
                data: Some(json!({"orders": [{"id": "o1"}]})),
            },
            errors: Vec::new(),
            accounting: StepExecutionAccounting {
                touched_ops: vec![sample_binding("shop", "orders", "T0")],
                actual_cost: 3,
                risk_metadata: vec![(TrustTier::T0, "normal".to_owned())],
                ..StepExecutionAccounting::default()
            },
        });

        // s1 fails after touching T2 branch + confidential field + consuming an ApprovalProof.
        acc.apply(StepOutcomeUpdate {
            step_id: "s1".to_owned(),
            kind: StepOutcomeKind::Failed { settled: true },
            errors: vec![GraphqlError::new(
                ErrorCode::BranchError,
                "t2 downstream failed",
            )],
            accounting: StepExecutionAccounting {
                touched_ops: vec![sample_binding("ext", "feed", "T2")],
                executed_taint: TaintSummary {
                    untrusted_input: true,
                    sensitive_access: true,
                    side_effect: false,
                },
                receipt_taint: TaintSummary {
                    untrusted_input: true,
                    sensitive_access: true,
                    side_effect: false,
                },
                risk_metadata: vec![(TrustTier::T2, "confidential".to_owned())],
                actual_cost: 5,
                used_approval_proof: Some(proof.clone()),
                ..StepExecutionAccounting::default()
            },
        });

        // s2 cancels after touching a mutating branch.
        acc.apply(StepOutcomeUpdate {
            step_id: "s2".to_owned(),
            kind: StepOutcomeKind::Canceled,
            errors: vec![GraphqlError::new(
                ErrorCode::Cancelled,
                "canceled in flight",
            )],
            accounting: StepExecutionAccounting {
                touched_ops: vec![sample_binding("crm", "createNote", "T1")],
                executed_taint: TaintSummary {
                    untrusted_input: false,
                    sensitive_access: false,
                    side_effect: true,
                },
                receipt_taint: TaintSummary {
                    untrusted_input: true,
                    sensitive_access: false,
                    side_effect: true,
                },
                risk_metadata: vec![(TrustTier::T1, "normal".to_owned())],
                has_mutation_op: true,
                actual_cost: 2,
                ..StepExecutionAccounting::default()
            },
        });
        acc.set_state(TaskStatus::Canceled);

        assert!(acc.executed_taint().untrusted_input);
        assert!(acc.executed_taint().sensitive_access);
        assert!(acc.executed_taint().side_effect);

        let finished = acc.finish(false);
        assert_eq!(finished.result.state, TaskStatus::Canceled);
        assert!(
            finished.result.partial,
            "populated s0 + failed s1 + canceled s2 must set partial=true under GQL-051"
        );
        assert_eq!(finished.result.actual_cost, 10);
        assert_eq!(finished.result.errors.len(), 2);
        assert_eq!(
            finished.result.errors[0].path,
            Some(vec![PathSegment::Field("s1".to_owned())])
        );
        assert_eq!(
            finished.result.errors[1].path,
            Some(vec![PathSegment::Field("s2".to_owned())])
        );
        assert_eq!(finished.touched_ops.len(), 3);
        assert_eq!(finished.used_approval_proof, Some(proof));
        assert!(finished.receipt_taint.untrusted_input);
        assert!(finished.receipt_taint.sensitive_access);
        assert!(finished.receipt_taint.side_effect);
        assert_eq!(finished.receipt_decision, ReceiptDecision::Deny);
        assert!(
            finished.result.step_runtime_records["s1"]
                .taint
                .untrusted_input
        );
        assert!(
            finished.result.step_runtime_records["s1"]
                .taint
                .sensitive_access
        );
        assert!(finished.result.step_runtime_records["s2"].taint.side_effect);
        assert!(finished.result.step_runtime_records["s2"].has_mutation_op);
    }

    // spec: GQL-051, FLOW-009
    #[test]
    fn accumulator_all_failed_or_all_canceled_has_partial_false_while_paused_with_error_is_true() {
        // 1. Single failed step with zero populated data -> partial = false.
        let mut acc_fail = ResponseAccumulator::new(vec!["s0".to_owned()], false, false);
        acc_fail.apply(StepOutcomeUpdate {
            step_id: "s0".to_owned(),
            kind: StepOutcomeKind::Failed { settled: true },
            errors: vec![GraphqlError::new(
                ErrorCode::BranchError,
                "sole step failed",
            )],
            accounting: StepExecutionAccounting::default(),
        });
        let res_fail = acc_fail.finish(false);
        assert_eq!(res_fail.result.state, TaskStatus::Failed);
        assert!(!res_fail.result.partial);
        assert_eq!(res_fail.receipt_decision, ReceiptDecision::Deny);

        // 2. Single canceled step with zero populated data -> partial = false.
        let mut acc_cancel = ResponseAccumulator::new(vec!["s0".to_owned()], false, false);
        acc_cancel.apply(StepOutcomeUpdate {
            step_id: "s0".to_owned(),
            kind: StepOutcomeKind::Canceled,
            errors: vec![GraphqlError::new(ErrorCode::Cancelled, "canceled")],
            accounting: StepExecutionAccounting::default(),
        });
        acc_cancel.set_state(TaskStatus::Canceled);
        let res_cancel = acc_cancel.finish(false);
        assert_eq!(res_cancel.result.state, TaskStatus::Canceled);
        assert!(!res_cancel.result.partial);

        // 3. InputRequired alongside a failed sibling -> partial = true (`FLOW-009`, `GQL-051`).
        let mut acc_pause =
            ResponseAccumulator::new(vec!["s0".to_owned(), "s1".to_owned()], false, false);
        acc_pause.apply(StepOutcomeUpdate {
            step_id: "s0".to_owned(),
            kind: StepOutcomeKind::InputRequired {
                approval: Some(PendingStepApproval {
                    task_id: "task-1".to_owned(),
                    pending: PipelinePendingApproval {
                        id: "appr-1".to_owned(),
                        action: "shop.deleteOrder".to_owned(),
                        summary: "delete order".to_owned(),
                        side_effect: "IRREVERSIBLE".to_owned(),
                        expires_at: Timestamp::from_unix_millis(1_700_000_060_000)
                            .unwrap_or(Timestamp::UNIX_EPOCH),
                    },
                    proof_key: Some("s0:deleteOrder".to_owned()),
                }),
                completed_leaf_outcomes: BTreeMap::new(),
            },
            errors: Vec::new(),
            accounting: StepExecutionAccounting::default(),
        });
        acc_pause.apply(StepOutcomeUpdate {
            step_id: "s1".to_owned(),
            kind: StepOutcomeKind::Failed { settled: true },
            errors: vec![GraphqlError::new(ErrorCode::BranchError, "sibling failed")],
            accounting: StepExecutionAccounting::default(),
        });
        let res_pause = acc_pause.finish(false);
        assert_eq!(res_pause.result.state, TaskStatus::InputRequired);
        assert!(res_pause.result.partial);
        assert_eq!(res_pause.receipt_decision, ReceiptDecision::PartialAllow);

        // 4. Clean InputRequired with 0 errors -> partial = false.
        let mut acc_clean_pause = ResponseAccumulator::new(vec!["s0".to_owned()], false, false);
        acc_clean_pause.apply(StepOutcomeUpdate {
            step_id: "s0".to_owned(),
            kind: StepOutcomeKind::InputRequired {
                approval: Some(PendingStepApproval {
                    task_id: "task-2".to_owned(),
                    pending: PipelinePendingApproval {
                        id: "appr-2".to_owned(),
                        action: "shop.deleteOrder".to_owned(),
                        summary: "delete order".to_owned(),
                        side_effect: "IRREVERSIBLE".to_owned(),
                        expires_at: Timestamp::from_unix_millis(1_700_000_060_000)
                            .unwrap_or(Timestamp::UNIX_EPOCH),
                    },
                    proof_key: None,
                }),
                completed_leaf_outcomes: BTreeMap::new(),
            },
            errors: Vec::new(),
            accounting: StepExecutionAccounting::default(),
        });
        let res_clean_pause = acc_clean_pause.finish(false);
        assert_eq!(res_clean_pause.result.state, TaskStatus::InputRequired);
        assert!(!res_clean_pause.result.partial);
        assert_eq!(
            res_clean_pause.receipt_decision,
            ReceiptDecision::PartialAllow
        );
    }

    // spec: GQL-051, FLOW-009
    #[test]
    fn accumulator_completed_plus_skipped_on_missing_has_partial_false() {
        let mut acc =
            ResponseAccumulator::new(vec!["s0".to_owned(), "s1".to_owned()], false, false);
        acc.apply(StepOutcomeUpdate {
            step_id: "s0".to_owned(),
            kind: StepOutcomeKind::Completed {
                data: Some(json!({"customers": [{"id": 1}]})),
            },
            errors: Vec::new(),
            accounting: StepExecutionAccounting::default(),
        });
        acc.apply(StepOutcomeUpdate {
            step_id: "s1".to_owned(),
            kind: StepOutcomeKind::Skipped { settled: true },
            errors: Vec::new(),
            accounting: StepExecutionAccounting::default(),
        });
        let finished = acc.finish(false);
        assert_eq!(finished.result.state, TaskStatus::Completed);
        assert!(!finished.result.partial);
        assert_eq!(finished.receipt_decision, ReceiptDecision::Allow);
    }
}
