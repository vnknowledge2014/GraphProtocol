//! Lock-free Pipeline DAG Wave Executor (`FLOW-006`..`FLOW-012`, `REC-009`, `INV-02`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use apollo_compiler::ast::OperationType;
use apollo_compiler::schema::{ExtendedType, FieldDefinition};
use futures_util::future::join_all;
use gap_core::context::{AttrValue, Principal};
use gap_core::cursor::{CursorBinding, CursorKey};
use gap_core::error::{ErrorCode, PathSegment};
use gap_core::ids::{BranchUid, IdempotencyKey};
use gap_core::snapshot::{BranchLimits, OpKind, SideEffectLevel, Snapshot, TrustTier};
use gap_ngc_sdk::connector::CallScope;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::foreach::ForeachCollector;
use gap_plan::traverse::{TraversePlanLimits, validate_and_plan_traverse_node};
use gap_plan::{
    ArgValue, Fetch, MutateNode, PipelineStepPlan, PlanNode, SelectionField, TraverseNode,
};
use gap_proto::ngc::v1::{
    ApprovalProof, CallContext, MutateRequest, MutateResponse, OrderBy, Page, QueryRequest,
    QueryResponse, Selection as ProtoSelection, VariableSet, query_response,
};
use gap_ql::PipelineStepStatus;
use gap_sec::audit::receipt::{ReceiptBranchBinding, ReceiptDecision, TaintSummary};
use gap_sec::authz::{
    AuthzAction, AuthzContext, DecisionKind, DecisionLogEntry, GENERIC_FORBIDDEN_MESSAGE,
    ResourceAttributes, ResourceKind, should_log_decision,
};
use gap_sec::session_risk::{
    ActionRiskContribution, PipelineStepRiskInput, derive_fallback_context_id,
};
use gap_store::audit::{AuditChain, AuditEntry};
use gap_store::idempotency::InMemoryIdempotencyStore;
use gap_store::tasks::TaskStatus;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::bindings::{BoundStepInput, resolve_step_bindings, validate_bound_args_against_schema};
use super::receipt::{
    PipelineReceiptInput, collect_step_receipt_bindings, collect_step_receipt_bindings_with_vars,
    compose_pipeline_receipt_with_template, record_foreach_step_fallback_audit,
    record_per_key_fallback_audit_if_needed,
};
use super::{
    PipelineExecContext, PipelineExecResult, PipelinePendingApproval, PipelineRuntimeDeps,
    PipelineStepOutcome,
};
use crate::connector_layer::{BranchQueryError, ConnectorRegistry};
use crate::exec::assembly::{
    FetchAssemblyInput, FetchAssemblyOutcome, ResponseRedactor, ResponseSizeBudget,
    consume_and_project_fetch, eval_directives_included, schema_type_matches,
};
use crate::exec::{
    ExecLimits, GraphqlError, ast_default_to_json, bind_arg_value, bind_fetch_arguments,
    build_proto_selection, build_proto_selection_for_batch, compute_per_call_deadline_with_origin,
    lookup_root_query_field, map_ngc_error_with_redactor, operation_base_weight,
    sanitize_connector_message_with_redactor,
};
use crate::mutate::{
    DEFAULT_MAX_APPROVAL_TTL_MS, MutationExecutionRequest, MutationExecutionResult,
    MutationPipeline, MutationPipelineConfig, MutationTarget, PendingApproval, PendingBoundStep,
    bound_idempotency_key, canonical_args_hash, is_sensitive_arg_key, redact_sensitive_json,
    verify_approval_proof_v2,
};
use crate::response::{
    PendingStepApproval, ResponseAccumulator, StepExecutionAccounting, StepOutcomeKind,
    StepOutcomeUpdate,
};
use crate::traverse::{TraverseExecContext, execute_traverse};

mod authz;
mod batch_chunk;
mod fetch;
mod mutate;
mod orchestrator;
mod redaction;
mod risk;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;

pub(super) use redaction::resolve_step_base_variables;
use redaction::*;
use risk::*;
pub(super) use risk::{collect_step_bound_var_names, eval_directives_included_with_bound_vars};

/// Executes compiled [`DataflowPipelineNode`](gap_plan::DataflowPipelineNode) DAGs deterministically
/// without locks on the hot path (`INV-02`, `FLOW-006`..`FLOW-013`).
#[derive(Debug, Clone)]
pub struct PipelineExecutor {
    deps: PipelineRuntimeDeps,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedMutationRecord {
    pub(crate) step_id: String,
    pub(crate) forward_idem_key: String,
    operation: String,
    #[allow(dead_code)]
    forward_side_effect: SideEffectLevel,
    resolved_args: serde_json::Value,
    compensate_operation: String,
    comp_branch: String,
    comp_branch_uid: BranchUid,
    comp_trust_tier: TrustTier,
    comp_status: gap_core::snapshot::BranchStatus,
    comp_side_effect: SideEffectLevel,
    comp_group: String,
    comp_supports_idempotency: bool,
    compensation_token: Option<String>,
    classification: String,
    risk_score: i64,
    tainted_dataflow: bool,
}

#[derive(Debug, Clone)]
struct ResolvedCompensateOp {
    qualified_op: String,
    branch_slug: String,
    branch_uid: BranchUid,
    trust_tier: TrustTier,
    branch_status: gap_core::snapshot::BranchStatus,
    side_effect: SideEffectLevel,
    group: String,
    supports_idempotency: bool,
}

struct StepRunSuccess {
    data: Option<serde_json::Value>,
    errors: Vec<GraphqlError>,
    actual_cost: u64,
    completed_mutations: Vec<CompletedMutationRecord>,
    approval_required: Option<(String, PipelinePendingApproval, Option<String>)>,
    approval_deferred: bool,
    used_approval_proof: Option<ApprovalProof>,
    skipped: bool,
    touched_ops: Vec<ReceiptBranchBinding>,
    completed_leaf_outcomes: BTreeMap<String, super::PriorLeafOutcome>,
    active_step_vars: Vec<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Default)]
struct PolymorphicDenyRules {
    denied_fields: BTreeSet<(String, String)>,
    parent_fail_closed: BTreeSet<(String, String)>,
}

enum PrecheckOutcome {
    Ready {
        step_risks: BTreeMap<String, AuthzContext>,
        taint_summary: TaintSummary,
        polymorphic_denies: BTreeMap<String, PolymorphicDenyRules>,
    },
    ApprovalRequired {
        step_id: String,
        proof_key: Option<String>,
        pending: Box<PendingApproval>,
        taint_summary: TaintSummary,
    },
}

enum StepRunOutcome {
    Executed(Box<StepRunSuccess>),
    Failed {
        errors: Vec<GraphqlError>,
        actual_cost: u64,
        touched_ops: Vec<ReceiptBranchBinding>,
        executed_ops: Vec<ReceiptBranchBinding>,
        completed_mutations: Vec<CompletedMutationRecord>,
        used_approval_proof: Option<ApprovalProof>,
        active_step_vars: Vec<serde_json::Map<String, serde_json::Value>>,
    },
    Canceled {
        errors: Vec<GraphqlError>,
        actual_cost: u64,
        touched_ops: Vec<ReceiptBranchBinding>,
        executed_ops: Vec<ReceiptBranchBinding>,
        completed_mutations: Vec<CompletedMutationRecord>,
        used_approval_proof: Option<ApprovalProof>,
        active_step_vars: Vec<serde_json::Map<String, serde_json::Value>>,
    },
}

impl StepRunOutcome {
    fn failed_pre_call(errors: Vec<GraphqlError>, touched_ops: Vec<ReceiptBranchBinding>) -> Self {
        Self::Failed {
            errors,
            actual_cost: 0,
            touched_ops,
            executed_ops: Vec::new(),
            completed_mutations: Vec::new(),
            used_approval_proof: None,
            active_step_vars: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FallbackProvenanceMode {
    None,
    ProvenanceOnly,
}

fn collect_step_static_touched_ops(
    step: &PipelineStepPlan,
    ctx: &PipelineExecContext,
) -> Vec<ReceiptBranchBinding> {
    let mut map = BTreeMap::new();
    super::receipt::collect_step_receipt_bindings(step, ctx, &mut map);
    map.into_values().collect()
}

fn collect_static_step_fallback(
    step: &PipelineStepPlan,
    ctx: &PipelineExecContext,
    include_runtime_bindings: bool,
) -> (
    Vec<super::PipelineStepProvenance>,
    Vec<ReceiptBranchBinding>,
) {
    let mut map = BTreeMap::new();
    super::receipt::collect_step_receipt_bindings(step, ctx, &mut map);
    if map.is_empty() {
        return (
            vec![super::PipelineStepProvenance {
                step_id: step.step_id.clone(),
                branch: "gap".to_owned(),
                operation: "gap.noop".to_owned(),
                trust: "T0".to_owned(),
            }],
            Vec::new(),
        );
    }
    let mut prov = Vec::with_capacity(map.len());
    let mut bindings = Vec::new();
    for b in map.into_values() {
        let entry = super::PipelineStepProvenance {
            step_id: step.step_id.clone(),
            branch: b.branch_id.clone(),
            operation: b.operation_id.clone(),
            trust: b.trust_tier.clone(),
        };
        if !prov.contains(&entry) {
            prov.push(entry);
        }
        if include_runtime_bindings {
            bindings.push(b);
        }
    }
    (prov, bindings)
}

struct RegistryMutationTarget<'a> {
    registry: &'a ConnectorRegistry,
    branch_uid: BranchUid,
    invoked: Arc<AtomicBool>,
}

impl MutationTarget for RegistryMutationTarget<'_> {
    fn mutate(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = gap_ngc_sdk::connector::NgcResult<MutateResponse>>
                + Send
                + '_,
        >,
    > {
        self.invoked.store(true, Ordering::Release);
        let uid = self.branch_uid;
        Box::pin(async move {
            match self.registry.call_mutate(&uid, request, scope).await {
                Ok(resp) => Ok(resp),
                Err(BranchQueryError::Connector(info)) => Err(info),
                Err(BranchQueryError::Registry(gap_err)) => {
                    Err(gap_core::error::NgcErrorInfo::new(
                        gap_core::error::NgcErrorCode::Unavailable,
                        gap_err.message().to_owned(),
                    ))
                }
            }
        })
    }
}

impl PipelineExecutor {
    /// Creates a new [`PipelineExecutor`] backed by `deps`.
    #[must_use]
    pub const fn new(deps: PipelineRuntimeDeps) -> Self {
        Self { deps }
    }

    /// Borrows the runtime dependencies.
    #[must_use]
    pub const fn deps(&self) -> &PipelineRuntimeDeps {
        &self.deps
    }

    /// Executes a compiled pipeline DAG (`FLOW-006`..`FLOW-012`, `REC-009`).
    #[allow(clippy::too_many_lines)]
    pub async fn execute(&self, ctx: &PipelineExecContext) -> PipelineExecResult {
        if ctx.request_receipt {
            let collector = gap_ngc_sdk::peer::PeerReceiptCollector::new();
            let collector_inner = collector.clone();
            return gap_ngc_sdk::peer::scope_peer_receipt_collection(
                collector,
                self.execute_with_collector(ctx, Some(&collector_inner)),
            )
            .await;
        }
        self.execute_with_collector(ctx, None).await
    }

    /// Executes reverse-order `@compensate` rollback for a `saga: true` pipeline that
    /// suspended at `INPUT_REQUIRED` after committing prior mutations and was subsequently
    /// rejected (`DENY`), expired, or canceled (`FLOW-008`, `FLOW-011`, `RUN-074`).
    pub async fn rollback_suspended_saga(&self, ctx: &PipelineExecContext) -> Vec<GraphqlError> {
        if !ctx.pipeline.saga || ctx.prior_completed_mutations.is_empty() {
            return Vec::new();
        }
        let effective_context_id = ctx.pipeline.context_id.clone().unwrap_or_else(|| {
            derive_fallback_context_id(
                &ctx.snapshot.tenant_id,
                &ctx.principal.id,
                &ctx.auth_session_id,
            )
        });
        let pipeline_idem_key = ctx
            .pipeline
            .idempotency_key
            .clone()
            .unwrap_or_else(|| ctx.request_id.clone());
        let saga_id = format!("saga-{}", ctx.request_id);
        let mut executed_taint = TaintSummary {
            untrusted_input: ctx
                .prior_completed_mutations
                .iter()
                .any(|rec| rec.tainted_dataflow),
            sensitive_access: false,
            side_effect: true,
        };
        for wave in &ctx.pipeline.waves {
            for step in &wave.steps {
                if ctx.prior_completed_steps.contains_key(&step.step_id)
                    || ctx
                        .prior_completed_mutations
                        .iter()
                        .any(|rec| rec.step_id == step.step_id)
                {
                    if let Some(rt_rec) = ctx.prior_step_runtime_records.get(&step.step_id) {
                        if rt_rec
                            .risk_metadata
                            .iter()
                            .any(|(t, _)| *t == TrustTier::T2)
                            || rt_rec.bindings.iter().any(|b| b.trust_tier == "T2")
                        {
                            executed_taint.untrusted_input = true;
                        }
                        if rt_rec.taint.sensitive_access
                            || rt_rec.risk_metadata.iter().any(|(_, c)| {
                                ActionRiskContribution::is_sensitive_classification(c)
                            })
                        {
                            executed_taint.sensitive_access = true;
                        }
                        continue;
                    }
                    let s_vars =
                        resolve_step_base_variables(step, &ctx.variables).unwrap_or_default();
                    let s_bound = collect_step_bound_var_names(&step.node);
                    if matches!(
                        node_active_trust_tier(
                            &ctx.snapshot,
                            &step.node,
                            &s_vars,
                            &s_bound,
                            step.trust_tier,
                        ),
                        TrustTier::T2
                    ) {
                        executed_taint.untrusted_input = true;
                    }
                    if node_has_active_sensitive_field(&ctx.snapshot, &step.node, &s_vars, &s_bound)
                        || (has_any_active_leaf(&step.node, &s_vars, &s_bound)
                            && !node_has_any_schema_root_field(
                                &ctx.snapshot,
                                &step.node,
                                &s_vars,
                                &s_bound,
                            )
                            && ActionRiskContribution::is_sensitive_classification(
                                &step.classification,
                            ))
                    {
                        executed_taint.sensitive_access = true;
                    }
                }
            }
        }
        let mut errors = Vec::new();
        self.run_saga_rollback(
            ctx,
            &pipeline_idem_key,
            &saga_id,
            &effective_context_id,
            executed_taint,
            &ctx.prior_completed_mutations,
            &mut errors,
        )
        .await;
        errors
    }

    /// Executes a single `Fetch` plan node over `FOREACH_ITEM` `item_vars` (`QueryRequest.foreach`
    /// batching, `FLOW-001`, `FLOW-003`, `FLOW-006`) for `TaskEngine` / `GatewayGapqlStepRunner`.
    ///
    /// # Errors
    ///
    /// Returns [`gap_core::error::GapError`] on type mismatch (`GAP_TYPE_MISMATCH`), branch status error,
    /// unbatchable branch (`GAP_JOIN_NOT_BATCHABLE`), Cedar denial (`GAP_FORBIDDEN`), or execution failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_foreach_plan_step(
        &self,
        ctx: &gap_core::context::RequestContext,
        step_id: &str,
        plan: Arc<gap_plan::Plan>,
        base_variables: serde_json::Map<String, serde_json::Value>,
        item_vars: &[BTreeMap<String, serde_json::Value>],
        foreach_var_types: &BTreeMap<String, String>,
        context_id: Option<&str>,
        allow_per_key_fallback: bool,
        cancel: CancellationToken,
    ) -> gap_core::error::GapResult<serde_json::Value> {
        self.execute_foreach_plan_step_with_limits(
            ctx,
            step_id,
            plan,
            base_variables,
            item_vars,
            foreach_var_types,
            context_id,
            allow_per_key_fallback,
            ExecLimits::default(),
            1_000,
            cancel,
        )
        .await
    }

    /// Executes a single `Fetch` plan node over `FOREACH_ITEM` `item_vars` with explicit runtime
    /// [`ExecLimits`] and `max_pipeline_fanout` caps (`RUN-005`, `FLOW-005`, `FLOW-006`).
    ///
    /// # Errors
    ///
    /// Returns [`gap_core::error::GapError`] on fanout/complexity overflow, type mismatch (`GAP_TYPE_MISMATCH`),
    /// branch status error, unbatchable branch (`GAP_JOIN_NOT_BATCHABLE`), Cedar denial
    /// (`GAP_FORBIDDEN`), or execution failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_foreach_plan_step_with_limits(
        &self,
        ctx: &gap_core::context::RequestContext,
        step_id: &str,
        plan: Arc<gap_plan::Plan>,
        base_variables: serde_json::Map<String, serde_json::Value>,
        item_vars: &[BTreeMap<String, serde_json::Value>],
        foreach_var_types: &BTreeMap<String, String>,
        context_id: Option<&str>,
        allow_per_key_fallback: bool,
        exec_limits: ExecLimits,
        max_pipeline_fanout: usize,
        cancel: CancellationToken,
    ) -> gap_core::error::GapResult<serde_json::Value> {
        if item_vars.len() > max_pipeline_fanout {
            return Err(gap_core::error::GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "step `{step_id}` FOREACH_ITEM fanout {} exceeds max_pipeline_fanout {max_pipeline_fanout} (FLOW-005)",
                    item_vars.len()
                ),
            ));
        }

        let mut cur_node = &plan.root;
        while let PlanNode::Flatten { child, .. } = cur_node {
            cur_node = child.as_ref();
        }
        let PlanNode::Fetch(fetch) = cur_node else {
            return Err(gap_core::error::GapError::new(
                ErrorCode::UnsupportedFeature,
                "FOREACH_ITEM task step requires a single Fetch operation",
            ));
        };

        for iv in item_vars {
            for (var_name, val) in iv {
                if let Some(ty_str) = foreach_var_types.get(var_name) {
                    super::bindings::validate_value_against_gql_type(
                        val,
                        ty_str,
                        &ctx.snapshot.schema,
                        var_name,
                    )
                    .map_err(|g| gap_core::error::GapError::new(g.extensions.code, g.message))?;
                }
            }
        }

        let branch_desc = ctx.snapshot.branches.get(&fetch.branch_uid);
        if let Some(bd) = branch_desc {
            match bd.status {
                gap_core::snapshot::BranchStatus::Quarantined => {
                    return Err(gap_core::error::GapError::new(
                        ErrorCode::BranchQuarantined,
                        format!("branch `{}` is quarantined", bd.id),
                    ));
                }
                gap_core::snapshot::BranchStatus::Disabled => {
                    return Err(gap_core::error::GapError::new(
                        ErrorCode::BranchUnavailable,
                        format!("branch `{}` is disabled", bd.id),
                    ));
                }
                gap_core::snapshot::BranchStatus::Active
                | gap_core::snapshot::BranchStatus::Drift => {}
            }
        }

        let max_batch_size = branch_desc.map_or(0, |b| b.limits.max_batch_size);
        let branch_supports_foreach = branch_desc.is_none_or(|b| b.capabilities.foreach_batch);
        let unbatchable = max_batch_size == 0 || !branch_supports_foreach;
        if unbatchable && !allow_per_key_fallback {
            return Err(gap_core::error::GapError::new(
                ErrorCode::JoinNotBatchable,
                format!(
                    "step `{step_id}` FOREACH_ITEM target `{}` has max_batch_size=0 and allow_per_key_fallback=false",
                    fetch.branch
                ),
            ));
        }

        let op_desc = branch_desc.and_then(|b| {
            b.operations
                .iter()
                .find(|op| op.kind == OpKind::Query && op.id.name() == fetch.operation)
        });
        let classification = lookup_root_query_field(&ctx.snapshot.schema, &fetch.operation)
            .map_or_else(
                || "normal".to_owned(),
                |fd| field_and_return_type_classification(&ctx.snapshot.schema, fd),
            );
        let operation_id = match op_desc {
            Some(od) => od.id.clone(),
            None => {
                gap_core::ids::OperationId::new(format!("{}.{}", fetch.branch, fetch.operation))
                    .map_err(|e| {
                        gap_core::error::GapError::new(
                            ErrorCode::UnknownField,
                            format!("invalid operation identifier: {e}"),
                        )
                    })?
            }
        };
        let effective_fanout = u64::try_from(item_vars.len().max(1)).unwrap_or(1);
        let step_cost = plan.cost.planned_cost.max(1);
        let step_plan = PipelineStepPlan {
            step_id: step_id.to_owned(),
            wave_index: 0,
            depends_on: Vec::new(),
            branch: fetch.branch.clone(),
            branch_uid: fetch.branch_uid,
            trust_tier: branch_desc.map_or(TrustTier::T2, |b| b.trust),
            branch_status: branch_desc
                .map_or(gap_core::snapshot::BranchStatus::Active, |b| b.status),
            operation_id,
            operation_kind: OpKind::Query,
            side_effect: gap_core::snapshot::SideEffect {
                level: SideEffectLevel::None,
                verified: true,
                requires_approval: false,
            },
            idempotent: op_desc.is_none_or(|o| o.idempotent),
            compensate_operation: None,
            classification,
            dataflow_ancestors: Vec::new(),
            spec_hash_hex: String::new(),
            pinned_desc_hash_hex: String::new(),
            operation_desc_hash_hex: String::new(),
            step_variables: BTreeMap::new(),
            effective_fanout,
            step_cost,
            total_step_cost: step_cost.saturating_mul(effective_fanout),
            node: PlanNode::Fetch(fetch.clone()),
        };

        let pipe_node = gap_plan::DataflowPipelineNode {
            response_key: step_id.to_owned(),
            context_id: context_id.map(str::to_owned),
            is_mutation: false,
            fail_fast: false,
            saga: false,
            idempotency_key: None,
            outer_cost: 1,
            max_effective_fanout: step_plan.effective_fanout,
            total_cost: step_plan.total_step_cost,
            waves: Vec::new(),
        };

        let fallback_ctx = derive_fallback_context_id(
            &ctx.snapshot.tenant_id,
            &ctx.principal.id,
            &format!("facade:{}:{}", ctx.tenant.as_str(), ctx.principal.id),
        );
        let effective_context_id = context_id
            .filter(|s| !s.is_empty())
            .unwrap_or(&fallback_ctx);

        let mut any_item_included = item_vars.is_empty();
        for iv in item_vars {
            let mut merged_vars = base_variables.clone();
            for (k, v) in iv {
                merged_vars.insert(k.clone(), v.clone());
            }
            if eval_directives_included(&fetch.directives, &merged_vars)
                .map_err(|g| gap_core::error::GapError::new(g.extensions.code, g.message))?
            {
                any_item_included = true;
                break;
            }
        }

        let step_map = BTreeMap::from([(step_plan.step_id.clone(), &step_plan)]);
        let risk_input =
            build_active_step_risk_input(&ctx.snapshot, &step_plan, &step_map, &base_variables);
        let authz_ctx = if let Some(ref tracker) = self.deps.session_risk {
            let (mut c, _) = tracker.evaluate_pipeline_step(
                &ctx.principal,
                effective_context_id,
                &risk_input,
                false,
            );
            c.hop = i64::from(ctx.hop);
            c
        } else {
            AuthzContext::minimal(ctx.snapshot.tenant_id.clone())
        };

        let mut pctx = PipelineExecContext::new(
            Arc::clone(&ctx.snapshot),
            Arc::clone(&plan),
            pipe_node,
            ctx.principal.clone(),
            Instant::from_std(ctx.deadline),
        );
        pctx.limits = exec_limits;
        pctx.max_pipeline_fanout = max_pipeline_fanout;
        pctx.request_id = ctx.request_id.to_string();
        pctx.delegators = ctx
            .principal
            .delegation
            .iter()
            .map(|d| Principal::new(d.id.clone(), d.kind, ctx.principal.tenant.clone()))
            .collect();
        pctx.allow_per_key_fallback = allow_per_key_fallback;
        pctx.cancel = cancel.clone();

        let mut poly_rules = PolymorphicDenyRules::default();
        if any_item_included {
            if let Some(ref policy) = self.deps.policy {
                let mut bound_vars = collect_step_bound_var_names(&step_plan.node);
                for iv in item_vars {
                    for k in iv.keys() {
                        bound_vars.insert(k.as_str());
                    }
                }
                self.authorize_step_node(
                    policy,
                    &pctx,
                    &step_plan.node,
                    &base_variables,
                    &bound_vars,
                    &authz_ctx,
                    &mut poly_rules,
                )
                .map_err(|g| gap_core::error::GapError::new(g.extensions.code, g.message))?;
            }
            if let Some(ref tracker) = self.deps.session_risk {
                let _ = tracker.evaluate_pipeline_step(
                    &ctx.principal,
                    effective_context_id,
                    &risk_input,
                    true,
                );
            }
        }

        let budget = ResponseSizeBudget::new(pctx.limits.max_response_bytes, cancel.child_token());
        let step_fallback_flag = AtomicBool::new(false);
        let outcome = self
            .execute_batched_step(
                &pctx,
                &step_plan,
                max_batch_size,
                unbatchable && allow_per_key_fallback,
                &step_plan.node,
                &base_variables,
                item_vars,
                &authz_ctx,
                &poly_rules,
                &cancel,
                &budget,
                Some(&step_fallback_flag),
            )
            .await;

        let fallback_executed = step_fallback_flag.load(Ordering::Acquire);
        match outcome {
            StepRunOutcome::Executed(ok) => {
                let step_failed =
                    !ok.errors.is_empty() && !crate::response::has_populated_data(ok.data.as_ref());
                if fallback_executed {
                    record_foreach_step_fallback_audit(&pctx, &self.deps, step_id, step_failed);
                }
                if step_failed {
                    let first = ok.errors.into_iter().next().map_or_else(
                        || {
                            gap_core::error::GapError::new(
                                ErrorCode::Internal,
                                "FOREACH_ITEM task step failed",
                            )
                        },
                        |e| gap_core::error::GapError::new(e.extensions.code, e.message),
                    );
                    Err(first)
                } else {
                    Ok(ok.data.unwrap_or(serde_json::Value::Null))
                }
            }
            StepRunOutcome::Failed { errors, .. } | StepRunOutcome::Canceled { errors, .. } => {
                if fallback_executed {
                    record_foreach_step_fallback_audit(&pctx, &self.deps, step_id, true);
                }
                let first = errors.into_iter().next().map_or_else(
                    || {
                        gap_core::error::GapError::new(
                            ErrorCode::Internal,
                            "FOREACH_ITEM task step failed",
                        )
                    },
                    |e| gap_core::error::GapError::new(e.extensions.code, e.message),
                );
                Err(first)
            }
        }
    }
}
