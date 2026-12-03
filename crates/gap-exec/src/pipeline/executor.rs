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
    lookup_root_query_field, map_ngc_error, operation_base_weight, sanitize_connector_message,
};
use crate::mutate::{
    MutationExecutionRequest, MutationExecutionResult, MutationPipeline, MutationPipelineConfig,
    MutationTarget, PendingApproval, PendingBoundStep, bound_idempotency_key, canonical_args_hash,
    is_sensitive_arg_key, redact_sensitive_json, verify_approval_proof,
};
use crate::response::{
    PendingStepApproval, ResponseAccumulator, StepExecutionAccounting, StepOutcomeKind,
    StepOutcomeUpdate,
};
use crate::traverse::{TraverseExecContext, execute_traverse};

/// Executes compiled [`DataflowPipelineNode`](gap_plan::DataflowPipelineNode) DAGs deterministically
/// without locks on the hot path (`INV-02`, `FLOW-006`..`FLOW-012`).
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

    #[allow(clippy::too_many_lines)]
    async fn execute_with_collector(
        &self,
        ctx: &PipelineExecContext,
        peer_collector: Option<&gap_ngc_sdk::peer::PeerReceiptCollector>,
    ) -> PipelineExecResult {
        let compute_pipeline_taint_and_ops = || {
            let mut taint_summary = TaintSummary::default();
            let mut touched_map = BTreeMap::new();
            for wave in &ctx.pipeline.waves {
                for step in &wave.steps {
                    let s_vars =
                        resolve_step_base_variables(step, &ctx.variables).unwrap_or_default();
                    let s_bound = collect_step_bound_var_names(&step.node);
                    let active_trust = node_active_trust_tier(
                        &ctx.snapshot,
                        &step.node,
                        &s_vars,
                        &s_bound,
                        step.trust_tier,
                    );
                    if matches!(active_trust, TrustTier::T1 | TrustTier::T2)
                        || node_has_active_t1_branch(&ctx.snapshot, &step.node, &s_vars, &s_bound)
                        || node_has_active_t2_branch(&ctx.snapshot, &step.node, &s_vars, &s_bound)
                    {
                        taint_summary.untrusted_input = true;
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
                        taint_summary.sensitive_access = true;
                    }
                    if node_has_active_mutation(&step.node, &s_vars, &s_bound)
                        || (has_any_active_leaf(&step.node, &s_vars, &s_bound)
                            && step.operation_kind == OpKind::Mutation)
                        || (has_any_active_leaf(&step.node, &s_vars, &s_bound)
                            && active_trust != TrustTier::T2
                            && step.side_effect.level != SideEffectLevel::None)
                    {
                        taint_summary.side_effect = true;
                    }
                    collect_step_receipt_bindings(step, ctx, &mut touched_map);
                }
            }
            let touched_ops: Vec<ReceiptBranchBinding> = touched_map.into_values().collect();
            (taint_summary, touched_ops)
        };

        if ctx.cancel.is_cancelled() {
            let (taint_summary, touched_ops) = compute_pipeline_taint_and_ops();
            return self.aborted_result_with_ops(
                ctx,
                TaskStatus::Canceled,
                vec![GraphqlError::new(
                    ErrorCode::Cancelled,
                    "pipeline request cancelled",
                )],
                ReceiptDecision::Deny,
                taint_summary,
                touched_ops,
            );
        }

        // Build deterministic lookup map of all steps by step_id.
        let mut step_map: BTreeMap<String, &PipelineStepPlan> = BTreeMap::new();
        let mut ordered_step_ids: Vec<String> = Vec::new();
        for wave in &ctx.pipeline.waves {
            for step in &wave.steps {
                step_map.insert(step.step_id.clone(), step);
                ordered_step_ids.push(step.step_id.clone());
            }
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
            .unwrap_or_else(|| IdempotencyKey::generate_v7().to_string());
        let saga_id = format!("saga-{}", ctx.request_id);

        // Step-0: Pre-execution validation, batchability, saga metadata, Rule-of-Two, Cedar authz,
        // and static ApprovalGate pre-check for `saga: true` (`FLOW-006`..`FLOW-011`).
        let (step_risks, _overall_taint, polymorphic_denies) = match self.step_zero_precheck(
            ctx,
            &step_map,
            &effective_context_id,
            &pipeline_idem_key,
        ) {
            Ok(PrecheckOutcome::Ready {
                step_risks,
                taint_summary,
                polymorphic_denies,
            }) => (step_risks, taint_summary, polymorphic_denies),
            Ok(PrecheckOutcome::ApprovalRequired {
                step_id,
                proof_key,
                pending,
                taint_summary,
            }) => {
                let se_str = match pending.side_effect {
                    SideEffectLevel::None => "NONE",
                    SideEffectLevel::Reversible => "REVERSIBLE",
                    SideEffectLevel::Irreversible => "IRREVERSIBLE",
                    SideEffectLevel::Unknown => "UNKNOWN",
                };
                let mut acc = ResponseAccumulator::new(
                    ordered_step_ids,
                    ctx.pipeline.fail_fast,
                    ctx.pipeline.saga,
                );
                acc.apply(StepOutcomeUpdate {
                    step_id,
                    kind: StepOutcomeKind::InputRequired {
                        approval: Some(PendingStepApproval {
                            task_id: pending.task_id.to_string(),
                            pending: PipelinePendingApproval {
                                id: pending.approval_id.to_string(),
                                action: pending.operation,
                                summary: pending.summary,
                                side_effect: se_str.to_owned(),
                                expires_at: pending.expires_at,
                            },
                            proof_key,
                        }),
                        completed_leaf_outcomes: BTreeMap::new(),
                    },
                    errors: Vec::new(),
                    accounting: StepExecutionAccounting::default(),
                });
                acc.fill_remaining_steps(|_| (Vec::new(), Vec::new()));
                acc.seed_receipt_metadata(taint_summary, Vec::new());
                let finished = acc.finish(false);
                let mut out = finished.result;
                match compose_pipeline_receipt_with_template(
                    ctx,
                    &self.deps,
                    &out,
                    PipelineReceiptInput {
                        decision: finished.receipt_decision,
                        taint_summary: finished.receipt_taint,
                        approval_proof: finished.used_approval_proof,
                        touched_ops: finished.touched_ops,
                        peer_receipts: peer_collector
                            .map(gap_ngc_sdk::peer::PeerReceiptCollector::drain)
                            .unwrap_or_default(),
                        per_key_fallback_used: false,
                    },
                ) {
                    Ok((receipt_opt, template_opt)) => {
                        out.receipt = receipt_opt;
                        out.pending_receipt_subject = template_opt;
                    }
                    Err(err) => {
                        out.errors.push(GraphqlError::from(err));
                        out.state = TaskStatus::Failed;
                    }
                }
                return out;
            }
            Err(err) => {
                return self.aborted_result_with_ops(
                    ctx,
                    TaskStatus::Failed,
                    vec![err],
                    ReceiptDecision::Deny,
                    TaintSummary::default(),
                    Vec::new(),
                );
            }
        };

        let mut acc =
            ResponseAccumulator::new(ordered_step_ids, ctx.pipeline.fail_fast, ctx.pipeline.saga);
        let per_key_fallback_flag = Arc::new(AtomicBool::new(false));

        let exec_cancel = ctx.cancel.child_token();
        let budget = ResponseSizeBudget::new(ctx.limits.max_response_bytes, exec_cancel.clone());

        'wave_loop: for wave in &ctx.pipeline.waves {
            if ctx.cancel.is_cancelled() || exec_cancel.is_cancelled() {
                let is_canceled = ctx.cancel.is_cancelled();
                acc.set_state(if is_canceled {
                    TaskStatus::Canceled
                } else {
                    TaskStatus::Failed
                });
                let mut emitted_cancel_err = false;
                for step in &wave.steps {
                    if !acc.has_step(&step.step_id) {
                        if is_canceled {
                            let (fallback_provenance, fallback_runtime_bindings) =
                                collect_static_step_fallback(step, ctx, true);
                            let step_errors = if !emitted_cancel_err {
                                emitted_cancel_err = true;
                                vec![GraphqlError::new(
                                    ErrorCode::Cancelled,
                                    "pipeline request cancelled",
                                )]
                            } else {
                                Vec::new()
                            };
                            acc.apply(StepOutcomeUpdate {
                                step_id: step.step_id.clone(),
                                kind: StepOutcomeKind::Canceled,
                                errors: step_errors,
                                accounting: StepExecutionAccounting {
                                    fallback_provenance,
                                    fallback_runtime_bindings,
                                    ..StepExecutionAccounting::default()
                                },
                            });
                        } else {
                            acc.apply(StepOutcomeUpdate {
                                step_id: step.step_id.clone(),
                                kind: StepOutcomeKind::Skipped { settled: false },
                                errors: Vec::new(),
                                accounting: StepExecutionAccounting::default(),
                            });
                        }
                    }
                }
                if ctx.pipeline.saga && !acc.completed_mutations().is_empty() {
                    let mut rollback_errors = Vec::new();
                    self.run_saga_rollback(
                        ctx,
                        &pipeline_idem_key,
                        &saga_id,
                        &effective_context_id,
                        acc.executed_taint(),
                        acc.completed_mutations(),
                        &mut rollback_errors,
                    )
                    .await;
                    acc.extend_top_errors(rollback_errors);
                }
                break;
            }

            // Check request deadline before starting wave (FLOW-010).
            if let Err(dl_err) = check_wave_deadline(ctx.deadline, &ctx.limits, &wave.steps) {
                acc.set_state(TaskStatus::Failed);
                if wave.steps.is_empty() {
                    acc.push_top_error(dl_err.clone());
                }
                for (idx, step) in wave.steps.iter().enumerate() {
                    if !acc.has_step(&step.step_id) {
                        let (fallback_provenance, fallback_runtime_bindings) =
                            collect_static_step_fallback(step, ctx, true);
                        acc.apply(StepOutcomeUpdate {
                            step_id: step.step_id.clone(),
                            kind: StepOutcomeKind::Failed { settled: false },
                            errors: if idx == 0 {
                                vec![dl_err.clone()]
                            } else {
                                Vec::new()
                            },
                            accounting: StepExecutionAccounting {
                                fallback_provenance,
                                fallback_runtime_bindings,
                                ..StepExecutionAccounting::default()
                            },
                        });
                    }
                }
                if ctx.pipeline.saga && !acc.completed_mutations().is_empty() {
                    let mut rollback_errors = Vec::new();
                    self.run_saga_rollback(
                        ctx,
                        &pipeline_idem_key,
                        &saga_id,
                        &effective_context_id,
                        acc.executed_taint(),
                        acc.completed_mutations(),
                        &mut rollback_errors,
                    )
                    .await;
                    acc.extend_top_errors(rollback_errors);
                }
                break;
            }

            // Determine runnable steps vs dependency-skipped steps in this wave (`FLOW-009`).
            let mut to_run_reads: Vec<(&PipelineStepPlan, BoundStepInput)> = Vec::new();
            let mut to_run_mutations: Vec<(&PipelineStepPlan, BoundStepInput)> = Vec::new();
            let mut wave_had_failure = false;

            for step in &wave.steps {
                let unmet_dep = step.depends_on.iter().any(|dep| {
                    !matches!(
                        acc.step_outcomes().get(dep).map(|o| o.status),
                        Some(PipelineStepStatus::Completed)
                    )
                });
                if unmet_dep {
                    acc.apply(StepOutcomeUpdate {
                        step_id: step.step_id.clone(),
                        kind: StepOutcomeKind::Skipped { settled: true },
                        errors: Vec::new(),
                        accounting: StepExecutionAccounting::default(),
                    });
                    continue;
                }

                if let Some(prior) = ctx.prior_completed_steps.get(&step.step_id)
                    && matches!(
                        prior.status,
                        PipelineStepStatus::Completed
                            | PipelineStepStatus::Failed
                            | PipelineStepStatus::Skipped
                    )
                {
                    match prior.status {
                        PipelineStepStatus::Completed => {
                            let base_vars = resolve_step_base_variables(step, &ctx.variables)
                                .unwrap_or_default();
                            let mut step_bindings = BTreeMap::new();
                            let mut active_vars: Vec<serde_json::Map<String, serde_json::Value>> =
                                Vec::new();
                            match resolve_step_bindings(
                                &step.node,
                                base_vars.clone(),
                                acc.step_outputs(),
                                &ctx.snapshot.schema,
                                ctx.max_pipeline_fanout,
                            ) {
                                Ok(BoundStepInput::Skip) => {}
                                Ok(BoundStepInput::Single(sv)) => {
                                    super::receipt::collect_step_receipt_bindings_with_vars(
                                        step,
                                        ctx,
                                        &sv,
                                        &mut step_bindings,
                                    );
                                    if !step_bindings.is_empty() {
                                        active_vars.push(sv);
                                    }
                                }
                                Ok(BoundStepInput::Batch {
                                    base_variables: bv,
                                    item_vars,
                                }) => {
                                    let inner_fetch = match &step.node {
                                        PlanNode::BatchBind(b) => match b.child.as_ref() {
                                            PlanNode::DataflowBind(d) => match d.child.as_ref() {
                                                PlanNode::Fetch(f) => Some(f),
                                                _ => None,
                                            },
                                            PlanNode::Fetch(f) => Some(f),
                                            _ => None,
                                        },
                                        _ => None,
                                    };
                                    for iv in item_vars {
                                        let mut merged = bv.clone();
                                        for (k, v) in iv {
                                            merged.insert(k, v);
                                        }
                                        let included = inner_fetch.is_none_or(|f| {
                                            eval_directives_included(&f.directives, &merged)
                                                .unwrap_or(true)
                                        });
                                        if included {
                                            super::receipt::collect_step_receipt_bindings_with_vars(
                                                step,
                                                ctx,
                                                &merged,
                                                &mut step_bindings,
                                            );
                                            active_vars.push(merged);
                                        }
                                    }
                                }
                                Err(_) => {
                                    super::receipt::collect_step_receipt_bindings(
                                        step,
                                        ctx,
                                        &mut step_bindings,
                                    );
                                    active_vars.push(base_vars);
                                }
                            }
                            let bindings_vec: Vec<ReceiptBranchBinding> =
                                step_bindings.into_values().collect();
                            let prior_muts: Vec<CompletedMutationRecord> = ctx
                                .prior_completed_mutations
                                .iter()
                                .filter(|rec| rec.step_id == step.step_id)
                                .cloned()
                                .collect();
                            let accounting = self.compute_executed_step_accounting(
                                ctx,
                                step,
                                &step_map,
                                &acc,
                                &effective_context_id,
                                bindings_vec.clone(),
                                &bindings_vec,
                                &active_vars,
                                0,
                                prior_muts,
                                None,
                                FallbackProvenanceMode::None,
                            );
                            acc.apply(StepOutcomeUpdate {
                                step_id: step.step_id.clone(),
                                kind: StepOutcomeKind::Completed {
                                    data: prior.data.clone(),
                                },
                                errors: prior.errors.clone(),
                                accounting,
                            });
                        }
                        PipelineStepStatus::Failed => {
                            let prior_rt = ctx
                                .prior_step_runtime_records
                                .get(&step.step_id)
                                .cloned()
                                .unwrap_or_default();
                            let prior_muts: Vec<CompletedMutationRecord> = ctx
                                .prior_completed_mutations
                                .iter()
                                .filter(|rec| rec.step_id == step.step_id)
                                .cloned()
                                .collect();
                            let (fallback_provenance, _) = if prior_rt.bindings.is_empty() {
                                collect_static_step_fallback(step, ctx, false)
                            } else {
                                (Vec::new(), Vec::new())
                            };
                            let executed_taint = TaintSummary {
                                untrusted_input: prior_rt
                                    .risk_metadata
                                    .iter()
                                    .any(|(t, _)| *t == TrustTier::T2)
                                    || prior_rt.bindings.iter().any(|b| b.trust_tier == "T2"),
                                sensitive_access: prior_rt.taint.sensitive_access,
                                side_effect: prior_rt.taint.side_effect
                                    || prior_rt.has_mutation_op
                                    || !prior_muts.is_empty(),
                            };
                            let mut receipt_taint = prior_rt.taint;
                            receipt_taint.side_effect |= !prior_muts.is_empty();
                            acc.apply(StepOutcomeUpdate {
                                step_id: step.step_id.clone(),
                                kind: StepOutcomeKind::Failed { settled: true },
                                errors: prior.errors.clone(),
                                accounting: StepExecutionAccounting {
                                    touched_ops: prior_rt.bindings,
                                    fallback_provenance,
                                    fallback_runtime_bindings: Vec::new(),
                                    executed_taint,
                                    receipt_taint,
                                    risk_metadata: prior_rt.risk_metadata,
                                    has_mutation_op: prior_rt.has_mutation_op
                                        || !prior_muts.is_empty(),
                                    actual_cost: 0,
                                    completed_mutations: prior_muts,
                                    used_approval_proof: None,
                                },
                            });
                        }
                        PipelineStepStatus::Skipped => {
                            acc.apply(StepOutcomeUpdate {
                                step_id: step.step_id.clone(),
                                kind: StepOutcomeKind::Skipped { settled: true },
                                errors: prior.errors.clone(),
                                accounting: StepExecutionAccounting::default(),
                            });
                        }
                        PipelineStepStatus::Canceled | PipelineStepStatus::InputRequired => {}
                    }
                    continue;
                }

                // Resolve step_variables against outer `ctx.variables`.
                let base_vars = match resolve_step_base_variables(step, &ctx.variables) {
                    Ok(v) => v,
                    Err(err) => {
                        wave_had_failure = true;
                        let (fallback_provenance, fallback_runtime_bindings) =
                            collect_static_step_fallback(step, ctx, true);
                        acc.apply(StepOutcomeUpdate {
                            step_id: step.step_id.clone(),
                            kind: StepOutcomeKind::Failed { settled: true },
                            errors: vec![err],
                            accounting: StepExecutionAccounting {
                                fallback_provenance,
                                fallback_runtime_bindings,
                                ..StepExecutionAccounting::default()
                            },
                        });
                        continue;
                    }
                };

                // Resolve VALUE and FOREACH_ITEM bindings (`FLOW-003`, `FLOW-006`).
                let step_bound_vars = collect_step_bound_var_names(&step.node);
                let step_has_side_effect = !matches!(
                    strongest_active_mutate_side_effect(
                        &ctx.snapshot,
                        step,
                        &base_vars,
                        &step_bound_vars,
                    ),
                    SideEffectLevel::None
                );
                match resolve_step_bindings(
                    &step.node,
                    base_vars,
                    acc.step_outputs(),
                    &ctx.snapshot.schema,
                    ctx.max_pipeline_fanout,
                ) {
                    Ok(BoundStepInput::Skip) => {
                        acc.apply(StepOutcomeUpdate {
                            step_id: step.step_id.clone(),
                            kind: StepOutcomeKind::Skipped { settled: true },
                            errors: Vec::new(),
                            accounting: StepExecutionAccounting::default(),
                        });
                    }
                    Ok(bound) => {
                        if step_has_side_effect {
                            to_run_mutations.push((step, bound));
                        } else {
                            to_run_reads.push((step, bound));
                        }
                    }
                    Err(err) => {
                        wave_had_failure = true;
                        let (fallback_provenance, fallback_runtime_bindings) =
                            collect_static_step_fallback(step, ctx, true);
                        acc.apply(StepOutcomeUpdate {
                            step_id: step.step_id.clone(),
                            kind: StepOutcomeKind::Failed { settled: true },
                            errors: vec![err],
                            accounting: StepExecutionAccounting {
                                fallback_provenance,
                                fallback_runtime_bindings,
                                ..StepExecutionAccounting::default()
                            },
                        });
                    }
                }
            }

            if wave_had_failure && (ctx.pipeline.fail_fast || ctx.pipeline.saga) {
                acc.set_state(TaskStatus::Failed);
                exec_cancel.cancel();
                for (step, _) in to_run_reads.into_iter().chain(to_run_mutations) {
                    acc.apply(StepOutcomeUpdate {
                        step_id: step.step_id.clone(),
                        kind: StepOutcomeKind::Skipped { settled: false },
                        errors: Vec::new(),
                        accounting: StepExecutionAccounting::default(),
                    });
                }
                if ctx.pipeline.saga && !acc.completed_mutations().is_empty() {
                    let mut rollback_errors = Vec::new();
                    self.run_saga_rollback(
                        ctx,
                        &pipeline_idem_key,
                        &saga_id,
                        &effective_context_id,
                        acc.executed_taint(),
                        acc.completed_mutations(),
                        &mut rollback_errors,
                    )
                    .await;
                    acc.extend_top_errors(rollback_errors);
                }
                break;
            }

            if to_run_reads.is_empty() && to_run_mutations.is_empty() {
                if wave_had_failure && ctx.pipeline.saga {
                    acc.set_state(TaskStatus::Failed);
                    if !acc.completed_mutations().is_empty() {
                        let mut rollback_errors = Vec::new();
                        self.run_saga_rollback(
                            ctx,
                            &pipeline_idem_key,
                            &saga_id,
                            &effective_context_id,
                            acc.executed_taint(),
                            acc.completed_mutations(),
                            &mut rollback_errors,
                        )
                        .await;
                        acc.extend_top_errors(rollback_errors);
                    }
                    break;
                }
                continue;
            }

            // Execute non-side-effecting steps before side-effecting mutations within the same wave
            // so conditional/bound read steps settle their runtime taint before sibling mutations evaluate
            // Rule-of-Two (`FLOW-006`, `FLOW-008`, `SEC-083`).
            let mut subphases: Vec<Vec<(&PipelineStepPlan, BoundStepInput)>> =
                Vec::with_capacity(2);
            if !to_run_reads.is_empty() {
                subphases.push(to_run_reads);
            }
            if !to_run_mutations.is_empty() {
                subphases.push(to_run_mutations);
            }
            let wave_approval_claim = Arc::new(AtomicBool::new(false));
            let cancel_on_fail = ctx.pipeline.fail_fast || ctx.pipeline.saga;

            for subphase in subphases {
                let mut futs = Vec::with_capacity(subphase.len());
                for (step, bound) in subphase {
                    let mut authz_ctx = self.evaluate_step_runtime_authz_ctx(
                        ctx,
                        step,
                        &step_map,
                        &effective_context_id,
                        acc.settled_step_ids(),
                        acc.step_outcomes(),
                        acc.step_runtime_records(),
                        acc.executed_taint(),
                    );
                    if let Some(pre) = step_risks.get(&step.step_id)
                        && !step.dataflow_ancestors.iter().any(|aid| {
                            acc.step_outcomes().contains_key(aid)
                                || acc.step_runtime_records().contains_key(aid)
                        })
                    {
                        // Preserve any Step-0 conservative flags while ancestors remain unsettled.
                        authz_ctx.risk_score = authz_ctx.risk_score.max(pre.risk_score);
                        authz_ctx.tainted_dataflow |= pre.tainted_dataflow;
                    }
                    let idem_key = bound_idempotency_key(&pipeline_idem_key, &step.step_id);
                    let wave_cancel = exec_cancel.clone();
                    let budget_ref = &budget;
                    let step_claim = Arc::clone(&wave_approval_claim);
                    let step_fallback_flag = Arc::clone(&per_key_fallback_flag);
                    let step_poly_rules = polymorphic_denies
                        .get(&step.step_id)
                        .cloned()
                        .unwrap_or_default();
                    futs.push(async move {
                        let outcome = self
                            .execute_step(
                                ctx,
                                step,
                                bound,
                                &authz_ctx,
                                &step_poly_rules,
                                &idem_key,
                                &wave_cancel,
                                budget_ref,
                                &step_claim,
                                Some(step_fallback_flag.as_ref()),
                            )
                            .await;
                        if cancel_on_fail && matches!(outcome, StepRunOutcome::Failed { .. }) {
                            wave_cancel.cancel();
                        }
                        (step, outcome)
                    });
                }

                let results = join_all(futs).await;
                let mut suspended_for_approval = false;
                let mut canceled_in_wave = false;

                for (step, outcome) in results {
                    match outcome {
                        StepRunOutcome::Executed(boxed_ok) => {
                            let ok = *boxed_ok;
                            if let Some((task_id_str, pending, proof_key)) = ok.approval_required {
                                suspended_for_approval = true;
                                let executed_ops = ok.touched_ops.clone();
                                let accounting = self.compute_executed_step_accounting(
                                    ctx,
                                    step,
                                    &step_map,
                                    &acc,
                                    &effective_context_id,
                                    ok.touched_ops,
                                    &executed_ops,
                                    &ok.active_step_vars,
                                    ok.actual_cost,
                                    ok.completed_mutations,
                                    ok.used_approval_proof,
                                    FallbackProvenanceMode::None,
                                );
                                acc.apply(StepOutcomeUpdate {
                                    step_id: step.step_id.clone(),
                                    kind: StepOutcomeKind::InputRequired {
                                        approval: Some(PendingStepApproval {
                                            task_id: task_id_str,
                                            pending,
                                            proof_key,
                                        }),
                                        completed_leaf_outcomes: ok.completed_leaf_outcomes,
                                    },
                                    errors: ok.errors,
                                    accounting,
                                });
                            } else if ok.approval_deferred {
                                suspended_for_approval = true;
                                let executed_ops = ok.touched_ops.clone();
                                let accounting = self.compute_executed_step_accounting(
                                    ctx,
                                    step,
                                    &step_map,
                                    &acc,
                                    &effective_context_id,
                                    ok.touched_ops,
                                    &executed_ops,
                                    &ok.active_step_vars,
                                    ok.actual_cost,
                                    ok.completed_mutations,
                                    ok.used_approval_proof,
                                    FallbackProvenanceMode::None,
                                );
                                acc.apply(StepOutcomeUpdate {
                                    step_id: step.step_id.clone(),
                                    kind: StepOutcomeKind::InputRequired {
                                        approval: None,
                                        completed_leaf_outcomes: ok.completed_leaf_outcomes,
                                    },
                                    errors: ok.errors,
                                    accounting,
                                });
                            } else if ok.skipped {
                                acc.apply(StepOutcomeUpdate {
                                    step_id: step.step_id.clone(),
                                    kind: StepOutcomeKind::Skipped { settled: true },
                                    errors: ok.errors,
                                    accounting: StepExecutionAccounting {
                                        actual_cost: ok.actual_cost,
                                        used_approval_proof: ok.used_approval_proof,
                                        ..StepExecutionAccounting::default()
                                    },
                                });
                            } else {
                                let executed_ops = ok.touched_ops.clone();
                                let accounting = self.compute_executed_step_accounting(
                                    ctx,
                                    step,
                                    &step_map,
                                    &acc,
                                    &effective_context_id,
                                    ok.touched_ops,
                                    &executed_ops,
                                    &ok.active_step_vars,
                                    ok.actual_cost,
                                    ok.completed_mutations,
                                    ok.used_approval_proof,
                                    FallbackProvenanceMode::None,
                                );
                                acc.apply(StepOutcomeUpdate {
                                    step_id: step.step_id.clone(),
                                    kind: StepOutcomeKind::Completed { data: ok.data },
                                    errors: ok.errors,
                                    accounting,
                                });
                            }
                        }
                        StepRunOutcome::Failed {
                            errors,
                            actual_cost: sc,
                            touched_ops: tops,
                            executed_ops,
                            completed_mutations: muts,
                            used_approval_proof: proof,
                            active_step_vars,
                        } => {
                            wave_had_failure = true;
                            let accounting = self.compute_executed_step_accounting(
                                ctx,
                                step,
                                &step_map,
                                &acc,
                                &effective_context_id,
                                tops,
                                &executed_ops,
                                &active_step_vars,
                                sc,
                                muts,
                                proof,
                                FallbackProvenanceMode::ProvenanceOnly,
                            );
                            acc.apply(StepOutcomeUpdate {
                                step_id: step.step_id.clone(),
                                kind: StepOutcomeKind::Failed { settled: true },
                                errors,
                                accounting,
                            });
                        }
                        StepRunOutcome::Canceled {
                            errors,
                            actual_cost: sc,
                            touched_ops: tops,
                            executed_ops,
                            completed_mutations: muts,
                            used_approval_proof: proof,
                            active_step_vars,
                        } => {
                            canceled_in_wave = true;
                            let accounting = self.compute_executed_step_accounting(
                                ctx,
                                step,
                                &step_map,
                                &acc,
                                &effective_context_id,
                                tops,
                                &executed_ops,
                                &active_step_vars,
                                sc,
                                muts,
                                proof,
                                FallbackProvenanceMode::ProvenanceOnly,
                            );
                            acc.apply(StepOutcomeUpdate {
                                step_id: step.step_id.clone(),
                                kind: StepOutcomeKind::Canceled,
                                errors,
                                accounting,
                            });
                        }
                    }
                }

                // Refresh `completed_mutations` risk/taint for steps in this wave using settled runtime state
                // so speculative Wave-0 flags from unexecuted sibling branches (e.g. all-false FOREACH_ITEM)
                // never poison rollback (`FLOW-006`, `FLOW-008`, `FLOW-011`).
                let wave_updates: Vec<(usize, i64, bool)> = acc
                    .completed_mutations()
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, rec)| {
                        if !wave.steps.iter().any(|s| s.step_id == rec.step_id) {
                            return None;
                        }
                        let step_plan = step_map.get(&rec.step_id)?;
                        let rt_ctx = self.evaluate_step_runtime_authz_ctx(
                            ctx,
                            step_plan,
                            &step_map,
                            &effective_context_id,
                            acc.settled_step_ids(),
                            acc.step_outcomes(),
                            acc.step_runtime_records(),
                            acc.executed_taint(),
                        );
                        Some((idx, rt_ctx.risk_score, rt_ctx.tainted_dataflow))
                    })
                    .collect();
                for (idx, risk_score, tainted_dataflow) in wave_updates {
                    if let Some(rec) = acc.completed_mutations_mut().get_mut(idx) {
                        rec.risk_score = risk_score;
                        rec.tainted_dataflow = tainted_dataflow;
                    }
                }

                if suspended_for_approval
                    && wave_had_failure
                    && (ctx.pipeline.saga || ctx.pipeline.fail_fast)
                {
                    if let Some(tid_str) = acc.abort_pending_approval()
                        && let Some(ref gate) = self.deps.approval_gate
                        && let Ok(tid) = tid_str.parse()
                    {
                        let system_actor = if ctx.principal.id == "system:wave-failure" {
                            "system:wave-failure-abort"
                        } else {
                            "system:wave-failure"
                        };
                        let _ = gate.decide_approval(
                            &ctx.snapshot.tenant_id.scope(),
                            tid,
                            system_actor,
                            false,
                            Some("aborted by sibling step failure"),
                        );
                    }
                    if ctx.pipeline.saga && !acc.completed_mutations().is_empty() {
                        let mut rollback_errors = Vec::new();
                        self.run_saga_rollback(
                            ctx,
                            &pipeline_idem_key,
                            &saga_id,
                            &effective_context_id,
                            acc.executed_taint(),
                            acc.completed_mutations(),
                            &mut rollback_errors,
                        )
                        .await;
                        acc.extend_top_errors(rollback_errors);
                    }
                    exec_cancel.cancel();
                    break 'wave_loop;
                }
                if suspended_for_approval {
                    acc.set_state(TaskStatus::InputRequired);
                    break 'wave_loop;
                }
                if ctx.cancel.is_cancelled() {
                    if ctx.pipeline.saga && !acc.completed_mutations().is_empty() {
                        let mut rollback_errors = Vec::new();
                        self.run_saga_rollback(
                            ctx,
                            &pipeline_idem_key,
                            &saga_id,
                            &effective_context_id,
                            acc.executed_taint(),
                            acc.completed_mutations(),
                            &mut rollback_errors,
                        )
                        .await;
                        acc.extend_top_errors(rollback_errors);
                    }
                    acc.set_state(TaskStatus::Canceled);
                    break 'wave_loop;
                }
                if wave_had_failure {
                    if ctx.pipeline.saga {
                        acc.set_state(TaskStatus::Failed);
                        if !acc.completed_mutations().is_empty() {
                            let mut rollback_errors = Vec::new();
                            self.run_saga_rollback(
                                ctx,
                                &pipeline_idem_key,
                                &saga_id,
                                &effective_context_id,
                                acc.executed_taint(),
                                acc.completed_mutations(),
                                &mut rollback_errors,
                            )
                            .await;
                            acc.extend_top_errors(rollback_errors);
                        }
                        break 'wave_loop;
                    }
                    if ctx.pipeline.fail_fast {
                        acc.set_state(TaskStatus::Failed);
                        exec_cancel.cancel();
                        break 'wave_loop;
                    }
                }
                if canceled_in_wave {
                    if ctx.pipeline.saga && !acc.completed_mutations().is_empty() {
                        let mut rollback_errors = Vec::new();
                        self.run_saga_rollback(
                            ctx,
                            &pipeline_idem_key,
                            &saga_id,
                            &effective_context_id,
                            acc.executed_taint(),
                            acc.completed_mutations(),
                            &mut rollback_errors,
                        )
                        .await;
                        acc.extend_top_errors(rollback_errors);
                    }
                    acc.set_state(TaskStatus::Canceled);
                    break 'wave_loop;
                }
            }
        }

        // Fill in any remaining unexecuted steps (after break due to failFast / INPUT_REQUIRED / cancel).
        acc.fill_remaining_steps(|step_id| {
            step_map.get(step_id).map_or_else(
                || (Vec::new(), Vec::new()),
                |step| collect_static_step_fallback(step, ctx, true),
            )
        });

        let per_key_fallback_used = per_key_fallback_flag.load(Ordering::Acquire);
        let finished = acc.finish(per_key_fallback_used);
        let mut out = finished.result;
        let receipt_decision = finished.receipt_decision;
        let receipt_taint = finished.receipt_taint;

        match compose_pipeline_receipt_with_template(
            ctx,
            &self.deps,
            &out,
            PipelineReceiptInput {
                decision: receipt_decision,
                taint_summary: receipt_taint,
                approval_proof: finished.used_approval_proof,
                touched_ops: finished.touched_ops,
                peer_receipts: peer_collector
                    .map(gap_ngc_sdk::peer::PeerReceiptCollector::drain)
                    .unwrap_or_default(),
                per_key_fallback_used,
            },
        ) {
            Ok((receipt_opt, template_opt)) => {
                out.receipt = receipt_opt;
                out.pending_receipt_subject = template_opt;
            }
            Err(err) => {
                out.errors.push(GraphqlError::from(err));
                if out.state == TaskStatus::Completed {
                    out.state = TaskStatus::Failed;
                }
            }
        }
        if let Err(err) = record_per_key_fallback_audit_if_needed(
            ctx,
            &self.deps,
            &out,
            receipt_decision,
            receipt_taint,
        ) {
            out.errors.push(GraphqlError::from(err));
            if out.state == TaskStatus::Completed {
                out.state = TaskStatus::Failed;
            }
        }

        out
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_executed_step_accounting(
        &self,
        ctx: &PipelineExecContext,
        step: &PipelineStepPlan,
        step_map: &BTreeMap<String, &PipelineStepPlan>,
        acc: &ResponseAccumulator,
        effective_context_id: &str,
        touched_ops: Vec<ReceiptBranchBinding>,
        executed_ops: &[ReceiptBranchBinding],
        active_step_vars: &[serde_json::Map<String, serde_json::Value>],
        actual_cost: u64,
        completed_mutations: Vec<CompletedMutationRecord>,
        used_approval_proof: Option<ApprovalProof>,
        fallback_mode: FallbackProvenanceMode,
    ) -> StepExecutionAccounting {
        let (fallback_provenance, fallback_runtime_bindings) = if touched_ops.is_empty() {
            match fallback_mode {
                FallbackProvenanceMode::None => (Vec::new(), Vec::new()),
                FallbackProvenanceMode::ProvenanceOnly => {
                    collect_static_step_fallback(step, ctx, false)
                }
            }
        } else {
            (Vec::new(), Vec::new())
        };

        let mut executed_taint = TaintSummary::default();
        let mut receipt_taint = TaintSummary::default();
        let mut risk_metadata = Vec::new();
        let mut has_mutation_op = false;

        if !executed_ops.is_empty() && !active_step_vars.is_empty() {
            let s_bound = BTreeSet::new();
            let binding_trust_floor = executed_ops.iter().fold(TrustTier::T0, |acc_t, b| {
                let t = match b.trust_tier.as_str() {
                    "T2" => TrustTier::T2,
                    "T1" => TrustTier::T1,
                    _ => TrustTier::T0,
                };
                max_trust(acc_t, t)
            });
            for s_vars in active_step_vars {
                let leaf_trust = executed_bindings_active_trust_tier(
                    &ctx.snapshot,
                    &step.node,
                    s_vars,
                    &s_bound,
                    executed_ops,
                );
                let step_trust = max_trust(leaf_trust, binding_trust_floor);
                let sensitive = executed_bindings_has_sensitive_field(
                    &ctx.snapshot,
                    &step.node,
                    s_vars,
                    &s_bound,
                    executed_ops,
                ) || (has_any_active_leaf(&step.node, s_vars, &s_bound)
                    && !node_has_any_schema_root_field(
                        &ctx.snapshot,
                        &step.node,
                        s_vars,
                        &s_bound,
                    )
                    && ActionRiskContribution::is_sensitive_classification(&step.classification));
                let side_effect = executed_bindings_strongest_mutate_side_effect(
                    &ctx.snapshot,
                    step,
                    s_vars,
                    &s_bound,
                    executed_ops,
                );
                let base_risk = build_active_step_risk_input_with_runtime(
                    &ctx.snapshot,
                    step,
                    step_map,
                    &ctx.variables,
                    Some(s_vars),
                    Some(acc.step_outcomes()),
                    Some(acc.step_runtime_records()),
                );
                let risk_input = PipelineStepRiskInput {
                    step_trust,
                    step_classification: if sensitive {
                        "confidential".to_owned()
                    } else {
                        "normal".to_owned()
                    },
                    side_effect,
                    has_dataflow_binding: base_risk.has_dataflow_binding,
                    ancestor_metadata: base_risk.ancestor_metadata,
                };
                let ancestor_has_t2 = risk_input
                    .ancestor_metadata
                    .iter()
                    .any(|(t, _)| *t == TrustTier::T2);
                let ancestor_bound_t1 = !matches!(risk_input.side_effect, SideEffectLevel::None)
                    && risk_input.has_dataflow_binding
                    && risk_input
                        .ancestor_metadata
                        .iter()
                        .any(|(t, _)| *t == TrustTier::T1);
                if risk_input.step_trust == TrustTier::T2 || ancestor_has_t2 || ancestor_bound_t1 {
                    executed_taint.untrusted_input = true;
                    receipt_taint.untrusted_input = true;
                } else if risk_input.step_trust == TrustTier::T1 {
                    receipt_taint.untrusted_input = true;
                }
                if sensitive {
                    executed_taint.sensitive_access = true;
                    receipt_taint.sensitive_access = true;
                }
                if !matches!(risk_input.side_effect, SideEffectLevel::None) {
                    executed_taint.side_effect = true;
                    receipt_taint.side_effect = true;
                    has_mutation_op = true;
                }
                risk_metadata.push((
                    risk_input.step_trust,
                    risk_input.step_classification.clone(),
                ));
                if let Some(ref tracker) = self.deps.session_risk {
                    let _ = tracker.evaluate_pipeline_step(
                        &ctx.principal,
                        effective_context_id,
                        &risk_input,
                        true,
                    );
                }
            }
        }

        if !completed_mutations.is_empty() {
            executed_taint.side_effect = true;
            receipt_taint.side_effect = true;
            has_mutation_op = true;
        }

        StepExecutionAccounting {
            touched_ops,
            fallback_provenance,
            fallback_runtime_bindings,
            executed_taint,
            receipt_taint,
            risk_metadata,
            has_mutation_op,
            actual_cost,
            completed_mutations,
            used_approval_proof,
        }
    }

    fn aborted_result_with_ops(
        &self,
        ctx: &PipelineExecContext,
        state: TaskStatus,
        errors: Vec<GraphqlError>,
        decision: ReceiptDecision,
        taint_summary: TaintSummary,
        touched_ops: Vec<ReceiptBranchBinding>,
    ) -> PipelineExecResult {
        let mut ordered_step_ids = Vec::new();
        for wave in &ctx.pipeline.waves {
            for step in &wave.steps {
                ordered_step_ids.push(step.step_id.clone());
            }
        }
        let mut acc =
            ResponseAccumulator::new(ordered_step_ids, ctx.pipeline.fail_fast, ctx.pipeline.saga);
        acc.set_state(state);
        acc.extend_top_errors(errors);
        acc.fill_remaining_steps(|_| (Vec::new(), Vec::new()));
        acc.seed_receipt_metadata(taint_summary, touched_ops);
        let finished = acc.finish(false);
        let mut out = finished.result;
        match compose_pipeline_receipt_with_template(
            ctx,
            &self.deps,
            &out,
            PipelineReceiptInput {
                decision,
                taint_summary: finished.receipt_taint,
                approval_proof: finished.used_approval_proof,
                touched_ops: finished.touched_ops,
                peer_receipts: Vec::new(),
                per_key_fallback_used: false,
            },
        ) {
            Ok((receipt_opt, template_opt)) => {
                out.receipt = receipt_opt;
                out.pending_receipt_subject = template_opt;
            }
            Err(err) => {
                out.errors.push(GraphqlError::from(err));
            }
        }
        out
    }

    /// Step-0 pre-execution validation: policy version, batchability, saga `@compensate` check,
    /// Rule-of-Two evaluation, and exhaustive per-step/leaf/field/EmbeddingSpace Cedar authz
    /// (`FLOW-006`, `FLOW-007`, `FLOW-008`, `SEC-021`, `TM-22`).
    #[allow(clippy::too_many_lines)]
    fn step_zero_precheck(
        &self,
        ctx: &PipelineExecContext,
        step_map: &BTreeMap<String, &PipelineStepPlan>,
        effective_context_id: &str,
        pipeline_idem_key: &str,
    ) -> Result<PrecheckOutcome, GraphqlError> {
        if let Some(ref policy) = self.deps.policy
            && ctx.plan.policy_version != 0
            && ctx.plan.policy_version != policy.policy_version_u64()
        {
            return Err(GraphqlError::new(
                ErrorCode::Forbidden,
                GENERIC_FORBIDDEN_MESSAGE,
            ));
        }

        let mut step_risks = BTreeMap::new();
        let mut polymorphic_denies: BTreeMap<String, PolymorphicDenyRules> = BTreeMap::new();
        let mut summary = TaintSummary::default();

        let mut pipeline_has_t2 = false;
        let mut pipeline_has_sensitive = false;
        for wave in &ctx.pipeline.waves {
            for step in &wave.steps {
                if ctx.prior_completed_steps.contains_key(&step.step_id)
                    && let Some(rt_rec) = ctx.prior_step_runtime_records.get(&step.step_id)
                {
                    if rt_rec.taint.untrusted_input
                        || rt_rec
                            .risk_metadata
                            .iter()
                            .any(|(t, _)| *t == TrustTier::T2)
                    {
                        pipeline_has_t2 = true;
                    }
                    if rt_rec.taint.sensitive_access
                        || rt_rec
                            .risk_metadata
                            .iter()
                            .any(|(_, c)| ActionRiskContribution::is_sensitive_classification(c))
                    {
                        pipeline_has_sensitive = true;
                    }
                    continue;
                }
                let s_vars = resolve_step_base_variables(step, &ctx.variables).unwrap_or_default();
                let s_bound = collect_step_bound_var_names(&step.node);
                let active_trust = node_active_trust_tier(
                    &ctx.snapshot,
                    &step.node,
                    &s_vars,
                    &s_bound,
                    step.trust_tier,
                );
                if active_trust == TrustTier::T2
                    || node_has_active_t2_branch(&ctx.snapshot, &step.node, &s_vars, &s_bound)
                {
                    pipeline_has_t2 = true;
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
                    pipeline_has_sensitive = true;
                }
            }
        }

        for wave in &ctx.pipeline.waves {
            for step in &wave.steps {
                // 1. Pre-exec FOREACH_ITEM batchability check (`FLOW-006`, `INV-18`).
                if let PlanNode::BatchBind(ref batch) = step.node {
                    let branch_supports_foreach = ctx
                        .snapshot
                        .branches
                        .get(&batch.target_branch_uid)
                        .is_none_or(|b| b.capabilities.foreach_batch);
                    let unbatchable = batch.max_batch_size == 0 || !branch_supports_foreach;
                    if unbatchable && !ctx.allow_per_key_fallback {
                        return Err(GraphqlError::new(
                            ErrorCode::JoinNotBatchable,
                            format!(
                                "step `{}` FOREACH_ITEM target `{}` has max_batch_size=0 and allow_per_key_fallback=false",
                                step.step_id, batch.target_branch
                            ),
                        ));
                    }
                }

                let step_vars_res = resolve_step_base_variables(step, &ctx.variables);
                let step_vars_for_pre = step_vars_res.as_ref().ok().cloned().unwrap_or_default();
                let bound_vars = collect_step_bound_var_names(&step.node);

                // 2. Saga check: every active Mutate leaf inside `step.node` requires declared `@compensate` (`FLOW-011`).
                let mut mutate_leaves = Vec::new();
                collect_active_mutate_leaves(
                    &step.node,
                    &step_vars_for_pre,
                    &bound_vars,
                    &mut mutate_leaves,
                );
                let single_leaf_fallback = if mutate_leaves.len() == 1 {
                    step.compensate_operation.as_deref()
                } else {
                    None
                };
                let mut resolved_comps = Vec::with_capacity(mutate_leaves.len());
                if ctx.pipeline.saga {
                    for m_node in &mutate_leaves {
                        let Some(comp_info) = resolve_mutate_leaf_compensate(
                            &ctx.snapshot,
                            m_node,
                            single_leaf_fallback,
                        ) else {
                            return Err(GraphqlError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "saga pipeline step `{}` mutation `{}.{}` lacks required @compensate operation",
                                    step.step_id, m_node.branch, m_node.operation
                                ),
                            ));
                        };
                        resolved_comps.push(comp_info);
                    }
                }

                // 3. Rule-of-Two static + session evaluation (`FLOW-008`).
                let risk_input = build_active_step_risk_input_with_runtime(
                    &ctx.snapshot,
                    step,
                    step_map,
                    &ctx.variables,
                    None,
                    Some(&ctx.prior_completed_steps),
                    Some(&ctx.prior_step_runtime_records),
                );

                let (mut authz_ctx, assessment) = if let Some(ref tracker) = self.deps.session_risk
                {
                    tracker.evaluate_pipeline_step(
                        &ctx.principal,
                        effective_context_id,
                        &risk_input,
                        false,
                    )
                } else {
                    let has_t2 = risk_input.step_trust == TrustTier::T2
                        || risk_input
                            .ancestor_metadata
                            .iter()
                            .any(|(t, _)| *t == TrustTier::T2);
                    let bound_t1 = !matches!(risk_input.side_effect, SideEffectLevel::None)
                        && risk_input.has_dataflow_binding
                        && risk_input
                            .ancestor_metadata
                            .iter()
                            .any(|(t, _)| *t == TrustTier::T1);
                    let sensitive = ActionRiskContribution::is_sensitive_classification(
                        &risk_input.step_classification,
                    ) || risk_input
                        .ancestor_metadata
                        .iter()
                        .any(|(_, c)| ActionRiskContribution::is_sensitive_classification(c));
                    let contrib = ActionRiskContribution {
                        ingests_untrusted: has_t2 || bound_t1,
                        accesses_sensitive: sensitive,
                        side_effect: risk_input.side_effect,
                    };
                    let flags = contrib.into_flags();
                    let tainted = flags.a_ingested_untrusted && flags.c_external_side_effect;
                    let c = AuthzContext {
                        tenant: ctx.snapshot.tenant_id.clone(),
                        time: self.deps.clock.unix_millis(),
                        hop: 0,
                        risk_score: flags.risk_score(),
                        approved: false,
                        approver_is_different: false,
                        tainted_dataflow: tainted,
                        is_compensation: false,
                        scopes: ctx.principal.scopes.clone(),
                    };
                    let a = gap_sec::session_risk::SessionRiskAssessment {
                        prior_flags: Default::default(),
                        effective_flags: flags,
                        risk_score: flags.risk_score(),
                        requires_human_approval: flags.all_three() || tainted,
                        tainted_dataflow: tainted,
                    };
                    (c, a)
                };
                authz_ctx.hop = 0;

                // Conservatively accumulate pipeline-wide `A ∧ B ∧ C` across parallel Wave-0 mutation steps (`FLOW-008`).
                let effective_a =
                    assessment.effective_flags.a_ingested_untrusted || pipeline_has_t2;
                let effective_b =
                    assessment.effective_flags.b_accessed_sensitive || pipeline_has_sensitive;
                let effective_c = assessment.effective_flags.c_external_side_effect;
                if !matches!(risk_input.side_effect, SideEffectLevel::None)
                    && effective_a
                    && effective_b
                    && effective_c
                {
                    authz_ctx.risk_score = authz_ctx
                        .risk_score
                        .max(gap_sec::session_risk::RULE_OF_TWO_HIGH_RISK_SCORE);
                }

                let active_trust = node_active_trust_tier(
                    &ctx.snapshot,
                    &step.node,
                    &step_vars_for_pre,
                    &bound_vars,
                    step.trust_tier,
                );
                if assessment.effective_flags.a_ingested_untrusted
                    || matches!(active_trust, TrustTier::T1 | TrustTier::T2)
                    || node_has_active_t1_branch(
                        &ctx.snapshot,
                        &step.node,
                        &step_vars_for_pre,
                        &bound_vars,
                    )
                    || node_has_active_t2_branch(
                        &ctx.snapshot,
                        &step.node,
                        &step_vars_for_pre,
                        &bound_vars,
                    )
                {
                    summary.untrusted_input = true;
                }
                if assessment.effective_flags.b_accessed_sensitive {
                    summary.sensitive_access = true;
                }
                if assessment.effective_flags.c_external_side_effect {
                    summary.side_effect = true;
                }

                // 4. Exhaustive Cedar authz across every leaf, field, @compensate, and EmbeddingSpace (`FLOW-007`).
                if let Some(ref policy) = self.deps.policy {
                    let step_vars = step_vars_res?;
                    let mut step_poly_rules = PolymorphicDenyRules::default();
                    self.authorize_step_node(
                        policy,
                        ctx,
                        &step.node,
                        &step_vars,
                        &bound_vars,
                        &authz_ctx,
                        &mut step_poly_rules,
                    )?;
                    if !step_poly_rules.denied_fields.is_empty()
                        || !step_poly_rules.parent_fail_closed.is_empty()
                    {
                        polymorphic_denies.insert(step.step_id.clone(), step_poly_rules);
                    }
                    for comp_info in &resolved_comps {
                        let mut comp_res = ResourceAttributes::operation(
                            &comp_info.qualified_op,
                            ctx.snapshot.tenant_id.clone(),
                            &comp_info.branch_slug,
                            comp_info.trust_tier,
                            comp_info.side_effect,
                        );
                        comp_res.status = comp_info.branch_status;
                        if !comp_info.group.is_empty() {
                            comp_res.group = comp_info.group.clone();
                        }
                        let comp_op_name = comp_info
                            .qualified_op
                            .split_once('.')
                            .map_or(comp_info.qualified_op.as_str(), |(_, n)| n);
                        comp_res.classification =
                            lookup_root_mutation_field(&ctx.snapshot.schema, comp_op_name)
                                .map_or_else(
                                    || "normal".to_owned(),
                                    |fd| {
                                        field_and_return_type_classification(
                                            &ctx.snapshot.schema,
                                            fd,
                                        )
                                    },
                                );
                        let mut comp_authz_ctx = authz_ctx.clone();
                        comp_authz_ctx.is_compensation = true;
                        if let Some(proof) =
                            lookup_comp_approval_proof(ctx, &comp_info.qualified_op)
                        {
                            comp_authz_ctx.approved = true;
                            comp_authz_ctx.approver_is_different = proof.decided_by
                                != ctx.principal.id
                                && !ctx.delegators.iter().any(|d| d.id == proof.decided_by)
                                && !ctx
                                    .principal
                                    .delegation
                                    .iter()
                                    .any(|d| d.id == proof.decided_by);
                        }
                        self.eval_cedar_hard_check(
                            policy,
                            ctx,
                            AuthzAction::Mutate,
                            &comp_res,
                            &comp_authz_ctx,
                            true,
                        )?;
                    }
                }

                step_risks.insert(step.step_id.clone(), authz_ctx);
            }
        }

        // 5. For `saga: true`, pre-check statically-resolvable `ApprovalGate` requirements across
        // ALL `Mutate` leaves before Wave 0 executes any forward mutation (`FLOW-011`, `RUN-071`),
        // while collecting any approval-gated bound-variable mutation steps so a single
        // `PendingApproval` discloses the full pipeline scope (`FLOW-008`, `SEC-085`).
        if ctx.pipeline.saga {
            struct PendingStaticPrecheck<'a> {
                step_id: String,
                proof_key: String,
                target_branch: &'a str,
                qualified_op: String,
                side_effect: SideEffectLevel,
                args_json: serde_json::Value,
                leaf_idem_key: String,
                four_eyes: bool,
            }

            let mut first_pending_static: Option<PendingStaticPrecheck<'_>> = None;
            let mut disclosed_bound_steps: Vec<PendingBoundStep> = Vec::new();
            let mut first_bound_proof_key: Option<String> = None;
            let mut wave0_has_side_effect_mutation = false;

            for (wave_idx, wave) in ctx.pipeline.waves.iter().enumerate() {
                for step in &wave.steps {
                    if ctx.prior_completed_steps.contains_key(&step.step_id) {
                        continue;
                    }
                    let step_vars = resolve_step_base_variables(step, &ctx.variables)?;
                    let authz_ctx = step_risks
                        .get(&step.step_id)
                        .cloned()
                        .unwrap_or_else(|| AuthzContext::minimal(ctx.snapshot.tenant_id.clone()));
                    let step_idem = bound_idempotency_key(pipeline_idem_key, &step.step_id);
                    let bound_vars = collect_step_bound_var_names(&step.node);
                    let mut mutate_leaves_with_idem = Vec::new();
                    collect_active_mutate_leaves_with_idem(
                        &step.node,
                        step_idem,
                        &step_vars,
                        &bound_vars,
                        &mut mutate_leaves_with_idem,
                    );
                    for (m_node, leaf_idem_key) in mutate_leaves_with_idem {
                        if m_node.dry_run {
                            continue;
                        }
                        let Some(field_def) =
                            lookup_root_mutation_field(&ctx.snapshot.schema, &m_node.operation)
                        else {
                            continue;
                        };
                        let branch_desc = ctx.snapshot.branches.get(&m_node.branch_uid);
                        let op_desc = branch_desc.and_then(|b| {
                            b.operations.iter().find(|op| {
                                op.kind == OpKind::Mutation && op.id.name() == m_node.operation
                            })
                        });
                        let qualified_op = op_desc
                            .map(|o| o.id.as_str().to_owned())
                            .unwrap_or_else(|| format!("{}.{}", m_node.branch, m_node.operation));
                        let side_effect =
                            op_desc.map_or(SideEffectLevel::Unknown, |o| o.side_effect.level);
                        if wave_idx == 0 && side_effect != SideEffectLevel::None {
                            wave0_has_side_effect_mutation = true;
                        }
                        let step_has_bound_gated_taint = !matches!(
                            side_effect,
                            SideEffectLevel::Irreversible | SideEffectLevel::Unknown
                        ) && (authz_ctx.risk_score >= 100
                            || authz_ctx.tainted_dataflow)
                            && step_risk_is_purely_bound_conditional(
                                &ctx.snapshot,
                                step,
                                step_map,
                                &ctx.variables,
                                &ctx.prior_completed_steps,
                                &ctx.prior_step_runtime_records,
                                &ctx.principal,
                                self.deps.session_risk.as_deref(),
                                effective_context_id,
                            );
                        let requires_approval = (matches!(
                            side_effect,
                            SideEffectLevel::Irreversible | SideEffectLevel::Unknown
                        ) || authz_ctx.risk_score >= 100
                            || authz_ctx.tainted_dataflow)
                            && !step_has_bound_gated_taint;
                        if !requires_approval {
                            continue;
                        }

                        let mut op_res = ResourceAttributes::operation(
                            &qualified_op,
                            ctx.snapshot.tenant_id.clone(),
                            m_node.branch.as_str(),
                            branch_desc.map_or(step.trust_tier, |b| b.trust),
                            side_effect,
                        );
                        if let Some(bd) = branch_desc {
                            op_res.status = bd.status;
                        }
                        if let Some(od) = op_desc {
                            op_res.group = od.group.to_string();
                        }
                        op_res.classification =
                            field_and_return_type_classification(&ctx.snapshot.schema, field_def);
                        op_res.space =
                            extract_vector_space_from_args(&m_node.arguments, &step_vars);

                        let auto_approved =
                            self.deps.auto_approve_policies.as_ref().is_some_and(|pol| {
                                let eval = if ctx.delegators.is_empty()
                                    && !ctx.principal.delegation.is_empty()
                                {
                                    pol.evaluate_principal(
                                        &ctx.principal,
                                        AuthzAction::Mutate,
                                        &op_res,
                                        &authz_ctx,
                                    )
                                } else {
                                    pol.evaluate_with_delegators(
                                        &ctx.principal,
                                        &ctx.delegators,
                                        AuthzAction::Mutate,
                                        &op_res,
                                        &authz_ctx,
                                    )
                                };
                                eval.decision == DecisionKind::Allow
                            });
                        if auto_approved {
                            continue;
                        }

                        let four_eyes = ctx.four_eyes
                            || authz_ctx.tainted_dataflow
                            || authz_ctx.risk_score >= 100
                            || matches!(
                                side_effect,
                                SideEffectLevel::Irreversible | SideEffectLevel::Unknown
                            );

                        let leaf_proof_key = format!("{}:{}", step.step_id, m_node.response_key);
                        let single_mutate_leaf = count_mutate_leaves(&step.node) == 1;
                        let approval_proof = ctx
                            .approval_proofs
                            .get(&leaf_proof_key)
                            .or_else(|| {
                                single_mutate_leaf
                                    .then(|| {
                                        ctx.approval_proofs
                                            .get(&qualified_op)
                                            .or_else(|| ctx.approval_proofs.get(&step.step_id))
                                    })
                                    .flatten()
                            })
                            .cloned();

                        if mutate_node_uses_bound_vars(m_node, &bound_vars) {
                            if let Some(grant) = ctx.bound_step_grants.get(&(
                                step.step_id.clone(),
                                qualified_op.clone(),
                                leaf_idem_key.clone(),
                            )) {
                                let grant_four_eyes = four_eyes || grant.four_eyes;
                                let grant_self_or_delegator = grant.decided_by == ctx.principal.id
                                    || grant.decided_by == grant.requester_id
                                    || grant
                                        .requester_delegation
                                        .iter()
                                        .any(|d| d == &grant.decided_by)
                                    || ctx.delegators.iter().any(|d| d.id == grant.decided_by)
                                    || ctx
                                        .principal
                                        .delegation
                                        .iter()
                                        .any(|d| d.id == grant.decided_by);
                                if grant_four_eyes && grant_self_or_delegator {
                                    return Err(GraphqlError::new(
                                        ErrorCode::Forbidden,
                                        "four-eyes policy prohibits self-approval",
                                    ));
                                }
                                continue;
                            }
                            if let Some(ref proof) = approval_proof {
                                let proof_self_or_delegator = proof.decided_by == ctx.principal.id
                                    || ctx.delegators.iter().any(|d| d.id == proof.decided_by)
                                    || ctx
                                        .principal
                                        .delegation
                                        .iter()
                                        .any(|d| d.id == proof.decided_by);
                                if four_eyes && proof_self_or_delegator {
                                    return Err(GraphqlError::new(
                                        ErrorCode::Forbidden,
                                        "four-eyes policy prohibits self-approval",
                                    ));
                                }
                                continue;
                            }
                            if first_bound_proof_key.is_none() {
                                first_bound_proof_key = Some(leaf_proof_key);
                            }
                            disclosed_bound_steps.push(PendingBoundStep {
                                step_id: step.step_id.clone(),
                                target_branch: m_node.branch.as_str().to_owned(),
                                operation: qualified_op,
                                idempotency_key: leaf_idem_key,
                                side_effect,
                                four_eyes,
                                redacted_template: render_redacted_arg_template(
                                    m_node,
                                    &step_vars,
                                    &bound_vars,
                                ),
                            });
                            continue;
                        }

                        let effective_mutate =
                            effective_mutate_with_unpacked_vars(m_node, &step_vars);
                        let Ok(bound_args) = bind_mutate_arguments(
                            effective_mutate.as_ref(),
                            field_def,
                            &ctx.snapshot.schema,
                            &step_vars,
                        )
                        .and_then(|args| {
                            validate_bound_args_against_schema(
                                &args,
                                field_def,
                                &ctx.snapshot.schema,
                            )?;
                            Ok(args)
                        }) else {
                            continue;
                        };

                        let args_json = serde_json::Value::Object(bound_args);

                        if let Some(ref proof) = approval_proof {
                            let proof_self_or_delegator = proof.decided_by == ctx.principal.id
                                || ctx.delegators.iter().any(|d| d.id == proof.decided_by)
                                || ctx
                                    .principal
                                    .delegation
                                    .iter()
                                    .any(|d| d.id == proof.decided_by);
                            if four_eyes && proof_self_or_delegator {
                                return Err(GraphqlError::new(
                                    ErrorCode::Forbidden,
                                    "four-eyes policy prohibits self-approval",
                                ));
                            }
                            let vk = self
                                .deps
                                .approval_gate
                                .as_ref()
                                .and_then(|g| g.verifying_key().ok())
                                .ok_or_else(|| {
                                    GraphqlError::new(
                                        ErrorCode::Internal,
                                        "gateway approval verifying key is not configured",
                                    )
                                })?;
                            let args_hash = canonical_args_hash(&qualified_op, &args_json);
                            verify_approval_proof(
                                &vk,
                                proof,
                                &qualified_op,
                                args_hash,
                                &leaf_idem_key,
                                None,
                            )
                            .map_err(GraphqlError::from)?;
                            continue;
                        }

                        if first_pending_static.is_none() {
                            first_pending_static = Some(PendingStaticPrecheck {
                                step_id: step.step_id.clone(),
                                proof_key: leaf_proof_key,
                                target_branch: m_node.branch.as_str(),
                                qualified_op,
                                side_effect,
                                args_json,
                                leaf_idem_key,
                                four_eyes,
                            });
                        }
                    }
                }
            }

            if let Some(cand) = first_pending_static {
                let Some(ref gate) = self.deps.approval_gate else {
                    return Err(GraphqlError::new(
                        ErrorCode::ApprovalRequired,
                        "mutation requires human approval",
                    ));
                };
                let mut requester_delegation: Vec<String> = ctx
                    .principal
                    .delegation
                    .iter()
                    .map(|d| d.id.clone())
                    .collect();
                for d in &ctx.delegators {
                    if !requester_delegation.contains(&d.id) {
                        requester_delegation.push(d.id.clone());
                    }
                }
                let pending = gate
                    .request_approval_with_bound_steps_and_delegation(
                        &ctx.snapshot.tenant_id.scope(),
                        &ctx.principal.id,
                        &requester_delegation,
                        cand.target_branch,
                        &cand.qualified_op,
                        cand.side_effect,
                        &cand.args_json,
                        &cand.leaf_idem_key,
                        cand.four_eyes,
                        disclosed_bound_steps,
                    )
                    .map_err(GraphqlError::from)?;
                return Ok(PrecheckOutcome::ApprovalRequired {
                    step_id: cand.step_id,
                    proof_key: Some(cand.proof_key),
                    pending: Box::new(pending),
                    taint_summary: summary,
                });
            }

            // If Wave 0 already mutates state and Wave 1+ has approval-gated bound-variable
            // mutations (`first_pending_static == None`), suspend at Step 0 before Wave 0 runs so
            // Wave 0 does not mutate and then immediately roll back. (When Wave 0 is read-only,
            // Wave 0 runs first so the bound mutation resolves its concrete runtime arguments.)
            if wave0_has_side_effect_mutation && !disclosed_bound_steps.is_empty() {
                let Some(ref gate) = self.deps.approval_gate else {
                    return Err(GraphqlError::new(
                        ErrorCode::ApprovalRequired,
                        "mutation requires human approval",
                    ));
                };
                let mut requester_delegation: Vec<String> = ctx
                    .principal
                    .delegation
                    .iter()
                    .map(|d| d.id.clone())
                    .collect();
                for d in &ctx.delegators {
                    if !requester_delegation.contains(&d.id) {
                        requester_delegation.push(d.id.clone());
                    }
                }
                let first_bound = disclosed_bound_steps[0].clone();
                let pending = gate
                    .request_approval_with_bound_steps_and_delegation(
                        &ctx.snapshot.tenant_id.scope(),
                        &ctx.principal.id,
                        &requester_delegation,
                        &first_bound.target_branch,
                        &first_bound.operation,
                        first_bound.side_effect,
                        &serde_json::json!({ "template": first_bound.redacted_template }),
                        &first_bound.idempotency_key,
                        first_bound.four_eyes,
                        disclosed_bound_steps,
                    )
                    .map_err(GraphqlError::from)?;
                return Ok(PrecheckOutcome::ApprovalRequired {
                    step_id: first_bound.step_id,
                    proof_key: first_bound_proof_key,
                    pending: Box::new(pending),
                    taint_summary: summary,
                });
            }
        }

        Ok(PrecheckOutcome::Ready {
            step_risks,
            taint_summary: summary,
            polymorphic_denies,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_step_runtime_authz_ctx(
        &self,
        ctx: &PipelineExecContext,
        step: &PipelineStepPlan,
        step_map: &BTreeMap<String, &PipelineStepPlan>,
        effective_context_id: &str,
        settled_step_ids: &BTreeSet<String>,
        step_outcomes: &BTreeMap<String, PipelineStepOutcome>,
        step_runtime_records: &BTreeMap<String, super::PipelineStepRuntimeRecord>,
        executed_taint: TaintSummary,
    ) -> AuthzContext {
        let risk_input = build_active_step_risk_input_with_runtime(
            &ctx.snapshot,
            step,
            step_map,
            &ctx.variables,
            None,
            Some(step_outcomes),
            Some(step_runtime_records),
        );
        let (mut authz_ctx, assessment) = if let Some(ref tracker) = self.deps.session_risk {
            tracker.evaluate_pipeline_step(&ctx.principal, effective_context_id, &risk_input, false)
        } else {
            let has_t2 = risk_input.step_trust == TrustTier::T2
                || risk_input
                    .ancestor_metadata
                    .iter()
                    .any(|(t, _)| *t == TrustTier::T2);
            let bound_t1 = !matches!(risk_input.side_effect, SideEffectLevel::None)
                && risk_input.has_dataflow_binding
                && risk_input
                    .ancestor_metadata
                    .iter()
                    .any(|(t, _)| *t == TrustTier::T1);
            let sensitive = ActionRiskContribution::is_sensitive_classification(
                &risk_input.step_classification,
            ) || risk_input
                .ancestor_metadata
                .iter()
                .any(|(_, c)| ActionRiskContribution::is_sensitive_classification(c));
            let contrib = ActionRiskContribution {
                ingests_untrusted: has_t2 || bound_t1,
                accesses_sensitive: sensitive,
                side_effect: risk_input.side_effect,
            };
            let flags = contrib.into_flags();
            let tainted = flags.a_ingested_untrusted && flags.c_external_side_effect;
            let c = AuthzContext {
                tenant: ctx.snapshot.tenant_id.clone(),
                time: self.deps.clock.unix_millis(),
                hop: 0,
                risk_score: flags.risk_score(),
                approved: false,
                approver_is_different: false,
                tainted_dataflow: tainted,
                is_compensation: false,
                scopes: ctx.principal.scopes.clone(),
            };
            let a = gap_sec::session_risk::SessionRiskAssessment {
                prior_flags: Default::default(),
                effective_flags: flags,
                risk_score: flags.risk_score(),
                requires_human_approval: flags.all_three() || tainted,
                tainted_dataflow: tainted,
            };
            (c, a)
        };
        authz_ctx.hop = 0;

        let mut remaining_has_t2 = executed_taint.untrusted_input;
        let mut remaining_has_sensitive = executed_taint.sensitive_access;
        for wave in &ctx.pipeline.waves {
            for other in &wave.steps {
                if other.step_id == step.step_id || settled_step_ids.contains(&other.step_id) {
                    continue;
                }
                let s_vars = resolve_step_base_variables(other, &ctx.variables).unwrap_or_default();
                let s_bound = collect_step_bound_var_names(&other.node);
                let active_trust = node_active_trust_tier(
                    &ctx.snapshot,
                    &other.node,
                    &s_vars,
                    &s_bound,
                    other.trust_tier,
                );
                if active_trust == TrustTier::T2
                    || node_has_active_t2_branch(&ctx.snapshot, &other.node, &s_vars, &s_bound)
                {
                    remaining_has_t2 = true;
                }
                if node_has_active_sensitive_field(&ctx.snapshot, &other.node, &s_vars, &s_bound)
                    || (has_any_active_leaf(&other.node, &s_vars, &s_bound)
                        && !node_has_any_schema_root_field(
                            &ctx.snapshot,
                            &other.node,
                            &s_vars,
                            &s_bound,
                        )
                        && ActionRiskContribution::is_sensitive_classification(
                            &other.classification,
                        ))
                {
                    remaining_has_sensitive = true;
                }
            }
        }
        let effective_a = assessment.effective_flags.a_ingested_untrusted || remaining_has_t2;
        let effective_b =
            assessment.effective_flags.b_accessed_sensitive || remaining_has_sensitive;
        let effective_c = assessment.effective_flags.c_external_side_effect;
        if !matches!(risk_input.side_effect, SideEffectLevel::None)
            && effective_a
            && effective_b
            && effective_c
        {
            authz_ctx.risk_score = authz_ctx
                .risk_score
                .max(gap_sec::session_risk::RULE_OF_TWO_HIGH_RISK_SCORE);
        }
        authz_ctx
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_step_node(
        &self,
        policy: &gap_sec::authz::CompiledPolicySet,
        ctx: &PipelineExecContext,
        node: &PlanNode,
        step_vars: &serde_json::Map<String, serde_json::Value>,
        bound_vars: &BTreeSet<&str>,
        authz_ctx: &AuthzContext,
        poly_rules: &mut PolymorphicDenyRules,
    ) -> Result<(), GraphqlError> {
        match node {
            PlanNode::Fetch(fetch) => {
                if !eval_directives_included_with_bound_vars(
                    &fetch.directives,
                    step_vars,
                    bound_vars,
                )? {
                    return Ok(());
                }
                let (op_res, return_ty) = build_leaf_resource(LeafResourceInput {
                    snapshot: &ctx.snapshot,
                    branch_uid: fetch.branch_uid,
                    branch_slug: fetch.branch.as_str(),
                    op_name: &fetch.operation,
                    kind: OpKind::Query,
                    arguments: &fetch.arguments,
                    step_vars,
                });
                self.eval_cedar_hard_check(
                    policy,
                    ctx,
                    AuthzAction::Execute,
                    &op_res,
                    authz_ctx,
                    false,
                )?;
                if let Some(space) = op_res.space.as_deref() {
                    let mut space_res = ResourceAttributes::embedding_space(
                        space,
                        ctx.snapshot.tenant_id.clone(),
                        op_res.branch.clone(),
                        op_res.trust,
                        SideEffectLevel::None,
                    );
                    space_res.status = op_res.status;
                    space_res.group = op_res.group.clone();
                    space_res.classification = op_res.classification.clone();
                    self.eval_cedar_hard_check(
                        policy,
                        ctx,
                        AuthzAction::Execute,
                        &space_res,
                        authz_ctx,
                        false,
                    )?;
                }
                if let Some(root_ty_name) = return_ty {
                    self.authorize_selection_fields(
                        policy,
                        ctx,
                        AuthzAction::Execute,
                        false,
                        false,
                        &root_ty_name,
                        &fetch.selection,
                        step_vars,
                        bound_vars,
                        &op_res,
                        authz_ctx,
                        poly_rules,
                    )?;
                }
                Ok(())
            }
            PlanNode::Mutate(m) => {
                if !ctx.pipeline.is_mutation {
                    return Err(GraphqlError::new(
                        ErrorCode::OperationNotAllowed,
                        "mutations are forbidden in read-only Query.gap.pipeline",
                    ));
                }
                if !eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)?
                {
                    return Ok(());
                }
                let (op_res, return_ty) = build_leaf_resource(LeafResourceInput {
                    snapshot: &ctx.snapshot,
                    branch_uid: m.branch_uid,
                    branch_slug: m.branch.as_str(),
                    op_name: &m.operation,
                    kind: OpKind::Mutation,
                    arguments: &m.arguments,
                    step_vars,
                });
                self.eval_cedar_hard_check(
                    policy,
                    ctx,
                    AuthzAction::Mutate,
                    &op_res,
                    authz_ctx,
                    true,
                )?;
                if let Some(space) = op_res.space.as_deref() {
                    let mut space_res = ResourceAttributes::embedding_space(
                        space,
                        ctx.snapshot.tenant_id.clone(),
                        op_res.branch.clone(),
                        op_res.trust,
                        op_res.side_effect,
                    );
                    space_res.status = op_res.status;
                    space_res.group = op_res.group.clone();
                    space_res.classification = op_res.classification.clone();
                    self.eval_cedar_hard_check(
                        policy,
                        ctx,
                        AuthzAction::Mutate,
                        &space_res,
                        authz_ctx,
                        true,
                    )?;
                }
                if let Some(root_ty_name) = return_ty {
                    self.authorize_selection_fields(
                        policy,
                        ctx,
                        AuthzAction::Mutate,
                        true,
                        false,
                        &root_ty_name,
                        &m.selection,
                        step_vars,
                        bound_vars,
                        &op_res,
                        authz_ctx,
                        poly_rules,
                    )?;
                    let mut exec_base_res = op_res.clone();
                    exec_base_res.side_effect = SideEffectLevel::None;
                    let mut exec_authz_ctx = authz_ctx.clone();
                    exec_authz_ctx.risk_score = 0;
                    self.authorize_selection_fields(
                        policy,
                        ctx,
                        AuthzAction::Execute,
                        false,
                        true,
                        &root_ty_name,
                        &m.selection,
                        step_vars,
                        bound_vars,
                        &exec_base_res,
                        &exec_authz_ctx,
                        poly_rules,
                    )?;
                }
                Ok(())
            }
            PlanNode::Traverse(t) => {
                if !eval_directives_included_with_bound_vars(&t.directives, step_vars, bound_vars)?
                {
                    return Ok(());
                }
                let res = ResourceAttributes::operation(
                    "gap.traverse",
                    ctx.snapshot.tenant_id.clone(),
                    "gap",
                    TrustTier::T0,
                    SideEffectLevel::None,
                );
                self.eval_cedar_hard_check(
                    policy,
                    ctx,
                    AuthzAction::Traverse,
                    &res,
                    authz_ctx,
                    false,
                )
            }
            PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
                for child in nodes {
                    self.authorize_step_node(
                        policy, ctx, child, step_vars, bound_vars, authz_ctx, poly_rules,
                    )?;
                }
                Ok(())
            }
            PlanNode::DataflowBind(b) => self.authorize_step_node(
                policy, ctx, &b.child, step_vars, bound_vars, authz_ctx, poly_rules,
            ),
            PlanNode::BatchBind(b) => self.authorize_step_node(
                policy, ctx, &b.child, step_vars, bound_vars, authz_ctx, poly_rules,
            ),
            PlanNode::Flatten { child, .. } => self.authorize_step_node(
                policy, ctx, child, step_vars, bound_vars, authz_ctx, poly_rules,
            ),
            PlanNode::Gate(g) => self.authorize_step_node(
                policy, ctx, &g.child, step_vars, bound_vars, authz_ctx, poly_rules,
            ),
            PlanNode::Join(_) | PlanNode::DataflowPipeline(_) => Err(GraphqlError::new(
                ErrorCode::UnsupportedFeature,
                "unsupported nested plan node inside pipeline step",
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_single_cedar_decision(
        &self,
        policy: &gap_sec::authz::CompiledPolicySet,
        ctx: &PipelineExecContext,
        action: AuthzAction,
        resource: &ResourceAttributes,
        authz_ctx: &AuthzContext,
        allow_approval_defer: bool,
        explicit_forbid_only: bool,
    ) -> (bool, Vec<String>, Result<(), GraphqlError>) {
        let eval = if ctx.delegators.is_empty() && !ctx.principal.delegation.is_empty() {
            policy.evaluate_principal(&ctx.principal, action, resource, authz_ctx)
        } else {
            policy.evaluate_with_delegators(
                &ctx.principal,
                &ctx.delegators,
                action,
                resource,
                authz_ctx,
            )
        };

        if let Some(ref logger) = self.deps.decision_logger
            && should_log_decision(eval.decision, action, &ctx.request_id, &resource.id)
        {
            logger.record(DecisionLogEntry {
                request_id: ctx.request_id.clone(),
                principal_chain: eval.evaluated_actors.clone(),
                action,
                resource_id: resource.id.clone(),
                decision: eval.decision,
                policy_version_hex: eval.policy_version_hex.clone(),
                determining_policy_ids: eval.determining_policies.clone(),
            });
        }

        if eval.decision == DecisionKind::Allow {
            return (true, eval.determining_policies, Ok(()));
        }
        if explicit_forbid_only && eval.determining_policies.is_empty() {
            return (false, eval.determining_policies, Ok(()));
        }

        if allow_approval_defer
            && !eval.determining_policies.is_empty()
            && eval.determining_policies.iter().all(|id| {
                id == "forbid-mutate-irreversible-or-unknown-unapproved"
                    || id == "forbid-mutate-rule-of-two-high-risk"
                    || id == "forbid-mutate-tainted-dataflow"
            })
        {
            let mut pre_approval_ctx = authz_ctx.clone();
            pre_approval_ctx.approved = true;
            pre_approval_ctx.approver_is_different = true;
            let after_approval =
                if ctx.delegators.is_empty() && !ctx.principal.delegation.is_empty() {
                    policy.evaluate_principal(&ctx.principal, action, resource, &pre_approval_ctx)
                } else {
                    policy.evaluate_with_delegators(
                        &ctx.principal,
                        &ctx.delegators,
                        action,
                        resource,
                        &pre_approval_ctx,
                    )
                };
            if after_approval.decision == DecisionKind::Allow {
                return (true, eval.determining_policies, Ok(()));
            }
        }

        (
            false,
            eval.determining_policies,
            Err(GraphqlError::new(
                ErrorCode::Forbidden,
                GENERIC_FORBIDDEN_MESSAGE,
            )),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_cedar_decision(
        &self,
        policy: &gap_sec::authz::CompiledPolicySet,
        ctx: &PipelineExecContext,
        action: AuthzAction,
        resource: &ResourceAttributes,
        authz_ctx: &AuthzContext,
        allow_approval_defer: bool,
        explicit_forbid_only: bool,
    ) -> Result<(), GraphqlError> {
        if !matches!(
            resource.kind,
            ResourceKind::Operation | ResourceKind::Element
        ) {
            return self
                .eval_single_cedar_decision(
                    policy,
                    ctx,
                    action,
                    resource,
                    authz_ctx,
                    allow_approval_defer,
                    explicit_forbid_only,
                )
                .2;
        }
        let mut op_res = resource.clone();
        op_res.kind = ResourceKind::Operation;
        let (op_ok, op_det, op_res_err) = self.eval_single_cedar_decision(
            policy,
            ctx,
            action,
            &op_res,
            authz_ctx,
            allow_approval_defer,
            explicit_forbid_only,
        );

        let mut el_res = resource.clone();
        el_res.kind = ResourceKind::Element;
        let (el_ok, el_det, el_res_err) = self.eval_single_cedar_decision(
            policy,
            ctx,
            action,
            &el_res,
            authz_ctx,
            allow_approval_defer,
            explicit_forbid_only,
        );

        if op_res_err.is_err() && !op_det.is_empty() {
            return op_res_err;
        }
        if el_res_err.is_err() && !el_det.is_empty() {
            return el_res_err;
        }
        if op_ok || el_ok {
            return Ok(());
        }
        if explicit_forbid_only {
            return Ok(());
        }
        op_res_err
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_match_resources(
        &self,
        policy: &gap_sec::authz::CompiledPolicySet,
        ctx: &PipelineExecContext,
        action: AuthzAction,
        allow_approval_defer: bool,
        explicit_forbid_only: bool,
        owner_type_name: &str,
        field_name: &str,
        field_res: &ResourceAttributes,
        authz_ctx: &AuthzContext,
    ) -> Result<(), GraphqlError> {
        let mut type_res = field_res.clone();
        type_res.id = format!("{owner_type_name}.{field_name}");
        self.eval_cedar_decision(
            policy,
            ctx,
            action,
            &type_res,
            authz_ctx,
            allow_approval_defer,
            explicit_forbid_only,
        )?;
        let coord = gap_core::snapshot::FieldCoordinate::new(owner_type_name, field_name);
        if let Some(uid) = ctx.snapshot.ownership.owner(&coord)
            && let Some(bd) = ctx.snapshot.branches.get(&uid)
            && bd.id.as_str() != owner_type_name
        {
            let mut branch_res = field_res.clone();
            branch_res.id = format!("{}.{field_name}", bd.id.as_str());
            branch_res.branch = bd.id.as_str().to_owned();
            branch_res.trust = bd.trust;
            branch_res.status = bd.status;
            self.eval_cedar_decision(
                policy,
                ctx,
                action,
                &branch_res,
                authz_ctx,
                allow_approval_defer,
                explicit_forbid_only,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn authorize_selection_fields(
        &self,
        policy: &gap_sec::authz::CompiledPolicySet,
        ctx: &PipelineExecContext,
        action: AuthzAction,
        allow_approval_defer: bool,
        explicit_forbid_only: bool,
        parent_type: &str,
        selections: &[SelectionField],
        step_vars: &serde_json::Map<String, serde_json::Value>,
        bound_vars: &BTreeSet<&str>,
        base_res: &ResourceAttributes,
        authz_ctx: &AuthzContext,
        poly_rules: &mut PolymorphicDenyRules,
    ) -> Result<(), GraphqlError> {
        let mut active_selections: Vec<&SelectionField> = Vec::with_capacity(selections.len());
        for sel in selections {
            if eval_directives_included_with_bound_vars(&sel.directives, step_vars, bound_vars)? {
                active_selections.push(sel);
            }
        }

        let parent_is_polymorphic = matches!(
            ctx.snapshot.schema.types.get(parent_type),
            Some(ExtendedType::Interface(_) | ExtendedType::Union(_))
        );
        let mut allowed_sibling_tcs: BTreeSet<&str> = BTreeSet::new();
        if parent_is_polymorphic {
            let mut distinct_tcs: BTreeSet<&str> = BTreeSet::new();
            for s in &active_selections {
                if let Some(ref tc) = s.type_condition {
                    distinct_tcs.insert(tc.as_str());
                }
            }
            for tc in distinct_tcs {
                let tc_sels: Vec<&SelectionField> = active_selections
                    .iter()
                    .copied()
                    .filter(|s| s.type_condition.as_deref() == Some(tc))
                    .collect();
                let mut scratch = PolymorphicDenyRules::default();
                let tc_base_ok = tc_sels.iter().all(|s| {
                    if s.name == "__typename" {
                        return true;
                    }
                    let ms = lookup_type_field_matches(&ctx.snapshot.schema, tc, &s.name);
                    if ms.is_empty() {
                        return false;
                    }
                    ms.iter().all(|m| {
                        let mut fres = base_res.clone();
                        fres.kind = ResourceKind::Element;
                        fres.space = None;
                        let target_class =
                            field_and_return_type_classification(&ctx.snapshot.schema, m.field_def);
                        let match_class =
                            combine_classification(&m.owner_type_class, &target_class);
                        fres.classification =
                            combine_classification(&base_res.classification, &match_class);
                        self.eval_match_resources(
                            policy,
                            ctx,
                            action,
                            allow_approval_defer,
                            explicit_forbid_only,
                            m.owner_type_name,
                            &s.name,
                            &fres,
                            authz_ctx,
                        )
                        .is_ok()
                            && (s.children.is_empty()
                                || self
                                    .authorize_selection_fields(
                                        policy,
                                        ctx,
                                        action,
                                        allow_approval_defer,
                                        explicit_forbid_only,
                                        m.field_def.ty.inner_named_type().as_str(),
                                        &s.children,
                                        step_vars,
                                        bound_vars,
                                        &fres,
                                        authz_ctx,
                                        &mut scratch,
                                    )
                                    .is_ok())
                    })
                });
                if tc_base_ok {
                    allowed_sibling_tcs.insert(tc);
                }
            }
        }

        for sel in active_selections {
            if sel.name == "__typename" {
                continue;
            }
            let lookup_parent = sel.type_condition.as_deref().unwrap_or(parent_type);
            if ctx
                .snapshot
                .joins
                .lookup(lookup_parent, &sel.name)
                .is_some()
                || ctx.snapshot.joins.lookup(parent_type, &sel.name).is_some()
            {
                return Err(GraphqlError::new(
                    ErrorCode::UnsupportedFeature,
                    format!(
                        "field `{lookup_parent}.{}` uses cross-branch @join which is unsupported inside pipeline steps",
                        sel.name
                    ),
                ));
            }
            let matches = lookup_type_field_matches(&ctx.snapshot.schema, lookup_parent, &sel.name);
            if matches.is_empty() {
                let mut field_res = base_res.clone();
                field_res.kind = ResourceKind::Element;
                field_res.id = format!("{lookup_parent}.{}", sel.name);
                field_res.space = None;
                field_res.classification =
                    combine_classification(&base_res.classification, "normal");
                self.eval_cedar_decision(
                    policy,
                    ctx,
                    action,
                    &field_res,
                    authz_ctx,
                    allow_approval_defer,
                    explicit_forbid_only,
                )?;
                continue;
            }

            let can_defer_polymorphic = action == AuthzAction::Execute && !allow_approval_defer;
            if parent_is_polymorphic && sel.type_condition.is_none() {
                // Direct field selection on an `Interface`: abstract interface field must pass,
                // and if at least one concrete implementor is allowed while denied concrete
                // implementor fields are nullable, defer denied concrete implementors to runtime
                // `__typename` matching (with fail-closed nulling when `__typename` is omitted).
                let mut any_concrete_allowed = false;
                let mut denied_concrete: Vec<(String, bool, String, &FieldDefinition)> = Vec::new();
                for m in &matches {
                    let mut field_res = base_res.clone();
                    field_res.kind = ResourceKind::Element;
                    field_res.space = None;
                    let target_class =
                        field_and_return_type_classification(&ctx.snapshot.schema, m.field_def);
                    let match_class = combine_classification(&m.owner_type_class, &target_class);
                    field_res.classification =
                        combine_classification(&base_res.classification, &match_class);
                    let eval_res = self.eval_match_resources(
                        policy,
                        ctx,
                        action,
                        allow_approval_defer,
                        explicit_forbid_only,
                        m.owner_type_name,
                        &sel.name,
                        &field_res,
                        authz_ctx,
                    );
                    if m.is_abstract {
                        eval_res?;
                    } else if eval_res.is_ok() {
                        any_concrete_allowed = true;
                        if !sel.children.is_empty() {
                            let child_ty = m.field_def.ty.inner_named_type().as_str();
                            self.authorize_selection_fields(
                                policy,
                                ctx,
                                action,
                                allow_approval_defer,
                                explicit_forbid_only,
                                child_ty,
                                &sel.children,
                                step_vars,
                                bound_vars,
                                &field_res,
                                authz_ctx,
                                poly_rules,
                            )?;
                        }
                    } else {
                        denied_concrete.push((
                            m.owner_type_name.to_owned(),
                            !m.field_def.ty.is_non_null(),
                            field_res.classification.clone(),
                            m.field_def,
                        ));
                    }
                }
                if !denied_concrete.is_empty() {
                    let all_nullable = denied_concrete.iter().all(|(_, nullable, _, _)| *nullable);
                    if can_defer_polymorphic && any_concrete_allowed && all_nullable {
                        for (concrete_ty, _, _, _) in denied_concrete {
                            poly_rules
                                .denied_fields
                                .insert((concrete_ty, sel.name.clone()));
                            poly_rules
                                .parent_fail_closed
                                .insert((parent_type.to_owned(), sel.name.clone()));
                        }
                        continue;
                    }
                    return Err(GraphqlError::new(
                        ErrorCode::Forbidden,
                        GENERIC_FORBIDDEN_MESSAGE,
                    ));
                }
                continue;
            }

            let has_other_allowed_sibling_tc = sel.type_condition.as_deref().is_some_and(|tc| {
                allowed_sibling_tcs
                    .iter()
                    .any(|&allowed_tc| allowed_tc != tc)
            });

            for m in matches {
                let mut field_res = base_res.clone();
                field_res.kind = ResourceKind::Element;
                field_res.space = None;
                let target_class =
                    field_and_return_type_classification(&ctx.snapshot.schema, m.field_def);
                let match_class = combine_classification(&m.owner_type_class, &target_class);
                field_res.classification =
                    combine_classification(&base_res.classification, &match_class);
                let eval_res = self.eval_match_resources(
                    policy,
                    ctx,
                    action,
                    allow_approval_defer,
                    explicit_forbid_only,
                    m.owner_type_name,
                    &sel.name,
                    &field_res,
                    authz_ctx,
                );
                if let Err(err) = eval_res {
                    if can_defer_polymorphic
                        && has_other_allowed_sibling_tc
                        && !m.field_def.ty.is_non_null()
                    {
                        poly_rules
                            .denied_fields
                            .insert((m.owner_type_name.to_owned(), sel.name.clone()));
                        poly_rules
                            .parent_fail_closed
                            .insert((parent_type.to_owned(), sel.name.clone()));
                        continue;
                    }
                    return Err(err);
                }
                if !sel.children.is_empty() {
                    let child_ty = m.field_def.ty.inner_named_type().as_str();
                    self.authorize_selection_fields(
                        policy,
                        ctx,
                        action,
                        allow_approval_defer,
                        explicit_forbid_only,
                        child_ty,
                        &sel.children,
                        step_vars,
                        bound_vars,
                        &field_res,
                        authz_ctx,
                        poly_rules,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn eval_cedar_hard_check(
        &self,
        policy: &gap_sec::authz::CompiledPolicySet,
        ctx: &PipelineExecContext,
        action: AuthzAction,
        resource: &ResourceAttributes,
        authz_ctx: &AuthzContext,
        allow_approval_defer: bool,
    ) -> Result<(), GraphqlError> {
        self.eval_cedar_decision(
            policy,
            ctx,
            action,
            resource,
            authz_ctx,
            allow_approval_defer,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_step(
        &self,
        ctx: &PipelineExecContext,
        step: &PipelineStepPlan,
        bound: BoundStepInput,
        authz_ctx: &AuthzContext,
        poly_rules: &PolymorphicDenyRules,
        idem_key: &str,
        cancel: &CancellationToken,
        budget: &ResponseSizeBudget,
        approval_claim: &Arc<AtomicBool>,
        per_key_fallback_flag: Option<&AtomicBool>,
    ) -> StepRunOutcome {
        match bound {
            BoundStepInput::Skip => StepRunOutcome::Executed(Box::new(StepRunSuccess {
                data: None,
                errors: Vec::new(),
                actual_cost: 0,
                completed_mutations: Vec::new(),
                approval_required: None,
                approval_deferred: false,
                used_approval_proof: None,
                skipped: true,
                touched_ops: Vec::new(),
                completed_leaf_outcomes: BTreeMap::new(),
                active_step_vars: Vec::new(),
            })),
            BoundStepInput::Single(step_vars) => {
                let mut res = self
                    .execute_step_inner_node(
                        ctx,
                        step,
                        &step.node,
                        &step_vars,
                        authz_ctx,
                        poly_rules,
                        idem_key,
                        cancel,
                        budget,
                        approval_claim,
                        step.step_id.clone(),
                    )
                    .await;
                match &mut res {
                    StepRunOutcome::Executed(ok) => {
                        if ok.active_step_vars.is_empty() && !ok.touched_ops.is_empty() {
                            ok.active_step_vars = vec![step_vars];
                        }
                    }
                    StepRunOutcome::Failed {
                        executed_ops,
                        active_step_vars,
                        ..
                    }
                    | StepRunOutcome::Canceled {
                        executed_ops,
                        active_step_vars,
                        ..
                    } => {
                        if active_step_vars.is_empty() && !executed_ops.is_empty() {
                            *active_step_vars = vec![step_vars];
                        }
                    }
                }
                res
            }
            BoundStepInput::Batch {
                base_variables,
                item_vars,
            } => {
                let PlanNode::BatchBind(ref batch_bind) = step.node else {
                    return StepRunOutcome::failed_pre_call(
                        vec![GraphqlError::new(
                            ErrorCode::Internal,
                            "Batch bound input without BatchBind node",
                        )],
                        collect_step_static_touched_ops(step, ctx),
                    );
                };
                let inner_node = match batch_bind.child.as_ref() {
                    PlanNode::DataflowBind(d) => d.child.as_ref(),
                    other => other,
                };
                self.execute_batched_step(
                    ctx,
                    step,
                    batch_bind.max_batch_size,
                    batch_bind.per_key_fallback_used,
                    inner_node,
                    &base_variables,
                    &item_vars,
                    authz_ctx,
                    poly_rules,
                    cancel,
                    budget,
                    per_key_fallback_flag,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_step_inner_node<'a>(
        &'a self,
        ctx: &'a PipelineExecContext,
        step: &'a PipelineStepPlan,
        node: &'a PlanNode,
        step_vars: &'a serde_json::Map<String, serde_json::Value>,
        authz_ctx: &'a AuthzContext,
        poly_rules: &'a PolymorphicDenyRules,
        idem_key: &'a str,
        cancel: &'a CancellationToken,
        budget: &'a ResponseSizeBudget,
        approval_claim: &'a Arc<AtomicBool>,
        leaf_slot: String,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = StepRunOutcome> + Send + 'a>> {
        Box::pin(async move {
            if let Some(prior) = ctx.prior_completed_leaves.get(&leaf_slot) {
                return StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: prior.data.clone(),
                    errors: prior.errors.clone(),
                    actual_cost: prior.actual_cost,
                    completed_mutations: prior.completed_mutations.clone(),
                    approval_required: None,
                    approval_deferred: false,
                    used_approval_proof: prior.used_approval_proof.clone(),
                    skipped: false,
                    touched_ops: prior.touched_ops.clone(),
                    completed_leaf_outcomes: BTreeMap::new(),
                    active_step_vars: if prior.touched_ops.is_empty() {
                        Vec::new()
                    } else {
                        vec![step_vars.clone()]
                    },
                }));
            }
            match node {
                PlanNode::DataflowBind(d) => {
                    self.execute_step_inner_node(
                        ctx,
                        step,
                        &d.child,
                        step_vars,
                        authz_ctx,
                        poly_rules,
                        idem_key,
                        cancel,
                        budget,
                        approval_claim,
                        leaf_slot,
                    )
                    .await
                }
                PlanNode::BatchBind(b) => {
                    self.execute_step_inner_node(
                        ctx,
                        step,
                        &b.child,
                        step_vars,
                        authz_ctx,
                        poly_rules,
                        idem_key,
                        cancel,
                        budget,
                        approval_claim,
                        leaf_slot,
                    )
                    .await
                }
                PlanNode::Fetch(fetch) => {
                    self.execute_single_fetch(
                        ctx, step, fetch, step_vars, authz_ctx, poly_rules, cancel, budget,
                    )
                    .await
                }
                PlanNode::Mutate(m) => {
                    self.execute_mutate_leaf(
                        ctx,
                        step,
                        m,
                        step_vars,
                        authz_ctx,
                        poly_rules,
                        idem_key,
                        cancel,
                        approval_claim,
                    )
                    .await
                }
                PlanNode::Traverse(t) => self.execute_traverse_leaf(ctx, step, t, step_vars),
                PlanNode::Parallel { nodes } => {
                    let leaf_keys: Vec<String> = (0..nodes.len())
                        .map(|idx| {
                            if nodes.len() == 1 {
                                bound_idempotency_key(idem_key, "")
                            } else {
                                bound_idempotency_key(idem_key, &idx.to_string())
                            }
                        })
                        .collect();
                    let child_slots: Vec<String> = (0..nodes.len())
                        .map(|idx| format!("{leaf_slot}/p{idx}"))
                        .collect();
                    let futs = nodes
                        .iter()
                        .zip(leaf_keys.iter())
                        .zip(child_slots.iter())
                        .map(|((child, leaf_idem), child_slot)| {
                            let slot_cloned = child_slot.clone();
                            async move {
                                let res = self
                                    .execute_step_inner_node(
                                        ctx,
                                        step,
                                        child,
                                        step_vars,
                                        authz_ctx,
                                        poly_rules,
                                        leaf_idem,
                                        cancel,
                                        budget,
                                        approval_claim,
                                        slot_cloned.clone(),
                                    )
                                    .await;
                                (slot_cloned, res)
                            }
                        });
                    let child_results = join_all(futs).await;
                    combine_multi_leaf_outcomes(
                        child_results,
                        false,
                        self.deps.approval_gate.as_deref(),
                        &ctx.snapshot.tenant_id.scope(),
                        &ctx.principal.id,
                    )
                }
                PlanNode::Sequence { nodes } => {
                    let mut out = Vec::with_capacity(nodes.len());
                    for (idx, child) in nodes.iter().enumerate() {
                        if cancel.is_cancelled() {
                            out.push((
                                format!("{leaf_slot}/s{idx}"),
                                StepRunOutcome::Canceled {
                                    errors: vec![GraphqlError::new(
                                        ErrorCode::Cancelled,
                                        "step sequence cancelled",
                                    )],
                                    actual_cost: 0,
                                    touched_ops: Vec::new(),
                                    executed_ops: Vec::new(),
                                    completed_mutations: Vec::new(),
                                    used_approval_proof: None,
                                    active_step_vars: Vec::new(),
                                },
                            ));
                            break;
                        }
                        let leaf_idem = if nodes.len() == 1 {
                            bound_idempotency_key(idem_key, "")
                        } else {
                            bound_idempotency_key(idem_key, &idx.to_string())
                        };
                        let child_slot = format!("{leaf_slot}/s{idx}");
                        let res = self
                            .execute_step_inner_node(
                                ctx,
                                step,
                                child,
                                step_vars,
                                authz_ctx,
                                poly_rules,
                                &leaf_idem,
                                cancel,
                                budget,
                                approval_claim,
                                child_slot.clone(),
                            )
                            .await;
                        let failed_or_paused = matches!(
                            res,
                            StepRunOutcome::Failed { .. } | StepRunOutcome::Canceled { .. }
                        ) || matches!(
                            res,
                            StepRunOutcome::Executed(ref ok)
                                if ok.approval_required.is_some() || ok.approval_deferred
                        );
                        out.push((child_slot, res));
                        if failed_or_paused {
                            break;
                        }
                    }
                    combine_multi_leaf_outcomes(
                        out,
                        true,
                        self.deps.approval_gate.as_deref(),
                        &ctx.snapshot.tenant_id.scope(),
                        &ctx.principal.id,
                    )
                }
                PlanNode::Flatten { child, .. } => {
                    self.execute_step_inner_node(
                        ctx,
                        step,
                        child,
                        step_vars,
                        authz_ctx,
                        poly_rules,
                        idem_key,
                        cancel,
                        budget,
                        approval_claim,
                        leaf_slot,
                    )
                    .await
                }
                PlanNode::Gate(g) => {
                    self.execute_step_inner_node(
                        ctx,
                        step,
                        &g.child,
                        step_vars,
                        authz_ctx,
                        poly_rules,
                        idem_key,
                        cancel,
                        budget,
                        approval_claim,
                        leaf_slot,
                    )
                    .await
                }
                PlanNode::Join(_) | PlanNode::DataflowPipeline(_) => {
                    StepRunOutcome::failed_pre_call(
                        vec![GraphqlError::new(
                            ErrorCode::UnsupportedFeature,
                            "unsupported nested plan node inside pipeline step",
                        )],
                        collect_step_static_touched_ops(step, ctx),
                    )
                }
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_single_fetch(
        &self,
        ctx: &PipelineExecContext,
        step: &PipelineStepPlan,
        fetch: &Fetch,
        step_vars: &serde_json::Map<String, serde_json::Value>,
        authz_ctx: &AuthzContext,
        poly_rules: &PolymorphicDenyRules,
        cancel: &CancellationToken,
        budget: &ResponseSizeBudget,
    ) -> StepRunOutcome {
        let fetch_touched = vec![super::receipt::build_binding_for_op(
            fetch.branch_uid,
            fetch.branch.as_str(),
            &fetch.operation,
            step,
            ctx,
        )];
        match eval_directives_included(&fetch.directives, step_vars) {
            Ok(true) => {}
            Ok(false) => {
                return StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: Some(serde_json::Value::Object(serde_json::Map::new())),
                    errors: Vec::new(),
                    actual_cost: 0,
                    completed_mutations: Vec::new(),
                    approval_required: None,
                    approval_deferred: false,
                    used_approval_proof: None,
                    skipped: false,
                    touched_ops: Vec::new(),
                    completed_leaf_outcomes: BTreeMap::new(),
                    active_step_vars: Vec::new(),
                }));
            }
            Err(err) => {
                return StepRunOutcome::failed_pre_call(vec![err], fetch_touched);
            }
        }

        let mut runtime_poly_rules = poly_rules.clone();
        if let Some(ref policy) = self.deps.policy {
            let empty_bound = BTreeSet::new();
            let fetch_node = PlanNode::Fetch(fetch.clone());
            if let Err(err) = self.authorize_step_node(
                policy,
                ctx,
                &fetch_node,
                step_vars,
                &empty_bound,
                authz_ctx,
                &mut runtime_poly_rules,
            ) {
                return StepRunOutcome::failed_pre_call(vec![err], fetch_touched);
            }
        }

        let Some(field_def) = lookup_root_query_field(&ctx.snapshot.schema, &fetch.operation)
        else {
            return StepRunOutcome::failed_pre_call(
                vec![GraphqlError::new(
                    ErrorCode::UnknownField,
                    format!("unknown root field `Query.{}`", fetch.operation),
                )],
                fetch_touched,
            );
        };

        let effective_fetch = effective_fetch_with_unpacked_vars(fetch, step_vars);
        let bound_args = match bind_fetch_arguments(
            effective_fetch.as_ref(),
            field_def,
            &ctx.snapshot.schema,
            step_vars,
        )
        .and_then(|args| {
            validate_bound_args_against_schema(&args, field_def, &ctx.snapshot.schema)?;
            Ok(args)
        }) {
            Ok(a) => a,
            Err(err) => {
                return StepRunOutcome::failed_pre_call(vec![err], fetch_touched);
            }
        };

        let proto_selection = build_proto_selection(&fetch.selection, step_vars);
        let branch_timeout_ms = ctx.snapshot.branches.get(&fetch.branch_uid).map_or_else(
            || BranchLimits::default().timeout_ms,
            |b| b.limits.timeout_ms,
        );
        let (call_deadline, deadline_unix_ms, request_deadline_bound) =
            match compute_per_call_deadline_with_origin(
                ctx.deadline,
                &ctx.limits,
                branch_timeout_ms,
                &*self.deps.clock,
                &step.step_id,
            ) {
                Ok(triple) => triple,
                Err(err) => {
                    return StepRunOutcome::failed_pre_call(vec![err], fetch_touched);
                }
            };

        let order_by = build_order_by(&fetch.pushdown.order_by);
        let page = fetch.pushdown.limit.map(|limit| Page {
            limit: u32::try_from(limit).unwrap_or(u32::MAX),
            cursor: String::new(),
            offset: 0,
        });

        let query_req = QueryRequest {
            ctx: Some(CallContext {
                tenant_id: ctx.snapshot.tenant_id.as_str().to_owned(),
                request_id: ctx.request_id.clone(),
                traceparent: String::new(),
                deadline_unix_ms,
                remaining_cost_units: u32::try_from(
                    ctx.plan
                        .cost
                        .effective_budget
                        .unwrap_or(ctx.plan.cost.planned_cost),
                )
                .unwrap_or(u32::MAX),
                principal: None,
                hop_count: 0,
                trace_path: Vec::new(),
                idempotency_key: String::new(),
                snapshot_generation: ctx.snapshot.generation,
            }),
            operation: fetch.operation.clone(),
            arguments: Some(json_map_to_prost_struct(&bound_args)),
            selection: (!proto_selection.is_empty()).then_some(ProtoSelection {
                fields: proto_selection,
            }),
            predicate: None,
            order_by,
            page,
            foreach: Vec::new(),
            as_of: String::new(),
        };

        let mut call_metadata = BTreeMap::new();
        if ctx.request_receipt || gap_ngc_sdk::peer::is_peer_receipt_collection_active() {
            call_metadata.insert(
                gap_ngc_sdk::peer::HDR_REQUEST_PEER_RECEIPT.to_owned(),
                "true".to_owned(),
            );
        }
        let call_scope = CallScope {
            deadline: call_deadline,
            cancel: cancel.child_token(),
            request_id: ctx.request_id.clone(),
            tenant_id: ctx.snapshot.tenant_id.as_str().to_owned(),
            traceparent: String::new(),
            metadata: call_metadata,
        };

        let sensitive_secrets: Vec<&str> = self
            .deps
            .registry
            .get(&fetch.branch_uid)
            .map_or_else(Vec::new, |b| b.sensitive_values());
        let base_weight = operation_base_weight(&ctx.snapshot, fetch);

        let stream = match self
            .deps
            .registry
            .open_query(&fetch.branch_uid, query_req, call_scope)
            .await
        {
            Ok(s) => s,
            Err(BranchQueryError::Registry(gap_err)) => {
                if gap_err.code() == ErrorCode::Cancelled {
                    return StepRunOutcome::Canceled {
                        errors: vec![GraphqlError::from(gap_err)],
                        actual_cost: 0,
                        touched_ops: fetch_touched,
                        executed_ops: Vec::new(),
                        completed_mutations: Vec::new(),
                        used_approval_proof: None,
                        active_step_vars: Vec::new(),
                    };
                }
                return StepRunOutcome::failed_pre_call(
                    vec![GraphqlError::from(gap_err)],
                    fetch_touched,
                );
            }
            Err(BranchQueryError::Connector(ngc_err)) => {
                let mapped = remap_branch_timeout_if_request_deadline(
                    map_ngc_error(
                        &ngc_err,
                        Some(vec![PathSegment::Field(step.step_id.clone())]),
                        &sensitive_secrets,
                    ),
                    request_deadline_bound,
                    ctx.deadline,
                    &ctx.limits,
                    step,
                );
                if mapped.code() == ErrorCode::Cancelled {
                    return StepRunOutcome::Canceled {
                        errors: vec![mapped],
                        actual_cost: base_weight,
                        touched_ops: fetch_touched.clone(),
                        executed_ops: fetch_touched,
                        completed_mutations: Vec::new(),
                        used_approval_proof: None,
                        active_step_vars: vec![step_vars.clone()],
                    };
                }
                return StepRunOutcome::Failed {
                    errors: vec![mapped],
                    actual_cost: base_weight,
                    touched_ops: fetch_touched.clone(),
                    executed_ops: fetch_touched,
                    completed_mutations: Vec::new(),
                    used_approval_proof: None,
                    active_step_vars: vec![step_vars.clone()],
                };
            }
        };

        let leaf_touched = vec![super::receipt::build_binding_for_op(
            fetch.branch_uid,
            fetch.branch.as_str(),
            &fetch.operation,
            step,
            ctx,
        )];

        let pii_redactor = PipelinePiiRedactor {
            inner: &*self.deps.redactor,
            has_pii_scope: principal_has_pii_read(&ctx.principal, &ctx.delegators),
            poly_rules: &runtime_poly_rules,
            forbidden_paths: crate::lockfree::LockFreeLog::new(),
        };
        let assembly_out = consume_and_project_fetch(
            FetchAssemblyInput {
                snapshot: &ctx.snapshot,
                fetch,
                root_field_ty: &field_def.ty,
                variables: step_vars,
                sensitive_secrets: &sensitive_secrets,
                redactor: &pii_redactor,
                budget,
            },
            stream,
        )
        .await;

        match assembly_out {
            FetchAssemblyOutcome::Field {
                value,
                errors,
                rows_observed,
            } => {
                let mut errors: Vec<GraphqlError> = errors
                    .into_iter()
                    .map(|e| {
                        remap_branch_timeout_if_request_deadline(
                            e,
                            request_deadline_bound,
                            ctx.deadline,
                            &ctx.limits,
                            step,
                        )
                    })
                    .collect();
                let had_assembly_err = !errors.is_empty();
                for p in pii_redactor.forbidden_paths.iter() {
                    errors.push(
                        GraphqlError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE)
                            .with_path(p.clone()),
                    );
                }
                let mut obj = serde_json::Map::new();
                obj.insert(fetch.response_key.clone(), value);
                let has_fatal_err = had_assembly_err && field_def.ty.is_non_null();
                if has_fatal_err {
                    StepRunOutcome::Failed {
                        errors,
                        actual_cost: base_weight.saturating_add(rows_observed),
                        touched_ops: leaf_touched.clone(),
                        executed_ops: leaf_touched,
                        completed_mutations: Vec::new(),
                        used_approval_proof: None,
                        active_step_vars: vec![step_vars.clone()],
                    }
                } else {
                    StepRunOutcome::Executed(Box::new(StepRunSuccess {
                        data: Some(serde_json::Value::Object(obj)),
                        errors,
                        actual_cost: base_weight.saturating_add(rows_observed),
                        completed_mutations: Vec::new(),
                        approval_required: None,
                        approval_deferred: false,
                        used_approval_proof: None,
                        skipped: false,
                        touched_ops: leaf_touched,
                        completed_leaf_outcomes: BTreeMap::new(),
                        active_step_vars: vec![step_vars.clone()],
                    }))
                }
            }
            FetchAssemblyOutcome::PropagateTopNull {
                errors,
                rows_observed,
            } => {
                let errors: Vec<GraphqlError> = errors
                    .into_iter()
                    .map(|e| {
                        remap_branch_timeout_if_request_deadline(
                            e,
                            request_deadline_bound,
                            ctx.deadline,
                            &ctx.limits,
                            step,
                        )
                    })
                    .collect();
                if errors.iter().any(|e| e.code() == ErrorCode::Cancelled) {
                    StepRunOutcome::Canceled {
                        errors,
                        actual_cost: base_weight.saturating_add(rows_observed),
                        touched_ops: leaf_touched.clone(),
                        executed_ops: leaf_touched,
                        completed_mutations: Vec::new(),
                        used_approval_proof: None,
                        active_step_vars: vec![step_vars.clone()],
                    }
                } else {
                    StepRunOutcome::Failed {
                        errors,
                        actual_cost: base_weight.saturating_add(rows_observed),
                        touched_ops: leaf_touched.clone(),
                        executed_ops: leaf_touched,
                        completed_mutations: Vec::new(),
                        used_approval_proof: None,
                        active_step_vars: vec![step_vars.clone()],
                    }
                }
            }
            FetchAssemblyOutcome::TooLarge {
                error,
                rows_observed,
            } => StepRunOutcome::Failed {
                errors: vec![error],
                actual_cost: base_weight.saturating_add(rows_observed),
                touched_ops: leaf_touched.clone(),
                executed_ops: leaf_touched,
                completed_mutations: Vec::new(),
                used_approval_proof: None,
                active_step_vars: vec![step_vars.clone()],
            },
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn execute_batched_step(
        &self,
        ctx: &PipelineExecContext,
        step: &PipelineStepPlan,
        max_batch_size: u32,
        per_key_fallback_used: bool,
        inner_node: &PlanNode,
        base_variables: &serde_json::Map<String, serde_json::Value>,
        item_vars: &[BTreeMap<String, serde_json::Value>],
        authz_ctx: &AuthzContext,
        poly_rules: &PolymorphicDenyRules,
        cancel: &CancellationToken,
        budget: &ResponseSizeBudget,
        per_key_fallback_flag: Option<&AtomicBool>,
    ) -> StepRunOutcome {
        let fetch = match inner_node {
            PlanNode::Fetch(f) => f,
            PlanNode::Traverse(_) => {
                return StepRunOutcome::failed_pre_call(
                    vec![GraphqlError::new(
                        ErrorCode::JoinNotBatchable,
                        "FOREACH_ITEM targeting gap.traverse is not batchable",
                    )],
                    collect_step_static_touched_ops(step, ctx),
                );
            }
            _ => {
                return StepRunOutcome::failed_pre_call(
                    vec![GraphqlError::new(
                        ErrorCode::UnsupportedFeature,
                        "FOREACH_ITEM step requires a single Fetch target",
                    )],
                    collect_step_static_touched_ops(step, ctx),
                );
            }
        };

        let single_batch_touched = vec![super::receipt::build_binding_for_op(
            fetch.branch_uid,
            fetch.branch.as_str(),
            &fetch.operation,
            step,
            ctx,
        )];

        let Some(field_def) = lookup_root_query_field(&ctx.snapshot.schema, &fetch.operation)
        else {
            return StepRunOutcome::failed_pre_call(
                vec![GraphqlError::new(
                    ErrorCode::UnknownField,
                    format!("unknown root field `Query.{}`", fetch.operation),
                )],
                single_batch_touched,
            );
        };

        let branch_supports_foreach = ctx
            .snapshot
            .branches
            .get(&fetch.branch_uid)
            .is_none_or(|b| b.capabilities.foreach_batch);
        if (max_batch_size == 0 || !branch_supports_foreach) && !ctx.allow_per_key_fallback {
            return StepRunOutcome::failed_pre_call(
                vec![GraphqlError::new(
                    ErrorCode::JoinNotBatchable,
                    format!(
                        "branch `{}` does not support foreach batching",
                        fetch.branch
                    ),
                )],
                single_batch_touched,
            );
        }

        let fallback_mode =
            per_key_fallback_used || max_batch_size == 0 || !branch_supports_foreach;
        if fallback_mode {
            let fallback_cap = ctx.max_pipeline_fanout.min(16);
            if item_vars.len() > fallback_cap {
                return StepRunOutcome::failed_pre_call(
                    vec![GraphqlError::new(
                        ErrorCode::JoinLimitExceeded,
                        format!(
                            "FOREACH_ITEM per-key fallback unique batch size {} exceeds cap {}",
                            item_vars.len(),
                            fallback_cap
                        ),
                    )],
                    single_batch_touched,
                );
            }
        }

        let chunk_size = if fallback_mode {
            1_usize
        } else {
            usize::try_from(max_batch_size)
                .unwrap_or(1_000)
                .clamp(1, 1_000)
        };

        // Pre-validate every item's bound arguments before dispatching any chunk (`FLOW-003`).
        let effective_fetch = effective_fetch_with_unpacked_vars(fetch, base_variables);
        let static_bound_args = match build_static_fetch_args(
            effective_fetch.as_ref(),
            field_def,
            &ctx.snapshot.schema,
            base_variables,
        ) {
            Ok(a) => a,
            Err(err) => {
                return StepRunOutcome::failed_pre_call(vec![err], single_batch_touched);
            }
        };
        let mut per_item_bound_args: Vec<(
            serde_json::Map<String, serde_json::Value>,
            serde_json::Map<String, serde_json::Value>,
        )> = Vec::with_capacity(item_vars.len());
        for iv in item_vars {
            let mut merged_vars = base_variables.clone();
            for (k, v) in iv {
                merged_vars.insert(k.clone(), v.clone());
            }
            let item_fetch = effective_fetch_with_unpacked_vars(fetch, &merged_vars);
            let bound = match bind_fetch_arguments(
                item_fetch.as_ref(),
                field_def,
                &ctx.snapshot.schema,
                &merged_vars,
            )
            .and_then(|args| {
                validate_bound_args_against_schema(&args, field_def, &ctx.snapshot.schema)?;
                Ok(args)
            }) {
                Ok(a) => a,
                Err(err) => {
                    return StepRunOutcome::failed_pre_call(vec![err], single_batch_touched);
                }
            };
            per_item_bound_args.push((merged_vars, bound));
        }

        type IncludedBatchItem = (
            usize,
            serde_json::Map<String, serde_json::Value>,
            serde_json::Map<String, serde_json::Value>,
        );
        let mut results_array = vec![serde_json::Value::Null; item_vars.len()];
        let mut included_items: Vec<IncludedBatchItem> = Vec::with_capacity(item_vars.len());
        for (global_idx, (merged_vars, bound)) in per_item_bound_args.into_iter().enumerate() {
            match eval_directives_included(&fetch.directives, &merged_vars) {
                Ok(true) => included_items.push((global_idx, merged_vars, bound)),
                Ok(false) => {
                    results_array[global_idx] = serde_json::Value::Object(serde_json::Map::new());
                }
                Err(err) => {
                    return StepRunOutcome::failed_pre_call(vec![err], single_batch_touched);
                }
            }
        }
        if included_items.is_empty() {
            return StepRunOutcome::Executed(Box::new(StepRunSuccess {
                data: Some(serde_json::Value::Array(results_array)),
                errors: Vec::new(),
                actual_cost: 0,
                completed_mutations: Vec::new(),
                approval_required: None,
                approval_deferred: false,
                used_approval_proof: None,
                skipped: false,
                touched_ops: Vec::new(),
                completed_leaf_outcomes: BTreeMap::new(),
                active_step_vars: Vec::new(),
            }));
        }

        let mut runtime_poly_rules = poly_rules.clone();
        if let Some(ref policy) = self.deps.policy {
            let empty_bound = BTreeSet::new();
            for (_, merged_vars, _) in &included_items {
                if let Err(err) = self.authorize_step_node(
                    policy,
                    ctx,
                    inner_node,
                    merged_vars,
                    &empty_bound,
                    authz_ctx,
                    &mut runtime_poly_rules,
                ) {
                    return StepRunOutcome::failed_pre_call(vec![err], single_batch_touched);
                }
            }
        }

        let mut batch_touched_map = BTreeMap::new();
        let mut active_step_vars = Vec::with_capacity(included_items.len());
        for (_, merged_vars, _) in &included_items {
            collect_step_receipt_bindings_with_vars(step, ctx, merged_vars, &mut batch_touched_map);
            active_step_vars.push(merged_vars.clone());
        }
        let batch_touched_ops: Vec<ReceiptBranchBinding> =
            batch_touched_map.into_values().collect();

        let sensitive_secrets: Vec<&str> = self
            .deps
            .registry
            .get(&fetch.branch_uid)
            .map_or_else(Vec::new, |b| b.sensitive_values());
        let base_weight = operation_base_weight(&ctx.snapshot, fetch);
        let branch_timeout_ms = ctx.snapshot.branches.get(&fetch.branch_uid).map_or_else(
            || BranchLimits::default().timeout_ms,
            |b| b.limits.timeout_ms,
        );
        let order_by = build_order_by(&fetch.pushdown.order_by);
        let page = fetch.pushdown.limit.map(|limit| Page {
            limit: u32::try_from(limit).unwrap_or(u32::MAX),
            cursor: String::new(),
            offset: 0,
        });

        let mut step_errors: Vec<GraphqlError> = Vec::new();
        let mut actual_cost: u64 = 0;
        let mut dispatched_step_vars: Vec<serde_json::Map<String, serde_json::Value>> = Vec::new();

        for chunk in included_items.chunks(chunk_size) {
            let chunk_vars: Vec<&serde_json::Map<String, serde_json::Value>> =
                chunk.iter().map(|(_, mv, _)| mv).collect();
            let proto_selection = build_proto_selection_for_batch(&fetch.selection, &chunk_vars);
            if cancel.is_cancelled() {
                let executed_ops = if dispatched_step_vars.is_empty() {
                    Vec::new()
                } else {
                    batch_touched_ops.clone()
                };
                return StepRunOutcome::Canceled {
                    errors: vec![GraphqlError::new(
                        ErrorCode::Cancelled,
                        "foreach batch cancelled",
                    )],
                    actual_cost,
                    touched_ops: batch_touched_ops,
                    executed_ops,
                    completed_mutations: Vec::new(),
                    used_approval_proof: None,
                    active_step_vars: dispatched_step_vars,
                };
            }
            let (call_deadline, deadline_unix_ms, request_deadline_bound) =
                match compute_per_call_deadline_with_origin(
                    ctx.deadline,
                    &ctx.limits,
                    branch_timeout_ms,
                    &*self.deps.clock,
                    &step.step_id,
                ) {
                    Ok(triple) => triple,
                    Err(err) => {
                        let executed_ops = if dispatched_step_vars.is_empty() {
                            Vec::new()
                        } else {
                            batch_touched_ops.clone()
                        };
                        return StepRunOutcome::Failed {
                            errors: vec![err],
                            actual_cost,
                            touched_ops: batch_touched_ops,
                            executed_ops,
                            completed_mutations: Vec::new(),
                            used_approval_proof: None,
                            active_step_vars: dispatched_step_vars,
                        };
                    }
                };

            let foreach_sets: Vec<VariableSet> = chunk
                .iter()
                .enumerate()
                .map(|(local_idx, (_, _, bound_args))| VariableSet {
                    index: u32::try_from(local_idx).unwrap_or(u32::MAX),
                    values: Some(json_map_to_prost_struct(bound_args)),
                })
                .collect();
            if fallback_mode && let Some(flag) = per_key_fallback_flag {
                flag.store(true, Ordering::Release);
            }

            let query_req = QueryRequest {
                ctx: Some(CallContext {
                    tenant_id: ctx.snapshot.tenant_id.as_str().to_owned(),
                    request_id: ctx.request_id.clone(),
                    traceparent: String::new(),
                    deadline_unix_ms,
                    remaining_cost_units: u32::try_from(
                        ctx.plan
                            .cost
                            .effective_budget
                            .unwrap_or(ctx.plan.cost.planned_cost),
                    )
                    .unwrap_or(u32::MAX),
                    principal: None,
                    hop_count: 0,
                    trace_path: Vec::new(),
                    idempotency_key: String::new(),
                    snapshot_generation: ctx.snapshot.generation,
                }),
                operation: fetch.operation.clone(),
                arguments: (!static_bound_args.is_empty())
                    .then(|| json_map_to_prost_struct(&static_bound_args)),
                selection: (!proto_selection.is_empty()).then_some(ProtoSelection {
                    fields: proto_selection.clone(),
                }),
                predicate: None,
                order_by: order_by.clone(),
                page: page.clone(),
                foreach: foreach_sets,
                as_of: String::new(),
            };

            let mut call_metadata = BTreeMap::new();
            if ctx.request_receipt || gap_ngc_sdk::peer::is_peer_receipt_collection_active() {
                call_metadata.insert(
                    gap_ngc_sdk::peer::HDR_REQUEST_PEER_RECEIPT.to_owned(),
                    "true".to_owned(),
                );
            }
            let call_scope = CallScope {
                deadline: call_deadline,
                cancel: cancel.child_token(),
                request_id: ctx.request_id.clone(),
                tenant_id: ctx.snapshot.tenant_id.as_str().to_owned(),
                traceparent: String::new(),
                metadata: call_metadata,
            };

            let stream = match self
                .deps
                .registry
                .open_query(&fetch.branch_uid, query_req, call_scope)
                .await
            {
                Ok(s) => {
                    dispatched_step_vars.extend(chunk.iter().map(|(_, mv, _)| mv.clone()));
                    s
                }
                Err(BranchQueryError::Registry(gap_err)) => {
                    let executed_ops = if dispatched_step_vars.is_empty() {
                        Vec::new()
                    } else {
                        batch_touched_ops.clone()
                    };
                    if gap_err.code() == ErrorCode::Cancelled {
                        return StepRunOutcome::Canceled {
                            errors: vec![GraphqlError::from(gap_err)],
                            actual_cost,
                            touched_ops: batch_touched_ops,
                            executed_ops,
                            completed_mutations: Vec::new(),
                            used_approval_proof: None,
                            active_step_vars: dispatched_step_vars,
                        };
                    }
                    if ctx.pipeline.fail_fast {
                        return StepRunOutcome::Failed {
                            errors: vec![GraphqlError::from(gap_err)],
                            actual_cost,
                            touched_ops: batch_touched_ops,
                            executed_ops,
                            completed_mutations: Vec::new(),
                            used_approval_proof: None,
                            active_step_vars: dispatched_step_vars,
                        };
                    }
                    for &(global_idx, _, _) in chunk {
                        results_array[global_idx] = serde_json::Value::Null;
                        step_errors.push(GraphqlError::from(gap_err.clone()).with_path(vec![
                            PathSegment::Field(step.step_id.clone()),
                            PathSegment::Index(global_idx),
                        ]));
                    }
                    continue;
                }
                Err(BranchQueryError::Connector(ngc_err)) => {
                    dispatched_step_vars.extend(chunk.iter().map(|(_, mv, _)| mv.clone()));
                    actual_cost = actual_cost.saturating_add(base_weight);
                    let mapped = remap_branch_timeout_if_request_deadline(
                        map_ngc_error(
                            &ngc_err,
                            Some(vec![PathSegment::Field(step.step_id.clone())]),
                            &sensitive_secrets,
                        ),
                        request_deadline_bound,
                        ctx.deadline,
                        &ctx.limits,
                        step,
                    );
                    if mapped.code() == ErrorCode::Cancelled {
                        return StepRunOutcome::Canceled {
                            errors: vec![mapped],
                            actual_cost,
                            touched_ops: batch_touched_ops.clone(),
                            executed_ops: batch_touched_ops,
                            completed_mutations: Vec::new(),
                            used_approval_proof: None,
                            active_step_vars: dispatched_step_vars,
                        };
                    }
                    if ctx.pipeline.fail_fast {
                        return StepRunOutcome::Failed {
                            errors: vec![mapped],
                            actual_cost,
                            touched_ops: batch_touched_ops.clone(),
                            executed_ops: batch_touched_ops,
                            completed_mutations: Vec::new(),
                            used_approval_proof: None,
                            active_step_vars: dispatched_step_vars,
                        };
                    }
                    for &(global_idx, _, _) in chunk {
                        results_array[global_idx] = serde_json::Value::Null;
                        let item_err = remap_branch_timeout_if_request_deadline(
                            map_ngc_error(
                                &ngc_err,
                                Some(vec![
                                    PathSegment::Field(step.step_id.clone()),
                                    PathSegment::Index(global_idx),
                                ]),
                                &sensitive_secrets,
                            ),
                            request_deadline_bound,
                            ctx.deadline,
                            &ctx.limits,
                            step,
                        );
                        step_errors.push(item_err);
                    }
                    continue;
                }
            };

            actual_cost = actual_cost.saturating_add(base_weight);

            let collected = match ForeachCollector::new(chunk.len())
                .collect_stream(stream)
                .await
            {
                Ok(c) => c,
                Err(ngc_err) => {
                    let mapped = remap_branch_timeout_if_request_deadline(
                        map_ngc_error(
                            &ngc_err,
                            Some(vec![PathSegment::Field(step.step_id.clone())]),
                            &sensitive_secrets,
                        ),
                        request_deadline_bound,
                        ctx.deadline,
                        &ctx.limits,
                        step,
                    );
                    if mapped.code() == ErrorCode::Cancelled {
                        return StepRunOutcome::Canceled {
                            errors: vec![mapped],
                            actual_cost,
                            touched_ops: batch_touched_ops.clone(),
                            executed_ops: batch_touched_ops,
                            completed_mutations: Vec::new(),
                            used_approval_proof: None,
                            active_step_vars: dispatched_step_vars,
                        };
                    }
                    if ctx.pipeline.fail_fast {
                        return StepRunOutcome::Failed {
                            errors: vec![mapped],
                            actual_cost,
                            touched_ops: batch_touched_ops.clone(),
                            executed_ops: batch_touched_ops,
                            completed_mutations: Vec::new(),
                            used_approval_proof: None,
                            active_step_vars: dispatched_step_vars,
                        };
                    }
                    for &(global_idx, _, _) in chunk {
                        results_array[global_idx] = serde_json::Value::Null;
                        let item_err = remap_branch_timeout_if_request_deadline(
                            map_ngc_error(
                                &ngc_err,
                                Some(vec![
                                    PathSegment::Field(step.step_id.clone()),
                                    PathSegment::Index(global_idx),
                                ]),
                                &sensitive_secrets,
                            ),
                            request_deadline_bound,
                            ctx.deadline,
                            &ctx.limits,
                            step,
                        );
                        step_errors.push(item_err);
                    }
                    continue;
                }
            };

            if collected.saw_complete && collected.complete.truncated {
                if ctx.pipeline.fail_fast {
                    return StepRunOutcome::Failed {
                        errors: vec![
                            GraphqlError::new(
                                ErrorCode::ResponseTooLarge,
                                "branch response exceeded connector max_response_bytes and was truncated",
                            )
                            .with_path(vec![PathSegment::Field(step.step_id.clone())]),
                        ],
                        actual_cost,
                        touched_ops: batch_touched_ops.clone(),
                        executed_ops: batch_touched_ops,
                        completed_mutations: Vec::new(),
                        used_approval_proof: None,
                        active_step_vars: dispatched_step_vars,
                    };
                }
                for &(global_idx, _, _) in chunk {
                    results_array[global_idx] = serde_json::Value::Null;
                    step_errors.push(
                        GraphqlError::new(
                            ErrorCode::ResponseTooLarge,
                            "branch response exceeded connector max_response_bytes and was truncated",
                        )
                        .with_path(vec![
                            PathSegment::Field(step.step_id.clone()),
                            PathSegment::Index(global_idx),
                        ]),
                    );
                }
                continue;
            }

            if !collected.saw_complete {
                step_errors.push(
                    GraphqlError::new(
                        ErrorCode::PartialResult,
                        "foreach response stream ended without Complete frame (truncated)",
                    )
                    .with_path(vec![PathSegment::Field(step.step_id.clone())]),
                );
            }

            for ((global_idx, merged_vars, _), slot_res) in chunk.iter().zip(collected.slots) {
                let global_idx = *global_idx;
                let rows = match slot_res {
                    Ok(rows) => rows,
                    Err(info) => {
                        let mapped = remap_branch_timeout_if_request_deadline(
                            map_ngc_error(
                                &info,
                                Some(vec![
                                    PathSegment::Field(step.step_id.clone()),
                                    PathSegment::Index(global_idx),
                                ]),
                                &sensitive_secrets,
                            ),
                            request_deadline_bound,
                            ctx.deadline,
                            &ctx.limits,
                            step,
                        );
                        step_errors.push(mapped);
                        results_array[global_idx] = serde_json::Value::Null;
                        continue;
                    }
                };

                let resps = vec![
                    QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(
                            gap_proto::ngc::v1::RowSetChunk {
                                foreach_index: 0,
                                rows,
                                last_for_index: true,
                                error: None,
                            },
                        )),
                    },
                    QueryResponse {
                        chunk: Some(query_response::Chunk::Complete(
                            gap_proto::ngc::v1::Complete::default(),
                        )),
                    },
                ];
                let idx_stream = Box::pin(futures_util::stream::iter(resps.into_iter().map(Ok)));
                let pii_redactor = PipelinePiiRedactor {
                    inner: &*self.deps.redactor,
                    has_pii_scope: principal_has_pii_read(&ctx.principal, &ctx.delegators),
                    poly_rules: &runtime_poly_rules,
                    forbidden_paths: crate::lockfree::LockFreeLog::new(),
                };
                let assembly_out = consume_and_project_fetch(
                    FetchAssemblyInput {
                        snapshot: &ctx.snapshot,
                        fetch,
                        root_field_ty: &field_def.ty,
                        variables: merged_vars,
                        sensitive_secrets: &sensitive_secrets,
                        redactor: &pii_redactor,
                        budget,
                    },
                    idx_stream,
                )
                .await;

                match assembly_out {
                    FetchAssemblyOutcome::Field {
                        value,
                        mut errors,
                        rows_observed,
                    } => {
                        actual_cost = actual_cost.saturating_add(rows_observed);
                        for p in pii_redactor.forbidden_paths.iter() {
                            let mut full_path = vec![
                                PathSegment::Field(step.step_id.clone()),
                                PathSegment::Index(global_idx),
                            ];
                            full_path.extend(p.iter().cloned());
                            errors.push(
                                GraphqlError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE)
                                    .with_path(full_path),
                            );
                        }
                        if !errors.is_empty() {
                            step_errors.extend(errors);
                        }
                        let mut item_obj = serde_json::Map::new();
                        item_obj.insert(fetch.response_key.clone(), value);
                        results_array[global_idx] = serde_json::Value::Object(item_obj);
                    }
                    FetchAssemblyOutcome::PropagateTopNull {
                        errors,
                        rows_observed,
                    } => {
                        actual_cost = actual_cost.saturating_add(rows_observed);
                        step_errors.extend(errors);
                        results_array[global_idx] = serde_json::Value::Null;
                    }
                    FetchAssemblyOutcome::TooLarge {
                        error,
                        rows_observed,
                    } => {
                        actual_cost = actual_cost.saturating_add(rows_observed);
                        return StepRunOutcome::Failed {
                            errors: vec![error],
                            actual_cost,
                            touched_ops: batch_touched_ops.clone(),
                            executed_ops: batch_touched_ops,
                            completed_mutations: Vec::new(),
                            used_approval_proof: None,
                            active_step_vars: dispatched_step_vars,
                        };
                    }
                }
            }
        }

        let results_val = serde_json::Value::Array(results_array);
        if !step_errors.is_empty() && !crate::response::value_has_populated_data(&results_val) {
            if step_errors.iter().any(|e| e.code() == ErrorCode::Cancelled) {
                return StepRunOutcome::Canceled {
                    errors: step_errors,
                    actual_cost,
                    touched_ops: batch_touched_ops.clone(),
                    executed_ops: batch_touched_ops,
                    completed_mutations: Vec::new(),
                    used_approval_proof: None,
                    active_step_vars: dispatched_step_vars,
                };
            }
            return StepRunOutcome::Failed {
                errors: step_errors,
                actual_cost,
                touched_ops: batch_touched_ops.clone(),
                executed_ops: batch_touched_ops,
                completed_mutations: Vec::new(),
                used_approval_proof: None,
                active_step_vars: dispatched_step_vars,
            };
        }

        StepRunOutcome::Executed(Box::new(StepRunSuccess {
            data: Some(results_val),
            errors: step_errors,
            actual_cost,
            completed_mutations: Vec::new(),
            approval_required: None,
            approval_deferred: false,
            used_approval_proof: None,
            skipped: false,
            touched_ops: batch_touched_ops,
            completed_leaf_outcomes: BTreeMap::new(),
            active_step_vars,
        }))
    }

    fn execute_traverse_leaf(
        &self,
        ctx: &PipelineExecContext,
        step: &PipelineStepPlan,
        t_node: &TraverseNode,
        step_vars: &serde_json::Map<String, serde_json::Value>,
    ) -> StepRunOutcome {
        let traverse_touched = vec![super::receipt::build_traverse_binding(step)];
        match eval_directives_included(&t_node.directives, step_vars) {
            Ok(true) => {}
            Ok(false) => {
                return StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: Some(serde_json::Value::Object(serde_json::Map::new())),
                    errors: Vec::new(),
                    actual_cost: 0,
                    completed_mutations: Vec::new(),
                    approval_required: None,
                    approval_deferred: false,
                    used_approval_proof: None,
                    skipped: false,
                    touched_ops: Vec::new(),
                    completed_leaf_outcomes: BTreeMap::new(),
                    active_step_vars: Vec::new(),
                }));
            }
            Err(err) => {
                return StepRunOutcome::failed_pre_call(vec![err], traverse_touched);
            }
        }

        let Some(ref store) = self.deps.context_store else {
            return StepRunOutcome::failed_pre_call(
                vec![GraphqlError::new(
                    ErrorCode::UnsupportedFeature,
                    "no ContextStore configured for pipeline gap.traverse step",
                )],
                traverse_touched,
            );
        };

        let mut vars_btree = std::collections::BTreeMap::new();
        for (k, v) in step_vars {
            vars_btree.insert(k.clone(), v.clone());
        }
        let planned = match validate_and_plan_traverse_node(
            t_node,
            &vars_btree,
            TraversePlanLimits::default(),
        ) {
            Ok(p) => p,
            Err(err) => {
                return StepRunOutcome::failed_pre_call(
                    vec![GraphqlError::from(err)],
                    traverse_touched,
                );
            }
        };

        let caller = principal_to_store_caller(&ctx.principal);
        let cursor_key = CursorKey::from_array([0x42; 32]);
        let binding = CursorBinding {
            tenant: ctx.snapshot.tenant_id.clone(),
            op_hash: "gap.traverse".to_owned(),
            generation_family: "default".to_owned(),
            generation: ctx.snapshot.generation,
            schema_hash: planned.schema_hash.clone(),
        };
        let traverse_ctx = TraverseExecContext {
            cursor_key: &cursor_key,
            binding: &binding,
            now: self.deps.clock.now_timestamp(),
            correlation_id: &ctx.request_id,
        };
        match execute_traverse(
            store.as_ref(),
            &ctx.snapshot.tenant_id.scope(),
            &caller,
            &planned,
            &traverse_ctx,
        ) {
            Ok(res) => {
                let val = serde_json::to_value(&res.subgraph).unwrap_or(serde_json::Value::Null);
                let mut obj = serde_json::Map::new();
                obj.insert(t_node.response_key.clone(), val);
                StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: Some(serde_json::Value::Object(obj)),
                    errors: Vec::new(),
                    actual_cost: 1,
                    completed_mutations: Vec::new(),
                    approval_required: None,
                    approval_deferred: false,
                    used_approval_proof: None,
                    skipped: false,
                    touched_ops: traverse_touched,
                    completed_leaf_outcomes: BTreeMap::new(),
                    active_step_vars: vec![step_vars.clone()],
                }))
            }
            Err(err) => StepRunOutcome::Failed {
                errors: vec![GraphqlError::from(err)],
                actual_cost: 0,
                touched_ops: traverse_touched.clone(),
                executed_ops: traverse_touched,
                completed_mutations: Vec::new(),
                used_approval_proof: None,
                active_step_vars: vec![step_vars.clone()],
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_mutate_leaf(
        &self,
        ctx: &PipelineExecContext,
        step: &PipelineStepPlan,
        m_node: &MutateNode,
        step_vars: &serde_json::Map<String, serde_json::Value>,
        authz_ctx: &AuthzContext,
        poly_rules: &PolymorphicDenyRules,
        idem_key: &str,
        cancel: &CancellationToken,
        approval_claim: &Arc<AtomicBool>,
    ) -> StepRunOutcome {
        let mutate_touched = vec![super::receipt::build_binding_for_op(
            m_node.branch_uid,
            m_node.branch.as_str(),
            &m_node.operation,
            step,
            ctx,
        )];
        match eval_directives_included(&m_node.directives, step_vars) {
            Ok(true) => {}
            Ok(false) => {
                return StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: Some(serde_json::Value::Object(serde_json::Map::new())),
                    errors: Vec::new(),
                    actual_cost: 0,
                    completed_mutations: Vec::new(),
                    approval_required: None,
                    approval_deferred: false,
                    used_approval_proof: None,
                    skipped: false,
                    touched_ops: Vec::new(),
                    completed_leaf_outcomes: BTreeMap::new(),
                    active_step_vars: Vec::new(),
                }));
            }
            Err(err) => {
                return StepRunOutcome::failed_pre_call(vec![err], mutate_touched);
            }
        }

        let mut runtime_poly_rules = poly_rules.clone();
        if let Some(ref policy) = self.deps.policy {
            let empty_bound = BTreeSet::new();
            let mutate_node = PlanNode::Mutate(Box::new(m_node.clone()));
            if let Err(err) = self.authorize_step_node(
                policy,
                ctx,
                &mutate_node,
                step_vars,
                &empty_bound,
                authz_ctx,
                &mut runtime_poly_rules,
            ) {
                return StepRunOutcome::failed_pre_call(vec![err], mutate_touched);
            }
        }

        let Some(field_def) = lookup_root_mutation_field(&ctx.snapshot.schema, &m_node.operation)
        else {
            return StepRunOutcome::failed_pre_call(
                vec![GraphqlError::new(
                    ErrorCode::UnknownField,
                    format!("unknown root field `Mutation.{}`", m_node.operation),
                )],
                mutate_touched,
            );
        };

        let effective_mutate = effective_mutate_with_unpacked_vars(m_node, step_vars);
        let bound_args = match bind_mutate_arguments(
            effective_mutate.as_ref(),
            field_def,
            &ctx.snapshot.schema,
            step_vars,
        )
        .and_then(|args| {
            validate_bound_args_against_schema(&args, field_def, &ctx.snapshot.schema)?;
            Ok(args)
        }) {
            Ok(a) => a,
            Err(err) => {
                return StepRunOutcome::failed_pre_call(vec![err], mutate_touched);
            }
        };

        let args_json = serde_json::Value::Object(bound_args);
        let branch_desc = ctx.snapshot.branches.get(&m_node.branch_uid);
        let op_desc = branch_desc.and_then(|b| {
            b.operations
                .iter()
                .find(|op| op.kind == OpKind::Mutation && op.id.name() == m_node.operation)
        });

        let qualified_op = op_desc
            .map(|o| o.id.as_str().to_owned())
            .unwrap_or_else(|| format!("{}.{}", m_node.branch, m_node.operation));
        let side_effect = op_desc.map_or(SideEffectLevel::Unknown, |o| o.side_effect.level);
        let single_leaf_fallback = if count_mutate_leaves(&step.node) == 1 {
            step.compensate_operation.as_deref()
        } else {
            None
        };
        let leaf_comp = resolve_mutate_leaf_compensate(&ctx.snapshot, m_node, single_leaf_fallback);
        let supports_idemp = branch_desc.is_some_and(|b| b.capabilities.idempotency)
            && op_desc.is_some_and(|o| o.idempotent);
        let supports_dry_run = branch_desc.is_some_and(|b| b.capabilities.dry_run);
        let branch_timeout_ms = branch_desc.map_or_else(
            || BranchLimits::default().timeout_ms,
            |b| b.limits.timeout_ms,
        );
        let (call_deadline, _, request_deadline_bound) = match compute_per_call_deadline_with_origin(
            ctx.deadline,
            &ctx.limits,
            branch_timeout_ms,
            &*self.deps.clock,
            &step.step_id,
        ) {
            Ok(triple) => triple,
            Err(err) => {
                return StepRunOutcome::failed_pre_call(vec![err], mutate_touched);
            }
        };
        let deadline_ms = u64::try_from(
            call_deadline
                .saturating_duration_since(Instant::now())
                .as_millis(),
        )
        .unwrap_or(1)
        .max(1);

        let mut op_res = ResourceAttributes::operation(
            &qualified_op,
            ctx.snapshot.tenant_id.clone(),
            m_node.branch.as_str(),
            branch_desc.map_or(step.trust_tier, |b| b.trust),
            side_effect,
        );
        if let Some(bd) = branch_desc {
            op_res.status = bd.status;
        }
        if let Some(od) = op_desc {
            op_res.group = od.group.to_string();
        }
        op_res.classification =
            field_and_return_type_classification(&ctx.snapshot.schema, field_def);
        op_res.space = extract_vector_space_from_args(&m_node.arguments, step_vars);

        let leaf_proof_key = format!("{}:{}", step.step_id, m_node.response_key);
        let single_mutate_leaf = count_mutate_leaves(&step.node) == 1;
        let mut approval_proof = ctx
            .approval_proofs
            .get(&leaf_proof_key)
            .or_else(|| {
                single_mutate_leaf
                    .then(|| {
                        ctx.approval_proofs
                            .get(&qualified_op)
                            .or_else(|| ctx.approval_proofs.get(&step.step_id))
                    })
                    .flatten()
            })
            .cloned();

        let mut step_authz_ctx = authz_ctx.clone();
        let rec_risk_score = step_authz_ctx.risk_score;
        let rec_tainted_dataflow = step_authz_ctx.tainted_dataflow;

        let four_eyes = ctx.four_eyes
            || step_authz_ctx.tainted_dataflow
            || step_authz_ctx.risk_score >= 100
            || matches!(
                side_effect,
                SideEffectLevel::Irreversible | SideEffectLevel::Unknown
            );

        if let Some(grant) = ctx.bound_step_grants.get(&(
            step.step_id.clone(),
            qualified_op.clone(),
            idem_key.to_owned(),
        )) && (approval_proof.is_none()
            || approval_proof.as_ref().is_some_and(|p| {
                p.approval_id == grant.approval_id && p.decided_by == grant.decided_by
            }))
        {
            let grant_four_eyes = four_eyes || grant.four_eyes;
            let grant_self_or_delegator = grant.decided_by == ctx.principal.id
                || grant.decided_by == grant.requester_id
                || grant
                    .requester_delegation
                    .iter()
                    .any(|d| d == &grant.decided_by)
                || ctx.delegators.iter().any(|d| d.id == grant.decided_by)
                || ctx
                    .principal
                    .delegation
                    .iter()
                    .any(|d| d.id == grant.decided_by);
            if grant_four_eyes && grant_self_or_delegator {
                return StepRunOutcome::failed_pre_call(
                    vec![GraphqlError::new(
                        ErrorCode::Forbidden,
                        "four-eyes policy prohibits self-approval",
                    )],
                    mutate_touched,
                );
            }
            let Some(ref gate) = self.deps.approval_gate else {
                return StepRunOutcome::failed_pre_call(
                    vec![GraphqlError::new(
                        ErrorCode::Internal,
                        "approval gate is not configured for bound step grant",
                    )],
                    mutate_touched,
                );
            };
            match gate.mint_bound_step_proof(
                grant,
                &ctx.principal.id,
                &qualified_op,
                &args_json,
                idem_key,
                grant_four_eyes,
            ) {
                Ok(minted) => {
                    approval_proof = Some(minted);
                }
                Err(err) => {
                    return StepRunOutcome::failed_pre_call(
                        vec![GraphqlError::from(err)],
                        mutate_touched,
                    );
                }
            }
        }

        if let Some(ref proof) = approval_proof {
            step_authz_ctx.approved = true;
            step_authz_ctx.approver_is_different = proof.decided_by != ctx.principal.id
                && !ctx.delegators.iter().any(|d| d.id == proof.decided_by)
                && !ctx
                    .principal
                    .delegation
                    .iter()
                    .any(|d| d.id == proof.decided_by);
        }

        let policy = match self.deps.policy.clone() {
            Some(p) => p,
            None => match gap_sec::authz::CompiledPolicySet::default_builtin() {
                Ok(p) => Arc::new(p),
                Err(err) => {
                    return StepRunOutcome::failed_pre_call(
                        vec![GraphqlError::from(err)],
                        mutate_touched,
                    );
                }
            },
        };
        let idempotency = self.deps.idempotency.clone().unwrap_or_else(|| {
            Arc::new(InMemoryIdempotencyStore::with_clock(Arc::clone(
                &self.deps.clock,
            )))
        });
        let audit = self
            .deps
            .audit
            .clone()
            .unwrap_or_else(|| Arc::new(gap_store::audit::InMemoryAuditLog::new()));

        let approval_vk = self
            .deps
            .approval_gate
            .as_ref()
            .and_then(|g| g.verifying_key().ok());

        let mut_pipeline = MutationPipeline::new(MutationPipelineConfig {
            clock: Arc::clone(&self.deps.clock),
            policy,
            idempotency,
            audit,
            approval_gate: self.deps.approval_gate.clone(),
            approval_verifying_key: approval_vk,
            approval_replay_guard: Arc::clone(&self.deps.approval_replay_guard),
        });

        let mut_req = MutationExecutionRequest {
            tenant_scope: ctx.snapshot.tenant_id.scope(),
            request_id: ctx.request_id.clone(),
            principal: ctx.principal.clone(),
            delegators: ctx.delegators.clone(),
            resource: op_res,
            authz_context: step_authz_ctx,
            target_branch: m_node.branch.as_str().to_owned(),
            operation: qualified_op.clone(),
            arguments: args_json.clone(),
            side_effect,
            compensate_operation: leaf_comp.as_ref().map(|c| c.qualified_op.clone()),
            connector_supports_idempotency: supports_idemp,
            connector_supports_dry_run: supports_dry_run,
            dry_run: m_node.dry_run,
            four_eyes,
            idempotency_key: Some(idem_key.to_owned()),
            approval_proof: approval_proof.clone(),
            auto_approve_policies: self.deps.auto_approve_policies.clone(),
            deadline_ms,
            remaining_cost_units: plan_remaining_cost_units(&ctx.plan.cost),
            is_compensation: false,
            approval_claim: Some(Arc::clone(approval_claim)),
            cancel: cancel.child_token(),
        };

        let target_invoked = Arc::new(AtomicBool::new(false));
        let target = RegistryMutationTarget {
            registry: &self.deps.registry,
            branch_uid: m_node.branch_uid,
            invoked: Arc::clone(&target_invoked),
        };

        match mut_pipeline.execute(mut_req, &target).await {
            Ok(MutationExecutionResult::Applied {
                result,
                compensation_token,
                was_replayed,
                approval_verified,
                ..
            }) => {
                let comp_records = if was_replayed {
                    // Already-committed mutations replayed from IdempotencyStore must never be
                    // added to this run's saga rollback list (`FLOW-011`, `RUN-072`).
                    Vec::new()
                } else if let Some(comp_info) = leaf_comp {
                    let comp_op_name = comp_info
                        .qualified_op
                        .split_once('.')
                        .map_or(comp_info.qualified_op.as_str(), |(_, n)| n);
                    let comp_class = lookup_root_mutation_field(&ctx.snapshot.schema, comp_op_name)
                        .map_or_else(
                            || "normal".to_owned(),
                            |fd| field_and_return_type_classification(&ctx.snapshot.schema, fd),
                        );
                    vec![CompletedMutationRecord {
                        step_id: step.step_id.clone(),
                        forward_idem_key: idem_key.to_owned(),
                        operation: qualified_op,
                        forward_side_effect: side_effect,
                        resolved_args: args_json,
                        compensate_operation: comp_info.qualified_op,
                        comp_branch: comp_info.branch_slug,
                        comp_branch_uid: comp_info.branch_uid,
                        comp_trust_tier: comp_info.trust_tier,
                        comp_status: comp_info.branch_status,
                        comp_side_effect: comp_info.side_effect,
                        comp_group: comp_info.group,
                        comp_supports_idempotency: comp_info.supports_idempotency,
                        compensation_token,
                        classification: comp_class,
                        risk_score: rec_risk_score,
                        tainted_dataflow: rec_tainted_dataflow,
                    }]
                } else {
                    Vec::new()
                };
                let verified_proof = if approval_verified {
                    approval_proof
                } else {
                    None
                };
                let has_pii_scope = principal_has_pii_read(&ctx.principal, &ctx.delegators);
                let mut leaf_errors: Vec<GraphqlError> = Vec::new();
                let mut projected =
                    if !has_pii_scope && field_def_classification(field_def) == "pii" {
                        serde_json::Value::String("***".to_owned())
                    } else {
                        let ret_ty = field_def.ty.inner_named_type().as_str();
                        match project_mutation_result_with_pii(
                            &ctx.snapshot.schema,
                            ret_ty,
                            &result,
                            &m_node.selection,
                            step_vars,
                            has_pii_scope,
                        ) {
                            Ok(mut val) => {
                                if !runtime_poly_rules.denied_fields.is_empty()
                                    || !runtime_poly_rules.parent_fail_closed.is_empty()
                                {
                                    let mut path =
                                        vec![PathSegment::Field(m_node.response_key.clone())];
                                    let mut emitted = BTreeSet::new();
                                    apply_polymorphic_denies_to_value(
                                        &ctx.snapshot.schema,
                                        ret_ty,
                                        &m_node.selection,
                                        &runtime_poly_rules,
                                        Some(&result),
                                        &mut val,
                                        &mut path,
                                        &mut leaf_errors,
                                        &mut emitted,
                                    );
                                }
                                val
                            }
                            Err(err) => {
                                return StepRunOutcome::Failed {
                                    errors: vec![err],
                                    actual_cost: 1,
                                    touched_ops: mutate_touched.clone(),
                                    executed_ops: mutate_touched,
                                    completed_mutations: comp_records,
                                    used_approval_proof: verified_proof,
                                    active_step_vars: vec![step_vars.clone()],
                                };
                            }
                        }
                    };
                let _ = &mut projected;
                let mut obj = serde_json::Map::new();
                obj.insert(m_node.response_key.clone(), projected);
                StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: Some(serde_json::Value::Object(obj)),
                    errors: leaf_errors,
                    actual_cost: 1,
                    completed_mutations: comp_records,
                    approval_required: None,
                    approval_deferred: false,
                    used_approval_proof: verified_proof,
                    skipped: false,
                    touched_ops: mutate_touched,
                    completed_leaf_outcomes: BTreeMap::new(),
                    active_step_vars: vec![step_vars.clone()],
                }))
            }
            Ok(MutationExecutionResult::DryRun { dry_run_report, .. }) => {
                let mut obj = serde_json::Map::new();
                obj.insert(m_node.response_key.clone(), dry_run_report);
                StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: Some(serde_json::Value::Object(obj)),
                    errors: Vec::new(),
                    actual_cost: 1,
                    completed_mutations: Vec::new(),
                    approval_required: None,
                    approval_deferred: false,
                    used_approval_proof: None,
                    skipped: false,
                    touched_ops: mutate_touched,
                    completed_leaf_outcomes: BTreeMap::new(),
                    active_step_vars: vec![step_vars.clone()],
                }))
            }
            Ok(MutationExecutionResult::ApprovalRequired { pending }) => {
                let se_str = match pending.side_effect {
                    SideEffectLevel::None => "NONE",
                    SideEffectLevel::Reversible => "REVERSIBLE",
                    SideEffectLevel::Irreversible => "IRREVERSIBLE",
                    SideEffectLevel::Unknown => "UNKNOWN",
                };
                StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: None,
                    errors: Vec::new(),
                    actual_cost: 0,
                    completed_mutations: Vec::new(),
                    approval_required: Some((
                        pending.task_id.to_string(),
                        PipelinePendingApproval {
                            id: pending.approval_id.to_string(),
                            action: pending.operation,
                            summary: pending.summary,
                            side_effect: se_str.to_owned(),
                            expires_at: pending.expires_at,
                        },
                        Some(leaf_proof_key),
                    )),
                    approval_deferred: false,
                    used_approval_proof: None,
                    skipped: false,
                    touched_ops: Vec::new(),
                    completed_leaf_outcomes: BTreeMap::new(),
                    active_step_vars: Vec::new(),
                }))
            }
            Ok(MutationExecutionResult::ApprovalDeferred) => {
                StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: None,
                    errors: Vec::new(),
                    actual_cost: 0,
                    completed_mutations: Vec::new(),
                    approval_required: None,
                    approval_deferred: true,
                    used_approval_proof: None,
                    skipped: false,
                    touched_ops: Vec::new(),
                    completed_leaf_outcomes: BTreeMap::new(),
                    active_step_vars: Vec::new(),
                }))
            }
            Err(err) => {
                let was_invoked = target_invoked.load(Ordering::Acquire);
                let executed_ops = if was_invoked {
                    mutate_touched.clone()
                } else {
                    Vec::new()
                };
                let active_step_vars = if was_invoked {
                    vec![step_vars.clone()]
                } else {
                    Vec::new()
                };
                if err.code() == ErrorCode::Cancelled {
                    StepRunOutcome::Canceled {
                        errors: vec![GraphqlError::from(err)],
                        actual_cost: 0,
                        touched_ops: mutate_touched,
                        executed_ops,
                        completed_mutations: Vec::new(),
                        used_approval_proof: None,
                        active_step_vars,
                    }
                } else {
                    let mapped = remap_branch_timeout_if_request_deadline(
                        GraphqlError::from(err),
                        request_deadline_bound,
                        ctx.deadline,
                        &ctx.limits,
                        step,
                    );
                    StepRunOutcome::Failed {
                        errors: vec![mapped],
                        actual_cost: 0,
                        touched_ops: mutate_touched,
                        executed_ops,
                        completed_mutations: Vec::new(),
                        used_approval_proof: None,
                        active_step_vars,
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_saga_rollback(
        &self,
        ctx: &PipelineExecContext,
        _pipeline_idem_key: &str,
        saga_id: &str,
        effective_context_id: &str,
        executed_taint: TaintSummary,
        completed: &[CompletedMutationRecord],
        top_errors: &mut Vec<GraphqlError>,
    ) {
        let tenant_scope = ctx.snapshot.tenant_id.scope();
        let policy = match self.deps.policy.clone() {
            Some(p) => p,
            None => match gap_sec::authz::CompiledPolicySet::default_builtin() {
                Ok(p) => Arc::new(p),
                Err(err) => {
                    top_errors.push(GraphqlError::from(err));
                    return;
                }
            },
        };
        let idempotency = self.deps.idempotency.clone().unwrap_or_else(|| {
            Arc::new(InMemoryIdempotencyStore::with_clock(Arc::clone(
                &self.deps.clock,
            )))
        });
        let audit = self
            .deps
            .audit
            .clone()
            .unwrap_or_else(|| Arc::new(gap_store::audit::InMemoryAuditLog::new()));
        let approval_vk = self
            .deps
            .approval_gate
            .as_ref()
            .and_then(|g| g.verifying_key().ok());

        let mut_pipeline = MutationPipeline::new(MutationPipelineConfig {
            clock: Arc::clone(&self.deps.clock),
            policy,
            idempotency,
            audit: Arc::clone(&audit),
            approval_gate: self.deps.approval_gate.clone(),
            approval_verifying_key: approval_vk,
            approval_replay_guard: Arc::clone(&self.deps.approval_replay_guard),
        });

        // Query live pipeline/session Rule-of-Two taint and risk score at rollback time (`BUG-2-02`, `FLOW-008`).
        let (live_risk_score, live_tainted) = if let Some(ref tracker) = self.deps.session_risk {
            let (_, assessment) = tracker.authz_context_for_principal(
                &ctx.principal,
                effective_context_id,
                ActionRiskContribution::default(),
                false,
            );
            (assessment.risk_score, assessment.tainted_dataflow)
        } else {
            (0, false)
        };
        let pipeline_risk_floor =
            if executed_taint.untrusted_input && executed_taint.sensitive_access {
                gap_sec::session_risk::RULE_OF_TWO_HIGH_RISK_SCORE
            } else {
                0
            };

        // Reverse order rollback using a fresh non-cancelled CancellationToken (`FLOW-011`, `RUN-074`).
        for (rev_idx, rec) in completed.iter().rev().enumerate() {
            let comp_args = build_compensation_arguments(
                &ctx.snapshot.schema,
                &rec.compensate_operation,
                rec.compensation_token.as_deref(),
                &rec.resolved_args,
                saga_id,
                &rec.step_id,
            );
            let comp_side_effect = rec.comp_side_effect;
            let mut comp_res = ResourceAttributes::operation(
                &rec.compensate_operation,
                ctx.snapshot.tenant_id.clone(),
                &rec.comp_branch,
                rec.comp_trust_tier,
                comp_side_effect,
            );
            comp_res.status = rec.comp_status;
            if !rec.comp_group.is_empty() {
                comp_res.group = rec.comp_group.clone();
            }
            comp_res.classification = rec.classification.clone();

            let comp_proof = lookup_comp_approval_proof(ctx, &rec.compensate_operation).cloned();
            let (approved, approver_is_different) = match comp_proof {
                Some(ref proof) => (
                    true,
                    proof.decided_by != ctx.principal.id
                        && !ctx.delegators.iter().any(|d| d.id == proof.decided_by)
                        && !ctx
                            .principal
                            .delegation
                            .iter()
                            .any(|d| d.id == proof.decided_by),
                ),
                None => (false, false),
            };
            let comp_tainted =
                rec.tainted_dataflow || live_tainted || executed_taint.untrusted_input;
            let comp_risk = rec.risk_score.max(live_risk_score).max(pipeline_risk_floor);
            let comp_ctx = AuthzContext {
                tenant: ctx.snapshot.tenant_id.clone(),
                time: self.deps.clock.unix_millis(),
                hop: 0,
                risk_score: comp_risk,
                approved,
                approver_is_different,
                tainted_dataflow: comp_tainted,
                is_compensation: true,
                scopes: ctx.principal.scopes.clone(),
            };
            let four_eyes = ctx.four_eyes
                || comp_tainted
                || comp_risk >= 100
                || matches!(
                    comp_side_effect,
                    SideEffectLevel::Irreversible | SideEffectLevel::Unknown
                );

            let comp_req = MutationExecutionRequest {
                tenant_scope: tenant_scope.clone(),
                request_id: format!("{saga_id}:comp:{}:{rev_idx}", rec.step_id),
                principal: ctx.principal.clone(),
                delegators: ctx.delegators.clone(),
                resource: comp_res,
                authz_context: comp_ctx,
                target_branch: rec.comp_branch.clone(),
                operation: rec.compensate_operation.clone(),
                arguments: comp_args,
                side_effect: comp_side_effect,
                compensate_operation: None,
                connector_supports_idempotency: rec.comp_supports_idempotency,
                connector_supports_dry_run: false,
                dry_run: false,
                four_eyes,
                idempotency_key: Some(bound_idempotency_key(&rec.forward_idem_key, "comp")),
                approval_proof: comp_proof,
                auto_approve_policies: self.deps.auto_approve_policies.clone(),
                deadline_ms: 5_000,
                remaining_cost_units: plan_remaining_cost_units(&ctx.plan.cost),
                is_compensation: true,
                approval_claim: None,
                cancel: CancellationToken::new(),
            };
            let target = RegistryMutationTarget {
                registry: &self.deps.registry,
                branch_uid: rec.comp_branch_uid,
                invoked: Arc::new(AtomicBool::new(false)),
            };

            let comp_failure_msg = match mut_pipeline.execute(comp_req, &target).await {
                Ok(
                    MutationExecutionResult::Applied { .. }
                    | MutationExecutionResult::DryRun { .. },
                ) => None,
                Ok(
                    MutationExecutionResult::ApprovalRequired { .. }
                    | MutationExecutionResult::ApprovalDeferred,
                ) => Some("compensation requires human approval".to_owned()),
                Err(err) => Some(sanitize_connector_message(err.message(), &[])),
            };

            if let Some(sanitized) = comp_failure_msg {
                let _ = audit.append_chain(
                    &AuditChain::Tenant(tenant_scope.clone()),
                    &AuditEntry {
                        ts: self.deps.clock.now_timestamp(),
                        actor_chain: vec![ctx.principal.id.clone()],
                        action: rec.compensate_operation.clone(),
                        resource: rec.operation.clone(),
                        decision: "COMPENSATION_FAILED".to_owned(),
                        details_json: serde_json::json!({
                            "saga_id": saga_id,
                            "step_id": rec.step_id,
                            "needs_manual_intervention": true,
                            "reason": sanitized,
                        })
                        .to_string(),
                    },
                );
                self.deps.alert_sink.alert_manual_intervention(
                    ctx.snapshot.tenant_id.as_str(),
                    saga_id,
                    &rec.step_id,
                    &sanitized,
                );
                let msg = format!(
                    "saga rollback needs_manual_intervention on step `{}`: {sanitized}",
                    rec.step_id
                );
                let bounded: String = msg.chars().take(300).collect();
                top_errors.push(GraphqlError::new(ErrorCode::BranchError, bounded));
            }
        }
    }
}

fn build_compensation_arguments(
    schema: &apollo_compiler::Schema,
    comp_op_name: &str,
    compensation_token: Option<&str>,
    resolved_args: &serde_json::Value,
    saga_id: &str,
    step_id: &str,
) -> serde_json::Value {
    let short_name = comp_op_name
        .split_once('.')
        .map_or(comp_op_name, |(_, n)| n);
    let mut_ty = schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    if let Some(apollo_compiler::schema::ExtendedType::Object(obj)) = schema.types.get(mut_ty)
        && let Some(field_def) = obj.fields.get(short_name)
    {
        if let Some(input_arg) = field_def
            .arguments
            .iter()
            .find(|a| a.name.as_str() == "input")
        {
            let input_ty_name = input_arg.ty.inner_named_type().as_str();
            let mut key_name = "compensation_token";
            if let Some(apollo_compiler::schema::ExtendedType::InputObject(inp_obj)) =
                schema.types.get(input_ty_name)
                && !inp_obj.fields.contains_key("compensation_token")
                && inp_obj.fields.contains_key("compensationToken")
            {
                key_name = "compensationToken";
            }
            return serde_json::json!({
                "input": {
                    key_name: compensation_token,
                }
            });
        }
        if field_def
            .arguments
            .iter()
            .any(|a| a.name.as_str() == "compensation_token")
        {
            return serde_json::json!({
                "compensation_token": compensation_token,
                "originalArguments": resolved_args,
                "sagaId": saga_id,
                "stepId": step_id,
            });
        }
    }
    serde_json::json!({
        "compensationToken": compensation_token,
        "originalArguments": resolved_args,
        "sagaId": saga_id,
        "stepId": step_id,
    })
}

fn check_wave_deadline(
    deadline: Instant,
    limits: &crate::exec::ExecLimits,
    wave_steps: &[PipelineStepPlan],
) -> Result<(), GraphqlError> {
    let first_id = wave_steps
        .first()
        .map_or("pipeline", |s| s.step_id.as_str());
    let now = Instant::now();
    let Some(remaining) = deadline.checked_duration_since(now) else {
        return Err(
            GraphqlError::new(ErrorCode::DeadlineExceeded, "pipeline deadline exceeded")
                .with_path(vec![PathSegment::Field(first_id.to_owned())]),
        );
    };
    if remaining.is_zero() {
        return Err(
            GraphqlError::new(ErrorCode::DeadlineExceeded, "pipeline deadline exceeded")
                .with_path(vec![PathSegment::Field(first_id.to_owned())]),
        );
    }
    let frac = limits.margin_fraction.clamp(0.0, 1.0);
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let frac_nanos = ((remaining.as_nanos() as f64) * frac).round() as u128;
    let frac_margin = Duration::from_nanos(u64::try_from(frac_nanos).unwrap_or(u64::MAX));
    let margin = limits.margin_floor.max(frac_margin);
    if remaining <= margin {
        return Err(GraphqlError::new(
            ErrorCode::DeadlineExceeded,
            "remaining request budget does not cover wave safety margin",
        )
        .with_path(vec![PathSegment::Field(first_id.to_owned())]));
    }
    Ok(())
}

fn remap_branch_timeout_if_request_deadline(
    err: GraphqlError,
    request_deadline_bound: bool,
    request_deadline: Instant,
    limits: &crate::exec::ExecLimits,
    step: &PipelineStepPlan,
) -> GraphqlError {
    if err.code() != ErrorCode::BranchTimeout {
        return err;
    }
    if !request_deadline_bound
        && check_wave_deadline(request_deadline, limits, std::slice::from_ref(step)).is_ok()
    {
        return err;
    }
    let mut remapped = GraphqlError::new(
        ErrorCode::DeadlineExceeded,
        "pipeline request deadline exceeded",
    );
    if let Some(path) = err.path {
        remapped = remapped.with_path(path);
    }
    if let Some(retry) = err.extensions.retry {
        remapped = remapped.with_retry(retry);
    }
    remapped
}

pub(super) fn resolve_step_base_variables(
    step: &PipelineStepPlan,
    outer_variables: &serde_json::Map<String, serde_json::Value>,
) -> Result<serde_json::Map<String, serde_json::Value>, GraphqlError> {
    let mut out = serde_json::Map::new();
    if let Some(arg_val) = step.step_variables.get("__variables__") {
        match resolve_arg_value_against_vars(arg_val, outer_variables)? {
            Some(serde_json::Value::Object(map)) => {
                for (k, v) in map {
                    out.insert(k, v);
                }
            }
            Some(serde_json::Value::Null) | None => {}
            Some(_) => {
                return Err(GraphqlError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "step `{}` variables must resolve to a JSON object",
                        step.step_id
                    ),
                ));
            }
        }
    }
    for (k, arg_val) in &step.step_variables {
        if k == "__variables__" {
            continue;
        }
        if let Some(resolved) = resolve_arg_value_against_vars(arg_val, outer_variables)? {
            out.insert(k.clone(), resolved);
        }
    }
    Ok(out)
}

fn resolve_arg_value_against_vars(
    arg_val: &ArgValue,
    outer_variables: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<serde_json::Value>, GraphqlError> {
    match arg_val {
        ArgValue::Literal(v) => Ok(Some(v.clone())),
        ArgValue::Variable(name) => Ok(outer_variables.get(name).cloned()),
        ArgValue::List(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for item in items {
                arr.push(
                    resolve_arg_value_against_vars(item, outer_variables)?
                        .unwrap_or(serde_json::Value::Null),
                );
            }
            Ok(Some(serde_json::Value::Array(arr)))
        }
        ArgValue::Object(entries) => {
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                if let Some(resolved) = resolve_arg_value_against_vars(v, outer_variables)? {
                    map.insert(k.clone(), resolved);
                }
            }
            Ok(Some(serde_json::Value::Object(map)))
        }
    }
}

fn lookup_root_mutation_field<'a>(
    schema: &'a apollo_compiler::Schema,
    operation_name: &str,
) -> Option<&'a FieldDefinition> {
    let mut_root = schema
        .root_operation(OperationType::Mutation)
        .map_or("Mutation", |n| n.as_str());
    match schema.types.get(mut_root)? {
        ExtendedType::Object(obj) => obj.fields.get(operation_name).map(|c| &*c.node),
        ExtendedType::Interface(iface) => iface.fields.get(operation_name).map(|c| &*c.node),
        _ => None,
    }
}

fn bind_mutate_arguments(
    m_node: &MutateNode,
    field_def: &FieldDefinition,
    schema: &apollo_compiler::Schema,
    variables: &serde_json::Map<String, serde_json::Value>,
) -> Result<serde_json::Map<String, serde_json::Value>, GraphqlError> {
    let mut bound = serde_json::Map::new();
    for arg_def in &field_def.arguments {
        let arg_name = arg_def.name.as_str();
        if let Some(plan_arg) = m_node.arguments.get(arg_name) {
            if let Some(v) = bind_arg_value(
                plan_arg,
                Some(&arg_def.ty),
                arg_def.default_value.as_deref(),
                schema,
                variables,
                arg_name,
            )? {
                bound.insert(arg_name.to_owned(), v);
            }
        } else if let Some(def_ast) = arg_def.default_value.as_deref() {
            bound.insert(arg_name.to_owned(), ast_default_to_json(def_ast)?);
        } else if arg_def.ty.is_non_null() {
            return Err(GraphqlError::new(
                ErrorCode::ValidationError,
                format!(
                    "missing required argument `{arg_name}` on `Mutation.{}`",
                    m_node.operation
                ),
            ));
        }
    }
    for (k, v) in &m_node.arguments {
        if !bound.contains_key(k)
            && !field_def.arguments.iter().any(|a| a.name.as_str() == k)
            && let Some(val) = bind_arg_value(v, None, None, schema, variables, k)?
        {
            bound.insert(k.clone(), val);
        }
    }
    Ok(bound)
}

#[derive(Debug)]
struct PipelinePiiRedactor<'a> {
    inner: &'a dyn ResponseRedactor,
    has_pii_scope: bool,
    poly_rules: &'a PolymorphicDenyRules,
    forbidden_paths: crate::lockfree::LockFreeLog<Vec<PathSegment>>,
}

impl ResponseRedactor for PipelinePiiRedactor<'_> {
    fn redact_field(
        &self,
        snapshot: &Snapshot,
        parent_type: &str,
        field_name: &str,
        path: &[PathSegment],
        value: serde_json::Value,
    ) -> Option<serde_json::Value> {
        if self
            .poly_rules
            .denied_fields
            .contains(&(parent_type.to_owned(), field_name.to_owned()))
            || self
                .poly_rules
                .parent_fail_closed
                .contains(&(parent_type.to_owned(), field_name.to_owned()))
        {
            self.forbidden_paths.insert_unique(path.to_vec());
            return Some(serde_json::Value::Null);
        }
        let val = self
            .inner
            .redact_field(snapshot, parent_type, field_name, path, value)?;
        if !self.has_pii_scope && schema_field_is_pii(&snapshot.schema, parent_type, field_name) {
            return Some(serde_json::Value::String("***".to_owned()));
        }
        Some(val)
    }
}

fn principal_has_pii_read(principal: &Principal, delegators: &[Principal]) -> bool {
    principal.scopes.contains("pii:read")
        && delegators.iter().all(|d| d.scopes.contains("pii:read"))
        && (principal.delegation.is_empty() || !delegators.is_empty())
}

fn schema_field_is_pii(
    schema: &apollo_compiler::Schema,
    parent_type: &str,
    field_name: &str,
) -> bool {
    lookup_type_field_matches(schema, parent_type, field_name)
        .into_iter()
        .any(|m| field_def_classification(m.field_def) == "pii")
}

fn validated_effective_types<'a, 'b>(
    schema: &'a apollo_compiler::Schema,
    candidate_types: &[&'b str],
    map: &serde_json::Map<String, serde_json::Value>,
) -> Vec<&'b str>
where
    'a: 'b,
{
    if let Some(serde_json::Value::String(rt)) = map.get("__typename")
        && let Some((key, ExtendedType::Object(_))) = schema.types.get_key_value(rt.as_str())
        && candidate_types
            .iter()
            .any(|ct| schema_type_matches(schema, ct, key.as_str()))
    {
        return vec![key.as_str()];
    }
    candidate_types.to_vec()
}

fn collect_candidate_child_types<'a>(
    schema: &'a apollo_compiler::Schema,
    candidate_types: &[&str],
    field_name: &str,
) -> Vec<&'a str> {
    let mut out = Vec::new();
    for &ty in candidate_types {
        for m in lookup_type_field_matches(schema, ty, field_name) {
            let child_ty = m.field_def.ty.inner_named_type().as_str();
            if !out.contains(&child_ty) {
                out.push(child_ty);
            }
        }
    }
    out
}

#[cfg(test)]
fn redact_unselected_mutation_pii(
    schema: &apollo_compiler::Schema,
    type_name: &str,
    value: &serde_json::Value,
    depth: usize,
) -> serde_json::Value {
    redact_unselected_mutation_pii_types(schema, &[type_name], value, depth)
}

fn redact_unselected_mutation_pii_types(
    schema: &apollo_compiler::Schema,
    candidate_types: &[&str],
    value: &serde_json::Value,
    depth: usize,
) -> serde_json::Value {
    if depth > 32 {
        return value.clone();
    }
    match value {
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| {
                    redact_unselected_mutation_pii_types(schema, candidate_types, item, depth + 1)
                })
                .collect(),
        ),
        serde_json::Value::Object(map) => {
            let effective_types = validated_effective_types(schema, candidate_types, map);
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "__typename" {
                    if let serde_json::Value::String(rt) = v
                        && matches!(schema.types.get(rt.as_str()), Some(ExtendedType::Object(_)))
                        && candidate_types
                            .iter()
                            .any(|ct| schema_type_matches(schema, ct, rt.as_str()))
                    {
                        out.insert(k.clone(), v.clone());
                    } else if candidate_types.len() == 1
                        && matches!(
                            schema.types.get(candidate_types[0]),
                            Some(ExtendedType::Object(_))
                        )
                    {
                        out.insert(
                            k.clone(),
                            serde_json::Value::String(candidate_types[0].to_owned()),
                        );
                    }
                    continue;
                }
                if effective_types
                    .iter()
                    .any(|et| schema_field_is_pii(schema, et, k))
                {
                    out.insert(k.clone(), serde_json::Value::String("***".to_owned()));
                } else {
                    let child_tys = collect_candidate_child_types(schema, &effective_types, k);
                    let next_val = if child_tys.is_empty() {
                        redact_unselected_mutation_pii_types(schema, &effective_types, v, depth + 1)
                    } else {
                        redact_unselected_mutation_pii_types(schema, &child_tys, v, depth + 1)
                    };
                    out.insert(k.clone(), next_val);
                }
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

fn project_mutation_result_with_pii(
    schema: &apollo_compiler::Schema,
    parent_type: &str,
    raw: &serde_json::Value,
    selections: &[SelectionField],
    step_vars: &serde_json::Map<String, serde_json::Value>,
    has_pii_scope: bool,
) -> Result<serde_json::Value, GraphqlError> {
    project_mutation_result_with_pii_types(
        schema,
        &[parent_type],
        raw,
        selections,
        step_vars,
        has_pii_scope,
    )
}

fn project_mutation_result_with_pii_types(
    schema: &apollo_compiler::Schema,
    candidate_types: &[&str],
    raw: &serde_json::Value,
    selections: &[SelectionField],
    step_vars: &serde_json::Map<String, serde_json::Value>,
    has_pii_scope: bool,
) -> Result<serde_json::Value, GraphqlError> {
    if selections.is_empty() {
        if has_pii_scope {
            return Ok(raw.clone());
        }
        return Ok(redact_unselected_mutation_pii_types(
            schema,
            candidate_types,
            raw,
            0,
        ));
    }
    match raw {
        serde_json::Value::Object(map) => {
            let effective_types = validated_effective_types(schema, candidate_types, map);
            let resolved_concrete = if effective_types.len() == 1
                && matches!(
                    schema.types.get(effective_types[0]),
                    Some(ExtendedType::Object(_))
                ) {
                Some(effective_types[0])
            } else {
                None
            };
            let mut merged: Vec<(&str, &str, Vec<SelectionField>)> =
                Vec::with_capacity(selections.len());
            for sel in selections {
                if !eval_directives_included(&sel.directives, step_vars)? {
                    continue;
                }
                if let Some(ref tc) = sel.type_condition {
                    if let Some(rt) = resolved_concrete {
                        if !schema_type_matches(schema, tc, rt) {
                            continue;
                        }
                    } else if !effective_types.iter().any(|et| {
                        schema_type_matches(schema, et, tc) || schema_type_matches(schema, tc, et)
                    }) {
                        continue;
                    }
                }
                if sel.name != "__typename" {
                    let matches_any =
                        effective_types
                            .iter()
                            .any(|et| match schema.types.get(*et) {
                                Some(ExtendedType::Object(obj)) => {
                                    obj.fields.contains_key(sel.name.as_str())
                                }
                                _ => true,
                            });
                    if !matches_any {
                        continue;
                    }
                }
                let rkey = sel.response_key();
                if let Some(existing) = merged.iter_mut().find(|(ek, _, _)| *ek == rkey) {
                    existing.2.extend(sel.children.iter().cloned());
                } else {
                    merged.push((rkey, sel.name.as_str(), sel.children.clone()));
                }
            }

            let mut out = serde_json::Map::new();
            for (rkey, fname, children) in merged {
                if fname == "__typename" {
                    let tval = resolved_concrete.map_or(serde_json::Value::Null, |rt| {
                        serde_json::Value::String(rt.to_owned())
                    });
                    out.insert(rkey.to_owned(), tval);
                    continue;
                }
                if !has_pii_scope
                    && effective_types
                        .iter()
                        .any(|et| schema_field_is_pii(schema, et, fname))
                {
                    out.insert(rkey.to_owned(), serde_json::Value::String("***".to_owned()));
                    continue;
                }
                let val = map.get(fname).cloned().unwrap_or(serde_json::Value::Null);
                let projected = if children.is_empty() {
                    val
                } else {
                    let child_tys = collect_candidate_child_types(schema, &effective_types, fname);
                    if child_tys.is_empty() {
                        project_mutation_result_with_pii_types(
                            schema,
                            &effective_types,
                            &val,
                            &children,
                            step_vars,
                            has_pii_scope,
                        )?
                    } else {
                        project_mutation_result_with_pii_types(
                            schema,
                            &child_tys,
                            &val,
                            &children,
                            step_vars,
                            has_pii_scope,
                        )?
                    }
                };
                out.insert(rkey.to_owned(), projected);
            }
            Ok(serde_json::Value::Object(out))
        }
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(project_mutation_result_with_pii_types(
                    schema,
                    candidate_types,
                    item,
                    selections,
                    step_vars,
                    has_pii_scope,
                )?);
            }
            Ok(serde_json::Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_polymorphic_denies_to_value(
    schema: &apollo_compiler::Schema,
    parent_type: &str,
    selections: &[SelectionField],
    rules: &PolymorphicDenyRules,
    raw: Option<&serde_json::Value>,
    value: &mut serde_json::Value,
    path: &mut Vec<PathSegment>,
    errors: &mut Vec<GraphqlError>,
    emitted_error_keys: &mut BTreeSet<(String, String, String)>,
) {
    if rules.denied_fields.is_empty() && rules.parent_fail_closed.is_empty() {
        return;
    }
    match value {
        serde_json::Value::Array(items) => {
            let raw_items = raw.and_then(|r| r.as_array());
            for (idx, item) in items.iter_mut().enumerate() {
                path.push(PathSegment::Index(idx));
                apply_polymorphic_denies_to_value(
                    schema,
                    parent_type,
                    selections,
                    rules,
                    raw_items.and_then(|arr| arr.get(idx)),
                    item,
                    path,
                    errors,
                    emitted_error_keys,
                );
                path.pop();
            }
        }
        serde_json::Value::Object(map) => {
            let raw_map = raw.and_then(|r| r.as_object());
            let resolved_concrete: Option<String> = raw_map
                .and_then(|rm| rm.get("__typename"))
                .or_else(|| map.get("__typename"))
                .and_then(|v| v.as_str())
                .filter(|rt| {
                    matches!(schema.types.get(*rt), Some(ExtendedType::Object(_)))
                        && schema_type_matches(schema, parent_type, rt)
                })
                .map(str::to_owned)
                .or_else(|| {
                    matches!(schema.types.get(parent_type), Some(ExtendedType::Object(_)))
                        .then(|| parent_type.to_owned())
                });
            let parent_is_polymorphic = matches!(
                schema.types.get(parent_type),
                Some(ExtendedType::Interface(_) | ExtendedType::Union(_))
            );
            for sel in selections {
                if sel.name == "__typename" {
                    continue;
                }
                let rkey = sel.response_key();
                if !map.contains_key(rkey) {
                    continue;
                }
                if let Some(ref rt) = resolved_concrete {
                    if sel
                        .type_condition
                        .as_deref()
                        .is_some_and(|tc| !schema_type_matches(schema, tc, rt))
                    {
                        continue;
                    }
                    if rules
                        .denied_fields
                        .contains(&(rt.clone(), sel.name.clone()))
                    {
                        map.insert(rkey.to_owned(), serde_json::Value::Null);
                        path.push(PathSegment::Field(rkey.to_owned()));
                        let pkey = format!("{path:?}");
                        if emitted_error_keys.insert((pkey, rt.clone(), sel.name.clone())) {
                            errors.push(
                                GraphqlError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE)
                                    .with_path(path.clone()),
                            );
                        }
                        path.pop();
                        continue;
                    }
                    if !sel.children.is_empty()
                        && let Some(child_val) = map.get_mut(rkey)
                    {
                        let child_ty = lookup_type_field_matches(schema, rt, &sel.name)
                            .into_iter()
                            .next()
                            .map_or(parent_type, |m| m.field_def.ty.inner_named_type().as_str());
                        path.push(PathSegment::Field(rkey.to_owned()));
                        apply_polymorphic_denies_to_value(
                            schema,
                            child_ty,
                            &sel.children,
                            rules,
                            raw_map.and_then(|rm| rm.get(sel.name.as_str())),
                            child_val,
                            path,
                            errors,
                            emitted_error_keys,
                        );
                        path.pop();
                    }
                } else if parent_is_polymorphic {
                    let should_fail_closed = rules
                        .parent_fail_closed
                        .contains(&(parent_type.to_owned(), sel.name.clone()))
                        || sel.type_condition.as_deref().is_some_and(|tc| {
                            rules
                                .denied_fields
                                .contains(&(tc.to_owned(), sel.name.clone()))
                        })
                        || lookup_type_field_matches(schema, parent_type, &sel.name)
                            .iter()
                            .any(|m| {
                                rules
                                    .denied_fields
                                    .contains(&(m.owner_type_name.to_owned(), sel.name.clone()))
                            });
                    if should_fail_closed {
                        map.insert(rkey.to_owned(), serde_json::Value::Null);
                        path.push(PathSegment::Field(rkey.to_owned()));
                        let pkey = format!("{path:?}");
                        if emitted_error_keys.insert((
                            pkey,
                            parent_type.to_owned(),
                            sel.name.clone(),
                        )) {
                            errors.push(
                                GraphqlError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE)
                                    .with_path(path.clone()),
                            );
                        }
                        path.pop();
                    } else if !sel.children.is_empty()
                        && let Some(child_val) = map.get_mut(rkey)
                    {
                        let lookup_parent = sel.type_condition.as_deref().unwrap_or(parent_type);
                        for m in lookup_type_field_matches(schema, lookup_parent, &sel.name) {
                            let child_ty = m.field_def.ty.inner_named_type().as_str();
                            path.push(PathSegment::Field(rkey.to_owned()));
                            apply_polymorphic_denies_to_value(
                                schema,
                                child_ty,
                                &sel.children,
                                rules,
                                raw_map.and_then(|rm| rm.get(sel.name.as_str())),
                                child_val,
                                path,
                                errors,
                                emitted_error_keys,
                            );
                            path.pop();
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn build_order_by(clauses: &[String]) -> Vec<OrderBy> {
    clauses
        .iter()
        .map(|clause| {
            if let Some(col) = clause.strip_suffix(" DESC") {
                OrderBy {
                    path: col.trim().to_owned(),
                    descending: true,
                }
            } else {
                let col = clause.strip_suffix(" ASC").unwrap_or(clause);
                OrderBy {
                    path: col.trim().to_owned(),
                    descending: false,
                }
            }
        })
        .collect()
}

struct LeafResourceInput<'a> {
    snapshot: &'a Snapshot,
    branch_uid: BranchUid,
    branch_slug: &'a str,
    op_name: &'a str,
    kind: OpKind,
    arguments: &'a BTreeMap<String, ArgValue>,
    step_vars: &'a serde_json::Map<String, serde_json::Value>,
}

fn build_leaf_resource(input: LeafResourceInput<'_>) -> (ResourceAttributes, Option<String>) {
    let branch_desc = input.snapshot.branches.get(&input.branch_uid);
    let op_desc = branch_desc.and_then(|b| {
        b.operations
            .iter()
            .find(|op| op.kind == input.kind && op.id.name() == input.op_name)
    });
    let qualified_id = op_desc
        .map(|o| o.id.as_str().to_owned())
        .unwrap_or_else(|| format!("{}.{}", input.branch_slug, input.op_name));
    let trust = branch_desc.map_or(TrustTier::T0, |b| b.trust);
    let side_effect = op_desc.map_or_else(
        || match input.kind {
            OpKind::Mutation => SideEffectLevel::Unknown,
            OpKind::Query | OpKind::Subscription | OpKind::Task => SideEffectLevel::None,
        },
        |o| o.side_effect.level,
    );
    let mut res = ResourceAttributes::operation(
        qualified_id,
        input.snapshot.tenant_id.clone(),
        branch_desc.map_or(input.branch_slug, |b| b.id.as_str()),
        trust,
        side_effect,
    );
    if let Some(bd) = branch_desc {
        res.status = bd.status;
    }
    if let Some(od) = op_desc {
        res.group = od.group.to_string();
    }
    let root_field_def = match input.kind {
        OpKind::Query => lookup_root_query_field(&input.snapshot.schema, input.op_name),
        OpKind::Mutation => lookup_root_mutation_field(&input.snapshot.schema, input.op_name),
        _ => None,
    };
    res.classification = root_field_def.map_or_else(
        || "normal".to_owned(),
        |fd| field_and_return_type_classification(&input.snapshot.schema, fd),
    );
    res.space = extract_vector_space_from_args(input.arguments, input.step_vars);

    let return_ty = root_field_def.map(|f| f.ty.inner_named_type().as_str().to_owned());
    (res, return_ty)
}

fn extract_vector_space_from_args(
    arguments: &BTreeMap<String, ArgValue>,
    step_vars: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    if let Some(space_arg) = arguments.get("space")
        && let Ok(Some(serde_json::Value::String(s))) =
            resolve_arg_value_against_vars(space_arg, step_vars)
    {
        return Some(s);
    }
    if let Some(input_arg) = arguments.get("input")
        && let Ok(Some(serde_json::Value::Object(map))) =
            resolve_arg_value_against_vars(input_arg, step_vars)
        && let Some(serde_json::Value::String(s)) = map.get("space")
    {
        return Some(s.clone());
    }
    if arguments.contains_key("__variables__") {
        if let Some(serde_json::Value::String(s)) = step_vars.get("space") {
            return Some(s.clone());
        }
        if let Some(serde_json::Value::Object(map)) = step_vars.get("input")
            && let Some(serde_json::Value::String(s)) = map.get("space")
        {
            return Some(s.clone());
        }
    }
    None
}

struct TypeFieldMatch<'a> {
    owner_type_name: &'a str,
    owner_type_class: String,
    is_abstract: bool,
    field_def: &'a FieldDefinition,
}

fn lookup_type_field_matches<'a>(
    schema: &'a apollo_compiler::Schema,
    parent_type: &str,
    field_name: &str,
) -> Vec<TypeFieldMatch<'a>> {
    let mut matches = Vec::new();
    match schema.types.get(parent_type) {
        Some(ExtendedType::Object(obj)) => {
            if let Some(f) = obj.fields.get(field_name) {
                matches.push(TypeFieldMatch {
                    owner_type_name: obj.name.as_str(),
                    owner_type_class: schema_directives_classification(&obj.directives),
                    is_abstract: false,
                    field_def: &f.node,
                });
            }
        }
        Some(ExtendedType::Interface(iface)) => {
            let mut iface_names = std::collections::BTreeSet::new();
            iface_names.insert(iface.name.as_str());
            loop {
                let before = iface_names.len();
                for ext in schema.types.values() {
                    if let ExtendedType::Interface(sub) = ext
                        && sub
                            .implements_interfaces
                            .iter()
                            .any(|p| iface_names.contains(p.name.as_str()))
                    {
                        iface_names.insert(sub.name.as_str());
                    }
                }
                if iface_names.len() == before {
                    break;
                }
            }
            for iname in &iface_names {
                if let Some(ExtendedType::Interface(if_ty)) = schema.types.get(*iname)
                    && let Some(f) = if_ty.fields.get(field_name)
                {
                    matches.push(TypeFieldMatch {
                        owner_type_name: if_ty.name.as_str(),
                        owner_type_class: schema_directives_classification(&if_ty.directives),
                        is_abstract: true,
                        field_def: &f.node,
                    });
                }
            }
            for ext in schema.types.values() {
                if let ExtendedType::Object(obj) = ext
                    && obj
                        .implements_interfaces
                        .iter()
                        .any(|p| iface_names.contains(p.name.as_str()))
                    && let Some(f) = obj.fields.get(field_name)
                {
                    matches.push(TypeFieldMatch {
                        owner_type_name: obj.name.as_str(),
                        owner_type_class: schema_directives_classification(&obj.directives),
                        is_abstract: false,
                        field_def: &f.node,
                    });
                }
            }
        }
        Some(ExtendedType::Union(union_ty)) => {
            let union_class = schema_directives_classification(&union_ty.directives);
            for member in &union_ty.members {
                if let Some(ExtendedType::Object(obj)) = schema.types.get(member.name.as_str())
                    && let Some(f) = obj.fields.get(field_name)
                {
                    let obj_class = schema_directives_classification(&obj.directives);
                    matches.push(TypeFieldMatch {
                        owner_type_name: obj.name.as_str(),
                        owner_type_class: combine_classification(&union_class, &obj_class),
                        is_abstract: false,
                        field_def: &f.node,
                    });
                }
            }
        }
        _ => {}
    }
    matches
}

fn principal_to_store_caller(principal: &Principal) -> gap_store::Caller {
    let mut caller = gap_store::Caller::new(&principal.id);
    if let Some(val) = principal
        .attrs
        .get("groups")
        .or_else(|| principal.attrs.get("group"))
    {
        match val {
            AttrValue::Text(s) => {
                caller.groups.insert(s.clone());
            }
            AttrValue::List(items) => {
                for item in items {
                    caller.groups.insert(item.clone());
                }
            }
            AttrValue::Bool(_) | AttrValue::Int(_) => {}
        }
    }
    caller
}

fn combine_multi_leaf_outcomes(
    outcomes: Vec<(String, StepRunOutcome)>,
    _sequential: bool,
    approval_gate: Option<&crate::mutate::ApprovalGate>,
    tenant_scope: &gap_core::ids::TenantScope,
    principal_id: &str,
) -> StepRunOutcome {
    let mut merged_obj = serde_json::Map::new();
    let mut errors = Vec::new();
    let mut actual_cost: u64 = 0;
    let mut completed_mutations = Vec::new();
    let mut approval_required = None;
    let mut approval_deferred = false;
    let mut used_approval_proof = None;
    let mut touched_ops = Vec::new();
    let mut executed_ops = Vec::new();
    let mut active_step_vars = Vec::new();
    let mut had_failed = false;
    let mut had_canceled = false;
    let mut completed_leaf_outcomes: BTreeMap<String, super::PriorLeafOutcome> = BTreeMap::new();

    for (slot, out) in outcomes {
        match out {
            StepRunOutcome::Canceled {
                errors: e,
                actual_cost: c,
                touched_ops: t,
                executed_ops: ex,
                completed_mutations: m,
                used_approval_proof: p,
                active_step_vars: av,
            } => {
                had_canceled = true;
                errors.extend(e);
                actual_cost = actual_cost.saturating_add(c);
                touched_ops.extend(t);
                executed_ops.extend(ex);
                completed_mutations.extend(m);
                if p.is_some() && used_approval_proof.is_none() {
                    used_approval_proof = p;
                }
                active_step_vars.extend(av);
            }
            StepRunOutcome::Failed {
                errors: e,
                actual_cost: c,
                touched_ops: t,
                executed_ops: ex,
                completed_mutations: m,
                used_approval_proof: p,
                active_step_vars: av,
            } => {
                had_failed = true;
                errors.extend(e);
                actual_cost = actual_cost.saturating_add(c);
                touched_ops.extend(t);
                executed_ops.extend(ex);
                completed_mutations.extend(m);
                if p.is_some() && used_approval_proof.is_none() {
                    used_approval_proof = p;
                }
                active_step_vars.extend(av);
            }
            StepRunOutcome::Executed(boxed_ok) => {
                let ok = *boxed_ok;
                actual_cost = actual_cost.saturating_add(ok.actual_cost);
                errors.extend(ok.errors.iter().cloned());
                completed_mutations.extend(ok.completed_mutations.iter().cloned());
                let leaf_touched = ok.touched_ops.clone();
                touched_ops.extend(ok.touched_ops.iter().cloned());
                executed_ops.extend(ok.touched_ops);
                active_step_vars.extend(ok.active_step_vars);
                completed_leaf_outcomes.extend(ok.completed_leaf_outcomes);
                if ok.used_approval_proof.is_some() && used_approval_proof.is_none() {
                    used_approval_proof = ok.used_approval_proof.clone();
                }
                if ok.approval_required.is_some() && approval_required.is_none() {
                    approval_required = ok.approval_required;
                    continue;
                }
                if ok.approval_deferred {
                    approval_deferred = true;
                    continue;
                }
                if !ok.skipped {
                    completed_leaf_outcomes.insert(
                        slot,
                        super::PriorLeafOutcome {
                            data: ok.data.clone(),
                            errors: ok.errors,
                            actual_cost: ok.actual_cost,
                            completed_mutations: ok.completed_mutations,
                            used_approval_proof: ok.used_approval_proof,
                            touched_ops: leaf_touched,
                        },
                    );
                }
                if let Some(serde_json::Value::Object(map)) = ok.data {
                    for (k, v) in map {
                        merged_obj.insert(k, v);
                    }
                }
            }
        }
    }

    if had_failed {
        if let Some((tid_str, _, _)) = approval_required
            && let Some(gate) = approval_gate
            && let Ok(tid) = tid_str.parse()
        {
            let system_actor = if principal_id == "system:wave-failure" {
                "system:wave-failure-abort"
            } else {
                "system:wave-failure"
            };
            let _ = gate.decide_approval(
                tenant_scope,
                tid,
                system_actor,
                false,
                Some("aborted by sibling leaf failure"),
            );
        }
        return StepRunOutcome::Failed {
            errors,
            actual_cost,
            touched_ops,
            executed_ops,
            completed_mutations,
            used_approval_proof,
            active_step_vars,
        };
    }
    if had_canceled {
        if let Some((tid_str, _, _)) = approval_required
            && let Some(gate) = approval_gate
            && let Ok(tid) = tid_str.parse()
        {
            let system_actor = if principal_id == "system:wave-failure" {
                "system:wave-failure-abort"
            } else {
                "system:wave-failure"
            };
            let _ = gate.decide_approval(
                tenant_scope,
                tid,
                system_actor,
                false,
                Some("aborted by sibling leaf cancellation"),
            );
        }
        return StepRunOutcome::Canceled {
            errors,
            actual_cost,
            touched_ops,
            executed_ops,
            completed_mutations,
            used_approval_proof,
            active_step_vars,
        };
    }

    let is_paused = approval_required.is_some() || approval_deferred;
    StepRunOutcome::Executed(Box::new(StepRunSuccess {
        data: if is_paused {
            None
        } else {
            Some(serde_json::Value::Object(merged_obj))
        },
        errors,
        actual_cost,
        completed_mutations,
        approval_required,
        approval_deferred,
        used_approval_proof,
        skipped: false,
        touched_ops,
        completed_leaf_outcomes: if is_paused {
            completed_leaf_outcomes
        } else {
            BTreeMap::new()
        },
        active_step_vars,
    }))
}

fn count_mutate_leaves(node: &PlanNode) -> usize {
    match node {
        PlanNode::Mutate(_) => 1,
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            nodes.iter().map(count_mutate_leaves).sum()
        }
        PlanNode::DataflowBind(b) => count_mutate_leaves(&b.child),
        PlanNode::BatchBind(b) => count_mutate_leaves(&b.child),
        PlanNode::Flatten { child, .. } => count_mutate_leaves(child),
        PlanNode::Gate(g) => count_mutate_leaves(&g.child),
        PlanNode::Fetch(_)
        | PlanNode::Traverse(_)
        | PlanNode::Join(_)
        | PlanNode::DataflowPipeline(_) => 0,
    }
}

pub(super) fn eval_directives_included_with_bound_vars(
    directives: &[gap_plan::SelectionDirective],
    variables: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
) -> Result<bool, GraphqlError> {
    if directives.is_empty() {
        return Ok(true);
    }
    if bound_vars.is_empty() {
        return eval_directives_included(directives, variables);
    }
    let mut included = true;
    for dir in directives {
        if let ArgValue::Variable(var_name) = &dir.if_arg
            && bound_vars.contains(var_name.as_str())
        {
            continue;
        }
        if !eval_directives_included(std::slice::from_ref(dir), variables)? {
            included = false;
        }
    }
    Ok(included)
}

fn has_any_active_leaf(
    node: &PlanNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
) -> bool {
    match node {
        PlanNode::Fetch(f) => {
            eval_directives_included_with_bound_vars(&f.directives, step_vars, bound_vars)
                .unwrap_or(true)
        }
        PlanNode::Mutate(m) => {
            eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                .unwrap_or(true)
        }
        PlanNode::Traverse(t) => {
            eval_directives_included_with_bound_vars(&t.directives, step_vars, bound_vars)
                .unwrap_or(true)
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => nodes
            .iter()
            .any(|c| has_any_active_leaf(c, step_vars, bound_vars)),
        PlanNode::DataflowBind(b) => has_any_active_leaf(&b.child, step_vars, bound_vars),
        PlanNode::BatchBind(b) => has_any_active_leaf(&b.child, step_vars, bound_vars),
        PlanNode::Flatten { child, .. } => has_any_active_leaf(child, step_vars, bound_vars),
        PlanNode::Gate(g) => has_any_active_leaf(&g.child, step_vars, bound_vars),
        PlanNode::Join(_) | PlanNode::DataflowPipeline(_) => true,
    }
}

fn node_has_any_schema_root_field(
    snapshot: &Snapshot,
    node: &PlanNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
) -> bool {
    match node {
        PlanNode::Fetch(f) => {
            eval_directives_included_with_bound_vars(&f.directives, step_vars, bound_vars)
                .unwrap_or(true)
                && lookup_root_query_field(&snapshot.schema, &f.operation).is_some()
        }
        PlanNode::Mutate(m) => {
            eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                .unwrap_or(true)
                && lookup_root_mutation_field(&snapshot.schema, &m.operation).is_some()
        }
        PlanNode::Traverse(t) => {
            eval_directives_included_with_bound_vars(&t.directives, step_vars, bound_vars)
                .unwrap_or(true)
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => nodes
            .iter()
            .any(|c| node_has_any_schema_root_field(snapshot, c, step_vars, bound_vars)),
        PlanNode::DataflowBind(b) => {
            node_has_any_schema_root_field(snapshot, &b.child, step_vars, bound_vars)
        }
        PlanNode::BatchBind(b) => {
            node_has_any_schema_root_field(snapshot, &b.child, step_vars, bound_vars)
        }
        PlanNode::Flatten { child, .. } => {
            node_has_any_schema_root_field(snapshot, child, step_vars, bound_vars)
        }
        PlanNode::Gate(g) => {
            node_has_any_schema_root_field(snapshot, &g.child, step_vars, bound_vars)
        }
        PlanNode::Join(_) | PlanNode::DataflowPipeline(_) => false,
    }
}

const fn max_trust(a: TrustTier, b: TrustTier) -> TrustTier {
    match (a, b) {
        (TrustTier::T2, _) | (_, TrustTier::T2) => TrustTier::T2,
        (TrustTier::T1, _) | (_, TrustTier::T1) => TrustTier::T1,
        (TrustTier::T0, TrustTier::T0) => TrustTier::T0,
    }
}

fn binding_matches_leaf(
    bindings: &[ReceiptBranchBinding],
    branch_uid: BranchUid,
    op_name: &str,
) -> bool {
    let uid_str = branch_uid.to_string();
    bindings.iter().any(|b| {
        b.branch_uid == uid_str
            && (b.operation_id == op_name
                || b.operation_id
                    .rsplit_once('.')
                    .is_some_and(|(_, suffix)| suffix == op_name))
    })
}

fn executed_bindings_active_trust_tier(
    snapshot: &Snapshot,
    node: &PlanNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
    bindings: &[ReceiptBranchBinding],
) -> TrustTier {
    match node {
        PlanNode::Fetch(f) => {
            if !binding_matches_leaf(bindings, f.branch_uid, &f.operation)
                || !eval_directives_included_with_bound_vars(&f.directives, step_vars, bound_vars)
                    .unwrap_or(true)
            {
                return TrustTier::T0;
            }
            snapshot
                .branches
                .get(&f.branch_uid)
                .map_or(TrustTier::T0, |b| b.trust)
        }
        PlanNode::Mutate(m) => {
            if !binding_matches_leaf(bindings, m.branch_uid, &m.operation)
                || !eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                    .unwrap_or(true)
            {
                return TrustTier::T0;
            }
            snapshot
                .branches
                .get(&m.branch_uid)
                .map_or(TrustTier::T0, |b| b.trust)
        }
        PlanNode::Traverse(_) | PlanNode::Join(_) | PlanNode::DataflowPipeline(_) => TrustTier::T0,
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            nodes.iter().fold(TrustTier::T0, |acc, c| {
                max_trust(
                    acc,
                    executed_bindings_active_trust_tier(
                        snapshot, c, step_vars, bound_vars, bindings,
                    ),
                )
            })
        }
        PlanNode::DataflowBind(b) => {
            executed_bindings_active_trust_tier(snapshot, &b.child, step_vars, bound_vars, bindings)
        }
        PlanNode::BatchBind(b) => {
            executed_bindings_active_trust_tier(snapshot, &b.child, step_vars, bound_vars, bindings)
        }
        PlanNode::Flatten { child, .. } => {
            executed_bindings_active_trust_tier(snapshot, child, step_vars, bound_vars, bindings)
        }
        PlanNode::Gate(g) => {
            executed_bindings_active_trust_tier(snapshot, &g.child, step_vars, bound_vars, bindings)
        }
    }
}

fn executed_bindings_has_sensitive_field(
    snapshot: &Snapshot,
    node: &PlanNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
    bindings: &[ReceiptBranchBinding],
) -> bool {
    match node {
        PlanNode::Fetch(f) => {
            binding_matches_leaf(bindings, f.branch_uid, &f.operation)
                && eval_directives_included_with_bound_vars(&f.directives, step_vars, bound_vars)
                    .unwrap_or(true)
                && lookup_root_query_field(&snapshot.schema, &f.operation).is_some_and(|fd| {
                    field_and_return_type_is_sensitive(&snapshot.schema, fd)
                        || selection_has_active_sensitive_field(
                            &snapshot.schema,
                            fd.ty.inner_named_type().as_str(),
                            &f.selection,
                            step_vars,
                            bound_vars,
                        )
                })
        }
        PlanNode::Mutate(m) => {
            binding_matches_leaf(bindings, m.branch_uid, &m.operation)
                && eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                    .unwrap_or(true)
                && lookup_root_mutation_field(&snapshot.schema, &m.operation).is_some_and(|fd| {
                    field_and_return_type_is_sensitive(&snapshot.schema, fd)
                        || selection_has_active_sensitive_field(
                            &snapshot.schema,
                            fd.ty.inner_named_type().as_str(),
                            &m.selection,
                            step_vars,
                            bound_vars,
                        )
                })
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => nodes.iter().any(|c| {
            executed_bindings_has_sensitive_field(snapshot, c, step_vars, bound_vars, bindings)
        }),
        PlanNode::Join(j) => {
            executed_bindings_has_sensitive_field(snapshot, &j.lhs, step_vars, bound_vars, bindings)
                || executed_bindings_has_sensitive_field(
                    snapshot, &j.rhs, step_vars, bound_vars, bindings,
                )
        }
        PlanNode::DataflowBind(b) => executed_bindings_has_sensitive_field(
            snapshot, &b.child, step_vars, bound_vars, bindings,
        ),
        PlanNode::BatchBind(b) => executed_bindings_has_sensitive_field(
            snapshot, &b.child, step_vars, bound_vars, bindings,
        ),
        PlanNode::Flatten { child, .. } => {
            executed_bindings_has_sensitive_field(snapshot, child, step_vars, bound_vars, bindings)
        }
        PlanNode::Gate(g) => executed_bindings_has_sensitive_field(
            snapshot, &g.child, step_vars, bound_vars, bindings,
        ),
        PlanNode::Traverse(_) | PlanNode::DataflowPipeline(_) => false,
    }
}

fn executed_bindings_strongest_mutate_side_effect(
    snapshot: &Snapshot,
    step: &PipelineStepPlan,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
    bindings: &[ReceiptBranchBinding],
) -> SideEffectLevel {
    let mut leaves = Vec::new();
    collect_active_mutate_leaves(&step.node, step_vars, bound_vars, &mut leaves);
    let mut strongest = SideEffectLevel::None;
    for m in leaves {
        if m.dry_run || !binding_matches_leaf(bindings, m.branch_uid, &m.operation) {
            continue;
        }
        let leaf_se = snapshot
            .branches
            .get(&m.branch_uid)
            .and_then(|b| {
                b.operations
                    .iter()
                    .find(|op| op.kind == OpKind::Mutation && op.id.name() == m.operation)
            })
            .map_or(SideEffectLevel::Unknown, |op| op.side_effect.level);
        if side_effect_rank(leaf_se) > side_effect_rank(strongest) {
            strongest = leaf_se;
        }
    }
    strongest
}

fn node_active_trust_tier(
    snapshot: &Snapshot,
    node: &PlanNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
    fallback_trust: TrustTier,
) -> TrustTier {
    match node {
        PlanNode::Fetch(f) => {
            if !eval_directives_included_with_bound_vars(&f.directives, step_vars, bound_vars)
                .unwrap_or(true)
            {
                return TrustTier::T0;
            }
            snapshot
                .branches
                .get(&f.branch_uid)
                .map_or(fallback_trust, |b| b.trust)
        }
        PlanNode::Mutate(m) => {
            if !eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                .unwrap_or(true)
            {
                return TrustTier::T0;
            }
            snapshot
                .branches
                .get(&m.branch_uid)
                .map_or(fallback_trust, |b| b.trust)
        }
        PlanNode::Traverse(_) | PlanNode::Join(_) | PlanNode::DataflowPipeline(_) => TrustTier::T0,
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            nodes.iter().fold(TrustTier::T0, |acc, c| {
                max_trust(
                    acc,
                    node_active_trust_tier(snapshot, c, step_vars, bound_vars, fallback_trust),
                )
            })
        }
        PlanNode::DataflowBind(b) => {
            node_active_trust_tier(snapshot, &b.child, step_vars, bound_vars, fallback_trust)
        }
        PlanNode::BatchBind(b) => {
            node_active_trust_tier(snapshot, &b.child, step_vars, bound_vars, fallback_trust)
        }
        PlanNode::Flatten { child, .. } => {
            node_active_trust_tier(snapshot, child, step_vars, bound_vars, fallback_trust)
        }
        PlanNode::Gate(g) => {
            node_active_trust_tier(snapshot, &g.child, step_vars, bound_vars, fallback_trust)
        }
    }
}

fn collect_active_mutate_leaves<'a>(
    node: &'a PlanNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
    out: &mut Vec<&'a MutateNode>,
) {
    match node {
        PlanNode::Mutate(m) => {
            if eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                .unwrap_or(true)
            {
                out.push(m);
            }
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            for child in nodes {
                collect_active_mutate_leaves(child, step_vars, bound_vars, out);
            }
        }
        PlanNode::DataflowBind(b) => {
            collect_active_mutate_leaves(&b.child, step_vars, bound_vars, out);
        }
        PlanNode::BatchBind(b) => {
            collect_active_mutate_leaves(&b.child, step_vars, bound_vars, out);
        }
        PlanNode::Flatten { child, .. } => {
            collect_active_mutate_leaves(child, step_vars, bound_vars, out);
        }
        PlanNode::Gate(g) => {
            collect_active_mutate_leaves(&g.child, step_vars, bound_vars, out);
        }
        PlanNode::Fetch(_)
        | PlanNode::Traverse(_)
        | PlanNode::Join(_)
        | PlanNode::DataflowPipeline(_) => {}
    }
}

fn build_active_step_risk_input(
    snapshot: &Snapshot,
    step: &PipelineStepPlan,
    step_map: &BTreeMap<String, &PipelineStepPlan>,
    outer_variables: &serde_json::Map<String, serde_json::Value>,
) -> PipelineStepRiskInput {
    build_active_step_risk_input_with_vars(snapshot, step, step_map, outer_variables, None)
}

fn build_active_step_risk_input_with_vars(
    snapshot: &Snapshot,
    step: &PipelineStepPlan,
    step_map: &BTreeMap<String, &PipelineStepPlan>,
    outer_variables: &serde_json::Map<String, serde_json::Value>,
    resolved_step_vars: Option<&serde_json::Map<String, serde_json::Value>>,
) -> PipelineStepRiskInput {
    build_active_step_risk_input_with_runtime(
        snapshot,
        step,
        step_map,
        outer_variables,
        resolved_step_vars,
        None,
        None,
    )
}

fn build_active_step_risk_input_with_runtime(
    snapshot: &Snapshot,
    step: &PipelineStepPlan,
    step_map: &BTreeMap<String, &PipelineStepPlan>,
    outer_variables: &serde_json::Map<String, serde_json::Value>,
    resolved_step_vars: Option<&serde_json::Map<String, serde_json::Value>>,
    step_outcomes: Option<&BTreeMap<String, PipelineStepOutcome>>,
    step_runtime_records: Option<&BTreeMap<String, super::PipelineStepRuntimeRecord>>,
) -> PipelineStepRiskInput {
    let step_vars = resolved_step_vars
        .cloned()
        .unwrap_or_else(|| resolve_step_base_variables(step, outer_variables).unwrap_or_default());
    let bound_vars = if resolved_step_vars.is_some() {
        BTreeSet::new()
    } else {
        collect_step_bound_var_names(&step.node)
    };
    let has_dataflow_binding = matches!(
        step.node,
        PlanNode::DataflowBind(_) | PlanNode::BatchBind(_)
    ) && has_any_active_leaf(&step.node, &step_vars, &bound_vars);
    let active_trust = node_active_trust_tier(
        snapshot,
        &step.node,
        &step_vars,
        &bound_vars,
        step.trust_tier,
    );
    let step_trust = if active_trust == TrustTier::T2
        || node_has_active_t2_branch(snapshot, &step.node, &step_vars, &bound_vars)
    {
        TrustTier::T2
    } else if active_trust == TrustTier::T1
        || node_has_active_t1_branch(snapshot, &step.node, &step_vars, &bound_vars)
    {
        TrustTier::T1
    } else {
        active_trust
    };
    let step_classification =
        if node_has_active_sensitive_field(snapshot, &step.node, &step_vars, &bound_vars) {
            "confidential".to_owned()
        } else if has_any_active_leaf(&step.node, &step_vars, &bound_vars)
            && !node_has_any_schema_root_field(snapshot, &step.node, &step_vars, &bound_vars)
            && ActionRiskContribution::is_sensitive_classification(&step.classification)
        {
            step.classification.clone()
        } else {
            "normal".to_owned()
        };
    let step_side_effect =
        strongest_active_mutate_side_effect(snapshot, step, &step_vars, &bound_vars);

    let mut ancestor_metadata: Vec<(TrustTier, String)> = Vec::new();
    for aid in &step.dataflow_ancestors {
        if let Some(rt_rec) = step_runtime_records.and_then(|m| m.get(aid)) {
            if let Some(out) = step_outcomes.and_then(|m| m.get(aid))
                && matches!(
                    out.status,
                    PipelineStepStatus::Skipped | PipelineStepStatus::Failed
                )
            {
                continue;
            }
            ancestor_metadata.extend(rt_rec.risk_metadata.iter().cloned());
            continue;
        }
        if let Some(out) = step_outcomes.and_then(|m| m.get(aid))
            && matches!(
                out.status,
                PipelineStepStatus::Skipped | PipelineStepStatus::Failed
            )
        {
            continue;
        }
        if let Some(a) = step_map.get(aid) {
            let a_vars = resolve_step_base_variables(a, outer_variables).unwrap_or_default();
            let a_bound = collect_step_bound_var_names(&a.node);
            let a_active_trust =
                node_active_trust_tier(snapshot, &a.node, &a_vars, &a_bound, a.trust_tier);
            let t = if a_active_trust == TrustTier::T2
                || node_has_active_t2_branch(snapshot, &a.node, &a_vars, &a_bound)
            {
                TrustTier::T2
            } else if a_active_trust == TrustTier::T1
                || node_has_active_t1_branch(snapshot, &a.node, &a_vars, &a_bound)
            {
                TrustTier::T1
            } else {
                a_active_trust
            };
            let c = if node_has_active_sensitive_field(snapshot, &a.node, &a_vars, &a_bound) {
                "confidential".to_owned()
            } else if has_any_active_leaf(&a.node, &a_vars, &a_bound)
                && !node_has_any_schema_root_field(snapshot, &a.node, &a_vars, &a_bound)
                && ActionRiskContribution::is_sensitive_classification(&a.classification)
            {
                a.classification.clone()
            } else {
                "normal".to_owned()
            };
            ancestor_metadata.push((t, c));
        }
    }

    PipelineStepRiskInput {
        step_trust,
        step_classification,
        side_effect: step_side_effect,
        has_dataflow_binding,
        ancestor_metadata,
    }
}

fn eval_directives_strict_unresolved_false(
    directives: &[gap_plan::SelectionDirective],
    variables: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
) -> bool {
    for dir in directives {
        if let ArgValue::Variable(var_name) = &dir.if_arg
            && bound_vars.contains(var_name.as_str())
        {
            return false;
        }
        if !eval_directives_included(std::slice::from_ref(dir), variables).unwrap_or(false) {
            return false;
        }
    }
    true
}

fn node_has_unconditional_t2_branch(
    snapshot: &Snapshot,
    node: &PlanNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
) -> bool {
    match node {
        PlanNode::Fetch(f) => {
            eval_directives_strict_unresolved_false(&f.directives, step_vars, bound_vars)
                && snapshot
                    .branches
                    .get(&f.branch_uid)
                    .is_some_and(|b| b.trust == TrustTier::T2)
        }
        PlanNode::Mutate(m) => {
            eval_directives_strict_unresolved_false(&m.directives, step_vars, bound_vars)
                && snapshot
                    .branches
                    .get(&m.branch_uid)
                    .is_some_and(|b| b.trust == TrustTier::T2)
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => nodes
            .iter()
            .any(|c| node_has_unconditional_t2_branch(snapshot, c, step_vars, bound_vars)),
        PlanNode::DataflowBind(b) => {
            node_has_unconditional_t2_branch(snapshot, &b.child, step_vars, bound_vars)
        }
        PlanNode::BatchBind(b) => {
            node_has_unconditional_t2_branch(snapshot, &b.child, step_vars, bound_vars)
        }
        PlanNode::Flatten { child, .. } => {
            node_has_unconditional_t2_branch(snapshot, child, step_vars, bound_vars)
        }
        PlanNode::Gate(g) => {
            node_has_unconditional_t2_branch(snapshot, &g.child, step_vars, bound_vars)
        }
        PlanNode::Traverse(_) | PlanNode::Join(_) | PlanNode::DataflowPipeline(_) => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn step_risk_is_purely_bound_conditional(
    snapshot: &Snapshot,
    step: &PipelineStepPlan,
    step_map: &BTreeMap<String, &PipelineStepPlan>,
    outer_variables: &serde_json::Map<String, serde_json::Value>,
    prior_outcomes: &BTreeMap<String, PipelineStepOutcome>,
    prior_runtime_records: &BTreeMap<String, super::PipelineStepRuntimeRecord>,
    principal: &gap_core::context::Principal,
    session_risk: Option<&gap_sec::session_risk::SessionRiskTracker>,
    effective_context_id: &str,
) -> bool {
    let s_vars = resolve_step_base_variables(step, outer_variables).unwrap_or_default();
    let s_bound = collect_step_bound_var_names(&step.node);
    if node_has_unconditional_t2_branch(snapshot, &step.node, &s_vars, &s_bound) {
        return false;
    }
    let mut uncond_ancestors: Vec<(TrustTier, String)> = Vec::new();
    for aid in &step.dataflow_ancestors {
        if let Some(rt_rec) = prior_runtime_records.get(aid) {
            if let Some(out) = prior_outcomes.get(aid)
                && matches!(
                    out.status,
                    PipelineStepStatus::Skipped | PipelineStepStatus::Failed
                )
            {
                continue;
            }
            uncond_ancestors.extend(rt_rec.risk_metadata.iter().cloned());
            continue;
        }
        if let Some(a) = step_map.get(aid) {
            let a_vars = resolve_step_base_variables(a, outer_variables).unwrap_or_default();
            let a_bound = collect_step_bound_var_names(&a.node);
            if node_has_unconditional_t2_branch(snapshot, &a.node, &a_vars, &a_bound) {
                return false;
            }
        }
    }
    let base_input = PipelineStepRiskInput {
        step_trust: node_active_trust_tier(
            snapshot,
            &step.node,
            &s_vars,
            &s_bound,
            step.trust_tier,
        ),
        step_classification: if node_has_active_sensitive_field(
            snapshot, &step.node, &s_vars, &s_bound,
        ) {
            "confidential".to_owned()
        } else {
            "normal".to_owned()
        },
        side_effect: strongest_active_mutate_side_effect(snapshot, step, &s_vars, &s_bound),
        has_dataflow_binding: matches!(
            step.node,
            PlanNode::DataflowBind(_) | PlanNode::BatchBind(_)
        ),
        ancestor_metadata: uncond_ancestors,
    };
    if let Some(tracker) = session_risk {
        let (c, a) =
            tracker.evaluate_pipeline_step(principal, effective_context_id, &base_input, false);
        c.risk_score < gap_sec::session_risk::RULE_OF_TWO_HIGH_RISK_SCORE && !a.tainted_dataflow
    } else {
        true
    }
}

fn node_has_active_t1_branch(
    snapshot: &Snapshot,
    node: &PlanNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
) -> bool {
    match node {
        PlanNode::Fetch(f) => {
            eval_directives_included_with_bound_vars(&f.directives, step_vars, bound_vars)
                .unwrap_or(true)
                && snapshot
                    .branches
                    .get(&f.branch_uid)
                    .is_some_and(|b| b.trust == TrustTier::T1)
        }
        PlanNode::Mutate(m) => {
            eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                .unwrap_or(true)
                && snapshot
                    .branches
                    .get(&m.branch_uid)
                    .is_some_and(|b| b.trust == TrustTier::T1)
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => nodes
            .iter()
            .any(|c| node_has_active_t1_branch(snapshot, c, step_vars, bound_vars)),
        PlanNode::DataflowBind(b) => {
            node_has_active_t1_branch(snapshot, &b.child, step_vars, bound_vars)
        }
        PlanNode::BatchBind(b) => {
            node_has_active_t1_branch(snapshot, &b.child, step_vars, bound_vars)
        }
        PlanNode::Flatten { child, .. } => {
            node_has_active_t1_branch(snapshot, child, step_vars, bound_vars)
        }
        PlanNode::Gate(g) => node_has_active_t1_branch(snapshot, &g.child, step_vars, bound_vars),
        PlanNode::Traverse(_) | PlanNode::Join(_) | PlanNode::DataflowPipeline(_) => false,
    }
}

fn node_has_active_mutation(
    node: &PlanNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
) -> bool {
    match node {
        PlanNode::Mutate(m) => {
            eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                .unwrap_or(true)
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => nodes
            .iter()
            .any(|c| node_has_active_mutation(c, step_vars, bound_vars)),
        PlanNode::DataflowBind(b) => node_has_active_mutation(&b.child, step_vars, bound_vars),
        PlanNode::BatchBind(b) => node_has_active_mutation(&b.child, step_vars, bound_vars),
        PlanNode::Flatten { child, .. } => node_has_active_mutation(child, step_vars, bound_vars),
        PlanNode::Gate(g) => node_has_active_mutation(&g.child, step_vars, bound_vars),
        PlanNode::Fetch(_)
        | PlanNode::Traverse(_)
        | PlanNode::Join(_)
        | PlanNode::DataflowPipeline(_) => false,
    }
}

fn node_has_active_t2_branch(
    snapshot: &Snapshot,
    node: &PlanNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
) -> bool {
    match node {
        PlanNode::Fetch(f) => {
            eval_directives_included_with_bound_vars(&f.directives, step_vars, bound_vars)
                .unwrap_or(true)
                && snapshot
                    .branches
                    .get(&f.branch_uid)
                    .is_some_and(|b| b.trust == TrustTier::T2)
        }
        PlanNode::Mutate(m) => {
            eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                .unwrap_or(true)
                && snapshot
                    .branches
                    .get(&m.branch_uid)
                    .is_some_and(|b| b.trust == TrustTier::T2)
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => nodes
            .iter()
            .any(|c| node_has_active_t2_branch(snapshot, c, step_vars, bound_vars)),
        PlanNode::DataflowBind(b) => {
            node_has_active_t2_branch(snapshot, &b.child, step_vars, bound_vars)
        }
        PlanNode::BatchBind(b) => {
            node_has_active_t2_branch(snapshot, &b.child, step_vars, bound_vars)
        }
        PlanNode::Flatten { child, .. } => {
            node_has_active_t2_branch(snapshot, child, step_vars, bound_vars)
        }
        PlanNode::Gate(g) => node_has_active_t2_branch(snapshot, &g.child, step_vars, bound_vars),
        PlanNode::Traverse(_) | PlanNode::Join(_) | PlanNode::DataflowPipeline(_) => false,
    }
}

fn iter_directives_classification<'a>(
    directives: impl Iterator<Item = &'a apollo_compiler::ast::Directive>,
) -> String {
    let mut best: Option<String> = None;
    for dir in directives {
        if dir.name.as_str() == "pii" {
            return "pii".to_owned();
        }
        if best.is_none() && dir.name.as_str() == "auth" {
            for arg in &dir.arguments {
                if arg.name.as_str() == "policy"
                    && let apollo_compiler::ast::Value::String(p) = &*arg.value
                {
                    let lower = p.trim().to_ascii_lowercase();
                    if ActionRiskContribution::is_sensitive_classification(&lower) {
                        best = Some(lower);
                        break;
                    }
                    if lower.contains("pii") {
                        best = Some("pii".to_owned());
                        break;
                    }
                    if lower.contains("confidential")
                        || lower.contains("restricted")
                        || lower.contains("secret")
                    {
                        best = Some("confidential".to_owned());
                        break;
                    }
                }
            }
        }
    }
    best.unwrap_or_else(|| "normal".to_owned())
}

fn schema_directives_classification(directives: &apollo_compiler::schema::DirectiveList) -> String {
    iter_directives_classification(directives.iter().map(|c| &*c.node))
}

fn type_classification(schema: &apollo_compiler::Schema, type_name: &str) -> String {
    match schema.types.get(type_name) {
        Some(ExtendedType::Object(obj)) => schema_directives_classification(&obj.directives),
        Some(ExtendedType::Interface(iface)) => schema_directives_classification(&iface.directives),
        Some(ExtendedType::Union(u)) => schema_directives_classification(&u.directives),
        _ => "normal".to_owned(),
    }
}

fn field_def_classification(field_def: &FieldDefinition) -> String {
    iter_directives_classification(field_def.directives.iter().map(|n| &**n))
}

fn field_and_return_type_classification(
    schema: &apollo_compiler::Schema,
    field_def: &FieldDefinition,
) -> String {
    let field_class = field_def_classification(field_def);
    let return_ty_class = type_classification(schema, field_def.ty.inner_named_type().as_str());
    combine_classification(&return_ty_class, &field_class)
}

fn combine_classification(parent_class: &str, field_class: &str) -> String {
    if ActionRiskContribution::is_sensitive_classification(field_class) {
        field_class.to_owned()
    } else {
        parent_class.to_owned()
    }
}

fn field_and_return_type_is_sensitive(
    schema: &apollo_compiler::Schema,
    field_def: &FieldDefinition,
) -> bool {
    ActionRiskContribution::is_sensitive_classification(&field_and_return_type_classification(
        schema, field_def,
    ))
}

fn selection_has_active_sensitive_field(
    schema: &apollo_compiler::Schema,
    parent_type: &str,
    selections: &[SelectionField],
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
) -> bool {
    for sel in selections {
        if sel.name == "__typename" {
            continue;
        }
        if !eval_directives_included_with_bound_vars(&sel.directives, step_vars, bound_vars)
            .unwrap_or(true)
        {
            continue;
        }
        let lookup_parent = sel.type_condition.as_deref().unwrap_or(parent_type);
        for m in lookup_type_field_matches(schema, lookup_parent, &sel.name) {
            if ActionRiskContribution::is_sensitive_classification(&m.owner_type_class)
                || field_and_return_type_is_sensitive(schema, m.field_def)
            {
                return true;
            }
            if !sel.children.is_empty() {
                let child_ty = m.field_def.ty.inner_named_type().as_str();
                if selection_has_active_sensitive_field(
                    schema,
                    child_ty,
                    &sel.children,
                    step_vars,
                    bound_vars,
                ) {
                    return true;
                }
            }
        }
    }
    false
}

fn node_has_active_sensitive_field(
    snapshot: &Snapshot,
    node: &PlanNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
) -> bool {
    match node {
        PlanNode::Fetch(f) => {
            eval_directives_included_with_bound_vars(&f.directives, step_vars, bound_vars)
                .unwrap_or(true)
                && lookup_root_query_field(&snapshot.schema, &f.operation).is_some_and(|fd| {
                    field_and_return_type_is_sensitive(&snapshot.schema, fd)
                        || selection_has_active_sensitive_field(
                            &snapshot.schema,
                            fd.ty.inner_named_type().as_str(),
                            &f.selection,
                            step_vars,
                            bound_vars,
                        )
                })
        }
        PlanNode::Mutate(m) => {
            eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                .unwrap_or(true)
                && lookup_root_mutation_field(&snapshot.schema, &m.operation).is_some_and(|fd| {
                    field_and_return_type_is_sensitive(&snapshot.schema, fd)
                        || selection_has_active_sensitive_field(
                            &snapshot.schema,
                            fd.ty.inner_named_type().as_str(),
                            &m.selection,
                            step_vars,
                            bound_vars,
                        )
                })
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => nodes
            .iter()
            .any(|c| node_has_active_sensitive_field(snapshot, c, step_vars, bound_vars)),
        PlanNode::Join(j) => {
            node_has_active_sensitive_field(snapshot, &j.lhs, step_vars, bound_vars)
                || node_has_active_sensitive_field(snapshot, &j.rhs, step_vars, bound_vars)
        }
        PlanNode::DataflowBind(b) => {
            node_has_active_sensitive_field(snapshot, &b.child, step_vars, bound_vars)
        }
        PlanNode::BatchBind(b) => {
            node_has_active_sensitive_field(snapshot, &b.child, step_vars, bound_vars)
        }
        PlanNode::Flatten { child, .. } => {
            node_has_active_sensitive_field(snapshot, child, step_vars, bound_vars)
        }
        PlanNode::Gate(g) => {
            node_has_active_sensitive_field(snapshot, &g.child, step_vars, bound_vars)
        }
        PlanNode::Traverse(_) | PlanNode::DataflowPipeline(_) => false,
    }
}

fn collect_active_mutate_leaves_with_idem<'a>(
    node: &'a PlanNode,
    current_idem: String,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
    out: &mut Vec<(&'a MutateNode, String)>,
) {
    match node {
        PlanNode::Mutate(m) => {
            if eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                .unwrap_or(true)
            {
                out.push((m, bound_idempotency_key(&current_idem, "")));
            }
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            for (idx, child) in nodes.iter().enumerate() {
                let child_idem = if nodes.len() == 1 {
                    bound_idempotency_key(&current_idem, "")
                } else {
                    bound_idempotency_key(&current_idem, &idx.to_string())
                };
                collect_active_mutate_leaves_with_idem(
                    child, child_idem, step_vars, bound_vars, out,
                );
            }
        }
        PlanNode::DataflowBind(b) => {
            collect_active_mutate_leaves_with_idem(
                &b.child,
                current_idem,
                step_vars,
                bound_vars,
                out,
            );
        }
        PlanNode::BatchBind(b) => {
            collect_active_mutate_leaves_with_idem(
                &b.child,
                current_idem,
                step_vars,
                bound_vars,
                out,
            );
        }
        PlanNode::Flatten { child, .. } => {
            collect_active_mutate_leaves_with_idem(child, current_idem, step_vars, bound_vars, out);
        }
        PlanNode::Gate(g) => {
            collect_active_mutate_leaves_with_idem(
                &g.child,
                current_idem,
                step_vars,
                bound_vars,
                out,
            );
        }
        PlanNode::Fetch(_)
        | PlanNode::Traverse(_)
        | PlanNode::Join(_)
        | PlanNode::DataflowPipeline(_) => {}
    }
}

pub(super) fn collect_step_bound_var_names(node: &PlanNode) -> std::collections::BTreeSet<&str> {
    fn walk<'a>(n: &'a PlanNode, out: &mut std::collections::BTreeSet<&'a str>) {
        match n {
            PlanNode::DataflowBind(b) => {
                for binding in &b.bindings {
                    out.insert(binding.to_var.as_str());
                }
                walk(&b.child, out);
            }
            PlanNode::BatchBind(b) => {
                for binding in &b.bindings {
                    out.insert(binding.to_var.as_str());
                }
                walk(&b.child, out);
            }
            PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
                for c in nodes {
                    walk(c, out);
                }
            }
            PlanNode::Flatten { child, .. } => walk(child, out),
            PlanNode::Gate(g) => walk(&g.child, out),
            PlanNode::Fetch(_)
            | PlanNode::Mutate(_)
            | PlanNode::Traverse(_)
            | PlanNode::Join(_)
            | PlanNode::DataflowPipeline(_) => {}
        }
    }
    let mut out = std::collections::BTreeSet::new();
    walk(node, &mut out);
    out
}

fn arg_value_uses_any_var(val: &ArgValue, vars: &std::collections::BTreeSet<&str>) -> bool {
    match val {
        ArgValue::Literal(_) => false,
        ArgValue::Variable(name) => vars.contains(name.as_str()),
        ArgValue::List(items) => items.iter().any(|i| arg_value_uses_any_var(i, vars)),
        ArgValue::Object(entries) => entries.iter().any(|(_, v)| arg_value_uses_any_var(v, vars)),
    }
}

fn mutate_node_uses_bound_vars(
    m_node: &MutateNode,
    bound_vars: &std::collections::BTreeSet<&str>,
) -> bool {
    if bound_vars.is_empty() {
        return false;
    }
    if m_node.arguments.contains_key("__variables__") {
        return true;
    }
    m_node
        .arguments
        .values()
        .any(|v| arg_value_uses_any_var(v, bound_vars))
}

fn redact_arg_value_template(
    val: &ArgValue,
    step_vars: &serde_json::Map<String, serde_json::Value>,
) -> serde_json::Value {
    match val {
        ArgValue::Literal(v) => redact_sensitive_json(v),
        ArgValue::Variable(name) => {
            if is_sensitive_arg_key(name) {
                serde_json::Value::String("[REDACTED]".to_owned())
            } else if let Some(v) = step_vars.get(name.as_str()) {
                redact_sensitive_json(v)
            } else {
                serde_json::Value::String(format!("${name}"))
            }
        }
        ArgValue::List(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|i| redact_arg_value_template(i, step_vars))
                .collect(),
        ),
        ArgValue::Object(entries) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in entries {
                let rendered = if is_sensitive_arg_key(k) {
                    serde_json::Value::String("[REDACTED]".to_owned())
                } else {
                    redact_arg_value_template(v, step_vars)
                };
                sorted.insert(k.clone(), rendered);
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
    }
}

fn render_redacted_arg_template(
    m_node: &MutateNode,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &std::collections::BTreeSet<&str>,
) -> String {
    let mut sorted = BTreeMap::new();
    for (k, v) in &m_node.arguments {
        if k == "__variables__" {
            continue;
        }
        let rendered = if is_sensitive_arg_key(k) {
            serde_json::Value::String("[REDACTED]".to_owned())
        } else {
            redact_arg_value_template(v, step_vars)
        };
        sorted.insert(k.clone(), rendered);
    }
    if m_node.arguments.contains_key("__variables__") {
        for bv in bound_vars {
            if !sorted.contains_key(*bv) {
                let val = if is_sensitive_arg_key(bv) {
                    serde_json::Value::String("[REDACTED]".to_owned())
                } else {
                    serde_json::Value::String(format!("${bv}"))
                };
                sorted.insert((*bv).to_owned(), val);
            }
        }
    }
    let mut out = serde_json::Map::new();
    for (k, v) in sorted {
        out.insert(k, v);
    }
    serde_json::Value::Object(out).to_string()
}

fn side_effect_rank(level: SideEffectLevel) -> u8 {
    match level {
        SideEffectLevel::None => 0,
        SideEffectLevel::Reversible => 1,
        SideEffectLevel::Unknown => 2,
        SideEffectLevel::Irreversible => 3,
    }
}

fn strongest_active_mutate_side_effect(
    snapshot: &Snapshot,
    step: &PipelineStepPlan,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
) -> SideEffectLevel {
    let mut leaves = Vec::new();
    collect_active_mutate_leaves(&step.node, step_vars, bound_vars, &mut leaves);
    if leaves.is_empty() {
        return SideEffectLevel::None;
    }
    let mut strongest = if step.operation_kind == OpKind::Mutation
        || (node_active_trust_tier(snapshot, &step.node, step_vars, bound_vars, step.trust_tier)
            != TrustTier::T2
            && !node_has_active_t2_branch(snapshot, &step.node, step_vars, bound_vars))
    {
        step.side_effect.level
    } else {
        SideEffectLevel::None
    };
    for m in leaves {
        let leaf_se = snapshot
            .branches
            .get(&m.branch_uid)
            .and_then(|b| {
                b.operations
                    .iter()
                    .find(|op| op.kind == OpKind::Mutation && op.id.name() == m.operation)
            })
            .map_or(SideEffectLevel::Unknown, |op| op.side_effect.level);
        if side_effect_rank(leaf_se) > side_effect_rank(strongest) {
            strongest = leaf_se;
        }
    }
    strongest
}

fn extract_schema_compensate_op(
    schema: &apollo_compiler::Schema,
    field_name: &str,
) -> Option<String> {
    let field_def = lookup_root_mutation_field(schema, field_name)?;
    let comp_dir = field_def.directives.get("compensate")?;
    for arg in &comp_dir.arguments {
        if arg.name.as_str() == "with"
            && let apollo_compiler::ast::Value::String(s) = &*arg.value
        {
            return Some(s.clone());
        }
    }
    None
}

fn resolve_mutate_leaf_compensate(
    snapshot: &Snapshot,
    m_node: &MutateNode,
    single_leaf_fallback: Option<&str>,
) -> Option<ResolvedCompensateOp> {
    let raw_comp = extract_schema_compensate_op(&snapshot.schema, &m_node.operation)
        .or_else(|| single_leaf_fallback.map(str::to_owned))?;

    let target_branch = snapshot.branches.get(&m_node.branch_uid);
    if let Some(bd) = target_branch
        && let Some(op_desc) = bd.operations.iter().find(|op| {
            op.kind == OpKind::Mutation && (op.id.as_str() == raw_comp || op.id.name() == raw_comp)
        })
    {
        return Some(ResolvedCompensateOp {
            qualified_op: op_desc.id.as_str().to_owned(),
            branch_slug: bd.id.as_str().to_owned(),
            branch_uid: bd.uid,
            trust_tier: bd.trust,
            branch_status: bd.status,
            side_effect: op_desc.side_effect.level,
            group: op_desc.group.to_string(),
            supports_idempotency: bd.capabilities.idempotency && op_desc.idempotent,
        });
    }

    if raw_comp.contains('.') {
        for bd in snapshot.branches.values() {
            if let Some(op_desc) = bd
                .operations
                .iter()
                .find(|op| op.kind == OpKind::Mutation && op.id.as_str() == raw_comp)
            {
                return Some(ResolvedCompensateOp {
                    qualified_op: op_desc.id.as_str().to_owned(),
                    branch_slug: bd.id.as_str().to_owned(),
                    branch_uid: bd.uid,
                    trust_tier: bd.trust,
                    branch_status: bd.status,
                    side_effect: op_desc.side_effect.level,
                    group: op_desc.group.to_string(),
                    supports_idempotency: bd.capabilities.idempotency && op_desc.idempotent,
                });
            }
        }
        let branch_slug = raw_comp
            .split_once('.')
            .map_or_else(|| m_node.branch.as_str().to_owned(), |(b, _)| b.to_owned());
        return Some(ResolvedCompensateOp {
            qualified_op: raw_comp,
            branch_slug,
            branch_uid: m_node.branch_uid,
            trust_tier: target_branch.map_or(TrustTier::T2, |b| b.trust),
            branch_status: target_branch
                .map_or(gap_core::snapshot::BranchStatus::Active, |b| b.status),
            side_effect: SideEffectLevel::Unknown,
            group: String::new(),
            supports_idempotency: target_branch.is_none_or(|b| b.capabilities.idempotency),
        });
    }

    Some(ResolvedCompensateOp {
        qualified_op: format!("{}.{}", m_node.branch, raw_comp),
        branch_slug: m_node.branch.as_str().to_owned(),
        branch_uid: m_node.branch_uid,
        trust_tier: target_branch.map_or(TrustTier::T2, |b| b.trust),
        branch_status: target_branch.map_or(gap_core::snapshot::BranchStatus::Active, |b| b.status),
        side_effect: SideEffectLevel::Unknown,
        group: String::new(),
        supports_idempotency: target_branch.is_none_or(|b| b.capabilities.idempotency),
    })
}

fn lookup_comp_approval_proof<'a>(
    ctx: &'a PipelineExecContext,
    qualified_comp_op: &str,
) -> Option<&'a ApprovalProof> {
    ctx.approval_proofs.get(qualified_comp_op).or_else(|| {
        qualified_comp_op
            .split_once('.')
            .and_then(|(_, short)| ctx.approval_proofs.get(short))
    })
}

fn effective_fetch_with_unpacked_vars<'a>(
    fetch: &'a Fetch,
    vars: &serde_json::Map<String, serde_json::Value>,
) -> std::borrow::Cow<'a, Fetch> {
    if !fetch.arguments.contains_key("__variables__") {
        return std::borrow::Cow::Borrowed(fetch);
    }
    let mut cloned = fetch.clone();
    cloned.arguments.remove("__variables__");
    for k in vars.keys() {
        cloned
            .arguments
            .entry(k.clone())
            .or_insert_with(|| ArgValue::Variable(k.clone()));
    }
    std::borrow::Cow::Owned(cloned)
}

fn effective_mutate_with_unpacked_vars<'a>(
    m_node: &'a MutateNode,
    vars: &serde_json::Map<String, serde_json::Value>,
) -> std::borrow::Cow<'a, MutateNode> {
    if !m_node.arguments.contains_key("__variables__") {
        return std::borrow::Cow::Borrowed(m_node);
    }
    let mut cloned = m_node.clone();
    cloned.arguments.remove("__variables__");
    for k in vars.keys() {
        cloned
            .arguments
            .entry(k.clone())
            .or_insert_with(|| ArgValue::Variable(k.clone()));
    }
    std::borrow::Cow::Owned(cloned)
}

fn arg_value_all_vars_present(
    arg_val: &ArgValue,
    vars: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    match arg_val {
        ArgValue::Literal(_) => true,
        ArgValue::Variable(name) => vars.contains_key(name.as_str()),
        ArgValue::List(items) => items.iter().all(|i| arg_value_all_vars_present(i, vars)),
        ArgValue::Object(entries) => entries
            .iter()
            .all(|(_, v)| arg_value_all_vars_present(v, vars)),
    }
}

fn build_static_fetch_args(
    fetch: &Fetch,
    field_def: &FieldDefinition,
    schema: &apollo_compiler::Schema,
    base_variables: &serde_json::Map<String, serde_json::Value>,
) -> Result<serde_json::Map<String, serde_json::Value>, GraphqlError> {
    let mut bound = serde_json::Map::new();
    for arg_def in &field_def.arguments {
        let arg_name = arg_def.name.as_str();
        if let Some(plan_arg) = fetch.arguments.get(arg_name) {
            if !arg_value_all_vars_present(plan_arg, base_variables) {
                continue;
            }
            if let Some(v) = bind_arg_value(
                plan_arg,
                Some(&arg_def.ty),
                arg_def.default_value.as_deref(),
                schema,
                base_variables,
                arg_name,
            )? {
                bound.insert(arg_name.to_owned(), v);
            }
        } else if let Some(def_ast) = arg_def.default_value.as_deref() {
            bound.insert(arg_name.to_owned(), ast_default_to_json(def_ast)?);
        }
    }
    for (k, v) in &fetch.arguments {
        if !bound.contains_key(k)
            && !field_def.arguments.iter().any(|a| a.name.as_str() == k)
            && arg_value_all_vars_present(v, base_variables)
            && let Some(val) = bind_arg_value(v, None, None, schema, base_variables, k)?
        {
            bound.insert(k.clone(), val);
        }
    }
    Ok(bound)
}

fn plan_remaining_cost_units(cost: &gap_plan::PlanCost) -> Option<u32> {
    match cost.effective_budget {
        Some(budget) => Some(u32::try_from(budget).unwrap_or(u32::MAX)),
        None if cost.planned_cost > 0 => Some(u32::try_from(cost.planned_cost).unwrap_or(u32::MAX)),
        None => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::json;

    use super::*;

    // spec: SEC-111, RUN-061, FLOW-007
    #[test]
    fn mutation_pii_redaction_ignores_spoofed_typename() {
        let sdl = r#"
            directive @pii(kind: String) on FIELD_DEFINITION
            type shop_OrderResult {
                id: ID!
                customerSsn: String @pii(kind: "SSN")
                ok: Boolean!
            }
            type shop_PublicNote {
                id: ID!
                customerSsn: String
                ok: Boolean!
            }
            interface AccountResult {
                id: ID!
            }
            type UserAccountResult implements AccountResult {
                id: ID!
                customerSsn: String @pii(kind: "SSN")
            }
            type Query { ping: String }
        "#;
        let schema = apollo_compiler::Schema::parse_and_validate(sdl, "mut.graphql").unwrap();
        let raw = json!({
            "__typename": "shop_PublicNote",
            "id": "ord-mut-1",
            "customerSsn": "123-45-6789",
            "ok": true
        });
        let sels = vec![
            SelectionField::leaf("id"),
            SelectionField {
                name: "customerSsn".to_owned(),
                alias: Some("leaked".to_owned()),
                directives: Vec::new(),
                type_condition: None,
                children: Vec::new(),
            },
        ];

        // Selected mutation fields must redact despite spoofed `__typename: shop_PublicNote`.
        let vars = serde_json::Map::new();
        let projected = project_mutation_result_with_pii(
            &schema,
            "shop_OrderResult",
            &raw,
            &sels,
            &vars,
            false,
        )
        .unwrap();
        assert_eq!(projected["id"], "ord-mut-1");
        assert_eq!(projected["leaked"], "***");

        // Unselected mutation fields must also redact and overwrite spoofed `__typename`.
        let unselected = redact_unselected_mutation_pii(&schema, "shop_OrderResult", &raw, 0);
        assert_eq!(unselected["customerSsn"], "***");
        assert_eq!(unselected["__typename"], "shop_OrderResult");

        // Interface return type with spoofed non-implementor `__typename` must fail closed.
        let iface_projected =
            project_mutation_result_with_pii(&schema, "AccountResult", &raw, &sels, &vars, false)
                .unwrap();
        assert_eq!(iface_projected["leaked"], "***");
    }

    // spec: SEC-111, RUN-061, FLOW-007
    #[test]
    fn union_mutation_omitted_typename_redacts_nested_pii_across_all_members() {
        let sdl = r#"
            directive @pii(kind: String) on FIELD_DEFINITION
            type PublicDetails {
                label: String
                ssn: String
            }
            type SecretDetails {
                label: String
                ssn: String @pii(kind: "SSN")
            }
            type PublicOutcome {
                id: ID!
                details: PublicDetails
            }
            type SecretOutcome {
                id: ID!
                details: SecretDetails
            }
            union MutOutcome = PublicOutcome | SecretOutcome
            type Query { ping: String }
        "#;
        let schema = apollo_compiler::Schema::parse_and_validate(sdl, "union_mut.graphql").unwrap();
        let raw_omitted = json!({
            "id": "m-1",
            "details": { "label": "ok", "ssn": "999-88-7777" }
        });
        let sels = vec![
            SelectionField::leaf("id"),
            SelectionField {
                name: "details".to_owned(),
                alias: None,
                directives: Vec::new(),
                type_condition: None,
                children: vec![SelectionField::leaf("label")],
            },
            SelectionField {
                name: "details".to_owned(),
                alias: None,
                directives: Vec::new(),
                type_condition: None,
                children: vec![SelectionField::leaf("ssn")],
            },
        ];

        let vars = serde_json::Map::new();
        let projected = project_mutation_result_with_pii(
            &schema,
            "MutOutcome",
            &raw_omitted,
            &sels,
            &vars,
            false,
        )
        .unwrap();
        assert_eq!(projected["details"]["ssn"], "***");
        assert_eq!(projected["details"]["label"], "ok");

        let unselected = redact_unselected_mutation_pii(&schema, "MutOutcome", &raw_omitted, 0);
        assert_eq!(unselected["details"]["ssn"], "***");

        // When __typename explicitly identifies PublicOutcome, PublicDetails.ssn is not @pii.
        let raw_public = json!({
            "__typename": "PublicOutcome",
            "id": "m-2",
            "details": { "label": "public", "ssn": "non-pii-ref" }
        });
        let projected_pub = project_mutation_result_with_pii(
            &schema,
            "MutOutcome",
            &raw_public,
            &sels,
            &vars,
            false,
        )
        .unwrap();
        assert_eq!(projected_pub["details"]["ssn"], "non-pii-ref");
    }

    // spec: GQL-002, FLOW-007
    #[test]
    fn mutation_projection_evaluates_skip_include_and_emits_typename() {
        let sdl = r#"
            type OrderResult {
                id: ID!
                ok: Boolean!
                compensation_token: String
            }
            type Query { ping: String }
        "#;
        let schema = apollo_compiler::Schema::parse_and_validate(sdl, "mut_dir.graphql").unwrap();
        let raw = json!({
            "id": "ord-mut-1",
            "ok": true,
            "compensation_token": "comp-tok-secret"
        });
        let sels = vec![
            SelectionField::leaf("id"),
            SelectionField::leaf("__typename"),
            SelectionField {
                name: "ok".to_owned(),
                alias: None,
                directives: vec![gap_plan::ir::SelectionDirective {
                    name: "skip".to_owned(),
                    if_arg: gap_plan::ir::ArgValue::Literal(json!(true)),
                }],
                type_condition: None,
                children: Vec::new(),
            },
            SelectionField {
                name: "compensation_token".to_owned(),
                alias: None,
                directives: vec![gap_plan::ir::SelectionDirective {
                    name: "include".to_owned(),
                    if_arg: gap_plan::ir::ArgValue::Literal(json!(false)),
                }],
                type_condition: None,
                children: Vec::new(),
            },
        ];
        let vars = serde_json::Map::new();
        let projected =
            project_mutation_result_with_pii(&schema, "OrderResult", &raw, &sels, &vars, false)
                .unwrap();
        assert_eq!(
            projected,
            json!({
                "id": "ord-mut-1",
                "__typename": "OrderResult"
            })
        );
    }

    // spec: NGC-020, NGC-096, FLOW-009
    #[tokio::test]
    async fn foreach_item_consumer_enforces_foreach_collector_and_isolates_failed_batches() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        use futures_util::stream;
        use gap_core::clock::ManualClock;
        use gap_core::context::PrincipalKind;
        use gap_core::error::{NgcErrorCode, NgcErrorInfo};
        use gap_core::ids::{BranchId, GroupId, OperationId, TenantId};
        use gap_core::snapshot::{
            BranchDescriptor, BranchStatus, Capabilities, CostHint, Endpoint, FieldCoordinate,
            FieldOwnership, OperationDescriptor, Protocol, SideEffect,
        };
        use gap_ngc_sdk::core::ServerConfig;
        use gap_ngc_sdk::error::ngc_error_to_proto;
        use gap_ngc_sdk::mock::MockConnector;
        use gap_plan::{PlanConfig, plan_query};
        use gap_proto::ngc::v1::{Complete, RowSetChunk};
        use gap_ql::with_gap_builtins;

        use crate::InProcess;

        let shop_uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").expect("uid");
        let sdl = r#"
            type Seed @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
                ids: JSON
            }
            type Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
                id: Int!
                name: String!
            }
            type Query {
                seed: [Seed!]! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
                customer(id: Int!): Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
            }
        "#;
        let schema = with_gap_builtins(sdl).expect("schema").into_inner();
        let shop_id = BranchId::new("shop").expect("shop");

        let mk_op = |name: &str, op_sdl: &str, byte: u8| {
            let group: GroupId = format!("{byte:02x}").repeat(16).parse().expect("group");
            Arc::new(OperationDescriptor {
                id: OperationId::new(format!("shop.{name}")).expect("op id"),
                group,
                kind: OpKind::Query,
                side_effect: SideEffect {
                    level: SideEffectLevel::None,
                    verified: true,
                    requires_approval: false,
                },
                idempotent: true,
                cost: CostHint {
                    weight: 1,
                    default_list_size: Some(10),
                    per_key_weight: 1,
                },
                desc_hash: [byte; 32],
                sdl: Arc::from(op_sdl),
                examples: Vec::new(),
            })
        };

        let mut snap = Snapshot::empty_for_tenant(1, TenantId::new("acme").expect("tenant"));
        snap.schema = Arc::new(schema);
        let mut owners = BTreeMap::new();
        owners.insert(FieldCoordinate::new("Query", "seed"), shop_uid);
        owners.insert(FieldCoordinate::new("Query", "customer"), shop_uid);
        snap.ownership = Arc::new(FieldOwnership::new(owners));
        snap.branches.insert(
            shop_uid,
            Arc::new(BranchDescriptor {
                id: shop_id,
                uid: shop_uid,
                protocol: Protocol::Grpc,
                trust: TrustTier::T0,
                endpoint: Endpoint {
                    uri: "https://shop.internal:8443".to_owned(),
                    transport: "grpc".to_owned(),
                },
                capabilities: Capabilities {
                    foreach_batch: true,
                    ..Capabilities::default()
                },
                limits: BranchLimits {
                    max_batch_size: 2,
                    ..BranchLimits::default()
                },
                spec_hash: [0x11; 32],
                pinned_desc_hash: [0x22; 32],
                synopsis: "shop".to_owned(),
                operations: vec![
                    mk_op("seed", "seed: [Seed!]!", 0x01),
                    mk_op("customer", "customer(id: Int!): Customer", 0x02),
                ],
                node_categories: Vec::new(),
                edge_predicates: Vec::new(),
                status: BranchStatus::Active,
                subgraph_query: false,
            }),
        );
        let snap = Arc::new(snap);

        let doc = r#"
            query {
              gap {
                pipeline(input: {
                  steps: [
                    { id: "s1", gapql: "{ seed { ids } }" },
                    {
                      id: "s2", dependsOn: ["s1"],
                      gapql: "query ($cid: Int!) { customer(id: $cid) { id name } }",
                      bindings: [{ fromStep: "s1", path: "/seed/0/ids", toVar: "cid", mode: FOREACH_ITEM, onMissing: SKIP }]
                    }
                  ]
                }) { state partial steps { id status data errors { code message } } }
              }
            }
        "#;
        let plan = Arc::new(
            plan_query(
                &snap,
                doc,
                None,
                &serde_json::Map::new(),
                &PlanConfig::default(),
            )
            .expect("plan"),
        );
        let PlanNode::DataflowPipeline(ref pipe_box) = plan.root else {
            panic!("expected DataflowPipeline root");
        };
        let pipe = (**pipe_box).clone();

        let mk_row = |id: i64| {
            json_map_to_prost_struct(
                json!({ "id": id, "name": format!("Cust-{id}") })
                    .as_object()
                    .expect("obj"),
            )
        };
        let complete = || {
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Complete(Complete {
                    upstream_calls: 1,
                    ..Complete::default()
                })),
            })
        };

        type MockForeachHandler = Arc<
            dyn Fn(
                    &QueryRequest,
                ) -> gap_ngc_sdk::connector::NgcResult<
                    Vec<gap_ngc_sdk::connector::NgcResult<QueryResponse>>,
                > + Send
                + Sync,
        >;
        let run_case = |seed_ids: serde_json::Value, handler: MockForeachHandler| {
            let snap = Arc::clone(&snap);
            let plan = Arc::clone(&plan);
            let pipe = pipe.clone();
            async move {
                let clock = Arc::new(ManualClock::new(1_700_000_000_000));
                let mock = MockConnector::new().on_query(move |req, _scope| {
                    if req.operation == "seed" {
                        let st = json_map_to_prost_struct(
                            json!({ "ids": seed_ids }).as_object().expect("obj"),
                        );
                        return Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![st],
                                    last_for_index: true,
                                    error: None,
                                })),
                            }),
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete {
                                    upstream_calls: 1,
                                    ..Complete::default()
                                })),
                            }),
                        ])));
                    }
                    let items = handler(&req)?;
                    Ok(Box::pin(stream::iter(items)))
                });
                let branch = Arc::new(InProcess::from_connector(
                    mock,
                    ServerConfig::default().with_clock(clock.clone()),
                ));
                let registry = Arc::new(
                    ConnectorRegistry::builder()
                        .register(shop_uid, branch, 8)
                        .build(),
                );
                let mut deps = PipelineRuntimeDeps::new(registry);
                deps.clock = clock;
                let exec = PipelineExecutor::new(deps);
                let ctx = PipelineExecContext::new(
                    snap,
                    plan,
                    pipe,
                    Principal::new(
                        "agent-1",
                        PrincipalKind::Agent,
                        TenantId::new("acme").expect("tenant"),
                    ),
                    Instant::now() + Duration::from_secs(5),
                );
                exec.execute(&ctx).await
            }
        };

        // 1. Unknown foreach_index -> rejected as BranchError (step fails).
        let res_unknown = run_case(
            json!([1, 2]),
            Arc::new(move |_req| {
                Ok(vec![
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 99,
                            rows: vec![mk_row(1)],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    complete(),
                ])
            }),
        )
        .await;
        assert_eq!(res_unknown.steps[1].status, PipelineStepStatus::Failed);
        assert_eq!(
            res_unknown.steps[1].errors[0].code(),
            ErrorCode::BranchError
        );

        // 2. Double close -> rejected as BranchError.
        let res_double = run_case(
            json!([1, 2]),
            Arc::new(move |_req| {
                Ok(vec![
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 0,
                            rows: vec![mk_row(1)],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 0,
                            rows: Vec::new(),
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 1,
                            rows: vec![mk_row(2)],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    complete(),
                ])
            }),
        )
        .await;
        assert_eq!(res_double.steps[1].status, PipelineStepStatus::Failed);
        assert_eq!(res_double.steps[1].errors[0].code(), ErrorCode::BranchError);

        // 3. Row after close -> rejected as BranchError.
        let res_after = run_case(
            json!([1, 2]),
            Arc::new(move |_req| {
                Ok(vec![
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 0,
                            rows: vec![mk_row(1)],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 0,
                            rows: vec![mk_row(99)],
                            last_for_index: false,
                            error: None,
                        })),
                    }),
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 1,
                            rows: vec![mk_row(2)],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    complete(),
                ])
            }),
        )
        .await;
        assert_eq!(res_after.steps[1].status, PipelineStepStatus::Failed);
        assert_eq!(res_after.steps[1].errors[0].code(), ErrorCode::BranchError);

        // 4. Missing close on index 1 -> rejected as BranchError.
        let res_missing_close = run_case(
            json!([1, 2]),
            Arc::new(move |_req| {
                Ok(vec![
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 0,
                            rows: vec![mk_row(1)],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 1,
                            rows: vec![mk_row(2)],
                            last_for_index: false,
                            error: None,
                        })),
                    }),
                    complete(),
                ])
            }),
        )
        .await;
        assert_eq!(
            res_missing_close.steps[1].status,
            PipelineStepStatus::Failed
        );
        assert_eq!(
            res_missing_close.steps[1].errors[0].code(),
            ErrorCode::BranchError
        );

        // 5. Missing Complete -> partial = true with truncation error (never silently clean).
        let res_no_complete = run_case(
            json!([1, 2]),
            Arc::new(move |_req| {
                Ok(vec![
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 0,
                            rows: vec![mk_row(1)],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 1,
                            rows: vec![mk_row(2)],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                ])
            }),
        )
        .await;
        assert!(
            res_no_complete.partial,
            "missing Complete must set partial=true: {res_no_complete:?}"
        );
        assert!(
            res_no_complete.steps[1]
                .errors
                .iter()
                .any(|e| e.code() == ErrorCode::PartialResult),
            "missing Complete must emit PartialResult truncation error: {:?}",
            res_no_complete.steps[1].errors
        );

        // 6. Per-index error fails only its own index; sibling index succeeds.
        let res_per_idx = run_case(
            json!([1, 2]),
            Arc::new(move |_req| {
                let err1 = NgcErrorInfo::new(NgcErrorCode::NotFound, "cust 2 missing");
                Ok(vec![
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 0,
                            rows: vec![mk_row(1)],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 1,
                            rows: Vec::new(),
                            last_for_index: true,
                            error: Some(ngc_error_to_proto(&err1)),
                        })),
                    }),
                    complete(),
                ])
            }),
        )
        .await;
        assert!(res_per_idx.partial);
        assert_eq!(res_per_idx.steps[1].status, PipelineStepStatus::Completed);
        let arr = res_per_idx.steps[1]
            .data
            .as_ref()
            .and_then(serde_json::Value::as_array)
            .expect("array");
        assert_eq!(arr[0]["customer"]["name"], "Cust-1");
        assert!(arr[1].is_null());
        assert_eq!(res_per_idx.steps[1].errors.len(), 1);

        // 7. Multi-batch (max_batch_size = 2, 4 items -> 2 batches): failed batch 1 fails ONLY indices [2, 3]; batch 0 [0, 1] succeeds.
        let batch_no = Arc::new(AtomicUsize::new(0));
        let bn = Arc::clone(&batch_no);
        let res_multi_batch = run_case(
            json!([1, 2, 3, 4]),
            Arc::new(move |_req| {
                let call = bn.fetch_add(1, AtomicOrdering::SeqCst);
                if call == 1 {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "second batch failed",
                    ));
                }
                Ok(vec![
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 0,
                            rows: vec![mk_row(1)],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 1,
                            rows: vec![mk_row(2)],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    complete(),
                ])
            }),
        )
        .await;
        assert!(
            res_multi_batch.partial,
            "multi-batch partial failure must set partial=true: {res_multi_batch:?}"
        );
        assert_eq!(
            res_multi_batch.steps[1].status,
            PipelineStepStatus::Completed
        );
        let arr2 = res_multi_batch.steps[1]
            .data
            .as_ref()
            .and_then(serde_json::Value::as_array)
            .expect("array");
        assert_eq!(arr2.len(), 4);
        assert_eq!(arr2[0]["customer"]["name"], "Cust-1");
        assert_eq!(arr2[1]["customer"]["name"], "Cust-2");
        assert!(arr2[2].is_null());
        assert!(arr2[3].is_null());
        assert_eq!(res_multi_batch.steps[1].errors.len(), 2);
    }
}
