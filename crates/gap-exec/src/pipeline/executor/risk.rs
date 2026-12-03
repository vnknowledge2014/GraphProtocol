//! Multi-leaf outcome merging, directive evaluation, risk/trust helpers, and compensation resolution.

use super::*;

pub(super) fn combine_multi_leaf_outcomes(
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
    let mut completed_leaf_outcomes: BTreeMap<String, super::super::PriorLeafOutcome> =
        BTreeMap::new();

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
                        super::super::PriorLeafOutcome {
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

pub(super) fn count_mutate_leaves(node: &PlanNode) -> usize {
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

pub(in crate::pipeline) fn eval_directives_included_with_bound_vars(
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

pub(super) fn has_any_active_leaf(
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

pub(super) fn node_has_any_schema_root_field(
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

pub(super) const fn max_trust(a: TrustTier, b: TrustTier) -> TrustTier {
    match (a, b) {
        (TrustTier::T2, _) | (_, TrustTier::T2) => TrustTier::T2,
        (TrustTier::T1, _) | (_, TrustTier::T1) => TrustTier::T1,
        (TrustTier::T0, TrustTier::T0) => TrustTier::T0,
    }
}

pub(super) fn binding_matches_leaf(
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

pub(super) fn executed_bindings_active_trust_tier(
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

pub(super) fn executed_bindings_has_sensitive_field(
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

pub(super) fn executed_bindings_strongest_mutate_side_effect(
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

pub(super) fn node_active_trust_tier(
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

pub(super) fn collect_active_mutate_leaves<'a>(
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

pub(super) fn build_active_step_risk_input(
    snapshot: &Snapshot,
    step: &PipelineStepPlan,
    step_map: &BTreeMap<String, &PipelineStepPlan>,
    outer_variables: &serde_json::Map<String, serde_json::Value>,
) -> PipelineStepRiskInput {
    build_active_step_risk_input_with_vars(snapshot, step, step_map, outer_variables, None)
}

pub(super) fn build_active_step_risk_input_with_vars(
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

pub(super) fn build_active_step_risk_input_with_runtime(
    snapshot: &Snapshot,
    step: &PipelineStepPlan,
    step_map: &BTreeMap<String, &PipelineStepPlan>,
    outer_variables: &serde_json::Map<String, serde_json::Value>,
    resolved_step_vars: Option<&serde_json::Map<String, serde_json::Value>>,
    step_outcomes: Option<&BTreeMap<String, PipelineStepOutcome>>,
    step_runtime_records: Option<&BTreeMap<String, super::super::PipelineStepRuntimeRecord>>,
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

pub(super) fn eval_directives_strict_unresolved_false(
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

pub(super) fn node_has_unconditional_t2_branch(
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
pub(super) fn step_risk_is_purely_bound_conditional(
    snapshot: &Snapshot,
    step: &PipelineStepPlan,
    step_map: &BTreeMap<String, &PipelineStepPlan>,
    outer_variables: &serde_json::Map<String, serde_json::Value>,
    prior_outcomes: &BTreeMap<String, PipelineStepOutcome>,
    prior_runtime_records: &BTreeMap<String, super::super::PipelineStepRuntimeRecord>,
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

pub(super) fn node_has_active_t1_branch(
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

pub(super) fn node_has_active_mutation(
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

pub(super) fn node_has_active_t2_branch(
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

pub(super) fn iter_directives_classification<'a>(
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

pub(super) fn schema_directives_classification(
    directives: &apollo_compiler::schema::DirectiveList,
) -> String {
    iter_directives_classification(directives.iter().map(|c| &*c.node))
}

pub(super) fn type_classification(schema: &apollo_compiler::Schema, type_name: &str) -> String {
    match schema.types.get(type_name) {
        Some(ExtendedType::Object(obj)) => schema_directives_classification(&obj.directives),
        Some(ExtendedType::Interface(iface)) => schema_directives_classification(&iface.directives),
        Some(ExtendedType::Union(u)) => schema_directives_classification(&u.directives),
        _ => "normal".to_owned(),
    }
}

pub(super) fn field_def_classification(field_def: &FieldDefinition) -> String {
    iter_directives_classification(field_def.directives.iter().map(|n| &**n))
}

pub(super) fn field_and_return_type_classification(
    schema: &apollo_compiler::Schema,
    field_def: &FieldDefinition,
) -> String {
    let field_class = field_def_classification(field_def);
    let return_ty_class = type_classification(schema, field_def.ty.inner_named_type().as_str());
    combine_classification(&return_ty_class, &field_class)
}

pub(super) fn combine_classification(parent_class: &str, field_class: &str) -> String {
    if ActionRiskContribution::is_sensitive_classification(field_class) {
        field_class.to_owned()
    } else {
        parent_class.to_owned()
    }
}

pub(super) fn field_and_return_type_is_sensitive(
    schema: &apollo_compiler::Schema,
    field_def: &FieldDefinition,
) -> bool {
    ActionRiskContribution::is_sensitive_classification(&field_and_return_type_classification(
        schema, field_def,
    ))
}

pub(super) fn selection_has_active_sensitive_field(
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

pub(super) fn node_has_active_sensitive_field(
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

pub(super) fn collect_active_mutate_leaves_with_idem<'a>(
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

pub(in crate::pipeline) fn collect_step_bound_var_names(
    node: &PlanNode,
) -> std::collections::BTreeSet<&str> {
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

pub(super) fn arg_value_uses_any_var(
    val: &ArgValue,
    vars: &std::collections::BTreeSet<&str>,
) -> bool {
    match val {
        ArgValue::Literal(_) => false,
        ArgValue::Variable(name) => vars.contains(name.as_str()),
        ArgValue::List(items) => items.iter().any(|i| arg_value_uses_any_var(i, vars)),
        ArgValue::Object(entries) => entries.iter().any(|(_, v)| arg_value_uses_any_var(v, vars)),
    }
}

pub(super) fn mutate_node_uses_bound_vars(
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

pub(super) fn redact_arg_value_template(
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

pub(super) fn render_redacted_arg_template(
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

pub(super) fn side_effect_rank(level: SideEffectLevel) -> u8 {
    match level {
        SideEffectLevel::None => 0,
        SideEffectLevel::Reversible => 1,
        SideEffectLevel::Unknown => 2,
        SideEffectLevel::Irreversible => 3,
    }
}

pub(super) fn strongest_active_mutate_side_effect(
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

pub(super) fn extract_schema_compensate_op(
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

pub(super) fn resolve_mutate_leaf_compensate(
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

pub(super) fn lookup_comp_approval_proof<'a>(
    ctx: &'a PipelineExecContext,
    qualified_comp_op: &str,
) -> Option<&'a ApprovalProof> {
    ctx.approval_proofs.get(qualified_comp_op).or_else(|| {
        qualified_comp_op
            .split_once('.')
            .and_then(|(_, short)| ctx.approval_proofs.get(short))
    })
}

pub(super) fn effective_fetch_with_unpacked_vars<'a>(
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

pub(super) fn effective_mutate_with_unpacked_vars<'a>(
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

pub(super) fn arg_value_all_vars_present(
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

pub(super) fn build_static_fetch_args(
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

pub(super) fn plan_remaining_cost_units(cost: &gap_plan::PlanCost) -> Option<u32> {
    match cost.effective_budget {
        Some(budget) => Some(u32::try_from(budget).unwrap_or(u32::MAX)),
        None if cost.planned_cost > 0 => Some(u32::try_from(cost.planned_cost).unwrap_or(u32::MAX)),
        None => None,
    }
}
