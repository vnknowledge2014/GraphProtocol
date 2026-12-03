//! Task step receipt bindings, runtime provenance collection, and saga compensation validation.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_gapql_task_step_bindings_with_bindings(
    snapshot: &Snapshot,
    document: &str,
    variables: &Value,
    bindings: &[gap_exec::tasks::TaskBindingSpec],
    map: &mut BTreeMap<(String, String), gap_sec::audit::receipt::ReceiptBranchBinding>,
    taint: &mut gap_sec::audit::receipt::TaintSummary,
    has_mutation_op: &mut bool,
) {
    collect_gapql_task_step_bindings_with_authz(
        snapshot,
        document,
        variables,
        bindings,
        None,
        map,
        taint,
        has_mutation_op,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_gapql_task_step_bindings_with_authz(
    snapshot: &Snapshot,
    document: &str,
    variables: &Value,
    bindings: &[gap_exec::tasks::TaskBindingSpec],
    policy_authz: Option<(&CompiledPolicySet, &Principal, &AuthzContext)>,
    map: &mut BTreeMap<(String, String), gap_sec::audit::receipt::ReceiptBranchBinding>,
    taint: &mut gap_sec::audit::receipt::TaintSummary,
    has_mutation_op: &mut bool,
) {
    let Ok(ast_doc) = gap_ql::parse_executable_ast(document, "task_step.graphql") else {
        return;
    };
    let mut fragments: BTreeMap<&str, &apollo_compiler::ast::FragmentDefinition> = BTreeMap::new();
    let mut first_op: Option<&apollo_compiler::ast::OperationDefinition> = None;
    for def in &ast_doc.definitions {
        match def {
            AstDefinition::OperationDefinition(op) if first_op.is_none() => {
                first_op = Some(op);
            }
            AstDefinition::FragmentDefinition(frag) => {
                fragments.insert(frag.name.as_str(), frag);
            }
            _ => {}
        }
    }
    let Some(op) = first_op else {
        return;
    };
    let effective_vars = build_ast_effective_vars_with_bindings(op, variables, bindings);
    let root_type = match op.operation_type {
        AstOperationType::Query => "Query",
        AstOperationType::Mutation => "Mutation",
        AstOperationType::Subscription => "Subscription",
    };
    let before_len = map.len();
    let mut visited_frags = BTreeSet::new();
    collect_gapql_task_step_bindings_rec(
        snapshot,
        &op.selection_set,
        root_type,
        &effective_vars,
        &fragments,
        &mut visited_frags,
        policy_authz,
        map,
        taint,
    );
    if op.operation_type == AstOperationType::Mutation && map.len() > before_len {
        *has_mutation_op = true;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_gapql_task_step_bindings_rec(
    snapshot: &Snapshot,
    sels: &[AstSelection],
    parent_ty: &str,
    vars: &Map<String, Value>,
    fragments: &BTreeMap<&str, &apollo_compiler::ast::FragmentDefinition>,
    visited_frags: &mut BTreeSet<String>,
    policy_authz: Option<(&CompiledPolicySet, &Principal, &AuthzContext)>,
    map: &mut BTreeMap<(String, String), gap_sec::audit::receipt::ReceiptBranchBinding>,
    taint: &mut gap_sec::audit::receipt::TaintSummary,
) {
    let is_root_type = matches!(parent_ty, "Query" | "Mutation" | "Subscription");
    for sel in sels {
        match sel {
            AstSelection::InlineFragment(inline) => {
                if !ast_directives_included(&inline.directives, vars) {
                    continue;
                }
                let next_ty = inline
                    .type_condition
                    .as_ref()
                    .map_or(parent_ty, |tc| tc.as_str());
                collect_gapql_task_step_bindings_rec(
                    snapshot,
                    &inline.selection_set,
                    next_ty,
                    vars,
                    fragments,
                    visited_frags,
                    policy_authz,
                    map,
                    taint,
                );
            }
            AstSelection::FragmentSpread(spread) => {
                if !ast_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = fragments.get(name)
                        && ast_directives_included(&frag.directives, vars)
                    {
                        collect_gapql_task_step_bindings_rec(
                            snapshot,
                            &frag.selection_set,
                            frag.type_condition.as_str(),
                            vars,
                            fragments,
                            visited_frags,
                            policy_authz,
                            map,
                            taint,
                        );
                    }
                    visited_frags.remove(name);
                }
            }
            AstSelection::Field(field) => {
                if !ast_directives_included(&field.directives, vars) {
                    continue;
                }
                let fname = field.name.as_str();
                if fname.starts_with("__") {
                    continue;
                }
                let child_def = match snapshot.schema.types.get(parent_ty) {
                    Some(apollo_compiler::schema::ExtendedType::Object(o)) => o.fields.get(fname),
                    Some(apollo_compiler::schema::ExtendedType::Interface(i)) => {
                        i.fields.get(fname)
                    }
                    _ => None,
                };
                let coord = FieldCoordinate::new(parent_ty, fname);
                if let Some(uid) = snapshot.ownership.owner(&coord)
                    && let Some(bd) = snapshot.branches.get(&uid)
                {
                    if is_root_type {
                        let op_desc = bd
                            .operations
                            .iter()
                            .find(|o| o.id.name() == fname || o.id.as_str() == fname);
                        let space_opt = extract_task_step_vector_space_from_ast_field(field, vars);
                        if policy_authz.is_some_and(|(pol, prin, actx)| {
                            !policy_allows_task_step_root_field(
                                snapshot,
                                pol,
                                prin,
                                actx,
                                parent_ty,
                                fname,
                                bd,
                                op_desc.map(|v| &**v),
                                child_def.map(|v| &**v),
                                space_opt.as_deref(),
                            )
                        }) {
                            continue;
                        }
                        record_task_receipt_op(
                            map,
                            taint,
                            bd,
                            op_desc.map(|v| &**v),
                            fname,
                            parent_ty == "Mutation",
                        );
                    } else if matches!(bd.trust, TrustTier::T1 | TrustTier::T2) {
                        taint.untrusted_input = true;
                    }
                }
                if let Some(edge) = snapshot.joins.lookup(parent_ty, fname)
                    && let Some(rhs_bd) = snapshot
                        .branches
                        .values()
                        .find(|b| b.id == edge.target_operation.branch())
                {
                    let op_desc = rhs_bd
                        .operations
                        .iter()
                        .find(|o| o.id == edge.target_operation);
                    if policy_authz.is_some_and(|(pol, prin, actx)| {
                        !policy_allows_task_step_join(
                            snapshot,
                            pol,
                            prin,
                            actx,
                            parent_ty,
                            fname,
                            edge,
                            rhs_bd,
                            op_desc.map(|v| &**v),
                            child_def.map(|v| &**v),
                        )
                    }) {
                        continue;
                    }
                    record_task_receipt_op(
                        map,
                        taint,
                        rhs_bd,
                        op_desc.map(|v| &**v),
                        edge.target_operation.name(),
                        false,
                    );
                }
                if let Some(fd) = child_def {
                    if fd
                        .directives
                        .iter()
                        .any(|d| matches!(d.name.as_str(), "pii" | "auth"))
                    {
                        taint.sensitive_access = true;
                    }
                    if !field.selection_set.is_empty() {
                        collect_gapql_task_step_bindings_rec(
                            snapshot,
                            &field.selection_set,
                            fd.ty.inner_named_type().as_str(),
                            vars,
                            fragments,
                            visited_frags,
                            policy_authz,
                            map,
                            taint,
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
pub(super) fn collect_task_receipt_bindings_and_taint(
    snapshot: &Snapshot,
    steps: &[gap_exec::tasks::TaskStepSpec],
    persisted_store: &dyn gap_ql::PersistedOperationStore,
) -> (
    Vec<gap_sec::audit::receipt::ReceiptBranchBinding>,
    gap_sec::audit::receipt::TaintSummary,
) {
    collect_task_receipt_bindings_and_taint_with_strategy(
        snapshot,
        TaskStrategy::Dag,
        steps,
        persisted_store,
    )
}

#[cfg(test)]
pub(super) fn collect_task_receipt_bindings_and_taint_with_strategy(
    snapshot: &Snapshot,
    strategy: TaskStrategy,
    steps: &[gap_exec::tasks::TaskStepSpec],
    persisted_store: &dyn gap_ql::PersistedOperationStore,
) -> (
    Vec<gap_sec::audit::receipt::ReceiptBranchBinding>,
    gap_sec::audit::receipt::TaintSummary,
) {
    collect_task_receipt_bindings_and_taint_with_runtime(
        snapshot,
        strategy,
        steps,
        persisted_store,
        None,
        &snapshot.tenant_id.scope(),
        TaskId::new_v7(),
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_task_receipt_bindings_and_taint_with_runtime(
    snapshot: &Snapshot,
    strategy: TaskStrategy,
    steps: &[gap_exec::tasks::TaskStepSpec],
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    tracker: Option<&TaskStepRuntimeTracker>,
    tenant: &TenantScope,
    task_id: TaskId,
    step_snapshots: Option<&[TaskStepSnapshot]>,
    completed_step_order: Option<&[usize]>,
) -> (
    Vec<gap_sec::audit::receipt::ReceiptBranchBinding>,
    gap_sec::audit::receipt::TaintSummary,
) {
    let mut map: BTreeMap<(String, String), gap_sec::audit::receipt::ReceiptBranchBinding> =
        BTreeMap::new();
    let mut taint = gap_sec::audit::receipt::TaintSummary::default();
    let mut has_mutation_op = false;

    for (step_idx, step) in steps.iter().enumerate() {
        let mut step_has_mut = false;
        let persisted_rec = tracker
            .and_then(|t| t.get_step(tenant, task_id, &step.id))
            .or_else(|| {
                step_snapshots
                    .and_then(|ss| ss.get(step_idx))
                    .and_then(|snap| snap.runtime_record.as_ref())
                    .map(ExecutedStepRuntimeRecord::from_task_step_record)
            });
        if let Some(rec) = persisted_rec {
            for (k, v) in rec.bindings {
                map.entry(k).or_insert(v);
            }
            taint.untrusted_input |= rec.taint.untrusted_input;
            taint.sensitive_access |= rec.taint.sensitive_access;
            taint.side_effect |= rec.taint.side_effect;
            step_has_mut = rec.has_mutation_op;
        } else {
            if let Some(ss) = step_snapshots {
                let Some(snap) = ss.get(step_idx) else {
                    continue;
                };
                let is_skipped_on_missing = snap.skipped_on_missing
                    || (snap.state == TaskStatus::Completed
                        && matches!(snap.result, None | Some(Value::Null))
                        && completed_step_order.is_some_and(|co| !co.contains(&step_idx)));
                let allow_static_fallback = match snap.state {
                    TaskStatus::Completed => !is_skipped_on_missing,
                    TaskStatus::Failed => {
                        matches!(step.kind, gap_exec::tasks::TaskStepKind::Delegate { .. })
                            && snap.remote_task_id.is_some()
                    }
                    TaskStatus::Submitted
                    | TaskStatus::Working
                    | TaskStatus::InputRequired
                    | TaskStatus::AuthRequired
                    | TaskStatus::Rejected
                    | TaskStatus::Canceled => false,
                };
                if !allow_static_fallback {
                    continue;
                }
            }
            match &step.kind {
                gap_exec::tasks::TaskStepKind::Gapql {
                    document,
                    variables,
                } => {
                    collect_gapql_task_step_bindings_with_bindings(
                        snapshot,
                        document,
                        variables,
                        &step.bindings,
                        &mut map,
                        &mut taint,
                        &mut step_has_mut,
                    );
                }
                gap_exec::tasks::TaskStepKind::Operation { operation, .. } => {
                    let op_trimmed = operation.trim();
                    for bd in snapshot.branches.values() {
                        if let Some(od) = bd
                            .operations
                            .iter()
                            .find(|o| submit_task_branch_op_matches(bd, o, op_trimmed))
                        {
                            if od.kind == OpKind::Mutation {
                                step_has_mut = true;
                            }
                            record_task_receipt_op(
                                &mut map,
                                &mut taint,
                                bd,
                                Some(od),
                                od.id.name(),
                                od.kind == OpKind::Mutation,
                            );
                        }
                    }
                }
                gap_exec::tasks::TaskStepKind::Delegate {
                    branch, operation, ..
                } => {
                    if let Some(bd) = snapshot.branches.values().find(|b| b.id.as_str() == branch) {
                        let od = bd
                            .operations
                            .iter()
                            .find(|o| o.id.as_str() == operation || o.id.name() == operation);
                        record_task_receipt_op(
                            &mut map,
                            &mut taint,
                            bd,
                            od.map(|v| &**v),
                            operation,
                            false,
                        );
                    }
                }
                gap_exec::tasks::TaskStepKind::PersistedOperationId {
                    persisted_operation_id,
                    variables,
                } => {
                    if let Ok(pid) = gap_ql::PersistedOperationId::parse(persisted_operation_id)
                        && let Some(doc) = persisted_store.get_document(&pid)
                    {
                        collect_gapql_task_step_bindings_with_bindings(
                            snapshot,
                            &doc,
                            variables,
                            &step.bindings,
                            &mut map,
                            &mut taint,
                            &mut step_has_mut,
                        );
                    }
                }
            }
        }
        if step_has_mut {
            has_mutation_op = true;
            for anc in gap_exec::tasks::collect_task_step_ancestors(strategy, steps, step_idx) {
                let mut anc_meta = Vec::new();
                if let Some(rt_meta) = tracker
                    .and_then(|t| t.step_risk_metadata(tenant, task_id, &anc.id))
                    .or_else(|| {
                        step_snapshots.and_then(|ss| {
                            steps
                                .iter()
                                .position(|s| s.id == anc.id)
                                .and_then(|anc_idx| ss.get(anc_idx))
                                .and_then(|snap| snap.runtime_record.as_ref())
                                .map(|r| r.risk_metadata.clone())
                        })
                    })
                {
                    anc_meta.extend(rt_meta);
                } else {
                    let anc_executed = step_snapshots.is_none_or(|ss| {
                        steps
                            .iter()
                            .position(|s| s.id == anc.id)
                            .and_then(|anc_idx| {
                                ss.get(anc_idx).map(|s| {
                                    s.state == TaskStatus::Completed
                                        && !s.skipped_on_missing
                                        && !(matches!(s.result, None | Some(Value::Null))
                                            && completed_step_order
                                                .is_some_and(|co| !co.contains(&anc_idx)))
                                })
                            })
                            .unwrap_or(false)
                    });
                    if anc_executed {
                        collect_task_step_risk_metadata(
                            snapshot,
                            &anc,
                            Some(persisted_store),
                            &mut anc_meta,
                        );
                    }
                }
                if anc_meta
                    .iter()
                    .any(|(t, _)| matches!(t, TrustTier::T1 | TrustTier::T2))
                {
                    taint.untrusted_input = true;
                }
                if anc_meta
                    .iter()
                    .any(|(_, cls)| ActionRiskContribution::is_sensitive_classification(cls))
                {
                    taint.sensitive_access = true;
                }
            }
        }
    }

    taint.side_effect |= has_mutation_op;
    (map.into_values().collect(), taint)
}

pub(super) fn collect_task_step_provenance_with_policy(
    snapshot: &Snapshot,
    steps: &[gap_exec::tasks::TaskStepSpec],
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    policy_authz: Option<(&CompiledPolicySet, &Principal, &AuthzContext)>,
) -> Vec<ResponseProvenance> {
    collect_task_step_provenance_with_runtime(
        snapshot,
        steps,
        persisted_store,
        None,
        &snapshot.tenant_id.scope(),
        TaskId::new_v7(),
        None,
        None,
        policy_authz,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_task_step_provenance_with_runtime(
    snapshot: &Snapshot,
    steps: &[gap_exec::tasks::TaskStepSpec],
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    tracker: Option<&TaskStepRuntimeTracker>,
    tenant: &TenantScope,
    task_id: TaskId,
    step_snapshots: Option<&[TaskStepSnapshot]>,
    completed_step_order: Option<&[usize]>,
    policy_authz: Option<(&CompiledPolicySet, &Principal, &AuthzContext)>,
) -> Vec<ResponseProvenance> {
    let mut out = Vec::new();
    for (step_idx, step) in steps.iter().enumerate() {
        let mut step_map = BTreeMap::new();
        let mut step_taint = gap_sec::audit::receipt::TaintSummary::default();
        let mut has_mut = false;
        let persisted_rec = tracker
            .and_then(|t| t.get_step(tenant, task_id, &step.id))
            .or_else(|| {
                step_snapshots
                    .and_then(|ss| ss.get(step_idx))
                    .and_then(|snap| snap.runtime_record.as_ref())
                    .map(ExecutedStepRuntimeRecord::from_task_step_record)
            });
        if let Some(rec) = persisted_rec {
            step_map = rec.bindings;
        } else {
            if let Some(ss) = step_snapshots {
                let Some(snap) = ss.get(step_idx) else {
                    continue;
                };
                let is_skipped_on_missing = snap.skipped_on_missing
                    || (snap.state == TaskStatus::Completed
                        && matches!(snap.result, None | Some(Value::Null))
                        && completed_step_order.is_some_and(|co| !co.contains(&step_idx)));
                let allow_static_fallback = match snap.state {
                    TaskStatus::Completed => !is_skipped_on_missing,
                    TaskStatus::Failed => {
                        matches!(step.kind, gap_exec::tasks::TaskStepKind::Delegate { .. })
                            && snap.remote_task_id.is_some()
                    }
                    TaskStatus::Submitted
                    | TaskStatus::Working
                    | TaskStatus::InputRequired
                    | TaskStatus::AuthRequired
                    | TaskStatus::Rejected
                    | TaskStatus::Canceled => false,
                };
                if !allow_static_fallback {
                    continue;
                }
            }
            match &step.kind {
                gap_exec::tasks::TaskStepKind::Gapql {
                    document,
                    variables,
                } => {
                    collect_gapql_task_step_bindings_with_authz(
                        snapshot,
                        document,
                        variables,
                        &step.bindings,
                        policy_authz,
                        &mut step_map,
                        &mut step_taint,
                        &mut has_mut,
                    );
                }
                gap_exec::tasks::TaskStepKind::Operation {
                    operation,
                    variables,
                } => {
                    let op_trimmed = operation.trim();
                    let space_opt = extract_task_step_vector_space_from_vars(variables);
                    for bd in snapshot.branches.values() {
                        if let Some(od) = bd
                            .operations
                            .iter()
                            .find(|o| submit_task_branch_op_matches(bd, o, op_trimmed))
                        {
                            let allowed = policy_authz.is_none_or(|(pol, prin, actx)| {
                                let delegators = builtin_delegators(prin);
                                let mut res = ResourceAttributes::operation(
                                    od.id.as_str().to_owned(),
                                    prin.tenant.clone(),
                                    bd.id.as_str(),
                                    bd.trust,
                                    od.side_effect.level,
                                );
                                res.status = bd.status;
                                res.group = od.group.to_string();
                                let field_cls = lookup_branch_op_field(snapshot, bd, od)
                                    .map_or_else(
                                        || "normal".to_owned(),
                                        |fd| mutation_field_classification(&snapshot.schema, fd),
                                    );
                                res.classification = field_cls.clone();
                                let action = if od.kind == OpKind::Mutation {
                                    AuthzAction::Mutate
                                } else {
                                    AuthzAction::Execute
                                };
                                let op_name = od.id.name();
                                let is_vector_branch = bd.endpoint.transport == "vector"
                                    || gap_ql::is_vector_routing_op_name(op_name)
                                    || op_name.ends_with("searchVectors")
                                    || op_name.ends_with("getPoints")
                                    || op_name.ends_with("upsertPoints")
                                    || op_name.ends_with("deletePoints")
                                    || op_name.ends_with("searchByText");
                                if is_vector_branch && let Some(space_name) = space_opt.as_deref() {
                                    let mut space_res = ResourceAttributes::embedding_space(
                                        space_name,
                                        prin.tenant.clone(),
                                        bd.id.as_str(),
                                        bd.trust,
                                        od.side_effect.level,
                                    );
                                    space_res.status = bd.status;
                                    space_res.group = od.group.to_string();
                                    space_res.classification = field_cls;
                                    if !evaluate_task_step_embedding_space(
                                        pol,
                                        prin,
                                        &delegators,
                                        action,
                                        &space_res,
                                        actx,
                                    ) {
                                        return false;
                                    }
                                }
                                evaluate_task_step_op_or_elem(
                                    pol,
                                    prin,
                                    &delegators,
                                    action,
                                    &res,
                                    actx,
                                )
                            });
                            if allowed {
                                record_task_receipt_op(
                                    &mut step_map,
                                    &mut step_taint,
                                    bd,
                                    Some(od),
                                    od.id.name(),
                                    od.kind == OpKind::Mutation,
                                );
                            }
                        }
                    }
                }
                gap_exec::tasks::TaskStepKind::Delegate {
                    branch, operation, ..
                } => {
                    if let Some(bd) = snapshot.branches.values().find(|b| b.id.as_str() == branch) {
                        let od = bd
                            .operations
                            .iter()
                            .find(|o| o.id.as_str() == operation || o.id.name() == operation);
                        let allowed = policy_authz.is_none_or(|(pol, prin, actx)| {
                            let delegators = builtin_delegators(prin);
                            let se = od.map_or(SideEffectLevel::None, |o| o.side_effect.level);
                            let op_id = od.map_or_else(
                                || format!("{}.{operation}", bd.id.as_str()),
                                |o| o.id.as_str().to_owned(),
                            );
                            let mut res = ResourceAttributes::operation(
                                op_id,
                                prin.tenant.clone(),
                                bd.id.as_str(),
                                bd.trust,
                                se,
                            );
                            res.status = bd.status;
                            if let Some(o) = od {
                                res.group = o.group.to_string();
                            }
                            evaluate_task_step_op_or_elem(
                                pol,
                                prin,
                                &delegators,
                                AuthzAction::Execute,
                                &res,
                                actx,
                            )
                        });
                        if allowed {
                            record_task_receipt_op(
                                &mut step_map,
                                &mut step_taint,
                                bd,
                                od.map(|v| &**v),
                                operation,
                                false,
                            );
                        }
                    }
                }
                gap_exec::tasks::TaskStepKind::PersistedOperationId {
                    persisted_operation_id,
                    variables,
                } => {
                    if let Ok(pid) = gap_ql::PersistedOperationId::parse(persisted_operation_id)
                        && let Some(doc) = persisted_store.get_document(&pid)
                    {
                        collect_gapql_task_step_bindings_with_authz(
                            snapshot,
                            &doc,
                            variables,
                            &step.bindings,
                            policy_authz,
                            &mut step_map,
                            &mut step_taint,
                            &mut has_mut,
                        );
                    }
                }
            }
        }
        for binding in step_map.into_values() {
            out.push(ResponseProvenance {
                step_id: Some(step.id.clone()),
                field: None,
                branch: binding.branch_id,
                operation: Some(binding.operation_id),
                trust: binding.trust_tier,
            });
        }
    }
    out
}

pub(super) fn schema_mutation_compensate_op(
    snapshot: &Snapshot,
    mutation_field: &str,
    branch_slug: &str,
) -> Option<String> {
    let mut_type = snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let apollo_compiler::schema::ExtendedType::Object(obj) = snapshot.schema.types.get(mut_type)?
    else {
        return None;
    };
    let field_def = obj.fields.get(mutation_field)?;
    let comp_dir = field_def.directives.get("compensate")?;
    for arg in &comp_dir.arguments {
        if arg.name.as_str() == "with"
            && let AstValue::String(s) = &*arg.value
        {
            return Some(if s.contains('.') {
                s.clone()
            } else {
                format!("{branch_slug}.{s}")
            });
        }
    }
    None
}

pub(super) fn resolve_gapql_step_compensate_op_with_bindings(
    snapshot: &Snapshot,
    document: &str,
    variables: &Value,
    bindings: &[gap_exec::tasks::TaskBindingSpec],
) -> Option<String> {
    let mut_root_ty = snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let mut_fields =
        collect_gapql_root_mutation_fields_with_bindings(snapshot, document, variables, bindings);
    for fname in mut_fields {
        let coord = FieldCoordinate::new(mut_root_ty, &fname);
        if let Some(uid) = snapshot.ownership.owner(&coord)
            && let Some(bd) = snapshot.branches.get(&uid)
            && let Some(comp) = schema_mutation_compensate_op(snapshot, &fname, bd.id.as_str())
        {
            return Some(comp);
        }
    }
    None
}

pub(super) fn populate_missing_task_compensations(
    snapshot: &Snapshot,
    steps: &mut [TaskStepSpec],
    persisted_store: &dyn gap_ql::PersistedOperationStore,
) {
    for step in steps {
        if step.compensate_operation.is_some() {
            continue;
        }
        let resolved = match &step.kind {
            gap_exec::tasks::TaskStepKind::Operation { operation, .. } => {
                find_branch_op(snapshot, operation, Some(OpKind::Mutation)).and_then(|(bd, od)| {
                    schema_mutation_compensate_op(snapshot, od.id.name(), bd.id.as_str())
                })
            }
            gap_exec::tasks::TaskStepKind::Gapql {
                document,
                variables,
            } => resolve_gapql_step_compensate_op_with_bindings(
                snapshot,
                document,
                variables,
                &step.bindings,
            ),
            gap_exec::tasks::TaskStepKind::PersistedOperationId {
                persisted_operation_id,
                variables,
            } => gap_ql::PersistedOperationId::parse(persisted_operation_id)
                .ok()
                .and_then(|pid| persisted_store.get_document(&pid))
                .and_then(|doc| {
                    resolve_gapql_step_compensate_op_with_bindings(
                        snapshot,
                        &doc,
                        variables,
                        &step.bindings,
                    )
                }),
            gap_exec::tasks::TaskStepKind::Delegate { .. } => None,
        };
        if let Some(comp) = resolved {
            step.compensate_operation = Some(comp);
        }
    }
}

pub(super) fn collect_gapql_root_mutation_fields_with_bindings(
    snapshot: &Snapshot,
    document: &str,
    variables: &Value,
    bindings: &[gap_exec::tasks::TaskBindingSpec],
) -> Vec<String> {
    let Ok(ast_doc) = gap_ql::parse_executable_ast(document, "task_comp") else {
        return Vec::new();
    };
    let mut fragments: BTreeMap<&str, &apollo_compiler::ast::FragmentDefinition> = BTreeMap::new();
    let mut mut_ops = Vec::new();
    for def in &ast_doc.definitions {
        match def {
            AstDefinition::OperationDefinition(op)
                if op.operation_type == AstOperationType::Mutation =>
            {
                mut_ops.push(op);
            }
            AstDefinition::FragmentDefinition(frag) => {
                fragments.insert(frag.name.as_str(), frag);
            }
            _ => {}
        }
    }
    let mut_root_ty = snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let mut fields = Vec::new();
    let mut visited_frags = BTreeSet::new();
    for op in mut_ops {
        let effective_vars = build_ast_effective_vars_with_bindings(op, variables, bindings);
        collect_gapql_root_mutation_fields_rec(
            &op.selection_set,
            mut_root_ty,
            &effective_vars,
            &fragments,
            &mut visited_frags,
            &mut fields,
        );
    }
    fields
}

pub(super) fn collect_gapql_root_mutation_fields_rec(
    sels: &[AstSelection],
    mut_root_ty: &str,
    vars: &Map<String, Value>,
    fragments: &BTreeMap<&str, &apollo_compiler::ast::FragmentDefinition>,
    visited_frags: &mut BTreeSet<String>,
    fields: &mut Vec<String>,
) {
    for sel in sels {
        match sel {
            AstSelection::Field(f) => {
                if !ast_directives_included(&f.directives, vars) {
                    continue;
                }
                let fname = f.name.as_str();
                if !fname.starts_with("__") {
                    fields.push(fname.to_owned());
                }
            }
            AstSelection::InlineFragment(inline) => {
                if ast_directives_included(&inline.directives, vars)
                    && inline
                        .type_condition
                        .as_ref()
                        .is_none_or(|tc| tc.as_str() == mut_root_ty)
                {
                    collect_gapql_root_mutation_fields_rec(
                        &inline.selection_set,
                        mut_root_ty,
                        vars,
                        fragments,
                        visited_frags,
                        fields,
                    );
                }
            }
            AstSelection::FragmentSpread(spread) => {
                if !ast_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = fragments.get(name)
                        && ast_directives_included(&frag.directives, vars)
                        && frag.type_condition.as_str() == mut_root_ty
                    {
                        collect_gapql_root_mutation_fields_rec(
                            &frag.selection_set,
                            mut_root_ty,
                            vars,
                            fragments,
                            visited_frags,
                            fields,
                        );
                    }
                    visited_frags.remove(name);
                }
            }
        }
    }
}

pub(super) fn resolve_submit_task_operation_field<'a>(
    snapshot: &'a Snapshot,
    raw_name: &str,
) -> Option<&'a apollo_compiler::schema::FieldDefinition> {
    let op = raw_name.trim();
    if op.is_empty() {
        return None;
    }
    let query_ty = snapshot
        .schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |n| n.as_str());
    let mutation_ty = snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let query_obj = snapshot.schema.get_object(query_ty);
    let mutation_obj = snapshot.schema.get_object(mutation_ty);

    if let Some((prefix, suffix)) = op.split_once('.') {
        for bd in snapshot.branches.values() {
            if bd.id.as_str() != prefix {
                continue;
            }
            if let Some(od) = bd
                .operations
                .iter()
                .find(|o| o.id.as_str() == op || o.id.name() == suffix)
            {
                let (target_ty, target_obj) = match od.kind {
                    OpKind::Query => (query_ty, query_obj),
                    OpKind::Mutation => (mutation_ty, mutation_obj),
                    OpKind::Subscription | OpKind::Task => continue,
                };
                if let Some(obj) = target_obj {
                    let underscored = format!("{prefix}_{}", od.id.name());
                    if let Some(f) = obj.fields.get(underscored.as_str()) {
                        return Some(f);
                    }
                    if let Some(f) = obj.fields.get(od.id.name())
                        && snapshot
                            .ownership
                            .owner(&FieldCoordinate::new(target_ty, od.id.name()))
                            .is_none_or(|uid| uid == bd.uid)
                    {
                        return Some(f);
                    }
                }
            }
        }
        let underscored = format!("{prefix}_{suffix}");
        for (root_ty, obj) in [(query_ty, query_obj), (mutation_ty, mutation_obj)] {
            let Some(obj) = obj else {
                continue;
            };
            if let Some(f) = obj.fields.get(underscored.as_str())
                && snapshot
                    .ownership
                    .owner(&FieldCoordinate::new(root_ty, underscored.as_str()))
                    .and_then(|uid| snapshot.branches.get(&uid))
                    .is_some_and(|bd| bd.id.as_str() == prefix)
            {
                return Some(f);
            }
            if let Some(f) = obj.fields.get(suffix)
                && snapshot
                    .ownership
                    .owner(&FieldCoordinate::new(root_ty, suffix))
                    .and_then(|uid| snapshot.branches.get(&uid))
                    .is_some_and(|bd| bd.id.as_str() == prefix)
            {
                return Some(f);
            }
        }
        return None;
    }

    if let Some(q) = query_obj
        && let Some(f) = q.fields.get(op)
    {
        return Some(f);
    }
    if let Some(m) = mutation_obj
        && let Some(f) = m.fields.get(op)
    {
        return Some(f);
    }
    if let Some((bd, od)) = find_branch_op(snapshot, op, None) {
        let target_obj = match od.kind {
            OpKind::Query => query_obj,
            OpKind::Mutation => mutation_obj,
            OpKind::Subscription | OpKind::Task => None,
        };
        if let Some(obj) = target_obj {
            let underscored = format!("{}_{}", bd.id.as_str(), od.id.name());
            if let Some(f) = obj.fields.get(underscored.as_str()) {
                return Some(f);
            }
            if let Some(f) = obj.fields.get(od.id.name()) {
                return Some(f);
            }
        }
    }
    None
}

pub(super) fn validate_submit_task_steps_runtime(
    snapshot: &Snapshot,
    steps: &[TaskStepSpec],
    persisted_store: &dyn gap_ql::PersistedOperationStore,
) -> GapResult<()> {
    let valid_schema =
        apollo_compiler::validation::Valid::assume_valid_ref(snapshot.schema.as_ref());
    for step in steps {
        let bound_vars: BTreeSet<&str> = step
            .bindings
            .iter()
            .map(|b| b.to_var.trim_start_matches('$'))
            .collect();
        match &step.kind {
            gap_exec::tasks::TaskStepKind::Gapql {
                document,
                variables,
            } => {
                let ast = gap_ql::parse_executable_ast(document, "submit_task_step.graphql")
                    .map_err(|mut errs| {
                        errs.drain(..).next().unwrap_or_else(|| {
                            GapError::new(ErrorCode::ParseError, "invalid task step gapql")
                        })
                    })?;
                gap_ql::check_ast_for_nested_pipeline_or_task(&ast)?;
                gap_ql::check_dynamic_space_binding_ast(&ast, &bound_vars)?;
                if !bound_vars.is_empty() {
                    let declared_vars: BTreeSet<&str> = ast
                        .definitions
                        .iter()
                        .find_map(|d| match d {
                            apollo_compiler::ast::Definition::OperationDefinition(op) => Some(op),
                            _ => None,
                        })
                        .map(|op| op.variables.iter().map(|v| v.name.as_str()).collect())
                        .unwrap_or_default();
                    for bv in &bound_vars {
                        if !declared_vars.contains(bv) {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "submitTask step `{}` binding `toVar: \"{bv}\"` is not declared in the step operation (FLOW-003, FLOW-004)",
                                    step.id
                                ),
                            ));
                        }
                    }
                }
                gap_ql::validate_ast_step_variables_json(
                    valid_schema,
                    &step.id,
                    &ast,
                    &bound_vars,
                    variables,
                )
                .map_err(|mut errs| {
                    errs.drain(..).next().unwrap_or_else(|| {
                        GapError::new(ErrorCode::TypeMismatch, "invalid step variables")
                    })
                })?;
                let mut_fields = collect_gapql_root_mutation_fields_with_bindings(
                    snapshot,
                    document,
                    variables,
                    &step.bindings,
                );
                if mut_fields.len() > 1 {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "submitTask step `{}` contains {} root mutations; each submitTask step may contain at most one mutation (`FLOW-007`)",
                            step.id,
                            mut_fields.len()
                        ),
                    ));
                }
            }
            gap_exec::tasks::TaskStepKind::PersistedOperationId {
                persisted_operation_id,
                variables,
            } => {
                let pid = gap_ql::PersistedOperationId::parse(persisted_operation_id)?;
                let Some(doc) = persisted_store.get_document(&pid) else {
                    return Err(GapError::new(
                        ErrorCode::PersistedOperationNotFound,
                        format!(
                            "submitTask step `{}` persistedOperationId `{persisted_operation_id}` was not found (GQL-061)",
                            step.id
                        ),
                    ));
                };
                let ast = gap_ql::parse_executable_ast(&doc, "submit_task_persisted.graphql")
                    .map_err(|mut errs| {
                        errs.drain(..).next().unwrap_or_else(|| {
                            GapError::new(
                                ErrorCode::ParseError,
                                "invalid persisted task step document",
                            )
                        })
                    })?;
                gap_ql::check_ast_for_nested_pipeline_or_task(&ast)?;
                gap_ql::check_dynamic_space_binding_ast(&ast, &bound_vars)?;
                if !bound_vars.is_empty() {
                    let declared_vars: BTreeSet<&str> = ast
                        .definitions
                        .iter()
                        .find_map(|d| match d {
                            apollo_compiler::ast::Definition::OperationDefinition(op) => Some(op),
                            _ => None,
                        })
                        .map(|op| op.variables.iter().map(|v| v.name.as_str()).collect())
                        .unwrap_or_default();
                    for bv in &bound_vars {
                        if !declared_vars.contains(bv) {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "submitTask step `{}` binding `toVar: \"{bv}\"` is not declared in the step operation (FLOW-003, FLOW-004)",
                                    step.id
                                ),
                            ));
                        }
                    }
                }
                gap_ql::validate_ast_step_variables_json(
                    valid_schema,
                    &step.id,
                    &ast,
                    &bound_vars,
                    variables,
                )
                .map_err(|mut errs| {
                    errs.drain(..).next().unwrap_or_else(|| {
                        GapError::new(ErrorCode::TypeMismatch, "invalid step variables")
                    })
                })?;
                let mut_fields = collect_gapql_root_mutation_fields_with_bindings(
                    snapshot,
                    &doc,
                    variables,
                    &step.bindings,
                );
                if mut_fields.len() > 1 {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "submitTask step `{}` persistedOperationId contains {} root mutations; each submitTask step may contain at most one mutation (`FLOW-007`)",
                            step.id,
                            mut_fields.len()
                        ),
                    ));
                }
            }
            gap_exec::tasks::TaskStepKind::Operation {
                operation,
                variables,
            } => {
                let op = operation.trim();
                if op.is_empty() {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "submitTask step `{}` `operation` must be non-empty (FLOW-003)",
                            step.id
                        ),
                    ));
                }
                if matches!(
                    op,
                    "gap.pipeline"
                        | "gap.runPipeline"
                        | "gap.submitTask"
                        | "pipeline"
                        | "runPipeline"
                        | "submitTask"
                ) || op.ends_with(".pipeline")
                    || op.ends_with(".runPipeline")
                    || op.ends_with(".submitTask")
                {
                    return Err(GapError::new(
                        ErrorCode::OperationNotAllowed,
                        format!(
                            "nested `{op}` inside a submitTask step is forbidden (FLOW-002, FLOW-004)"
                        ),
                    ));
                }
                if gap_ql::is_vector_routing_op_name(op)
                    && let Some(bound_name) = ["space", "input"]
                        .into_iter()
                        .find(|v| bound_vars.contains(v))
                {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "dynamic step output binding into `{op}.{bound_name}` via `${bound_name}` is forbidden (FLOW-002, VEC-008)"
                        ),
                    ));
                }
                if !variables.is_object() && !variables.is_null() {
                    return Err(GapError::new(
                        ErrorCode::TypeMismatch,
                        format!(
                            "step `{}` `variables` must resolve to a JSON object",
                            step.id
                        ),
                    ));
                }
                let Some(field_def) = resolve_submit_task_operation_field(snapshot, op) else {
                    return Err(GapError::new(
                        ErrorCode::UnknownField,
                        format!(
                            "submitTask step `{}` references unknown or hidden operation `{op}`",
                            step.id
                        ),
                    ));
                };
                let inner_type_name = field_def.ty.inner_named_type().as_str();
                if matches!(
                    snapshot.schema.types.get(inner_type_name),
                    Some(
                        apollo_compiler::schema::ExtendedType::Object(_)
                            | apollo_compiler::schema::ExtendedType::Interface(_)
                            | apollo_compiler::schema::ExtendedType::Union(_)
                    )
                ) {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "submitTask step `{}` bare `operation: \"{op}\"` returns composite type `{inner_type_name}`; an explicit selection set via `gapql` or `persistedOperationId` is required (FLOW-003, SEC-021)",
                            step.id
                        ),
                    ));
                }
                for bv in &bound_vars {
                    if !field_def
                        .arguments
                        .iter()
                        .any(|arg| arg.name.as_str() == *bv)
                    {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "submitTask step `{}` binding references undeclared argument `${bv}` on operation `{op}` (FLOW-003, FLOW-004)",
                                step.id
                            ),
                        ));
                    }
                }
                let valid_schema =
                    apollo_compiler::validation::Valid::assume_valid_ref(snapshot.schema.as_ref());
                let is_mut = find_branch_op(snapshot, op, Some(OpKind::Mutation)).is_some();
                if let Err(mut errs) = gap_ql::validate_operation_step_variables_json(
                    valid_schema,
                    &step.id,
                    op,
                    is_mut,
                    field_def,
                    &bound_vars,
                    variables,
                ) {
                    return Err(errs.drain(..).next().unwrap_or_else(|| {
                        GapError::new(ErrorCode::ValidationError, "invalid step variables")
                    }));
                }
            }
            gap_exec::tasks::TaskStepKind::Delegate { .. } => {}
        }
    }
    Ok(())
}

pub(super) fn validate_task_saga_compensations(
    snapshot: &Snapshot,
    steps: &mut [TaskStepSpec],
    persisted_store: &dyn gap_ql::PersistedOperationStore,
) -> GapResult<()> {
    populate_missing_task_compensations(snapshot, steps, persisted_store);
    let mut_root_ty = snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    for step in steps {
        match &step.kind {
            gap_exec::tasks::TaskStepKind::Operation { operation, .. } => {
                if let Some((bd, od)) = find_branch_op(snapshot, operation, Some(OpKind::Mutation))
                    && step.compensate_operation.is_none()
                    && schema_mutation_compensate_op(snapshot, od.id.name(), bd.id.as_str())
                        .is_none()
                {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "saga task step `{}` mutation `{}.{}` lacks required @compensate operation",
                            step.id,
                            bd.id.as_str(),
                            od.id.name()
                        ),
                    ));
                }
            }
            gap_exec::tasks::TaskStepKind::Gapql {
                document,
                variables,
            } => {
                let mut_fields = collect_gapql_root_mutation_fields_with_bindings(
                    snapshot,
                    document,
                    variables,
                    &step.bindings,
                );
                if mut_fields.len() > 1 {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "saga task step `{}` contains {} root mutations; each saga step may contain at most one mutation (`FLOW-011`)",
                            step.id,
                            mut_fields.len()
                        ),
                    ));
                }
                for fname in &mut_fields {
                    let branch_slug = snapshot
                        .ownership
                        .owner(&FieldCoordinate::new(mut_root_ty, fname))
                        .and_then(|uid| snapshot.branches.get(&uid))
                        .map_or("unknown", |bd| bd.id.as_str());
                    let has_schema_comp =
                        schema_mutation_compensate_op(snapshot, fname, branch_slug).is_some();
                    let has_step_override =
                        mut_fields.len() == 1 && step.compensate_operation.is_some();
                    if !has_schema_comp && !has_step_override {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "saga task step `{}` mutation `{branch_slug}.{fname}` lacks required @compensate operation",
                                step.id
                            ),
                        ));
                    }
                }
            }
            gap_exec::tasks::TaskStepKind::PersistedOperationId {
                persisted_operation_id,
                variables,
            } => {
                if let Ok(pid) = gap_ql::PersistedOperationId::parse(persisted_operation_id)
                    && let Some(doc) = persisted_store.get_document(&pid)
                {
                    let mut_fields = collect_gapql_root_mutation_fields_with_bindings(
                        snapshot,
                        &doc,
                        variables,
                        &step.bindings,
                    );
                    if mut_fields.len() > 1 {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "saga task step `{}` persistedOperationId contains {} root mutations; each saga step may contain at most one mutation (`FLOW-011`)",
                                step.id,
                                mut_fields.len()
                            ),
                        ));
                    }
                    for fname in &mut_fields {
                        let branch_slug = snapshot
                            .ownership
                            .owner(&FieldCoordinate::new(mut_root_ty, fname))
                            .and_then(|uid| snapshot.branches.get(&uid))
                            .map_or("unknown", |bd| bd.id.as_str());
                        let has_schema_comp =
                            schema_mutation_compensate_op(snapshot, fname, branch_slug).is_some();
                        let has_step_override =
                            mut_fields.len() == 1 && step.compensate_operation.is_some();
                        if !has_schema_comp && !has_step_override {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "saga task step `{}` mutation `{branch_slug}.{fname}` lacks required @compensate operation",
                                    step.id
                                ),
                            ));
                        }
                    }
                }
            }
            gap_exec::tasks::TaskStepKind::Delegate { .. } => {}
        }
    }
    Ok(())
}
