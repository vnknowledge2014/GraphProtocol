//! Task submission idempotency, AST helpers, visibility checks, and step risk/deny filters.

use super::*;

pub(super) fn merge_submit_task_idempotency_key(
    ctx: &RequestContext,
    input_key: Option<&str>,
) -> GapResult<RequestContext> {
    let mut task_ctx = ctx.clone();
    if let Some(raw_input) = input_key {
        let parsed_input = gap_core::ids::IdempotencyKey::new(raw_input).map_err(|e| {
            GapError::new(
                ErrorCode::ValidationError,
                format!("invalid `idempotencyKey`: {e}"),
            )
        })?;
        if let Some(ref existing) = task_ctx.idempotency_key {
            if existing.as_str() != parsed_input.as_str() {
                return Err(GapError::new(
                    ErrorCode::IdempotencyConflict,
                    "header Idempotency-Key conflicts with submitTask input.idempotencyKey",
                ));
            }
        } else {
            task_ctx.idempotency_key = Some(parsed_input);
        }
    }
    Ok(task_ctx)
}

pub(super) fn replay_decide_approval_result(
    result_ref: Option<&str>,
    receipt_override: &mut Option<Value>,
    provenance: &mut Vec<ResponseProvenance>,
    extra_errors: &mut Vec<GraphqlError>,
    extra_partial: &mut bool,
) -> GapResult<Value> {
    let raw = result_ref.ok_or_else(|| {
        GapError::new(
            ErrorCode::IdempotencyConflict,
            "idempotent decideApproval replay missing cached result",
        )
    })?;
    let envelope: Value = serde_json::from_str(raw).map_err(|e| {
        GapError::new(
            ErrorCode::Internal,
            format!("corrupt decideApproval replay payload: {e}"),
        )
    })?;
    if let Some(r) = envelope.get("receipt").cloned()
        && !r.is_null()
    {
        *receipt_override = Some(r);
    }
    if let Some(prov_val) = envelope.get("provenance").cloned()
        && let Ok(items) = serde_json::from_value::<Vec<ResponseProvenance>>(prov_val)
    {
        provenance.extend(items);
    }
    if envelope.get("partial").and_then(Value::as_bool) == Some(true) {
        *extra_partial = true;
    }
    if let Some(errs_val) = envelope.get("errors").cloned()
        && let Ok(items) = serde_json::from_value::<Vec<GraphqlError>>(errs_val)
    {
        extra_errors.extend(items);
    }
    Ok(envelope.get("data").cloned().unwrap_or(Value::Null))
}

pub(super) fn build_req_ctx_from_builtin(
    req: &BuiltinExecRequest<'_>,
) -> GapResult<RequestContext> {
    let idem_key = match req.idempotency_key {
        Some(k) => Some(gap_core::ids::IdempotencyKey::new(k).map_err(|e| {
            GapError::new(
                ErrorCode::ValidationError,
                format!("invalid `idempotencyKey`: {e}"),
            )
        })?),
        None => None,
    };
    let scoped_snap = gap_transport::engine::scope_snapshot_to_tenant(
        Arc::clone(req.snapshot),
        &req.principal.tenant,
    );
    RequestContext::try_new(
        uuid::Uuid::now_v7(),
        req.principal.tenant.clone(),
        req.principal.clone(),
        req.deadline.into_std(),
        Budget::new(100_000),
        gap_core::context::TraceCtx::generate_root(false),
        0,
        idem_key,
        scoped_snap,
    )
}

pub(super) fn exec_directives_included(
    directives: &apollo_compiler::executable::DirectiveList,
    vars: &Map<String, Value>,
) -> bool {
    for dir in directives {
        let name = dir.name.as_str();
        if !matches!(name, "skip" | "include") {
            continue;
        }
        let cond = dir
            .arguments
            .iter()
            .find(|a| a.name.as_str() == "if")
            .and_then(|a| ast_val_to_json(&a.value, vars))
            .and_then(|v| v.as_bool());
        match (name, cond) {
            ("skip", Some(true)) | ("include", Some(false)) => return false,
            _ => {}
        }
    }
    true
}

pub(super) fn collect_selection_fields<'a>(
    validated: &'a ValidatedOperation,
    selections: &'a [Selection],
    vars: &Map<String, Value>,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<(
        String,
        String,
        &'a apollo_compiler::Node<apollo_compiler::executable::Field>,
    )>,
) {
    for sel in selections {
        match sel {
            Selection::Field(f) => {
                if !exec_directives_included(&f.directives, vars) {
                    continue;
                }
                let name = f.name.as_str().to_owned();
                let key = f
                    .alias
                    .as_ref()
                    .map_or_else(|| name.clone(), |a| a.as_str().to_owned());
                out.push((name, key, f));
            }
            Selection::InlineFragment(inline) => {
                if !exec_directives_included(&inline.directives, vars) {
                    continue;
                }
                collect_selection_fields(
                    validated,
                    &inline.selection_set.selections,
                    vars,
                    visited,
                    out,
                );
            }
            Selection::FragmentSpread(spread) => {
                if !exec_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited.insert(name.to_owned()) {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                        && exec_directives_included(&frag.directives, vars)
                    {
                        collect_selection_fields(
                            validated,
                            &frag.selection_set.selections,
                            vars,
                            visited,
                            out,
                        );
                    }
                    visited.remove(name);
                }
            }
        }
    }
}

pub(super) fn extract_field_args(
    field: &apollo_compiler::Node<apollo_compiler::executable::Field>,
    vars: &Map<String, Value>,
) -> Map<String, Value> {
    let mut out = Map::new();
    for arg in &field.arguments {
        if let Some(jv) = ast_val_to_json(&arg.value, vars) {
            out.insert(arg.name.as_str().to_owned(), jv);
        }
    }
    out
}

pub(super) fn ast_val_to_json(val: &AstValue, vars: &Map<String, Value>) -> Option<Value> {
    match val {
        AstValue::Null => Some(Value::Null),
        AstValue::Boolean(b) => Some(Value::Bool(*b)),
        AstValue::Int(i) => i.as_str().parse::<i64>().ok().map(Value::from),
        AstValue::Float(f) => f
            .try_to_f64()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number),
        AstValue::String(s) => Some(Value::String(s.to_string())),
        AstValue::Enum(e) => Some(Value::String(e.as_str().to_owned())),
        AstValue::Variable(v) => vars.get(v.as_str()).cloned(),
        AstValue::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(ast_val_to_json(item, vars)?);
            }
            Some(Value::Array(out))
        }
        AstValue::Object(entries) => {
            let mut map = Map::new();
            for (k, v) in entries {
                if let Some(jv) = ast_val_to_json(v, vars) {
                    map.insert(k.as_str().to_owned(), jv);
                }
            }
            Some(Value::Object(map))
        }
    }
}

pub(super) fn task_view_to_graphql_json(view: &gap_exec::tasks::TaskView) -> Value {
    let steps: Vec<Value> = view
        .steps
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "state": s.state.as_wire_str(),
                "status": s.state.as_wire_str(),
                "result": s.result,
                "error": s.error,
                "remoteTaskId": s.remote_task_id,
            })
        })
        .collect();
    let artifacts: Vec<Value> = view
        .artifacts
        .iter()
        .map(|a| {
            json!({
                "id": a.id,
                "name": a.name,
                "mediaType": a.media_type,
                "data": a.data,
                "uri": a.uri,
                "sha256": a.sha256,
            })
        })
        .collect();
    let pending_approval = view.pending_approval.as_ref().map(|p| {
        json!({
            "id": p.id,
            "action": p.action,
            "summary": p.summary,
            "sideEffect": p.side_effect,
            "expiresAt": p.expires_at.to_string(),
        })
    });
    json!({
        "id": view.id.to_string(),
        "taskId": view.id.to_string(),
        "contextId": view.context_id,
        "state": view.state.as_wire_str(),
        "strategy": match view.strategy {
            TaskStrategy::Single => "SINGLE",
            TaskStrategy::Parallel => "PARALLEL",
            TaskStrategy::Sequential => "SEQUENTIAL",
            TaskStrategy::Dag => "DAG",
        },
        "steps": steps,
        "artifacts": artifacts,
        "pendingApproval": pending_approval,
        "createdAt": view.created_at.to_string(),
        "updatedAt": view.updated_at.to_string(),
        "deadlineAt": view.deadline_at.map(|d| d.to_string()),
        "lastSeq": view.last_seq,
        "error": view.error,
    })
}

pub(super) fn side_effect_rank(se: SideEffectLevel) -> u8 {
    match se {
        SideEffectLevel::None => 0,
        SideEffectLevel::Reversible => 1,
        SideEffectLevel::Irreversible => 2,
        SideEffectLevel::Unknown => 3,
    }
}

pub(super) fn side_effect_wire(se: SideEffectLevel) -> &'static str {
    match se {
        SideEffectLevel::None => "NONE",
        SideEffectLevel::Reversible => "REVERSIBLE",
        SideEffectLevel::Irreversible => "IRREVERSIBLE",
        SideEffectLevel::Unknown => "UNKNOWN",
    }
}

pub(super) fn builtin_delegators(principal: &Principal) -> Vec<Principal> {
    gap_transport::m8_runtime::delegation_principals(principal)
}

pub(super) fn can_discover_branch_op(
    policy: &CompiledPolicySet,
    principal: &Principal,
    delegators: &[Principal],
    authz_ctx: &AuthzContext,
    bd: &BranchDescriptor,
    op_entry: Option<&OperationDescriptor>,
    fallback_field_name: &str,
) -> bool {
    let op_id = op_entry.map_or_else(
        || format!("{}.{fallback_field_name}", bd.id.as_str()),
        |o| o.id.as_str().to_owned(),
    );
    let side_effect = op_entry.map_or(SideEffectLevel::None, |o| o.side_effect.level);
    let mut res = ResourceAttributes::operation(
        op_id,
        principal.tenant.clone(),
        bd.id.as_str(),
        bd.trust,
        side_effect,
    );
    res.status = bd.status;
    if let Some(od) = op_entry {
        res.group = od.group.to_string();
    }
    policy
        .evaluate_with_delegators(
            principal,
            delegators,
            AuthzAction::Discover,
            &res,
            authz_ctx,
        )
        .decision
        == DecisionKind::Allow
}

pub(super) fn can_admin_inspect_branch(
    policy: &CompiledPolicySet,
    principal: &Principal,
    delegators: &[Principal],
    authz_ctx: &AuthzContext,
    bd: &BranchDescriptor,
) -> bool {
    let res = ResourceAttributes {
        kind: ResourceKind::Branch,
        id: bd.id.as_str().to_owned(),
        tenant: principal.tenant.clone(),
        trust: bd.trust,
        side_effect: SideEffectLevel::None,
        group: String::new(),
        branch: bd.id.as_str().to_owned(),
        classification: "normal".to_owned(),
        status: bd.status,
        requester: String::new(),
        space: None,
    };
    policy
        .evaluate_with_delegators(
            principal,
            delegators,
            AuthzAction::AdminSchema,
            &res,
            authz_ctx,
        )
        .decision
        == DecisionKind::Allow
        || policy
            .evaluate_with_delegators(
                principal,
                delegators,
                AuthzAction::AdminIngest,
                &res,
                authz_ctx,
            )
            .decision
            == DecisionKind::Allow
}

pub(super) fn can_discover_branch_summary(
    policy: &CompiledPolicySet,
    principal: &Principal,
    delegators: &[Principal],
    authz_ctx: &AuthzContext,
    bd: &BranchDescriptor,
) -> bool {
    let res = ResourceAttributes {
        kind: ResourceKind::Branch,
        id: bd.id.as_str().to_owned(),
        tenant: principal.tenant.clone(),
        trust: bd.trust,
        side_effect: SideEffectLevel::None,
        group: String::new(),
        branch: bd.id.as_str().to_owned(),
        classification: "normal".to_owned(),
        status: bd.status,
        requester: String::new(),
        space: None,
    };
    policy
        .evaluate_with_delegators(
            principal,
            delegators,
            AuthzAction::Discover,
            &res,
            authz_ctx,
        )
        .decision
        == DecisionKind::Allow
}

pub(super) fn collect_plan_touched_ops(
    node: &gap_plan::ir::PlanNode,
    out: &mut Vec<(BranchUid, String)>,
) {
    use gap_plan::ir::PlanNode;
    match node {
        PlanNode::Fetch(f) => out.push((f.branch_uid, f.operation.clone())),
        PlanNode::Mutate(m) => out.push((m.branch_uid, m.operation.clone())),
        PlanNode::Join(j) => {
            collect_plan_touched_ops(&j.lhs, out);
            collect_plan_touched_ops(&j.rhs, out);
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            for child in nodes {
                collect_plan_touched_ops(child, out);
            }
        }
        PlanNode::DataflowBind(b) => collect_plan_touched_ops(&b.child, out),
        PlanNode::BatchBind(b) => collect_plan_touched_ops(&b.child, out),
        PlanNode::Flatten { child, .. } => collect_plan_touched_ops(child, out),
        PlanNode::Gate(g) => collect_plan_touched_ops(&g.child, out),
        PlanNode::Traverse(_) | PlanNode::DataflowPipeline(_) => {}
    }
}

pub(super) fn record_task_receipt_op(
    map: &mut BTreeMap<(String, String), gap_sec::audit::receipt::ReceiptBranchBinding>,
    taint: &mut gap_sec::audit::receipt::TaintSummary,
    bd: &BranchDescriptor,
    op_desc: Option<&OperationDescriptor>,
    fallback_name: &str,
    is_mutation: bool,
) {
    if matches!(bd.trust, TrustTier::T1 | TrustTier::T2) {
        taint.untrusted_input = true;
    }
    if is_mutation
        || op_desc.is_some_and(|od| {
            od.kind == OpKind::Mutation
                || (bd.trust != TrustTier::T2 && od.side_effect.level != SideEffectLevel::None)
        })
    {
        taint.side_effect = true;
    }
    let op_id = op_desc.map_or_else(
        || format!("{}.{fallback_name}", bd.id.as_str()),
        |o| o.id.as_str().to_owned(),
    );
    let op_desc_hash = op_desc
        .map(|o| hex_encode(&o.desc_hash))
        .unwrap_or_else(|| hex_encode(&blake3_hash(op_id.as_bytes())));
    let trust_str = match bd.trust {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    };
    let binding = gap_sec::audit::receipt::ReceiptBranchBinding {
        branch_uid: bd.uid.to_string(),
        branch_id: bd.id.as_str().to_owned(),
        trust_tier: trust_str.to_owned(),
        spec_hash: hex_encode(&bd.spec_hash),
        pinned_desc_hash: hex_encode(&bd.pinned_desc_hash),
        operation_id: op_id.clone(),
        operation_desc_hash: op_desc_hash,
    };
    map.entry((binding.branch_id.clone(), op_id))
        .or_insert(binding);
}

pub(super) fn ast_directives_included(
    directives: &apollo_compiler::ast::DirectiveList,
    vars: &Map<String, Value>,
) -> bool {
    for dir in directives {
        let name = dir.name.as_str();
        if !matches!(name, "skip" | "include") {
            continue;
        }
        let cond = dir
            .arguments
            .iter()
            .find(|a| a.name.as_str() == "if")
            .and_then(|a| ast_val_to_json(&a.value, vars))
            .and_then(|v| v.as_bool());
        match (name, cond) {
            ("skip", Some(true)) | ("include", Some(false)) => return false,
            _ => {}
        }
    }
    true
}

pub(super) fn build_ast_effective_vars_with_bindings(
    op: &apollo_compiler::ast::OperationDefinition,
    raw_vars: &Value,
    bindings: &[gap_exec::tasks::TaskBindingSpec],
) -> Map<String, Value> {
    let mut out = Map::new();
    for vd in &op.variables {
        if let Some(ref def_val) = vd.default_value
            && let Some(jv) = ast_val_to_json(def_val, &Map::new())
        {
            out.insert(vd.name.as_str().to_owned(), jv);
        }
    }
    if let Some(obj) = raw_vars.as_object() {
        for (k, v) in obj {
            out.insert(k.clone(), v.clone());
        }
    }
    // Variables populated dynamically at runtime via `TaskStepInput.bindings` (`VALUE` /
    // `FOREACH_ITEM`) must not be treated as statically fixed at submit-time (`FLOW-007`, `FLOW-011`).
    for b in bindings {
        out.remove(b.to_var.trim_start_matches('$'));
    }
    out
}

pub(super) fn collect_task_step_risk_metadata(
    snapshot: &Snapshot,
    step: &TaskStepSpec,
    persisted_store: Option<&dyn gap_ql::PersistedOperationStore>,
    out: &mut Vec<(TrustTier, String)>,
) {
    match &step.kind {
        gap_exec::tasks::TaskStepKind::Gapql {
            document,
            variables,
        } => {
            collect_gapql_risk_metadata_with_bindings(
                snapshot,
                document,
                variables,
                &step.bindings,
                out,
            );
        }
        gap_exec::tasks::TaskStepKind::PersistedOperationId {
            persisted_operation_id,
            variables,
        } => {
            if let Some(store) = persisted_store
                && let Ok(pid) = gap_ql::PersistedOperationId::parse(persisted_operation_id)
                && let Some(doc) = store.get_document(&pid)
            {
                collect_gapql_risk_metadata_with_bindings(
                    snapshot,
                    &doc,
                    variables,
                    &step.bindings,
                    out,
                );
            }
        }
        gap_exec::tasks::TaskStepKind::Operation { operation, .. } => {
            if let Some((bd, od)) = find_branch_op(snapshot, operation, None) {
                let parent_ty = match od.kind {
                    OpKind::Mutation => "Mutation",
                    _ => "Query",
                };
                let underscored = format!("{}_{}", bd.id.as_str(), od.id.name());
                let class = match snapshot.schema.types.get(parent_ty) {
                    Some(apollo_compiler::schema::ExtendedType::Object(obj)) => obj
                        .fields
                        .get(underscored.as_str())
                        .or_else(|| obj.fields.get(od.id.name()))
                        .map_or_else(
                            || "normal".to_owned(),
                            |fd| mutation_field_classification(&snapshot.schema, fd),
                        ),
                    _ => "normal".to_owned(),
                };
                out.push((bd.trust, class));
            }
        }
        gap_exec::tasks::TaskStepKind::Delegate { branch, .. } => {
            if let Some(bd) = snapshot.branches.values().find(|b| b.id.as_str() == branch) {
                out.push((bd.trust, "normal".to_owned()));
            }
        }
    }
}

pub(super) fn collect_gapql_risk_metadata_with_bindings(
    snapshot: &Snapshot,
    document: &str,
    variables: &Value,
    bindings: &[gap_exec::tasks::TaskBindingSpec],
    out: &mut Vec<(TrustTier, String)>,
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
    let mut visited_frags = BTreeSet::new();
    collect_gapql_risk_metadata_rec(
        snapshot,
        &op.selection_set,
        root_type,
        &effective_vars,
        &fragments,
        &mut visited_frags,
        out,
    );
}

pub(super) fn collect_gapql_risk_metadata_rec(
    snapshot: &Snapshot,
    sels: &[AstSelection],
    parent_ty: &str,
    vars: &Map<String, Value>,
    fragments: &BTreeMap<&str, &apollo_compiler::ast::FragmentDefinition>,
    visited_frags: &mut BTreeSet<String>,
    out: &mut Vec<(TrustTier, String)>,
) {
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
                collect_gapql_risk_metadata_rec(
                    snapshot,
                    &inline.selection_set,
                    next_ty,
                    vars,
                    fragments,
                    visited_frags,
                    out,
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
                        collect_gapql_risk_metadata_rec(
                            snapshot,
                            &frag.selection_set,
                            frag.type_condition.as_str(),
                            vars,
                            fragments,
                            visited_frags,
                            out,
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
                let field_class = child_def.map_or_else(
                    || "normal".to_owned(),
                    |fd| mutation_field_classification(&snapshot.schema, fd),
                );
                let coord = FieldCoordinate::new(parent_ty, fname);
                if let Some(uid) = snapshot.ownership.owner(&coord)
                    && let Some(bd) = snapshot.branches.get(&uid)
                {
                    out.push((bd.trust, field_class.clone()));
                } else if ActionRiskContribution::is_sensitive_classification(&field_class) {
                    out.push((TrustTier::T0, field_class.clone()));
                }
                if let Some(edge) = snapshot.joins.lookup(parent_ty, fname)
                    && let Some(rhs_bd) = snapshot
                        .branches
                        .values()
                        .find(|b| b.id == edge.target_operation.branch())
                {
                    out.push((rhs_bd.trust, field_class));
                }
                if let Some(fd) = child_def
                    && !field.selection_set.is_empty()
                {
                    collect_gapql_risk_metadata_rec(
                        snapshot,
                        &field.selection_set,
                        fd.ty.inner_named_type().as_str(),
                        vars,
                        fragments,
                        visited_frags,
                        out,
                    );
                }
            }
        }
    }
}

pub(super) fn collect_gapql_foreach_runtime_record(
    snapshot: &Snapshot,
    document: &str,
    base_map: &Map<String, Value>,
    items: &[BTreeMap<String, Value>],
) -> ExecutedStepRuntimeRecord {
    let mut rec = ExecutedStepRuntimeRecord::default();
    let Ok(ast_doc) = gap_ql::parse_executable_ast(document, "task_step_foreach.graphql") else {
        return rec;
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
        return rec;
    };
    let root_type = match op.operation_type {
        AstOperationType::Query => "Query",
        AstOperationType::Mutation => "Mutation",
        AstOperationType::Subscription => "Subscription",
    };

    if items.is_empty() {
        return rec;
    }
    for iv in items {
        let mut merged = base_map.clone();
        for (k, v) in iv {
            merged.insert(k.clone(), v.clone());
        }
        let merged_val = Value::Object(merged);
        let effective_vars = build_ast_effective_vars_with_bindings(op, &merged_val, &[]);
        let mut visited_bindings = BTreeSet::new();
        let before_bindings = rec.bindings.len();
        collect_gapql_task_step_bindings_rec(
            snapshot,
            &op.selection_set,
            root_type,
            &effective_vars,
            &fragments,
            &mut visited_bindings,
            None,
            &mut rec.bindings,
            &mut rec.taint,
        );
        if op.operation_type == AstOperationType::Mutation && rec.bindings.len() > before_bindings {
            rec.has_mutation_op = true;
        }
        let mut visited_risk = BTreeSet::new();
        collect_gapql_risk_metadata_rec(
            snapshot,
            &op.selection_set,
            root_type,
            &effective_vars,
            &fragments,
            &mut visited_risk,
            &mut rec.risk_metadata,
        );
    }
    rec
}

pub(super) fn evaluate_task_step_op_or_elem(
    policy: &CompiledPolicySet,
    principal: &Principal,
    delegators: &[Principal],
    action: AuthzAction,
    resource: &ResourceAttributes,
    context: &AuthzContext,
) -> bool {
    let mut op_res = resource.clone();
    op_res.kind = gap_sec::authz::ResourceKind::Operation;
    let op_eval = policy.evaluate_with_delegators(principal, delegators, action, &op_res, context);

    let mut el_res = resource.clone();
    el_res.kind = gap_sec::authz::ResourceKind::Element;
    let el_eval = policy.evaluate_with_delegators(principal, delegators, action, &el_res, context);

    let op_forbid =
        op_eval.decision == DecisionKind::Deny && !op_eval.determining_policies.is_empty();
    let el_forbid =
        el_eval.decision == DecisionKind::Deny && !el_eval.determining_policies.is_empty();
    if op_forbid || el_forbid {
        if action == AuthzAction::Mutate && !context.approved {
            let deferrable = |ids: &[String]| {
                ids.iter().all(|id| {
                    matches!(
                        id.as_str(),
                        "forbid-mutate-irreversible-or-unknown-unapproved"
                            | "forbid-mutate-rule-of-two-high-risk"
                            | "forbid-mutate-tainted-dataflow"
                    )
                })
            };
            if (!op_forbid || deferrable(&op_eval.determining_policies))
                && (!el_forbid || deferrable(&el_eval.determining_policies))
            {
                let mut pre_app = context.clone();
                pre_app.approved = true;
                pre_app.approver_is_different = true;
                return evaluate_task_step_op_or_elem(
                    policy, principal, delegators, action, resource, &pre_app,
                );
            }
        }
        return false;
    }
    op_eval.decision == DecisionKind::Allow || el_eval.decision == DecisionKind::Allow
}

pub(super) fn evaluate_task_step_embedding_space(
    policy: &CompiledPolicySet,
    principal: &Principal,
    delegators: &[Principal],
    action: AuthzAction,
    space_res: &ResourceAttributes,
    context: &AuthzContext,
) -> bool {
    let eval = policy.evaluate_with_delegators(principal, delegators, action, space_res, context);
    if eval.decision == DecisionKind::Allow {
        return true;
    }
    if action == AuthzAction::Mutate
        && !context.approved
        && !eval.determining_policies.is_empty()
        && eval.determining_policies.iter().all(|id| {
            matches!(
                id.as_str(),
                "forbid-mutate-irreversible-or-unknown-unapproved"
                    | "forbid-mutate-rule-of-two-high-risk"
                    | "forbid-mutate-tainted-dataflow"
            )
        })
    {
        let mut pre_app = context.clone();
        pre_app.approved = true;
        pre_app.approver_is_different = true;
        return policy
            .evaluate_with_delegators(principal, delegators, action, space_res, &pre_app)
            .decision
            == DecisionKind::Allow;
    }
    false
}

pub(super) fn extract_task_step_vector_space_from_vars(vars: &Value) -> Option<String> {
    let obj = vars.as_object()?;
    if let Some(Value::String(s)) = obj.get("space") {
        return Some(s.clone());
    }
    if let Some(Value::Object(inp)) = obj.get("input")
        && let Some(Value::String(s)) = inp.get("space")
    {
        return Some(s.clone());
    }
    None
}

pub(super) fn extract_task_step_vector_space_from_ast_field(
    field: &apollo_compiler::ast::Field,
    vars: &Map<String, Value>,
) -> Option<String> {
    for arg in &field.arguments {
        let name = arg.name.as_str();
        if name == "space"
            && let Some(Value::String(s)) = ast_val_to_json(&arg.value, vars)
        {
            return Some(s);
        }
        if name == "input"
            && let Some(Value::Object(obj)) = ast_val_to_json(&arg.value, vars)
            && let Some(Value::String(s)) = obj.get("space")
        {
            return Some(s.clone());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn policy_allows_task_step_root_field(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    authz_ctx: &AuthzContext,
    parent_ty: &str,
    fname: &str,
    bd: &BranchDescriptor,
    op_desc: Option<&OperationDescriptor>,
    child_def: Option<&apollo_compiler::Node<apollo_compiler::ast::FieldDefinition>>,
    space_opt: Option<&str>,
) -> bool {
    let delegators = builtin_delegators(principal);
    let side_effect = op_desc.map_or_else(
        || {
            if parent_ty == "Mutation" {
                SideEffectLevel::Irreversible
            } else {
                SideEffectLevel::None
            }
        },
        |o| o.side_effect.level,
    );
    let op_id = op_desc.map_or_else(
        || format!("{}.{fname}", bd.id.as_str()),
        |o| o.id.as_str().to_owned(),
    );
    let mut res = ResourceAttributes::operation(
        op_id,
        principal.tenant.clone(),
        bd.id.as_str(),
        bd.trust,
        side_effect,
    );
    res.status = bd.status;
    if let Some(od) = op_desc {
        res.group = od.group.to_string();
    }
    if let Some(fd) = child_def {
        res.classification = mutation_field_classification(&snapshot.schema, fd);
    }
    let action = if parent_ty == "Mutation" {
        AuthzAction::Mutate
    } else {
        AuthzAction::Execute
    };
    let is_vector_branch = bd.endpoint.transport == "vector"
        || gap_ql::is_vector_routing_op_name(fname)
        || fname.ends_with("searchVectors")
        || fname.ends_with("getPoints")
        || fname.ends_with("upsertPoints")
        || fname.ends_with("deletePoints")
        || fname.ends_with("searchByText");
    if is_vector_branch && let Some(space_name) = space_opt {
        let mut space_res = ResourceAttributes::embedding_space(
            space_name,
            principal.tenant.clone(),
            bd.id.as_str(),
            bd.trust,
            side_effect,
        );
        space_res.status = bd.status;
        space_res.group = res.group.clone();
        space_res.classification = res.classification.clone();
        if !evaluate_task_step_embedding_space(
            policy,
            principal,
            &delegators,
            action,
            &space_res,
            authz_ctx,
        ) {
            return false;
        }
    }
    evaluate_task_step_op_or_elem(policy, principal, &delegators, action, &res, authz_ctx)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn policy_allows_task_step_join(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    authz_ctx: &AuthzContext,
    parent_ty: &str,
    fname: &str,
    edge: &gap_core::joingraph::JoinEdge,
    rhs_bd: &BranchDescriptor,
    rhs_op_desc: Option<&OperationDescriptor>,
    child_def: Option<&apollo_compiler::Node<apollo_compiler::ast::FieldDefinition>>,
) -> bool {
    let delegators = builtin_delegators(principal);
    let rhs_se = rhs_op_desc.map_or(SideEffectLevel::None, |o| o.side_effect.level);
    let mut rhs_res = ResourceAttributes::operation(
        edge.target_operation.as_str().to_owned(),
        principal.tenant.clone(),
        rhs_bd.id.as_str(),
        rhs_bd.trust,
        rhs_se,
    );
    rhs_res.status = rhs_bd.status;
    if let Some(od) = rhs_op_desc {
        rhs_res.group = od.group.to_string();
    }
    if let Some(fd) = child_def {
        rhs_res.classification = mutation_field_classification(&snapshot.schema, fd);
    }
    if !evaluate_task_step_op_or_elem(
        policy,
        principal,
        &delegators,
        AuthzAction::Execute,
        &rhs_res,
        authz_ctx,
    ) {
        return false;
    }
    let coord = FieldCoordinate::new(parent_ty, fname);
    let lhs_bd = snapshot
        .ownership
        .owner(&coord)
        .or(Some(edge.source_branch))
        .and_then(|uid| snapshot.branches.get(&uid))
        .map_or(rhs_bd, |v| v);
    let mut elem_res = ResourceAttributes::operation(
        format!("{parent_ty}.{fname}"),
        principal.tenant.clone(),
        lhs_bd.id.as_str(),
        lhs_bd.trust,
        rhs_se,
    );
    elem_res.kind = gap_sec::authz::ResourceKind::Element;
    elem_res.status = lhs_bd.status;
    if let Some(fd) = child_def {
        elem_res.classification = mutation_field_classification(&snapshot.schema, fd);
    }
    let elem_eval = policy.evaluate_with_delegators(
        principal,
        &delegators,
        AuthzAction::Execute,
        &elem_res,
        authz_ctx,
    );
    if elem_eval.decision == DecisionKind::Deny && !elem_eval.determining_policies.is_empty() {
        return false;
    }
    let mut op_elem_res = elem_res;
    op_elem_res.kind = gap_sec::authz::ResourceKind::Operation;
    let op_elem_eval = policy.evaluate_with_delegators(
        principal,
        &delegators,
        AuthzAction::Execute,
        &op_elem_res,
        authz_ctx,
    );
    !(op_elem_eval.decision == DecisionKind::Deny && !op_elem_eval.determining_policies.is_empty())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_denied_task_step_ops_rec(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    authz_ctx: &AuthzContext,
    sels: &[AstSelection],
    parent_ty: &str,
    fragments: &BTreeMap<&str, &apollo_compiler::ast::FragmentDefinition>,
    visited_frags: &mut BTreeSet<String>,
    denied_ops: &mut BTreeSet<(String, String)>,
) {
    let is_root_type = matches!(parent_ty, "Query" | "Mutation" | "Subscription");
    for sel in sels {
        match sel {
            AstSelection::InlineFragment(inline) => {
                let next_ty = inline
                    .type_condition
                    .as_ref()
                    .map_or(parent_ty, |tc| tc.as_str());
                collect_denied_task_step_ops_rec(
                    snapshot,
                    policy,
                    principal,
                    authz_ctx,
                    &inline.selection_set,
                    next_ty,
                    fragments,
                    visited_frags,
                    denied_ops,
                );
            }
            AstSelection::FragmentSpread(spread) => {
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = fragments.get(name) {
                        collect_denied_task_step_ops_rec(
                            snapshot,
                            policy,
                            principal,
                            authz_ctx,
                            &frag.selection_set,
                            frag.type_condition.as_str(),
                            fragments,
                            visited_frags,
                            denied_ops,
                        );
                    }
                    visited_frags.remove(name);
                }
            }
            AstSelection::Field(field) => {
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
                if is_root_type {
                    let coord = FieldCoordinate::new(parent_ty, fname);
                    if let Some(uid) = snapshot.ownership.owner(&coord)
                        && let Some(bd) = snapshot.branches.get(&uid)
                    {
                        let op_desc = bd
                            .operations
                            .iter()
                            .find(|o| o.id.name() == fname || o.id.as_str() == fname);
                        let empty_vars = Map::new();
                        let space_opt =
                            extract_task_step_vector_space_from_ast_field(field, &empty_vars);
                        if !policy_allows_task_step_root_field(
                            snapshot,
                            policy,
                            principal,
                            authz_ctx,
                            parent_ty,
                            fname,
                            bd,
                            op_desc.map(|v| &**v),
                            child_def.map(|v| &**v),
                            space_opt.as_deref(),
                        ) {
                            let op_id = op_desc.map_or_else(
                                || format!("{}.{fname}", bd.id.as_str()),
                                |o| o.id.as_str().to_owned(),
                            );
                            denied_ops.insert((bd.id.as_str().to_owned(), op_id));
                            denied_ops.insert((bd.id.as_str().to_owned(), fname.to_owned()));
                        }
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
                    if !policy_allows_task_step_join(
                        snapshot,
                        policy,
                        principal,
                        authz_ctx,
                        parent_ty,
                        fname,
                        edge,
                        rhs_bd,
                        op_desc.map(|v| &**v),
                        child_def.map(|v| &**v),
                    ) {
                        denied_ops.insert((
                            rhs_bd.id.as_str().to_owned(),
                            edge.target_operation.as_str().to_owned(),
                        ));
                        denied_ops.insert((
                            rhs_bd.id.as_str().to_owned(),
                            edge.target_operation.name().to_owned(),
                        ));
                    }
                }
                if let Some(fd) = child_def
                    && !field.selection_set.is_empty()
                {
                    collect_denied_task_step_ops_rec(
                        snapshot,
                        policy,
                        principal,
                        authz_ctx,
                        &field.selection_set,
                        fd.ty.inner_named_type().as_str(),
                        fragments,
                        visited_frags,
                        denied_ops,
                    );
                }
            }
        }
    }
}

pub(super) fn filter_runtime_record_denied_ops(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    authz_ctx: &AuthzContext,
    document: &str,
    rec: &mut ExecutedStepRuntimeRecord,
) {
    let Ok(ast_doc) = gap_ql::parse_executable_ast(document, "task_step_filter.graphql") else {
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
    let root_type = match op.operation_type {
        AstOperationType::Query => "Query",
        AstOperationType::Mutation => "Mutation",
        AstOperationType::Subscription => "Subscription",
    };
    let mut denied_ops = BTreeSet::new();
    let mut visited = BTreeSet::new();
    collect_denied_task_step_ops_rec(
        snapshot,
        policy,
        principal,
        authz_ctx,
        &op.selection_set,
        root_type,
        &fragments,
        &mut visited,
        &mut denied_ops,
    );
    if denied_ops.is_empty() {
        return;
    }
    rec.bindings.retain(|(branch_id, op_id), binding| {
        !denied_ops.contains(&(branch_id.clone(), op_id.clone()))
            && !denied_ops.contains(&(binding.branch_id.clone(), binding.operation_id.clone()))
    });
    rec.taint.untrusted_input = rec
        .bindings
        .values()
        .any(|b| matches!(b.trust_tier.as_str(), "T1" | "T2"));
    rec.taint.side_effect = rec.has_mutation_op && !rec.bindings.is_empty();
}
