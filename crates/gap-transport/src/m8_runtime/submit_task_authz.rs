//! Step-0 Cedar authorization prechecks and AST fallbacks for `gap.submitTask` steps.

use super::*;

#[derive(Clone, Debug)]
pub(super) enum ParsedSubmitStepKind {
    Gapql {
        document: String,
        variables: Map<String, Value>,
    },
    PersistedOperationId {
        persisted_id: String,
        variables: Map<String, Value>,
    },
    Operation {
        operation: String,
        variables: Map<String, Value>,
    },
    Delegate {
        branch: String,
        operation: String,
        message: Map<String, Value>,
    },
}

#[derive(Clone, Debug)]
pub(super) struct ParsedSubmitStep {
    pub(super) step_id: String,
    pub(super) kind: ParsedSubmitStepKind,
    pub(super) bound_vars: BTreeSet<String>,
    pub(super) variables_non_object: bool,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn authorize_submit_task_selections_rec(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    request_id: &str,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    decision_logger: Option<&dyn gap_sec::authz::DecisionLogger>,
    validated: &ValidatedOperation,
    selections: &[Selection],
    vars: &Map<String, Value>,
    limits: &gap_core::config::LimitsConfig,
    visited_frags: &mut BTreeSet<String>,
) -> Result<(), PipelineError> {
    for sel in selections {
        match sel {
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                authorize_submit_task_selections_rec(
                    snapshot,
                    policy,
                    principal,
                    request_id,
                    authz_context,
                    persisted_store,
                    decision_logger,
                    validated,
                    &inline.selection_set.selections,
                    vars,
                    limits,
                    visited_frags,
                )?;
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned())
                    && let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                    && selection_directives_included(&frag.directives, vars)
                {
                    authorize_submit_task_selections_rec(
                        snapshot,
                        policy,
                        principal,
                        request_id,
                        authz_context,
                        persisted_store,
                        decision_logger,
                        validated,
                        &frag.selection_set.selections,
                        vars,
                        limits,
                        visited_frags,
                    )?;
                }
            }
            Selection::Field(f) => {
                if !selection_directives_included(&f.directives, vars) {
                    continue;
                }
                if f.name.as_str() != "gap" {
                    continue;
                }
                authorize_submit_task_gap_children_rec(
                    snapshot,
                    policy,
                    principal,
                    request_id,
                    authz_context,
                    persisted_store,
                    decision_logger,
                    validated,
                    &f.selection_set.selections,
                    vars,
                    limits,
                    &mut BTreeSet::new(),
                )?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn authorize_submit_task_gap_children_rec(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    request_id: &str,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    decision_logger: Option<&dyn gap_sec::authz::DecisionLogger>,
    validated: &ValidatedOperation,
    selections: &[Selection],
    vars: &Map<String, Value>,
    limits: &gap_core::config::LimitsConfig,
    visited_frags: &mut BTreeSet<String>,
) -> Result<(), PipelineError> {
    for sub_sel in selections {
        match sub_sel {
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                authorize_submit_task_gap_children_rec(
                    snapshot,
                    policy,
                    principal,
                    request_id,
                    authz_context,
                    persisted_store,
                    decision_logger,
                    validated,
                    &inline.selection_set.selections,
                    vars,
                    limits,
                    visited_frags,
                )?;
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned())
                    && let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                    && selection_directives_included(&frag.directives, vars)
                {
                    authorize_submit_task_gap_children_rec(
                        snapshot,
                        policy,
                        principal,
                        request_id,
                        authz_context,
                        persisted_store,
                        decision_logger,
                        validated,
                        &frag.selection_set.selections,
                        vars,
                        limits,
                        visited_frags,
                    )?;
                }
            }
            Selection::Field(sf) => {
                if sf.name.as_str() != "submitTask"
                    || !selection_directives_included(&sf.directives, vars)
                {
                    continue;
                }
                let Some(input_arg) = sf.arguments.iter().find(|a| a.name.as_str() == "input")
                else {
                    continue;
                };
                let Some(Value::Object(input_obj)) = ast_value_to_json(&input_arg.value, vars)
                else {
                    continue;
                };
                let steps_items: Vec<&Value> = match input_obj.get("steps") {
                    Some(Value::Array(arr)) => arr.iter().collect(),
                    Some(single @ Value::Object(_)) => vec![single],
                    _ => continue,
                };
                let mut parsed_steps = Vec::with_capacity(steps_items.len());
                for step_val in steps_items {
                    if let Some(step) = parse_submit_step_for_authz(step_val) {
                        parsed_steps.push(step);
                    }
                }
                authorize_submit_task_parsed_steps_with_limits(
                    snapshot,
                    policy,
                    principal,
                    request_id,
                    authz_context,
                    persisted_store,
                    decision_logger,
                    &parsed_steps,
                    limits,
                )?;
            }
        }
    }
    Ok(())
}

/// Runs Step-0 Cedar authorization (`Action::"SubmitTask"` + per-step
/// `Execute`/`Mutate`/`EmbeddingSpace`) for any active `gap.submitTask` selection in
/// `validated` BEFORE `resolve_and_validate_pipelines` performs step variable or binding
/// validation (`SEC-021`, `SEC-084`, `GQL-062`).
pub(crate) fn authorize_submit_task_precheck(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    validated: &ValidatedOperation,
    limits: &gap_core::config::LimitsConfig,
) -> Result<(), PipelineError> {
    let Some(op) = validated.operation() else {
        return Ok(());
    };
    if op.operation_type != OperationType::Mutation {
        return Ok(());
    }
    let coerced_vars = coerced_vars_map(&*validated.coerced_variables);
    let mut actions = Vec::new();
    let mut has_submit_task = false;
    fn scan_submit_task(
        validated: &ValidatedOperation,
        selections: &[Selection],
        vars: &Map<String, Value>,
        in_gap: bool,
        visited_frags: &mut BTreeSet<String>,
        found: &mut bool,
    ) {
        for sel in selections {
            match sel {
                Selection::InlineFragment(inline) => {
                    if selection_directives_included(&inline.directives, vars) {
                        scan_submit_task(
                            validated,
                            &inline.selection_set.selections,
                            vars,
                            in_gap,
                            visited_frags,
                            found,
                        );
                    }
                }
                Selection::FragmentSpread(spread) => {
                    if !selection_directives_included(&spread.directives, vars) {
                        continue;
                    }
                    let name = spread.fragment_name.as_str();
                    let visit_key = format!("{in_gap}\0{name}");
                    if visited_frags.insert(visit_key)
                        && let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                    {
                        scan_submit_task(
                            validated,
                            &frag.selection_set.selections,
                            vars,
                            in_gap,
                            visited_frags,
                            found,
                        );
                    }
                }
                Selection::Field(f) => {
                    if !selection_directives_included(&f.directives, vars) {
                        continue;
                    }
                    if !in_gap && f.name.as_str() == "gap" {
                        scan_submit_task(
                            validated,
                            &f.selection_set.selections,
                            vars,
                            true,
                            visited_frags,
                            found,
                        );
                    } else if in_gap && f.name.as_str() == "submitTask" {
                        *found = true;
                        return;
                    }
                }
            }
            if *found {
                return;
            }
        }
    }
    scan_submit_task(
        validated,
        &op.selection_set.selections,
        &coerced_vars,
        false,
        &mut BTreeSet::new(),
        &mut has_submit_task,
    );
    if !has_submit_task {
        return Ok(());
    }
    let res = ResourceAttributes::operation(
        "gap.submitTask",
        principal.tenant.clone(),
        "gap",
        TrustTier::T0,
        SideEffectLevel::Unknown,
    );
    actions.push((AuthzAction::SubmitTask, res));
    let delegators = delegation_principals(principal);
    for (action, r) in actions {
        let eval =
            policy.evaluate_with_delegators(principal, &delegators, action, &r, authz_context);
        if eval.decision != DecisionKind::Allow {
            return Err(forbidden_transport_error());
        }
    }
    authorize_submit_task_selections_rec(
        snapshot,
        policy,
        principal,
        "",
        authz_context,
        persisted_store,
        None,
        validated,
        &op.selection_set.selections,
        &coerced_vars,
        limits,
        &mut BTreeSet::new(),
    )
}

pub(super) fn parse_submit_step_for_authz(step_val: &Value) -> Option<ParsedSubmitStep> {
    let sobj = step_val.as_object()?;
    let step_id = sobj
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("step")
        .to_owned();
    let (variables, variables_non_object) = match sobj.get("variables") {
        None | Some(Value::Null) => (Map::new(), false),
        Some(Value::Object(m)) => (m.clone(), false),
        Some(_) => (Map::new(), true),
    };
    let mut bound_vars = BTreeSet::new();
    let bindings_items: Vec<&Value> = match sobj.get("bindings") {
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(single @ Value::Object(_)) => vec![single],
        _ => Vec::new(),
    };
    for b in bindings_items {
        if let Some(tv) = b.get("toVar").and_then(Value::as_str) {
            bound_vars.insert(tv.trim_start_matches('$').to_owned());
        }
    }
    let kind = if let Some(doc) = sobj.get("gapql").and_then(Value::as_str) {
        ParsedSubmitStepKind::Gapql {
            document: doc.to_owned(),
            variables,
        }
    } else if let Some(pid) = sobj.get("persistedOperationId").and_then(Value::as_str) {
        ParsedSubmitStepKind::PersistedOperationId {
            persisted_id: pid.to_owned(),
            variables,
        }
    } else if let Some(op) = sobj.get("operation").and_then(Value::as_str) {
        ParsedSubmitStepKind::Operation {
            operation: op.to_owned(),
            variables,
        }
    } else {
        let del = sobj.get("delegate").and_then(Value::as_object)?;
        let branch = del.get("branch").and_then(Value::as_str)?.to_owned();
        let operation = del
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or("run")
            .to_owned();
        let message = del
            .get("message")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        ParsedSubmitStepKind::Delegate {
            branch,
            operation,
            message,
        }
    };
    Some(ParsedSubmitStep {
        step_id,
        kind,
        bound_vars,
        variables_non_object,
    })
}

pub(super) fn dummy_value_for_ast_type(
    schema: &apollo_compiler::Schema,
    ty: &apollo_compiler::ast::Type,
) -> Value {
    let mut visited = BTreeSet::new();
    dummy_value_for_ast_type_inner(schema, ty, &mut visited)
}

pub(super) fn dummy_value_for_ast_type_inner(
    schema: &apollo_compiler::Schema,
    ty: &apollo_compiler::ast::Type,
    visited: &mut BTreeSet<String>,
) -> Value {
    match ty {
        apollo_compiler::ast::Type::List(_) | apollo_compiler::ast::Type::NonNullList(_) => {
            Value::Array(Vec::new())
        }
        apollo_compiler::ast::Type::Named(name)
        | apollo_compiler::ast::Type::NonNullNamed(name) => match name.as_str() {
            "Int" => Value::from(0),
            "Float" => Value::from(0.0),
            "Boolean" => Value::Bool(false),
            "DateTime" => Value::String("1970-01-01T00:00:00Z".to_owned()),
            "String" | "ID" | "Cursor" => Value::String(String::new()),
            "JSON" => Value::Object(Map::new()),
            other => match schema.types.get(other) {
                Some(ExtendedType::Enum(e)) => e
                    .values
                    .keys()
                    .next()
                    .map_or(Value::String(String::new()), |v| {
                        Value::String(v.as_str().to_owned())
                    }),
                Some(ExtendedType::InputObject(io)) => {
                    if !visited.insert(other.to_owned()) {
                        return Value::Object(Map::new());
                    }
                    let mut map = Map::new();
                    if io.directives.has("oneOf") {
                        if let Some((fname, fdef)) = io.fields.iter().next() {
                            map.insert(
                                fname.as_str().to_owned(),
                                dummy_value_for_ast_type_inner(schema, &fdef.ty, visited),
                            );
                        }
                    } else {
                        for (fname, fdef) in &io.fields {
                            if fdef.ty.is_non_null() {
                                map.insert(
                                    fname.as_str().to_owned(),
                                    dummy_value_for_ast_type_inner(schema, &fdef.ty, visited),
                                );
                            }
                        }
                    }
                    visited.remove(other);
                    Value::Object(map)
                }
                _ => Value::String(String::new()),
            },
        },
    }
}

pub(super) fn extract_vector_space_from_vars(vars: &Map<String, Value>) -> Option<String> {
    if let Some(Value::String(s)) = vars.get("space") {
        return Some(s.clone());
    }
    if let Some(Value::Object(obj)) = vars.get("input")
        && let Some(Value::String(s)) = obj.get("space")
    {
        return Some(s.clone());
    }
    None
}

pub(super) fn is_approval_deferrable_forbid(det_ids: &[String]) -> bool {
    !det_ids.is_empty()
        && det_ids.iter().all(|id| {
            id == "forbid-mutate-irreversible-or-unknown-unapproved"
                || id == "forbid-mutate-rule-of-two-high-risk"
                || id == "forbid-mutate-tainted-dataflow"
        })
}

pub(super) fn extract_vector_space_from_ast_args(
    args: &[apollo_compiler::Node<apollo_compiler::ast::Argument>],
    vars: &Map<String, Value>,
) -> Option<String> {
    for arg in args {
        let name = arg.name.as_str();
        if name == "space"
            && let Some(Value::String(s)) = ast_value_to_json(&arg.value, vars)
        {
            return Some(s);
        }
        if name == "input"
            && let Some(Value::Object(obj)) = ast_value_to_json(&arg.value, vars)
            && let Some(Value::String(s)) = obj.get("space")
        {
            return Some(s.clone());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn authorize_ast_fallback_cedar(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    delegators: &[Principal],
    authz_context: &AuthzContext,
    ast_doc: &apollo_compiler::ast::Document,
    vars: &Map<String, Value>,
) -> Result<(), PipelineError> {
    use apollo_compiler::ast::{Definition, OperationType as AstOpType, Selection as AstSelection};

    let mut fragments: BTreeMap<&str, &apollo_compiler::ast::FragmentDefinition> = BTreeMap::new();
    let mut first_op: Option<&apollo_compiler::ast::OperationDefinition> = None;
    for def in &ast_doc.definitions {
        match def {
            Definition::OperationDefinition(op) if first_op.is_none() => first_op = Some(op),
            Definition::FragmentDefinition(frag) => {
                fragments.insert(frag.name.as_str(), frag);
            }
            _ => {}
        }
    }
    let Some(op) = first_op else {
        return Err(forbidden_transport_error());
    };
    let root_ty = match op.operation_type {
        AstOpType::Query => "Query",
        AstOpType::Mutation => "Mutation",
        AstOpType::Subscription => "Subscription",
    };
    let action = match op.operation_type {
        AstOpType::Mutation => AuthzAction::Mutate,
        AstOpType::Query | AstOpType::Subscription => AuthzAction::Execute,
    };

    #[allow(clippy::too_many_arguments)]
    fn walk_sels(
        snapshot: &Snapshot,
        policy: &CompiledPolicySet,
        principal: &Principal,
        delegators: &[Principal],
        authz_context: &AuthzContext,
        action: AuthzAction,
        sels: &[AstSelection],
        parent_ty: &str,
        vars: &Map<String, Value>,
        fragments: &BTreeMap<&str, &apollo_compiler::ast::FragmentDefinition>,
        visited_frags: &mut BTreeSet<String>,
    ) -> Result<(), PipelineError> {
        let is_root = matches!(parent_ty, "Query" | "Mutation" | "Subscription");
        for sel in sels {
            match sel {
                AstSelection::InlineFragment(inline) => {
                    let next_ty = inline
                        .type_condition
                        .as_ref()
                        .map_or(parent_ty, |tc| tc.as_str());
                    walk_sels(
                        snapshot,
                        policy,
                        principal,
                        delegators,
                        authz_context,
                        action,
                        &inline.selection_set,
                        next_ty,
                        vars,
                        fragments,
                        visited_frags,
                    )?;
                }
                AstSelection::FragmentSpread(spread) => {
                    let name = spread.fragment_name.as_str();
                    let visit_key = format!("{parent_ty}\0{name}");
                    if visited_frags.insert(visit_key)
                        && let Some(frag) = fragments.get(name)
                    {
                        walk_sels(
                            snapshot,
                            policy,
                            principal,
                            delegators,
                            authz_context,
                            action,
                            &frag.selection_set,
                            frag.type_condition.as_str(),
                            vars,
                            fragments,
                            visited_frags,
                        )?;
                    }
                }
                AstSelection::Field(field) => {
                    let fname = field.name.as_str();
                    if fname.starts_with("__") {
                        continue;
                    }
                    let field_def = lookup_schema_field(&snapshot.schema, parent_ty, fname);
                    let nullable = field_def.is_none_or(|fd| !fd.ty.is_non_null());
                    let field_cls = field_def.map_or_else(
                        || "normal".to_owned(),
                        |fd| field_and_return_type_classification_str(&snapshot.schema, fd),
                    );
                    if is_root {
                        let coord = FieldCoordinate::new(parent_ty, fname);
                        if let Some(uid) = snapshot.ownership.owner(&coord)
                            && let Some(bd) = snapshot.branches.get(&uid)
                        {
                            let op_desc = bd
                                .operations
                                .iter()
                                .find(|o| o.id.name() == fname || o.id.as_str() == fname);
                            let se = op_desc.map_or(SideEffectLevel::None, |o| o.side_effect.level);
                            let op_id = op_desc.map_or_else(
                                || format!("{}.{fname}", bd.id.as_str()),
                                |o| o.id.as_str().to_owned(),
                            );
                            let space_opt =
                                extract_vector_space_from_ast_args(&field.arguments, vars);
                            let is_vec = bd.endpoint.transport == "vector"
                                || gap_ql::is_vector_routing_op_name(fname);
                            if is_vec && let Some(ref space_name) = space_opt {
                                let mut op_res = ResourceAttributes::operation(
                                    op_id.clone(),
                                    principal.tenant.clone(),
                                    bd.id.as_str(),
                                    bd.trust,
                                    se,
                                );
                                op_res.status = bd.status;
                                if let Some(od) = op_desc {
                                    op_res.group = od.group.to_string();
                                }
                                op_res.classification = field_cls.clone();
                                let (_, op_eval) = evaluate_op_or_element_with_delegators(
                                    policy,
                                    principal,
                                    delegators,
                                    action,
                                    &op_res,
                                    authz_context,
                                );
                                let mut op_permitted = op_eval.decision == DecisionKind::Allow;
                                if !op_permitted
                                    && action == AuthzAction::Mutate
                                    && is_approval_deferrable_forbid(&op_eval.determining_policies)
                                {
                                    let mut pre_app = authz_context.clone();
                                    pre_app.approved = true;
                                    pre_app.approver_is_different = true;
                                    op_permitted = evaluate_op_or_element_with_delegators(
                                        policy, principal, delegators, action, &op_res, &pre_app,
                                    )
                                    .1
                                    .decision
                                        == DecisionKind::Allow;
                                }
                                if !op_permitted {
                                    return Err(forbidden_transport_error());
                                }
                                let _ = space_name;
                            }
                            let mut res = if is_vec && let Some(space_name) = space_opt {
                                ResourceAttributes::embedding_space(
                                    space_name,
                                    principal.tenant.clone(),
                                    bd.id.as_str(),
                                    bd.trust,
                                    se,
                                )
                            } else {
                                ResourceAttributes::operation(
                                    op_id,
                                    principal.tenant.clone(),
                                    bd.id.as_str(),
                                    bd.trust,
                                    se,
                                )
                            };
                            res.status = bd.status;
                            if let Some(od) = op_desc {
                                res.group = od.group.to_string();
                            }
                            res.classification = field_cls.clone();
                            let (_, eval) = evaluate_op_or_element_with_delegators(
                                policy,
                                principal,
                                delegators,
                                action,
                                &res,
                                authz_context,
                            );
                            let mut permitted = eval.decision == DecisionKind::Allow;
                            if !permitted
                                && action == AuthzAction::Mutate
                                && is_approval_deferrable_forbid(&eval.determining_policies)
                            {
                                let mut pre_app = authz_context.clone();
                                pre_app.approved = true;
                                pre_app.approver_is_different = true;
                                permitted = evaluate_op_or_element_with_delegators(
                                    policy, principal, delegators, action, &res, &pre_app,
                                )
                                .1
                                .decision
                                    == DecisionKind::Allow;
                            }
                            if !permitted && (!nullable || action == AuthzAction::Mutate || is_root)
                            {
                                return Err(forbidden_transport_error());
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
                        let se = op_desc.map_or(SideEffectLevel::None, |o| o.side_effect.level);
                        let mut res = ResourceAttributes::operation(
                            edge.target_operation.as_str(),
                            principal.tenant.clone(),
                            rhs_bd.id.as_str(),
                            rhs_bd.trust,
                            se,
                        );
                        res.status = rhs_bd.status;
                        if let Some(od) = op_desc {
                            res.group = od.group.to_string();
                        }
                        res.classification = field_cls.clone();
                        let (_, eval) = evaluate_op_or_element_with_delegators(
                            policy,
                            principal,
                            delegators,
                            AuthzAction::Execute,
                            &res,
                            authz_context,
                        );
                        if eval.decision != DecisionKind::Allow && !nullable {
                            return Err(forbidden_transport_error());
                        }
                    } else if !is_root {
                        let mut candidates: Vec<ResourceAttributes> = Vec::new();
                        let coord = FieldCoordinate::new(parent_ty, fname);
                        if let Some(uid) = snapshot.ownership.owner(&coord)
                            && let Some(bd) = snapshot.branches.get(&uid)
                        {
                            let op_desc = bd
                                .operations
                                .iter()
                                .find(|o| o.id.name() == fname || o.id.as_str() == fname);
                            let se = op_desc.map_or(SideEffectLevel::None, |o| o.side_effect.level);
                            let op_id = op_desc.map_or_else(
                                || format!("{}.{fname}", bd.id.as_str()),
                                |o| o.id.as_str().to_owned(),
                            );
                            let mut r = ResourceAttributes::operation(
                                op_id,
                                principal.tenant.clone(),
                                bd.id.as_str(),
                                bd.trust,
                                se,
                            );
                            r.status = bd.status;
                            if let Some(od) = op_desc {
                                r.group = od.group.to_string();
                            }
                            r.classification = field_cls.clone();
                            let r_group = r.group.clone();
                            candidates.push(r);
                            if parent_ty != bd.id.as_str() {
                                let mut type_r = ResourceAttributes::operation(
                                    format!("{parent_ty}.{fname}"),
                                    principal.tenant.clone(),
                                    bd.id.as_str(),
                                    bd.trust,
                                    se,
                                );
                                type_r.status = bd.status;
                                type_r.group = r_group;
                                type_r.classification = field_cls.clone();
                                candidates.push(type_r);
                            }
                        } else {
                            let mut type_r = ResourceAttributes::operation(
                                format!("{parent_ty}.{fname}"),
                                principal.tenant.clone(),
                                parent_ty,
                                TrustTier::T1,
                                SideEffectLevel::None,
                            );
                            type_r.classification = field_cls.clone();
                            candidates.push(type_r);
                        }
                        for res in &candidates {
                            let (_, eval) = evaluate_op_or_element_with_delegators(
                                policy,
                                principal,
                                delegators,
                                action,
                                res,
                                authz_context,
                            );
                            let mut permitted = eval.decision == DecisionKind::Allow;
                            if !permitted
                                && action == AuthzAction::Mutate
                                && is_approval_deferrable_forbid(&eval.determining_policies)
                            {
                                let mut pre_app = authz_context.clone();
                                pre_app.approved = true;
                                pre_app.approver_is_different = true;
                                permitted = evaluate_op_or_element_with_delegators(
                                    policy, principal, delegators, action, res, &pre_app,
                                )
                                .1
                                .decision
                                    == DecisionKind::Allow;
                            }
                            if !permitted && (!nullable || action == AuthzAction::Mutate) {
                                return Err(forbidden_transport_error());
                            }
                            if action == AuthzAction::Mutate && !nullable {
                                let mut exec_res = res.clone();
                                exec_res.side_effect = SideEffectLevel::None;
                                let (_, exec_eval) = evaluate_op_or_element_with_delegators(
                                    policy,
                                    principal,
                                    delegators,
                                    AuthzAction::Execute,
                                    &exec_res,
                                    authz_context,
                                );
                                if exec_eval.decision == DecisionKind::Deny
                                    && !exec_eval.determining_policies.is_empty()
                                {
                                    return Err(forbidden_transport_error());
                                }
                            }
                        }
                    }
                    if !field.selection_set.is_empty()
                        && let Some(fd) = field_def
                    {
                        walk_sels(
                            snapshot,
                            policy,
                            principal,
                            delegators,
                            authz_context,
                            action,
                            &field.selection_set,
                            fd.ty.inner_named_type().as_str(),
                            vars,
                            fragments,
                            visited_frags,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    let mut visited = BTreeSet::new();
    walk_sels(
        snapshot,
        policy,
        principal,
        delegators,
        authz_context,
        action,
        &op.selection_set,
        root_ty,
        vars,
        &fragments,
        &mut visited,
    )
}

pub(super) fn type_has_hidden_fields(
    snapshot: &Snapshot,
    vis: &dyn gap_ql::Visibility,
    type_name: &str,
) -> bool {
    match snapshot.schema.types.get(type_name) {
        Some(ExtendedType::Object(obj)) => obj.fields.keys().any(|fname| {
            let s = fname.as_str();
            !s.starts_with("__") && !vis.can_see_field(type_name, s)
        }),
        Some(ExtendedType::Interface(iface)) => iface.fields.keys().any(|fname| {
            let s = fname.as_str();
            !s.starts_with("__") && !vis.can_see_field(type_name, s)
        }),
        _ => false,
    }
}

pub(super) fn extract_backticked(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else {
            break;
        };
        out.push(&after[..end]);
        rest = &after[end + 1..];
    }
    out
}

pub(super) fn validation_errs_target_hidden_type(
    snapshot: &Snapshot,
    vis: &dyn gap_ql::Visibility,
    errs: &[GapError],
) -> bool {
    let query_root = snapshot
        .schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |n| n.as_str());
    let mutation_root = snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());

    errs.iter().any(|err| {
        if err.code() != ErrorCode::UnknownField {
            return false;
        }
        let msg = err.message();
        let ticks = extract_backticked(msg);
        if msg.starts_with("type `")
            && msg.contains("` does not have a field `")
            && let Some(target_ty) = ticks.first()
        {
            return type_has_hidden_fields(snapshot, vis, target_ty);
        }
        if msg.starts_with("field `")
            && msg.contains("` does not exist on `")
            && let Some(target_ty) = ticks.get(1)
        {
            return type_has_hidden_fields(snapshot, vis, target_ty);
        }
        type_has_hidden_fields(snapshot, vis, query_root)
            || type_has_hidden_fields(snapshot, vis, mutation_root)
    })
}

pub(super) fn submit_task_branch_op_matches(
    bd: &BranchDescriptor,
    od: &OperationDescriptor,
    op: &str,
) -> bool {
    if od.id.as_str() == op || od.id.name() == op {
        return true;
    }
    let underscored = format!("{}_{}", bd.id.as_str(), od.id.name());
    underscored == op || od.id.as_str().replace('.', "_") == op
}

pub(super) fn resolve_submit_task_operation_field<'a>(
    snapshot: &'a Snapshot,
    raw_name: &str,
) -> Option<(&'a str, String, &'a FieldDefinition)> {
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
                        return Some((target_ty, underscored, f));
                    }
                    if let Some(f) = obj.fields.get(od.id.name())
                        && snapshot
                            .ownership
                            .owner(&FieldCoordinate::new(target_ty, od.id.name()))
                            .is_none_or(|uid| uid == bd.uid)
                    {
                        return Some((target_ty, od.id.name().to_owned(), f));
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
                return Some((root_ty, underscored, f));
            }
            if let Some(f) = obj.fields.get(suffix)
                && snapshot
                    .ownership
                    .owner(&FieldCoordinate::new(root_ty, suffix))
                    .and_then(|uid| snapshot.branches.get(&uid))
                    .is_some_and(|bd| bd.id.as_str() == prefix)
            {
                return Some((root_ty, suffix.to_owned(), f));
            }
        }
        return None;
    }

    if let Some(q) = query_obj
        && let Some(f) = q.fields.get(op)
    {
        return Some((query_ty, op.to_owned(), f));
    }
    if let Some(m) = mutation_obj
        && let Some(f) = m.fields.get(op)
    {
        return Some((mutation_ty, op.to_owned(), f));
    }
    for bd in snapshot.branches.values() {
        if let Some(od) = bd
            .operations
            .iter()
            .find(|o| submit_task_branch_op_matches(bd, o, op))
        {
            let (target_ty, target_obj) = match od.kind {
                OpKind::Query => (query_ty, query_obj),
                OpKind::Mutation => (mutation_ty, mutation_obj),
                OpKind::Subscription | OpKind::Task => continue,
            };
            if let Some(obj) = target_obj {
                let underscored = format!("{}_{}", bd.id.as_str(), od.id.name());
                if let Some(f) = obj.fields.get(underscored.as_str()) {
                    return Some((target_ty, underscored, f));
                }
                if let Some(f) = obj.fields.get(od.id.name()) {
                    return Some((target_ty, od.id.name().to_owned(), f));
                }
            }
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn authorize_submit_task_parsed_steps(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    request_id: &str,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    decision_logger: Option<&dyn gap_sec::authz::DecisionLogger>,
    steps: &[ParsedSubmitStep],
) -> Result<(), PipelineError> {
    authorize_submit_task_parsed_steps_with_limits(
        snapshot,
        policy,
        principal,
        request_id,
        authz_context,
        persisted_store,
        decision_logger,
        steps,
        &gap_core::config::LimitsConfig::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn authorize_submit_task_parsed_steps_with_limits(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    request_id: &str,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    decision_logger: Option<&dyn gap_sec::authz::DecisionLogger>,
    steps: &[ParsedSubmitStep],
    limits: &gap_core::config::LimitsConfig,
) -> Result<(), PipelineError> {
    let delegators = delegation_principals(principal);
    let valid_schema =
        apollo_compiler::validation::Valid::assume_valid_ref(snapshot.schema.as_ref());

    for step in steps {
        let (doc, raw_vars) = match &step.kind {
            ParsedSubmitStepKind::Gapql {
                document,
                variables,
            } => (document.clone(), variables.clone()),
            ParsedSubmitStepKind::PersistedOperationId {
                persisted_id,
                variables,
            } => {
                let pid = gap_ql::PersistedOperationId::parse(persisted_id).map_err(|err| {
                    PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![err],
                    }
                })?;
                let doc = persisted_store.get_document(&pid).ok_or_else(|| {
                    PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::PersistedOperationNotFound,
                            format!("persisted operation `{persisted_id}` not found"),
                        )],
                    }
                })?;
                (doc, variables.clone())
            }
            ParsedSubmitStepKind::Operation {
                operation,
                variables,
            } => {
                let op = operation.trim();
                if op.is_empty() {
                    return Err(PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "submitTask step `{}` `operation` must be non-empty (FLOW-003)",
                                step.step_id
                            ),
                        )],
                    });
                }
                if gap_ql::is_forbidden_nested_operation_name(op) {
                    continue;
                }
                let space_opt = extract_vector_space_from_vars(variables);
                let eval_action_permitted =
                    |target_res: &ResourceAttributes, action: AuthzAction| -> (bool, bool) {
                        let (_, eval) = evaluate_op_or_element_with_delegators(
                            policy,
                            principal,
                            &delegators,
                            action,
                            target_res,
                            authz_context,
                        );
                        let explicit_forbid = eval.decision == DecisionKind::Deny
                            && !eval.determining_policies.is_empty();
                        let permitted = if eval.decision == DecisionKind::Allow {
                            true
                        } else if action == AuthzAction::Mutate
                            && is_approval_deferrable_forbid(&eval.determining_policies)
                        {
                            let mut pre_app = authz_context.clone();
                            pre_app.approved = true;
                            pre_app.approver_is_different = true;
                            evaluate_op_or_element_with_delegators(
                                policy,
                                principal,
                                &delegators,
                                action,
                                target_res,
                                &pre_app,
                            )
                            .1
                            .decision
                                == DecisionKind::Allow
                        } else {
                            false
                        };
                        (permitted, explicit_forbid)
                    };
                let authorize_branch_op = |bd: &BranchDescriptor,
                                           op_id: &str,
                                           op_name: &str,
                                           group: &str,
                                           classification: &str,
                                           side_effect: SideEffectLevel,
                                           action: AuthzAction|
                 -> Result<(), PipelineError> {
                    let mut res = ResourceAttributes::operation(
                        op_id,
                        principal.tenant.clone(),
                        bd.id.as_str(),
                        bd.trust,
                        side_effect,
                    );
                    res.status = bd.status;
                    res.group = group.to_owned();
                    res.classification = classification.to_owned();
                    let is_vector_branch = bd.endpoint.transport == "vector"
                        || gap_ql::is_vector_routing_op_name(op_name)
                        || op_name.ends_with("searchVectors")
                        || op_name.ends_with("getPoints")
                        || op_name.ends_with("upsertPoints")
                        || op_name.ends_with("deletePoints")
                        || op_name.ends_with("searchByText");
                    if is_vector_branch && let Some(space_name) = space_opt.as_deref() {
                        let (op_permitted, _) = eval_action_permitted(&res, action);
                        if !op_permitted {
                            return Err(forbidden_transport_error());
                        }
                        let mut space_res = ResourceAttributes::embedding_space(
                            space_name,
                            principal.tenant.clone(),
                            bd.id.as_str(),
                            bd.trust,
                            side_effect,
                        );
                        space_res.status = bd.status;
                        space_res.group = group.to_owned();
                        space_res.classification = classification.to_owned();
                        let (space_permitted, _) = eval_action_permitted(&space_res, action);
                        if !space_permitted {
                            return Err(forbidden_transport_error());
                        }
                    } else {
                        let (permitted, _) = eval_action_permitted(&res, action);
                        if !permitted {
                            return Err(forbidden_transport_error());
                        }
                    }
                    Ok(())
                };

                let resolved_field = resolve_submit_task_operation_field(snapshot, op);
                let mut matched_any_branch_op = false;
                for bd in snapshot.branches.values() {
                    if let Some(od) = bd
                        .operations
                        .iter()
                        .find(|o| submit_task_branch_op_matches(bd, o, op))
                    {
                        matched_any_branch_op = true;
                        let action = if od.kind == OpKind::Mutation {
                            AuthzAction::Mutate
                        } else {
                            AuthzAction::Execute
                        };
                        let cls = lookup_branch_op_field(snapshot, bd, od)
                            .or_else(|| resolved_field.as_ref().map(|(_, _, fd)| *fd))
                            .map_or_else(
                                || "normal".to_owned(),
                                |fd| field_and_return_type_classification_str(&snapshot.schema, fd),
                            );
                        authorize_branch_op(
                            bd,
                            od.id.as_str(),
                            od.id.name(),
                            od.group.as_ref(),
                            &cls,
                            od.side_effect.level,
                            action,
                        )?;
                    }
                }
                if let Some((root_ty, field_name, field_def)) = resolved_field {
                    if !matched_any_branch_op
                        && let Some(uid) = snapshot
                            .ownership
                            .owner(&FieldCoordinate::new(root_ty, &field_name))
                        && let Some(bd) = snapshot.branches.get(&uid)
                    {
                        let mutation_ty = snapshot
                            .schema
                            .schema_definition
                            .mutation
                            .as_ref()
                            .map_or("Mutation", |n| n.as_str());
                        let is_mut = root_ty == mutation_ty;
                        let od = bd
                            .operations
                            .iter()
                            .find(|o| submit_task_branch_op_matches(bd, o, &field_name));
                        let (op_id, op_name, group, side_effect) = od.map_or_else(
                            || {
                                (
                                    format!("{}.{field_name}", bd.id.as_str()),
                                    field_name.as_str(),
                                    "",
                                    if is_mut {
                                        SideEffectLevel::Irreversible
                                    } else {
                                        SideEffectLevel::None
                                    },
                                )
                            },
                            |o| {
                                (
                                    o.id.as_str().to_owned(),
                                    o.id.name(),
                                    o.group.as_ref(),
                                    o.side_effect.level,
                                )
                            },
                        );
                        let action = if is_mut {
                            AuthzAction::Mutate
                        } else {
                            AuthzAction::Execute
                        };
                        let cls =
                            field_and_return_type_classification_str(&snapshot.schema, field_def);
                        authorize_branch_op(bd, &op_id, op_name, group, &cls, side_effect, action)?;
                    }
                    let inner_type_name = field_def.ty.inner_named_type().as_str();
                    if matches!(
                        snapshot.schema.types.get(inner_type_name),
                        Some(
                            ExtendedType::Object(_)
                                | ExtendedType::Interface(_)
                                | ExtendedType::Union(_)
                        )
                    ) {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "submitTask step `{}` bare `operation: \"{op}\"` returns composite type `{inner_type_name}`; an explicit selection set via `gapql` or `persistedOperationId` is required (FLOW-003, SEC-021)",
                                    step.step_id,
                                ),
                            )],
                        });
                    }
                    if gap_ql::is_vector_routing_op_name(op)
                        && let Some(bound_name) = ["space", "input"]
                            .into_iter()
                            .find(|v| step.bound_vars.contains(*v))
                    {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "dynamic step output binding into `{op}.{bound_name}` via `${bound_name}` is forbidden (FLOW-002, VEC-008)"
                                ),
                            )],
                        });
                    }
                    for bv in &step.bound_vars {
                        if !field_def
                            .arguments
                            .iter()
                            .any(|arg| arg.name.as_str() == bv.as_str())
                        {
                            return Err(PipelineError::GraphqlRequest {
                                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                                errors: vec![GapError::new(
                                    ErrorCode::ValidationError,
                                    format!(
                                        "submitTask step `{}` binding references undeclared argument `${bv}` on operation `{op}` (FLOW-003, FLOW-004)",
                                        step.step_id,
                                    ),
                                )],
                            });
                        }
                    }
                    if step.variables_non_object {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::TypeMismatch,
                                format!(
                                    "step `{}` `variables` must resolve to a JSON object",
                                    step.step_id
                                ),
                            )],
                        });
                    }
                } else if !matched_any_branch_op {
                    let vis =
                        RequestPolicyVisibility::new(snapshot, policy, principal, authz_context)
                            .with_execution(true);
                    let query_root = snapshot
                        .schema
                        .schema_definition
                        .query
                        .as_ref()
                        .map_or("Query", |n| n.as_str());
                    let mutation_root = snapshot
                        .schema
                        .schema_definition
                        .mutation
                        .as_ref()
                        .map_or("Mutation", |n| n.as_str());
                    if type_has_hidden_fields(snapshot, &vis, query_root)
                        || type_has_hidden_fields(snapshot, &vis, mutation_root)
                    {
                        return Err(forbidden_transport_error());
                    }
                    if step.variables_non_object {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::TypeMismatch,
                                format!(
                                    "step `{}` `variables` must resolve to a JSON object",
                                    step.step_id
                                ),
                            )],
                        });
                    }
                    return Err(PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::UnknownField,
                            format!(
                                "submitTask step `{}` references unknown or hidden operation `{op}`",
                                step.step_id
                            ),
                        )],
                    });
                } else if step.variables_non_object {
                    return Err(PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::TypeMismatch,
                            format!(
                                "step `{}` `variables` must resolve to a JSON object",
                                step.step_id
                            ),
                        )],
                    });
                }
                continue;
            }
            ParsedSubmitStepKind::Delegate {
                branch,
                operation,
                message,
            } => {
                let space_opt = extract_vector_space_from_vars(message);
                if let Some(bd) = snapshot.branches.values().find(|b| b.id.as_str() == branch) {
                    let od = bd
                        .operations
                        .iter()
                        .find(|o| o.id.as_str() == operation || o.id.name() == operation);
                    let se = od.map_or(SideEffectLevel::None, |o| o.side_effect.level);
                    let op_id = od.map_or_else(
                        || format!("{}.{operation}", bd.id.as_str()),
                        |o| o.id.as_str().to_owned(),
                    );
                    let op_name = od.map_or(operation.as_str(), |o| o.id.name());
                    let action = if od.is_some_and(|o| o.kind == OpKind::Mutation) {
                        AuthzAction::Mutate
                    } else {
                        AuthzAction::Execute
                    };
                    let cls = od
                        .and_then(|o| lookup_branch_op_field(snapshot, bd, o))
                        .map_or_else(
                            || "normal".to_owned(),
                            |fd| field_and_return_type_classification_str(&snapshot.schema, fd),
                        );
                    let mut res = ResourceAttributes::operation(
                        op_id,
                        principal.tenant.clone(),
                        bd.id.as_str(),
                        bd.trust,
                        se,
                    );
                    res.status = bd.status;
                    res.classification = cls.clone();
                    if let Some(o) = od {
                        res.group = o.group.to_string();
                    }
                    let eval_allowed = |target_res: &ResourceAttributes| -> bool {
                        let (_, eval) = evaluate_op_or_element_with_delegators(
                            policy,
                            principal,
                            &delegators,
                            action,
                            target_res,
                            authz_context,
                        );
                        if eval.decision == DecisionKind::Allow {
                            return true;
                        }
                        if action == AuthzAction::Mutate
                            && is_approval_deferrable_forbid(&eval.determining_policies)
                        {
                            let mut pre_app = authz_context.clone();
                            pre_app.approved = true;
                            pre_app.approver_is_different = true;
                            return evaluate_op_or_element_with_delegators(
                                policy,
                                principal,
                                &delegators,
                                action,
                                target_res,
                                &pre_app,
                            )
                            .1
                            .decision
                                == DecisionKind::Allow;
                        }
                        false
                    };
                    if !eval_allowed(&res) {
                        return Err(forbidden_transport_error());
                    }
                    let root_ty = if od.is_some_and(|o| o.kind == OpKind::Mutation) {
                        "Mutation"
                    } else {
                        "Query"
                    };
                    let mut field_el = ResourceAttributes::operation(
                        format!("{root_ty}.{op_name}"),
                        principal.tenant.clone(),
                        bd.id.as_str(),
                        bd.trust,
                        se,
                    );
                    field_el.kind = ResourceKind::Element;
                    field_el.status = bd.status;
                    field_el.classification = cls.clone();
                    if let Some(o) = od {
                        field_el.group = o.group.to_string();
                    }
                    if !eval_allowed(&field_el) {
                        return Err(forbidden_transport_error());
                    }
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
                            principal.tenant.clone(),
                            bd.id.as_str(),
                            bd.trust,
                            se,
                        );
                        space_res.status = bd.status;
                        space_res.classification = cls;
                        if let Some(o) = od {
                            space_res.group = o.group.to_string();
                        }
                        if !eval_allowed(&space_res) {
                            return Err(forbidden_transport_error());
                        }
                    }
                } else {
                    let res = ResourceAttributes::operation(
                        format!("{branch}.{operation}"),
                        principal.tenant.clone(),
                        branch,
                        TrustTier::T2,
                        SideEffectLevel::Unknown,
                    );
                    let (_, eval) = evaluate_op_or_element_with_delegators(
                        policy,
                        principal,
                        &delegators,
                        AuthzAction::Execute,
                        &res,
                        authz_context,
                    );
                    if eval.decision != DecisionKind::Allow {
                        return Err(forbidden_transport_error());
                    }
                    let mut field_el = ResourceAttributes::operation(
                        format!("Query.{operation}"),
                        principal.tenant.clone(),
                        branch,
                        TrustTier::T2,
                        SideEffectLevel::Unknown,
                    );
                    field_el.kind = ResourceKind::Element;
                    let (_, el_eval) = evaluate_op_or_element_with_delegators(
                        policy,
                        principal,
                        &delegators,
                        AuthzAction::Execute,
                        &field_el,
                        authz_context,
                    );
                    if el_eval.decision != DecisionKind::Allow {
                        return Err(forbidden_transport_error());
                    }
                    if let Some(space_name) = space_opt.as_deref() {
                        let space_res = ResourceAttributes::embedding_space(
                            space_name,
                            principal.tenant.clone(),
                            branch,
                            TrustTier::T2,
                            SideEffectLevel::Unknown,
                        );
                        let (_, space_eval) = evaluate_op_or_element_with_delegators(
                            policy,
                            principal,
                            &delegators,
                            AuthzAction::Execute,
                            &space_res,
                            authz_context,
                        );
                        if space_eval.decision != DecisionKind::Allow {
                            return Err(forbidden_transport_error());
                        }
                    }
                }
                if let Some(bound_name) = ["space", "input"]
                    .into_iter()
                    .find(|v| step.bound_vars.contains(*v))
                {
                    return Err(PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "dynamic step output binding into delegate `{branch}.{operation}` field `{bound_name}` via `${bound_name}` is forbidden (FLOW-002, VEC-008)"
                            ),
                        )],
                    });
                }
                continue;
            }
        };

        let ast_doc =
            gap_ql::parse_executable_ast(&doc, "submit_task_step.graphql").map_err(|errs| {
                PipelineError::GraphqlRequest {
                    status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                    errors: errs,
                }
            })?;
        gap_ql::check_ast_with_vars_pre_validation_limits_at_depth(
            &ast_doc,
            Some(&raw_vars),
            limits,
            1,
        )
        .map_err(|err| PipelineError::GraphqlRequest {
            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            errors: vec![err],
        })?;
        let bound_set: BTreeSet<&str> = step.bound_vars.iter().map(String::as_str).collect();
        let mut declared_vars: BTreeSet<&str> = BTreeSet::new();
        let mut validation_vars = raw_vars.clone();
        for def in &ast_doc.definitions {
            if let apollo_compiler::ast::Definition::OperationDefinition(op_def) = def {
                for vd in &op_def.variables {
                    let vname = vd.name.as_str();
                    declared_vars.insert(vname);
                    if step.bound_vars.contains(vname) {
                        validation_vars.insert(
                            vname.to_owned(),
                            dummy_value_for_ast_type(&snapshot.schema, &vd.ty),
                        );
                    }
                }
                break;
            }
        }
        let vis = RequestPolicyVisibility::new(snapshot, policy, principal, authz_context)
            .with_execution(true);
        let authz_ast = gap_ql::promote_bound_vars_non_null_in_ast(&ast_doc, &bound_set);
        let validated = match gap_ql::validate_ast_with_visibility(
            valid_schema,
            &authz_ast,
            None,
            &validation_vars,
            &vis,
        ) {
            Ok(v) => v,
            Err(errs) => {
                if validation_errs_target_hidden_type(snapshot, &vis, &errs) {
                    return Err(forbidden_transport_error());
                }
                authorize_ast_fallback_cedar(
                    snapshot,
                    policy,
                    principal,
                    &delegators,
                    authz_context,
                    &ast_doc,
                    &validation_vars,
                )?;
                if !errs.is_empty() && errs.iter().all(|e| e.code() == ErrorCode::TypeMismatch) {
                    if let Err(err) = gap_ql::check_dynamic_space_binding_ast(&ast_doc, &bound_set)
                    {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![err],
                        });
                    }
                    for bv in &step.bound_vars {
                        if !declared_vars.contains(bv.as_str()) {
                            return Err(PipelineError::GraphqlRequest {
                                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                                errors: vec![GapError::new(
                                    ErrorCode::ValidationError,
                                    format!(
                                        "submitTask step `{}` binding `toVar: \"{bv}\"` is not declared in the step operation (FLOW-003, FLOW-004)",
                                        step.step_id,
                                    ),
                                )],
                            });
                        }
                    }
                    if step.variables_non_object {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::TypeMismatch,
                                format!(
                                    "step `{}` `variables` must resolve to a JSON object",
                                    step.step_id
                                ),
                            )],
                        });
                    }
                    if step.bound_vars.is_empty() {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: errs,
                        });
                    }
                    if let Err(v_errs) = gap_ql::validate_ast_step_variables_json(
                        valid_schema,
                        &step.step_id,
                        &ast_doc,
                        &bound_set,
                        &Value::Object(raw_vars.clone()),
                    ) {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: v_errs,
                        });
                    }
                    continue;
                }
                return Err(PipelineError::GraphqlRequest {
                    status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                    errors: errs,
                });
            }
        };
        let mut surface_vars = coerced_vars_map(&*validated.coerced_variables);
        for bv in &step.bound_vars {
            surface_vars.remove(bv);
        }

        let surface_ctx = SurfaceBuildCtx {
            request_id,
            principal,
            snapshot,
        };
        let (mut surface, surface_fields) =
            build_touched_surface_for_op_ctx(&surface_ctx, &validated, &surface_vars);
        // Surface is built fresh for this request against the request-pinned `policy` (`TM-22`).
        surface.plan_policy_version = policy.policy_version_u64();
        let surface_action = match surface.operation_kind {
            OpKind::Mutation => AuthzAction::Mutate,
            OpKind::Query | OpKind::Subscription | OpKind::Task => AuthzAction::Execute,
        };
        let mut step_eval_ctx = authz_context.clone();
        if surface_action == AuthzAction::Mutate {
            let mut has_deferrable_only = false;
            for tf in &surface.fields {
                let (_, eval) = evaluate_op_or_element_with_delegators(
                    policy,
                    principal,
                    &delegators,
                    AuthzAction::Mutate,
                    &tf.resource,
                    authz_context,
                );
                if eval.decision == DecisionKind::Deny
                    && is_approval_deferrable_forbid(&eval.determining_policies)
                {
                    has_deferrable_only = true;
                }
            }
            if has_deferrable_only {
                step_eval_ctx.approved = true;
                step_eval_ctx.approver_is_different = true;
            }
        }
        for tf in &mut surface.fields {
            let (chosen_kind, _) = evaluate_op_or_element_with_delegators(
                policy,
                principal,
                &delegators,
                surface_action,
                &tf.resource,
                &step_eval_ctx,
            );
            tf.resource.kind = chosen_kind;
        }
        let report = authorize_plan_surface(
            policy,
            principal,
            &delegators,
            &surface,
            &step_eval_ctx,
            QueryDenyPolicy::NullWithError,
            decision_logger,
        );
        let all_included_roots_denied = surface
            .fields
            .iter()
            .zip(surface_fields.iter())
            .any(|(_, meta)| meta.included && meta.segments.len() == 1)
            && surface
                .fields
                .iter()
                .zip(surface_fields.iter())
                .zip(report.field_decisions.iter())
                .filter(|((_, meta), _)| meta.included && meta.segments.len() == 1)
                .all(|((_, _), fd)| {
                    matches!(
                        fd.outcome,
                        FieldDecisionOutcome::NullWithError | FieldDecisionOutcome::FailWhole
                    )
                });
        if !report.policy_version_matches
            || !report.allowed_execution
            || report.document_error.is_some()
            || all_included_roots_denied
        {
            return Err(forbidden_transport_error());
        }
        if surface_action == AuthzAction::Mutate {
            for (tf, meta) in surface.fields.iter().zip(surface_fields.iter()) {
                if !meta.included || meta.segments.len() <= 1 || tf.nullable {
                    continue;
                }
                let mut exec_res = tf.resource.clone();
                exec_res.side_effect = SideEffectLevel::None;
                let (_, eval) = evaluate_op_or_element_with_delegators(
                    policy,
                    principal,
                    &delegators,
                    AuthzAction::Execute,
                    &exec_res,
                    authz_context,
                );
                if eval.decision == DecisionKind::Deny && !eval.determining_policies.is_empty() {
                    return Err(forbidden_transport_error());
                }
            }
        }
        if let Err(err) = gap_ql::check_dynamic_space_binding_ast(&ast_doc, &bound_set) {
            return Err(PipelineError::GraphqlRequest {
                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                errors: vec![err],
            });
        }
        for bv in &step.bound_vars {
            if !declared_vars.contains(bv.as_str()) {
                return Err(PipelineError::GraphqlRequest {
                    status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                    errors: vec![GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "submitTask step `{}` binding `toVar: \"{bv}\"` is not declared in the step operation (FLOW-003, FLOW-004)",
                            step.step_id,
                        ),
                    )],
                });
            }
        }
        if step.variables_non_object {
            return Err(PipelineError::GraphqlRequest {
                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                errors: vec![GapError::new(
                    ErrorCode::TypeMismatch,
                    format!(
                        "step `{}` `variables` must resolve to a JSON object",
                        step.step_id
                    ),
                )],
            });
        }
        if let Err(v_errs) = gap_ql::validate_executable_step_variables_json(
            valid_schema,
            &step.step_id,
            &validated.document,
            &bound_set,
            &Value::Object(raw_vars),
        ) {
            return Err(PipelineError::GraphqlRequest {
                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                errors: v_errs,
            });
        }
    }
    Ok(())
}

/// Step-0 Cedar authorization precheck for `submitTask` steps (`FLOW-007`, `SEC-021`, `SEC-023`).
///
/// # Errors
///
/// Returns [`GapError`] (`ErrorCode::Forbidden`) if any step violates Step-0 Cedar authorization.
pub fn authorize_submit_task_steps_step_zero(
    snapshot: &Arc<Snapshot>,
    policy: &CompiledPolicySet,
    principal: &Principal,
    request_id: &str,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    steps: &[gap_exec::tasks::TaskStepSpec],
) -> GapResult<()> {
    authorize_submit_task_steps_step_zero_with_limits(
        snapshot,
        policy,
        principal,
        request_id,
        authz_context,
        persisted_store,
        steps,
        &gap_core::config::LimitsConfig::default(),
    )
}

/// Step-0 Cedar authorization precheck for `submitTask` steps using the caller's `limits`.
///
/// # Errors
///
/// Returns [`GapError`] (`ErrorCode::Forbidden` or limit error) if any step violates Step-0 checks.
#[allow(clippy::too_many_arguments)]
pub fn authorize_submit_task_steps_step_zero_with_limits(
    snapshot: &Arc<Snapshot>,
    policy: &CompiledPolicySet,
    principal: &Principal,
    request_id: &str,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    steps: &[gap_exec::tasks::TaskStepSpec],
    limits: &gap_core::config::LimitsConfig,
) -> GapResult<()> {
    let mut parsed_steps = Vec::with_capacity(steps.len());
    for step in steps {
        let bound_vars: BTreeSet<String> = step
            .bindings
            .iter()
            .map(|b| b.to_var.trim_start_matches('$').to_owned())
            .collect();
        let (kind, variables_non_object) = match &step.kind {
            gap_exec::tasks::TaskStepKind::Gapql {
                document,
                variables,
            } => (
                ParsedSubmitStepKind::Gapql {
                    document: document.clone(),
                    variables: variables.as_object().cloned().unwrap_or_default(),
                },
                !variables.is_object() && !variables.is_null(),
            ),
            gap_exec::tasks::TaskStepKind::PersistedOperationId {
                persisted_operation_id,
                variables,
            } => (
                ParsedSubmitStepKind::PersistedOperationId {
                    persisted_id: persisted_operation_id.clone(),
                    variables: variables.as_object().cloned().unwrap_or_default(),
                },
                !variables.is_object() && !variables.is_null(),
            ),
            gap_exec::tasks::TaskStepKind::Operation {
                operation,
                variables,
            } => (
                ParsedSubmitStepKind::Operation {
                    operation: operation.clone(),
                    variables: variables.as_object().cloned().unwrap_or_default(),
                },
                !variables.is_object() && !variables.is_null(),
            ),
            gap_exec::tasks::TaskStepKind::Delegate {
                branch,
                operation,
                message,
                ..
            } => (
                ParsedSubmitStepKind::Delegate {
                    branch: branch.clone(),
                    operation: operation.clone(),
                    message: message.as_object().cloned().unwrap_or_default(),
                },
                false,
            ),
        };
        parsed_steps.push(ParsedSubmitStep {
            step_id: step.id.clone(),
            kind,
            bound_vars,
            variables_non_object,
        });
    }
    authorize_submit_task_parsed_steps_with_limits(
        snapshot,
        policy,
        principal,
        request_id,
        authz_context,
        persisted_store,
        None,
        &parsed_steps,
        limits,
    )
    .map_err(|err| match err {
        PipelineError::GraphqlRequest { errors, .. } => errors
            .into_iter()
            .next()
            .unwrap_or_else(|| GapError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE)),
        PipelineError::Transport { error, .. } => error,
    })
}
