//! Deterministic Cedar authorization for standard queries, direct mutations, and built-in operations.

use super::*;

/// Evaluates deterministic Cedar authorization (`INV-04`, `SEC-021`, `SEC-023`, `VEC-008`, `FLOW-007`).
///
/// # Errors
///
/// Returns [`PipelineError::Transport`] (`403 GAP_FORBIDDEN`) if unauthorized, never exposing
/// Cedar determining policy IDs (`SEC-023`).
pub fn evaluate_authz(
    state: &AppState,
    req: &AuthzRequest,
    dispatch_kind: OperationDispatchKind,
) -> Result<AuthzOutcome, PipelineError> {
    if matches!(
        dispatch_kind,
        OperationDispatchKind::StandardQuery
            | OperationDispatchKind::DirectMutation
            | OperationDispatchKind::BranchSubscription
            | OperationDispatchKind::Pipeline
    ) {
        check_touched_branches_usable(req)?;
    }

    let fallback_ctx = derive_fallback_context_id(
        &req.principal.tenant,
        &req.principal.id,
        &req.auth_session_id,
    );
    let context_id = req.context_id.as_deref().unwrap_or(&fallback_ctx);

    let Some(ref policy_store) = state.policy_store else {
        return match state.config.profile {
            Profile::Prod => Err(forbidden_transport_error()),
            Profile::Dev => {
                let mut authz_context = AuthzContext::minimal(req.principal.tenant.clone());
                let coerced_vars = coerced_vars_map(&*req.validated.coerced_variables);
                if dispatch_kind == OperationDispatchKind::Pipeline
                    && let Some(branch_val) = strip_builtin_and_skipped_root_selections(
                        &req.validated,
                        &coerced_vars,
                        true,
                    )
                    && branch_val
                        .operation()
                        .is_some_and(|op| op.operation_type == OperationType::Mutation)
                {
                    if has_active_pipeline_selection(
                        &req.snapshot.schema,
                        &req.validated,
                        &coerced_vars,
                    ) {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::UnsupportedFeature,
                                "mixing direct branch mutations with `gap.runPipeline` in a single Mutation operation is unsupported",
                            )],
                        });
                    }
                    if has_active_builtin_operation(
                        &req.snapshot.schema,
                        &req.validated,
                        &coerced_vars,
                    ) {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::UnsupportedFeature,
                                "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported",
                            )],
                        });
                    }
                    let (surface, _) =
                        build_touched_surface_for_op(req, &branch_val, &coerced_vars);
                    let t2 = surface
                        .fields
                        .iter()
                        .any(|f| f.resource.trust == TrustTier::T2);
                    let sensitive = surface
                        .fields
                        .iter()
                        .any(|f| f.classification != FieldClassification::Normal);
                    let side_effect = surface
                        .fields
                        .iter()
                        .map(|f| f.resource.side_effect)
                        .find(|se| *se != SideEffectLevel::None)
                        .unwrap_or(SideEffectLevel::Reversible);
                    let action_risk = ActionRiskContribution {
                        ingests_untrusted: t2,
                        accesses_sensitive: sensitive,
                        side_effect,
                    };
                    let (mut committed_ctx, _) = state.session_risk.authz_context_for_principal(
                        &req.principal,
                        context_id,
                        action_risk,
                        true,
                    );
                    if let Some(approval_val) = req.approval.as_ref()
                        && let Some(proof) = parse_approval_proof_json(approval_val)
                        && let Some(vk) = state
                            .pipeline_deps
                            .as_ref()
                            .and_then(|d| d.approval_gate.as_ref())
                            .and_then(|g| g.verifying_key().ok())
                        && direct_mutation_approval_verifies(
                            req,
                            &branch_val,
                            &coerced_vars,
                            &vk,
                            &proof,
                            state.clock.now_timestamp(),
                        )
                    {
                        committed_ctx.approved = true;
                        let delegators = delegation_principals(&req.principal);
                        let is_self_or_delegator = proof.decided_by == req.principal.id
                            || req
                                .principal
                                .delegation
                                .iter()
                                .any(|d| d.id == proof.decided_by)
                            || delegators.iter().any(|d| d.id == proof.decided_by);
                        committed_ctx.approver_is_different = !is_self_or_delegator;
                    }
                    authz_context = committed_ctx;
                } else if dispatch_kind == OperationDispatchKind::Builtin
                    && let Some(branch_val) = strip_builtin_and_skipped_root_selections(
                        &req.validated,
                        &coerced_vars,
                        true,
                    )
                    && branch_val
                        .operation()
                        .is_some_and(|op| op.operation_type == OperationType::Mutation)
                {
                    if has_active_builtin_operation(
                        &req.snapshot.schema,
                        &req.validated,
                        &coerced_vars,
                    ) {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::UnsupportedFeature,
                                "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported",
                            )],
                        });
                    }
                    let (surface, _) =
                        build_touched_surface_for_op(req, &branch_val, &coerced_vars);
                    let t2 = surface
                        .fields
                        .iter()
                        .any(|f| f.resource.trust == TrustTier::T2);
                    let sensitive = surface
                        .fields
                        .iter()
                        .any(|f| f.classification != FieldClassification::Normal);
                    let side_effect = surface
                        .fields
                        .iter()
                        .map(|f| f.resource.side_effect)
                        .find(|se| *se != SideEffectLevel::None)
                        .unwrap_or(SideEffectLevel::Reversible);
                    let action_risk = ActionRiskContribution {
                        ingests_untrusted: t2,
                        accesses_sensitive: sensitive,
                        side_effect,
                    };
                    let (mut committed_ctx, _) = state.session_risk.authz_context_for_principal(
                        &req.principal,
                        context_id,
                        action_risk,
                        true,
                    );
                    if let Some(approval_val) = req.approval.as_ref()
                        && let Some(proof) = parse_approval_proof_json(approval_val)
                        && let Some(vk) = state
                            .pipeline_deps
                            .as_ref()
                            .and_then(|d| d.approval_gate.as_ref())
                            .and_then(|g| g.verifying_key().ok())
                        && direct_mutation_approval_verifies(
                            req,
                            &branch_val,
                            &coerced_vars,
                            &vk,
                            &proof,
                            state.clock.now_timestamp(),
                        )
                    {
                        committed_ctx.approved = true;
                        let delegators = delegation_principals(&req.principal);
                        let is_self_or_delegator = proof.decided_by == req.principal.id
                            || req
                                .principal
                                .delegation
                                .iter()
                                .any(|d| d.id == proof.decided_by)
                            || delegators.iter().any(|d| d.id == proof.decided_by);
                        committed_ctx.approver_is_different = !is_self_or_delegator;
                    }
                    authz_context = committed_ctx;
                } else if matches!(
                    dispatch_kind,
                    OperationDispatchKind::StandardQuery | OperationDispatchKind::DirectMutation
                ) {
                    let (surface, _) =
                        build_touched_surface_for_op(req, &req.validated, &coerced_vars);
                    let t2 = surface
                        .fields
                        .iter()
                        .any(|f| f.resource.trust == TrustTier::T2);
                    let sensitive = surface
                        .fields
                        .iter()
                        .any(|f| f.classification != FieldClassification::Normal);
                    let side_effect = if dispatch_kind == OperationDispatchKind::DirectMutation {
                        surface
                            .fields
                            .iter()
                            .map(|f| f.resource.side_effect)
                            .find(|se| *se != SideEffectLevel::None)
                            .unwrap_or(SideEffectLevel::Reversible)
                    } else {
                        SideEffectLevel::None
                    };
                    let action_risk = ActionRiskContribution {
                        ingests_untrusted: t2,
                        accesses_sensitive: sensitive,
                        side_effect,
                    };
                    let (mut committed_ctx, _) = state.session_risk.authz_context_for_principal(
                        &req.principal,
                        context_id,
                        action_risk,
                        true,
                    );
                    if dispatch_kind == OperationDispatchKind::DirectMutation
                        && let Some(approval_val) = req.approval.as_ref()
                        && let Some(proof) = parse_approval_proof_json(approval_val)
                        && let Some(vk) = state
                            .pipeline_deps
                            .as_ref()
                            .and_then(|d| d.approval_gate.as_ref())
                            .and_then(|g| g.verifying_key().ok())
                        && direct_mutation_approval_verifies(
                            req,
                            &req.validated,
                            &coerced_vars,
                            &vk,
                            &proof,
                            state.clock.now_timestamp(),
                        )
                    {
                        committed_ctx.approved = true;
                        let delegators = delegation_principals(&req.principal);
                        let is_self_or_delegator = proof.decided_by == req.principal.id
                            || req
                                .principal
                                .delegation
                                .iter()
                                .any(|d| d.id == proof.decided_by)
                            || delegators.iter().any(|d| d.id == proof.decided_by);
                        committed_ctx.approver_is_different = !is_self_or_delegator;
                    }
                    authz_context = committed_ctx;
                }
                Ok(AuthzOutcome {
                    report: None,
                    surface_fields: Vec::new(),
                    authz_context,
                    policy: None,
                    dispatch_kind,
                })
            }
        };
    };

    let policy = policy_store.pin();

    match dispatch_kind {
        // `FLOW-007`: `ExecLayer::execute_pipeline` evaluates Step-0 exhaustive Cedar authz
        // across every step and field before step 1 fires.
        OperationDispatchKind::Pipeline => {
            let coerced_vars = coerced_vars_map(&*req.validated.coerced_variables);
            let (mut authz_context, _) = state.session_risk.authz_context_for_principal(
                &req.principal,
                context_id,
                ActionRiskContribution::default(),
                false,
            );
            // Authorize any active non-pipeline `gap` subfields alongside `pipeline`/`runPipeline`.
            authorize_builtin_operation_inner(state, &policy, &authz_context, req, true)?;
            // Authorize any active standard root branch fields mixed with `gap.pipeline` / `gap.runPipeline`.
            if let Some(branch_val) =
                strip_builtin_and_skipped_root_selections(&req.validated, &coerced_vars, true)
            {
                check_operation_branches_usable(&req.snapshot, &branch_val).map_err(|err| {
                    PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![err],
                    }
                })?;
                let surface_kind = if branch_val
                    .operation()
                    .is_some_and(|op| op.operation_type == OperationType::Mutation)
                {
                    OperationDispatchKind::DirectMutation
                } else {
                    OperationDispatchKind::StandardQuery
                };
                if surface_kind == OperationDispatchKind::DirectMutation {
                    let active_pipe = has_active_pipeline_selection(
                        &req.snapshot.schema,
                        &req.validated,
                        &coerced_vars,
                    );
                    let active_builtin = !active_pipe
                        && has_active_builtin_operation(
                            &req.snapshot.schema,
                            &req.validated,
                            &coerced_vars,
                        );
                    if active_pipe || active_builtin {
                        let _ = evaluate_standard_surface_authz_with_commit(
                            state,
                            &policy,
                            req,
                            &branch_val,
                            surface_kind,
                            context_id,
                            &coerced_vars,
                            false,
                        )?;
                        let msg = if active_pipe {
                            "mixing direct branch mutations with `gap.runPipeline` in a single Mutation operation is unsupported"
                        } else {
                            "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported"
                        };
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(ErrorCode::UnsupportedFeature, msg)],
                        });
                    }
                }
                let outcome = evaluate_standard_surface_authz(
                    state,
                    &policy,
                    req,
                    &branch_val,
                    surface_kind,
                    context_id,
                    &coerced_vars,
                )?;
                authz_context = outcome.authz_context;
                return Ok(AuthzOutcome {
                    report: outcome.report,
                    surface_fields: outcome.surface_fields,
                    authz_context,
                    policy: Some(policy),
                    dispatch_kind,
                });
            }
            Ok(AuthzOutcome {
                report: None,
                surface_fields: Vec::new(),
                authz_context,
                policy: Some(policy),
                dispatch_kind,
            })
        }
        OperationDispatchKind::Builtin => {
            let coerced_vars = coerced_vars_map(&*req.validated.coerced_variables);
            let (authz_context, _) = state.session_risk.authz_context_for_principal(
                &req.principal,
                context_id,
                ActionRiskContribution::default(),
                false,
            );
            authorize_builtin_operation_inner(state, &policy, &authz_context, req, false)?;
            if let Some(branch_val) =
                strip_builtin_and_skipped_root_selections(&req.validated, &coerced_vars, true)
            {
                check_operation_branches_usable(&req.snapshot, &branch_val).map_err(|err| {
                    PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![err],
                    }
                })?;
                let surface_kind = if branch_val
                    .operation()
                    .is_some_and(|op| op.operation_type == OperationType::Mutation)
                {
                    OperationDispatchKind::DirectMutation
                } else {
                    OperationDispatchKind::StandardQuery
                };
                if surface_kind == OperationDispatchKind::DirectMutation
                    && has_active_builtin_operation(
                        &req.snapshot.schema,
                        &req.validated,
                        &coerced_vars,
                    )
                {
                    let _ = evaluate_standard_surface_authz_with_commit(
                        state,
                        &policy,
                        req,
                        &branch_val,
                        surface_kind,
                        context_id,
                        &coerced_vars,
                        false,
                    )?;
                    return Err(PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::UnsupportedFeature,
                            "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported",
                        )],
                    });
                }
                let mut outcome = evaluate_standard_surface_authz(
                    state,
                    &policy,
                    req,
                    &branch_val,
                    surface_kind,
                    context_id,
                    &coerced_vars,
                )?;
                outcome.dispatch_kind = OperationDispatchKind::Builtin;
                return Ok(outcome);
            }
            Ok(AuthzOutcome {
                report: None,
                surface_fields: Vec::new(),
                authz_context,
                policy: Some(policy),
                dispatch_kind,
            })
        }
        OperationDispatchKind::StandardQuery
        | OperationDispatchKind::DirectMutation
        | OperationDispatchKind::BranchSubscription => {
            let coerced_vars = coerced_vars_map(&*req.validated.coerced_variables);
            evaluate_standard_surface_authz(
                state,
                &policy,
                req,
                &req.validated,
                dispatch_kind,
                context_id,
                &coerced_vars,
            )
        }
    }
}

pub(super) fn evaluate_standard_surface_authz(
    state: &AppState,
    policy: &Arc<CompiledPolicySet>,
    req: &AuthzRequest,
    validated_for_surface: &ValidatedOperation,
    dispatch_kind: OperationDispatchKind,
    context_id: &str,
    coerced_vars: &Map<String, Value>,
) -> Result<AuthzOutcome, PipelineError> {
    evaluate_standard_surface_authz_with_commit(
        state,
        policy,
        req,
        validated_for_surface,
        dispatch_kind,
        context_id,
        coerced_vars,
        true,
    )
}

pub(super) fn evaluate_op_or_element_with_delegators(
    policy: &CompiledPolicySet,
    principal: &Principal,
    delegators: &[Principal],
    action: AuthzAction,
    resource: &ResourceAttributes,
    context: &AuthzContext,
) -> (ResourceKind, EvalDecision) {
    if !matches!(
        resource.kind,
        ResourceKind::Operation | ResourceKind::Element
    ) {
        return (
            resource.kind,
            policy.evaluate_with_delegators(principal, delegators, action, resource, context),
        );
    }
    let mut op_res = resource.clone();
    op_res.kind = ResourceKind::Operation;
    let op_eval = policy.evaluate_with_delegators(principal, delegators, action, &op_res, context);

    let mut el_res = resource.clone();
    el_res.kind = ResourceKind::Element;
    let el_eval = policy.evaluate_with_delegators(principal, delegators, action, &el_res, context);

    if op_eval.decision == DecisionKind::Deny && !op_eval.determining_policies.is_empty() {
        return (ResourceKind::Operation, op_eval);
    }
    if el_eval.decision == DecisionKind::Deny && !el_eval.determining_policies.is_empty() {
        return (ResourceKind::Element, el_eval);
    }
    if op_eval.decision == DecisionKind::Allow {
        return (ResourceKind::Operation, op_eval);
    }
    if el_eval.decision == DecisionKind::Allow {
        return (ResourceKind::Element, el_eval);
    }
    (ResourceKind::Operation, op_eval)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_standard_surface_authz_with_commit(
    state: &AppState,
    policy: &Arc<CompiledPolicySet>,
    req: &AuthzRequest,
    validated_for_surface: &ValidatedOperation,
    dispatch_kind: OperationDispatchKind,
    context_id: &str,
    coerced_vars: &Map<String, Value>,
    commit_session_risk: bool,
) -> Result<AuthzOutcome, PipelineError> {
    let (mut surface, surface_fields) =
        build_touched_surface_for_op(req, validated_for_surface, coerced_vars);
    // Surface is built fresh for this request against the request-pinned `policy`; stamp its
    // version so hot-reloaded `PolicyStore` sets do not trip the stale-plan guard (`TM-22`).
    surface.plan_policy_version = policy.policy_version_u64();
    let t2 = surface
        .fields
        .iter()
        .any(|f| f.resource.trust == TrustTier::T2);
    let sensitive = surface
        .fields
        .iter()
        .any(|f| f.classification != FieldClassification::Normal);
    let side_effect = if dispatch_kind == OperationDispatchKind::DirectMutation {
        surface
            .fields
            .iter()
            .map(|f| f.resource.side_effect)
            .find(|se| *se != SideEffectLevel::None)
            .unwrap_or(SideEffectLevel::Reversible)
    } else {
        SideEffectLevel::None
    };
    let action_risk = ActionRiskContribution {
        ingests_untrusted: t2,
        accesses_sensitive: sensitive,
        side_effect,
    };

    let (mut authz_context, _pre) = state.session_risk.authz_context_for_principal(
        &req.principal,
        context_id,
        action_risk,
        false,
    );
    let delegators = delegation_principals(&req.principal);
    if dispatch_kind == OperationDispatchKind::DirectMutation
        && let Some(approval_val) = req.approval.as_ref()
        && let Some(proof) = parse_approval_proof_json(approval_val)
        && let Some(vk) = state
            .pipeline_deps
            .as_ref()
            .and_then(|d| d.approval_gate.as_ref())
            .and_then(|g| g.verifying_key().ok())
        && direct_mutation_approval_verifies(
            req,
            validated_for_surface,
            coerced_vars,
            &vk,
            &proof,
            state.clock.now_timestamp(),
        )
    {
        authz_context.approved = true;
        let is_self_or_delegator = proof.decided_by == req.principal.id
            || req
                .principal
                .delegation
                .iter()
                .any(|d| d.id == proof.decided_by)
            || delegators.iter().any(|d| d.id == proof.decided_by);
        authz_context.approver_is_different = !is_self_or_delegator;
    }
    let surface_action = match surface.operation_kind {
        OpKind::Mutation => AuthzAction::Mutate,
        OpKind::Query | OpKind::Subscription | OpKind::Task => AuthzAction::Execute,
    };
    for tf in &mut surface.fields {
        let (chosen_kind, _) = evaluate_op_or_element_with_delegators(
            policy,
            &req.principal,
            &delegators,
            surface_action,
            &tf.resource,
            &authz_context,
        );
        tf.resource.kind = chosen_kind;
    }
    let mut report = authorize_plan_surface(
        policy,
        &req.principal,
        &delegators,
        &surface,
        &authz_context,
        QueryDenyPolicy::NullWithError,
        state.decision_logger.as_deref(),
    );

    if !report.policy_version_matches
        || !report.allowed_execution
        || report.document_error.is_some()
    {
        return Err(forbidden_transport_error());
    }

    if dispatch_kind == OperationDispatchKind::DirectMutation {
        let mut ret_denied_nonnull = false;
        for (idx, (tf, meta)) in surface.fields.iter().zip(surface_fields.iter()).enumerate() {
            if !meta.included || meta.segments.len() <= 1 {
                continue;
            }
            let mut exec_res = tf.resource.clone();
            exec_res.side_effect = SideEffectLevel::None;
            let (_, eval) = evaluate_op_or_element_with_delegators(
                policy,
                &req.principal,
                &delegators,
                AuthzAction::Execute,
                &exec_res,
                &authz_context,
            );
            if eval.decision == DecisionKind::Deny && !eval.determining_policies.is_empty() {
                if let Some(ref logger) = state.decision_logger
                    && should_log_decision(
                        eval.decision,
                        AuthzAction::Execute,
                        &req.request_id,
                        &exec_res.id,
                    )
                {
                    logger.record(DecisionLogEntry {
                        request_id: req.request_id.clone(),
                        principal_chain: eval.evaluated_actors.clone(),
                        action: AuthzAction::Execute,
                        resource_id: exec_res.id.clone(),
                        decision: eval.decision,
                        policy_version_hex: eval.policy_version_hex.clone(),
                        determining_policy_ids: eval.determining_policies.clone(),
                    });
                }
                if tf.nullable {
                    if let Some(fd) = report.field_decisions.get_mut(idx) {
                        fd.outcome = FieldDecisionOutcome::NullWithError;
                        fd.client_error =
                            Some(GapError::new(ErrorCode::Forbidden, "access denied"));
                    }
                } else {
                    ret_denied_nonnull = true;
                }
            }
        }
        if ret_denied_nonnull {
            return Err(forbidden_transport_error());
        }
    }

    let (mut committed_ctx, _) = state.session_risk.authz_context_for_principal(
        &req.principal,
        context_id,
        action_risk,
        commit_session_risk,
    );
    committed_ctx.approved = authz_context.approved;
    committed_ctx.approver_is_different = authz_context.approver_is_different;

    Ok(AuthzOutcome {
        report: Some(report),
        surface_fields,
        authz_context: committed_ctx,
        policy: Some(Arc::clone(policy)),
        dispatch_kind,
    })
}

pub(super) fn selection_directives_included(
    directives: &apollo_compiler::executable::DirectiveList,
    vars: &Map<String, Value>,
) -> bool {
    for dir in directives {
        let name = dir.name.as_str();
        if !matches!(name, "include" | "skip") {
            continue;
        }
        let cond = dir
            .arguments
            .iter()
            .find(|a| a.name.as_str() == "if")
            .and_then(|a| ast_value_to_json(&a.value, vars))
            .and_then(|v| v.as_bool());
        match (name, cond) {
            ("include", Some(false)) => return false,
            ("skip", Some(true)) => return false,
            _ => {}
        }
    }
    true
}

pub(super) fn collect_direct_mutation_fields_rec<'a>(
    validated: &'a ValidatedOperation,
    selections: &'a [Selection],
    root_mut_type: &str,
    vars: &Map<String, Value>,
    visiting_frags: &mut BTreeSet<String>,
    out: &mut Vec<&'a apollo_compiler::Node<apollo_compiler::executable::Field>>,
) {
    for sel in selections {
        match sel {
            Selection::Field(field) => {
                if selection_directives_included(&field.directives, vars) {
                    out.push(field);
                }
            }
            Selection::InlineFragment(inline) => {
                if selection_directives_included(&inline.directives, vars)
                    && inline
                        .type_condition
                        .as_ref()
                        .is_none_or(|tc| tc.as_str() == root_mut_type)
                {
                    collect_direct_mutation_fields_rec(
                        validated,
                        &inline.selection_set.selections,
                        root_mut_type,
                        vars,
                        visiting_frags,
                        out,
                    );
                }
            }
            Selection::FragmentSpread(spread) => {
                let name = spread.fragment_name.as_str();
                if selection_directives_included(&spread.directives, vars)
                    && visiting_frags.insert(name.to_owned())
                {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                        && frag.type_condition().as_str() == root_mut_type
                    {
                        collect_direct_mutation_fields_rec(
                            validated,
                            &frag.selection_set.selections,
                            root_mut_type,
                            vars,
                            visiting_frags,
                            out,
                        );
                    }
                    visiting_frags.remove(name);
                }
            }
        }
    }
}

pub(super) fn collect_direct_mutation_fields<'a>(
    snapshot: &Snapshot,
    validated: &'a ValidatedOperation,
    vars: &Map<String, Value>,
) -> Vec<&'a apollo_compiler::Node<apollo_compiler::executable::Field>> {
    let Some(op) = validated.operation() else {
        return Vec::new();
    };
    let root_mut_type = snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let mut out = Vec::new();
    collect_direct_mutation_fields_rec(
        validated,
        &op.selection_set.selections,
        root_mut_type,
        vars,
        &mut BTreeSet::new(),
        &mut out,
    );
    out
}

pub(super) fn direct_mutation_approval_verifies(
    req: &AuthzRequest,
    validated_for_surface: &ValidatedOperation,
    coerced_vars: &Map<String, Value>,
    vk: &gap_sec::crypto::Ed25519VerifyingKey,
    proof: &ApprovalProof,
    now: Timestamp,
) -> bool {
    let fields = collect_direct_mutation_fields(&req.snapshot, validated_for_surface, coerced_vars);
    let total_fields = fields
        .iter()
        .filter(|f| !f.name.as_str().starts_with("__"))
        .count();
    if total_fields == 0 {
        return false;
    }
    let mut mut_idx: usize = 0;
    let mut verified_any = false;
    for field in fields {
        let fname = field.name.as_str();
        if fname.starts_with("__") {
            continue;
        }
        let response_key = field.alias.as_ref().map_or(fname, |a| a.as_str());
        let field_idx = mut_idx;
        mut_idx += 1;
        let field_idem_key = if total_fields > 1 {
            req.idempotency_key.as_ref().map(|base| {
                gap_exec::mutate::bound_idempotency_key(
                    base,
                    &format!("{field_idx}:{response_key}"),
                )
            })
        } else {
            req.idempotency_key
                .as_ref()
                .map(|base| gap_exec::mutate::bound_idempotency_key(base, ""))
        };
        let Some(branch_uid) = req
            .snapshot
            .ownership
            .owner(&FieldCoordinate::new("Mutation", fname))
        else {
            return false;
        };
        let Some(bd) = req.snapshot.branches.get(&branch_uid) else {
            return false;
        };
        let op_desc = bd
            .operations
            .iter()
            .find(|o| o.id.name() == fname || o.id.as_str() == fname);
        let side_effect = op_desc.map_or(SideEffectLevel::Irreversible, |o| o.side_effect.level);
        let op_id = op_desc.map_or_else(
            || format!("{}.{fname}", bd.id.as_str()),
            |o| o.id.as_str().to_owned(),
        );
        let mut args_map = Map::new();
        for arg in &field.arguments {
            if let Some(jv) = ast_value_to_json(&arg.value, coerced_vars) {
                args_map.insert(arg.name.as_str().to_owned(), jv);
            }
        }
        let args_hash = gap_exec::mutate::canonical_args_hash(&op_id, &Value::Object(args_map));
        let idem_key = field_idem_key.unwrap_or_else(|| {
            gap_exec::mutate::bound_idempotency_key(
                "gap-mut",
                &format!("{}:{}", req.request_id, op_id),
            )
        });
        // Cryptographic + tenant + branch + binding + TTL verification here (`replay_cache = None`);
        // `MutationPipeline` consumes `deps.approval_replay_guard` right after the `IdempotencyStore`
        // check so valid idempotent replays still return cached results cleanly (`NGC-032`, `RUN-072`).
        if gap_exec::mutate::verify_approval_proof_v2(
            vk,
            proof,
            req.principal.tenant.as_str(),
            bd.id.as_str(),
            &op_id,
            args_hash,
            &idem_key,
            now,
            gap_exec::mutate::DEFAULT_MAX_APPROVAL_TTL_MS,
            None,
        )
        .is_ok()
        {
            verified_any = true;
        } else if matches!(
            side_effect,
            SideEffectLevel::Irreversible | SideEffectLevel::Unknown
        ) {
            return false;
        }
    }
    verified_any
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_builtin_actions_rec(
    req: &AuthzRequest,
    selections: &[Selection],
    vars: &Map<String, Value>,
    skip_pipeline_subfields: bool,
    visited_frags: &mut BTreeSet<String>,
    actions_to_check: &mut Vec<(AuthzAction, ResourceAttributes, bool)>,
) {
    for sel in selections {
        match sel {
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                collect_builtin_actions_rec(
                    req,
                    &inline.selection_set.selections,
                    vars,
                    skip_pipeline_subfields,
                    visited_frags,
                    actions_to_check,
                );
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = req.validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                    {
                        collect_builtin_actions_rec(
                            req,
                            &frag.selection_set.selections,
                            vars,
                            skip_pipeline_subfields,
                            visited_frags,
                            actions_to_check,
                        );
                    }
                    visited_frags.remove(name);
                }
            }
            Selection::Field(f) => {
                if !selection_directives_included(&f.directives, vars) {
                    continue;
                }
                let fname = f.name.as_str();
                if matches!(fname, "__search" | "__metaGraph") {
                    let res = ResourceAttributes::operation(
                        format!("gap.{fname}"),
                        req.principal.tenant.clone(),
                        "gap",
                        TrustTier::T0,
                        SideEffectLevel::None,
                    );
                    actions_to_check.push((AuthzAction::Discover, res, false));
                } else if fname == "gap" {
                    let subfields = collect_active_root_field_names(
                        &req.validated,
                        &f.selection_set.selections,
                        vars,
                    );
                    for sub in subfields {
                        if sub.starts_with("__") {
                            continue;
                        }
                        if skip_pipeline_subfields
                            && matches!(sub.as_str(), "pipeline" | "runPipeline")
                        {
                            continue;
                        }
                        let (action, se, allow_approve_scope) = match sub.as_str() {
                            "resolve" | "metaGraph" | "explain" | "task" | "tasks" | "decide" => {
                                (AuthzAction::Discover, SideEffectLevel::None, false)
                            }
                            "traverse" | "node" => {
                                (AuthzAction::Traverse, SideEffectLevel::None, false)
                            }
                            "proposals" => (AuthzAction::AdminIngest, SideEffectLevel::None, false),
                            "submitTask" => {
                                (AuthzAction::SubmitTask, SideEffectLevel::Unknown, false)
                            }
                            "cancelTask" => {
                                (AuthzAction::CancelTask, SideEffectLevel::Reversible, false)
                            }
                            "decideApproval" => (
                                AuthzAction::DecideApproval,
                                SideEffectLevel::Reversible,
                                true,
                            ),
                            "proposeSource" => (
                                AuthzAction::ProposeSource,
                                SideEffectLevel::Reversible,
                                false,
                            ),
                            "decideProposal" => (
                                AuthzAction::DecideProposal,
                                SideEffectLevel::Reversible,
                                false,
                            ),
                            _ => (AuthzAction::Discover, SideEffectLevel::None, false),
                        };
                        let res = ResourceAttributes::operation(
                            format!("gap.{sub}"),
                            req.principal.tenant.clone(),
                            "gap",
                            TrustTier::T0,
                            se,
                        );
                        actions_to_check.push((action, res, allow_approve_scope));
                    }
                }
            }
        }
    }
}

pub(super) fn authorize_builtin_operation_inner(
    state: &AppState,
    policy: &CompiledPolicySet,
    authz_context: &AuthzContext,
    req: &AuthzRequest,
    skip_pipeline_subfields: bool,
) -> Result<(), PipelineError> {
    let Some(op) = req.validated.operation() else {
        return Ok(());
    };
    let coerced_vars = coerced_vars_map(&*req.validated.coerced_variables);
    let mut actions_to_check: Vec<(AuthzAction, ResourceAttributes, bool)> = Vec::new();
    let mut visited_frags = BTreeSet::new();
    collect_builtin_actions_rec(
        req,
        &op.selection_set.selections,
        &coerced_vars,
        skip_pipeline_subfields,
        &mut visited_frags,
        &mut actions_to_check,
    );

    let delegators = delegation_principals(&req.principal);
    for (action, res, allow_approve_scope) in actions_to_check {
        let eval = policy.evaluate_with_delegators(
            &req.principal,
            &delegators,
            action,
            &res,
            authz_context,
        );
        let delegator_has_approve_authority = |d: &Principal| -> bool {
            if policy
                .evaluate_single(d, action, &res, authz_context)
                .decision
                == DecisionKind::Allow
            {
                return true;
            }
            let scope_key = format!("delegator:{}:scopes", d.id);
            if let Some(AttrValue::List(scopes)) = req.principal.attrs.get(&scope_key) {
                return scopes.iter().any(|s| s == "approve:decide");
            }
            if let Some(AttrValue::List(scopes)) = req.principal.attrs.get("delegated_scopes") {
                return scopes.iter().any(|s| s == "approve:decide");
            }
            false
        };
        let permitted = if eval.decision == DecisionKind::Allow {
            true
        } else {
            allow_approve_scope
                && eval.determining_policies.is_empty()
                && req.principal.scopes.contains("approve:decide")
                && req.principal.tenant == res.tenant
                && (req.principal.delegation.is_empty()
                    || (!delegators.is_empty()
                        && delegators.iter().all(delegator_has_approve_authority)))
        };

        if let Some(ref logger) = state.decision_logger
            && should_log_decision(eval.decision, action, &req.request_id, &res.id)
        {
            logger.record(DecisionLogEntry {
                request_id: req.request_id.clone(),
                principal_chain: eval.evaluated_actors.clone(),
                action,
                resource_id: res.id.clone(),
                decision: if permitted {
                    DecisionKind::Allow
                } else {
                    DecisionKind::Deny
                },
                policy_version_hex: policy.policy_version_hex().to_owned(),
                determining_policy_ids: eval.determining_policies,
            });
        }

        if !permitted {
            return Err(forbidden_transport_error());
        }
    }

    let _ = skip_pipeline_subfields;
    authorize_submit_task_selections_rec(
        &req.snapshot,
        policy,
        &req.principal,
        &req.request_id,
        authz_context,
        state.persisted_store.as_ref(),
        state.decision_logger.as_deref(),
        &req.validated,
        &op.selection_set.selections,
        &coerced_vars,
        &mut BTreeSet::new(),
    )?;

    Ok(())
}

/// Live per-event Cedar authorizer evaluated before forwarding each branch subscription event
/// (`GQLX-009`, `GQLX-010`, `INV-04`, `SEC-021`).
pub struct CedarSubscriptionAuthorizer {
    policy_store: Option<Arc<gap_sec::authz::PolicyStore>>,
    fallback_policy: Option<Arc<CompiledPolicySet>>,
    profile: Profile,
    principal: Principal,
    snapshot: Arc<Snapshot>,
    validated: ValidatedOperation,
    coerced_vars: Map<String, Value>,
    authz_context: AuthzContext,
    request_id: String,
}

impl CedarSubscriptionAuthorizer {
    /// Creates a per-event Cedar authorizer bound to `policy_store` / `fallback_policy`.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        policy_store: Option<Arc<gap_sec::authz::PolicyStore>>,
        fallback_policy: Option<Arc<CompiledPolicySet>>,
        profile: Profile,
        principal: Principal,
        snapshot: Arc<Snapshot>,
        validated: ValidatedOperation,
        coerced_vars: Map<String, Value>,
        authz_context: AuthzContext,
        request_id: String,
    ) -> Self {
        Self {
            policy_store,
            fallback_policy,
            profile,
            principal,
            snapshot,
            validated,
            coerced_vars,
            authz_context,
            request_id,
        }
    }
}

impl gap_exec::subscribe::SubscriptionEventAuthorizer for CedarSubscriptionAuthorizer {
    fn authorize_event(&self) -> Result<(), GapError> {
        let policy = self
            .policy_store
            .as_ref()
            .map(|ps| ps.pin())
            .or_else(|| self.fallback_policy.clone());
        let Some(policy) = policy else {
            return if self.profile == Profile::Prod {
                Err(GapError::new(
                    ErrorCode::Forbidden,
                    GENERIC_FORBIDDEN_MESSAGE,
                ))
            } else {
                Ok(())
            };
        };

        let ctx = super::surface::SurfaceBuildCtx {
            request_id: &self.request_id,
            principal: &self.principal,
            snapshot: self.snapshot.as_ref(),
        };
        let (surface, _) = super::surface::build_touched_surface_for_op_ctx(
            &ctx,
            &self.validated,
            &self.coerced_vars,
        );
        let delegators = delegation_principals(&self.principal);
        for tf in &surface.fields {
            for action in [AuthzAction::Discover, AuthzAction::Execute] {
                let (_, eval) = evaluate_op_or_element_with_delegators(
                    &policy,
                    &self.principal,
                    &delegators,
                    action,
                    &tf.resource,
                    &self.authz_context,
                );
                if eval.decision != DecisionKind::Allow {
                    return Err(GapError::new(
                        ErrorCode::Forbidden,
                        GENERIC_FORBIDDEN_MESSAGE,
                    ));
                }
            }
        }
        Ok(())
    }
}
