//! Pipeline traverse leaf, mutate leaf, and saga rollback execution.

use super::*;

impl PipelineExecutor {
    pub(super) fn execute_traverse_leaf(
        &self,
        ctx: &PipelineExecContext,
        step: &PipelineStepPlan,
        t_node: &TraverseNode,
        step_vars: &serde_json::Map<String, serde_json::Value>,
        budget: &ResponseSizeBudget,
    ) -> StepRunOutcome {
        let traverse_touched = vec![super::super::receipt::build_traverse_binding(step)];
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
        let cursor_key = self
            .deps
            .cursor_key
            .clone()
            .unwrap_or_else(|| CursorKey::from_array(gap_core::csprng_bytes_32()));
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
                let data_val = serde_json::Value::Object(obj);
                let size_bytes = crate::exec::assembly::json_value_compact_len(&data_val);
                if !budget.try_reserve_global(size_bytes) {
                    return StepRunOutcome::Failed {
                        errors: vec![crate::exec::assembly::too_large_error(
                            budget.cap(),
                            &[PathSegment::Field(t_node.response_key.clone())],
                        )],
                        actual_cost: 1,
                        touched_ops: traverse_touched.clone(),
                        executed_ops: traverse_touched,
                        completed_mutations: Vec::new(),
                        used_approval_proof: None,
                        active_step_vars: vec![step_vars.clone()],
                    };
                }
                StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: Some(data_val),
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
    pub(super) async fn execute_mutate_leaf(
        &self,
        ctx: &PipelineExecContext,
        step: &PipelineStepPlan,
        m_node: &MutateNode,
        step_vars: &serde_json::Map<String, serde_json::Value>,
        authz_ctx: &AuthzContext,
        poly_rules: &PolymorphicDenyRules,
        idem_key: &str,
        cancel: &CancellationToken,
        budget: &ResponseSizeBudget,
        approval_claim: &Arc<AtomicBool>,
    ) -> StepRunOutcome {
        let mutate_touched = vec![super::super::receipt::build_binding_for_op(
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
            match gate.mint_bound_step_proof_for_tenant(
                grant,
                ctx.snapshot.tenant_id.as_str(),
                m_node.branch.as_str(),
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

        let branch_sensitive_values: Vec<String> = self
            .deps
            .registry
            .get(&m_node.branch_uid)
            .map_or_else(Vec::new, |b| {
                b.sensitive_values()
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            });
        let mut_pipeline = MutationPipeline::new(MutationPipelineConfig {
            clock: Arc::clone(&self.deps.clock),
            policy,
            idempotency,
            audit,
            approval_gate: self.deps.approval_gate.clone(),
            approval_verifying_key: approval_vk,
            approval_replay_guard: Arc::clone(&self.deps.approval_replay_guard),
        })
        .with_secret_redactor(Arc::clone(&self.deps.secret_redactor))
        .with_sensitive_values(branch_sensitive_values);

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
                let data_val = serde_json::Value::Object(obj);
                let size_bytes = crate::exec::assembly::json_value_compact_len(&data_val);
                if !budget.try_reserve_global(size_bytes) {
                    return StepRunOutcome::Failed {
                        errors: vec![crate::exec::assembly::too_large_error(
                            budget.cap(),
                            &[PathSegment::Field(m_node.response_key.clone())],
                        )],
                        actual_cost: 1,
                        touched_ops: mutate_touched.clone(),
                        executed_ops: mutate_touched,
                        completed_mutations: comp_records,
                        used_approval_proof: verified_proof,
                        active_step_vars: vec![step_vars.clone()],
                    };
                }
                StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: Some(data_val),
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
                let data_val = serde_json::Value::Object(obj);
                let size_bytes = crate::exec::assembly::json_value_compact_len(&data_val);
                if !budget.try_reserve_global(size_bytes) {
                    return StepRunOutcome::Failed {
                        errors: vec![crate::exec::assembly::too_large_error(
                            budget.cap(),
                            &[PathSegment::Field(m_node.response_key.clone())],
                        )],
                        actual_cost: 1,
                        touched_ops: mutate_touched.clone(),
                        executed_ops: mutate_touched,
                        completed_mutations: Vec::new(),
                        used_approval_proof: None,
                        active_step_vars: vec![step_vars.clone()],
                    };
                }
                StepRunOutcome::Executed(Box::new(StepRunSuccess {
                    data: Some(data_val),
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
    pub(super) async fn run_saga_rollback(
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

        let base_mut_policy = policy;
        let base_mut_idemp = idempotency;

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
            let comp_sensitive_owned: Vec<String> = self
                .deps
                .registry
                .get(&rec.comp_branch_uid)
                .map_or_else(Vec::new, |b| {
                    b.sensitive_values()
                        .into_iter()
                        .map(str::to_owned)
                        .collect()
                });
            let comp_pipeline = MutationPipeline::new(MutationPipelineConfig {
                clock: Arc::clone(&self.deps.clock),
                policy: Arc::clone(&base_mut_policy),
                idempotency: Arc::clone(&base_mut_idemp),
                audit: Arc::clone(&audit),
                approval_gate: self.deps.approval_gate.clone(),
                approval_verifying_key: approval_vk.clone(),
                approval_replay_guard: Arc::clone(&self.deps.approval_replay_guard),
            })
            .with_secret_redactor(Arc::clone(&self.deps.secret_redactor))
            .with_sensitive_values(comp_sensitive_owned.clone());
            let target = RegistryMutationTarget {
                registry: &self.deps.registry,
                branch_uid: rec.comp_branch_uid,
                invoked: Arc::new(AtomicBool::new(false)),
            };

            let comp_sensitive_refs: Vec<&str> =
                comp_sensitive_owned.iter().map(String::as_str).collect();
            let comp_failure_msg = match comp_pipeline.execute(comp_req, &target).await {
                Ok(
                    MutationExecutionResult::Applied { .. }
                    | MutationExecutionResult::DryRun { .. },
                ) => None,
                Ok(
                    MutationExecutionResult::ApprovalRequired { .. }
                    | MutationExecutionResult::ApprovalDeferred,
                ) => Some("compensation requires human approval".to_owned()),
                Err(err) => Some(sanitize_connector_message_with_redactor(
                    err.message(),
                    &comp_sensitive_refs,
                    Some(self.deps.secret_redactor.as_ref()),
                )),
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
