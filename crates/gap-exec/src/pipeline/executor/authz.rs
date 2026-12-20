//! Step-0 precheck and runtime Cedar authorization for pipeline steps.

use super::*;

impl PipelineExecutor {
    /// Step-0 pre-execution validation: policy version, batchability, saga `@compensate` check,
    /// Rule-of-Two evaluation, and exhaustive per-step/leaf/field/EmbeddingSpace Cedar authz
    /// (`FLOW-006`, `FLOW-007`, `FLOW-008`, `SEC-021`, `TM-22`).
    #[allow(clippy::too_many_lines)]
    pub(super) fn step_zero_precheck(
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
                            verify_approval_proof_v2(
                                &vk,
                                proof,
                                ctx.snapshot.tenant_id.as_str(),
                                m_node.branch.as_str(),
                                &qualified_op,
                                args_hash,
                                &leaf_idem_key,
                                self.deps.clock.now_timestamp(),
                                DEFAULT_MAX_APPROVAL_TTL_MS,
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
    pub(super) fn evaluate_step_runtime_authz_ctx(
        &self,
        ctx: &PipelineExecContext,
        step: &PipelineStepPlan,
        step_map: &BTreeMap<String, &PipelineStepPlan>,
        effective_context_id: &str,
        settled_step_ids: &BTreeSet<String>,
        step_outcomes: &BTreeMap<String, PipelineStepOutcome>,
        step_runtime_records: &BTreeMap<String, super::super::PipelineStepRuntimeRecord>,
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
    pub(super) fn authorize_step_node(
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
    pub(super) fn eval_single_cedar_decision(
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
    pub(super) fn eval_cedar_decision(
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
    pub(super) fn eval_match_resources(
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
    pub(super) fn authorize_selection_fields(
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

    pub(super) fn eval_cedar_hard_check(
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
}
