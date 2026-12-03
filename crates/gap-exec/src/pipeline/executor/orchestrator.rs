//! Pipeline wave orchestration, accounting, and abort handling.

use super::*;

impl PipelineExecutor {
    #[allow(clippy::too_many_lines)]
    pub(super) async fn execute_with_collector(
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
                                    super::super::receipt::collect_step_receipt_bindings_with_vars(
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
                                            super::super::receipt::collect_step_receipt_bindings_with_vars(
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
                                    super::super::receipt::collect_step_receipt_bindings(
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
    pub(super) fn compute_executed_step_accounting(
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

    pub(super) fn aborted_result_with_ops(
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
}
