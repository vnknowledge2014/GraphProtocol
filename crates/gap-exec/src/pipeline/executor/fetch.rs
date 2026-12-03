//! Pipeline step dispatch, single fetch, and batched foreach fetch execution.

use super::*;

impl PipelineExecutor {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_step(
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
    pub(super) fn execute_step_inner_node<'a>(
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
    pub(super) async fn execute_single_fetch(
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
        let fetch_touched = vec![super::super::receipt::build_binding_for_op(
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
                    map_ngc_error_with_redactor(
                        &ngc_err,
                        Some(vec![PathSegment::Field(step.step_id.clone())]),
                        &sensitive_secrets,
                        Some(self.deps.secret_redactor.as_ref()),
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

        let leaf_touched = vec![super::super::receipt::build_binding_for_op(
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
                secret_redactor: Some(self.deps.secret_redactor.as_ref()),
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
    pub(super) async fn execute_batched_step(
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

        let single_batch_touched = vec![super::super::receipt::build_binding_for_op(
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
                        map_ngc_error_with_redactor(
                            &ngc_err,
                            Some(vec![PathSegment::Field(step.step_id.clone())]),
                            &sensitive_secrets,
                            Some(self.deps.secret_redactor.as_ref()),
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
                            map_ngc_error_with_redactor(
                                &ngc_err,
                                Some(vec![
                                    PathSegment::Field(step.step_id.clone()),
                                    PathSegment::Index(global_idx),
                                ]),
                                &sensitive_secrets,
                                Some(self.deps.secret_redactor.as_ref()),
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
                        map_ngc_error_with_redactor(
                            &ngc_err,
                            Some(vec![PathSegment::Field(step.step_id.clone())]),
                            &sensitive_secrets,
                            Some(self.deps.secret_redactor.as_ref()),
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
                            map_ngc_error_with_redactor(
                                &ngc_err,
                                Some(vec![
                                    PathSegment::Field(step.step_id.clone()),
                                    PathSegment::Index(global_idx),
                                ]),
                                &sensitive_secrets,
                                Some(self.deps.secret_redactor.as_ref()),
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
                            map_ngc_error_with_redactor(
                                &info,
                                Some(vec![
                                    PathSegment::Field(step.step_id.clone()),
                                    PathSegment::Index(global_idx),
                                ]),
                                &sensitive_secrets,
                                Some(self.deps.secret_redactor.as_ref()),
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
                        secret_redactor: Some(self.deps.secret_redactor.as_ref()),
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
}
