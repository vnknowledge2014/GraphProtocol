//! Built-in traverse, task cancellation, approval decisions, and `TaskBackend` implementation.

use super::*;

impl ServerBuiltinDispatcher {
    pub(super) fn execute_traverse(
        &self,
        ctx: &RequestContext,
        args: &Map<String, Value>,
    ) -> GapResult<Value> {
        let input_args = args.get("input").and_then(Value::as_object).unwrap_or(args);
        let from_id = input_args
            .get("from")
            .and_then(|f| f.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `from.id`"))?;
        let max_depth = input_args
            .get("maxDepth")
            .and_then(Value::as_u64)
            .and_then(|n| u8::try_from(n).ok())
            .unwrap_or(2)
            .clamp(1, 16);
        let first = input_args
            .get("first")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(100);
        let direction = match input_args.get("direction").and_then(Value::as_str) {
            Some("INBOUND") => Direction::Inbound,
            Some("BOTH") => Direction::Both,
            _ => Direction::Outbound,
        };
        let strategy = match input_args.get("strategy").and_then(Value::as_str) {
            Some("SHORTEST_PATH" | "SHORTEST") => TraverseStrategy::Shortest,
            Some("DFS") => TraverseStrategy::Dfs,
            Some("WEIGHTED") => TraverseStrategy::Weighted,
            _ => TraverseStrategy::Bfs,
        };
        let edge_types = input_args
            .get("through")
            .and_then(|t| t.get("types"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(gap_store::types::EdgeType::new)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()
            .map_err(|e| GapError::new(ErrorCode::ValidationError, e.to_string()))?
            .filter(|v| !v.is_empty());
        let scopes = input_args
            .get("scopes")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(gap_store::types::Scope::parse_db)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()
            .map_err(|e| GapError::new(ErrorCode::ValidationError, e.to_string()))?
            .filter(|v| !v.is_empty());
        let as_of = input_args
            .get("asOf")
            .and_then(Value::as_str)
            .map(|raw| {
                raw.parse::<gap_core::clock::Timestamp>()
                    .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid `asOf`"))
            })
            .transpose()?;
        let query = TraverseQuery {
            from: gap_store::types::NodeId::new(from_id)
                .map_err(|e| GapError::new(ErrorCode::ValidationError, e.to_string()))?,
            edge_types,
            direction,
            max_depth: u32::from(max_depth),
            strategy,
            as_of,
            scopes,
            first: u32::try_from(first).unwrap_or(100).clamp(1, 1_000),
            visited_cap: None,
            after: None,
        };
        let caller = Caller::new(&ctx.principal.id);
        let res = self
            .context_store
            .traverse(&ctx.tenant_scope(), &caller, &query)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;

        let map_provenance = |p: &gap_store::types::Provenance| -> Value {
            json!({
                "source": p.source,
                "descHash": p.desc_hash,
                "confidence": p.confidence,
                "extractedAt": p.extracted_at.map(|t| t.to_string()),
                "agent": p.agent,
                "embeddingOwner": Value::Null,
            })
        };
        let nodes_json: Vec<Value> = res
            .nodes
            .iter()
            .map(|n| {
                json!({
                    "id": n.id.as_str(),
                    "type": n.node_type.as_str(),
                    "label": n.label,
                    "props": Value::Object(n.props.clone()),
                    "provenance": map_provenance(&n.provenance),
                    "validFrom": n.valid_from.to_string(),
                    "validTo": n.valid_to.map(|t| t.to_string()),
                    "scope": n.scope.as_str(),
                })
            })
            .collect();
        let edges_json: Vec<Value> = res
            .edges
            .iter()
            .map(|e| {
                json!({
                    "id": e.id.as_str(),
                    "type": e.edge_type.as_str(),
                    "from": e.from.as_str(),
                    "to": e.to.as_str(),
                    "props": Value::Object(e.props.clone()),
                    "confidence": e.confidence,
                    "resolution": e.resolution.as_str(),
                    "provenance": map_provenance(&e.provenance),
                })
            })
            .collect();
        let end_cursor = res
            .resume
            .as_ref()
            .and_then(|r| serde_json::to_string(r).ok())
            .map(|s| gap_sec::crypto::base64url_encode(s.as_bytes()));
        let tokens_estimate = res
            .nodes
            .len()
            .saturating_mul(24)
            .saturating_add(res.edges.len().saturating_mul(16))
            .max(1);
        Ok(json!({
            "nodes": nodes_json,
            "edges": edges_json,
            "pageInfo": {
                "hasNextPage": res.resume.is_some(),
                "endCursor": end_cursor,
            },
            "truncated": res.truncated,
            "stats": {
                "visited": res.stats.visited,
                "returned": res.stats.returned,
                "depthReached": res.stats.depth_reached,
                "tokensEstimate": tokens_estimate,
            }
        }))
    }

    pub(super) async fn cancel_task_with_saga_rollback(
        &self,
        ctx: &RequestContext,
        tid: TaskId,
        reason: Option<&str>,
    ) -> GapResult<gap_exec::tasks::TaskView> {
        let tid_str = tid.to_string();
        self.invalidate_task_receipt_cache(&ctx.tenant_scope(), tid);
        if let Some(suspended) = self.take_suspended_pipeline(&ctx.principal.tenant, &tid_str) {
            let comp_errs = if suspended.pctx.pipeline.saga
                && !suspended.pctx.prior_completed_mutations.is_empty()
            {
                PipelineExecutor::new(self.pipeline_deps.clone())
                    .rollback_suspended_saga(&suspended.pctx)
                    .await
            } else {
                Vec::new()
            };
            let tenant_scope = ctx.tenant_scope();
            self.record_pipeline_step_runtime_records(
                &tenant_scope,
                tid,
                &suspended.pctx.prior_step_runtime_records,
            );
            let spec_steps: Vec<TaskStepSpec> = suspended
                .pctx
                .pipeline
                .waves
                .iter()
                .flat_map(|w| w.steps.iter())
                .map(|s| {
                    TaskStepSpec::operation(s.step_id.clone(), s.operation_id.as_str(), Value::Null)
                })
                .collect();
            let step_snaps: Vec<TaskStepSnapshot> = spec_steps
                .iter()
                .map(|s| {
                    if let Some(prior) = suspended.pctx.prior_completed_steps.get(&s.id) {
                        let skipped_empty = prior.status == gap_ql::PipelineStepStatus::Skipped
                            || (prior.status == gap_ql::PipelineStepStatus::Completed
                                && suspended
                                    .pctx
                                    .prior_step_runtime_records
                                    .get(&s.id)
                                    .is_some_and(|r| r.bindings.is_empty()));
                        TaskStepSnapshot {
                            id: s.id.clone(),
                            state: match prior.status {
                                gap_ql::PipelineStepStatus::Completed => TaskStatus::Completed,
                                gap_ql::PipelineStepStatus::Failed => TaskStatus::Failed,
                                gap_ql::PipelineStepStatus::Skipped
                                | gap_ql::PipelineStepStatus::Canceled
                                | gap_ql::PipelineStepStatus::InputRequired => TaskStatus::Canceled,
                            },
                            result: prior.data.clone(),
                            error: prior.errors.first().map(|e| TaskErrorView {
                                code: e.extensions.code.to_string(),
                                message: e.message.clone(),
                                retryable: e.extensions.retry.is_some_and(|r| r.retryable),
                                reason: None,
                            }),
                            remote_task_id: None,
                            skipped_on_missing: skipped_empty,
                            runtime_record: suspended
                                .pctx
                                .prior_step_runtime_records
                                .get(&s.id)
                                .map(pipeline_rt_to_task_step_record),
                        }
                    } else {
                        TaskStepSnapshot {
                            id: s.id.clone(),
                            state: TaskStatus::Canceled,
                            result: None,
                            error: None,
                            remote_task_id: None,
                            skipped_on_missing: false,
                            runtime_record: None,
                        }
                    }
                })
                .collect();
            let (target_status, task_err) = if let Some(first) = comp_errs.first() {
                if let Some(ref audit) = self.pipeline_deps.audit {
                    let _ = audit.append_chain(
                        &gap_store::audit::AuditChain::Tenant(tenant_scope.clone()),
                        &gap_store::audit::AuditEntry {
                            ts: self.clock.now_timestamp(),
                            actor_chain: vec![ctx.principal.id.clone()],
                            action: "gap.cancelTask".to_owned(),
                            resource: tid_str.clone(),
                            decision: "COMPENSATION_FAILED".to_owned(),
                            details_json: json!({
                                "task_id": tid_str,
                                "needs_manual_intervention": true,
                                "reason": first.message,
                            })
                            .to_string(),
                        },
                    );
                }
                (
                    TaskStatus::Failed,
                    TaskErrorView {
                        code: first.extensions.code.to_string(),
                        message: first.message.clone(),
                        retryable: false,
                        reason: Some("needs_manual_intervention".to_owned()),
                    },
                )
            } else {
                let reason_text = reason.unwrap_or("canceled");
                (
                    TaskStatus::Canceled,
                    TaskErrorView {
                        code: ErrorCode::Cancelled.as_str().to_owned(),
                        message: format!("task canceled: {reason_text}"),
                        retryable: false,
                        reason: Some("canceled".to_owned()),
                    },
                )
            };
            let _ = self.persist_resumed_task_state(
                &tenant_scope,
                tid,
                target_status,
                &suspended.pctx.principal.id,
                Some(suspended.pctx.principal.clone()),
                suspended.pctx.pipeline.context_id.clone(),
                suspended.pctx.pipeline.saga,
                spec_steps,
                step_snaps,
                Vec::new(),
                None,
                Some(task_err),
            );
            if let Some(view) = self.task_engine.gap_task(ctx, tid)? {
                return Ok(view);
            }
        }
        let view = self.task_engine.gap_cancel_task(ctx, tid, reason).await?;
        if view.state == TaskStatus::Failed
            && let Some(ref err) = view.error
            && err.reason.as_deref() == Some("needs_manual_intervention")
            && let Some(ref audit) = self.pipeline_deps.audit
        {
            let _ = audit.append_chain(
                &gap_store::audit::AuditChain::Tenant(ctx.tenant_scope()),
                &gap_store::audit::AuditEntry {
                    ts: self.clock.now_timestamp(),
                    actor_chain: vec![ctx.principal.id.clone()],
                    action: "gap.cancelTask".to_owned(),
                    resource: tid_str.clone(),
                    decision: "COMPENSATION_FAILED".to_owned(),
                    details_json: json!({
                        "task_id": tid_str,
                        "needs_manual_intervention": true,
                        "reason": err.message,
                    })
                    .to_string(),
                },
            );
        }
        Ok(view)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn decide_approval_with_idempotency(
        &self,
        ctx: &RequestContext,
        principal: &Principal,
        raw_id: &str,
        approval_id: Option<&str>,
        approved: bool,
        reason: Option<&str>,
        request_receipt: bool,
        receipt_override: &mut Option<Value>,
        provenance: &mut Vec<ResponseProvenance>,
        extra_errors: &mut Vec<GraphqlError>,
        extra_partial: &mut bool,
    ) -> GapResult<Value> {
        let tenant_scope = ctx.tenant_scope();
        let idem_reservation = if let (Some(idem_store), Some(idem_key)) = (
            self.pipeline_deps.idempotency.as_ref(),
            ctx.idempotency_key.as_ref(),
        ) {
            let storage_key = format!("decideApproval:{}", idem_key.as_str());
            let canonical = json!({
                "principal": principal.id,
                "taskId": raw_id,
                "approvalId": approval_id,
                "approved": approved,
                "reason": reason,
            });
            let req_hash = blake3_hash(canonical.to_string().as_bytes());
            let now = self.clock.now_timestamp();
            let expires_at = gap_core::clock::Timestamp::from_unix_millis(
                now.unix_millis().saturating_add(DEFAULT_IDEMPOTENCY_TTL_MS),
            )
            .unwrap_or(now);
            match idem_store
                .check_or_reserve(&tenant_scope, &storage_key, req_hash, expires_at)
                .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?
            {
                IdempotencyOutcome::Reserved => Some((storage_key, req_hash)),
                IdempotencyOutcome::Conflict => {
                    return Err(GapError::new(
                        ErrorCode::IdempotencyConflict,
                        "idempotency key already used with a different decideApproval payload",
                    ));
                }
                IdempotencyOutcome::Replay { result_ref } => {
                    return replay_decide_approval_result(
                        result_ref.as_deref(),
                        receipt_override,
                        provenance,
                        extra_errors,
                        extra_partial,
                    );
                }
                IdempotencyOutcome::InProgress => {
                    for _ in 0..200 {
                        if Instant::now() >= Instant::from_std(ctx.deadline) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        match idem_store
                            .get(&tenant_scope, &storage_key)
                            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?
                        {
                            Some(rec) if rec.request_hash != req_hash => {
                                return Err(GapError::new(
                                    ErrorCode::IdempotencyConflict,
                                    "idempotency key already used with a different decideApproval payload",
                                ));
                            }
                            Some(rec) if rec.status == IdempotencyStatus::Completed => {
                                return replay_decide_approval_result(
                                    rec.result_ref.as_deref(),
                                    receipt_override,
                                    provenance,
                                    extra_errors,
                                    extra_partial,
                                );
                            }
                            None => break,
                            _ => {}
                        }
                    }
                    return Err(GapError::new(
                        ErrorCode::IdempotencyConflict,
                        "concurrent decideApproval with same idempotencyKey still in progress",
                    ));
                }
            }
        } else {
            None
        };

        let mut call_errors: Vec<GraphqlError> = Vec::new();
        let mut call_partial = false;
        let res = self
            .decide_approval_inner(
                ctx,
                &tenant_scope,
                principal,
                raw_id,
                approval_id,
                approved,
                reason,
                request_receipt,
                receipt_override,
                provenance,
                &mut call_errors,
                &mut call_partial,
            )
            .await;

        if let (Some(idem_store), Some((storage_key, req_hash))) =
            (self.pipeline_deps.idempotency.as_ref(), idem_reservation)
        {
            match &res {
                Ok(val) => {
                    if let Ok(envelope) = serde_json::to_string(&json!({
                        "data": val,
                        "receipt": *receipt_override,
                        "provenance": *provenance,
                        "errors": call_errors,
                        "partial": call_partial,
                    })) {
                        let _ = idem_store.complete(
                            &tenant_scope,
                            &storage_key,
                            req_hash,
                            Some(&envelope),
                        );
                    }
                }
                Err(_) => {
                    let _ = idem_store.release_in_progress(&tenant_scope, &storage_key, req_hash);
                }
            }
        }
        *extra_partial |= call_partial;
        extra_errors.extend(call_errors);
        res
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) async fn decide_approval_inner(
        &self,
        ctx: &RequestContext,
        tenant_scope: &TenantScope,
        principal: &Principal,
        raw_id: &str,
        approval_id: Option<&str>,
        approved: bool,
        reason: Option<&str>,
        request_receipt: bool,
        receipt_override: &mut Option<Value>,
        provenance: &mut Vec<ResponseProvenance>,
        extra_errors: &mut Vec<GraphqlError>,
        extra_partial: &mut bool,
    ) -> GapResult<Value> {
        let tid: TaskId = raw_id
            .parse()
            .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid `taskId`"))?;
        if let Some(expected_aid) = approval_id
            && let Ok(Some(rec)) = self.task_store.get_task(tenant_scope, tid)
            && rec.status == TaskStatus::InputRequired
        {
            let actual_aid = serde_json::from_str::<PendingApproval>(&rec.payload_json)
                .ok()
                .map(|p| p.approval_id.to_string())
                .or_else(|| {
                    serde_json::from_str::<TaskStatePayload>(&rec.payload_json)
                        .ok()
                        .and_then(|t| t.pending_approval.map(|pa| pa.id))
                });
            if let Some(actual) = actual_aid
                && actual != expected_aid
            {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "approvalId does not match pending approval",
                ));
            }
        }
        let gate = self
            .approval_gate
            .as_ref()
            .ok_or_else(|| GapError::new(ErrorCode::Internal, "approval gate is not configured"))?;

        let approver_delegation: Vec<&str> =
            principal.delegation.iter().map(|d| d.id.as_str()).collect();
        if !approved {
            return match gate.prepare_rejection_with_actors(
                tenant_scope,
                tid,
                &principal.id,
                &approver_delegation,
                reason,
            )? {
                gap_exec::mutate::ApprovalRejectionPrep::Expired { task } => {
                    self.finalize_rejected_or_expired_approval(
                        ctx,
                        gate,
                        tenant_scope,
                        principal,
                        tid,
                        raw_id,
                        task,
                        "approval_expired".to_owned(),
                        true,
                        request_receipt,
                        receipt_override,
                        provenance,
                    )
                    .await
                }
                gap_exec::mutate::ApprovalRejectionPrep::Ready { task, reason } => {
                    self.finalize_rejected_or_expired_approval(
                        ctx,
                        gate,
                        tenant_scope,
                        principal,
                        tid,
                        raw_id,
                        task,
                        reason,
                        false,
                        request_receipt,
                        receipt_override,
                        provenance,
                    )
                    .await
                }
            };
        }

        if let Some(expired_task) = gate.prepare_if_expired(tenant_scope, tid)? {
            return self
                .finalize_rejected_or_expired_approval(
                    ctx,
                    gate,
                    tenant_scope,
                    principal,
                    tid,
                    raw_id,
                    expired_task,
                    "approval_expired".to_owned(),
                    true,
                    request_receipt,
                    receipt_override,
                    provenance,
                )
                .await;
        }

        let outcome = gate.decide_approval_with_actors(
            tenant_scope,
            tid,
            &principal.id,
            &approver_delegation,
            true,
            reason,
        )?;

        match outcome {
            ApprovalDecisionOutcome::Approved { task, proof } => {
                let decided_at_str = proof
                    .decided_at
                    .as_ref()
                    .and_then(|ts| {
                        let nanos = i128::from(ts.seconds) * 1_000_000_000 + i128::from(ts.nanos);
                        gap_core::clock::Timestamp::from_unix_nanos(nanos).ok()
                    })
                    .unwrap_or_else(|| self.clock.now_timestamp())
                    .to_string();
                let mut created_at_str =
                    serde_json::from_str::<PendingApproval>(&task.payload_json)
                        .ok()
                        .map(|p| p.created_at)
                        .or_else(|| {
                            serde_json::from_str::<TaskStatePayload>(&task.payload_json)
                                .ok()
                                .map(|p| p.created_at)
                        })
                        .unwrap_or(task.updated_at)
                        .to_string();
                let mut updated_at_str = task.updated_at.to_string();
                let mut last_seq = self
                    .task_store
                    .events_from(tenant_scope, task.task_id, 0)
                    .ok()
                    .and_then(|ev| ev.last().map(|e| e.seq))
                    .unwrap_or(0);
                let mut out = json!({
                    "id": task.task_id.to_string(),
                    "taskId": task.task_id.to_string(),
                    "state": task.status.as_wire_str(),
                    "strategy": "DAG",
                    "steps": [],
                    "artifacts": [],
                    "pendingApproval": Value::Null,
                    "createdAt": created_at_str,
                    "updatedAt": updated_at_str,
                    "lastSeq": last_seq,
                    "error": Value::Null,
                    "approved": true,
                    "approvalProof": {
                        "approvalId": proof.approval_id,
                        "decidedBy": proof.decided_by,
                        "decidedAt": decided_at_str,
                        "signature": proof.signature,
                    }
                });

                if let Some(mut suspended) = self.take_suspended_pipeline(&principal.tenant, raw_id)
                {
                    suspended.pctx.cancel = CancellationToken::new();
                    suspended.pctx.deadline = Instant::now() + self.request_deadline;
                    let bound_grants = gate.bound_step_grants_for_approval(&task, &proof)?;
                    let pending_parsed =
                        serde_json::from_str::<PendingApproval>(&task.payload_json).ok();
                    let suspended_is_bound = pending_parsed.as_ref().is_some_and(|p| {
                        !p.bound_steps.is_empty()
                            && p.bound_steps.iter().any(|bs| {
                                bs.step_id == suspended.step_id
                                    && bs.operation == p.operation
                                    && bs.idempotency_key == p.idempotency_key
                                    && p.args_hash_hex
                                        == hex_encode(&canonical_args_hash(
                                            &bs.operation,
                                            &json!({ "template": bs.redacted_template }),
                                        ))
                            })
                    });
                    if !suspended_is_bound {
                        let insert_key = suspended
                            .proof_key
                            .clone()
                            .unwrap_or_else(|| suspended.step_id.clone());
                        suspended
                            .pctx
                            .approval_proofs
                            .insert(insert_key, proof.clone());
                    }
                    for grant in bound_grants {
                        suspended.pctx.bound_step_grants.insert(
                            (
                                grant.step_id.clone(),
                                grant.operation.clone(),
                                grant.idempotency_key.clone(),
                            ),
                            grant,
                        );
                    }
                    suspended.pctx.request_receipt = (request_receipt
                        || suspended.pctx.request_receipt)
                        && self.receipt_config.receipts_enabled;

                    let mut pipe_res = PipelineExecutor::new(self.pipeline_deps.clone())
                        .execute(&suspended.pctx)
                        .await;
                    self.record_pipeline_step_runtime_records(
                        tenant_scope,
                        task.task_id,
                        &pipe_res.step_runtime_records,
                    );
                    if let Some(engine) = self.engine_slot.get() {
                        let resp_cache = &engine.state().response_cache;
                        for rec in pipe_res.step_runtime_records.values() {
                            for binding in &rec.bindings {
                                if let Ok(bid) = BranchId::new(&binding.branch_id) {
                                    resp_cache.invalidate_branch(&principal.tenant, &bid);
                                }
                            }
                        }
                    }
                    if let Err(err) =
                        gap_transport::m8_runtime::finalize_pipeline_receipt_with_redactor(
                            &mut pipe_res.receipt,
                            &self.receipt_config,
                            self.audit_sequencer.as_deref(),
                            &principal.tenant,
                            self.clock.now_timestamp(),
                            Some((&proof, &decided_at_str)),
                            Some(self.pipeline_deps.secret_redactor.as_ref()),
                        )
                    {
                        pipe_res.receipt = None;
                        pipe_res.errors.push(GraphqlError::from(err));
                    }
                    pipe_res.partial = pipeline_result_partial(&pipe_res, false, false);
                    *extra_partial |= pipe_res.partial;
                    extra_errors.extend(pipe_res.errors.iter().cloned());

                    let step_snaps: Vec<TaskStepSnapshot> = pipe_res
                        .steps
                        .iter()
                        .map(|s| {
                            let skipped_empty = s.status == gap_ql::PipelineStepStatus::Skipped
                                || (s.status == gap_ql::PipelineStepStatus::Completed
                                    && pipe_res
                                        .step_runtime_records
                                        .get(&s.id)
                                        .is_some_and(|r| r.bindings.is_empty()));
                            TaskStepSnapshot {
                                id: s.id.clone(),
                                state: match s.status {
                                    gap_ql::PipelineStepStatus::Completed => TaskStatus::Completed,
                                    gap_ql::PipelineStepStatus::Skipped
                                    | gap_ql::PipelineStepStatus::Canceled => TaskStatus::Canceled,
                                    gap_ql::PipelineStepStatus::Failed => TaskStatus::Failed,
                                    gap_ql::PipelineStepStatus::InputRequired => {
                                        TaskStatus::InputRequired
                                    }
                                },
                                result: s.data.clone(),
                                error: s.errors.first().map(|e| TaskErrorView {
                                    code: e.extensions.code.to_string(),
                                    message: e.message.clone(),
                                    retryable: e.extensions.retry.is_some_and(|r| r.retryable),
                                    reason: None,
                                }),
                                remote_task_id: None,
                                skipped_on_missing: skipped_empty,
                                runtime_record: pipe_res
                                    .step_runtime_records
                                    .get(&s.id)
                                    .map(pipeline_rt_to_task_step_record),
                            }
                        })
                        .collect();
                    let step_views_json: Vec<Value> = step_snaps
                        .iter()
                        .map(|s| {
                            json!({
                                "id": s.id,
                                "state": s.state.as_wire_str(),
                                "result": s.result,
                                "error": s.error.as_ref().map(|e| json!({
                                    "code": e.code,
                                    "message": e.message,
                                    "retryable": e.retryable,
                                })),
                            })
                        })
                        .collect();
                    let next_task_status = match pipe_res.state {
                        TaskStatus::Completed
                        | TaskStatus::Failed
                        | TaskStatus::Canceled
                        | TaskStatus::InputRequired => pipe_res.state,
                        _ => TaskStatus::Completed,
                    };
                    let task_err = pipe_res.errors.first().map(|e| TaskErrorView {
                        code: e.extensions.code.to_string(),
                        message: e.message.clone(),
                        retryable: e.extensions.retry.is_some_and(|r| r.retryable),
                        reason: None,
                    });
                    let task_err_json = task_err.as_ref().map(|e| {
                        json!({
                            "code": e.code,
                            "message": e.message,
                            "retryable": e.retryable,
                        })
                    });
                    let spec_steps: Vec<TaskStepSpec> = suspended
                        .pctx
                        .pipeline
                        .waves
                        .iter()
                        .flat_map(|w| w.steps.iter())
                        .map(|s| {
                            TaskStepSpec::operation(
                                s.step_id.clone(),
                                s.operation_id.as_str(),
                                Value::Null,
                            )
                        })
                        .collect();
                    let principal_id = suspended.pctx.principal.id.clone();
                    let suspended_principal = suspended.pctx.principal.clone();
                    let suspended_context_id = suspended.pctx.pipeline.context_id.clone();
                    let suspended_saga = suspended.pctx.pipeline.saga;

                    let next_suspended_info = if pipe_res.state == TaskStatus::InputRequired {
                        if let (Some(next_tid), Some(pending)) =
                            (&pipe_res.task_id, &pipe_res.pending_approval)
                        {
                            for s in &pipe_res.steps {
                                if pipe_res.settled_step_ids.contains(&s.id)
                                    && matches!(
                                        s.status,
                                        gap_ql::PipelineStepStatus::Completed
                                            | gap_ql::PipelineStepStatus::Failed
                                            | gap_ql::PipelineStepStatus::Skipped
                                    )
                                {
                                    suspended
                                        .pctx
                                        .prior_completed_steps
                                        .insert(s.id.clone(), s.clone());
                                }
                            }
                            suspended
                                .pctx
                                .prior_completed_leaves
                                .extend(pipe_res.completed_leaf_outcomes.clone());
                            suspended.pctx.prior_completed_mutations =
                                pipe_res.completed_mutations.clone();
                            suspended.pctx.prior_step_runtime_records =
                                std::mem::take(&mut pipe_res.step_runtime_records);
                            let next_step_id =
                                pipe_res.suspended_step_id.clone().unwrap_or_else(|| {
                                    pipe_res
                                        .steps
                                        .iter()
                                        .find(|s| {
                                            s.status == gap_ql::PipelineStepStatus::InputRequired
                                        })
                                        .map_or_else(|| "step".to_owned(), |s| s.id.clone())
                                });
                            self.register_suspended_pipeline_with_proof_key(
                                &principal.tenant,
                                next_tid,
                                &next_step_id,
                                pipe_res.suspended_proof_key.as_deref(),
                                &pending.id,
                                suspended.pctx,
                            );
                            Some((
                                next_tid.clone(),
                                json!({
                                    "id": pending.id,
                                    "action": pending.action,
                                    "summary": pending.summary,
                                    "sideEffect": pending.side_effect,
                                    "expiresAt": pending.expires_at.to_string(),
                                }),
                            ))
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    let persist_status = if pipe_res.state == TaskStatus::InputRequired
                        && pipe_res.task_id.as_deref() != Some(task.task_id.to_string().as_str())
                    {
                        TaskStatus::Completed
                    } else {
                        next_task_status
                    };
                    let approval_rec = gap_exec::tasks::TaskApprovalRecord {
                        approval_id: proof.approval_id.clone(),
                        decided_by: proof.decided_by.clone(),
                        decided_at: decided_at_str.clone(),
                        signature: proof.signature.clone(),
                    };
                    let mut persisted_artifacts = Vec::new();
                    if persist_status.is_terminal()
                        && let Some(ref receipt_val) = pipe_res.receipt
                    {
                        let raw_jcs =
                            serde_json::to_string(receipt_val).unwrap_or_else(|_| "{}".to_owned());
                        let digest_hex = gap_ql::sha256_hex(raw_jcs.as_bytes());
                        persisted_artifacts.push(gap_exec::tasks::TaskArtifactView {
                            id: format!("receipt-{}", task.task_id),
                            name: Some("execution-receipt.vc.json".to_owned()),
                            media_type: "application/vc+ld+json".to_owned(),
                            data: Some(receipt_val.clone()),
                            uri: None,
                            sha256: Some(digest_hex),
                        });
                        if let Ok(mut guard) = self.task_receipts.lock() {
                            if guard.len() >= 4096
                                && let Some(first_k) = guard.keys().next().cloned()
                            {
                                guard.remove(&first_k);
                            }
                            guard.insert((tenant_scope.clone(), task.task_id), receipt_val.clone());
                        }
                    }
                    let (created_at, updated_at, next_seq) = if pipe_res.state
                        == TaskStatus::InputRequired
                        && pipe_res.task_id.as_deref() == Some(task.task_id.to_string().as_str())
                    {
                        (task.updated_at, self.clock.now_timestamp(), last_seq)
                    } else {
                        self.persist_resumed_task_state(
                            tenant_scope,
                            task.task_id,
                            persist_status,
                            &principal_id,
                            Some(suspended_principal),
                            suspended_context_id,
                            suspended_saga,
                            spec_steps,
                            step_snaps,
                            persisted_artifacts,
                            Some(approval_rec),
                            task_err,
                        )
                    };
                    created_at_str = created_at.to_string();
                    updated_at_str = updated_at.to_string();
                    last_seq = next_seq;

                    if let Some(r) = pipe_res.receipt.take() {
                        *receipt_override = Some(r);
                    }
                    for sp in std::mem::take(&mut pipe_res.step_provenance) {
                        provenance.push(ResponseProvenance {
                            step_id: Some(sp.step_id),
                            field: None,
                            branch: sp.branch,
                            operation: Some(sp.operation),
                            trust: sp.trust,
                        });
                    }
                    if let Value::Object(ref mut m) = out {
                        if let Some((next_tid, pending_json)) = next_suspended_info {
                            m.insert("id".to_owned(), Value::String(next_tid.clone()));
                            m.insert("taskId".to_owned(), Value::String(next_tid));
                            m.insert("pendingApproval".to_owned(), pending_json);
                        }
                        m.insert(
                            "state".to_owned(),
                            Value::String(pipe_res.state.as_wire_str().to_owned()),
                        );
                        m.insert("steps".to_owned(), Value::Array(step_views_json));
                        m.insert("createdAt".to_owned(), Value::String(created_at_str));
                        m.insert("updatedAt".to_owned(), Value::String(updated_at_str));
                        m.insert("lastSeq".to_owned(), Value::from(last_seq));
                        m.insert("error".to_owned(), task_err_json.unwrap_or(Value::Null));
                        if let Ok(mut pv) = serde_json::to_value(&pipe_res) {
                            gap_transport::m8_runtime::normalize_pipeline_step_errors(
                                &mut pv,
                                &pipe_res.steps,
                            );
                            if let Some(obj) = pv.as_object_mut() {
                                obj.remove("stepProvenance");
                            }
                            m.insert("pipelineResult".to_owned(), pv);
                        }
                    }
                } else if let Ok(payload) = TaskStatePayload::from_record(&task)
                    && !payload.spec_steps.is_empty()
                {
                    let mut view = self
                        .task_engine
                        .resume_after_approval(ctx, tid, proof.clone())
                        .await?;
                    self.invalidate_task_receipt_cache(tenant_scope, view.id);
                    provenance.extend(self.load_task_provenance(
                        tenant_scope,
                        &ctx.snapshot,
                        view.id,
                        None,
                    ));
                    if request_receipt && self.receipt_config.receipts_enabled {
                        let req_id = ctx.request_id.to_string();
                        if !view.state.is_terminal() {
                            if let Some(pending_val) =
                                self.build_pending_task_receipt(&req_id, Some(view.id))
                            {
                                *receipt_override = Some(pending_val);
                            }
                        } else {
                            let approval_rec = gap_exec::tasks::TaskApprovalRecord {
                                approval_id: proof.approval_id.clone(),
                                decided_by: proof.decided_by.clone(),
                                decided_at: decided_at_str.clone(),
                                signature: proof.signature.clone(),
                            };
                            let task_principal = payload.principal.as_ref().unwrap_or(principal);
                            if let Some(receipt_val) = self.get_or_build_task_receipt_vc(
                                ctx,
                                &req_id,
                                task_principal,
                                self.persisted_store(),
                                &view,
                                &payload.spec_steps,
                                &[],
                                Some(&approval_rec),
                            ) {
                                let raw_jcs = serde_json::to_string(&receipt_val)
                                    .unwrap_or_else(|_| "{}".to_owned());
                                let digest_hex = gap_ql::sha256_hex(raw_jcs.as_bytes());
                                view.artifacts.push(gap_exec::tasks::TaskArtifactView {
                                    id: format!("receipt-{}", view.id),
                                    name: Some("execution-receipt.vc.json".to_owned()),
                                    media_type: "application/vc+ld+json".to_owned(),
                                    data: Some(receipt_val.clone()),
                                    uri: None,
                                    sha256: Some(digest_hex),
                                });
                                *receipt_override = Some(receipt_val);
                            }
                        }
                    }
                    let mut view_json = task_view_to_graphql_json(&view);
                    if let Value::Object(ref mut m) = view_json {
                        m.insert("taskId".to_owned(), Value::String(view.id.to_string()));
                        m.insert("approved".to_owned(), Value::Bool(true));
                        if let Some(proof_val) = out.get("approvalProof").cloned() {
                            m.insert("approvalProof".to_owned(), proof_val);
                        }
                    }
                    out = view_json;
                }
                Ok(out)
            }
            ApprovalDecisionOutcome::Rejected { task, reason } => {
                let is_expired = reason == "approval_expired";
                self.finalize_rejected_or_expired_approval(
                    ctx,
                    gate,
                    tenant_scope,
                    principal,
                    tid,
                    raw_id,
                    task,
                    reason,
                    is_expired,
                    request_receipt,
                    receipt_override,
                    provenance,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) async fn finalize_rejected_or_expired_approval(
        &self,
        ctx: &RequestContext,
        gate: &ApprovalGate,
        tenant_scope: &TenantScope,
        principal: &Principal,
        tid: TaskId,
        raw_id: &str,
        task: gap_store::tasks::TaskRecord,
        reason: String,
        is_expired: bool,
        request_receipt: bool,
        receipt_override: &mut Option<Value>,
        provenance: &mut Vec<ResponseProvenance>,
    ) -> GapResult<Value> {
        self.invalidate_task_receipt_cache(tenant_scope, tid);
        let mut saga_comp_err: Option<String> = None;
        let step_err_msg = if is_expired {
            "approval expired".to_owned()
        } else if reason.is_empty() {
            "approval rejected".to_owned()
        } else {
            reason.clone()
        };
        let step_err_reason = if is_expired {
            "approval_expired".to_owned()
        } else {
            "approval_rejected".to_owned()
        };

        if let Some(suspended) = self.take_suspended_pipeline(&principal.tenant, raw_id) {
            self.record_pipeline_step_runtime_records(
                tenant_scope,
                tid,
                &suspended.pctx.prior_step_runtime_records,
            );
            if suspended.pctx.pipeline.saga && !suspended.pctx.prior_completed_mutations.is_empty()
            {
                let comp_errs = PipelineExecutor::new(self.pipeline_deps.clone())
                    .rollback_suspended_saga(&suspended.pctx)
                    .await;
                if let Some(first) = comp_errs.first() {
                    saga_comp_err = Some(first.message.clone());
                }
            }
            let spec_steps: Vec<TaskStepSpec> = suspended
                .pctx
                .pipeline
                .waves
                .iter()
                .flat_map(|w| w.steps.iter())
                .map(|s| {
                    TaskStepSpec::operation(s.step_id.clone(), s.operation_id.as_str(), Value::Null)
                })
                .collect();
            let rejected_step_status = if saga_comp_err.is_some() {
                TaskStatus::Failed
            } else {
                TaskStatus::Rejected
            };
            let step_snaps: Vec<TaskStepSnapshot> = spec_steps
                .iter()
                .map(|s| {
                    if let Some(prior) = suspended.pctx.prior_completed_steps.get(&s.id) {
                        let skipped_empty = prior.status == gap_ql::PipelineStepStatus::Skipped
                            || (prior.status == gap_ql::PipelineStepStatus::Completed
                                && suspended
                                    .pctx
                                    .prior_step_runtime_records
                                    .get(&s.id)
                                    .is_some_and(|r| r.bindings.is_empty()));
                        TaskStepSnapshot {
                            id: s.id.clone(),
                            state: match prior.status {
                                gap_ql::PipelineStepStatus::Completed => TaskStatus::Completed,
                                gap_ql::PipelineStepStatus::Failed => TaskStatus::Failed,
                                gap_ql::PipelineStepStatus::Skipped
                                | gap_ql::PipelineStepStatus::Canceled => TaskStatus::Canceled,
                                gap_ql::PipelineStepStatus::InputRequired => rejected_step_status,
                            },
                            result: prior.data.clone(),
                            error: prior.errors.first().map(|e| TaskErrorView {
                                code: e.extensions.code.to_string(),
                                message: e.message.clone(),
                                retryable: e.extensions.retry.is_some_and(|r| r.retryable),
                                reason: None,
                            }),
                            remote_task_id: None,
                            skipped_on_missing: skipped_empty,
                            runtime_record: suspended
                                .pctx
                                .prior_step_runtime_records
                                .get(&s.id)
                                .map(pipeline_rt_to_task_step_record),
                        }
                    } else if s.id == suspended.step_id {
                        TaskStepSnapshot {
                            id: s.id.clone(),
                            state: rejected_step_status,
                            result: None,
                            error: Some(if let Some(ref cerr) = saga_comp_err {
                                TaskErrorView {
                                    code: ErrorCode::BranchError.as_str().to_owned(),
                                    message: cerr.clone(),
                                    retryable: false,
                                    reason: Some("needs_manual_intervention".to_owned()),
                                }
                            } else {
                                TaskErrorView {
                                    code: "GAP_FORBIDDEN".to_owned(),
                                    message: step_err_msg.clone(),
                                    retryable: false,
                                    reason: Some(step_err_reason.clone()),
                                }
                            }),
                            remote_task_id: None,
                            skipped_on_missing: false,
                            runtime_record: None,
                        }
                    } else {
                        TaskStepSnapshot {
                            id: s.id.clone(),
                            state: TaskStatus::Canceled,
                            result: None,
                            error: None,
                            remote_task_id: None,
                            skipped_on_missing: false,
                            runtime_record: None,
                        }
                    }
                })
                .collect();
            let created_at = serde_json::from_str::<PendingApproval>(&task.payload_json)
                .ok()
                .map(|p| p.created_at)
                .unwrap_or(task.updated_at);
            let last_seq = self
                .task_store
                .events_from(tenant_scope, task.task_id, 0)
                .ok()
                .and_then(|ev| ev.last().map(|e| e.seq))
                .unwrap_or(0);
            let task_principal = suspended.pctx.principal.clone();
            let task_error = Some(if let Some(ref cerr) = saga_comp_err {
                TaskErrorView {
                    code: ErrorCode::BranchError.as_str().to_owned(),
                    message: cerr.clone(),
                    retryable: false,
                    reason: Some("needs_manual_intervention".to_owned()),
                }
            } else {
                TaskErrorView {
                    code: "GAP_FORBIDDEN".to_owned(),
                    message: step_err_msg.clone(),
                    retryable: false,
                    reason: Some(step_err_reason.clone()),
                }
            });
            let completed_order: Vec<usize> = spec_steps
                .iter()
                .enumerate()
                .filter(|(_, s)| {
                    suspended
                        .pctx
                        .prior_completed_steps
                        .get(&s.id)
                        .is_some_and(|p| p.status == gap_ql::PipelineStepStatus::Completed)
                })
                .map(|(idx, _)| idx)
                .collect();
            let override_payload = TaskStatePayload {
                context_id: suspended.pctx.pipeline.context_id.clone(),
                goal: None,
                strategy: TaskStrategy::Dag,
                saga: suspended.pctx.pipeline.saga,
                principal_id: task_principal.id.clone(),
                principal: Some(task_principal.clone()),
                idempotency_key: suspended.pctx.pipeline.idempotency_key.clone(),
                hop_count: 0,
                trace_path: Vec::new(),
                spec_steps: spec_steps.clone(),
                steps: step_snaps.clone(),
                completed_step_order: completed_order.clone(),
                artifacts: Vec::new(),
                pending_approval: None,
                pending_approval_step_id: None,
                pending_approval_detail: None,
                approval_record: None,
                created_at,
                deadline_at: None,
                error: task_error.clone(),
                last_seq,
            };

            provenance.extend(collect_task_step_provenance_with_runtime(
                &ctx.snapshot,
                &spec_steps,
                self.persisted_store(),
                Some(&self.runtime_tracker),
                tenant_scope,
                task.task_id,
                Some(&step_snaps),
                Some(&completed_order),
                None,
            ));

            if task.status == TaskStatus::InputRequired {
                let final_rec = gate.finalize_rejection(
                    tenant_scope,
                    tid,
                    &principal.id,
                    &reason,
                    saga_comp_err.as_deref(),
                    Some(override_payload),
                )?;
                if request_receipt
                    && self.receipt_config.receipts_enabled
                    && let Ok(Some(view)) = self.task_engine.gap_task(ctx, final_rec.task_id)
                {
                    let req_id = ctx.request_id.to_string();
                    if let Some(receipt_val) = self.get_or_build_task_receipt_vc(
                        ctx,
                        &req_id,
                        &task_principal,
                        self.persisted_store(),
                        &view,
                        &spec_steps,
                        &[],
                        None,
                    ) {
                        *receipt_override = Some(receipt_val);
                    }
                }
                if let Ok(mut view_json) = self.load_task_view_json(ctx, final_rec.task_id)
                    && let Value::Object(ref mut m) = view_json
                {
                    m.insert(
                        "taskId".to_owned(),
                        Value::String(final_rec.task_id.to_string()),
                    );
                    m.insert("approved".to_owned(), Value::Bool(false));
                    m.insert("reason".to_owned(), Value::String(reason));
                    if let Some(ref cerr) = saga_comp_err {
                        m.insert("compensationError".to_owned(), Value::String(cerr.clone()));
                    }
                    return Ok(view_json);
                }
            } else {
                let mut view = gap_exec::tasks::TaskView {
                    id: task.task_id,
                    context_id: override_payload.context_id,
                    state: rejected_step_status,
                    strategy: TaskStrategy::Dag,
                    steps: step_snaps,
                    artifacts: Vec::new(),
                    pending_approval: None,
                    created_at,
                    updated_at: task.updated_at,
                    deadline_at: None,
                    last_seq,
                    error: task_error,
                };
                if request_receipt && self.receipt_config.receipts_enabled {
                    let req_id = ctx.request_id.to_string();
                    if let Some(receipt_val) = self.get_or_build_task_receipt_vc(
                        ctx,
                        &req_id,
                        &task_principal,
                        self.persisted_store(),
                        &view,
                        &spec_steps,
                        &[],
                        None,
                    ) {
                        let raw_jcs =
                            serde_json::to_string(&receipt_val).unwrap_or_else(|_| "{}".to_owned());
                        let digest_hex = gap_ql::sha256_hex(raw_jcs.as_bytes());
                        view.artifacts.push(gap_exec::tasks::TaskArtifactView {
                            id: format!("receipt-{}", view.id),
                            name: Some("execution-receipt.vc.json".to_owned()),
                            media_type: "application/vc+ld+json".to_owned(),
                            data: Some(receipt_val.clone()),
                            uri: None,
                            sha256: Some(digest_hex),
                        });
                        *receipt_override = Some(receipt_val);
                    }
                }
                let mut view_json = task_view_to_graphql_json(&view);
                if let Value::Object(ref mut m) = view_json {
                    m.insert("taskId".to_owned(), Value::String(task.task_id.to_string()));
                    m.insert("approved".to_owned(), Value::Bool(false));
                    m.insert("reason".to_owned(), Value::String(reason));
                    if let Some(ref cerr) = saga_comp_err {
                        m.insert("compensationError".to_owned(), Value::String(cerr.clone()));
                    }
                }
                return Ok(view_json);
            }
        } else if let Ok(payload) = TaskStatePayload::from_record(&task)
            && !payload.spec_steps.is_empty()
        {
            if let Some(err) = self.task_engine.compensate_rejected_task(ctx, &task).await {
                saga_comp_err = Some(err.message().to_owned());
            }
            let target_tid = if task.status == TaskStatus::InputRequired {
                gate.finalize_rejection(
                    tenant_scope,
                    tid,
                    &principal.id,
                    &reason,
                    saga_comp_err.as_deref(),
                    None,
                )?
                .task_id
            } else {
                task.task_id
            };
            provenance.extend(self.load_task_provenance(
                tenant_scope,
                &ctx.snapshot,
                target_tid,
                None,
            ));
            if let Ok(Some(mut view)) = self.task_engine.gap_task(ctx, target_tid) {
                if task.status != TaskStatus::InputRequired
                    && let Some(ref cerr) = saga_comp_err
                {
                    view.state = TaskStatus::Failed;
                    view.error = Some(TaskErrorView {
                        code: ErrorCode::BranchError.as_str().to_owned(),
                        message: cerr.clone(),
                        retryable: false,
                        reason: Some("needs_manual_intervention".to_owned()),
                    });
                }
                if request_receipt && self.receipt_config.receipts_enabled {
                    let req_id = ctx.request_id.to_string();
                    let task_principal = payload.principal.as_ref().unwrap_or(principal);
                    if let Some(receipt_val) = self.get_or_build_task_receipt_vc(
                        ctx,
                        &req_id,
                        task_principal,
                        self.persisted_store(),
                        &view,
                        &payload.spec_steps,
                        &[],
                        None,
                    ) {
                        *receipt_override = Some(receipt_val);
                    }
                }
            }
            if let Ok(mut view_json) = self.load_task_view_json(ctx, target_tid)
                && let Value::Object(ref mut m) = view_json
            {
                m.insert("taskId".to_owned(), Value::String(target_tid.to_string()));
                m.insert("approved".to_owned(), Value::Bool(false));
                m.insert("reason".to_owned(), Value::String(reason));
                if let Some(ref cerr) = saga_comp_err {
                    if task.status != TaskStatus::InputRequired {
                        m.insert("state".to_owned(), Value::String("FAILED".to_owned()));
                        m.insert(
                            "error".to_owned(),
                            json!({
                                "code": ErrorCode::BranchError.as_str(),
                                "message": cerr,
                                "retryable": false,
                                "reason": "needs_manual_intervention",
                            }),
                        );
                    }
                    m.insert("compensationError".to_owned(), Value::String(cerr.clone()));
                }
                return Ok(view_json);
            }
        } else {
            let final_rec = if task.status == TaskStatus::InputRequired {
                gate.finalize_rejection(tenant_scope, tid, &principal.id, &reason, None, None)?
            } else {
                task
            };
            let created_at = serde_json::from_str::<PendingApproval>(&final_rec.payload_json)
                .ok()
                .map(|p| p.created_at)
                .unwrap_or(final_rec.updated_at);
            let last_seq = self
                .task_store
                .events_from(tenant_scope, final_rec.task_id, 0)
                .ok()
                .and_then(|ev| ev.last().map(|e| e.seq))
                .unwrap_or(0);
            return Ok(json!({
                "id": final_rec.task_id.to_string(),
                "taskId": final_rec.task_id.to_string(),
                "state": final_rec.status.as_wire_str(),
                "strategy": "DAG",
                "steps": [],
                "artifacts": [],
                "pendingApproval": Value::Null,
                "createdAt": created_at.to_string(),
                "updatedAt": final_rec.updated_at.to_string(),
                "lastSeq": last_seq,
                "error": {
                    "code": "GAP_FORBIDDEN",
                    "message": step_err_msg,
                    "retryable": false,
                    "reason": step_err_reason,
                },
                "approved": false,
                "reason": reason,
            }));
        }
        Err(GapError::new(
            ErrorCode::Internal,
            "failed to load rejected task view",
        ))
    }
}

pub(super) fn provenance_to_extensions(provenance: Vec<ResponseProvenance>) -> Map<String, Value> {
    let mut ext = Map::new();
    if !provenance.is_empty() {
        ext.insert("gap".to_owned(), json!({ "provenance": provenance }));
    }
    ext
}

impl TaskBackend for ServerBuiltinDispatcher {
    fn get<'a>(&'a self, ctx: &'a RequestContext, id: &'a str) -> BoxFuture<'a, GapResult<Value>> {
        Box::pin(async move {
            let tid: TaskId = id
                .parse()
                .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid task id"))?;
            let val = self.load_task_view_json(ctx, tid)?;
            if val.is_null() {
                return Err(GapError::new(ErrorCode::TaskNotFound, "task not found"));
            }
            Ok(val)
        })
    }

    fn get_with_extensions<'a>(
        &'a self,
        ctx: &'a RequestContext,
        id: &'a str,
    ) -> BoxFuture<'a, GapResult<TaskBackendResponse>> {
        Box::pin(async move {
            let tid: TaskId = id
                .parse()
                .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid task id"))?;
            let data = self.load_task_view_json(ctx, tid)?;
            if data.is_null() {
                return Err(GapError::new(ErrorCode::TaskNotFound, "task not found"));
            }
            let provenance = self.load_task_provenance(
                &ctx.tenant_scope(),
                &ctx.snapshot,
                tid,
                Some(self.persisted_store()),
            );
            Ok(TaskBackendResponse {
                data,
                extensions: provenance_to_extensions(provenance),
            })
        })
    }

    fn list<'a>(
        &'a self,
        ctx: &'a RequestContext,
        input: Option<&'a Map<String, Value>>,
    ) -> BoxFuture<'a, GapResult<Value>> {
        Box::pin(async move {
            let filter = input.map(parse_task_filter).unwrap_or_default();
            let (conn_val, _) = self.load_tasks_connection_json(ctx, &filter)?;
            Ok(conn_val)
        })
    }

    fn list_with_extensions<'a>(
        &'a self,
        ctx: &'a RequestContext,
        input: Option<&'a Map<String, Value>>,
    ) -> BoxFuture<'a, GapResult<TaskBackendResponse>> {
        Box::pin(async move {
            let filter = input.map(parse_task_filter).unwrap_or_default();
            let (data, ids) = self.load_tasks_connection_json(ctx, &filter)?;
            let mut provenance = Vec::new();
            for tid in ids {
                provenance.extend(self.load_task_provenance(
                    &ctx.tenant_scope(),
                    &ctx.snapshot,
                    tid,
                    Some(self.persisted_store()),
                ));
            }
            Ok(TaskBackendResponse {
                data,
                extensions: provenance_to_extensions(provenance),
            })
        })
    }

    fn cancel<'a>(
        &'a self,
        ctx: &'a RequestContext,
        id: &'a str,
    ) -> BoxFuture<'a, GapResult<Value>> {
        Box::pin(async move {
            let tid: TaskId = id
                .parse()
                .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid task id"))?;
            let view = self.cancel_task_with_saga_rollback(ctx, tid, None).await?;
            Ok(task_view_to_graphql_json(&view))
        })
    }

    fn cancel_with_extensions<'a>(
        &'a self,
        ctx: &'a RequestContext,
        id: &'a str,
    ) -> BoxFuture<'a, GapResult<TaskBackendResponse>> {
        Box::pin(async move {
            let tid: TaskId = id
                .parse()
                .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid task id"))?;
            let view = self.cancel_task_with_saga_rollback(ctx, tid, None).await?;
            let provenance = self.load_task_provenance(
                &ctx.tenant_scope(),
                &ctx.snapshot,
                tid,
                Some(self.persisted_store()),
            );
            Ok(TaskBackendResponse {
                data: task_view_to_graphql_json(&view),
                extensions: provenance_to_extensions(provenance),
            })
        })
    }

    fn decide<'a>(
        &'a self,
        ctx: &'a RequestContext,
        id: &'a str,
        decision: TaskDecision,
        note: Option<&'a str>,
    ) -> BoxFuture<'a, GapResult<Value>> {
        Box::pin(async move {
            let mut receipt_override = None;
            let mut provenance = Vec::new();
            let mut extra_errors = Vec::new();
            let mut extra_partial = false;
            self.decide_approval_with_idempotency(
                ctx,
                &ctx.principal,
                id,
                None,
                matches!(decision, TaskDecision::Approve),
                note,
                false,
                &mut receipt_override,
                &mut provenance,
                &mut extra_errors,
                &mut extra_partial,
            )
            .await
        })
    }

    fn receipts_available(&self) -> bool {
        self.receipt_config.receipts_enabled
            && self.receipt_config.signing_key.is_some()
            && self.audit_sequencer.is_some()
    }

    fn get_with_options<'a>(
        &'a self,
        ctx: &'a RequestContext,
        id: &'a str,
        request_receipt: bool,
    ) -> BoxFuture<'a, GapResult<TaskBackendResponse>> {
        Box::pin(async move {
            let tid: TaskId = id
                .parse()
                .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid task id"))?;
            let view = self
                .task_engine
                .gap_task(ctx, tid)?
                .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task not found"))?;
            let data = task_view_to_graphql_json(&view);
            let provenance = self.load_task_provenance(
                &ctx.tenant_scope(),
                &ctx.snapshot,
                tid,
                Some(self.persisted_store()),
            );
            let mut extensions = provenance_to_extensions(provenance);
            if request_receipt && self.receipt_config.receipts_enabled {
                let req_id = ctx.request_id.to_string();
                let receipt_opt = if !matches!(
                    view.state,
                    TaskStatus::Submitted | TaskStatus::Working | TaskStatus::InputRequired
                ) {
                    let stored_payload = self
                        .task_store
                        .get_task(&ctx.tenant_scope(), tid)
                        .ok()
                        .flatten()
                        .and_then(|rec| TaskStatePayload::from_record(&rec).ok());
                    let step_specs = stored_payload
                        .as_ref()
                        .map(|p| p.spec_steps.clone())
                        .unwrap_or_default();
                    let approval_rec = stored_payload
                        .as_ref()
                        .and_then(|p| p.approval_record.clone());
                    let task_principal = stored_payload
                        .as_ref()
                        .and_then(|p| p.principal.clone())
                        .unwrap_or_else(|| ctx.principal.clone());
                    self.get_or_build_task_receipt_vc(
                        ctx,
                        &req_id,
                        &task_principal,
                        self.persisted_store(),
                        &view,
                        &step_specs,
                        &[],
                        approval_rec.as_ref(),
                    )
                } else {
                    self.build_pending_task_receipt(&req_id, Some(view.id))
                };
                if let Some(receipt) = receipt_opt {
                    let gap_entry = extensions
                        .entry("gap".to_owned())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Value::Object(gap_obj) = gap_entry {
                        gap_obj.insert("receipt".to_owned(), receipt);
                    }
                }
            }
            Ok(TaskBackendResponse { data, extensions })
        })
    }

    fn list_with_options<'a>(
        &'a self,
        ctx: &'a RequestContext,
        input: Option<&'a Map<String, Value>>,
        request_receipt: bool,
    ) -> BoxFuture<'a, GapResult<TaskBackendResponse>> {
        Box::pin(async move {
            let mut resp = self.list_with_extensions(ctx, input).await?;
            if request_receipt && self.receipt_config.receipts_enabled {
                let req_id = ctx.request_id.to_string();
                if let Some(receipt) = self.build_pending_task_receipt(&req_id, None) {
                    let gap_entry = resp
                        .extensions
                        .entry("gap".to_owned())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Value::Object(gap_obj) = gap_entry {
                        gap_obj.insert("receipt".to_owned(), receipt);
                    }
                }
            }
            Ok(resp)
        })
    }

    fn cancel_with_options<'a>(
        &'a self,
        ctx: &'a RequestContext,
        id: &'a str,
        request_receipt: bool,
    ) -> BoxFuture<'a, GapResult<TaskBackendResponse>> {
        Box::pin(async move {
            let tid: TaskId = id
                .parse()
                .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid task id"))?;
            let view = self.cancel_task_with_saga_rollback(ctx, tid, None).await?;
            let provenance = self.load_task_provenance(
                &ctx.tenant_scope(),
                &ctx.snapshot,
                tid,
                Some(self.persisted_store()),
            );
            let mut extensions = provenance_to_extensions(provenance);
            if request_receipt && self.receipt_config.receipts_enabled {
                let req_id = ctx.request_id.to_string();
                let stored_payload = self
                    .task_store
                    .get_task(&ctx.tenant_scope(), tid)
                    .ok()
                    .flatten()
                    .and_then(|rec| TaskStatePayload::from_record(&rec).ok());
                let step_specs = stored_payload
                    .as_ref()
                    .map(|p| p.spec_steps.clone())
                    .unwrap_or_default();
                let approval_rec = stored_payload
                    .as_ref()
                    .and_then(|p| p.approval_record.clone());
                let task_principal = stored_payload
                    .as_ref()
                    .and_then(|p| p.principal.clone())
                    .unwrap_or_else(|| ctx.principal.clone());
                if let Some(receipt) = self.get_or_build_task_receipt_vc(
                    ctx,
                    &req_id,
                    &task_principal,
                    self.persisted_store(),
                    &view,
                    &step_specs,
                    &[],
                    approval_rec.as_ref(),
                ) {
                    let gap_entry = extensions
                        .entry("gap".to_owned())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Value::Object(gap_obj) = gap_entry {
                        gap_obj.insert("receipt".to_owned(), receipt);
                    }
                }
            }
            Ok(TaskBackendResponse {
                data: task_view_to_graphql_json(&view),
                extensions,
            })
        })
    }

    fn decide_with_extensions<'a>(
        &'a self,
        ctx: &'a RequestContext,
        id: &'a str,
        decision: TaskDecision,
        note: Option<&'a str>,
    ) -> BoxFuture<'a, GapResult<TaskBackendResponse>> {
        self.decide_with_options(ctx, id, decision, note, false)
    }

    fn decide_with_options<'a>(
        &'a self,
        ctx: &'a RequestContext,
        id: &'a str,
        decision: TaskDecision,
        note: Option<&'a str>,
        request_receipt: bool,
    ) -> BoxFuture<'a, GapResult<TaskBackendResponse>> {
        Box::pin(async move {
            let mut receipt_override = None;
            let mut provenance = Vec::new();
            let mut extra_errors = Vec::new();
            let mut extra_partial = false;
            let data = self
                .decide_approval_with_idempotency(
                    ctx,
                    &ctx.principal,
                    id,
                    None,
                    matches!(decision, TaskDecision::Approve),
                    note,
                    request_receipt,
                    &mut receipt_override,
                    &mut provenance,
                    &mut extra_errors,
                    &mut extra_partial,
                )
                .await?;
            let mut extensions = provenance_to_extensions(provenance);
            let partial =
                gql051_partial_flag(extra_partial, !extra_errors.is_empty(), extra_partial);
            if partial || !extra_errors.is_empty() {
                let gap_entry = extensions
                    .entry("gap".to_owned())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Value::Object(gap_obj) = gap_entry {
                    if partial {
                        gap_obj.insert("partial".to_owned(), Value::Bool(true));
                    }
                    if !extra_errors.is_empty()
                        && let Ok(errs_val) = serde_json::to_value(&extra_errors)
                    {
                        gap_obj.insert("errors".to_owned(), errs_val);
                    }
                }
            }
            if let Some(receipt) = receipt_override {
                let gap_entry = extensions
                    .entry("gap".to_owned())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Value::Object(gap_obj) = gap_entry {
                    gap_obj.insert("receipt".to_owned(), receipt);
                }
            }
            Ok(TaskBackendResponse { data, extensions })
        })
    }

    fn submit<'a>(
        &'a self,
        ctx: &'a RequestContext,
        input: &'a Map<String, Value>,
    ) -> BoxFuture<'a, GapResult<Value>> {
        Box::pin(async move {
            let mut parsed = parse_submit_task_input(&Value::Object(input.clone()))?;
            for step in &parsed.steps {
                match &step.kind {
                    gap_exec::tasks::TaskStepKind::Gapql {
                        document,
                        variables,
                    } => {
                        gap_ql::check_raw_gapql_with_vars_pre_validation_limits_at_depth(
                            document,
                            variables.as_object(),
                            &self.cfg.limits,
                            1,
                        )?;
                    }
                    gap_exec::tasks::TaskStepKind::PersistedOperationId {
                        persisted_operation_id,
                        variables,
                    } => {
                        if let Ok(pid) = gap_ql::PersistedOperationId::parse(persisted_operation_id)
                            && let Some(doc) = self.persisted_store().get_document(&pid)
                        {
                            gap_ql::check_raw_gapql_with_vars_pre_validation_limits_at_depth(
                                &doc,
                                variables.as_object(),
                                &self.cfg.limits,
                                1,
                            )?;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(ref policy) = self.active_policy() {
                let step0_authz_ctx = self.caller_authz_context(ctx, &ctx.principal);
                gap_transport::m8_runtime::authorize_submit_task_steps_step_zero_with_limits(
                    &ctx.snapshot,
                    policy.as_ref(),
                    &ctx.principal,
                    &ctx.request_id.to_string(),
                    &step0_authz_ctx,
                    self.persisted_store(),
                    &parsed.steps,
                    &self.cfg.limits,
                )?;
            }
            validate_submit_task_steps_runtime(
                &ctx.snapshot,
                &parsed.steps,
                self.persisted_store(),
            )?;
            if parsed.saga {
                validate_task_saga_compensations(
                    &ctx.snapshot,
                    &mut parsed.steps,
                    self.persisted_store(),
                )?;
            }
            let task_ctx =
                merge_submit_task_idempotency_key(ctx, parsed.idempotency_key.as_deref())?;
            let view = self.task_engine.gap_submit_task(&task_ctx, parsed)?;
            Ok(task_view_to_graphql_json(&view))
        })
    }

    fn submit_with_extensions<'a>(
        &'a self,
        ctx: &'a RequestContext,
        input: &'a Map<String, Value>,
    ) -> BoxFuture<'a, GapResult<TaskBackendResponse>> {
        self.submit_with_options(ctx, input, false)
    }

    fn submit_with_options<'a>(
        &'a self,
        ctx: &'a RequestContext,
        input: &'a Map<String, Value>,
        request_receipt: bool,
    ) -> BoxFuture<'a, GapResult<TaskBackendResponse>> {
        Box::pin(async move {
            let mut parsed = parse_submit_task_input(&Value::Object(input.clone()))?;
            for step in &parsed.steps {
                match &step.kind {
                    gap_exec::tasks::TaskStepKind::Gapql {
                        document,
                        variables,
                    } => {
                        gap_ql::check_raw_gapql_with_vars_pre_validation_limits_at_depth(
                            document,
                            variables.as_object(),
                            &self.cfg.limits,
                            1,
                        )?;
                    }
                    gap_exec::tasks::TaskStepKind::PersistedOperationId {
                        persisted_operation_id,
                        variables,
                    } => {
                        if let Ok(pid) = gap_ql::PersistedOperationId::parse(persisted_operation_id)
                            && let Some(doc) = self.persisted_store().get_document(&pid)
                        {
                            gap_ql::check_raw_gapql_with_vars_pre_validation_limits_at_depth(
                                &doc,
                                variables.as_object(),
                                &self.cfg.limits,
                                1,
                            )?;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(ref policy) = self.active_policy() {
                let step0_authz_ctx = self.caller_authz_context(ctx, &ctx.principal);
                gap_transport::m8_runtime::authorize_submit_task_steps_step_zero_with_limits(
                    &ctx.snapshot,
                    policy.as_ref(),
                    &ctx.principal,
                    &ctx.request_id.to_string(),
                    &step0_authz_ctx,
                    self.persisted_store(),
                    &parsed.steps,
                    &self.cfg.limits,
                )?;
            }
            validate_submit_task_steps_runtime(
                &ctx.snapshot,
                &parsed.steps,
                self.persisted_store(),
            )?;
            if parsed.saga {
                validate_task_saga_compensations(
                    &ctx.snapshot,
                    &mut parsed.steps,
                    self.persisted_store(),
                )?;
            }
            let task_ctx =
                merge_submit_task_idempotency_key(ctx, parsed.idempotency_key.as_deref())?;
            let strategy = parsed.strategy;
            let step_specs = parsed.steps.clone();
            let collector = (request_receipt && self.receipt_config.receipts_enabled)
                .then(gap_ngc_sdk::peer::PeerReceiptCollector::new);
            let mut view = if strategy == TaskStrategy::Single {
                if let Some(ref coll) = collector {
                    gap_ngc_sdk::peer::scope_peer_receipt_collection(
                        coll.clone(),
                        self.task_engine.submit_and_run(&task_ctx, parsed),
                    )
                    .await?
                } else {
                    self.task_engine.submit_and_run(&task_ctx, parsed).await?
                }
            } else {
                self.task_engine.gap_submit_task(&task_ctx, parsed)?
            };
            let provenance = if strategy == TaskStrategy::Single {
                self.load_task_provenance(
                    &ctx.tenant_scope(),
                    &ctx.snapshot,
                    view.id,
                    Some(self.persisted_store()),
                )
            } else {
                let step0_policy = self.active_policy();
                let step0_authz_ctx = self.caller_authz_context(ctx, &ctx.principal);
                collect_task_step_provenance_with_policy(
                    &ctx.snapshot,
                    &step_specs,
                    self.persisted_store(),
                    step0_policy
                        .as_deref()
                        .map(|p| (p, &ctx.principal, &step0_authz_ctx)),
                )
            };
            let collected_peer_receipts = collector.map(|c| c.drain()).unwrap_or_default();
            let mut extensions = provenance_to_extensions(provenance);
            if request_receipt && self.receipt_config.receipts_enabled {
                let req_id = ctx.request_id.to_string();
                let receipt_opt = if matches!(
                    view.state,
                    TaskStatus::Submitted | TaskStatus::Working | TaskStatus::InputRequired
                ) {
                    self.build_pending_task_receipt(&req_id, Some(view.id))
                } else if let Some(receipt_val) = self.get_or_build_task_receipt_vc(
                    ctx,
                    &req_id,
                    &ctx.principal,
                    self.persisted_store(),
                    &view,
                    &step_specs,
                    &collected_peer_receipts,
                    None,
                ) {
                    let raw_jcs =
                        serde_json::to_string(&receipt_val).unwrap_or_else(|_| "{}".to_owned());
                    let digest_hex = gap_ql::sha256_hex(raw_jcs.as_bytes());
                    view.artifacts.push(gap_exec::tasks::TaskArtifactView {
                        id: format!("receipt-{}", view.id),
                        name: Some("execution-receipt.vc.json".to_owned()),
                        media_type: "application/vc+ld+json".to_owned(),
                        data: Some(receipt_val.clone()),
                        uri: None,
                        sha256: Some(digest_hex),
                    });
                    Some(receipt_val)
                } else {
                    None
                };
                if let Some(receipt) = receipt_opt {
                    let gap_entry = extensions
                        .entry("gap".to_owned())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Value::Object(gap_obj) = gap_entry {
                        gap_obj.insert("receipt".to_owned(), receipt);
                    }
                }
            }
            Ok(TaskBackendResponse {
                data: task_view_to_graphql_json(&view),
                extensions,
            })
        })
    }

    fn get_receipt<'a>(
        &'a self,
        ctx: &'a RequestContext,
        receipt_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Value>> {
        Box::pin(async move {
            let Some(ref hook) = self.audit_sequencer else {
                return Err(GapError::new(
                    ErrorCode::UnsupportedFeature,
                    "receipt lookup is not enabled",
                ));
            };
            match hook
                .get_async_receipt(&ctx.principal.tenant, receipt_id)
                .await?
            {
                Some(val) => Ok(val),
                None => Err(GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("receipt `{receipt_id}` not found"),
                )),
            }
        })
    }
}
