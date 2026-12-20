//! Task submission, wave scheduling, step execution, and checkpointing.

use super::*;

impl TaskEngine {
    /// Validates, persists (`SUBMITTED`), and spawns asynchronous execution for `input`
    /// (`gap.submitTask`, `RUN-080`, `RUN-082`, `RUN-083`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::CycleUnbounded`] if a `DAG` plan contains a cycle, or
    /// [`ErrorCode::ValidationError`] / [`ErrorCode::IdempotencyConflict`] / [`ErrorCode::Internal`]
    /// on invalid input, idempotency conflict, or store failure.
    pub fn gap_submit_task(
        &self,
        ctx: &RequestContext,
        input: SubmitTaskInput,
    ) -> GapResult<TaskView> {
        match self.prepare_submitted_task(ctx, input, true)? {
            SubmitPreparation::Replay(view) => Ok(view),
            SubmitPreparation::InProgress {
                storage_key,
                req_hash,
            } => {
                let tenant = ctx.tenant_scope();
                match self
                    .idempotency
                    .get(&tenant, &storage_key)
                    .map_err(map_store_err)?
                {
                    Some(rec) if rec.request_hash != req_hash => Err(GapError::new(
                        ErrorCode::IdempotencyConflict,
                        "idempotency key already used with a different submitTask payload",
                    )),
                    Some(rec)
                        if rec.status == IdempotencyStatus::Completed
                            && rec.result_ref.is_some() =>
                    {
                        if let Some(tid_str) = rec.result_ref {
                            self.load_replayed_task_view(&tenant, &tid_str)
                        } else {
                            Err(GapError::new(
                                ErrorCode::IdempotencyConflict,
                                "concurrent submitTask with same idempotencyKey still in progress",
                            )
                            .with_retry(true, Some(10)))
                        }
                    }
                    None => Err(GapError::new(
                        ErrorCode::Internal,
                        "concurrent task submission aborted before persistence",
                    )),
                    _ => Err(GapError::new(
                        ErrorCode::IdempotencyConflict,
                        "concurrent submitTask with same idempotencyKey still in progress",
                    )
                    .with_retry(true, Some(10))),
                }
            }
            SubmitPreparation::Fresh {
                view,
                task_id,
                waves,
                payload,
                idem_reservation: _,
            } => {
                let engine = self.clone();
                let owned_ctx = ctx.clone();
                tokio::spawn(async move {
                    let _ = engine
                        .run_task_from_state(&owned_ctx, task_id, *payload, waves)
                        .await;
                });
                Ok(view)
            }
        }
    }

    /// Validates, persists (`SUBMITTED`), and executes a task to completion/suspension before
    /// returning (`RUN-082`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::CycleUnbounded`] on cyclic DAGs or step/store/idempotency errors.
    pub async fn submit_and_run(
        &self,
        ctx: &RequestContext,
        input: SubmitTaskInput,
    ) -> GapResult<TaskView> {
        let tenant = ctx.tenant_scope();
        match self.prepare_submitted_task(ctx, input, false)? {
            SubmitPreparation::Replay(view) => Ok(view),
            SubmitPreparation::InProgress {
                storage_key,
                req_hash,
            } => loop {
                if self.clock.now_instant() >= ctx.deadline {
                    return Err(GapError::new(
                        ErrorCode::DeadlineExceeded,
                        "timed out waiting for in-progress idempotent submitTask",
                    ));
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
                match self
                    .idempotency
                    .get(&tenant, &storage_key)
                    .map_err(map_store_err)?
                {
                    Some(rec) if rec.request_hash != req_hash => {
                        return Err(GapError::new(
                            ErrorCode::IdempotencyConflict,
                            "idempotency key already used with a different submitTask payload",
                        ));
                    }
                    Some(rec)
                        if rec.status == IdempotencyStatus::Completed
                            && rec.result_ref.is_some() =>
                    {
                        if let Some(tid_str) = rec.result_ref {
                            return self.load_replayed_task_view(&tenant, &tid_str);
                        }
                    }
                    None => {
                        return Err(GapError::new(
                            ErrorCode::Internal,
                            "concurrent task submission aborted before completion",
                        ));
                    }
                    _ => {}
                }
            },
            SubmitPreparation::Fresh {
                view: _,
                task_id,
                waves,
                payload,
                idem_reservation,
            } => {
                let res = self
                    .run_task_from_state(ctx, task_id, *payload, waves)
                    .await;
                match res {
                    Ok(final_view) => {
                        if let Some((storage_key, req_hash)) = idem_reservation {
                            let tid_str = task_id.to_string();
                            let _ = self.idempotency.complete(
                                &tenant,
                                &storage_key,
                                req_hash,
                                Some(&tid_str),
                            );
                        }
                        Ok(final_view)
                    }
                    Err(err) => {
                        if let Some((storage_key, req_hash)) = idem_reservation {
                            let _ = self.idempotency.release_in_progress(
                                &tenant,
                                &storage_key,
                                req_hash,
                            );
                        }
                        Err(err)
                    }
                }
            }
        }
    }

    pub(super) fn load_replayed_task_view(
        &self,
        tenant: &TenantScope,
        task_id_str: &str,
    ) -> GapResult<TaskView> {
        let existing_id: TaskId = task_id_str.parse().map_err(|_| {
            GapError::new(ErrorCode::Internal, "corrupt task id in idempotency store")
        })?;
        let rec = self
            .store
            .get_task(tenant, existing_id)
            .map_err(map_store_err)?
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::TaskNotFound,
                    "replayed idempotent task missing from TaskStore",
                )
            })?;
        let mut view = TaskView::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}")))?;
        if view.last_seq == 0
            && let Ok(events) = self.store.events_from(tenant, rec.task_id, 0)
            && let Some(last) = events.last()
        {
            view.last_seq = last.seq;
        }
        Ok(view)
    }

    pub(super) fn prepare_submitted_task(
        &self,
        ctx: &RequestContext,
        input: SubmitTaskInput,
        complete_on_persist: bool,
    ) -> GapResult<SubmitPreparation> {
        if let Some(ref raw_input_key) = input.idempotency_key {
            let parsed_input = IdempotencyKey::new(raw_input_key).map_err(|_| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "SubmitTaskInput.idempotencyKey must be 1..=128 ASCII `[A-Za-z0-9._:-]` chars",
                )
            })?;
            if let Some(ref ctx_key) = ctx.idempotency_key
                && ctx_key.as_str() != parsed_input.as_str()
            {
                return Err(GapError::new(
                    ErrorCode::IdempotencyConflict,
                    "request Idempotency-Key conflicts with SubmitTaskInput.idempotencyKey",
                ));
            }
        }
        let waves = validate_submission_steps(input.strategy, &input.steps)?;
        let tenant = ctx.tenant_scope();
        let now = self.clock.now_timestamp();

        let effective_key = ctx
            .idempotency_key
            .as_ref()
            .map(|k| k.as_str().to_owned())
            .or_else(|| input.idempotency_key.clone());

        let idem_reservation = if let Some(ref raw_key) = effective_key {
            let storage_key = format!("submitTask:{raw_key}");
            let req_hash = compute_submit_task_request_hash(ctx, &input);
            let expires_at = add_millis_clamped(now, DEFAULT_IDEMPOTENCY_TTL_MS);
            match self
                .idempotency
                .check_or_reserve(&tenant, &storage_key, req_hash, expires_at)
                .map_err(map_store_err)?
            {
                IdempotencyOutcome::Reserved => Some((storage_key, req_hash)),
                IdempotencyOutcome::Conflict => {
                    return Err(GapError::new(
                        ErrorCode::IdempotencyConflict,
                        "idempotency key already used with a different submitTask payload",
                    ));
                }
                IdempotencyOutcome::InProgress => {
                    return Ok(SubmitPreparation::InProgress {
                        storage_key,
                        req_hash,
                    });
                }
                IdempotencyOutcome::Replay { result_ref } => {
                    if let Some(tid_str) = result_ref {
                        let view = self.load_replayed_task_view(&tenant, &tid_str)?;
                        return Ok(SubmitPreparation::Replay(view));
                    }
                    return Err(GapError::new(
                        ErrorCode::IdempotencyConflict,
                        "idempotent submitTask replay missing task reference",
                    ));
                }
            }
        } else {
            None
        };

        let task_id = TaskId::new_v7();

        let ctx_remaining_ms = u64::try_from(
            ctx.deadline
                .saturating_duration_since(self.clock.now_instant())
                .as_millis(),
        )
        .unwrap_or(self.config.max_deadline_ms);
        let bounded_ms = input
            .deadline_ms
            .map_or(ctx_remaining_ms, |ms| ms.min(ctx_remaining_ms))
            .min(self.config.max_deadline_ms);
        let deadline_at = if bounded_ms > 0 {
            Some(add_millis_clamped(
                now,
                i64::try_from(bounded_ms).unwrap_or(i64::MAX),
            ))
        } else {
            Some(now)
        };

        let snapshots = input
            .steps
            .iter()
            .map(|s| TaskStepSnapshot {
                id: s.id.clone(),
                state: TaskStatus::Submitted,
                result: None,
                error: None,
                remote_task_id: None,
                skipped_on_missing: false,
                runtime_record: None,
            })
            .collect();

        let payload = TaskStatePayload {
            context_id: input.context_id,
            goal: input.goal,
            strategy: input.strategy,
            saga: input.saga,
            principal_id: ctx.principal.id.clone(),
            principal: Some(ctx.principal.clone()),
            idempotency_key: effective_key,
            hop_count: ctx.hop,
            trace_path: ctx.trace.path.clone(),
            spec_steps: input.steps,
            steps: snapshots,
            completed_step_order: Vec::new(),
            artifacts: Vec::new(),
            pending_approval: None,
            pending_approval_step_id: None,
            pending_approval_detail: None,
            approval_record: None,
            created_at: now,
            deadline_at,
            error: None,
            last_seq: 1,
        };
        let payload_json = match serialize_json(&payload) {
            Ok(j) => j,
            Err(e) => {
                if let Some((ref storage_key, req_hash)) = idem_reservation {
                    let _ = self
                        .idempotency
                        .release_in_progress(&tenant, storage_key, req_hash);
                }
                return Err(e);
            }
        };
        let evt_payload_json = match serialize_json(&TaskEventPayload {
            step_id: None,
            message: Some("task submitted".to_owned()),
            artifact: None,
            reason: None,
        }) {
            Ok(j) => j,
            Err(e) => {
                if let Some((ref storage_key, req_hash)) = idem_reservation {
                    let _ = self
                        .idempotency
                        .release_in_progress(&tenant, storage_key, req_hash);
                }
                return Err(e);
            }
        };

        let record = TaskRecord {
            task_id,
            status: TaskStatus::Submitted,
            payload_json,
            lease_owner: None,
            lease_expires_at: None,
            updated_at: now,
        };
        let event = TaskEventRecord {
            task_id,
            seq: 1,
            status: TaskStatus::Submitted,
            payload_json: evt_payload_json,
            emitted_at: now,
        };

        // RUN-080: Persist to WAL TaskStore BEFORE publishing/acknowledging.
        if let Err(e) = self.store.put_task(&tenant, &record, &event) {
            if let Some((ref storage_key, req_hash)) = idem_reservation {
                let _ = self
                    .idempotency
                    .release_in_progress(&tenant, storage_key, req_hash);
            }
            return Err(map_store_err(e));
        }
        if complete_on_persist && let Some((ref storage_key, req_hash)) = idem_reservation {
            let tid_str = task_id.to_string();
            let _ = self
                .idempotency
                .complete(&tenant, storage_key, req_hash, Some(&tid_str));
        }
        self.hub
            .publish(&tenant, TaskEventView::from_record(&event));

        let view = TaskView::from_record(&record)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}")))?;
        Ok(SubmitPreparation::Fresh {
            view,
            task_id,
            waves,
            payload: Box::new(payload),
            idem_reservation,
        })
    }

    pub(super) async fn run_task_from_state(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        payload: TaskStatePayload,
        waves: Vec<Vec<usize>>,
    ) -> GapResult<TaskView> {
        self.run_task_from_state_with_approval(ctx, task_id, payload, waves, None)
            .await
    }

    pub(super) async fn run_task_from_state_with_approval(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        mut payload: TaskStatePayload,
        waves: Vec<Vec<usize>>,
        mut active_approval: Option<(String, ApprovalProof)>,
    ) -> GapResult<TaskView> {
        let tenant = ctx.tenant_scope();
        let cancel = self.register_control(&tenant, task_id);

        // Move Submitted -> Working and acquire lease before executing any step.
        let now = self.clock.now_timestamp();
        let lease_exp = self.lease_expires_at(now);
        let current_rec = self
            .store
            .get_task(&tenant, task_id)
            .map_err(map_store_err)?
            .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task missing before start"))?;

        if current_rec.status == TaskStatus::Canceled {
            self.clear_control(&tenant, task_id);
            return TaskView::from_record(&current_rec)
                .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt task: {e}")));
        }
        if current_rec.status == TaskStatus::Submitted {
            let view = self.persist_transition(
                &tenant,
                task_id,
                TaskStatus::Working,
                &mut payload,
                Some(Some(self.config.worker_id.clone())),
                Some(Some(lease_exp)),
                TaskEventPayload {
                    step_id: None,
                    message: Some("worker claimed task lease".to_owned()),
                    artifact: None,
                    reason: None,
                },
            )?;
            let _ = view;
        } else if current_rec.status == TaskStatus::Working {
            let claimed = self
                .store
                .claim_lease(&tenant, task_id, &self.config.worker_id, now, lease_exp)
                .map_err(map_store_err)?;
            if !claimed {
                self.clear_control(&tenant, task_id);
                return Err(GapError::new(
                    ErrorCode::TaskInvalidState,
                    "task lease held by another worker",
                ));
            }
        }

        // Spawn periodic lease heartbeat task (INV-02: never holds locks across await).
        let heartbeat_cancel = cancel.child_token();
        let hb_store = Arc::clone(&self.store);
        let hb_clock = Arc::clone(&self.clock);
        let hb_tenant = tenant.clone();
        let hb_worker = self.config.worker_id.clone();
        let hb_interval = self.config.heartbeat_interval.max(Duration::from_millis(5));
        let hb_lease_ms = i64::try_from(self.config.lease_duration.as_millis()).unwrap_or(30_000);
        let hb_cancel = heartbeat_cancel.clone();
        let hb_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(hb_interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    () = hb_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let ts = hb_clock.now_timestamp();
                        let exp = add_millis_clamped(ts, hb_lease_ms);
                        match hb_store.renew_lease(&hb_tenant, task_id, &hb_worker, exp) {
                            Ok(true) => {}
                            Ok(false) | Err(_) => break,
                        }
                    }
                }
            }
        });

        for snap in &payload.steps {
            if let Some(ref rt_rec) = snap.runtime_record {
                self.gapql_runner
                    .rehydrate_step_runtime_record(&tenant, task_id, &snap.id, rt_rec);
            }
        }

        let exec_outcome = self
            .execute_waves(
                ctx,
                &tenant,
                task_id,
                &mut payload,
                &waves,
                &mut active_approval,
                &cancel,
            )
            .await;

        heartbeat_cancel.cancel();
        let _ = hb_handle.await;

        let final_view = match exec_outcome {
            Ok(WaveExecutionOutcome::Completed) => {
                // Re-read store to check whether cancel_task transitioned concurrently while awaiting.
                let latest = self
                    .store
                    .get_task(&tenant, task_id)
                    .map_err(map_store_err)?
                    .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task vanished"))?;
                if latest.status.is_terminal() {
                    TaskView::from_record(&latest).map_err(|e| {
                        GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
                    })?
                } else {
                    self.finalize_completed_task(&tenant, task_id, &mut payload)?
                }
            }
            Ok(WaveExecutionOutcome::InputRequired) => {
                let latest = self
                    .store
                    .get_task(&tenant, task_id)
                    .map_err(map_store_err)?
                    .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task vanished"))?;
                if latest.status.is_terminal() {
                    TaskView::from_record(&latest).map_err(|e| {
                        GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
                    })?
                } else {
                    let msg = payload.pending_approval.as_ref().map(|p| p.summary.clone());
                    let step_id = payload.pending_approval_step_id.clone();
                    self.persist_transition(
                        &tenant,
                        task_id,
                        TaskStatus::InputRequired,
                        &mut payload,
                        Some(None),
                        Some(None),
                        TaskEventPayload {
                            step_id,
                            message: msg,
                            artifact: None,
                            reason: Some("input_required".to_owned()),
                        },
                    )?
                }
            }
            Err(err) => {
                let latest = self
                    .store
                    .get_task(&tenant, task_id)
                    .map_err(map_store_err)?
                    .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task vanished"))?;
                if latest.status.is_terminal() {
                    TaskView::from_record(&latest).map_err(|e| {
                        GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
                    })?
                } else {
                    let reason = if err.code() == ErrorCode::Cancelled {
                        Some("canceled".to_owned())
                    } else if err.code() == ErrorCode::DeadlineExceeded {
                        Some("deadline_exceeded".to_owned())
                    } else if err.message().contains("needs_manual_intervention") {
                        Some("needs_manual_intervention".to_owned())
                    } else {
                        None
                    };
                    let target_status = if err.code() == ErrorCode::Cancelled {
                        TaskStatus::Canceled
                    } else {
                        TaskStatus::Failed
                    };
                    payload.error = Some(TaskErrorView {
                        code: err.code().as_str().to_owned(),
                        message: err.message().to_owned(),
                        retryable: err.retry().retryable,
                        reason: reason.clone(),
                    });
                    self.persist_transition(
                        &tenant,
                        task_id,
                        target_status,
                        &mut payload,
                        Some(None),
                        Some(None),
                        TaskEventPayload {
                            step_id: None,
                            message: Some(err.message().to_owned()),
                            artifact: None,
                            reason,
                        },
                    )?
                }
            }
        };

        self.clear_control(&tenant, task_id);
        Ok(final_view)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) async fn execute_waves(
        &self,
        ctx: &RequestContext,
        tenant: &TenantScope,
        task_id: TaskId,
        payload: &mut TaskStatePayload,
        waves: &[Vec<usize>],
        active_approval: &mut Option<(String, ApprovalProof)>,
        cancel: &CancellationToken,
    ) -> GapResult<WaveExecutionOutcome> {
        for wave in waves {
            if let Err(err) = self.check_deadline_and_cancel(payload, cancel) {
                if payload.saga
                    && let Some(comp_err) = self
                        .compensate_completed_task_steps(ctx, task_id, payload)
                        .await
                {
                    return Err(comp_err);
                }
                return Err(err);
            }

            // Mark pending steps in this wave as WORKING and persist checkpoint before dispatch.
            let mut runnable_indices = Vec::new();
            for &idx in wave {
                if payload.steps[idx].state == TaskStatus::Completed {
                    continue;
                }
                payload.steps[idx].state = TaskStatus::Working;
                runnable_indices.push(idx);
            }
            if runnable_indices.is_empty() {
                continue;
            }
            self.checkpoint_working_payload(tenant, task_id, payload)?;

            if runnable_indices.len() == 1 {
                let idx = runnable_indices[0];
                let mut step_spec = payload.spec_steps[idx].clone();
                let foreach_items = match resolve_task_step_bindings(&mut step_spec, &payload.steps)
                {
                    Ok(ResolvedTaskBindings::Skip(skip_outcome)) => {
                        self.apply_step_outcome(
                            tenant,
                            task_id,
                            idx,
                            &step_spec.id,
                            payload,
                            Ok(skip_outcome),
                            false,
                        )?;
                        self.checkpoint_working_payload(tenant, task_id, payload)?;
                        continue;
                    }
                    Ok(ResolvedTaskBindings::Single) => None,
                    Ok(ResolvedTaskBindings::Foreach(items)) => Some(items),
                    Err(err) => {
                        let _ = self.apply_step_outcome(
                            tenant,
                            task_id,
                            idx,
                            &step_spec.id,
                            payload,
                            Err(err.clone()),
                            false,
                        );
                        if payload.saga
                            && let Some(comp_err) = self
                                .compensate_completed_task_steps(ctx, task_id, payload)
                                .await
                        {
                            return Err(comp_err);
                        }
                        return Err(err);
                    }
                };
                let ancestor_steps =
                    collect_task_step_ancestors(payload.strategy, &payload.spec_steps, idx);
                let step_proof = active_approval
                    .as_ref()
                    .and_then(|(sid, proof)| (sid == &step_spec.id).then(|| proof.clone()));
                if step_proof.is_some() {
                    *active_approval = None;
                }
                let outcome = self
                    .execute_single_step(
                        ctx,
                        tenant,
                        task_id,
                        &step_spec,
                        foreach_items.as_deref(),
                        &ancestor_steps,
                        payload,
                        step_proof.as_ref(),
                        cancel,
                    )
                    .await;
                match outcome {
                    Ok(TaskStepKindOutcome::ApprovalRequired(req)) => {
                        self.record_pending_step_approval(
                            ctx,
                            task_id,
                            idx,
                            &step_spec.id,
                            payload,
                            req,
                        );
                        return Ok(WaveExecutionOutcome::InputRequired);
                    }
                    Ok(TaskStepKindOutcome::Resolved(ok_out)) => {
                        self.apply_step_outcome(
                            tenant,
                            task_id,
                            idx,
                            &step_spec.id,
                            payload,
                            Ok(ok_out),
                            true,
                        )?;
                        self.checkpoint_working_payload(tenant, task_id, payload)?;
                    }
                    Err(err) => {
                        let _ = self.apply_step_outcome(
                            tenant,
                            task_id,
                            idx,
                            &step_spec.id,
                            payload,
                            Err(err.clone()),
                            true,
                        );
                        if payload.saga
                            && let Some(comp_err) = self
                                .compensate_completed_task_steps(ctx, task_id, payload)
                                .await
                        {
                            return Err(comp_err);
                        }
                        return Err(err);
                    }
                }
            } else {
                let mut to_spawn = Vec::with_capacity(runnable_indices.len());
                for &idx in &runnable_indices {
                    let mut step_spec = payload.spec_steps[idx].clone();
                    match resolve_task_step_bindings(&mut step_spec, &payload.steps) {
                        Ok(ResolvedTaskBindings::Skip(skip_outcome)) => {
                            self.apply_step_outcome(
                                tenant,
                                task_id,
                                idx,
                                &step_spec.id,
                                payload,
                                Ok(skip_outcome),
                                false,
                            )?;
                        }
                        Ok(ResolvedTaskBindings::Single) => {
                            let step_proof = active_approval.as_ref().and_then(|(sid, proof)| {
                                (sid == &step_spec.id).then(|| proof.clone())
                            });
                            if step_proof.is_some() {
                                *active_approval = None;
                            }
                            let ancestor_steps = collect_task_step_ancestors(
                                payload.strategy,
                                &payload.spec_steps,
                                idx,
                            );
                            to_spawn.push((idx, step_spec, None, step_proof, ancestor_steps));
                        }
                        Ok(ResolvedTaskBindings::Foreach(items)) => {
                            let ancestor_steps = collect_task_step_ancestors(
                                payload.strategy,
                                &payload.spec_steps,
                                idx,
                            );
                            to_spawn.push((idx, step_spec, Some(items), None, ancestor_steps));
                        }
                        Err(err) => {
                            let _ = self.apply_step_outcome(
                                tenant,
                                task_id,
                                idx,
                                &step_spec.id,
                                payload,
                                Err(err.clone()),
                                false,
                            );
                            for &sib_idx in &runnable_indices {
                                if payload.steps[sib_idx].state == TaskStatus::Working {
                                    payload.steps[sib_idx].state = TaskStatus::Canceled;
                                }
                            }
                            if payload.saga
                                && let Some(comp_err) = self
                                    .compensate_completed_task_steps(ctx, task_id, payload)
                                    .await
                            {
                                return Err(comp_err);
                            }
                            return Err(err);
                        }
                    }
                }

                let wave_cancel = cancel.child_token();
                let mut set = JoinSet::new();
                for (idx, step_spec, foreach_items, step_proof, ancestor_steps) in to_spawn {
                    let engine = self.clone();
                    let ctx_owned = ctx.clone();
                    let tenant_owned = tenant.clone();
                    let payload_ctx_id = payload.context_id.clone();
                    let cancel_child = wave_cancel.child_token();
                    set.spawn(async move {
                        let res = engine
                            .execute_step_kind(
                                &ctx_owned,
                                &tenant_owned,
                                task_id,
                                &step_spec,
                                foreach_items.as_deref(),
                                &ancestor_steps,
                                payload_ctx_id.as_deref(),
                                step_proof.as_ref(),
                                cancel_child,
                            )
                            .await;
                        (idx, step_spec.id, res)
                    });
                }
                let mut first_err: Option<GapError> = None;
                let mut pending_approvals: Vec<(usize, String, TaskStepApprovalRequest)> =
                    Vec::new();
                while let Some(joined) = set.join_next().await {
                    let (idx, step_id, res) = joined.map_err(|e| {
                        GapError::new(ErrorCode::Internal, format!("step task join error: {e}"))
                    })?;
                    match res {
                        Ok(TaskStepKindOutcome::ApprovalRequired(req)) => {
                            payload.steps[idx].state = TaskStatus::Submitted;
                            pending_approvals.push((idx, step_id, req));
                        }
                        Ok(TaskStepKindOutcome::Resolved(ok_out)) => {
                            let _ = self.apply_step_outcome(
                                tenant,
                                task_id,
                                idx,
                                &step_id,
                                payload,
                                Ok(ok_out),
                                true,
                            );
                        }
                        Err(err) => {
                            if let Err(applied_err) = self.apply_step_outcome(
                                tenant,
                                task_id,
                                idx,
                                &step_id,
                                payload,
                                Err(err),
                                true,
                            ) && first_err.is_none()
                            {
                                first_err = Some(applied_err);
                                wave_cancel.cancel();
                            }
                        }
                    }
                }
                if let Some(err) = first_err {
                    if payload.saga
                        && let Some(comp_err) = self
                            .compensate_completed_task_steps(ctx, task_id, payload)
                            .await
                    {
                        return Err(comp_err);
                    }
                    return Err(err);
                }
                if !pending_approvals.is_empty() {
                    pending_approvals.sort_by_key(|(idx, _, _)| *idx);
                    if let Some((idx, step_id, req)) = pending_approvals.into_iter().next() {
                        self.record_pending_step_approval(
                            ctx, task_id, idx, &step_id, payload, req,
                        );
                        return Ok(WaveExecutionOutcome::InputRequired);
                    }
                }
                self.checkpoint_working_payload(tenant, task_id, payload)?;
            }
        }
        Ok(WaveExecutionOutcome::Completed)
    }

    pub(super) fn record_pending_step_approval(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        idx: usize,
        step_id: &str,
        payload: &mut TaskStatePayload,
        req: TaskStepApprovalRequest,
    ) {
        let now = self.clock.now_timestamp();
        let expires_at = add_millis_clamped(now, self.config.approval_ttl_ms);
        let approval_id = ApprovalId::new_v7();
        let args_hash = canonical_args_hash(&req.operation, &req.arguments);
        let args_hash_hex = hex_encode(&args_hash);
        let summary = deterministic_approval_summary(
            &req.operation,
            &req.target_branch,
            req.side_effect,
            &req.arguments,
        );
        let se_label = match req.side_effect {
            SideEffectLevel::None => "NONE",
            SideEffectLevel::Reversible => "REVERSIBLE",
            SideEffectLevel::Irreversible => "IRREVERSIBLE",
            SideEffectLevel::Unknown => "UNKNOWN",
        };
        payload.steps[idx].state = TaskStatus::InputRequired;
        payload.pending_approval_step_id = Some(step_id.to_owned());
        payload.pending_approval = Some(PendingApprovalView {
            id: approval_id.to_string(),
            action: req.operation.clone(),
            summary: summary.clone(),
            side_effect: se_label.to_owned(),
            expires_at,
        });
        payload.pending_approval_detail = Some(PendingApproval {
            approval_id,
            task_id,
            requester_id: ctx.principal.id.clone(),
            requester_delegation: ctx
                .principal
                .delegation
                .iter()
                .map(|d| d.id.clone())
                .collect(),
            operation: req.operation,
            args_hash_hex,
            idempotency_key: req.idempotency_key,
            summary,
            side_effect: req.side_effect,
            four_eyes: req.four_eyes,
            bound_steps: Vec::new(),
            created_at: now,
            expires_at,
            rejected_reason: None,
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_step_outcome(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        idx: usize,
        step_id: &str,
        payload: &mut TaskStatePayload,
        outcome: GapResult<(serde_json::Value, Option<String>, Vec<TaskArtifactView>)>,
        record_executed: bool,
    ) -> GapResult<()> {
        let rt_rec = if record_executed {
            self.gapql_runner
                .step_runtime_record(tenant, task_id, step_id)
        } else {
            None
        };
        match outcome {
            Ok((val, remote_id, artifacts)) => {
                payload.steps[idx].state = TaskStatus::Completed;
                payload.steps[idx].skipped_on_missing = !record_executed;
                payload.steps[idx].result = Some(val);
                payload.steps[idx].error = None;
                payload.steps[idx].runtime_record = rt_rec;
                if remote_id.is_some() {
                    payload.steps[idx].remote_task_id = remote_id;
                }
                if record_executed && !payload.completed_step_order.contains(&idx) {
                    payload.completed_step_order.push(idx);
                }
                payload.artifacts.extend(artifacts);
                Ok(())
            }
            Err(err) => {
                payload.steps[idx].state = if err.code() == ErrorCode::Cancelled {
                    TaskStatus::Canceled
                } else {
                    TaskStatus::Failed
                };
                payload.steps[idx].skipped_on_missing = false;
                payload.steps[idx].runtime_record = rt_rec;
                payload.steps[idx].error = Some(TaskErrorView {
                    code: err.code().as_str().to_owned(),
                    message: format!("step `{step_id}` failed: {}", err.message()),
                    retryable: err.retry().retryable,
                    reason: None,
                });
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_single_step(
        &self,
        ctx: &RequestContext,
        tenant: &TenantScope,
        task_id: TaskId,
        step: &TaskStepSpec,
        foreach_items: Option<&[std::collections::BTreeMap<String, serde_json::Value>]>,
        ancestor_steps: &[TaskStepSpec],
        payload: &TaskStatePayload,
        approval_proof: Option<&ApprovalProof>,
        cancel: &CancellationToken,
    ) -> GapResult<TaskStepKindOutcome> {
        self.execute_step_kind(
            ctx,
            tenant,
            task_id,
            step,
            foreach_items,
            ancestor_steps,
            payload.context_id.as_deref(),
            approval_proof,
            cancel.child_token(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_step_kind(
        &self,
        ctx: &RequestContext,
        tenant: &TenantScope,
        task_id: TaskId,
        step: &TaskStepSpec,
        foreach_items: Option<&[std::collections::BTreeMap<String, serde_json::Value>]>,
        ancestor_steps: &[TaskStepSpec],
        context_id: Option<&str>,
        approval_proof: Option<&ApprovalProof>,
        cancel: CancellationToken,
    ) -> GapResult<TaskStepKindOutcome> {
        let has_dataflow_binding = !step.bindings.is_empty();
        let bound_vars: Vec<String> = step
            .bindings
            .iter()
            .map(|b| b.to_var.trim_start_matches('$').to_owned())
            .collect();
        let scoped_idem = if let Some(ref explicit) = step.idempotency_key {
            IdempotencyKey::new(explicit).ok().unwrap_or_else(|| {
                let base_str = ctx
                    .idempotency_key
                    .as_ref()
                    .map_or("task", IdempotencyKey::as_str);
                scope_raw_step_idempotency_key(base_str, task_id, &step.id)
            })
        } else {
            let base_str = ctx
                .idempotency_key
                .as_ref()
                .map_or("task", IdempotencyKey::as_str);
            scope_raw_step_idempotency_key(base_str, task_id, &step.id)
        };
        let mut step_ctx = ctx.clone();
        step_ctx.idempotency_key = Some(scoped_idem);

        match &step.kind {
            TaskStepKind::Gapql {
                document,
                variables,
            } => {
                if let Some(item_vars) = foreach_items {
                    let res = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_foreach_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            document,
                            variables,
                            item_vars,
                            context_id,
                            &bound_vars,
                            cancel.clone(),
                        ) => r?,
                    };
                    Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                } else {
                    let out = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            document,
                            variables,
                            context_id,
                            approval_proof,
                            ancestor_steps,
                            &bound_vars,
                            has_dataflow_binding,
                            cancel.clone(),
                        ) => r?,
                    };
                    match out {
                        TaskStepExecutionOutcome::Completed(res) => {
                            Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                        }
                        TaskStepExecutionOutcome::ApprovalRequired(req) => {
                            Ok(TaskStepKindOutcome::ApprovalRequired(req))
                        }
                    }
                }
            }
            TaskStepKind::Operation {
                operation,
                variables,
            } => {
                let doc = format!("op:{operation}");
                if let Some(item_vars) = foreach_items {
                    let res = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_foreach_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            &doc,
                            variables,
                            item_vars,
                            context_id,
                            &bound_vars,
                            cancel.clone(),
                        ) => r?,
                    };
                    Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                } else {
                    let out = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            &doc,
                            variables,
                            context_id,
                            approval_proof,
                            ancestor_steps,
                            &bound_vars,
                            has_dataflow_binding,
                            cancel.clone(),
                        ) => r?,
                    };
                    match out {
                        TaskStepExecutionOutcome::Completed(res) => {
                            Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                        }
                        TaskStepExecutionOutcome::ApprovalRequired(req) => {
                            Ok(TaskStepKindOutcome::ApprovalRequired(req))
                        }
                    }
                }
            }
            TaskStepKind::PersistedOperationId {
                persisted_operation_id,
                variables,
            } => {
                let doc = format!("persisted:{persisted_operation_id}");
                if let Some(item_vars) = foreach_items {
                    let res = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_foreach_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            &doc,
                            variables,
                            item_vars,
                            context_id,
                            &bound_vars,
                            cancel.clone(),
                        ) => r?,
                    };
                    Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                } else {
                    let out = tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
                        }
                        r = self.gapql_runner.run_gapql_for_task_step_with_bindings(
                            &step_ctx,
                            task_id,
                            &step.id,
                            &doc,
                            variables,
                            context_id,
                            approval_proof,
                            ancestor_steps,
                            &bound_vars,
                            has_dataflow_binding,
                            cancel.clone(),
                        ) => r?,
                    };
                    match out {
                        TaskStepExecutionOutcome::Completed(res) => {
                            Ok(TaskStepKindOutcome::Resolved((res, None, Vec::new())))
                        }
                        TaskStepExecutionOutcome::ApprovalRequired(req) => {
                            Ok(TaskStepKindOutcome::ApprovalRequired(req))
                        }
                    }
                }
            }
            TaskStepKind::Delegate {
                branch,
                operation,
                message,
                expect_artifacts,
            } => {
                if foreach_items.is_some() {
                    return Err(GapError::new(
                        ErrorCode::UnsupportedFeature,
                        "FOREACH_ITEM binding is not supported on delegated task steps",
                    ));
                }
                let hopped_ctx = advance_delegated_hop(&step_ctx, branch, self.config.max_hops)?;
                let mut current = self
                    .delegated_client
                    .start_task(
                        &hopped_ctx,
                        branch,
                        operation,
                        context_id,
                        message,
                        expect_artifacts,
                        cancel.clone(),
                    )
                    .await?;
                let remote_id = current.remote_task_id.clone();
                self.record_delegated_target(tenant, task_id, branch.clone(), remote_id.clone());

                while !current.status.is_terminal() {
                    if cancel.is_cancelled() {
                        let _ = self
                            .delegated_client
                            .cancel_remote_task(
                                &hopped_ctx,
                                branch,
                                &remote_id,
                                Some("task canceled"),
                            )
                            .await;
                        return Err(GapError::new(
                            ErrorCode::Cancelled,
                            "delegated step canceled",
                        ));
                    }
                    tokio::select! {
                        () = cancel.cancelled() => {
                            let _ = self
                                .delegated_client
                                .cancel_remote_task(&hopped_ctx, branch, &remote_id, Some("task canceled"))
                                .await;
                            return Err(GapError::new(ErrorCode::Cancelled, "delegated step canceled"));
                        }
                        () = tokio::time::sleep(self.config.delegate_poll_interval) => {}
                    }
                    current = self
                        .delegated_client
                        .get_remote_task(&hopped_ctx, branch, &remote_id)
                        .await?;
                }

                match current.status {
                    TaskStatus::Completed => Ok(TaskStepKindOutcome::Resolved((
                        current.result.unwrap_or(serde_json::Value::Null),
                        Some(remote_id),
                        current.artifacts,
                    ))),
                    TaskStatus::Canceled => Err(GapError::new(
                        ErrorCode::Cancelled,
                        "delegated branch canceled remote task",
                    )),
                    TaskStatus::Rejected => Err(GapError::new(
                        ErrorCode::Forbidden,
                        current
                            .error
                            .map_or_else(|| "delegated step rejected".to_owned(), |e| e.message),
                    )),
                    _ => Err(GapError::new(
                        ErrorCode::BranchError,
                        current
                            .error
                            .map_or_else(|| "delegated step failed".to_owned(), |e| e.message),
                    )),
                }
            }
        }
    }

    pub(super) fn finalize_completed_task(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        payload: &mut TaskStatePayload,
    ) -> GapResult<TaskView> {
        let result_value = match payload.strategy {
            TaskStrategy::Parallel => {
                // RUN-082: PARALLEL merges step results as an ordered array of step results.
                let merged: Vec<serde_json::Value> = payload
                    .steps
                    .iter()
                    .map(|s| s.result.clone().unwrap_or(serde_json::Value::Null))
                    .collect();
                serde_json::Value::Array(merged)
            }
            TaskStrategy::Single | TaskStrategy::Sequential => payload
                .steps
                .last()
                .and_then(|s| s.result.clone())
                .unwrap_or(serde_json::Value::Null),
            TaskStrategy::Dag => {
                // RUN-082 / FLOW-002: DAG emits terminal sink step(s) (steps with out-degree 0
                // in `depends_on`) in topological wave order, independent of step declaration order.
                let referenced_deps: BTreeSet<&str> = payload
                    .spec_steps
                    .iter()
                    .flat_map(|s| s.depends_on.iter().map(String::as_str))
                    .collect();
                let mut sink_indices: Vec<usize> = if let Ok(waves) =
                    validate_submission_steps(TaskStrategy::Dag, &payload.spec_steps)
                {
                    waves
                        .into_iter()
                        .flatten()
                        .filter(|&idx| {
                            payload
                                .spec_steps
                                .get(idx)
                                .is_some_and(|spec| !referenced_deps.contains(spec.id.as_str()))
                        })
                        .collect()
                } else {
                    payload
                        .spec_steps
                        .iter()
                        .enumerate()
                        .filter_map(|(idx, spec)| {
                            (!referenced_deps.contains(spec.id.as_str())).then_some(idx)
                        })
                        .collect()
                };
                if sink_indices.is_empty()
                    && let Some(&last_completed) = payload.completed_step_order.last()
                {
                    sink_indices.push(last_completed);
                }
                match sink_indices.as_slice() {
                    [] => payload
                        .steps
                        .last()
                        .and_then(|s| s.result.clone())
                        .unwrap_or(serde_json::Value::Null),
                    [single_idx] => payload
                        .steps
                        .get(*single_idx)
                        .and_then(|s| s.result.clone())
                        .unwrap_or(serde_json::Value::Null),
                    many => {
                        let mut map = serde_json::Map::new();
                        for &idx in many {
                            if let Some(step) = payload.steps.get(idx) {
                                map.insert(
                                    step.id.clone(),
                                    step.result.clone().unwrap_or(serde_json::Value::Null),
                                );
                            }
                        }
                        serde_json::Value::Object(map)
                    }
                }
            }
        };

        let artifact = if result_value.is_null() {
            None
        } else {
            let bytes = serde_json::to_vec(&result_value).map_err(|e| {
                GapError::new(ErrorCode::Internal, format!("serialize task output: {e}"))
            })?;
            let art = match &self.blobs {
                Some(blob_store) => {
                    let stored = blob_store
                        .put_artifact(tenant, task_id, "application/json", &bytes)
                        .map_err(map_store_err)?;
                    TaskArtifactView::from_stored(
                        format!("art-{task_id}"),
                        Some("result".to_owned()),
                        stored,
                    )
                }
                None => TaskArtifactView {
                    id: format!("art-{task_id}"),
                    name: Some("result".to_owned()),
                    media_type: "application/json".to_owned(),
                    data: Some(result_value),
                    uri: None,
                    sha256: None,
                },
            };
            payload.artifacts.push(art.clone());
            Some(art)
        };

        self.persist_transition(
            tenant,
            task_id,
            TaskStatus::Completed,
            payload,
            Some(None),
            Some(None),
            TaskEventPayload {
                step_id: None,
                message: Some("task completed".to_owned()),
                artifact,
                reason: None,
            },
        )
    }

    pub(super) fn check_deadline_and_cancel(
        &self,
        payload: &TaskStatePayload,
        cancel: &CancellationToken,
    ) -> GapResult<()> {
        if cancel.is_cancelled() {
            return Err(GapError::new(ErrorCode::Cancelled, "task cancelled"));
        }
        if let Some(deadline_at) = payload.deadline_at
            && self.clock.now_timestamp() >= deadline_at
        {
            return Err(GapError::new(
                ErrorCode::DeadlineExceeded,
                "task deadline exceeded",
            ));
        }
        Ok(())
    }

    pub(super) fn checkpoint_working_payload(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        payload: &mut TaskStatePayload,
    ) -> GapResult<()> {
        let now = self.clock.now_timestamp();
        payload.last_seq = payload.last_seq.saturating_add(1);
        let payload_json = serialize_json(payload)?;
        let evt_meta = serialize_json(&TaskEventPayload {
            step_id: payload
                .steps
                .iter()
                .find(|s| s.state == TaskStatus::Working)
                .map(|s| s.id.clone()),
            message: Some("checkpointed task step state".to_owned()),
            artifact: None,
            reason: None,
        })?;
        let (_, evt) = self
            .store
            .checkpoint_progress(
                tenant,
                task_id,
                &self.config.worker_id,
                &payload_json,
                &evt_meta,
                now,
            )
            .map_err(map_store_err)?;
        payload.last_seq = evt.seq;
        self.hub.publish(tenant, TaskEventView::from_record(&evt));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn persist_transition(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        to_status: TaskStatus,
        payload: &mut TaskStatePayload,
        lease_owner: Option<Option<String>>,
        lease_expires_at: Option<Option<Timestamp>>,
        event_meta: TaskEventPayload,
    ) -> GapResult<TaskView> {
        let now = self.clock.now_timestamp();
        let next_seq_est = payload.last_seq.saturating_add(1);
        payload.last_seq = next_seq_est;
        let payload_json = serialize_json(payload)?;
        let event_payload_json = serialize_json(&event_meta)?;

        let (rec, evt) = self
            .store
            .transition_task(
                tenant,
                &TaskTransitionRequest {
                    task_id,
                    to_status,
                    payload_json: Some(payload_json),
                    lease_owner,
                    lease_expires_at,
                    event_payload_json,
                    now,
                },
            )
            .map_err(map_store_err)?;

        payload.last_seq = evt.seq;
        // Persist first (above), then publish to subscribers (RUN-080).
        self.hub.publish(tenant, TaskEventView::from_record(&evt));
        TaskView::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}")))
    }
}
