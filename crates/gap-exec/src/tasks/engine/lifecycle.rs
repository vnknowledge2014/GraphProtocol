//! Task queries, cancellation, approvals, expiration, recovery, and saga compensation.

use super::*;

impl TaskEngine {
    /// Reads a single task in the caller's tenant (`Query.gap.task`, `INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] on store/serialization failures.
    pub fn gap_task(&self, ctx: &RequestContext, task_id: TaskId) -> GapResult<Option<TaskView>> {
        let tenant = ctx.tenant_scope();
        let Some(rec) = self
            .store
            .get_task(&tenant, task_id)
            .map_err(map_store_err)?
        else {
            return Ok(None);
        };
        let mut view = TaskView::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}")))?;
        if view.last_seq == 0
            && let Ok(events) = self.store.events_from(&tenant, rec.task_id, 0)
            && let Some(last) = events.last()
        {
            view.last_seq = last.seq;
        }
        Ok(Some(view))
    }

    /// Lists tasks in the caller's tenant with cursor pagination (`Query.gap.tasks`, `INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on invalid `after` cursors or [`ErrorCode::Internal`]
    /// on store errors.
    pub fn gap_tasks(
        &self,
        ctx: &RequestContext,
        filter: &TaskListFilter,
    ) -> GapResult<TaskConnectionView> {
        let tenant = ctx.tenant_scope();
        let all = self
            .store
            .list_tasks(
                &tenant,
                &TaskQueryFilter {
                    status: None,
                    limit: None,
                },
            )
            .map_err(map_store_err)?;

        let after_id = match filter.after.as_deref() {
            Some(cur) if !cur.trim().is_empty() => Some(cur.parse::<TaskId>().map_err(|_| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("invalid task pagination cursor `{cur}`"),
                )
            })?),
            _ => None,
        };

        let page_size = filter.first.unwrap_or(20).clamp(1, 200);
        let mut filtered = Vec::new();
        for rec in &all {
            if let Some(after) = after_id
                && rec.task_id <= after
            {
                continue;
            }
            if let Some(ref states) = filter.states
                && !states.contains(&rec.status)
            {
                continue;
            }
            let mut view = TaskView::from_record(rec).map_err(|e| {
                GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
            })?;
            if view.last_seq == 0
                && let Ok(events) = self.store.events_from(&tenant, rec.task_id, 0)
                && let Some(last) = events.last()
            {
                view.last_seq = last.seq;
            }
            if let Some(ref ctx_id) = filter.context_id
                && view.context_id.as_deref() != Some(ctx_id.as_str())
            {
                continue;
            }
            filtered.push(view);
        }

        let has_next_page = filtered.len() > page_size;
        if has_next_page {
            filtered.truncate(page_size);
        }
        let end_cursor = filtered.last().map(|t| t.id.to_string());
        Ok(TaskConnectionView {
            nodes: filtered,
            has_next_page,
            end_cursor,
        })
    }

    /// Idempotently cancels a task, firing its local [`CancellationToken`] and propagating
    /// `CancelTask` to any active delegated branch tasks (`Mutation.gap.cancelTask`, `RUN-084`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`] if missing or [`ErrorCode::TaskInvalidState`] if the task
    /// already finished in `COMPLETED`, `FAILED`, or `REJECTED`.
    pub async fn gap_cancel_task(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        reason: Option<&str>,
    ) -> GapResult<TaskView> {
        let tenant = ctx.tenant_scope();
        let rec = self
            .store
            .get_task(&tenant, task_id)
            .map_err(map_store_err)?
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                )
            })?;

        if rec.status == TaskStatus::Canceled {
            return TaskView::from_record(&rec).map_err(|e| {
                GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
            });
        }
        if rec.status.is_terminal() {
            return Err(GapError::new(
                ErrorCode::TaskInvalidState,
                format!(
                    "cannot cancel task `{task_id}` in terminal state {:?}",
                    rec.status
                ),
            ));
        }

        let mut payload = TaskStatePayload::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt payload: {e}")))?;

        let mut remote_targets = Vec::new();
        let tenant_str = tenant.tenant().as_str();
        for ctrl in self.controls.iter() {
            if !ctrl.retired.load(Ordering::Acquire)
                && ctrl.tenant == tenant_str
                && ctrl.task_id == task_id
            {
                ctrl.cancel.cancel();
                for item in ctrl.delegated.iter() {
                    remote_targets.push(item.clone());
                }
            }
        }
        for (idx, snap) in payload.steps.iter().enumerate() {
            if !snap.state.is_terminal()
                && let Some(ref remote_id) = snap.remote_task_id
                && let TaskStepKind::Delegate { branch, .. } = &payload.spec_steps[idx].kind
                && !remote_targets
                    .iter()
                    .any(|(b, r)| b == branch && r == remote_id)
            {
                remote_targets.push((branch.clone(), remote_id.clone()));
            }
        }

        for (branch, remote_id) in remote_targets {
            let _ = self
                .delegated_client
                .cancel_remote_task(ctx, &branch, &remote_id, reason)
                .await;
        }

        for step in &mut payload.steps {
            if !step.state.is_terminal() {
                step.state = TaskStatus::Canceled;
            }
        }
        payload.pending_approval = None;
        payload.pending_approval_step_id = None;
        payload.pending_approval_detail = None;
        let comp_err = if payload.saga {
            let comp_ctx = build_task_owner_context(ctx, &payload);
            self.compensate_completed_task_steps(&comp_ctx, task_id, &payload)
                .await
        } else {
            None
        };
        let reason_text = reason.unwrap_or("canceled").to_owned();
        let (target_status, event_reason, event_message) = if let Some(err) = comp_err {
            payload.error = Some(TaskErrorView {
                code: err.code().as_str().to_owned(),
                message: err.message().to_owned(),
                retryable: false,
                reason: Some("needs_manual_intervention".to_owned()),
            });
            (
                TaskStatus::Failed,
                Some("needs_manual_intervention".to_owned()),
                Some(err.message().to_owned()),
            )
        } else {
            payload.error = Some(TaskErrorView {
                code: ErrorCode::Cancelled.as_str().to_owned(),
                message: format!("task canceled: {reason_text}"),
                retryable: false,
                reason: Some("canceled".to_owned()),
            });
            (
                TaskStatus::Canceled,
                Some("canceled".to_owned()),
                Some(reason_text),
            )
        };

        let view = match self.persist_transition(
            &tenant,
            task_id,
            target_status,
            &mut payload,
            Some(None),
            Some(None),
            TaskEventPayload {
                step_id: None,
                message: event_message,
                artifact: None,
                reason: event_reason,
            },
        ) {
            Ok(v) => v,
            Err(err) if err.code() == ErrorCode::TaskInvalidState => {
                // Re-read in case concurrent worker finished or canceled just before transition.
                let latest = self
                    .store
                    .get_task(&tenant, task_id)
                    .map_err(map_store_err)?
                    .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task vanished"))?;
                if latest.status == target_status || latest.status == TaskStatus::Canceled {
                    return TaskView::from_record(&latest).map_err(|e| {
                        GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
                    });
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        self.clear_control(&tenant, task_id);
        Ok(view)
    }

    /// Subscribes to persisted replay (`seq >= effective_from_seq`) followed by live task events
    /// (`Subscription.gapTaskEvents`, `RUN-080`, `INV-13`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] for malformed `Last-Event-ID`,
    /// [`ErrorCode::TaskNotFound`] if missing, or [`ErrorCode::Internal`] on store failures.
    pub fn gap_task_events(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        from_seq: u64,
        sse_last_event_id: Option<&str>,
    ) -> GapResult<TaskEventStream> {
        let tenant = ctx.tenant_scope();
        let effective_from = parse_sse_last_event_id(sse_last_event_id, from_seq.max(1))?;
        self.hub
            .subscribe(self.store.as_ref(), &tenant, task_id, effective_from)
    }

    /// Pauses a `WORKING` task in `INPUT_REQUIRED` awaiting approval (`RUN-071`, `RUN-085`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`] or [`ErrorCode::TaskInvalidState`] on FSM mismatch.
    pub fn pause_for_approval(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        approval: PendingApprovalView,
    ) -> GapResult<TaskView> {
        let tenant = ctx.tenant_scope();
        let rec = self
            .store
            .get_task(&tenant, task_id)
            .map_err(map_store_err)?
            .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task not found"))?;
        let mut payload = TaskStatePayload::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt payload: {e}")))?;
        let msg = approval.summary.clone();
        payload.pending_approval = Some(approval);
        self.persist_transition(
            &tenant,
            task_id,
            TaskStatus::InputRequired,
            &mut payload,
            Some(None),
            Some(None),
            TaskEventPayload {
                step_id: None,
                message: Some(msg),
                artifact: None,
                reason: Some("input_required".to_owned()),
            },
        )
    }

    /// Expires stale `INPUT_REQUIRED` tasks past `approval_ttl_ms` into `REJECTED(reason=approval_expired)`
    /// (`RUN-085`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if the store operation fails.
    pub fn expire_stale_approvals(&self, tenant: &TenantScope) -> GapResult<Vec<TaskView>> {
        let now = self.clock.now_timestamp();
        let expired = self
            .store
            .expire_stale_approvals(tenant, now, self.config.approval_ttl_ms)
            .map_err(map_store_err)?;
        let mut views = Vec::with_capacity(expired.len());
        for (rec, evt) in expired {
            self.hub.publish(tenant, TaskEventView::from_record(&evt));
            let view = TaskView::from_record(&rec).map_err(|e| {
                GapError::new(ErrorCode::Internal, format!("corrupt task view: {e}"))
            })?;
            views.push(view);
        }
        Ok(views)
    }

    /// Expires stale `INPUT_REQUIRED` tasks past `approval_ttl_ms` or their embedded
    /// `expires_at` deadline, running reverse-order `@compensate` rollback for `saga: true`
    /// tasks before transitioning to `REJECTED(reason=approval_expired)` or
    /// `FAILED(reason=needs_manual_intervention)` (`FLOW-011`, `RUN-085`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if store reads or transitions fail.
    pub async fn expire_stale_approvals_with_compensation(
        &self,
        ctx: &RequestContext,
    ) -> GapResult<Vec<TaskView>> {
        let tenant = ctx.tenant_scope();
        let now = self.clock.now_timestamp();
        let cutoff_ms = now
            .unix_millis()
            .saturating_sub(self.config.approval_ttl_ms);
        let waiting = self
            .store
            .list_tasks(
                &tenant,
                &gap_store::tasks::TaskQueryFilter {
                    status: Some(TaskStatus::InputRequired),
                    limit: None,
                },
            )
            .map_err(map_store_err)?;

        let mut views = Vec::new();
        for rec in waiting {
            let Ok(mut payload) = TaskStatePayload::from_record(&rec) else {
                continue;
            };
            let is_expired = payload
                .pending_approval_detail
                .as_ref()
                .is_some_and(|p| now >= p.expires_at)
                || payload
                    .pending_approval
                    .as_ref()
                    .is_some_and(|p| now >= p.expires_at)
                || rec.updated_at.unix_millis() <= cutoff_ms;
            if !is_expired {
                continue;
            }

            let comp_err = if payload.saga {
                self.compensate_rejected_task(ctx, &rec).await
            } else {
                None
            };
            payload.pending_approval = None;
            payload.pending_approval_detail = None;
            payload.pending_approval_step_id = None;

            let (target_status, err_view) = if let Some(err) = comp_err {
                (
                    TaskStatus::Failed,
                    TaskErrorView {
                        code: err.code().as_str().to_owned(),
                        message: err.message().to_owned(),
                        retryable: false,
                        reason: Some("needs_manual_intervention".to_owned()),
                    },
                )
            } else {
                (
                    TaskStatus::Rejected,
                    TaskErrorView {
                        code: "GAP_FORBIDDEN".to_owned(),
                        message: "approval expired".to_owned(),
                        retryable: false,
                        reason: Some("approval_expired".to_owned()),
                    },
                )
            };

            for step in &mut payload.steps {
                if step.state == TaskStatus::InputRequired {
                    step.state = target_status;
                    step.error = Some(err_view.clone());
                }
            }
            payload.error = Some(err_view.clone());

            match self.persist_transition(
                &tenant,
                rec.task_id,
                target_status,
                &mut payload,
                Some(None),
                Some(None),
                TaskEventPayload {
                    step_id: None,
                    message: Some(err_view.message),
                    artifact: None,
                    reason: err_view.reason,
                },
            ) {
                Ok(view) => views.push(view),
                Err(err) if err.code() == ErrorCode::TaskInvalidState => {}
                Err(err) => return Err(err),
            }
        }
        Ok(views)
    }

    /// Prunes terminal tasks older than `retention_ms` (`RUN-086`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] on store errors.
    pub fn prune_retained_tasks(&self, tenant: &TenantScope) -> GapResult<usize> {
        let now = self.clock.now_timestamp();
        self.store
            .prune_terminal_tasks(tenant, now, self.config.retention_ms)
            .map_err(map_store_err)
    }

    /// Runs before gateway readiness (`RUN-081`, `RUN-091`): claims recoverable `SUBMITTED`/`WORKING`
    /// tasks with expired leases (or matching this worker's identity), resumes steps marked
    /// `resumable` (or carrying an `idempotency_key` + `connector_replay_safe`), and marks
    /// non-resumable in-flight tasks `FAILED(code=GAP_INTERNAL, reason=crash)`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] or [`ErrorCode::CycleUnbounded`] on recovery failure.
    pub async fn recover_before_readiness(&self, ctx: &RequestContext) -> GapResult<Vec<TaskView>> {
        let tenant = ctx.tenant_scope();
        let recoverable = self
            .store
            .list_recoverable_tasks(&tenant)
            .map_err(map_store_err)?;
        let now = self.clock.now_timestamp();
        let lease_exp = self.lease_expires_at(now);
        let mut outcomes = Vec::new();

        for rec in recoverable {
            let mut payload: TaskStatePayload = serde_json::from_str(&rec.payload_json)
                .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt payload: {e}")))?;

            if rec.status == TaskStatus::Working {
                let claimed = self
                    .store
                    .claim_lease(&tenant, rec.task_id, &self.config.worker_id, now, lease_exp)
                    .map_err(map_store_err)?;
                if !claimed {
                    continue;
                }
            }

            let mut crash_blocked = false;
            for (idx, snap) in payload.steps.iter_mut().enumerate() {
                if snap.state == TaskStatus::Working {
                    if payload.spec_steps[idx].is_crash_resumable() {
                        snap.state = TaskStatus::Submitted;
                    } else {
                        crash_blocked = true;
                        snap.state = TaskStatus::Failed;
                        snap.error = Some(TaskErrorView {
                            code: ErrorCode::Internal.as_str().to_owned(),
                            message: "in-flight step interrupted by worker crash".to_owned(),
                            retryable: false,
                            reason: Some("crash".to_owned()),
                        });
                    }
                }
            }

            if crash_blocked {
                payload.error = Some(TaskErrorView {
                    code: ErrorCode::Internal.as_str().to_owned(),
                    message: "in-flight non-resumable step interrupted by worker crash".to_owned(),
                    retryable: false,
                    reason: Some("crash".to_owned()),
                });
                let failed_view = self.persist_transition(
                    &tenant,
                    rec.task_id,
                    TaskStatus::Failed,
                    &mut payload,
                    Some(None),
                    Some(None),
                    TaskEventPayload {
                        step_id: None,
                        message: Some("worker crash recovery marked task failed".to_owned()),
                        artifact: None,
                        reason: Some("crash".to_owned()),
                    },
                )?;
                outcomes.push(failed_view);
            } else {
                let waves = validate_submission_steps(payload.strategy, &payload.spec_steps)?;
                let view = self
                    .run_task_from_state(ctx, rec.task_id, payload, waves)
                    .await?;
                outcomes.push(view);
            }
        }

        Ok(outcomes)
    }
    /// Resumes a `submitTask` task after `ApprovalGate::decide_approval` transitioned it from
    /// `INPUT_REQUIRED` back to `WORKING`, supplying `proof` for the approved step and running as
    /// the original submitting principal (`RUN-071`, `RUN-082`, `FLOW-008`, `FLOW-011`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`], [`ErrorCode::CycleUnbounded`], or execution/store errors.
    pub async fn resume_after_approval(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        proof: ApprovalProof,
    ) -> GapResult<TaskView> {
        let tenant = ctx.tenant_scope();
        let rec = self
            .store
            .get_task(&tenant, task_id)
            .map_err(map_store_err)?
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                )
            })?;
        let mut payload = TaskStatePayload::from_record(&rec)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("corrupt payload: {e}")))?;
        let approved_step_id = payload.pending_approval_step_id.take();
        payload.pending_approval = None;
        payload.pending_approval_detail = None;
        let decided_at_str = proof
            .decided_at
            .as_ref()
            .and_then(|ts| {
                let nanos = i128::from(ts.seconds) * 1_000_000_000 + i128::from(ts.nanos);
                Timestamp::from_unix_nanos(nanos).ok()
            })
            .unwrap_or_else(|| self.clock.now_timestamp())
            .to_string();
        payload.approval_record = Some(super::super::types::TaskApprovalRecord {
            approval_id: proof.approval_id.clone(),
            decided_by: proof.decided_by.clone(),
            decided_at: decided_at_str,
            signature: proof.signature.clone(),
        });
        for step in &mut payload.steps {
            if step.state == TaskStatus::InputRequired {
                step.state = TaskStatus::Submitted;
            }
        }
        let waves = validate_submission_steps(payload.strategy, &payload.spec_steps)?;
        let submit_ctx = build_task_owner_context(ctx, &payload);
        self.run_task_from_state_with_approval(
            &submit_ctx,
            task_id,
            payload,
            waves,
            approved_step_id.map(|sid| (sid, proof)),
        )
        .await
    }

    /// Compensates completed steps of a `saga: true` task that was rejected at `INPUT_REQUIRED`
    /// (`RUN-074`, `FLOW-011`).
    pub async fn compensate_rejected_task(
        &self,
        ctx: &RequestContext,
        task: &TaskRecord,
    ) -> Option<GapError> {
        let Ok(payload) = TaskStatePayload::from_record(task) else {
            return None;
        };
        if !payload.saga {
            return None;
        }
        let submit_ctx = build_task_owner_context(ctx, &payload);
        self.compensate_completed_task_steps(&submit_ctx, task.task_id, &payload)
            .await
    }

    pub(super) async fn compensate_completed_task_steps(
        &self,
        ctx: &RequestContext,
        task_id: TaskId,
        payload: &TaskStatePayload,
    ) -> Option<GapError> {
        let reverse_indices: Vec<usize> = if !payload.completed_step_order.is_empty() {
            payload.completed_step_order.iter().copied().rev().collect()
        } else {
            (0..payload.steps.len()).rev().collect()
        };

        let mut comp_failures: Vec<String> = Vec::new();
        for idx in reverse_indices {
            let Some(snap) = payload.steps.get(idx) else {
                continue;
            };
            if snap.state != TaskStatus::Completed {
                continue;
            }
            let Some(ref comp_op) = payload.spec_steps[idx].compensate_operation else {
                continue;
            };
            let comp_vars = serde_json::json!({
                "stepId": payload.spec_steps[idx].id,
                "originalResult": snap.result,
            });
            let comp_doc = format!("compensate:{comp_op}");
            if let Err(comp_err) = self
                .gapql_runner
                .run_gapql_with_context(
                    ctx,
                    &comp_doc,
                    &comp_vars,
                    payload.context_id.as_deref(),
                    CancellationToken::new(),
                )
                .await
            {
                let step_id = &payload.spec_steps[idx].id;
                let msg = comp_err.message().to_owned();
                self.alert_sink.alert_manual_intervention(
                    ctx.snapshot.tenant_id.as_str(),
                    &task_id.to_string(),
                    step_id,
                    &msg,
                );
                comp_failures.push(format!("step `{step_id}`: {msg}"));
            }
        }

        if comp_failures.is_empty() {
            None
        } else {
            let full = format!(
                "saga rollback needs_manual_intervention: {}",
                comp_failures.join("; ")
            );
            let bounded: String = full.chars().take(300).collect();
            Some(GapError::new(ErrorCode::BranchError, bounded))
        }
    }
}
