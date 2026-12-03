//! Internal task state helpers, binding resolution, and ancestor traversal.

use super::*;

pub(super) type TaskStepResolvedOutcome =
    (serde_json::Value, Option<String>, Vec<TaskArtifactView>);

pub(super) enum TaskStepKindOutcome {
    Resolved(TaskStepResolvedOutcome),
    ApprovalRequired(TaskStepApprovalRequest),
}

pub(super) enum WaveExecutionOutcome {
    Completed,
    InputRequired,
}

pub(super) enum SubmitPreparation {
    Replay(TaskView),
    InProgress {
        storage_key: String,
        req_hash: [u8; 32],
    },
    Fresh {
        view: TaskView,
        task_id: TaskId,
        waves: Vec<Vec<usize>>,
        payload: Box<TaskStatePayload>,
        idem_reservation: Option<(String, [u8; 32])>,
    },
}

pub(super) enum ResolvedTaskBindings {
    Skip(TaskStepResolvedOutcome),
    Single,
    Foreach(Vec<std::collections::BTreeMap<String, serde_json::Value>>),
}

pub(super) const DEFAULT_TASK_FOREACH_FANOUT: usize = 1_000;

/// Collects all transitive ancestor [`TaskStepSpec`]s for `steps[target_idx]` (`FLOW-008`, `REC-009`).
#[must_use]
pub fn collect_task_step_ancestors(
    strategy: TaskStrategy,
    steps: &[TaskStepSpec],
    target_idx: usize,
) -> Vec<TaskStepSpec> {
    if target_idx >= steps.len() {
        return Vec::new();
    }
    if strategy == TaskStrategy::Sequential {
        return steps[..target_idx].to_vec();
    }

    let id_to_idx: std::collections::BTreeMap<&str, usize> = steps
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.as_str(), i))
        .collect();
    let mut visited = std::collections::BTreeSet::new();
    let mut stack: Vec<usize> = Vec::new();

    for dep in &steps[target_idx].depends_on {
        if let Some(&idx) = id_to_idx.get(dep.as_str())
            && idx != target_idx
            && visited.insert(idx)
        {
            stack.push(idx);
        }
    }
    for b in &steps[target_idx].bindings {
        if let Some(&idx) = id_to_idx.get(b.from_step.as_str())
            && idx != target_idx
            && visited.insert(idx)
        {
            stack.push(idx);
        }
    }

    while let Some(cur) = stack.pop() {
        for dep in &steps[cur].depends_on {
            if let Some(&idx) = id_to_idx.get(dep.as_str())
                && idx != target_idx
                && visited.insert(idx)
            {
                stack.push(idx);
            }
        }
        for b in &steps[cur].bindings {
            if let Some(&idx) = id_to_idx.get(b.from_step.as_str())
                && idx != target_idx
                && visited.insert(idx)
            {
                stack.push(idx);
            }
        }
    }

    visited.into_iter().map(|i| steps[i].clone()).collect()
}

pub(super) fn build_task_owner_context(
    ctx: &RequestContext,
    payload: &TaskStatePayload,
) -> RequestContext {
    let owner_principal = payload.principal.clone().unwrap_or_else(|| {
        gap_core::context::Principal::new(
            payload.principal_id.clone(),
            gap_core::context::PrincipalKind::Agent,
            ctx.tenant.clone(),
        )
    });
    let owner_idem = payload
        .idempotency_key
        .as_deref()
        .and_then(|k| IdempotencyKey::new(k).ok())
        .or_else(|| ctx.idempotency_key.clone());
    RequestContext::try_new(
        ctx.request_id,
        owner_principal.tenant.clone(),
        owner_principal,
        ctx.deadline,
        ctx.budget,
        ctx.trace.clone(),
        payload.hop_count,
        owner_idem,
        Arc::clone(&ctx.snapshot),
    )
    .unwrap_or_else(|_| ctx.clone())
}

pub(super) fn compute_submit_task_request_hash(
    ctx: &RequestContext,
    input: &SubmitTaskInput,
) -> [u8; 32] {
    let canonical = serde_json::json!({
        "principal": ctx.principal.id,
        "contextId": input.context_id,
        "goal": input.goal,
        "strategy": input.strategy,
        "saga": input.saga,
        "deadlineMs": input.deadline_ms,
        "steps": input.steps,
    });
    blake3_hash(canonical.to_string().as_bytes())
}

pub(super) fn scope_raw_step_idempotency_key(
    base: &str,
    task_id: TaskId,
    step_id: &str,
) -> IdempotencyKey {
    let candidate = format!("{base}:task:{task_id}:step:{step_id}");
    if let Ok(scoped) = IdempotencyKey::new(candidate) {
        return scoped;
    }
    let mut buf = Vec::with_capacity(base.len() + step_id.len() + 38);
    buf.extend_from_slice(base.as_bytes());
    buf.push(0);
    buf.extend_from_slice(task_id.to_string().as_bytes());
    buf.push(0);
    buf.extend_from_slice(step_id.as_bytes());
    let digest = hex_encode(&blake3_hash(&buf));
    let hashed = format!("ts:{task_id}:{}", &digest[..32]);
    IdempotencyKey::new(hashed).unwrap_or_else(|_| {
        IdempotencyKey::new(format!("ts:{task_id}")).unwrap_or_else(|_| {
            IdempotencyKey::new("ts-fallback").unwrap_or_else(|_| IdempotencyKey::generate_v7())
        })
    })
}

pub(super) fn resolve_task_step_bindings(
    step: &mut TaskStepSpec,
    snapshots: &[TaskStepSnapshot],
) -> GapResult<ResolvedTaskBindings> {
    if step.bindings.is_empty() {
        return Ok(ResolvedTaskBindings::Single);
    }

    let mut bound_map = serde_json::Map::new();
    let mut foreach_lists: Vec<(String, Vec<serde_json::Value>)> = Vec::new();

    for binding in &step.bindings {
        let ptr = gap_ql::SafeJsonPointer::parse(&binding.path)?;
        let upstream = snapshots
            .iter()
            .find(|s| s.id == binding.from_step && s.state == TaskStatus::Completed)
            .and_then(|s| s.result.as_ref());

        match binding.mode {
            gap_ql::BindingMode::ForeachItem => {
                let raw_items: Vec<serde_json::Value> = match upstream {
                    None => Vec::new(),
                    Some(root) => {
                        let (vals, saw_wildcard) =
                            crate::pipeline::bindings::extract_pointer_values(root, ptr.segments());
                        if saw_wildcard {
                            vals
                        } else {
                            match vals.into_iter().next() {
                                Some(serde_json::Value::Array(arr)) => arr,
                                Some(serde_json::Value::Null) | None => Vec::new(),
                                Some(other) => vec![other],
                            }
                        }
                    }
                };
                let unique = crate::pipeline::bindings::jcs_deduplicate_values(raw_items)
                    .map_err(|g| GapError::new(g.extensions.code, g.message))?;
                if unique.is_empty() {
                    match binding.on_missing {
                        gap_ql::MissingBindingPolicy::Skip => {
                            return Ok(ResolvedTaskBindings::Skip((
                                serde_json::Value::Null,
                                None,
                                Vec::new(),
                            )));
                        }
                        gap_ql::MissingBindingPolicy::Fail => {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "task step `{}` missing required FOREACH_ITEM binding `{}` from `{}` at `{}`",
                                    step.id, binding.to_var, binding.from_step, binding.path
                                ),
                            ));
                        }
                        gap_ql::MissingBindingPolicy::PassNull => {
                            foreach_lists
                                .push((binding.to_var.clone(), vec![serde_json::Value::Null]));
                        }
                    }
                } else {
                    foreach_lists.push((binding.to_var.clone(), unique));
                }
            }
            gap_ql::BindingMode::Value => {
                let extracted = upstream.and_then(|root| {
                    let (vals, saw_wildcard) =
                        crate::pipeline::bindings::extract_pointer_values(root, ptr.segments());
                    if saw_wildcard {
                        if vals.is_empty() {
                            None
                        } else {
                            Some(serde_json::Value::Array(vals))
                        }
                    } else {
                        vals.into_iter().next()
                    }
                });

                let is_missing = match &extracted {
                    None => true,
                    Some(serde_json::Value::Null) => true,
                    Some(serde_json::Value::Array(arr)) if arr.is_empty() => true,
                    Some(_) => false,
                };

                if is_missing {
                    match binding.on_missing {
                        gap_ql::MissingBindingPolicy::Skip => {
                            return Ok(ResolvedTaskBindings::Skip((
                                serde_json::Value::Null,
                                None,
                                Vec::new(),
                            )));
                        }
                        gap_ql::MissingBindingPolicy::Fail => {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "task step `{}` missing required binding `{}` from `{}` at `{}`",
                                    step.id, binding.to_var, binding.from_step, binding.path
                                ),
                            ));
                        }
                        gap_ql::MissingBindingPolicy::PassNull => {
                            bound_map.insert(binding.to_var.clone(), serde_json::Value::Null);
                        }
                    }
                } else if let Some(val) = extracted {
                    bound_map.insert(binding.to_var.clone(), val);
                }
            }
        }
    }

    match &mut step.kind {
        TaskStepKind::Gapql { variables, .. }
        | TaskStepKind::Operation { variables, .. }
        | TaskStepKind::PersistedOperationId { variables, .. } => {
            if !variables.is_object() {
                *variables = serde_json::Value::Object(serde_json::Map::new());
            }
            if let Some(obj) = variables.as_object_mut() {
                for (k, v) in bound_map {
                    obj.insert(k, v);
                }
            }
        }
        TaskStepKind::Delegate { message, .. } => {
            if !message.is_object() {
                *message = serde_json::Value::Object(serde_json::Map::new());
            }
            if let Some(obj) = message.as_object_mut() {
                for (k, v) in bound_map {
                    obj.insert(k, v);
                }
            }
        }
    }

    if foreach_lists.is_empty() {
        return Ok(ResolvedTaskBindings::Single);
    }

    let mut combos: Vec<std::collections::BTreeMap<String, serde_json::Value>> =
        vec![std::collections::BTreeMap::new()];
    for (var_name, items) in foreach_lists {
        let projected_count = combos.len().saturating_mul(items.len());
        if projected_count > DEFAULT_TASK_FOREACH_FANOUT {
            return Err(GapError::new(
                ErrorCode::JoinLimitExceeded,
                format!(
                    "task step `{}` FOREACH_ITEM unique batch size {projected_count} exceeds fanout limit {DEFAULT_TASK_FOREACH_FANOUT}",
                    step.id
                ),
            ));
        }
        let mut next = Vec::with_capacity(projected_count);
        for existing in &combos {
            for item in &items {
                let mut merged = existing.clone();
                merged.insert(var_name.clone(), item.clone());
                next.push(merged);
            }
        }
        combos = next;
    }

    Ok(ResolvedTaskBindings::Foreach(combos))
}

pub(super) fn add_millis_clamped(base: Timestamp, delta_ms: i64) -> Timestamp {
    Timestamp::from_unix_millis(base.unix_millis().saturating_add(delta_ms)).unwrap_or(base)
}

pub(super) fn serialize_json<T: serde::Serialize>(val: &T) -> GapResult<String> {
    serde_json::to_string(val).map_err(|e| {
        GapError::new(
            ErrorCode::Internal,
            format!("task JSON serialize error: {e}"),
        )
    })
}

pub(super) fn map_store_err(err: StoreError) -> GapError {
    match err {
        StoreError::NotFound => GapError::new(ErrorCode::TaskNotFound, "task not found"),
        StoreError::Conflict => {
            GapError::new(ErrorCode::TaskInvalidState, "invalid task state transition")
        }
        StoreError::Invalid { field, reason } => GapError::new(
            ErrorCode::ValidationError,
            format!("invalid task store field `{field}`: {reason}"),
        ),
        other => GapError::new(ErrorCode::Internal, format!("task store failure: {other}")),
    }
}
