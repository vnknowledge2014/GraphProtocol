//! Task step runtime tracking and `GatewayGapqlStepRunner` execution.

use super::*;

#[derive(Clone, Debug, Default)]
pub(super) struct ExecutedStepRuntimeRecord {
    pub(super) bindings: BTreeMap<(String, String), gap_sec::audit::receipt::ReceiptBranchBinding>,
    pub(super) taint: gap_sec::audit::receipt::TaintSummary,
    pub(super) risk_metadata: Vec<(TrustTier, String)>,
    pub(super) has_mutation_op: bool,
}

impl ExecutedStepRuntimeRecord {
    pub(super) fn to_task_step_record(&self) -> TaskStepRuntimeRecord {
        TaskStepRuntimeRecord {
            bindings: self
                .bindings
                .values()
                .map(|b| TaskStepBranchBindingRecord {
                    branch_uid: b.branch_uid.clone(),
                    branch_id: b.branch_id.clone(),
                    trust_tier: b.trust_tier.clone(),
                    spec_hash: b.spec_hash.clone(),
                    pinned_desc_hash: b.pinned_desc_hash.clone(),
                    operation_id: b.operation_id.clone(),
                    operation_desc_hash: b.operation_desc_hash.clone(),
                })
                .collect(),
            taint: TaskStepTaintRecord {
                untrusted_input: self.taint.untrusted_input,
                sensitive_access: self.taint.sensitive_access,
                side_effect: self.taint.side_effect,
            },
            risk_metadata: self.risk_metadata.clone(),
            has_mutation_op: self.has_mutation_op,
        }
    }

    pub(super) fn from_task_step_record(rec: &TaskStepRuntimeRecord) -> Self {
        let mut bindings = BTreeMap::new();
        for b in &rec.bindings {
            bindings.insert(
                (b.branch_id.clone(), b.operation_id.clone()),
                gap_sec::audit::receipt::ReceiptBranchBinding {
                    branch_uid: b.branch_uid.clone(),
                    branch_id: b.branch_id.clone(),
                    trust_tier: b.trust_tier.clone(),
                    spec_hash: b.spec_hash.clone(),
                    pinned_desc_hash: b.pinned_desc_hash.clone(),
                    operation_id: b.operation_id.clone(),
                    operation_desc_hash: b.operation_desc_hash.clone(),
                },
            );
        }
        Self {
            bindings,
            taint: gap_sec::audit::receipt::TaintSummary {
                untrusted_input: rec.taint.untrusted_input,
                sensitive_access: rec.taint.sensitive_access,
                side_effect: rec.taint.side_effect,
            },
            risk_metadata: rec.risk_metadata.clone(),
            has_mutation_op: rec.has_mutation_op,
        }
    }
}

pub(super) fn pipeline_rt_to_task_step_record(
    rec: &gap_exec::pipeline::PipelineStepRuntimeRecord,
) -> TaskStepRuntimeRecord {
    TaskStepRuntimeRecord {
        bindings: rec
            .bindings
            .iter()
            .map(|b| TaskStepBranchBindingRecord {
                branch_uid: b.branch_uid.clone(),
                branch_id: b.branch_id.clone(),
                trust_tier: b.trust_tier.clone(),
                spec_hash: b.spec_hash.clone(),
                pinned_desc_hash: b.pinned_desc_hash.clone(),
                operation_id: b.operation_id.clone(),
                operation_desc_hash: b.operation_desc_hash.clone(),
            })
            .collect(),
        taint: TaskStepTaintRecord {
            untrusted_input: rec.taint.untrusted_input,
            sensitive_access: rec.taint.sensitive_access,
            side_effect: rec.taint.side_effect,
        },
        risk_metadata: rec.risk_metadata.clone(),
        has_mutation_op: rec.has_mutation_op,
    }
}

#[derive(Debug, Default)]
pub(super) struct TaskStepRuntimeTrackerInner {
    pub(super) tasks: BTreeMap<(TenantScope, TaskId), BTreeMap<String, ExecutedStepRuntimeRecord>>,
    pub(super) order: std::collections::VecDeque<(TenantScope, TaskId)>,
}

/// Bounded per-task runtime step execution tracker (`FLOW-007`, `FLOW-008`, `REC-001`, `REC-009`).
#[derive(Debug, Default)]
pub struct TaskStepRuntimeTracker {
    pub(super) inner: Mutex<TaskStepRuntimeTrackerInner>,
}

impl TaskStepRuntimeTracker {
    const MAX_TRACKED_TASKS: usize = 4096;

    pub(super) fn record_step(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        step_id: &str,
        record: ExecutedStepRuntimeRecord,
    ) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let key = (tenant.clone(), task_id);
        if !guard.tasks.contains_key(&key) {
            while guard.tasks.len() >= Self::MAX_TRACKED_TASKS {
                let Some(evicted) = guard.order.pop_front() else {
                    break;
                };
                guard.tasks.remove(&evicted);
            }
            guard.order.push_back(key.clone());
        }
        guard
            .tasks
            .entry(key)
            .or_default()
            .insert(step_id.to_owned(), record);
    }

    pub(super) fn get_step(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        step_id: &str,
    ) -> Option<ExecutedStepRuntimeRecord> {
        let guard = self.inner.lock().ok()?;
        guard
            .tasks
            .get(&(tenant.clone(), task_id))
            .and_then(|steps| steps.get(step_id))
            .cloned()
    }

    pub(super) fn step_risk_metadata(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        step_id: &str,
    ) -> Option<Vec<(TrustTier, String)>> {
        let guard = self.inner.lock().ok()?;
        guard
            .tasks
            .get(&(tenant.clone(), task_id))
            .and_then(|steps| steps.get(step_id))
            .map(|rec| rec.risk_metadata.clone())
    }
}

/// [`GapqlStepRunner`] executing `TaskEngine` `Gapql` steps through the shared [`TransportEngine`].
pub struct GatewayGapqlStepRunner {
    pub(super) engine: Arc<OnceLock<Arc<TransportEngine>>>,
    pub(super) snapshot_handle: Arc<SnapshotHandle>,
    pub(super) runtime_tracker: Arc<TaskStepRuntimeTracker>,
}

impl fmt::Debug for GatewayGapqlStepRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayGapqlStepRunner")
            .finish_non_exhaustive()
    }
}

pub(super) type AttributionStepFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    (Value, Option<gap_transport::RuntimeExecAttribution>),
                    (GapError, Option<gap_transport::RuntimeExecAttribution>),
                >,
            > + Send
            + 'a,
    >,
>;

impl GatewayGapqlStepRunner {
    /// Creates a new runner backed by the shared `engine` slot.
    #[must_use]
    pub fn new(
        engine: Arc<OnceLock<Arc<TransportEngine>>>,
        snapshot_handle: Arc<SnapshotHandle>,
    ) -> Self {
        Self {
            engine,
            snapshot_handle,
            runtime_tracker: Arc::new(TaskStepRuntimeTracker::default()),
        }
    }

    /// Attaches a shared [`TaskStepRuntimeTracker`] for runtime step provenance, taint, and receipt recording.
    #[must_use]
    pub fn with_runtime_tracker(mut self, tracker: Arc<TaskStepRuntimeTracker>) -> Self {
        self.runtime_tracker = tracker;
        self
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn run_gapql_foreach_inner<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id_opt: Option<TaskId>,
        step_id: &'a str,
        document: &'a str,
        base_variables: &'a Value,
        item_vars: &'a [BTreeMap<String, Value>],
        context_id: Option<&'a str>,
        bound_vars: &'a [String],
        cancel: CancellationToken,
    ) -> TaskFuture<'a, Value> {
        let engine_opt = self.engine.get().cloned();
        let snap = gap_transport::engine::scope_snapshot_to_tenant(
            self.snapshot_handle.pin(),
            &ctx.principal.tenant,
        );
        let base_map = base_variables.as_object().cloned().unwrap_or_default();
        let items = item_vars.to_vec();
        let step_id_owned = step_id.to_owned();
        let doc = document.to_owned();
        let explicit_ctx_id = context_id.map(str::to_owned);
        let bound_vars_owned = bound_vars.to_vec();
        let step_ctx = RequestContext::try_new(
            uuid::Uuid::now_v7(),
            ctx.tenant.clone(),
            ctx.principal.clone(),
            ctx.deadline,
            ctx.budget,
            ctx.trace.clone(),
            ctx.hop,
            ctx.idempotency_key.clone(),
            snap.clone(),
        )
        .unwrap_or_else(|_| ctx.clone());

        Box::pin(async move {
            let Some(engine) = engine_opt else {
                return Err(GapError::new(
                    ErrorCode::Internal,
                    "transport engine not yet bound to GapqlStepRunner",
                ));
            };
            let state = engine.state();

            let resolved_doc = if let Some(pid) = doc.strip_prefix("persisted:") {
                let parsed_pid = gap_ql::PersistedOperationId::parse(pid).map_err(|_| {
                    GapError::new(
                        ErrorCode::PersistedOperationNotFound,
                        format!("invalid persistedOperationId `{pid}`"),
                    )
                })?;
                state
                    .persisted_store
                    .get_document(&parsed_pid)
                    .ok_or_else(|| {
                        GapError::new(
                            ErrorCode::PersistedOperationNotFound,
                            format!("persistedOperationId `{pid}` was not found"),
                        )
                    })?
            } else if let Some(op_name) = doc.strip_prefix("op:") {
                let mut sample_vars = base_map.clone();
                if let Some(first_item) = items.first() {
                    for (k, v) in first_item {
                        sample_vars.insert(k.clone(), v.clone());
                    }
                }
                build_operation_gapql_document(&snap, op_name, &sample_vars)?
            } else {
                doc
            };

            let mut sample_vars = base_map.clone();
            if let Some(first_item) = items.first() {
                for (k, v) in first_item {
                    sample_vars.insert(k.clone(), v.clone());
                }
            }
            let limits = &state.config.limits;
            gap_ql::check_request_body_size(resolved_doc.as_bytes(), limits)?;
            let parsed_ast =
                gap_ql::parse_executable_ast(&resolved_doc, "task_step_foreach.graphql").map_err(
                    |mut errs| {
                        if errs.is_empty() {
                            GapError::new(ErrorCode::ValidationError, "document parse failed")
                        } else {
                            errs.swap_remove(0)
                        }
                    },
                )?;
            if items.is_empty() {
                gap_ql::check_variable_map_size(base_map.len(), limits)?;
                gap_ql::check_ast_with_vars_pre_validation_limits_at_depth_opts(
                    &parsed_ast,
                    Some(&base_map),
                    limits,
                    1,
                    false,
                )?;
            } else {
                for item in &items {
                    let mut item_vars = base_map.clone();
                    for (k, v) in item {
                        item_vars.insert(k.clone(), v.clone());
                    }
                    gap_ql::check_variable_map_size(item_vars.len(), limits)?;
                    gap_ql::check_ast_with_vars_pre_validation_limits_at_depth_opts(
                        &parsed_ast,
                        Some(&item_vars),
                        limits,
                        1,
                        false,
                    )?;
                }
            }
            let promote_vars: BTreeSet<String> = bound_vars_owned
                .iter()
                .filter(|v| {
                    sample_vars
                        .get(v.as_str())
                        .is_some_and(|val| !val.is_null())
                })
                .cloned()
                .collect();
            let validation_ast = if promote_vars.is_empty() {
                parsed_ast
            } else {
                let promote_set: BTreeSet<&str> = promote_vars.iter().map(String::as_str).collect();
                gap_ql::promote_bound_vars_non_null_in_ast(&parsed_ast, &promote_set)
            };

            let policy = state.policy_store.as_ref().map(|ps| ps.pin());
            let mut authz_ctx = AuthzContext::minimal(ctx.principal.tenant.clone());
            authz_ctx.hop = i64::from(ctx.hop);
            authz_ctx.scopes = ctx.principal.scopes.clone();

            let valid_schema =
                apollo_compiler::validation::Valid::assume_valid_ref(snap.schema.as_ref());
            let validated = if let Some(ref pol) = policy {
                let vis = gap_transport::m8_runtime::RequestPolicyVisibility::new(
                    &snap,
                    pol,
                    &ctx.principal,
                    &authz_ctx,
                )
                .with_execution(true);
                gap_ql::validate_ast_with_visibility(
                    valid_schema,
                    &validation_ast,
                    None,
                    &sample_vars,
                    &vis,
                )
            } else {
                gap_ql::validate_ast_with_visibility(
                    valid_schema,
                    &validation_ast,
                    None,
                    &sample_vars,
                    &gap_ql::AllowAllVisibility::default(),
                )
            }
            .map_err(|mut errs| {
                if errs.is_empty() {
                    GapError::new(ErrorCode::ValidationError, "document validation failed")
                } else {
                    errs.swap_remove(0)
                }
            })?;
            gap_ql::enforce_operation_limits_with_store(
                &validated,
                resolved_doc.len(),
                sample_vars.len(),
                limits,
                Some(state.persisted_store.as_ref()),
            )?;

            let mut foreach_var_types = BTreeMap::new();
            if let Some(op) = validated.operation() {
                for vd in &op.variables {
                    foreach_var_types.insert(vd.name.as_str().to_owned(), vd.ty.to_string());
                }
            }

            let plan_cfg = gap_plan::planner::PlanConfig {
                limits: limits.clone(),
                cost_model: gap_ql::CostModelConfig::default(),
                request_budget_cost_units: None,
            };
            let plan = gap_plan::planner::plan(&snap, &validated, &plan_cfg)?;

            let max_fanout = usize::try_from(limits.max_pipeline_fanout).unwrap_or(usize::MAX);
            if items.len() > max_fanout {
                return Err(GapError::new(
                    ErrorCode::ComplexityExceeded,
                    format!(
                        "step `{step_id_owned}` FOREACH_ITEM fanout {} exceeds max_pipeline_fanout {} (FLOW-005)",
                        items.len(),
                        limits.max_pipeline_fanout
                    ),
                ));
            }
            let effective_fanout = u64::try_from(items.len().max(1)).unwrap_or(u64::MAX);
            let total_foreach_cost = plan.cost.planned_cost.saturating_mul(effective_fanout);
            let max_cost_units = u64::from(limits.max_cost_units);
            if total_foreach_cost > max_cost_units {
                return Err(GapError::new(
                    ErrorCode::ComplexityExceeded,
                    format!(
                        "planned FOREACH_ITEM cost {total_foreach_cost} exceeds maximum {max_cost_units}"
                    ),
                ));
            }

            let mut runtime_record =
                collect_gapql_foreach_runtime_record(&snap, &resolved_doc, &base_map, &items);
            if let Some(ref pol) = policy {
                filter_runtime_record_denied_ops(
                    &snap,
                    pol.as_ref(),
                    &ctx.principal,
                    &authz_ctx,
                    &resolved_doc,
                    &mut runtime_record,
                );
            }

            let current_registry = state.current_registry();
            let mut deps = state
                .pipeline_deps
                .clone()
                .unwrap_or_else(|| PipelineRuntimeDeps::new(Arc::clone(&current_registry)));
            deps.registry = current_registry;
            deps.clock = Arc::clone(&state.clock);
            deps.redactor = Arc::clone(&state.redactor);
            deps.secret_redactor = Arc::clone(&state.secret_redactor);
            deps.policy = policy.or(deps.policy);
            deps.session_risk = Some(Arc::clone(&state.session_risk));
            if deps.decision_logger.is_none() {
                deps.decision_logger = state.decision_logger.clone();
            }

            let executor = PipelineExecutor::new(deps);
            match executor
                .execute_foreach_plan_step_with_limits(
                    &step_ctx,
                    &step_id_owned,
                    Arc::new(plan),
                    base_map,
                    &items,
                    &foreach_var_types,
                    explicit_ctx_id.as_deref(),
                    state.config.limits.allow_per_key_fallback,
                    state.config.exec,
                    max_fanout,
                    cancel,
                )
                .await
            {
                Ok(val) => {
                    if let Some(task_id) = task_id_opt {
                        self.runtime_tracker.record_step(
                            &step_ctx.tenant_scope(),
                            task_id,
                            &step_id_owned,
                            runtime_record,
                        );
                    }
                    Ok(val)
                }
                Err(err) => {
                    if !matches!(
                        err.code(),
                        ErrorCode::ValidationError
                            | ErrorCode::Forbidden
                            | ErrorCode::ApprovalRequired
                            | ErrorCode::OperationNotAllowed
                            | ErrorCode::Cancelled
                            | ErrorCode::ComplexityExceeded
                            | ErrorCode::JoinNotBatchable
                            | ErrorCode::JoinLimitExceeded
                            | ErrorCode::PersistedOperationNotFound
                            | ErrorCode::BranchQuarantined
                            | ErrorCode::BranchUnavailable
                    ) && let Some(task_id) = task_id_opt
                    {
                        self.runtime_tracker.record_step(
                            &step_ctx.tenant_scope(),
                            task_id,
                            &step_id_owned,
                            runtime_record,
                        );
                    }
                    Err(err)
                }
            }
        })
    }
}

pub(super) struct StepRunnerMutationTarget {
    pub(super) registry: Arc<ConnectorRegistry>,
    pub(super) branch_uid: BranchUid,
}

impl MutationTarget for StepRunnerMutationTarget {
    fn mutate(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> Pin<Box<dyn std::future::Future<Output = NgcResult<MutateResponse>> + Send + '_>> {
        let uid = self.branch_uid;
        Box::pin(async move {
            match self.registry.call_mutate(&uid, request, scope).await {
                Ok(resp) => Ok(resp),
                Err(BranchQueryError::Connector(info)) => Err(info),
                Err(BranchQueryError::Registry(ge)) => Err(NgcErrorInfo::new(
                    NgcErrorCode::Unavailable,
                    ge.message().to_owned(),
                )),
            }
        })
    }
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

pub(super) fn find_branch_op<'a>(
    snapshot: &'a Snapshot,
    op_name: &str,
    required_kind: Option<OpKind>,
) -> Option<(&'a BranchDescriptor, &'a OperationDescriptor)> {
    let op = op_name.trim();
    if op.is_empty() {
        return None;
    }
    for bd in snapshot.branches.values() {
        if let Some(od) = bd.operations.iter().find(|o| {
            required_kind.is_none_or(|k| o.kind == k) && submit_task_branch_op_matches(bd, o, op)
        }) {
            return Some((bd, od));
        }
    }
    None
}

pub(super) fn build_default_selection_set(
    schema: &apollo_compiler::Schema,
    ty_name: &str,
    depth: usize,
) -> Option<String> {
    if depth > 2 {
        return None;
    }
    match schema.types.get(ty_name)? {
        apollo_compiler::schema::ExtendedType::Scalar(_)
        | apollo_compiler::schema::ExtendedType::Enum(_) => None,
        apollo_compiler::schema::ExtendedType::Object(obj) => {
            let mut fields = Vec::new();
            for (fname, fdef) in &obj.fields {
                let name = fname.as_str();
                if name.starts_with("__") || fdef.arguments.iter().any(|a| a.ty.is_non_null()) {
                    continue;
                }
                let child_ty = fdef.ty.inner_named_type().as_str();
                if let Some(sub_sel) = build_default_selection_set(schema, child_ty, depth + 1) {
                    fields.push(format!("{name} {sub_sel}"));
                } else if matches!(
                    schema.types.get(child_ty),
                    Some(
                        apollo_compiler::schema::ExtendedType::Scalar(_)
                            | apollo_compiler::schema::ExtendedType::Enum(_)
                    )
                ) {
                    fields.push(name.to_owned());
                }
            }
            if fields.is_empty() {
                Some("{ __typename }".to_owned())
            } else {
                Some(format!("{{ {} }}", fields.join(" ")))
            }
        }
        apollo_compiler::schema::ExtendedType::Interface(_)
        | apollo_compiler::schema::ExtendedType::Union(_) => Some("{ __typename }".to_owned()),
        _ => None,
    }
}

pub(super) fn build_operation_gapql_document(
    snapshot: &Snapshot,
    op_name: &str,
    vars: &Map<String, Value>,
) -> GapResult<String> {
    let op_name = op_name.trim();
    let Some((bd, od)) = find_branch_op(snapshot, op_name, None) else {
        return Err(GapError::new(
            ErrorCode::UnknownField,
            format!("unknown task step operation `{op_name}`"),
        ));
    };
    let (op_prefix, parent_ty) = match od.kind {
        OpKind::Query => ("query", "Query"),
        OpKind::Mutation => ("mutation", "Mutation"),
        OpKind::Subscription | OpKind::Task => {
            return Err(GapError::new(
                ErrorCode::UnsupportedFeature,
                format!("unsupported task step operation kind `{op_name}`"),
            ));
        }
    };
    let underscored = format!("{}_{}", bd.id.as_str(), od.id.name());
    let (root_field, field_def) = match snapshot.schema.types.get(parent_ty) {
        Some(apollo_compiler::schema::ExtendedType::Object(o)) => {
            if let Some(f) = o.fields.get(underscored.as_str()) {
                (underscored, f)
            } else if let Some(f) = o.fields.get(od.id.name()) {
                (od.id.name().to_owned(), f)
            } else {
                return Err(GapError::new(
                    ErrorCode::UnknownField,
                    format!(
                        "operation `{parent_ty}.{}` missing from schema",
                        od.id.name()
                    ),
                ));
            }
        }
        _ => {
            return Err(GapError::new(
                ErrorCode::UnknownField,
                format!(
                    "operation `{parent_ty}.{}` missing from schema",
                    od.id.name()
                ),
            ));
        }
    };

    for key in vars.keys() {
        if !field_def
            .arguments
            .iter()
            .any(|arg| arg.name.as_str() == key.as_str())
        {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "variable `{key}` is not declared on operation `{op_name}` (FLOW-003, FLOW-004, GQL-002)"
                ),
            ));
        }
    }

    let mut var_decls = Vec::new();
    let mut arg_binds = Vec::new();
    for arg_def in &field_def.arguments {
        let aname = arg_def.name.as_str();
        if vars.contains_key(aname) {
            var_decls.push(format!("${aname}: {}", arg_def.ty));
            arg_binds.push(format!("{aname}: ${aname}"));
        }
    }
    let var_clause = if var_decls.is_empty() {
        String::new()
    } else {
        format!("({})", var_decls.join(", "))
    };
    let arg_clause = if arg_binds.is_empty() {
        String::new()
    } else {
        format!("({})", arg_binds.join(", "))
    };
    let sel_clause = build_default_selection_set(
        &snapshot.schema,
        field_def.ty.inner_named_type().as_str(),
        0,
    )
    .map(|s| format!(" {s}"))
    .unwrap_or_default();

    Ok(format!(
        "{op_prefix}{var_clause} {{ {root_field}{arg_clause}{sel_clause} }}"
    ))
}

pub(super) fn extract_compensation_token_from_vars(vars: &Map<String, Value>) -> Option<String> {
    fn search_val(v: &Value, depth: usize) -> Option<String> {
        if depth > 3 {
            return None;
        }
        let obj = v.as_object()?;
        for key in ["compensation_token", "compensationToken"] {
            if let Some(s) = obj.get(key).and_then(Value::as_str) {
                return Some(s.to_owned());
            }
        }
        for child in obj.values() {
            if let Some(found) = search_val(child, depth + 1) {
                return Some(found);
            }
        }
        obj.get("id").and_then(Value::as_str).map(str::to_owned)
    }
    vars.get("originalResult").and_then(|v| search_val(v, 0))
}

pub(super) fn build_task_compensation_arguments(
    schema: &apollo_compiler::Schema,
    root_field: &str,
    compensation_token: Option<&str>,
    step_id: &str,
    original_result: Option<&Value>,
) -> Value {
    let mut_ty = schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let Some(apollo_compiler::schema::ExtendedType::Object(obj)) = schema.types.get(mut_ty) else {
        return json!({});
    };
    let Some(field_def) = obj.fields.get(root_field) else {
        return json!({});
    };
    if field_def.arguments.is_empty() {
        return json!({});
    }
    if let Some(input_arg) = field_def
        .arguments
        .iter()
        .find(|a| a.name.as_str() == "input")
    {
        let input_ty_name = input_arg.ty.inner_named_type().as_str();
        let mut key_name = "compensation_token";
        if let Some(apollo_compiler::schema::ExtendedType::InputObject(inp_obj)) =
            schema.types.get(input_ty_name)
            && !inp_obj.fields.contains_key("compensation_token")
            && inp_obj.fields.contains_key("compensationToken")
        {
            key_name = "compensationToken";
        }
        return json!({
            "input": {
                key_name: compensation_token,
            }
        });
    }
    let mut out = Map::new();
    for arg in &field_def.arguments {
        match arg.name.as_str() {
            "compensation_token" | "compensationToken" | "id" => {
                if let Some(tok) = compensation_token {
                    out.insert(arg.name.as_str().to_owned(), Value::String(tok.to_owned()));
                }
            }
            "stepId" => {
                out.insert("stepId".to_owned(), Value::String(step_id.to_owned()));
            }
            "originalResult" => {
                if let Some(res) = original_result {
                    out.insert("originalResult".to_owned(), res.clone());
                }
            }
            _ => {}
        }
    }
    Value::Object(out)
}

pub(super) fn executed_record_from_attribution(
    snapshot: &Snapshot,
    attr: gap_transport::RuntimeExecAttribution,
) -> ExecutedStepRuntimeRecord {
    let mut bindings = BTreeMap::new();
    let mut risk_metadata = Vec::new();
    let cls = if attr.taint.sensitive_access {
        "pii".to_owned()
    } else {
        "normal".to_owned()
    };
    for b in attr.branches {
        let trust = snapshot
            .branches
            .values()
            .find(|bd| bd.id.as_str() == b.branch_id)
            .map_or_else(
                || match b.trust_tier.as_str() {
                    "T2" => TrustTier::T2,
                    "T1" => TrustTier::T1,
                    _ => TrustTier::T0,
                },
                |bd| bd.trust,
            );
        risk_metadata.push((trust, cls.clone()));
        bindings
            .entry((b.branch_id.clone(), b.operation_id.clone()))
            .or_insert(b);
    }
    if risk_metadata.is_empty() && attr.taint.sensitive_access {
        risk_metadata.push((TrustTier::T0, "pii".to_owned()));
    }
    ExecutedStepRuntimeRecord {
        bindings,
        taint: attr.taint,
        risk_metadata,
        has_mutation_op: attr.has_mutation_op,
    }
}

impl GatewayGapqlStepRunner {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_gapql_inner<'a>(
        &'a self,
        ctx: &'a RequestContext,
        document: &'a str,
        variables: &'a Value,
        context_id: Option<&'a str>,
        approval_proof: Option<&'a ApprovalProof>,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, Value> {
        let fut = self.run_gapql_inner_with_attribution(
            ctx,
            document,
            variables,
            context_id,
            approval_proof,
            cancel,
        );
        Box::pin(async move {
            match fut.await {
                Ok((val, _)) => Ok(val),
                Err((err, _)) => Err(err),
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_gapql_inner_with_attribution<'a>(
        &'a self,
        ctx: &'a RequestContext,
        document: &'a str,
        variables: &'a Value,
        context_id: Option<&'a str>,
        approval_proof: Option<&'a ApprovalProof>,
        cancel: CancellationToken,
    ) -> AttributionStepFuture<'a> {
        self.run_gapql_inner_with_attribution_and_bindings(
            ctx,
            document,
            variables,
            context_id,
            approval_proof,
            &BTreeSet::new(),
            cancel,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_gapql_inner_with_attribution_and_bindings<'a>(
        &'a self,
        ctx: &'a RequestContext,
        document: &'a str,
        variables: &'a Value,
        context_id: Option<&'a str>,
        approval_proof: Option<&'a ApprovalProof>,
        promote_non_null_vars: &BTreeSet<String>,
        cancel: CancellationToken,
    ) -> AttributionStepFuture<'a> {
        let engine_opt = self.engine.get().cloned();
        let snap = gap_transport::engine::scope_snapshot_to_tenant(
            self.snapshot_handle.pin(),
            &ctx.principal.tenant,
        );
        let vars = variables.as_object().cloned().unwrap_or_default();
        let mut step_ctx = RequestContext::try_new(
            uuid::Uuid::now_v7(),
            ctx.tenant.clone(),
            ctx.principal.clone(),
            ctx.deadline,
            ctx.budget,
            ctx.trace.clone(),
            ctx.hop,
            ctx.idempotency_key.clone(),
            snap.clone(),
        )
        .unwrap_or_else(|_| ctx.clone());
        step_ctx.hop = ctx.hop;
        let doc = document.to_owned();
        let explicit_ctx_id = context_id.map(str::to_owned);
        let proof_owned = approval_proof.cloned();
        let promote_owned = promote_non_null_vars.clone();

        Box::pin(async move {
            let Some(engine) = engine_opt else {
                return Err((
                    GapError::new(
                        ErrorCode::Internal,
                        "transport engine not yet bound to GapqlStepRunner",
                    ),
                    None,
                ));
            };

            if let Some(comp_op) = doc.strip_prefix("compensate:") {
                let Some((bd, od)) = find_branch_op(&snap, comp_op, Some(OpKind::Mutation)) else {
                    return Err((
                        GapError::new(
                            ErrorCode::UnknownField,
                            format!("unknown compensation operation `{comp_op}`"),
                        ),
                        None,
                    ));
                };
                let state = engine.state();
                let Some(ref deps) = state.pipeline_deps else {
                    return Err((
                        GapError::new(
                            ErrorCode::UnsupportedFeature,
                            "mutation pipeline dependencies are not configured",
                        ),
                        None,
                    ));
                };
                let policy = if let Some(ref ps) = state.policy_store {
                    ps.pin()
                } else if let Some(ref p) = deps.policy {
                    Arc::clone(p)
                } else {
                    Arc::new(CompiledPolicySet::default_builtin().map_err(|e| (e, None))?)
                };
                let idempotency = deps.idempotency.clone().unwrap_or_else(|| {
                    Arc::new(
                        gap_store::idempotency::InMemoryIdempotencyStore::with_clock(Arc::clone(
                            &state.clock,
                        )),
                    )
                });
                let audit = deps
                    .audit
                    .clone()
                    .unwrap_or_else(|| Arc::new(gap_store::audit::InMemoryAuditLog::new()));
                let verifying_key = deps
                    .approval_gate
                    .as_ref()
                    .and_then(|g| g.verifying_key().ok());
                let mut_pipeline = MutationPipeline::new(MutationPipelineConfig {
                    clock: Arc::clone(&state.clock),
                    policy,
                    idempotency,
                    audit,
                    approval_gate: deps.approval_gate.clone(),
                    approval_verifying_key: verifying_key,
                    approval_replay_guard: Arc::clone(&deps.approval_replay_guard),
                });

                let step_id = vars.get("stepId").and_then(Value::as_str).unwrap_or("step");
                let forward_was_noop = match vars.get("originalResult") {
                    Some(Value::Null) => true,
                    Some(Value::Object(m)) => m.keys().all(|k| k == "__typename"),
                    _ => false,
                };
                if forward_was_noop {
                    return Ok((
                        json!({
                            "skipped": true,
                            "reason": "forward_step_noop",
                        }),
                        None,
                    ));
                }
                let comp_token = extract_compensation_token_from_vars(&vars);
                let comp_args = build_task_compensation_arguments(
                    &snap.schema,
                    od.id.name(),
                    comp_token.as_deref(),
                    step_id,
                    vars.get("originalResult"),
                );

                let mut comp_res = ResourceAttributes::operation(
                    od.id.as_str(),
                    ctx.principal.tenant.clone(),
                    bd.id.as_str(),
                    bd.trust,
                    od.side_effect.level,
                );
                comp_res.status = bd.status;
                comp_res.group = od.group.to_string();
                if let Some(apollo_compiler::schema::ExtendedType::Object(mut_obj)) =
                    snap.schema.types.get("Mutation")
                    && let Some(fd) = mut_obj.fields.get(od.id.name())
                {
                    comp_res.classification = mutation_field_classification(&snap.schema, fd);
                }

                // Match `TransportEngine::run` (`facade:{tenant}:{principal}`) or explicit `contextId`
                // so post-step `T2` taint recorded by forward task steps propagates to compensation
                // (`FLOW-008`, `FLOW-011`).
                let fallback_ctx = derive_fallback_context_id(
                    &ctx.principal.tenant,
                    &ctx.principal.id,
                    &format!("facade:{}:{}", ctx.tenant.as_str(), ctx.principal.id),
                );
                let effective_ctx_id = explicit_ctx_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&fallback_ctx);
                let comp_contrib = ActionRiskContribution {
                    ingests_untrusted: bd.trust == TrustTier::T2,
                    accesses_sensitive: ActionRiskContribution::is_sensitive_classification(
                        &comp_res.classification,
                    ),
                    side_effect: od.side_effect.level,
                };
                let (mut authz_ctx, assessment) = state.session_risk.authz_context_for_principal(
                    &ctx.principal,
                    effective_ctx_id,
                    comp_contrib,
                    false,
                );
                if assessment.effective_flags.a_ingested_untrusted {
                    authz_ctx.tainted_dataflow = true;
                }
                authz_ctx.hop = i64::from(ctx.hop);
                authz_ctx.scopes = ctx.principal.scopes.clone();
                authz_ctx.is_compensation = true;

                let four_eyes = state.receipt_config.four_eyes_mutations
                    || authz_ctx.tainted_dataflow
                    || authz_ctx.risk_score >= 100
                    || matches!(
                        od.side_effect.level,
                        SideEffectLevel::Irreversible | SideEffectLevel::Unknown
                    );
                let comp_base = ctx
                    .idempotency_key
                    .as_ref()
                    .map_or_else(|| ctx.request_id.to_string(), |k| k.as_str().to_owned());
                let comp_idem_key = Some(gap_exec::mutate::bound_idempotency_key(
                    &comp_base,
                    &format!("comp:{step_id}"),
                ));
                let deadline_ms = u64::try_from(
                    ctx.deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_millis()
                        .max(1),
                )
                .unwrap_or(30_000);
                let comp_req = MutationExecutionRequest {
                    tenant_scope: ctx.principal.tenant.scope(),
                    request_id: format!("{}:comp:{step_id}", ctx.request_id),
                    principal: ctx.principal.clone(),
                    delegators: builtin_delegators(&ctx.principal),
                    resource: comp_res,
                    authz_context: authz_ctx,
                    target_branch: bd.id.as_str().to_owned(),
                    operation: od.id.as_str().to_owned(),
                    arguments: comp_args,
                    side_effect: od.side_effect.level,
                    compensate_operation: None,
                    connector_supports_idempotency: bd.capabilities.idempotency,
                    connector_supports_dry_run: false,
                    dry_run: false,
                    four_eyes,
                    idempotency_key: comp_idem_key,
                    approval_proof: None,
                    auto_approve_policies: deps.auto_approve_policies.clone(),
                    deadline_ms,
                    remaining_cost_units: None,
                    is_compensation: true,
                    approval_claim: None,
                    cancel: cancel.clone(),
                };
                let target = StepRunnerMutationTarget {
                    registry: state.current_registry(),
                    branch_uid: bd.uid,
                };
                return match mut_pipeline.execute(comp_req, &target).await {
                    Ok(MutationExecutionResult::Applied { result, .. }) => Ok((result, None)),
                    Ok(MutationExecutionResult::DryRun { dry_run_report, .. }) => {
                        Ok((dry_run_report, None))
                    }
                    Ok(
                        MutationExecutionResult::ApprovalRequired { .. }
                        | MutationExecutionResult::ApprovalDeferred,
                    ) => Err((
                        GapError::new(
                            ErrorCode::ApprovalRequired,
                            "compensation requires human approval",
                        ),
                        None,
                    )),
                    Err(err) => Err((err, None)),
                };
            }

            let mut req = if let Some(pid) = doc.strip_prefix("persisted:") {
                let mut ext = Map::new();
                ext.insert(
                    "persistedQuery".to_owned(),
                    json!({ "version": 1, "sha256Hash": pid }),
                );
                GraphqlRequest {
                    query: None,
                    operation_name: None,
                    variables: vars,
                    extensions: ext,
                }
            } else if let Some(op_name) = doc.strip_prefix("op:") {
                let built_doc =
                    build_operation_gapql_document(&snap, op_name, &vars).map_err(|e| (e, None))?;
                GraphqlRequest {
                    query: Some(built_doc),
                    operation_name: None,
                    variables: vars,
                    extensions: Map::new(),
                }
            } else {
                GraphqlRequest {
                    query: Some(doc),
                    operation_name: None,
                    variables: vars,
                    extensions: Map::new(),
                }
            };
            if let Some(ref cid) = explicit_ctx_id
                && !cid.is_empty()
            {
                let gap_entry = req
                    .extensions
                    .entry("gap".to_owned())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Value::Object(gap_map) = gap_entry {
                    gap_map.insert("contextId".to_owned(), Value::String(cid.clone()));
                }
            }
            if let Some(ref proof) = proof_owned {
                let gap_entry = req
                    .extensions
                    .entry("gap".to_owned())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Value::Object(gap_map) = gap_entry {
                    let decided_at_json = proof.decided_at.as_ref().map_or(Value::Null, |ts| {
                        json!({
                            "seconds": ts.seconds,
                            "nanos": ts.nanos,
                        })
                    });
                    gap_map.insert(
                        "approval".to_owned(),
                        json!({
                            "approvalId": proof.approval_id,
                            "decidedBy": proof.decided_by,
                            "decidedAt": decided_at_json,
                            "signature": proof.signature,
                        }),
                    );
                }
            }

            let fut =
                engine.execute_task_step_with_runtime_attribution(&step_ctx, req, &promote_owned);
            let (resp, attr) = tokio::select! {
                _ = cancel.cancelled() => {
                    return Err((GapError::new(ErrorCode::Cancelled, "task step cancelled"), None));
                }
                r = fut => r,
            };
            fn json_is_all_null(val: &Value) -> bool {
                match val {
                    Value::Null => true,
                    Value::Object(map) => map.values().all(json_is_all_null),
                    _ => false,
                }
            }
            let all_null_data = resp.data.as_ref().is_none_or(json_is_all_null);
            if !resp.errors.is_empty() && all_null_data {
                let first = resp
                    .errors
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| GapError::new(ErrorCode::Internal, "step failed"));
                return Err((first, attr));
            }
            Ok((resp.data.unwrap_or(Value::Null), attr))
        })
    }
}

impl GapqlStepRunner for GatewayGapqlStepRunner {
    fn run_gapql<'a>(
        &'a self,
        ctx: &'a RequestContext,
        document: &'a str,
        variables: &'a Value,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, Value> {
        self.run_gapql_inner(ctx, document, variables, None, None, cancel)
    }

    fn run_gapql_with_context<'a>(
        &'a self,
        ctx: &'a RequestContext,
        document: &'a str,
        variables: &'a Value,
        context_id: Option<&'a str>,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, Value> {
        self.run_gapql_inner(ctx, document, variables, context_id, None, cancel)
    }

    fn run_gapql_for_task_step<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: TaskId,
        step_id: &'a str,
        document: &'a str,
        variables: &'a Value,
        context_id: Option<&'a str>,
        approval_proof: Option<&'a ApprovalProof>,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, TaskStepExecutionOutcome> {
        self.run_gapql_for_task_step_with_ancestors(
            ctx,
            task_id,
            step_id,
            document,
            variables,
            context_id,
            approval_proof,
            &[],
            false,
            cancel,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn run_gapql_for_task_step_with_ancestors<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: TaskId,
        step_id: &'a str,
        document: &'a str,
        variables: &'a Value,
        context_id: Option<&'a str>,
        approval_proof: Option<&'a ApprovalProof>,
        ancestor_steps: &'a [TaskStepSpec],
        has_dataflow_binding: bool,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, TaskStepExecutionOutcome> {
        self.run_gapql_for_task_step_with_bindings(
            ctx,
            task_id,
            step_id,
            document,
            variables,
            context_id,
            approval_proof,
            ancestor_steps,
            &[],
            has_dataflow_binding,
            cancel,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn run_gapql_for_task_step_with_bindings<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: TaskId,
        step_id: &'a str,
        document: &'a str,
        variables: &'a Value,
        context_id: Option<&'a str>,
        approval_proof: Option<&'a ApprovalProof>,
        ancestor_steps: &'a [TaskStepSpec],
        bound_vars: &'a [String],
        has_dataflow_binding: bool,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, TaskStepExecutionOutcome> {
        if document.starts_with("compensate:") {
            let fut =
                self.run_gapql_inner(ctx, document, variables, context_id, approval_proof, cancel);
            return Box::pin(async move { Ok(TaskStepExecutionOutcome::Completed(fut.await?)) });
        }

        let engine_opt = self.engine.get().cloned();
        let snap = gap_transport::engine::scope_snapshot_to_tenant(
            self.snapshot_handle.pin(),
            &ctx.principal.tenant,
        );
        let vars = variables.as_object().cloned().unwrap_or_default();
        let doc = document.to_owned();
        if engine_opt.is_none()
            && !doc.starts_with("persisted:")
            && !doc.starts_with("op:")
            && let Err(err) = gap_ql::check_raw_gapql_with_vars_pre_validation_limits_at_depth_opts(
                &doc,
                Some(&vars),
                &gap_core::config::LimitsConfig::default(),
                1,
                false,
            )
        {
            return Box::pin(async move { Err(err) });
        }
        let step_id_owned = step_id.to_owned();
        let explicit_ctx_id = context_id.map(str::to_owned);
        let ctx_owned = ctx.clone();
        let proof_owned = approval_proof.cloned();
        let ancestors_owned = ancestor_steps.to_vec();
        let promote_non_null_vars: BTreeSet<String> = bound_vars
            .iter()
            .filter(|v| vars.get(v.as_str()).is_some_and(|val| !val.is_null()))
            .cloned()
            .collect();

        Box::pin(async move {
            let fallback_ctx = derive_fallback_context_id(
                &ctx_owned.principal.tenant,
                &ctx_owned.principal.id,
                &format!(
                    "facade:{}:{}",
                    ctx_owned.tenant.as_str(),
                    ctx_owned.principal.id
                ),
            );
            let effective_ctx_id = explicit_ctx_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&fallback_ctx);
            let mut pending_risk_commits: Vec<PipelineStepRiskInput> = Vec::new();
            let mut runtime_record_opt: Option<ExecutedStepRuntimeRecord> = None;

            if let Some(ref engine) = engine_opt {
                let state = engine.state();
                let resolved_doc_opt = if let Some(pid) = doc.strip_prefix("persisted:") {
                    gap_ql::PersistedOperationId::parse(pid)
                        .ok()
                        .and_then(|parsed_pid| state.persisted_store.get_document(&parsed_pid))
                } else if let Some(op_name) = doc.strip_prefix("op:") {
                    build_operation_gapql_document(&snap, op_name, &vars).ok()
                } else {
                    Some(doc.clone())
                };

                if let Some(ref resolved_doc) = resolved_doc_opt {
                    gap_ql::check_raw_gapql_with_vars_pre_validation_limits_at_depth_opts(
                        resolved_doc,
                        Some(&vars),
                        &state.config.limits,
                        1,
                        false,
                    )?;
                    let valid_schema =
                        apollo_compiler::validation::Valid::assume_valid_ref(snap.schema.as_ref());
                    let validation_ast_opt = if let Ok(ast_doc) =
                        gap_ql::parse_executable_ast(resolved_doc, "task_step.graphql")
                    {
                        gap_ql::check_ast_for_nested_pipeline_or_task(&ast_doc)?;
                        if promote_non_null_vars.is_empty() {
                            Some(ast_doc)
                        } else {
                            let promote_set: BTreeSet<&str> =
                                promote_non_null_vars.iter().map(String::as_str).collect();
                            Some(gap_ql::promote_bound_vars_non_null_in_ast(
                                &ast_doc,
                                &promote_set,
                            ))
                        }
                    } else {
                        None
                    };
                    if let Some(ref validation_ast) = validation_ast_opt
                        && let Ok(validated) = gap_ql::validate_ast_with_visibility(
                            valid_schema,
                            validation_ast,
                            None,
                            &vars,
                            &gap_ql::AllowAllVisibility::default(),
                        )
                        && let Some(op) = validated.operation()
                    {
                        let coerced_vars = match serde_json::to_value(&*validated.coerced_variables)
                        {
                            Ok(Value::Object(m)) => m,
                            _ => vars.clone(),
                        };
                        let coerced_val = Value::Object(coerced_vars.clone());
                        let mut runtime_rec = ExecutedStepRuntimeRecord::default();
                        let step_policy =
                            state.policy_store.as_ref().map(|ps| ps.pin()).or_else(|| {
                                state.pipeline_deps.as_ref().and_then(|d| d.policy.clone())
                            });
                        let mut step_authz_ctx =
                            AuthzContext::minimal(ctx_owned.principal.tenant.clone());
                        step_authz_ctx.hop = i64::from(ctx_owned.hop);
                        step_authz_ctx.scopes = ctx_owned.principal.scopes.clone();
                        collect_gapql_task_step_bindings_with_authz(
                            &snap,
                            resolved_doc,
                            &coerced_val,
                            &[],
                            step_policy
                                .as_deref()
                                .map(|p| (p, &ctx_owned.principal, &step_authz_ctx)),
                            &mut runtime_rec.bindings,
                            &mut runtime_rec.taint,
                            &mut runtime_rec.has_mutation_op,
                        );
                        collect_gapql_risk_metadata_with_bindings(
                            &snap,
                            resolved_doc,
                            &coerced_val,
                            &[],
                            &mut runtime_rec.risk_metadata,
                        );
                        runtime_record_opt = Some(runtime_rec);

                        if op.operation_type == apollo_compiler::executable::OperationType::Mutation
                        {
                            let mut mut_fields = Vec::new();
                            let mut visited_frags = BTreeSet::new();
                            collect_selection_fields(
                                &validated,
                                &op.selection_set.selections,
                                &coerced_vars,
                                &mut visited_frags,
                                &mut mut_fields,
                            );
                            let mut_fields: Vec<_> = mut_fields
                                .into_iter()
                                .filter(|(name, _, _)| !name.starts_with("__"))
                                .collect();
                            let total_mut_fields = mut_fields.len();
                            if total_mut_fields > 1 {
                                return Err(GapError::new(
                                    ErrorCode::ValidationError,
                                    format!(
                                        "submitTask step `{step_id_owned}` contains {total_mut_fields} root mutations; each submitTask step may contain at most one mutation (`FLOW-007`)"
                                    ),
                                ));
                            }

                            let mut ancestor_metadata = Vec::new();
                            for anc in &ancestors_owned {
                                if let Some(rt_meta) = self.runtime_tracker.step_risk_metadata(
                                    &ctx_owned.tenant_scope(),
                                    task_id,
                                    &anc.id,
                                ) {
                                    ancestor_metadata.extend(rt_meta);
                                } else {
                                    collect_task_step_risk_metadata(
                                        &snap,
                                        anc,
                                        Some(state.persisted_store.as_ref()),
                                        &mut ancestor_metadata,
                                    );
                                }
                            }

                            static DEFAULT_BUILTIN_POLICY: OnceLock<
                                Option<Arc<gap_sec::authz::CompiledPolicySet>>,
                            > = OnceLock::new();
                            let policy = state
                                .policy_store
                                .as_ref()
                                .map(|ps| ps.pin())
                                .or_else(|| {
                                    state.pipeline_deps.as_ref().and_then(|d| d.policy.clone())
                                })
                                .or_else(|| {
                                    DEFAULT_BUILTIN_POLICY
                                        .get_or_init(|| {
                                            gap_sec::authz::CompiledPolicySet::default_builtin()
                                                .ok()
                                                .map(Arc::new)
                                        })
                                        .clone()
                                });
                            let delegators = builtin_delegators(&ctx_owned.principal);
                            let base_idem = ctx_owned.idempotency_key.as_ref().map_or_else(
                                || format!("task:{task_id}:step:{step_id_owned}"),
                                |k| k.as_str().to_owned(),
                            );

                            for (field_idx, (fname, response_key, field_node)) in
                                mut_fields.into_iter().enumerate()
                            {
                                let coord = FieldCoordinate::new("Mutation", &fname);
                                let Some(uid) = snap.ownership.owner(&coord) else {
                                    continue;
                                };
                                let Some(bd) = snap.branches.get(&uid) else {
                                    continue;
                                };
                                if matches!(
                                    bd.status,
                                    BranchStatus::Quarantined | BranchStatus::Disabled
                                ) {
                                    continue;
                                }
                                let op_desc = bd
                                    .operations
                                    .iter()
                                    .find(|o| o.id.name() == fname || o.id.as_str() == fname);
                                let side_effect = op_desc
                                    .map_or(SideEffectLevel::Irreversible, |o| o.side_effect.level);
                                let op_id = op_desc.map_or_else(
                                    || format!("{}.{fname}", bd.id.as_str()),
                                    |o| o.id.as_str().to_owned(),
                                );
                                let mut resource = ResourceAttributes::operation(
                                    op_id.clone(),
                                    ctx_owned.principal.tenant.clone(),
                                    bd.id.as_str(),
                                    bd.trust,
                                    side_effect,
                                );
                                resource.status = bd.status;
                                if let Some(od) = op_desc {
                                    resource.group = od.group.to_string();
                                }
                                if let Some(apollo_compiler::schema::ExtendedType::Object(mut_obj)) =
                                    snap.schema.types.get("Mutation")
                                    && let Some(fd) = mut_obj.fields.get(fname.as_str())
                                {
                                    resource.classification =
                                        mutation_field_classification(&snap.schema, fd);
                                }
                                let risk_input = PipelineStepRiskInput {
                                    step_trust: bd.trust,
                                    step_classification: resource.classification.clone(),
                                    side_effect,
                                    has_dataflow_binding,
                                    ancestor_metadata: ancestor_metadata.clone(),
                                };
                                pending_risk_commits.push(risk_input.clone());

                                if proof_owned.is_none()
                                    && let Some(ref pol) = policy
                                {
                                    let (mut authz_ctx, assessment) =
                                        state.session_risk.evaluate_pipeline_step(
                                            &ctx_owned.principal,
                                            effective_ctx_id,
                                            &risk_input,
                                            false,
                                        );
                                    if assessment.effective_flags.a_ingested_untrusted {
                                        authz_ctx.tainted_dataflow = true;
                                    }
                                    authz_ctx.hop = i64::from(ctx_owned.hop);
                                    authz_ctx.scopes = ctx_owned.principal.scopes.clone();

                                    let requires_approval = matches!(
                                        side_effect,
                                        SideEffectLevel::Irreversible | SideEffectLevel::Unknown
                                    ) || authz_ctx.risk_score >= 100
                                        || authz_ctx.tainted_dataflow;
                                    let auto_approved = requires_approval
                                        && state
                                            .pipeline_deps
                                            .as_ref()
                                            .and_then(|d| d.auto_approve_policies.as_ref())
                                            .is_some_and(|apol| {
                                                apol.evaluate_with_delegators(
                                                    &ctx_owned.principal,
                                                    &delegators,
                                                    AuthzAction::Mutate,
                                                    &resource,
                                                    &authz_ctx,
                                                )
                                                .decision
                                                    == DecisionKind::Allow
                                            });

                                    let eval = pol.evaluate_with_delegators(
                                        &ctx_owned.principal,
                                        &delegators,
                                        AuthzAction::Mutate,
                                        &resource,
                                        &authz_ctx,
                                    );
                                    let needs_gate = if eval.decision == DecisionKind::Allow {
                                        requires_approval && !auto_approved
                                    } else {
                                        !auto_approved
                                            && !eval.determining_policies.is_empty()
                                            && eval.determining_policies.iter().all(|id| {
                                                id == "forbid-mutate-irreversible-or-unknown-unapproved"
                                                    || id == "forbid-mutate-rule-of-two-high-risk"
                                                    || id == "forbid-mutate-tainted-dataflow"
                                            })
                                            && {
                                                let mut pre_app_ctx = authz_ctx.clone();
                                                pre_app_ctx.approved = true;
                                                pre_app_ctx.approver_is_different = true;
                                                pol.evaluate_with_delegators(
                                                    &ctx_owned.principal,
                                                    &delegators,
                                                    AuthzAction::Mutate,
                                                    &resource,
                                                    &pre_app_ctx,
                                                )
                                                .decision
                                                    == DecisionKind::Allow
                                            }
                                    };
                                    if needs_gate {
                                        let args_map =
                                            extract_field_args(field_node, &coerced_vars);
                                        let field_idem_key = if total_mut_fields > 1 {
                                            bound_idempotency_key(
                                                &base_idem,
                                                &format!("{field_idx}:{response_key}"),
                                            )
                                        } else {
                                            bound_idempotency_key(&base_idem, "")
                                        };
                                        let four_eyes = state.receipt_config.four_eyes_mutations
                                            || authz_ctx.tainted_dataflow
                                            || authz_ctx.risk_score >= 100
                                            || matches!(
                                                side_effect,
                                                SideEffectLevel::Irreversible
                                                    | SideEffectLevel::Unknown
                                            );
                                        return Ok(TaskStepExecutionOutcome::ApprovalRequired(
                                            TaskStepApprovalRequest {
                                                target_branch: bd.id.as_str().to_owned(),
                                                operation: op_id,
                                                side_effect,
                                                arguments: Value::Object(args_map),
                                                idempotency_key: field_idem_key,
                                                four_eyes,
                                            },
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let val = match self
                .run_gapql_inner_with_attribution_and_bindings(
                    &ctx_owned,
                    &doc,
                    variables,
                    explicit_ctx_id.as_deref(),
                    proof_owned.as_ref(),
                    &promote_non_null_vars,
                    cancel,
                )
                .await
            {
                Ok((v, attr_opt)) => {
                    let final_rec = match attr_opt {
                        Some(attr) => Some(executed_record_from_attribution(&snap, attr)),
                        None => runtime_record_opt,
                    };
                    if let Some(rec) = final_rec {
                        self.runtime_tracker.record_step(
                            &ctx_owned.tenant_scope(),
                            task_id,
                            &step_id_owned,
                            rec,
                        );
                    }
                    v
                }
                Err((err, attr_opt)) => {
                    if !matches!(
                        err.code(),
                        ErrorCode::ValidationError
                            | ErrorCode::Forbidden
                            | ErrorCode::ApprovalRequired
                            | ErrorCode::OperationNotAllowed
                            | ErrorCode::Cancelled
                    ) && let Some(attr) = attr_opt
                    {
                        self.runtime_tracker.record_step(
                            &ctx_owned.tenant_scope(),
                            task_id,
                            &step_id_owned,
                            executed_record_from_attribution(&snap, attr),
                        );
                    }
                    return Err(err);
                }
            };
            if let Some(ref engine) = engine_opt {
                let state = engine.state();
                for risk_input in &pending_risk_commits {
                    let _ = state.session_risk.evaluate_pipeline_step(
                        &ctx_owned.principal,
                        effective_ctx_id,
                        risk_input,
                        true,
                    );
                }
            }
            Ok(TaskStepExecutionOutcome::Completed(val))
        })
    }

    fn run_gapql_foreach_with_context<'a>(
        &'a self,
        ctx: &'a RequestContext,
        step_id: &'a str,
        document: &'a str,
        base_variables: &'a Value,
        item_vars: &'a [BTreeMap<String, Value>],
        context_id: Option<&'a str>,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, Value> {
        self.run_gapql_foreach_inner(
            ctx,
            None,
            step_id,
            document,
            base_variables,
            item_vars,
            context_id,
            &[],
            cancel,
        )
    }

    fn run_gapql_foreach_for_task_step<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: TaskId,
        step_id: &'a str,
        document: &'a str,
        base_variables: &'a Value,
        item_vars: &'a [BTreeMap<String, Value>],
        context_id: Option<&'a str>,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, Value> {
        self.run_gapql_foreach_inner(
            ctx,
            Some(task_id),
            step_id,
            document,
            base_variables,
            item_vars,
            context_id,
            &[],
            cancel,
        )
    }

    fn run_gapql_foreach_for_task_step_with_bindings<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: TaskId,
        step_id: &'a str,
        document: &'a str,
        base_variables: &'a Value,
        item_vars: &'a [BTreeMap<String, Value>],
        context_id: Option<&'a str>,
        bound_vars: &'a [String],
        cancel: CancellationToken,
    ) -> TaskFuture<'a, Value> {
        self.run_gapql_foreach_inner(
            ctx,
            Some(task_id),
            step_id,
            document,
            base_variables,
            item_vars,
            context_id,
            bound_vars,
            cancel,
        )
    }

    fn step_runtime_record(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        step_id: &str,
    ) -> Option<TaskStepRuntimeRecord> {
        self.runtime_tracker
            .get_step(tenant, task_id, step_id)
            .map(|rec| rec.to_task_step_record())
    }

    fn rehydrate_step_runtime_record(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        step_id: &str,
        record: &TaskStepRuntimeRecord,
    ) {
        self.runtime_tracker.record_step(
            tenant,
            task_id,
            step_id,
            ExecutedStepRuntimeRecord::from_task_step_record(record),
        );
    }
}

pub(super) fn directives_classification<'a>(
    directives: impl Iterator<Item = &'a apollo_compiler::ast::Directive>,
) -> String {
    let mut best: Option<String> = None;
    for dir in directives {
        if dir.name.as_str() == "pii" {
            return "pii".to_owned();
        }
        if best.is_none() && dir.name.as_str() == "auth" {
            let mut mapped = "confidential".to_owned();
            for arg in &dir.arguments {
                if arg.name.as_str() == "policy"
                    && let AstValue::String(p) = &*arg.value
                {
                    let lower = p.trim().to_ascii_lowercase();
                    if lower.contains("pii") {
                        mapped = "pii".to_owned();
                        break;
                    }
                    if lower.contains("restricted") {
                        mapped = "restricted".to_owned();
                        break;
                    }
                }
            }
            best = Some(mapped);
        }
    }
    best.unwrap_or_else(|| "normal".to_owned())
}

pub(super) fn mutation_field_classification(
    schema: &apollo_compiler::Schema,
    fd: &apollo_compiler::ast::FieldDefinition,
) -> String {
    let field_class = directives_classification(fd.directives.iter().map(|d| &**d));
    if field_class != "normal" {
        return field_class;
    }
    let ret_ty = fd.ty.inner_named_type().as_str();
    match schema.types.get(ret_ty) {
        Some(apollo_compiler::schema::ExtendedType::Object(obj)) => {
            directives_classification(obj.directives.iter().map(|d| &*d.node))
        }
        Some(apollo_compiler::schema::ExtendedType::Interface(iface)) => {
            directives_classification(iface.directives.iter().map(|d| &*d.node))
        }
        Some(apollo_compiler::schema::ExtendedType::Union(u)) => {
            directives_classification(u.directives.iter().map(|d| &*d.node))
        }
        _ => "normal".to_owned(),
    }
}
