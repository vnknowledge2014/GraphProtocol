//! Built-in GraphQL control-plane dispatcher, mutation validation, explain, and receipt assembly.

use super::*;

#[derive(Clone)]
pub(super) struct SuspendedPipelineEntry {
    pub(super) task_id: String,
    pub(super) approval_id: String,
    pub(super) step_id: String,
    pub(super) proof_key: Option<String>,
    pub(super) pctx: PipelineExecContext,
}

/// Built-in GraphQL control-plane dispatcher (`gap.*`, `__search`, `__metaGraph`, `decideApproval`
/// pipeline resume, `submitTask`, `cancelTask`, `proposeSource`, `decideProposal`, `proposals`, `traverse`).
pub struct ServerBuiltinDispatcher {
    pub(super) task_engine: Arc<TaskEngine>,
    pub(super) task_store: Arc<dyn TaskStore>,
    pub(super) approval_gate: Option<Arc<ApprovalGate>>,
    pub(super) proposal_service: Arc<ProposalService>,
    pub(super) context_store: Arc<dyn ContextStore>,
    pub(super) publisher: Arc<PublisherActor>,
    pub(super) cfg: GapConfig,
    pub(super) branch_inputs: Vec<BranchInput>,
    pub(super) pending_joins: Vec<ComposedJoinDirective>,
    pub(super) active_joins: Mutex<Vec<JoinEdge>>,
    pub(super) pipeline_deps: PipelineRuntimeDeps,
    pub(super) policy_store: Option<Arc<PolicyStore>>,
    pub(super) receipt_config: ReceiptRuntimeConfig,
    pub(super) audit_sequencer: Option<Arc<dyn AuditSequencerHook>>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) request_deadline: Duration,
    pub(super) engine_slot: Arc<OnceLock<Arc<TransportEngine>>>,
    pub(super) suspended_pipelines: Mutex<BTreeMap<(TenantId, String), SuspendedPipelineEntry>>,
    pub(super) task_receipts: Mutex<BTreeMap<(TenantScope, TaskId), Value>>,
    pub(super) runtime_tracker: Arc<TaskStepRuntimeTracker>,
    pub(super) decision_service_slot:
        Arc<OnceLock<Arc<dyn gap_core::decision::DecisionEvaluationService>>>,
}

impl fmt::Debug for ServerBuiltinDispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerBuiltinDispatcher")
            .finish_non_exhaustive()
    }
}

impl ServerBuiltinDispatcher {
    /// Creates a new dispatcher holding shared server control-plane services.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        task_engine: Arc<TaskEngine>,
        task_store: Arc<dyn TaskStore>,
        approval_gate: Option<Arc<ApprovalGate>>,
        proposal_service: Arc<ProposalService>,
        context_store: Arc<dyn ContextStore>,
        publisher: Arc<PublisherActor>,
        cfg: GapConfig,
        branch_inputs: Vec<BranchInput>,
        pending_joins: Vec<ComposedJoinDirective>,
        pipeline_deps: PipelineRuntimeDeps,
        policy_store: Option<Arc<PolicyStore>>,
        receipt_config: ReceiptRuntimeConfig,
        audit_sequencer: Option<Arc<dyn AuditSequencerHook>>,
        clock: Arc<dyn Clock>,
        engine_slot: Arc<OnceLock<Arc<TransportEngine>>>,
    ) -> Self {
        let request_deadline = Duration::from_millis(cfg.limits.request_deadline_ms.max(1));
        Self {
            task_engine,
            task_store,
            approval_gate,
            proposal_service,
            context_store,
            publisher,
            cfg,
            branch_inputs,
            pending_joins,
            active_joins: Mutex::new(Vec::new()),
            pipeline_deps,
            policy_store,
            receipt_config,
            audit_sequencer,
            clock,
            request_deadline,
            engine_slot,
            suspended_pipelines: Mutex::new(BTreeMap::new()),
            task_receipts: Mutex::new(BTreeMap::new()),
            runtime_tracker: Arc::new(TaskStepRuntimeTracker::default()),
            decision_service_slot: Arc::new(OnceLock::new()),
        }
    }

    /// Attaches the wired System-1 [`gap_core::decision::DecisionEvaluationService`] serving `Query.gap.decide` (`GQL-025`).
    pub fn set_decision_service(
        &self,
        service: Arc<dyn gap_core::decision::DecisionEvaluationService>,
    ) {
        let _ = self.decision_service_slot.set(service);
    }

    fn decision_service(&self) -> Arc<dyn gap_core::decision::DecisionEvaluationService> {
        self.decision_service_slot.get().map_or_else(
            || {
                Arc::new(gap_core::decision::DisabledDecisionService)
                    as Arc<dyn gap_core::decision::DecisionEvaluationService>
            },
            Arc::clone,
        )
    }

    /// Attaches a shared [`TaskStepRuntimeTracker`] for runtime step provenance, taint, and receipt recording.
    #[must_use]
    pub fn with_runtime_tracker(mut self, tracker: Arc<TaskStepRuntimeTracker>) -> Self {
        self.runtime_tracker = tracker;
        self
    }

    pub(super) fn active_policy(&self) -> Option<Arc<CompiledPolicySet>> {
        self.policy_store
            .as_ref()
            .map(|ps| ps.pin())
            .or_else(|| self.pipeline_deps.policy.clone())
    }

    pub(super) fn caller_authz_context(
        &self,
        ctx: &RequestContext,
        principal: &Principal,
    ) -> AuthzContext {
        let fallback = derive_fallback_context_id(
            &principal.tenant,
            &principal.id,
            &format!("builtin:{}", principal.id),
        );
        let mut authz_ctx = if let Some(ref tracker) = self.pipeline_deps.session_risk {
            tracker
                .authz_context_for_principal(
                    principal,
                    &fallback,
                    ActionRiskContribution::default(),
                    false,
                )
                .0
        } else {
            AuthzContext::minimal(principal.tenant.clone())
        };
        authz_ctx.hop = i64::from(ctx.hop);
        authz_ctx.scopes = principal.scopes.clone();
        authz_ctx
    }

    pub(super) fn invalidate_task_receipt_cache(&self, tenant: &TenantScope, task_id: TaskId) {
        if let Ok(mut guard) = self.task_receipts.lock() {
            guard.remove(&(tenant.clone(), task_id));
        }
    }

    pub(super) fn take_suspended_pipeline(
        &self,
        tenant: &TenantId,
        key: &str,
    ) -> Option<SuspendedPipelineEntry> {
        let mut guard = self.suspended_pipelines.lock().ok()?;
        let entry = guard.remove(&(tenant.clone(), key.to_owned()))?;
        guard.remove(&(tenant.clone(), entry.task_id.clone()));
        guard.remove(&(tenant.clone(), entry.approval_id.clone()));
        Some(entry)
    }

    pub(super) fn persisted_store(&self) -> &dyn gap_ql::PersistedOperationStore {
        static EMPTY: gap_ql::EmptyPersistedStore = gap_ql::EmptyPersistedStore;
        self.engine_slot
            .get()
            .map_or(&EMPTY as &dyn gap_ql::PersistedOperationStore, |e| {
                e.state().persisted_store.as_ref()
            })
    }

    pub(super) fn load_task_provenance(
        &self,
        tenant: &TenantScope,
        snapshot: &Snapshot,
        tid: TaskId,
        persisted_override: Option<&dyn gap_ql::PersistedOperationStore>,
    ) -> Vec<ResponseProvenance> {
        let Ok(Some(rec)) = self.task_store.get_task(tenant, tid) else {
            return Vec::new();
        };
        let Ok(payload) = TaskStatePayload::from_record(&rec) else {
            return Vec::new();
        };
        let store = persisted_override.unwrap_or_else(|| self.persisted_store());
        collect_task_step_provenance_with_runtime(
            snapshot,
            &payload.spec_steps,
            store,
            Some(&self.runtime_tracker),
            tenant,
            tid,
            Some(&payload.steps),
            Some(&payload.completed_step_order),
            None,
        )
    }

    pub(super) fn load_task_view_json(
        &self,
        ctx: &RequestContext,
        tid: TaskId,
    ) -> GapResult<Value> {
        match self.task_engine.gap_task(ctx, tid)? {
            Some(view) => Ok(task_view_to_graphql_json(&view)),
            None => Ok(Value::Null),
        }
    }

    pub(super) fn load_tasks_connection_json(
        &self,
        ctx: &RequestContext,
        filter: &TaskListFilter,
    ) -> GapResult<(Value, Vec<TaskId>)> {
        let conn = self.task_engine.gap_tasks(ctx, filter)?;
        let ids: Vec<TaskId> = conn.nodes.iter().map(|n| n.id).collect();
        let nodes: Vec<Value> = conn.nodes.iter().map(task_view_to_graphql_json).collect();
        Ok((
            json!({
                "nodes": nodes,
                "pageInfo": {
                    "hasNextPage": conn.has_next_page,
                    "endCursor": conn.end_cursor,
                }
            }),
            ids,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn persist_resumed_task_state(
        &self,
        tenant_scope: &TenantScope,
        task_id: TaskId,
        status: TaskStatus,
        principal_id: &str,
        principal: Option<Principal>,
        context_id: Option<String>,
        saga: bool,
        spec_steps: Vec<TaskStepSpec>,
        steps: Vec<TaskStepSnapshot>,
        artifacts: Vec<gap_exec::tasks::TaskArtifactView>,
        approval_record: Option<gap_exec::tasks::TaskApprovalRecord>,
        error: Option<TaskErrorView>,
    ) -> (gap_core::clock::Timestamp, gap_core::clock::Timestamp, u64) {
        let now = self.clock.now_timestamp();
        let existing = self
            .task_store
            .get_task(tenant_scope, task_id)
            .ok()
            .flatten();
        let created_at = existing
            .as_ref()
            .and_then(|rec| {
                serde_json::from_str::<PendingApproval>(&rec.payload_json)
                    .ok()
                    .map(|p| p.created_at)
                    .or_else(|| {
                        serde_json::from_str::<TaskStatePayload>(&rec.payload_json)
                            .ok()
                            .map(|p| p.created_at)
                    })
            })
            .unwrap_or(now);
        let preserved_principal = principal.or_else(|| {
            existing.as_ref().and_then(|rec| {
                serde_json::from_str::<TaskStatePayload>(&rec.payload_json)
                    .ok()
                    .and_then(|p| p.principal)
            })
        });
        let last_seq = self
            .task_store
            .events_from(tenant_scope, task_id, 0)
            .ok()
            .and_then(|ev| ev.last().map(|e| e.seq.saturating_add(1)))
            .unwrap_or(1);

        let completed_step_order: Vec<usize> = steps
            .iter()
            .enumerate()
            .filter(|(_, s)| s.state == TaskStatus::Completed)
            .map(|(idx, _)| idx)
            .collect();
        let payload = TaskStatePayload {
            context_id,
            goal: None,
            strategy: TaskStrategy::Dag,
            saga,
            principal_id: principal_id.to_owned(),
            principal: preserved_principal,
            idempotency_key: None,
            hop_count: 0,
            trace_path: Vec::new(),
            spec_steps,
            steps,
            completed_step_order,
            artifacts,
            pending_approval: None,
            pending_approval_step_id: None,
            pending_approval_detail: None,
            approval_record,
            created_at,
            deadline_at: None,
            error,
            last_seq,
        };
        if let Ok(payload_json) = serde_json::to_string(&payload) {
            let _ = self.task_store.transition_task(
                tenant_scope,
                &TaskTransitionRequest {
                    task_id,
                    to_status: status,
                    payload_json: Some(payload_json),
                    lease_owner: Some(None),
                    lease_expires_at: Some(None),
                    event_payload_json: json!({
                        "phase": status.as_wire_str(),
                    })
                    .to_string(),
                    now,
                },
            );
        }
        self.invalidate_task_receipt_cache(tenant_scope, task_id);
        (created_at, now, last_seq)
    }

    pub(super) fn promote_approved_joins(
        &self,
        tenant_scope: &TenantScope,
        actor: &str,
        proposal: &gap_ingest::proposals::types::Proposal,
    ) -> GapResult<bool> {
        let current_snap = self.publisher.pin();
        let mut matched_edges: Vec<JoinEdge> = Vec::new();
        let loc_parts: Vec<&str> = proposal
            .location
            .strip_prefix("join://federated-join/")
            .map(|rest| rest.split('?').next().unwrap_or(rest).split('/').collect())
            .unwrap_or_default();

        for pending in &self.pending_joins {
            let matches = if loc_parts.len() >= 4 {
                pending.source_type == loc_parts[1] && pending.field_name == loc_parts[2]
            } else if let Some(ref target_branch) = proposal.branch {
                let lhs_matches = current_snap
                    .branches
                    .get(&pending.source_branch)
                    .is_some_and(|b| &b.id == target_branch);
                let rhs_matches = current_snap.branches.values().any(|b| {
                    &b.id == target_branch
                        && b.operations
                            .iter()
                            .any(|o| operation_matches_join_target(o, &b.id, &pending.target_op))
                });
                lhs_matches || rhs_matches
            } else {
                false
            };
            if !matches {
                continue;
            }
            if let Some(target_op) = resolve_join_target_op_id(&current_snap, &pending.target_op) {
                matched_edges.push(JoinEdge {
                    id: format!(
                        "{}.{}->{}",
                        pending.source_type, pending.field_name, pending.target_op
                    ),
                    source_branch: pending.source_branch,
                    source_type: pending.source_type.clone(),
                    field_name: pending.field_name.clone(),
                    target_operation: target_op,
                    keys: pending.keys.clone(),
                    cardinality: pending.cardinality,
                    strategy: JoinStrategy::ForeachBatch,
                    allow_per_key_fallback: false,
                    max_depth: None,
                    status: JoinStatus::Active,
                });
            }
        }

        if matched_edges.is_empty() {
            return Ok(false);
        }

        let active_edges =
            {
                let mut guard = self.active_joins.lock().map_err(|_| {
                    GapError::new(ErrorCode::Internal, "active_joins lock poisoned")
                })?;
                for edge in matched_edges {
                    if !guard.iter().any(|e| {
                        e.source_type == edge.source_type && e.field_name == edge.field_name
                    }) {
                        guard.push(edge);
                    }
                }
                guard.clone()
            };

        let active_graph = JoinGraph::new(active_edges);
        let fed_comp =
            compose_with_active_joins(&self.branch_inputs, &active_graph).map_err(|e| {
                GapError::new(
                    ErrorCode::Internal,
                    format!("join promotion compose failed: {}", e.error),
                )
            })?;
        let next_snap = build_indexed_snapshot(
            &current_snap,
            fed_comp.composition,
            fed_comp.joins,
            &self.branch_inputs,
            &self.cfg,
        );
        self.publisher
            .publish(next_snap, &PublishOptions::default(), vec![proposal.id])
            .map_err(|e| {
                GapError::new(ErrorCode::Internal, format!("snapshot publish failed: {e}"))
            })?;
        self.proposal_service
            .mark_active(tenant_scope, actor, proposal.id)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("mark_active failed: {e}")))?;
        Ok(true)
    }
    pub(super) fn record_pipeline_step_runtime_records(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        records: &BTreeMap<String, gap_exec::pipeline::PipelineStepRuntimeRecord>,
    ) {
        for (step_id, rec) in records {
            let mut bindings = BTreeMap::new();
            for b in &rec.bindings {
                bindings
                    .entry((b.branch_id.clone(), b.operation_id.clone()))
                    .or_insert_with(|| b.clone());
            }
            self.runtime_tracker.record_step(
                tenant,
                task_id,
                step_id,
                ExecutedStepRuntimeRecord {
                    bindings,
                    taint: rec.taint,
                    risk_metadata: rec.risk_metadata.clone(),
                    has_mutation_op: rec.has_mutation_op,
                },
            );
        }
    }
}

impl BuiltinDispatcherHook for ServerBuiltinDispatcher {
    fn register_suspended_pipeline(
        &self,
        tenant: &TenantId,
        task_id: &str,
        step_id: &str,
        approval_id: &str,
        pctx: PipelineExecContext,
    ) {
        self.register_suspended_pipeline_with_proof_key(
            tenant,
            task_id,
            step_id,
            None,
            approval_id,
            pctx,
        );
    }

    fn register_suspended_pipeline_with_proof_key(
        &self,
        tenant: &TenantId,
        task_id: &str,
        step_id: &str,
        proof_key: Option<&str>,
        approval_id: &str,
        pctx: PipelineExecContext,
    ) {
        if let Ok(tid) = task_id.parse::<TaskId>() {
            self.record_pipeline_step_runtime_records(
                &tenant.scope(),
                tid,
                &pctx.prior_step_runtime_records,
            );
        }
        if let Ok(mut guard) = self.suspended_pipelines.lock() {
            const MAX_SUSPENDED_PIPELINES: usize = 4_096;
            while guard.len() >= MAX_SUSPENDED_PIPELINES {
                if let Some(oldest_key) = guard.keys().next().cloned() {
                    guard.remove(&oldest_key);
                } else {
                    break;
                }
            }
            let entry = SuspendedPipelineEntry {
                task_id: task_id.to_owned(),
                approval_id: approval_id.to_owned(),
                step_id: step_id.to_owned(),
                proof_key: proof_key.map(str::to_owned),
                pctx,
            };
            guard.insert((tenant.clone(), task_id.to_owned()), entry.clone());
            guard.insert((tenant.clone(), approval_id.to_owned()), entry);
        }
    }

    fn execute_builtin<'a>(
        &'a self,
        req: BuiltinExecRequest<'a>,
    ) -> BoxFuture<'a, Option<ExecResponse>> {
        Box::pin(async move {
            let op = req.validated.operation()?;
            let mut merged_vars =
                gap_transport::m8_runtime::coerced_vars_map(&*req.validated.coerced_variables);
            for (k, v) in req.raw_variables {
                merged_vars.entry(k.clone()).or_insert_with(|| v.clone());
            }
            let is_mutation = op.operation_type.is_mutation();
            let root_type = if is_mutation {
                req.snapshot
                    .schema
                    .schema_definition
                    .mutation
                    .as_ref()
                    .map_or("Mutation", |n| n.as_str())
            } else {
                req.snapshot
                    .schema
                    .schema_definition
                    .query
                    .as_ref()
                    .map_or("Query", |n| n.as_str())
            };
            let gap_type = if is_mutation {
                "GapMutation"
            } else {
                "GapQuery"
            };
            let op_sels: Vec<&apollo_compiler::executable::Selection> =
                op.selection_set.selections.iter().collect();
            let root_fields = match gap_transport::m8_runtime::collect_active_graphql_fields(
                &req.snapshot.schema,
                &req.validated.document,
                root_type,
                &op_sels,
                &merged_vars,
            ) {
                Ok(fields) => fields,
                Err(err) => {
                    return Some(ExecResponse {
                        data: Some(Value::Null),
                        errors: vec![GraphqlError::from(err)],
                        extensions: GapExtensions {
                            cost: CostSummary::default(),
                            generation: req.snapshot.generation,
                            partial: false,
                            receipt: None,
                            provenance: Vec::new(),
                        },
                    });
                }
            };

            let is_builtin = root_fields
                .iter()
                .any(|rf| matches!(rf.name.as_str(), "gap" | "__search" | "__metaGraph"));
            if !is_builtin {
                return None;
            }
            if is_mutation
                && root_fields
                    .iter()
                    .any(|rf| !matches!(rf.name.as_str(), "__typename" | "gap"))
            {
                return Some(ExecResponse {
                    data: None,
                    errors: vec![GraphqlError::new(
                        ErrorCode::UnsupportedFeature,
                        "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported",
                    )],
                    extensions: GapExtensions {
                        cost: CostSummary::default(),
                        generation: req.snapshot.generation,
                        partial: false,
                        receipt: None,
                        provenance: Vec::new(),
                    },
                });
            }

            let Ok(ctx) = build_req_ctx_from_builtin(&req) else {
                return Some(ExecResponse {
                    data: Some(Value::Null),
                    errors: vec![GraphqlError::from(GapError::new(
                        ErrorCode::ValidationError,
                        "invalid built-in request context",
                    ))],
                    extensions: GapExtensions {
                        cost: CostSummary::default(),
                        generation: req.snapshot.generation,
                        partial: false,
                        receipt: None,
                        provenance: Vec::new(),
                    },
                });
            };

            let mut data_map = Map::new();
            let mut errors: Vec<GraphqlError> = Vec::new();
            let mut receipt_override: Option<Value> = None;
            let mut provenance: Vec<ResponseProvenance> = Vec::new();
            let mut extra_partial = false;
            let mut executed_any = false;
            let mut intro_cache: Option<Map<String, Value>> = None;

            let active_policy = self.active_policy();
            let authz_ctx = self.caller_authz_context(&ctx, req.principal);

            // Pre-collect `gap` subfields across all root selections, and when `is_mutation`,
            // complete ALL argument validation & Step-0 authorization BEFORE any mutation
            // side effect executes (`ADR-035 §3`).
            let mut precollected_gap_subs: VecDeque<
                GapResult<Vec<gap_transport::m8_runtime::CollectedGraphqlField<'_>>>,
            > = VecDeque::new();
            for rf in &root_fields {
                if rf.name == "gap" {
                    precollected_gap_subs.push_back(
                        gap_transport::m8_runtime::collect_active_graphql_fields(
                            &req.snapshot.schema,
                            &req.validated.document,
                            gap_type,
                            &rf.child_selections,
                            &merged_vars,
                        ),
                    );
                }
            }

            let mut validated_mutations: VecDeque<ValidatedGapMutation> = VecDeque::new();
            if is_mutation {
                let mut pre_errors: Vec<GraphqlError> = Vec::new();
                let mut pre_data_map = Map::new();
                let mut gap_idx: usize = 0;
                for rf in &root_fields {
                    match rf.name.as_str() {
                        "__typename" => {
                            pre_data_map.insert(
                                rf.response_key.clone(),
                                Value::String(root_type.to_owned()),
                            );
                        }
                        "gap" => {
                            let res_ref = precollected_gap_subs.get(gap_idx);
                            gap_idx += 1;
                            match res_ref {
                                Some(Ok(subs)) => {
                                    let mut gap_obj = Map::new();
                                    for sf in subs {
                                        if sf.name == "__typename" {
                                            gap_obj.insert(
                                                sf.response_key.clone(),
                                                Value::String(gap_type.to_owned()),
                                            );
                                            continue;
                                        }
                                        let args = extract_field_args(sf.field, &merged_vars);
                                        match self.validate_gap_mutation_subfield(
                                            &ctx,
                                            &req,
                                            sf.name.as_str(),
                                            &args,
                                        ) {
                                            Ok(validated) => {
                                                validated_mutations.push_back(validated);
                                                gap_obj
                                                    .insert(sf.response_key.clone(), Value::Null);
                                            }
                                            Err(err) => {
                                                gap_obj
                                                    .insert(sf.response_key.clone(), Value::Null);
                                                pre_errors.push(GraphqlError::from(err));
                                            }
                                        }
                                    }
                                    pre_data_map
                                        .insert(rf.response_key.clone(), Value::Object(gap_obj));
                                }
                                Some(Err(err)) => {
                                    pre_data_map.insert(rf.response_key.clone(), Value::Null);
                                    pre_errors.push(GraphqlError::from(err.clone()));
                                }
                                None => {}
                            }
                        }
                        _ => {}
                    }
                }
                if !pre_errors.is_empty() {
                    let data_val = Value::Object(pre_data_map);
                    let partial = gql051_partial(Some(&data_val), &pre_errors, false);
                    return Some(ExecResponse {
                        data: Some(data_val),
                        errors: pre_errors,
                        extensions: GapExtensions {
                            generation: req.snapshot.generation,
                            cost: CostSummary {
                                planned: 1,
                                actual: 0,
                            },
                            partial,
                            receipt: None,
                            provenance: Vec::new(),
                        },
                    });
                }
            }

            for rf in root_fields {
                let field_name = rf.name.as_str();
                let response_key = rf.response_key;
                match field_name {
                    "__typename" => {
                        data_map.insert(response_key, Value::String(root_type.to_owned()));
                    }
                    "__schema" | "__type" => {
                        if intro_cache.is_none() {
                            let has_admin = req.principal.scopes.contains("admin:schema");
                            let intro_res = if let Some(ref policy) = active_policy {
                                let vis = gap_transport::m8_runtime::RequestPolicyVisibility::new(
                                    req.snapshot,
                                    policy,
                                    req.principal,
                                    &authz_ctx,
                                );
                                gap_ql::execute_introspection_selections(
                                    &req.snapshot.schema,
                                    req.validated,
                                    &vis,
                                )
                            } else {
                                let vis = gap_ql::AllowAllVisibility::with_admin_schema(has_admin);
                                gap_ql::execute_introspection_selections(
                                    &req.snapshot.schema,
                                    req.validated,
                                    &vis,
                                )
                            };
                            match intro_res {
                                Ok(m) => {
                                    intro_cache = Some(m);
                                }
                                Err(err) => {
                                    errors.push(GraphqlError::from(err));
                                    intro_cache = Some(Map::new());
                                }
                            }
                        }
                        let val = intro_cache
                            .as_mut()
                            .and_then(|m| m.remove(&response_key))
                            .unwrap_or(Value::Null);
                        data_map.insert(response_key, val);
                    }
                    "__search" => {
                        executed_any = true;
                        let args = extract_field_args(rf.field, &merged_vars);
                        match execute_search(
                            &ctx,
                            &args,
                            req.principal,
                            active_policy.as_deref(),
                            &authz_ctx,
                        ) {
                            Ok(v) => {
                                let ret_ty = gap_transport::m8_runtime::schema_field_inner_type(
                                    &req.snapshot.schema,
                                    root_type,
                                    "__search",
                                )
                                .unwrap_or("SearchResult");
                                match gap_transport::m8_runtime::project_graphql_json_value(
                                    &req.snapshot.schema,
                                    &req.validated.document,
                                    ret_ty,
                                    &rf.child_selections,
                                    &v,
                                    &merged_vars,
                                ) {
                                    Ok(projected) => {
                                        data_map.insert(response_key, projected);
                                    }
                                    Err(err) => {
                                        data_map.insert(response_key, Value::Null);
                                        errors.push(GraphqlError::from(err));
                                    }
                                }
                            }
                            Err(e) => {
                                data_map.insert(response_key, Value::Null);
                                errors.push(GraphqlError::from(e));
                            }
                        }
                    }
                    "__metaGraph" => {
                        executed_any = true;
                        let v = execute_meta_graph(
                            &ctx,
                            req.principal,
                            active_policy.as_deref(),
                            &authz_ctx,
                        );
                        let ret_ty = gap_transport::m8_runtime::schema_field_inner_type(
                            &req.snapshot.schema,
                            root_type,
                            "__metaGraph",
                        )
                        .unwrap_or("MetaGraph");
                        match gap_transport::m8_runtime::project_graphql_json_value(
                            &req.snapshot.schema,
                            &req.validated.document,
                            ret_ty,
                            &rf.child_selections,
                            &v,
                            &merged_vars,
                        ) {
                            Ok(projected) => {
                                data_map.insert(response_key, projected);
                            }
                            Err(err) => {
                                data_map.insert(response_key, Value::Null);
                                errors.push(GraphqlError::from(err));
                            }
                        }
                    }
                    "gap" => {
                        let sub_fields = match precollected_gap_subs.pop_front() {
                            Some(Ok(subs)) => subs,
                            Some(Err(err)) => {
                                data_map.insert(response_key, Value::Null);
                                errors.push(GraphqlError::from(err));
                                continue;
                            }
                            None => Vec::new(),
                        };
                        let mut gap_obj = Map::new();
                        for sf in sub_fields {
                            let sub_name = sf.name.as_str();
                            let sub_key = sf.response_key;
                            if sub_name == "__typename" {
                                gap_obj.insert(sub_key, Value::String(gap_type.to_owned()));
                                continue;
                            }
                            executed_any = true;
                            let sub_res = if is_mutation {
                                match validated_mutations.pop_front() {
                                    Some(validated) => {
                                        self.execute_validated_gap_mutation(
                                            &ctx,
                                            &req,
                                            validated,
                                            &mut receipt_override,
                                            &mut provenance,
                                            &mut errors,
                                            &mut extra_partial,
                                        )
                                        .await
                                    }
                                    None => Err(GapError::new(
                                        ErrorCode::Internal,
                                        "missing pre-validated built-in mutation payload",
                                    )),
                                }
                            } else {
                                let args = extract_field_args(sf.field, &merged_vars);
                                self.dispatch_gap_subfield(
                                    &ctx,
                                    &req,
                                    sub_name,
                                    &args,
                                    &mut receipt_override,
                                    &mut provenance,
                                    &mut errors,
                                    &mut extra_partial,
                                )
                                .await
                            };
                            match sub_res {
                                Ok(v) => {
                                    let projected_res = if let Some(ret_ty) =
                                        gap_transport::m8_runtime::schema_field_inner_type(
                                            &req.snapshot.schema,
                                            gap_type,
                                            sub_name,
                                        ) {
                                        gap_transport::m8_runtime::project_graphql_json_value(
                                            &req.snapshot.schema,
                                            &req.validated.document,
                                            ret_ty,
                                            &sf.child_selections,
                                            &v,
                                            &merged_vars,
                                        )
                                    } else {
                                        Ok(v)
                                    };
                                    match projected_res {
                                        Ok(projected) => {
                                            gap_obj.insert(sub_key, projected);
                                        }
                                        Err(err) => {
                                            gap_obj.insert(sub_key, Value::Null);
                                            errors.push(GraphqlError::from(err));
                                        }
                                    }
                                }
                                Err(e) => {
                                    gap_obj.insert(sub_key, Value::Null);
                                    errors.push(GraphqlError::from(e));
                                }
                            }
                        }
                        data_map.insert(response_key, Value::Object(gap_obj));
                    }
                    other => {
                        let is_valid_query_branch_field = !is_mutation
                            && matches!(
                                req.snapshot.schema.types.get(root_type),
                                Some(apollo_compiler::schema::ExtendedType::Object(obj))
                                    if obj.fields.contains_key(other)
                            );
                        if !is_valid_query_branch_field {
                            data_map.insert(response_key, Value::Null);
                            errors.push(GraphqlError::new(
                                ErrorCode::UnknownField,
                                format!(
                                    "unsupported mixed root field `{other}` in built-in operation"
                                ),
                            ));
                        }
                    }
                }
            }

            // Canonical `GQL-051` partial rule (`ADR-035 §2`, `FLOW-009`, `GQL-051`).
            let data_val = Value::Object(data_map);
            let partial = gql051_partial(Some(&data_val), &errors, extra_partial);
            Some(ExecResponse {
                data: Some(data_val),
                errors,
                extensions: GapExtensions {
                    generation: req.snapshot.generation,
                    cost: CostSummary {
                        planned: 1,
                        actual: u64::from(executed_any),
                    },
                    partial,
                    receipt: receipt_override,
                    provenance,
                },
            })
        })
    }
}

/// Pre-validated built-in `GapMutation` subfield payload (`ADR-035 §3`).
///
/// Constructed for EVERY active mutation subfield before any mutation executes so that
/// argument validation or Step-0 Cedar denial on subfield `N` prevents subfield `1..N-1`
/// from committing side effects.
pub(super) enum ValidatedGapMutation {
    SubmitTask {
        parsed: Box<SubmitTaskInput>,
        task_ctx: Box<RequestContext>,
    },
    CancelTask {
        tid: TaskId,
        reason: Option<String>,
    },
    DecideApproval {
        raw_id: String,
        approval_id: Option<String>,
        approved: bool,
        reason: Option<String>,
    },
    ProposeSource {
        input: ProposeSourceInput,
    },
    DecideProposal {
        input: DecideProposalInput,
    },
}

impl ServerBuiltinDispatcher {
    /// Parses, validates, and Step-0 authorizes a single `GapMutation` subfield without
    /// performing any side effects (`ADR-035 §3`).
    pub(super) fn validate_gap_mutation_subfield(
        &self,
        ctx: &RequestContext,
        req: &BuiltinExecRequest<'_>,
        sub_name: &str,
        args: &Map<String, Value>,
    ) -> GapResult<ValidatedGapMutation> {
        match sub_name {
            "submitTask" => {
                let input_val = args
                    .get("input")
                    .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `input`"))?;
                let mut parsed = parse_submit_task_input(input_val)?;
                if parsed.context_id.is_none() {
                    parsed.context_id = req.context_id.map(str::to_owned);
                }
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
                            if let Ok(pid) =
                                gap_ql::PersistedOperationId::parse(persisted_operation_id)
                                && let Some(doc) = req.persisted_store.get_document(&pid)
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
                    let step0_authz_ctx = self.caller_authz_context(ctx, req.principal);
                    gap_transport::m8_runtime::authorize_submit_task_steps_step_zero_with_limits(
                        &ctx.snapshot,
                        policy.as_ref(),
                        req.principal,
                        req.request_id,
                        &step0_authz_ctx,
                        req.persisted_store,
                        &parsed.steps,
                        &self.cfg.limits,
                    )?;
                }
                validate_submit_task_steps_runtime(
                    &ctx.snapshot,
                    &parsed.steps,
                    req.persisted_store,
                )?;
                if parsed.saga {
                    validate_task_saga_compensations(
                        &ctx.snapshot,
                        &mut parsed.steps,
                        req.persisted_store,
                    )?;
                }
                let task_ctx =
                    merge_submit_task_idempotency_key(ctx, parsed.idempotency_key.as_deref())?;
                Ok(ValidatedGapMutation::SubmitTask {
                    parsed: Box::new(parsed),
                    task_ctx: Box::new(task_ctx),
                })
            }
            "cancelTask" => {
                let raw_id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `id`"))?;
                let tid: TaskId = raw_id
                    .parse()
                    .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid task id"))?;
                let reason = args
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                Ok(ValidatedGapMutation::CancelTask { tid, reason })
            }
            "decideApproval" => {
                let raw_id = args
                    .get("taskId")
                    .or_else(|| args.get("id"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `taskId`"))?;
                let tid: TaskId = raw_id
                    .parse()
                    .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid `taskId`"))?;
                let approval_id = args
                    .get("approvalId")
                    .and_then(Value::as_str)
                    .map(str::trim);
                if let Some("") = approval_id {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "empty `approvalId`",
                    ));
                }
                let approved = args
                    .get("approved")
                    .and_then(Value::as_bool)
                    .or_else(|| {
                        args.get("decision").and_then(Value::as_str).map(|d| {
                            d.eq_ignore_ascii_case("APPROVE") || d.eq_ignore_ascii_case("APPROVED")
                        })
                    })
                    .ok_or_else(|| {
                        GapError::new(ErrorCode::ValidationError, "missing `approved`")
                    })?;
                if self.approval_gate.is_none() {
                    return Err(GapError::new(
                        ErrorCode::Internal,
                        "approval gate is not configured",
                    ));
                }
                if let Some(expected_aid) = approval_id
                    && let Ok(Some(rec)) = self.task_store.get_task(&ctx.tenant_scope(), tid)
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
                let reason = args
                    .get("reason")
                    .or_else(|| args.get("note"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                Ok(ValidatedGapMutation::DecideApproval {
                    raw_id: raw_id.to_owned(),
                    approval_id: approval_id.map(str::to_owned),
                    approved,
                    reason,
                })
            }
            "proposeSource" => {
                let input_val = args
                    .get("input")
                    .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `input`"))?;
                let input = parse_propose_source_input(input_val)?;
                Ok(ValidatedGapMutation::ProposeSource { input })
            }
            "decideProposal" => {
                let input = parse_decide_proposal_input(args)?;
                Ok(ValidatedGapMutation::DecideProposal { input })
            }
            other => Err(GapError::new(
                ErrorCode::UnsupportedFeature,
                format!("built-in field `gap.{other}` is not supported"),
            )),
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) async fn execute_validated_gap_mutation(
        &self,
        ctx: &RequestContext,
        req: &BuiltinExecRequest<'_>,
        validated: ValidatedGapMutation,
        receipt_override: &mut Option<Value>,
        provenance: &mut Vec<ResponseProvenance>,
        extra_errors: &mut Vec<GraphqlError>,
        extra_partial: &mut bool,
    ) -> GapResult<Value> {
        match validated {
            ValidatedGapMutation::SubmitTask { parsed, task_ctx } => {
                let parsed = *parsed;
                let task_ctx = *task_ctx;
                let strategy = parsed.strategy;
                let step_specs = parsed.steps.clone();
                let collector = (req.request_receipt && self.receipt_config.receipts_enabled)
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
                if strategy == TaskStrategy::Single {
                    provenance.extend(self.load_task_provenance(
                        &ctx.tenant_scope(),
                        &ctx.snapshot,
                        view.id,
                        Some(req.persisted_store),
                    ));
                } else {
                    let step0_policy = self.active_policy();
                    let step0_authz_ctx = self.caller_authz_context(ctx, req.principal);
                    provenance.extend(collect_task_step_provenance_with_policy(
                        &ctx.snapshot,
                        &step_specs,
                        req.persisted_store,
                        step0_policy
                            .as_deref()
                            .map(|p| (p, req.principal, &step0_authz_ctx)),
                    ));
                }
                let collected_peer_receipts = collector.map(|c| c.drain()).unwrap_or_default();
                if req.request_receipt && self.receipt_config.receipts_enabled {
                    if matches!(
                        view.state,
                        TaskStatus::Submitted | TaskStatus::Working | TaskStatus::InputRequired
                    ) {
                        if let Some(pending_val) =
                            self.build_pending_task_receipt(req.request_id, Some(view.id))
                        {
                            *receipt_override = Some(pending_val);
                        }
                    } else if let Some(receipt_val) = self.get_or_build_task_receipt_vc(
                        ctx,
                        req.request_id,
                        req.principal,
                        req.persisted_store,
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
                        *receipt_override = Some(receipt_val);
                    }
                }
                Ok(task_view_to_graphql_json(&view))
            }
            ValidatedGapMutation::CancelTask { tid, reason } => {
                let view = self
                    .cancel_task_with_saga_rollback(ctx, tid, reason.as_deref())
                    .await?;
                provenance.extend(self.load_task_provenance(
                    &ctx.tenant_scope(),
                    &ctx.snapshot,
                    tid,
                    Some(req.persisted_store),
                ));
                if req.request_receipt && self.receipt_config.receipts_enabled {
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
                        .unwrap_or_else(|| req.principal.clone());
                    if let Some(receipt_val) = self.get_or_build_task_receipt_vc(
                        ctx,
                        req.request_id,
                        &task_principal,
                        req.persisted_store,
                        &view,
                        &step_specs,
                        &[],
                        approval_rec.as_ref(),
                    ) {
                        *receipt_override = Some(receipt_val);
                    }
                }
                Ok(task_view_to_graphql_json(&view))
            }
            ValidatedGapMutation::DecideApproval {
                raw_id,
                approval_id,
                approved,
                reason,
            } => {
                self.decide_approval_with_idempotency(
                    ctx,
                    req.principal,
                    &raw_id,
                    approval_id.as_deref(),
                    approved,
                    reason.as_deref(),
                    req.request_receipt,
                    receipt_override,
                    provenance,
                    extra_errors,
                    extra_partial,
                )
                .await
            }
            ValidatedGapMutation::ProposeSource { mut input } => {
                let is_admin = req.principal.scopes.contains("admin")
                    || req.principal.scopes.contains("admin:ingest");
                if let Some(ref policy) = self.active_policy() {
                    let delegators = builtin_delegators(req.principal);
                    let authz_ctx = self.caller_authz_context(ctx, req.principal);
                    let res = ResourceAttributes::operation(
                        "gap.proposeSource",
                        req.principal.tenant.clone(),
                        "gap",
                        input.trust,
                        SideEffectLevel::Reversible,
                    );
                    let eval = policy.evaluate_with_delegators(
                        req.principal,
                        &delegators,
                        AuthzAction::Mutate,
                        &res,
                        &authz_ctx,
                    );
                    if eval.decision != DecisionKind::Allow {
                        return Err(GapError::new(ErrorCode::Forbidden, "access denied"));
                    }
                } else if !is_admin {
                    return Err(GapError::new(ErrorCode::Forbidden, "access denied"));
                }
                if !is_admin {
                    input.trust = TrustTier::T2;
                }
                let is_local_origin = matches!(
                    req.principal.transport_origin(),
                    Some(
                        gap_core::transport_mode::TransportOrigin::LocalUnixSocket
                            | gap_core::transport_mode::TransportOrigin::LocalStdio
                    )
                );
                if !is_local_origin {
                    let loc_trim = input.location.trim();
                    let loc_lower = loc_trim.to_ascii_lowercase();
                    let is_remote_url =
                        loc_lower.starts_with("https://") || loc_lower.starts_with("http://");
                    if loc_lower.starts_with("file://") || !is_remote_url {
                        return Err(GapError::new(
                            ErrorCode::Forbidden,
                            "remote callers may not propose local or file:// sources",
                        ));
                    }
                }
                let cisg = propose_source_graphql(
                    &self.proposal_service,
                    &ctx.tenant_scope(),
                    &req.principal.id,
                    input,
                    req.request_id,
                )?;
                Ok(cisg_to_serde(&cisg))
            }
            ValidatedGapMutation::DecideProposal { input } => {
                let caller = admin_caller(req.principal);
                let proposal_id = input.id;
                let cisg = decide_proposal_graphql(
                    &self.proposal_service,
                    &ctx.tenant_scope(),
                    &caller,
                    input,
                    req.request_id,
                )?;
                let mut val = cisg_to_serde(&cisg);
                if let Ok(Some(prop)) = self
                    .proposal_service
                    .get_proposal(&ctx.tenant_scope(), proposal_id)
                    && prop.status == ProposalStatus::Promoting
                    && self
                        .promote_approved_joins(&ctx.tenant_scope(), &caller.principal, &prop)
                        .unwrap_or(false)
                    && let Value::Object(ref mut obj) = val
                {
                    obj.insert("status".to_owned(), Value::String("ACTIVE".to_owned()));
                }
                Ok(val)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn dispatch_gap_subfield(
        &self,
        ctx: &RequestContext,
        req: &BuiltinExecRequest<'_>,
        sub_name: &str,
        args: &Map<String, Value>,
        receipt_override: &mut Option<Value>,
        provenance: &mut Vec<ResponseProvenance>,
        extra_errors: &mut Vec<GraphqlError>,
        extra_partial: &mut bool,
    ) -> GapResult<Value> {
        let active_policy = self.active_policy();
        let authz_ctx = self.caller_authz_context(ctx, req.principal);
        match sub_name {
            "resolve" => execute_resolve(
                ctx,
                args,
                req.principal,
                active_policy.as_deref(),
                &authz_ctx,
            ),
            "metaGraph" => Ok(execute_meta_graph(
                ctx,
                req.principal,
                active_policy.as_deref(),
                &authz_ctx,
            )),
            "explain" => self.execute_explain(ctx, req, args),
            "decide" => self.execute_decide(ctx, args).await,
            "traverse" => self.execute_traverse(ctx, args),
            "task" => {
                let raw_id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `id`"))?;
                let tid: TaskId = raw_id
                    .parse()
                    .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid task id"))?;
                provenance.extend(self.load_task_provenance(
                    &ctx.tenant_scope(),
                    &ctx.snapshot,
                    tid,
                    Some(req.persisted_store),
                ));
                if req.request_receipt && self.receipt_config.receipts_enabled {
                    if let Some(view) = self.task_engine.gap_task(ctx, tid)? {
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
                                .unwrap_or_else(|| req.principal.clone());
                            self.get_or_build_task_receipt_vc(
                                ctx,
                                req.request_id,
                                &task_principal,
                                req.persisted_store,
                                &view,
                                &step_specs,
                                &[],
                                approval_rec.as_ref(),
                            )
                        } else {
                            self.build_pending_task_receipt(req.request_id, Some(view.id))
                        };
                        if let Some(receipt) = receipt_opt {
                            *receipt_override = Some(receipt);
                        }
                        Ok(task_view_to_graphql_json(&view))
                    } else {
                        Ok(Value::Null)
                    }
                } else {
                    self.load_task_view_json(ctx, tid)
                }
            }
            "tasks" => {
                let filter = parse_task_filter(args);
                let (conn_val, ids) = self.load_tasks_connection_json(ctx, &filter)?;
                for tid in ids {
                    provenance.extend(self.load_task_provenance(
                        &ctx.tenant_scope(),
                        &ctx.snapshot,
                        tid,
                        Some(req.persisted_store),
                    ));
                }
                Ok(conn_val)
            }
            "proposals" => {
                let caller = admin_caller(req.principal);
                let filter = parse_proposal_filter(args)?;
                let cisg = proposals_graphql(
                    &self.proposal_service,
                    &ctx.tenant_scope(),
                    &caller,
                    filter,
                    req.request_id,
                )?;
                Ok(cisg_to_serde(&cisg))
            }
            "submitTask" | "cancelTask" | "decideApproval" | "proposeSource" | "decideProposal" => {
                let validated = self.validate_gap_mutation_subfield(ctx, req, sub_name, args)?;
                self.execute_validated_gap_mutation(
                    ctx,
                    req,
                    validated,
                    receipt_override,
                    provenance,
                    extra_errors,
                    extra_partial,
                )
                .await
            }
            other => Err(GapError::new(
                ErrorCode::UnsupportedFeature,
                format!("built-in field `gap.{other}` is not supported"),
            )),
        }
    }

    pub(super) fn execute_explain(
        &self,
        ctx: &RequestContext,
        req: &BuiltinExecRequest<'_>,
        args: &Map<String, Value>,
    ) -> GapResult<Value> {
        let document = args
            .get("document")
            .and_then(Value::as_str)
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `document`"))?;
        let max_query_bytes =
            usize::try_from(self.cfg.limits.max_request_body_bytes).unwrap_or(1_048_576);
        if document.len() > max_query_bytes {
            return Err(GapError::new(
                ErrorCode::ComplexityExceeded,
                "explain `document` exceeds max_request_body_bytes",
            ));
        }
        let vars: serde_json::Map<String, Value> = match args.get("variables") {
            Some(Value::Object(map)) => map.clone(),
            Some(Value::Null) | None => serde_json::Map::new(),
            Some(_) => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "`variables` must be a JSON object",
                ));
            }
        };
        gap_ql::check_raw_gapql_with_vars_pre_validation_limits_at_depth(
            document,
            Some(&vars),
            &self.cfg.limits,
            1,
        )?;
        let active_policy = self.active_policy();
        let authz_ctx = self.caller_authz_context(ctx, req.principal);
        let valid_schema =
            apollo_compiler::validation::Valid::assume_valid_ref(ctx.snapshot.schema.as_ref());
        let validated = if let Some(ref policy) = active_policy {
            let vis = gap_transport::m8_runtime::RequestPolicyVisibility::new(
                &ctx.snapshot,
                policy,
                req.principal,
                &authz_ctx,
            );
            gap_ql::validate_document_with_visibility(valid_schema, document, None, &vars, &vis)
        } else {
            gap_ql::validate_document_with_visibility(
                valid_schema,
                document,
                None,
                &vars,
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
        let plan_cfg = gap_plan::planner::PlanConfig {
            limits: self.cfg.limits.clone(),
            cost_model: gap_ql::CostModelConfig::default(),
            request_budget_cost_units: None,
        };
        gap_ql::enforce_operation_limits_with_store(
            &validated,
            document.len(),
            vars.len(),
            &self.cfg.limits,
            Some(self.persisted_store()),
        )?;
        let plan = gap_plan::planner::plan(&ctx.snapshot, &validated, &plan_cfg)?;
        if let Some(ref policy) = active_policy {
            let delegators = builtin_delegators(req.principal);
            let mut touched_ops: Vec<(BranchUid, String)> = Vec::new();
            collect_plan_touched_ops(&plan.root, &mut touched_ops);
            for (branch_uid, op_name) in touched_ops {
                if let Some(bd) = ctx.snapshot.branches.get(&branch_uid) {
                    let op_desc = bd
                        .operations
                        .iter()
                        .find(|o| o.id.name() == op_name || o.id.as_str() == op_name);
                    if !can_discover_branch_op(
                        policy,
                        req.principal,
                        &delegators,
                        &authz_ctx,
                        bd,
                        op_desc.map(|v| &**v),
                        &op_name,
                    ) {
                        return Err(GapError::new(
                            ErrorCode::Forbidden,
                            "access denied for branch in explain",
                        ));
                    }
                }
            }
        }
        let explanation = gap_plan::explain::explain(&plan);
        serde_json::to_value(explanation)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))
    }

    pub(super) fn build_pending_task_receipt(
        &self,
        request_id: &str,
        task_id: Option<TaskId>,
    ) -> Option<Value> {
        let _signing_key = self.receipt_config.signing_key.as_ref()?;
        let _seq_hook = self.audit_sequencer.as_deref()?;
        let receipt_id = format!("rcp-{}", uuid::Uuid::now_v7());
        let label = task_id.map_or_else(|| "tasks".to_owned(), |id| format!("task:{id}"));
        let plan_hash_hex = hex_encode(&blake3_hash(label.as_bytes()));
        let uri = task_id.map_or_else(
            || "gap://tasks/receipt".to_owned(),
            |id| format!("gap://tasks/{id}/receipt"),
        );
        let pending = PendingReceipt::new_with_redactor(
            receipt_id,
            request_id,
            plan_hash_hex,
            uri,
            task_id.map(|id| id.to_string()),
            self.pipeline_deps.secret_redactor.as_ref(),
        )
        .ok()?;
        let jcs = pending
            .to_json_string_with_redactor(self.pipeline_deps.secret_redactor.as_ref())
            .ok()?;
        serde_json::from_str(&jcs).ok()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn get_or_build_task_receipt_vc(
        &self,
        ctx: &RequestContext,
        request_id: &str,
        principal: &Principal,
        persisted_store: &dyn gap_ql::PersistedOperationStore,
        view: &gap_exec::tasks::TaskView,
        step_specs: &[gap_exec::tasks::TaskStepSpec],
        peer_receipts: &[GapPeerReceipt],
        approval_record: Option<&gap_exec::tasks::TaskApprovalRecord>,
    ) -> Option<Value> {
        let key = (ctx.tenant_scope(), view.id);
        let is_terminal = view.state.is_terminal();
        if is_terminal
            && let Ok(guard) = self.task_receipts.lock()
            && let Some(existing) = guard.get(&key)
        {
            return Some(existing.clone());
        }
        if is_terminal
            && let Some(existing) = view
                .artifacts
                .iter()
                .find(|art| art.media_type == "application/vc+ld+json")
                .and_then(|art| art.data.clone())
        {
            if let Ok(mut guard) = self.task_receipts.lock() {
                if guard.len() >= 4096
                    && let Some(first_k) = guard.keys().next().cloned()
                {
                    guard.remove(&first_k);
                }
                guard.insert(key, existing.clone());
            }
            return Some(existing);
        }
        let built = self.build_task_receipt_vc_parts(
            ctx,
            request_id,
            principal,
            persisted_store,
            view,
            step_specs,
            peer_receipts,
            approval_record,
        )?;
        if is_terminal && let Ok(mut guard) = self.task_receipts.lock() {
            if guard.len() >= 4096
                && let Some(first_k) = guard.keys().next().cloned()
            {
                guard.remove(&first_k);
            }
            guard.insert(key, built.clone());
        }
        Some(built)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_task_receipt_vc_parts(
        &self,
        ctx: &RequestContext,
        request_id: &str,
        principal: &Principal,
        persisted_store: &dyn gap_ql::PersistedOperationStore,
        view: &gap_exec::tasks::TaskView,
        step_specs: &[gap_exec::tasks::TaskStepSpec],
        peer_receipts: &[GapPeerReceipt],
        approval_record: Option<&gap_exec::tasks::TaskApprovalRecord>,
    ) -> Option<Value> {
        let signing_key = self.receipt_config.signing_key.as_ref()?;
        let seq_hook = self.audit_sequencer.as_deref()?;
        let map_actor_kind = |k: PrincipalKind| match k {
            PrincipalKind::Human => gap_sec::audit::receipt::ActorPrincipalKind::Human,
            PrincipalKind::Agent => gap_sec::audit::receipt::ActorPrincipalKind::Agent,
            PrincipalKind::Service => gap_sec::audit::receipt::ActorPrincipalKind::Service,
        };
        let mut actor_chain: Vec<String> = Vec::with_capacity(1 + principal.delegation.len());
        for d in &principal.delegation {
            actor_chain.push(gap_sec::audit::receipt::pseudonymize_actor_id(
                map_actor_kind(d.kind),
                &d.id,
                &self.receipt_config.tenant_salt,
            ));
        }
        actor_chain.push(gap_sec::audit::receipt::pseudonymize_actor_id(
            map_actor_kind(principal.kind),
            &principal.id,
            &self.receipt_config.tenant_salt,
        ));
        let approval_proof_ref =
            approval_record.map(|rec| gap_sec::audit::receipt::ApprovalProofRef {
                approval_id: rec.approval_id.clone(),
                decided_by: gap_sec::audit::receipt::pseudonymize_actor_id(
                    gap_sec::audit::receipt::ActorPrincipalKind::Human,
                    &rec.decided_by,
                    &self.receipt_config.tenant_salt,
                ),
                decided_at: rec.decided_at.clone(),
                approval_signature_hash: hex_encode(&blake3_hash(rec.signature.as_bytes())),
            });
        let args_gap = gap_transport::m8_runtime::serde_to_gap_json(
            &json!({ "taskId": view.id.to_string() }),
            0,
        )
        .ok()?;
        let args_hash = hex_encode(
            &gap_sec::audit::receipt::canonical_receipt_args_hash("gap.submitTask", &args_gap)
                .ok()?,
        );
        let res_val = task_view_to_graphql_json(view);
        let res_gap = gap_transport::m8_runtime::serde_to_gap_json(&res_val, 0).ok()?;
        let result_hash = hex_encode(
            &gap_sec::audit::receipt::canonical_receipt_result_hash(&res_gap, None).ok()?,
        );
        let plan_hash_hex = hex_encode(&blake3_hash(format!("task:{}", view.id).as_bytes()));

        let stored_payload = self
            .task_store
            .get_task(&ctx.tenant_scope(), view.id)
            .ok()
            .flatten()
            .and_then(|rec| TaskStatePayload::from_record(&rec).ok());
        let completed_order = stored_payload
            .as_ref()
            .map(|p| p.completed_step_order.as_slice());
        let (mut branches, taint_summary) = collect_task_receipt_bindings_and_taint_with_runtime(
            &ctx.snapshot,
            view.strategy,
            step_specs,
            persisted_store,
            Some(&self.runtime_tracker),
            &ctx.tenant_scope(),
            view.id,
            Some(&view.steps),
            completed_order,
        );
        let branch_set_hex = hex_encode(&ctx.snapshot.branch_set_hash);
        if branches.is_empty() {
            branches.push(gap_sec::audit::receipt::ReceiptBranchBinding {
                branch_uid: "00000000-0000-0000-0000-000000000000".to_owned(),
                branch_id: "gap".to_owned(),
                trust_tier: "T0".to_owned(),
                spec_hash: branch_set_hex.clone(),
                pinned_desc_hash: branch_set_hex.clone(),
                operation_id: "gap.submitTask".to_owned(),
                operation_desc_hash: branch_set_hex.clone(),
            });
        }
        let any_completed = view.steps.iter().any(|s| s.state == TaskStatus::Completed);
        let decision = match view.state {
            TaskStatus::Failed | TaskStatus::Rejected | TaskStatus::Canceled => {
                if any_completed {
                    gap_sec::audit::receipt::ReceiptDecision::PartialAllow
                } else {
                    gap_sec::audit::receipt::ReceiptDecision::Deny
                }
            }
            TaskStatus::InputRequired => gap_sec::audit::receipt::ReceiptDecision::PartialAllow,
            _ => gap_sec::audit::receipt::ReceiptDecision::Allow,
        };
        let decision_wire = match decision {
            gap_sec::audit::receipt::ReceiptDecision::Allow => "ALLOW",
            gap_sec::audit::receipt::ReceiptDecision::PartialAllow => "PARTIAL_ALLOW",
            gap_sec::audit::receipt::ReceiptDecision::Deny => "DENY",
        };
        let details_json = json!({
            "requestId": request_id,
            "taskId": view.id.to_string(),
            "planHash": plan_hash_hex,
            "argsHash": args_hash,
            "resultHash": result_hash,
            "branches": branches.iter().map(|b| b.operation_id.as_str()).collect::<Vec<_>>(),
        })
        .to_string();
        let audit_meta = seq_hook
            .append_privileged(
                &principal.tenant,
                actor_chain.clone(),
                "gap.submitTask",
                "gap.submitTask",
                decision_wire,
                &details_json,
            )
            .ok()?;
        let active_policy = self.active_policy();
        let policy_version_hex = active_policy.as_ref().map_or_else(
            || hex_encode(&[0_u8; 32]),
            |p| p.policy_version_hex().to_owned(),
        );
        let policy_version_u64 = active_policy
            .as_ref()
            .map_or(ctx.snapshot.policy_version, |p| p.policy_version_u64());
        let anchor_proof = if self.receipt_config.anchor_v2_enabled {
            seq_hook
                .maybe_anchor_and_inclusion_proof(
                    &principal.tenant,
                    audit_meta.seq,
                    signing_key,
                    &self.receipt_config.key_id,
                    self.receipt_config.pseudonymous_chain_id,
                )
                .ok()
                .flatten()
        } else {
            None
        };
        let subject = gap_sec::audit::receipt::ReceiptCredentialSubject {
            id: format!("urn:gap:task:{}", view.id),
            audit_chain_commitment: audit_meta.chain_commitment_hex,
            request_id: request_id.to_owned(),
            snapshot_generation: ctx.snapshot.generation,
            branch_set_hash: branch_set_hex,
            plan_hash: plan_hash_hex,
            policy_version_u64,
            policy_version_hex,
            decision,
            actor_chain,
            approval_proof_ref,
            branches,
            args_hash,
            result_hash,
            taint_summary: Some(taint_summary),
            audit_seq: audit_meta.seq,
            audit_prev_hash: audit_meta.prev_hash_hex,
            audit_record_hash: audit_meta.record_hash_hex,
            anchor_proof,
            sub_receipts: gap_transport::m8_runtime::map_peer_receipts_to_sub_receipts(
                peer_receipts,
            ),
        };
        let signed = gap_sec::audit::receipt::sign_execution_receipt(
            gap_sec::audit::receipt::UnsignedExecutionReceipt {
                id: None,
                issuer: self.receipt_config.issuer.clone(),
                valid_from: self.clock.now_timestamp(),
                credential_subject: subject,
            },
            signing_key,
            &self.receipt_config.verification_method,
            self.clock.now_timestamp(),
            Some(self.pipeline_deps.secret_redactor.as_ref()),
        )
        .ok()?;
        let jcs = signed.to_json_string().ok()?;
        serde_json::from_str(&jcs).ok()
    }

    async fn execute_decide(
        &self,
        ctx: &RequestContext,
        args: &Map<String, Value>,
    ) -> GapResult<Value> {
        use gap_core::decision::{
            DecideBatchRequest, DecisionCriterionInput, DecisionQuestionInput, DecisionQuestionKind,
        };

        const MAX_QUESTIONS: usize = 64;
        const MAX_CRITERIA: usize = 32;
        const MAX_STATE_BYTES: usize = 32_768;

        let input = args
            .get("input")
            .and_then(Value::as_object)
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `input`"))?;
        let raw_state = input
            .get("state")
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `input.state`"))?;
        let sanitized_state = sanitize_json_value(raw_state);
        let state_jcs = serde_json::to_string(&sanitized_state).map_err(|err| {
            GapError::new(
                ErrorCode::ValidationError,
                format!("failed to serialize `input.state`: {err}"),
            )
        })?;
        if state_jcs.len() > MAX_STATE_BYTES {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "`input.state` serialized size {} exceeds limit {MAX_STATE_BYTES} bytes (`GQL-025`)",
                    state_jcs.len()
                ),
            ));
        }

        let raw_questions = input
            .get("questions")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "`input.questions` must be a non-empty array (`GQL-025`)",
                )
            })?;
        if raw_questions.is_empty() || raw_questions.len() > MAX_QUESTIONS {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "`input.questions` count {} out of allowed range 1..={MAX_QUESTIONS} (`GQL-025`)",
                    raw_questions.len()
                ),
            ));
        }

        let mut seen_keys = BTreeSet::new();
        let mut questions = Vec::with_capacity(raw_questions.len());
        for (q_idx, q_val) in raw_questions.iter().enumerate() {
            let q_obj = q_val.as_object().ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("`input.questions[{q_idx}]` must be an object"),
                )
            })?;
            let raw_key = q_obj.get("key").and_then(Value::as_str).ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("`input.questions[{q_idx}].key` must be a string"),
                )
            })?;
            let key = gap_route::sanitize(raw_key, 128).trim().to_owned();
            if key.is_empty() || !seen_keys.insert(key.clone()) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "`input.questions[{q_idx}].key` must be non-empty and unique (`GQL-025`)"
                    ),
                ));
            }
            let kind = match q_obj.get("kind").and_then(Value::as_str) {
                Some("CHOICE") => DecisionQuestionKind::Choice,
                Some("SCORE") => DecisionQuestionKind::Score,
                Some("NOUL") => DecisionQuestionKind::Noul,
                other => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "invalid `input.questions[{q_idx}].kind` `{other:?}`; expected CHOICE, SCORE, or NOUL"
                        ),
                    ));
                }
            };
            let raw_instr = q_obj
                .get("instructions")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        format!("`input.questions[{q_idx}].instructions` must be a string"),
                    )
                })?;
            let instructions = gap_route::sanitize(raw_instr, 2048).trim().to_owned();
            if instructions.is_empty() {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("`input.questions[{q_idx}].instructions` must not be empty"),
                ));
            }
            let raw_criteria = match q_obj.get("criteria") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => arr.clone(),
                Some(_) => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("`input.questions[{q_idx}].criteria` must be an array"),
                    ));
                }
            };
            if raw_criteria.len() > MAX_CRITERIA {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "`input.questions[{q_idx}].criteria` length {} exceeds max {MAX_CRITERIA} (`GQL-025`)",
                        raw_criteria.len()
                    ),
                ));
            }
            match kind {
                DecisionQuestionKind::Choice | DecisionQuestionKind::Score
                    if raw_criteria.len() < 2 =>
                {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "`input.questions[{q_idx}].criteria` requires at least 2 options for {kind:?} (`GQL-025`)"
                        ),
                    ));
                }
                DecisionQuestionKind::Noul
                    if !raw_criteria.is_empty() && raw_criteria.len() != 2 =>
                {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "`input.questions[{q_idx}].criteria` for NOUL must be omitted/empty or contain exact 2 keys `true` and `false` (`GQL-025`, `RTE-047`)"
                        ),
                    ));
                }
                _ => {}
            }

            let mut crit_keys = BTreeSet::new();
            let mut criteria = Vec::with_capacity(raw_criteria.len());
            for (c_idx, c_val) in raw_criteria.iter().enumerate() {
                let c_obj = c_val.as_object().ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        format!("`input.questions[{q_idx}].criteria[{c_idx}]` must be an object"),
                    )
                })?;
                let c_key = c_obj
                    .get("key")
                    .and_then(Value::as_str)
                    .map(|s| gap_route::sanitize(s, 128).trim().to_owned())
                    .filter(|s| !s.is_empty() && crit_keys.insert(s.clone()))
                    .ok_or_else(|| {
                        GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "`input.questions[{q_idx}].criteria[{c_idx}].key` must be non-empty and unique"
                            ),
                        )
                    })?;
                let c_desc = c_obj
                    .get("description")
                    .and_then(Value::as_str)
                    .map(|s| gap_route::sanitize(s, 1024).trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "`input.questions[{q_idx}].criteria[{c_idx}].description` must be non-empty"
                            ),
                        )
                    })?;
                criteria.push(DecisionCriterionInput {
                    key: c_key,
                    description: c_desc,
                });
            }
            if kind == DecisionQuestionKind::Noul
                && !criteria.is_empty()
                && !(crit_keys.len() == 2
                    && crit_keys.contains("true")
                    && crit_keys.contains("false"))
            {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "`input.questions[{q_idx}].criteria` for NOUL must contain exact keys `true` and `false` (`GQL-025`, `RTE-047`)"
                    ),
                ));
            }
            questions.push(DecisionQuestionInput {
                key,
                kind,
                instructions,
                criteria,
            });
        }

        let view = self
            .decision_service()
            .evaluate_decisions(
                ctx,
                DecideBatchRequest {
                    state_jcs,
                    questions,
                },
            )
            .await?;
        serde_json::to_value(view).map_err(|err| {
            GapError::new(
                ErrorCode::Internal,
                format!("failed to serialize DecisionBatch response: {err}"),
            )
        })
    }
}

fn sanitize_json_value(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(gap_route::sanitize(s, 4096)),
        Value::Array(arr) => Value::Array(arr.iter().map(sanitize_json_value).collect()),
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (k, v) in map {
                clean.insert(gap_route::sanitize(k, 128), sanitize_json_value(v));
            }
            Value::Object(clean)
        }
        other => other.clone(),
    }
}
