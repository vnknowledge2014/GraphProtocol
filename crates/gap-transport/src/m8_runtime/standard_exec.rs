//! Standard plan execution, denied-node pruning, transport PII redaction, and `PlanNode::Join` foreach execution.

use super::*;

/// Executes a `PlanNode::Join` when present in `plan.root` (including inside `Parallel` or nested
/// `Join` LHS), otherwise falls back to `ExecLayer::execute`.
pub async fn execute_standard_plan(
    state: &AppState,
    exec_layer: &ExecLayer,
    req: &ExecStageRequest,
) -> ExecResponse {
    execute_standard_plan_with_executed_branches(state, exec_layer, req)
        .await
        .0
}

pub(super) fn collect_denied_root_keys(outcome: &AuthzOutcome) -> BTreeSet<String> {
    let mut denied = BTreeSet::new();
    let Some(ref report) = outcome.report else {
        return denied;
    };
    for (fd, meta) in report
        .field_decisions
        .iter()
        .zip(outcome.surface_fields.iter())
    {
        if meta.included
            && meta.segments.len() == 1
            && matches!(
                fd.outcome,
                FieldDecisionOutcome::NullWithError | FieldDecisionOutcome::FailWhole
            )
        {
            denied.insert(meta.segments[0].response_key.clone());
        }
    }
    denied
}

pub(super) fn prune_denied_plan_node(
    node: &PlanNode,
    denied_root_keys: &BTreeSet<String>,
    pruned_keys: &mut Vec<String>,
) -> Option<PlanNode> {
    if denied_root_keys.is_empty() {
        return Some(node.clone());
    }
    match node {
        PlanNode::Fetch(f) => {
            if denied_root_keys.contains(&f.response_key) {
                pruned_keys.push(f.response_key.clone());
                None
            } else {
                Some(PlanNode::Fetch(f.clone()))
            }
        }
        PlanNode::Join(j) => {
            if let Some(root_key) = base_lhs_response_key(node)
                && denied_root_keys.contains(root_key)
            {
                pruned_keys.push(root_key.to_owned());
                None
            } else {
                Some(PlanNode::Join(j.clone()))
            }
        }
        PlanNode::Parallel { nodes } => {
            let mut kept = Vec::with_capacity(nodes.len());
            for child in nodes {
                if let Some(c) = prune_denied_plan_node(child, denied_root_keys, pruned_keys) {
                    kept.push(c);
                }
            }
            (!kept.is_empty()).then_some(PlanNode::Parallel { nodes: kept })
        }
        PlanNode::Sequence { nodes } => {
            let mut kept = Vec::with_capacity(nodes.len());
            for child in nodes {
                if let Some(c) = prune_denied_plan_node(child, denied_root_keys, pruned_keys) {
                    kept.push(c);
                }
            }
            (!kept.is_empty()).then_some(PlanNode::Sequence { nodes: kept })
        }
        PlanNode::Flatten { child, path } => {
            prune_denied_plan_node(child, denied_root_keys, pruned_keys).map(|c| {
                PlanNode::Flatten {
                    child: Box::new(c),
                    path: path.clone(),
                }
            })
        }
        PlanNode::Gate(g) => {
            prune_denied_plan_node(&g.child, denied_root_keys, pruned_keys).map(|c| {
                let mut g2 = g.clone();
                g2.child = c;
                PlanNode::Gate(g2)
            })
        }
        PlanNode::DataflowBind(b) => {
            prune_denied_plan_node(&b.child, denied_root_keys, pruned_keys).map(|c| {
                let mut b2 = b.clone();
                b2.child = Box::new(c);
                PlanNode::DataflowBind(b2)
            })
        }
        PlanNode::BatchBind(b) => prune_denied_plan_node(&b.child, denied_root_keys, pruned_keys)
            .map(|c| {
                let mut b2 = b.clone();
                b2.child = Box::new(c);
                PlanNode::BatchBind(b2)
            }),
        other => Some(other.clone()),
    }
}

pub(crate) async fn execute_standard_plan_with_executed_branches(
    state: &AppState,
    exec_layer: &ExecLayer,
    req: &ExecStageRequest,
) -> (ExecResponse, Vec<ReceiptBranchBinding>) {
    let has_introspection = gap_ql::has_introspection_root_fields(&req.validated);
    let denied_root_keys = collect_denied_root_keys(&req.authz_outcome);
    let mut pruned_keys = Vec::new();
    let pruned_root_opt = if denied_root_keys.is_empty() {
        Some(req.cached_plan.plan.root.clone())
    } else {
        prune_denied_plan_node(
            &req.cached_plan.plan.root,
            &denied_root_keys,
            &mut pruned_keys,
        )
    };
    let is_pruned_empty = match &pruned_root_opt {
        None => true,
        Some(PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes }) => nodes.is_empty(),
        _ => false,
    };

    let (mut resp, mut executed_branches) = if is_pruned_empty {
        (
            ExecResponse {
                data: Some(Value::Object(Map::new())),
                errors: Vec::new(),
                extensions: GapExtensions {
                    generation: req.snapshot.generation,
                    cost: CostSummary {
                        planned: req.cached_plan.request_cost.planned_cost,
                        actual: u64::from(has_introspection),
                    },
                    partial: false,
                    receipt: None,
                    provenance: Vec::new(),
                },
            },
            Vec::new(),
        )
    } else if let Some(pruned_root) = pruned_root_opt {
        if plan_node_contains_join(&pruned_root) {
            execute_plan_node_with_branches(state, exec_layer, req, &pruned_root, true).await
        } else {
            let mut pruned_plan = (*req.cached_plan.plan).clone();
            pruned_plan.root = pruned_root.clone();
            let exec_req = ExecRequest {
                snapshot: Arc::clone(&req.snapshot),
                plan: Arc::new(pruned_plan),
                variables: req.variables.clone(),
                deadline: req.deadline,
                cancel: req.cancel.clone(),
                limits: state.config.exec,
                principal: Some(req.principal.clone()),
            };
            let r = exec_layer.execute(exec_req).await;
            let branches = collect_executed_branches_from_plan(
                &req.snapshot,
                &pruned_root,
                &req.variables,
                &req.authz_outcome,
            );
            (r, branches)
        }
    } else {
        (
            ExecResponse {
                data: Some(Value::Object(Map::new())),
                errors: Vec::new(),
                extensions: GapExtensions {
                    generation: req.snapshot.generation,
                    cost: CostSummary {
                        planned: req.cached_plan.request_cost.planned_cost,
                        actual: 0,
                    },
                    partial: false,
                    receipt: None,
                    provenance: Vec::new(),
                },
            },
            Vec::new(),
        )
    };
    if !pruned_keys.is_empty()
        && let Some(Value::Object(ref mut map)) = resp.data
    {
        for pk in pruned_keys {
            map.entry(pk).or_insert(Value::Null);
        }
    }

    if has_introspection {
        let has_admin = req.principal.scopes.contains("admin:schema");
        let intro_res = if let Some(ref policy) = req.policy {
            let vis = RequestPolicyVisibility::new(
                &req.snapshot,
                policy,
                &req.principal,
                &req.authz_context,
            );
            gap_ql::execute_introspection_selections(&req.snapshot.schema, &req.validated, &vis)
        } else {
            let vis = gap_ql::AllowAllVisibility::with_admin_schema(has_admin);
            gap_ql::execute_introspection_selections(&req.snapshot.schema, &req.validated, &vis)
        };
        match intro_res {
            Ok(intro_map) => {
                let target = resp.data.get_or_insert_with(|| Value::Object(Map::new()));
                if let Value::Object(obj) = target {
                    obj.extend(intro_map);
                }
            }
            Err(err) => {
                resp.errors.push(GraphqlError::from(err));
            }
        }
    }

    let mut dedup: BTreeMap<(String, String), ReceiptBranchBinding> = BTreeMap::new();
    for b in executed_branches.drain(..) {
        dedup
            .entry((b.branch_id.clone(), b.operation_id.clone()))
            .or_insert(b);
    }
    (resp, dedup.into_values().collect())
}

pub(super) fn execute_plan_node_with_branches<'a>(
    state: &'a AppState,
    exec_layer: &'a ExecLayer,
    req: &'a ExecStageRequest,
    node: &'a PlanNode,
    strip_join_keys: bool,
) -> Pin<Box<dyn std::future::Future<Output = (ExecResponse, Vec<ReceiptBranchBinding>)> + Send + 'a>>
{
    Box::pin(async move {
        match node {
            PlanNode::Join(join_node) => {
                execute_join_root_inner(state, exec_layer, req, join_node, strip_join_keys).await
            }
            PlanNode::Parallel { nodes } if nodes.iter().any(plan_node_contains_join) => {
                let futures = nodes.iter().map(|child| {
                    execute_plan_node_with_branches(state, exec_layer, req, child, strip_join_keys)
                });
                let child_resps = futures_util::future::join_all(futures).await;
                let mut combined_data = Map::new();
                let mut combined_errors = Vec::new();
                let mut combined_branches = Vec::new();
                let mut actual_cost = 0_u64;
                let mut top_level_nulled = false;
                for (resp, branches) in child_resps {
                    match resp.data {
                        Some(Value::Object(map)) => combined_data.extend(map),
                        None => top_level_nulled = true,
                        Some(_) => {}
                    }
                    combined_errors.extend(resp.errors);
                    combined_branches.extend(branches);
                    actual_cost = actual_cost.saturating_add(resp.extensions.cost.actual);
                }
                let data = if top_level_nulled || combined_data.is_empty() {
                    None
                } else {
                    Some(Value::Object(combined_data))
                };
                let partial = gql051_partial(data.as_ref(), &combined_errors, false);
                (
                    ExecResponse {
                        data,
                        errors: combined_errors,
                        extensions: GapExtensions {
                            generation: req.snapshot.generation,
                            cost: CostSummary {
                                planned: req.cached_plan.plan.cost.planned_cost,
                                actual: actual_cost,
                            },
                            partial,
                            receipt: None,
                            provenance: Vec::new(),
                        },
                    },
                    combined_branches,
                )
            }
            other => {
                let sub_plan = Arc::new(Plan {
                    root: other.clone(),
                    operation_name: req.operation_name.clone(),
                    cost: PlanCost {
                        planned_cost: req.cached_plan.plan.cost.planned_cost,
                        effective_budget: req.cached_plan.plan.cost.effective_budget,
                        warnings: Vec::new(),
                    },
                    branches: Vec::new(),
                    policy_version: req.snapshot.policy_version,
                });
                let r = exec_layer
                    .execute(ExecRequest {
                        snapshot: Arc::clone(&req.snapshot),
                        plan: sub_plan,
                        variables: req.variables.clone(),
                        deadline: req.deadline,
                        cancel: req.cancel.clone(),
                        limits: state.config.exec,
                        principal: Some(req.principal.clone()),
                    })
                    .await;
                let mut map = BTreeMap::new();
                collect_executed_branches_rec(
                    &req.snapshot,
                    other,
                    &req.variables,
                    &req.authz_outcome,
                    &[],
                    false,
                    &mut map,
                );
                (r, map.into_values().collect())
            }
        }
    })
}

#[derive(Debug)]
pub(super) struct TransportPiiRedactor {
    pub(super) inner: Arc<dyn ResponseRedactor>,
    pub(super) has_pii_scope: bool,
    pub(super) protected_fields: BTreeSet<(String, String)>,
}

impl ResponseRedactor for TransportPiiRedactor {
    fn redact_field(
        &self,
        snapshot: &Snapshot,
        parent_type: &str,
        field_name: &str,
        path: &[PathSegment],
        value: Value,
    ) -> Option<Value> {
        let val = self
            .inner
            .redact_field(snapshot, parent_type, field_name, path, value)?;
        let is_protected = self.protected_fields.iter().any(|(pt, fn_name)| {
            fn_name == field_name && schema_type_matches(&snapshot.schema, pt, parent_type)
        });
        if !self.has_pii_scope
            && !is_protected
            && schema_type_field_is_pii(&snapshot.schema, parent_type, field_name)
        {
            return Some(Value::String("***".to_owned()));
        }
        Some(val)
    }
}

pub(super) fn principal_has_pii_read(principal: &Principal) -> bool {
    let delegators = delegation_principals(principal);
    principal.scopes.contains("pii:read")
        && delegators.iter().all(|d| d.scopes.contains("pii:read"))
        && (principal.delegation.is_empty() || !delegators.is_empty())
}

pub(super) fn resolve_join_lhs_row_type(snapshot: &Snapshot, lhs: &PlanNode) -> Option<String> {
    let query_root = snapshot
        .schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |n| n.as_str());
    let op_name = base_lhs_operation(lhs)?;
    lookup_schema_field(&snapshot.schema, query_root, op_name)
        .map(|fd| fd.ty.inner_named_type().as_str().to_owned())
}

pub(super) fn collect_all_join_source_keys_in_plan(
    snapshot: &Snapshot,
    node: &PlanNode,
    out: &mut BTreeSet<(String, String)>,
) {
    match node {
        PlanNode::Join(j) => {
            if let Some(parent_type) = resolve_join_lhs_row_type(snapshot, &j.lhs) {
                for kp in &j.keys {
                    out.insert((parent_type.clone(), kp.from.clone()));
                }
            }
            collect_all_join_source_keys_in_plan(snapshot, &j.lhs, out);
            collect_all_join_source_keys_in_plan(snapshot, &j.rhs, out);
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            for child in nodes {
                collect_all_join_source_keys_in_plan(snapshot, child, out);
            }
        }
        PlanNode::Flatten { child, .. } => {
            collect_all_join_source_keys_in_plan(snapshot, child, out)
        }
        PlanNode::Gate(g) => collect_all_join_source_keys_in_plan(snapshot, &g.child, out),
        PlanNode::DataflowBind(b) => collect_all_join_source_keys_in_plan(snapshot, &b.child, out),
        PlanNode::BatchBind(b) => collect_all_join_source_keys_in_plan(snapshot, &b.child, out),
        PlanNode::Fetch(_)
        | PlanNode::Mutate(_)
        | PlanNode::Traverse(_)
        | PlanNode::DataflowPipeline(_) => {}
    }
}

/// Builds the `ResponseRedactor` attached to `ExecLayer` for `StandardQuery` (`SEC-111`, `RUN-061`).
#[must_use]
pub(crate) fn build_transport_redactor(
    state: &AppState,
    req: &ExecStageRequest,
) -> Arc<dyn ResponseRedactor> {
    let mut protected_fields = BTreeSet::new();
    collect_all_join_source_keys_in_plan(
        &req.snapshot,
        &req.cached_plan.plan.root,
        &mut protected_fields,
    );
    Arc::new(TransportPiiRedactor {
        inner: Arc::clone(&state.redactor),
        has_pii_scope: principal_has_pii_read(&req.principal),
        protected_fields,
    })
}

pub(super) struct RegistryForeachFetcher {
    pub(super) registry: Arc<ConnectorRegistry>,
    pub(super) snapshot: Arc<Snapshot>,
    pub(super) tenant: TenantId,
    pub(super) branch_uid: BranchUid,
    pub(super) branch_id: String,
    pub(super) operation: String,
    pub(super) fallback_rhs_type: Option<String>,
    pub(super) lhs_is_json: bool,
    pub(super) response_key: String,
    pub(super) keys: Vec<JoinKeyPair>,
    pub(super) selection: Vec<SelectionField>,
    pub(super) variables: Map<String, Value>,
    pub(super) deadline: Instant,
    pub(super) cancel: CancellationToken,
    pub(super) request_receipt: bool,
    pub(super) budget: Arc<ResponseSizeBudget>,
    pub(super) cardinality: JoinCardinality,
    pub(super) rhs_elem_non_null: bool,
    pub(super) redactor: Arc<dyn ResponseRedactor>,
    pub(super) secret_redactor: Arc<gap_sec::vault::Redactor>,
}

impl ForeachBatchFetcher for RegistryForeachFetcher {
    fn fetch_batch(
        &self,
        keys: Vec<Vec<Value>>,
    ) -> Pin<
        Box<
            dyn std::future::Future<Output = gap_core::error::GapResult<ForeachChunkOutput>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            let mut foreach_vars = Vec::with_capacity(keys.len());
            for (idx, key_tuple) in keys.iter().enumerate() {
                let mut merged = self.variables.clone();
                for (pair, val) in self.keys.iter().zip(key_tuple.iter()) {
                    merged.insert(pair.to.clone(), val.clone());
                }
                let args_struct = json_map_to_prost_struct(&merged);
                foreach_vars.push(VariableSet {
                    index: u32::try_from(idx).unwrap_or(u32::MAX),
                    values: Some(args_struct),
                });
            }

            let proto_sel = to_proto_selection(&self.selection);
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0_i64, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            let rem_ms = self
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis();
            let deadline_unix_ms = now_ms.saturating_add(i64::try_from(rem_ms).unwrap_or(30_000));

            let query_req = QueryRequest {
                ctx: Some(CallContext {
                    request_id: "join-batch".to_owned(),
                    tenant_id: self.tenant.as_str().to_owned(),
                    principal: None,
                    deadline_unix_ms,
                    remaining_cost_units: 1000,
                    traceparent: String::new(),
                    hop_count: 0,
                    trace_path: Vec::new(),
                    snapshot_generation: self.snapshot.generation,
                    idempotency_key: String::new(),
                }),
                operation: self.operation.clone(),
                arguments: None,
                foreach: foreach_vars,
                selection: Some(ProtoSelection { fields: proto_sel }),
                predicate: None,
                order_by: Vec::new(),
                page: None,
                as_of: String::new(),
            };

            let mut metadata = BTreeMap::new();
            if self.request_receipt {
                metadata.insert(HDR_REQUEST_PEER_RECEIPT.to_owned(), "true".to_owned());
            }
            let scope = CallScope {
                cancel: self.cancel.child_token(),
                deadline: self.deadline,
                request_id: "join-batch".to_owned(),
                tenant_id: self.tenant.as_str().to_owned(),
                traceparent: String::new(),
                metadata,
            };

            let stream = self
                .registry
                .open_query(&self.branch_uid, query_req, scope)
                .await
                .map_err(|e| match e {
                    BranchQueryError::Connector(info) => map_ngc_error_with_redactor(
                        &info,
                        None,
                        &[],
                        Some(self.secret_redactor.as_ref()),
                    ),
                    BranchQueryError::Registry(ge) => ge.into(),
                })?;

            let sensitive_secrets: Vec<&str> = self
                .registry
                .get(&self.branch_uid)
                .map_or_else(Vec::new, |b| b.sensitive_values());
            let collected = ForeachCollector::new(keys.len())
                .collect_stream(stream)
                .await
                .map_err(|info| {
                    GapError::from(map_ngc_error_with_redactor(
                        &info,
                        None,
                        &sensitive_secrets,
                        Some(self.secret_redactor.as_ref()),
                    ))
                })?;

            if collected.is_truncated() {
                if !collected.saw_complete
                    && collected.slots.iter().all(Result::is_err)
                    && let Some(Err(first_err)) = collected.slots.first()
                {
                    return Err(map_ngc_error_with_redactor(
                        first_err,
                        None,
                        &sensitive_secrets,
                        Some(self.secret_redactor.as_ref()),
                    )
                    .into());
                }
                let msg = if collected.saw_complete {
                    "branch response exceeded connector max_response_bytes and was truncated"
                } else {
                    "branch response stream ended without Complete frame (truncated)"
                };
                return Err(GapError::new(ErrorCode::ResponseTooLarge, msg));
            }

            let mut keyed_entries: Vec<(Vec<Value>, Value)> = Vec::new();
            let mut extra_errors: Vec<GraphqlError> = Vec::new();
            let proj_input = ForeachProjectionInput {
                snapshot: &self.snapshot,
                operation: &self.operation,
                branch_id: Some(&self.branch_id),
                fallback_type: self.fallback_rhs_type.as_deref(),
                lhs_is_json: self.lhs_is_json,
                response_key: &self.response_key,
                selection: &self.selection,
                variables: &self.variables,
                redactor: &*self.redactor,
                budget: &self.budget,
            };
            for (key_tuple, slot_res) in keys.iter().zip(collected.slots) {
                let rows = slot_res.map_err(|info| {
                    GapError::from(map_ngc_error_with_redactor(
                        &info,
                        None,
                        &sensitive_secrets,
                        Some(self.secret_redactor.as_ref()),
                    ))
                })?;
                for row_struct in rows {
                    match project_joined_rhs_row(&proj_input, &row_struct) {
                        ForeachRowProjection::Value { value, errors } => {
                            extra_errors.extend(errors);
                            keyed_entries.push((key_tuple.clone(), value));
                        }
                        ForeachRowProjection::NullBubble { errors } => {
                            let first_err = errors.first().cloned();
                            extra_errors.extend(errors);
                            if self.cardinality == JoinCardinality::OneToMany
                                && self.rhs_elem_non_null
                            {
                                let err = first_err.unwrap_or_else(|| {
                                    GraphqlError::new(
                                        ErrorCode::TypeMismatch,
                                        "joined non-null list element failed projection",
                                    )
                                });
                                return Err(GapError::new(err.extensions.code, err.message));
                            }
                            keyed_entries.push((key_tuple.clone(), Value::Null));
                        }
                        ForeachRowProjection::TooLarge(err) => {
                            return Err(GapError::new(ErrorCode::ResponseTooLarge, err.message));
                        }
                        ForeachRowProjection::Validation(err) => {
                            return Err(GapError::new(ErrorCode::ValidationError, err.message));
                        }
                    }
                }
            }

            Ok(ForeachChunkOutput::keyed(keyed_entries, None).with_extra_errors(extra_errors))
        })
    }
}

pub(super) fn to_proto_selection(
    fields: &[SelectionField],
) -> Vec<gap_proto::ngc::v1::SelectionField> {
    fields
        .iter()
        .filter(|f| f.name != "__typename")
        .map(|f| gap_proto::ngc::v1::SelectionField {
            name: f.name.clone(),
            alias: f.alias.clone().unwrap_or_default(),
            args: None,
            children: (!f.children.is_empty()).then(|| ProtoSelection {
                fields: to_proto_selection(&f.children),
            }),
        })
        .collect()
}

pub(super) fn collect_join_source_keys(node: &JoinNode, out: &mut BTreeSet<String>) {
    for kp in &node.keys {
        out.insert(kp.from.clone());
    }
    if let PlanNode::Join(ref inner) = node.lhs {
        collect_join_source_keys(inner, out);
    }
}

pub(super) fn collect_unaliased_selected_names_rec(
    validated: &ValidatedOperation,
    selections: &[Selection],
    vars: &Map<String, Value>,
    visited_frags: &mut BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    for sel in selections {
        match sel {
            Selection::Field(f) => {
                if selection_directives_included(&f.directives, vars) && f.alias.is_none() {
                    out.insert(f.name.as_str().to_owned());
                }
            }
            Selection::InlineFragment(inline) => {
                if selection_directives_included(&inline.directives, vars) {
                    collect_unaliased_selected_names_rec(
                        validated,
                        &inline.selection_set.selections,
                        vars,
                        visited_frags,
                        out,
                    );
                }
            }
            Selection::FragmentSpread(spread) => {
                let fname = spread.fragment_name.as_str();
                if selection_directives_included(&spread.directives, vars)
                    && visited_frags.insert(fname.to_owned())
                {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                    {
                        collect_unaliased_selected_names_rec(
                            validated,
                            &frag.selection_set.selections,
                            vars,
                            visited_frags,
                            out,
                        );
                    }
                    visited_frags.remove(fname);
                }
            }
        }
    }
}

pub(super) fn find_path_selection_unaliased_fields_rec(
    validated: &ValidatedOperation,
    selections: &[Selection],
    path: &[String],
    vars: &Map<String, Value>,
    visited_frags: &mut BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    let Some((target_key, rest)) = path.split_first() else {
        collect_unaliased_selected_names_rec(validated, selections, vars, visited_frags, out);
        return;
    };
    for sel in selections {
        match sel {
            Selection::Field(f) => {
                let rkey = f.alias.as_deref().unwrap_or(f.name.as_str());
                if rkey == target_key && selection_directives_included(&f.directives, vars) {
                    find_path_selection_unaliased_fields_rec(
                        validated,
                        &f.selection_set.selections,
                        rest,
                        vars,
                        &mut BTreeSet::new(),
                        out,
                    );
                }
            }
            Selection::InlineFragment(inline) => {
                if selection_directives_included(&inline.directives, vars) {
                    find_path_selection_unaliased_fields_rec(
                        validated,
                        &inline.selection_set.selections,
                        path,
                        vars,
                        visited_frags,
                        out,
                    );
                }
            }
            Selection::FragmentSpread(spread) => {
                let fname = spread.fragment_name.as_str();
                if selection_directives_included(&spread.directives, vars)
                    && visited_frags.insert(fname.to_owned())
                {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                    {
                        find_path_selection_unaliased_fields_rec(
                            validated,
                            &frag.selection_set.selections,
                            path,
                            vars,
                            visited_frags,
                            out,
                        );
                    }
                    visited_frags.remove(fname);
                }
            }
        }
    }
}

pub(super) fn collect_user_unaliased_fields_at_path(
    validated: &ValidatedOperation,
    path: &[String],
    vars: &Map<String, Value>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(op) = validated.operation() else {
        return out;
    };
    find_path_selection_unaliased_fields_rec(
        validated,
        &op.selection_set.selections,
        path,
        vars,
        &mut BTreeSet::new(),
        &mut out,
    );
    out
}

pub(super) fn strip_unselected_join_keys(
    val: &mut Value,
    join_keys: &BTreeSet<String>,
    keep_keys: &BTreeSet<String>,
) {
    match val {
        Value::Array(items) => {
            for item in items {
                strip_unselected_join_keys(item, join_keys, keep_keys);
            }
        }
        Value::Object(map) => {
            for k in join_keys {
                if !keep_keys.contains(k) {
                    map.remove(k);
                }
            }
        }
        _ => {}
    }
}

pub(super) fn base_rhs_fetch(node: &PlanNode) -> Option<&gap_plan::ir::Fetch> {
    match node {
        PlanNode::Fetch(f) => Some(f),
        PlanNode::Join(j) => base_rhs_fetch(&j.lhs),
        _ => None,
    }
}

pub(super) fn base_lhs_operation(node: &PlanNode) -> Option<&str> {
    match node {
        PlanNode::Fetch(f) => Some(f.operation.as_str()),
        PlanNode::Join(j) => base_lhs_operation(&j.lhs),
        _ => None,
    }
}

pub(super) fn collect_join_source_keys_typed(
    snapshot: &Snapshot,
    node: &JoinNode,
    out: &mut BTreeSet<(String, String)>,
) {
    if let Some(parent_type) = resolve_join_lhs_row_type(snapshot, &node.lhs) {
        for kp in &node.keys {
            out.insert((parent_type.clone(), kp.from.clone()));
        }
    }
    if let PlanNode::Join(ref inner) = node.lhs {
        collect_join_source_keys_typed(snapshot, inner, out);
    }
}

pub(super) fn redact_kept_pii_join_keys(
    val: &mut Value,
    snapshot: &Snapshot,
    row_type_hint: Option<&str>,
    join_keys: &BTreeSet<String>,
    keep_keys: &BTreeSet<String>,
) {
    match val {
        Value::Array(items) => {
            for item in items {
                redact_kept_pii_join_keys(item, snapshot, row_type_hint, join_keys, keep_keys);
            }
        }
        Value::Object(map) => {
            let Some(parent_type) = map
                .get("__typename")
                .and_then(Value::as_str)
                .or(row_type_hint)
                .map(str::to_owned)
            else {
                return;
            };
            for k in join_keys {
                if keep_keys.contains(k)
                    && map.contains_key(k)
                    && schema_type_field_is_pii(&snapshot.schema, &parent_type, k)
                {
                    map.insert(k.clone(), Value::String("***".to_owned()));
                }
            }
        }
        _ => {}
    }
}

pub(super) fn collect_nested_rhs_join_keys(node: &PlanNode) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let PlanNode::Join(j) = node {
        collect_join_source_keys(j, &mut out);
    }
    out
}

pub(super) fn collect_nested_rhs_join_keys_typed(
    snapshot: &Snapshot,
    node: &PlanNode,
) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    if let PlanNode::Join(j) = node {
        collect_join_source_keys_typed(snapshot, j, &mut out);
    }
    out
}

pub(super) type JoinRowsFuture<'a> = Pin<
    Box<
        dyn std::future::Future<Output = (Vec<Value>, Vec<GraphqlError>, Vec<ReceiptBranchBinding>)>
            + Send
            + 'a,
    >,
>;

pub(super) fn is_join_field_denied_for_row(
    outcome: &AuthzOutcome,
    schema: &apollo_compiler::Schema,
    path_keys: &[String],
    response_key: &str,
    row: &Value,
) -> bool {
    let Some(ref report) = outcome.report else {
        return false;
    };
    if outcome.surface_fields.len() != report.field_decisions.len() {
        return false;
    }
    let row_typename = row
        .as_object()
        .and_then(|m| m.get("__typename"))
        .and_then(Value::as_str)
        .filter(|rt| matches!(schema.types.get(*rt), Some(ExtendedType::Object(_))));

    for (fd, meta) in report
        .field_decisions
        .iter()
        .zip(outcome.surface_fields.iter())
    {
        if !meta.included
            || !matches!(
                fd.outcome,
                FieldDecisionOutcome::NullWithError | FieldDecisionOutcome::FailWhole
            )
        {
            continue;
        }
        if meta.segments.len() != path_keys.len() + 1 {
            continue;
        }
        let prefix_matches = meta
            .segments
            .iter()
            .zip(path_keys.iter())
            .all(|(seg, key)| seg.response_key == *key);
        if !prefix_matches {
            continue;
        }
        let Some(last_seg) = meta.segments.last() else {
            continue;
        };
        if last_seg.response_key != response_key {
            continue;
        }
        if let Some(rt) = row_typename
            && !schema_type_matches(schema, &last_seg.parent_type, rt)
        {
            continue;
        }
        return true;
    }
    false
}

pub(super) fn execute_join_edge_on_rows<'a>(
    state: &'a AppState,
    req: &'a ExecStageRequest,
    join_node: &'a JoinNode,
    lhs_rows: Vec<Value>,
    path_keys: Vec<String>,
    depth: usize,
) -> JoinRowsFuture<'a> {
    Box::pin(async move {
        let Some(rhs_fetch) = base_rhs_fetch(&join_node.rhs) else {
            return (lhs_rows, Vec::new(), Vec::new());
        };

        // `SEC-021`, `FED-007`, `GQL-002`: Evaluate `@skip`/`@include` on the `@join` field
        // at execution time before issuing any upstream `foreach` call or inserting the field.
        match eval_directives_included(&rhs_fetch.directives, &req.variables) {
            Ok(true) => {}
            Ok(false) => return (lhs_rows, Vec::new(), Vec::new()),
            Err(err) => return (lhs_rows, vec![err], Vec::new()),
        }

        // `SEC-021`, `SEC-023`, `FED-007`: Skip RHS `foreach` execution for rows where the
        // `@join` field (LHS or RHS) was denied with `NullWithError`/`FailWhole`.
        let rkey = &rhs_fetch.response_key;
        let mut allowed_indices = Vec::with_capacity(lhs_rows.len());
        let mut allowed_rows = Vec::with_capacity(lhs_rows.len());
        let mut updated_rows = lhs_rows;
        for (idx, row) in updated_rows.iter_mut().enumerate() {
            if is_join_field_denied_for_row(
                &req.authz_outcome,
                &req.snapshot.schema,
                &path_keys,
                rkey,
                row,
            ) {
                if let Value::Object(map) = row {
                    map.insert(rkey.clone(), Value::Null);
                }
            } else {
                allowed_indices.push(idx);
                allowed_rows.push(row.clone());
            }
        }
        if allowed_rows.is_empty() {
            return (updated_rows, Vec::new(), Vec::new());
        }

        if depth >= usize::from(gap_core::joingraph::MAX_JOIN_DEPTH) {
            return (
                updated_rows,
                vec![GraphqlError::new(
                    ErrorCode::DepthExceeded,
                    "join execution depth exceeded MAX_JOIN_DEPTH",
                )],
                Vec::new(),
            );
        }

        let branch_desc = req.snapshot.branches.get(&rhs_fetch.branch_uid);
        let max_batch = branch_desc.map_or(64, |b| b.limits.max_batch_size).max(1) as usize;
        let max_in_flight = branch_desc.map_or(32, |b| b.limits.max_in_flight).max(1) as usize;

        let query_root = req
            .snapshot
            .schema
            .schema_definition
            .query
            .as_ref()
            .map_or("Query", |n| n.as_str());
        let rhs_root_fd =
            lookup_schema_field(&req.snapshot.schema, query_root, &rhs_fetch.operation).or_else(
                || {
                    let prefixed = format!(
                        "{}_{}",
                        rhs_fetch.branch.as_str(),
                        rhs_fetch.operation.as_str()
                    );
                    lookup_schema_field(&req.snapshot.schema, query_root, &prefixed)
                },
            );
        let rhs_elem_non_null = rhs_root_fd.is_some_and(|fd| match &fd.ty {
            apollo_compiler::ast::Type::List(inner)
            | apollo_compiler::ast::Type::NonNullList(inner) => inner.is_non_null(),
            ty => ty.is_non_null(),
        });
        let fallback_rhs_type = rhs_root_fd.map(|fd| fd.ty.inner_named_type().as_str().to_owned());
        let lhs_is_json = rhs_fetch.selection.is_empty()
            && base_lhs_operation(&join_node.lhs)
                .and_then(|lhs_op| lookup_schema_field(&req.snapshot.schema, query_root, lhs_op))
                .is_some_and(|lhs_fd| {
                    let lhs_row_ty = lhs_fd.ty.inner_named_type().as_str();
                    req.snapshot.joins.active_edges().any(|edge| {
                        edge.source_type == lhs_row_ty
                            && edge.target_operation.branch() == rhs_fetch.branch
                            && edge.target_operation.name() == rhs_fetch.operation
                            && lookup_schema_field(
                                &req.snapshot.schema,
                                lhs_row_ty,
                                &edge.field_name,
                            )
                            .is_some_and(|jf| jf.ty.inner_named_type().as_str() == "JSON")
                    })
                });

        let join_cfg = JoinExecConfig {
            target_branch: rhs_fetch.branch.as_str().to_owned(),
            response_key: rhs_fetch.response_key.clone(),
            cardinality: join_node.cardinality,
            keys: join_node.keys.clone(),
            branch_max_batch_size: max_batch,
            plan_max_batch: 1000,
            branch_max_in_flight: max_in_flight,
            max_join_rows: 100_000,
            max_join_keys: 50_000,
            max_pushdown_keys: 5_000,
            on_duplicate: DuplicateKeyPolicy::Error,
            on_error: JoinErrorMode::Partial,
            requested_as_of: None,
            branch_supports_as_of: true,
            strict_as_of: false,
        };
        let budget = Arc::new(ResponseSizeBudget::new(
            state.config.exec.max_response_bytes,
            req.cancel.child_token(),
        ));
        let redactor: Arc<dyn ResponseRedactor> = Arc::new(TransportPiiRedactor {
            inner: Arc::clone(&state.redactor),
            has_pii_scope: principal_has_pii_read(&req.principal),
            protected_fields: collect_nested_rhs_join_keys_typed(&req.snapshot, &join_node.rhs),
        });
        let fetcher = RegistryForeachFetcher {
            registry: state.current_registry(),
            snapshot: Arc::clone(&req.snapshot),
            tenant: req.principal.tenant.clone(),
            branch_uid: rhs_fetch.branch_uid,
            branch_id: rhs_fetch.branch.as_str().to_owned(),
            operation: rhs_fetch.operation.clone(),
            fallback_rhs_type,
            lhs_is_json,
            response_key: rhs_fetch.response_key.clone(),
            keys: join_node.keys.clone(),
            selection: rhs_fetch.selection.clone(),
            variables: req.variables.clone(),
            deadline: req.deadline,
            cancel: req.cancel.child_token(),
            request_receipt: req.request_receipt && state.receipt_config.receipts_enabled,
            budget,
            cardinality: join_node.cardinality,
            rhs_elem_non_null,
            redactor,
            secret_redactor: Arc::clone(&state.secret_redactor),
        };

        match execute_foreach_join(allowed_rows, &join_cfg, &fetcher, None, &req.cancel).await {
            Ok(res) => {
                let mut executed_map = BTreeMap::new();
                if res.upstream_calls > 0 {
                    insert_branch_binding(
                        &req.snapshot,
                        rhs_fetch.branch_uid,
                        &rhs_fetch.branch,
                        &rhs_fetch.operation,
                        &mut executed_map,
                    );
                }
                let mut executed_bindings: Vec<ReceiptBranchBinding> =
                    executed_map.into_values().collect();
                let mut rows = if allowed_indices.len() == updated_rows.len() {
                    res.rows
                } else {
                    for (slot_idx, enriched) in allowed_indices.into_iter().zip(res.rows) {
                        if let Some(slot) = updated_rows.get_mut(slot_idx) {
                            *slot = enriched;
                        }
                    }
                    updated_rows
                };
                let mut errors = res.extra_errors;
                errors.extend(
                    res.errors
                        .into_iter()
                        .map(JoinFieldError::into_graphql_error),
                );

                // `FED-006`, `FED-007`: Execute any chained/nested `@join` edges attached to `join_node.rhs`
                // on the intermediate RHS objects before stripping unselected intermediate join keys.
                if let PlanNode::Join(ref nested_rhs_join) = join_node.rhs {
                    let rkey = &rhs_fetch.response_key;
                    let mut positions: Vec<(usize, Option<usize>)> = Vec::new();
                    let mut rhs_objs: Vec<Value> = Vec::new();
                    for (row_idx, row) in rows.iter().enumerate() {
                        if let Some(val) = row.get(rkey) {
                            match val {
                                Value::Object(_) => {
                                    positions.push((row_idx, None));
                                    rhs_objs.push(val.clone());
                                }
                                Value::Array(arr) => {
                                    for (arr_idx, item) in arr.iter().enumerate() {
                                        if item.is_object() {
                                            positions.push((row_idx, Some(arr_idx)));
                                            rhs_objs.push(item.clone());
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }

                    let mut child_path = path_keys;
                    child_path.push(rkey.clone());
                    let rhs_join_keys = collect_nested_rhs_join_keys(&join_node.rhs);
                    let rhs_keep_keys = collect_user_unaliased_fields_at_path(
                        &req.validated,
                        &child_path,
                        &req.variables,
                    );

                    if !rhs_objs.is_empty() {
                        let (mut enriched_objs, nested_errs, nested_bindings) =
                            execute_nested_rhs_join_chain(
                                state,
                                req,
                                nested_rhs_join,
                                rhs_objs,
                                child_path,
                                depth + 1,
                            )
                            .await;
                        errors.extend(nested_errs);
                        executed_bindings.extend(nested_bindings);
                        let rhs_row_type =
                            resolve_join_lhs_row_type(&req.snapshot, &nested_rhs_join.lhs);
                        let has_pii_read = principal_has_pii_read(&req.principal);
                        for obj in &mut enriched_objs {
                            strip_unselected_join_keys(obj, &rhs_join_keys, &rhs_keep_keys);
                            if !has_pii_read {
                                redact_kept_pii_join_keys(
                                    obj,
                                    &req.snapshot,
                                    rhs_row_type.as_deref(),
                                    &rhs_join_keys,
                                    &rhs_keep_keys,
                                );
                            }
                        }
                        for ((row_idx, arr_idx_opt), enriched) in
                            positions.into_iter().zip(enriched_objs)
                        {
                            if let Some(Value::Object(row_map)) = rows.get_mut(row_idx) {
                                match arr_idx_opt {
                                    None => {
                                        row_map.insert(rkey.clone(), enriched);
                                    }
                                    Some(arr_idx) => {
                                        if let Some(Value::Array(arr)) = row_map.get_mut(rkey)
                                            && let Some(slot) = arr.get_mut(arr_idx)
                                        {
                                            *slot = enriched;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                (rows, errors, executed_bindings)
            }
            Err(err) => (updated_rows, vec![GraphqlError::from(err)], Vec::new()),
        }
    })
}

pub(super) fn execute_nested_rhs_join_chain<'a>(
    state: &'a AppState,
    req: &'a ExecStageRequest,
    join_node: &'a JoinNode,
    lhs_rows: Vec<Value>,
    path_keys: Vec<String>,
    depth: usize,
) -> JoinRowsFuture<'a> {
    Box::pin(async move {
        let mut errors = Vec::new();
        let mut bindings = Vec::new();
        let rows = if let PlanNode::Join(ref inner_lhs_join) = join_node.lhs {
            let (next_rows, inner_errs, inner_bindings) = execute_nested_rhs_join_chain(
                state,
                req,
                inner_lhs_join,
                lhs_rows,
                path_keys.clone(),
                depth,
            )
            .await;
            errors.extend(inner_errs);
            bindings.extend(inner_bindings);
            next_rows
        } else {
            lhs_rows
        };
        let (final_rows, hop_errs, hop_bindings) =
            execute_join_edge_on_rows(state, req, join_node, rows, path_keys, depth).await;
        errors.extend(hop_errs);
        bindings.extend(hop_bindings);
        (final_rows, errors, bindings)
    })
}

pub(super) async fn execute_join_root_inner(
    state: &AppState,
    exec_layer: &ExecLayer,
    req: &ExecStageRequest,
    join_node: &JoinNode,
    strip_join_keys: bool,
) -> (ExecResponse, Vec<ReceiptBranchBinding>) {
    let (lhs_resp, mut executed_bindings) =
        execute_plan_node_with_branches(state, exec_layer, req, &join_node.lhs, false).await;

    let Some(Value::Object(mut data_map)) = lhs_resp.data else {
        return (lhs_resp, executed_bindings);
    };
    let Some((lhs_root_key, lhs_val)) = data_map.iter().next().map(|(k, v)| (k.clone(), v.clone()))
    else {
        return (
            ExecResponse {
                data: Some(Value::Object(data_map)),
                errors: lhs_resp.errors,
                extensions: lhs_resp.extensions,
            },
            executed_bindings,
        );
    };

    let (lhs_rows, was_single) = match lhs_val {
        Value::Array(arr) => (arr, false),
        Value::Object(_) => (vec![lhs_val], true),
        other => {
            data_map.insert(lhs_root_key, other);
            return (
                ExecResponse {
                    data: Some(Value::Object(data_map)),
                    errors: lhs_resp.errors,
                    extensions: lhs_resp.extensions,
                },
                executed_bindings,
            );
        }
    };

    let mut join_keys = BTreeSet::new();
    let mut keep_keys = BTreeSet::new();
    if strip_join_keys {
        collect_join_source_keys(join_node, &mut join_keys);
        keep_keys = collect_user_unaliased_fields_at_path(
            &req.validated,
            std::slice::from_ref(&lhs_root_key),
            &req.variables,
        );
    }

    let (rows, join_errors, join_bindings) = execute_join_edge_on_rows(
        state,
        req,
        join_node,
        lhs_rows,
        vec![lhs_root_key.clone()],
        0,
    )
    .await;
    executed_bindings.extend(join_bindings);

    let mut stitched = if was_single {
        rows.into_iter().next().unwrap_or(Value::Null)
    } else {
        Value::Array(rows)
    };
    if strip_join_keys {
        strip_unselected_join_keys(&mut stitched, &join_keys, &keep_keys);
        if !principal_has_pii_read(&req.principal) {
            let lhs_row_type = resolve_join_lhs_row_type(&req.snapshot, &join_node.lhs);
            redact_kept_pii_join_keys(
                &mut stitched,
                &req.snapshot,
                lhs_row_type.as_deref(),
                &join_keys,
                &keep_keys,
            );
        }
    }
    data_map.insert(lhs_root_key, stitched);

    let mut errors = lhs_resp.errors;
    errors.extend(join_errors);
    let data_val = Value::Object(data_map);
    let partial = gql051_partial(Some(&data_val), &errors, false);
    (
        ExecResponse {
            data: Some(data_val),
            errors,
            extensions: GapExtensions {
                generation: req.snapshot.generation,
                cost: lhs_resp.extensions.cost,
                partial,
                receipt: None,
                provenance: Vec::new(),
            },
        },
        executed_bindings,
    )
}
