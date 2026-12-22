//! Caller-scoped Cedar visibility, fast-path visibility checks, executed-branch collection, and join folding.

use super::*;

pub(super) fn map_actor_kind(kind: PrincipalKind) -> ActorPrincipalKind {
    match kind {
        PrincipalKind::Human => ActorPrincipalKind::Human,
        PrincipalKind::Agent => ActorPrincipalKind::Agent,
        PrincipalKind::Service => ActorPrincipalKind::Service,
    }
}

pub(super) fn build_pseudonymous_actor_chain(
    principal: &Principal,
    tenant_salt: &[u8; 32],
) -> Vec<String> {
    let mut chain = Vec::with_capacity(1 + principal.delegation.len());
    for d in &principal.delegation {
        chain.push(pseudonymize_actor_id(
            map_actor_kind(d.kind),
            &d.id,
            tenant_salt,
        ));
    }
    chain.push(pseudonymize_actor_id(
        map_actor_kind(principal.kind),
        &principal.id,
        tenant_salt,
    ));
    chain
}

pub(super) fn is_plan_target_denied(
    authz_outcome: &AuthzOutcome,
    path_keys: &[String],
    response_key: &str,
) -> bool {
    let Some(ref report) = authz_outcome.report else {
        return false;
    };
    if authz_outcome.surface_fields.len() != report.field_decisions.len() {
        return false;
    }
    if report
        .field_decisions
        .iter()
        .any(|fd| fd.outcome == FieldDecisionOutcome::FailWhole)
    {
        return true;
    }
    let mut by_parent: BTreeMap<&str, bool> = BTreeMap::new();
    for (fd, meta) in report
        .field_decisions
        .iter()
        .zip(authz_outcome.surface_fields.iter())
    {
        if !meta.included || meta.segments.len() != path_keys.len() + 1 {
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
        let denied = matches!(
            fd.outcome,
            FieldDecisionOutcome::NullWithError | FieldDecisionOutcome::FailWhole
        );
        let entry = by_parent
            .entry(last_seg.parent_type.as_str())
            .or_insert(false);
        *entry |= denied;
    }
    !by_parent.is_empty() && by_parent.values().all(|&denied| denied)
}

pub(super) fn collect_executed_branches_rec(
    snapshot: &Snapshot,
    node: &PlanNode,
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
    path_keys: &[String],
    include_joins: bool,
    out: &mut BTreeMap<(String, String), ReceiptBranchBinding>,
) {
    match node {
        PlanNode::Fetch(f) => {
            if !eval_directives_included(&f.directives, vars).unwrap_or(true) {
                return;
            }
            if is_plan_target_denied(authz_outcome, path_keys, &f.response_key) {
                return;
            }
            insert_branch_binding(snapshot, f.branch_uid, &f.branch, &f.operation, out);
        }
        PlanNode::Mutate(m) => {
            if !eval_directives_included(&m.directives, vars).unwrap_or(true) {
                return;
            }
            if is_plan_target_denied(authz_outcome, path_keys, &m.response_key) {
                return;
            }
            insert_branch_binding(snapshot, m.branch_uid, &m.branch, &m.operation, out);
        }
        PlanNode::Join(j) => {
            collect_executed_branches_rec(
                snapshot,
                &j.lhs,
                vars,
                authz_outcome,
                path_keys,
                include_joins,
                out,
            );
            if include_joins {
                let mut rhs_path = path_keys.to_vec();
                if let Some(lhs_key) = base_lhs_response_key(&j.lhs) {
                    rhs_path.push(lhs_key.to_owned());
                }
                if let Some(rhs_fetch) = base_rhs_fetch(&j.rhs) {
                    if eval_directives_included(&rhs_fetch.directives, vars).unwrap_or(true)
                        && !is_plan_target_denied(authz_outcome, &rhs_path, &rhs_fetch.response_key)
                    {
                        collect_executed_branches_rec(
                            snapshot,
                            &j.rhs,
                            vars,
                            authz_outcome,
                            &rhs_path,
                            include_joins,
                            out,
                        );
                    }
                } else {
                    collect_executed_branches_rec(
                        snapshot,
                        &j.rhs,
                        vars,
                        authz_outcome,
                        &rhs_path,
                        include_joins,
                        out,
                    );
                }
            }
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            for child in nodes {
                collect_executed_branches_rec(
                    snapshot,
                    child,
                    vars,
                    authz_outcome,
                    path_keys,
                    include_joins,
                    out,
                );
            }
        }
        PlanNode::DataflowBind(b) => collect_executed_branches_rec(
            snapshot,
            &b.child,
            vars,
            authz_outcome,
            path_keys,
            include_joins,
            out,
        ),
        PlanNode::BatchBind(b) => collect_executed_branches_rec(
            snapshot,
            &b.child,
            vars,
            authz_outcome,
            path_keys,
            include_joins,
            out,
        ),
        PlanNode::Flatten { child, .. } => collect_executed_branches_rec(
            snapshot,
            child,
            vars,
            authz_outcome,
            path_keys,
            include_joins,
            out,
        ),
        PlanNode::Gate(g) => collect_executed_branches_rec(
            snapshot,
            &g.child,
            vars,
            authz_outcome,
            path_keys,
            include_joins,
            out,
        ),
        PlanNode::Traverse(_) | PlanNode::DataflowPipeline(_) => {}
    }
}

pub(crate) fn collect_executed_branches_from_plan(
    snapshot: &Snapshot,
    node: &PlanNode,
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
) -> Vec<ReceiptBranchBinding> {
    let mut map: BTreeMap<(String, String), ReceiptBranchBinding> = BTreeMap::new();
    collect_executed_branches_rec(snapshot, node, vars, authz_outcome, &[], true, &mut map);
    map.into_values().collect()
}

pub(super) fn base_lhs_response_key(node: &PlanNode) -> Option<&str> {
    match node {
        PlanNode::Fetch(f) => Some(f.response_key.as_str()),
        PlanNode::Join(j) => base_lhs_response_key(&j.lhs),
        _ => None,
    }
}

pub(super) fn insert_branch_binding(
    snapshot: &Snapshot,
    branch_uid: BranchUid,
    branch_slug: &gap_core::ids::BranchId,
    op_name: &str,
    out: &mut BTreeMap<(String, String), ReceiptBranchBinding>,
) {
    let Some(bd) = snapshot.branches.get(&branch_uid) else {
        return;
    };
    let op_desc = bd
        .operations
        .iter()
        .find(|o| o.id.name() == op_name || o.id.as_str() == op_name);
    let op_id = op_desc.map_or_else(
        || format!("{}.{op_name}", branch_slug.as_str()),
        |o| o.id.as_str().to_owned(),
    );
    let op_desc_hash = op_desc
        .map(|o| hex_encode(&o.desc_hash))
        .unwrap_or_else(|| hex_encode(&blake3_hash(op_id.as_bytes())));
    let trust_str = match bd.trust {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    };
    let binding = ReceiptBranchBinding {
        branch_uid: branch_uid.to_string(),
        branch_id: bd.id.as_str().to_owned(),
        trust_tier: trust_str.to_owned(),
        spec_hash: hex_encode(&bd.spec_hash),
        pinned_desc_hash: hex_encode(&bd.pinned_desc_hash),
        operation_id: op_id.clone(),
        operation_desc_hash: op_desc_hash,
    };
    out.entry((binding.branch_id.clone(), op_id))
        .or_insert(binding);
}

pub(super) fn selection_directives_match(
    a: &[gap_plan::ir::SelectionDirective],
    b: &[gap_plan::ir::SelectionDirective],
) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(x, y)| {
            x.name == y.name
                && serde_json::to_value(&x.if_arg).ok() == serde_json::to_value(&y.if_arg).ok()
        })
}

pub(super) fn merge_selection_fields(dst: &mut Vec<SelectionField>, incoming: Vec<SelectionField>) {
    for sel in incoming {
        let rkey = sel.response_key();
        if let Some(existing) = dst.iter_mut().find(|e| {
            e.response_key() == rkey
                && e.name == sel.name
                && e.type_condition == sel.type_condition
                && selection_directives_match(&e.directives, &sel.directives)
        }) {
            merge_selection_fields(&mut existing.children, sel.children);
        } else {
            dst.push(sel);
        }
    }
}

pub(super) fn fold_fetch_joins_for_type(
    mut lhs_fetch: gap_plan::ir::Fetch,
    source_type: &str,
    alt_source_type: Option<&str>,
    snapshot: &Snapshot,
    current_depth: u8,
) -> GapResult<PlanNode> {
    let mut kept_selection = Vec::with_capacity(lhs_fetch.selection.len());
    let mut join_requests: Vec<(JoinFieldPlanRequest, Vec<gap_plan::ir::SelectionDirective>)> =
        Vec::new();
    let mut required_source_fields = BTreeSet::new();
    let mut rhs_meta: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();

    for sel in lhs_fetch.selection {
        let edge_opt = snapshot
            .joins
            .lookup(source_type, &sel.name)
            .or_else(|| alt_source_type.and_then(|alt| snapshot.joins.lookup(alt, &sel.name)));
        if let Some(edge) = edge_opt {
            for kp in &edge.keys {
                required_source_fields.insert(kp.source_field.clone());
            }
            let stub_type = lookup_schema_field(&snapshot.schema, source_type, &sel.name)
                .or_else(|| {
                    alt_source_type
                        .and_then(|alt| lookup_schema_field(&snapshot.schema, alt, &sel.name))
                })
                .map(|fd| fd.ty.inner_named_type().as_str().to_owned());
            let rhs_target_type =
                resolve_join_target_type(&snapshot.schema, edge).map(str::to_owned);
            let response_key = sel.alias.unwrap_or_else(|| sel.name.clone());
            rhs_meta.insert(response_key.clone(), (rhs_target_type, stub_type));
            if let Some((existing_req, _)) = join_requests.iter_mut().find(|(req, dirs)| {
                req.source_type == edge.source_type
                    && req.field_name == sel.name
                    && req.response_key == response_key
                    && selection_directives_match(dirs, &sel.directives)
            }) {
                merge_selection_fields(&mut existing_req.selection, sel.children);
            } else {
                join_requests.push((
                    JoinFieldPlanRequest {
                        source_type: edge.source_type.clone(),
                        field_name: sel.name,
                        response_key,
                        selection: sel.children,
                        arguments: BTreeMap::new(),
                        pushdown: RequestedPushdown::default(),
                        current_depth,
                    },
                    sel.directives,
                ));
            }
        } else {
            kept_selection.push(sel);
        }
    }

    if join_requests.is_empty() {
        lhs_fetch.selection = kept_selection;
        return Ok(PlanNode::Fetch(lhs_fetch));
    }

    for req_field in required_source_fields {
        let already_selected = kept_selection
            .iter()
            .any(|s| s.name == req_field && s.alias.is_none() && s.directives.is_empty());
        if !already_selected {
            kept_selection.push(SelectionField::leaf(req_field));
        }
    }
    lhs_fetch.selection = kept_selection;
    let planned =
        plan_joins_for_fetch_with_directives(PlanNode::Fetch(lhs_fetch), snapshot, &join_requests)?;
    fold_nested_rhs_joins(
        planned.node,
        snapshot,
        &rhs_meta,
        current_depth.saturating_add(1),
    )
}

pub(super) fn fold_nested_rhs_joins(
    node: PlanNode,
    snapshot: &Snapshot,
    rhs_meta: &BTreeMap<String, (Option<String>, Option<String>)>,
    next_depth: u8,
) -> GapResult<PlanNode> {
    match node {
        PlanNode::Join(mut join_node) => {
            join_node.lhs = fold_nested_rhs_joins(join_node.lhs, snapshot, rhs_meta, next_depth)?;
            if let PlanNode::Fetch(rhs_fetch) = join_node.rhs {
                let (rhs_target_opt, stub_opt) = rhs_meta
                    .get(&rhs_fetch.response_key)
                    .cloned()
                    .unwrap_or((None, None));
                let fallback_ty = if rhs_target_opt.is_none() {
                    let query_root = snapshot
                        .schema
                        .schema_definition
                        .query
                        .as_ref()
                        .map_or("Query", |n| n.as_str());
                    lookup_schema_field(&snapshot.schema, query_root, &rhs_fetch.operation)
                        .or_else(|| {
                            let prefixed = format!(
                                "{}_{}",
                                rhs_fetch.branch.as_str(),
                                rhs_fetch.operation.as_str()
                            );
                            lookup_schema_field(&snapshot.schema, query_root, &prefixed)
                        })
                        .map(|fd| fd.ty.inner_named_type().as_str().to_owned())
                } else {
                    None
                };
                if let Some(target_ty) = rhs_target_opt.or(fallback_ty) {
                    join_node.rhs = fold_fetch_joins_for_type(
                        rhs_fetch,
                        &target_ty,
                        stub_opt.as_deref(),
                        snapshot,
                        next_depth,
                    )?;
                } else {
                    join_node.rhs = PlanNode::Fetch(rhs_fetch);
                }
            }
            Ok(PlanNode::Join(join_node))
        }
        other => Ok(other),
    }
}

pub(super) fn fold_fetch_joins(
    lhs_fetch: gap_plan::ir::Fetch,
    snapshot: &Snapshot,
) -> GapResult<PlanNode> {
    let query_root = snapshot
        .schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |n| n.as_str());
    let Some(root_field_def) =
        lookup_schema_field(&snapshot.schema, query_root, &lhs_fetch.operation)
    else {
        return Ok(PlanNode::Fetch(lhs_fetch));
    };
    let root_type = root_field_def.ty.inner_named_type().as_str();
    fold_fetch_joins_for_type(lhs_fetch, root_type, None, snapshot, 1)
}

/// Rewrites `PlanNode::Fetch` (including inside `Parallel` / `Sequence`) to attach any
/// `ACTIVE` cross-branch `@join` edges via [`plan_joins_for_fetch`] (`FED-006`, `RUN-013`).
///
/// # Errors
///
/// Returns [`GapError`] if join planning fails (e.g. unbatchable or quarantined target branch).
pub(crate) fn fold_active_joins_in_plan(
    node: PlanNode,
    snapshot: &Snapshot,
) -> GapResult<PlanNode> {
    if snapshot.joins.active_edge_count() == 0 {
        return Ok(node);
    }
    match node {
        PlanNode::Fetch(lhs_fetch) => fold_fetch_joins(lhs_fetch, snapshot),
        PlanNode::Parallel { nodes } => {
            let mut out = Vec::with_capacity(nodes.len());
            for child in nodes {
                out.push(fold_active_joins_in_plan(child, snapshot)?);
            }
            Ok(PlanNode::Parallel { nodes: out })
        }
        PlanNode::Sequence { nodes } => {
            let mut out = Vec::with_capacity(nodes.len());
            for child in nodes {
                out.push(fold_active_joins_in_plan(child, snapshot)?);
            }
            Ok(PlanNode::Sequence { nodes: out })
        }
        other => Ok(other),
    }
}

pub(super) fn plan_node_contains_join(node: &PlanNode) -> bool {
    match node {
        PlanNode::Join(_) => true,
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            nodes.iter().any(plan_node_contains_join)
        }
        PlanNode::Flatten { child, .. } => plan_node_contains_join(child),
        PlanNode::Gate(g) => plan_node_contains_join(&g.child),
        PlanNode::DataflowBind(b) => plan_node_contains_join(&b.child),
        PlanNode::BatchBind(b) => plan_node_contains_join(&b.child),
        PlanNode::Fetch(_)
        | PlanNode::Mutate(_)
        | PlanNode::Traverse(_)
        | PlanNode::DataflowPipeline(_) => false,
    }
}

/// Caller-scoped Cedar [`gap_ql::Visibility`] predicate (`GQL-024`, `GQL-062`, `ING-052`, `INV-05`).
pub struct RequestPolicyVisibility<'a> {
    snapshot: &'a Snapshot,
    policy: &'a CompiledPolicySet,
    principal: &'a Principal,
    delegators: Vec<Principal>,
    authz_context: &'a AuthzContext,
    allow_execution: bool,
}

impl<'a> RequestPolicyVisibility<'a> {
    /// Constructs a strict `Discover`-only visibility predicate for GraphQL introspection and `explain`.
    #[must_use]
    pub fn new(
        snapshot: &'a Snapshot,
        policy: &'a CompiledPolicySet,
        principal: &'a Principal,
        authz_context: &'a AuthzContext,
    ) -> Self {
        Self {
            snapshot,
            policy,
            principal,
            delegators: delegation_principals(principal),
            authz_context,
            allow_execution: false,
        }
    }

    /// Also permits fields authorized for `AuthzAction::Execute` (`Query`/nested) or
    /// `AuthzAction::Mutate` (`Mutation` root) during HTTP request validation (`OperationService`),
    /// while introspection (`__schema`, `__type`) and `explain` remain strictly `Discover`-only.
    #[must_use]
    pub const fn with_execution(mut self, allow: bool) -> Self {
        self.allow_execution = allow;
        self
    }

    fn eval_field_policy(&self, res: &ResourceAttributes, is_mutation_root: bool) -> bool {
        self.eval_field_policies(&[res], is_mutation_root)
    }

    fn eval_field_policies(
        &self,
        candidates: &[&ResourceAttributes],
        is_mutation_root: bool,
    ) -> bool {
        let eval_group = |targets: &[ResourceAttributes],
                          action: AuthzAction,
                          ctx: &AuthzContext|
         -> (bool, bool, Vec<String>) {
            let mut any_allow = false;
            let mut explicit_forbid_ids: Vec<String> = Vec::new();
            for target in targets {
                let (_, eval) = evaluate_op_or_element_with_delegators(
                    self.policy,
                    self.principal,
                    &self.delegators,
                    action,
                    target,
                    ctx,
                );
                if eval.decision == DecisionKind::Deny && !eval.determining_policies.is_empty() {
                    explicit_forbid_ids = eval.determining_policies;
                    return (false, true, explicit_forbid_ids);
                }
                if eval.decision == DecisionKind::Allow {
                    any_allow = true;
                }
            }
            (any_allow, false, explicit_forbid_ids)
        };

        let check_with = |targets: &[ResourceAttributes]| -> bool {
            let (disc_allow, _disc_forbid, _) =
                eval_group(targets, AuthzAction::Discover, self.authz_context);
            if disc_allow {
                return true;
            }
            if self.allow_execution {
                let exec_action = if is_mutation_root {
                    AuthzAction::Mutate
                } else {
                    AuthzAction::Execute
                };
                let (exec_allow, exec_forbid, det_ids) =
                    eval_group(targets, exec_action, self.authz_context);
                if exec_allow {
                    return true;
                }
                // Approval-deferrable mutations (`forbid-mutate-irreversible-or-unknown-unapproved`,
                // `forbid-mutate-rule-of-two-high-risk`, `forbid-mutate-tainted-dataflow`) remain
                // visible for authorized mutators so `runPipeline` reaches `ApprovalGate`
                // (`INPUT_REQUIRED`) and `DirectMutation` reaches `ApprovalProof` verification,
                // while callers lacking `Mutate` scope stay denied (`403 GAP_FORBIDDEN`).
                if is_mutation_root
                    && exec_forbid
                    && !det_ids.is_empty()
                    && det_ids.iter().all(|id| {
                        id == "forbid-mutate-irreversible-or-unknown-unapproved"
                            || id == "forbid-mutate-rule-of-two-high-risk"
                            || id == "forbid-mutate-tainted-dataflow"
                    })
                {
                    let mut pre_approval_ctx = self.authz_context.clone();
                    pre_approval_ctx.approved = true;
                    pre_approval_ctx.approver_is_different = true;
                    let (after_allow, _, _) = eval_group(targets, exec_action, &pre_approval_ctx);
                    if after_allow {
                        return true;
                    }
                }
                return false;
            }
            false
        };

        let owned_targets: Vec<ResourceAttributes> =
            candidates.iter().map(|r| (*r).clone()).collect();
        if check_with(&owned_targets) {
            return true;
        }
        // During HTTP request execution (`OperationService`), allow an otherwise-authorized caller
        // to reach `AuthzService::check_touched_branches_usable` so Quarantined/Disabled branches
        // return `422 GAP_BRANCH_QUARANTINED` / `GAP_BRANCH_UNAVAILABLE` rather than `403`,
        // while unauthorized callers still get `403 GAP_FORBIDDEN`. Strict `Discover`-only mode
        // (`allow_execution == false`) keeps Quarantined/Disabled branches hidden.
        if self.allow_execution
            && owned_targets.iter().any(|res| {
                matches!(
                    res.status,
                    BranchStatus::Quarantined | BranchStatus::Disabled
                )
            })
        {
            let active_targets: Vec<ResourceAttributes> = owned_targets
                .into_iter()
                .map(|mut res| {
                    if matches!(
                        res.status,
                        BranchStatus::Quarantined | BranchStatus::Disabled
                    ) {
                        res.status = BranchStatus::Active;
                    }
                    res
                })
                .collect();
            return check_with(&active_targets);
        }
        false
    }
}

impl gap_ql::Visibility for RequestPolicyVisibility<'_> {
    fn can_see_type(&self, type_name: &str) -> bool {
        if matches!(
            type_name,
            "Int" | "Float" | "String" | "Boolean" | "ID" | "DateTime" | "JSON" | "Cursor"
        ) || type_name.starts_with("__")
            || matches!(type_name, "Query" | "Mutation" | "Subscription")
        {
            return true;
        }
        let field_names: Vec<&str> = match self.snapshot.schema.types.get(type_name) {
            Some(ExtendedType::Object(obj)) => obj.fields.keys().map(|n| n.as_str()).collect(),
            Some(ExtendedType::Interface(iface)) => {
                iface.fields.keys().map(|n| n.as_str()).collect()
            }
            _ => return true,
        };
        let mut any_owned = false;
        for fname in &field_names {
            let coord = FieldCoordinate::new(type_name, *fname);
            if self.snapshot.ownership.owner(&coord).is_some() {
                any_owned = true;
                if self.can_see_field(type_name, fname) {
                    return true;
                }
            }
        }
        !any_owned
    }

    fn can_see_field(&self, parent_type: &str, field_name: &str) -> bool {
        if parent_type.starts_with("__") || field_name.starts_with("__") {
            return true;
        }
        if let Some(edge) = self.snapshot.joins.lookup(parent_type, field_name) {
            let target_branch_id = edge.target_operation.branch();
            let Some(rhs_bd) = self
                .snapshot
                .branches
                .values()
                .find(|bd| bd.id == target_branch_id)
            else {
                return false;
            };
            let rhs_op_desc = rhs_bd.operations.iter().find(|o| {
                o.id == edge.target_operation || o.id.name() == edge.target_operation.name()
            });
            let mut rhs_res = ResourceAttributes::operation(
                edge.target_operation.as_str(),
                self.principal.tenant.clone(),
                rhs_bd.id.as_str(),
                rhs_bd.trust,
                rhs_op_desc.map_or(SideEffectLevel::None, |o| o.side_effect.level),
            );
            rhs_res.status = rhs_bd.status;
            if let Some(od) = rhs_op_desc {
                rhs_res.group = od.group.to_string();
            }
            if !self.eval_field_policy(&rhs_res, false) {
                return false;
            }
        }
        let coord = FieldCoordinate::new(parent_type, field_name);
        let Some(uid) = self.snapshot.ownership.owner(&coord) else {
            return true;
        };
        let Some(bd) = self.snapshot.branches.get(&uid) else {
            return false;
        };
        let op_desc = bd
            .operations
            .iter()
            .find(|o| o.id.name() == field_name || o.id.as_str() == field_name);
        let side_effect = op_desc.map_or_else(
            || {
                if parent_type == "Mutation" {
                    SideEffectLevel::Irreversible
                } else {
                    SideEffectLevel::None
                }
            },
            |o| o.side_effect.level,
        );
        let op_id = op_desc.map_or_else(
            || format!("{}.{field_name}", bd.id.as_str()),
            |o| o.id.as_str().to_owned(),
        );
        let field_def = lookup_schema_field(&self.snapshot.schema, parent_type, field_name);
        let classification = field_def
            .map(field_classification)
            .unwrap_or(FieldClassification::Normal);
        let mut res = ResourceAttributes::operation(
            op_id,
            self.principal.tenant.clone(),
            bd.id.as_str(),
            bd.trust,
            side_effect,
        );
        res.status = bd.status;
        if let Some(od) = op_desc {
            res.group = od.group.to_string();
        }
        if classification == FieldClassification::Pii {
            res.classification = "pii".to_owned();
        } else if classification == FieldClassification::Confidential {
            res.classification = "confidential".to_owned();
        }
        if parent_type != bd.id.as_str()
            && !matches!(parent_type, "Query" | "Mutation" | "Subscription")
        {
            let mut type_res = ResourceAttributes::operation(
                format!("{parent_type}.{field_name}"),
                self.principal.tenant.clone(),
                bd.id.as_str(),
                bd.trust,
                side_effect,
            );
            type_res.status = bd.status;
            type_res.group = res.group.clone();
            type_res.classification = res.classification.clone();
            self.eval_field_policies(&[&res, &type_res], parent_type == "Mutation")
        } else {
            self.eval_field_policy(&res, parent_type == "Mutation")
        }
    }

    fn has_admin_schema(&self) -> bool {
        self.principal.scopes.contains("admin:schema")
    }
}

pub(super) fn is_active_join_or_non_join(directives: &apollo_compiler::ast::DirectiveList) -> bool {
    let Some(join_dir) = directives.get("join") else {
        return true;
    };
    for arg in &join_dir.arguments {
        if arg.name.as_str() == "status"
            && let apollo_compiler::ast::Value::Enum(status) = &*arg.value
        {
            return status.as_str() == "ACTIVE";
        }
    }
    false
}

pub(super) struct FastVisibilityCtx<'a> {
    pub(super) schema: &'a apollo_compiler::Schema,
    pub(super) doc: &'a apollo_compiler::ExecutableDocument,
    pub(super) vis: &'a dyn gap_ql::Visibility,
    pub(super) query_root_name: &'a str,
    pub(super) visiting: BTreeSet<String>,
    pub(super) verified_visible: BTreeSet<String>,
    pub(super) visited_frags: BTreeSet<String>,
    pub(super) verified_frags: BTreeSet<String>,
}

impl<'a> FastVisibilityCtx<'a> {
    fn is_type_visible(&mut self, ty_name: &str, hit_cycle: &mut bool) -> bool {
        if matches!(ty_name, "Int" | "Float" | "String" | "Boolean" | "ID")
            || ty_name.starts_with("__")
        {
            return true;
        }
        if self.verified_visible.contains(ty_name) {
            return true;
        }
        if !self.visiting.insert(ty_name.to_owned()) {
            *hit_cycle = true;
            return true;
        }

        let mut local_cycle = false;
        let visible = if ty_name != self.query_root_name && !self.vis.can_see_type(ty_name) {
            false
        } else {
            match self.schema.types.get(ty_name) {
                Some(ExtendedType::Scalar(_)) => true,
                Some(ExtendedType::InputObject(io)) => {
                    !io.fields.is_empty()
                        && io.fields.iter().all(|(fname, fdef)| {
                            self.vis.can_see_input_field(ty_name, fname.as_str())
                                && self.is_type_visible(
                                    fdef.ty.inner_named_type().as_str(),
                                    &mut local_cycle,
                                )
                        })
                }
                Some(ExtendedType::Enum(e)) => {
                    !e.values.is_empty()
                        && e.values
                            .keys()
                            .all(|vname| self.vis.can_see_enum_value(ty_name, vname.as_str()))
                }
                Some(ExtendedType::Union(u)) => u
                    .members
                    .iter()
                    .any(|m| self.is_type_visible(m.name.as_str(), &mut local_cycle)),
                Some(ExtendedType::Object(obj)) => {
                    ty_name == self.query_root_name
                        || obj.fields.iter().any(|(fname, fdef)| {
                            self.field_survives_projection(
                                ty_name,
                                fname.as_str(),
                                fdef,
                                &mut local_cycle,
                            )
                        })
                }
                Some(ExtendedType::Interface(iface)) => iface.fields.iter().any(|(fname, fdef)| {
                    self.field_survives_projection(ty_name, fname.as_str(), fdef, &mut local_cycle)
                }),
                None => false,
            }
        };

        self.visiting.remove(ty_name);
        if visible {
            if local_cycle {
                *hit_cycle = true;
            } else {
                self.verified_visible.insert(ty_name.to_owned());
            }
        }
        visible
    }

    fn field_survives_projection(
        &mut self,
        parent_ty: &str,
        fname: &str,
        fdef: &apollo_compiler::Node<FieldDefinition>,
        hit_cycle: &mut bool,
    ) -> bool {
        if !self.vis.can_see_field(parent_ty, fname) {
            return false;
        }
        if !is_active_join_or_non_join(&fdef.directives) {
            return false;
        }
        if !self.is_type_visible(fdef.ty.inner_named_type().as_str(), hit_cycle) {
            return false;
        }
        for arg in &fdef.arguments {
            if arg.ty.is_non_null() && arg.default_value.is_none() {
                if !self
                    .vis
                    .can_see_argument(parent_ty, fname, arg.name.as_str())
                {
                    return false;
                }
                if !self.is_type_visible(arg.ty.inner_named_type().as_str(), hit_cycle) {
                    return false;
                }
            }
        }
        true
    }

    fn selections_use_only_visible_elements(
        &mut self,
        parent_ty: &str,
        selections: &[Selection],
    ) -> bool {
        let mut hit_cycle = false;
        for sel in selections {
            match sel {
                Selection::Field(field) => {
                    let fname = field.name.as_str();
                    if fname == "__typename" {
                        continue;
                    }
                    if fname.starts_with("__")
                        || matches!(fname, "pipeline" | "runPipeline" | "submitTask")
                    {
                        return false;
                    }
                    if !self.vis.can_see_field(parent_ty, fname) {
                        return false;
                    }
                    let Some(fdef) = lookup_schema_field(self.schema, parent_ty, fname) else {
                        return false;
                    };
                    if !is_active_join_or_non_join(&fdef.directives) {
                        return false;
                    }
                    let ret_ty = fdef.ty.inner_named_type().as_str();
                    if !self.is_type_visible(ret_ty, &mut hit_cycle) {
                        return false;
                    }
                    for arg in &field.arguments {
                        let arg_name = arg.name.as_str();
                        if !self.vis.can_see_argument(parent_ty, fname, arg_name) {
                            return false;
                        }
                        let Some(arg_def) = fdef.argument_by_name(arg_name) else {
                            return false;
                        };
                        if !self
                            .is_type_visible(arg_def.ty.inner_named_type().as_str(), &mut hit_cycle)
                        {
                            return false;
                        }
                    }
                    if !field.selection_set.is_empty()
                        && !self.selections_use_only_visible_elements(
                            ret_ty,
                            &field.selection_set.selections,
                        )
                    {
                        return false;
                    }
                }
                Selection::InlineFragment(inline) => {
                    let next_ty = inline
                        .type_condition
                        .as_ref()
                        .map_or(parent_ty, |tc| tc.as_str());
                    if !self.is_type_visible(next_ty, &mut hit_cycle) {
                        return false;
                    }
                    if !self.selections_use_only_visible_elements(
                        next_ty,
                        &inline.selection_set.selections,
                    ) {
                        return false;
                    }
                }
                Selection::FragmentSpread(spread) => {
                    let name = spread.fragment_name.as_str();
                    let Some(frag) = self.doc.fragments.get(&spread.fragment_name) else {
                        return false;
                    };
                    let frag_ty = frag.type_condition().as_str();
                    if !self.is_type_visible(frag_ty, &mut hit_cycle) {
                        return false;
                    }
                    if self.verified_frags.contains(name) {
                        continue;
                    }
                    if self.visited_frags.insert(name.to_owned()) {
                        let ok = self.selections_use_only_visible_elements(
                            frag_ty,
                            &frag.selection_set.selections,
                        );
                        self.visited_frags.remove(name);
                        if !ok {
                            return false;
                        }
                        self.verified_frags.insert(name.to_owned());
                    }
                }
            }
        }
        true
    }
}

/// Fast-path visibility verification (`GQL-062`, `TM-10`, `SEC-023`): returns `true` iff every
/// operation and fragment in `validated.document` touches only types, fields, arguments, and
/// variables visible under `vis` (avoiding full-schema cloning when a valid document only touches
/// visible elements).
#[must_use]
pub(crate) fn validated_uses_only_visible_elements(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    vis: &dyn gap_ql::Visibility,
) -> bool {
    if validated.operation().is_none() {
        return false;
    }
    let query_root_name = schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |c| c.name.as_str());
    let mut ctx = FastVisibilityCtx {
        schema,
        doc: &validated.document,
        vis,
        query_root_name,
        visiting: BTreeSet::new(),
        verified_visible: BTreeSet::new(),
        visited_frags: BTreeSet::new(),
        verified_frags: BTreeSet::new(),
    };
    let mut hit_cycle = false;

    for op in validated
        .document
        .operations
        .anonymous
        .iter()
        .chain(validated.document.operations.named.values())
    {
        let root_ty = op.object_type().as_str();
        if root_ty != query_root_name && !ctx.is_type_visible(root_ty, &mut hit_cycle) {
            return false;
        }
        for vd in &op.variables {
            if !ctx.is_type_visible(vd.ty.inner_named_type().as_str(), &mut hit_cycle) {
                return false;
            }
        }
        if !ctx.selections_use_only_visible_elements(root_ty, &op.selection_set.selections) {
            return false;
        }
    }

    for (frag_name, frag) in &validated.document.fragments {
        let frag_ty = frag.type_condition().as_str();
        if !ctx.is_type_visible(frag_ty, &mut hit_cycle) {
            return false;
        }
        let name = frag_name.as_str();
        if ctx.verified_frags.contains(name) {
            continue;
        }
        if ctx.visited_frags.insert(name.to_owned()) {
            let ok =
                ctx.selections_use_only_visible_elements(frag_ty, &frag.selection_set.selections);
            ctx.visited_frags.remove(name);
            if !ok {
                return false;
            }
            ctx.verified_frags.insert(name.to_owned());
        }
    }

    true
}

/// Ensures `Plan` has at least a placeholder `Timestamp` reference so `Timestamp` stays used cleanly.
#[allow(dead_code)]
pub(super) fn _ts_check(t: Timestamp) -> i64 {
    t.unix_millis()
}
