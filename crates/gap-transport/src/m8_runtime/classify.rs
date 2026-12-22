//! Operation dispatch classification, directive/builtin stripping, and branch usability checks.

use super::*;

pub(super) fn forbidden_transport_error() -> PipelineError {
    PipelineError::Transport {
        status: axum::http::StatusCode::FORBIDDEN,
        allow: None,
        error: GapError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE),
    }
}

/// Classifies a validated operation into standard query, pipeline, direct mutation, or built-in.
#[must_use]
pub fn classify_operation(
    validated: &ValidatedOperation,
    is_pipeline: bool,
) -> OperationDispatchKind {
    if is_pipeline {
        return OperationDispatchKind::Pipeline;
    }
    let Some(op) = validated.operation() else {
        return OperationDispatchKind::StandardQuery;
    };
    let coerced_vars = coerced_vars_map(&*validated.coerced_variables);
    let root_fields =
        collect_active_root_field_names(validated, &op.selection_set.selections, &coerced_vars);
    if root_fields
        .iter()
        .any(|name| matches!(name.as_str(), "gap" | "__search" | "__metaGraph"))
    {
        return OperationDispatchKind::Builtin;
    }
    match op.operation_type {
        OperationType::Mutation => OperationDispatchKind::DirectMutation,
        OperationType::Subscription => OperationDispatchKind::BranchSubscription,
        OperationType::Query => OperationDispatchKind::StandardQuery,
    }
}

pub(super) fn collect_active_root_field_names(
    validated: &ValidatedOperation,
    selections: &[Selection],
    vars: &Map<String, Value>,
) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut out = Vec::new();
    collect_active_field_names_rec(validated, selections, vars, &mut visited, &mut out);
    out
}

pub(super) fn collect_active_field_names_rec(
    validated: &ValidatedOperation,
    selections: &[Selection],
    vars: &Map<String, Value>,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) {
    for sel in selections {
        match sel {
            Selection::Field(f) => {
                if selection_directives_included(&f.directives, vars) {
                    out.push(f.name.as_str().to_owned());
                }
            }
            Selection::InlineFragment(inline) => {
                if selection_directives_included(&inline.directives, vars) {
                    collect_active_field_names_rec(
                        validated,
                        &inline.selection_set.selections,
                        vars,
                        visited,
                        out,
                    );
                }
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited.insert(name.to_owned())
                    && let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                    && selection_directives_included(&frag.directives, vars)
                {
                    collect_active_field_names_rec(
                        validated,
                        &frag.selection_set.selections,
                        vars,
                        visited,
                        out,
                    );
                }
            }
        }
    }
}

/// Synthesizes delegator [`Principal`] entries from `principal.delegation`, aligned with
/// `gap_sec::authz::synthesize_delegator_principal` (`SEC-012`).
#[must_use]
pub fn delegation_principals(principal: &Principal) -> Vec<Principal> {
    principal
        .delegation
        .iter()
        .map(|d| {
            let mut sub = Principal::new(d.id.clone(), d.kind, principal.tenant.clone());
            let scope_key = format!("delegator:{}:scopes", d.id);
            if let Some(AttrValue::List(per_delegator_scopes)) = principal.attrs.get(&scope_key) {
                sub.scopes = per_delegator_scopes.iter().cloned().collect();
            } else if let Some(AttrValue::List(delegated_scopes)) =
                principal.attrs.get("delegated_scopes")
            {
                sub.scopes = delegated_scopes.iter().cloned().collect();
            } else {
                sub.scopes = principal.scopes.clone();
            }
            let group_key = format!("delegator:{}:groups", d.id);
            if let Some(groups) = principal.attrs.get(&group_key) {
                sub.attrs.insert("groups".to_owned(), groups.clone());
            }
            sub
        })
        .collect()
}

pub(super) fn filter_selections_for_standard_rec(
    selections: &mut Vec<Selection>,
    vars: &Map<String, Value>,
    strip_builtins: bool,
    strip_introspection: bool,
    fragments_to_clean: &mut BTreeSet<String>,
    empty_fragments: &BTreeSet<String>,
) {
    let mut kept = Vec::with_capacity(selections.len());
    for mut sel in std::mem::take(selections) {
        match &mut sel {
            Selection::Field(f) => {
                if !selection_directives_included(&f.directives, vars) {
                    continue;
                }
                let fname = f.name.as_str();
                if strip_builtins && matches!(fname, "gap" | "__search" | "__metaGraph") {
                    continue;
                }
                if strip_introspection
                    && gap_core::ids::STANDARD_INTROSPECTION_NAMES.contains(&fname)
                {
                    continue;
                }
                kept.push(sel);
            }
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                let inline_mut = inline.make_mut();
                filter_selections_for_standard_rec(
                    &mut inline_mut.selection_set.selections,
                    vars,
                    strip_builtins,
                    strip_introspection,
                    fragments_to_clean,
                    empty_fragments,
                );
                if !inline_mut.selection_set.selections.is_empty() {
                    kept.push(sel);
                }
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let fname = spread.fragment_name.as_str();
                if empty_fragments.contains(fname) {
                    continue;
                }
                fragments_to_clean.insert(fname.to_owned());
                kept.push(sel);
            }
        }
    }
    *selections = kept;
}

/// Strips built-in (`gap`, `__search`, `__metaGraph`), optionally introspection (`__schema`,
/// `__type`, `__typename`), and directive-skipped root selections from `validated` (`GQL-020`, `GQL-030`).
pub(crate) fn strip_builtin_and_skipped_root_selections(
    validated: &ValidatedOperation,
    vars: &Map<String, Value>,
    strip_introspection: bool,
) -> Option<ValidatedOperation> {
    if let Some(op) = validated.operation() {
        let mut all_stripped = true;
        let mut none_need_work = true;
        for sel in &op.selection_set.selections {
            match sel {
                Selection::Field(f) => {
                    let fname = f.name.as_str();
                    let is_stripped_root = matches!(fname, "gap" | "__search" | "__metaGraph")
                        || (strip_introspection
                            && gap_core::ids::STANDARD_INTROSPECTION_NAMES.contains(&fname));
                    if !is_stripped_root {
                        all_stripped = false;
                    }
                    if is_stripped_root || !f.directives.is_empty() {
                        none_need_work = false;
                    }
                }
                _ => {
                    all_stripped = false;
                    none_need_work = false;
                }
            }
        }
        if all_stripped {
            return None;
        }
        if none_need_work {
            return Some(validated.clone());
        }
    }
    let mut doc = (*validated.document).clone();
    let op_name = validated.operation_name.as_deref();
    let mut frags_to_clean = BTreeSet::new();
    let mut empty_frags = BTreeSet::new();
    {
        let op_node = match op_name {
            None => doc.operations.anonymous.as_mut(),
            Some(name) => doc.operations.named.get_mut(name),
        }?;
        filter_selections_for_standard_rec(
            &mut op_node.make_mut().selection_set.selections,
            vars,
            true,
            strip_introspection,
            &mut frags_to_clean,
            &empty_frags,
        );
    }
    if !frags_to_clean.is_empty() {
        let mut visited = BTreeSet::new();
        let mut pending: std::collections::VecDeque<String> = frags_to_clean.into_iter().collect();
        while let Some(fname) = pending.pop_front() {
            if !visited.insert(fname.clone()) {
                continue;
            }
            if let Some(frag_node) = doc.fragments.get_mut(fname.as_str()) {
                let frag = frag_node.make_mut();
                if !selection_directives_included(&frag.directives, vars) {
                    empty_frags.insert(fname);
                    continue;
                }
                let mut nested = BTreeSet::new();
                filter_selections_for_standard_rec(
                    &mut frag.selection_set.selections,
                    vars,
                    true,
                    strip_introspection,
                    &mut nested,
                    &empty_frags,
                );
                if frag.selection_set.selections.is_empty() {
                    empty_frags.insert(fname);
                }
                for next_frag in nested {
                    if !visited.contains(&next_frag) {
                        pending.push_back(next_frag);
                    }
                }
            }
        }
        let mut emptiness_changed = !empty_frags.is_empty();
        while emptiness_changed {
            emptiness_changed = false;
            for fname in &visited {
                if empty_frags.contains(fname) {
                    continue;
                }
                if let Some(frag_node) = doc.fragments.get_mut(fname.as_str()) {
                    let frag = frag_node.make_mut();
                    let mut ignored_nested = BTreeSet::new();
                    filter_selections_for_standard_rec(
                        &mut frag.selection_set.selections,
                        vars,
                        true,
                        strip_introspection,
                        &mut ignored_nested,
                        &empty_frags,
                    );
                    if frag.selection_set.selections.is_empty() && empty_frags.insert(fname.clone())
                    {
                        emptiness_changed = true;
                    }
                }
            }
        }
        if !empty_frags.is_empty()
            && let Some(op_node) = match op_name {
                None => doc.operations.anonymous.as_mut(),
                Some(name) => doc.operations.named.get_mut(name),
            }
        {
            filter_selections_for_standard_rec(
                &mut op_node.make_mut().selection_set.selections,
                vars,
                true,
                strip_introspection,
                &mut BTreeSet::new(),
                &empty_frags,
            );
        }
    }
    let op_ref = match op_name {
        None => doc.operations.anonymous.as_ref(),
        Some(name) => doc.operations.named.get(name),
    }?;
    if op_ref.selection_set.selections.is_empty() {
        return None;
    }
    Some(ValidatedOperation {
        document: Valid::assume_valid(doc),
        operation_name: validated.operation_name.clone(),
        coerced_variables: validated.coerced_variables.clone(),
    })
}

pub(super) fn selections_have_skip_or_include(
    validated: &ValidatedOperation,
    selections: &[Selection],
    visited_frags: &mut BTreeSet<String>,
) -> bool {
    for sel in selections {
        let dirs = match sel {
            Selection::Field(f) => &f.directives,
            Selection::InlineFragment(i) => &i.directives,
            Selection::FragmentSpread(s) => &s.directives,
        };
        if dirs
            .iter()
            .any(|d| matches!(d.name.as_str(), "skip" | "include"))
        {
            return true;
        }
        match sel {
            Selection::Field(f) => {
                if f.name.as_str() == "gap"
                    && selections_have_skip_or_include(
                        validated,
                        &f.selection_set.selections,
                        visited_frags,
                    )
                {
                    return true;
                }
            }
            Selection::InlineFragment(i) => {
                if selections_have_skip_or_include(
                    validated,
                    &i.selection_set.selections,
                    visited_frags,
                ) {
                    return true;
                }
            }
            Selection::FragmentSpread(s) => {
                let name = s.fragment_name.as_str();
                if visited_frags.insert(name.to_owned())
                    && let Some(frag) = validated.document.fragments.get(&s.fragment_name)
                    && (frag
                        .directives
                        .iter()
                        .any(|d| matches!(d.name.as_str(), "skip" | "include"))
                        || selections_have_skip_or_include(
                            validated,
                            &frag.selection_set.selections,
                            visited_frags,
                        ))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Mixes active root/`gap` selection identities into `doc_hash` whenever `@skip`/`@include`
/// appears at root or on `gap` subfields so `PlanCacheKey` never aliases differing active branches.
pub(crate) fn mix_active_root_directive_hash(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    vars: &Map<String, Value>,
    base_hash: [u8; 32],
) -> [u8; 32] {
    let Some(op) = validated.operation() else {
        return base_hash;
    };
    if !selections_have_skip_or_include(
        validated,
        &op.selection_set.selections,
        &mut BTreeSet::new(),
    ) {
        return base_hash;
    }
    let active_roots =
        collect_active_root_field_names(validated, &op.selection_set.selections, vars);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gap-active-roots-v1\0");
    hasher.update(&base_hash);
    for rf in &active_roots {
        hasher.update(rf.as_bytes());
        hasher.update(b"\0");
    }
    let op_sels: Vec<&Selection> = op.selection_set.selections.iter().collect();
    if let Ok(active_fields) = collect_active_graphql_fields(
        schema,
        &validated.document,
        op.object_type().as_str(),
        &op_sels,
        vars,
    ) {
        for af in active_fields {
            if af.name == "gap" {
                let child_owned: Vec<Selection> =
                    af.child_selections.iter().map(|s| (*s).clone()).collect();
                let sub = collect_active_root_field_names(validated, &child_owned, vars);
                for s in sub {
                    hasher.update(b"gap.");
                    hasher.update(s.as_bytes());
                    hasher.update(b"\0");
                }
            }
        }
    }
    *hasher.finalize().as_bytes()
}

pub(super) fn check_branch_uid_usable(snapshot: &Snapshot, branch_uid: BranchUid) -> GapResult<()> {
    let Some(bd) = snapshot.branches.get(&branch_uid) else {
        return Ok(());
    };
    match bd.status {
        BranchStatus::Quarantined => Err(GapError::new(
            ErrorCode::BranchQuarantined,
            format!("branch `{}` is quarantined", bd.id),
        )),
        BranchStatus::Disabled => Err(GapError::new(
            ErrorCode::BranchUnavailable,
            format!("branch `{}` is disabled", bd.id),
        )),
        BranchStatus::Active | BranchStatus::Drift => Ok(()),
    }
}

pub(super) struct BranchUidScanCtx<'a> {
    pub(super) snapshot: &'a Snapshot,
    pub(super) validated: &'a ValidatedOperation,
    pub(super) vars: &'a Map<String, Value>,
}

pub(super) fn collect_operation_branch_uids(
    ctx: &BranchUidScanCtx<'_>,
    selections: &[Selection],
    parent_type: &str,
    join_stub_remap: &BTreeMap<String, String>,
    visited_frags: &mut BTreeSet<String>,
    out: &mut BTreeSet<BranchUid>,
) {
    let snapshot = ctx.snapshot;
    let validated = ctx.validated;
    let vars = ctx.vars;
    for sel in selections {
        match sel {
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                let raw_next_ty = inline
                    .type_condition
                    .as_ref()
                    .map_or(parent_type, |tc| tc.as_str());
                let next_ty = join_stub_remap
                    .get(raw_next_ty)
                    .map_or(raw_next_ty, String::as_str);
                collect_operation_branch_uids(
                    ctx,
                    &inline.selection_set.selections,
                    next_ty,
                    join_stub_remap,
                    visited_frags,
                    out,
                );
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let Some(frag) = validated.document.fragments.get(&spread.fragment_name) else {
                    continue;
                };
                if !selection_directives_included(&frag.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                let raw_next_ty = frag.type_condition().as_str();
                let next_ty = join_stub_remap
                    .get(raw_next_ty)
                    .map_or(raw_next_ty, String::as_str);
                let mut visit_key = format!("{name}\0{next_ty}");
                for (k, v) in join_stub_remap {
                    visit_key.push('\0');
                    visit_key.push_str(k);
                    visit_key.push('=');
                    visit_key.push_str(v);
                }
                if visited_frags.insert(visit_key) {
                    collect_operation_branch_uids(
                        ctx,
                        &frag.selection_set.selections,
                        next_ty,
                        join_stub_remap,
                        visited_frags,
                        out,
                    );
                }
            }
            Selection::Field(field) => {
                if !selection_directives_included(&field.directives, vars) {
                    continue;
                }
                let fname = field.name.as_str();
                if fname.starts_with("__") {
                    continue;
                }
                let coord = FieldCoordinate::new(parent_type, fname);
                if let Some(uid) = snapshot.ownership.owner(&coord) {
                    out.insert(uid);
                }
                if matches!(
                    snapshot.schema.types.get(parent_type),
                    Some(ExtendedType::Interface(_))
                ) {
                    for ext in snapshot.schema.types.values() {
                        if let ExtendedType::Object(obj) = ext
                            && schema_type_matches(&snapshot.schema, parent_type, obj.name.as_str())
                            && obj.fields.contains_key(fname)
                        {
                            let impl_coord = FieldCoordinate::new(obj.name.as_str(), fname);
                            if let Some(uid) = snapshot.ownership.owner(&impl_coord) {
                                out.insert(uid);
                            }
                            if let Some(edge) = snapshot.joins.lookup(obj.name.as_str(), fname) {
                                let target_branch_id = edge.target_operation.branch();
                                if let Some((&rhs_uid, _)) = snapshot
                                    .branches
                                    .iter()
                                    .find(|(_, bd)| bd.id == target_branch_id)
                                {
                                    out.insert(rhs_uid);
                                }
                            }
                        }
                    }
                }
                let join_edge = lookup_join_edge_with_remap(
                    &snapshot.joins,
                    parent_type,
                    fname,
                    join_stub_remap,
                );
                if let Some(edge) = join_edge {
                    let target_branch_id = edge.target_operation.branch();
                    if let Some((&rhs_uid, _)) = snapshot
                        .branches
                        .iter()
                        .find(|(_, bd)| bd.id == target_branch_id)
                    {
                        out.insert(rhs_uid);
                    }
                }
                if !field.selection_set.selections.is_empty()
                    && let Some(fd) = lookup_schema_field(&snapshot.schema, parent_type, fname)
                {
                    let stub_type = fd.ty.inner_named_type().as_str();
                    let rhs_target =
                        join_edge.and_then(|edge| resolve_join_target_type(&snapshot.schema, edge));
                    let child_type = rhs_target.unwrap_or(stub_type);
                    let mut next_remap = join_stub_remap.clone();
                    if let Some(target) = rhs_target
                        && target != stub_type
                    {
                        next_remap.insert(stub_type.to_owned(), target.to_owned());
                    }
                    collect_operation_branch_uids(
                        ctx,
                        &field.selection_set.selections,
                        child_type,
                        &next_remap,
                        visited_frags,
                        out,
                    );
                }
            }
        }
    }
}

/// Checks lock-free (`INV-02`) that no branch touched by `validated` is `Quarantined` or `Disabled`.
///
/// # Errors
///
/// Returns [`GapError`] (`GAP_BRANCH_QUARANTINED` or `GAP_BRANCH_UNAVAILABLE`) if any touched branch is unusable.
pub(crate) fn check_operation_branches_usable(
    snapshot: &Snapshot,
    validated: &ValidatedOperation,
) -> GapResult<()> {
    let Some(op) = validated.operation() else {
        return Ok(());
    };
    let root_type_name = match op.operation_type {
        OperationType::Query => "Query",
        OperationType::Mutation => "Mutation",
        OperationType::Subscription => "Subscription",
    };
    let vars = coerced_vars_map(&*validated.coerced_variables);
    let mut uids = BTreeSet::new();
    let empty_remap = BTreeMap::new();
    let ctx = BranchUidScanCtx {
        snapshot,
        validated,
        vars: &vars,
    };
    collect_operation_branch_uids(
        &ctx,
        &op.selection_set.selections,
        root_type_name,
        &empty_remap,
        &mut BTreeSet::new(),
        &mut uids,
    );
    for uid in uids {
        check_branch_uid_usable(snapshot, uid)?;
    }
    Ok(())
}

/// Checks lock-free (`INV-02`) that no branch touched by `req` is `Quarantined` or `Disabled`.
///
/// # Errors
///
/// Returns [`PipelineError::GraphqlRequest`] (`422 GAP_BRANCH_QUARANTINED` / `GAP_BRANCH_UNAVAILABLE`).
pub(crate) fn check_touched_branches_usable(req: &AuthzRequest) -> Result<(), PipelineError> {
    check_operation_branches_usable(&req.snapshot, &req.validated).map_err(|err| {
        PipelineError::GraphqlRequest {
            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            errors: vec![err],
        }
    })
}

pub(super) fn check_plan_node_branches_usable(
    snapshot: &Snapshot,
    node: &PlanNode,
) -> GapResult<()> {
    match node {
        PlanNode::Fetch(f) => check_branch_uid_usable(snapshot, f.branch_uid),
        PlanNode::Mutate(m) => check_branch_uid_usable(snapshot, m.branch_uid),
        PlanNode::Join(j) => {
            check_plan_node_branches_usable(snapshot, &j.lhs)?;
            check_plan_node_branches_usable(snapshot, &j.rhs)
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            for child in nodes {
                check_plan_node_branches_usable(snapshot, child)?;
            }
            Ok(())
        }
        PlanNode::DataflowBind(b) => check_plan_node_branches_usable(snapshot, &b.child),
        PlanNode::BatchBind(b) => check_plan_node_branches_usable(snapshot, &b.child),
        PlanNode::Flatten { child, .. } => check_plan_node_branches_usable(snapshot, child),
        PlanNode::Gate(g) => check_plan_node_branches_usable(snapshot, &g.child),
        PlanNode::DataflowPipeline(pipe) => {
            for wave in &pipe.waves {
                for step in &wave.steps {
                    check_branch_uid_usable(snapshot, step.branch_uid)?;
                    check_plan_node_branches_usable(snapshot, &step.node)?;
                }
            }
            Ok(())
        }
        PlanNode::Traverse(_) => Ok(()),
    }
}

/// Checks lock-free (`INV-02`) that no branch referenced by `plan` is `Quarantined` or `Disabled`.
///
/// # Errors
///
/// Returns [`GapError`] (`GAP_BRANCH_QUARANTINED` or `GAP_BRANCH_UNAVAILABLE`).
pub(crate) fn check_plan_branches_usable(snapshot: &Snapshot, plan: &Plan) -> GapResult<()> {
    check_plan_node_branches_usable(snapshot, &plan.root)
}

pub(super) fn has_active_pipeline_selection(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    vars: &Map<String, Value>,
) -> bool {
    let Some(op) = validated.operation() else {
        return false;
    };
    let (root_type, gap_type, pipe_field_name) = match op.operation_type {
        OperationType::Query => ("Query", "GapQuery", "pipeline"),
        OperationType::Mutation => ("Mutation", "GapMutation", "runPipeline"),
        OperationType::Subscription => return false,
    };
    let op_sels: Vec<&Selection> = op.selection_set.selections.iter().collect();
    let Ok(active_roots) =
        collect_active_graphql_fields(schema, &validated.document, root_type, &op_sels, vars)
    else {
        return true;
    };
    for rf in active_roots {
        if rf.name == "gap"
            && let Ok(subs) = collect_active_graphql_fields(
                schema,
                &validated.document,
                gap_type,
                &rf.child_selections,
                vars,
            )
            && subs.iter().any(|sf| sf.name == pipe_field_name)
        {
            return true;
        }
    }
    false
}

/// Returns `true` if `validated` contains any active built-in root (`__search`, `__metaGraph`, or
/// `gap` with at least one active non-introspection subfield) after evaluating `@skip`/`@include`
/// directives (`GQL-002`, `FLOW-007`).
pub(crate) fn has_active_builtin_operation(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    vars: &Map<String, Value>,
) -> bool {
    let Some(op) = validated.operation() else {
        return false;
    };
    let (root_type, gap_type) = match op.operation_type {
        OperationType::Query => ("Query", "GapQuery"),
        OperationType::Mutation => ("Mutation", "GapMutation"),
        OperationType::Subscription => return false,
    };
    let op_sels: Vec<&Selection> = op.selection_set.selections.iter().collect();
    let Ok(active_roots) =
        collect_active_graphql_fields(schema, &validated.document, root_type, &op_sels, vars)
    else {
        return true;
    };
    for rf in active_roots {
        if matches!(rf.name.as_str(), "__search" | "__metaGraph") {
            return true;
        }
        if rf.name == "gap" {
            let Ok(subs) = collect_active_graphql_fields(
                schema,
                &validated.document,
                gap_type,
                &rf.child_selections,
                vars,
            ) else {
                return true;
            };
            if subs.iter().any(|sf| !sf.name.starts_with("__")) {
                return true;
            }
        }
    }
    false
}
