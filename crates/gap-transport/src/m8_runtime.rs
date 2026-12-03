//! M8 runtime helpers for Cedar `AuthzService`, direct `MutationPipeline`, `DataflowPipeline`,
//! `PlanNode::Join` execution, built-in `gap.*` dispatch, and `ExecutionReceipt` signing/anchoring
//! (`REC-006`, `REC-007`, `VEC-008`, `FLOW-007`, `FLOW-008`, `FLOW-012`, `FED-007`, `FED-010`,
//! `SEC-021`, `SEC-023`, `INV-02`, `INV-04`).

use std::collections::{BTreeMap, BTreeSet};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use apollo_compiler::ast::Value as AstValue;
use apollo_compiler::executable::{OperationType, Selection};
use apollo_compiler::schema::{ExtendedType, FieldDefinition};
use apollo_compiler::validation::Valid;
use gap_core::clock::Timestamp;
use gap_core::context::{AttrValue, Principal, PrincipalKind};
use gap_core::error::{ErrorCode, GapError, GapResult, NgcErrorCode, NgcErrorInfo, PathSegment};
use gap_core::ids::{BranchUid, TenantId};
use gap_core::snapshot::{
    BranchDescriptor, BranchStatus, FieldCoordinate, OpKind, OperationDescriptor, SideEffectLevel,
    Snapshot, TrustTier,
};
use gap_exec::connector_layer::BranchQueryError;
use gap_exec::exec::assembly::{
    ForeachProjectionInput, ForeachRowProjection, ResponseSizeBudget, eval_directives_included,
    project_joined_rhs_row, schema_type_matches,
};
use gap_exec::exec::{
    CostSummary, GapExtensions, GraphqlError, ResponseProvenance, ResponseRedactor, map_ngc_error,
};
use gap_exec::join::{
    DuplicateKeyPolicy, ForeachBatchFetcher, ForeachChunkOutput, JoinErrorMode, JoinExecConfig,
    JoinFieldError, execute_foreach_join,
};
use gap_exec::mutate::{
    MutationExecutionRequest, MutationExecutionResult, MutationPipeline, MutationPipelineConfig,
    MutationTarget,
};
use gap_exec::pipeline::{PipelineExecContext, PipelineRuntimeDeps};
use gap_exec::response::{
    gql051_partial, has_populated_data, pipeline_result_partial, refresh_response_partial,
};
use gap_exec::{ConnectorRegistry, ExecLayer, ExecRequest, ExecResponse};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::foreach::ForeachCollector;
use gap_ngc_sdk::peer::{GapPeerReceipt, HDR_REQUEST_PEER_RECEIPT};
use gap_plan::ir::{
    JoinCardinality, JoinKeyPair, JoinNode, Plan, PlanCost, PlanNode, SelectionField, plan_hash,
};
use gap_plan::join::{JoinFieldPlanRequest, plan_joins_for_fetch_with_directives};
use gap_plan::pushdown::RequestedPushdown;
use gap_proto::ngc::v1::{
    ApprovalProof, CallContext, MutateRequest, MutateResponse, QueryRequest,
    Selection as ProtoSelection, VariableSet,
};
use gap_ql::ValidatedOperation;
use gap_sec::audit::receipt::{
    ActorPrincipalKind, ApprovalProofRef, ReceiptBranchBinding, ReceiptCredentialSubject,
    ReceiptDecision, ReceiptVerifyOptions, SubReceiptRef, TaintSummary, UnsignedExecutionReceipt,
    canonical_receipt_args_hash, canonical_receipt_result_hash, pseudonymize_actor_id,
    sign_execution_receipt, verify_execution_receipt_json,
};
use gap_sec::authn::json::JsonValue;
use gap_sec::authz::{
    AuthzAction, AuthzContext, CompiledPolicySet, DecisionKind, DecisionLogEntry, EvalDecision,
    FieldClassification, FieldDecisionOutcome, GENERIC_FORBIDDEN_MESSAGE, PlanAuthzReport,
    QueryDenyPolicy, ResourceAttributes, ResourceKind, TouchedFieldRef, TouchedPlanSurface,
    authorize_plan_surface, should_log_decision,
};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_sec::session_risk::{ActionRiskContribution, derive_fallback_context_id};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::app::{AppState, AuditSequencerHook};
use crate::config::Profile;
use crate::pipeline::{AuthzRequest, ExecStageRequest, PipelineError};

/// High-level dispatch category for a validated GAP-QL operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationDispatchKind {
    /// Standard GraphQL query (`Fetch`, `Parallel`, `Sequence`, `Join`).
    StandardQuery,
    /// `GapQuery.pipeline` or `GapMutation.runPipeline`.
    Pipeline,
    /// Direct branch mutation (`mutation { createTicket(...) }`, `upsertPoints(...)`, etc.).
    DirectMutation,
    /// Built-in control plane / discovery root (`gap.*`, `__search`, `__metaGraph`).
    Builtin,
}

/// Per-segment `(response_key, parent_type)` pair along a `TouchedFieldRef` path for
/// alias-aware and polymorphic `__typename`-aware response enforcement (`SEC-021`, `SEC-023`, `SEC-111`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfacePathSegment {
    /// GraphQL response JSON key (`field.alias.unwrap_or(field.name)`).
    pub response_key: String,
    /// Schema parent type on which this selection field was resolved.
    pub parent_type: String,
}

/// Transport-side metadata aligned 1:1 with `PlanAuthzReport.field_decisions` (`SEC-021`, `SEC-023`, `SEC-111`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceFieldMeta {
    /// Alias-aware response path (`"orders.leaked"`).
    pub response_path: String,
    /// Schema field path (`"orders.customerSsn"`).
    pub schema_path: String,
    /// Ordered response segments with their schema parent types.
    pub segments: Vec<SurfacePathSegment>,
    /// Enclosing schema type name.
    pub type_name: String,
    /// Schema field name.
    pub field_name: String,
    /// Whether enclosing `@include`/`@skip` directives evaluated to included.
    pub included: bool,
}

/// Output from [`evaluate_authz`].
#[derive(Debug, Clone)]
pub struct AuthzOutcome {
    /// Plan-surface authorization report (field nulling / PII masking).
    pub report: Option<PlanAuthzReport>,
    /// Parallel surface field metadata aligned with `report.field_decisions`.
    pub surface_fields: Vec<SurfaceFieldMeta>,
    /// Evaluated Cedar `AuthzContext` (including session risk score).
    pub authz_context: AuthzContext,
    /// Pinned compiled policy set (if configured).
    pub policy: Option<Arc<CompiledPolicySet>>,
    /// Derived `OperationDispatchKind`.
    pub dispatch_kind: OperationDispatchKind,
}

fn forbidden_transport_error() -> PipelineError {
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
    if op.operation_type == OperationType::Mutation {
        OperationDispatchKind::DirectMutation
    } else {
        OperationDispatchKind::StandardQuery
    }
}

fn collect_active_root_field_names(
    validated: &ValidatedOperation,
    selections: &[Selection],
    vars: &Map<String, Value>,
) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut out = Vec::new();
    collect_active_field_names_rec(validated, selections, vars, &mut visited, &mut out);
    out
}

fn collect_active_field_names_rec(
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
                if visited.insert(name.to_owned()) {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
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
                    visited.remove(name);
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

fn filter_selections_for_standard_rec(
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

fn selections_have_skip_or_include(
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
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = validated.document.fragments.get(&s.fragment_name)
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
                    visited_frags.remove(name);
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

fn check_branch_uid_usable(snapshot: &Snapshot, branch_uid: BranchUid) -> GapResult<()> {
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

struct BranchUidScanCtx<'a> {
    snapshot: &'a Snapshot,
    validated: &'a ValidatedOperation,
    vars: &'a Map<String, Value>,
}

fn collect_operation_branch_uids(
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
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                    {
                        let raw_next_ty = frag.type_condition().as_str();
                        let next_ty = join_stub_remap
                            .get(raw_next_ty)
                            .map_or(raw_next_ty, String::as_str);
                        collect_operation_branch_uids(
                            ctx,
                            &frag.selection_set.selections,
                            next_ty,
                            join_stub_remap,
                            visited_frags,
                            out,
                        );
                    }
                    visited_frags.remove(name);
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

fn check_plan_node_branches_usable(snapshot: &Snapshot, node: &PlanNode) -> GapResult<()> {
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

fn has_active_pipeline_selection(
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

/// Evaluates deterministic Cedar authorization (`INV-04`, `SEC-021`, `SEC-023`, `VEC-008`, `FLOW-007`).
///
/// # Errors
///
/// Returns [`PipelineError::Transport`] (`403 GAP_FORBIDDEN`) if unauthorized, never exposing
/// Cedar determining policy IDs (`SEC-023`).
pub fn evaluate_authz(
    state: &AppState,
    req: &AuthzRequest,
    dispatch_kind: OperationDispatchKind,
) -> Result<AuthzOutcome, PipelineError> {
    if matches!(
        dispatch_kind,
        OperationDispatchKind::StandardQuery
            | OperationDispatchKind::DirectMutation
            | OperationDispatchKind::Pipeline
    ) {
        check_touched_branches_usable(req)?;
    }

    let fallback_ctx = derive_fallback_context_id(
        &req.principal.tenant,
        &req.principal.id,
        &req.auth_session_id,
    );
    let context_id = req.context_id.as_deref().unwrap_or(&fallback_ctx);

    let Some(ref policy_store) = state.policy_store else {
        return match state.config.profile {
            Profile::Prod => Err(forbidden_transport_error()),
            Profile::Dev => {
                let mut authz_context = AuthzContext::minimal(req.principal.tenant.clone());
                let coerced_vars = coerced_vars_map(&*req.validated.coerced_variables);
                if dispatch_kind == OperationDispatchKind::Pipeline
                    && let Some(branch_val) = strip_builtin_and_skipped_root_selections(
                        &req.validated,
                        &coerced_vars,
                        true,
                    )
                    && branch_val
                        .operation()
                        .is_some_and(|op| op.operation_type == OperationType::Mutation)
                {
                    if has_active_pipeline_selection(
                        &req.snapshot.schema,
                        &req.validated,
                        &coerced_vars,
                    ) {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::UnsupportedFeature,
                                "mixing direct branch mutations with `gap.runPipeline` in a single Mutation operation is unsupported",
                            )],
                        });
                    }
                    if has_active_builtin_operation(
                        &req.snapshot.schema,
                        &req.validated,
                        &coerced_vars,
                    ) {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::UnsupportedFeature,
                                "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported",
                            )],
                        });
                    }
                    let (surface, _) =
                        build_touched_surface_for_op(req, &branch_val, &coerced_vars);
                    let t2 = surface
                        .fields
                        .iter()
                        .any(|f| f.resource.trust == TrustTier::T2);
                    let sensitive = surface
                        .fields
                        .iter()
                        .any(|f| f.classification != FieldClassification::Normal);
                    let side_effect = surface
                        .fields
                        .iter()
                        .map(|f| f.resource.side_effect)
                        .find(|se| *se != SideEffectLevel::None)
                        .unwrap_or(SideEffectLevel::Reversible);
                    let action_risk = ActionRiskContribution {
                        ingests_untrusted: t2,
                        accesses_sensitive: sensitive,
                        side_effect,
                    };
                    let (mut committed_ctx, _) = state.session_risk.authz_context_for_principal(
                        &req.principal,
                        context_id,
                        action_risk,
                        true,
                    );
                    if let Some(approval_val) = req.approval.as_ref()
                        && let Some(proof) = parse_approval_proof_json(approval_val)
                        && let Some(vk) = state
                            .pipeline_deps
                            .as_ref()
                            .and_then(|d| d.approval_gate.as_ref())
                            .and_then(|g| g.verifying_key().ok())
                        && direct_mutation_approval_verifies(
                            req,
                            &branch_val,
                            &coerced_vars,
                            &vk,
                            &proof,
                        )
                    {
                        committed_ctx.approved = true;
                        let delegators = delegation_principals(&req.principal);
                        let is_self_or_delegator = proof.decided_by == req.principal.id
                            || req
                                .principal
                                .delegation
                                .iter()
                                .any(|d| d.id == proof.decided_by)
                            || delegators.iter().any(|d| d.id == proof.decided_by);
                        committed_ctx.approver_is_different = !is_self_or_delegator;
                    }
                    authz_context = committed_ctx;
                } else if dispatch_kind == OperationDispatchKind::Builtin
                    && let Some(branch_val) = strip_builtin_and_skipped_root_selections(
                        &req.validated,
                        &coerced_vars,
                        true,
                    )
                    && branch_val
                        .operation()
                        .is_some_and(|op| op.operation_type == OperationType::Mutation)
                {
                    if has_active_builtin_operation(
                        &req.snapshot.schema,
                        &req.validated,
                        &coerced_vars,
                    ) {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::UnsupportedFeature,
                                "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported",
                            )],
                        });
                    }
                    let (surface, _) =
                        build_touched_surface_for_op(req, &branch_val, &coerced_vars);
                    let t2 = surface
                        .fields
                        .iter()
                        .any(|f| f.resource.trust == TrustTier::T2);
                    let sensitive = surface
                        .fields
                        .iter()
                        .any(|f| f.classification != FieldClassification::Normal);
                    let side_effect = surface
                        .fields
                        .iter()
                        .map(|f| f.resource.side_effect)
                        .find(|se| *se != SideEffectLevel::None)
                        .unwrap_or(SideEffectLevel::Reversible);
                    let action_risk = ActionRiskContribution {
                        ingests_untrusted: t2,
                        accesses_sensitive: sensitive,
                        side_effect,
                    };
                    let (mut committed_ctx, _) = state.session_risk.authz_context_for_principal(
                        &req.principal,
                        context_id,
                        action_risk,
                        true,
                    );
                    if let Some(approval_val) = req.approval.as_ref()
                        && let Some(proof) = parse_approval_proof_json(approval_val)
                        && let Some(vk) = state
                            .pipeline_deps
                            .as_ref()
                            .and_then(|d| d.approval_gate.as_ref())
                            .and_then(|g| g.verifying_key().ok())
                        && direct_mutation_approval_verifies(
                            req,
                            &branch_val,
                            &coerced_vars,
                            &vk,
                            &proof,
                        )
                    {
                        committed_ctx.approved = true;
                        let delegators = delegation_principals(&req.principal);
                        let is_self_or_delegator = proof.decided_by == req.principal.id
                            || req
                                .principal
                                .delegation
                                .iter()
                                .any(|d| d.id == proof.decided_by)
                            || delegators.iter().any(|d| d.id == proof.decided_by);
                        committed_ctx.approver_is_different = !is_self_or_delegator;
                    }
                    authz_context = committed_ctx;
                } else if matches!(
                    dispatch_kind,
                    OperationDispatchKind::StandardQuery | OperationDispatchKind::DirectMutation
                ) {
                    let (surface, _) =
                        build_touched_surface_for_op(req, &req.validated, &coerced_vars);
                    let t2 = surface
                        .fields
                        .iter()
                        .any(|f| f.resource.trust == TrustTier::T2);
                    let sensitive = surface
                        .fields
                        .iter()
                        .any(|f| f.classification != FieldClassification::Normal);
                    let side_effect = if dispatch_kind == OperationDispatchKind::DirectMutation {
                        surface
                            .fields
                            .iter()
                            .map(|f| f.resource.side_effect)
                            .find(|se| *se != SideEffectLevel::None)
                            .unwrap_or(SideEffectLevel::Reversible)
                    } else {
                        SideEffectLevel::None
                    };
                    let action_risk = ActionRiskContribution {
                        ingests_untrusted: t2,
                        accesses_sensitive: sensitive,
                        side_effect,
                    };
                    let (mut committed_ctx, _) = state.session_risk.authz_context_for_principal(
                        &req.principal,
                        context_id,
                        action_risk,
                        true,
                    );
                    if dispatch_kind == OperationDispatchKind::DirectMutation
                        && let Some(approval_val) = req.approval.as_ref()
                        && let Some(proof) = parse_approval_proof_json(approval_val)
                        && let Some(vk) = state
                            .pipeline_deps
                            .as_ref()
                            .and_then(|d| d.approval_gate.as_ref())
                            .and_then(|g| g.verifying_key().ok())
                        && direct_mutation_approval_verifies(
                            req,
                            &req.validated,
                            &coerced_vars,
                            &vk,
                            &proof,
                        )
                    {
                        committed_ctx.approved = true;
                        let delegators = delegation_principals(&req.principal);
                        let is_self_or_delegator = proof.decided_by == req.principal.id
                            || req
                                .principal
                                .delegation
                                .iter()
                                .any(|d| d.id == proof.decided_by)
                            || delegators.iter().any(|d| d.id == proof.decided_by);
                        committed_ctx.approver_is_different = !is_self_or_delegator;
                    }
                    authz_context = committed_ctx;
                }
                Ok(AuthzOutcome {
                    report: None,
                    surface_fields: Vec::new(),
                    authz_context,
                    policy: None,
                    dispatch_kind,
                })
            }
        };
    };

    let policy = policy_store.pin();

    match dispatch_kind {
        // `FLOW-007`: `ExecLayer::execute_pipeline` evaluates Step-0 exhaustive Cedar authz
        // across every step and field before step 1 fires.
        OperationDispatchKind::Pipeline => {
            let coerced_vars = coerced_vars_map(&*req.validated.coerced_variables);
            let (mut authz_context, _) = state.session_risk.authz_context_for_principal(
                &req.principal,
                context_id,
                ActionRiskContribution::default(),
                false,
            );
            // Authorize any active non-pipeline `gap` subfields alongside `pipeline`/`runPipeline`.
            authorize_builtin_operation_inner(state, &policy, &authz_context, req, true)?;
            // Authorize any active standard root branch fields mixed with `gap.pipeline` / `gap.runPipeline`.
            if let Some(branch_val) =
                strip_builtin_and_skipped_root_selections(&req.validated, &coerced_vars, true)
            {
                check_operation_branches_usable(&req.snapshot, &branch_val).map_err(|err| {
                    PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![err],
                    }
                })?;
                let surface_kind = if branch_val
                    .operation()
                    .is_some_and(|op| op.operation_type == OperationType::Mutation)
                {
                    OperationDispatchKind::DirectMutation
                } else {
                    OperationDispatchKind::StandardQuery
                };
                if surface_kind == OperationDispatchKind::DirectMutation {
                    let active_pipe = has_active_pipeline_selection(
                        &req.snapshot.schema,
                        &req.validated,
                        &coerced_vars,
                    );
                    let active_builtin = !active_pipe
                        && has_active_builtin_operation(
                            &req.snapshot.schema,
                            &req.validated,
                            &coerced_vars,
                        );
                    if active_pipe || active_builtin {
                        let _ = evaluate_standard_surface_authz_with_commit(
                            state,
                            &policy,
                            req,
                            &branch_val,
                            surface_kind,
                            context_id,
                            &coerced_vars,
                            false,
                        )?;
                        let msg = if active_pipe {
                            "mixing direct branch mutations with `gap.runPipeline` in a single Mutation operation is unsupported"
                        } else {
                            "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported"
                        };
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(ErrorCode::UnsupportedFeature, msg)],
                        });
                    }
                }
                let outcome = evaluate_standard_surface_authz(
                    state,
                    &policy,
                    req,
                    &branch_val,
                    surface_kind,
                    context_id,
                    &coerced_vars,
                )?;
                authz_context = outcome.authz_context;
                return Ok(AuthzOutcome {
                    report: outcome.report,
                    surface_fields: outcome.surface_fields,
                    authz_context,
                    policy: Some(policy),
                    dispatch_kind,
                });
            }
            Ok(AuthzOutcome {
                report: None,
                surface_fields: Vec::new(),
                authz_context,
                policy: Some(policy),
                dispatch_kind,
            })
        }
        OperationDispatchKind::Builtin => {
            let coerced_vars = coerced_vars_map(&*req.validated.coerced_variables);
            let (authz_context, _) = state.session_risk.authz_context_for_principal(
                &req.principal,
                context_id,
                ActionRiskContribution::default(),
                false,
            );
            authorize_builtin_operation_inner(state, &policy, &authz_context, req, false)?;
            if let Some(branch_val) =
                strip_builtin_and_skipped_root_selections(&req.validated, &coerced_vars, true)
            {
                check_operation_branches_usable(&req.snapshot, &branch_val).map_err(|err| {
                    PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![err],
                    }
                })?;
                let surface_kind = if branch_val
                    .operation()
                    .is_some_and(|op| op.operation_type == OperationType::Mutation)
                {
                    OperationDispatchKind::DirectMutation
                } else {
                    OperationDispatchKind::StandardQuery
                };
                if surface_kind == OperationDispatchKind::DirectMutation
                    && has_active_builtin_operation(
                        &req.snapshot.schema,
                        &req.validated,
                        &coerced_vars,
                    )
                {
                    let _ = evaluate_standard_surface_authz_with_commit(
                        state,
                        &policy,
                        req,
                        &branch_val,
                        surface_kind,
                        context_id,
                        &coerced_vars,
                        false,
                    )?;
                    return Err(PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::UnsupportedFeature,
                            "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported",
                        )],
                    });
                }
                let mut outcome = evaluate_standard_surface_authz(
                    state,
                    &policy,
                    req,
                    &branch_val,
                    surface_kind,
                    context_id,
                    &coerced_vars,
                )?;
                outcome.dispatch_kind = OperationDispatchKind::Builtin;
                return Ok(outcome);
            }
            Ok(AuthzOutcome {
                report: None,
                surface_fields: Vec::new(),
                authz_context,
                policy: Some(policy),
                dispatch_kind,
            })
        }
        OperationDispatchKind::StandardQuery | OperationDispatchKind::DirectMutation => {
            let coerced_vars = coerced_vars_map(&*req.validated.coerced_variables);
            evaluate_standard_surface_authz(
                state,
                &policy,
                req,
                &req.validated,
                dispatch_kind,
                context_id,
                &coerced_vars,
            )
        }
    }
}

fn evaluate_standard_surface_authz(
    state: &AppState,
    policy: &Arc<CompiledPolicySet>,
    req: &AuthzRequest,
    validated_for_surface: &ValidatedOperation,
    dispatch_kind: OperationDispatchKind,
    context_id: &str,
    coerced_vars: &Map<String, Value>,
) -> Result<AuthzOutcome, PipelineError> {
    evaluate_standard_surface_authz_with_commit(
        state,
        policy,
        req,
        validated_for_surface,
        dispatch_kind,
        context_id,
        coerced_vars,
        true,
    )
}

fn evaluate_op_or_element_with_delegators(
    policy: &CompiledPolicySet,
    principal: &Principal,
    delegators: &[Principal],
    action: AuthzAction,
    resource: &ResourceAttributes,
    context: &AuthzContext,
) -> (ResourceKind, EvalDecision) {
    if !matches!(
        resource.kind,
        ResourceKind::Operation | ResourceKind::Element
    ) {
        return (
            resource.kind,
            policy.evaluate_with_delegators(principal, delegators, action, resource, context),
        );
    }
    let mut op_res = resource.clone();
    op_res.kind = ResourceKind::Operation;
    let op_eval = policy.evaluate_with_delegators(principal, delegators, action, &op_res, context);

    let mut el_res = resource.clone();
    el_res.kind = ResourceKind::Element;
    let el_eval = policy.evaluate_with_delegators(principal, delegators, action, &el_res, context);

    if op_eval.decision == DecisionKind::Deny && !op_eval.determining_policies.is_empty() {
        return (ResourceKind::Operation, op_eval);
    }
    if el_eval.decision == DecisionKind::Deny && !el_eval.determining_policies.is_empty() {
        return (ResourceKind::Element, el_eval);
    }
    if op_eval.decision == DecisionKind::Allow {
        return (ResourceKind::Operation, op_eval);
    }
    if el_eval.decision == DecisionKind::Allow {
        return (ResourceKind::Element, el_eval);
    }
    (ResourceKind::Operation, op_eval)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_standard_surface_authz_with_commit(
    state: &AppState,
    policy: &Arc<CompiledPolicySet>,
    req: &AuthzRequest,
    validated_for_surface: &ValidatedOperation,
    dispatch_kind: OperationDispatchKind,
    context_id: &str,
    coerced_vars: &Map<String, Value>,
    commit_session_risk: bool,
) -> Result<AuthzOutcome, PipelineError> {
    let (mut surface, surface_fields) =
        build_touched_surface_for_op(req, validated_for_surface, coerced_vars);
    let t2 = surface
        .fields
        .iter()
        .any(|f| f.resource.trust == TrustTier::T2);
    let sensitive = surface
        .fields
        .iter()
        .any(|f| f.classification != FieldClassification::Normal);
    let side_effect = if dispatch_kind == OperationDispatchKind::DirectMutation {
        surface
            .fields
            .iter()
            .map(|f| f.resource.side_effect)
            .find(|se| *se != SideEffectLevel::None)
            .unwrap_or(SideEffectLevel::Reversible)
    } else {
        SideEffectLevel::None
    };
    let action_risk = ActionRiskContribution {
        ingests_untrusted: t2,
        accesses_sensitive: sensitive,
        side_effect,
    };

    let (mut authz_context, _pre) = state.session_risk.authz_context_for_principal(
        &req.principal,
        context_id,
        action_risk,
        false,
    );
    let delegators = delegation_principals(&req.principal);
    if dispatch_kind == OperationDispatchKind::DirectMutation
        && let Some(approval_val) = req.approval.as_ref()
        && let Some(proof) = parse_approval_proof_json(approval_val)
        && let Some(vk) = state
            .pipeline_deps
            .as_ref()
            .and_then(|d| d.approval_gate.as_ref())
            .and_then(|g| g.verifying_key().ok())
        && direct_mutation_approval_verifies(req, validated_for_surface, coerced_vars, &vk, &proof)
    {
        authz_context.approved = true;
        let is_self_or_delegator = proof.decided_by == req.principal.id
            || req
                .principal
                .delegation
                .iter()
                .any(|d| d.id == proof.decided_by)
            || delegators.iter().any(|d| d.id == proof.decided_by);
        authz_context.approver_is_different = !is_self_or_delegator;
    }
    let surface_action = match surface.operation_kind {
        OpKind::Mutation => AuthzAction::Mutate,
        OpKind::Query | OpKind::Subscription | OpKind::Task => AuthzAction::Execute,
    };
    for tf in &mut surface.fields {
        let (chosen_kind, _) = evaluate_op_or_element_with_delegators(
            policy,
            &req.principal,
            &delegators,
            surface_action,
            &tf.resource,
            &authz_context,
        );
        tf.resource.kind = chosen_kind;
    }
    let mut report = authorize_plan_surface(
        policy,
        &req.principal,
        &delegators,
        &surface,
        &authz_context,
        QueryDenyPolicy::NullWithError,
        state.decision_logger.as_deref(),
    );

    if !report.allowed_execution || report.document_error.is_some() {
        return Err(forbidden_transport_error());
    }

    if dispatch_kind == OperationDispatchKind::DirectMutation {
        let mut ret_denied_nonnull = false;
        for (idx, (tf, meta)) in surface.fields.iter().zip(surface_fields.iter()).enumerate() {
            if !meta.included || meta.segments.len() <= 1 {
                continue;
            }
            let mut exec_res = tf.resource.clone();
            exec_res.side_effect = SideEffectLevel::None;
            let (_, eval) = evaluate_op_or_element_with_delegators(
                policy,
                &req.principal,
                &delegators,
                AuthzAction::Execute,
                &exec_res,
                &authz_context,
            );
            if eval.decision == DecisionKind::Deny && !eval.determining_policies.is_empty() {
                if let Some(ref logger) = state.decision_logger
                    && should_log_decision(
                        eval.decision,
                        AuthzAction::Execute,
                        &req.request_id,
                        &exec_res.id,
                    )
                {
                    logger.record(DecisionLogEntry {
                        request_id: req.request_id.clone(),
                        principal_chain: eval.evaluated_actors.clone(),
                        action: AuthzAction::Execute,
                        resource_id: exec_res.id.clone(),
                        decision: eval.decision,
                        policy_version_hex: eval.policy_version_hex.clone(),
                        determining_policy_ids: eval.determining_policies.clone(),
                    });
                }
                if tf.nullable {
                    if let Some(fd) = report.field_decisions.get_mut(idx) {
                        fd.outcome = FieldDecisionOutcome::NullWithError;
                        fd.client_error =
                            Some(GapError::new(ErrorCode::Forbidden, "access denied"));
                    }
                } else {
                    ret_denied_nonnull = true;
                }
            }
        }
        if ret_denied_nonnull {
            return Err(forbidden_transport_error());
        }
    }

    let (mut committed_ctx, _) = state.session_risk.authz_context_for_principal(
        &req.principal,
        context_id,
        action_risk,
        commit_session_risk,
    );
    committed_ctx.approved = authz_context.approved;
    committed_ctx.approver_is_different = authz_context.approver_is_different;

    Ok(AuthzOutcome {
        report: Some(report),
        surface_fields,
        authz_context: committed_ctx,
        policy: Some(Arc::clone(policy)),
        dispatch_kind,
    })
}

fn selection_directives_included(
    directives: &apollo_compiler::executable::DirectiveList,
    vars: &Map<String, Value>,
) -> bool {
    for dir in directives {
        let name = dir.name.as_str();
        if !matches!(name, "include" | "skip") {
            continue;
        }
        let cond = dir
            .arguments
            .iter()
            .find(|a| a.name.as_str() == "if")
            .and_then(|a| ast_value_to_json(&a.value, vars))
            .and_then(|v| v.as_bool());
        match (name, cond) {
            ("include", Some(false)) => return false,
            ("skip", Some(true)) => return false,
            _ => {}
        }
    }
    true
}

fn collect_direct_mutation_fields_rec<'a>(
    validated: &'a ValidatedOperation,
    selections: &'a [Selection],
    root_mut_type: &str,
    vars: &Map<String, Value>,
    visiting_frags: &mut BTreeSet<String>,
    out: &mut Vec<&'a apollo_compiler::Node<apollo_compiler::executable::Field>>,
) {
    for sel in selections {
        match sel {
            Selection::Field(field) => {
                if selection_directives_included(&field.directives, vars) {
                    out.push(field);
                }
            }
            Selection::InlineFragment(inline) => {
                if selection_directives_included(&inline.directives, vars)
                    && inline
                        .type_condition
                        .as_ref()
                        .is_none_or(|tc| tc.as_str() == root_mut_type)
                {
                    collect_direct_mutation_fields_rec(
                        validated,
                        &inline.selection_set.selections,
                        root_mut_type,
                        vars,
                        visiting_frags,
                        out,
                    );
                }
            }
            Selection::FragmentSpread(spread) => {
                let name = spread.fragment_name.as_str();
                if selection_directives_included(&spread.directives, vars)
                    && visiting_frags.insert(name.to_owned())
                {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                        && frag.type_condition().as_str() == root_mut_type
                    {
                        collect_direct_mutation_fields_rec(
                            validated,
                            &frag.selection_set.selections,
                            root_mut_type,
                            vars,
                            visiting_frags,
                            out,
                        );
                    }
                    visiting_frags.remove(name);
                }
            }
        }
    }
}

fn collect_direct_mutation_fields<'a>(
    snapshot: &Snapshot,
    validated: &'a ValidatedOperation,
    vars: &Map<String, Value>,
) -> Vec<&'a apollo_compiler::Node<apollo_compiler::executable::Field>> {
    let Some(op) = validated.operation() else {
        return Vec::new();
    };
    let root_mut_type = snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let mut out = Vec::new();
    collect_direct_mutation_fields_rec(
        validated,
        &op.selection_set.selections,
        root_mut_type,
        vars,
        &mut BTreeSet::new(),
        &mut out,
    );
    out
}

fn direct_mutation_approval_verifies(
    req: &AuthzRequest,
    validated_for_surface: &ValidatedOperation,
    coerced_vars: &Map<String, Value>,
    vk: &gap_sec::crypto::Ed25519VerifyingKey,
    proof: &ApprovalProof,
) -> bool {
    let fields = collect_direct_mutation_fields(&req.snapshot, validated_for_surface, coerced_vars);
    let total_fields = fields
        .iter()
        .filter(|f| !f.name.as_str().starts_with("__"))
        .count();
    if total_fields == 0 {
        return false;
    }
    let mut mut_idx: usize = 0;
    let mut verified_any = false;
    for field in fields {
        let fname = field.name.as_str();
        if fname.starts_with("__") {
            continue;
        }
        let response_key = field.alias.as_ref().map_or(fname, |a| a.as_str());
        let field_idx = mut_idx;
        mut_idx += 1;
        let field_idem_key = if total_fields > 1 {
            req.idempotency_key.as_ref().map(|base| {
                gap_exec::mutate::bound_idempotency_key(
                    base,
                    &format!("{field_idx}:{response_key}"),
                )
            })
        } else {
            req.idempotency_key
                .as_ref()
                .map(|base| gap_exec::mutate::bound_idempotency_key(base, ""))
        };
        let Some(branch_uid) = req
            .snapshot
            .ownership
            .owner(&FieldCoordinate::new("Mutation", fname))
        else {
            return false;
        };
        let Some(bd) = req.snapshot.branches.get(&branch_uid) else {
            return false;
        };
        let op_desc = bd
            .operations
            .iter()
            .find(|o| o.id.name() == fname || o.id.as_str() == fname);
        let side_effect = op_desc.map_or(SideEffectLevel::Irreversible, |o| o.side_effect.level);
        let op_id = op_desc.map_or_else(
            || format!("{}.{fname}", bd.id.as_str()),
            |o| o.id.as_str().to_owned(),
        );
        let mut args_map = Map::new();
        for arg in &field.arguments {
            if let Some(jv) = ast_value_to_json(&arg.value, coerced_vars) {
                args_map.insert(arg.name.as_str().to_owned(), jv);
            }
        }
        let args_hash = gap_exec::mutate::canonical_args_hash(&op_id, &Value::Object(args_map));
        let idem_key = field_idem_key.unwrap_or_else(|| {
            gap_exec::mutate::bound_idempotency_key(
                "gap-mut",
                &format!("{}:{}", req.request_id, op_id),
            )
        });
        if gap_exec::mutate::verify_approval_proof(vk, proof, &op_id, args_hash, &idem_key, None)
            .is_ok()
        {
            verified_any = true;
        } else if matches!(
            side_effect,
            SideEffectLevel::Irreversible | SideEffectLevel::Unknown
        ) {
            return false;
        }
    }
    verified_any
}

#[allow(clippy::too_many_arguments)]
fn collect_builtin_actions_rec(
    req: &AuthzRequest,
    selections: &[Selection],
    vars: &Map<String, Value>,
    skip_pipeline_subfields: bool,
    visited_frags: &mut BTreeSet<String>,
    actions_to_check: &mut Vec<(AuthzAction, ResourceAttributes, bool)>,
) {
    for sel in selections {
        match sel {
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                collect_builtin_actions_rec(
                    req,
                    &inline.selection_set.selections,
                    vars,
                    skip_pipeline_subfields,
                    visited_frags,
                    actions_to_check,
                );
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = req.validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                    {
                        collect_builtin_actions_rec(
                            req,
                            &frag.selection_set.selections,
                            vars,
                            skip_pipeline_subfields,
                            visited_frags,
                            actions_to_check,
                        );
                    }
                    visited_frags.remove(name);
                }
            }
            Selection::Field(f) => {
                if !selection_directives_included(&f.directives, vars) {
                    continue;
                }
                let fname = f.name.as_str();
                if matches!(fname, "__search" | "__metaGraph") {
                    let res = ResourceAttributes::operation(
                        format!("gap.{fname}"),
                        req.principal.tenant.clone(),
                        "gap",
                        TrustTier::T0,
                        SideEffectLevel::None,
                    );
                    actions_to_check.push((AuthzAction::Discover, res, false));
                } else if fname == "gap" {
                    let subfields = collect_active_root_field_names(
                        &req.validated,
                        &f.selection_set.selections,
                        vars,
                    );
                    for sub in subfields {
                        if sub.starts_with("__") {
                            continue;
                        }
                        if skip_pipeline_subfields
                            && matches!(sub.as_str(), "pipeline" | "runPipeline")
                        {
                            continue;
                        }
                        let (action, se, allow_approve_scope) = match sub.as_str() {
                            "resolve" | "metaGraph" | "explain" | "task" | "tasks" => {
                                (AuthzAction::Discover, SideEffectLevel::None, false)
                            }
                            "traverse" | "node" => {
                                (AuthzAction::Traverse, SideEffectLevel::None, false)
                            }
                            "proposals" => (AuthzAction::AdminIngest, SideEffectLevel::None, false),
                            "submitTask" => {
                                (AuthzAction::SubmitTask, SideEffectLevel::Unknown, false)
                            }
                            "cancelTask" => {
                                (AuthzAction::CancelTask, SideEffectLevel::Reversible, false)
                            }
                            "decideApproval" => (
                                AuthzAction::DecideApproval,
                                SideEffectLevel::Reversible,
                                true,
                            ),
                            "proposeSource" => (
                                AuthzAction::ProposeSource,
                                SideEffectLevel::Reversible,
                                false,
                            ),
                            "decideProposal" => (
                                AuthzAction::DecideProposal,
                                SideEffectLevel::Reversible,
                                false,
                            ),
                            _ => (AuthzAction::Discover, SideEffectLevel::None, false),
                        };
                        let res = ResourceAttributes::operation(
                            format!("gap.{sub}"),
                            req.principal.tenant.clone(),
                            "gap",
                            TrustTier::T0,
                            se,
                        );
                        actions_to_check.push((action, res, allow_approve_scope));
                    }
                }
            }
        }
    }
}

fn authorize_builtin_operation_inner(
    state: &AppState,
    policy: &CompiledPolicySet,
    authz_context: &AuthzContext,
    req: &AuthzRequest,
    skip_pipeline_subfields: bool,
) -> Result<(), PipelineError> {
    let Some(op) = req.validated.operation() else {
        return Ok(());
    };
    let coerced_vars = coerced_vars_map(&*req.validated.coerced_variables);
    let mut actions_to_check: Vec<(AuthzAction, ResourceAttributes, bool)> = Vec::new();
    let mut visited_frags = BTreeSet::new();
    collect_builtin_actions_rec(
        req,
        &op.selection_set.selections,
        &coerced_vars,
        skip_pipeline_subfields,
        &mut visited_frags,
        &mut actions_to_check,
    );

    let delegators = delegation_principals(&req.principal);
    for (action, res, allow_approve_scope) in actions_to_check {
        let eval = policy.evaluate_with_delegators(
            &req.principal,
            &delegators,
            action,
            &res,
            authz_context,
        );
        let delegator_has_approve_authority = |d: &Principal| -> bool {
            if policy
                .evaluate_single(d, action, &res, authz_context)
                .decision
                == DecisionKind::Allow
            {
                return true;
            }
            let scope_key = format!("delegator:{}:scopes", d.id);
            if let Some(AttrValue::List(scopes)) = req.principal.attrs.get(&scope_key) {
                return scopes.iter().any(|s| s == "approve:decide");
            }
            if let Some(AttrValue::List(scopes)) = req.principal.attrs.get("delegated_scopes") {
                return scopes.iter().any(|s| s == "approve:decide");
            }
            false
        };
        let permitted = if eval.decision == DecisionKind::Allow {
            true
        } else {
            allow_approve_scope
                && eval.determining_policies.is_empty()
                && req.principal.scopes.contains("approve:decide")
                && req.principal.tenant == res.tenant
                && (req.principal.delegation.is_empty()
                    || (!delegators.is_empty()
                        && delegators.iter().all(delegator_has_approve_authority)))
        };

        if let Some(ref logger) = state.decision_logger
            && should_log_decision(eval.decision, action, &req.request_id, &res.id)
        {
            logger.record(DecisionLogEntry {
                request_id: req.request_id.clone(),
                principal_chain: eval.evaluated_actors.clone(),
                action,
                resource_id: res.id.clone(),
                decision: if permitted {
                    DecisionKind::Allow
                } else {
                    DecisionKind::Deny
                },
                policy_version_hex: policy.policy_version_hex().to_owned(),
                determining_policy_ids: eval.determining_policies,
            });
        }

        if !permitted {
            return Err(forbidden_transport_error());
        }
    }

    let _ = skip_pipeline_subfields;
    authorize_submit_task_selections_rec(
        &req.snapshot,
        policy,
        &req.principal,
        &req.request_id,
        authz_context,
        state.persisted_store.as_ref(),
        state.decision_logger.as_deref(),
        &req.validated,
        &op.selection_set.selections,
        &coerced_vars,
        &mut BTreeSet::new(),
    )?;

    Ok(())
}

#[derive(Clone, Debug)]
enum ParsedSubmitStepKind {
    Gapql {
        document: String,
        variables: Map<String, Value>,
    },
    PersistedOperationId {
        persisted_id: String,
        variables: Map<String, Value>,
    },
    Operation {
        operation: String,
        variables: Map<String, Value>,
    },
    Delegate {
        branch: String,
        operation: String,
        message: Map<String, Value>,
    },
}

#[derive(Clone, Debug)]
struct ParsedSubmitStep {
    step_id: String,
    kind: ParsedSubmitStepKind,
    bound_vars: BTreeSet<String>,
    variables_non_object: bool,
}

#[allow(clippy::too_many_arguments)]
fn authorize_submit_task_selections_rec(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    request_id: &str,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    decision_logger: Option<&dyn gap_sec::authz::DecisionLogger>,
    validated: &ValidatedOperation,
    selections: &[Selection],
    vars: &Map<String, Value>,
    visited_frags: &mut BTreeSet<String>,
) -> Result<(), PipelineError> {
    for sel in selections {
        match sel {
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                authorize_submit_task_selections_rec(
                    snapshot,
                    policy,
                    principal,
                    request_id,
                    authz_context,
                    persisted_store,
                    decision_logger,
                    validated,
                    &inline.selection_set.selections,
                    vars,
                    visited_frags,
                )?;
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                    {
                        authorize_submit_task_selections_rec(
                            snapshot,
                            policy,
                            principal,
                            request_id,
                            authz_context,
                            persisted_store,
                            decision_logger,
                            validated,
                            &frag.selection_set.selections,
                            vars,
                            visited_frags,
                        )?;
                    }
                    visited_frags.remove(name);
                }
            }
            Selection::Field(f) => {
                if !selection_directives_included(&f.directives, vars) {
                    continue;
                }
                if f.name.as_str() != "gap" {
                    continue;
                }
                authorize_submit_task_gap_children_rec(
                    snapshot,
                    policy,
                    principal,
                    request_id,
                    authz_context,
                    persisted_store,
                    decision_logger,
                    validated,
                    &f.selection_set.selections,
                    vars,
                    visited_frags,
                )?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn authorize_submit_task_gap_children_rec(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    request_id: &str,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    decision_logger: Option<&dyn gap_sec::authz::DecisionLogger>,
    validated: &ValidatedOperation,
    selections: &[Selection],
    vars: &Map<String, Value>,
    visited_frags: &mut BTreeSet<String>,
) -> Result<(), PipelineError> {
    for sub_sel in selections {
        match sub_sel {
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                authorize_submit_task_gap_children_rec(
                    snapshot,
                    policy,
                    principal,
                    request_id,
                    authz_context,
                    persisted_store,
                    decision_logger,
                    validated,
                    &inline.selection_set.selections,
                    vars,
                    visited_frags,
                )?;
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                    {
                        authorize_submit_task_gap_children_rec(
                            snapshot,
                            policy,
                            principal,
                            request_id,
                            authz_context,
                            persisted_store,
                            decision_logger,
                            validated,
                            &frag.selection_set.selections,
                            vars,
                            visited_frags,
                        )?;
                    }
                    visited_frags.remove(name);
                }
            }
            Selection::Field(sf) => {
                if sf.name.as_str() != "submitTask"
                    || !selection_directives_included(&sf.directives, vars)
                {
                    continue;
                }
                let Some(input_arg) = sf.arguments.iter().find(|a| a.name.as_str() == "input")
                else {
                    continue;
                };
                let Some(Value::Object(input_obj)) = ast_value_to_json(&input_arg.value, vars)
                else {
                    continue;
                };
                let steps_items: Vec<&Value> = match input_obj.get("steps") {
                    Some(Value::Array(arr)) => arr.iter().collect(),
                    Some(single @ Value::Object(_)) => vec![single],
                    _ => continue,
                };
                let mut parsed_steps = Vec::with_capacity(steps_items.len());
                for step_val in steps_items {
                    if let Some(step) = parse_submit_step_for_authz(step_val) {
                        parsed_steps.push(step);
                    }
                }
                authorize_submit_task_parsed_steps(
                    snapshot,
                    policy,
                    principal,
                    request_id,
                    authz_context,
                    persisted_store,
                    decision_logger,
                    &parsed_steps,
                )?;
            }
        }
    }
    Ok(())
}

/// Runs Step-0 Cedar authorization (`Action::"SubmitTask"` + per-step
/// `Execute`/`Mutate`/`EmbeddingSpace`) for any active `gap.submitTask` selection in
/// `validated` BEFORE `resolve_and_validate_pipelines` performs step variable or binding
/// validation (`SEC-021`, `SEC-084`, `GQL-062`).
pub(crate) fn authorize_submit_task_precheck(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    validated: &ValidatedOperation,
) -> Result<(), PipelineError> {
    let Some(op) = validated.operation() else {
        return Ok(());
    };
    if op.operation_type != OperationType::Mutation {
        return Ok(());
    }
    let coerced_vars = coerced_vars_map(&*validated.coerced_variables);
    let mut actions = Vec::new();
    let mut has_submit_task = false;
    fn scan_submit_task(
        validated: &ValidatedOperation,
        selections: &[Selection],
        vars: &Map<String, Value>,
        in_gap: bool,
        visited_frags: &mut BTreeSet<String>,
        found: &mut bool,
    ) {
        for sel in selections {
            match sel {
                Selection::InlineFragment(inline) => {
                    if selection_directives_included(&inline.directives, vars) {
                        scan_submit_task(
                            validated,
                            &inline.selection_set.selections,
                            vars,
                            in_gap,
                            visited_frags,
                            found,
                        );
                    }
                }
                Selection::FragmentSpread(spread) => {
                    if !selection_directives_included(&spread.directives, vars) {
                        continue;
                    }
                    let name = spread.fragment_name.as_str();
                    if visited_frags.insert(name.to_owned()) {
                        if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                            && selection_directives_included(&frag.directives, vars)
                        {
                            scan_submit_task(
                                validated,
                                &frag.selection_set.selections,
                                vars,
                                in_gap,
                                visited_frags,
                                found,
                            );
                        }
                        visited_frags.remove(name);
                    }
                }
                Selection::Field(f) => {
                    if !selection_directives_included(&f.directives, vars) {
                        continue;
                    }
                    if !in_gap && f.name.as_str() == "gap" {
                        scan_submit_task(
                            validated,
                            &f.selection_set.selections,
                            vars,
                            true,
                            visited_frags,
                            found,
                        );
                    } else if in_gap && f.name.as_str() == "submitTask" {
                        *found = true;
                        return;
                    }
                }
            }
            if *found {
                return;
            }
        }
    }
    scan_submit_task(
        validated,
        &op.selection_set.selections,
        &coerced_vars,
        false,
        &mut BTreeSet::new(),
        &mut has_submit_task,
    );
    if !has_submit_task {
        return Ok(());
    }
    let res = ResourceAttributes::operation(
        "gap.submitTask",
        principal.tenant.clone(),
        "gap",
        TrustTier::T0,
        SideEffectLevel::Unknown,
    );
    actions.push((AuthzAction::SubmitTask, res));
    let delegators = delegation_principals(principal);
    for (action, r) in actions {
        let eval =
            policy.evaluate_with_delegators(principal, &delegators, action, &r, authz_context);
        if eval.decision != DecisionKind::Allow {
            return Err(forbidden_transport_error());
        }
    }
    authorize_submit_task_selections_rec(
        snapshot,
        policy,
        principal,
        "",
        authz_context,
        persisted_store,
        None,
        validated,
        &op.selection_set.selections,
        &coerced_vars,
        &mut BTreeSet::new(),
    )
}

fn parse_submit_step_for_authz(step_val: &Value) -> Option<ParsedSubmitStep> {
    let sobj = step_val.as_object()?;
    let step_id = sobj
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("step")
        .to_owned();
    let (variables, variables_non_object) = match sobj.get("variables") {
        None | Some(Value::Null) => (Map::new(), false),
        Some(Value::Object(m)) => (m.clone(), false),
        Some(_) => (Map::new(), true),
    };
    let mut bound_vars = BTreeSet::new();
    let bindings_items: Vec<&Value> = match sobj.get("bindings") {
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(single @ Value::Object(_)) => vec![single],
        _ => Vec::new(),
    };
    for b in bindings_items {
        if let Some(tv) = b.get("toVar").and_then(Value::as_str) {
            bound_vars.insert(tv.trim_start_matches('$').to_owned());
        }
    }
    let kind = if let Some(doc) = sobj.get("gapql").and_then(Value::as_str) {
        ParsedSubmitStepKind::Gapql {
            document: doc.to_owned(),
            variables,
        }
    } else if let Some(pid) = sobj.get("persistedOperationId").and_then(Value::as_str) {
        ParsedSubmitStepKind::PersistedOperationId {
            persisted_id: pid.to_owned(),
            variables,
        }
    } else if let Some(op) = sobj.get("operation").and_then(Value::as_str) {
        ParsedSubmitStepKind::Operation {
            operation: op.to_owned(),
            variables,
        }
    } else {
        let del = sobj.get("delegate").and_then(Value::as_object)?;
        let branch = del.get("branch").and_then(Value::as_str)?.to_owned();
        let operation = del
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or("run")
            .to_owned();
        let message = del
            .get("message")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        ParsedSubmitStepKind::Delegate {
            branch,
            operation,
            message,
        }
    };
    Some(ParsedSubmitStep {
        step_id,
        kind,
        bound_vars,
        variables_non_object,
    })
}

fn dummy_value_for_ast_type(
    schema: &apollo_compiler::Schema,
    ty: &apollo_compiler::ast::Type,
) -> Value {
    let mut visited = BTreeSet::new();
    dummy_value_for_ast_type_inner(schema, ty, &mut visited)
}

fn dummy_value_for_ast_type_inner(
    schema: &apollo_compiler::Schema,
    ty: &apollo_compiler::ast::Type,
    visited: &mut BTreeSet<String>,
) -> Value {
    match ty {
        apollo_compiler::ast::Type::List(_) | apollo_compiler::ast::Type::NonNullList(_) => {
            Value::Array(Vec::new())
        }
        apollo_compiler::ast::Type::Named(name)
        | apollo_compiler::ast::Type::NonNullNamed(name) => match name.as_str() {
            "Int" => Value::from(0),
            "Float" => Value::from(0.0),
            "Boolean" => Value::Bool(false),
            "DateTime" => Value::String("1970-01-01T00:00:00Z".to_owned()),
            "String" | "ID" | "Cursor" => Value::String(String::new()),
            "JSON" => Value::Object(Map::new()),
            other => match schema.types.get(other) {
                Some(ExtendedType::Enum(e)) => e
                    .values
                    .keys()
                    .next()
                    .map_or(Value::String(String::new()), |v| {
                        Value::String(v.as_str().to_owned())
                    }),
                Some(ExtendedType::InputObject(io)) => {
                    if !visited.insert(other.to_owned()) {
                        return Value::Object(Map::new());
                    }
                    let mut map = Map::new();
                    if io.directives.has("oneOf") {
                        if let Some((fname, fdef)) = io.fields.iter().next() {
                            map.insert(
                                fname.as_str().to_owned(),
                                dummy_value_for_ast_type_inner(schema, &fdef.ty, visited),
                            );
                        }
                    } else {
                        for (fname, fdef) in &io.fields {
                            if fdef.ty.is_non_null() {
                                map.insert(
                                    fname.as_str().to_owned(),
                                    dummy_value_for_ast_type_inner(schema, &fdef.ty, visited),
                                );
                            }
                        }
                    }
                    visited.remove(other);
                    Value::Object(map)
                }
                _ => Value::String(String::new()),
            },
        },
    }
}

fn extract_vector_space_from_vars(vars: &Map<String, Value>) -> Option<String> {
    if let Some(Value::String(s)) = vars.get("space") {
        return Some(s.clone());
    }
    if let Some(Value::Object(obj)) = vars.get("input")
        && let Some(Value::String(s)) = obj.get("space")
    {
        return Some(s.clone());
    }
    None
}

fn is_approval_deferrable_forbid(det_ids: &[String]) -> bool {
    !det_ids.is_empty()
        && det_ids.iter().all(|id| {
            id == "forbid-mutate-irreversible-or-unknown-unapproved"
                || id == "forbid-mutate-rule-of-two-high-risk"
                || id == "forbid-mutate-tainted-dataflow"
        })
}

fn extract_vector_space_from_ast_args(
    args: &[apollo_compiler::Node<apollo_compiler::ast::Argument>],
    vars: &Map<String, Value>,
) -> Option<String> {
    for arg in args {
        let name = arg.name.as_str();
        if name == "space"
            && let Some(Value::String(s)) = ast_value_to_json(&arg.value, vars)
        {
            return Some(s);
        }
        if name == "input"
            && let Some(Value::Object(obj)) = ast_value_to_json(&arg.value, vars)
            && let Some(Value::String(s)) = obj.get("space")
        {
            return Some(s.clone());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn authorize_ast_fallback_cedar(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    delegators: &[Principal],
    authz_context: &AuthzContext,
    ast_doc: &apollo_compiler::ast::Document,
    vars: &Map<String, Value>,
) -> Result<(), PipelineError> {
    use apollo_compiler::ast::{Definition, OperationType as AstOpType, Selection as AstSelection};

    let mut fragments: BTreeMap<&str, &apollo_compiler::ast::FragmentDefinition> = BTreeMap::new();
    let mut first_op: Option<&apollo_compiler::ast::OperationDefinition> = None;
    for def in &ast_doc.definitions {
        match def {
            Definition::OperationDefinition(op) if first_op.is_none() => first_op = Some(op),
            Definition::FragmentDefinition(frag) => {
                fragments.insert(frag.name.as_str(), frag);
            }
            _ => {}
        }
    }
    let Some(op) = first_op else {
        return Err(forbidden_transport_error());
    };
    let root_ty = match op.operation_type {
        AstOpType::Query => "Query",
        AstOpType::Mutation => "Mutation",
        AstOpType::Subscription => "Subscription",
    };
    let action = match op.operation_type {
        AstOpType::Mutation => AuthzAction::Mutate,
        AstOpType::Query | AstOpType::Subscription => AuthzAction::Execute,
    };

    #[allow(clippy::too_many_arguments)]
    fn walk_sels(
        snapshot: &Snapshot,
        policy: &CompiledPolicySet,
        principal: &Principal,
        delegators: &[Principal],
        authz_context: &AuthzContext,
        action: AuthzAction,
        sels: &[AstSelection],
        parent_ty: &str,
        vars: &Map<String, Value>,
        fragments: &BTreeMap<&str, &apollo_compiler::ast::FragmentDefinition>,
        visited_frags: &mut BTreeSet<String>,
    ) -> Result<(), PipelineError> {
        let is_root = matches!(parent_ty, "Query" | "Mutation" | "Subscription");
        for sel in sels {
            match sel {
                AstSelection::InlineFragment(inline) => {
                    let next_ty = inline
                        .type_condition
                        .as_ref()
                        .map_or(parent_ty, |tc| tc.as_str());
                    walk_sels(
                        snapshot,
                        policy,
                        principal,
                        delegators,
                        authz_context,
                        action,
                        &inline.selection_set,
                        next_ty,
                        vars,
                        fragments,
                        visited_frags,
                    )?;
                }
                AstSelection::FragmentSpread(spread) => {
                    let name = spread.fragment_name.as_str();
                    if visited_frags.insert(name.to_owned()) {
                        if let Some(frag) = fragments.get(name) {
                            walk_sels(
                                snapshot,
                                policy,
                                principal,
                                delegators,
                                authz_context,
                                action,
                                &frag.selection_set,
                                frag.type_condition.as_str(),
                                vars,
                                fragments,
                                visited_frags,
                            )?;
                        }
                        visited_frags.remove(name);
                    }
                }
                AstSelection::Field(field) => {
                    let fname = field.name.as_str();
                    if fname.starts_with("__") {
                        continue;
                    }
                    let field_def = lookup_schema_field(&snapshot.schema, parent_ty, fname);
                    let nullable = field_def.is_none_or(|fd| !fd.ty.is_non_null());
                    let field_cls = field_def.map_or_else(
                        || "normal".to_owned(),
                        |fd| field_and_return_type_classification_str(&snapshot.schema, fd),
                    );
                    if is_root {
                        let coord = FieldCoordinate::new(parent_ty, fname);
                        if let Some(uid) = snapshot.ownership.owner(&coord)
                            && let Some(bd) = snapshot.branches.get(&uid)
                        {
                            let op_desc = bd
                                .operations
                                .iter()
                                .find(|o| o.id.name() == fname || o.id.as_str() == fname);
                            let se = op_desc.map_or(SideEffectLevel::None, |o| o.side_effect.level);
                            let op_id = op_desc.map_or_else(
                                || format!("{}.{fname}", bd.id.as_str()),
                                |o| o.id.as_str().to_owned(),
                            );
                            let space_opt =
                                extract_vector_space_from_ast_args(&field.arguments, vars);
                            let is_vec = bd.endpoint.transport == "vector"
                                || gap_ql::is_vector_routing_op_name(fname);
                            if is_vec && let Some(ref space_name) = space_opt {
                                let mut op_res = ResourceAttributes::operation(
                                    op_id.clone(),
                                    principal.tenant.clone(),
                                    bd.id.as_str(),
                                    bd.trust,
                                    se,
                                );
                                op_res.status = bd.status;
                                if let Some(od) = op_desc {
                                    op_res.group = od.group.to_string();
                                }
                                op_res.classification = field_cls.clone();
                                let (_, op_eval) = evaluate_op_or_element_with_delegators(
                                    policy,
                                    principal,
                                    delegators,
                                    action,
                                    &op_res,
                                    authz_context,
                                );
                                let mut op_permitted = op_eval.decision == DecisionKind::Allow;
                                if !op_permitted
                                    && action == AuthzAction::Mutate
                                    && is_approval_deferrable_forbid(&op_eval.determining_policies)
                                {
                                    let mut pre_app = authz_context.clone();
                                    pre_app.approved = true;
                                    pre_app.approver_is_different = true;
                                    op_permitted = evaluate_op_or_element_with_delegators(
                                        policy, principal, delegators, action, &op_res, &pre_app,
                                    )
                                    .1
                                    .decision
                                        == DecisionKind::Allow;
                                }
                                if !op_permitted {
                                    return Err(forbidden_transport_error());
                                }
                                let _ = space_name;
                            }
                            let mut res = if is_vec && let Some(space_name) = space_opt {
                                ResourceAttributes::embedding_space(
                                    space_name,
                                    principal.tenant.clone(),
                                    bd.id.as_str(),
                                    bd.trust,
                                    se,
                                )
                            } else {
                                ResourceAttributes::operation(
                                    op_id,
                                    principal.tenant.clone(),
                                    bd.id.as_str(),
                                    bd.trust,
                                    se,
                                )
                            };
                            res.status = bd.status;
                            if let Some(od) = op_desc {
                                res.group = od.group.to_string();
                            }
                            res.classification = field_cls.clone();
                            let (_, eval) = evaluate_op_or_element_with_delegators(
                                policy,
                                principal,
                                delegators,
                                action,
                                &res,
                                authz_context,
                            );
                            let mut permitted = eval.decision == DecisionKind::Allow;
                            if !permitted
                                && action == AuthzAction::Mutate
                                && is_approval_deferrable_forbid(&eval.determining_policies)
                            {
                                let mut pre_app = authz_context.clone();
                                pre_app.approved = true;
                                pre_app.approver_is_different = true;
                                permitted = evaluate_op_or_element_with_delegators(
                                    policy, principal, delegators, action, &res, &pre_app,
                                )
                                .1
                                .decision
                                    == DecisionKind::Allow;
                            }
                            if !permitted && (!nullable || action == AuthzAction::Mutate || is_root)
                            {
                                return Err(forbidden_transport_error());
                            }
                        }
                    }
                    if let Some(edge) = snapshot.joins.lookup(parent_ty, fname)
                        && let Some(rhs_bd) = snapshot
                            .branches
                            .values()
                            .find(|b| b.id == edge.target_operation.branch())
                    {
                        let op_desc = rhs_bd
                            .operations
                            .iter()
                            .find(|o| o.id == edge.target_operation);
                        let se = op_desc.map_or(SideEffectLevel::None, |o| o.side_effect.level);
                        let mut res = ResourceAttributes::operation(
                            edge.target_operation.as_str(),
                            principal.tenant.clone(),
                            rhs_bd.id.as_str(),
                            rhs_bd.trust,
                            se,
                        );
                        res.status = rhs_bd.status;
                        if let Some(od) = op_desc {
                            res.group = od.group.to_string();
                        }
                        res.classification = field_cls.clone();
                        let (_, eval) = evaluate_op_or_element_with_delegators(
                            policy,
                            principal,
                            delegators,
                            AuthzAction::Execute,
                            &res,
                            authz_context,
                        );
                        if eval.decision != DecisionKind::Allow && !nullable {
                            return Err(forbidden_transport_error());
                        }
                    } else if !is_root {
                        let mut candidates: Vec<ResourceAttributes> = Vec::new();
                        let coord = FieldCoordinate::new(parent_ty, fname);
                        if let Some(uid) = snapshot.ownership.owner(&coord)
                            && let Some(bd) = snapshot.branches.get(&uid)
                        {
                            let op_desc = bd
                                .operations
                                .iter()
                                .find(|o| o.id.name() == fname || o.id.as_str() == fname);
                            let se = op_desc.map_or(SideEffectLevel::None, |o| o.side_effect.level);
                            let op_id = op_desc.map_or_else(
                                || format!("{}.{fname}", bd.id.as_str()),
                                |o| o.id.as_str().to_owned(),
                            );
                            let mut r = ResourceAttributes::operation(
                                op_id,
                                principal.tenant.clone(),
                                bd.id.as_str(),
                                bd.trust,
                                se,
                            );
                            r.status = bd.status;
                            if let Some(od) = op_desc {
                                r.group = od.group.to_string();
                            }
                            r.classification = field_cls.clone();
                            let r_group = r.group.clone();
                            candidates.push(r);
                            if parent_ty != bd.id.as_str() {
                                let mut type_r = ResourceAttributes::operation(
                                    format!("{parent_ty}.{fname}"),
                                    principal.tenant.clone(),
                                    bd.id.as_str(),
                                    bd.trust,
                                    se,
                                );
                                type_r.status = bd.status;
                                type_r.group = r_group;
                                type_r.classification = field_cls.clone();
                                candidates.push(type_r);
                            }
                        } else {
                            let mut type_r = ResourceAttributes::operation(
                                format!("{parent_ty}.{fname}"),
                                principal.tenant.clone(),
                                parent_ty,
                                TrustTier::T1,
                                SideEffectLevel::None,
                            );
                            type_r.classification = field_cls.clone();
                            candidates.push(type_r);
                        }
                        for res in &candidates {
                            let (_, eval) = evaluate_op_or_element_with_delegators(
                                policy,
                                principal,
                                delegators,
                                action,
                                res,
                                authz_context,
                            );
                            let mut permitted = eval.decision == DecisionKind::Allow;
                            if !permitted
                                && action == AuthzAction::Mutate
                                && is_approval_deferrable_forbid(&eval.determining_policies)
                            {
                                let mut pre_app = authz_context.clone();
                                pre_app.approved = true;
                                pre_app.approver_is_different = true;
                                permitted = evaluate_op_or_element_with_delegators(
                                    policy, principal, delegators, action, res, &pre_app,
                                )
                                .1
                                .decision
                                    == DecisionKind::Allow;
                            }
                            if !permitted && (!nullable || action == AuthzAction::Mutate) {
                                return Err(forbidden_transport_error());
                            }
                            if action == AuthzAction::Mutate && !nullable {
                                let mut exec_res = res.clone();
                                exec_res.side_effect = SideEffectLevel::None;
                                let (_, exec_eval) = evaluate_op_or_element_with_delegators(
                                    policy,
                                    principal,
                                    delegators,
                                    AuthzAction::Execute,
                                    &exec_res,
                                    authz_context,
                                );
                                if exec_eval.decision == DecisionKind::Deny
                                    && !exec_eval.determining_policies.is_empty()
                                {
                                    return Err(forbidden_transport_error());
                                }
                            }
                        }
                    }
                    if !field.selection_set.is_empty()
                        && let Some(fd) = field_def
                    {
                        walk_sels(
                            snapshot,
                            policy,
                            principal,
                            delegators,
                            authz_context,
                            action,
                            &field.selection_set,
                            fd.ty.inner_named_type().as_str(),
                            vars,
                            fragments,
                            visited_frags,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    let mut visited = BTreeSet::new();
    walk_sels(
        snapshot,
        policy,
        principal,
        delegators,
        authz_context,
        action,
        &op.selection_set,
        root_ty,
        vars,
        &fragments,
        &mut visited,
    )
}

fn type_has_hidden_fields(
    snapshot: &Snapshot,
    vis: &dyn gap_ql::Visibility,
    type_name: &str,
) -> bool {
    match snapshot.schema.types.get(type_name) {
        Some(ExtendedType::Object(obj)) => obj.fields.keys().any(|fname| {
            let s = fname.as_str();
            !s.starts_with("__") && !vis.can_see_field(type_name, s)
        }),
        Some(ExtendedType::Interface(iface)) => iface.fields.keys().any(|fname| {
            let s = fname.as_str();
            !s.starts_with("__") && !vis.can_see_field(type_name, s)
        }),
        _ => false,
    }
}

fn extract_backticked(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else {
            break;
        };
        out.push(&after[..end]);
        rest = &after[end + 1..];
    }
    out
}

fn validation_errs_target_hidden_type(
    snapshot: &Snapshot,
    vis: &dyn gap_ql::Visibility,
    errs: &[GapError],
) -> bool {
    let query_root = snapshot
        .schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |n| n.as_str());
    let mutation_root = snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());

    errs.iter().any(|err| {
        if err.code() != ErrorCode::UnknownField {
            return false;
        }
        let msg = err.message();
        let ticks = extract_backticked(msg);
        if msg.starts_with("type `")
            && msg.contains("` does not have a field `")
            && let Some(target_ty) = ticks.first()
        {
            return type_has_hidden_fields(snapshot, vis, target_ty);
        }
        if msg.starts_with("field `")
            && msg.contains("` does not exist on `")
            && let Some(target_ty) = ticks.get(1)
        {
            return type_has_hidden_fields(snapshot, vis, target_ty);
        }
        type_has_hidden_fields(snapshot, vis, query_root)
            || type_has_hidden_fields(snapshot, vis, mutation_root)
    })
}

fn submit_task_branch_op_matches(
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

fn resolve_submit_task_operation_field<'a>(
    snapshot: &'a Snapshot,
    raw_name: &str,
) -> Option<(&'a str, String, &'a FieldDefinition)> {
    let op = raw_name.trim();
    if op.is_empty() {
        return None;
    }
    let query_ty = snapshot
        .schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |n| n.as_str());
    let mutation_ty = snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let query_obj = snapshot.schema.get_object(query_ty);
    let mutation_obj = snapshot.schema.get_object(mutation_ty);

    if let Some((prefix, suffix)) = op.split_once('.') {
        for bd in snapshot.branches.values() {
            if bd.id.as_str() != prefix {
                continue;
            }
            if let Some(od) = bd
                .operations
                .iter()
                .find(|o| o.id.as_str() == op || o.id.name() == suffix)
            {
                let (target_ty, target_obj) = match od.kind {
                    OpKind::Query => (query_ty, query_obj),
                    OpKind::Mutation => (mutation_ty, mutation_obj),
                    OpKind::Subscription | OpKind::Task => continue,
                };
                if let Some(obj) = target_obj {
                    let underscored = format!("{prefix}_{}", od.id.name());
                    if let Some(f) = obj.fields.get(underscored.as_str()) {
                        return Some((target_ty, underscored, f));
                    }
                    if let Some(f) = obj.fields.get(od.id.name())
                        && snapshot
                            .ownership
                            .owner(&FieldCoordinate::new(target_ty, od.id.name()))
                            .is_none_or(|uid| uid == bd.uid)
                    {
                        return Some((target_ty, od.id.name().to_owned(), f));
                    }
                }
            }
        }
        let underscored = format!("{prefix}_{suffix}");
        for (root_ty, obj) in [(query_ty, query_obj), (mutation_ty, mutation_obj)] {
            let Some(obj) = obj else {
                continue;
            };
            if let Some(f) = obj.fields.get(underscored.as_str())
                && snapshot
                    .ownership
                    .owner(&FieldCoordinate::new(root_ty, underscored.as_str()))
                    .and_then(|uid| snapshot.branches.get(&uid))
                    .is_some_and(|bd| bd.id.as_str() == prefix)
            {
                return Some((root_ty, underscored, f));
            }
            if let Some(f) = obj.fields.get(suffix)
                && snapshot
                    .ownership
                    .owner(&FieldCoordinate::new(root_ty, suffix))
                    .and_then(|uid| snapshot.branches.get(&uid))
                    .is_some_and(|bd| bd.id.as_str() == prefix)
            {
                return Some((root_ty, suffix.to_owned(), f));
            }
        }
        return None;
    }

    if let Some(q) = query_obj
        && let Some(f) = q.fields.get(op)
    {
        return Some((query_ty, op.to_owned(), f));
    }
    if let Some(m) = mutation_obj
        && let Some(f) = m.fields.get(op)
    {
        return Some((mutation_ty, op.to_owned(), f));
    }
    for bd in snapshot.branches.values() {
        if let Some(od) = bd
            .operations
            .iter()
            .find(|o| submit_task_branch_op_matches(bd, o, op))
        {
            let (target_ty, target_obj) = match od.kind {
                OpKind::Query => (query_ty, query_obj),
                OpKind::Mutation => (mutation_ty, mutation_obj),
                OpKind::Subscription | OpKind::Task => continue,
            };
            if let Some(obj) = target_obj {
                let underscored = format!("{}_{}", bd.id.as_str(), od.id.name());
                if let Some(f) = obj.fields.get(underscored.as_str()) {
                    return Some((target_ty, underscored, f));
                }
                if let Some(f) = obj.fields.get(od.id.name()) {
                    return Some((target_ty, od.id.name().to_owned(), f));
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn authorize_submit_task_parsed_steps(
    snapshot: &Snapshot,
    policy: &CompiledPolicySet,
    principal: &Principal,
    request_id: &str,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    decision_logger: Option<&dyn gap_sec::authz::DecisionLogger>,
    steps: &[ParsedSubmitStep],
) -> Result<(), PipelineError> {
    let delegators = delegation_principals(principal);
    let valid_schema =
        apollo_compiler::validation::Valid::assume_valid_ref(snapshot.schema.as_ref());

    for step in steps {
        let (doc, raw_vars) = match &step.kind {
            ParsedSubmitStepKind::Gapql {
                document,
                variables,
            } => (document.clone(), variables.clone()),
            ParsedSubmitStepKind::PersistedOperationId {
                persisted_id,
                variables,
            } => {
                let pid = gap_ql::PersistedOperationId::parse(persisted_id).map_err(|err| {
                    PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![err],
                    }
                })?;
                let doc = persisted_store.get_document(&pid).ok_or_else(|| {
                    PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::PersistedOperationNotFound,
                            format!("persisted operation `{persisted_id}` not found"),
                        )],
                    }
                })?;
                (doc, variables.clone())
            }
            ParsedSubmitStepKind::Operation {
                operation,
                variables,
            } => {
                let op = operation.trim();
                if op.is_empty() {
                    return Err(PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "submitTask step `{}` `operation` must be non-empty (FLOW-003)",
                                step.step_id
                            ),
                        )],
                    });
                }
                if gap_ql::is_forbidden_nested_operation_name(op) {
                    continue;
                }
                let space_opt = extract_vector_space_from_vars(variables);
                let eval_action_permitted =
                    |target_res: &ResourceAttributes, action: AuthzAction| -> (bool, bool) {
                        let (_, eval) = evaluate_op_or_element_with_delegators(
                            policy,
                            principal,
                            &delegators,
                            action,
                            target_res,
                            authz_context,
                        );
                        let explicit_forbid = eval.decision == DecisionKind::Deny
                            && !eval.determining_policies.is_empty();
                        let permitted = if eval.decision == DecisionKind::Allow {
                            true
                        } else if action == AuthzAction::Mutate
                            && is_approval_deferrable_forbid(&eval.determining_policies)
                        {
                            let mut pre_app = authz_context.clone();
                            pre_app.approved = true;
                            pre_app.approver_is_different = true;
                            evaluate_op_or_element_with_delegators(
                                policy,
                                principal,
                                &delegators,
                                action,
                                target_res,
                                &pre_app,
                            )
                            .1
                            .decision
                                == DecisionKind::Allow
                        } else {
                            false
                        };
                        (permitted, explicit_forbid)
                    };
                let authorize_branch_op = |bd: &BranchDescriptor,
                                           op_id: &str,
                                           op_name: &str,
                                           group: &str,
                                           classification: &str,
                                           side_effect: SideEffectLevel,
                                           action: AuthzAction|
                 -> Result<(), PipelineError> {
                    let mut res = ResourceAttributes::operation(
                        op_id,
                        principal.tenant.clone(),
                        bd.id.as_str(),
                        bd.trust,
                        side_effect,
                    );
                    res.status = bd.status;
                    res.group = group.to_owned();
                    res.classification = classification.to_owned();
                    let is_vector_branch = bd.endpoint.transport == "vector"
                        || gap_ql::is_vector_routing_op_name(op_name)
                        || op_name.ends_with("searchVectors")
                        || op_name.ends_with("getPoints")
                        || op_name.ends_with("upsertPoints")
                        || op_name.ends_with("deletePoints")
                        || op_name.ends_with("searchByText");
                    if is_vector_branch && let Some(space_name) = space_opt.as_deref() {
                        let (op_permitted, _) = eval_action_permitted(&res, action);
                        if !op_permitted {
                            return Err(forbidden_transport_error());
                        }
                        let mut space_res = ResourceAttributes::embedding_space(
                            space_name,
                            principal.tenant.clone(),
                            bd.id.as_str(),
                            bd.trust,
                            side_effect,
                        );
                        space_res.status = bd.status;
                        space_res.group = group.to_owned();
                        space_res.classification = classification.to_owned();
                        let (space_permitted, _) = eval_action_permitted(&space_res, action);
                        if !space_permitted {
                            return Err(forbidden_transport_error());
                        }
                    } else {
                        let (permitted, _) = eval_action_permitted(&res, action);
                        if !permitted {
                            return Err(forbidden_transport_error());
                        }
                    }
                    Ok(())
                };

                let resolved_field = resolve_submit_task_operation_field(snapshot, op);
                let mut matched_any_branch_op = false;
                for bd in snapshot.branches.values() {
                    if let Some(od) = bd
                        .operations
                        .iter()
                        .find(|o| submit_task_branch_op_matches(bd, o, op))
                    {
                        matched_any_branch_op = true;
                        let action = if od.kind == OpKind::Mutation {
                            AuthzAction::Mutate
                        } else {
                            AuthzAction::Execute
                        };
                        let cls = lookup_branch_op_field(snapshot, bd, od)
                            .or_else(|| resolved_field.as_ref().map(|(_, _, fd)| *fd))
                            .map_or_else(
                                || "normal".to_owned(),
                                |fd| field_and_return_type_classification_str(&snapshot.schema, fd),
                            );
                        authorize_branch_op(
                            bd,
                            od.id.as_str(),
                            od.id.name(),
                            od.group.as_ref(),
                            &cls,
                            od.side_effect.level,
                            action,
                        )?;
                    }
                }
                if let Some((root_ty, field_name, field_def)) = resolved_field {
                    if !matched_any_branch_op
                        && let Some(uid) = snapshot
                            .ownership
                            .owner(&FieldCoordinate::new(root_ty, &field_name))
                        && let Some(bd) = snapshot.branches.get(&uid)
                    {
                        let mutation_ty = snapshot
                            .schema
                            .schema_definition
                            .mutation
                            .as_ref()
                            .map_or("Mutation", |n| n.as_str());
                        let is_mut = root_ty == mutation_ty;
                        let od = bd
                            .operations
                            .iter()
                            .find(|o| submit_task_branch_op_matches(bd, o, &field_name));
                        let (op_id, op_name, group, side_effect) = od.map_or_else(
                            || {
                                (
                                    format!("{}.{field_name}", bd.id.as_str()),
                                    field_name.as_str(),
                                    "",
                                    if is_mut {
                                        SideEffectLevel::Irreversible
                                    } else {
                                        SideEffectLevel::None
                                    },
                                )
                            },
                            |o| {
                                (
                                    o.id.as_str().to_owned(),
                                    o.id.name(),
                                    o.group.as_ref(),
                                    o.side_effect.level,
                                )
                            },
                        );
                        let action = if is_mut {
                            AuthzAction::Mutate
                        } else {
                            AuthzAction::Execute
                        };
                        let cls =
                            field_and_return_type_classification_str(&snapshot.schema, field_def);
                        authorize_branch_op(bd, &op_id, op_name, group, &cls, side_effect, action)?;
                    }
                    let inner_type_name = field_def.ty.inner_named_type().as_str();
                    if matches!(
                        snapshot.schema.types.get(inner_type_name),
                        Some(
                            ExtendedType::Object(_)
                                | ExtendedType::Interface(_)
                                | ExtendedType::Union(_)
                        )
                    ) {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "submitTask step `{}` bare `operation: \"{op}\"` returns composite type `{inner_type_name}`; an explicit selection set via `gapql` or `persistedOperationId` is required (FLOW-003, SEC-021)",
                                    step.step_id,
                                ),
                            )],
                        });
                    }
                    if gap_ql::is_vector_routing_op_name(op)
                        && let Some(bound_name) = ["space", "input"]
                            .into_iter()
                            .find(|v| step.bound_vars.contains(*v))
                    {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "dynamic step output binding into `{op}.{bound_name}` via `${bound_name}` is forbidden (FLOW-002, VEC-008)"
                                ),
                            )],
                        });
                    }
                    for bv in &step.bound_vars {
                        if !field_def
                            .arguments
                            .iter()
                            .any(|arg| arg.name.as_str() == bv.as_str())
                        {
                            return Err(PipelineError::GraphqlRequest {
                                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                                errors: vec![GapError::new(
                                    ErrorCode::ValidationError,
                                    format!(
                                        "submitTask step `{}` binding references undeclared argument `${bv}` on operation `{op}` (FLOW-003, FLOW-004)",
                                        step.step_id,
                                    ),
                                )],
                            });
                        }
                    }
                    if step.variables_non_object {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::TypeMismatch,
                                format!(
                                    "step `{}` `variables` must resolve to a JSON object",
                                    step.step_id
                                ),
                            )],
                        });
                    }
                } else if !matched_any_branch_op {
                    let vis =
                        RequestPolicyVisibility::new(snapshot, policy, principal, authz_context)
                            .with_execution(true);
                    let query_root = snapshot
                        .schema
                        .schema_definition
                        .query
                        .as_ref()
                        .map_or("Query", |n| n.as_str());
                    let mutation_root = snapshot
                        .schema
                        .schema_definition
                        .mutation
                        .as_ref()
                        .map_or("Mutation", |n| n.as_str());
                    if type_has_hidden_fields(snapshot, &vis, query_root)
                        || type_has_hidden_fields(snapshot, &vis, mutation_root)
                    {
                        return Err(forbidden_transport_error());
                    }
                    if step.variables_non_object {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::TypeMismatch,
                                format!(
                                    "step `{}` `variables` must resolve to a JSON object",
                                    step.step_id
                                ),
                            )],
                        });
                    }
                    return Err(PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::UnknownField,
                            format!(
                                "submitTask step `{}` references unknown or hidden operation `{op}`",
                                step.step_id
                            ),
                        )],
                    });
                } else if step.variables_non_object {
                    return Err(PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::TypeMismatch,
                            format!(
                                "step `{}` `variables` must resolve to a JSON object",
                                step.step_id
                            ),
                        )],
                    });
                }
                continue;
            }
            ParsedSubmitStepKind::Delegate {
                branch,
                operation,
                message,
            } => {
                let space_opt = extract_vector_space_from_vars(message);
                if let Some(bd) = snapshot.branches.values().find(|b| b.id.as_str() == branch) {
                    let od = bd
                        .operations
                        .iter()
                        .find(|o| o.id.as_str() == operation || o.id.name() == operation);
                    let se = od.map_or(SideEffectLevel::None, |o| o.side_effect.level);
                    let op_id = od.map_or_else(
                        || format!("{}.{operation}", bd.id.as_str()),
                        |o| o.id.as_str().to_owned(),
                    );
                    let op_name = od.map_or(operation.as_str(), |o| o.id.name());
                    let action = if od.is_some_and(|o| o.kind == OpKind::Mutation) {
                        AuthzAction::Mutate
                    } else {
                        AuthzAction::Execute
                    };
                    let cls = od
                        .and_then(|o| lookup_branch_op_field(snapshot, bd, o))
                        .map_or_else(
                            || "normal".to_owned(),
                            |fd| field_and_return_type_classification_str(&snapshot.schema, fd),
                        );
                    let mut res = ResourceAttributes::operation(
                        op_id,
                        principal.tenant.clone(),
                        bd.id.as_str(),
                        bd.trust,
                        se,
                    );
                    res.status = bd.status;
                    res.classification = cls.clone();
                    if let Some(o) = od {
                        res.group = o.group.to_string();
                    }
                    let eval_allowed = |target_res: &ResourceAttributes| -> bool {
                        let (_, eval) = evaluate_op_or_element_with_delegators(
                            policy,
                            principal,
                            &delegators,
                            action,
                            target_res,
                            authz_context,
                        );
                        if eval.decision == DecisionKind::Allow {
                            return true;
                        }
                        if action == AuthzAction::Mutate
                            && is_approval_deferrable_forbid(&eval.determining_policies)
                        {
                            let mut pre_app = authz_context.clone();
                            pre_app.approved = true;
                            pre_app.approver_is_different = true;
                            return evaluate_op_or_element_with_delegators(
                                policy,
                                principal,
                                &delegators,
                                action,
                                target_res,
                                &pre_app,
                            )
                            .1
                            .decision
                                == DecisionKind::Allow;
                        }
                        false
                    };
                    if !eval_allowed(&res) {
                        return Err(forbidden_transport_error());
                    }
                    let root_ty = if od.is_some_and(|o| o.kind == OpKind::Mutation) {
                        "Mutation"
                    } else {
                        "Query"
                    };
                    let mut field_el = ResourceAttributes::operation(
                        format!("{root_ty}.{op_name}"),
                        principal.tenant.clone(),
                        bd.id.as_str(),
                        bd.trust,
                        se,
                    );
                    field_el.kind = ResourceKind::Element;
                    field_el.status = bd.status;
                    field_el.classification = cls.clone();
                    if let Some(o) = od {
                        field_el.group = o.group.to_string();
                    }
                    if !eval_allowed(&field_el) {
                        return Err(forbidden_transport_error());
                    }
                    let is_vector_branch = bd.endpoint.transport == "vector"
                        || gap_ql::is_vector_routing_op_name(op_name)
                        || op_name.ends_with("searchVectors")
                        || op_name.ends_with("getPoints")
                        || op_name.ends_with("upsertPoints")
                        || op_name.ends_with("deletePoints")
                        || op_name.ends_with("searchByText");
                    if is_vector_branch && let Some(space_name) = space_opt.as_deref() {
                        let mut space_res = ResourceAttributes::embedding_space(
                            space_name,
                            principal.tenant.clone(),
                            bd.id.as_str(),
                            bd.trust,
                            se,
                        );
                        space_res.status = bd.status;
                        space_res.classification = cls;
                        if let Some(o) = od {
                            space_res.group = o.group.to_string();
                        }
                        if !eval_allowed(&space_res) {
                            return Err(forbidden_transport_error());
                        }
                    }
                } else {
                    let res = ResourceAttributes::operation(
                        format!("{branch}.{operation}"),
                        principal.tenant.clone(),
                        branch,
                        TrustTier::T2,
                        SideEffectLevel::Unknown,
                    );
                    let (_, eval) = evaluate_op_or_element_with_delegators(
                        policy,
                        principal,
                        &delegators,
                        AuthzAction::Execute,
                        &res,
                        authz_context,
                    );
                    if eval.decision != DecisionKind::Allow {
                        return Err(forbidden_transport_error());
                    }
                    let mut field_el = ResourceAttributes::operation(
                        format!("Query.{operation}"),
                        principal.tenant.clone(),
                        branch,
                        TrustTier::T2,
                        SideEffectLevel::Unknown,
                    );
                    field_el.kind = ResourceKind::Element;
                    let (_, el_eval) = evaluate_op_or_element_with_delegators(
                        policy,
                        principal,
                        &delegators,
                        AuthzAction::Execute,
                        &field_el,
                        authz_context,
                    );
                    if el_eval.decision != DecisionKind::Allow {
                        return Err(forbidden_transport_error());
                    }
                    if let Some(space_name) = space_opt.as_deref() {
                        let space_res = ResourceAttributes::embedding_space(
                            space_name,
                            principal.tenant.clone(),
                            branch,
                            TrustTier::T2,
                            SideEffectLevel::Unknown,
                        );
                        let (_, space_eval) = evaluate_op_or_element_with_delegators(
                            policy,
                            principal,
                            &delegators,
                            AuthzAction::Execute,
                            &space_res,
                            authz_context,
                        );
                        if space_eval.decision != DecisionKind::Allow {
                            return Err(forbidden_transport_error());
                        }
                    }
                }
                if let Some(bound_name) = ["space", "input"]
                    .into_iter()
                    .find(|v| step.bound_vars.contains(*v))
                {
                    return Err(PipelineError::GraphqlRequest {
                        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "dynamic step output binding into delegate `{branch}.{operation}` field `{bound_name}` via `${bound_name}` is forbidden (FLOW-002, VEC-008)"
                            ),
                        )],
                    });
                }
                continue;
            }
        };

        let ast_doc =
            gap_ql::parse_executable_ast(&doc, "submit_task_step.graphql").map_err(|errs| {
                PipelineError::GraphqlRequest {
                    status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                    errors: errs,
                }
            })?;
        let bound_set: BTreeSet<&str> = step.bound_vars.iter().map(String::as_str).collect();
        let mut declared_vars: BTreeSet<&str> = BTreeSet::new();
        let mut validation_vars = raw_vars.clone();
        for def in &ast_doc.definitions {
            if let apollo_compiler::ast::Definition::OperationDefinition(op_def) = def {
                for vd in &op_def.variables {
                    let vname = vd.name.as_str();
                    declared_vars.insert(vname);
                    if step.bound_vars.contains(vname) {
                        validation_vars.insert(
                            vname.to_owned(),
                            dummy_value_for_ast_type(&snapshot.schema, &vd.ty),
                        );
                    }
                }
                break;
            }
        }
        let vis = RequestPolicyVisibility::new(snapshot, policy, principal, authz_context)
            .with_execution(true);
        let authz_ast = gap_ql::promote_bound_vars_non_null_in_ast(&ast_doc, &bound_set);
        let validated = match gap_ql::validate_ast_with_visibility(
            valid_schema,
            &authz_ast,
            None,
            &validation_vars,
            &vis,
        ) {
            Ok(v) => v,
            Err(errs) => {
                if validation_errs_target_hidden_type(snapshot, &vis, &errs) {
                    return Err(forbidden_transport_error());
                }
                authorize_ast_fallback_cedar(
                    snapshot,
                    policy,
                    principal,
                    &delegators,
                    authz_context,
                    &ast_doc,
                    &validation_vars,
                )?;
                if !errs.is_empty() && errs.iter().all(|e| e.code() == ErrorCode::TypeMismatch) {
                    if let Err(err) = gap_ql::check_dynamic_space_binding_ast(&ast_doc, &bound_set)
                    {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![err],
                        });
                    }
                    for bv in &step.bound_vars {
                        if !declared_vars.contains(bv.as_str()) {
                            return Err(PipelineError::GraphqlRequest {
                                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                                errors: vec![GapError::new(
                                    ErrorCode::ValidationError,
                                    format!(
                                        "submitTask step `{}` binding `toVar: \"{bv}\"` is not declared in the step operation (FLOW-003, FLOW-004)",
                                        step.step_id,
                                    ),
                                )],
                            });
                        }
                    }
                    if step.variables_non_object {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: vec![GapError::new(
                                ErrorCode::TypeMismatch,
                                format!(
                                    "step `{}` `variables` must resolve to a JSON object",
                                    step.step_id
                                ),
                            )],
                        });
                    }
                    if step.bound_vars.is_empty() {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: errs,
                        });
                    }
                    if let Err(v_errs) = gap_ql::validate_ast_step_variables_json(
                        valid_schema,
                        &step.step_id,
                        &ast_doc,
                        &bound_set,
                        &Value::Object(raw_vars.clone()),
                    ) {
                        return Err(PipelineError::GraphqlRequest {
                            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            errors: v_errs,
                        });
                    }
                    continue;
                }
                return Err(PipelineError::GraphqlRequest {
                    status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                    errors: errs,
                });
            }
        };
        let mut surface_vars = coerced_vars_map(&*validated.coerced_variables);
        for bv in &step.bound_vars {
            surface_vars.remove(bv);
        }

        let surface_ctx = SurfaceBuildCtx {
            request_id,
            principal,
            snapshot,
        };
        let (mut surface, surface_fields) =
            build_touched_surface_for_op_ctx(&surface_ctx, &validated, &surface_vars);
        let surface_action = match surface.operation_kind {
            OpKind::Mutation => AuthzAction::Mutate,
            OpKind::Query | OpKind::Subscription | OpKind::Task => AuthzAction::Execute,
        };
        let mut step_eval_ctx = authz_context.clone();
        if surface_action == AuthzAction::Mutate {
            let mut has_deferrable_only = false;
            for tf in &surface.fields {
                let (_, eval) = evaluate_op_or_element_with_delegators(
                    policy,
                    principal,
                    &delegators,
                    AuthzAction::Mutate,
                    &tf.resource,
                    authz_context,
                );
                if eval.decision == DecisionKind::Deny
                    && is_approval_deferrable_forbid(&eval.determining_policies)
                {
                    has_deferrable_only = true;
                }
            }
            if has_deferrable_only {
                step_eval_ctx.approved = true;
                step_eval_ctx.approver_is_different = true;
            }
        }
        for tf in &mut surface.fields {
            let (chosen_kind, _) = evaluate_op_or_element_with_delegators(
                policy,
                principal,
                &delegators,
                surface_action,
                &tf.resource,
                &step_eval_ctx,
            );
            tf.resource.kind = chosen_kind;
        }
        let report = authorize_plan_surface(
            policy,
            principal,
            &delegators,
            &surface,
            &step_eval_ctx,
            QueryDenyPolicy::NullWithError,
            decision_logger,
        );
        let all_included_roots_denied = surface
            .fields
            .iter()
            .zip(surface_fields.iter())
            .any(|(_, meta)| meta.included && meta.segments.len() == 1)
            && surface
                .fields
                .iter()
                .zip(surface_fields.iter())
                .zip(report.field_decisions.iter())
                .filter(|((_, meta), _)| meta.included && meta.segments.len() == 1)
                .all(|((_, _), fd)| {
                    matches!(
                        fd.outcome,
                        FieldDecisionOutcome::NullWithError | FieldDecisionOutcome::FailWhole
                    )
                });
        if !report.allowed_execution || report.document_error.is_some() || all_included_roots_denied
        {
            return Err(forbidden_transport_error());
        }
        if surface_action == AuthzAction::Mutate {
            for (tf, meta) in surface.fields.iter().zip(surface_fields.iter()) {
                if !meta.included || meta.segments.len() <= 1 || tf.nullable {
                    continue;
                }
                let mut exec_res = tf.resource.clone();
                exec_res.side_effect = SideEffectLevel::None;
                let (_, eval) = evaluate_op_or_element_with_delegators(
                    policy,
                    principal,
                    &delegators,
                    AuthzAction::Execute,
                    &exec_res,
                    authz_context,
                );
                if eval.decision == DecisionKind::Deny && !eval.determining_policies.is_empty() {
                    return Err(forbidden_transport_error());
                }
            }
        }
        if let Err(err) = gap_ql::check_dynamic_space_binding_ast(&ast_doc, &bound_set) {
            return Err(PipelineError::GraphqlRequest {
                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                errors: vec![err],
            });
        }
        for bv in &step.bound_vars {
            if !declared_vars.contains(bv.as_str()) {
                return Err(PipelineError::GraphqlRequest {
                    status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                    errors: vec![GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "submitTask step `{}` binding `toVar: \"{bv}\"` is not declared in the step operation (FLOW-003, FLOW-004)",
                            step.step_id,
                        ),
                    )],
                });
            }
        }
        if step.variables_non_object {
            return Err(PipelineError::GraphqlRequest {
                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                errors: vec![GapError::new(
                    ErrorCode::TypeMismatch,
                    format!(
                        "step `{}` `variables` must resolve to a JSON object",
                        step.step_id
                    ),
                )],
            });
        }
        if let Err(v_errs) = gap_ql::validate_executable_step_variables_json(
            valid_schema,
            &step.step_id,
            &validated.document,
            &bound_set,
            &Value::Object(raw_vars),
        ) {
            return Err(PipelineError::GraphqlRequest {
                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                errors: v_errs,
            });
        }
    }
    Ok(())
}

/// Step-0 Cedar authorization precheck for `submitTask` steps (`FLOW-007`, `SEC-021`, `SEC-023`).
///
/// # Errors
///
/// Returns [`GapError`] (`ErrorCode::Forbidden`) if any step violates Step-0 Cedar authorization.
pub fn authorize_submit_task_steps_step_zero(
    snapshot: &Arc<Snapshot>,
    policy: &CompiledPolicySet,
    principal: &Principal,
    request_id: &str,
    authz_context: &AuthzContext,
    persisted_store: &dyn gap_ql::PersistedOperationStore,
    steps: &[gap_exec::tasks::TaskStepSpec],
) -> GapResult<()> {
    let mut parsed_steps = Vec::with_capacity(steps.len());
    for step in steps {
        let bound_vars: BTreeSet<String> = step
            .bindings
            .iter()
            .map(|b| b.to_var.trim_start_matches('$').to_owned())
            .collect();
        let (kind, variables_non_object) = match &step.kind {
            gap_exec::tasks::TaskStepKind::Gapql {
                document,
                variables,
            } => (
                ParsedSubmitStepKind::Gapql {
                    document: document.clone(),
                    variables: variables.as_object().cloned().unwrap_or_default(),
                },
                !variables.is_object() && !variables.is_null(),
            ),
            gap_exec::tasks::TaskStepKind::PersistedOperationId {
                persisted_operation_id,
                variables,
            } => (
                ParsedSubmitStepKind::PersistedOperationId {
                    persisted_id: persisted_operation_id.clone(),
                    variables: variables.as_object().cloned().unwrap_or_default(),
                },
                !variables.is_object() && !variables.is_null(),
            ),
            gap_exec::tasks::TaskStepKind::Operation {
                operation,
                variables,
            } => (
                ParsedSubmitStepKind::Operation {
                    operation: operation.clone(),
                    variables: variables.as_object().cloned().unwrap_or_default(),
                },
                !variables.is_object() && !variables.is_null(),
            ),
            gap_exec::tasks::TaskStepKind::Delegate {
                branch,
                operation,
                message,
                ..
            } => (
                ParsedSubmitStepKind::Delegate {
                    branch: branch.clone(),
                    operation: operation.clone(),
                    message: message.as_object().cloned().unwrap_or_default(),
                },
                false,
            ),
        };
        parsed_steps.push(ParsedSubmitStep {
            step_id: step.id.clone(),
            kind,
            bound_vars,
            variables_non_object,
        });
    }
    authorize_submit_task_parsed_steps(
        snapshot,
        policy,
        principal,
        request_id,
        authz_context,
        persisted_store,
        None,
        &parsed_steps,
    )
    .map_err(|err| match err {
        PipelineError::GraphqlRequest { errors, .. } => errors
            .into_iter()
            .next()
            .unwrap_or_else(|| GapError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE)),
        PipelineError::Transport { error, .. } => error,
    })
}

struct SurfaceBuildCtx<'a> {
    request_id: &'a str,
    principal: &'a Principal,
    snapshot: &'a Snapshot,
}

fn build_touched_surface_for_op(
    req: &AuthzRequest,
    validated: &ValidatedOperation,
    coerced_vars: &Map<String, Value>,
) -> (TouchedPlanSurface, Vec<SurfaceFieldMeta>) {
    let ctx = SurfaceBuildCtx {
        request_id: &req.request_id,
        principal: &req.principal,
        snapshot: req.snapshot.as_ref(),
    };
    build_touched_surface_for_op_ctx(&ctx, validated, coerced_vars)
}

fn build_touched_surface_for_op_ctx(
    req: &SurfaceBuildCtx<'_>,
    validated: &ValidatedOperation,
    coerced_vars: &Map<String, Value>,
) -> (TouchedPlanSurface, Vec<SurfaceFieldMeta>) {
    let mut fields = Vec::new();
    let mut meta = Vec::new();
    let Some(op) = validated.operation() else {
        return (
            TouchedPlanSurface {
                request_id: req.request_id.to_owned(),
                operation_kind: OpKind::Query,
                plan_policy_version: req.snapshot.policy_version,
                fields,
            },
            meta,
        );
    };

    let (root_type_name, op_kind) = match op.operation_type {
        OperationType::Query => (
            req.snapshot
                .schema
                .schema_definition
                .query
                .as_ref()
                .map_or("Query", |n| n.as_str()),
            OpKind::Query,
        ),
        OperationType::Mutation => (
            req.snapshot
                .schema
                .schema_definition
                .mutation
                .as_ref()
                .map_or("Mutation", |n| n.as_str()),
            OpKind::Mutation,
        ),
        OperationType::Subscription => (
            req.snapshot
                .schema
                .schema_definition
                .subscription
                .as_ref()
                .map_or("Subscription", |n| n.as_str()),
            OpKind::Subscription,
        ),
    };

    let empty_remap = BTreeMap::new();
    collect_surface_fields(
        req,
        validated,
        &op.selection_set.selections,
        root_type_name,
        "",
        "",
        &[],
        true,
        None,
        &empty_remap,
        coerced_vars,
        &mut BTreeSet::new(),
        &mut fields,
        &mut meta,
    );

    (
        TouchedPlanSurface {
            request_id: req.request_id.to_owned(),
            operation_kind: op_kind,
            plan_policy_version: req.snapshot.policy_version,
            fields,
        },
        meta,
    )
}

fn resolve_join_target_type<'a>(
    schema: &'a apollo_compiler::Schema,
    edge: &gap_core::joingraph::JoinEdge,
) -> Option<&'a str> {
    let query_root = schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |n| n.as_str());
    let op_name = edge.target_operation.name();
    let fd = lookup_schema_field(schema, query_root, op_name).or_else(|| {
        let prefixed = format!("{}_{op_name}", edge.target_operation.branch().as_str());
        lookup_schema_field(schema, query_root, &prefixed)
    })?;
    Some(fd.ty.inner_named_type().as_str())
}

fn lookup_join_edge_with_remap<'a>(
    joins: &'a gap_core::joingraph::JoinGraph,
    parent_type: &str,
    field_name: &str,
    join_stub_remap: &BTreeMap<String, String>,
) -> Option<&'a gap_core::joingraph::JoinEdge> {
    joins.lookup(parent_type, field_name).or_else(|| {
        join_stub_remap.iter().find_map(|(stub, target)| {
            (target == parent_type)
                .then(|| joins.lookup(stub, field_name))
                .flatten()
        })
    })
}

fn extract_branch_uid_from_interface(
    schema: &apollo_compiler::Schema,
    iface_name: &str,
    field_def: Option<&apollo_compiler::Node<FieldDefinition>>,
) -> Option<BranchUid> {
    if let Some(fd) = field_def
        && let Some(dir) = fd.directives.get("branch")
        && let Some(arg) = dir.specified_argument_by_name("uid")
        && let AstValue::String(raw_uid) = &**arg
        && let Ok(uid) = BranchUid::parse(raw_uid)
    {
        return Some(uid);
    }
    if let Some(ExtendedType::Interface(iface)) = schema.types.get(iface_name)
        && let Some(dir) = iface.directives.get("branch")
        && let Some(arg) = dir.specified_argument_by_name("uid")
        && let AstValue::String(raw_uid) = &**arg
        && let Ok(uid) = BranchUid::parse(raw_uid)
    {
        return Some(uid);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn push_surface_field_entries(
    req: &SurfaceBuildCtx<'_>,
    field: &apollo_compiler::Node<apollo_compiler::executable::Field>,
    parent_type: &str,
    fname: &str,
    response_path: &str,
    schema_path: &str,
    schema_path_prefix: &str,
    segments: &[SurfacePathSegment],
    included: bool,
    active_space: Option<&str>,
    field_def: Option<&apollo_compiler::Node<FieldDefinition>>,
    join_edge: Option<&gap_core::joingraph::JoinEdge>,
    out: &mut Vec<TouchedFieldRef>,
    meta_out: &mut Vec<SurfaceFieldMeta>,
) {
    let nullable = field_def.is_none_or(|fd| !fd.ty.is_non_null());
    let classification = field_def
        .map(field_classification)
        .unwrap_or(FieldClassification::Normal);

    let coord = FieldCoordinate::new(parent_type, fname);
    let owner_uid = req.snapshot.ownership.owner(&coord).or_else(|| {
        extract_branch_uid_from_interface(&req.snapshot.schema, parent_type, field_def)
    });
    let branch_desc = owner_uid.and_then(|uid| req.snapshot.branches.get(&uid));
    let non_join_joined_rhs = owner_uid.is_some() && !schema_path_prefix.is_empty();

    let is_vector_branch = branch_desc.is_some_and(|b| b.endpoint.transport == "vector")
        || fname.ends_with("searchVectors")
        || fname.ends_with("getPoints")
        || fname.ends_with("upsertPoints")
        || fname.ends_with("deletePoints")
        || fname.ends_with("searchByText");

    let mut entries_to_push: Vec<(ResourceAttributes, bool)> = Vec::new();

    if let Some(edge) = join_edge {
        let lhs_bd = branch_desc.or_else(|| req.snapshot.branches.get(&edge.source_branch));
        if let Some(bd) = lhs_bd {
            let op_desc = bd
                .operations
                .iter()
                .find(|o| o.id.name() == fname || o.id.as_str() == fname);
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
                || format!("{}.{fname}", bd.id.as_str()),
                |o| o.id.as_str().to_owned(),
            );
            let mut r = ResourceAttributes::operation(
                op_id,
                req.principal.tenant.clone(),
                bd.id.as_str(),
                bd.trust,
                side_effect,
            );
            r.status = bd.status;
            if let Some(od) = op_desc {
                r.group = od.group.to_string();
            }
            let r_group = r.group.clone();
            entries_to_push.push((r, false));
            if !is_vector_branch
                && parent_type != bd.id.as_str()
                && !matches!(parent_type, "Query" | "Mutation" | "Subscription")
            {
                let mut type_r = ResourceAttributes::operation(
                    format!("{parent_type}.{fname}"),
                    req.principal.tenant.clone(),
                    bd.id.as_str(),
                    bd.trust,
                    side_effect,
                );
                type_r.status = bd.status;
                type_r.group = r_group.clone();
                entries_to_push.push((type_r, false));
            }
            if !is_vector_branch
                && edge.source_type != parent_type
                && edge.source_type != bd.id.as_str()
                && !matches!(
                    edge.source_type.as_str(),
                    "Query" | "Mutation" | "Subscription"
                )
            {
                let mut src_r = ResourceAttributes::operation(
                    format!("{}.{fname}", edge.source_type),
                    req.principal.tenant.clone(),
                    bd.id.as_str(),
                    bd.trust,
                    side_effect,
                );
                src_r.status = bd.status;
                src_r.group = r_group;
                entries_to_push.push((src_r, false));
            }
        } else {
            entries_to_push.push((
                ResourceAttributes::operation(
                    format!("{parent_type}.{fname}"),
                    req.principal.tenant.clone(),
                    parent_type,
                    TrustTier::T1,
                    if parent_type == "Mutation" {
                        SideEffectLevel::Irreversible
                    } else {
                        SideEffectLevel::None
                    },
                ),
                false,
            ));
        }

        let rhs_branch_id = edge.target_operation.branch();
        let rhs_res = if let Some(bd) = req
            .snapshot
            .branches
            .values()
            .find(|bd| bd.id == rhs_branch_id)
        {
            let op_desc = bd.operations.iter().find(|o| {
                o.id == edge.target_operation || o.id.name() == edge.target_operation.name()
            });
            let side_effect = op_desc.map_or(SideEffectLevel::None, |o| o.side_effect.level);
            let mut r = ResourceAttributes::operation(
                edge.target_operation.as_str().to_owned(),
                req.principal.tenant.clone(),
                bd.id.as_str(),
                bd.trust,
                side_effect,
            );
            r.status = bd.status;
            if let Some(od) = op_desc {
                r.group = od.group.to_string();
            }
            r
        } else {
            let mut r = ResourceAttributes::operation(
                edge.target_operation.as_str().to_owned(),
                req.principal.tenant.clone(),
                rhs_branch_id.as_str(),
                TrustTier::T2,
                SideEffectLevel::None,
            );
            r.status = BranchStatus::Quarantined;
            r
        };
        entries_to_push.push((rhs_res, true));
    } else if let Some(bd) = branch_desc {
        let op_desc = bd
            .operations
            .iter()
            .find(|o| o.id.name() == fname || o.id.as_str() == fname);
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
            || format!("{}.{fname}", bd.id.as_str()),
            |o| o.id.as_str().to_owned(),
        );
        let mut r = ResourceAttributes::operation(
            op_id,
            req.principal.tenant.clone(),
            bd.id.as_str(),
            bd.trust,
            side_effect,
        );
        r.status = bd.status;
        if let Some(od) = op_desc {
            r.group = od.group.to_string();
        }
        let r_group = r.group.clone();
        entries_to_push.push((r, non_join_joined_rhs));
        if !is_vector_branch
            && parent_type != bd.id.as_str()
            && !matches!(parent_type, "Query" | "Mutation" | "Subscription")
        {
            let mut type_r = ResourceAttributes::operation(
                format!("{parent_type}.{fname}"),
                req.principal.tenant.clone(),
                bd.id.as_str(),
                bd.trust,
                side_effect,
            );
            type_r.status = bd.status;
            type_r.group = r_group;
            entries_to_push.push((type_r, non_join_joined_rhs));
        }
    } else {
        entries_to_push.push((
            ResourceAttributes::operation(
                format!("{parent_type}.{fname}"),
                req.principal.tenant.clone(),
                parent_type,
                TrustTier::T1,
                if parent_type == "Mutation" {
                    SideEffectLevel::Irreversible
                } else {
                    SideEffectLevel::None
                },
            ),
            non_join_joined_rhs,
        ));
    }

    let apply_cls = |res: &mut ResourceAttributes| {
        if classification == FieldClassification::Pii {
            res.classification = "pii".to_owned();
        } else if classification == FieldClassification::Confidential {
            res.classification = "confidential".to_owned();
        }
    };

    for (mut res, entry_joined_rhs) in entries_to_push {
        apply_cls(&mut res);
        if is_vector_branch && let Some(space_name) = active_space {
            let mut space_res = ResourceAttributes::embedding_space(
                space_name,
                req.principal.tenant.clone(),
                res.branch.clone(),
                res.trust,
                res.side_effect,
            );
            space_res.status = res.status;
            space_res.group = res.group.clone();
            space_res.classification = res.classification.clone();
            out.push(TouchedFieldRef {
                path: response_path.to_owned(),
                type_name: parent_type.to_owned(),
                field_name: fname.to_owned(),
                nullable,
                joined_rhs: entry_joined_rhs,
                classification,
                resource: space_res,
            });
            meta_out.push(SurfaceFieldMeta {
                response_path: response_path.to_owned(),
                schema_path: schema_path.to_owned(),
                segments: segments.to_vec(),
                type_name: parent_type.to_owned(),
                field_name: fname.to_owned(),
                included,
            });
        }
        out.push(TouchedFieldRef {
            path: response_path.to_owned(),
            type_name: parent_type.to_owned(),
            field_name: fname.to_owned(),
            nullable,
            joined_rhs: entry_joined_rhs,
            classification,
            resource: res,
        });
        meta_out.push(SurfaceFieldMeta {
            response_path: response_path.to_owned(),
            schema_path: schema_path.to_owned(),
            segments: segments.to_vec(),
            type_name: parent_type.to_owned(),
            field_name: fname.to_owned(),
            included,
        });
    }
    let _ = field;
}

#[allow(clippy::too_many_arguments)]
fn collect_surface_fields(
    req: &SurfaceBuildCtx<'_>,
    validated: &ValidatedOperation,
    selections: &[Selection],
    parent_type: &str,
    response_path_prefix: &str,
    schema_path_prefix: &str,
    segments_prefix: &[SurfacePathSegment],
    parent_included: bool,
    inherited_space: Option<&str>,
    join_stub_remap: &BTreeMap<String, String>,
    coerced_vars: &Map<String, Value>,
    visited_frags: &mut BTreeSet<String>,
    out: &mut Vec<TouchedFieldRef>,
    meta_out: &mut Vec<SurfaceFieldMeta>,
) {
    if !parent_included {
        return;
    }
    for sel in selections {
        match sel {
            Selection::InlineFragment(inline) => {
                let raw_next_ty = inline
                    .type_condition
                    .as_ref()
                    .map_or(parent_type, |tc| tc.as_str());
                let next_ty = join_stub_remap
                    .get(raw_next_ty)
                    .map_or(raw_next_ty, String::as_str);
                let next_included = parent_included
                    && selection_directives_included(&inline.directives, coerced_vars);
                if !next_included {
                    continue;
                }
                collect_surface_fields(
                    req,
                    validated,
                    &inline.selection_set.selections,
                    next_ty,
                    response_path_prefix,
                    schema_path_prefix,
                    segments_prefix,
                    next_included,
                    inherited_space,
                    join_stub_remap,
                    coerced_vars,
                    visited_frags,
                    out,
                    meta_out,
                );
            }
            Selection::FragmentSpread(spread) => {
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name) {
                        let raw_next_ty = frag.type_condition().as_str();
                        let next_ty = join_stub_remap
                            .get(raw_next_ty)
                            .map_or(raw_next_ty, String::as_str);
                        let next_included = parent_included
                            && selection_directives_included(&spread.directives, coerced_vars)
                            && selection_directives_included(&frag.directives, coerced_vars);
                        if next_included {
                            collect_surface_fields(
                                req,
                                validated,
                                &frag.selection_set.selections,
                                next_ty,
                                response_path_prefix,
                                schema_path_prefix,
                                segments_prefix,
                                next_included,
                                inherited_space,
                                join_stub_remap,
                                coerced_vars,
                                visited_frags,
                                out,
                                meta_out,
                            );
                        }
                    }
                    visited_frags.remove(name);
                }
            }
            Selection::Field(field) => {
                let fname = field.name.as_str();
                if fname.starts_with("__") {
                    continue;
                }
                let included = parent_included
                    && selection_directives_included(&field.directives, coerced_vars);
                if !included {
                    continue;
                }
                let response_key = field.alias.as_deref().unwrap_or(fname);
                let response_path = if response_path_prefix.is_empty() {
                    response_key.to_owned()
                } else {
                    format!("{response_path_prefix}.{response_key}")
                };
                let schema_path = if schema_path_prefix.is_empty() {
                    fname.to_owned()
                } else {
                    format!("{schema_path_prefix}.{fname}")
                };
                let mut next_segments = segments_prefix.to_vec();
                next_segments.push(SurfacePathSegment {
                    response_key: response_key.to_owned(),
                    parent_type: parent_type.to_owned(),
                });

                let field_def = lookup_schema_field(&req.snapshot.schema, parent_type, fname);
                let join_edge = lookup_join_edge_with_remap(
                    &req.snapshot.joins,
                    parent_type,
                    fname,
                    join_stub_remap,
                );
                let extracted_space = extract_vector_space_from_field(field, coerced_vars);
                let active_space = extracted_space.as_deref().or(inherited_space);

                push_surface_field_entries(
                    req,
                    field,
                    parent_type,
                    fname,
                    &response_path,
                    &schema_path,
                    schema_path_prefix,
                    &next_segments,
                    included,
                    active_space,
                    field_def,
                    join_edge,
                    out,
                    meta_out,
                );

                // `SEC-021`/`SEC-023`/`RUN-061`: When selecting fields directly on an `Interface`,
                // evaluate `@pii` and Cedar `Execute` policies on every concrete implementing
                // `Object` type so runtime `__typename` matching (or omitted-`__typename` fail-closed)
                // enforces implementor-specific policies.
                let mut impl_objects: Vec<(&str, &apollo_compiler::Node<FieldDefinition>)> =
                    Vec::new();
                if matches!(
                    req.snapshot.schema.types.get(parent_type),
                    Some(ExtendedType::Interface(_))
                ) {
                    for ext in req.snapshot.schema.types.values() {
                        if let ExtendedType::Object(obj) = ext
                            && schema_type_matches(
                                &req.snapshot.schema,
                                parent_type,
                                obj.name.as_str(),
                            )
                            && let Some(impl_fd) = obj.fields.get(fname)
                        {
                            impl_objects.push((obj.name.as_str(), &impl_fd.node));
                        }
                    }
                    impl_objects.sort_by_key(|(name, _)| *name);
                    for &(impl_ty, impl_fd) in &impl_objects {
                        let mut impl_segments = segments_prefix.to_vec();
                        impl_segments.push(SurfacePathSegment {
                            response_key: response_key.to_owned(),
                            parent_type: impl_ty.to_owned(),
                        });
                        let impl_join_edge = lookup_join_edge_with_remap(
                            &req.snapshot.joins,
                            impl_ty,
                            fname,
                            join_stub_remap,
                        );
                        push_surface_field_entries(
                            req,
                            field,
                            impl_ty,
                            fname,
                            &response_path,
                            &schema_path,
                            schema_path_prefix,
                            &impl_segments,
                            included,
                            active_space,
                            Some(impl_fd),
                            impl_join_edge,
                            out,
                            meta_out,
                        );
                    }
                }

                if !field.selection_set.selections.is_empty()
                    && let Some(fd) = field_def
                {
                    let stub_type = fd.ty.inner_named_type().as_str();
                    let rhs_target = join_edge
                        .and_then(|edge| resolve_join_target_type(&req.snapshot.schema, edge));
                    let child_type = rhs_target.unwrap_or(stub_type);
                    let mut next_remap = join_stub_remap.clone();
                    if let Some(target) = rhs_target
                        && target != stub_type
                    {
                        next_remap.insert(stub_type.to_owned(), target.to_owned());
                    }
                    collect_surface_fields(
                        req,
                        validated,
                        &field.selection_set.selections,
                        child_type,
                        &response_path,
                        &schema_path,
                        &next_segments,
                        included,
                        active_space,
                        &next_remap,
                        coerced_vars,
                        visited_frags,
                        out,
                        meta_out,
                    );
                    for &(impl_ty, impl_fd) in &impl_objects {
                        let impl_stub = impl_fd.ty.inner_named_type().as_str();
                        let impl_join_edge = lookup_join_edge_with_remap(
                            &req.snapshot.joins,
                            impl_ty,
                            fname,
                            join_stub_remap,
                        );
                        let impl_rhs_target = impl_join_edge
                            .and_then(|edge| resolve_join_target_type(&req.snapshot.schema, edge));
                        let impl_child = impl_rhs_target.unwrap_or(impl_stub);
                        if impl_child != child_type {
                            let mut impl_segments = segments_prefix.to_vec();
                            impl_segments.push(SurfacePathSegment {
                                response_key: response_key.to_owned(),
                                parent_type: impl_ty.to_owned(),
                            });
                            let mut impl_remap = join_stub_remap.clone();
                            if let Some(target) = impl_rhs_target
                                && target != impl_stub
                            {
                                impl_remap.insert(impl_stub.to_owned(), target.to_owned());
                            }
                            collect_surface_fields(
                                req,
                                validated,
                                &field.selection_set.selections,
                                impl_child,
                                &response_path,
                                &schema_path,
                                &impl_segments,
                                included,
                                active_space,
                                &impl_remap,
                                coerced_vars,
                                visited_frags,
                                out,
                                meta_out,
                            );
                        }
                    }
                }
            }
        }
    }
}

fn lookup_schema_field<'a>(
    schema: &'a apollo_compiler::Schema,
    type_name: &str,
    field_name: &str,
) -> Option<&'a apollo_compiler::Node<FieldDefinition>> {
    match schema.types.get(type_name)? {
        ExtendedType::Object(obj) => obj.fields.get(field_name).map(|v| &**v),
        ExtendedType::Interface(iface) => iface.fields.get(field_name).map(|v| &**v),
        _ => None,
    }
}

fn field_classification(fd: &apollo_compiler::Node<FieldDefinition>) -> FieldClassification {
    let has_pii = fd.directives.iter().any(|d| d.name.as_str() == "pii");
    if has_pii {
        return FieldClassification::Pii;
    }
    let has_auth = fd.directives.iter().any(|d| d.name.as_str() == "auth");
    if has_auth {
        return FieldClassification::Confidential;
    }
    FieldClassification::Normal
}

fn directives_classification_str<'a>(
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
                    if ActionRiskContribution::is_sensitive_classification(&lower) {
                        mapped = lower;
                        break;
                    }
                    if lower.contains("pii") {
                        mapped = "pii".to_owned();
                        break;
                    }
                    if lower.contains("confidential")
                        || lower.contains("restricted")
                        || lower.contains("secret")
                    {
                        mapped = "confidential".to_owned();
                        break;
                    }
                }
            }
            best = Some(mapped);
        }
    }
    best.unwrap_or_else(|| "normal".to_owned())
}

fn field_and_return_type_classification_str(
    schema: &apollo_compiler::Schema,
    fd: &FieldDefinition,
) -> String {
    let field_class = directives_classification_str(fd.directives.iter().map(|d| &**d));
    if field_class != "normal" {
        return field_class;
    }
    let ret_ty = fd.ty.inner_named_type().as_str();
    match schema.types.get(ret_ty) {
        Some(ExtendedType::Object(obj)) => {
            directives_classification_str(obj.directives.iter().map(|d| &*d.node))
        }
        Some(ExtendedType::Interface(iface)) => {
            directives_classification_str(iface.directives.iter().map(|d| &*d.node))
        }
        Some(ExtendedType::Union(u)) => {
            directives_classification_str(u.directives.iter().map(|d| &*d.node))
        }
        _ => "normal".to_owned(),
    }
}

fn lookup_branch_op_field<'a>(
    snapshot: &'a Snapshot,
    bd: &BranchDescriptor,
    od: &OperationDescriptor,
) -> Option<&'a FieldDefinition> {
    let root_ty = match od.kind {
        OpKind::Query => snapshot
            .schema
            .schema_definition
            .query
            .as_ref()
            .map_or("Query", |n| n.as_str()),
        OpKind::Mutation => snapshot
            .schema
            .schema_definition
            .mutation
            .as_ref()
            .map_or("Mutation", |n| n.as_str()),
        OpKind::Subscription => snapshot
            .schema
            .schema_definition
            .subscription
            .as_ref()
            .map_or("Subscription", |n| n.as_str()),
        OpKind::Task => return None,
    };
    let obj = snapshot.schema.get_object(root_ty)?;
    let underscored = format!("{}_{}", bd.id.as_str(), od.id.name());
    if let Some(fd) = obj.fields.get(underscored.as_str())
        && snapshot
            .ownership
            .owner(&FieldCoordinate::new(root_ty, underscored.as_str()))
            .is_none_or(|uid| uid == bd.uid)
    {
        return Some(fd);
    }
    if let Some(fd) = obj.fields.get(od.id.name())
        && snapshot
            .ownership
            .owner(&FieldCoordinate::new(root_ty, od.id.name()))
            .is_none_or(|uid| uid == bd.uid)
    {
        return Some(fd);
    }
    None
}

fn ast_value_to_json(val: &AstValue, vars: &Map<String, Value>) -> Option<Value> {
    match val {
        AstValue::Null => Some(Value::Null),
        AstValue::Boolean(b) => Some(Value::Bool(*b)),
        AstValue::Int(i) => i.as_str().parse::<i64>().ok().map(Value::from),
        AstValue::Float(f) => f
            .try_to_f64()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number),
        AstValue::String(s) => Some(Value::String(s.to_string())),
        AstValue::Enum(e) => Some(Value::String(e.as_str().to_owned())),
        AstValue::Variable(v) => vars.get(v.as_str()).cloned(),
        AstValue::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(ast_value_to_json(item, vars)?);
            }
            Some(Value::Array(out))
        }
        AstValue::Object(entries) => {
            let mut map = Map::new();
            for (k, v) in entries {
                if let Some(jv) = ast_value_to_json(v, vars) {
                    map.insert(k.as_str().to_owned(), jv);
                }
            }
            Some(Value::Object(map))
        }
    }
}

fn extract_vector_space_from_field(
    field: &apollo_compiler::Node<apollo_compiler::executable::Field>,
    vars: &Map<String, Value>,
) -> Option<String> {
    for arg in &field.arguments {
        let name = arg.name.as_str();
        if name == "space"
            && let Some(Value::String(s)) = ast_value_to_json(&arg.value, vars)
        {
            return Some(s);
        }
        if name == "input"
            && let Some(Value::Object(obj)) = ast_value_to_json(&arg.value, vars)
            && let Some(Value::String(s)) = obj.get("space")
        {
            return Some(s.clone());
        }
    }
    None
}

/// Converts a `serde::Serialize` coerced variables map into a `serde_json::Map`.
pub fn coerced_vars_map<T: serde::Serialize + ?Sized>(coerced: &T) -> Map<String, Value> {
    match serde_json::to_value(coerced) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

/// Evaluates GraphQL `@skip(if: Boolean!)` and `@include(if: Boolean!)` directives against
/// coerced request variables (`GQL-002`).
pub fn eval_ast_directives_included(
    directives: &apollo_compiler::executable::DirectiveList,
    vars: &Map<String, Value>,
) -> GapResult<bool> {
    let mut included = true;
    for dir in directives {
        let name = dir.name.as_str();
        if !matches!(name, "skip" | "include") {
            continue;
        }
        let cond = dir
            .arguments
            .iter()
            .find(|a| a.name.as_str() == "if")
            .and_then(|a| ast_value_to_json(&a.value, vars))
            .and_then(|v| v.as_bool())
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("directive `@{name}` argument `if` must be non-null Boolean"),
                )
            })?;
        match name {
            "skip" if cond => included = false,
            "include" if !cond => included = false,
            _ => {}
        }
    }
    Ok(included)
}

/// Merged active GraphQL field selection after evaluating `@skip`/`@include` directives and
/// expanding inline/named fragments (`GQL-002`).
#[derive(Debug, Clone)]
pub struct CollectedGraphqlField<'a> {
    /// Schema field name.
    pub name: String,
    /// Response JSON key (`alias` if present, otherwise `name`).
    pub response_key: String,
    /// First matching AST field node (carries canonical arguments).
    pub field: &'a apollo_compiler::Node<apollo_compiler::executable::Field>,
    /// Merged child selections across repeated fields and fragments with the same `response_key`.
    pub child_selections: Vec<&'a Selection>,
}

fn collect_active_graphql_fields_rec<'a>(
    schema: &apollo_compiler::Schema,
    doc: &'a apollo_compiler::executable::ExecutableDocument,
    parent_type: &str,
    selections: &[&'a Selection],
    vars: &Map<String, Value>,
    visited_frags: &mut BTreeSet<String>,
    out: &mut Vec<CollectedGraphqlField<'a>>,
) -> GapResult<()> {
    for &sel in selections {
        match sel {
            Selection::Field(f) => {
                if !eval_ast_directives_included(&f.directives, vars)? {
                    continue;
                }
                let name = f.name.as_str().to_owned();
                let response_key = f
                    .alias
                    .as_ref()
                    .map_or_else(|| name.clone(), |a| a.as_str().to_owned());
                if let Some(existing) = out
                    .iter_mut()
                    .find(|item| item.response_key == response_key && item.name == name)
                {
                    existing
                        .child_selections
                        .extend(f.selection_set.selections.iter());
                } else {
                    out.push(CollectedGraphqlField {
                        name,
                        response_key,
                        field: f,
                        child_selections: f.selection_set.selections.iter().collect(),
                    });
                }
            }
            Selection::InlineFragment(inline) => {
                if !eval_ast_directives_included(&inline.directives, vars)? {
                    continue;
                }
                if let Some(ref tc) = inline.type_condition {
                    let tc_str = tc.as_str();
                    if !schema_type_matches(schema, tc_str, parent_type)
                        && !schema_type_matches(schema, parent_type, tc_str)
                    {
                        continue;
                    }
                }
                let refs: Vec<&'a Selection> = inline.selection_set.selections.iter().collect();
                collect_active_graphql_fields_rec(
                    schema,
                    doc,
                    parent_type,
                    &refs,
                    vars,
                    visited_frags,
                    out,
                )?;
            }
            Selection::FragmentSpread(spread) => {
                if !eval_ast_directives_included(&spread.directives, vars)? {
                    continue;
                }
                let fname = spread.fragment_name.as_str();
                if visited_frags.insert(fname.to_owned()) {
                    if let Some(frag) = doc.fragments.get(&spread.fragment_name)
                        && eval_ast_directives_included(&frag.directives, vars)?
                    {
                        let tc_str = frag.type_condition().as_str();
                        if schema_type_matches(schema, tc_str, parent_type)
                            || schema_type_matches(schema, parent_type, tc_str)
                        {
                            let refs: Vec<&'a Selection> =
                                frag.selection_set.selections.iter().collect();
                            collect_active_graphql_fields_rec(
                                schema,
                                doc,
                                parent_type,
                                &refs,
                                vars,
                                visited_frags,
                                out,
                            )?;
                        }
                    }
                    visited_frags.remove(fname);
                }
            }
        }
    }
    Ok(())
}

/// Collects active merged fields for `parent_type` from `selections`, honoring `@skip`/`@include`
/// directives, type conditions, inline fragments, and named fragment spreads (`GQL-002`).
pub fn collect_active_graphql_fields<'a>(
    schema: &apollo_compiler::Schema,
    doc: &'a apollo_compiler::executable::ExecutableDocument,
    parent_type: &str,
    selections: &[&'a Selection],
    vars: &Map<String, Value>,
) -> GapResult<Vec<CollectedGraphqlField<'a>>> {
    let mut out = Vec::new();
    let mut visited = BTreeSet::new();
    collect_active_graphql_fields_rec(
        schema,
        doc,
        parent_type,
        selections,
        vars,
        &mut visited,
        &mut out,
    )?;
    Ok(out)
}

/// Projects a JSON value according to a GraphQL selection set, applying field filtering, aliases,
/// fragments, `__typename`, and nested `@skip`/`@include` directives (`GQL-002`, `FLOW-001`).
pub fn project_graphql_json_value(
    schema: &apollo_compiler::Schema,
    doc: &apollo_compiler::executable::ExecutableDocument,
    type_name: &str,
    selections: &[&Selection],
    val: &Value,
    vars: &Map<String, Value>,
) -> GapResult<Value> {
    if selections.is_empty() {
        return Ok(val.clone());
    }
    match val {
        Value::Null => Ok(Value::Null),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(project_graphql_json_value(
                    schema, doc, type_name, selections, item, vars,
                )?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let effective_type = match map.get("__typename").and_then(Value::as_str) {
                Some(rt)
                    if matches!(schema.types.get(rt), Some(ExtendedType::Object(_)))
                        && schema_type_matches(schema, type_name, rt) =>
                {
                    rt
                }
                _ => type_name,
            };
            let fields =
                collect_active_graphql_fields(schema, doc, effective_type, selections, vars)?;
            let mut out = Map::with_capacity(fields.len());
            for field in fields {
                if field.name == "__typename" {
                    out.insert(field.response_key, Value::String(effective_type.to_owned()));
                    continue;
                }
                let raw_child = map.get(&field.name);
                if field.child_selections.is_empty() {
                    out.insert(
                        field.response_key,
                        raw_child.cloned().unwrap_or(Value::Null),
                    );
                } else if let Some(child_val) = raw_child.filter(|v| !v.is_null()) {
                    let child_ty = lookup_schema_field(schema, effective_type, &field.name)
                        .map_or(effective_type, |fd| fd.ty.inner_named_type().as_str());
                    let projected = project_graphql_json_value(
                        schema,
                        doc,
                        child_ty,
                        &field.child_selections,
                        child_val,
                        vars,
                    )?;
                    out.insert(field.response_key, projected);
                } else {
                    out.insert(field.response_key, Value::Null);
                }
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

/// Looks up the inner named return type of `parent_type.field_name` in `schema`.
#[must_use]
pub fn schema_field_inner_type<'a>(
    schema: &'a apollo_compiler::Schema,
    parent_type: &str,
    field_name: &str,
) -> Option<&'a str> {
    lookup_schema_field(schema, parent_type, field_name).map(|fd| fd.ty.inner_named_type().as_str())
}

/// Converts `serde_json::Value` to `gap_sec::authn::json::JsonValue` with depth guard (`REC-003`).
pub fn serde_to_gap_json(value: &Value, depth: usize) -> Result<JsonValue, GapError> {
    if depth > 64 {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "JSON depth exceeded 64 during receipt canonicalization",
        ));
    }
    match value {
        Value::Null => Ok(JsonValue::Null),
        Value::Bool(b) => Ok(JsonValue::Bool(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(JsonValue::Int(i))
            } else if let Some(u) = n.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    Ok(JsonValue::Int(i))
                } else if u <= (1_u64 << 53) {
                    Ok(JsonValue::Float(u as f64))
                } else {
                    Ok(JsonValue::String(u.to_string()))
                }
            } else if let Some(f) = n.as_f64() {
                Ok(JsonValue::Float(f))
            } else {
                Err(GapError::new(
                    ErrorCode::ValidationError,
                    "invalid JSON number in receipt canonicalization",
                ))
            }
        }
        Value::String(s) => Ok(JsonValue::String(s.clone())),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(serde_to_gap_json(item, depth + 1)?);
            }
            Ok(JsonValue::Array(out))
        }
        Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), serde_to_gap_json(v, depth + 1)?);
            }
            Ok(JsonValue::Object(out))
        }
    }
}

fn map_actor_kind(kind: PrincipalKind) -> ActorPrincipalKind {
    match kind {
        PrincipalKind::Human => ActorPrincipalKind::Human,
        PrincipalKind::Agent => ActorPrincipalKind::Agent,
        PrincipalKind::Service => ActorPrincipalKind::Service,
    }
}

fn build_pseudonymous_actor_chain(principal: &Principal, tenant_salt: &[u8; 32]) -> Vec<String> {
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

fn is_plan_target_denied(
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

fn collect_executed_branches_rec(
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

fn base_lhs_response_key(node: &PlanNode) -> Option<&str> {
    match node {
        PlanNode::Fetch(f) => Some(f.response_key.as_str()),
        PlanNode::Join(j) => base_lhs_response_key(&j.lhs),
        _ => None,
    }
}

fn insert_branch_binding(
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

fn selection_directives_match(
    a: &[gap_plan::ir::SelectionDirective],
    b: &[gap_plan::ir::SelectionDirective],
) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(x, y)| {
            x.name == y.name
                && serde_json::to_value(&x.if_arg).ok() == serde_json::to_value(&y.if_arg).ok()
        })
}

fn merge_selection_fields(dst: &mut Vec<SelectionField>, incoming: Vec<SelectionField>) {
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

fn fold_fetch_joins_for_type(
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

fn fold_nested_rhs_joins(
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

fn fold_fetch_joins(lhs_fetch: gap_plan::ir::Fetch, snapshot: &Snapshot) -> GapResult<PlanNode> {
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

fn plan_node_contains_join(node: &PlanNode) -> bool {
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

fn collect_denied_root_keys(outcome: &AuthzOutcome) -> BTreeSet<String> {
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

fn prune_denied_plan_node(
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

fn execute_plan_node_with_branches<'a>(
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
struct TransportPiiRedactor {
    inner: Arc<dyn ResponseRedactor>,
    has_pii_scope: bool,
    protected_fields: BTreeSet<String>,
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
        if !self.has_pii_scope
            && !self.protected_fields.contains(field_name)
            && schema_type_field_is_pii(&snapshot.schema, parent_type, field_name)
        {
            return Some(Value::String("***".to_owned()));
        }
        Some(val)
    }
}

fn principal_has_pii_read(principal: &Principal) -> bool {
    let delegators = delegation_principals(principal);
    principal.scopes.contains("pii:read")
        && delegators.iter().all(|d| d.scopes.contains("pii:read"))
        && (principal.delegation.is_empty() || !delegators.is_empty())
}

fn collect_all_join_source_keys_in_plan(node: &PlanNode, out: &mut BTreeSet<String>) {
    match node {
        PlanNode::Join(j) => {
            for kp in &j.keys {
                out.insert(kp.from.clone());
            }
            collect_all_join_source_keys_in_plan(&j.lhs, out);
            collect_all_join_source_keys_in_plan(&j.rhs, out);
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            for child in nodes {
                collect_all_join_source_keys_in_plan(child, out);
            }
        }
        PlanNode::Flatten { child, .. } => collect_all_join_source_keys_in_plan(child, out),
        PlanNode::Gate(g) => collect_all_join_source_keys_in_plan(&g.child, out),
        PlanNode::DataflowBind(b) => collect_all_join_source_keys_in_plan(&b.child, out),
        PlanNode::BatchBind(b) => collect_all_join_source_keys_in_plan(&b.child, out),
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
    collect_all_join_source_keys_in_plan(&req.cached_plan.plan.root, &mut protected_fields);
    Arc::new(TransportPiiRedactor {
        inner: Arc::clone(&state.redactor),
        has_pii_scope: principal_has_pii_read(&req.principal),
        protected_fields,
    })
}

struct RegistryForeachFetcher {
    registry: Arc<ConnectorRegistry>,
    snapshot: Arc<Snapshot>,
    branch_uid: BranchUid,
    branch_id: String,
    operation: String,
    fallback_rhs_type: Option<String>,
    lhs_is_json: bool,
    response_key: String,
    keys: Vec<JoinKeyPair>,
    selection: Vec<SelectionField>,
    variables: Map<String, Value>,
    deadline: Instant,
    cancel: CancellationToken,
    request_receipt: bool,
    budget: Arc<ResponseSizeBudget>,
    cardinality: JoinCardinality,
    rhs_elem_non_null: bool,
    redactor: Arc<dyn ResponseRedactor>,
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
                    tenant_id: self.snapshot.tenant_id.as_str().to_owned(),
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
                tenant_id: self.snapshot.tenant_id.as_str().to_owned(),
                traceparent: String::new(),
                metadata,
            };

            let stream = self
                .registry
                .open_query(&self.branch_uid, query_req, scope)
                .await
                .map_err(|e| match e {
                    BranchQueryError::Connector(info) => map_ngc_error(&info, None, &[]),
                    BranchQueryError::Registry(ge) => ge.into(),
                })?;

            let sensitive_secrets: Vec<&str> = self
                .registry
                .get(&self.branch_uid)
                .map_or_else(Vec::new, |b| b.sensitive_values());
            let collected = ForeachCollector::new(keys.len())
                .collect_stream(stream)
                .await
                .map_err(|info| GapError::from(map_ngc_error(&info, None, &sensitive_secrets)))?;

            if collected.is_truncated() {
                if !collected.saw_complete
                    && collected.slots.iter().all(Result::is_err)
                    && let Some(Err(first_err)) = collected.slots.first()
                {
                    return Err(map_ngc_error(first_err, None, &sensitive_secrets).into());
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
                    GapError::from(map_ngc_error(&info, None, &sensitive_secrets))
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

fn to_proto_selection(fields: &[SelectionField]) -> Vec<gap_proto::ngc::v1::SelectionField> {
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

fn collect_join_source_keys(node: &JoinNode, out: &mut BTreeSet<String>) {
    for kp in &node.keys {
        out.insert(kp.from.clone());
    }
    if let PlanNode::Join(ref inner) = node.lhs {
        collect_join_source_keys(inner, out);
    }
}

fn collect_unaliased_selected_names_rec(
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

fn find_path_selection_unaliased_fields_rec(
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

fn collect_user_unaliased_fields_at_path(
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

fn strip_unselected_join_keys(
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

fn base_rhs_fetch(node: &PlanNode) -> Option<&gap_plan::ir::Fetch> {
    match node {
        PlanNode::Fetch(f) => Some(f),
        PlanNode::Join(j) => base_rhs_fetch(&j.lhs),
        _ => None,
    }
}

fn base_lhs_operation(node: &PlanNode) -> Option<&str> {
    match node {
        PlanNode::Fetch(f) => Some(f.operation.as_str()),
        PlanNode::Join(j) => base_lhs_operation(&j.lhs),
        _ => None,
    }
}

fn collect_nested_rhs_join_keys(node: &PlanNode) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let PlanNode::Join(j) = node {
        collect_join_source_keys(j, &mut out);
    }
    out
}

type JoinRowsFuture<'a> = Pin<
    Box<
        dyn std::future::Future<Output = (Vec<Value>, Vec<GraphqlError>, Vec<ReceiptBranchBinding>)>
            + Send
            + 'a,
    >,
>;

fn is_join_field_denied_for_row(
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

fn execute_join_edge_on_rows<'a>(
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
            protected_fields: collect_nested_rhs_join_keys(&join_node.rhs),
        });
        let fetcher = RegistryForeachFetcher {
            registry: Arc::clone(&state.registry),
            snapshot: Arc::clone(&req.snapshot),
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
                        for obj in &mut enriched_objs {
                            strip_unselected_join_keys(obj, &rhs_join_keys, &rhs_keep_keys);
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

fn execute_nested_rhs_join_chain<'a>(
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

async fn execute_join_root_inner(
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

struct RegistryMutationTarget {
    registry: Arc<ConnectorRegistry>,
    branch_uid: BranchUid,
    invoked: Arc<AtomicBool>,
}

impl MutationTarget for RegistryMutationTarget {
    fn mutate(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> Pin<Box<dyn std::future::Future<Output = NgcResult<MutateResponse>> + Send + '_>> {
        self.invoked.store(true, Ordering::Release);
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

/// Runtime execution attribution captured from `TransportExecService` for step-level provenance
/// and VC receipt construction (`REC-003`, `REC-009`, `SEC-021`, `SEC-023`).
#[derive(Debug, Clone, Default)]
pub struct RuntimeExecAttribution {
    /// Actually executed branch/operation bindings.
    pub branches: Vec<ReceiptBranchBinding>,
    /// Runtime taint summary reflecting actual execution and Cedar denials.
    pub taint: TaintSummary,
    /// Whether at least one mutation operation actually executed/applied.
    pub has_mutation_op: bool,
}

/// Executes direct GraphQL mutations (`mutation { createTicket(...) }`, `upsertPoints(...)`, etc.)
/// through [`MutationPipeline`].
pub async fn execute_direct_mutation(state: &AppState, req: &ExecStageRequest) -> ExecResponse {
    execute_direct_mutation_with_attribution(state, req).await.0
}

/// Executes direct GraphQL mutations and returns runtime attribution for task-step tracking.
pub(crate) async fn execute_direct_mutation_with_attribution(
    state: &AppState,
    req: &ExecStageRequest,
) -> (ExecResponse, RuntimeExecAttribution) {
    execute_direct_mutation_with_root_merge(state, req, |_| {}).await
}

/// Executes direct GraphQL mutations, applies `merge_root` to the assembled response (e.g.
/// merging active `gap { __typename }` or root `__typename` selections in `MixedBuiltin` mode),
/// and signs any `ExecutionReceipt` VC over the final merged `data` (`REC-003`).
pub(crate) async fn execute_direct_mutation_with_root_merge<F>(
    state: &AppState,
    req: &ExecStageRequest,
    merge_root: F,
) -> (ExecResponse, RuntimeExecAttribution)
where
    F: FnOnce(&mut ExecResponse),
{
    let generation = req.snapshot.generation;
    let planned_cost = req.cached_plan.request_cost.planned_cost;

    let Some(ref deps) = state.pipeline_deps else {
        return (
            ExecResponse {
                data: None,
                errors: vec![GraphqlError::new(
                    ErrorCode::UnsupportedFeature,
                    "mutation pipeline dependencies are not configured",
                )],
                extensions: GapExtensions {
                    generation,
                    cost: CostSummary {
                        planned: planned_cost,
                        actual: 0,
                    },
                    partial: false,
                    receipt: None,
                    provenance: Vec::new(),
                },
            },
            RuntimeExecAttribution::default(),
        );
    };

    let Some(ref audit) = deps.audit else {
        return (
            ExecResponse {
                data: None,
                errors: vec![GraphqlError::new(
                    ErrorCode::Internal,
                    "audit log is not configured for mutations",
                )],
                extensions: GapExtensions {
                    generation,
                    cost: CostSummary {
                        planned: planned_cost,
                        actual: 0,
                    },
                    partial: false,
                    receipt: None,
                    provenance: Vec::new(),
                },
            },
            RuntimeExecAttribution::default(),
        );
    };

    let Some(ref idempotency) = deps.idempotency else {
        return (
            ExecResponse {
                data: None,
                errors: vec![GraphqlError::new(
                    ErrorCode::Internal,
                    "idempotency store is not configured for mutations",
                )],
                extensions: GapExtensions {
                    generation,
                    cost: CostSummary {
                        planned: planned_cost,
                        actual: 0,
                    },
                    partial: false,
                    receipt: None,
                    provenance: Vec::new(),
                },
            },
            RuntimeExecAttribution::default(),
        );
    };

    let policy = match req.policy.clone().or_else(|| deps.policy.clone()) {
        Some(p) => p,
        None => match CompiledPolicySet::default_builtin() {
            Ok(p) => Arc::new(p),
            Err(err) => {
                return (
                    ExecResponse {
                        data: None,
                        errors: vec![GraphqlError::from(err)],
                        extensions: GapExtensions {
                            generation,
                            cost: CostSummary {
                                planned: planned_cost,
                                actual: 0,
                            },
                            partial: false,
                            receipt: None,
                            provenance: Vec::new(),
                        },
                    },
                    RuntimeExecAttribution::default(),
                );
            }
        },
    };

    let verifying_key = deps
        .approval_gate
        .as_ref()
        .and_then(|g| g.verifying_key().ok());

    let pipeline = MutationPipeline::new(MutationPipelineConfig {
        clock: Arc::clone(&state.clock),
        policy,
        idempotency: Arc::clone(idempotency),
        audit: Arc::clone(audit),
        approval_gate: deps.approval_gate.clone(),
        approval_verifying_key: verifying_key,
        approval_replay_guard: Arc::clone(&deps.approval_replay_guard),
    });

    let Some(_op) = req.validated.operation() else {
        return (
            ExecResponse {
                data: None,
                errors: vec![GraphqlError::new(
                    ErrorCode::ValidationError,
                    "missing validated mutation operation",
                )],
                extensions: GapExtensions {
                    generation,
                    cost: CostSummary {
                        planned: planned_cost,
                        actual: 0,
                    },
                    partial: false,
                    receipt: None,
                    provenance: Vec::new(),
                },
            },
            RuntimeExecAttribution::default(),
        );
    };

    let mut data_map = Map::new();
    let mut raw_data_map = Map::new();
    let mut errors = Vec::new();
    let mut touched_bindings = Vec::new();
    let mut peer_receipts = Vec::new();
    let mut applied_mutation_fields = Vec::new();
    let mut applied_with_approval = false;
    let approval_proof = req.approval.as_ref().and_then(parse_approval_proof_json);

    let coerced_vars = effective_vars_for_exec_req(req);
    let mutation_fields =
        collect_direct_mutation_fields(&req.snapshot, &req.validated, &coerced_vars);
    // Validate every active direct-mutation root selection BEFORE executing any side effect
    // (`ADR-035 §3`).
    let mut pre_errors = Vec::new();
    for field in &mutation_fields {
        let fname = field.name.as_str();
        if fname.starts_with("__") {
            continue;
        }
        if fname == "gap" {
            pre_errors.push(GraphqlError::new(
                ErrorCode::UnsupportedFeature,
                "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported",
            ));
            continue;
        }
        let coord = FieldCoordinate::new("Mutation", fname);
        let Some(branch_uid) = req.snapshot.ownership.owner(&coord) else {
            pre_errors.push(GraphqlError::new(
                ErrorCode::UnknownField,
                format!("mutation field `{fname}` has no owning branch"),
            ));
            continue;
        };
        if !req.snapshot.branches.contains_key(&branch_uid) {
            pre_errors.push(GraphqlError::new(
                ErrorCode::BranchError,
                "owning branch missing from snapshot",
            ));
            continue;
        }
        if let Err(err) = check_branch_uid_usable(&req.snapshot, branch_uid) {
            pre_errors.push(GraphqlError::from(err));
        }
    }
    if !pre_errors.is_empty() {
        return (
            ExecResponse {
                data: None,
                errors: pre_errors,
                extensions: GapExtensions {
                    generation,
                    cost: CostSummary {
                        planned: planned_cost,
                        actual: 0,
                    },
                    partial: false,
                    receipt: None,
                    provenance: Vec::new(),
                },
            },
            RuntimeExecAttribution {
                branches: Vec::new(),
                taint: TaintSummary::default(),
                has_mutation_op: false,
            },
        );
    }

    let total_mutation_fields = mutation_fields
        .iter()
        .filter(|f| !f.name.as_str().starts_with("__"))
        .count();
    let mut mut_idx: usize = 0;
    let mut executed_count: usize = 0;
    let mut has_side_effect = false;

    let deadline_ms = u64::try_from(
        req.deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .max(1),
    )
    .unwrap_or(30_000);

    for field in mutation_fields {
        let fname = field.name.as_str();
        let response_key = field
            .alias
            .as_ref()
            .map_or(fname, |a| a.as_str())
            .to_owned();
        if fname == "__typename" {
            data_map.insert(response_key, Value::String("Mutation".to_owned()));
            continue;
        }
        if fname.starts_with("__") {
            continue;
        }
        let field_idx = mut_idx;
        mut_idx += 1;
        let field_idem_key = if total_mutation_fields > 1 {
            req.idempotency_key.as_ref().map(|base| {
                gap_exec::mutate::bound_idempotency_key(
                    base,
                    &format!("{field_idx}:{response_key}"),
                )
            })
        } else {
            req.idempotency_key
                .as_ref()
                .map(|base| gap_exec::mutate::bound_idempotency_key(base, ""))
        };

        let coord = FieldCoordinate::new("Mutation", fname);
        let Some(branch_uid) = req.snapshot.ownership.owner(&coord) else {
            errors.push(GraphqlError::new(
                ErrorCode::UnknownField,
                format!("mutation field `{fname}` has no owning branch"),
            ));
            data_map.insert(response_key, Value::Null);
            continue;
        };
        let Some(bd) = req.snapshot.branches.get(&branch_uid) else {
            errors.push(GraphqlError::new(
                ErrorCode::BranchError,
                "owning branch missing from snapshot",
            ));
            data_map.insert(response_key, Value::Null);
            continue;
        };
        let op_desc = bd
            .operations
            .iter()
            .find(|o| o.id.name() == fname || o.id.as_str() == fname);
        let side_effect = op_desc.map_or(SideEffectLevel::Irreversible, |o| o.side_effect.level);
        let op_id = op_desc.map_or_else(
            || format!("{}.{fname}", bd.id.as_str()),
            |o| o.id.as_str().to_owned(),
        );

        let mut args_map = Map::new();
        for arg in &field.arguments {
            if let Some(jv) = ast_value_to_json(&arg.value, &coerced_vars) {
                args_map.insert(arg.name.as_str().to_owned(), jv);
            }
        }
        let arguments = Value::Object(args_map);

        let mut resource =
            if let Some(space) = extract_vector_space_from_field(field, &coerced_vars) {
                ResourceAttributes::embedding_space(
                    space,
                    req.principal.tenant.clone(),
                    bd.id.as_str(),
                    bd.trust,
                    side_effect,
                )
            } else {
                ResourceAttributes::operation(
                    op_id.clone(),
                    req.principal.tenant.clone(),
                    bd.id.as_str(),
                    bd.trust,
                    side_effect,
                )
            };
        resource.status = bd.status;
        if let Some(od) = op_desc {
            resource.group = od.group.to_string();
        }
        let mutation_ty = req
            .snapshot
            .schema
            .schema_definition
            .mutation
            .as_ref()
            .map_or("Mutation", |n| n.as_str());
        if let Some(fd) = lookup_schema_field(&req.snapshot.schema, mutation_ty, fname) {
            resource.classification =
                field_and_return_type_classification_str(&req.snapshot.schema, fd);
        }

        let target_invoked = Arc::new(AtomicBool::new(false));
        let target = RegistryMutationTarget {
            registry: Arc::clone(&state.registry),
            branch_uid,
            invoked: Arc::clone(&target_invoked),
        };
        let remaining_cost_units = match req.cached_plan.request_cost.effective_budget.or(req
            .cached_plan
            .plan
            .cost
            .effective_budget)
        {
            Some(budget) => Some(u32::try_from(budget).unwrap_or(u32::MAX)),
            None => {
                let planned = req
                    .cached_plan
                    .request_cost
                    .planned_cost
                    .max(req.cached_plan.plan.cost.planned_cost);
                (planned > 0).then(|| u32::try_from(planned).unwrap_or(u32::MAX))
            }
        };
        let mut_req = MutationExecutionRequest {
            tenant_scope: req.principal.tenant.scope(),
            request_id: req.request_id.clone(),
            principal: req.principal.clone(),
            delegators: delegation_principals(&req.principal),
            resource,
            authz_context: req.authz_context.clone(),
            target_branch: bd.id.as_str().to_owned(),
            operation: op_id.clone(),
            arguments,
            side_effect,
            compensate_operation: extract_direct_compensate_op(
                &req.snapshot.schema,
                fname,
                bd.id.as_str(),
            ),
            connector_supports_idempotency: bd.capabilities.idempotency,
            connector_supports_dry_run: bd.capabilities.dry_run,
            dry_run: req.directives.dry_run || req.dry_run.unwrap_or(false),
            four_eyes: state.receipt_config.four_eyes_mutations,
            idempotency_key: field_idem_key,
            approval_proof: approval_proof.clone(),
            auto_approve_policies: deps.auto_approve_policies.clone(),
            deadline_ms,
            remaining_cost_units,
            is_compensation: false,
            approval_claim: None,
            cancel: req.cancel.clone(),
        };

        let collector = (req.request_receipt && state.receipt_config.receipts_enabled)
            .then(gap_ngc_sdk::peer::PeerReceiptCollector::new);
        let outcome = if let Some(ref coll) = collector {
            gap_ngc_sdk::peer::scope_peer_receipt_collection(
                coll.clone(),
                pipeline.execute(mut_req, &target),
            )
            .await
        } else {
            pipeline.execute(mut_req, &target).await
        };
        let collected_for_step = collector.map(|c| c.drain()).unwrap_or_default();
        peer_receipts.extend(collected_for_step);
        match outcome {
            Ok(MutationExecutionResult::Applied {
                mut result,
                approval_verified,
                ..
            }) => {
                let mut bmap = BTreeMap::new();
                insert_branch_binding(&req.snapshot, branch_uid, &bd.id, fname, &mut bmap);
                touched_bindings.extend(bmap.into_values());
                executed_count += 1;
                if !matches!(side_effect, SideEffectLevel::None) {
                    has_side_effect = true;
                }
                if approval_verified && approval_proof.is_some() {
                    applied_with_approval = true;
                }
                applied_mutation_fields.push(field);
                sanitize_direct_mutation_typenames(&req.snapshot.schema, fname, &mut result);
                let has_pii_scope = principal_has_pii_read(&req.principal);
                if !has_pii_scope {
                    redact_direct_mutation_pii(&req.snapshot.schema, fname, &mut result);
                }
                let projected = project_direct_mutation_field_result(
                    &req.snapshot.schema,
                    &req.validated,
                    &coerced_vars,
                    fname,
                    &field.selection_set.selections,
                    &result,
                );
                raw_data_map.insert(response_key.clone(), result);
                data_map.insert(response_key, projected);
            }
            Ok(MutationExecutionResult::DryRun { dry_run_report, .. }) => {
                let mut bmap = BTreeMap::new();
                insert_branch_binding(&req.snapshot, branch_uid, &bd.id, fname, &mut bmap);
                touched_bindings.extend(bmap.into_values());
                executed_count += 1;
                data_map.insert(response_key, dry_run_report);
            }
            Ok(MutationExecutionResult::ApprovalRequired { pending }) => {
                data_map.insert(response_key, Value::Null);
                let mut err = GraphqlError::new(
                    ErrorCode::ApprovalRequired,
                    format!(
                        "approval required for `{}` (taskId={}, approvalId={})",
                        pending.operation, pending.task_id, pending.approval_id
                    ),
                );
                err.extensions.retry = None;
                errors.push(err);
            }
            Ok(MutationExecutionResult::ApprovalDeferred) => {
                data_map.insert(response_key, Value::Null);
                let mut err = GraphqlError::new(
                    ErrorCode::ApprovalRequired,
                    "mutation requires human approval",
                );
                err.extensions.retry = None;
                errors.push(err);
            }
            Err(gap_err) => {
                if target_invoked.load(Ordering::Acquire) {
                    let mut bmap = BTreeMap::new();
                    insert_branch_binding(&req.snapshot, branch_uid, &bd.id, fname, &mut bmap);
                    touched_bindings.extend(bmap.into_values());
                    executed_count += 1;
                }
                data_map.insert(response_key, Value::Null);
                errors.push(GraphqlError::from(gap_err));
            }
        }
    }

    let data = if data_map.is_empty() && !errors.is_empty() {
        None
    } else {
        Some(Value::Object(data_map))
    };
    let partial = gql051_partial(data.as_ref(), &errors, false);
    let mut resp = ExecResponse {
        data,
        errors,
        extensions: GapExtensions {
            generation,
            cost: CostSummary {
                planned: planned_cost,
                actual: if executed_count == 0 { 0 } else { planned_cost },
            },
            partial,
            receipt: None,
            provenance: Vec::new(),
        },
    };
    let raw_data_val = (!raw_data_map.is_empty()).then_some(Value::Object(raw_data_map));
    apply_authz_outcome_to_response_with_raw(
        &req.authz_outcome,
        &req.snapshot.schema,
        raw_data_val.as_ref(),
        &mut resp,
    );

    let mut_ty = req
        .snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let sensitive_access = (resp.data.is_some()
        && applied_mutation_fields.iter().any(|field| {
            direct_mutation_field_executed_touches_sensitive(
                &req.snapshot.schema,
                &req.validated,
                mut_ty,
                field,
                &coerced_vars,
                &req.authz_outcome,
                resp.data.as_ref(),
            )
        }))
        || redaction_present_in_data(&req.authz_outcome, &req.snapshot.schema, resp.data.as_ref());
    let untrusted_input = req.authz_context.tainted_dataflow
        || touched_bindings
            .iter()
            .any(|b| b.trust_tier == "T1" || b.trust_tier == "T2");
    let taint_summary = TaintSummary {
        untrusted_input,
        sensitive_access,
        side_effect: has_side_effect,
    };
    let attribution = RuntimeExecAttribution {
        branches: touched_bindings.clone(),
        taint: taint_summary,
        has_mutation_op: has_side_effect,
    };

    merge_root(&mut resp);
    refresh_response_partial(&mut resp, false);

    if req.request_receipt
        && state.receipt_config.receipts_enabled
        && (executed_count > 0 || !touched_bindings.is_empty() || !resp.errors.is_empty())
    {
        let receipt_branches = if touched_bindings.is_empty() {
            let bsh = hex_encode(&req.snapshot.branch_set_hash);
            vec![ReceiptBranchBinding {
                branch_uid: "00000000-0000-0000-0000-000000000000".to_owned(),
                branch_id: "gap".to_owned(),
                trust_tier: "T0".to_owned(),
                spec_hash: bsh.clone(),
                pinned_desc_hash: bsh.clone(),
                operation_id: req
                    .operation_name
                    .clone()
                    .unwrap_or_else(|| "gap.mutation".to_owned()),
                operation_desc_hash: bsh,
            }]
        } else {
            touched_bindings
        };
        let approval_proof_ref = if applied_with_approval {
            approval_proof.as_ref().map(|proof| {
                let decided_at = proof
                    .decided_at
                    .as_ref()
                    .and_then(|ts| {
                        let total_nanos =
                            (i128::from(ts.seconds) * 1_000_000_000) + i128::from(ts.nanos);
                        Timestamp::from_unix_nanos(total_nanos).ok()
                    })
                    .unwrap_or_else(|| state.clock.now_timestamp())
                    .to_string();
                ApprovalProofRef {
                    approval_id: proof.approval_id.clone(),
                    decided_by: pseudonymize_actor_id(
                        ActorPrincipalKind::Human,
                        &proof.decided_by,
                        &state.receipt_config.tenant_salt,
                    ),
                    decided_at,
                    approval_signature_hash: hex_encode(&blake3_hash(proof.signature.as_bytes())),
                }
            })
        } else {
            None
        };
        match build_and_sign_receipt(
            state,
            req,
            &resp,
            ReceiptInputs {
                is_mutation: true,
                branches: receipt_branches,
                taint_summary: TaintSummary {
                    untrusted_input,
                    sensitive_access,
                    side_effect: has_side_effect,
                },
                approval_proof_ref,
                peer_receipts: &peer_receipts,
                extra_sub_receipts: &[],
            },
        ) {
            Ok(receipt) => resp.extensions.receipt = receipt,
            Err(err) => {
                resp.extensions.receipt = None;
                resp.errors.push(GraphqlError::from(err));
                refresh_response_partial(&mut resp, false);
            }
        }
    }

    (resp, attribution)
}

/// Parses `extensions.gap.approval` into step-keyed [`ApprovalProof`]s for mutation/pipeline resumption.
#[must_use]
pub fn extract_approval_proofs(val: &Value) -> BTreeMap<String, ApprovalProof> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.get("approvalProofs").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(proof) = parse_approval_proof_json(v) {
                out.insert(k.clone(), proof);
            }
        }
        return out;
    }
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            if let Some(proof) = parse_approval_proof_json(v) {
                out.insert(k.clone(), proof);
            }
        }
    }
    out
}

fn parse_decided_at_timestamp(val: &Value) -> Option<prost_types::Timestamp> {
    match val {
        Value::String(s) => {
            let ts: Timestamp = s.trim().parse().ok()?;
            let nanos_total = ts.unix_nanos();
            let seconds = i64::try_from(nanos_total.div_euclid(1_000_000_000)).ok()?;
            let nanos = i32::try_from(nanos_total.rem_euclid(1_000_000_000)).ok()?;
            Some(prost_types::Timestamp { seconds, nanos })
        }
        Value::Object(obj) => {
            let seconds = obj.get("seconds").and_then(Value::as_i64)?;
            let nanos = obj
                .get("nanos")
                .and_then(Value::as_i64)
                .map(i32::try_from)
                .transpose()
                .ok()?
                .unwrap_or(0);
            if !(0..1_000_000_000).contains(&nanos) {
                return None;
            }
            Some(prost_types::Timestamp { seconds, nanos })
        }
        _ => None,
    }
}

fn parse_approval_proof_json(val: &Value) -> Option<ApprovalProof> {
    let obj = val.get("approvalProof").unwrap_or(val).as_object()?;
    let approval_id = obj
        .get("approvalId")
        .or_else(|| obj.get("approval_id"))
        .and_then(Value::as_str)?
        .to_owned();
    let decided_by = obj
        .get("decidedBy")
        .or_else(|| obj.get("decided_by"))
        .and_then(Value::as_str)?
        .to_owned();
    let signature = obj.get("signature").and_then(Value::as_str)?.to_owned();
    let decided_at_val = obj.get("decidedAt").or_else(|| obj.get("decided_at"))?;
    let decided_at = parse_decided_at_timestamp(decided_at_val)?;
    Some(ApprovalProof {
        approval_id,
        decided_by,
        decided_at: Some(decided_at),
        signature,
    })
}

struct PipelineReceiptExtraMerge<'a> {
    branches: &'a [ReceiptBranchBinding],
    taint: TaintSummary,
    peer_receipts: &'a [GapPeerReceipt],
    decision_and_result_hash: Option<(ReceiptDecision, Option<String>)>,
}

fn merge_extra_into_receipt_subject(
    cs: &mut ReceiptCredentialSubject,
    extra: &PipelineReceiptExtraMerge<'_>,
) -> bool {
    let mut modified = false;
    if !extra.branches.is_empty() {
        cs.branches.extend(extra.branches.iter().cloned());
        cs.branches.sort_by(|a, b| {
            a.branch_id
                .cmp(&b.branch_id)
                .then_with(|| a.operation_id.cmp(&b.operation_id))
        });
        cs.branches
            .dedup_by(|a, b| a.branch_id == b.branch_id && a.operation_id == b.operation_id);
        modified = true;
    }
    if extra.taint.untrusted_input || extra.taint.sensitive_access || extra.taint.side_effect {
        let ts = cs.taint_summary.get_or_insert_with(TaintSummary::default);
        if extra.taint.untrusted_input && !ts.untrusted_input {
            ts.untrusted_input = true;
            modified = true;
        }
        if extra.taint.sensitive_access && !ts.sensitive_access {
            ts.sensitive_access = true;
            modified = true;
        }
        if extra.taint.side_effect && !ts.side_effect {
            ts.side_effect = true;
            modified = true;
        }
    }
    if let Some(new_subs) = map_peer_receipts_to_sub_receipts(extra.peer_receipts) {
        let dst = cs.sub_receipts.get_or_insert_with(Vec::new);
        dst.extend(new_subs);
        dst.sort_by(|a, b| {
            a.peer_node_id
                .cmp(&b.peer_node_id)
                .then_with(|| a.peer_spec_hash.cmp(&b.peer_spec_hash))
                .then_with(|| a.peer_result_hash.cmp(&b.peer_result_hash))
        });
        dst.dedup();
        modified = true;
    }
    if let Some((decision, ref result_hash_opt)) = extra.decision_and_result_hash {
        if cs.decision != decision {
            cs.decision = decision;
            modified = true;
        }
        if let Some(rh) = result_hash_opt
            && cs.result_hash != *rh
        {
            cs.result_hash = rh.clone();
            modified = true;
        }
    }
    modified
}

/// Aligns a pipeline W3C VC receipt's `auditChainCommitment` with the SQLite audit store,
/// attaches any fallback `ApprovalProofRef` and `AuditAnchorV2` Merkle proof (`REC-004`, `REC-008`),
/// re-signs, and verifies the final receipt fail-closed (`REC-001`, `REC-010`).
///
/// # Errors
///
/// Returns [`GapError`] if signing, verification, or audit chain commitment lookup fails.
pub fn finalize_pipeline_receipt(
    receipt_slot: &mut Option<Value>,
    receipt_config: &crate::config::ReceiptRuntimeConfig,
    sequencer: Option<&dyn AuditSequencerHook>,
    tenant: &TenantId,
    now: Timestamp,
    approval_proof_fallback: Option<(&ApprovalProof, &str)>,
) -> GapResult<()> {
    finalize_pipeline_receipt_with_extra(
        receipt_slot,
        receipt_config,
        sequencer,
        tenant,
        now,
        approval_proof_fallback,
        None,
    )
}

fn finalize_pipeline_receipt_with_extra(
    receipt_slot: &mut Option<Value>,
    receipt_config: &crate::config::ReceiptRuntimeConfig,
    sequencer: Option<&dyn AuditSequencerHook>,
    tenant: &TenantId,
    now: Timestamp,
    approval_proof_fallback: Option<(&ApprovalProof, &str)>,
    extra: Option<&PipelineReceiptExtraMerge<'_>>,
) -> GapResult<()> {
    let Some(receipt_val) = receipt_slot.as_ref() else {
        return Ok(());
    };
    if receipt_val.get("credentialSubject").is_none() {
        return Ok(());
    }
    let Some(ref sk) = receipt_config.signing_key else {
        return Err(GapError::new(
            ErrorCode::UnsupportedFeature,
            "receipt signing key is not configured",
        ));
    };
    let vk = sk.verifying_key()?;
    let raw_json = serde_json::to_string(receipt_val)
        .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
    let info = verify_execution_receipt_json(&raw_json, &vk, &ReceiptVerifyOptions::default())
        .map_err(GapError::from)?;
    let mut cs = info.receipt.credential_subject;
    let mut modified = false;

    if let Some(extra_merge) = extra
        && merge_extra_into_receipt_subject(&mut cs, extra_merge)
    {
        modified = true;
    }

    if let Some(seq_hook) = sequencer {
        let expected_commitment = seq_hook.ensure_chain_commitment(tenant)?;
        if cs.audit_chain_commitment != expected_commitment {
            cs.audit_chain_commitment = expected_commitment;
            modified = true;
        }
    }

    if cs.approval_proof_ref.is_none()
        && let Some((proof, decided_at_str)) = approval_proof_fallback
    {
        cs.approval_proof_ref = Some(ApprovalProofRef {
            approval_id: proof.approval_id.clone(),
            decided_by: pseudonymize_actor_id(
                ActorPrincipalKind::Human,
                &proof.decided_by,
                &receipt_config.tenant_salt,
            ),
            decided_at: decided_at_str.to_owned(),
            approval_signature_hash: hex_encode(&blake3_hash(proof.signature.as_bytes())),
        });
        modified = true;
    }

    if receipt_config.anchor_v2_enabled
        && cs.anchor_proof.is_none()
        && cs.audit_seq > 0
        && let Some(seq_hook) = sequencer
        && let Some(anchor_proof) = seq_hook.maybe_anchor_and_inclusion_proof(
            tenant,
            cs.audit_seq,
            sk,
            &receipt_config.key_id,
            receipt_config.pseudonymous_chain_id,
        )?
    {
        cs.anchor_proof = Some(anchor_proof);
        modified = true;
    }

    if modified {
        let re_signed = sign_execution_receipt(
            UnsignedExecutionReceipt {
                id: Some(info.receipt.id),
                issuer: info.receipt.issuer,
                valid_from: now,
                credential_subject: cs,
            },
            sk,
            &receipt_config.verification_method,
            now,
            None,
        )?;
        let jcs = re_signed.to_json_string()?;
        let _ = verify_execution_receipt_json(&jcs, &vk, &ReceiptVerifyOptions::default())
            .map_err(GapError::from)?;
        let val = serde_json::from_str::<Value>(&jcs)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        *receipt_slot = Some(val);
    }

    Ok(())
}

/// Converts [`GraphqlError`] entries into GraphQL `TaskError` JSON objects
/// (`{ code, message, retryable }`) matching `builtin.graphql` (`FLOW-003`).
#[must_use]
pub fn graphql_errors_to_task_errors(errors: &[GraphqlError]) -> Vec<Value> {
    errors
        .iter()
        .map(|e| {
            json!({
                "code": e.extensions.code.to_string(),
                "message": e.message,
                "retryable": e.extensions.retry.is_some_and(|r| r.retryable),
            })
        })
        .collect()
}

/// Rewrites `steps[*].errors` inside a serialized [`gap_exec::pipeline::PipelineExecResult`]
/// JSON value from `GraphqlError` objects into GraphQL `TaskError` objects
/// (`{ code, message, retryable }`) matching `builtin.graphql` (`FLOW-003`).
pub fn normalize_pipeline_step_errors(
    pipe_val: &mut Value,
    steps: &[gap_exec::pipeline::PipelineStepOutcome],
) {
    if let Some(Value::Array(step_vals)) = pipe_val.get_mut("steps") {
        for (step_val, step) in step_vals.iter_mut().zip(steps.iter()) {
            if let Value::Object(step_obj) = step_val {
                step_obj.insert(
                    "errors".to_owned(),
                    Value::Array(graphql_errors_to_task_errors(&step.errors)),
                );
            }
        }
    }
}

fn effective_vars_for_exec_req(req: &ExecStageRequest) -> Map<String, Value> {
    let mut merged = coerced_vars_map(&*req.validated.coerced_variables);
    for (k, v) in &req.variables {
        merged.entry(k.clone()).or_insert_with(|| v.clone());
    }
    merged
}

/// Executes a `PlanNode::DataflowPipeline` through `ExecLayer::execute_pipeline` with full caller
/// `Principal`, `SessionRiskTracker`, `PolicyStore`, `AuditLog`, `ApprovalGate`, and receipt wiring
/// (`FLOW-007`..`FLOW-012`, `REC-009`, `ADR-035 §3`).
#[allow(clippy::too_many_lines)]
pub async fn execute_pipeline_stage(state: &AppState, req: &ExecStageRequest) -> ExecResponse {
    let generation = req.snapshot.generation;
    let planned_cost = req.cached_plan.request_cost.planned_cost;
    let reject_before_exec = |errors: Vec<GraphqlError>| ExecResponse {
        data: None,
        errors,
        extensions: GapExtensions {
            generation,
            cost: CostSummary {
                planned: planned_cost,
                actual: 0,
            },
            partial: false,
            receipt: None,
            provenance: Vec::new(),
        },
    };

    let PlanNode::DataflowPipeline(ref pipe) = req.cached_plan.plan.root else {
        return reject_before_exec(vec![GraphqlError::new(
            ErrorCode::Internal,
            "expected DataflowPipeline plan node",
        )]);
    };

    let root_type = if pipe.is_mutation {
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
    let gap_type = if pipe.is_mutation {
        "GapMutation"
    } else {
        "GapQuery"
    };
    let pipe_field_name = if pipe.is_mutation {
        "runPipeline"
    } else {
        "pipeline"
    };

    let effective_vars = effective_vars_for_exec_req(req);

    let active_root_fields = if let Some(op) = req.validated.operation() {
        let op_sels: Vec<&Selection> = op.selection_set.selections.iter().collect();
        match collect_active_graphql_fields(
            &req.snapshot.schema,
            &req.validated.document,
            root_type,
            &op_sels,
            &effective_vars,
        ) {
            Ok(fields) => fields,
            Err(err) => {
                return reject_before_exec(vec![GraphqlError::from(err)]);
            }
        }
    } else {
        Vec::new()
    };

    let mut gap_subfields_by_key: Vec<(String, Vec<CollectedGraphqlField<'_>>)> = Vec::new();
    let mut pipeline_active = false;
    for rf in &active_root_fields {
        if rf.name == "gap" {
            match collect_active_graphql_fields(
                &req.snapshot.schema,
                &req.validated.document,
                gap_type,
                &rf.child_selections,
                &effective_vars,
            ) {
                Ok(subs) => {
                    if subs.iter().any(|sf| sf.name == pipe_field_name) {
                        pipeline_active = true;
                    }
                    gap_subfields_by_key.push((rf.response_key.clone(), subs));
                }
                Err(err) => {
                    return reject_before_exec(vec![GraphqlError::from(err)]);
                }
            }
        }
    }

    // Complete ALL request-shape validation BEFORE any mutation or pipeline step executes
    // (`ADR-035 §3`).
    let has_other_gap_subfields = gap_subfields_by_key.iter().any(|(_, subs)| {
        subs.iter()
            .any(|sf| sf.name != "__typename" && sf.name != pipe_field_name)
    });
    let has_search_or_metagraph = active_root_fields
        .iter()
        .any(|rf| matches!(rf.name.as_str(), "__search" | "__metaGraph"));
    let branch_val =
        strip_builtin_and_skipped_root_selections(&req.validated, &effective_vars, true);

    if pipe.is_mutation
        && branch_val.is_some()
        && (pipeline_active || has_other_gap_subfields || has_search_or_metagraph)
    {
        let msg = if pipeline_active {
            "mixing direct branch mutations with `gap.runPipeline` in a single Mutation operation is unsupported"
        } else {
            "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported"
        };
        return reject_before_exec(vec![GraphqlError::new(ErrorCode::UnsupportedFeature, msg)]);
    }

    if pipe.is_mutation
        && (has_other_gap_subfields || has_search_or_metagraph)
        && state.builtin_dispatcher.is_none()
    {
        return reject_before_exec(vec![GraphqlError::new(
            ErrorCode::UnsupportedFeature,
            "built-in GAP dispatcher is not configured",
        )]);
    }

    let header_or_ext_idem = req.idempotency_key.clone().or_else(|| {
        req.approval.as_ref().and_then(|a| {
            a.get("idempotencyKey")
                .or_else(|| a.get("idempotency_key"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        })
    });
    if pipeline_active
        && let (Some(req_key), Some(input_key)) = (
            header_or_ext_idem.as_deref(),
            pipe.idempotency_key.as_deref(),
        )
        && req_key != input_key
    {
        return reject_before_exec(vec![GraphqlError::new(
            ErrorCode::IdempotencyConflict,
            "request Idempotency-Key conflicts with MutatingPipelineInput.idempotencyKey",
        )]);
    }

    if !pipeline_active {
        if pipe.is_mutation
            && let Some(branch_val) = branch_val
        {
            let mut branch_req = req.clone();
            branch_req.validated = branch_val;
            branch_req.dispatch_kind = OperationDispatchKind::DirectMutation;
            let (mut_resp, _) =
                execute_direct_mutation_with_root_merge(state, &branch_req, |mut_resp| {
                    let mut root = Map::new();
                    let mut gap_iter = gap_subfields_by_key.into_iter();
                    let mut branch_map = match mut_resp.data.take() {
                        Some(Value::Object(m)) => m,
                        _ => Map::new(),
                    };
                    for rf in &active_root_fields {
                        if rf.name == "__typename" {
                            root.insert(
                                rf.response_key.clone(),
                                Value::String(root_type.to_owned()),
                            );
                        } else if rf.name == "gap"
                            && let Some((gap_key, subs)) = gap_iter.next()
                        {
                            let mut gap_wrapper = Map::new();
                            for sf in subs {
                                if sf.name == "__typename" {
                                    gap_wrapper.insert(
                                        sf.response_key,
                                        Value::String(gap_type.to_owned()),
                                    );
                                }
                            }
                            root.insert(gap_key, Value::Object(gap_wrapper));
                        } else if let Some(v) = branch_map.remove(&rf.response_key) {
                            root.insert(rf.response_key.clone(), v);
                        }
                    }
                    if root.is_empty() && !branch_map.is_empty() {
                        root = branch_map;
                    }
                    mut_resp.data = if root.is_empty() && !mut_resp.errors.is_empty() {
                        None
                    } else {
                        Some(Value::Object(root))
                    };
                })
                .await;
            return mut_resp;
        }
        if pipe.is_mutation
            && (has_other_gap_subfields || has_search_or_metagraph)
            && let Some(ref hook) = state.builtin_dispatcher
            && let Some(non_pipe_val) = strip_pipeline_subfield_for_builtin(
                &req.validated,
                pipe_field_name,
                &effective_vars,
            )
        {
            let approval_proofs = req
                .approval
                .as_ref()
                .map(extract_approval_proofs)
                .unwrap_or_default();
            if let Some(mut builtin_resp) = hook
                .execute_builtin(crate::app::BuiltinExecRequest {
                    request_id: &req.request_id,
                    principal: &req.principal,
                    snapshot: &req.snapshot,
                    validated: &non_pipe_val,
                    raw_variables: &effective_vars,
                    persisted_store: state.persisted_store.as_ref(),
                    request_receipt: req.request_receipt && state.receipt_config.receipts_enabled,
                    sync_read_receipts: state.receipt_config.sync_read_receipts,
                    deadline: req.deadline,
                    cancel: req.cancel.clone(),
                    limits: state.config.exec,
                    approval_proofs,
                    idempotency_key: req.idempotency_key.as_deref(),
                    context_id: req.context_id.as_deref(),
                })
                .await
            {
                if builtin_resp.extensions.cost.actual > 0 {
                    attach_standard_receipt_with_extra(
                        state,
                        req,
                        &mut builtin_resp,
                        true,
                        &[],
                        None,
                        &[],
                        TaintSummary::default(),
                        &[],
                    );
                }
                return builtin_resp;
            }
        }
        let mut root = Map::new();
        let mut gap_iter = gap_subfields_by_key.into_iter();
        for rf in &active_root_fields {
            if rf.name == "__typename" {
                root.insert(rf.response_key.clone(), Value::String(root_type.to_owned()));
            } else if rf.name == "gap"
                && let Some((gap_key, subs)) = gap_iter.next()
            {
                let mut gap_wrapper = Map::new();
                for sf in subs {
                    if sf.name == "__typename" {
                        gap_wrapper.insert(sf.response_key, Value::String(gap_type.to_owned()));
                    }
                }
                root.insert(gap_key, Value::Object(gap_wrapper));
            }
        }
        return ExecResponse {
            data: Some(Value::Object(root)),
            errors: Vec::new(),
            extensions: GapExtensions {
                generation,
                cost: CostSummary {
                    planned: planned_cost,
                    actual: 0,
                },
                partial: false,
                receipt: None,
                provenance: Vec::new(),
            },
        };
    }

    let mut deps = state
        .pipeline_deps
        .clone()
        .unwrap_or_else(|| PipelineRuntimeDeps::new(Arc::clone(&state.registry)));
    deps.clock = Arc::clone(&state.clock);
    deps.redactor = Arc::clone(&state.redactor);
    deps.policy = req.policy.clone().or(deps.policy);
    deps.session_risk = Some(Arc::clone(&state.session_risk));
    if deps.decision_logger.is_none() {
        deps.decision_logger = state.decision_logger.clone();
    }
    if deps.receipt_signing_key.is_none() {
        deps.receipt_signing_key = state.receipt_config.signing_key.clone();
    }

    let exec_layer = ExecLayer::new(Arc::clone(&state.registry))
        .with_clock(Arc::clone(&state.clock))
        .with_redactor(Arc::clone(&state.redactor))
        .with_pipeline_deps(deps);

    let mut pipe_plan = (**pipe).clone();
    if pipe_plan.idempotency_key.is_none() {
        pipe_plan.idempotency_key = header_or_ext_idem.or_else(|| Some(req.request_id.clone()));
    }
    let mut exec_snapshot = Arc::clone(&req.snapshot);
    if exec_snapshot.tenant_id != req.principal.tenant {
        let mut tenant_scoped = (*exec_snapshot).clone();
        tenant_scoped.tenant_id = req.principal.tenant.clone();
        exec_snapshot = Arc::new(tenant_scoped);
    }
    let mut pctx = PipelineExecContext::new(
        exec_snapshot,
        Arc::clone(&req.cached_plan.plan),
        pipe_plan,
        req.principal.clone(),
        req.deadline,
    );
    pctx.variables = effective_vars.clone();
    pctx.cancel = req.cancel.clone();
    pctx.limits = state.config.exec;
    pctx.max_pipeline_fanout = usize::try_from(state.config.limits.max_pipeline_fanout)
        .unwrap_or(1000)
        .max(1);
    pctx.allow_per_key_fallback = state.config.limits.allow_per_key_fallback;
    pctx.request_id = req.request_id.clone();
    pctx.delegators = delegation_principals(&req.principal);
    pctx.auth_session_id = req.auth_session_id.clone();
    if let Some(ref approval_val) = req.approval {
        pctx.approval_proofs = extract_approval_proofs(approval_val);
    }
    pctx.four_eyes = state.receipt_config.four_eyes_mutations;
    pctx.request_receipt = req.request_receipt && state.receipt_config.receipts_enabled;
    pctx.sync_read_receipts = state.receipt_config.sync_read_receipts;
    pctx.tenant_salt = state.receipt_config.tenant_salt;
    pctx.issuer = state.receipt_config.issuer.clone();
    pctx.verification_method = state.receipt_config.verification_method.clone();
    pctx.pseudonymous_chain_id = state.receipt_config.pseudonymous_chain_id;

    let mut pipe_res = exec_layer.execute_pipeline(pctx.clone()).await;

    // Suspend `INPUT_REQUIRED` pipeline for `Mutation.gap.decideApproval` resumption (`FLOW-008`).
    if pipe_res.state == gap_exec::tasks::TaskStatus::InputRequired
        && let (Some(task_id), Some(pending)) = (&pipe_res.task_id, &pipe_res.pending_approval)
        && let Some(ref dispatcher) = state.builtin_dispatcher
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
                pctx.prior_completed_steps.insert(s.id.clone(), s.clone());
            }
        }
        pctx.prior_completed_leaves
            .extend(pipe_res.completed_leaf_outcomes.clone());
        pctx.prior_completed_mutations = pipe_res.completed_mutations.clone();
        pctx.prior_step_runtime_records = std::mem::take(&mut pipe_res.step_runtime_records);
        let step_id = pipe_res.suspended_step_id.clone().unwrap_or_else(|| {
            pipe_res
                .steps
                .iter()
                .find(|s| s.status == gap_ql::PipelineStepStatus::InputRequired)
                .map_or_else(|| "step".to_owned(), |s| s.id.clone())
        });
        dispatcher.register_suspended_pipeline_with_proof_key(
            &req.principal.tenant,
            task_id,
            &step_id,
            pipe_res.suspended_proof_key.as_deref(),
            &pending.id,
            pctx,
        );
    }

    let pending_subject = pipe_res.pending_receipt_subject.take();
    let mut receipt = pipe_res.receipt.take();
    let mut actual_cost = pipe_res.actual_cost;
    let mut errors = pipe_res.errors.clone();
    let step_provenance = std::mem::take(&mut pipe_res.step_provenance);
    let mut provenance: Vec<ResponseProvenance> = step_provenance
        .into_iter()
        .map(|sp| ResponseProvenance {
            step_id: Some(sp.step_id),
            field: None,
            branch: sp.branch,
            operation: Some(sp.operation),
            trust: sp.trust,
        })
        .collect();

    let mut inner_pipe_val = serde_json::to_value(&pipe_res).unwrap_or(Value::Null);
    normalize_pipeline_step_errors(&mut inner_pipe_val, &pipe_res.steps);
    if let Value::Object(ref mut obj) = inner_pipe_val {
        obj.remove("receipt");
        obj.remove("errors");
        obj.remove("actualCost");
        obj.remove("stepProvenance");
    }

    let mut extra_gap_entries_by_root: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut extra_builtin_root_entries: Map<String, Value> = Map::new();
    let mut builtin_untrusted = false;
    let mut builtin_partial = false;
    if (has_other_gap_subfields || has_search_or_metagraph)
        && let Some(ref hook) = state.builtin_dispatcher
        && let Some(non_pipe_val) =
            strip_pipeline_subfield_for_builtin(&req.validated, pipe_field_name, &effective_vars)
    {
        let approval_proofs = req
            .approval
            .as_ref()
            .map(extract_approval_proofs)
            .unwrap_or_default();
        if let Some(builtin_resp) = hook
            .execute_builtin(crate::app::BuiltinExecRequest {
                request_id: &req.request_id,
                principal: &req.principal,
                snapshot: &req.snapshot,
                validated: &non_pipe_val,
                raw_variables: &effective_vars,
                persisted_store: state.persisted_store.as_ref(),
                request_receipt: false,
                sync_read_receipts: state.receipt_config.sync_read_receipts,
                deadline: req.deadline,
                cancel: req.cancel.clone(),
                limits: state.config.exec,
                approval_proofs,
                idempotency_key: req.idempotency_key.as_deref(),
                context_id: req.context_id.as_deref(),
            })
            .await
        {
            builtin_partial |= builtin_resp.extensions.partial;
            errors.extend(builtin_resp.errors);
            if builtin_resp
                .extensions
                .provenance
                .iter()
                .any(|p| p.trust == "T1" || p.trust == "T2")
            {
                builtin_untrusted = true;
            }
            provenance.extend(builtin_resp.extensions.provenance);
            actual_cost = actual_cost.saturating_add(builtin_resp.extensions.cost.actual);
            if let Some(Value::Object(root_obj)) = builtin_resp.data {
                for (k, v) in root_obj {
                    let is_gap_key = active_root_fields
                        .iter()
                        .any(|rf| rf.name == "gap" && rf.response_key == k);
                    if is_gap_key {
                        if let Value::Object(gap_m) = v {
                            extra_gap_entries_by_root.insert(k, gap_m);
                        }
                    } else {
                        extra_builtin_root_entries.insert(k, v);
                    }
                }
            }
        }
    } else if (has_other_gap_subfields || has_search_or_metagraph)
        && state.builtin_dispatcher.is_none()
    {
        errors.push(GraphqlError::new(
            ErrorCode::UnsupportedFeature,
            "built-in GAP dispatcher is not configured",
        ));
    }

    let mut intro_map = if active_root_fields
        .iter()
        .any(|rf| matches!(rf.name.as_str(), "__schema" | "__type"))
    {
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
            Ok(m) => m,
            Err(err) => {
                errors.push(GraphqlError::from(err));
                Map::new()
            }
        }
    } else {
        Map::new()
    };

    let mut branch_root_map = Map::new();
    let mut branch_bindings: Vec<ReceiptBranchBinding> = Vec::new();
    let mut branch_sensitive = false;
    let mut branch_untrusted = false;
    let mut branch_peer_receipts: Vec<GapPeerReceipt> = Vec::new();
    // Mixed direct + pipeline mutations were already rejected before any execution (`ADR-035 §3`);
    // only read queries execute sibling branch root selections alongside `gap.pipeline`.
    if !pipe.is_mutation
        && let Some(branch_val) = branch_val
    {
        let plan_cfg = gap_plan::planner::PlanConfig {
            limits: state.config.limits.clone(),
            cost_model: gap_ql::CostModelConfig::default(),
            request_budget_cost_units: None,
        };
        match gap_plan::planner::plan(&req.snapshot, &branch_val, &plan_cfg).and_then(|mut p| {
            if req.snapshot.joins.active_edge_count() > 0 {
                p.root = fold_active_joins_in_plan(p.root, &req.snapshot)?;
            }
            Ok(p)
        }) {
            Ok(branch_plan) => {
                let redactor = build_transport_redactor(state, req);
                let branch_exec = ExecLayer::new(Arc::clone(&state.registry))
                    .with_clock(Arc::clone(&state.clock))
                    .with_redactor(redactor);
                let mut branch_req = req.clone();
                branch_req.validated = branch_val;
                branch_req.cached_plan.plan = Arc::new(branch_plan);
                let (mut branch_resp, prs, executed_branch_bindings) =
                    if req.request_receipt && state.receipt_config.receipts_enabled {
                        let collector = gap_ngc_sdk::peer::PeerReceiptCollector::new();
                        let collector_inner = collector.clone();
                        let (bresp, bindings) = gap_ngc_sdk::peer::scope_peer_receipt_collection(
                            collector,
                            execute_standard_plan_with_executed_branches(
                                state,
                                &branch_exec,
                                &branch_req,
                            ),
                        )
                        .await;
                        (bresp, collector_inner.drain(), bindings)
                    } else {
                        let (bresp, bindings) = execute_standard_plan_with_executed_branches(
                            state,
                            &branch_exec,
                            &branch_req,
                        )
                        .await;
                        (bresp, Vec::new(), bindings)
                    };
                branch_bindings = executed_branch_bindings;
                branch_untrusted = branch_bindings
                    .iter()
                    .any(|b| b.trust_tier == "T1" || b.trust_tier == "T2");
                branch_peer_receipts = prs;
                apply_authz_outcome_to_response(
                    &req.authz_outcome,
                    &req.snapshot.schema,
                    &mut branch_resp,
                );
                branch_sensitive = executed_plan_touches_sensitive(
                    &req.snapshot,
                    &branch_req.cached_plan.plan.root,
                    &branch_bindings,
                    &effective_vars,
                    &req.authz_outcome,
                    branch_resp.data.as_ref(),
                );
                errors.extend(branch_resp.errors);
                provenance.extend(branch_resp.extensions.provenance);
                for b in &branch_bindings {
                    if !provenance.iter().any(|p| {
                        p.step_id.is_none()
                            && p.branch == b.branch_id
                            && p.operation.as_deref() == Some(b.operation_id.as_str())
                    }) {
                        provenance.push(ResponseProvenance {
                            step_id: None,
                            field: None,
                            branch: b.branch_id.clone(),
                            operation: Some(b.operation_id.clone()),
                            trust: b.trust_tier.clone(),
                        });
                    }
                }
                actual_cost = actual_cost.saturating_add(branch_resp.extensions.cost.actual);
                if let Some(Value::Object(m)) = branch_resp.data {
                    branch_root_map = m;
                }
            }
            Err(err) => {
                errors.push(GraphqlError::from(err));
            }
        }
    }

    let has_intro_roots = !intro_map.is_empty();
    let mut root = Map::new();
    let mut non_pipeline_populated = builtin_partial;
    let mut gap_iter = gap_subfields_by_key.into_iter();
    for rf in &active_root_fields {
        if rf.name == "__typename" {
            non_pipeline_populated = true;
            root.insert(rf.response_key.clone(), Value::String(root_type.to_owned()));
        } else if matches!(rf.name.as_str(), "__schema" | "__type") {
            let val = intro_map.remove(&rf.response_key).unwrap_or(Value::Null);
            if has_populated_data(Some(&val)) {
                non_pipeline_populated = true;
            }
            root.insert(rf.response_key.clone(), val);
        } else if matches!(rf.name.as_str(), "__search" | "__metaGraph") {
            let val = extra_builtin_root_entries
                .remove(&rf.response_key)
                .unwrap_or(Value::Null);
            if has_populated_data(Some(&val)) {
                non_pipeline_populated = true;
            }
            root.insert(rf.response_key.clone(), val);
        } else if rf.name == "gap"
            && let Some((gap_key, subs)) = gap_iter.next()
        {
            let mut gap_extra = extra_gap_entries_by_root
                .remove(&gap_key)
                .unwrap_or_default();
            let mut gap_wrapper = Map::new();
            for sf in subs {
                if sf.name == "__typename" {
                    non_pipeline_populated = true;
                    gap_wrapper.insert(sf.response_key, Value::String(gap_type.to_owned()));
                } else if sf.name == pipe_field_name {
                    match project_graphql_json_value(
                        &req.snapshot.schema,
                        &req.validated.document,
                        "PipelineResult",
                        &sf.child_selections,
                        &inner_pipe_val,
                        &effective_vars,
                    ) {
                        Ok(projected) => {
                            gap_wrapper.insert(sf.response_key, projected);
                        }
                        Err(err) => {
                            gap_wrapper.insert(sf.response_key, Value::Null);
                            errors.push(GraphqlError::from(err));
                        }
                    }
                } else if let Some(v) = gap_extra.remove(&sf.response_key) {
                    if has_populated_data(Some(&v)) {
                        non_pipeline_populated = true;
                    }
                    gap_wrapper.insert(sf.response_key, v);
                }
            }
            root.insert(gap_key, Value::Object(gap_wrapper));
        } else if let Some(v) = branch_root_map.remove(&rf.response_key) {
            if has_populated_data(Some(&v)) {
                non_pipeline_populated = true;
            }
            root.insert(rf.response_key.clone(), v);
        }
    }

    let mut partial =
        pipeline_result_partial(&pipe_res, non_pipeline_populated, !errors.is_empty());

    let has_mixed_root = !branch_bindings.is_empty()
        || has_other_gap_subfields
        || has_search_or_metagraph
        || has_intro_roots;
    let mixed_decision_and_result_hash = if has_mixed_root {
        let all_null_data = root.values().all(Value::is_null);
        let decision = if all_null_data && !errors.is_empty() {
            ReceiptDecision::Deny
        } else if partial || !errors.is_empty() {
            ReceiptDecision::PartialAllow
        } else {
            ReceiptDecision::Allow
        };
        let result_hash_opt = serde_to_gap_json(&Value::Object(root.clone()), 0)
            .ok()
            .and_then(|data_gap| {
                let errs_val = if errors.is_empty() {
                    Value::Null
                } else {
                    serde_json::to_value(&errors).unwrap_or(Value::Null)
                };
                serde_to_gap_json(&errs_val, 0)
                    .ok()
                    .and_then(|errs_gap| {
                        canonical_receipt_result_hash(&data_gap, Some(&errs_gap)).ok()
                    })
                    .map(|bytes| hex_encode(&bytes))
            });
        Some((decision, result_hash_opt))
    } else {
        None
    };
    let extra_merge = PipelineReceiptExtraMerge {
        branches: &branch_bindings,
        taint: TaintSummary {
            untrusted_input: branch_untrusted || builtin_untrusted,
            sensitive_access: branch_sensitive,
            side_effect: false,
        },
        peer_receipts: &branch_peer_receipts,
        decision_and_result_hash: mixed_decision_and_result_hash,
    };

    if !pipe.is_mutation
        && !state.receipt_config.sync_read_receipts
        && req.request_receipt
        && state.receipt_config.receipts_enabled
    {
        if let Some(seq_hook) = state.audit_sequencer.as_deref()
            && let Some(mut subject_template) = pending_subject
        {
            if has_mixed_root {
                let _ = merge_extra_into_receipt_subject(&mut subject_template, &extra_merge);
            }
            let receipt_id = receipt
                .as_ref()
                .and_then(|r| r.get("receiptId").and_then(Value::as_str))
                .map_or_else(
                    || format!("urn:uuid:{}", uuid::Uuid::now_v7()),
                    str::to_owned,
                );
            let pending_uri = format!("gap://receipts/{receipt_id}");
            let mut details_val = json!({
                "requestId": req.request_id,
                "planHash": subject_template.plan_hash,
                "argsHash": subject_template.args_hash,
                "resultHash": subject_template.result_hash,
            });
            if pipe_res.per_key_fallback_used
                && let Some(obj) = details_val.as_object_mut()
            {
                obj.insert("per_key_fallback_used".to_owned(), Value::Bool(true));
            }
            let details_json = details_val.to_string();
            match seq_hook.append_standard_async(
                &req.principal.tenant,
                subject_template.actor_chain.clone(),
                "gap.pipeline",
                "gap.pipeline",
                subject_template.decision.as_str(),
                &details_json,
                &req.request_id,
                &subject_template.plan_hash,
                &pending_uri,
                pipe_res.task_id.clone(),
            ) {
                Ok(pending) => {
                    if let Some(signing_key) = state.receipt_config.signing_key.as_ref() {
                        seq_hook.register_async_receipt_spec(
                            &req.principal.tenant,
                            &pending.receipt_id,
                            crate::app::AsyncReceiptSpec {
                                issuer: state.receipt_config.issuer.clone(),
                                verification_method: state
                                    .receipt_config
                                    .verification_method
                                    .clone(),
                                key_id: state.receipt_config.key_id.clone(),
                                pseudonymous_chain_id: state.receipt_config.pseudonymous_chain_id,
                                anchor_v2_enabled: state.receipt_config.anchor_v2_enabled,
                                signing_key: signing_key.clone(),
                                subject_template,
                            },
                        );
                    }
                    match pending.to_json_string().and_then(|jcs| {
                        serde_json::from_str::<Value>(&jcs)
                            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))
                    }) {
                        Ok(val) => {
                            receipt = Some(val);
                        }
                        Err(err) => {
                            receipt = None;
                            errors.push(GraphqlError::from(err));
                        }
                    }
                }
                Err(err) => {
                    receipt = None;
                    errors.push(GraphqlError::from(err));
                }
            }
        } else {
            receipt = None;
        }
    }

    // Align `auditChainCommitment`, attach `AuditAnchorV2` if enabled, re-sign, and verify fail-closed (`REC-004`, `REC-008`).
    if let Err(err) = finalize_pipeline_receipt_with_extra(
        &mut receipt,
        &state.receipt_config,
        state.audit_sequencer.as_deref(),
        &req.principal.tenant,
        state.clock.now_timestamp(),
        None,
        has_mixed_root.then_some(&extra_merge),
    ) {
        receipt = None;
        errors.push(GraphqlError::from(err));
    }
    partial = pipeline_result_partial(&pipe_res, non_pipeline_populated, !errors.is_empty());

    ExecResponse {
        data: Some(Value::Object(root)),
        errors,
        extensions: GapExtensions {
            generation,
            cost: CostSummary {
                planned: planned_cost,
                actual: actual_cost,
            },
            partial,
            receipt,
            provenance,
        },
    }
}

fn strip_pipeline_from_gap_subselections_rec(
    selections: &mut Vec<Selection>,
    pipe_field_name: &str,
    vars: &Map<String, Value>,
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
                if f.name.as_str() != pipe_field_name {
                    kept.push(sel);
                }
            }
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                let inline_mut = inline.make_mut();
                strip_pipeline_from_gap_subselections_rec(
                    &mut inline_mut.selection_set.selections,
                    pipe_field_name,
                    vars,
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

fn filter_builtin_non_pipeline_selections_rec(
    selections: &mut Vec<Selection>,
    pipe_field_name: &str,
    vars: &Map<String, Value>,
    fragments_to_clean: &mut BTreeSet<String>,
    gap_fragments_to_clean: &mut BTreeSet<String>,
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
                if fname == "gap" {
                    let f_mut = f.make_mut();
                    strip_pipeline_from_gap_subselections_rec(
                        &mut f_mut.selection_set.selections,
                        pipe_field_name,
                        vars,
                        gap_fragments_to_clean,
                        empty_fragments,
                    );
                    if !f_mut.selection_set.selections.is_empty() {
                        kept.push(sel);
                    }
                } else if matches!(fname, "__search" | "__metaGraph") {
                    kept.push(sel);
                }
            }
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                let inline_mut = inline.make_mut();
                filter_builtin_non_pipeline_selections_rec(
                    &mut inline_mut.selection_set.selections,
                    pipe_field_name,
                    vars,
                    fragments_to_clean,
                    gap_fragments_to_clean,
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

fn strip_pipeline_subfield_for_builtin(
    validated: &ValidatedOperation,
    pipe_field_name: &str,
    vars: &Map<String, Value>,
) -> Option<ValidatedOperation> {
    let mut doc = (*validated.document).clone();
    let op_name = validated.operation_name.as_deref();
    let mut frags_to_clean = BTreeSet::new();
    let mut gap_frags_to_clean = BTreeSet::new();
    let mut empty_frags = BTreeSet::new();
    {
        let op_node = match op_name {
            None => doc.operations.anonymous.as_mut(),
            Some(name) => doc.operations.named.get_mut(name),
        }?;
        filter_builtin_non_pipeline_selections_rec(
            &mut op_node.make_mut().selection_set.selections,
            pipe_field_name,
            vars,
            &mut frags_to_clean,
            &mut gap_frags_to_clean,
            &empty_frags,
        );
    }
    if !frags_to_clean.is_empty() || !gap_frags_to_clean.is_empty() {
        let mut visited_root = BTreeSet::new();
        let mut visited_gap = BTreeSet::new();
        let mut root_pending: std::collections::VecDeque<String> =
            frags_to_clean.into_iter().collect();
        let mut gap_pending: std::collections::VecDeque<String> =
            gap_frags_to_clean.into_iter().collect();

        while !root_pending.is_empty() || !gap_pending.is_empty() {
            while let Some(fname) = root_pending.pop_front() {
                if !visited_root.insert(fname.clone()) {
                    continue;
                }
                if let Some(frag_node) = doc.fragments.get_mut(fname.as_str()) {
                    let frag = frag_node.make_mut();
                    if !selection_directives_included(&frag.directives, vars) {
                        empty_frags.insert(fname);
                        continue;
                    }
                    let mut nested_root = BTreeSet::new();
                    let mut nested_gap = BTreeSet::new();
                    filter_builtin_non_pipeline_selections_rec(
                        &mut frag.selection_set.selections,
                        pipe_field_name,
                        vars,
                        &mut nested_root,
                        &mut nested_gap,
                        &empty_frags,
                    );
                    if frag.selection_set.selections.is_empty() {
                        empty_frags.insert(fname);
                    }
                    for next_root in nested_root {
                        if !visited_root.contains(&next_root) {
                            root_pending.push_back(next_root);
                        }
                    }
                    for next_gap in nested_gap {
                        if !visited_gap.contains(&next_gap) {
                            gap_pending.push_back(next_gap);
                        }
                    }
                }
            }
            while let Some(fname) = gap_pending.pop_front() {
                if !visited_gap.insert(fname.clone()) {
                    continue;
                }
                if let Some(frag_node) = doc.fragments.get_mut(fname.as_str()) {
                    let frag = frag_node.make_mut();
                    if !selection_directives_included(&frag.directives, vars) {
                        empty_frags.insert(fname);
                        continue;
                    }
                    let mut nested_gap = BTreeSet::new();
                    strip_pipeline_from_gap_subselections_rec(
                        &mut frag.selection_set.selections,
                        pipe_field_name,
                        vars,
                        &mut nested_gap,
                        &empty_frags,
                    );
                    if frag.selection_set.selections.is_empty() {
                        empty_frags.insert(fname);
                    }
                    for next_gap in nested_gap {
                        if !visited_gap.contains(&next_gap) {
                            gap_pending.push_back(next_gap);
                        }
                    }
                }
            }
        }

        let mut emptiness_changed = !empty_frags.is_empty();
        while emptiness_changed {
            emptiness_changed = false;
            for fname in &visited_gap {
                if empty_frags.contains(fname) {
                    continue;
                }
                if let Some(frag_node) = doc.fragments.get_mut(fname.as_str()) {
                    let frag = frag_node.make_mut();
                    let mut ignored_gap = BTreeSet::new();
                    strip_pipeline_from_gap_subselections_rec(
                        &mut frag.selection_set.selections,
                        pipe_field_name,
                        vars,
                        &mut ignored_gap,
                        &empty_frags,
                    );
                    if frag.selection_set.selections.is_empty() && empty_frags.insert(fname.clone())
                    {
                        emptiness_changed = true;
                    }
                }
            }
            for fname in &visited_root {
                if empty_frags.contains(fname) {
                    continue;
                }
                if let Some(frag_node) = doc.fragments.get_mut(fname.as_str()) {
                    let frag = frag_node.make_mut();
                    let mut ignored_root = BTreeSet::new();
                    let mut ignored_gap = BTreeSet::new();
                    filter_builtin_non_pipeline_selections_rec(
                        &mut frag.selection_set.selections,
                        pipe_field_name,
                        vars,
                        &mut ignored_root,
                        &mut ignored_gap,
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
            filter_builtin_non_pipeline_selections_rec(
                &mut op_node.make_mut().selection_set.selections,
                pipe_field_name,
                vars,
                &mut BTreeSet::new(),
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

/// Applies field-level `PlanAuthzReport` nulling/PII masking (`SEC-023`, `RUN-061`) to a standard
/// query [`ExecResponse`] without leaking Cedar determining policy IDs.
pub fn apply_authz_report_to_response(report: Option<&PlanAuthzReport>, resp: &mut ExecResponse) {
    let Some(report) = report else {
        return;
    };
    if report.redaction_map.is_empty()
        && report
            .field_decisions
            .iter()
            .all(|d| d.outcome == FieldDecisionOutcome::Allowed)
    {
        return;
    }

    if let Some(fail_fd) = report
        .field_decisions
        .iter()
        .find(|fd| fd.outcome == FieldDecisionOutcome::FailWhole)
    {
        resp.data = None;
        if let Some(ref err) = fail_fd.client_error {
            resp.errors.push(GraphqlError::from(err.clone()));
        }
        refresh_response_partial(resp, false);
        return;
    }

    if let Some(ref mut data) = resp.data {
        for fd in &report.field_decisions {
            if fd.outcome == FieldDecisionOutcome::RedactedPii {
                let _ = set_path_value(data, &fd.path, Value::String("***".to_owned()));
            }
        }
        for fd in &report.field_decisions {
            if fd.outcome == FieldDecisionOutcome::NullWithError {
                let _ = set_path_value(data, &fd.path, Value::Null);
                if let Some(ref err) = fd.client_error {
                    resp.errors.push(GraphqlError::from(err.clone()));
                }
            }
        }
    } else {
        for fd in &report.field_decisions {
            if fd.outcome == FieldDecisionOutcome::NullWithError
                && let Some(ref err) = fd.client_error
            {
                resp.errors.push(GraphqlError::from(err.clone()));
            }
        }
    }
    refresh_response_partial(resp, false);
}

/// Applies field-level `AuthzOutcome` nulling/PII masking (`SEC-021`, `SEC-023`, `SEC-111`, `RUN-061`)
/// using alias-aware `response_path` and polymorphic runtime `__typename` matching when available.
pub fn apply_authz_outcome_to_response(
    outcome: &AuthzOutcome,
    schema: &apollo_compiler::Schema,
    resp: &mut ExecResponse,
) {
    apply_authz_outcome_to_response_with_raw(outcome, schema, None, resp);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentNullOutcome {
    Changed,
    MismatchedTypename,
    Missing,
}

fn apply_authz_outcome_to_response_with_raw(
    outcome: &AuthzOutcome,
    schema: &apollo_compiler::Schema,
    raw_data: Option<&Value>,
    resp: &mut ExecResponse,
) {
    let Some(ref report) = outcome.report else {
        return;
    };
    if outcome.surface_fields.len() != report.field_decisions.len() {
        apply_authz_report_to_response(Some(report), resp);
        return;
    }
    if report.redaction_map.is_empty()
        && report
            .field_decisions
            .iter()
            .all(|d| d.outcome == FieldDecisionOutcome::Allowed)
    {
        return;
    }

    if let Some(fail_fd) = report
        .field_decisions
        .iter()
        .find(|fd| fd.outcome == FieldDecisionOutcome::FailWhole)
    {
        resp.data = None;
        if let Some(ref err) = fail_fd.client_error {
            resp.errors.push(GraphqlError::from(err.clone()));
        }
        refresh_response_partial(resp, false);
        return;
    }

    if let Some(ref mut data) = resp.data {
        // Apply RedactedPii before NullWithError so a less-strict PII mask can never overwrite
        // a NullWithError decision on a polymorphic selection lacking `__typename`.
        for (fd, meta) in report
            .field_decisions
            .iter()
            .zip(outcome.surface_fields.iter())
        {
            if !meta.included {
                continue;
            }
            if fd.outcome == FieldDecisionOutcome::RedactedPii {
                let _ = set_surface_path_segments(
                    data,
                    raw_data,
                    &meta.segments,
                    schema,
                    &Value::String("***".to_owned()),
                );
            }
        }
        let mut emitted_null_err_keys: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
        for (fd, meta) in report
            .field_decisions
            .iter()
            .zip(outcome.surface_fields.iter())
        {
            if !meta.included {
                continue;
            }
            if fd.outcome == FieldDecisionOutcome::NullWithError {
                let seg_outcome =
                    set_surface_path_segments(data, raw_data, &meta.segments, schema, &Value::Null);
                if seg_outcome != SegmentNullOutcome::MismatchedTypename
                    && let Some(ref err) = fd.client_error
                    && emitted_null_err_keys.insert((
                        meta.response_path.as_str(),
                        meta.type_name.as_str(),
                        meta.field_name.as_str(),
                    ))
                {
                    resp.errors.push(GraphqlError::from(err.clone()));
                }
            }
        }
    } else {
        let mut emitted_null_err_keys: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
        for (fd, meta) in report
            .field_decisions
            .iter()
            .zip(outcome.surface_fields.iter())
        {
            if meta.included
                && fd.outcome == FieldDecisionOutcome::NullWithError
                && let Some(ref err) = fd.client_error
                && emitted_null_err_keys.insert((
                    meta.response_path.as_str(),
                    meta.type_name.as_str(),
                    meta.field_name.as_str(),
                ))
            {
                resp.errors.push(GraphqlError::from(err.clone()));
            }
        }
    }
    refresh_response_partial(resp, false);
}

fn set_surface_path_segments(
    cur: &mut Value,
    raw_cur: Option<&Value>,
    segments: &[SurfacePathSegment],
    schema: &apollo_compiler::Schema,
    new_val: &Value,
) -> SegmentNullOutcome {
    let Some((head, tail)) = segments.split_first() else {
        return SegmentNullOutcome::Missing;
    };
    match cur {
        Value::Array(items) => {
            let raw_items = raw_cur.and_then(Value::as_array);
            let mut saw_changed = false;
            let mut saw_mismatch = false;
            for (idx, item) in items.iter_mut().enumerate() {
                match set_surface_path_segments(
                    item,
                    raw_items.and_then(|arr| arr.get(idx)),
                    segments,
                    schema,
                    new_val,
                ) {
                    SegmentNullOutcome::Changed => saw_changed = true,
                    SegmentNullOutcome::MismatchedTypename => saw_mismatch = true,
                    SegmentNullOutcome::Missing => {}
                }
            }
            if saw_changed {
                SegmentNullOutcome::Changed
            } else if saw_mismatch {
                SegmentNullOutcome::MismatchedTypename
            } else {
                SegmentNullOutcome::Missing
            }
        }
        Value::Object(map) => {
            let raw_map = raw_cur.and_then(Value::as_object);
            if let Some(Value::String(rt_typename)) = raw_map
                .and_then(|rm| rm.get("__typename"))
                .or_else(|| map.get("__typename"))
                && matches!(
                    schema.types.get(rt_typename.as_str()),
                    Some(ExtendedType::Object(_))
                )
                && !schema_type_matches(schema, &head.parent_type, rt_typename)
            {
                return SegmentNullOutcome::MismatchedTypename;
            }
            if tail.is_empty() {
                if map.contains_key(&head.response_key) {
                    map.insert(head.response_key.clone(), new_val.clone());
                    return SegmentNullOutcome::Changed;
                }
                SegmentNullOutcome::Missing
            } else if let Some(child) = map.get_mut(&head.response_key) {
                set_surface_path_segments(
                    child,
                    raw_map.and_then(|rm| rm.get(&head.response_key)),
                    tail,
                    schema,
                    new_val,
                )
            } else {
                SegmentNullOutcome::Missing
            }
        }
        _ => SegmentNullOutcome::Missing,
    }
}

fn set_path_value(root: &mut Value, path: &str, new_val: Value) -> bool {
    let segments: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return false;
    }
    set_path_segments(root, &segments, &new_val)
}

fn set_path_segments(cur: &mut Value, segments: &[&str], new_val: &Value) -> bool {
    let Some((head, tail)) = segments.split_first() else {
        return false;
    };
    match cur {
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                if set_path_segments(item, segments, new_val) {
                    changed = true;
                }
            }
            changed
        }
        Value::Object(map) => {
            if tail.is_empty() {
                if map.contains_key(*head) {
                    map.insert((*head).to_owned(), new_val.clone());
                    return true;
                }
                false
            } else if let Some(child) = map.get_mut(*head) {
                set_path_segments(child, tail, new_val)
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Attaches a signed W3C VC v2.0 `GapExecutionReceipt` or `PendingReceipt` (`REC-001`..`REC-008`)
/// onto a standard query / direct mutation [`ExecResponse`] when requested.
pub fn attach_standard_receipt(
    state: &AppState,
    req: &ExecStageRequest,
    resp: &mut ExecResponse,
    is_mutation: bool,
    peer_receipts: &[GapPeerReceipt],
) {
    attach_standard_receipt_with_extra(
        state,
        req,
        resp,
        is_mutation,
        peer_receipts,
        None,
        &[],
        TaintSummary::default(),
        &[],
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn attach_standard_receipt_with_extra(
    state: &AppState,
    req: &ExecStageRequest,
    resp: &mut ExecResponse,
    is_mutation: bool,
    peer_receipts: &[GapPeerReceipt],
    executed_branches: Option<&[ReceiptBranchBinding]>,
    extra_branches: &[ReceiptBranchBinding],
    extra_taint: TaintSummary,
    extra_sub_receipts: &[SubReceiptRef],
) {
    if !req.request_receipt
        || !state.receipt_config.receipts_enabled
        || resp.extensions.receipt.is_some()
    {
        return;
    }
    let mut branches = match executed_branches {
        Some(exec_branches) => exec_branches.to_vec(),
        None => Vec::new(),
    };
    if !extra_branches.is_empty() {
        branches.extend(extra_branches.iter().cloned());
    }
    if branches.is_empty() {
        let bsh = hex_encode(&req.snapshot.branch_set_hash);
        branches.push(ReceiptBranchBinding {
            branch_uid: "00000000-0000-0000-0000-000000000000".to_owned(),
            branch_id: "gap".to_owned(),
            trust_tier: "T0".to_owned(),
            spec_hash: bsh.clone(),
            pinned_desc_hash: bsh.clone(),
            operation_id: req
                .operation_name
                .clone()
                .unwrap_or_else(|| "gap.builtin".to_owned()),
            operation_desc_hash: bsh,
        });
    }
    let branch_sensitive = executed_branches.is_some_and(|exec_branches| {
        executed_plan_touches_sensitive(
            &req.snapshot,
            &req.cached_plan.plan.root,
            exec_branches,
            &req.variables,
            &req.authz_outcome,
            resp.data.as_ref(),
        )
    });
    let sensitive_access = extra_taint.sensitive_access
        || branch_sensitive
        || redaction_present_in_data(&req.authz_outcome, &req.snapshot.schema, resp.data.as_ref());
    let taint_summary = TaintSummary {
        untrusted_input: extra_taint.untrusted_input
            || branches
                .iter()
                .any(|b| b.trust_tier == "T1" || b.trust_tier == "T2")
            || resp
                .extensions
                .provenance
                .iter()
                .any(|p| p.trust == "T1" || p.trust == "T2"),
        sensitive_access,
        side_effect: is_mutation || extra_taint.side_effect,
    };
    match build_and_sign_receipt(
        state,
        req,
        resp,
        ReceiptInputs {
            is_mutation,
            branches,
            taint_summary,
            approval_proof_ref: None,
            peer_receipts,
            extra_sub_receipts,
        },
    ) {
        Ok(receipt) => resp.extensions.receipt = receipt,
        Err(err) => {
            resp.extensions.receipt = None;
            resp.errors.push(GraphqlError::from(err));
            refresh_response_partial(resp, resp.extensions.partial);
        }
    }
}

struct ReceiptInputs<'a> {
    is_mutation: bool,
    branches: Vec<ReceiptBranchBinding>,
    taint_summary: TaintSummary,
    approval_proof_ref: Option<ApprovalProofRef>,
    peer_receipts: &'a [GapPeerReceipt],
    extra_sub_receipts: &'a [SubReceiptRef],
}

fn build_and_sign_receipt(
    state: &AppState,
    req: &ExecStageRequest,
    resp: &ExecResponse,
    inputs: ReceiptInputs<'_>,
) -> GapResult<Option<Value>> {
    let ReceiptInputs {
        is_mutation,
        mut branches,
        taint_summary,
        approval_proof_ref,
        peer_receipts,
        extra_sub_receipts,
    } = inputs;
    if !state.receipt_config.receipts_enabled {
        return Ok(None);
    }
    let plan_hash_hex = plan_hash(&req.cached_plan.plan);
    let tenant = &req.principal.tenant;
    let actor_chain =
        build_pseudonymous_actor_chain(&req.principal, &state.receipt_config.tenant_salt);
    let op_label =
        req.operation_name
            .as_deref()
            .unwrap_or(if is_mutation { "mutation" } else { "query" });

    let all_null_data = resp.data.as_ref().is_none_or(|d| {
        d.is_null()
            || d.as_object()
                .is_some_and(|m| m.values().all(Value::is_null))
    });
    let decision = if all_null_data && !resp.errors.is_empty() {
        ReceiptDecision::Deny
    } else if resp.extensions.partial || !resp.errors.is_empty() {
        ReceiptDecision::PartialAllow
    } else {
        ReceiptDecision::Allow
    };

    let Ok(args_gap) = serde_to_gap_json(&Value::Object(req.variables.clone()), 0) else {
        return Ok(None);
    };
    let Ok(args_hash_bytes) = canonical_receipt_args_hash(op_label, &args_gap) else {
        return Ok(None);
    };
    let args_hash = hex_encode(&args_hash_bytes);
    let Ok(data_gap) = serde_to_gap_json(resp.data.as_ref().unwrap_or(&Value::Null), 0) else {
        return Ok(None);
    };
    let errs_val = if resp.errors.is_empty() {
        Value::Null
    } else {
        serde_json::to_value(&resp.errors).unwrap_or(Value::Null)
    };
    let Ok(errs_gap) = serde_to_gap_json(&errs_val, 0) else {
        return Ok(None);
    };
    let Ok(result_hash_bytes) = canonical_receipt_result_hash(&data_gap, Some(&errs_gap)) else {
        return Ok(None);
    };
    let result_hash = hex_encode(&result_hash_bytes);

    let details_json = json!({
        "requestId": req.request_id,
        "planHash": plan_hash_hex,
        "argsHash": args_hash,
        "resultHash": result_hash,
    })
    .to_string();

    branches.sort_by(|a, b| {
        a.branch_id
            .cmp(&b.branch_id)
            .then_with(|| a.operation_id.cmp(&b.operation_id))
    });
    branches.dedup_by(|a, b| a.branch_id == b.branch_id && a.operation_id == b.operation_id);

    let policy_version_hex = req.policy.as_ref().map_or_else(
        || hex_encode(&[0_u8; 32]),
        |p| p.policy_version_hex().to_owned(),
    );
    let policy_version_u64 = req
        .policy
        .as_ref()
        .map_or(req.snapshot.policy_version, |p| p.policy_version_u64());
    let branch_set_hash = hex_encode(&req.snapshot.branch_set_hash);
    let mut merged_subs = map_peer_receipts_to_sub_receipts(peer_receipts).unwrap_or_default();
    if !extra_sub_receipts.is_empty() {
        merged_subs.extend(extra_sub_receipts.iter().cloned());
        merged_subs.sort_by(|a, b| {
            a.peer_node_id
                .cmp(&b.peer_node_id)
                .then_with(|| a.peer_spec_hash.cmp(&b.peer_spec_hash))
                .then_with(|| a.peer_result_hash.cmp(&b.peer_result_hash))
        });
        merged_subs.dedup();
    }
    let sub_receipts = (!merged_subs.is_empty()).then_some(merged_subs);

    // `REC-007`: Standard reads with `!sync_read_receipts` emit `PendingReceipt` immediately
    // on the `BATCHED_ASYNC` lane only after the sequencer accepts the record (`StoreError::Busy`
    // must propagate rather than synthesizing a dangling unpersisted `gap://receipts/...` URI).
    if !is_mutation && !state.receipt_config.sync_read_receipts {
        let Some(ref seq_hook) = state.audit_sequencer else {
            return Ok(None);
        };
        let receipt_id = format!("urn:uuid:{}", uuid::Uuid::now_v7());
        let pending_uri = format!("gap://receipts/{receipt_id}");
        let pending = seq_hook.append_standard_async(
            tenant,
            actor_chain.clone(),
            op_label,
            op_label,
            decision.as_str(),
            &details_json,
            &req.request_id,
            &plan_hash_hex,
            &pending_uri,
            None,
        )?;
        if let Some(signing_key) = state.receipt_config.signing_key.as_ref() {
            let subject_template = ReceiptCredentialSubject {
                id: format!("urn:gap:exec:{}", req.request_id),
                audit_chain_commitment: String::new(),
                request_id: req.request_id.clone(),
                snapshot_generation: req.snapshot.generation,
                branch_set_hash,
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
                audit_seq: 0,
                audit_prev_hash: String::new(),
                audit_record_hash: String::new(),
                anchor_proof: None,
                sub_receipts,
            };
            seq_hook.register_async_receipt_spec(
                tenant,
                &pending.receipt_id,
                crate::app::AsyncReceiptSpec {
                    issuer: state.receipt_config.issuer.clone(),
                    verification_method: state.receipt_config.verification_method.clone(),
                    key_id: state.receipt_config.key_id.clone(),
                    pseudonymous_chain_id: state.receipt_config.pseudonymous_chain_id,
                    anchor_v2_enabled: state.receipt_config.anchor_v2_enabled,
                    signing_key: signing_key.clone(),
                    subject_template,
                },
            );
        }
        let jcs = pending.to_json_string()?;
        let val = serde_json::from_str(&jcs)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        return Ok(Some(val));
    }

    let Some(signing_key) = state.receipt_config.signing_key.as_ref() else {
        return Ok(None);
    };
    let Some(seq_hook) = state.audit_sequencer.as_deref() else {
        return Ok(None);
    };

    let audit_meta = if is_mutation {
        seq_hook.append_privileged(
            tenant,
            actor_chain.clone(),
            op_label,
            op_label,
            decision.as_str(),
            &details_json,
        )?
    } else {
        seq_hook.append_sync_read_receipt(
            tenant,
            actor_chain.clone(),
            op_label,
            op_label,
            decision.as_str(),
            &details_json,
        )?
    };

    let anchor_proof = if state.receipt_config.anchor_v2_enabled {
        match seq_hook.maybe_anchor_and_inclusion_proof(
            tenant,
            audit_meta.seq,
            signing_key,
            &state.receipt_config.key_id,
            state.receipt_config.pseudonymous_chain_id,
        ) {
            Ok(proof) => proof,
            Err(err) => {
                tracing::warn!(
                    seq = audit_meta.seq,
                    error = %err,
                    "failed to attach AuditAnchorV2 proof to standard receipt"
                );
                None
            }
        }
    } else {
        None
    };

    let subject = ReceiptCredentialSubject {
        id: format!("urn:gap:exec:{}", req.request_id),
        audit_chain_commitment: audit_meta.chain_commitment_hex,
        request_id: req.request_id.clone(),
        snapshot_generation: req.snapshot.generation,
        branch_set_hash,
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
        sub_receipts,
    };

    let signed = sign_execution_receipt(
        UnsignedExecutionReceipt {
            id: None,
            issuer: state.receipt_config.issuer.clone(),
            valid_from: state.clock.now_timestamp(),
            credential_subject: subject,
        },
        signing_key,
        &state.receipt_config.verification_method,
        state.clock.now_timestamp(),
        None,
    )?;
    let jcs = signed.to_json_string()?;
    let val = serde_json::from_str(&jcs)
        .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
    Ok(Some(val))
}

fn type_classification(schema: &apollo_compiler::Schema, type_name: &str) -> FieldClassification {
    let directives = match schema.types.get(type_name) {
        Some(ExtendedType::Object(obj)) => &obj.directives,
        Some(ExtendedType::Interface(iface)) => &iface.directives,
        Some(ExtendedType::Union(u)) => &u.directives,
        _ => return FieldClassification::Normal,
    };
    if directives.iter().any(|d| d.name.as_str() == "pii") {
        return FieldClassification::Pii;
    }
    if directives.iter().any(|d| d.name.as_str() == "auth") {
        return FieldClassification::Confidential;
    }
    FieldClassification::Normal
}

fn field_and_return_type_is_sensitive(
    schema: &apollo_compiler::Schema,
    fd: &apollo_compiler::Node<FieldDefinition>,
) -> bool {
    field_classification(fd) != FieldClassification::Normal
        || type_classification(schema, fd.ty.inner_named_type().as_str())
            != FieldClassification::Normal
}

fn branch_op_identity(
    snapshot: &Snapshot,
    branch_uid: BranchUid,
    branch_slug: &gap_core::ids::BranchId,
    op_name: &str,
) -> (String, String) {
    if let Some(bd) = snapshot.branches.get(&branch_uid) {
        let op_id = bd
            .operations
            .iter()
            .find(|o| o.id.name() == op_name || o.id.as_str() == op_name)
            .map_or_else(
                || format!("{}.{op_name}", branch_slug.as_str()),
                |o| o.id.as_str().to_owned(),
            );
        (bd.id.as_str().to_owned(), op_id)
    } else {
        (
            branch_slug.as_str().to_owned(),
            format!("{}.{op_name}", branch_slug.as_str()),
        )
    }
}

fn extract_values_at_response_path<'a>(
    root: Option<&'a Value>,
    path_keys: &[String],
) -> Vec<&'a Value> {
    let Some(r) = root else {
        return Vec::new();
    };
    let mut cur = vec![r];
    for key in path_keys {
        let mut next = Vec::new();
        for v in cur {
            match v {
                Value::Object(map) => {
                    if let Some(child) = map.get(key) {
                        match child {
                            Value::Array(items) => {
                                for item in items {
                                    if !item.is_null() {
                                        next.push(item);
                                    }
                                }
                            }
                            other if !other.is_null() => next.push(other),
                            _ => {}
                        }
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        if let Value::Object(map) = item
                            && let Some(child) = map.get(key)
                        {
                            match child {
                                Value::Array(sub) => {
                                    for s in sub {
                                        if !s.is_null() {
                                            next.push(s);
                                        }
                                    }
                                }
                                other if !other.is_null() => next.push(other),
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        cur = next;
        if cur.is_empty() {
            break;
        }
    }
    cur
}

fn values_match_schema_type(
    schema: &apollo_compiler::Schema,
    values: &[&Value],
    candidate_ty: &str,
) -> bool {
    let mut saw_typed_obj = false;
    for v in values {
        if let Value::Object(map) = v {
            if let Some(Value::String(rt)) = map.get("__typename")
                && matches!(schema.types.get(rt.as_str()), Some(ExtendedType::Object(_)))
            {
                saw_typed_obj = true;
                if schema_type_matches(schema, candidate_ty, rt) {
                    return true;
                }
            } else {
                // Object without `__typename` cannot be ruled out by runtime type tag.
                return true;
            }
        }
    }
    !saw_typed_obj
}

fn schema_type_field_matches<'a>(
    schema: &'a apollo_compiler::Schema,
    parent_type: &'a str,
    field_name: &str,
) -> Vec<(&'a str, &'a apollo_compiler::Node<FieldDefinition>)> {
    let mut out = Vec::new();
    match schema.types.get(parent_type) {
        Some(ExtendedType::Object(obj)) => {
            if let Some(fd) = obj.fields.get(field_name) {
                out.push((parent_type, &**fd));
            }
        }
        Some(ExtendedType::Interface(iface)) => {
            if let Some(fd) = iface.fields.get(field_name) {
                out.push((parent_type, &**fd));
            }
            for (tname, ext) in &schema.types {
                if let ExtendedType::Object(obj) = ext
                    && obj
                        .implements_interfaces
                        .iter()
                        .any(|i| i.as_str() == parent_type)
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    out.push((tname.as_str(), &**fd));
                }
            }
        }
        Some(ExtendedType::Union(u)) => {
            for member in &u.members {
                if let Some(ExtendedType::Object(obj)) = schema.types.get(member.name.as_str())
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    out.push((member.name.as_str(), &**fd));
                }
            }
        }
        _ => {}
    }
    out
}

fn is_surface_field_denied(
    authz_outcome: &AuthzOutcome,
    path_keys: &[String],
    owner_type: &str,
    field_name: &str,
) -> bool {
    let Some(ref report) = authz_outcome.report else {
        return false;
    };
    if authz_outcome.surface_fields.len() != report.field_decisions.len() {
        return false;
    }
    for (fd, meta) in report
        .field_decisions
        .iter()
        .zip(authz_outcome.surface_fields.iter())
    {
        if !meta.included
            || meta.type_name != owner_type
            || meta.field_name != field_name
            || meta.segments.len() != path_keys.len()
        {
            continue;
        }
        let path_matches = meta
            .segments
            .iter()
            .zip(path_keys.iter())
            .all(|(seg, key)| seg.response_key == *key);
        if path_matches
            && matches!(
                fd.outcome,
                FieldDecisionOutcome::NullWithError | FieldDecisionOutcome::FailWhole
            )
        {
            return true;
        }
    }
    false
}

fn surface_path_present_in_data(
    cur: Option<&Value>,
    segments: &[SurfacePathSegment],
    schema: &apollo_compiler::Schema,
) -> bool {
    let Some(val) = cur else {
        return false;
    };
    let Some((head, tail)) = segments.split_first() else {
        return false;
    };
    match val {
        Value::Array(items) => items
            .iter()
            .any(|item| surface_path_present_in_data(Some(item), segments, schema)),
        Value::Object(map) => {
            if let Some(Value::String(rt_typename)) = map.get("__typename")
                && matches!(
                    schema.types.get(rt_typename.as_str()),
                    Some(ExtendedType::Object(_))
                )
                && !schema_type_matches(schema, &head.parent_type, rt_typename)
            {
                return false;
            }
            let Some(child) = map.get(&head.response_key) else {
                return false;
            };
            if tail.is_empty() {
                !child.is_null()
            } else {
                surface_path_present_in_data(Some(child), tail, schema)
            }
        }
        _ => false,
    }
}

fn redaction_present_in_data(
    authz_outcome: &AuthzOutcome,
    schema: &apollo_compiler::Schema,
    resp_data: Option<&Value>,
) -> bool {
    let Some(ref report) = authz_outcome.report else {
        return false;
    };
    if authz_outcome.surface_fields.len() != report.field_decisions.len() {
        return resp_data.is_some()
            && report
                .field_decisions
                .iter()
                .any(|d| d.outcome == FieldDecisionOutcome::RedactedPii);
    }
    report
        .field_decisions
        .iter()
        .zip(authz_outcome.surface_fields.iter())
        .any(|(fd, meta)| {
            meta.included
                && fd.outcome == FieldDecisionOutcome::RedactedPii
                && surface_path_present_in_data(resp_data, &meta.segments, schema)
        })
}

#[allow(clippy::too_many_arguments)]
fn selection_fields_executed_touch_sensitive(
    snapshot: &Snapshot,
    parent_type: &str,
    selections: &[SelectionField],
    executed_ops: &BTreeSet<(String, String)>,
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
    path_keys: &[String],
    resp_data: Option<&Value>,
) -> bool {
    let cur_values = extract_values_at_response_path(resp_data, path_keys);
    for sel in selections {
        if sel.name == "__typename" {
            continue;
        }
        if !eval_directives_included(&sel.directives, vars).unwrap_or(true) {
            continue;
        }
        let lookup_parent = sel.type_condition.as_deref().unwrap_or(parent_type);
        if let Some(ref tc) = sel.type_condition
            && !cur_values.is_empty()
            && !values_match_schema_type(&snapshot.schema, &cur_values, tc)
        {
            continue;
        }
        let mut child_path = path_keys.to_vec();
        child_path.push(sel.response_key().to_owned());

        let matches = schema_type_field_matches(&snapshot.schema, lookup_parent, &sel.name);
        for (owner_ty, fd) in matches {
            if !cur_values.is_empty()
                && !values_match_schema_type(&snapshot.schema, &cur_values, owner_ty)
            {
                continue;
            }
            if is_surface_field_denied(authz_outcome, &child_path, owner_ty, &sel.name) {
                continue;
            }
            if let Some(edge) = snapshot.joins.lookup(owner_ty, &sel.name)
                && !executed_ops.contains(&(
                    edge.target_operation.branch().as_str().to_owned(),
                    edge.target_operation.as_str().to_owned(),
                ))
            {
                continue;
            }
            if type_classification(&snapshot.schema, owner_ty) != FieldClassification::Normal
                || field_and_return_type_is_sensitive(&snapshot.schema, fd)
            {
                return true;
            }
            if !sel.children.is_empty()
                && selection_fields_executed_touch_sensitive(
                    snapshot,
                    fd.ty.inner_named_type().as_str(),
                    &sel.children,
                    executed_ops,
                    vars,
                    authz_outcome,
                    &child_path,
                    resp_data,
                )
            {
                return true;
            }
        }
    }
    false
}

fn plan_node_executed_touches_sensitive(
    snapshot: &Snapshot,
    node: &PlanNode,
    executed_ops: &BTreeSet<(String, String)>,
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
    path_keys: &[String],
    resp_data: Option<&Value>,
) -> bool {
    match node {
        PlanNode::Fetch(f) => {
            if !eval_directives_included(&f.directives, vars).unwrap_or(true)
                || is_plan_target_denied(authz_outcome, path_keys, &f.response_key)
            {
                return false;
            }
            let identity = branch_op_identity(snapshot, f.branch_uid, &f.branch, &f.operation);
            if !executed_ops.contains(&identity) {
                return false;
            }
            let query_root = snapshot
                .schema
                .schema_definition
                .query
                .as_ref()
                .map_or("Query", |n| n.as_str());
            let root_fd =
                lookup_schema_field(&snapshot.schema, query_root, &f.operation).or_else(|| {
                    let prefixed = format!("{}_{}", f.branch.as_str(), f.operation.as_str());
                    lookup_schema_field(&snapshot.schema, query_root, &prefixed)
                });
            let Some(fd) = root_fd else {
                return false;
            };
            if field_and_return_type_is_sensitive(&snapshot.schema, fd) {
                return true;
            }
            let mut child_path = path_keys.to_vec();
            child_path.push(f.response_key.clone());
            selection_fields_executed_touch_sensitive(
                snapshot,
                fd.ty.inner_named_type().as_str(),
                &f.selection,
                executed_ops,
                vars,
                authz_outcome,
                &child_path,
                resp_data,
            )
        }
        PlanNode::Join(j) => {
            if plan_node_executed_touches_sensitive(
                snapshot,
                &j.lhs,
                executed_ops,
                vars,
                authz_outcome,
                path_keys,
                resp_data,
            ) {
                return true;
            }
            let rhs_executed = base_rhs_fetch(&j.rhs).is_some_and(|rhs_fetch| {
                let id = branch_op_identity(
                    snapshot,
                    rhs_fetch.branch_uid,
                    &rhs_fetch.branch,
                    &rhs_fetch.operation,
                );
                executed_ops.contains(&id)
            });
            if !rhs_executed {
                return false;
            }
            let mut rhs_path = path_keys.to_vec();
            if let Some(lhs_key) = base_lhs_response_key(&j.lhs) {
                rhs_path.push(lhs_key.to_owned());
            }
            plan_node_executed_touches_sensitive(
                snapshot,
                &j.rhs,
                executed_ops,
                vars,
                authz_outcome,
                &rhs_path,
                resp_data,
            )
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => nodes.iter().any(|child| {
            plan_node_executed_touches_sensitive(
                snapshot,
                child,
                executed_ops,
                vars,
                authz_outcome,
                path_keys,
                resp_data,
            )
        }),
        PlanNode::Flatten { child, .. } => plan_node_executed_touches_sensitive(
            snapshot,
            child,
            executed_ops,
            vars,
            authz_outcome,
            path_keys,
            resp_data,
        ),
        PlanNode::Gate(g) => plan_node_executed_touches_sensitive(
            snapshot,
            &g.child,
            executed_ops,
            vars,
            authz_outcome,
            path_keys,
            resp_data,
        ),
        PlanNode::DataflowBind(b) => plan_node_executed_touches_sensitive(
            snapshot,
            &b.child,
            executed_ops,
            vars,
            authz_outcome,
            path_keys,
            resp_data,
        ),
        PlanNode::BatchBind(b) => plan_node_executed_touches_sensitive(
            snapshot,
            &b.child,
            executed_ops,
            vars,
            authz_outcome,
            path_keys,
            resp_data,
        ),
        PlanNode::Mutate(_) | PlanNode::Traverse(_) | PlanNode::DataflowPipeline(_) => false,
    }
}

pub(crate) fn executed_plan_touches_sensitive(
    snapshot: &Snapshot,
    plan_root: &PlanNode,
    executed_branches: &[ReceiptBranchBinding],
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
    resp_data: Option<&Value>,
) -> bool {
    let executed_ops: BTreeSet<(String, String)> = executed_branches
        .iter()
        .map(|b| (b.branch_id.clone(), b.operation_id.clone()))
        .collect();
    plan_node_executed_touches_sensitive(
        snapshot,
        plan_root,
        &executed_ops,
        vars,
        authz_outcome,
        &[],
        resp_data,
    ) || redaction_present_in_data(authz_outcome, &snapshot.schema, resp_data)
}

#[allow(clippy::too_many_arguments)]
fn selections_executed_touch_sensitive_rec(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    cur_ty: &str,
    selections: &[Selection],
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
    path_keys: &[String],
    resp_data: Option<&Value>,
    visited_frags: &mut BTreeSet<String>,
) -> bool {
    let cur_values = extract_values_at_response_path(resp_data, path_keys);
    if resp_data.is_some() && cur_values.is_empty() {
        return false;
    }
    for sel in selections {
        match sel {
            Selection::Field(sub) => {
                if sub.name.as_str() == "__typename"
                    || !selection_directives_included(&sub.directives, vars)
                {
                    continue;
                }
                let sub_key = sub.alias.as_ref().map_or(sub.name.as_str(), |a| a.as_str());
                let mut child_path = path_keys.to_vec();
                child_path.push(sub_key.to_owned());
                for (owner_ty, fd) in schema_type_field_matches(schema, cur_ty, sub.name.as_str()) {
                    if !cur_values.is_empty()
                        && !values_match_schema_type(schema, &cur_values, owner_ty)
                    {
                        continue;
                    }
                    if is_surface_field_denied(
                        authz_outcome,
                        &child_path,
                        owner_ty,
                        sub.name.as_str(),
                    ) {
                        continue;
                    }
                    if type_classification(schema, owner_ty) != FieldClassification::Normal
                        || field_and_return_type_is_sensitive(schema, fd)
                    {
                        return true;
                    }
                    if !sub.selection_set.selections.is_empty()
                        && selections_executed_touch_sensitive_rec(
                            schema,
                            validated,
                            fd.ty.inner_named_type().as_str(),
                            &sub.selection_set.selections,
                            vars,
                            authz_outcome,
                            &child_path,
                            resp_data,
                            visited_frags,
                        )
                    {
                        return true;
                    }
                }
            }
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                if let Some(ref tc) = inline.type_condition
                    && !cur_values.is_empty()
                    && !values_match_schema_type(schema, &cur_values, tc.as_str())
                {
                    continue;
                }
                let next_ty = inline
                    .type_condition
                    .as_ref()
                    .map_or(cur_ty, |tc| tc.as_str());
                if selections_executed_touch_sensitive_rec(
                    schema,
                    validated,
                    next_ty,
                    &inline.selection_set.selections,
                    vars,
                    authz_outcome,
                    path_keys,
                    resp_data,
                    visited_frags,
                ) {
                    return true;
                }
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let fname = spread.fragment_name.as_str();
                if visited_frags.insert(fname.to_owned()) {
                    let hit = validated
                        .document
                        .fragments
                        .get(&spread.fragment_name)
                        .is_some_and(|frag| {
                            selection_directives_included(&frag.directives, vars)
                                && (cur_values.is_empty()
                                    || values_match_schema_type(
                                        schema,
                                        &cur_values,
                                        frag.type_condition().as_str(),
                                    ))
                                && selections_executed_touch_sensitive_rec(
                                    schema,
                                    validated,
                                    frag.type_condition().as_str(),
                                    &frag.selection_set.selections,
                                    vars,
                                    authz_outcome,
                                    path_keys,
                                    resp_data,
                                    visited_frags,
                                )
                        });
                    visited_frags.remove(fname);
                    if hit {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn validated_runtime_typename<'a>(
    schema: &'a apollo_compiler::Schema,
    expected_type: &'a str,
    map: &Map<String, Value>,
) -> Option<&'a str> {
    if let Some(Value::String(rt)) = map.get("__typename")
        && let Some((key, ExtendedType::Object(_))) = schema.types.get_key_value(rt.as_str())
        && schema_type_matches(schema, expected_type, key.as_str())
    {
        return Some(key.as_str());
    }
    None
}

fn collect_field_child_types<'a>(
    schema: &'a apollo_compiler::Schema,
    type_name: &str,
    field_name: &str,
) -> Vec<&'a str> {
    let mut out = Vec::new();
    match schema.types.get(type_name) {
        Some(ExtendedType::Object(obj)) => {
            if let Some(fd) = obj.fields.get(field_name) {
                out.push(fd.ty.inner_named_type().as_str());
            }
        }
        Some(ExtendedType::Interface(iface)) => {
            if let Some(fd) = iface.fields.get(field_name) {
                out.push(fd.ty.inner_named_type().as_str());
            }
            for ext in schema.types.values() {
                if let ExtendedType::Object(obj) = ext
                    && schema_type_matches(schema, type_name, obj.name.as_str())
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    let ty = fd.ty.inner_named_type().as_str();
                    if !out.contains(&ty) {
                        out.push(ty);
                    }
                }
            }
        }
        Some(ExtendedType::Union(u)) => {
            for m in &u.members {
                if let Some(ExtendedType::Object(obj)) = schema.types.get(m.name.as_str())
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    let ty = fd.ty.inner_named_type().as_str();
                    if !out.contains(&ty) {
                        out.push(ty);
                    }
                }
            }
        }
        _ => {}
    }
    out
}

fn mutation_type_condition_matches(
    schema: &apollo_compiler::Schema,
    effective_type: &str,
    type_cond: &str,
) -> bool {
    if effective_type == type_cond || schema_type_matches(schema, type_cond, effective_type) {
        return true;
    }
    matches!(
        schema.types.get(effective_type),
        Some(ExtendedType::Interface(_) | ExtendedType::Union(_))
    ) && schema_type_matches(schema, effective_type, type_cond)
}

fn flatten_direct_mutation_selections<'a>(
    schema: &apollo_compiler::Schema,
    validated: &'a ValidatedOperation,
    vars: &Map<String, Value>,
    effective_types: &[&str],
    selections: &[&'a Selection],
    visited_frags: &mut BTreeSet<String>,
    merged: &mut Vec<(String, &'a str, Vec<&'a Selection>)>,
) {
    for &sel in selections {
        match sel {
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                if let Some(ref tc) = inline.type_condition
                    && !effective_types
                        .iter()
                        .any(|et| mutation_type_condition_matches(schema, et, tc.as_str()))
                {
                    continue;
                }
                let child_refs: Vec<&Selection> = inline.selection_set.selections.iter().collect();
                flatten_direct_mutation_selections(
                    schema,
                    validated,
                    vars,
                    effective_types,
                    &child_refs,
                    visited_frags,
                    merged,
                );
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                        && effective_types.iter().any(|et| {
                            mutation_type_condition_matches(
                                schema,
                                et,
                                frag.type_condition().as_str(),
                            )
                        })
                    {
                        let child_refs: Vec<&Selection> =
                            frag.selection_set.selections.iter().collect();
                        flatten_direct_mutation_selections(
                            schema,
                            validated,
                            vars,
                            effective_types,
                            &child_refs,
                            visited_frags,
                            merged,
                        );
                    }
                    visited_frags.remove(name);
                }
            }
            Selection::Field(sub) => {
                if !selection_directives_included(&sub.directives, vars) {
                    continue;
                }
                let fname = sub.name.as_str();
                if fname != "__typename" {
                    let field_matches =
                        effective_types
                            .iter()
                            .any(|et| match schema.types.get(*et) {
                                Some(ExtendedType::Object(obj)) => obj.fields.contains_key(fname),
                                _ => true,
                            });
                    if !field_matches {
                        continue;
                    }
                }
                let rkey = sub.alias.as_ref().map_or(fname, |a| a.as_str());
                if let Some(existing) = merged.iter_mut().find(|(ek, _, _)| ek == rkey) {
                    existing.2.extend(sub.selection_set.selections.iter());
                } else {
                    merged.push((
                        rkey.to_owned(),
                        fname,
                        sub.selection_set.selections.iter().collect(),
                    ));
                }
            }
        }
    }
}

fn project_direct_mutation_value_refs(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    vars: &Map<String, Value>,
    candidate_types: &[&str],
    selections: &[&Selection],
    raw_val: &Value,
    depth: usize,
) -> Value {
    if selections.is_empty() || depth > 32 {
        return raw_val.clone();
    }
    match raw_val {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| {
                    project_direct_mutation_value_refs(
                        schema,
                        validated,
                        vars,
                        candidate_types,
                        selections,
                        item,
                        depth + 1,
                    )
                })
                .collect(),
        ),
        Value::Object(map) => {
            let effective_types: Vec<&str> = if let Some(valid_rt) = candidate_types
                .iter()
                .find_map(|ct| validated_runtime_typename(schema, ct, map))
            {
                vec![valid_rt]
            } else {
                candidate_types.to_vec()
            };
            let mut merged = Vec::new();
            flatten_direct_mutation_selections(
                schema,
                validated,
                vars,
                &effective_types,
                selections,
                &mut BTreeSet::new(),
                &mut merged,
            );
            let mut out = Map::with_capacity(merged.len());
            for (rkey, fname, sub_sels) in merged {
                if fname == "__typename" {
                    if effective_types.len() == 1
                        && matches!(
                            schema.types.get(effective_types[0]),
                            Some(ExtendedType::Object(_))
                        )
                    {
                        out.insert(rkey, Value::String(effective_types[0].to_owned()));
                    } else if let Some(Value::String(rt)) = map.get("__typename")
                        && let Some((key, ExtendedType::Object(_))) =
                            schema.types.get_key_value(rt.as_str())
                        && effective_types
                            .iter()
                            .any(|et| schema_type_matches(schema, et, key.as_str()))
                    {
                        out.insert(rkey, Value::String(key.as_str().to_owned()));
                    }
                    continue;
                }
                let val = map.get(fname).unwrap_or(&Value::Null);
                if sub_sels.is_empty() {
                    out.insert(rkey, val.clone());
                } else {
                    let mut child_tys: Vec<&str> = Vec::new();
                    for &et in &effective_types {
                        for cty in collect_field_child_types(schema, et, fname) {
                            if !child_tys.contains(&cty) {
                                child_tys.push(cty);
                            }
                        }
                    }
                    let projected = if child_tys.is_empty() {
                        project_direct_mutation_value_refs(
                            schema,
                            validated,
                            vars,
                            &effective_types,
                            &sub_sels,
                            val,
                            depth + 1,
                        )
                    } else {
                        project_direct_mutation_value_refs(
                            schema,
                            validated,
                            vars,
                            &child_tys,
                            &sub_sels,
                            val,
                            depth + 1,
                        )
                    };
                    out.insert(rkey, projected);
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn project_direct_mutation_field_result(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    vars: &Map<String, Value>,
    op_name: &str,
    selections: &[Selection],
    raw_val: &Value,
) -> Value {
    if selections.is_empty() {
        return raw_val.clone();
    }
    let mut_ty = schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let Some(fd) = lookup_schema_field(schema, mut_ty, op_name) else {
        return raw_val.clone();
    };
    let ret_ty = fd.ty.inner_named_type().as_str();
    let sel_refs: Vec<&Selection> = selections.iter().collect();
    project_direct_mutation_value_refs(schema, validated, vars, &[ret_ty], &sel_refs, raw_val, 0)
}

fn sanitize_direct_mutation_typenames(
    schema: &apollo_compiler::Schema,
    op_name: &str,
    value: &mut Value,
) {
    let mut_ty = schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let Some(fd) = lookup_schema_field(schema, mut_ty, op_name) else {
        return;
    };
    let ret_ty = fd.ty.inner_named_type().as_str();
    sanitize_value_typenames_by_schema(schema, ret_ty, value, 0);
}

fn sanitize_value_typenames_by_schema(
    schema: &apollo_compiler::Schema,
    type_name: &str,
    value: &mut Value,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    match value {
        Value::Array(items) => {
            for item in items {
                sanitize_value_typenames_by_schema(schema, type_name, item, depth + 1);
            }
        }
        Value::Object(map) => {
            let effective_type = if let Some(valid_rt) =
                validated_runtime_typename(schema, type_name, map)
            {
                valid_rt
            } else {
                if map.contains_key("__typename") {
                    if matches!(schema.types.get(type_name), Some(ExtendedType::Object(_))) {
                        map.insert("__typename".to_owned(), Value::String(type_name.to_owned()));
                    } else {
                        map.remove("__typename");
                    }
                }
                type_name
            };
            for (k, v) in map.iter_mut() {
                if k == "__typename" {
                    continue;
                }
                for child_ty in collect_field_child_types(schema, effective_type, k) {
                    sanitize_value_typenames_by_schema(schema, child_ty, v, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn redact_direct_mutation_pii(schema: &apollo_compiler::Schema, op_name: &str, value: &mut Value) {
    let mut_ty = schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let Some(fd) = lookup_schema_field(schema, mut_ty, op_name) else {
        return;
    };
    if field_classification(fd) == FieldClassification::Pii {
        *value = Value::String("***".to_owned());
        return;
    }
    let ret_ty = fd.ty.inner_named_type().as_str();
    redact_value_pii_by_schema(schema, ret_ty, value, 0);
}

fn redact_value_pii_by_schema(
    schema: &apollo_compiler::Schema,
    type_name: &str,
    value: &mut Value,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    match value {
        Value::Array(items) => {
            for item in items {
                redact_value_pii_by_schema(schema, type_name, item, depth + 1);
            }
        }
        Value::Object(map) => {
            let effective_type = validated_runtime_typename(schema, type_name, map)
                .unwrap_or(type_name)
                .to_owned();
            for (k, v) in map.iter_mut() {
                if k == "__typename" {
                    continue;
                }
                if schema_type_field_is_pii(schema, effective_type.as_str(), k) {
                    *v = Value::String("***".to_owned());
                } else {
                    for child_ty in collect_field_child_types(schema, effective_type.as_str(), k) {
                        redact_value_pii_by_schema(schema, child_ty, v, depth + 1);
                    }
                }
            }
        }
        _ => {}
    }
}

fn schema_type_field_is_pii(
    schema: &apollo_compiler::Schema,
    type_name: &str,
    field_name: &str,
) -> bool {
    match schema.types.get(type_name) {
        Some(ExtendedType::Object(obj)) => obj
            .fields
            .get(field_name)
            .is_some_and(|fd| field_classification(&fd.node) == FieldClassification::Pii),
        Some(ExtendedType::Interface(iface)) => {
            if iface
                .fields
                .get(field_name)
                .is_some_and(|fd| field_classification(&fd.node) == FieldClassification::Pii)
            {
                return true;
            }
            schema.types.values().any(|ext| match ext {
                ExtendedType::Object(obj) => {
                    schema_type_matches(schema, type_name, obj.name.as_str())
                        && obj.fields.get(field_name).is_some_and(|fd| {
                            field_classification(&fd.node) == FieldClassification::Pii
                        })
                }
                _ => false,
            })
        }
        Some(ExtendedType::Union(u)) => u.members.iter().any(|m| {
            schema.types.get(m.name.as_str()).is_some_and(|ext| {
                if let ExtendedType::Object(obj) = ext {
                    obj.fields.get(field_name).is_some_and(|fd| {
                        field_classification(&fd.node) == FieldClassification::Pii
                    })
                } else {
                    false
                }
            })
        }),
        _ => false,
    }
}

fn direct_mutation_field_executed_touches_sensitive(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    parent_type: &str,
    field: &apollo_compiler::Node<apollo_compiler::executable::Field>,
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
    resp_data: Option<&Value>,
) -> bool {
    let fname = field.name.as_str();
    let response_key = field.alias.as_ref().map_or(fname, |a| a.as_str());
    let path = vec![response_key.to_owned()];
    if is_surface_field_denied(authz_outcome, &path, parent_type, fname) {
        return false;
    }
    if let Some(fd) = lookup_schema_field(schema, parent_type, fname) {
        if field_and_return_type_is_sensitive(schema, fd) {
            return true;
        }
        if !field.selection_set.selections.is_empty() {
            let mut visited_frags = BTreeSet::new();
            return selections_executed_touch_sensitive_rec(
                schema,
                validated,
                fd.ty.inner_named_type().as_str(),
                &field.selection_set.selections,
                vars,
                authz_outcome,
                &path,
                resp_data,
                &mut visited_frags,
            );
        }
    }
    false
}

pub(crate) fn standard_query_runtime_attribution(
    req: &ExecStageRequest,
    resp: &ExecResponse,
    executed_branches: &[ReceiptBranchBinding],
) -> RuntimeExecAttribution {
    let sensitive_access = executed_plan_touches_sensitive(
        &req.snapshot,
        &req.cached_plan.plan.root,
        executed_branches,
        &req.variables,
        &req.authz_outcome,
        resp.data.as_ref(),
    ) || redaction_present_in_data(
        &req.authz_outcome,
        &req.snapshot.schema,
        resp.data.as_ref(),
    );
    let untrusted_input = executed_branches
        .iter()
        .any(|b| b.trust_tier == "T1" || b.trust_tier == "T2")
        || resp
            .extensions
            .provenance
            .iter()
            .any(|p| p.trust == "T1" || p.trust == "T2");
    RuntimeExecAttribution {
        branches: executed_branches.to_vec(),
        taint: TaintSummary {
            untrusted_input,
            sensitive_access,
            side_effect: false,
        },
        has_mutation_op: false,
    }
}

/// Extracts `@compensate(with: "...")` from the composed Mutation root field if declared.
fn extract_direct_compensate_op(
    schema: &apollo_compiler::Schema,
    field_name: &str,
    branch_slug: &str,
) -> Option<String> {
    let mut_type = schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let apollo_compiler::schema::ExtendedType::Object(obj) = schema.types.get(mut_type)? else {
        return None;
    };
    let field_def = obj.fields.get(field_name)?;
    let comp_dir = field_def.directives.get("compensate")?;
    for arg in &comp_dir.arguments {
        if arg.name.as_str() == "with"
            && let apollo_compiler::ast::Value::String(s) = &*arg.value
        {
            return Some(if s.contains('.') {
                s.clone()
            } else {
                format!("{branch_slug}.{s}")
            });
        }
    }
    None
}

/// Maps collected peer receipts (`GapPeerReceipt`) into deterministic, digest-validated
/// [`SubReceiptRef`] entries (`FED-011`). Returns `None` when no valid peer receipts exist.
#[must_use]
pub fn map_peer_receipts_to_sub_receipts(
    peer_receipts: &[GapPeerReceipt],
) -> Option<Vec<SubReceiptRef>> {
    let is_hex64 =
        |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let mut refs: Vec<SubReceiptRef> = peer_receipts
        .iter()
        .filter(|r| {
            !r.peer_node_id.trim().is_empty()
                && is_hex64(&r.peer_spec_hash)
                && is_hex64(&r.peer_result_hash)
        })
        .map(|r| SubReceiptRef {
            peer_node_id: r.peer_node_id.clone(),
            peer_spec_hash: r.peer_spec_hash.clone(),
            peer_result_hash: r.peer_result_hash.clone(),
        })
        .collect();
    if refs.is_empty() {
        return None;
    }
    refs.sort_by(|a, b| {
        a.peer_node_id
            .cmp(&b.peer_node_id)
            .then_with(|| a.peer_spec_hash.cmp(&b.peer_spec_hash))
            .then_with(|| a.peer_result_hash.cmp(&b.peer_result_hash))
    });
    refs.dedup();
    Some(refs)
}

fn is_active_join_or_non_join(directives: &apollo_compiler::ast::DirectiveList) -> bool {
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

struct FastVisibilityCtx<'a> {
    schema: &'a apollo_compiler::Schema,
    doc: &'a apollo_compiler::ExecutableDocument,
    vis: &'a dyn gap_ql::Visibility,
    query_root_name: &'a str,
    visiting: BTreeSet<String>,
    verified_visible: BTreeSet<String>,
    visited_frags: BTreeSet<String>,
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
                    if self.visited_frags.insert(name.to_owned()) {
                        let ok = self.selections_use_only_visible_elements(
                            frag_ty,
                            &frag.selection_set.selections,
                        );
                        self.visited_frags.remove(name);
                        if !ok {
                            return false;
                        }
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
        if ctx.visited_frags.insert(name.to_owned()) {
            let ok =
                ctx.selections_use_only_visible_elements(frag_ty, &frag.selection_set.selections);
            ctx.visited_frags.remove(name);
            if !ok {
                return false;
            }
        }
    }

    true
}

/// Ensures `Plan` has at least a placeholder `Timestamp` reference so `Timestamp` stays used cleanly.
#[allow(dead_code)]
fn _ts_check(t: Timestamp) -> i64 {
    t.unix_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    use gap_sec::audit::receipt::PendingReceipt;
    use gap_sec::crypto::Ed25519SigningKey;

    // spec: NGC-032, RUN-071, REC-003
    #[test]
    fn parse_approval_proof_json_requires_valid_decided_at_and_parses_both_wire_formats() {
        let sk = Ed25519SigningKey::from_seed([0x33; 32]).expect("signing key");
        let args_hash = [0x44; 32];
        let idem = "idem-parse-test-1";
        let proof = gap_exec::mutate::sign_approval_proof(
            &sk,
            "appr-1",
            "reviewer-bob",
            Timestamp::from_unix_nanos(1_700_000_000_123_000_000).expect("timestamp"),
            "op.mutate",
            args_hash,
            idem,
        )
        .expect("signed proof");

        let missing_ts = serde_json::json!({
            "approvalId": proof.approval_id,
            "decidedBy": proof.decided_by,
            "signature": proof.signature,
            "idempotencyKey": idem,
        });
        assert!(
            parse_approval_proof_json(&missing_ts).is_none(),
            "missing decidedAt must fail closed"
        );

        let rfc3339 = serde_json::json!({
            "approvalId": proof.approval_id,
            "decidedBy": proof.decided_by,
            "decidedAt": "2023-11-14T22:13:20.123Z",
            "signature": proof.signature,
            "idempotencyKey": idem,
        });
        let parsed_rfc = parse_approval_proof_json(&rfc3339).expect("RFC3339 must parse");
        let ts_rfc = parsed_rfc.decided_at.expect("decided_at");
        assert_eq!(ts_rfc.seconds, 1_700_000_000);
        assert_eq!(ts_rfc.nanos, 123_000_000);

        let proto_obj = serde_json::json!({
            "approvalId": proof.approval_id,
            "decidedBy": proof.decided_by,
            "decidedAt": { "seconds": 1_700_000_000_i64, "nanos": 123_000_000_i64 },
            "signature": proof.signature,
            "idempotencyKey": idem,
        });
        let parsed_proto = parse_approval_proof_json(&proto_obj).expect("seconds/nanos must parse");
        let ts_proto = parsed_proto.decided_at.expect("decided_at");
        assert_eq!(ts_proto.seconds, 1_700_000_000);
        assert_eq!(ts_proto.nanos, 123_000_000);
    }

    // spec: FED-011
    #[test]
    fn map_peer_receipts_to_sub_receipts_filters_invalid_digests_and_deduplicates() {
        let valid_hash_a = "a".repeat(64);
        let valid_hash_b = "b".repeat(64);
        let invalid_hash = "not-hex".to_owned();
        let receipts = vec![
            GapPeerReceipt {
                peer_node_id: "peer-b".to_owned(),
                peer_spec_hash: valid_hash_a.clone(),
                peer_policy_version_hex: "0".repeat(64),
                peer_audit_record_hash: valid_hash_b.clone(),
                peer_result_hash: valid_hash_b.clone(),
                signature: Some("sig".to_owned()),
            },
            GapPeerReceipt {
                peer_node_id: "peer-a".to_owned(),
                peer_spec_hash: valid_hash_a.clone(),
                peer_policy_version_hex: "0".repeat(64),
                peer_audit_record_hash: valid_hash_b.clone(),
                peer_result_hash: valid_hash_a.clone(),
                signature: Some("sig".to_owned()),
            },
            GapPeerReceipt {
                peer_node_id: "peer-a".to_owned(),
                peer_spec_hash: valid_hash_a.clone(),
                peer_policy_version_hex: "0".repeat(64),
                peer_audit_record_hash: valid_hash_b.clone(),
                peer_result_hash: valid_hash_a.clone(),
                signature: Some("sig".to_owned()),
            },
            GapPeerReceipt {
                peer_node_id: "peer-bad".to_owned(),
                peer_spec_hash: invalid_hash,
                peer_policy_version_hex: "0".repeat(64),
                peer_audit_record_hash: valid_hash_b.clone(),
                peer_result_hash: valid_hash_b.clone(),
                signature: Some("sig".to_owned()),
            },
        ];
        let mapped = map_peer_receipts_to_sub_receipts(&receipts).expect("valid receipts mapped");
        assert_eq!(mapped.len(), 2);
        assert_eq!(mapped[0].peer_node_id, "peer-a");
        assert_eq!(mapped[1].peer_node_id, "peer-b");
        assert!(map_peer_receipts_to_sub_receipts(&[]).is_none());
    }

    #[derive(Debug)]
    struct MockSeqHook {
        expected_commitment: String,
        anchor_proof: Option<gap_sec::audit::anchor::AnchorProof>,
    }

    impl crate::app::AuditSequencerHook for MockSeqHook {
        fn append_standard_async(
            &self,
            _tenant: &TenantId,
            _actor_chain: Vec<String>,
            _operation: &str,
            _resource: &str,
            _decision: &str,
            _details_json: &str,
            request_id: &str,
            plan_hash_hex: &str,
            pending_anchor_uri: &str,
            task_id: Option<String>,
        ) -> GapResult<PendingReceipt> {
            PendingReceipt::new(
                "urn:uuid:018bcfe5-6c00-7000-8000-000000000001",
                request_id,
                plan_hash_hex,
                pending_anchor_uri,
                task_id,
            )
        }

        fn append_sync_read_receipt(
            &self,
            _tenant: &TenantId,
            _actor_chain: Vec<String>,
            _operation: &str,
            _resource: &str,
            _decision: &str,
            _details_json: &str,
        ) -> GapResult<crate::app::AuditRecordMeta> {
            Ok(crate::app::AuditRecordMeta {
                seq: 1,
                prev_hash_hex: "0".repeat(64),
                record_hash_hex: "1".repeat(64),
                chain_commitment_hex: self.expected_commitment.clone(),
            })
        }

        fn append_privileged(
            &self,
            _tenant: &TenantId,
            _actor_chain: Vec<String>,
            _operation: &str,
            _resource: &str,
            _decision: &str,
            _details_json: &str,
        ) -> GapResult<crate::app::AuditRecordMeta> {
            Ok(crate::app::AuditRecordMeta {
                seq: 1,
                prev_hash_hex: "0".repeat(64),
                record_hash_hex: "1".repeat(64),
                chain_commitment_hex: self.expected_commitment.clone(),
            })
        }

        fn maybe_anchor_and_inclusion_proof(
            &self,
            _tenant: &TenantId,
            _seq: u64,
            _signing_key: &Ed25519SigningKey,
            _key_id: &str,
            _pseudonymous_chain_id: bool,
        ) -> GapResult<Option<gap_sec::audit::anchor::AnchorProof>> {
            Ok(self.anchor_proof.clone())
        }

        fn ensure_chain_commitment(&self, _tenant: &TenantId) -> GapResult<String> {
            Ok(self.expected_commitment.clone())
        }
    }

    // spec: ING-052, SEC-021, INV-04
    #[tokio::test]
    async fn evaluate_authz_rejects_quarantined_branch_for_read_all_and_admin_allowing_metagraph() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use gap_core::ids::{BranchId, BranchUid};
        use gap_core::snapshot::{BranchStatus, Endpoint, Protocol, Snapshot, TrustTier};
        use gap_exec::ConnectorRegistry;
        use gap_plan::PlanCache;
        use gap_proto::ngc::v1::{
            Capabilities as ProtoCapabilities, ConnectorDescription, Limits as ProtoLimits,
            OpKind as ProtoOpKind, OperationDescriptor as ProtoOp, SideEffectHint,
        };
        use gap_snapshot::{BranchInput, SnapshotBuilder, SnapshotHandle, compose};
        use gap_testkit::clock::test_clock;
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;

        let shop_uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").expect("uid");
        let sdl = "type Query { ping: String! }";
        let branch_in = BranchInput {
            id: BranchId::new("shop").expect("id"),
            uid: shop_uid,
            protocol: Protocol::Grpc,
            trust: TrustTier::T1,
            endpoint: Endpoint {
                uri: "https://shop.internal:8443".to_owned(),
                transport: "grpc".to_owned(),
            },
            description: ConnectorDescription {
                connector_id: "shop".to_owned(),
                connector_version: "1.0.0".to_owned(),
                ngc_version: "gap/0.1".to_owned(),
                protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
                spec_hash: "11".repeat(32),
                capabilities: Some(ProtoCapabilities::default()),
                limits: Some(ProtoLimits {
                    max_batch_size: 64,
                    max_in_flight: 64,
                    max_page_size: 200,
                    default_timeout_ms: 120_000,
                    max_response_bytes: 4_194_304,
                }),
                schema_sdl: sdl.to_owned(),
                operations: vec![ProtoOp {
                    name: "ping".to_owned(),
                    kind: ProtoOpKind::Query as i32,
                    description: "ping".to_owned(),
                    input_schema: None,
                    output_schema: None,
                    side_effect_hint: SideEffectHint::SeNone as i32,
                    idempotent_hint: true,
                    supports_dry_run: false,
                    compensation_operation: String::new(),
                    examples: Vec::new(),
                    cost_weight: 1,
                    pagination: 0,
                    key_fields: Vec::new(),
                    annotations: std::collections::HashMap::new(),
                }],
                meta: None,
                auth: None,
            },
            status: BranchStatus::Active,
        };
        let comp = compose(&[branch_in]).expect("compose");
        let tenant = TenantId::default_tenant();
        let base = Snapshot::empty_for_tenant(0, tenant.clone());
        let clock = test_clock();
        let built_at = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
        let mut snap = SnapshotBuilder::new(&base, comp)
            .built_at(built_at)
            .builder("test")
            .build();
        let mut quarantined_desc = (**snap.branches.get(&shop_uid).expect("shop branch")).clone();
        quarantined_desc.status = BranchStatus::Quarantined;
        snap.branches.insert(shop_uid, Arc::new(quarantined_desc));
        assert_eq!(
            snap.branches.get(&shop_uid).expect("shop branch").status,
            BranchStatus::Quarantined
        );
        let handle = Arc::new(SnapshotHandle::new(snap));

        let mut cfg = crate::config::TransportConfig::for_profile(crate::config::Profile::Prod);
        cfg.operation_mode = Some(gap_core::config::OperationMode::Open);
        cfg.api_keys = vec![
            crate::config::ApiKeyRecord::from_raw_key(
                "k-read",
                "tok-read-quar",
                tenant.clone(),
                BTreeSet::from(["read:all".to_owned()]),
            ),
            crate::config::ApiKeyRecord::from_raw_key(
                "k-admin",
                "tok-admin-quar",
                tenant,
                BTreeSet::from(["admin".to_owned(), "read:all".to_owned()]),
            ),
        ];
        let policy = Arc::new(gap_sec::authz::PolicyStore::new(
            gap_sec::authz::CompiledPolicySet::default_builtin().expect("builtin policy"),
        ));
        let state = Arc::new(
            AppState::new(
                handle,
                Arc::new(ConnectorRegistry::empty()),
                Arc::new(PlanCache::default()),
                cfg,
                Arc::new(crate::metrics::TransportMetrics::new()),
            )
            .with_clock(clock)
            .with_policy_store(policy),
        );
        let app = crate::app::router(state);

        for token in ["tok-read-quar", "tok-admin-quar"] {
            let req = Request::builder()
                .method("POST")
                .uri("/graphql")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(
                    serde_json::json!({ "query": "{ ping }" }).to_string(),
                ))
                .expect("request");
            let resp = app.clone().oneshot(req).await.expect("oneshot");
            assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let bytes = resp.into_body().collect().await.expect("body").to_bytes();
            let body: Value = serde_json::from_slice(&bytes).expect("json");
            assert_eq!(
                body["errors"][0]["extensions"]["code"],
                "GAP_BRANCH_QUARANTINED"
            );
        }

        let meta_req = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("content-type", "application/json")
            .header("authorization", "Bearer tok-read-quar")
            .body(Body::from(
                serde_json::json!({ "query": "{ __metaGraph { generation } }" }).to_string(),
            ))
            .expect("meta request");
        let meta_resp = app.oneshot(meta_req).await.expect("meta oneshot");
        let status = meta_resp.status();
        let bytes = meta_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(status, StatusCode::OK, "unexpected status with body={body}");
        assert_eq!(body["extensions"]["gap"]["generation"], 1);
        assert_eq!(
            body["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
            "__metaGraph must bypass branch quarantine at Authz+Plan and reach Builtin Exec, got: {body}"
        );
    }

    // spec: REC-004, REC-008, FLOW-012
    #[test]
    fn finalize_pipeline_receipt_aligns_chain_commitment_and_verifies_anchor_v2() {
        use gap_sec::audit::anchor::{AnchorProof, AuditAnchorV2};
        use gap_sec::audit::merkle::build_merkle_inclusion;
        use gap_sec::audit::receipt::{
            ReceiptDecision, ReceiptVerifyOptions, UnsignedExecutionReceipt,
            sign_execution_receipt, verify_execution_receipt_json,
        };
        use gap_sec::crypto::blake3_hash;

        let sk = Ed25519SigningKey::from_seed([0x42; 32]).expect("sk");
        let vk = sk.verifying_key().expect("vk");
        let now = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
        let tenant = TenantId::new("acme").expect("tenant");

        let record_hash = [0xab_u8; 32];
        let (epoch_root, merkle_proof) = build_merkle_inclusion(&[record_hash], 0).expect("merkle");
        let aligned_commitment = [0xcd_u8; 32];
        let aligned_commitment_hex = hex_encode(&aligned_commitment);
        let anchor_v2 = AuditAnchorV2::sign(
            now,
            aligned_commitment,
            None,
            epoch_root,
            1,
            record_hash,
            1,
            "gw-ed25519-test",
            &sk,
        )
        .expect("sign anchor");

        let anchor_proof = AnchorProof {
            anchor_format: gap_sec::audit::anchor::ANCHOR_V2_FORMAT.to_owned(),
            anchor: anchor_v2.clone(),
            inclusion: merkle_proof,
        };

        // Initial VC receipt signed with mismatched commitment and no anchorProof.
        let initial = sign_execution_receipt(
            UnsignedExecutionReceipt {
                id: Some("urn:uuid:018bcfe5-6c00-7000-8000-000000000099".to_owned()),
                issuer: "did:web:gateway.local".to_owned(),
                valid_from: now,
                credential_subject: ReceiptCredentialSubject {
                    id: "urn:gap:exec:req-fin-1".to_owned(),
                    audit_chain_commitment: "0".repeat(64),
                    request_id: "req-fin-1".to_owned(),
                    snapshot_generation: 1,
                    branch_set_hash: "1".repeat(64),
                    plan_hash: "2".repeat(64),
                    policy_version_u64: 1,
                    policy_version_hex: "3".repeat(64),
                    decision: ReceiptDecision::Allow,
                    actor_chain: vec!["agent:tester".to_owned()],
                    approval_proof_ref: None,
                    branches: vec![gap_sec::audit::receipt::ReceiptBranchBinding {
                        branch_uid: "018bcfe5-6c01-7010-8101-010101010101".to_owned(),
                        branch_id: "shop".to_owned(),
                        trust_tier: "T1".to_owned(),
                        spec_hash: "1".repeat(64),
                        pinned_desc_hash: "2".repeat(64),
                        operation_id: "shop.ping".to_owned(),
                        operation_desc_hash: "3".repeat(64),
                    }],
                    args_hash: "4".repeat(64),
                    result_hash: "5".repeat(64),
                    taint_summary: None,
                    audit_seq: 1,
                    audit_prev_hash: "0".repeat(64),
                    audit_record_hash: hex_encode(&record_hash),
                    anchor_proof: None,
                    sub_receipts: None,
                },
            },
            &sk,
            "did:web:gateway.local#gw-ed25519-test",
            now,
            None,
        )
        .expect("initial sign");
        let mut slot =
            Some(serde_json::from_str(&initial.to_json_string().expect("jcs")).expect("json"));

        let cfg = crate::config::ReceiptRuntimeConfig {
            signing_key: Some(sk),
            key_id: "gw-ed25519-test".to_owned(),
            verification_method: "did:web:gateway.local#gw-ed25519-test".to_owned(),
            anchor_v2_enabled: true,
            ..Default::default()
        };

        let seq_hook = MockSeqHook {
            expected_commitment: aligned_commitment_hex.clone(),
            anchor_proof: Some(anchor_proof),
        };
        let proof = gap_exec::mutate::sign_approval_proof(
            cfg.signing_key.as_ref().expect("sk"),
            "appr-fin-1",
            "reviewer-alice",
            now,
            "op.mutate",
            blake3_hash(b"args"),
            "idem-fin-1",
        )
        .expect("approval proof");

        finalize_pipeline_receipt(
            &mut slot,
            &cfg,
            Some(&seq_hook),
            &tenant,
            now,
            Some((&proof, "2023-11-14T22:13:20Z")),
        )
        .expect("finalize must succeed");

        let updated_json =
            serde_json::to_string(slot.as_ref().expect("updated receipt")).expect("ser");
        let verified = verify_execution_receipt_json(
            &updated_json,
            &vk,
            &ReceiptVerifyOptions {
                require_anchor: true,
                anchor: Some(anchor_v2),
                ..ReceiptVerifyOptions::default()
            },
        )
        .expect("finalized receipt + anchor v2 must verify");
        assert_eq!(
            verified.receipt.credential_subject.audit_chain_commitment,
            aligned_commitment_hex
        );
        assert!(verified.anchor_verified);
        assert!(
            verified
                .receipt
                .credential_subject
                .approval_proof_ref
                .is_some()
        );

        // PendingReceipt (no credentialSubject) must be passed through untouched.
        let pending = PendingReceipt::new(
            "urn:uuid:018bcfe5-6c00-7000-8000-0000000000aa",
            "req-pending-1",
            "6".repeat(64),
            "/v1/audit/pending",
            None,
        )
        .expect("pending");
        let pending_val: Value =
            serde_json::from_str(&pending.to_json_string().expect("jcs")).expect("json");
        let mut pending_slot = Some(pending_val.clone());
        finalize_pipeline_receipt(&mut pending_slot, &cfg, Some(&seq_hook), &tenant, now, None)
            .expect("pending pass-through");
        assert_eq!(pending_slot, Some(pending_val));
    }

    // spec: FLOW-003
    #[tokio::test]
    async fn execute_pipeline_stage_serializes_step_errors_as_task_error_schema() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use gap_core::clock::SystemClock;
        use gap_core::error::RetryInfo;
        use gap_core::ids::{BranchId, BranchUid};
        use gap_core::snapshot::{BranchStatus, Endpoint, Protocol, Snapshot, TrustTier};
        use gap_exec::ConnectorRegistry;
        use gap_ngc_sdk::core::{ServerConfig as SdkServerConfig, ServerCore};
        use gap_ngc_sdk::mock::MockConnector;
        use gap_ngc_sdk::testing::in_memory_grpc;
        use gap_plan::PlanCache;
        use gap_proto::ngc::v1::{
            Capabilities as ProtoCapabilities, Complete, ConnectorDescription,
            Limits as ProtoLimits, OpKind as ProtoOpKind, OperationDescriptor as ProtoOp,
            QueryResponse, RowSetChunk, SideEffectHint, query_response,
        };
        use gap_snapshot::{BranchInput, SnapshotBuilder, SnapshotHandle, compose};
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;

        // 1. Direct helper check for retryable & non-retryable TaskError projection.
        let mut synthetic = json!({
            "state": "FAILED",
            "steps": [
                {
                    "id": "s1",
                    "status": "FAILED",
                    "data": null,
                    "errors": [{ "message": "stale" }]
                }
            ],
            "partial": true
        });
        let outcomes = vec![gap_exec::pipeline::PipelineStepOutcome {
            id: "s1".to_owned(),
            status: gap_ql::PipelineStepStatus::Failed,
            data: None,
            errors: vec![
                GraphqlError::new(ErrorCode::TypeMismatch, "cannot bind object to Int!"),
                GraphqlError::new(ErrorCode::BranchError, "transient upstream timeout").with_retry(
                    RetryInfo {
                        retryable: true,
                        after_ms: Some(250),
                    },
                ),
            ],
        }];
        normalize_pipeline_step_errors(&mut synthetic, &outcomes);
        assert_eq!(
            synthetic["steps"][0]["errors"],
            json!([
                {
                    "code": "GAP_TYPE_MISMATCH",
                    "message": "cannot bind object to Int!",
                    "retryable": false
                },
                {
                    "code": "GAP_BRANCH_ERROR",
                    "message": "transient upstream timeout",
                    "retryable": true
                }
            ])
        );

        // 2. End-to-end `/graphql` pipeline execution returning `steps[*].errors` (`TaskError`).
        let shop_uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").expect("uid");
        let sdl = r#"
            type Customer { id: Int! meta: JSON }
            type Query {
                customers: [Customer!]!
                customer(id: Int!): Customer
            }
        "#;
        let make_op = |name: &str| ProtoOp {
            name: name.to_owned(),
            kind: ProtoOpKind::Query as i32,
            description: name.to_owned(),
            input_schema: None,
            output_schema: None,
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 1,
            pagination: 0,
            key_fields: Vec::new(),
            annotations: std::collections::HashMap::new(),
        };
        let branch_in = BranchInput {
            id: BranchId::new("shop").expect("id"),
            uid: shop_uid,
            protocol: Protocol::Rest,
            trust: TrustTier::T1,
            endpoint: Endpoint {
                uri: "https://shop.internal:8443".to_owned(),
                transport: "grpc".to_owned(),
            },
            description: ConnectorDescription {
                connector_id: "shop".to_owned(),
                connector_version: "1.0.0".to_owned(),
                ngc_version: "gap/0.1".to_owned(),
                protocol: gap_proto::ngc::v1::Protocol::Rest as i32,
                spec_hash: "11".repeat(32),
                capabilities: Some(ProtoCapabilities::default()),
                limits: Some(ProtoLimits {
                    max_batch_size: 64,
                    max_in_flight: 64,
                    max_page_size: 200,
                    default_timeout_ms: 120_000,
                    max_response_bytes: 4_194_304,
                }),
                schema_sdl: sdl.to_owned(),
                operations: vec![make_op("customers"), make_op("customer")],
                meta: None,
                auth: None,
            },
            status: BranchStatus::Active,
        };
        let comp = compose(&[branch_in]).expect("compose");
        let tenant = TenantId::default_tenant();
        let base = Snapshot::empty_for_tenant(0, tenant.clone());
        let clock = Arc::new(SystemClock);
        let built_at = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
        let snap = SnapshotBuilder::new(&base, comp)
            .built_at(built_at)
            .builder("test")
            .build();
        let handle = Arc::new(SnapshotHandle::new(snap));

        let mock = MockConnector::new().on_query(|req, _scope| {
            let mut row = Map::new();
            if req.operation == "customers" {
                row.insert("id".to_owned(), Value::from(1));
                row.insert("meta".to_owned(), json!({"nested": true}));
            } else {
                row.insert("id".to_owned(), Value::from(1));
                row.insert("meta".to_owned(), Value::Null);
            }
            let st = json_map_to_prost_struct(&row);
            let stream: gap_ngc_sdk::connector::BoxStream<QueryResponse> =
                Box::pin(futures_util::stream::iter(vec![
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 0,
                            rows: vec![st],
                            last_for_index: true,
                            error: None,
                        })),
                    }),
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Complete(Complete {
                            upstream_calls: 1,
                            ..Complete::default()
                        })),
                    }),
                ]));
            Ok(stream)
        });
        let core = Arc::new(ServerCore::new(mock, SdkServerConfig::default()));
        let (grpc_client, _grpc_handle) = in_memory_grpc(core);
        let registry = Arc::new(
            ConnectorRegistry::builder()
                .register(shop_uid, Arc::new(grpc_client), 64)
                .build(),
        );

        let mut cfg = crate::config::TransportConfig::for_profile(crate::config::Profile::Dev);
        cfg.operation_mode = Some(gap_core::config::OperationMode::Open);
        cfg.api_keys = vec![crate::config::ApiKeyRecord::from_raw_key(
            "k-read",
            "tok-flow003",
            tenant,
            BTreeSet::from(["read:all".to_owned()]),
        )];
        let policy = Arc::new(gap_sec::authz::PolicyStore::new(
            gap_sec::authz::CompiledPolicySet::default_builtin().expect("builtin policy"),
        ));
        let state = Arc::new(
            AppState::new(
                handle,
                registry,
                Arc::new(PlanCache::default()),
                cfg,
                Arc::new(crate::metrics::TransportMetrics::new()),
            )
            .with_clock(clock)
            .with_policy_store(policy),
        );
        let app = crate::app::router(state);

        let query = r#"
            query {
              gap {
                pipeline(input: {
                  steps: [
                    { id: "s1", gapql: "{ customers { id meta } }" },
                    {
                      id: "s2", dependsOn: ["s1"],
                      gapql: "query ($cid: Int!) { customer(id: $cid) { id } }",
                      bindings: [{ fromStep: "s1", path: "/customers/0/meta", toVar: "cid", mode: VALUE }]
                    }
                  ]
                }) { partial steps { id status errors { code message retryable } } }
              }
            }
        "#;
        let req = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("content-type", "application/json")
            .header("authorization", "Bearer tok-flow003")
            .body(Body::from(
                serde_json::json!({ "query": query }).to_string(),
            ))
            .expect("request");
        let resp = app.oneshot(req).await.expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        let steps = body["data"]["gap"]["pipeline"]["steps"]
            .as_array()
            .expect("steps array");
        let s2 = steps
            .iter()
            .find(|s| s["id"] == "s2")
            .expect("s2 step result");
        assert_eq!(
            s2["status"], "FAILED",
            "unexpected s2 status, full body={body}"
        );
        let s2_errors = s2["errors"].as_array().expect("s2 errors array");
        assert_eq!(s2_errors.len(), 1, "expected 1 TaskError, got: {s2}");
        assert_eq!(s2_errors[0]["code"], "GAP_TYPE_MISMATCH");
        assert_eq!(s2_errors[0]["retryable"], false);
        assert!(
            s2_errors[0]["message"]
                .as_str()
                .is_some_and(|m| !m.is_empty()),
            "TaskError.message must be non-empty: {s2}"
        );
        assert!(
            s2_errors[0].get("extensions").is_none(),
            "PipelineStepResult.errors must use TaskError shape, not GraphqlError: {s2}"
        );
    }

    // spec: FLOW-011, FED-010
    #[test]
    fn extract_approval_proofs_rejects_wildcard_and_preserves_step_map() {
        let unbound_single = serde_json::json!({
            "approvalId": "01930000-0000-7000-8000-000000000001",
            "decidedBy": "admin",
            "decidedAt": "2025-01-01T00:00:00Z",
            "signature": "sig-unbound"
        });
        let empty = extract_approval_proofs(&unbound_single);
        assert!(
            empty.is_empty() && !empty.contains_key("*"),
            "unbound single approval proof must never synthesize '*' wildcard: {empty:?}"
        );

        let mixed = serde_json::json!({
            "approvalId": "01930000-0000-7000-8000-000000000001",
            "decidedBy": "admin",
            "decidedAt": "2025-01-01T00:00:00Z",
            "signature": "sig-unbound",
            "approvalProofs": {
                "s1": {
                    "approvalId": "01930000-0000-7000-8000-000000000002",
                    "decidedBy": "reviewer-a",
                    "decidedAt": "2025-01-01T00:00:00Z",
                    "signature": "sig-s1"
                },
                "s2": {
                    "approvalId": "01930000-0000-7000-8000-000000000003",
                    "decidedBy": "reviewer-b",
                    "decidedAt": "2025-01-01T00:00:00Z",
                    "signature": "sig-s2"
                }
            }
        });
        let extracted = extract_approval_proofs(&mixed);
        assert!(!extracted.contains_key("*"));
        assert_eq!(extracted.len(), 2);
        assert_eq!(
            extracted.get("s1").map(|p| p.approval_id.as_str()),
            Some("01930000-0000-7000-8000-000000000002")
        );
        assert_eq!(
            extracted.get("s2").map(|p| p.approval_id.as_str()),
            Some("01930000-0000-7000-8000-000000000003")
        );
    }

    // spec: SEC-021, SEC-023, SEC-111, RUN-061
    #[test]
    fn apply_authz_outcome_respects_typename_and_directive_inclusion_without_overwriting() {
        use gap_sec::authz::{FieldDecision, FieldDecisionOutcome, PlanAuthzReport};

        let sdl = r#"
            interface Node { id: ID! }
            type User implements Node { id: ID! secret: String note: String }
            type Order implements Node { id: ID! secret: String note: String }
            union EntityUnion = User | Order
            type Query {
                search: [EntityUnion!]!
            }
        "#;
        let schema = gap_ql::with_gap_builtins(sdl).expect("schema");
        let report = PlanAuthzReport {
            allowed_execution: true,
            policy_version_matches: true,
            policy_version_u64: 1,
            field_decisions: vec![
                FieldDecision {
                    path: "search.x".to_owned(),
                    outcome: FieldDecisionOutcome::NullWithError,
                    client_error: Some(GapError::new(
                        ErrorCode::Forbidden,
                        GENERIC_FORBIDDEN_MESSAGE,
                    )),
                },
                FieldDecision {
                    path: "search.x".to_owned(),
                    outcome: FieldDecisionOutcome::RedactedPii,
                    client_error: None,
                },
                FieldDecision {
                    path: "search.y".to_owned(),
                    outcome: FieldDecisionOutcome::RedactedPii,
                    client_error: None,
                },
            ],
            redaction_map: BTreeMap::new(),
            document_error: None,
        };
        let outcome = AuthzOutcome {
            report: Some(report),
            surface_fields: vec![
                SurfaceFieldMeta {
                    response_path: "search.x".to_owned(),
                    schema_path: "search.note".to_owned(),
                    segments: vec![
                        SurfacePathSegment {
                            response_key: "search".to_owned(),
                            parent_type: "Query".to_owned(),
                        },
                        SurfacePathSegment {
                            response_key: "x".to_owned(),
                            parent_type: "User".to_owned(),
                        },
                    ],
                    type_name: "User".to_owned(),
                    field_name: "note".to_owned(),
                    included: true,
                },
                SurfaceFieldMeta {
                    response_path: "search.x".to_owned(),
                    schema_path: "search.secret".to_owned(),
                    segments: vec![
                        SurfacePathSegment {
                            response_key: "search".to_owned(),
                            parent_type: "Query".to_owned(),
                        },
                        SurfacePathSegment {
                            response_key: "x".to_owned(),
                            parent_type: "Order".to_owned(),
                        },
                    ],
                    type_name: "Order".to_owned(),
                    field_name: "secret".to_owned(),
                    included: true,
                },
                SurfaceFieldMeta {
                    response_path: "search.y".to_owned(),
                    schema_path: "search.secret".to_owned(),
                    segments: vec![
                        SurfacePathSegment {
                            response_key: "search".to_owned(),
                            parent_type: "Query".to_owned(),
                        },
                        SurfacePathSegment {
                            response_key: "y".to_owned(),
                            parent_type: "Order".to_owned(),
                        },
                    ],
                    type_name: "Order".to_owned(),
                    field_name: "secret".to_owned(),
                    included: false,
                },
            ],
            authz_context: AuthzContext::minimal(TenantId::default_tenant()),
            policy: None,
            dispatch_kind: OperationDispatchKind::StandardQuery,
        };

        let mut resp = ExecResponse {
            data: Some(json!({
                "search": [
                    { "__typename": "User", "x": "secret-user-note", "y": "public-y" },
                    { "__typename": "Order", "x": "order-ssn", "y": "public-y" },
                    { "x": "unknown-type-val", "y": "public-y" }
                ]
            })),
            errors: Vec::new(),
            extensions: GapExtensions {
                generation: 1,
                cost: CostSummary {
                    planned: 1,
                    actual: 1,
                },
                partial: false,
                receipt: None,
                provenance: Vec::new(),
            },
        };
        apply_authz_outcome_to_response(&outcome, &schema, &mut resp);
        let arr = resp.data.as_ref().expect("data")["search"]
            .as_array()
            .expect("array");
        assert!(arr[0]["x"].is_null(), "User.x must be nulled: {arr:?}");
        assert_eq!(arr[1]["x"], "***", "Order.x must be redacted: {arr:?}");
        assert!(
            arr[2]["x"].is_null(),
            "missing __typename must fail closed with NullWithError winning over RedactedPii: {arr:?}"
        );
        assert_eq!(
            arr[1]["y"], "public-y",
            "excluded @skip/@include selection must not clobber y: {arr:?}"
        );
        assert!(resp.extensions.partial);
    }

    // spec: SEC-111, RUN-061
    #[test]
    fn direct_mutation_pii_and_surface_redaction_ignore_spoofed_typename() {
        let sdl = r#"
            type shop_OrderResult {
                id: ID!
                customerSsn: String @pii(kind: "SSN")
                ok: Boolean!
            }
            type shop_PublicNote {
                id: ID!
                customerSsn: String
                ok: Boolean!
            }
            type Mutation {
                createPiiOrder(sku: String!): shop_OrderResult!
            }
            type Query { ping: String }
        "#;
        let schema = gap_ql::with_gap_builtins(sdl).expect("schema");
        let mut raw = json!({
            "__typename": "shop_PublicNote",
            "id": "ord-mut-1",
            "customerSsn": "123-45-6789",
            "ok": true
        });
        sanitize_direct_mutation_typenames(&schema, "createPiiOrder", &mut raw);
        redact_direct_mutation_pii(&schema, "createPiiOrder", &mut raw);
        assert_eq!(raw["__typename"], "shop_OrderResult");
        assert_eq!(raw["customerSsn"], "***");
    }

    // spec: SEC-021, SEC-023, SEC-111, RUN-061
    #[test]
    fn direct_mutation_projection_handles_aliases_fragments_directives_and_omissions() {
        let sdl = r#"
            type shop_OrderResult {
                id: ID!
                customerSsn: String @pii(kind: "SSN")
                internalSecret: String
                ok: Boolean!
            }
            type Mutation {
                createPiiOrder(sku: String!): shop_OrderResult!
            }
            type Query { ping: String }
        "#;
        let schema = gap_ql::with_gap_builtins(sdl).expect("schema");
        let valid_schema = apollo_compiler::validation::Valid::assume_valid_ref(&schema);
        let doc = r#"
            mutation ($showOk: Boolean!) {
                createPiiOrder(sku: "s1") {
                    id
                    ...OrderFrag
                    internalSecret @skip(if: true)
                    ok @include(if: $showOk)
                }
            }
            fragment OrderFrag on shop_OrderResult {
                maskedSsn: customerSsn
            }
        "#;
        let vars = json!({ "showOk": false });
        let vars_map = vars.as_object().expect("vars obj").clone();
        let validated =
            gap_ql::validate_document(valid_schema, doc, None, &vars_map).expect("validated");
        let op = validated.operation().expect("op");
        let Selection::Field(mut_field) = &op.selection_set.selections[0] else {
            panic!("expected field");
        };
        let mut raw = json!({
            "id": "ord-mut-1",
            "customerSsn": "123-45-6789",
            "internalSecret": "INTERNAL_NOT_SELECTED",
            "ok": true
        });
        sanitize_direct_mutation_typenames(&schema, "createPiiOrder", &mut raw);
        redact_direct_mutation_pii(&schema, "createPiiOrder", &mut raw);
        let projected = project_direct_mutation_field_result(
            &schema,
            &validated,
            &vars_map,
            "createPiiOrder",
            &mut_field.selection_set.selections,
            &raw,
        );
        assert_eq!(projected, json!({ "id": "ord-mut-1", "maskedSsn": "***" }));
    }

    // spec: GQL-002, FLOW-001, FLOW-005
    #[test]
    fn graphql_selection_collector_and_projector_honor_directives_aliases_fragments_and_typename() {
        let sdl = r#"
            type Query { ping: String }
        "#;
        let schema = gap_ql::with_gap_builtins(sdl).expect("schema");
        let valid_schema = apollo_compiler::validation::Valid::assume_valid_ref(&schema);
        let doc = r#"
            fragment PipeFields on PipelineResult {
                myState: state
                steps {
                    stepId: id
                    stepData: data @include(if: $withData)
                }
            }
            query($skipGap: Boolean!, $skipPipe: Boolean!, $withData: Boolean!) {
                __typename
                myGap: gap @skip(if: $skipGap) {
                    __typename
                    myPipe: pipeline(input: { steps: [{ id: "s0", gapql: "{ ping }" }] }) @skip(if: $skipPipe) {
                        __typename
                        ...PipeFields
                    }
                }
            }
        "#;

        let raw_pipe = json!({
            "taskId": null,
            "state": "COMPLETED",
            "partial": false,
            "steps": [
                {
                    "id": "s0",
                    "status": "COMPLETED",
                    "data": { "ping": "pong" },
                    "errors": []
                }
            ]
        });

        let vars_skip_gap = json!({ "skipGap": true, "skipPipe": false, "withData": true })
            .as_object()
            .expect("obj")
            .clone();
        let val_skip_gap =
            gap_ql::validate_document(valid_schema, doc, None, &vars_skip_gap).expect("valid");
        let op1 = val_skip_gap.operation().expect("op1");
        let sels1: Vec<&Selection> = op1.selection_set.selections.iter().collect();
        let active1 = collect_active_graphql_fields(
            &schema,
            &val_skip_gap.document,
            "Query",
            &sels1,
            &vars_skip_gap,
        )
        .expect("active1");
        assert_eq!(active1.len(), 1);
        assert_eq!(active1[0].name, "__typename");

        let vars_run = json!({ "skipGap": false, "skipPipe": false, "withData": false })
            .as_object()
            .expect("obj")
            .clone();
        let val_run = gap_ql::validate_document(valid_schema, doc, None, &vars_run).expect("valid");
        let op2 = val_run.operation().expect("op2");
        let sels2: Vec<&Selection> = op2.selection_set.selections.iter().collect();
        let active2 =
            collect_active_graphql_fields(&schema, &val_run.document, "Query", &sels2, &vars_run)
                .expect("active2");
        let gap_field = active2.iter().find(|f| f.name == "gap").expect("gap");
        let gap_subs = collect_active_graphql_fields(
            &schema,
            &val_run.document,
            "GapQuery",
            &gap_field.child_selections,
            &vars_run,
        )
        .expect("gap_subs");
        let pipe_field = gap_subs
            .iter()
            .find(|f| f.name == "pipeline")
            .expect("pipe");
        let projected = project_graphql_json_value(
            &schema,
            &val_run.document,
            "PipelineResult",
            &pipe_field.child_selections,
            &raw_pipe,
            &vars_run,
        )
        .expect("projected");
        assert_eq!(
            projected,
            json!({
                "__typename": "PipelineResult",
                "myState": "COMPLETED",
                "steps": [{ "stepId": "s0" }]
            })
        );
    }

    // spec: GQL-062, SEC-023
    #[test]
    fn fast_path_visibility_checks_all_operations_fragments_and_union_members() {
        let sdl = r#"
            type Order { id: ID! sku: String! }
            type SecretBox { secretVal: String! }
            type SecretVault { vaultCode: String! }
            union SecretUnion = SecretBox | SecretVault
            union MixedUnion = Order | SecretBox
            type Query {
                orders: [Order!]!
                secretOp: SecretBox
                secretSearch: [SecretUnion!]!
                mixedSearch: [MixedUnion!]!
            }
        "#;
        let schema = gap_ql::with_gap_builtins(sdl).expect("schema");
        let valid_schema = apollo_compiler::validation::Valid::assume_valid_ref(&schema);
        let vis = gap_ql::HiddenSetVisibility::new()
            .hide_type("SecretBox")
            .hide_type("SecretVault")
            .hide_field("Query", "secretOp");
        let empty_vars = serde_json::Map::new();

        // 1. Multi-op: selected Op1 is visible, unselected Op2 touches hidden `secretOp` -> must reject fast path.
        let multi_hidden_op = gap_ql::validate_document(
            valid_schema,
            "query Op1 { orders { id } } query Op2 { secretOp { secretVal } }",
            Some("Op1"),
            &empty_vars,
        )
        .expect("valid against unprojected schema");
        assert!(
            !validated_uses_only_visible_elements(&schema, &multi_hidden_op, &vis),
            "unselected operation touching hidden field must disable fast path"
        );

        // 2. Multi-op: selected Op1 is visible, unselected Op2 spreads fragment on hidden type -> must reject fast path.
        let multi_hidden_frag = gap_ql::validate_document(
            valid_schema,
            "query Op1 { orders { id } } query Op2 { mixedSearch { ...SecretFrag } } fragment SecretFrag on SecretBox { secretVal }",
            Some("Op1"),
            &empty_vars,
        )
        .expect("valid against unprojected schema");
        assert!(
            !validated_uses_only_visible_elements(&schema, &multi_hidden_frag, &vis),
            "fragment on hidden type referenced by unselected op must disable fast path"
        );

        // 3. Multi-op: all operations and fragments touch only visible elements -> fast path permitted.
        let multi_visible_op = gap_ql::validate_document(
            valid_schema,
            "query Op1 { orders { id } } query Op2 { orders { ...OrderSku } } fragment OrderSku on Order { sku }",
            Some("Op1"),
            &empty_vars,
        )
        .expect("valid visible multi-op");
        assert!(
            validated_uses_only_visible_elements(&schema, &multi_visible_op, &vis),
            "visible-only multi-op document must pass fast path"
        );

        // 4. Union with all members hidden -> must disable fast path to match `project_visible_schema`.
        let all_hidden_union = gap_ql::validate_document(
            valid_schema,
            "query { secretSearch { __typename } }",
            None,
            &empty_vars,
        )
        .expect("valid against unprojected schema");
        assert!(
            !validated_uses_only_visible_elements(&schema, &all_hidden_union, &vis),
            "union whose members are all hidden must disable fast path"
        );

        // 5. Mixed union selecting only visible member -> fast path permitted; selecting hidden member -> disabled.
        let mixed_visible = gap_ql::validate_document(
            valid_schema,
            "query { mixedSearch { __typename ... on Order { id } } }",
            None,
            &empty_vars,
        )
        .expect("valid mixed visible union query");
        assert!(
            validated_uses_only_visible_elements(&schema, &mixed_visible, &vis),
            "mixed union selecting visible member must pass fast path"
        );
        let mixed_hidden = gap_ql::validate_document(
            valid_schema,
            "query { mixedSearch { ... on SecretBox { secretVal } } }",
            None,
            &empty_vars,
        )
        .expect("valid against unprojected schema");
        assert!(
            !validated_uses_only_visible_elements(&schema, &mixed_hidden, &vis),
            "mixed union selecting hidden member must disable fast path"
        );
    }

    // spec: SEC-021, INV-04
    #[test]
    fn prune_denied_plan_node_normalizes_nested_empty_containers_to_none() {
        let branch = gap_core::ids::BranchId::new("shop").expect("branch id");
        let branch_uid = BranchUid::new_v7();
        let denied_fetch = PlanNode::Fetch(gap_plan::ir::Fetch {
            branch: branch.clone(),
            branch_uid,
            operation: "secretOp".to_owned(),
            arguments: BTreeMap::new(),
            selection: Vec::new(),
            response_key: "secretOp".to_owned(),
            directives: Vec::new(),
            pushdown: gap_plan::ir::Pushdown::default(),
        });
        let nested = PlanNode::Parallel {
            nodes: vec![PlanNode::Sequence {
                nodes: vec![denied_fetch],
            }],
        };
        let denied_keys = BTreeSet::from(["secretOp".to_owned()]);
        let mut pruned_keys = Vec::new();
        let pruned = prune_denied_plan_node(&nested, &denied_keys, &mut pruned_keys);
        assert!(
            pruned.is_none(),
            "nested Parallel(Sequence(denied)) must normalize to None, got {pruned:?}"
        );
        assert_eq!(pruned_keys, vec!["secretOp".to_owned()]);
    }

    // spec: GQL-062, TM-10, SEC-021, FLOW-003
    #[test]
    fn submit_task_step_zero_normalizes_whitespace_and_underscored_operation_forms() {
        use gap_core::ids::BranchId;
        use gap_core::snapshot::{Endpoint, Protocol};
        use gap_proto::ngc::v1::{
            Capabilities as ProtoCapabilities, ConnectorDescription, Limits as ProtoLimits,
            OpKind as ProtoOpKind, OperationDescriptor as ProtoOp, SideEffectHint,
        };
        use gap_snapshot::{BranchInput, SnapshotBuilder, compose};

        let shop_uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010102").expect("uid");
        let sdl = r#"
            type SecretVault { id: ID! vaultCode: String! }
            type Query {
                ping: String!
                secretVault: SecretVault
            }
        "#;
        let mk_proto_op = |name: &str| ProtoOp {
            name: name.to_owned(),
            kind: ProtoOpKind::Query as i32,
            description: name.to_owned(),
            input_schema: None,
            output_schema: None,
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 1,
            pagination: 0,
            key_fields: Vec::new(),
            annotations: std::collections::HashMap::new(),
        };
        let branch_in = BranchInput {
            id: BranchId::new("shop").expect("id"),
            uid: shop_uid,
            protocol: Protocol::Grpc,
            trust: TrustTier::T0,
            endpoint: Endpoint {
                uri: "https://shop.internal:8443".to_owned(),
                transport: "grpc".to_owned(),
            },
            description: ConnectorDescription {
                connector_id: "shop".to_owned(),
                connector_version: "1.0.0".to_owned(),
                ngc_version: "gap/0.1".to_owned(),
                protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
                spec_hash: "22".repeat(32),
                capabilities: Some(ProtoCapabilities::default()),
                limits: Some(ProtoLimits {
                    max_batch_size: 64,
                    max_in_flight: 64,
                    max_page_size: 200,
                    default_timeout_ms: 120_000,
                    max_response_bytes: 4_194_304,
                }),
                schema_sdl: sdl.to_owned(),
                operations: vec![mk_proto_op("ping"), mk_proto_op("secretVault")],
                meta: None,
                auth: None,
            },
            status: BranchStatus::Active,
        };
        let comp = compose(&[branch_in]).expect("compose");
        let tenant = TenantId::default_tenant();
        let base = Snapshot::empty_for_tenant(0, tenant.clone());
        let built_at = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
        let mut snap = SnapshotBuilder::new(&base, comp)
            .built_at(built_at)
            .builder("test")
            .build();

        // Simulate a schema exposing `Query.shop_secretVault` while `bd.operations` stores
        // `OperationId = "shop.secretVault"` (`name() == "secretVault"`).
        let underscored_sdl = r#"
            type shop_SecretVault { id: ID! vaultCode: String! }
            type Query {
                ping: String!
                shop_secretVault: shop_SecretVault
                secretVault: shop_SecretVault
            }
        "#;
        snap.schema = Arc::new(
            gap_ql::with_gap_builtins(underscored_sdl)
                .expect("schema")
                .into_inner(),
        );
        let snap = Arc::new(snap);

        let schema_src = include_str!("../../../policies/schema.cedarschema");
        let default_src = include_str!("../../../policies/default.cedar");
        let extra_src = r#"
            @id("forbid-shop-secret-vault-unit")
            forbid (
                principal == Principal::"operator",
                action in [Action::"Discover", Action::"Execute"],
                resource == Operation::"shop.secretVault"
            );
        "#;
        let policy = CompiledPolicySet::compile(schema_src, &[default_src, extra_src])
            .expect("compile cedar policy");
        let mut principal = Principal::new("operator", PrincipalKind::Service, tenant.clone());
        principal.scopes = BTreeSet::from(["read:all".to_owned(), "tasks:submit".to_owned()]);
        let authz_ctx = AuthzContext::minimal(tenant);
        let store = gap_ql::InMemoryPersistedStore::new();

        for forbidden_op in [
            " shop.secretVault ",
            "shop_secretVault",
            " shop_secretVault ",
            " secretVault ",
        ] {
            let steps = vec![ParsedSubmitStep {
                step_id: "s0".to_owned(),
                kind: ParsedSubmitStepKind::Operation {
                    operation: forbidden_op.to_owned(),
                    variables: serde_json::Map::new(),
                },
                bound_vars: BTreeSet::new(),
                variables_non_object: false,
            }];
            let err = authorize_submit_task_parsed_steps(
                &snap, &policy, &principal, "req-1", &authz_ctx, &store, None, &steps,
            )
            .expect_err("forbidden operation form must fail Step-0 with 403");
            match err {
                PipelineError::Transport { status, error, .. } => {
                    assert_eq!(
                        status,
                        axum::http::StatusCode::FORBIDDEN,
                        "op={forbidden_op} error={error:?}"
                    );
                    assert_eq!(error.code(), ErrorCode::Forbidden);
                    assert_eq!(error.message(), GENERIC_FORBIDDEN_MESSAGE);
                }
                PipelineError::GraphqlRequest { status, errors } => {
                    assert_eq!(
                        status,
                        axum::http::StatusCode::FORBIDDEN,
                        "op={forbidden_op} errors={errors:?}"
                    );
                    assert_eq!(errors[0].code(), ErrorCode::Forbidden);
                    assert_eq!(errors[0].message(), GENERIC_FORBIDDEN_MESSAGE);
                }
            }
        }

        // Bogus prefix (`evil.secretVault`) must NOT resolve `Query.secretVault` or leak `shop_SecretVault`,
        // and when hidden operations exist it fails closed with 403 GAP_FORBIDDEN (`SEC-021`, `SEC-084`).
        let bogus_steps = vec![ParsedSubmitStep {
            step_id: "s0".to_owned(),
            kind: ParsedSubmitStepKind::Operation {
                operation: "evil.secretVault".to_owned(),
                variables: serde_json::Map::new(),
            },
            bound_vars: BTreeSet::new(),
            variables_non_object: false,
        }];
        let bogus_err = authorize_submit_task_parsed_steps(
            &snap,
            &policy,
            &principal,
            "req-2",
            &authz_ctx,
            &store,
            None,
            &bogus_steps,
        )
        .expect_err(
            "unknown bogus prefix must reject uniformly with 403 GAP_FORBIDDEN when hidden ops exist",
        );
        match bogus_err {
            PipelineError::Transport { status, error, .. } => {
                assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
                assert_eq!(error.code(), ErrorCode::Forbidden);
                assert_eq!(error.message(), GENERIC_FORBIDDEN_MESSAGE);
            }
            PipelineError::GraphqlRequest { status, errors } => {
                assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
                assert_eq!(errors[0].code(), ErrorCode::Forbidden);
                assert_eq!(errors[0].message(), GENERIC_FORBIDDEN_MESSAGE);
            }
        }

        // Whitespace-only operation is rejected as 422 ValidationError.
        let empty_steps = vec![ParsedSubmitStep {
            step_id: "s0".to_owned(),
            kind: ParsedSubmitStepKind::Operation {
                operation: "   ".to_owned(),
                variables: serde_json::Map::new(),
            },
            bound_vars: BTreeSet::new(),
            variables_non_object: false,
        }];
        let empty_err = authorize_submit_task_parsed_steps(
            &snap,
            &policy,
            &principal,
            "req-3",
            &authz_ctx,
            &store,
            None,
            &empty_steps,
        )
        .expect_err("whitespace-only operation must fail validation");
        assert!(matches!(
            empty_err,
            PipelineError::GraphqlRequest {
                status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                ..
            }
        ));
    }

    // spec: GQL-051, FLOW-008, FLOW-009, FLOW-012, REC-009
    #[tokio::test]
    async fn wp_m8_18_execute_pipeline_stage_validates_mixed_mutations_before_execution() {
        use gap_core::ids::{BranchId, BranchUid};
        use gap_core::snapshot::{BranchStatus, Endpoint, Protocol, TrustTier};
        use gap_exec::InProcess;
        use gap_ngc_sdk::core::ServerConfig as SdkServerConfig;
        use gap_ngc_sdk::mock::MockConnector;
        use gap_plan::cache::{CachedPlan, PlanCache, PlanCacheConfig, PlanCacheStatus};
        use gap_proto::ngc::v1::{
            Capabilities as ProtoCapabilities, ConnectorDescription, Limits as ProtoLimits,
            MutateResponse, MutationOutcome, OpKind as ProtoOpKind,
            OperationDescriptor as ProtoOpDesc, SideEffectHint,
        };
        use gap_sec::authz::{FieldDecision, FieldDecisionOutcome, PlanAuthzReport};
        use gap_snapshot::compose::{BranchInput, compose};
        use gap_snapshot::{SnapshotBuilder, SnapshotHandle};

        let sdl = r#"
            type OrderRes { id: ID! ok: Boolean! }
            type Query { ping: String! }
            type Mutation { createOrder(sku: String!): OrderRes! }
        "#;
        let branch_uid =
            BranchUid::parse("018bcfe5-6c01-7010-8101-010101010199").expect("branch uid");
        let tenant = TenantId::new("acme").expect("tenant");

        let mk_op = |name: &str, kind: ProtoOpKind, se: SideEffectHint| ProtoOpDesc {
            name: name.to_owned(),
            kind: kind as i32,
            description: name.to_owned(),
            input_schema: None,
            output_schema: None,
            side_effect_hint: se as i32,
            idempotent_hint: true,
            supports_dry_run: true,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 1,
            pagination: 0,
            key_fields: Vec::new(),
            annotations: std::collections::HashMap::new(),
        };
        let branch_in = BranchInput {
            id: BranchId::new("shop").expect("id"),
            uid: branch_uid,
            protocol: Protocol::Grpc,
            trust: TrustTier::T0,
            endpoint: Endpoint {
                uri: "https://shop.internal:8443".to_owned(),
                transport: "grpc".to_owned(),
            },
            description: ConnectorDescription {
                connector_id: "shop".to_owned(),
                connector_version: "1.0.0".to_owned(),
                ngc_version: "gap/0.1".to_owned(),
                protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
                spec_hash: "22".repeat(32),
                capabilities: Some(ProtoCapabilities {
                    idempotency: true,
                    dry_run: true,
                    ..ProtoCapabilities::default()
                }),
                limits: Some(ProtoLimits {
                    max_batch_size: 64,
                    max_in_flight: 64,
                    max_page_size: 200,
                    default_timeout_ms: 120_000,
                    max_response_bytes: 4_194_304,
                }),
                schema_sdl: sdl.to_owned(),
                operations: vec![
                    mk_op("ping", ProtoOpKind::Query, SideEffectHint::SeNone),
                    mk_op(
                        "createOrder",
                        ProtoOpKind::Mutation,
                        SideEffectHint::SeReversible,
                    ),
                ],
                meta: None,
                auth: None,
            },
            status: BranchStatus::Active,
        };
        let comp = compose(&[branch_in]).expect("compose");
        let base = Snapshot::empty_for_tenant(0, tenant.clone());
        let built_at = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
        let snap = SnapshotBuilder::new(&base, comp)
            .built_at(built_at)
            .builder("test")
            .build();
        let snapshot = Arc::new(snap);
        let valid_schema = Valid::assume_valid_ref(&*snapshot.schema);

        let mut_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut_calls_c = Arc::clone(&mut_calls);
        let mock = MockConnector::new().on_mutate(move |_req, _scope| {
            mut_calls_c.fetch_add(1, Ordering::SeqCst);
            let mut m = Map::new();
            m.insert("id".to_owned(), Value::String("ord-1".to_owned()));
            m.insert("ok".to_owned(), Value::Bool(true));
            Ok(MutateResponse {
                outcome: MutationOutcome::OutcomeApplied as i32,
                was_replayed: false,
                result: Some(json_map_to_prost_struct(&m)),
                dry_run_report: None,
                compensation_token: String::new(),
                error: None,
            })
        });
        let clock: Arc<dyn gap_core::clock::Clock> =
            Arc::new(gap_core::clock::ManualClock::new(1_700_000_000_000));
        let in_proc = Arc::new(InProcess::from_connector(
            mock,
            SdkServerConfig::default().with_clock(Arc::clone(&clock)),
        ));
        let registry = Arc::new(
            ConnectorRegistry::builder()
                .register(branch_uid, in_proc, 16)
                .build(),
        );
        let state = AppState::new(
            Arc::new(SnapshotHandle::new((*snapshot).clone())),
            Arc::clone(&registry),
            Arc::new(PlanCache::new(PlanCacheConfig::default())),
            crate::config::TransportConfig::default(),
            Arc::new(crate::metrics::TransportMetrics::new()),
        );

        let mut principal = Principal::new("operator", PrincipalKind::Service, tenant);
        principal.scopes = BTreeSet::from(["read:all".to_owned(), "mutate:run".to_owned()]);
        let persisted_store = gap_ql::InMemoryPersistedStore::new();
        let vis = gap_ql::AllowAllVisibility::with_admin_schema(false);
        let plan_cfg = gap_plan::planner::PlanConfig::default();

        // Case 1: Mixed direct mutation with GraphQL default variable `$skipDirect: Boolean! = false`
        // and active `gap.runPipeline` (calling `execute_pipeline_stage` directly with empty
        // `req.variables`) MUST reject before executing the pipeline step (0 upstream calls).
        let mixed_doc = r#"
            mutation($skipDirect: Boolean! = false) {
                createOrder(sku: "direct") @skip(if: $skipDirect) { id ok }
                gap {
                    runPipeline(input: {
                        steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"pipe\") { id ok } }" }]
                    }) { state }
                }
            }
        "#;
        let validated_mixed =
            gap_ql::validate_document(valid_schema, mixed_doc, None, &Map::new()).expect("valid");
        let pipe_plan = gap_plan::pipeline::plan_pipeline_operation(
            &snapshot,
            &validated_mixed,
            &plan_cfg,
            gap_core::config::OperationMode::Open,
            false,
            &persisted_store,
            &vis,
        )
        .expect("pipeline plan");
        let cached_plan = CachedPlan {
            request_cost: gap_ql::CostEstimate {
                planned_cost: pipe_plan.cost.planned_cost,
                effective_budget: pipe_plan.cost.effective_budget,
                warnings: Vec::new(),
            },
            plan: Arc::new(pipe_plan),
            status: PlanCacheStatus::Miss,
        };
        let authz_outcome = AuthzOutcome {
            report: None,
            surface_fields: Vec::new(),
            authz_context: AuthzContext::minimal(principal.tenant.clone()),
            policy: None,
            dispatch_kind: OperationDispatchKind::Pipeline,
        };
        let exec_req = ExecStageRequest {
            request_id: "req-wp-m8-18-mixed".to_owned(),
            snapshot: Arc::clone(&snapshot),
            cached_plan,
            variables: Map::new(),
            include_tokens_estimate: false,
            sse_mode: false,
            deadline: Instant::now() + std::time::Duration::from_secs(5),
            cancel: CancellationToken::new(),
            principal: principal.clone(),
            operation_name: None,
            dispatch_kind: OperationDispatchKind::Pipeline,
            authz_outcome,
            authz_context: AuthzContext::minimal(principal.tenant.clone()),
            validated: validated_mixed,
            directives: gap_ql::ExecutableDirectives::default(),
            policy: None,
            request_receipt: false,
            dry_run: None,
            approval: None,
            context_id: None,
            idempotency_key: None,
            auth_session_id: "sess-wp-m8-18".to_owned(),
        };
        let resp_mixed = execute_pipeline_stage(&state, &exec_req).await;
        assert!(resp_mixed.data.is_none(), "mixed resp={resp_mixed:?}");
        assert!(!resp_mixed.extensions.partial);
        assert_eq!(resp_mixed.extensions.cost.actual, 0);
        assert_eq!(
            resp_mixed.errors[0].extensions.code,
            ErrorCode::UnsupportedFeature
        );
        assert_eq!(
            mut_calls.load(Ordering::SeqCst),
            0,
            "mixed direct+pipeline mutation must make 0 upstream calls"
        );

        // Case 2: Mixed direct mutation + `@skip(if: $skipPipe) runPipeline` (with `$skipPipe = true`
        // reusing a cached `DataflowPipeline` plan) + active `submitTask` MUST reject before
        // executing the direct mutation (0 upstream calls).
        let mixed_skip_pipe_doc = r#"
            mutation($skipPipe: Boolean!) {
                createOrder(sku: "direct-sneaky") { id ok }
                gap {
                    runPipeline(input: {
                        steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"pipe\") { id ok } }" }]
                    }) @skip(if: $skipPipe) { state }
                    submitTask(input: {
                        steps: [{ id: "t0", gapql: "{ ping }" }]
                    }) { id }
                }
            }
        "#;
        let vars_false = json!({ "skipPipe": false })
            .as_object()
            .expect("obj")
            .clone();
        let validated_plan_time =
            gap_ql::validate_document(valid_schema, mixed_skip_pipe_doc, None, &vars_false)
                .expect("valid plan-time");
        let pipe_plan_skip = gap_plan::pipeline::plan_pipeline_operation(
            &snapshot,
            &validated_plan_time,
            &plan_cfg,
            gap_core::config::OperationMode::Open,
            false,
            &persisted_store,
            &vis,
        )
        .expect("pipeline plan");
        let vars_true = json!({ "skipPipe": true })
            .as_object()
            .expect("obj")
            .clone();
        let validated_skip =
            gap_ql::validate_document(valid_schema, mixed_skip_pipe_doc, None, &vars_true)
                .expect("valid exec-time skip");
        let mut exec_req_skip = exec_req.clone();
        exec_req_skip.request_id = "req-wp-m8-18-skip-mixed".to_owned();
        exec_req_skip.validated = validated_skip;
        exec_req_skip.variables = vars_true;
        exec_req_skip.cached_plan = CachedPlan {
            request_cost: gap_ql::CostEstimate {
                planned_cost: pipe_plan_skip.cost.planned_cost,
                effective_budget: pipe_plan_skip.cost.effective_budget,
                warnings: Vec::new(),
            },
            plan: Arc::new(pipe_plan_skip),
            status: PlanCacheStatus::Hit,
        };
        let resp_skip = execute_pipeline_stage(&state, &exec_req_skip).await;
        assert!(resp_skip.data.is_none(), "skip resp={resp_skip:?}");
        assert!(!resp_skip.extensions.partial);
        assert_eq!(resp_skip.extensions.cost.actual, 0);
        assert_eq!(
            resp_skip.errors[0].extensions.code,
            ErrorCode::UnsupportedFeature
        );
        assert_eq!(
            mut_calls.load(Ordering::SeqCst),
            0,
            "direct + skipped runPipeline + active submitTask must make 0 upstream calls"
        );

        // Case 3: Canonical `GQL-051` partial rule in `apply_authz_report_to_response`:
        // `FailWhole` clears `partial` to `false`, and all-null `data` stays `partial = false`.
        let fail_whole_report = PlanAuthzReport {
            allowed_execution: false,
            policy_version_matches: true,
            policy_version_u64: 1,
            field_decisions: vec![FieldDecision {
                path: "ping".to_owned(),
                outcome: FieldDecisionOutcome::FailWhole,
                client_error: Some(GapError::new(
                    ErrorCode::Forbidden,
                    GENERIC_FORBIDDEN_MESSAGE,
                )),
            }],
            redaction_map: BTreeMap::new(),
            document_error: None,
        };
        let mut resp_fw = ExecResponse {
            data: Some(json!({ "ping": "ok" })),
            errors: Vec::new(),
            extensions: GapExtensions {
                generation: 1,
                cost: CostSummary {
                    planned: 1,
                    actual: 1,
                },
                partial: true,
                receipt: None,
                provenance: Vec::new(),
            },
        };
        apply_authz_report_to_response(Some(&fail_whole_report), &mut resp_fw);
        assert!(resp_fw.data.is_none());
        assert!(!resp_fw.extensions.partial);
        assert_eq!(resp_fw.errors.len(), 1);

        let all_null_report = PlanAuthzReport {
            allowed_execution: true,
            policy_version_matches: true,
            policy_version_u64: 1,
            field_decisions: vec![FieldDecision {
                path: "ping".to_owned(),
                outcome: FieldDecisionOutcome::NullWithError,
                client_error: Some(GapError::new(
                    ErrorCode::Forbidden,
                    GENERIC_FORBIDDEN_MESSAGE,
                )),
            }],
            redaction_map: BTreeMap::new(),
            document_error: None,
        };
        let mut resp_an = ExecResponse {
            data: Some(json!({ "ping": "ok" })),
            errors: Vec::new(),
            extensions: GapExtensions {
                generation: 1,
                cost: CostSummary {
                    planned: 1,
                    actual: 1,
                },
                partial: false,
                receipt: None,
                provenance: Vec::new(),
            },
        };
        apply_authz_report_to_response(Some(&all_null_report), &mut resp_an);
        assert_eq!(resp_an.data, Some(json!({ "ping": null })));
        assert!(
            !resp_an.extensions.partial,
            "all-null data after NullWithError must have partial=false under GQL-051"
        );
    }

    // spec: NGC-020, NGC-096, FED-007
    #[tokio::test]
    async fn registry_foreach_fetcher_enforces_foreach_collector_and_missing_complete() {
        use futures_util::stream;
        use gap_core::clock::ManualClock;
        use gap_core::ids::BranchId;
        use gap_core::snapshot::{BranchLimits, Capabilities, Endpoint, Protocol};
        use gap_exec::InProcess;
        use gap_exec::exec::NoopResponseRedactor;
        use gap_ngc_sdk::core::ServerConfig;
        use gap_ngc_sdk::mock::MockConnector;
        use gap_proto::ngc::v1::{Complete, QueryResponse, RowSetChunk, query_response};

        let sdl = r#"
            type Order { id: ID! customerId: ID! }
            type Query { ordersByCustomer(customerId: ID!): [Order!]! }
        "#;
        let schema = apollo_compiler::Schema::parse_and_validate(sdl, "join_unit.graphql")
            .expect("schema")
            .into_inner();
        let rhs_uid = BranchUid::from_unix_ms(22, [0x22; 10]);
        let mut snap = Snapshot::empty(1);
        snap.schema = Arc::new(schema);
        snap.branches.insert(
            rhs_uid,
            Arc::new(BranchDescriptor {
                id: BranchId::new("orders").expect("orders"),
                uid: rhs_uid,
                protocol: Protocol::Grpc,
                trust: TrustTier::T0,
                endpoint: Endpoint {
                    uri: "https://orders.internal:8443".to_owned(),
                    transport: "grpc".to_owned(),
                },
                capabilities: Capabilities {
                    foreach_batch: true,
                    ..Capabilities::default()
                },
                limits: BranchLimits::default(),
                spec_hash: [0x11; 32],
                pinned_desc_hash: [0x22; 32],
                synopsis: "orders".to_owned(),
                operations: Vec::new(),
                node_categories: Vec::new(),
                edge_predicates: Vec::new(),
                status: BranchStatus::Active,
                subgraph_query: false,
            }),
        );
        let snap = Arc::new(snap);

        let mk_row = |id: &str, cid: &str| {
            json_map_to_prost_struct(
                json!({ "id": id, "customerId": cid })
                    .as_object()
                    .expect("obj"),
            )
        };
        let complete = || {
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Complete(Complete {
                    upstream_calls: 1,
                    ..Complete::default()
                })),
            })
        };

        let run_fetch = |items: Vec<gap_ngc_sdk::connector::NgcResult<QueryResponse>>| {
            let snap = Arc::clone(&snap);
            async move {
                let clock = Arc::new(ManualClock::new(1_700_000_000_000));
                let mock = MockConnector::new()
                    .on_query(move |_req, _scope| Ok(Box::pin(stream::iter(items.clone()))));
                let branch = Arc::new(InProcess::from_connector(
                    mock,
                    ServerConfig::default().with_clock(clock),
                ));
                let registry = Arc::new(
                    ConnectorRegistry::builder()
                        .register(rhs_uid, branch, 8)
                        .build(),
                );
                let fetcher = RegistryForeachFetcher {
                    registry,
                    snapshot: snap,
                    branch_uid: rhs_uid,
                    branch_id: "orders".to_owned(),
                    operation: "ordersByCustomer".to_owned(),
                    fallback_rhs_type: Some("Order".to_owned()),
                    lhs_is_json: false,
                    response_key: "orders".to_owned(),
                    keys: vec![JoinKeyPair {
                        from: "id".to_owned(),
                        to: "customerId".to_owned(),
                    }],
                    selection: vec![SelectionField::leaf("id")],
                    variables: Map::new(),
                    deadline: Instant::now() + std::time::Duration::from_secs(5),
                    cancel: CancellationToken::new(),
                    request_receipt: false,
                    budget: Arc::new(ResponseSizeBudget::new(65_536, CancellationToken::new())),
                    cardinality: JoinCardinality::OneToMany,
                    rhs_elem_non_null: true,
                    redactor: Arc::new(NoopResponseRedactor),
                };
                fetcher
                    .fetch_batch(vec![vec![json!("c-1")], vec![json!("c-2")]])
                    .await
            }
        };

        // 1. Unknown foreach_index -> BranchError.
        let err_unknown = run_fetch(vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 99,
                    rows: vec![mk_row("o-1", "c-1")],
                    last_for_index: true,
                    error: None,
                })),
            }),
            complete(),
        ])
        .await
        .expect_err("unknown index must fail");
        assert_eq!(err_unknown.code(), ErrorCode::BranchError);

        // 2. Double close -> BranchError.
        let err_double = run_fetch(vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: vec![mk_row("o-1", "c-1")],
                    last_for_index: true,
                    error: None,
                })),
            }),
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: Vec::new(),
                    last_for_index: true,
                    error: None,
                })),
            }),
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 1,
                    rows: vec![mk_row("o-2", "c-2")],
                    last_for_index: true,
                    error: None,
                })),
            }),
            complete(),
        ])
        .await
        .expect_err("double close must fail");
        assert_eq!(err_double.code(), ErrorCode::BranchError);

        // 3. Row after close -> BranchError.
        let err_after = run_fetch(vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: vec![mk_row("o-1", "c-1")],
                    last_for_index: true,
                    error: None,
                })),
            }),
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: vec![mk_row("o-evil", "c-1")],
                    last_for_index: false,
                    error: None,
                })),
            }),
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 1,
                    rows: vec![mk_row("o-2", "c-2")],
                    last_for_index: true,
                    error: None,
                })),
            }),
            complete(),
        ])
        .await
        .expect_err("row after close must fail");
        assert_eq!(err_after.code(), ErrorCode::BranchError);

        // 4. Missing close on index 1 -> BranchError.
        let err_missing_close = run_fetch(vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: vec![mk_row("o-1", "c-1")],
                    last_for_index: true,
                    error: None,
                })),
            }),
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 1,
                    rows: vec![mk_row("o-2", "c-2")],
                    last_for_index: false,
                    error: None,
                })),
            }),
            complete(),
        ])
        .await
        .expect_err("missing close must fail");
        assert_eq!(err_missing_close.code(), ErrorCode::BranchError);

        // 5. Missing Complete -> ResponseTooLarge (truncated), never silently clean.
        let err_no_complete = run_fetch(vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: vec![mk_row("o-1", "c-1")],
                    last_for_index: true,
                    error: None,
                })),
            }),
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 1,
                    rows: vec![mk_row("o-2", "c-2")],
                    last_for_index: true,
                    error: None,
                })),
            }),
        ])
        .await
        .expect_err("missing Complete must fail as ResponseTooLarge");
        assert_eq!(err_no_complete.code(), ErrorCode::ResponseTooLarge);
    }
}
