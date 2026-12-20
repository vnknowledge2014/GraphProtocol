//! Deterministic, variable-independent, lock-free pipeline DAG planner and multiplicative
//! `GQL-041` cost bounder (`spec/12-pipeline.md`; `FLOW-005`, `FLOW-006`, `INV-02`, `RUN-013`).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use apollo_compiler::ast::{OperationType, Type, Value};
use apollo_compiler::executable::{Field, Selection};
use apollo_compiler::response::{JsonMap, JsonValue};
use apollo_compiler::validation::Valid;
use apollo_compiler::{ExecutableDocument, Name, Schema};
use gap_core::config::{LimitsConfig, OperationMode};
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::{
    BranchId, BranchUid, OperationId, STANDARD_INTROSPECTION_NAMES, is_reserved_root_field,
};
use gap_core::snapshot::{
    BranchDescriptor, BranchStatus, FieldCoordinate, OpKind, SideEffect, SideEffectLevel, Snapshot,
    TrustTier,
};
use gap_ql::{
    AllowAllVisibility, BindingMode, CostEstimate, EmptyPersistedStore, PersistedOperationStore,
    PipelineKind, PointerSegment, StepVarValue, ValidatedOperation, ValidatedPipeline,
    ValidatedPipelineStep, ValidatedStepTarget, Visibility, compute_operation_cost,
    compute_operation_cost_without_variables, extract_and_validate_pipeline,
};

use crate::ir::{
    ArgValue, BatchBindNode, BatchBindingPlan, DataflowBindNode, DataflowPipelineNode, Fetch,
    MutateNode, PipelinePlan, PipelineStepPlan, PipelineWavePlan, Plan, PlanCost, PlanNode,
    Pushdown, TraverseNode, ValueBindingPlan,
};
use crate::planner::{
    PlanConfig, ast_value_to_arg_value, collect_root_fields, flatten_subselection,
};

fn hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn step_var_to_arg_value(val: &StepVarValue) -> ArgValue {
    match val {
        StepVarValue::Literal(v) => ArgValue::Literal(v.clone()),
        StepVarValue::Variable(name) => ArgValue::Variable(name.clone()),
        StepVarValue::List(items) => {
            ArgValue::List(items.iter().map(step_var_to_arg_value).collect())
        }
        StepVarValue::Object(map) => ArgValue::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), step_var_to_arg_value(v)))
                .collect(),
        ),
    }
}

fn step_vars_to_btree(vars: &StepVarValue) -> BTreeMap<String, ArgValue> {
    match vars {
        StepVarValue::Object(map) => map
            .iter()
            .map(|(k, v)| (k.clone(), step_var_to_arg_value(v)))
            .collect(),
        StepVarValue::Literal(serde_json::Value::Object(map)) => map
            .iter()
            .map(|(k, v)| (k.clone(), ArgValue::Literal(v.clone())))
            .collect(),
        StepVarValue::Variable(var_name) => {
            let mut out = BTreeMap::new();
            out.insert(
                "__variables__".to_owned(),
                ArgValue::Variable(var_name.clone()),
            );
            out
        }
        _ => BTreeMap::new(),
    }
}

fn extract_compensate_op(schema: &Schema, parent_type: &str, field_name: &str) -> Option<String> {
    let field_def = schema.type_field(parent_type, field_name).ok()?;
    let comp_dir = field_def.directives.get("compensate")?;
    for arg in &comp_dir.arguments {
        if arg.name.as_str() == "with"
            && let Value::String(s) = &*arg.value
        {
            return Some(s.clone());
        }
    }
    None
}

fn extract_field_classification(schema: &Schema, parent_type: &str, field_name: &str) -> String {
    let Ok(field_def) = schema.type_field(parent_type, field_name) else {
        return "normal".to_owned();
    };
    if field_def.directives.has("pii") {
        return "pii".to_owned();
    }
    if let Some(auth_dir) = field_def.directives.get("auth") {
        for arg in &auth_dir.arguments {
            if arg.name.as_str() == "policy"
                && let Value::String(p) = &*arg.value
                && (p.contains("confidential") || p.contains("restricted") || p.contains("pii"))
            {
                return "confidential".to_owned();
            }
        }
    }
    "normal".to_owned()
}

fn reject_active_joins_in_selections(
    snapshot: &Snapshot,
    doc: &ExecutableDocument,
    selections: &[Selection],
    parent_type: &str,
    step_id: &str,
    visiting_fragments: &mut HashSet<Name>,
) -> GapResult<()> {
    if snapshot.joins.active_edge_count() == 0 {
        return Ok(());
    }
    for sel in selections {
        match sel {
            Selection::Field(field) => {
                let fname = field.name.as_str();
                if fname.starts_with("__") {
                    continue;
                }
                if snapshot.joins.lookup(parent_type, fname).is_some() {
                    return Err(GapError::new(
                        ErrorCode::UnsupportedFeature,
                        format!(
                            "step `{step_id}` field `{parent_type}.{fname}` uses cross-branch @join which is unsupported inside pipeline steps; use explicit step bindings (FLOW-002, FLOW-003)"
                        ),
                    ));
                }
                if !field.selection_set.selections.is_empty() {
                    let child_ty = field.definition.ty.inner_named_type().as_str();
                    reject_active_joins_in_selections(
                        snapshot,
                        doc,
                        &field.selection_set.selections,
                        child_ty,
                        step_id,
                        visiting_fragments,
                    )?;
                }
            }
            Selection::InlineFragment(inline) => {
                let next_ty = inline
                    .type_condition
                    .as_ref()
                    .map_or(parent_type, Name::as_str);
                reject_active_joins_in_selections(
                    snapshot,
                    doc,
                    &inline.selection_set.selections,
                    next_ty,
                    step_id,
                    visiting_fragments,
                )?;
            }
            Selection::FragmentSpread(spread) => {
                if visiting_fragments.insert(spread.fragment_name.clone())
                    && let Some(frag) = doc.fragments.get(&spread.fragment_name)
                {
                    reject_active_joins_in_selections(
                        snapshot,
                        doc,
                        &frag.selection_set.selections,
                        frag.type_condition().as_str(),
                        step_id,
                        visiting_fragments,
                    )?;
                }
            }
        }
    }
    Ok(())
}

const fn trust_rank(t: TrustTier) -> u8 {
    match t {
        TrustTier::T0 => 0,
        TrustTier::T1 => 1,
        TrustTier::T2 => 2,
    }
}

const fn branch_status_rank(s: BranchStatus) -> u8 {
    match s {
        BranchStatus::Active => 0,
        BranchStatus::Drift => 1,
        BranchStatus::Quarantined => 2,
        BranchStatus::Disabled => 3,
    }
}

const fn side_effect_rank(l: SideEffectLevel) -> u8 {
    match l {
        SideEffectLevel::None => 0,
        SideEffectLevel::Reversible => 1,
        SideEffectLevel::Irreversible => 2,
        SideEffectLevel::Unknown => 3,
    }
}

fn classification_rank(c: &str) -> u8 {
    match c {
        "pii" => 2,
        "confidential" => 1,
        _ => 0,
    }
}

fn check_branch_usable(branch: &BranchDescriptor) -> GapResult<()> {
    match branch.status {
        BranchStatus::Active | BranchStatus::Drift => Ok(()),
        BranchStatus::Quarantined => Err(GapError::new(
            ErrorCode::BranchQuarantined,
            format!("branch `{}` is quarantined", branch.id),
        )),
        BranchStatus::Disabled => Err(GapError::new(
            ErrorCode::BranchUnavailable,
            format!("branch `{}` is disabled", branch.id),
        )),
    }
}

#[derive(Clone)]
struct StepPrimaryMeta {
    branch: BranchId,
    branch_uid: BranchUid,
    trust_tier: TrustTier,
    branch_status: BranchStatus,
    spec_hash: [u8; 32],
    pinned_desc_hash: [u8; 32],
    max_batch_size: u32,
    operation_id: OperationId,
    operation_kind: OpKind,
    side_effect: SideEffect,
    idempotent: bool,
    compensate_operation: Option<String>,
    classification: String,
    operation_desc_hash: [u8; 32],
}

struct CompiledStepCore {
    node: PlanNode,
    meta: StepPrimaryMeta,
    all_branches: Vec<BranchDescriptor>,
    has_builtin_node: bool,
    step_cost: u64,
    step_warnings: Vec<String>,
}

fn compile_step_target(
    snapshot: &Snapshot,
    step: &ValidatedPipelineStep,
    config: &PlanConfig,
) -> GapResult<CompiledStepCore> {
    match &step.target {
        ValidatedStepTarget::Gapql { validated, .. }
        | ValidatedStepTarget::Persisted { validated, .. } => {
            let Some(op) = validated.operation() else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("step `{}` validated operation is missing", step.id),
                ));
            };
            // ADR-009 §6 / FLOW-005: compile structural step cost strictly without runtime
            // variable values so cached `PipelinePlan` and `plan_hash` remain variable-independent.
            let cost_est = compute_operation_cost_without_variables(
                validated,
                &config.limits,
                None,
                config.cost_model,
            )?;
            let step_warnings = cost_est.warnings;

            let mut root_fields = Vec::new();
            let mut visiting = HashSet::new();
            collect_root_fields(
                &validated.document,
                &op.selection_set.selections,
                &[],
                &mut visiting,
                &mut root_fields,
            )?;
            if root_fields.is_empty() {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("step `{}` selects zero root fields", step.id),
                ));
            }

            let (parent_type, expected_kind) = match op.operation_type {
                OperationType::Query => ("Query", OpKind::Query),
                OperationType::Mutation => ("Mutation", OpKind::Mutation),
                OperationType::Subscription => {
                    return Err(GapError::new(
                        ErrorCode::UnsupportedFeature,
                        "subscription steps are unsupported in pipelines",
                    ));
                }
            };

            let mut compiled_nodes = Vec::with_capacity(root_fields.len());
            let mut touched_branches: Vec<BranchDescriptor> = Vec::new();
            let mut has_builtin_node = false;

            let op_dry_run = op.directives.has("dryRun");

            for (root_field, root_directives) in root_fields {
                let field_name = root_field.name.as_str();
                if op.operation_type == OperationType::Query && field_name == "gap" {
                    let mut inner_fields = Vec::new();
                    let mut inner_visiting = HashSet::new();
                    collect_root_fields(
                        &validated.document,
                        &root_field.selection_set.selections,
                        &root_directives,
                        &mut inner_visiting,
                        &mut inner_fields,
                    )?;
                    if inner_fields.is_empty() {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!("step `{}` `gap` selection is empty", step.id),
                        ));
                    }
                    let gap_branch = BranchId::new("gap")?;
                    let gap_op_id = OperationId::new("gap.traverse")?;
                    let gap_uid = BranchUid::from_unix_ms(0, [0; 10]);

                    for (inner_field, inner_dirs) in inner_fields {
                        let inner_name = inner_field.name.as_str();
                        if inner_name != "traverse" {
                            return Err(GapError::new(
                                ErrorCode::UnsupportedFeature,
                                format!(
                                    "step `{}` built-in field `gap.{inner_name}` is unsupported in pipeline planning",
                                    step.id
                                ),
                            ));
                        }
                        let mut arguments = BTreeMap::new();
                        for arg in &inner_field.arguments {
                            arguments.insert(
                                arg.name.as_str().to_owned(),
                                ast_value_to_arg_value(&arg.value)?,
                            );
                        }
                        let mut selection = Vec::new();
                        let mut sub_visiting = HashSet::new();
                        let inner_ret_ty = inner_field.definition.ty.inner_named_type().as_str();
                        flatten_subselection(
                            &snapshot.schema,
                            &validated.document,
                            &inner_field.selection_set.selections,
                            inner_ret_ty,
                            &[],
                            &mut sub_visiting,
                            &mut selection,
                        )?;
                        let response_key = inner_field
                            .alias
                            .as_ref()
                            .map_or_else(|| "traverse".to_owned(), |a| a.as_str().to_owned());
                        let node = PlanNode::Traverse(Box::new(TraverseNode {
                            arguments,
                            selection,
                            response_key: response_key.clone(),
                            directives: inner_dirs,
                        }));
                        let meta = StepPrimaryMeta {
                            branch: gap_branch.clone(),
                            branch_uid: gap_uid,
                            trust_tier: TrustTier::T0,
                            branch_status: BranchStatus::Active,
                            spec_hash: [0; 32],
                            pinned_desc_hash: [0; 32],
                            max_batch_size: 0,
                            operation_id: gap_op_id.clone(),
                            operation_kind: OpKind::Query,
                            side_effect: SideEffect {
                                level: SideEffectLevel::None,
                                verified: true,
                                requires_approval: false,
                            },
                            idempotent: true,
                            compensate_operation: None,
                            classification: "normal".to_owned(),
                            operation_desc_hash: [0; 32],
                        };
                        has_builtin_node = true;
                        compiled_nodes.push((
                            gap_branch.clone(),
                            "traverse".to_owned(),
                            response_key,
                            node,
                            meta,
                        ));
                    }
                    continue;
                }

                if is_reserved_root_field(field_name)
                    || STANDARD_INTROSPECTION_NAMES.contains(&field_name)
                {
                    return Err(GapError::new(
                        ErrorCode::UnsupportedFeature,
                        format!(
                            "step `{}` built-in/introspection field `{field_name}` is unsupported in pipeline planning",
                            step.id
                        ),
                    ));
                }

                let coord = FieldCoordinate::new(parent_type, field_name);
                let Some(branch_uid) = snapshot.ownership.owner(&coord) else {
                    return Err(GapError::new(
                        ErrorCode::UnknownField,
                        format!(
                            "step `{}` field `{parent_type}.{field_name}` has no owning branch in snapshot generation {}",
                            step.id, snapshot.generation
                        ),
                    ));
                };
                let Some(branch_desc) = snapshot.branches.get(&branch_uid) else {
                    return Err(GapError::new(
                        ErrorCode::UnknownField,
                        format!("owning branch `{branch_uid}` missing in snapshot"),
                    ));
                };
                check_branch_usable(branch_desc)?;

                let Some(op_desc) = branch_desc
                    .operations
                    .iter()
                    .find(|d| d.kind == expected_kind && d.id.name() == field_name)
                else {
                    return Err(GapError::new(
                        ErrorCode::UnknownField,
                        format!(
                            "branch `{}` has no {expected_kind:?} operation matching `{parent_type}.{field_name}`",
                            branch_desc.id
                        ),
                    ));
                };

                let mut arguments = BTreeMap::new();
                for arg in &root_field.arguments {
                    arguments.insert(
                        arg.name.as_str().to_owned(),
                        ast_value_to_arg_value(&arg.value)?,
                    );
                }

                let mut selection = Vec::new();
                let mut sub_visiting = HashSet::new();
                let root_return_ty = root_field.definition.ty.inner_named_type().as_str();
                flatten_subselection(
                    &snapshot.schema,
                    &validated.document,
                    &root_field.selection_set.selections,
                    root_return_ty,
                    &[],
                    &mut sub_visiting,
                    &mut selection,
                )?;
                let mut join_visiting = HashSet::new();
                reject_active_joins_in_selections(
                    snapshot,
                    &validated.document,
                    &root_field.selection_set.selections,
                    root_return_ty,
                    &step.id,
                    &mut join_visiting,
                )?;

                let response_key = root_field
                    .alias
                    .as_ref()
                    .map_or_else(|| field_name.to_owned(), |a| a.as_str().to_owned());

                let node = match op.operation_type {
                    OperationType::Query => PlanNode::Fetch(Fetch {
                        branch: branch_desc.id.clone(),
                        branch_uid,
                        operation: field_name.to_owned(),
                        arguments,
                        selection,
                        response_key: response_key.clone(),
                        directives: root_directives,
                        pushdown: Pushdown::default(),
                    }),
                    OperationType::Mutation => {
                        let field_dry_run = op_dry_run || root_field.directives.has("dryRun");
                        PlanNode::Mutate(Box::new(MutateNode {
                            branch: branch_desc.id.clone(),
                            branch_uid,
                            operation: field_name.to_owned(),
                            arguments,
                            selection,
                            response_key: response_key.clone(),
                            directives: root_directives,
                            dry_run: field_dry_run,
                        }))
                    }
                    OperationType::Subscription => unreachable!(),
                };

                let comp = extract_compensate_op(&snapshot.schema, parent_type, field_name);
                let class = extract_field_classification(&snapshot.schema, parent_type, field_name);
                let meta = StepPrimaryMeta {
                    branch: branch_desc.id.clone(),
                    branch_uid,
                    trust_tier: branch_desc.trust,
                    branch_status: branch_desc.status,
                    spec_hash: branch_desc.spec_hash,
                    pinned_desc_hash: branch_desc.pinned_desc_hash,
                    max_batch_size: branch_desc.limits.max_batch_size,
                    operation_id: op_desc.id.clone(),
                    operation_kind: op_desc.kind,
                    side_effect: op_desc.side_effect,
                    idempotent: op_desc.idempotent,
                    compensate_operation: comp,
                    classification: class,
                    operation_desc_hash: op_desc.desc_hash,
                };

                if !touched_branches.iter().any(|b| b.uid == branch_desc.uid) {
                    touched_branches.push((**branch_desc).clone());
                }
                compiled_nodes.push((
                    branch_desc.id.clone(),
                    field_name.to_owned(),
                    response_key,
                    node,
                    meta,
                ));
            }

            touched_branches.sort_by(|a, b| a.id.cmp(&b.id));
            if op.operation_type == OperationType::Query {
                compiled_nodes.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
            }

            let Some(mut primary_meta) = compiled_nodes.first().map(|entry| entry.4.clone()) else {
                return Err(GapError::new(
                    ErrorCode::Internal,
                    "pipeline step missing primary operation metadata",
                ));
            };
            // Aggregate worst-case trust, branch status, side-effect, idempotency, and
            // classification across all leaf nodes in a multi-leaf pipeline step.
            for (_, _, _, _, m) in compiled_nodes.iter().skip(1) {
                if trust_rank(m.trust_tier) > trust_rank(primary_meta.trust_tier) {
                    primary_meta.trust_tier = m.trust_tier;
                }
                if branch_status_rank(m.branch_status)
                    > branch_status_rank(primary_meta.branch_status)
                {
                    primary_meta.branch_status = m.branch_status;
                }
                if side_effect_rank(m.side_effect.level)
                    > side_effect_rank(primary_meta.side_effect.level)
                {
                    primary_meta.side_effect.level = m.side_effect.level;
                }
                primary_meta.side_effect.verified &= m.side_effect.verified;
                primary_meta.side_effect.requires_approval |= m.side_effect.requires_approval;
                primary_meta.idempotent &= m.idempotent;
                if classification_rank(&m.classification)
                    > classification_rank(&primary_meta.classification)
                {
                    primary_meta.classification = m.classification.clone();
                }
            }

            let root_node = if compiled_nodes.len() == 1 {
                let Some((_, _, _, single, _)) = compiled_nodes.into_iter().next() else {
                    return Err(GapError::new(
                        ErrorCode::Internal,
                        "pipeline step compilation missing single node",
                    ));
                };
                single
            } else if op.operation_type == OperationType::Query {
                PlanNode::Parallel {
                    nodes: compiled_nodes
                        .into_iter()
                        .map(|(_, _, _, n, _)| n)
                        .collect(),
                }
            } else {
                PlanNode::Sequence {
                    nodes: compiled_nodes
                        .into_iter()
                        .map(|(_, _, _, n, _)| n)
                        .collect(),
                }
            };

            Ok(CompiledStepCore {
                node: root_node,
                meta: primary_meta,
                all_branches: touched_branches,
                has_builtin_node,
                step_cost: cost_est.planned_cost.max(1),
                step_warnings,
            })
        }
        ValidatedStepTarget::Operation {
            name,
            root_field,
            is_mutation,
            ..
        } => {
            let (parent_type, expected_kind) = if *is_mutation {
                ("Mutation", OpKind::Mutation)
            } else {
                ("Query", OpKind::Query)
            };
            let coord = FieldCoordinate::new(parent_type, root_field);
            let Some(branch_uid) = snapshot.ownership.owner(&coord) else {
                return Err(GapError::new(
                    ErrorCode::UnknownField,
                    format!(
                        "step `{}` operation `{parent_type}.{root_field}` has no owning branch",
                        step.id
                    ),
                ));
            };
            let Some(branch_desc) = snapshot.branches.get(&branch_uid) else {
                return Err(GapError::new(
                    ErrorCode::UnknownField,
                    format!("owning branch `{branch_uid}` missing in snapshot"),
                ));
            };
            if !name.starts_with("persisted:")
                && let Some((prefix, _)) = name.trim().split_once('.')
                && branch_desc.id.as_str() != prefix
            {
                return Err(GapError::new(
                    ErrorCode::UnknownField,
                    format!(
                        "step `{}` operation `{name}` does not match owning branch `{}`",
                        step.id, branch_desc.id
                    ),
                ));
            }
            check_branch_usable(branch_desc)?;
            let Some(op_desc) = branch_desc
                .operations
                .iter()
                .find(|d| d.kind == expected_kind && d.id.name() == root_field)
            else {
                return Err(GapError::new(
                    ErrorCode::UnknownField,
                    format!(
                        "branch `{}` has no {expected_kind:?} operation `{root_field}`",
                        branch_desc.id
                    ),
                ));
            };

            let mut arguments = step_vars_to_btree(&step.variables);
            for b in &step.bindings {
                arguments.insert(b.to_var.clone(), ArgValue::Variable(b.to_var.clone()));
            }
            let node = if *is_mutation {
                PlanNode::Mutate(Box::new(MutateNode {
                    branch: branch_desc.id.clone(),
                    branch_uid,
                    operation: root_field.clone(),
                    arguments,
                    selection: Vec::new(),
                    response_key: root_field.clone(),
                    directives: Vec::new(),
                    dry_run: false,
                }))
            } else {
                PlanNode::Fetch(Fetch {
                    branch: branch_desc.id.clone(),
                    branch_uid,
                    operation: root_field.clone(),
                    arguments,
                    selection: Vec::new(),
                    response_key: root_field.clone(),
                    directives: Vec::new(),
                    pushdown: Pushdown::default(),
                })
            };

            let comp = extract_compensate_op(&snapshot.schema, parent_type, root_field);
            let class = extract_field_classification(&snapshot.schema, parent_type, root_field);
            let step_cost = u64::from(op_desc.cost.weight.max(1));

            Ok(CompiledStepCore {
                node,
                meta: StepPrimaryMeta {
                    branch: branch_desc.id.clone(),
                    branch_uid,
                    trust_tier: branch_desc.trust,
                    branch_status: branch_desc.status,
                    spec_hash: branch_desc.spec_hash,
                    pinned_desc_hash: branch_desc.pinned_desc_hash,
                    max_batch_size: branch_desc.limits.max_batch_size,
                    operation_id: op_desc.id.clone(),
                    operation_kind: op_desc.kind,
                    side_effect: op_desc.side_effect,
                    idempotent: op_desc.idempotent,
                    compensate_operation: comp,
                    classification: class,
                    operation_desc_hash: op_desc.desc_hash,
                },
                all_branches: vec![(**branch_desc).clone()],
                has_builtin_node: false,
                step_cost,
                step_warnings: Vec::new(),
            })
        }
    }
}

fn find_exec_field<'a>(
    doc: &'a ExecutableDocument,
    selections: &'a [Selection],
    response_key: &str,
    visited: &mut BTreeSet<String>,
) -> Option<&'a Field> {
    for sel in selections {
        match sel {
            Selection::Field(field) => {
                let key = field
                    .alias
                    .as_ref()
                    .map_or(field.name.as_str(), Name::as_str);
                if key == response_key {
                    return Some(field);
                }
            }
            Selection::InlineFragment(inline) => {
                if let Some(found) =
                    find_exec_field(doc, &inline.selection_set.selections, response_key, visited)
                {
                    return Some(found);
                }
            }
            Selection::FragmentSpread(spread) => {
                let name = spread.fragment_name.as_str().to_owned();
                if visited.insert(name)
                    && let Some(frag) = doc.fragments.get(&spread.fragment_name)
                    && let Some(found) =
                        find_exec_field(doc, &frag.selection_set.selections, response_key, visited)
                {
                    return Some(found);
                }
            }
        }
    }
    None
}

fn extract_int_limit(val: &Value, coerced_variables: Option<&JsonMap>) -> Option<u64> {
    match val {
        Value::Int(i) => i
            .try_to_i32()
            .ok()
            .map(|n| u64::try_from(n.max(0)).unwrap_or(0)),
        Value::Variable(var_name) => coerced_variables
            .and_then(|vars| vars.get(var_name.as_str()))
            .and_then(JsonValue::as_i64)
            .map(|n| u64::try_from(n.max(0)).unwrap_or(0)),
        _ => None,
    }
}

fn list_field_bound_with_vars(
    field: &Field,
    coerced_variables: Option<&JsonMap>,
    limits: &LimitsConfig,
) -> u64 {
    let default_list = u64::from(limits.default_list_size);
    let mut m = default_list;

    // 1. Check `@cost(listSize: ...)` on schema definition
    if let Some(cost_dir) = field.definition.directives.get("cost") {
        for arg in &cost_dir.arguments {
            if arg.name.as_str() == "listSize"
                && let Some(ls) = extract_int_limit(&arg.value, None)
            {
                m = m.min(ls);
            }
        }
    }

    // 2. Check `first`, `limit`, `pageSize`, `topK` on direct arguments
    let mut explicit_arg_bound: Option<u64> = None;
    for arg_name in ["first", "limit", "pageSize", "topK"] {
        if let Some(arg) = field.arguments.iter().find(|a| a.name.as_str() == arg_name)
            && let Some(v) = extract_int_limit(&arg.value, coerced_variables)
        {
            explicit_arg_bound = Some(v);
            break;
        }
    }

    // 3. Check `input: { topK | limit | first | pageSize }` (e.g. `searchVectors(input: { topK: 10 })`)
    if explicit_arg_bound.is_none()
        && let Some(input_arg) = field.arguments.iter().find(|a| a.name.as_str() == "input")
    {
        match &*input_arg.value {
            Value::Object(entries) => {
                for key in ["topK", "first", "limit", "pageSize"] {
                    if let Some((_, val)) = entries.iter().find(|(k, _)| k.as_str() == key)
                        && let Some(v) = extract_int_limit(val, coerced_variables)
                    {
                        explicit_arg_bound = Some(v);
                        break;
                    }
                }
            }
            Value::Variable(var_name) => {
                if let Some(obj) = coerced_variables
                    .and_then(|vars| vars.get(var_name.as_str()))
                    .and_then(JsonValue::as_object)
                {
                    for key in ["topK", "first", "limit", "pageSize"] {
                        if let Some(v) = obj.get(key).and_then(JsonValue::as_i64) {
                            explicit_arg_bound = Some(u64::try_from(v.max(0)).unwrap_or(0));
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // 4. Check schema default value on `first` / `limit` / `pageSize` / `topK`
    if explicit_arg_bound.is_none() {
        for arg_name in ["first", "limit", "pageSize", "topK"] {
            if let Some(arg_def) = field
                .definition
                .arguments
                .iter()
                .find(|d| d.name.as_str() == arg_name)
                && let Some(def_val) = &arg_def.default_value
                && let Some(v) = extract_int_limit(def_val, None)
            {
                explicit_arg_bound = Some(v);
                break;
            }
        }
    }

    if let Some(arg_ls) = explicit_arg_bound {
        m = m.min(arg_ls);
    }

    m
}

fn unwrap_list(ty: &Type) -> Option<&Type> {
    match ty {
        Type::List(inner) | Type::NonNullList(inner) => Some(inner),
        Type::Named(_) | Type::NonNullNamed(_) => None,
    }
}

fn is_list(ty: &Type) -> bool {
    matches!(ty, Type::List(_) | Type::NonNullList(_))
}

fn unwrap_list_str(ty: &str) -> Option<&str> {
    let trimmed = ty.trim();
    let non_null_stripped = trimmed.strip_suffix('!').unwrap_or(trimmed).trim();
    non_null_stripped.strip_prefix('[')?.strip_suffix(']')
}

fn path_list_bound(
    producer: &ValidatedPipelineStep,
    producer_fanout: u64,
    segments: &[PointerSegment],
    use_request_vars: bool,
    limits: &LimitsConfig,
) -> u64 {
    let producer_is_foreach = producer
        .bindings
        .iter()
        .any(|b| b.mode == BindingMode::ForeachItem);

    let (doc, root_selections, coerced_vars) = match &producer.target {
        ValidatedStepTarget::Gapql { validated, .. }
        | ValidatedStepTarget::Persisted { validated, .. } => {
            let Some(op) = validated.operation() else {
                return producer_fanout;
            };
            let vars = if use_request_vars {
                Some(&*validated.coerced_variables)
            } else {
                None
            };
            (&validated.document, &op.selection_set.selections, vars)
        }
        ValidatedStepTarget::Operation {
            root_field,
            output_type,
            ..
        } => {
            let mut seg_idx = 0usize;
            let mut saw_wildcard = false;
            let mut bound = if producer_is_foreach {
                match segments.first() {
                    Some(PointerSegment::Wildcard) => {
                        seg_idx = 1;
                        saw_wildcard = true;
                        producer_fanout
                    }
                    Some(PointerSegment::Key(_)) => {
                        seg_idx = 1;
                        1
                    }
                    None => return producer_fanout,
                }
            } else {
                producer_fanout
            };

            let Some(PointerSegment::Key(root_key)) = segments.get(seg_idx) else {
                return bound.saturating_mul(u64::from(limits.default_list_size));
            };
            if !root_field.is_empty() && root_key != root_field {
                return bound;
            }
            seg_idx += 1;

            let mut cur_ty: &str = output_type.as_str();
            if seg_idx == segments.len() && unwrap_list_str(cur_ty).is_some() {
                return bound.saturating_mul(u64::from(limits.default_list_size));
            }

            let mut handled_json = false;
            while seg_idx < segments.len() {
                if unwrap_list_str(cur_ty).is_none()
                    && cur_ty.trim().trim_end_matches('!') == "JSON"
                {
                    let wc_count = segments[seg_idx..]
                        .iter()
                        .filter(|s| matches!(s, PointerSegment::Wildcard))
                        .count();
                    if wc_count > 0 {
                        for _ in 0..wc_count {
                            bound = bound.saturating_mul(u64::from(limits.default_list_size));
                        }
                    } else if !saw_wildcard {
                        bound = bound.saturating_mul(u64::from(limits.default_list_size));
                    }
                    handled_json = true;
                    break;
                }

                match &segments[seg_idx] {
                    PointerSegment::Wildcard => {
                        if let Some(inner) = unwrap_list_str(cur_ty) {
                            bound = bound.saturating_mul(u64::from(limits.default_list_size));
                            saw_wildcard = true;
                            cur_ty = inner;
                            seg_idx += 1;
                        } else {
                            break;
                        }
                    }
                    PointerSegment::Key(k)
                        if k.bytes().all(|b| b.is_ascii_digit())
                            && unwrap_list_str(cur_ty).is_some() =>
                    {
                        if let Some(inner) = unwrap_list_str(cur_ty) {
                            cur_ty = inner;
                            seg_idx += 1;
                            if seg_idx == segments.len() && unwrap_list_str(cur_ty).is_some() {
                                bound = bound.saturating_mul(u64::from(limits.default_list_size));
                            }
                        } else {
                            break;
                        }
                    }
                    PointerSegment::Key(_) => {
                        break;
                    }
                }
            }

            if !handled_json
                && seg_idx == segments.len()
                && unwrap_list_str(cur_ty).is_none()
                && cur_ty.trim().trim_end_matches('!') == "JSON"
                && !saw_wildcard
            {
                bound = bound.saturating_mul(u64::from(limits.default_list_size));
            }

            return bound;
        }
    };

    let mut seg_idx = 0usize;
    let mut saw_wildcard = false;
    let mut bound = if producer_is_foreach {
        match segments.first() {
            Some(PointerSegment::Wildcard) => {
                seg_idx = 1;
                saw_wildcard = true;
                producer_fanout
            }
            Some(PointerSegment::Key(_)) => {
                seg_idx = 1;
                1
            }
            None => return producer_fanout,
        }
    } else {
        producer_fanout
    };

    let Some(PointerSegment::Key(root_key)) = segments.get(seg_idx) else {
        // Remaining segments start with `[*]` at root without a field key.
        return bound.saturating_mul(u64::from(limits.default_list_size));
    };
    let mut visited = BTreeSet::new();
    let Some(mut cur_field) = find_exec_field(doc, root_selections, root_key, &mut visited) else {
        return bound;
    };
    let mut cur_ty: &Type = &cur_field.definition.ty;
    seg_idx += 1;

    if seg_idx == segments.len() && is_list(cur_ty) {
        return bound.saturating_mul(list_field_bound_with_vars(cur_field, coerced_vars, limits));
    }

    let mut is_outer_field_ty = true;
    let mut handled_json = false;
    while seg_idx < segments.len() {
        if !is_list(cur_ty) && cur_ty.inner_named_type().as_str() == "JSON" {
            let wc_count = segments[seg_idx..]
                .iter()
                .filter(|s| matches!(s, PointerSegment::Wildcard))
                .count();
            if wc_count > 0 {
                for _ in 0..wc_count {
                    bound = bound.saturating_mul(u64::from(limits.default_list_size));
                }
            } else if !saw_wildcard {
                bound = bound.saturating_mul(u64::from(limits.default_list_size));
            }
            handled_json = true;
            break;
        }

        match &segments[seg_idx] {
            PointerSegment::Wildcard => {
                if let Some(inner) = unwrap_list(cur_ty) {
                    let step_bound = if is_outer_field_ty {
                        list_field_bound_with_vars(cur_field, coerced_vars, limits)
                    } else {
                        u64::from(limits.default_list_size)
                    };
                    bound = bound.saturating_mul(step_bound);
                    saw_wildcard = true;
                    cur_ty = inner;
                    is_outer_field_ty = false;
                    seg_idx += 1;
                } else {
                    break;
                }
            }
            PointerSegment::Key(k) if k.bytes().all(|b| b.is_ascii_digit()) && is_list(cur_ty) => {
                // Numeric array index selects a single element (`* 1`).
                if let Some(inner) = unwrap_list(cur_ty) {
                    cur_ty = inner;
                    is_outer_field_ty = false;
                    seg_idx += 1;
                    if seg_idx == segments.len() && is_list(cur_ty) {
                        bound = bound.saturating_mul(u64::from(limits.default_list_size));
                    }
                } else {
                    break;
                }
            }
            PointerSegment::Key(k) => {
                if is_list(cur_ty) {
                    break;
                }
                let mut f_visited = BTreeSet::new();
                let Some(next_f) =
                    find_exec_field(doc, &cur_field.selection_set.selections, k, &mut f_visited)
                else {
                    break;
                };
                cur_field = next_f;
                cur_ty = &cur_field.definition.ty;
                is_outer_field_ty = true;
                seg_idx += 1;
                if seg_idx == segments.len() && is_list(cur_ty) {
                    bound = bound.saturating_mul(list_field_bound_with_vars(
                        cur_field,
                        coerced_vars,
                        limits,
                    ));
                }
            }
        }
    }

    if !handled_json
        && seg_idx == segments.len()
        && !is_list(cur_ty)
        && cur_ty.inner_named_type().as_str() == "JSON"
        && !saw_wildcard
    {
        bound = bound.saturating_mul(u64::from(limits.default_list_size));
    }

    bound
}

struct StepCostMeta {
    primary_branch: BranchId,
    operation_id: OperationId,
    all_branches: Vec<BranchDescriptor>,
    has_builtin_node: bool,
    is_mutation: bool,
    step_cost: u64,
    step_warnings: Vec<String>,
}

fn inspect_step_cost_meta(
    snapshot: &Snapshot,
    step: &ValidatedPipelineStep,
    config: &PlanConfig,
) -> GapResult<StepCostMeta> {
    match &step.target {
        ValidatedStepTarget::Gapql { validated, .. }
        | ValidatedStepTarget::Persisted { validated, .. } => {
            let Some(op) = validated.operation() else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("step `{}` validated operation is missing", step.id),
                ));
            };
            let cost_est =
                compute_operation_cost(validated, &config.limits, None, config.cost_model)?;
            let mut root_fields = Vec::new();
            let mut visiting = HashSet::new();
            collect_root_fields(
                &validated.document,
                &op.selection_set.selections,
                &[],
                &mut visiting,
                &mut root_fields,
            )?;
            if root_fields.is_empty() {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("step `{}` selects zero root fields", step.id),
                ));
            }
            let (parent_type, expected_kind) = match op.operation_type {
                OperationType::Query => ("Query", OpKind::Query),
                OperationType::Mutation => ("Mutation", OpKind::Mutation),
                OperationType::Subscription => {
                    return Err(GapError::new(
                        ErrorCode::UnsupportedFeature,
                        "subscription steps are unsupported in pipelines",
                    ));
                }
            };

            let mut primary_keys: Vec<(BranchId, String, String, OperationId)> =
                Vec::with_capacity(root_fields.len());
            let mut touched_branches: Vec<BranchDescriptor> = Vec::new();
            let mut has_builtin_node = false;

            for (root_field, _) in root_fields {
                let field_name = root_field.name.as_str();
                if op.operation_type == OperationType::Query && field_name == "gap" {
                    let mut inner_fields = Vec::new();
                    let mut inner_visiting = HashSet::new();
                    collect_root_fields(
                        &validated.document,
                        &root_field.selection_set.selections,
                        &[],
                        &mut inner_visiting,
                        &mut inner_fields,
                    )?;
                    if inner_fields.is_empty() {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!("step `{}` `gap` selection is empty", step.id),
                        ));
                    }
                    let gap_branch = BranchId::new("gap")?;
                    let gap_op_id = OperationId::new("gap.traverse")?;
                    for (inner_field, _) in inner_fields {
                        if inner_field.name.as_str() != "traverse" {
                            return Err(GapError::new(
                                ErrorCode::UnsupportedFeature,
                                format!(
                                    "step `{}` built-in field `gap.{}` is unsupported in pipeline planning",
                                    step.id, inner_field.name
                                ),
                            ));
                        }
                        let response_key = inner_field
                            .alias
                            .as_ref()
                            .map_or_else(|| "traverse".to_owned(), |a| a.as_str().to_owned());
                        has_builtin_node = true;
                        primary_keys.push((
                            gap_branch.clone(),
                            "traverse".to_owned(),
                            response_key,
                            gap_op_id.clone(),
                        ));
                    }
                    continue;
                }
                if is_reserved_root_field(field_name)
                    || STANDARD_INTROSPECTION_NAMES.contains(&field_name)
                {
                    return Err(GapError::new(
                        ErrorCode::UnsupportedFeature,
                        format!(
                            "step `{}` built-in/introspection field `{field_name}` is unsupported in pipeline planning",
                            step.id
                        ),
                    ));
                }
                let coord = FieldCoordinate::new(parent_type, field_name);
                let Some(branch_uid) = snapshot.ownership.owner(&coord) else {
                    return Err(GapError::new(
                        ErrorCode::UnknownField,
                        format!(
                            "step `{}` field `{parent_type}.{field_name}` has no owning branch in snapshot generation {}",
                            step.id, snapshot.generation
                        ),
                    ));
                };
                let Some(branch_desc) = snapshot.branches.get(&branch_uid) else {
                    return Err(GapError::new(
                        ErrorCode::UnknownField,
                        format!("owning branch `{branch_uid}` missing in snapshot"),
                    ));
                };
                check_branch_usable(branch_desc)?;
                let Some(op_desc) = branch_desc
                    .operations
                    .iter()
                    .find(|d| d.kind == expected_kind && d.id.name() == field_name)
                else {
                    return Err(GapError::new(
                        ErrorCode::UnknownField,
                        format!(
                            "branch `{}` has no {expected_kind:?} operation matching `{parent_type}.{field_name}`",
                            branch_desc.id
                        ),
                    ));
                };
                if !touched_branches.iter().any(|b| b.uid == branch_desc.uid) {
                    touched_branches.push((**branch_desc).clone());
                }
                let mut join_visiting = HashSet::new();
                let root_return_ty = root_field.definition.ty.inner_named_type().as_str();
                reject_active_joins_in_selections(
                    snapshot,
                    &validated.document,
                    &root_field.selection_set.selections,
                    root_return_ty,
                    &step.id,
                    &mut join_visiting,
                )?;
                let response_key = root_field
                    .alias
                    .as_ref()
                    .map_or_else(|| field_name.to_owned(), |a| a.as_str().to_owned());
                primary_keys.push((
                    branch_desc.id.clone(),
                    field_name.to_owned(),
                    response_key,
                    op_desc.id.clone(),
                ));
            }

            if op.operation_type == OperationType::Query {
                primary_keys.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
            }
            let Some((primary_branch, _, _, operation_id)) = primary_keys.into_iter().next() else {
                return Err(GapError::new(
                    ErrorCode::Internal,
                    "pipeline step missing primary operation metadata",
                ));
            };

            Ok(StepCostMeta {
                primary_branch,
                operation_id,
                all_branches: touched_branches,
                has_builtin_node,
                is_mutation: op.operation_type == OperationType::Mutation,
                step_cost: cost_est.planned_cost.max(1),
                step_warnings: cost_est.warnings,
            })
        }
        ValidatedStepTarget::Operation {
            name,
            root_field,
            is_mutation,
            ..
        } => {
            let (parent_type, expected_kind) = if *is_mutation {
                ("Mutation", OpKind::Mutation)
            } else {
                ("Query", OpKind::Query)
            };
            let coord = FieldCoordinate::new(parent_type, root_field);
            let Some(branch_uid) = snapshot.ownership.owner(&coord) else {
                return Err(GapError::new(
                    ErrorCode::UnknownField,
                    format!(
                        "step `{}` operation `{parent_type}.{root_field}` has no owning branch",
                        step.id
                    ),
                ));
            };
            let Some(branch_desc) = snapshot.branches.get(&branch_uid) else {
                return Err(GapError::new(
                    ErrorCode::UnknownField,
                    format!("owning branch `{branch_uid}` missing in snapshot"),
                ));
            };
            if !name.starts_with("persisted:")
                && let Some((prefix, _)) = name.trim().split_once('.')
                && branch_desc.id.as_str() != prefix
            {
                return Err(GapError::new(
                    ErrorCode::UnknownField,
                    format!(
                        "step `{}` operation `{name}` does not match owning branch `{}`",
                        step.id, branch_desc.id
                    ),
                ));
            }
            check_branch_usable(branch_desc)?;
            let Some(op_desc) = branch_desc
                .operations
                .iter()
                .find(|d| d.kind == expected_kind && d.id.name() == root_field)
            else {
                return Err(GapError::new(
                    ErrorCode::UnknownField,
                    format!(
                        "branch `{}` has no {expected_kind:?} operation `{root_field}`",
                        branch_desc.id
                    ),
                ));
            };
            Ok(StepCostMeta {
                primary_branch: branch_desc.id.clone(),
                operation_id: op_desc.id.clone(),
                all_branches: vec![(**branch_desc).clone()],
                has_builtin_node: false,
                is_mutation: *is_mutation,
                step_cost: u64::from(op_desc.cost.weight.max(1)),
                step_warnings: Vec::new(),
            })
        }
    }
}

fn check_foreach_batchability(
    step_id: &str,
    all_branches: &[BranchDescriptor],
    has_builtin_node: bool,
    is_mutation: bool,
    allow_per_key_fallback: bool,
    warnings: &mut Vec<String>,
) -> GapResult<bool> {
    if is_mutation {
        return Err(GapError::new(
            ErrorCode::UnsupportedFeature,
            format!(
                "step `{step_id}` FOREACH_ITEM step requires a single Fetch target (cannot target Mutation, FLOW-003, FLOW-006)"
            ),
        ));
    }
    let unbatchable_branch = all_branches
        .iter()
        .find(|b| !b.capabilities.foreach_batch || b.limits.max_batch_size == 0);
    if let Some(bad_b) = unbatchable_branch {
        if !allow_per_key_fallback {
            return Err(GapError::new(
                ErrorCode::JoinNotBatchable,
                format!(
                    "step `{step_id}` FOREACH_ITEM binding targets branch `{}` which does not support foreach batching (`allow_per_key_fallback = false`, FLOW-006)",
                    bad_b.id
                ),
            ));
        }
        warnings.push(format!(
            "per_key_fallback_used=true for step `{step_id}` on unbatchable branch `{}` (capped at 16 items)",
            bad_b.id
        ));
        return Ok(true);
    }
    if has_builtin_node || all_branches.is_empty() {
        if !allow_per_key_fallback {
            return Err(GapError::new(
                ErrorCode::JoinNotBatchable,
                format!(
                    "step `{step_id}` FOREACH_ITEM binding targets built-in `gap.traverse` which does not support `QueryRequest.foreach` batching (`allow_per_key_fallback = false`, FLOW-006)"
                ),
            ));
        }
        warnings.push(format!(
            "per_key_fallback_used=true for step `{step_id}` on built-in `gap.traverse` (capped at 16 items)"
        ));
        return Ok(true);
    }
    Ok(false)
}

struct DagWaves<'a> {
    id_to_idx: BTreeMap<&'a str, usize>,
    deps_of: Vec<BTreeSet<usize>>,
    wave_indices: Vec<Vec<usize>>,
}

fn build_dag_waves<'a, F>(
    validated: &'a ValidatedPipeline,
    primary_key_for: F,
) -> GapResult<DagWaves<'a>>
where
    F: Fn(usize) -> (&'a str, &'a str),
{
    let n = validated.steps.len();
    let mut id_to_idx: BTreeMap<&'a str, usize> = BTreeMap::new();
    for (idx, step) in validated.steps.iter().enumerate() {
        id_to_idx.insert(step.id.as_str(), idx);
    }

    let mut deps_of: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut in_degree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];

    for (idx, step) in validated.steps.iter().enumerate() {
        for dep in &step.depends_on {
            if let Some(&d_idx) = id_to_idx.get(dep.as_str()) {
                if d_idx == idx {
                    return Err(GapError::new(
                        ErrorCode::CycleUnbounded,
                        format!("step `{}` cannot depend on itself", step.id),
                    ));
                }
                deps_of[idx].insert(d_idx);
            }
        }
        for b in &step.bindings {
            if let Some(&f_idx) = id_to_idx.get(b.from_step.as_str()) {
                if f_idx == idx {
                    return Err(GapError::new(
                        ErrorCode::CycleUnbounded,
                        format!("step `{}` binding cannot reference itself", step.id),
                    ));
                }
                deps_of[idx].insert(f_idx);
            }
        }
        in_degree[idx] = deps_of[idx].len();
        for &d_idx in &deps_of[idx] {
            dependents[d_idx].push(idx);
        }
    }

    let mut current_wave: Vec<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
    let mut wave_indices: Vec<Vec<usize>> = Vec::new();
    let mut visited_count = 0usize;

    while !current_wave.is_empty() {
        current_wave.sort_by(|&a, &b| {
            let (ba, oa) = primary_key_for(a);
            let (bb, ob) = primary_key_for(b);
            (validated.steps[a].id.as_str(), ba, oa).cmp(&(validated.steps[b].id.as_str(), bb, ob))
        });
        visited_count += current_wave.len();
        let mut next_wave = Vec::new();
        for &u in &current_wave {
            for &v in &dependents[u] {
                in_degree[v] = in_degree[v].saturating_sub(1);
                if in_degree[v] == 0 {
                    next_wave.push(v);
                }
            }
        }
        wave_indices.push(current_wave);
        current_wave = next_wave;
    }

    if visited_count != n {
        return Err(GapError::new(
            ErrorCode::CycleUnbounded,
            "pipeline DAG contains a dependency cycle (FLOW-002)",
        ));
    }

    Ok(DagWaves {
        id_to_idx,
        deps_of,
        wave_indices,
    })
}

/// Evaluates per-request `GQL-041` pipeline cost, multiplicative `FOREACH_ITEM` fanout (including
/// variable-resolved producer list limits), `max_pipeline_steps`, `max_pipeline_fanout`,
/// `allow_per_key_fallback`, `max_cost_units`, and caller `effective_budget` (`FLOW-005`, `RUN-005`).
pub(crate) fn evaluate_pipeline_request_cost(
    snapshot: &Snapshot,
    validated: &ValidatedPipeline,
    outer_document: &ValidatedOperation,
    config: &PlanConfig,
) -> GapResult<CostEstimate> {
    if validated.steps.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "PipelineInput.steps must contain at least one step (FLOW-002)",
        ));
    }
    if validated.steps.len() > config.limits.max_pipeline_steps as usize {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!(
                "pipeline step count {} exceeds maximum {} (FLOW-005)",
                validated.steps.len(),
                config.limits.max_pipeline_steps
            ),
        ));
    }

    let outer_est = compute_operation_cost(
        outer_document,
        &config.limits,
        config.request_budget_cost_units,
        config.cost_model,
    )?;
    let outer_cost = outer_est.planned_cost;
    let effective_budget = outer_est.effective_budget;
    let mut warnings = outer_est.warnings;

    let n = validated.steps.len();
    let mut metas = Vec::with_capacity(n);
    for step in &validated.steps {
        metas.push(inspect_step_cost_meta(snapshot, step, config)?);
    }

    let DagWaves {
        id_to_idx,
        deps_of: _deps_of,
        wave_indices,
    } = build_dag_waves(validated, |i| {
        (
            metas[i].primary_branch.as_str(),
            metas[i].operation_id.as_str(),
        )
    })?;

    let mut fanouts = vec![1_u64; n];
    let mut total_steps_cost = 0_u64;

    for wave in &wave_indices {
        for &idx in wave {
            let step = &validated.steps[idx];
            let meta = &metas[idx];
            warnings.extend(meta.step_warnings.iter().cloned());

            let has_foreach = step
                .bindings
                .iter()
                .any(|b| b.mode == BindingMode::ForeachItem);
            let effective_fanout = if !has_foreach {
                1_u64
            } else {
                let per_key_fallback_used = check_foreach_batchability(
                    &step.id,
                    &meta.all_branches,
                    meta.has_builtin_node,
                    meta.is_mutation,
                    config.limits.allow_per_key_fallback,
                    &mut warnings,
                )?;
                let mut prod = 1_u64;
                for b in &step.bindings {
                    if b.mode != BindingMode::ForeachItem {
                        continue;
                    }
                    let Some(&from_idx) = id_to_idx.get(b.from_step.as_str()) else {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!("step `{}` unknown fromStep `{}`", step.id, b.from_step),
                        ));
                    };
                    let edge_bound = path_list_bound(
                        &validated.steps[from_idx],
                        fanouts[from_idx],
                        b.path.segments(),
                        true,
                        &config.limits,
                    );
                    prod = prod.saturating_mul(edge_bound.max(1));
                }
                if per_key_fallback_used && prod > 16 {
                    return Err(GapError::new(
                        ErrorCode::ComplexityExceeded,
                        format!(
                            "pipeline step `{}` multiplicative fanout {prod} exceeds per-key fallback cap 16 (FLOW-005)",
                            step.id
                        ),
                    ));
                }
                let prod = prod.max(1);
                if prod > u64::from(config.limits.max_pipeline_fanout) {
                    return Err(GapError::new(
                        ErrorCode::ComplexityExceeded,
                        format!(
                            "pipeline step `{}` multiplicative fanout {prod} exceeds max_pipeline_fanout {} (FLOW-005)",
                            step.id, config.limits.max_pipeline_fanout
                        ),
                    ));
                }
                prod
            };
            fanouts[idx] = effective_fanout;
            let total_step_cost = effective_fanout.saturating_mul(meta.step_cost);
            total_steps_cost = total_steps_cost.saturating_add(total_step_cost);
        }
    }

    let total_cost = outer_cost.saturating_add(total_steps_cost);
    let max_system_cost = u64::from(config.limits.max_cost_units);
    if total_cost > max_system_cost {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!(
                "planned pipeline cost {total_cost} exceeds max_cost_units {max_system_cost} (FLOW-005)"
            ),
        ));
    }
    if let Some(budget) = effective_budget
        && total_cost > budget
    {
        return Err(GapError::new(
            ErrorCode::BudgetExceeded,
            format!("planned pipeline cost {total_cost} exceeds budget {budget} (FLOW-005)"),
        ));
    }

    warnings.sort();
    warnings.dedup();

    Ok(CostEstimate {
        planned_cost: total_cost,
        effective_budget,
        warnings,
    })
}

/// Compiles a [`ValidatedPipeline`] into a deterministic, variable-independent [`PipelinePlan`]
/// over `snapshot` (`FLOW-005`, `FLOW-006`, `GQL-041`, `INV-02`).
///
/// # Errors
///
/// Returns [`GapError`] when:
/// - `steps.len() > config.limits.max_pipeline_steps` (`GAP_COMPLEXITY_EXCEEDED`),
/// - any dependency cycle exists (`GAP_CYCLE_UNBOUNDED`),
/// - a `FOREACH_ITEM` step targets a branch lacking `foreach_batch && max_batch_size > 0` while
///   `allow_per_key_fallback == false` (`GAP_JOIN_NOT_BATCHABLE`, `FLOW-006`),
/// - multiplicative `effective_fanout(s) > config.limits.max_pipeline_fanout`
///   (`GAP_COMPLEXITY_EXCEEDED`), or
/// - `total_cost` exceeds `config.limits.max_cost_units` (`GAP_COMPLEXITY_EXCEEDED`) or the
///   effective caller budget (`GAP_BUDGET_EXCEEDED`).
pub fn plan_pipeline(
    snapshot: &Snapshot,
    validated: &ValidatedPipeline,
    outer_operation_name: Option<String>,
    outer_cost: u64,
    effective_budget: Option<u64>,
    warnings: Vec<String>,
    config: &PlanConfig,
) -> GapResult<PipelinePlan> {
    build_pipeline_plan_core(
        snapshot,
        validated,
        outer_operation_name,
        outer_cost,
        effective_budget,
        warnings,
        config,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_pipeline_plan_core(
    snapshot: &Snapshot,
    validated: &ValidatedPipeline,
    outer_operation_name: Option<String>,
    outer_cost: u64,
    effective_budget: Option<u64>,
    mut warnings: Vec<String>,
    config: &PlanConfig,
    enforce_request_caps: bool,
) -> GapResult<PipelinePlan> {
    if validated.steps.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "PipelineInput.steps must contain at least one step (FLOW-002)",
        ));
    }
    if validated.steps.len() > config.limits.max_pipeline_steps as usize {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!(
                "pipeline step count {} exceeds maximum {} (FLOW-005)",
                validated.steps.len(),
                config.limits.max_pipeline_steps
            ),
        ));
    }

    let n = validated.steps.len();
    // Compile step cores first so we can sort waves deterministically by `(step_id, branch, op_id)`.
    let mut cores = Vec::with_capacity(n);
    for step in &validated.steps {
        cores.push(compile_step_target(snapshot, step, config)?);
    }

    let DagWaves {
        id_to_idx,
        deps_of,
        wave_indices,
    } = build_dag_waves(validated, |i| {
        (
            cores[i].meta.branch.as_str(),
            cores[i].meta.operation_id.as_str(),
        )
    })?;

    let mut fanouts = vec![1_u64; n];
    let mut ancestors: Vec<BTreeSet<String>> = vec![BTreeSet::new(); n];
    let mut touched_branches: BTreeSet<BranchId> = BTreeSet::new();
    let mut max_effective_fanout = 1_u64;
    let mut total_steps_cost = 0_u64;

    let mut compiled_steps: Vec<Option<PipelineStepPlan>> = vec![None; n];

    for (wave_idx, wave) in wave_indices.iter().enumerate() {
        for &idx in wave {
            let step = &validated.steps[idx];
            let core = &cores[idx];

            for b in &core.all_branches {
                touched_branches.insert(b.id.clone());
            }
            warnings.extend(core.step_warnings.iter().cloned());

            // Compute transitive dataflow ancestors (sorted).
            let mut anc = BTreeSet::new();
            for &dep_idx in &deps_of[idx] {
                anc.insert(validated.steps[dep_idx].id.clone());
                let dep_anc = ancestors[dep_idx].clone();
                anc.extend(dep_anc);
            }
            ancestors[idx] = anc;

            let mut value_bindings = Vec::new();
            let mut batch_bindings = Vec::new();
            for b in &step.bindings {
                match b.mode {
                    BindingMode::Value => value_bindings.push(ValueBindingPlan {
                        from_step: b.from_step.clone(),
                        path: b.path.as_str().to_owned(),
                        segments: b.path.segments().to_vec(),
                        to_var: b.to_var.clone(),
                        to_var_type: b.to_var_type.clone(),
                        on_missing: b.on_missing,
                    }),
                    BindingMode::ForeachItem => batch_bindings.push(BatchBindingPlan {
                        from_step: b.from_step.clone(),
                        path: b.path.as_str().to_owned(),
                        segments: b.path.segments().to_vec(),
                        to_var: b.to_var.clone(),
                        to_var_type: b.to_var_type.clone(),
                        on_missing: b.on_missing,
                    }),
                }
            }
            value_bindings.sort_by(|a, b| {
                (&a.to_var, &a.from_step, &a.path).cmp(&(&b.to_var, &b.from_step, &b.path))
            });
            batch_bindings.sort_by(|a, b| {
                (&a.to_var, &a.from_step, &a.path).cmp(&(&b.to_var, &b.from_step, &b.path))
            });

            // Multiplicative fanout & batchability check (`FLOW-005`, `FLOW-006`).
            let mut per_key_fallback_used = false;
            let effective_fanout = if batch_bindings.is_empty() {
                1_u64
            } else {
                per_key_fallback_used = check_foreach_batchability(
                    &step.id,
                    &core.all_branches,
                    core.has_builtin_node,
                    core.meta.operation_kind == OpKind::Mutation,
                    config.limits.allow_per_key_fallback,
                    &mut warnings,
                )?;

                let mut prod = 1_u64;
                for b in &step.bindings {
                    if b.mode != BindingMode::ForeachItem {
                        continue;
                    }
                    let Some(&from_idx) = id_to_idx.get(b.from_step.as_str()) else {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!("step `{}` unknown fromStep `{}`", step.id, b.from_step),
                        ));
                    };
                    let edge_bound = path_list_bound(
                        &validated.steps[from_idx],
                        fanouts[from_idx],
                        b.path.segments(),
                        false,
                        &config.limits,
                    );
                    prod = prod.saturating_mul(edge_bound.max(1));
                }

                if enforce_request_caps && per_key_fallback_used && prod > 16 {
                    return Err(GapError::new(
                        ErrorCode::ComplexityExceeded,
                        format!(
                            "pipeline step `{}` multiplicative fanout {prod} exceeds per-key fallback cap 16 (FLOW-005)",
                            step.id
                        ),
                    ));
                }

                let prod = prod.max(1);
                if enforce_request_caps && prod > u64::from(config.limits.max_pipeline_fanout) {
                    return Err(GapError::new(
                        ErrorCode::ComplexityExceeded,
                        format!(
                            "pipeline step `{}` multiplicative fanout {prod} exceeds max_pipeline_fanout {} (FLOW-005)",
                            step.id, config.limits.max_pipeline_fanout
                        ),
                    ));
                }
                prod
            };

            fanouts[idx] = effective_fanout;
            if effective_fanout > max_effective_fanout {
                max_effective_fanout = effective_fanout;
            }

            let total_step_cost = effective_fanout.saturating_mul(core.step_cost);
            total_steps_cost = total_steps_cost.saturating_add(total_step_cost);

            let mut step_node = core.node.clone();
            if !value_bindings.is_empty() {
                step_node = PlanNode::DataflowBind(Box::new(DataflowBindNode {
                    step_id: step.id.clone(),
                    bindings: value_bindings,
                    child: Box::new(step_node),
                }));
            }
            if !batch_bindings.is_empty() {
                step_node = PlanNode::BatchBind(Box::new(BatchBindNode {
                    step_id: step.id.clone(),
                    target_branch: core.meta.branch.clone(),
                    target_branch_uid: core.meta.branch_uid,
                    max_batch_size: core.meta.max_batch_size,
                    per_key_fallback_used,
                    effective_fanout,
                    bindings: batch_bindings,
                    child: Box::new(step_node),
                }));
            }

            let mut sorted_deps: Vec<String> = deps_of[idx]
                .iter()
                .map(|&d| validated.steps[d].id.clone())
                .collect();
            sorted_deps.sort();

            compiled_steps[idx] = Some(PipelineStepPlan {
                step_id: step.id.clone(),
                wave_index: wave_idx,
                depends_on: sorted_deps,
                branch: core.meta.branch.clone(),
                branch_uid: core.meta.branch_uid,
                trust_tier: core.meta.trust_tier,
                branch_status: core.meta.branch_status,
                operation_id: core.meta.operation_id.clone(),
                operation_kind: core.meta.operation_kind,
                side_effect: core.meta.side_effect,
                idempotent: core.meta.idempotent,
                compensate_operation: core.meta.compensate_operation.clone(),
                classification: core.meta.classification.clone(),
                dataflow_ancestors: ancestors[idx].iter().cloned().collect(),
                spec_hash_hex: hex_32(&core.meta.spec_hash),
                pinned_desc_hash_hex: hex_32(&core.meta.pinned_desc_hash),
                operation_desc_hash_hex: hex_32(&core.meta.operation_desc_hash),
                step_variables: step_vars_to_btree(&step.variables),
                effective_fanout,
                step_cost: core.step_cost,
                total_step_cost,
                node: step_node,
            });
        }
    }

    let total_cost = outer_cost.saturating_add(total_steps_cost);
    if enforce_request_caps {
        let max_system_cost = u64::from(config.limits.max_cost_units);
        if total_cost > max_system_cost {
            return Err(GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "planned pipeline cost {total_cost} exceeds max_cost_units {max_system_cost} (FLOW-005)"
                ),
            ));
        }
        if let Some(budget) = effective_budget
            && total_cost > budget
        {
            return Err(GapError::new(
                ErrorCode::BudgetExceeded,
                format!("planned pipeline cost {total_cost} exceeds budget {budget} (FLOW-005)"),
            ));
        }
    }

    let mut waves = Vec::with_capacity(wave_indices.len());
    for (wave_idx, wave) in wave_indices.iter().enumerate() {
        let mut wave_steps = Vec::with_capacity(wave.len());
        for &idx in wave {
            let Some(step_plan) = compiled_steps[idx].take() else {
                return Err(GapError::new(
                    ErrorCode::Internal,
                    "pipeline planning invariant violated: duplicate step take",
                ));
            };
            wave_steps.push(step_plan);
        }
        waves.push(PipelineWavePlan {
            wave_index: wave_idx,
            steps: wave_steps,
        });
    }

    let (is_mutation, saga, idempotency_key) = match &validated.kind {
        PipelineKind::ReadOnly => (false, false, None),
        PipelineKind::Mutating {
            saga,
            idempotency_key,
        } => (true, *saga, idempotency_key.clone()),
    };

    let pipeline_node = DataflowPipelineNode {
        response_key: validated.response_key.clone(),
        context_id: validated.context_id.clone(),
        is_mutation,
        fail_fast: validated.fail_fast,
        saga,
        idempotency_key,
        outer_cost,
        max_effective_fanout,
        total_cost,
        waves,
    };

    warnings.sort();
    warnings.dedup();

    Ok(PipelinePlan {
        pipeline: pipeline_node,
        operation_name: outer_operation_name,
        cost: PlanCost {
            planned_cost: total_cost,
            effective_budget,
            warnings,
        },
        branches: touched_branches.into_iter().collect(),
        policy_version: snapshot.policy_version,
    })
}

/// Compiles a strictly variable-independent, budget-independent structural [`Plan`] for
/// `PlanCache` (`ADR-009` §6, `FLOW-005`). Per-request `GQL-041` caps must be enforced via
/// [`evaluate_pipeline_request_cost`].
pub(crate) fn compile_pipeline_skeleton_plan(
    snapshot: &Snapshot,
    validated_pipeline: &ValidatedPipeline,
    outer_document: &ValidatedOperation,
    config: &PlanConfig,
) -> GapResult<Plan> {
    let outer_skeleton = compute_operation_cost_without_variables(
        outer_document,
        &config.limits,
        None,
        config.cost_model,
    )?;
    let compiled = build_pipeline_plan_core(
        snapshot,
        validated_pipeline,
        outer_document.operation_name.clone(),
        outer_skeleton.planned_cost,
        outer_skeleton.effective_budget,
        outer_skeleton.warnings,
        config,
        false,
    )?;
    Ok(compiled.into_plan())
}

/// Returns `true` when `document`'s selected operation targets `Query.gap.pipeline` or
/// `Mutation.gap.runPipeline` (without touching `gap.metaGraph` or direct mutations).
pub(crate) fn is_pipeline_operation(document: &ValidatedOperation) -> bool {
    let Some(op) = document.operation() else {
        return false;
    };
    let expected_field = match op.operation_type {
        OperationType::Query => "pipeline",
        OperationType::Mutation => "runPipeline",
        OperationType::Subscription => return false,
    };
    let mut root_fields = Vec::new();
    let mut visiting = HashSet::new();
    if collect_root_fields(
        &document.document,
        &op.selection_set.selections,
        &[],
        &mut visiting,
        &mut root_fields,
    )
    .is_err()
    {
        return false;
    }
    if root_fields.len() != 1 {
        return false;
    }
    let (gap_field, _) = root_fields[0];
    if gap_field.name.as_str() != "gap" {
        return false;
    }
    let mut inner_fields = Vec::new();
    let mut inner_visiting = HashSet::new();
    if collect_root_fields(
        &document.document,
        &gap_field.selection_set.selections,
        &[],
        &mut inner_visiting,
        &mut inner_fields,
    )
    .is_err()
    {
        return false;
    }
    inner_fields.len() == 1 && inner_fields[0].0.name.as_str() == expected_field
}

/// Extracts, validates, and compiles a `Query.gap.pipeline` or `Mutation.gap.runPipeline`
/// [`ValidatedOperation`] into a unified [`Plan`] (`FLOW-001`..`FLOW-005`).
pub fn plan_pipeline_operation(
    snapshot: &Snapshot,
    document: &ValidatedOperation,
    config: &PlanConfig,
    operation_mode: OperationMode,
    is_outer_registered: bool,
    persisted_store: &dyn PersistedOperationStore,
    visibility: &dyn Visibility,
) -> GapResult<Plan> {
    let valid_schema = Valid::assume_valid_ref(&*snapshot.schema);
    let projected_schema = gap_ql::project_visible_schema(valid_schema, visibility);
    let validated_pipeline = extract_and_validate_pipeline(
        &projected_schema,
        document,
        &config.limits,
        operation_mode,
        is_outer_registered,
        persisted_store,
        visibility,
    )
    .map_err(|mut errs| {
        if errs.is_empty() {
            GapError::new(ErrorCode::ValidationError, "pipeline validation failed")
        } else {
            errs.swap_remove(0)
        }
    })?
    .ok_or_else(|| {
        GapError::new(
            ErrorCode::UnsupportedFeature,
            "operation does not select `gap.pipeline` or `gap.runPipeline`",
        )
    })?;

    let _request_cost =
        evaluate_pipeline_request_cost(snapshot, &validated_pipeline, document, config)?;

    compile_pipeline_skeleton_plan(snapshot, &validated_pipeline, document, config)
}

/// Convenience wrapper compiling a pipeline [`ValidatedOperation`] under permissive `Open` mode
/// with [`EmptyPersistedStore`].
pub(crate) fn plan_pipeline_default(
    snapshot: &Snapshot,
    document: &ValidatedOperation,
    config: &PlanConfig,
) -> GapResult<Plan> {
    plan_pipeline_operation(
        snapshot,
        document,
        config,
        OperationMode::Open,
        false,
        &EmptyPersistedStore,
        &AllowAllVisibility::default(),
    )
}
