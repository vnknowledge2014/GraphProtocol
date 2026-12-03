//! Runtime `VALUE` & `FOREACH_ITEM` dataflow binding extraction, `scalar JSON` type checking,
//! `@oneOf`/`TraverseInput.scopes` validation, and RFC 8785 JCS deduplication (`FLOW-003`, `FLOW-006`).

use std::collections::{BTreeMap, BTreeSet};

use apollo_compiler::Schema;
use apollo_compiler::ast::Type;
use apollo_compiler::schema::{ExtendedType, FieldDefinition};
use gap_core::error::ErrorCode;
use gap_plan::{BatchBindNode, DataflowBindNode, PlanNode};
use gap_ql::{MissingBindingPolicy, PointerSegment};
use gap_sec::audit::jcs::to_rfc8785_jcs;
use gap_sec::json::{JsonValue as GapJsonValue, MAX_JSON_DEPTH};

use crate::exec::GraphqlError;

/// Resolved runtime inputs for a pipeline step after applying `VALUE` and `FOREACH_ITEM` bindings.
#[derive(Debug, Clone)]
pub enum BoundStepInput {
    /// Single invocation (zero `FOREACH_ITEM` bindings), with resolved `variables` map.
    Single(serde_json::Map<String, serde_json::Value>),
    /// Batched invocation (`FOREACH_ITEM`), with base non-foreach `variables` and ordered unique
    /// per-item variable overrides.
    Batch {
        /// Base variables (step variables + resolved `VALUE` bindings).
        base_variables: serde_json::Map<String, serde_json::Value>,
        /// Deduplicated per-item variable maps aligned 1:1 with projected output array.
        item_vars: Vec<BTreeMap<String, serde_json::Value>>,
    },
    /// Step must be skipped cleanly (`onMissing: SKIP`, no upstream call).
    Skip,
}

/// Evaluates restricted RFC 6901 [`PointerSegment`]s against `root`.
///
/// Returns `(extracted_values, saw_wildcard)`.
#[must_use]
pub fn extract_pointer_values(
    root: &serde_json::Value,
    segments: &[PointerSegment],
) -> (Vec<serde_json::Value>, bool) {
    let mut out = Vec::new();
    let mut saw_wildcard = false;
    eval_segments(root, segments, &mut out, &mut saw_wildcard);
    (out, saw_wildcard)
}

fn eval_segments(
    current: &serde_json::Value,
    segments: &[PointerSegment],
    out: &mut Vec<serde_json::Value>,
    saw_wildcard: &mut bool,
) {
    if segments.is_empty() {
        out.push(current.clone());
        return;
    }
    match &segments[0] {
        PointerSegment::Key(key) => match current {
            serde_json::Value::Object(map) => {
                if let Some(child) = map.get(key.as_str()) {
                    eval_segments(child, &segments[1..], out, saw_wildcard);
                }
            }
            serde_json::Value::Array(arr) => {
                if let Ok(idx) = key.parse::<usize>()
                    && let Some(child) = arr.get(idx)
                {
                    eval_segments(child, &segments[1..], out, saw_wildcard);
                }
            }
            _ => {}
        },
        PointerSegment::Wildcard => {
            *saw_wildcard = true;
            if let serde_json::Value::Array(arr) = current {
                for item in arr {
                    eval_segments(item, &segments[1..], out, saw_wildcard);
                }
            }
        }
    }
}

/// Converts a `serde_json::Value` to `gap_sec::json::JsonValue` up to `MAX_JSON_DEPTH`.
///
/// # Errors
///
/// Returns [`GraphqlError`] (`GAP_VALIDATION_ERROR`) if nesting exceeds `MAX_JSON_DEPTH` or a
/// number is non-finite.
pub fn serde_to_gap_json(
    val: &serde_json::Value,
    depth: usize,
) -> Result<GapJsonValue, GraphqlError> {
    if depth > MAX_JSON_DEPTH {
        return Err(GraphqlError::new(
            ErrorCode::ValidationError,
            format!("JSON nesting depth exceeds {MAX_JSON_DEPTH}"),
        ));
    }
    match val {
        serde_json::Value::Null => Ok(GapJsonValue::Null),
        serde_json::Value::Bool(b) => Ok(GapJsonValue::Bool(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(GapJsonValue::Int(i))
            } else if let Some(u) = n.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    Ok(GapJsonValue::Int(i))
                } else {
                    #[allow(clippy::cast_precision_loss)]
                    let f = u as f64;
                    Ok(GapJsonValue::Float(f))
                }
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(GraphqlError::new(
                        ErrorCode::ValidationError,
                        "non-finite floating-point number in JSON",
                    ));
                }
                let normalized = if f == 0.0 { 0.0 } else { f };
                Ok(GapJsonValue::Float(normalized))
            } else {
                Err(GraphqlError::new(
                    ErrorCode::ValidationError,
                    "invalid JSON number",
                ))
            }
        }
        serde_json::Value::String(s) => Ok(GapJsonValue::String(s.clone())),
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(serde_to_gap_json(item, depth + 1)?);
            }
            Ok(GapJsonValue::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), serde_to_gap_json(v, depth + 1)?);
            }
            Ok(GapJsonValue::Object(out))
        }
    }
}

/// Deduplicates `values` using canonical RFC 8785 JCS equality (`FLOW-006`, `NGC-096`), dropping
/// `null` entries and preserving first-seen deterministic order.
///
/// # Errors
///
/// Returns [`GraphqlError`] (`GAP_VALIDATION_ERROR`) if any element cannot be canonicalized.
pub fn jcs_deduplicate_values(
    values: Vec<serde_json::Value>,
) -> Result<Vec<serde_json::Value>, GraphqlError> {
    let mut seen = BTreeSet::new();
    let mut unique = Vec::with_capacity(values.len());
    for val in values {
        if val.is_null() {
            continue;
        }
        let gap_val = serde_to_gap_json(&val, 0)?;
        let jcs = to_rfc8785_jcs(&gap_val).map_err(GraphqlError::from)?;
        if seen.insert(jcs) {
            unique.push(val);
        }
    }
    Ok(unique)
}

/// Validates a runtime JSON value against a GraphQL type string (e.g. `"Int!"`, `"[ID!]!"`,
/// `"TicketInput!"`, `"JSON"`), enforcing `scalar JSON` boundary checks (`FLOW-003`), `@oneOf`
/// non-null single-field semantics, and `TraverseInput.scopes` non-empty check (`GQL-043`).
///
/// # Errors
///
/// Returns [`GraphqlError`] (`GAP_TYPE_MISMATCH` or `GAP_VALIDATION_ERROR`) on mismatch.
pub fn validate_value_against_gql_type(
    val: &serde_json::Value,
    type_str: &str,
    schema: &Schema,
    label: &str,
) -> Result<(), GraphqlError> {
    let trimmed = type_str.trim();
    let (is_non_null, inner) = if let Some(stripped) = trimmed.strip_suffix('!') {
        (true, stripped.trim())
    } else {
        (false, trimmed)
    };

    if val.is_null() {
        if is_non_null {
            return Err(GraphqlError::new(
                ErrorCode::TypeMismatch,
                format!(
                    "bound variable `{label}` has non-null type `{type_str}` but received null"
                ),
            ));
        }
        return Ok(());
    }

    if let Some(elem_ty) = inner.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let Some(arr) = val.as_array() else {
            return Err(GraphqlError::new(
                ErrorCode::TypeMismatch,
                format!("bound variable `{label}` expected list `{type_str}`"),
            ));
        };
        for item in arr {
            validate_value_against_gql_type(item, elem_ty, schema, label)?;
        }
        return Ok(());
    }

    match inner {
        "JSON" => Ok(()),
        "Int" => {
            let valid = val
                .as_i64()
                .is_some_and(|n| n >= i64::from(i32::MIN) && n <= i64::from(i32::MAX));
            if !valid {
                return Err(GraphqlError::new(
                    ErrorCode::TypeMismatch,
                    format!("bound variable `{label}` expected 32-bit Int"),
                ));
            }
            Ok(())
        }
        "Float" => {
            let valid = val.as_f64().is_some_and(f64::is_finite);
            if !valid {
                return Err(GraphqlError::new(
                    ErrorCode::TypeMismatch,
                    format!("bound variable `{label}` expected finite Float"),
                ));
            }
            Ok(())
        }
        "String" => {
            if !val.is_string() {
                return Err(GraphqlError::new(
                    ErrorCode::TypeMismatch,
                    format!("bound variable `{label}` expected String"),
                ));
            }
            Ok(())
        }
        "Boolean" => {
            if !val.is_boolean() {
                return Err(GraphqlError::new(
                    ErrorCode::TypeMismatch,
                    format!("bound variable `{label}` expected Boolean"),
                ));
            }
            Ok(())
        }
        "ID" => {
            let valid = val.is_string() || val.as_i64().is_some() || val.as_u64().is_some();
            if !valid {
                return Err(GraphqlError::new(
                    ErrorCode::TypeMismatch,
                    format!("bound variable `{label}` expected ID (string or integer)"),
                ));
            }
            Ok(())
        }
        named => match schema.types.get(named) {
            Some(ExtendedType::Enum(en)) => {
                let Some(s) = val.as_str() else {
                    return Err(GraphqlError::new(
                        ErrorCode::TypeMismatch,
                        format!("bound variable `{label}` expected enum `{named}`"),
                    ));
                };
                if !en.values.contains_key(s) {
                    return Err(GraphqlError::new(
                        ErrorCode::TypeMismatch,
                        format!("value `{s}` is not a valid member of enum `{named}`"),
                    ));
                }
                Ok(())
            }
            Some(ExtendedType::Scalar(_)) => Ok(()),
            Some(ExtendedType::InputObject(in_obj)) => {
                let Some(map) = val.as_object() else {
                    return Err(GraphqlError::new(
                        ErrorCode::TypeMismatch,
                        format!("bound variable `{label}` expected input object `{named}`"),
                    ));
                };
                let is_one_of = in_obj.directives.has("oneOf");
                if is_one_of {
                    if map.len() != 1 {
                        return Err(GraphqlError::new(
                            ErrorCode::ValidationError,
                            format!("@oneOf input `{named}` requires exactly one non-null field"),
                        ));
                    }
                    if map.values().next().is_some_and(serde_json::Value::is_null) {
                        return Err(GraphqlError::new(
                            ErrorCode::ValidationError,
                            format!("@oneOf input `{named}` field value cannot be null"),
                        ));
                    }
                }
                if named == "TraverseInput"
                    && let Some(serde_json::Value::Array(scopes)) = map.get("scopes")
                    && scopes.is_empty()
                {
                    return Err(GraphqlError::new(
                        ErrorCode::ValidationError,
                        "TraverseInput.scopes cannot be empty",
                    ));
                }
                for k in map.keys() {
                    if !in_obj.fields.contains_key(k.as_str()) {
                        return Err(GraphqlError::new(
                            ErrorCode::ValidationError,
                            format!("unknown input field `{named}.{k}`"),
                        ));
                    }
                }
                for (fname, fdef) in &in_obj.fields {
                    match map.get(fname.as_str()) {
                        Some(fval) => {
                            validate_json_against_apollo_type(
                                fval,
                                &fdef.ty,
                                schema,
                                fname.as_str(),
                            )?;
                        }
                        None if !is_one_of
                            && fdef.ty.is_non_null()
                            && fdef.default_value.is_none() =>
                        {
                            return Err(GraphqlError::new(
                                ErrorCode::TypeMismatch,
                                format!("missing required field `{named}.{fname}`"),
                            ));
                        }
                        None => {}
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        },
    }
}

/// Validates a runtime JSON value against an `apollo_compiler::ast::Type`, enforcing scalar types,
/// `@oneOf` single-non-null-field semantics, and `TraverseInput.scopes` non-empty rule.
///
/// # Errors
///
/// Returns [`GraphqlError`] (`GAP_TYPE_MISMATCH` or `GAP_VALIDATION_ERROR`) on mismatch.
pub fn validate_json_against_apollo_type(
    val: &serde_json::Value,
    ty: &Type,
    schema: &Schema,
    label: &str,
) -> Result<(), GraphqlError> {
    let type_str = ty.to_string();
    validate_value_against_gql_type(val, &type_str, schema, label)
}

/// Validates resolved argument JSON values against `field_def.arguments` in `schema` (catching
/// runtime `@oneOf` nulls and `TraverseInput.scopes: []` after `PASS_NULL` bindings).
///
/// # Errors
///
/// Returns [`GraphqlError`] on schema violation.
pub fn validate_bound_args_against_schema(
    bound_args: &serde_json::Map<String, serde_json::Value>,
    field_def: &FieldDefinition,
    schema: &Schema,
) -> Result<(), GraphqlError> {
    for arg_def in &field_def.arguments {
        let name = arg_def.name.as_str();
        if let Some(val) = bound_args.get(name) {
            validate_json_against_apollo_type(val, &arg_def.ty, schema, name)?;
        } else if arg_def.ty.is_non_null() && arg_def.default_value.is_none() {
            return Err(GraphqlError::new(
                ErrorCode::ValidationError,
                format!("missing required argument `{name}`"),
            ));
        }
    }
    Ok(())
}

/// Resolves `VALUE` and `FOREACH_ITEM` bindings for a pipeline step from completed upstream step
/// `data` maps, enforcing `onMissing` (`SKIP`, `FAIL`, `PASS_NULL`), `scalar JSON` type checks,
/// RFC 8785 JCS deduplication, and `max_pipeline_fanout` (`FLOW-003`, `FLOW-006`).
///
/// # Errors
///
/// Returns [`GraphqlError`] (`GAP_TYPE_MISMATCH`, `GAP_VALIDATION_ERROR`, `GAP_JOIN_LIMIT_EXCEEDED`,
/// or `GAP_JOIN_NOT_BATCHABLE`) when a binding fails.
pub fn resolve_step_bindings(
    step_node: &PlanNode,
    base_variables: serde_json::Map<String, serde_json::Value>,
    step_outputs: &BTreeMap<String, Option<serde_json::Value>>,
    schema: &Schema,
    max_pipeline_fanout: usize,
) -> Result<BoundStepInput, GraphqlError> {
    let mut vars = base_variables;

    // Locate optional BatchBindNode (outer) and DataflowBindNode (inner).
    let (batch_node, value_node): (Option<&BatchBindNode>, Option<&DataflowBindNode>) =
        match step_node {
            PlanNode::BatchBind(b) => {
                let inner_val = match b.child.as_ref() {
                    PlanNode::DataflowBind(d) => Some(d.as_ref()),
                    _ => None,
                };
                (Some(b.as_ref()), inner_val)
            }
            PlanNode::DataflowBind(d) => (None, Some(d.as_ref())),
            _ => (None, None),
        };

    // 1. Resolve VALUE bindings first.
    if let Some(val_bind) = value_node {
        for binding in &val_bind.bindings {
            let upstream = step_outputs
                .get(&binding.from_step)
                .and_then(|opt| opt.as_ref());
            let extracted = upstream.and_then(|root| {
                let (vals, saw_wildcard) = extract_pointer_values(root, &binding.segments);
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
                    MissingBindingPolicy::Skip => return Ok(BoundStepInput::Skip),
                    MissingBindingPolicy::Fail => {
                        return Err(GraphqlError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "required VALUE binding `{}` from `{}` at `{}` was missing or null",
                                binding.to_var, binding.from_step, binding.path
                            ),
                        ));
                    }
                    MissingBindingPolicy::PassNull => {
                        if let Some(ref ty_str) = binding.to_var_type {
                            validate_value_against_gql_type(
                                &serde_json::Value::Null,
                                ty_str,
                                schema,
                                &binding.to_var,
                            )?;
                        }
                        vars.insert(binding.to_var.clone(), serde_json::Value::Null);
                    }
                }
            } else if let Some(val) = extracted {
                if let Some(ref ty_str) = binding.to_var_type {
                    validate_value_against_gql_type(&val, ty_str, schema, &binding.to_var)?;
                }
                vars.insert(binding.to_var.clone(), val);
            }
        }
    }

    // 2. Resolve FOREACH_ITEM bindings if present.
    let Some(batch_bind) = batch_node else {
        return Ok(BoundStepInput::Single(vars));
    };

    let mut per_binding_lists: Vec<(String, Vec<serde_json::Value>)> =
        Vec::with_capacity(batch_bind.bindings.len());

    for binding in &batch_bind.bindings {
        let upstream = step_outputs
            .get(&binding.from_step)
            .and_then(|opt| opt.as_ref());
        let raw_items: Vec<serde_json::Value> = match upstream {
            None => Vec::new(),
            Some(root) => {
                let (vals, saw_wildcard) = extract_pointer_values(root, &binding.segments);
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

        // Drop null entries and deduplicate by RFC 8785 JCS (FLOW-006, RUN-020).
        let unique = jcs_deduplicate_values(raw_items)?;
        if unique.is_empty() {
            match binding.on_missing {
                MissingBindingPolicy::Skip => return Ok(BoundStepInput::Skip),
                MissingBindingPolicy::Fail => {
                    return Err(GraphqlError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "required FOREACH_ITEM binding `{}` from `{}` at `{}` yielded zero items",
                            binding.to_var, binding.from_step, binding.path
                        ),
                    ));
                }
                MissingBindingPolicy::PassNull => {
                    if let Some(ref ty_str) = binding.to_var_type {
                        validate_value_against_gql_type(
                            &serde_json::Value::Null,
                            ty_str,
                            schema,
                            &binding.to_var,
                        )?;
                    }
                    per_binding_lists.push((binding.to_var.clone(), vec![serde_json::Value::Null]));
                    continue;
                }
            }
        }

        if let Some(ref ty_str) = binding.to_var_type {
            for item in &unique {
                validate_value_against_gql_type(item, ty_str, schema, &binding.to_var)?;
            }
        }
        per_binding_lists.push((binding.to_var.clone(), unique));
    }

    // Build deterministic Cartesian product across all FOREACH_ITEM bindings on this step,
    // enforcing `max_pipeline_fanout` (`GAP_JOIN_LIMIT_EXCEEDED`, `FLOW-006`) and `<= 16`
    // fallback cap when `per_key_fallback_used == true`.
    let effective_limit = if batch_bind.per_key_fallback_used {
        max_pipeline_fanout.min(16)
    } else {
        max_pipeline_fanout
    };

    let mut combos: Vec<BTreeMap<String, serde_json::Value>> = vec![BTreeMap::new()];
    for (var_name, items) in per_binding_lists {
        let projected_count = combos.len().saturating_mul(items.len());
        if projected_count > effective_limit {
            return Err(GraphqlError::new(
                ErrorCode::JoinLimitExceeded,
                format!(
                    "FOREACH_ITEM unique batch size {projected_count} exceeds pipeline fanout limit {effective_limit}"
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

    Ok(BoundStepInput::Batch {
        base_variables: vars,
        item_vars: combos,
    })
}
