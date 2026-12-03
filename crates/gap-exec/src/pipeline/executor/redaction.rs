//! Argument binding, PII redaction, polymorphic deny projection, and leaf resource helpers.

use super::*;

pub(super) fn build_compensation_arguments(
    schema: &apollo_compiler::Schema,
    comp_op_name: &str,
    compensation_token: Option<&str>,
    resolved_args: &serde_json::Value,
    saga_id: &str,
    step_id: &str,
) -> serde_json::Value {
    let short_name = comp_op_name
        .split_once('.')
        .map_or(comp_op_name, |(_, n)| n);
    let mut_ty = schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    if let Some(apollo_compiler::schema::ExtendedType::Object(obj)) = schema.types.get(mut_ty)
        && let Some(field_def) = obj.fields.get(short_name)
    {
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
            return serde_json::json!({
                "input": {
                    key_name: compensation_token,
                }
            });
        }
        if field_def
            .arguments
            .iter()
            .any(|a| a.name.as_str() == "compensation_token")
        {
            return serde_json::json!({
                "compensation_token": compensation_token,
                "originalArguments": resolved_args,
                "sagaId": saga_id,
                "stepId": step_id,
            });
        }
    }
    serde_json::json!({
        "compensationToken": compensation_token,
        "originalArguments": resolved_args,
        "sagaId": saga_id,
        "stepId": step_id,
    })
}

pub(super) fn check_wave_deadline(
    deadline: Instant,
    limits: &crate::exec::ExecLimits,
    wave_steps: &[PipelineStepPlan],
) -> Result<(), GraphqlError> {
    let first_id = wave_steps
        .first()
        .map_or("pipeline", |s| s.step_id.as_str());
    let now = Instant::now();
    let Some(remaining) = deadline.checked_duration_since(now) else {
        return Err(
            GraphqlError::new(ErrorCode::DeadlineExceeded, "pipeline deadline exceeded")
                .with_path(vec![PathSegment::Field(first_id.to_owned())]),
        );
    };
    if remaining.is_zero() {
        return Err(
            GraphqlError::new(ErrorCode::DeadlineExceeded, "pipeline deadline exceeded")
                .with_path(vec![PathSegment::Field(first_id.to_owned())]),
        );
    }
    let frac = limits.margin_fraction.clamp(0.0, 1.0);
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let frac_nanos = ((remaining.as_nanos() as f64) * frac).round() as u128;
    let frac_margin = Duration::from_nanos(u64::try_from(frac_nanos).unwrap_or(u64::MAX));
    let margin = limits.margin_floor.max(frac_margin);
    if remaining <= margin {
        return Err(GraphqlError::new(
            ErrorCode::DeadlineExceeded,
            "remaining request budget does not cover wave safety margin",
        )
        .with_path(vec![PathSegment::Field(first_id.to_owned())]));
    }
    Ok(())
}

pub(super) fn remap_branch_timeout_if_request_deadline(
    err: GraphqlError,
    request_deadline_bound: bool,
    request_deadline: Instant,
    limits: &crate::exec::ExecLimits,
    step: &PipelineStepPlan,
) -> GraphqlError {
    if err.code() != ErrorCode::BranchTimeout {
        return err;
    }
    if !request_deadline_bound
        && check_wave_deadline(request_deadline, limits, std::slice::from_ref(step)).is_ok()
    {
        return err;
    }
    let mut remapped = GraphqlError::new(
        ErrorCode::DeadlineExceeded,
        "pipeline request deadline exceeded",
    );
    if let Some(path) = err.path {
        remapped = remapped.with_path(path);
    }
    if let Some(retry) = err.extensions.retry {
        remapped = remapped.with_retry(retry);
    }
    remapped
}

pub(in crate::pipeline) fn resolve_step_base_variables(
    step: &PipelineStepPlan,
    outer_variables: &serde_json::Map<String, serde_json::Value>,
) -> Result<serde_json::Map<String, serde_json::Value>, GraphqlError> {
    let mut out = serde_json::Map::new();
    if let Some(arg_val) = step.step_variables.get("__variables__") {
        match resolve_arg_value_against_vars(arg_val, outer_variables)? {
            Some(serde_json::Value::Object(map)) => {
                for (k, v) in map {
                    out.insert(k, v);
                }
            }
            Some(serde_json::Value::Null) | None => {}
            Some(_) => {
                return Err(GraphqlError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "step `{}` variables must resolve to a JSON object",
                        step.step_id
                    ),
                ));
            }
        }
    }
    for (k, arg_val) in &step.step_variables {
        if k == "__variables__" {
            continue;
        }
        if let Some(resolved) = resolve_arg_value_against_vars(arg_val, outer_variables)? {
            out.insert(k.clone(), resolved);
        }
    }
    Ok(out)
}

pub(super) fn resolve_arg_value_against_vars(
    arg_val: &ArgValue,
    outer_variables: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<serde_json::Value>, GraphqlError> {
    match arg_val {
        ArgValue::Literal(v) => Ok(Some(v.clone())),
        ArgValue::Variable(name) => Ok(outer_variables.get(name).cloned()),
        ArgValue::List(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for item in items {
                arr.push(
                    resolve_arg_value_against_vars(item, outer_variables)?
                        .unwrap_or(serde_json::Value::Null),
                );
            }
            Ok(Some(serde_json::Value::Array(arr)))
        }
        ArgValue::Object(entries) => {
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                if let Some(resolved) = resolve_arg_value_against_vars(v, outer_variables)? {
                    map.insert(k.clone(), resolved);
                }
            }
            Ok(Some(serde_json::Value::Object(map)))
        }
    }
}

pub(super) fn lookup_root_mutation_field<'a>(
    schema: &'a apollo_compiler::Schema,
    operation_name: &str,
) -> Option<&'a FieldDefinition> {
    let mut_root = schema
        .root_operation(OperationType::Mutation)
        .map_or("Mutation", |n| n.as_str());
    match schema.types.get(mut_root)? {
        ExtendedType::Object(obj) => obj.fields.get(operation_name).map(|c| &*c.node),
        ExtendedType::Interface(iface) => iface.fields.get(operation_name).map(|c| &*c.node),
        _ => None,
    }
}

pub(super) fn bind_mutate_arguments(
    m_node: &MutateNode,
    field_def: &FieldDefinition,
    schema: &apollo_compiler::Schema,
    variables: &serde_json::Map<String, serde_json::Value>,
) -> Result<serde_json::Map<String, serde_json::Value>, GraphqlError> {
    let mut bound = serde_json::Map::new();
    for arg_def in &field_def.arguments {
        let arg_name = arg_def.name.as_str();
        if let Some(plan_arg) = m_node.arguments.get(arg_name) {
            if let Some(v) = bind_arg_value(
                plan_arg,
                Some(&arg_def.ty),
                arg_def.default_value.as_deref(),
                schema,
                variables,
                arg_name,
            )? {
                bound.insert(arg_name.to_owned(), v);
            }
        } else if let Some(def_ast) = arg_def.default_value.as_deref() {
            bound.insert(arg_name.to_owned(), ast_default_to_json(def_ast)?);
        } else if arg_def.ty.is_non_null() {
            return Err(GraphqlError::new(
                ErrorCode::ValidationError,
                format!(
                    "missing required argument `{arg_name}` on `Mutation.{}`",
                    m_node.operation
                ),
            ));
        }
    }
    for (k, v) in &m_node.arguments {
        if !bound.contains_key(k)
            && !field_def.arguments.iter().any(|a| a.name.as_str() == k)
            && let Some(val) = bind_arg_value(v, None, None, schema, variables, k)?
        {
            bound.insert(k.clone(), val);
        }
    }
    Ok(bound)
}

#[derive(Debug)]
pub(super) struct PipelinePiiRedactor<'a> {
    pub(super) inner: &'a dyn ResponseRedactor,
    pub(super) has_pii_scope: bool,
    pub(super) poly_rules: &'a PolymorphicDenyRules,
    pub(super) forbidden_paths: crate::lockfree::LockFreeLog<Vec<PathSegment>>,
}

impl ResponseRedactor for PipelinePiiRedactor<'_> {
    fn redact_field(
        &self,
        snapshot: &Snapshot,
        parent_type: &str,
        field_name: &str,
        path: &[PathSegment],
        value: serde_json::Value,
    ) -> Option<serde_json::Value> {
        if self
            .poly_rules
            .denied_fields
            .contains(&(parent_type.to_owned(), field_name.to_owned()))
            || self
                .poly_rules
                .parent_fail_closed
                .contains(&(parent_type.to_owned(), field_name.to_owned()))
        {
            self.forbidden_paths.insert_unique(path.to_vec());
            return Some(serde_json::Value::Null);
        }
        let val = self
            .inner
            .redact_field(snapshot, parent_type, field_name, path, value)?;
        if !self.has_pii_scope && schema_field_is_pii(&snapshot.schema, parent_type, field_name) {
            return Some(serde_json::Value::String("***".to_owned()));
        }
        Some(val)
    }
}

pub(super) fn principal_has_pii_read(principal: &Principal, delegators: &[Principal]) -> bool {
    principal.scopes.contains("pii:read")
        && delegators.iter().all(|d| d.scopes.contains("pii:read"))
        && (principal.delegation.is_empty() || !delegators.is_empty())
}

pub(super) fn schema_field_is_pii(
    schema: &apollo_compiler::Schema,
    parent_type: &str,
    field_name: &str,
) -> bool {
    lookup_type_field_matches(schema, parent_type, field_name)
        .into_iter()
        .any(|m| field_def_classification(m.field_def) == "pii")
}

pub(super) fn validated_effective_types<'a, 'b>(
    schema: &'a apollo_compiler::Schema,
    candidate_types: &[&'b str],
    map: &serde_json::Map<String, serde_json::Value>,
) -> Vec<&'b str>
where
    'a: 'b,
{
    if let Some(serde_json::Value::String(rt)) = map.get("__typename")
        && let Some((key, ExtendedType::Object(_))) = schema.types.get_key_value(rt.as_str())
        && candidate_types
            .iter()
            .any(|ct| schema_type_matches(schema, ct, key.as_str()))
    {
        return vec![key.as_str()];
    }
    candidate_types.to_vec()
}

pub(super) fn collect_candidate_child_types<'a>(
    schema: &'a apollo_compiler::Schema,
    candidate_types: &[&str],
    field_name: &str,
) -> Vec<&'a str> {
    let mut out = Vec::new();
    for &ty in candidate_types {
        for m in lookup_type_field_matches(schema, ty, field_name) {
            let child_ty = m.field_def.ty.inner_named_type().as_str();
            if !out.contains(&child_ty) {
                out.push(child_ty);
            }
        }
    }
    out
}

#[cfg(test)]
pub(super) fn redact_unselected_mutation_pii(
    schema: &apollo_compiler::Schema,
    type_name: &str,
    value: &serde_json::Value,
    depth: usize,
) -> serde_json::Value {
    redact_unselected_mutation_pii_types(schema, &[type_name], value, depth)
}

pub(super) fn redact_unselected_mutation_pii_types(
    schema: &apollo_compiler::Schema,
    candidate_types: &[&str],
    value: &serde_json::Value,
    depth: usize,
) -> serde_json::Value {
    if depth > 32 {
        return value.clone();
    }
    match value {
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| {
                    redact_unselected_mutation_pii_types(schema, candidate_types, item, depth + 1)
                })
                .collect(),
        ),
        serde_json::Value::Object(map) => {
            let effective_types = validated_effective_types(schema, candidate_types, map);
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "__typename" {
                    if let serde_json::Value::String(rt) = v
                        && matches!(schema.types.get(rt.as_str()), Some(ExtendedType::Object(_)))
                        && candidate_types
                            .iter()
                            .any(|ct| schema_type_matches(schema, ct, rt.as_str()))
                    {
                        out.insert(k.clone(), v.clone());
                    } else if candidate_types.len() == 1
                        && matches!(
                            schema.types.get(candidate_types[0]),
                            Some(ExtendedType::Object(_))
                        )
                    {
                        out.insert(
                            k.clone(),
                            serde_json::Value::String(candidate_types[0].to_owned()),
                        );
                    }
                    continue;
                }
                if effective_types
                    .iter()
                    .any(|et| schema_field_is_pii(schema, et, k))
                {
                    out.insert(k.clone(), serde_json::Value::String("***".to_owned()));
                } else {
                    let child_tys = collect_candidate_child_types(schema, &effective_types, k);
                    let next_val = if child_tys.is_empty() {
                        redact_unselected_mutation_pii_types(schema, &effective_types, v, depth + 1)
                    } else {
                        redact_unselected_mutation_pii_types(schema, &child_tys, v, depth + 1)
                    };
                    out.insert(k.clone(), next_val);
                }
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

pub(super) fn project_mutation_result_with_pii(
    schema: &apollo_compiler::Schema,
    parent_type: &str,
    raw: &serde_json::Value,
    selections: &[SelectionField],
    step_vars: &serde_json::Map<String, serde_json::Value>,
    has_pii_scope: bool,
) -> Result<serde_json::Value, GraphqlError> {
    project_mutation_result_with_pii_types(
        schema,
        &[parent_type],
        raw,
        selections,
        step_vars,
        has_pii_scope,
    )
}

pub(super) fn project_mutation_result_with_pii_types(
    schema: &apollo_compiler::Schema,
    candidate_types: &[&str],
    raw: &serde_json::Value,
    selections: &[SelectionField],
    step_vars: &serde_json::Map<String, serde_json::Value>,
    has_pii_scope: bool,
) -> Result<serde_json::Value, GraphqlError> {
    if selections.is_empty() {
        if has_pii_scope {
            return Ok(raw.clone());
        }
        return Ok(redact_unselected_mutation_pii_types(
            schema,
            candidate_types,
            raw,
            0,
        ));
    }
    match raw {
        serde_json::Value::Object(map) => {
            let effective_types = validated_effective_types(schema, candidate_types, map);
            let resolved_concrete = if effective_types.len() == 1
                && matches!(
                    schema.types.get(effective_types[0]),
                    Some(ExtendedType::Object(_))
                ) {
                Some(effective_types[0])
            } else {
                None
            };
            let mut merged: Vec<(&str, &str, Vec<SelectionField>)> =
                Vec::with_capacity(selections.len());
            for sel in selections {
                if !eval_directives_included(&sel.directives, step_vars)? {
                    continue;
                }
                if let Some(ref tc) = sel.type_condition {
                    if let Some(rt) = resolved_concrete {
                        if !schema_type_matches(schema, tc, rt) {
                            continue;
                        }
                    } else if !effective_types.iter().any(|et| {
                        schema_type_matches(schema, et, tc) || schema_type_matches(schema, tc, et)
                    }) {
                        continue;
                    }
                }
                if sel.name != "__typename" {
                    let matches_any =
                        effective_types
                            .iter()
                            .any(|et| match schema.types.get(*et) {
                                Some(ExtendedType::Object(obj)) => {
                                    obj.fields.contains_key(sel.name.as_str())
                                }
                                _ => true,
                            });
                    if !matches_any {
                        continue;
                    }
                }
                let rkey = sel.response_key();
                if let Some(existing) = merged.iter_mut().find(|(ek, _, _)| *ek == rkey) {
                    existing.2.extend(sel.children.iter().cloned());
                } else {
                    merged.push((rkey, sel.name.as_str(), sel.children.clone()));
                }
            }

            let mut out = serde_json::Map::new();
            for (rkey, fname, children) in merged {
                if fname == "__typename" {
                    let tval = resolved_concrete.map_or(serde_json::Value::Null, |rt| {
                        serde_json::Value::String(rt.to_owned())
                    });
                    out.insert(rkey.to_owned(), tval);
                    continue;
                }
                if !has_pii_scope
                    && effective_types
                        .iter()
                        .any(|et| schema_field_is_pii(schema, et, fname))
                {
                    out.insert(rkey.to_owned(), serde_json::Value::String("***".to_owned()));
                    continue;
                }
                let val = map.get(fname).cloned().unwrap_or(serde_json::Value::Null);
                let projected = if children.is_empty() {
                    val
                } else {
                    let child_tys = collect_candidate_child_types(schema, &effective_types, fname);
                    if child_tys.is_empty() {
                        project_mutation_result_with_pii_types(
                            schema,
                            &effective_types,
                            &val,
                            &children,
                            step_vars,
                            has_pii_scope,
                        )?
                    } else {
                        project_mutation_result_with_pii_types(
                            schema,
                            &child_tys,
                            &val,
                            &children,
                            step_vars,
                            has_pii_scope,
                        )?
                    }
                };
                out.insert(rkey.to_owned(), projected);
            }
            Ok(serde_json::Value::Object(out))
        }
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(project_mutation_result_with_pii_types(
                    schema,
                    candidate_types,
                    item,
                    selections,
                    step_vars,
                    has_pii_scope,
                )?);
            }
            Ok(serde_json::Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_polymorphic_denies_to_value(
    schema: &apollo_compiler::Schema,
    parent_type: &str,
    selections: &[SelectionField],
    rules: &PolymorphicDenyRules,
    raw: Option<&serde_json::Value>,
    value: &mut serde_json::Value,
    path: &mut Vec<PathSegment>,
    errors: &mut Vec<GraphqlError>,
    emitted_error_keys: &mut BTreeSet<(String, String, String)>,
) {
    if rules.denied_fields.is_empty() && rules.parent_fail_closed.is_empty() {
        return;
    }
    match value {
        serde_json::Value::Array(items) => {
            let raw_items = raw.and_then(|r| r.as_array());
            for (idx, item) in items.iter_mut().enumerate() {
                path.push(PathSegment::Index(idx));
                apply_polymorphic_denies_to_value(
                    schema,
                    parent_type,
                    selections,
                    rules,
                    raw_items.and_then(|arr| arr.get(idx)),
                    item,
                    path,
                    errors,
                    emitted_error_keys,
                );
                path.pop();
            }
        }
        serde_json::Value::Object(map) => {
            let raw_map = raw.and_then(|r| r.as_object());
            let resolved_concrete: Option<String> = raw_map
                .and_then(|rm| rm.get("__typename"))
                .or_else(|| map.get("__typename"))
                .and_then(|v| v.as_str())
                .filter(|rt| {
                    matches!(schema.types.get(*rt), Some(ExtendedType::Object(_)))
                        && schema_type_matches(schema, parent_type, rt)
                })
                .map(str::to_owned)
                .or_else(|| {
                    matches!(schema.types.get(parent_type), Some(ExtendedType::Object(_)))
                        .then(|| parent_type.to_owned())
                });
            let parent_is_polymorphic = matches!(
                schema.types.get(parent_type),
                Some(ExtendedType::Interface(_) | ExtendedType::Union(_))
            );
            for sel in selections {
                if sel.name == "__typename" {
                    continue;
                }
                let rkey = sel.response_key();
                if !map.contains_key(rkey) {
                    continue;
                }
                if let Some(ref rt) = resolved_concrete {
                    if sel
                        .type_condition
                        .as_deref()
                        .is_some_and(|tc| !schema_type_matches(schema, tc, rt))
                    {
                        continue;
                    }
                    if rules
                        .denied_fields
                        .contains(&(rt.clone(), sel.name.clone()))
                    {
                        map.insert(rkey.to_owned(), serde_json::Value::Null);
                        path.push(PathSegment::Field(rkey.to_owned()));
                        let pkey = format!("{path:?}");
                        if emitted_error_keys.insert((pkey, rt.clone(), sel.name.clone())) {
                            errors.push(
                                GraphqlError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE)
                                    .with_path(path.clone()),
                            );
                        }
                        path.pop();
                        continue;
                    }
                    if !sel.children.is_empty()
                        && let Some(child_val) = map.get_mut(rkey)
                    {
                        let child_ty = lookup_type_field_matches(schema, rt, &sel.name)
                            .into_iter()
                            .next()
                            .map_or(parent_type, |m| m.field_def.ty.inner_named_type().as_str());
                        path.push(PathSegment::Field(rkey.to_owned()));
                        apply_polymorphic_denies_to_value(
                            schema,
                            child_ty,
                            &sel.children,
                            rules,
                            raw_map.and_then(|rm| rm.get(sel.name.as_str())),
                            child_val,
                            path,
                            errors,
                            emitted_error_keys,
                        );
                        path.pop();
                    }
                } else if parent_is_polymorphic {
                    let should_fail_closed = rules
                        .parent_fail_closed
                        .contains(&(parent_type.to_owned(), sel.name.clone()))
                        || sel.type_condition.as_deref().is_some_and(|tc| {
                            rules
                                .denied_fields
                                .contains(&(tc.to_owned(), sel.name.clone()))
                        })
                        || lookup_type_field_matches(schema, parent_type, &sel.name)
                            .iter()
                            .any(|m| {
                                rules
                                    .denied_fields
                                    .contains(&(m.owner_type_name.to_owned(), sel.name.clone()))
                            });
                    if should_fail_closed {
                        map.insert(rkey.to_owned(), serde_json::Value::Null);
                        path.push(PathSegment::Field(rkey.to_owned()));
                        let pkey = format!("{path:?}");
                        if emitted_error_keys.insert((
                            pkey,
                            parent_type.to_owned(),
                            sel.name.clone(),
                        )) {
                            errors.push(
                                GraphqlError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE)
                                    .with_path(path.clone()),
                            );
                        }
                        path.pop();
                    } else if !sel.children.is_empty()
                        && let Some(child_val) = map.get_mut(rkey)
                    {
                        let lookup_parent = sel.type_condition.as_deref().unwrap_or(parent_type);
                        for m in lookup_type_field_matches(schema, lookup_parent, &sel.name) {
                            let child_ty = m.field_def.ty.inner_named_type().as_str();
                            path.push(PathSegment::Field(rkey.to_owned()));
                            apply_polymorphic_denies_to_value(
                                schema,
                                child_ty,
                                &sel.children,
                                rules,
                                raw_map.and_then(|rm| rm.get(sel.name.as_str())),
                                child_val,
                                path,
                                errors,
                                emitted_error_keys,
                            );
                            path.pop();
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

pub(super) fn build_order_by(clauses: &[String]) -> Vec<OrderBy> {
    clauses
        .iter()
        .map(|clause| {
            if let Some(col) = clause.strip_suffix(" DESC") {
                OrderBy {
                    path: col.trim().to_owned(),
                    descending: true,
                }
            } else {
                let col = clause.strip_suffix(" ASC").unwrap_or(clause);
                OrderBy {
                    path: col.trim().to_owned(),
                    descending: false,
                }
            }
        })
        .collect()
}

pub(super) struct LeafResourceInput<'a> {
    pub(super) snapshot: &'a Snapshot,
    pub(super) branch_uid: BranchUid,
    pub(super) branch_slug: &'a str,
    pub(super) op_name: &'a str,
    pub(super) kind: OpKind,
    pub(super) arguments: &'a BTreeMap<String, ArgValue>,
    pub(super) step_vars: &'a serde_json::Map<String, serde_json::Value>,
}

pub(super) fn build_leaf_resource(
    input: LeafResourceInput<'_>,
) -> (ResourceAttributes, Option<String>) {
    let branch_desc = input.snapshot.branches.get(&input.branch_uid);
    let op_desc = branch_desc.and_then(|b| {
        b.operations
            .iter()
            .find(|op| op.kind == input.kind && op.id.name() == input.op_name)
    });
    let qualified_id = op_desc
        .map(|o| o.id.as_str().to_owned())
        .unwrap_or_else(|| format!("{}.{}", input.branch_slug, input.op_name));
    let trust = branch_desc.map_or(TrustTier::T0, |b| b.trust);
    let side_effect = op_desc.map_or_else(
        || match input.kind {
            OpKind::Mutation => SideEffectLevel::Unknown,
            OpKind::Query | OpKind::Subscription | OpKind::Task => SideEffectLevel::None,
        },
        |o| o.side_effect.level,
    );
    let mut res = ResourceAttributes::operation(
        qualified_id,
        input.snapshot.tenant_id.clone(),
        branch_desc.map_or(input.branch_slug, |b| b.id.as_str()),
        trust,
        side_effect,
    );
    if let Some(bd) = branch_desc {
        res.status = bd.status;
    }
    if let Some(od) = op_desc {
        res.group = od.group.to_string();
    }
    let root_field_def = match input.kind {
        OpKind::Query => lookup_root_query_field(&input.snapshot.schema, input.op_name),
        OpKind::Mutation => lookup_root_mutation_field(&input.snapshot.schema, input.op_name),
        _ => None,
    };
    res.classification = root_field_def.map_or_else(
        || "normal".to_owned(),
        |fd| field_and_return_type_classification(&input.snapshot.schema, fd),
    );
    res.space = extract_vector_space_from_args(input.arguments, input.step_vars);

    let return_ty = root_field_def.map(|f| f.ty.inner_named_type().as_str().to_owned());
    (res, return_ty)
}

pub(super) fn extract_vector_space_from_args(
    arguments: &BTreeMap<String, ArgValue>,
    step_vars: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    if let Some(space_arg) = arguments.get("space")
        && let Ok(Some(serde_json::Value::String(s))) =
            resolve_arg_value_against_vars(space_arg, step_vars)
    {
        return Some(s);
    }
    if let Some(input_arg) = arguments.get("input")
        && let Ok(Some(serde_json::Value::Object(map))) =
            resolve_arg_value_against_vars(input_arg, step_vars)
        && let Some(serde_json::Value::String(s)) = map.get("space")
    {
        return Some(s.clone());
    }
    if arguments.contains_key("__variables__") {
        if let Some(serde_json::Value::String(s)) = step_vars.get("space") {
            return Some(s.clone());
        }
        if let Some(serde_json::Value::Object(map)) = step_vars.get("input")
            && let Some(serde_json::Value::String(s)) = map.get("space")
        {
            return Some(s.clone());
        }
    }
    None
}

pub(super) struct TypeFieldMatch<'a> {
    pub(super) owner_type_name: &'a str,
    pub(super) owner_type_class: String,
    pub(super) is_abstract: bool,
    pub(super) field_def: &'a FieldDefinition,
}

pub(super) fn lookup_type_field_matches<'a>(
    schema: &'a apollo_compiler::Schema,
    parent_type: &str,
    field_name: &str,
) -> Vec<TypeFieldMatch<'a>> {
    let mut matches = Vec::new();
    match schema.types.get(parent_type) {
        Some(ExtendedType::Object(obj)) => {
            if let Some(f) = obj.fields.get(field_name) {
                matches.push(TypeFieldMatch {
                    owner_type_name: obj.name.as_str(),
                    owner_type_class: schema_directives_classification(&obj.directives),
                    is_abstract: false,
                    field_def: &f.node,
                });
            }
        }
        Some(ExtendedType::Interface(iface)) => {
            let mut iface_names = std::collections::BTreeSet::new();
            iface_names.insert(iface.name.as_str());
            loop {
                let before = iface_names.len();
                for ext in schema.types.values() {
                    if let ExtendedType::Interface(sub) = ext
                        && sub
                            .implements_interfaces
                            .iter()
                            .any(|p| iface_names.contains(p.name.as_str()))
                    {
                        iface_names.insert(sub.name.as_str());
                    }
                }
                if iface_names.len() == before {
                    break;
                }
            }
            for iname in &iface_names {
                if let Some(ExtendedType::Interface(if_ty)) = schema.types.get(*iname)
                    && let Some(f) = if_ty.fields.get(field_name)
                {
                    matches.push(TypeFieldMatch {
                        owner_type_name: if_ty.name.as_str(),
                        owner_type_class: schema_directives_classification(&if_ty.directives),
                        is_abstract: true,
                        field_def: &f.node,
                    });
                }
            }
            for ext in schema.types.values() {
                if let ExtendedType::Object(obj) = ext
                    && obj
                        .implements_interfaces
                        .iter()
                        .any(|p| iface_names.contains(p.name.as_str()))
                    && let Some(f) = obj.fields.get(field_name)
                {
                    matches.push(TypeFieldMatch {
                        owner_type_name: obj.name.as_str(),
                        owner_type_class: schema_directives_classification(&obj.directives),
                        is_abstract: false,
                        field_def: &f.node,
                    });
                }
            }
        }
        Some(ExtendedType::Union(union_ty)) => {
            let union_class = schema_directives_classification(&union_ty.directives);
            for member in &union_ty.members {
                if let Some(ExtendedType::Object(obj)) = schema.types.get(member.name.as_str())
                    && let Some(f) = obj.fields.get(field_name)
                {
                    let obj_class = schema_directives_classification(&obj.directives);
                    matches.push(TypeFieldMatch {
                        owner_type_name: obj.name.as_str(),
                        owner_type_class: combine_classification(&union_class, &obj_class),
                        is_abstract: false,
                        field_def: &f.node,
                    });
                }
            }
        }
        _ => {}
    }
    matches
}

pub(super) fn principal_to_store_caller(principal: &Principal) -> gap_store::Caller {
    let mut caller = gap_store::Caller::new(&principal.id);
    if let Some(val) = principal
        .attrs
        .get("groups")
        .or_else(|| principal.attrs.get("group"))
    {
        match val {
            AttrValue::Text(s) => {
                caller.groups.insert(s.clone());
            }
            AttrValue::List(items) => {
                for item in items {
                    caller.groups.insert(item.clone());
                }
            }
            AttrValue::Bool(_) | AttrValue::Int(_) => {}
        }
    }
    caller
}
