//! GraphQL document type rewriting (`<ns>_<Type>` -> upstream `<Type>`), selection rendering, Relay cursor wrapping, and aliased / `_entities` batch builders (`spec/09-compat.md` §5.4, `NGC-020`, `NGC-026`, `INV-18`).

use std::collections::BTreeMap;

use apollo_compiler::ast::{self, Selection as AstSelection, Type as AstType};
use apollo_compiler::schema::ExtendedType;
use apollo_compiler::{Name, Schema};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::is_allowed_graphql_identifier;
use gap_ngc_sdk::connector::NgcResult;
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_proto::ngc::v1::{OpKind, Page, Selection, SelectionField};
use serde_json::{Map, Value};

use crate::config::EntityBatchMapping;
use crate::schema::{ExtractedGraphqlOp, RelayConnectionInfo};

/// Rendered upstream GraphQL query/mutation ready for HTTP `POST` execution.
#[derive(Debug, Clone)]
pub struct PreparedGraphqlCall {
    /// Executable GraphQL document referencing upstream type names.
    pub query: String,
    /// Parameterized variables object (never string-interpolated).
    pub variables: Map<String, Value>,
    /// Operation name matching the header in `query`.
    pub operation_name: String,
    /// True when the connector auto-wrapped a Relay Connection selection to unwrap `edges[].node`.
    pub relay_unwrap: bool,
}

/// Rewrites all named type references (`variableDefinitions`, `fragment ... on`, `... on <Type>`)
/// in a raw GraphQL executable document from branch-namespaced `<ns>_<Type>` back to upstream `<Type>`
/// (`spec/09-compat.md` §5.4).
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` if `doc_src` fails GraphQL AST parsing or contains an invalid type name.
pub fn rewrite_executable_document_types(
    doc_src: &str,
    branch_to_upstream: &BTreeMap<String, String>,
) -> NgcResult<String> {
    let mut parser = apollo_compiler::parser::Parser::new()
        .recursion_limit(256)
        .token_limit(100_000);
    let mut doc = parser
        .parse_ast(doc_src, "query.graphql")
        .map_err(|with_errs| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("failed to parse GraphQL document: {}", with_errs.errors),
            )
        })?;

    for def in &mut doc.definitions {
        match def {
            ast::Definition::OperationDefinition(op_node) => {
                let op = op_node.make_mut();
                for var_node in &mut op.variables {
                    let var = var_node.make_mut();
                    rewrite_ast_type(var.ty.make_mut(), branch_to_upstream)?;
                }
                rewrite_ast_selection_set(&mut op.selection_set, branch_to_upstream)?;
            }
            ast::Definition::FragmentDefinition(frag_node) => {
                let frag = frag_node.make_mut();
                if let Some(up) = branch_to_upstream.get(frag.type_condition.as_str()) {
                    frag.type_condition = Name::new(up).map_err(|err| {
                        NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("invalid upstream type name `{up}`: {err}"),
                        )
                    })?;
                }
                rewrite_ast_selection_set(&mut frag.selection_set, branch_to_upstream)?;
            }
            _ => {}
        }
    }

    Ok(doc.serialize().to_string())
}

fn rewrite_ast_type(
    ty: &mut AstType,
    branch_to_upstream: &BTreeMap<String, String>,
) -> NgcResult<()> {
    match ty {
        AstType::Named(n) | AstType::NonNullNamed(n) => {
            if let Some(up) = branch_to_upstream.get(n.as_str()) {
                *n = Name::new(up).map_err(|err| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("invalid upstream type name `{up}`: {err}"),
                    )
                })?;
            }
            Ok(())
        }
        AstType::List(inner) | AstType::NonNullList(inner) => {
            rewrite_ast_type(inner, branch_to_upstream)
        }
    }
}

fn rewrite_ast_selection_set(
    set: &mut [AstSelection],
    branch_to_upstream: &BTreeMap<String, String>,
) -> NgcResult<()> {
    for sel in set {
        match sel {
            AstSelection::Field(field_node) => {
                let field = field_node.make_mut();
                rewrite_ast_selection_set(&mut field.selection_set, branch_to_upstream)?;
            }
            AstSelection::InlineFragment(inf_node) => {
                let inf = inf_node.make_mut();
                if let Some(tc) = &mut inf.type_condition
                    && let Some(up) = branch_to_upstream.get(tc.as_str())
                {
                    *tc = Name::new(up).map_err(|err| {
                        NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("invalid upstream type name `{up}`: {err}"),
                        )
                    })?;
                }
                rewrite_ast_selection_set(&mut inf.selection_set, branch_to_upstream)?;
            }
            AstSelection::FragmentSpread(_) => {}
        }
    }
    Ok(())
}

fn normalize_integral_numbers(val: Value) -> Value {
    match val {
        Value::Number(ref n) => {
            if let Some(i) = n.as_i64() {
                Value::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                Value::Number(u.into())
            } else if let Some(f) = n.as_f64()
                && f.is_finite()
                && f.fract() == 0.0
                && (-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&f)
            {
                Value::Number((f as i64).into())
            } else {
                val
            }
        }
        Value::Array(items) => {
            Value::Array(items.into_iter().map(normalize_integral_numbers).collect())
        }
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, normalize_integral_numbers(v)))
                .collect(),
        ),
        other => other,
    }
}

/// Validates and merges `base` + `overlay` arguments plus optional Relay `page` (`first` / `after`).
#[must_use]
pub fn merge_operation_args(
    op: &ExtractedGraphqlOp,
    base: Option<&prost_types::Struct>,
    overlay: Option<&prost_types::Struct>,
    page: Option<&Page>,
) -> Map<String, Value> {
    let mut merged = base.map(prost_struct_to_json_map).unwrap_or_default();
    if let Some(ov) = overlay {
        for (k, v) in prost_struct_to_json_map(ov) {
            merged.insert(k, v);
        }
    }
    for val in merged.values_mut() {
        let taken = std::mem::replace(val, Value::Null);
        *val = normalize_integral_numbers(taken);
    }
    if let Some(p) = page
        && let Some(relay) = &op.relay
    {
        if relay.has_first_arg && p.limit > 0 && !merged.contains_key("first") {
            merged.insert("first".to_owned(), Value::Number(p.limit.into()));
        }
        if relay.has_after_arg && !p.cursor.is_empty() && !merged.contains_key("after") {
            merged.insert("after".to_owned(), Value::String(p.cursor.clone()));
        }
    }
    merged
}

/// Builds a single upstream GraphQL query or mutation document (`spec/09-compat.md` §5.4).
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` if selection fields contain invalid GraphQL identifiers.
pub fn build_single_call(
    op: &ExtractedGraphqlOp,
    args_map: &Map<String, Value>,
    selection: Option<&Selection>,
    upstream_schema: &Schema,
    branch_to_upstream: &BTreeMap<String, String>,
) -> NgcResult<PreparedGraphqlCall> {
    let op_keyword = match op.kind {
        OpKind::Mutation => "mutation",
        OpKind::Subscription => "subscription",
        _ => "query",
    };
    let op_doc_name = "GapSingleOp".to_owned();

    let mut var_decls = Vec::new();
    let mut arg_bindings = Vec::new();
    let mut variables = Map::new();

    for arg_def in &op.args {
        if let Some(val) = args_map.get(&arg_def.name) {
            var_decls.push(format!("${}: {}", arg_def.name, arg_def.upstream_type));
            arg_bindings.push(format!("{}: ${}", arg_def.name, arg_def.name));
            variables.insert(arg_def.name.clone(), val.clone());
        } else if arg_def.required {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "missing required GraphQL argument `{}` on operation `{}`",
                    arg_def.name, op.name
                ),
            ));
        }
    }

    let (sel_str, relay_unwrap) =
        render_operation_selection(op, selection, upstream_schema, branch_to_upstream)?;

    let decls_part = if var_decls.is_empty() {
        String::new()
    } else {
        format!("({})", var_decls.join(", "))
    };
    let args_part = if arg_bindings.is_empty() {
        String::new()
    } else {
        format!("({})", arg_bindings.join(", "))
    };

    let query = format!(
        "{op_keyword} {op_doc_name}{decls_part} {{\n  {}{args_part}{sel_str}\n}}",
        op.name
    );

    Ok(PreparedGraphqlCall {
        query,
        variables,
        operation_name: op_doc_name,
        relay_unwrap,
    })
}

/// Builds ONE GraphQL query bundling `batch_args` as aliased root fields (`_b0`, `_b1`, ...) (`NGC-020`, `NGC-026`).
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` if selection fields are invalid or a required argument is missing.
pub fn build_aliased_batch_call(
    op: &ExtractedGraphqlOp,
    batch_args: &[Map<String, Value>],
    selection: Option<&Selection>,
    upstream_schema: &Schema,
    branch_to_upstream: &BTreeMap<String, String>,
) -> NgcResult<(PreparedGraphqlCall, Vec<String>)> {
    let op_doc_name = "GapAliasedBatch".to_owned();
    let mut var_decls = Vec::new();
    let mut variables = Map::new();
    let mut root_fields = Vec::with_capacity(batch_args.len());
    let mut aliases = Vec::with_capacity(batch_args.len());

    let (sel_str, relay_unwrap) =
        render_operation_selection(op, selection, upstream_schema, branch_to_upstream)?;

    for (idx, args_map) in batch_args.iter().enumerate() {
        let alias = format!("_b{idx}");
        let mut bindings = Vec::new();

        for arg_def in &op.args {
            if let Some(val) = args_map.get(&arg_def.name) {
                let var_name = format!("b{idx}_{}", arg_def.name);
                var_decls.push(format!("${var_name}: {}", arg_def.upstream_type));
                bindings.push(format!("{}: ${var_name}", arg_def.name));
                variables.insert(var_name, val.clone());
            } else if arg_def.required {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "missing required GraphQL argument `{}` for batch item {idx} on `{}`",
                        arg_def.name, op.name
                    ),
                ));
            }
        }

        let args_part = if bindings.is_empty() {
            String::new()
        } else {
            format!("({})", bindings.join(", "))
        };
        root_fields.push(format!("  {alias}: {}{args_part}{sel_str}", op.name));
        aliases.push(alias);
    }

    let decls_part = if var_decls.is_empty() {
        String::new()
    } else {
        format!("({})", var_decls.join(", "))
    };
    let query = format!(
        "query {op_doc_name}{decls_part} {{\n{}\n}}",
        root_fields.join("\n")
    );

    Ok((
        PreparedGraphqlCall {
            query,
            variables,
            operation_name: op_doc_name,
            relay_unwrap,
        },
        aliases,
    ))
}

/// Builds ONE Apollo Federation `_entities(representations: $reps)` query for a batch of entity keys (`spec/09-compat.md` §5.4, `NGC-020`).
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` if key fields are missing from an item or selection syntax is invalid.
pub fn build_entities_batch_call(
    op: &ExtractedGraphqlOp,
    entity_map: &EntityBatchMapping,
    batch_args: &[Map<String, Value>],
    selection: Option<&Selection>,
    upstream_schema: &Schema,
    branch_to_upstream: &BTreeMap<String, String>,
) -> NgcResult<PreparedGraphqlCall> {
    let op_doc_name = "GapEntitiesBatch".to_owned();
    let mut reps = Vec::with_capacity(batch_args.len());

    for (idx, args_map) in batch_args.iter().enumerate() {
        let mut rep = Map::new();
        rep.insert(
            "__typename".to_owned(),
            Value::String(entity_map.upstream_typename.clone()),
        );
        for key in &entity_map.key_fields {
            let val = args_map.get(key).ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "missing Federation representation key `{key}` in batch item {idx} for `{}`",
                        op.name
                    ),
                )
            })?;
            rep.insert(key.clone(), val.clone());
        }
        reps.push(Value::Object(rep));
    }

    let inner_body = render_composite_body(
        selection,
        &entity_map.upstream_typename,
        upstream_schema,
        branch_to_upstream,
    )?;

    let query = format!(
        "query {op_doc_name}($reps: [_Any!]!) {{\n  _entities(representations: $reps) {{\n    __typename\n    ... on {} {{\n{inner_body}\n    }}\n  }}\n}}",
        entity_map.upstream_typename
    );

    let mut variables = Map::new();
    variables.insert("reps".to_owned(), Value::Array(reps));

    Ok(PreparedGraphqlCall {
        query,
        variables,
        operation_name: op_doc_name,
        relay_unwrap: false,
    })
}

fn render_operation_selection(
    op: &ExtractedGraphqlOp,
    selection: Option<&Selection>,
    upstream_schema: &Schema,
    branch_to_upstream: &BTreeMap<String, String>,
) -> NgcResult<(String, bool)> {
    render_operation_selection_with_required_leaf(
        op,
        selection,
        upstream_schema,
        branch_to_upstream,
        None,
    )
}

fn render_operation_selection_with_required_leaf(
    op: &ExtractedGraphqlOp,
    selection: Option<&Selection>,
    upstream_schema: &Schema,
    branch_to_upstream: &BTreeMap<String, String>,
    required_default_leaf: Option<&str>,
) -> NgcResult<(String, bool)> {
    if !op.returns_composite {
        return Ok((String::new(), false));
    }

    if let Some(relay) = &op.relay {
        let wants_connection_shape = selection.is_some_and(|sel| {
            sel.fields
                .iter()
                .any(|f| matches!(f.name.as_str(), "edges" | "pageInfo" | "totalCount"))
        });

        if wants_connection_shape {
            let mut rendered = render_selection_fields(
                selection.map_or(&[], |s| s.fields.as_slice()),
                upstream_schema,
                Some(relay.connection_type.as_str()),
                branch_to_upstream,
                1,
            )?;
            let has_page_info =
                selection.is_some_and(|s| s.fields.iter().any(|f| f.name == "pageInfo"));
            if !has_page_info {
                rendered.push_str("\n    pageInfo { hasNextPage endCursor }");
            }
            return Ok((format!(" {{\n{rendered}\n  }}"), false));
        }

        // Caller asked for item fields directly or omitted selection -> unwrap Relay `edges { node { ... } cursor } pageInfo`.
        let node_body = render_composite_body_inner(
            selection,
            &relay.node_type,
            upstream_schema,
            branch_to_upstream,
            required_default_leaf,
        )?;
        let wrapped = format!(
            " {{\n    edges {{\n      cursor\n      node {{\n{node_body}\n      }}\n    }}\n    pageInfo {{\n      hasNextPage\n      endCursor\n    }}\n  }}"
        );
        return Ok((wrapped, true));
    }

    let body = render_composite_body_inner(
        selection,
        &op.return_named_type,
        upstream_schema,
        branch_to_upstream,
        required_default_leaf,
    )?;
    Ok((format!(" {{\n{body}\n  }}"), false))
}

fn render_composite_body(
    selection: Option<&Selection>,
    upstream_type_name: &str,
    upstream_schema: &Schema,
    branch_to_upstream: &BTreeMap<String, String>,
) -> NgcResult<String> {
    render_composite_body_inner(
        selection,
        upstream_type_name,
        upstream_schema,
        branch_to_upstream,
        None,
    )
}

fn render_composite_body_inner(
    selection: Option<&Selection>,
    upstream_type_name: &str,
    upstream_schema: &Schema,
    branch_to_upstream: &BTreeMap<String, String>,
    required_default_leaf: Option<&str>,
) -> NgcResult<String> {
    if is_upstream_type_inaccessible(upstream_schema, upstream_type_name) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("GraphQL type `{upstream_type_name}` is marked @inaccessible"),
        ));
    }

    if let Some(sel) = selection
        && !sel.fields.is_empty()
    {
        return render_selection_fields(
            &sel.fields,
            upstream_schema,
            Some(upstream_type_name),
            branch_to_upstream,
            2,
        );
    }

    // Default scalar/enum leaf selection from upstream schema when caller left Selection empty.
    let mut leaf_fields = Vec::new();
    let mut saw_required = required_default_leaf.is_none();
    if let Some(obj) = upstream_schema.get_object(upstream_type_name) {
        for (fname, fcomp) in &obj.fields {
            if has_inaccessible_ast_directive(&fcomp.directives)
                || is_upstream_type_inaccessible(upstream_schema, unwrap_named_type(&fcomp.ty))
            {
                continue;
            }
            let is_leaf = is_scalar_or_enum(upstream_schema, &fcomp.ty);
            if is_leaf {
                if required_default_leaf == Some(fname.as_str()) {
                    saw_required = true;
                }
                leaf_fields.push(format!("      {}", fname.as_str()));
                if leaf_fields.len() >= 32 {
                    break;
                }
            }
        }
    }
    if !saw_required && let Some(req_leaf) = required_default_leaf {
        leaf_fields.push(format!("      {req_leaf}"));
    }
    if leaf_fields.is_empty() {
        leaf_fields.push("      __typename".to_owned());
    }
    Ok(leaf_fields.join("\n"))
}

fn is_scalar_or_enum(schema: &Schema, ty: &AstType) -> bool {
    let base = match ty {
        AstType::Named(n) | AstType::NonNullNamed(n) => n.as_str(),
        AstType::List(inner) | AstType::NonNullList(inner) => {
            return is_scalar_or_enum(schema, inner);
        }
    };
    matches!(base, "String" | "Int" | "Float" | "Boolean" | "ID" | "JSON")
        || matches!(
            schema.types.get(base),
            Some(ExtendedType::Scalar(_) | ExtendedType::Enum(_))
        )
}

/// Maximum selection field recursion depth accepted when rendering GraphQL queries (`GQLX-003`).
const MAX_SELECTION_DEPTH: usize = 64;

fn render_selection_fields(
    fields: &[SelectionField],
    upstream_schema: &Schema,
    parent_upstream_type: Option<&str>,
    branch_to_upstream: &BTreeMap<String, String>,
    depth: usize,
) -> NgcResult<String> {
    if depth > MAX_SELECTION_DEPTH {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("GraphQL selection nesting exceeds maximum depth of {MAX_SELECTION_DEPTH}"),
        ));
    }
    let indent = "  ".repeat(depth);
    let mut lines = Vec::with_capacity(fields.len());

    for field in fields {
        let raw_name = field.name.trim();
        if let Some(rest) = raw_name.strip_prefix("... on ") {
            let branch_ty = rest.trim();
            if !is_allowed_graphql_identifier(branch_ty) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("invalid inline fragment type `{branch_ty}`"),
                ));
            }
            let target_ty = branch_to_upstream
                .get(branch_ty)
                .map_or(branch_ty, String::as_str);
            if is_upstream_type_inaccessible(upstream_schema, target_ty) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("GraphQL type `{target_ty}` is marked @inaccessible"),
                ));
            }
            let child_body = match &field.children {
                Some(ch) if !ch.fields.is_empty() => render_selection_fields(
                    &ch.fields,
                    upstream_schema,
                    Some(target_ty),
                    branch_to_upstream,
                    depth + 1,
                )?,
                _ => format!("{indent}  __typename"),
            };
            lines.push(format!(
                "{indent}... on {target_ty} {{\n{child_body}\n{indent}}}"
            ));
            continue;
        }

        if raw_name != "__typename" && !is_allowed_graphql_identifier(raw_name) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("invalid GraphQL selection field name `{raw_name}`"),
            ));
        }

        let child_upstream_type = if raw_name == "__typename" {
            None
        } else {
            validate_accessible_field(upstream_schema, parent_upstream_type, raw_name)?
        };

        let prefix = if field.alias.is_empty() {
            String::new()
        } else {
            let alias = field.alias.trim();
            if !is_allowed_graphql_identifier(alias) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("invalid GraphQL selection alias `{alias}`"),
                ));
            }
            format!("{alias}: ")
        };

        let child_block = match &field.children {
            Some(ch) if !ch.fields.is_empty() => {
                let inner = render_selection_fields(
                    &ch.fields,
                    upstream_schema,
                    child_upstream_type.as_deref(),
                    branch_to_upstream,
                    depth + 1,
                )?;
                format!(" {{\n{inner}\n{indent}}}")
            }
            _ => String::new(),
        };
        lines.push(format!("{indent}{prefix}{raw_name}{child_block}"));
    }

    Ok(lines.join("\n"))
}

/// Decoded single-call outcome including rows and optional Relay `endCursor`.
#[derive(Debug, Clone)]
pub struct DecodedSingleResult {
    pub rows: Vec<prost_types::Struct>,
    pub next_cursor: String,
    pub partial_error: Option<String>,
}

/// Extracts NGC rows and optional Relay cursor from a single upstream GraphQL response payload (`spec/09-compat.md` §5.4).
///
/// # Errors
///
/// Returns `UPSTREAM_ERROR` when `data` lacks the target field and `errors[]` indicates execution failure.
pub fn extract_single_result(
    op: &ExtractedGraphqlOp,
    data: Option<&Value>,
    errors: &[Value],
    relay_unwrap: bool,
) -> NgcResult<DecodedSingleResult> {
    let field_val = data
        .and_then(Value::as_object)
        .and_then(|m| m.get(&op.name));

    let partial_error = first_error_message(errors);
    let Some(val) = field_val else {
        if let Some(msg) = partial_error {
            return Err(NgcErrorInfo::new(NgcErrorCode::UpstreamError, msg));
        }
        return Ok(DecodedSingleResult {
            rows: Vec::new(),
            next_cursor: String::new(),
            partial_error: None,
        });
    };

    if val.is_null() {
        if let Some(msg) = partial_error {
            return Err(NgcErrorInfo::new(NgcErrorCode::UpstreamError, msg));
        }
        return Ok(DecodedSingleResult {
            rows: Vec::new(),
            next_cursor: String::new(),
            partial_error: None,
        });
    }

    let (rows, next_cursor) = value_to_rows(val, op.relay.as_ref(), relay_unwrap)?;
    Ok(DecodedSingleResult {
        rows,
        next_cursor,
        partial_error,
    })
}

/// Extracts per-index results from an aliased root-field batch response (`_b0`, `_b1`, ...) (`NGC-020`).
pub fn extract_aliased_batch_results(
    op: &ExtractedGraphqlOp,
    aliases: &[String],
    data: Option<&Value>,
    errors: &[Value],
    relay_unwrap: bool,
) -> NgcResult<Vec<NgcResult<Vec<prost_types::Struct>>>> {
    let data_obj = data.and_then(Value::as_object);
    let mut err_by_alias: BTreeMap<String, String> = BTreeMap::new();
    let mut root_errors = Vec::new();

    for err in errors {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("upstream GraphQL error")
            .to_owned();
        if let Some(first_seg) = err
            .get("path")
            .and_then(Value::as_array)
            .and_then(|p| p.first())
            .and_then(Value::as_str)
        {
            err_by_alias.entry(first_seg.to_owned()).or_insert(msg);
        } else {
            root_errors.push(msg);
        }
    }

    if data_obj.is_none()
        && let Some(msg) = root_errors.first()
    {
        return Err(NgcErrorInfo::new(NgcErrorCode::UpstreamError, msg.clone()));
    }

    let mut out = Vec::with_capacity(aliases.len());
    for alias in aliases {
        if let Some(err_msg) = err_by_alias.get(alias) {
            out.push(Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                err_msg.clone(),
            )));
            continue;
        }
        let field_val = data_obj.and_then(|m| m.get(alias));
        match field_val {
            None | Some(Value::Null) => out.push(Ok(Vec::new())),
            Some(v) => match value_to_rows(v, op.relay.as_ref(), relay_unwrap) {
                Ok((rows, _)) => out.push(Ok(rows)),
                Err(e) => out.push(Err(e)),
            },
        }
    }
    Ok(out)
}

/// Extracts per-index results from an Apollo Federation `_entities` batch response (`NGC-020`, `INV-18`).
pub fn extract_entities_batch_results(
    expected_count: usize,
    data: Option<&Value>,
    errors: &[Value],
) -> NgcResult<Vec<NgcResult<Vec<prost_types::Struct>>>> {
    let mut err_by_idx: BTreeMap<usize, String> = BTreeMap::new();
    let mut root_errors = Vec::new();

    for err in errors {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("upstream GraphQL _entities error")
            .to_owned();
        if let Some(path) = err.get("path").and_then(Value::as_array)
            && path.first().and_then(Value::as_str) == Some("_entities")
            && let Some(idx_u64) = path.get(1).and_then(Value::as_u64)
            && let Ok(idx) = usize::try_from(idx_u64)
        {
            err_by_idx.entry(idx).or_insert(msg);
            continue;
        }
        root_errors.push(msg);
    }

    let Some(entities_arr) = data
        .and_then(Value::as_object)
        .and_then(|m| m.get("_entities"))
        .and_then(Value::as_array)
    else {
        let msg = root_errors.first().cloned().unwrap_or_else(|| {
            "upstream Federation response missing `data._entities` array".to_owned()
        });
        return Err(NgcErrorInfo::new(NgcErrorCode::UpstreamError, msg));
    };

    let mut out = Vec::with_capacity(expected_count);
    for idx in 0..expected_count {
        if let Some(err_msg) = err_by_idx.get(&idx) {
            out.push(Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                err_msg.clone(),
            )));
            continue;
        }
        match entities_arr.get(idx) {
            None | Some(Value::Null) => out.push(Ok(Vec::new())),
            Some(Value::Object(obj)) => out.push(Ok(vec![json_map_to_prost_struct(obj)])),
            Some(other) => {
                let mut wrap = Map::new();
                wrap.insert("value".to_owned(), other.clone());
                out.push(Ok(vec![json_map_to_prost_struct(&wrap)]));
            }
        }
    }
    Ok(out)
}

fn value_to_rows(
    val: &Value,
    relay: Option<&RelayConnectionInfo>,
    relay_unwrap: bool,
) -> NgcResult<(Vec<prost_types::Struct>, String)> {
    if relay.is_some()
        && let Value::Object(obj) = val
    {
        let next_cursor = extract_relay_cursor(obj);
        if relay_unwrap {
            let mut rows = Vec::new();
            if let Some(edges) = obj.get("edges").and_then(Value::as_array) {
                for edge in edges {
                    if let Some(node) = edge.get("node").and_then(Value::as_object) {
                        rows.push(json_map_to_prost_struct(node));
                    }
                }
            }
            return Ok((rows, next_cursor));
        }
        return Ok((vec![json_map_to_prost_struct(obj)], next_cursor));
    }

    match val {
        Value::Null => Ok((Vec::new(), String::new())),
        Value::Object(obj) => Ok((vec![json_map_to_prost_struct(obj)], String::new())),
        Value::Array(items) => {
            let mut rows = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Object(obj) => rows.push(json_map_to_prost_struct(obj)),
                    Value::Null => {}
                    other => {
                        let mut wrap = Map::new();
                        wrap.insert("value".to_owned(), other.clone());
                        rows.push(json_map_to_prost_struct(&wrap));
                    }
                }
            }
            Ok((rows, String::new()))
        }
        other => {
            let mut wrap = Map::new();
            wrap.insert("value".to_owned(), other.clone());
            Ok((vec![json_map_to_prost_struct(&wrap)], String::new()))
        }
    }
}

fn extract_relay_cursor(conn_obj: &Map<String, Value>) -> String {
    let Some(page_info) = conn_obj.get("pageInfo").and_then(Value::as_object) else {
        return String::new();
    };
    let has_next = page_info
        .get("hasNextPage")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !has_next {
        return String::new();
    }
    page_info
        .get("endCursor")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn first_error_message(errors: &[Value]) -> Option<String> {
    errors
        .first()
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

/// Prepared `BatchStrategy::HasuraInFilter` GraphQL query bundle (`GQLX-004`, `NGC-020`, `INV-18`).
#[derive(Debug, Clone)]
pub struct HasuraInBatchCall {
    /// Executable GraphQL query passing `$<filter_arg>: { <key_field>: { _in: [...] } }`.
    pub prepared: PreparedGraphqlCall,
    /// True if `key_field` was auto-injected into an explicit caller `Selection` for partitioning
    /// and should be stripped before yielding rows downstream.
    pub injected_key_field: bool,
}

/// Builds ONE GraphQL query bundling a batch of join keys into `{ <filter_arg>: { <key_field>: { _in: [...] } } }`
/// (`GQLX-004`, `NGC-020`, `NGC-027`, `ADR-035`, `INV-18`).
///
/// When `selection` is non-empty and omits `key_field`, `key_field` is transparently added to the
/// upstream selection and `injected_key_field` is set to `true` so callers can partition rows and
/// strip the key before emitting downstream.
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` if `op` is not a query, `filter_arg` / `key_field` is invalid or
/// missing from `op.args`, or required non-filter arguments are missing from `base_args`.
#[allow(clippy::too_many_arguments)]
pub fn build_hasura_in_batch_call(
    op: &ExtractedGraphqlOp,
    base_args: &Map<String, Value>,
    filter_arg: &str,
    key_field: &str,
    keys: &[Value],
    selection: Option<&Selection>,
    upstream_schema: &Schema,
    branch_to_upstream: &BTreeMap<String, String>,
) -> NgcResult<HasuraInBatchCall> {
    if op.kind != OpKind::Query {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!(
                "HasuraInFilter batching requires a Query operation, got `{}`",
                op.name
            ),
        ));
    }
    if !is_allowed_graphql_identifier(filter_arg) || filter_arg.starts_with("__") {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("invalid HasuraInFilter filter_arg `{filter_arg}`"),
        ));
    }
    if !is_allowed_graphql_identifier(key_field) || key_field.starts_with("__") {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("invalid HasuraInFilter key_field `{key_field}`"),
        ));
    }

    let filter_arg_def = op
        .args
        .iter()
        .find(|a| a.name == filter_arg)
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "operation `{}` does not declare HasuraInFilter argument `{filter_arg}`",
                    op.name
                ),
            )
        })?;

    let mut in_pred = Map::new();
    in_pred.insert("_in".to_owned(), Value::Array(keys.to_vec()));
    let mut key_clause = Map::new();
    key_clause.insert(key_field.to_owned(), Value::Object(in_pred));

    let filter_value = match base_args.get(filter_arg) {
        None | Some(Value::Null) => Value::Object(key_clause),
        Some(Value::Object(existing)) if existing.is_empty() => Value::Object(key_clause),
        Some(Value::Object(existing)) => {
            if existing.contains_key(key_field) {
                Value::Object(Map::from_iter([(
                    "_and".to_owned(),
                    Value::Array(vec![
                        Value::Object(existing.clone()),
                        Value::Object(key_clause),
                    ]),
                )]))
            } else {
                let mut merged = existing.clone();
                if let Some((k, v)) = key_clause.into_iter().next() {
                    merged.insert(k, v);
                }
                Value::Object(merged)
            }
        }
        Some(_) => {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "HasuraInFilter base argument `{filter_arg}` on `{}` must be an object",
                    op.name
                ),
            ));
        }
    };

    let op_doc_name = "GapHasuraInBatch".to_owned();
    let mut var_decls = Vec::new();
    let mut arg_bindings = Vec::new();
    let mut variables = Map::new();

    for arg_def in &op.args {
        if arg_def.name == filter_arg_def.name {
            var_decls.push(format!("${filter_arg}: {}", arg_def.upstream_type));
            arg_bindings.push(format!("{filter_arg}: ${filter_arg}"));
            variables.insert(filter_arg.to_owned(), filter_value.clone());
        } else if let Some(val) = base_args.get(&arg_def.name) {
            var_decls.push(format!("${}: {}", arg_def.name, arg_def.upstream_type));
            arg_bindings.push(format!("{}: ${}", arg_def.name, arg_def.name));
            variables.insert(arg_def.name.clone(), val.clone());
        } else if arg_def.required {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "missing required GraphQL argument `{}` on `{}`",
                    arg_def.name, op.name
                ),
            ));
        }
    }

    let (effective_selection, injected_key_field) = match selection {
        Some(sel) if !sel.fields.is_empty() => {
            if selection_contains_plain_field(&sel.fields, key_field) {
                (Some(sel.clone()), false)
            } else {
                let mut cloned = sel.clone();
                cloned.fields.push(SelectionField {
                    name: key_field.to_owned(),
                    alias: String::new(),
                    args: None,
                    children: None,
                });
                (Some(cloned), true)
            }
        }
        _ => (selection.cloned(), false),
    };

    // Ensure key_field is accessible even if default selection omitted it or >32 scalar fields exist.
    let target_item_type = op
        .relay
        .as_ref()
        .map_or(op.return_named_type.as_str(), |r| r.node_type.as_str());
    if validate_accessible_field(upstream_schema, Some(target_item_type), key_field).is_err() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("HasuraInFilter key_field `{target_item_type}.{key_field}` is @inaccessible"),
        ));
    }

    let required_default_leaf = effective_selection
        .as_ref()
        .is_none_or(|s| s.fields.is_empty())
        .then_some(key_field);
    let (sel_str, relay_unwrap) = render_operation_selection_with_required_leaf(
        op,
        effective_selection.as_ref(),
        upstream_schema,
        branch_to_upstream,
        required_default_leaf,
    )?;

    let decls_part = format!("({})", var_decls.join(", "));
    let args_part = format!("({})", arg_bindings.join(", "));
    let query = format!(
        "query {op_doc_name}{decls_part} {{\n  {}{args_part}{sel_str}\n}}",
        op.name
    );

    Ok(HasuraInBatchCall {
        prepared: PreparedGraphqlCall {
            query,
            variables,
            operation_name: op_doc_name,
            relay_unwrap,
        },
        injected_key_field,
    })
}

/// Extracts flat JSON object rows from a `HasuraInFilter` upstream GraphQL batch response (`GQLX-004`).
///
/// # Errors
///
/// Returns `UPSTREAM_ERROR` if upstream reported GraphQL errors or returned a non-object row.
pub fn extract_hasura_in_batch_rows(
    op: &ExtractedGraphqlOp,
    data: Option<&Value>,
    errors: &[Value],
    relay_unwrap: bool,
) -> NgcResult<Vec<Map<String, Value>>> {
    extract_hasura_in_batch_rows_with_truncation(op, data, errors, relay_unwrap)
        .map(|(rows, _)| rows)
}

/// Variant of [`extract_hasura_in_batch_rows`] returning whether a Relay response indicated
/// `pageInfo.hasNextPage == true` (`GQLX-004`, `NGC-027`).
pub(crate) fn extract_hasura_in_batch_rows_with_truncation(
    op: &ExtractedGraphqlOp,
    data: Option<&Value>,
    errors: &[Value],
    relay_unwrap: bool,
) -> NgcResult<(Vec<Map<String, Value>>, bool)> {
    if let Some(msg) = first_error_message(errors) {
        return Err(NgcErrorInfo::new(NgcErrorCode::UpstreamError, msg));
    }

    let Some(field_val) = data
        .and_then(Value::as_object)
        .and_then(|m| m.get(&op.name))
    else {
        return Ok((Vec::new(), false));
    };

    if field_val.is_null() {
        return Ok((Vec::new(), false));
    }

    if op.relay.is_some()
        && let Value::Object(conn) = field_val
    {
        let has_next = !extract_relay_cursor(conn).is_empty()
            || conn
                .get("pageInfo")
                .and_then(Value::as_object)
                .and_then(|p| p.get("hasNextPage"))
                .and_then(Value::as_bool)
                == Some(true);
        if relay_unwrap {
            let mut rows = Vec::new();
            if let Some(edges) = conn.get("edges").and_then(Value::as_array) {
                for edge in edges {
                    if let Some(node) = edge.get("node").and_then(Value::as_object) {
                        rows.push(node.clone());
                    }
                }
            }
            return Ok((rows, has_next));
        }
        return Ok((vec![conn.clone()], has_next));
    }

    match field_val {
        Value::Object(obj) => Ok((vec![obj.clone()], false)),
        Value::Array(items) => {
            let mut rows = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Object(obj) => rows.push(obj.clone()),
                    Value::Null => {}
                    _ => {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            format!(
                                "HasuraInFilter operation `{}` returned non-object element in array",
                                op.name
                            ),
                        ));
                    }
                }
            }
            Ok((rows, false))
        }
        _ => Err(NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            format!(
                "HasuraInFilter operation `{}` returned scalar instead of object/list",
                op.name
            ),
        )),
    }
}

fn selection_contains_plain_field(fields: &[SelectionField], target: &str) -> bool {
    fields
        .iter()
        .any(|f| f.alias.trim().is_empty() && f.name.trim() == target)
}

fn has_inaccessible_directive(directives: &apollo_compiler::schema::DirectiveList) -> bool {
    directives.iter().any(|d| {
        let name = d.name.as_str();
        name == "inaccessible" || name == "federation__inaccessible"
    })
}

fn has_inaccessible_ast_directive(directives: &ast::DirectiveList) -> bool {
    directives.iter().any(|d| {
        let name = d.name.as_str();
        name == "inaccessible" || name == "federation__inaccessible"
    })
}

fn unwrap_named_type(ty: &AstType) -> &str {
    match ty {
        AstType::Named(n) | AstType::NonNullNamed(n) => n.as_str(),
        AstType::List(inner) | AstType::NonNullList(inner) => unwrap_named_type(inner),
    }
}

fn is_upstream_type_inaccessible(schema: &Schema, type_name: &str) -> bool {
    schema
        .types
        .get(type_name)
        .is_some_and(|ext| has_inaccessible_directive(ext.directives()))
}

fn validate_accessible_field(
    schema: &Schema,
    parent_type: Option<&str>,
    field_name: &str,
) -> NgcResult<Option<String>> {
    let Some(parent) = parent_type else {
        return Ok(None);
    };
    let field_opt = match schema.types.get(parent) {
        Some(ExtendedType::Object(obj)) => obj.fields.get(field_name),
        Some(ExtendedType::Interface(iface)) => iface.fields.get(field_name),
        _ => None,
    };
    let Some(fcomp) = field_opt else {
        return Ok(None);
    };
    if has_inaccessible_ast_directive(&fcomp.directives) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("GraphQL field `{parent}.{field_name}` is marked @inaccessible"),
        ));
    }
    let ret_ty = unwrap_named_type(&fcomp.ty);
    if is_upstream_type_inaccessible(schema, ret_ty) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("GraphQL field `{parent}.{field_name}` returns @inaccessible type `{ret_ty}`"),
        ));
    }
    Ok(Some(ret_ty.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GraphqlConfig;
    use crate::schema::build_bundle_from_sdl;
    use gap_ngc_sdk::foreach::{CanonicalKey, PartitionOptions, partition_by_key};
    use proptest::prelude::*;

    // spec: GQLX-003
    #[test]
    fn selection_and_default_leaves_enforce_inaccessible_fail_closed() {
        let sdl = r#"
            directive @inaccessible on FIELD_DEFINITION | OBJECT
            type SecretMeta @inaccessible { token: String! }
            type Item {
              id: ID!
              title: String!
              secretNote: String @inaccessible
              secretMeta: SecretMeta
            }
            type Query {
              item(id: ID!): Item
            }
        "#;
        let bundle = build_bundle_from_sdl(sdl, &GraphqlConfig::default()).expect("bundle");
        let op = bundle.operations.get("item").expect("item op");
        let mut args = Map::new();
        args.insert("id".to_owned(), Value::String("1".to_owned()));

        // Default leaf selection must omit @inaccessible fields.
        let default_call = build_single_call(
            op,
            &args,
            None,
            &bundle.upstream_schema,
            &bundle.branch_to_upstream_type,
        )
        .expect("default call");
        assert!(default_call.query.contains("id"));
        assert!(default_call.query.contains("title"));
        assert!(!default_call.query.contains("secretNote"));
        assert!(!default_call.query.contains("secretMeta"));

        // Explicitly selecting an @inaccessible field fails closed.
        let bad_sel = Selection {
            fields: vec![SelectionField {
                name: "secretNote".to_owned(),
                alias: String::new(),
                args: None,
                children: None,
            }],
        };
        let err = build_single_call(
            op,
            &args,
            Some(&bad_sel),
            &bundle.upstream_schema,
            &bundle.branch_to_upstream_type,
        )
        .expect_err("@inaccessible selection must fail closed");
        assert_eq!(err.code, NgcErrorCode::InvalidArgument);
    }

    // spec: GQLX-004, NGC-020, INV-18
    #[test]
    fn hasura_in_batch_builds_filter_injects_missing_key_and_renders_subscription() {
        let sdl = r#"
            input UserBoolExp {
              id: IdFilter
              active: BoolFilter
            }
            input IdFilter { _in: [ID!] }
            input BoolFilter { _eq: Boolean }
            type User { id: ID! name: String! email: String! }
            type Query {
              users(where: UserBoolExp, limit: Int): [User!]!
            }
            type Subscription {
              userChanged(id: ID!): User!
            }
        "#;
        let bundle = build_bundle_from_sdl(sdl, &GraphqlConfig::default()).expect("bundle");
        let op = bundle.operations.get("users").expect("users op");

        let mut base = Map::new();
        base.insert(
            "where".to_owned(),
            serde_json::json!({"active": {"_eq": true}}),
        );
        base.insert("limit".to_owned(), serde_json::json!(50));

        // Caller omits `id` from selection -> builder must auto-inject `id` and flag `injected_key_field`.
        let sel = Selection {
            fields: vec![SelectionField {
                name: "name".to_owned(),
                alias: String::new(),
                args: None,
                children: None,
            }],
        };
        let call = build_hasura_in_batch_call(
            op,
            &base,
            "where",
            "id",
            &[Value::String("u1".into()), Value::String("u2".into())],
            Some(&sel),
            &bundle.upstream_schema,
            &bundle.branch_to_upstream_type,
        )
        .expect("hasura batch call");

        assert!(call.injected_key_field);
        assert!(
            call.prepared
                .query
                .contains("users(where: $where, limit: $limit)")
        );
        assert!(call.prepared.query.contains("id"));
        assert!(call.prepared.query.contains("name"));
        assert_eq!(
            call.prepared.variables["where"],
            serde_json::json!({
                "active": { "_eq": true },
                "id": { "_in": ["u1", "u2"] }
            })
        );

        let sub_op = bundle.operations.get("userChanged").expect("sub op");
        let mut sub_args = Map::new();
        sub_args.insert("id".to_owned(), Value::String("u9".into()));
        let sub_call = build_single_call(
            sub_op,
            &sub_args,
            None,
            &bundle.upstream_schema,
            &bundle.branch_to_upstream_type,
        )
        .expect("subscription call");
        assert!(sub_call.query.starts_with("subscription GapSingleOp("));
    }

    proptest! {
        // Validates ADR-035 SlotRows/partition_by_key behavior.
        // spec: GQLX-004, INV-18
        #[test]
        fn prop_hasura_in_partition_aligns_duplicates_and_missing_keys(
            slot_keys in prop::collection::vec(0_i64..8, 1..20),
            present_rows in prop::collection::vec((0_i64..8, "[a-z]{1,6}"), 0..24),
        ) {
            let canon_keys: Vec<CanonicalKey> = slot_keys
                .iter()
                .map(|k| CanonicalKey::from_json_value(&Value::from(*k)))
                .collect();
            let mut rows = Vec::with_capacity(present_rows.len());
            for (k, tag) in &present_rows {
                let mut m = Map::new();
                m.insert("id".to_owned(), Value::from(*k));
                m.insert("tag".to_owned(), Value::String(tag.clone()));
                rows.push(m);
            }

            let slots = partition_by_key(
                &canon_keys,
                rows,
                |r| r.get("id").map(CanonicalKey::from_json_value),
                |r| json_map_to_prost_struct(&r),
                PartitionOptions::default(),
            );
            prop_assert_eq!(slots.len(), slot_keys.len());

            for (slot_idx, key) in slot_keys.iter().enumerate() {
                let expected_tags: Vec<String> = present_rows
                    .iter()
                    .filter(|(rk, _)| rk == key)
                    .map(|(_, t)| t.clone())
                    .collect();
                let got_slot = slots[slot_idx].as_ref().expect("slot ok");
                let got_tags: Vec<String> = got_slot
                    .rows
                    .iter()
                    .filter_map(|st| {
                        prost_struct_to_json_map(st)
                            .get("tag")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .collect();
                prop_assert_eq!(got_tags, expected_tags);
            }
        }
    }
}
