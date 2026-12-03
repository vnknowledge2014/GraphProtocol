//! Safe pre-filter AST compilation against `space.metadata_schema` and mandatory `tenant_id` pushdown (`VEC-008`, `VEC-009`, `INV-05`, `INV-09`).

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::NgcResult;
use gap_proto::ngc::v1::{Expr, PredicateOp, expr};
use serde_json::{Map, Value, json};

use crate::config::{BackendKind, MetadataFieldType, SpaceConfig};
use crate::validate::{json_number_as_exact_i64, prost_value_to_json_strict};

const MAX_FILTER_DEPTH: usize = 32;

/// `PredicateOp` operators advertised in `Describe.capabilities.predicate_ops` (`VEC-009`, `NGC-023`).
pub const ADVERTISED_PREDICATE_OPS: &[i32] = &[
    PredicateOp::PEq as i32,
    PredicateOp::PNe as i32,
    PredicateOp::PGt as i32,
    PredicateOp::PGte as i32,
    PredicateOp::PLt as i32,
    PredicateOp::PLte as i32,
    PredicateOp::PIn as i32,
    PredicateOp::PAnd as i32,
    PredicateOp::POr as i32,
    PredicateOp::PNot as i32,
];

/// `PredicateOp` operators advertised for backends without native `NOT` support (e.g. Chroma, `NGC-023`).
pub const ADVERTISED_PREDICATE_OPS_NO_NOT: &[i32] = &[
    PredicateOp::PEq as i32,
    PredicateOp::PNe as i32,
    PredicateOp::PGt as i32,
    PredicateOp::PGte as i32,
    PredicateOp::PLt as i32,
    PredicateOp::PLte as i32,
    PredicateOp::PIn as i32,
    PredicateOp::PAnd as i32,
    PredicateOp::POr as i32,
];

/// Returns the `PredicateOp` list supported by `backend` (`VEC-009`, `NGC-023`).
#[must_use]
pub const fn advertised_predicate_ops(backend: BackendKind) -> &'static [i32] {
    match backend {
        BackendKind::Qdrant | BackendKind::Pgvector => ADVERTISED_PREDICATE_OPS,
        BackendKind::Chroma => ADVERTISED_PREDICATE_OPS_NO_NOT,
    }
}

/// Leaf comparison operator in [`FilterAst`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterOp {
    /// Equality (`==`).
    Eq,
    /// Inequality (`!=`).
    Ne,
    /// Strictly greater than (`>`).
    Gt,
    /// Greater than or equal (`>=`).
    Gte,
    /// Strictly less than (`<`).
    Lt,
    /// Less than or equal (`<=`).
    Lte,
    /// Membership in list (`IN`).
    In,
}

/// Typed literal value inside a [`FilterAst`] leaf comparison.
#[derive(Debug, Clone, PartialEq)]
pub enum FilterValue {
    /// Boolean literal.
    Bool(bool),
    /// Signed 64-bit integer literal.
    Integer(i64),
    /// Finite IEEE-754 floating-point literal.
    Float(f64),
    /// UTF-8 string literal.
    String(String),
    /// Non-empty list of scalar literals (for `IN`).
    List(Vec<FilterValue>),
}

impl FilterValue {
    /// Converts this value into a JSON representation.
    #[must_use]
    pub fn to_json(&self) -> Value {
        match self {
            Self::Bool(b) => Value::Bool(*b),
            Self::Integer(i) => Value::Number((*i).into()),
            Self::Float(f) => serde_json::Number::from_f64(*f).map_or(Value::Null, Value::Number),
            Self::String(s) => Value::String(s.clone()),
            Self::List(items) => Value::Array(items.iter().map(Self::to_json).collect()),
        }
    }

    /// Converts this scalar value to its text parameter representation for PG `payload->>'key'`.
    #[must_use]
    pub fn to_pg_text(&self) -> String {
        match self {
            Self::Bool(b) => b.to_string(),
            Self::Integer(i) => i.to_string(),
            Self::Float(f) => f.to_string(),
            Self::String(s) => s.clone(),
            Self::List(items) => {
                let parts: Vec<String> = items.iter().map(Self::to_pg_text).collect();
                parts.join(",")
            }
        }
    }
}

/// Typed filter AST compiled strictly from allow-listed fields and mandatory `tenant_id` (`VEC-008`, `VEC-009`).
#[derive(Debug, Clone, PartialEq)]
pub enum FilterAst {
    /// Logical conjunction (`AND`).
    And(Vec<FilterAst>),
    /// Logical disjunction (`OR`).
    Or(Vec<FilterAst>),
    /// Logical negation (`NOT`).
    Not(Box<FilterAst>),
    /// Leaf comparison against a validated field name.
    Cmp {
        /// Validated field name (`tenant_id`, `id`, or key in `space.metadata_schema`).
        field: String,
        /// Comparison operator.
        op: FilterOp,
        /// Typed literal value.
        value: FilterValue,
    },
}

impl FilterAst {
    /// Returns `true` if this AST contains any logical negation (`NOT`) node.
    #[must_use]
    pub fn contains_not(&self) -> bool {
        match self {
            Self::Not(_) => true,
            Self::And(items) | Self::Or(items) => items.iter().any(Self::contains_not),
            Self::Cmp { .. } => false,
        }
    }
}

/// Parameter value bound for parameterized PostgreSQL queries (`$1..$n`).
#[derive(Debug, Clone, PartialEq)]
pub enum PgBindParam {
    /// Text string parameter (`$n::text`).
    Text(String),
    /// PostgreSQL text array literal (`'{"a","b"}'`).
    TextArray(Vec<String>),
    /// 64-bit float parameter (`$n::double precision`).
    Float(f64),
}

fn invalid_filter(msg: impl Into<String>) -> NgcErrorInfo {
    NgcErrorInfo::new(NgcErrorCode::InvalidArgument, msg)
}

/// Validates a metadata or column identifier (`[A-Za-z_][A-Za-z0-9_]*`, max 128 bytes).
///
/// Rejects raw SQL fragments, whitespace, quotes, operators, or path tricks (`VEC-009`).
pub fn validate_identifier(ident: &str) -> NgcResult<()> {
    let bytes = ident.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(invalid_filter("invalid metadata field identifier"));
    }
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(invalid_filter(format!(
            "metadata field `{ident}` contains disallowed characters"
        )));
    }
    Ok(())
}

fn resolve_metadata_field_type(
    space: &SpaceConfig,
    raw_field: &str,
) -> NgcResult<(String, MetadataFieldType)> {
    let field = raw_field
        .strip_prefix("payload.")
        .or_else(|| raw_field.strip_prefix("metadata."))
        .unwrap_or(raw_field);
    validate_identifier(field)?;
    if field == "tenant_id" {
        return Err(invalid_filter(
            "caller filter must not reference reserved field `tenant_id`",
        ));
    }
    if field == "id" {
        return Ok(("id".to_owned(), MetadataFieldType::String));
    }
    if space.metadata_schema.is_empty() {
        return Ok((field.to_owned(), MetadataFieldType::Json));
    }
    let Some(ty) = space.metadata_schema.get(field) else {
        return Err(invalid_filter(format!(
            "field `{field}` is not in space metadata allow-list"
        )));
    };
    Ok((field.to_owned(), *ty))
}

fn parse_scalar_for_type(val: &Value, expected: MetadataFieldType) -> NgcResult<FilterValue> {
    match (expected, val) {
        (MetadataFieldType::String | MetadataFieldType::StringArray, Value::String(s)) => {
            Ok(FilterValue::String(s.clone()))
        }
        (MetadataFieldType::Integer, Value::Number(n)) => json_number_as_exact_i64(n)
            .map(FilterValue::Integer)
            .ok_or_else(|| invalid_filter("expected integer metadata filter value")),
        (MetadataFieldType::Float, Value::Number(n)) => {
            let Some(f) = n.as_f64() else {
                return Err(invalid_filter(
                    "expected finite float metadata filter value",
                ));
            };
            if !f.is_finite() {
                return Err(invalid_filter("metadata float filter value must be finite"));
            }
            Ok(FilterValue::Float(f))
        }
        (MetadataFieldType::Boolean, Value::Bool(b)) => Ok(FilterValue::Bool(*b)),
        (MetadataFieldType::Json, Value::String(s)) => Ok(FilterValue::String(s.clone())),
        (MetadataFieldType::Json, Value::Bool(b)) => Ok(FilterValue::Bool(*b)),
        (MetadataFieldType::Json, Value::Number(n)) => {
            if let Some(i) = json_number_as_exact_i64(n) {
                Ok(FilterValue::Integer(i))
            } else if let Some(f) = n.as_f64().filter(|f| f.is_finite()) {
                Ok(FilterValue::Float(f))
            } else {
                Err(invalid_filter("metadata filter number must be finite"))
            }
        }
        _ => Err(invalid_filter(format!(
            "filter value type mismatch for schema type {expected:?}"
        ))),
    }
}

fn parse_range_number(val: &Value, expected: MetadataFieldType) -> NgcResult<FilterValue> {
    match expected {
        MetadataFieldType::Integer | MetadataFieldType::Float | MetadataFieldType::Json => {
            let Some(num) = val.as_f64() else {
                return Err(invalid_filter("range filter value must be a finite number"));
            };
            if !num.is_finite() {
                return Err(invalid_filter("range filter value must be finite"));
            }
            if expected == MetadataFieldType::Integer
                && let Some(i) = val.as_number().and_then(json_number_as_exact_i64)
            {
                return Ok(FilterValue::Integer(i));
            }
            Ok(FilterValue::Float(num))
        }
        _ => Err(invalid_filter(
            "range operator requires numeric metadata field",
        )),
    }
}

fn parse_in_list(val: &Value, expected: MetadataFieldType) -> NgcResult<FilterValue> {
    let Some(items) = val.as_array() else {
        return Err(invalid_filter("`in` filter requires an array of values"));
    };
    if items.is_empty() {
        return Err(invalid_filter("`in` filter values array must not be empty"));
    }
    let mut parsed = Vec::with_capacity(items.len());
    for item in items {
        parsed.push(parse_scalar_for_type(item, expected)?);
    }
    Ok(FilterValue::List(parsed))
}

fn expect_obj_field<'a>(obj: &'a Map<String, Value>, key: &str) -> NgcResult<&'a Value> {
    obj.get(key)
        .ok_or_else(|| invalid_filter(format!("missing `{key}` in filter node")))
}

/// Compiles GraphQL `MetadataFilter` JSON into a validated [`FilterAst`] (`VEC-009`).
pub fn compile_metadata_filter(
    space: &SpaceConfig,
    raw: &Value,
    depth: usize,
) -> NgcResult<FilterAst> {
    if depth > MAX_FILTER_DEPTH {
        return Err(invalid_filter("filter nesting exceeds maximum depth"));
    }
    let Some(obj) = raw.as_object() else {
        return Err(invalid_filter(
            "filter must be a structured MetadataFilter object (raw filter strings are forbidden)",
        ));
    };

    let non_null: Vec<(&String, &Value)> = obj.iter().filter(|(_, v)| !v.is_null()).collect();
    if non_null.len() != 1 {
        return Err(invalid_filter(
            "MetadataFilter @oneOf requires exactly one non-null field",
        ));
    }
    let (variant, body) = non_null[0];
    match variant.as_str() {
        "and" => {
            let arr = body
                .as_array()
                .ok_or_else(|| invalid_filter("`and` must be an array"))?;
            if arr.is_empty() {
                return Err(invalid_filter("`and` filter list must not be empty"));
            }
            let mut children = Vec::with_capacity(arr.len());
            for item in arr {
                children.push(compile_metadata_filter(space, item, depth + 1)?);
            }
            Ok(FilterAst::And(children))
        }
        "or" => {
            let arr = body
                .as_array()
                .ok_or_else(|| invalid_filter("`or` must be an array"))?;
            if arr.is_empty() {
                return Err(invalid_filter("`or` filter list must not be empty"));
            }
            let mut children = Vec::with_capacity(arr.len());
            for item in arr {
                children.push(compile_metadata_filter(space, item, depth + 1)?);
            }
            Ok(FilterAst::Or(children))
        }
        "eq" | "ne" => {
            let node = body
                .as_object()
                .ok_or_else(|| invalid_filter(format!("`{variant}` must be an object")))?;
            let field_raw = expect_obj_field(node, "field")?
                .as_str()
                .ok_or_else(|| invalid_filter("filter field must be a string"))?;
            let (field, ty) = resolve_metadata_field_type(space, field_raw)?;
            let value = parse_scalar_for_type(expect_obj_field(node, "value")?, ty)?;
            let op = if variant == "eq" {
                FilterOp::Eq
            } else {
                FilterOp::Ne
            };
            Ok(FilterAst::Cmp { field, op, value })
        }
        "in" => {
            let node = body
                .as_object()
                .ok_or_else(|| invalid_filter("`in` must be an object"))?;
            let field_raw = expect_obj_field(node, "field")?
                .as_str()
                .ok_or_else(|| invalid_filter("filter field must be a string"))?;
            let (field, ty) = resolve_metadata_field_type(space, field_raw)?;
            let value = parse_in_list(expect_obj_field(node, "values")?, ty)?;
            Ok(FilterAst::Cmp {
                field,
                op: FilterOp::In,
                value,
            })
        }
        "gt" | "gte" | "lt" | "lte" => {
            let node = body
                .as_object()
                .ok_or_else(|| invalid_filter(format!("`{variant}` must be an object")))?;
            let field_raw = expect_obj_field(node, "field")?
                .as_str()
                .ok_or_else(|| invalid_filter("filter field must be a string"))?;
            let (field, ty) = resolve_metadata_field_type(space, field_raw)?;
            let value = parse_range_number(expect_obj_field(node, "value")?, ty)?;
            let op = match variant.as_str() {
                "gt" => FilterOp::Gt,
                "gte" => FilterOp::Gte,
                "lt" => FilterOp::Lt,
                _ => FilterOp::Lte,
            };
            Ok(FilterAst::Cmp { field, op, value })
        }
        other => Err(invalid_filter(format!(
            "unsupported MetadataFilter operator `{other}`"
        ))),
    }
}

/// Compiles a wire `QueryRequest.predicate` [`Expr`] into a validated [`FilterAst`],
/// rejecting unadvertised [`PredicateOp`]s (`NGC-023`, `VEC-009`).
pub fn compile_proto_expr(
    space: &SpaceConfig,
    expr_node: &Expr,
    depth: usize,
) -> NgcResult<FilterAst> {
    if depth > MAX_FILTER_DEPTH {
        return Err(invalid_filter("predicate nesting exceeds maximum depth"));
    }
    let Some(node) = &expr_node.node else {
        return Err(invalid_filter("empty predicate Expr node"));
    };
    match node {
        expr::Node::And(list) => {
            if list.exprs.is_empty() {
                return Err(invalid_filter("predicate AND list must not be empty"));
            }
            let mut out = Vec::with_capacity(list.exprs.len());
            for item in &list.exprs {
                out.push(compile_proto_expr(space, item, depth + 1)?);
            }
            Ok(FilterAst::And(out))
        }
        expr::Node::Or(list) => {
            if list.exprs.is_empty() {
                return Err(invalid_filter("predicate OR list must not be empty"));
            }
            let mut out = Vec::with_capacity(list.exprs.len());
            for item in &list.exprs {
                out.push(compile_proto_expr(space, item, depth + 1)?);
            }
            Ok(FilterAst::Or(out))
        }
        expr::Node::Not(inner) => Ok(FilterAst::Not(Box::new(compile_proto_expr(
            space,
            inner,
            depth + 1,
        )?))),
        expr::Node::Exists(_) => Err(invalid_filter(
            "predicate operator P_EXISTS is not advertised by this vector connector (NGC-023)",
        )),
        expr::Node::Cmp(cmp) => {
            if !ADVERTISED_PREDICATE_OPS.contains(&cmp.op) {
                return Err(invalid_filter(format!(
                    "predicate operator {} is not advertised in capabilities.predicate_ops (NGC-023)",
                    cmp.op
                )));
            }
            let op = match PredicateOp::try_from(cmp.op) {
                Ok(PredicateOp::PEq) => FilterOp::Eq,
                Ok(PredicateOp::PNe) => FilterOp::Ne,
                Ok(PredicateOp::PGt) => FilterOp::Gt,
                Ok(PredicateOp::PGte) => FilterOp::Gte,
                Ok(PredicateOp::PLt) => FilterOp::Lt,
                Ok(PredicateOp::PLte) => FilterOp::Lte,
                Ok(PredicateOp::PIn) => FilterOp::In,
                _ => {
                    return Err(invalid_filter(format!(
                        "unsupported leaf predicate operator {}",
                        cmp.op
                    )));
                }
            };
            let (field, ty) = resolve_metadata_field_type(space, &cmp.path)?;
            let raw_val = cmp
                .value
                .as_ref()
                .map(prost_value_to_json_strict)
                .transpose()?
                .ok_or_else(|| invalid_filter("predicate Cmp missing value"))?;
            let value = match op {
                FilterOp::In => parse_in_list(&raw_val, ty)?,
                FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte => {
                    parse_range_number(&raw_val, ty)?
                }
                FilterOp::Eq | FilterOp::Ne => parse_scalar_for_type(&raw_val, ty)?,
            };
            Ok(FilterAst::Cmp { field, op, value })
        }
    }
}

/// Combines mandatory structural `tenant_id == tenant_id` with optional `QueryRequest.predicate`
/// and GraphQL `MetadataFilter`, failing closed with `FAILED_PRECONDITION` if the space cannot
/// natively pre-filter (`VEC-008`, `VEC-009`, `INV-05`, `INV-09`).
pub fn compile_combined_filter(
    space: &SpaceConfig,
    tenant_id: &str,
    proto_pred: Option<&Expr>,
    gql_filter: Option<&Value>,
) -> NgcResult<FilterAst> {
    if !space.prefilter_supported {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::FailedPrecondition,
            format!(
                "space `{}` does not support mandatory native pre-filtering (VEC-008)",
                space.name
            ),
        ));
    }

    let mut clauses = Vec::new();
    if !tenant_id.is_empty() {
        clauses.push(FilterAst::Cmp {
            field: "tenant_id".to_owned(),
            op: FilterOp::Eq,
            value: FilterValue::String(tenant_id.to_owned()),
        });
    }

    if let Some(expr_ast) = proto_pred {
        clauses.push(compile_proto_expr(space, expr_ast, 0)?);
    }

    if let Some(raw_filter) = gql_filter
        && !raw_filter.is_null()
    {
        clauses.push(compile_metadata_filter(space, raw_filter, 0)?);
    }

    if clauses.len() == 1 {
        Ok(clauses.remove(0))
    } else {
        Ok(FilterAst::And(clauses))
    }
}

/// Compiles [`FilterAst`] to Qdrant REST `Filter` JSON (`VEC-008`).
///
/// Top-level output is always a valid Qdrant `Filter` object (`must` / `should` / `must_not`).
/// Single-clause [`FilterAst::Cmp`] values are wrapped in `{"must": [<condition>]}` rather
/// than emitted as bare `Condition` objects.
#[must_use]
pub fn to_qdrant_filter(ast: &FilterAst) -> Value {
    match ast {
        FilterAst::And(items) => {
            let must: Vec<Value> = items.iter().map(to_qdrant_condition).collect();
            json!({ "must": must })
        }
        FilterAst::Or(items) => {
            let should: Vec<Value> = items.iter().map(to_qdrant_condition).collect();
            json!({ "should": should })
        }
        FilterAst::Not(inner) => {
            json!({ "must_not": [to_qdrant_condition(inner)] })
        }
        FilterAst::Cmp { .. } => {
            json!({ "must": [to_qdrant_condition(ast)] })
        }
    }
}

fn to_qdrant_condition(ast: &FilterAst) -> Value {
    match ast {
        FilterAst::And(_) | FilterAst::Or(_) | FilterAst::Not(_) => to_qdrant_filter(ast),
        FilterAst::Cmp { field, op, value } => {
            if field == "id" {
                match op {
                    FilterOp::Eq => {
                        return json!({ "has_id": [value.to_json()] });
                    }
                    FilterOp::Ne => {
                        return json!({
                            "must_not": [{ "has_id": [value.to_json()] }]
                        });
                    }
                    FilterOp::In => {
                        if let FilterValue::List(items) = value {
                            let ids: Vec<Value> = items.iter().map(FilterValue::to_json).collect();
                            return json!({ "has_id": ids });
                        }
                    }
                    _ => {}
                }
            }
            match op {
                FilterOp::Eq => json!({
                    "key": field,
                    "match": { "value": value.to_json() }
                }),
                FilterOp::Ne => json!({
                    "must_not": [{
                        "key": field,
                        "match": { "value": value.to_json() }
                    }]
                }),
                FilterOp::In => json!({
                    "key": field,
                    "match": { "any": value.to_json() }
                }),
                FilterOp::Gt => json!({
                    "key": field,
                    "range": { "gt": value.to_json() }
                }),
                FilterOp::Gte => json!({
                    "key": field,
                    "range": { "gte": value.to_json() }
                }),
                FilterOp::Lt => json!({
                    "key": field,
                    "range": { "lt": value.to_json() }
                }),
                FilterOp::Lte => json!({
                    "key": field,
                    "range": { "lte": value.to_json() }
                }),
            }
        }
    }
}

/// Compiled Chroma v2 filter separating top-level point `ids` from metadata `where` (`VEC-008`).
///
/// Chroma v2 evaluates `where` strictly against point `metadatas`, whereas point `id`
/// selection is passed as a top-level `ids` array.
#[derive(Debug, Clone, PartialEq)]
pub struct ChromaCompiledFilter {
    /// Optional top-level Chroma `"ids"` allow-list (`id ==` / `id IN`).
    /// `Some(Vec::new())` represents an unsatisfiable intersection of `id` clauses.
    pub ids: Option<Vec<String>>,
    /// Optional Chroma `"where"` metadata predicate JSON.
    pub where_clause: Option<Value>,
}

fn ast_contains_id(ast: &FilterAst) -> bool {
    match ast {
        FilterAst::And(items) | FilterAst::Or(items) => items.iter().any(ast_contains_id),
        FilterAst::Not(inner) => ast_contains_id(inner),
        FilterAst::Cmp { field, .. } => field == "id",
    }
}

fn intersect_chroma_ids(acc: &mut Option<Vec<String>>, incoming: Vec<String>) {
    let mut deduped = Vec::with_capacity(incoming.len());
    for id in incoming {
        if !deduped.contains(&id) {
            deduped.push(id);
        }
    }
    match acc {
        None => *acc = Some(deduped),
        Some(existing) => existing.retain(|id| deduped.contains(id)),
    }
}

fn extract_chroma_id_values(op: FilterOp, value: &FilterValue) -> NgcResult<Vec<String>> {
    match op {
        FilterOp::Eq => match value {
            FilterValue::String(s) => Ok(vec![s.clone()]),
            _ => Err(invalid_filter(
                "Chroma `id ==` filter requires a string value",
            )),
        },
        FilterOp::In => match value {
            FilterValue::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let FilterValue::String(s) = item else {
                        return Err(invalid_filter(
                            "Chroma `id IN` filter requires string values",
                        ));
                    };
                    out.push(s.clone());
                }
                Ok(out)
            }
            _ => Err(invalid_filter(
                "Chroma `id IN` filter requires a list of strings",
            )),
        },
        _ => Err(invalid_filter(
            "Chroma backend only supports `id ==` and `id IN [...]` point ID filters",
        )),
    }
}

fn collect_chroma_conjuncts(
    ast: &FilterAst,
    ids_acc: &mut Option<Vec<String>>,
    where_nodes: &mut Vec<Value>,
) -> NgcResult<()> {
    match ast {
        FilterAst::And(items) => {
            for item in items {
                collect_chroma_conjuncts(item, ids_acc, where_nodes)?;
            }
            Ok(())
        }
        FilterAst::Cmp { field, op, value } if field == "id" => {
            let incoming = extract_chroma_id_values(*op, value)?;
            intersect_chroma_ids(ids_acc, incoming);
            Ok(())
        }
        FilterAst::Or(_) => {
            if ast_contains_id(ast) {
                return Err(invalid_filter(
                    "Chroma backend does not support `id` filters inside OR expressions",
                ));
            }
            where_nodes.push(to_chroma_where(ast)?);
            Ok(())
        }
        FilterAst::Not(_) => Err(invalid_filter(
            "Chroma backend does not support NOT metadata filters",
        )),
        FilterAst::Cmp { .. } => {
            where_nodes.push(to_chroma_where(ast)?);
            Ok(())
        }
    }
}

/// Compiles [`FilterAst`] into Chroma v2 top-level `ids` and metadata `where` JSON (`VEC-008`).
pub fn to_chroma_filter(ast: &FilterAst) -> NgcResult<ChromaCompiledFilter> {
    let mut ids = None;
    let mut where_nodes = Vec::new();
    collect_chroma_conjuncts(ast, &mut ids, &mut where_nodes)?;
    let where_clause = match where_nodes.len() {
        0 => None,
        1 => where_nodes.pop(),
        _ => Some(json!({ "$and": where_nodes })),
    };
    Ok(ChromaCompiledFilter { ids, where_clause })
}

/// Compiles [`FilterAst`] to Chroma v2 metadata-only `where` JSON (`VEC-008`).
pub fn to_chroma_where(ast: &FilterAst) -> NgcResult<Value> {
    match ast {
        FilterAst::And(items) => {
            let mut compiled = Vec::with_capacity(items.len());
            for item in items {
                compiled.push(to_chroma_where(item)?);
            }
            if compiled.len() == 1 {
                Ok(compiled.remove(0))
            } else {
                Ok(json!({ "$and": compiled }))
            }
        }
        FilterAst::Or(items) => {
            let mut compiled = Vec::with_capacity(items.len());
            for item in items {
                compiled.push(to_chroma_where(item)?);
            }
            if compiled.len() == 1 {
                Ok(compiled.remove(0))
            } else {
                Ok(json!({ "$or": compiled }))
            }
        }
        FilterAst::Not(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "Chroma backend does not support NOT metadata filters",
        )),
        FilterAst::Cmp { field, op, value } => {
            if field == "id" {
                return Err(invalid_filter(
                    "Chroma `where` clause evaluates metadata only and does not support point `id` filters",
                ));
            }
            let clause = match op {
                FilterOp::Eq => json!({ "$eq": value.to_json() }),
                FilterOp::Ne => json!({ "$ne": value.to_json() }),
                FilterOp::In => json!({ "$in": value.to_json() }),
                FilterOp::Gt => json!({ "$gt": value.to_json() }),
                FilterOp::Gte => json!({ "$gte": value.to_json() }),
                FilterOp::Lt => json!({ "$lt": value.to_json() }),
                FilterOp::Lte => json!({ "$lte": value.to_json() }),
            };
            let mut map = Map::new();
            map.insert(field.clone(), clause);
            Ok(Value::Object(map))
        }
    }
}

/// Compiles [`FilterAst`] into parameterized PostgreSQL `WHERE` SQL (`$start_idx..`) and bind parameters (`VEC-008`, `VEC-009`).
pub fn to_pg_where(
    ast: &FilterAst,
    start_param_idx: usize,
) -> NgcResult<(String, Vec<PgBindParam>)> {
    let mut params = Vec::new();
    let sql = render_pg_node(ast, start_param_idx, &mut params)?;
    Ok((sql, params))
}

fn render_pg_node(
    ast: &FilterAst,
    start_idx: usize,
    params: &mut Vec<PgBindParam>,
) -> NgcResult<String> {
    match ast {
        FilterAst::And(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                let s = render_pg_node(item, start_idx, params)?;
                if s.trim().is_empty() {
                    continue;
                }
                if matches!(item, FilterAst::Or(_)) {
                    parts.push(format!("({s})"));
                } else {
                    parts.push(s);
                }
            }
            Ok(parts.join(" AND "))
        }
        FilterAst::Or(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                let s = render_pg_node(item, start_idx, params)?;
                if s.trim().is_empty() {
                    continue;
                }
                parts.push(format!("({s})"));
            }
            Ok(parts.join(" OR "))
        }
        FilterAst::Not(inner) => {
            let s = render_pg_node(inner, start_idx, params)?;
            if s.trim().is_empty() {
                Ok(String::new())
            } else {
                Ok(format!("NOT ({s})"))
            }
        }
        FilterAst::Cmp { field, op, value } => {
            if field != "tenant_id" && field != "id" {
                validate_identifier(field)?;
            }
            let p_idx = start_idx + params.len();
            match op {
                FilterOp::Eq | FilterOp::Ne => {
                    let sql_op = if *op == FilterOp::Eq { "=" } else { "!=" };
                    params.push(PgBindParam::Text(value.to_pg_text()));
                    if field == "tenant_id" || field == "id" {
                        Ok(format!("{field} {sql_op} ${p_idx}"))
                    } else {
                        Ok(format!("payload->>'{field}' {sql_op} ${p_idx}"))
                    }
                }
                FilterOp::In => {
                    let FilterValue::List(items) = value else {
                        return Err(invalid_filter("`in` operator requires a list"));
                    };
                    let texts: Vec<String> = items.iter().map(FilterValue::to_pg_text).collect();
                    params.push(PgBindParam::TextArray(texts));
                    if field == "tenant_id" || field == "id" {
                        Ok(format!("{field} = ANY(${p_idx}::text[])"))
                    } else {
                        Ok(format!("payload->>'{field}' = ANY(${p_idx}::text[])"))
                    }
                }
                FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte => {
                    let sql_op = match op {
                        FilterOp::Gt => ">",
                        FilterOp::Gte => ">=",
                        FilterOp::Lt => "<",
                        _ => "<=",
                    };
                    let num = match value {
                        FilterValue::Integer(i) => *i as f64,
                        FilterValue::Float(f) => *f,
                        _ => {
                            return Err(invalid_filter("range filter parameter must be numeric"));
                        }
                    };
                    params.push(PgBindParam::Float(num));
                    Ok(format!(
                        "(payload->>'{field}')::double precision {sql_op} ${p_idx}"
                    ))
                }
            }
        }
    }
}
