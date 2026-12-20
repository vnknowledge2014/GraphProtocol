//! NDC v0.2 `POST /query`, `POST /mutation`, and `POST /explain` payload builders with
//! mandatory `tenant_id` isolation (`NDC-002`, `INV-09`), native `variables[]` `foreach` batching
//! (`NDC-003`, `INV-18`), and bounded projection/limits (`NDC-005`, `GQL-040`).

use std::collections::{BTreeMap, BTreeSet};

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_value_to_json_strict};
use gap_proto::ngc::v1::{Expr, OrderBy, Page, PredicateOp, QueryRequest, Selection, expr};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::{MAX_NDC_ROWS, NdcConfig};
use crate::schema::{
    NdcCollectionDescriptor, NdcFunctionDescriptor, NdcObjectField, NdcProcedureDescriptor,
    NdcScalarType, NdcSchema, NdcType, resolve_equal_operator,
};

const MAX_PREDICATE_DEPTH: usize = 32;
const MAX_SELECTION_DEPTH: usize = 64;
const MAX_INLINE_IN_ITEMS: usize = 128;

/// `PredicateOp` operators advertised in `Describe.capabilities.predicate_ops` (`NGC-023`).
pub const ADVERTISED_NDC_PREDICATE_OPS: &[i32] = &[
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

// ---------------------------------------------------------------------------
// NDC v0.2 `/query`, `/mutation`, `/explain` wire types
// ---------------------------------------------------------------------------

/// NDC v0.2 `POST /query` (and `POST /explain`) request body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NdcQueryRequest {
    /// Target collection or function name.
    pub collection: String,
    /// Query specification (fields, limit, offset, order_by, predicate).
    pub query: NdcQuery,
    /// Collection or function arguments.
    #[serde(default)]
    pub arguments: BTreeMap<String, NdcArgument>,
    /// Relationship definitions referenced by `fields` or `predicate`.
    #[serde(default)]
    pub collection_relationships: BTreeMap<String, NdcRelationship>,
    /// Native NDC v0.2 variable bindings for batched `foreach` execution (`NDC-003`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variables: Option<Vec<BTreeMap<String, Value>>>,
}

/// Inner `query` block of an NDC v0.2 [`NdcQueryRequest`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NdcQuery {
    /// Optional aggregates map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregates: Option<BTreeMap<String, Value>>,
    /// Projected fields map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<BTreeMap<String, NdcField>>,
    /// Hard bounded row limit (`<= config.max_rows <= 1_000`, `NDC-005`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Optional row offset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Optional deterministic sorting specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order_by: Option<NdcOrderBy>,
    /// Optional filter predicate (ALWAYS contains mandatory `tenant_column == tenant_id` when isolated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicate: Option<NdcExpression>,
}

/// Projected field in an NDC v0.2 query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NdcField {
    /// Column projection.
    Column {
        /// Physical column name.
        column: String,
        /// Optional nested sub-field projection for object/array columns.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fields: Option<Box<NdcNestedField>>,
        /// Optional field arguments.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        arguments: BTreeMap<String, NdcArgument>,
    },
}

/// Nested field projection inside an [`NdcField`] or [`NdcMutationOperation`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NdcNestedField {
    /// Object field selection.
    Object {
        /// Projected sub-fields.
        fields: BTreeMap<String, NdcField>,
    },
    /// Array element projection.
    Array {
        /// Projected element fields.
        fields: Box<NdcNestedField>,
    },
}

/// Argument value in an NDC v0.2 [`NdcQueryRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NdcArgument {
    /// Literal JSON value.
    Literal {
        /// Argument value.
        value: Value,
    },
    /// Bound variable reference into `variables[]`.
    Variable {
        /// Variable name inside each `variables[]` entry.
        name: String,
    },
}

/// Relationship descriptor in `collection_relationships`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NdcRelationship {
    /// Column mapping from source to target.
    pub column_mapping: BTreeMap<String, String>,
    /// `"object"` or `"array"`.
    pub relationship_type: String,
    /// Target collection name.
    pub target_collection: String,
    /// Arguments passed to the target collection.
    #[serde(default)]
    pub arguments: BTreeMap<String, NdcArgument>,
}

/// NDC v0.2 `order_by` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcOrderBy {
    /// Ordered sort clauses.
    pub elements: Vec<NdcOrderByElement>,
}

/// Single sort clause inside [`NdcOrderBy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcOrderByElement {
    /// Sort direction (`asc` or `desc`).
    pub order_direction: NdcOrderDirection,
    /// Target column or expression.
    pub target: NdcOrderByTarget,
}

/// Sort direction in NDC v0.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NdcOrderDirection {
    /// Ascending.
    Asc,
    /// Descending.
    Desc,
}

/// Sort target in NDC v0.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NdcOrderByTarget {
    /// Direct column target.
    Column {
        /// Column name.
        name: String,
        /// Optional relationship traversal path.
        #[serde(default)]
        path: Vec<Value>,
    },
}

/// NDC v0.2 boolean predicate AST (`Expression`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NdcExpression {
    /// Logical conjunction.
    And {
        /// Child predicates.
        expressions: Vec<NdcExpression>,
    },
    /// Logical disjunction.
    Or {
        /// Child predicates.
        expressions: Vec<NdcExpression>,
    },
    /// Logical negation.
    Not {
        /// Negated predicate.
        expression: Box<NdcExpression>,
    },
    /// Unary column check (e.g., `is_null`).
    UnaryComparisonOperator {
        /// Target column.
        column: NdcComparisonTarget,
        /// Unary operator name.
        operator: String,
    },
    /// Binary comparison (`column <op> value`).
    BinaryComparisonOperator {
        /// Target column.
        column: NdcComparisonTarget,
        /// Operator name (`_eq`, `==`, `_gt`, ...).
        operator: String,
        /// Right-hand comparison value.
        value: NdcComparisonValue,
    },
    /// Array/set membership comparison (`column <op> values`).
    BinaryArrayComparisonOperator {
        /// Target column.
        column: NdcComparisonTarget,
        /// Operator name (`_in`, `in`, ...).
        operator: String,
        /// Candidate values.
        values: Vec<NdcComparisonValue>,
    },
}

/// Target column in an [`NdcExpression`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NdcComparisonTarget {
    /// Direct column reference.
    Column {
        /// Column name.
        name: String,
        /// Optional relationship path.
        #[serde(default)]
        path: Vec<Value>,
    },
}

/// Right-hand operand in an NDC comparison expression.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NdcComparisonValue {
    /// Literal scalar value.
    Scalar {
        /// Scalar value.
        value: Value,
    },
    /// Bound variable reference from `variables[]`.
    Variable {
        /// Variable name.
        name: String,
    },
    /// Column reference.
    Column {
        /// Target column.
        column: NdcComparisonTarget,
    },
}

/// Single `RowSet` returned inside `POST /query`'s `Vec<NdcRowSet>` JSON array.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NdcRowSet {
    /// Aggregate results (if requested).
    #[serde(default)]
    pub aggregates: Option<BTreeMap<String, Value>>,
    /// Returned rows for this variable set (or solo query).
    #[serde(default)]
    pub rows: Option<Vec<Map<String, Value>>>,
}

/// NDC v0.2 `POST /mutation` request body (`NDC-004`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NdcMutationRequest {
    /// Ordered mutation operations.
    pub operations: Vec<NdcMutationOperation>,
    /// Relationship definitions.
    #[serde(default)]
    pub collection_relationships: BTreeMap<String, NdcRelationship>,
}

/// Single operation inside [`NdcMutationRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NdcMutationOperation {
    /// Procedure invocation.
    Procedure {
        /// Physical procedure name.
        name: String,
        /// Named JSON arguments (with `tenant_column` enforced/injected).
        arguments: BTreeMap<String, Value>,
        /// Optional return field selection.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fields: Option<NdcNestedField>,
    },
}

/// NDC v0.2 `POST /mutation` response body (`NDC-004`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NdcMutationResponse {
    /// Per-operation results matching [`NdcMutationRequest::operations`].
    #[serde(default)]
    pub operation_results: Vec<NdcMutationOperationResult>,
}

/// Single result element inside [`NdcMutationResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NdcMutationOperationResult {
    /// Procedure execution result.
    Procedure {
        /// Arbitrary JSON result returned by the NDC procedure.
        result: Value,
    },
}

/// NDC v0.2 `POST /explain` response body (`NDC-007`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NdcExplainResponse {
    /// Diagnostic plan details map (`SQL`, `Execution Plan`, etc.) — untrusted upstream text.
    #[serde(default)]
    pub details: BTreeMap<String, Value>,
}

// ---------------------------------------------------------------------------
// Query / Foreach / Mutation Compilation
// ---------------------------------------------------------------------------

/// Resolved queryable target in [`NdcSchema`].
#[derive(Debug, Clone, Copy)]
pub enum ResolvedReadTarget<'a> {
    /// NDC collection.
    Collection(&'a NdcCollectionDescriptor),
    /// NDC read-only function.
    Function(&'a NdcFunctionDescriptor),
}

/// Result of compiling a single `POST /query` payload (`NDC-002`, `NDC-005`).
#[derive(Debug, Clone)]
pub struct CompiledNdcQuery {
    /// Compiled NDC v0.2 `POST /query` payload.
    pub payload: NdcQueryRequest,
    /// Effective clamped row limit (`<= config.max_rows <= 1_000`).
    pub effective_limit: u32,
    /// Effective offset.
    pub offset: u32,
    /// Whether the target is a scalar/non-object function (`__value` unwrapping).
    pub is_scalar_function: bool,
    /// Whether post-response rows must strictly contain and match `tenant_column` (`NDC-002`, `INV-09`).
    pub enforce_row_tenant: bool,
    /// Fields retained in GAP output (`requested + mandatory keys + tenant_column`).
    pub retained_fields: BTreeSet<String>,
}

/// Result of preparing a single `foreach` batch for `POST /query` (`NDC-003`).
#[derive(Debug, Clone)]
pub struct CompiledNdcForeachBatch {
    /// Compiled batched `POST /query` payload with `variables: Some(...)`.
    pub payload: NdcQueryRequest,
    /// Effective clamped row limit per slot (`<= config.max_rows <= 1_000`).
    pub effective_limit: u32,
    /// Mapping from index in `var_structs` to either `Some(ndc_batch_pos)` or `Err(slot_err)`.
    pub slot_plan: Vec<Result<usize, NgcErrorInfo>>,
    /// Whether the target is a scalar/non-object function.
    pub is_scalar_function: bool,
    /// Whether post-response rows must strictly contain and match `tenant_column` (`NDC-002`, `INV-09`).
    pub enforce_row_tenant: bool,
    /// Fields retained in GAP output.
    pub retained_fields: BTreeSet<String>,
}

/// Validates that `CallScope.tenant_id` is non-empty and free of control characters (`NDC-002`, `INV-09`).
pub fn validate_tenant_scope(scope: &CallScope) -> NgcResult<String> {
    let trimmed = scope.tenant_id.trim();
    if trimmed.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "CallScope.tenant_id is required for NDC operations (NDC-002, INV-09)",
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "CallScope.tenant_id contains invalid control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Strips optional `<branch_id>.` prefix from an incoming GAP operation name.
#[must_use]
pub fn normalize_operation_name<'a>(branch_id: &str, raw_op: &'a str) -> &'a str {
    if let Some(prefix) = raw_op.strip_prefix(branch_id)
        && let Some(rest) = prefix.strip_prefix('.')
    {
        return rest;
    }
    raw_op
}

/// Resolves a read operation (`Collection` or `Function`), rejecting procedures and unknown ops.
pub fn resolve_read_target<'a>(
    schema: &'a NdcSchema,
    branch_id: &str,
    raw_op: &str,
) -> NgcResult<ResolvedReadTarget<'a>> {
    let op = normalize_operation_name(branch_id, raw_op);
    if let Some(col) = schema.find_collection(op) {
        return Ok(ResolvedReadTarget::Collection(col));
    }
    if let Some(func) = schema.find_function(op) {
        return Ok(ResolvedReadTarget::Function(func));
    }
    if schema.find_procedure(op).is_some() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("operation `{op}` is a mutation procedure and must be invoked via Mutate"),
        ));
    }
    Err(NgcErrorInfo::new(
        NgcErrorCode::NotFound,
        format!("unknown NDC query operation `{op}`"),
    ))
}

/// Enforces mandatory `NDC-002` tenant isolation for a read target and returns the optional
/// top-level `BinaryComparisonOperator` equality predicate (`tenant_column == CallScope.tenant_id`).
fn enforce_read_tenant_isolation(
    target: ResolvedReadTarget<'_>,
    config: &NdcConfig,
    tenant_id: &str,
    static_args: &Map<String, Value>,
) -> NgcResult<Option<NdcExpression>> {
    // Never allow caller arguments to supply a conflicting tenant_column (`INV-09`, `SEC-050`).
    reject_conflicting_tenant_in_map(static_args, &config.tenant_column, tenant_id)?;

    match target {
        ResolvedReadTarget::Collection(col) => {
            if !col.has_tenant_column && !col.global_read_only {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    format!(
                        "collection `{}` lacks tenant column `{}` and is not allow-listed in global_read_only_collections (NDC-002, INV-09)",
                        col.ndc_name, config.tenant_column
                    ),
                ));
            }
            if col.has_tenant_column {
                Ok(Some(build_tenant_eq_expr(
                    &config.tenant_column,
                    &col.tenant_eq_operator,
                    tenant_id,
                )))
            } else {
                Ok(None)
            }
        }
        ResolvedReadTarget::Function(func) => {
            if !func.has_tenant_arg && !func.result_has_tenant_column && !func.global_read_only {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    format!(
                        "function `{}` lacks tenant isolation (`{}`) and is not allow-listed in global_read_only_collections (NDC-002, INV-09)",
                        func.ndc_name, config.tenant_column
                    ),
                ));
            }
            if func.result_has_tenant_column {
                Ok(Some(build_tenant_eq_expr(
                    &config.tenant_column,
                    &func.tenant_eq_operator,
                    tenant_id,
                )))
            } else {
                Ok(None)
            }
        }
    }
}

fn build_tenant_eq_expr(tenant_col: &str, eq_op: &str, tenant_id: &str) -> NdcExpression {
    NdcExpression::BinaryComparisonOperator {
        column: NdcComparisonTarget::Column {
            name: tenant_col.to_owned(),
            path: Vec::new(),
        },
        operator: eq_op.to_owned(),
        value: NdcComparisonValue::Scalar {
            value: Value::String(tenant_id.to_owned()),
        },
    }
}

fn reject_conflicting_tenant_in_map(
    map: &Map<String, Value>,
    tenant_column: &str,
    expected_tenant: &str,
) -> NgcResult<()> {
    if let Some(val) = map.get(tenant_column) {
        match val {
            Value::String(s) if s == expected_tenant => {}
            _ => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    format!(
                        "caller argument `{tenant_column}` cannot override CallScope.tenant_id (NDC-002, INV-09)"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Compiles a standalone `QueryRequest` (or `Explain` request) into a bounded, tenant-isolated
/// NDC v0.2 `POST /query` payload (`NDC-002`, `NDC-005`).
pub fn compile_single_query(
    schema: &NdcSchema,
    config: &NdcConfig,
    request: &QueryRequest,
    static_args: &Map<String, Value>,
    scope: &CallScope,
) -> NgcResult<CompiledNdcQuery> {
    let tenant_id = validate_tenant_scope(scope)?;
    let target = resolve_read_target(schema, &config.branch_id, &request.operation)?;
    let tenant_expr = enforce_read_tenant_isolation(target, config, &tenant_id, static_args)?;

    let (
        ndc_name,
        object_fields,
        declared_args,
        key_columns,
        inject_tenant_arg,
        is_scalar_fn,
        enforce_row_tenant,
    ) = match target {
        ResolvedReadTarget::Collection(col) => (
            col.ndc_name.clone(),
            &col.fields,
            &col.arguments,
            col.key_columns.as_slice(),
            false,
            false,
            col.has_tenant_column && !col.global_read_only,
        ),
        ResolvedReadTarget::Function(func) => {
            let scalar_fn = func.result_fields.is_empty();
            (
                func.ndc_name.clone(),
                &func.result_fields,
                &func.arguments,
                &[][..],
                func.has_tenant_arg,
                scalar_fn,
                !scalar_fn && func.result_has_tenant_column && !func.global_read_only,
            )
        }
    };

    let (effective_limit, offset) =
        resolve_limit_and_offset(request.page.as_ref(), static_args, config.max_rows)?;

    let mut arguments = compile_static_arguments(declared_args, static_args)?;
    if inject_tenant_arg {
        arguments.insert(
            config.tenant_column.clone(),
            NdcArgument::Literal {
                value: Value::String(tenant_id),
            },
        );
    }

    let (fields, retained_fields) = build_bounded_projection_with_types(
        object_fields,
        Some(&schema.object_types),
        key_columns,
        &config.tenant_column,
        request.selection.as_ref(),
        is_scalar_fn,
    )?;

    let caller_pred = request
        .predicate
        .as_ref()
        .map(|expr| {
            compile_caller_predicate(
                expr,
                object_fields,
                &schema.scalar_types,
                &config.tenant_column,
                0,
            )
        })
        .transpose()?;

    let predicate = combine_predicates(tenant_expr, Vec::new(), caller_pred);
    let order_by = compile_order_by(&request.order_by, object_fields)?;

    Ok(CompiledNdcQuery {
        payload: NdcQueryRequest {
            collection: ndc_name,
            query: NdcQuery {
                aggregates: None,
                fields: Some(fields),
                limit: Some(effective_limit),
                offset: if offset > 0 { Some(offset) } else { None },
                order_by,
                predicate,
            },
            arguments,
            collection_relationships: BTreeMap::new(),
            variables: None,
        },
        effective_limit,
        offset,
        is_scalar_function: is_scalar_fn,
        enforce_row_tenant,
        retained_fields,
    })
}

/// Compiles a batch of deduplicated `foreach` variable maps into a **single** batched NDC v0.2
/// `POST /query` payload carrying native `variables: [...]` (`NDC-003`, `NDC-005`, `INV-18`).
#[allow(clippy::too_many_arguments)]
pub fn compile_foreach_batch(
    schema: &NdcSchema,
    config: &NdcConfig,
    raw_op: &str,
    static_args: &Map<String, Value>,
    selection: Option<&Selection>,
    predicate: Option<&Expr>,
    order_by: &[OrderBy],
    page: Option<&Page>,
    var_maps: &[NgcResult<Map<String, Value>>],
    scope: &CallScope,
) -> NgcResult<CompiledNdcForeachBatch> {
    let tenant_id = validate_tenant_scope(scope)?;
    if !schema.capabilities.supports_variables {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::FailedPrecondition,
            "upstream NDC connector does not advertise query.variables for foreach batching (NDC-003)",
        ));
    }

    let target = resolve_read_target(schema, &config.branch_id, raw_op)?;
    let tenant_expr = enforce_read_tenant_isolation(target, config, &tenant_id, static_args)?;

    let (
        ndc_name,
        object_fields,
        declared_args,
        key_columns,
        inject_tenant_arg,
        is_scalar_fn,
        enforce_row_tenant,
    ) = match target {
        ResolvedReadTarget::Collection(col) => (
            col.ndc_name.clone(),
            &col.fields,
            &col.arguments,
            col.key_columns.as_slice(),
            false,
            false,
            col.has_tenant_column && !col.global_read_only,
        ),
        ResolvedReadTarget::Function(func) => {
            let scalar_fn = func.result_fields.is_empty();
            (
                func.ndc_name.clone(),
                &func.result_fields,
                &func.arguments,
                &[][..],
                func.has_tenant_arg,
                scalar_fn,
                !scalar_fn && func.result_has_tenant_column && !func.global_read_only,
            )
        }
    };

    let (effective_limit, offset) = resolve_limit_and_offset(page, static_args, config.max_rows)?;
    let (fields, retained_fields) = build_bounded_projection_with_types(
        object_fields,
        Some(&schema.object_types),
        key_columns,
        &config.tenant_column,
        selection,
        is_scalar_fn,
    )?;

    let caller_pred = predicate
        .map(|expr| {
            compile_caller_predicate(
                expr,
                object_fields,
                &schema.scalar_types,
                &config.tenant_column,
                0,
            )
        })
        .transpose()?;
    let compiled_order_by = compile_order_by(order_by, object_fields)?;

    let mut base_arguments = compile_static_arguments(declared_args, static_args)?;
    if inject_tenant_arg {
        base_arguments.insert(
            config.tenant_column.clone(),
            NdcArgument::Literal {
                value: Value::String(tenant_id.clone()),
            },
        );
    }

    let mut expected_keys: Option<BTreeSet<String>> = None;
    let mut variables: Vec<BTreeMap<String, Value>> = Vec::with_capacity(var_maps.len());
    let mut slot_plan: Vec<Result<usize, NgcErrorInfo>> = Vec::with_capacity(var_maps.len());

    for var_res in var_maps {
        let map = match var_res {
            Ok(m) => m,
            Err(err) => {
                slot_plan.push(Err(err.clone()));
                continue;
            }
        };
        if let Err(err) = reject_conflicting_tenant_in_map(map, &config.tenant_column, &tenant_id) {
            slot_plan.push(Err(err));
            continue;
        }
        let normalized = match normalize_foreach_var_map(
            map,
            declared_args,
            object_fields,
            &config.tenant_column,
        ) {
            Ok(n) => n,
            Err(err) => {
                slot_plan.push(Err(err));
                continue;
            }
        };

        let keys: BTreeSet<String> = normalized.keys().cloned().collect();
        if let Some(ref first_keys) = expected_keys {
            if &keys != first_keys {
                slot_plan.push(Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "inhomogeneous foreach variable binding keys within batch",
                )));
                continue;
            }
        } else {
            expected_keys = Some(keys);
        }

        let idx = variables.len();
        variables.push(normalized);
        slot_plan.push(Ok(idx));
    }

    let mut var_pred_exprs = Vec::new();
    if let Some(keys) = expected_keys {
        for key in keys {
            if declared_args.contains_key(&key) {
                base_arguments.insert(key.clone(), NdcArgument::Variable { name: key });
            } else if let Some(field_def) = object_fields.get(&key) {
                let eq_op = resolve_equal_operator(&schema.scalar_types, &field_def.field_type);
                var_pred_exprs.push(NdcExpression::BinaryComparisonOperator {
                    column: NdcComparisonTarget::Column {
                        name: key.clone(),
                        path: Vec::new(),
                    },
                    operator: eq_op,
                    value: NdcComparisonValue::Variable { name: key },
                });
            }
        }
    }

    let predicate = combine_predicates(tenant_expr, var_pred_exprs, caller_pred);

    Ok(CompiledNdcForeachBatch {
        payload: NdcQueryRequest {
            collection: ndc_name,
            query: NdcQuery {
                aggregates: None,
                fields: Some(fields),
                limit: Some(effective_limit),
                offset: if offset > 0 { Some(offset) } else { None },
                order_by: compiled_order_by,
                predicate,
            },
            arguments: base_arguments,
            collection_relationships: BTreeMap::new(),
            variables: if variables.is_empty() {
                None
            } else {
                Some(variables)
            },
        },
        effective_limit,
        slot_plan,
        is_scalar_function: is_scalar_fn,
        enforce_row_tenant,
        retained_fields,
    })
}

fn normalize_foreach_var_map(
    raw_map: &Map<String, Value>,
    declared_args: &BTreeMap<String, crate::schema::NdcArgumentInfo>,
    object_fields: &BTreeMap<String, NdcObjectField>,
    tenant_column: &str,
) -> NgcResult<BTreeMap<String, Value>> {
    if raw_map.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "foreach VariableSet must not be empty",
        ));
    }
    let mut out = BTreeMap::new();
    for (raw_key, val) in raw_map {
        let key = raw_key.trim_start_matches('$').to_owned();
        if key == tenant_column {
            // Matching tenant_column was already verified against CallScope.tenant_id; omit from
            // dynamic variable predicates because mandatory tenant isolation pins it separately.
            continue;
        }
        if !declared_args.contains_key(&key) && !object_fields.contains_key(&key) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unknown foreach variable key `{key}`"),
            ));
        }
        if val.is_null() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("foreach variable `{key}` must not be null"),
            ));
        }
        out.insert(key, val.clone());
    }
    if out.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "foreach VariableSet must bind at least one join key",
        ));
    }
    Ok(out)
}

fn resolve_limit_and_offset(
    page: Option<&Page>,
    static_args: &Map<String, Value>,
    max_rows: u32,
) -> NgcResult<(u32, u32)> {
    let cap = max_rows.clamp(1, MAX_NDC_ROWS);
    let requested_limit = if let Some(p) = page
        && p.limit > 0
    {
        p.limit
    } else if let Some(arg_lim) = static_args.get("limit") {
        let Some(lim_i64) = json_value_as_exact_i64(arg_lim) else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "`limit` argument must be an integer",
            ));
        };
        if lim_i64 <= 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "`limit` argument must be >= 1",
            ));
        }
        u32::try_from(lim_i64).unwrap_or(u32::MAX)
    } else {
        cap
    };
    let effective_limit = requested_limit.min(cap).clamp(1, MAX_NDC_ROWS);

    let offset = if let Some(p) = page
        && p.offset > 0
    {
        p.offset
    } else if let Some(arg_off) = static_args.get("offset") {
        let Some(off_i64) = json_value_as_exact_i64(arg_off) else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "`offset` argument must be an integer",
            ));
        };
        if off_i64 < 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "`offset` argument must be >= 0",
            ));
        }
        u32::try_from(off_i64).unwrap_or(u32::MAX)
    } else {
        0
    };

    Ok((effective_limit, offset))
}

fn json_value_as_exact_i64(val: &Value) -> Option<i64> {
    let num = val.as_number()?;
    if let Some(i) = num.as_i64() {
        return Some(i);
    }
    let f = num.as_f64()?;
    if !f.is_finite() || f.fract() != 0.0 {
        return None;
    }
    if !(-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&f) {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    let i = f as i64;
    if (i as f64) == f { Some(i) } else { None }
}

fn compile_static_arguments(
    declared_args: &BTreeMap<String, crate::schema::NdcArgumentInfo>,
    static_args: &Map<String, Value>,
) -> NgcResult<BTreeMap<String, NdcArgument>> {
    let mut out = BTreeMap::new();
    for (k, v) in static_args {
        if matches!(k.as_str(), "limit" | "offset") {
            continue;
        }
        if k == "where" {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "argument `where` is not supported on NDC queries; pass filters via QueryRequest.predicate",
            ));
        }
        if !declared_args.contains_key(k) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unknown NDC argument `{k}`"),
            ));
        }
        out.insert(k.clone(), NdcArgument::Literal { value: v.clone() });
    }
    Ok(out)
}

/// Builds bounded `fields` projection containing requested columns + mandatory key columns +
/// tenant guard column (`NDC-005`, `INV-18`).
pub fn build_bounded_projection(
    object_fields: &BTreeMap<String, NdcObjectField>,
    key_columns: &[String],
    tenant_column: &str,
    selection: Option<&Selection>,
    is_scalar_function: bool,
) -> NgcResult<(BTreeMap<String, NdcField>, BTreeSet<String>)> {
    build_bounded_projection_with_types(
        object_fields,
        None,
        key_columns,
        tenant_column,
        selection,
        is_scalar_function,
    )
}

fn build_nested_projection(
    field_type: &NdcType,
    object_types: Option<&BTreeMap<String, crate::schema::NdcObjectType>>,
    children: &Selection,
    depth: usize,
) -> NgcResult<Option<Box<NdcNestedField>>> {
    if depth > MAX_SELECTION_DEPTH {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("NDC selection nesting exceeds maximum depth of {MAX_SELECTION_DEPTH}"),
        ));
    }
    if children.fields.is_empty() {
        return Ok(None);
    }
    match field_type {
        NdcType::Nullable { underlying_type } => {
            build_nested_projection(underlying_type, object_types, children, depth)
        }
        NdcType::Array { element_type } => {
            let inner = build_nested_projection(element_type, object_types, children, depth + 1)?;
            Ok(inner.map(|b| Box::new(NdcNestedField::Array { fields: b })))
        }
        NdcType::Named { name } => {
            let child_fields = object_types.and_then(|ot| ot.get(name)).map(|o| &o.fields);
            let mut nested = BTreeMap::new();
            for sf in &children.fields {
                if sf.name == "__typename" {
                    continue;
                }
                if let Some(allowed) = child_fields
                    && !allowed.contains_key(&sf.name)
                {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!(
                            "selected nested field `{}` does not exist on NDC object `{name}`",
                            sf.name
                        ),
                    ));
                }
                let out_name = if sf.alias.is_empty() {
                    sf.name.clone()
                } else {
                    sf.alias.clone()
                };
                let grand_children =
                    match (&sf.children, child_fields.and_then(|m| m.get(&sf.name))) {
                        (Some(sub), Some(fdef)) if !sub.fields.is_empty() => {
                            build_nested_projection(&fdef.field_type, object_types, sub, depth + 1)?
                        }
                        (Some(sub), None) if !sub.fields.is_empty() => build_nested_projection(
                            &NdcType::Named {
                                name: sf.name.clone(),
                            },
                            object_types,
                            sub,
                            depth + 1,
                        )?,
                        _ => None,
                    };
                nested.insert(
                    out_name,
                    NdcField::Column {
                        column: sf.name.clone(),
                        fields: grand_children,
                        arguments: BTreeMap::new(),
                    },
                );
            }
            if nested.is_empty() {
                Ok(None)
            } else {
                Ok(Some(Box::new(NdcNestedField::Object { fields: nested })))
            }
        }
        NdcType::Predicate { .. } => Ok(None),
    }
}

fn build_bounded_projection_with_types(
    object_fields: &BTreeMap<String, NdcObjectField>,
    object_types: Option<&BTreeMap<String, crate::schema::NdcObjectType>>,
    key_columns: &[String],
    tenant_column: &str,
    selection: Option<&Selection>,
    is_scalar_function: bool,
) -> NgcResult<(BTreeMap<String, NdcField>, BTreeSet<String>)> {
    let mut fields = BTreeMap::new();
    let mut retained = BTreeSet::new();

    if is_scalar_function {
        fields.insert(
            "__value".to_owned(),
            NdcField::Column {
                column: "__value".to_owned(),
                fields: None,
                arguments: BTreeMap::new(),
            },
        );
        retained.insert("__value".to_owned());
        return Ok((fields, retained));
    }

    let has_selection = selection.is_some_and(|s| !s.fields.is_empty());
    if let Some(sel) = selection
        && has_selection
    {
        for sf in &sel.fields {
            if sf.name == "__typename" {
                continue;
            }
            let Some(fdef) = object_fields.get(&sf.name) else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("selected field `{}` does not exist in NDC schema", sf.name),
                ));
            };
            let out_name = if sf.alias.is_empty() {
                sf.name.clone()
            } else {
                if sf.alias != sf.name {
                    if sf.alias == tenant_column {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!(
                                "field alias `{}` cannot shadow tenant column `{tenant_column}` (NDC-005, INV-09)",
                                sf.alias
                            ),
                        ));
                    }
                    if key_columns.iter().any(|k| k == &sf.alias) {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!(
                                "field alias `{}` cannot shadow mandatory key column (NDC-005)",
                                sf.alias
                            ),
                        ));
                    }
                }
                sf.alias.clone()
            };
            let nested = match &sf.children {
                Some(ch) if !ch.fields.is_empty() => {
                    build_nested_projection(&fdef.field_type, object_types, ch, 1)?
                }
                _ => None,
            };
            fields.insert(
                out_name.clone(),
                NdcField::Column {
                    column: sf.name.clone(),
                    fields: nested,
                    arguments: BTreeMap::new(),
                },
            );
            retained.insert(out_name);
        }
        // Always include mandatory key columns and tenant guard column (`NDC-005`).
        for key_col in key_columns {
            if object_fields.contains_key(key_col) && !fields.contains_key(key_col) {
                fields.insert(
                    key_col.clone(),
                    NdcField::Column {
                        column: key_col.clone(),
                        fields: None,
                        arguments: BTreeMap::new(),
                    },
                );
                retained.insert(key_col.clone());
            }
        }
        if object_fields.contains_key(tenant_column) && !fields.contains_key(tenant_column) {
            fields.insert(
                tenant_column.to_owned(),
                NdcField::Column {
                    column: tenant_column.to_owned(),
                    fields: None,
                    arguments: BTreeMap::new(),
                },
            );
            retained.insert(tenant_column.to_owned());
        }
    } else {
        for col_name in object_fields.keys() {
            fields.insert(
                col_name.clone(),
                NdcField::Column {
                    column: col_name.clone(),
                    fields: None,
                    arguments: BTreeMap::new(),
                },
            );
            retained.insert(col_name.clone());
        }
    }

    Ok((fields, retained))
}

/// Filters a returned upstream NDC row strictly to `retained_fields` (`NDC-005`).
#[must_use]
pub fn project_row_to_retained(
    row: Map<String, Value>,
    retained_fields: &BTreeSet<String>,
    is_scalar_function: bool,
) -> prost_types::Struct {
    if is_scalar_function {
        return json_map_to_prost_struct(&row);
    }
    let mut out = Map::with_capacity(row.len().min(retained_fields.len()));
    for (k, v) in row {
        if retained_fields.contains(&k) {
            out.insert(k, v);
        }
    }
    json_map_to_prost_struct(&out)
}

fn combine_predicates(
    tenant_expr: Option<NdcExpression>,
    var_exprs: Vec<NdcExpression>,
    caller_expr: Option<NdcExpression>,
) -> Option<NdcExpression> {
    let mut parts = Vec::new();
    if let Some(t) = tenant_expr {
        parts.push(t);
    }
    parts.extend(var_exprs);
    if let Some(c) = caller_expr {
        parts.push(c);
    }
    match parts.len() {
        0 => None,
        1 => parts.into_iter().next(),
        _ => Some(NdcExpression::And { expressions: parts }),
    }
}

fn compile_caller_predicate(
    expr_node: &Expr,
    object_fields: &BTreeMap<String, NdcObjectField>,
    scalar_types: &BTreeMap<String, NdcScalarType>,
    tenant_column: &str,
    depth: usize,
) -> NgcResult<NdcExpression> {
    if depth > MAX_PREDICATE_DEPTH {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "predicate nesting exceeds maximum depth",
        ));
    }
    let Some(ref node) = expr_node.node else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "empty predicate expression node",
        ));
    };
    match node {
        expr::Node::And(list) => {
            if list.exprs.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "AND predicate must contain at least one child expression",
                ));
            }
            let mut out = Vec::with_capacity(list.exprs.len());
            for child in &list.exprs {
                out.push(compile_caller_predicate(
                    child,
                    object_fields,
                    scalar_types,
                    tenant_column,
                    depth + 1,
                )?);
            }
            Ok(NdcExpression::And { expressions: out })
        }
        expr::Node::Or(list) => {
            if list.exprs.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "OR predicate must contain at least one child expression",
                ));
            }
            let mut out = Vec::with_capacity(list.exprs.len());
            for child in &list.exprs {
                out.push(compile_caller_predicate(
                    child,
                    object_fields,
                    scalar_types,
                    tenant_column,
                    depth + 1,
                )?);
            }
            Ok(NdcExpression::Or { expressions: out })
        }
        expr::Node::Not(inner) => {
            let compiled = compile_caller_predicate(
                inner,
                object_fields,
                scalar_types,
                tenant_column,
                depth + 1,
            )?;
            Ok(NdcExpression::Not {
                expression: Box::new(compiled),
            })
        }
        expr::Node::Exists(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "PredicateOp::P_EXISTS is not advertised by this NDC connector (NGC-023)",
        )),
        expr::Node::Cmp(cmp) => {
            let col_name = cmp.path.trim();
            if col_name.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "predicate column path must not be empty",
                ));
            }
            if col_name == tenant_column {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    format!(
                        "caller predicate must not reference isolated tenant column `{tenant_column}` (NDC-002)"
                    ),
                ));
            }
            let Some(field_def) = object_fields.get(col_name) else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("predicate column `{col_name}` does not exist in NDC schema"),
                ));
            };
            let op = PredicateOp::try_from(cmp.op).map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "unknown predicate operator")
            })?;
            let val = cmp
                .value
                .as_ref()
                .map(|v| prost_value_to_json_strict(v, 0))
                .transpose()?
                .unwrap_or(Value::Null);

            compile_cmp_op(col_name, op, val, &field_def.field_type, scalar_types)
        }
    }
}

fn compile_cmp_op(
    col_name: &str,
    op: PredicateOp,
    val: Value,
    field_type: &NdcType,
    scalar_types: &BTreeMap<String, NdcScalarType>,
) -> NgcResult<NdcExpression> {
    let target = NdcComparisonTarget::Column {
        name: col_name.to_owned(),
        path: Vec::new(),
    };
    let eq_op = resolve_equal_operator(scalar_types, field_type);

    match op {
        PredicateOp::PEq => {
            if val.is_null() {
                Ok(NdcExpression::UnaryComparisonOperator {
                    column: target,
                    operator: "is_null".to_owned(),
                })
            } else {
                Ok(NdcExpression::BinaryComparisonOperator {
                    column: target,
                    operator: eq_op,
                    value: NdcComparisonValue::Scalar { value: val },
                })
            }
        }
        PredicateOp::PNe => {
            if val.is_null() {
                Ok(NdcExpression::Not {
                    expression: Box::new(NdcExpression::UnaryComparisonOperator {
                        column: target,
                        operator: "is_null".to_owned(),
                    }),
                })
            } else if let Some(ne_op) =
                resolve_named_operator(scalar_types, field_type, &["_neq", "!=", "neq", "ne"])
            {
                Ok(NdcExpression::BinaryComparisonOperator {
                    column: target,
                    operator: ne_op,
                    value: NdcComparisonValue::Scalar { value: val },
                })
            } else {
                Ok(NdcExpression::Not {
                    expression: Box::new(NdcExpression::BinaryComparisonOperator {
                        column: target,
                        operator: eq_op,
                        value: NdcComparisonValue::Scalar { value: val },
                    }),
                })
            }
        }
        PredicateOp::PGt => {
            let op_name =
                resolve_range_operator(scalar_types, field_type, &["_gt", ">", "gt"], "_gt")?;
            Ok(NdcExpression::BinaryComparisonOperator {
                column: target,
                operator: op_name,
                value: NdcComparisonValue::Scalar { value: val },
            })
        }
        PredicateOp::PGte => {
            let op_name =
                resolve_range_operator(scalar_types, field_type, &["_gte", ">=", "gte"], "_gte")?;
            Ok(NdcExpression::BinaryComparisonOperator {
                column: target,
                operator: op_name,
                value: NdcComparisonValue::Scalar { value: val },
            })
        }
        PredicateOp::PLt => {
            let op_name =
                resolve_range_operator(scalar_types, field_type, &["_lt", "<", "lt"], "_lt")?;
            Ok(NdcExpression::BinaryComparisonOperator {
                column: target,
                operator: op_name,
                value: NdcComparisonValue::Scalar { value: val },
            })
        }
        PredicateOp::PLte => {
            let op_name =
                resolve_range_operator(scalar_types, field_type, &["_lte", "<=", "lte"], "_lte")?;
            Ok(NdcExpression::BinaryComparisonOperator {
                column: target,
                operator: op_name,
                value: NdcComparisonValue::Scalar { value: val },
            })
        }
        PredicateOp::PIn => {
            let Value::Array(items) = val else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "P_IN predicate requires an array value",
                ));
            };
            if items.is_empty() || items.len() > MAX_INLINE_IN_ITEMS {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("P_IN list length must be in 1..={MAX_INLINE_IN_ITEMS}"),
                ));
            }
            if let Some(in_op) = resolve_in_operator(scalar_types, field_type) {
                Ok(NdcExpression::BinaryArrayComparisonOperator {
                    column: target,
                    operator: in_op,
                    values: items
                        .into_iter()
                        .map(|v| NdcComparisonValue::Scalar { value: v })
                        .collect(),
                })
            } else {
                let exprs = items
                    .into_iter()
                    .map(|v| NdcExpression::BinaryComparisonOperator {
                        column: target.clone(),
                        operator: eq_op.clone(),
                        value: NdcComparisonValue::Scalar { value: v },
                    })
                    .collect();
                Ok(NdcExpression::Or { expressions: exprs })
            }
        }
        PredicateOp::PContains
        | PredicateOp::PStartsWith
        | PredicateOp::PExists
        | PredicateOp::PAnd
        | PredicateOp::POr
        | PredicateOp::PNot
        | PredicateOp::Unspecified => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("predicate operator {op:?} is not supported/advertised (NGC-023)"),
        )),
    }
}

fn resolve_named_operator(
    scalar_types: &BTreeMap<String, NdcScalarType>,
    field_type: &NdcType,
    candidates: &[&str],
) -> Option<String> {
    let type_name = field_type.innermost_named()?;
    let scalar = scalar_types.get(type_name)?;
    for cand in candidates {
        if scalar.comparison_operators.contains_key(*cand) {
            return Some((*cand).to_owned());
        }
    }
    None
}

fn resolve_range_operator(
    scalar_types: &BTreeMap<String, NdcScalarType>,
    field_type: &NdcType,
    candidates: &[&str],
    fallback: &str,
) -> NgcResult<String> {
    if let Some(found) = resolve_named_operator(scalar_types, field_type, candidates) {
        return Ok(found);
    }
    let has_declared_ops = field_type
        .innermost_named()
        .and_then(|n| scalar_types.get(n))
        .is_some_and(|s| !s.comparison_operators.is_empty());
    if has_declared_ops {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("scalar type does not advertise operator `{fallback}` (NGC-023)"),
        ));
    }
    Ok(fallback.to_owned())
}

fn resolve_in_operator(
    scalar_types: &BTreeMap<String, NdcScalarType>,
    field_type: &NdcType,
) -> Option<String> {
    let type_name = field_type.innermost_named()?;
    let scalar = scalar_types.get(type_name)?;
    for cand in ["_in", "in"] {
        if scalar.comparison_operators.contains_key(cand) {
            return Some(cand.to_owned());
        }
    }
    for (op_name, def) in &scalar.comparison_operators {
        if def.kind == "in" {
            return Some(op_name.clone());
        }
    }
    None
}

fn compile_order_by(
    order_by: &[OrderBy],
    object_fields: &BTreeMap<String, NdcObjectField>,
) -> NgcResult<Option<NdcOrderBy>> {
    if order_by.is_empty() {
        return Ok(None);
    }
    let mut elements = Vec::with_capacity(order_by.len());
    for ob in order_by {
        let col = ob.path.trim();
        if col.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "order_by column path must not be empty",
            ));
        }
        if !object_fields.contains_key(col) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("order_by column `{col}` does not exist in NDC schema"),
            ));
        }
        elements.push(NdcOrderByElement {
            order_direction: if ob.descending {
                NdcOrderDirection::Desc
            } else {
                NdcOrderDirection::Asc
            },
            target: NdcOrderByTarget::Column {
                name: col.to_owned(),
                path: Vec::new(),
            },
        });
    }
    Ok(Some(NdcOrderBy { elements }))
}

/// Validates and builds an NDC v0.2 `POST /mutation` payload for `proc_desc`, enforcing
/// `NDC-002` tenant isolation and preventing caller tenant spoofing.
pub fn compile_procedure_mutation(
    config: &NdcConfig,
    proc_desc: &NdcProcedureDescriptor,
    raw_args: &Map<String, Value>,
    selection: Option<&Selection>,
    tenant_id: &str,
) -> NgcResult<NdcMutationRequest> {
    reject_conflicting_tenant_in_map(raw_args, &config.tenant_column, tenant_id)?;
    for obj_arg in &proc_desc.object_args_with_tenant {
        match raw_args.get(obj_arg) {
            Some(Value::Object(inner)) => {
                reject_conflicting_tenant_in_map(inner, &config.tenant_column, tenant_id)?;
            }
            Some(Value::Array(items)) => {
                for item in items {
                    let Value::Object(inner) = item else {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!(
                                "procedure array argument `{obj_arg}` elements must be JSON objects"
                            ),
                        ));
                    };
                    reject_conflicting_tenant_in_map(inner, &config.tenant_column, tenant_id)?;
                }
            }
            Some(_) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "procedure argument `{obj_arg}` must be a JSON object or array of JSON objects"
                    ),
                ));
            }
            None => {}
        }
    }

    let targets_global_ro = config
        .global_read_only_collections
        .contains(&proc_desc.ndc_name)
        || config
            .global_read_only_collections
            .contains(&proc_desc.operation_name);
    if targets_global_ro {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            format!(
                "procedure `{}` targets a global_read_only collection and cannot mutate (NDC-002)",
                proc_desc.ndc_name
            ),
        ));
    }

    let has_tenant_isolation =
        proc_desc.has_top_level_tenant_arg || !proc_desc.object_args_with_tenant.is_empty();
    if !has_tenant_isolation && !config.allow_unscoped_procedures {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            format!(
                "mutation procedure `{}` does not declare tenant column `{}` (NDC-002, INV-09)",
                proc_desc.ndc_name, config.tenant_column
            ),
        ));
    }

    for key in raw_args.keys() {
        if !proc_desc.arguments.contains_key(key) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "unknown argument `{key}` for NDC procedure `{}`",
                    proc_desc.ndc_name
                ),
            ));
        }
    }

    let mut arguments = BTreeMap::new();
    for (k, v) in raw_args {
        arguments.insert(k.clone(), v.clone());
    }

    let mut injected_tenant = false;
    if proc_desc.has_top_level_tenant_arg {
        arguments.insert(
            config.tenant_column.clone(),
            Value::String(tenant_id.to_owned()),
        );
        injected_tenant = true;
    }

    for obj_arg in &proc_desc.object_args_with_tenant {
        match arguments.get_mut(obj_arg) {
            Some(Value::Object(inner)) => {
                inner.insert(
                    config.tenant_column.clone(),
                    Value::String(tenant_id.to_owned()),
                );
                injected_tenant = true;
            }
            Some(Value::Array(items)) => {
                for item in items.iter_mut() {
                    let Value::Object(inner) = item else {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!(
                                "procedure array argument `{obj_arg}` elements must be JSON objects"
                            ),
                        ));
                    };
                    inner.insert(
                        config.tenant_column.clone(),
                        Value::String(tenant_id.to_owned()),
                    );
                }
                if !items.is_empty() {
                    injected_tenant = true;
                }
            }
            Some(_) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "procedure argument `{obj_arg}` must be a JSON object or array of JSON objects"
                    ),
                ));
            }
            None => {}
        }
    }

    if !injected_tenant && !config.allow_unscoped_procedures {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            format!(
                "mutation procedure `{}` requires a non-empty tenant-scoped argument for `{}` (NDC-002, INV-09)",
                proc_desc.ndc_name, config.tenant_column
            ),
        ));
    }

    for (arg_name, arg_info) in &proc_desc.arguments {
        if !arg_info.arg_type.is_nullable() && !arguments.contains_key(arg_name) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "missing required argument `{arg_name}` for NDC procedure `{}`",
                    proc_desc.ndc_name
                ),
            ));
        }
    }

    let fields = if proc_desc.result_fields.is_empty() {
        None
    } else {
        let (proj, _) = build_bounded_projection(
            &proc_desc.result_fields,
            &[],
            &config.tenant_column,
            selection,
            false,
        )?;
        Some(NdcNestedField::Object { fields: proj })
    };

    Ok(NdcMutationRequest {
        operations: vec![NdcMutationOperation::Procedure {
            name: proc_desc.ndc_name.clone(),
            arguments,
            fields,
        }],
        collection_relationships: BTreeMap::new(),
    })
}
