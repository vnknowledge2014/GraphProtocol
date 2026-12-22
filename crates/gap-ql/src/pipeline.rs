//! Static AST validation, `SafeJsonPointer` parsing, DAG topological wave sorting,
//! anti-recursion checks, and `PersistedOperationStore` resolution for GAP-QL dataflow pipelines
//! (`spec/12-pipeline.md`; `FLOW-001`..`FLOW-004`, `GQL-060`, `GQL-061`, `GQL-062`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use apollo_compiler::ast::{self, Definition, OperationType, Selection, Type, Value};
use apollo_compiler::executable;
use apollo_compiler::parser::{SourceMap, SourceSpan};
use apollo_compiler::request::coerce_variable_values;
use apollo_compiler::response::{JsonMap, JsonValue};
use apollo_compiler::schema::{ExtendedType, FieldDefinition};
use apollo_compiler::validation::Valid;
use apollo_compiler::{ExecutableDocument, Name, Schema};
use gap_core::config::{LimitsConfig, OperationMode};
use gap_core::error::{ErrorCode, GapError, GapResult};
use serde::{Deserialize, Serialize};

use crate::directives::check_executable_incremental_directives;
use crate::persisted::{PersistedOperationId, PersistedOperationStore};
use crate::schema::span_to_source_location;
use crate::suggest::attach_validation_suggestion;
use crate::validate::{
    ValidatedOperation, classify_validation_message, graphql_error_to_gap, parse_executable_ast,
    validate_executable_reserved_names, validate_json_input_rules_pub,
    validate_selection_set_input_rules_pub, validate_unique_input_object_fields,
};
use crate::visibility::Visibility;

/// Pipeline step binding cardinality mode (`spec/02-gap-ql.md` §3, `FLOW-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BindingMode {
    /// Pass extracted scalar, object, or list as a single variable value (`VALUE`).
    Value,
    /// Treat extracted list as a batch of per-item keys mapped to `QueryRequest.foreach`
    /// (`FOREACH_ITEM`).
    ForeachItem,
}

/// Policy applied when a binding's JSON-Pointer yields missing/`null` or empty list (`FLOW-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MissingBindingPolicy {
    /// Skip invoking the downstream step (`SKIP`).
    Skip,
    /// Mark the downstream step failed (`FAIL`).
    Fail,
    /// Pass `null` if the target `$toVar` is nullable (`PASS_NULL`).
    PassNull,
}

/// Execution status of a pipeline step (`spec/02-gap-ql.md` §3, `FLOW-001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PipelineStepStatus {
    /// Step finished successfully (`COMPLETED`).
    Completed,
    /// Step was skipped due to upstream failure or missing binding (`SKIPPED`).
    Skipped,
    /// Step failed (`FAILED`).
    Failed,
    /// Step was canceled before completion (`CANCELED`).
    Canceled,
    /// Step suspended awaiting approval (`INPUT_REQUIRED`).
    InputRequired,
}

/// Single segment of a validated [`SafeJsonPointer`] (`FLOW-003`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PointerSegment {
    /// Literal object property name or array index token (`[A-Za-z0-9_.-]+`).
    Key(String),
    /// Wildcard list projection (`[*]`).
    Wildcard,
}

/// Restricted safe JSON-Pointer matching `^(/([A-Za-z0-9_.-]+|\[\*\]))+$` (`FLOW-003`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SafeJsonPointer {
    raw: String,
    segments: Vec<PointerSegment>,
}

impl SafeJsonPointer {
    /// Parses and validates `raw` against `^(/([A-Za-z0-9_.-]+|\[\*\]))+$` (`FLOW-003`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] when `raw` does not match the restricted RFC 6901
    /// subset (e.g. JSONPath `$.hits..id`, trailing slashes, empty segments, or `~` escapes).
    pub fn parse(raw: &str) -> GapResult<Self> {
        let Some(rest) = raw.strip_prefix('/') else {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "invalid SafeJsonPointer `{raw}`: must match ^(/([A-Za-z0-9_.-]+|\\[\\*\\]))+$ (FLOW-003)"
                ),
            ));
        };
        if rest.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "invalid SafeJsonPointer `{raw}`: must contain at least one segment (FLOW-003)"
                ),
            ));
        }

        let mut segments = Vec::new();
        for seg in rest.split('/') {
            if seg.is_empty() {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "invalid SafeJsonPointer `{raw}`: empty segment is forbidden (FLOW-003)"
                    ),
                ));
            }
            if seg == "[*]" {
                segments.push(PointerSegment::Wildcard);
            } else if seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            {
                segments.push(PointerSegment::Key(seg.to_owned()));
            } else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "invalid SafeJsonPointer `{raw}`: segment `{seg}` violates ^(/([A-Za-z0-9_.-]+|\\[\\*\\]))+$ (FLOW-003)"
                    ),
                ));
            }
        }

        Ok(Self {
            raw: raw.to_owned(),
            segments,
        })
    }

    /// Returns the original pointer string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the parsed pointer segments.
    #[must_use]
    pub fn segments(&self) -> &[PointerSegment] {
        &self.segments
    }
}

/// Variable-independent template value stored in `PipelineStepInput.variables` (`FLOW-004`,
/// `FLOW-005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum StepVarValue {
    /// Variable-free JSON literal.
    Literal(serde_json::Value),
    /// Reference to an outer GraphQL operation variable `$name`.
    Variable(String),
    /// List containing nested variable references.
    List(Vec<Self>),
    /// Input object map containing nested variable references.
    Object(BTreeMap<String, Self>),
}

impl Default for StepVarValue {
    fn default() -> Self {
        Self::Literal(serde_json::Value::Object(serde_json::Map::new()))
    }
}

impl StepVarValue {
    /// Converts a GraphQL AST [`Value`] into a variable-independent [`StepVarValue`].
    pub fn from_ast_value(val: &Value) -> GapResult<Self> {
        if !value_contains_variable(val) {
            return ast_literal_to_json(val).map(Self::Literal);
        }
        match val {
            Value::Variable(var) => Ok(Self::Variable(var.as_str().to_owned())),
            Value::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::from_ast_value(item)?);
                }
                Ok(Self::List(out))
            }
            Value::Object(entries) => {
                let mut out = BTreeMap::new();
                for (k, v) in entries {
                    out.insert(k.as_str().to_owned(), Self::from_ast_value(v)?);
                }
                Ok(Self::Object(out))
            }
            _ => ast_literal_to_json(val).map(Self::Literal),
        }
    }

    /// Resolves outer `$var` references using `outer_vars`.
    pub fn resolve(&self, outer_vars: &JsonMap) -> GapResult<serde_json::Value> {
        match self {
            Self::Literal(v) => Ok(v.clone()),
            Self::Variable(name) => Ok(outer_vars
                .get(name.as_str())
                .map(apollo_json_to_serde)
                .unwrap_or(serde_json::Value::Null)),
            Self::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.resolve(outer_vars)?);
                }
                Ok(serde_json::Value::Array(out))
            }
            Self::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), v.resolve(outer_vars)?);
                }
                Ok(serde_json::Value::Object(out))
            }
        }
    }
}

/// Pipeline execution kind (`GapQuery.pipeline` vs `GapMutation.runPipeline`, `FLOW-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PipelineKind {
    /// Read-only synchronous pipeline (`GapQuery.pipeline`).
    ReadOnly,
    /// Mutating pipeline (`GapMutation.runPipeline`).
    Mutating {
        /// Whether reverse `@compensate` saga rollback is enabled (`FLOW-011`).
        saga: bool,
        /// Optional pipeline-level idempotency key (`FLOW-011`).
        idempotency_key: Option<String>,
    },
}

/// Unresolved target extracted from a `PipelineStepInput` AST (`FLOW-003`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepTargetAst {
    /// Inline GraphQL document (`gapql`).
    Gapql(String),
    /// Persisted operation SHA-256 hex digest (`persistedOperationId`).
    PersistedOperationId(PersistedOperationId),
    /// Named leaf/scalar operation (`operation`).
    Operation(String),
}

/// Parsed and schema-validated step target (`FLOW-003`, `FLOW-004`).
#[derive(Debug, Clone)]
pub enum ValidatedStepTarget {
    /// Inline GraphQL step document validated against the caller-visible schema.
    Gapql {
        /// Original inline GraphQL document text.
        query: String,
        /// Validated executable document and operation handle.
        validated: ValidatedOperation,
    },
    /// Persisted step resolved from [`PersistedOperationStore`] and validated.
    Persisted {
        /// Canonical 64-hex SHA-256 identifier.
        id: PersistedOperationId,
        /// Registered GraphQL document text.
        query: String,
        /// Validated executable document and operation handle.
        validated: ValidatedOperation,
    },
    /// Bare leaf/scalar named operation (composite object-returning fields are forbidden per `SEC-021`).
    Operation {
        /// Operation string from the request.
        name: String,
        /// Resolved root GraphQL field name in `Query` or `Mutation`.
        root_field: String,
        /// Whether this target resolves to a `Mutation` field.
        is_mutation: bool,
        /// GraphQL return type string.
        output_type: String,
    },
}

/// Validated `StepBindingInput` (`FLOW-003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedStepBinding {
    /// Producer step ID.
    pub from_step: String,
    /// Validated [`SafeJsonPointer`] path.
    pub path: SafeJsonPointer,
    /// Target variable name in the consumer step (without `$`).
    pub to_var: String,
    /// Declared GraphQL input type string of `$toVar` in the consumer step, if known.
    pub to_var_type: Option<String>,
    /// Cardinality mode (`VALUE` or `FOREACH_ITEM`).
    pub mode: BindingMode,
    /// Policy on missing/`null`/empty binding value (`SKIP`, `FAIL`, `PASS_NULL`).
    pub on_missing: MissingBindingPolicy,
}

/// Validated pipeline step ready for deterministic planning (`FLOW-001`..`FLOW-004`).
#[derive(Debug, Clone)]
pub struct ValidatedPipelineStep {
    /// Unique step ID within the pipeline.
    pub id: String,
    /// Sorted, deduplicated explicit `dependsOn` step IDs.
    pub depends_on: Vec<String>,
    /// Resolved and validated target operation.
    pub target: ValidatedStepTarget,
    /// Variable-independent template from `PipelineStepInput.variables`.
    pub variables: StepVarValue,
    /// Validated inter-step bindings.
    pub bindings: Vec<ValidatedStepBinding>,
    /// Whether this step performs a GraphQL `Mutation`.
    pub is_mutation: bool,
}

/// Validated, acyclic, schema-checked pipeline extracted from `GapQuery.pipeline` or
/// `GapMutation.runPipeline` (`FLOW-001`..`FLOW-004`).
#[derive(Debug, Clone)]
pub struct ValidatedPipeline {
    /// Read-only vs mutating pipeline metadata.
    pub kind: PipelineKind,
    /// Optional `contextId` from `PipelineInput` / `MutatingPipelineInput`.
    pub context_id: Option<String>,
    /// Whether `failFast` is enabled.
    pub fail_fast: bool,
    /// Response key (`alias` or `"pipeline"` / `"runPipeline"`).
    pub response_key: String,
    /// Validated steps in original declaration order.
    pub steps: Vec<ValidatedPipelineStep>,
    /// Deterministic topological wave grouping (indices into `steps`, sorted by `step.id`).
    pub waves: Vec<Vec<usize>>,
}

#[derive(Debug, Clone)]
struct RawStepBinding {
    from_step: String,
    path: SafeJsonPointer,
    to_var: String,
    mode: BindingMode,
    on_missing: MissingBindingPolicy,
}

#[derive(Debug, Clone)]
struct RawPipelineStep {
    id: String,
    depends_on: Vec<String>,
    target: StepTargetAst,
    variables: StepVarValue,
    bindings: Vec<RawStepBinding>,
}

#[derive(Debug, Clone)]
struct RawPipelineInvocation {
    kind: PipelineKind,
    context_id: Option<String>,
    fail_fast: bool,
    response_key: String,
    steps: Vec<RawPipelineStep>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AstContext {
    RootOp(OperationType),
    GapNamespace(OperationType),
}

fn attach_span(err: GapError, span: Option<SourceSpan>, sources: &SourceMap) -> GapError {
    if let Some(loc) = span_to_source_location(span, sources) {
        err.with_locations(vec![loc])
    } else {
        err
    }
}

fn value_contains_variable(val: &Value) -> bool {
    match val {
        Value::Variable(_) => true,
        Value::List(items) => items.iter().any(|item| value_contains_variable(item)),
        Value::Object(entries) => entries.iter().any(|(_, v)| value_contains_variable(v)),
        Value::Null
        | Value::Enum(_)
        | Value::String(_)
        | Value::Float(_)
        | Value::Int(_)
        | Value::Boolean(_) => false,
    }
}

fn ast_literal_to_json(val: &Value) -> GapResult<serde_json::Value> {
    match val {
        Value::Null => Ok(serde_json::Value::Null),
        Value::Boolean(b) => Ok(serde_json::Value::Bool(*b)),
        Value::String(s) => Ok(serde_json::Value::String(s.clone())),
        Value::Enum(name) => Ok(serde_json::Value::String(name.as_str().to_owned())),
        Value::Int(int_val) => {
            let raw = int_val.as_str();
            if let Ok(i) = raw.parse::<i64>() {
                Ok(serde_json::Value::Number(i.into()))
            } else if let Ok(u) = raw.parse::<u64>() {
                Ok(serde_json::Value::Number(u.into()))
            } else {
                Err(GapError::new(
                    ErrorCode::TypeMismatch,
                    format!("integer literal `{raw}` overflows 64-bit representation"),
                ))
            }
        }
        Value::Float(float_val) => {
            let f = float_val.try_to_f64().map_err(|_| {
                GapError::new(
                    ErrorCode::TypeMismatch,
                    format!("float literal `{}` is non-finite", float_val.as_str()),
                )
            })?;
            let Some(num) = serde_json::Number::from_f64(f) else {
                return Err(GapError::new(
                    ErrorCode::TypeMismatch,
                    "float literal cannot be represented as finite JSON number",
                ));
            };
            Ok(serde_json::Value::Number(num))
        }
        Value::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(ast_literal_to_json(item)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        Value::Object(entries) => {
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                map.insert(k.as_str().to_owned(), ast_literal_to_json(v)?);
            }
            Ok(serde_json::Value::Object(map))
        }
        Value::Variable(var) => Err(GapError::new(
            ErrorCode::ValidationError,
            format!("unexpected variable `${var}` in structural pipeline literal (FLOW-004)"),
        )),
    }
}

fn apollo_json_to_serde(val: &JsonValue) -> serde_json::Value {
    match val {
        JsonValue::Null => serde_json::Value::Null,
        JsonValue::Bool(b) => serde_json::Value::Bool(*b),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_json::Value::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                serde_json::Value::Number(u.into())
            } else if let Some(f) = n.as_f64().and_then(serde_json::Number::from_f64) {
                serde_json::Value::Number(f)
            } else {
                serde_json::Value::Null
            }
        }
        JsonValue::String(s) => serde_json::Value::String(s.as_str().to_owned()),
        JsonValue::Array(items) => {
            serde_json::Value::Array(items.iter().map(apollo_json_to_serde).collect())
        }
        JsonValue::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.as_str().to_owned(), apollo_json_to_serde(v));
            }
            serde_json::Value::Object(out)
        }
    }
}

fn is_valid_graphql_identifier(ident: &str) -> bool {
    let mut bytes = ident.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn as_ast_list_elements(
    val: &apollo_compiler::Node<Value>,
) -> GapResult<Vec<&apollo_compiler::Node<Value>>> {
    match &**val {
        Value::List(items) => Ok(items.iter().collect()),
        Value::Null => Ok(Vec::new()),
        Value::Variable(var) => Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "structural pipeline list field must be an inline AST literal, not `${var}` (FLOW-004)"
            ),
        )),
        _ => Ok(vec![val]),
    }
}

fn reject_if_contains_var(
    field_name: &str,
    val: &apollo_compiler::Node<Value>,
    sources: &SourceMap,
    errors: &mut Vec<GapError>,
) -> bool {
    if value_contains_variable(val) {
        errors.push(attach_span(
            GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "pipeline structural field `{field_name}` must be an inline AST literal and cannot use `$var` (FLOW-004)"
                ),
            ),
            val.location(),
            sources,
        ));
        true
    } else {
        false
    }
}

fn check_pipeline_input_no_vars(
    field_label: &str,
    input_val: &apollo_compiler::Node<Value>,
    sources: &SourceMap,
    errors: &mut Vec<GapError>,
) {
    let Value::Object(top_entries) = &**input_val else {
        if let Value::Variable(var) = &**input_val {
            errors.push(attach_span(
                GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "{field_label}(input: ${var}) must be an inline object literal; structural `$var` parameterization is forbidden (FLOW-004)"
                    ),
                ),
                input_val.location(),
                sources,
            ));
        }
        return;
    };

    for (key, val) in top_entries {
        let k = key.as_str();
        if k == "steps" {
            match &**val {
                Value::Variable(var) => {
                    errors.push(attach_span(
                        GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "{field_label}.steps must be an inline list literal, not `${var}` (FLOW-004)"
                            ),
                        ),
                        val.location(),
                        sources,
                    ));
                }
                Value::List(items) => {
                    for step_val in items {
                        check_pipeline_step_no_vars(step_val, sources, errors);
                    }
                }
                Value::Object(_) => {
                    check_pipeline_step_no_vars(val, sources, errors);
                }
                _ => {}
            }
        } else {
            let _ = reject_if_contains_var(k, val, sources, errors);
        }
    }
}

fn check_pipeline_step_no_vars(
    step_val: &apollo_compiler::Node<Value>,
    sources: &SourceMap,
    errors: &mut Vec<GapError>,
) {
    let Value::Object(entries) = &**step_val else {
        let _ = reject_if_contains_var("steps[]", step_val, sources, errors);
        return;
    };
    for (key, val) in entries {
        let k = key.as_str();
        if k == "variables" {
            // Only `PipelineStepInput.variables` may reference `$var` variables (FLOW-004).
            continue;
        }
        if k == "bindings" {
            match &**val {
                Value::Variable(var) => {
                    errors.push(attach_span(
                        GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "PipelineStepInput.bindings must be an inline list literal, not `${var}` (FLOW-004)"
                            ),
                        ),
                        val.location(),
                        sources,
                    ));
                }
                Value::List(items) => {
                    for item in items {
                        let _ = reject_if_contains_var("bindings[]", item, sources, errors);
                    }
                }
                _ => {
                    let _ = reject_if_contains_var("bindings", val, sources, errors);
                }
            }
        } else {
            let _ = reject_if_contains_var(k, val, sources, errors);
        }
    }
}

fn scan_ast_selections_for_pipeline_vars(
    ctx: AstContext,
    selections: &[Selection],
    sources: &SourceMap,
    errors: &mut Vec<GapError>,
) {
    for sel in selections {
        match sel {
            Selection::Field(field) => {
                let fname = field.name.as_str();
                match ctx {
                    AstContext::RootOp(op_ty) => {
                        if fname == "gap" {
                            scan_ast_selections_for_pipeline_vars(
                                AstContext::GapNamespace(op_ty),
                                &field.selection_set,
                                sources,
                                errors,
                            );
                        }
                    }
                    AstContext::GapNamespace(op_ty) => {
                        if (op_ty == OperationType::Query && fname == "pipeline")
                            || (op_ty == OperationType::Mutation && fname == "runPipeline")
                        {
                            if let Some(input_arg) =
                                field.arguments.iter().find(|a| a.name.as_str() == "input")
                            {
                                let label = if fname == "pipeline" {
                                    "PipelineInput"
                                } else {
                                    "MutatingPipelineInput"
                                };
                                check_pipeline_input_no_vars(
                                    label,
                                    &input_arg.value,
                                    sources,
                                    errors,
                                );
                            }
                        } else if op_ty == OperationType::Mutation
                            && fname == "submitTask"
                            && let Some(input_arg) =
                                field.arguments.iter().find(|a| a.name.as_str() == "input")
                        {
                            match &*input_arg.value {
                                Value::Object(entries) => {
                                    for (k, v) in entries {
                                        if k.as_str() == "steps" {
                                            match as_ast_list_elements(v) {
                                                Ok(items) => {
                                                    for step_val in items {
                                                        check_pipeline_step_no_vars(
                                                            step_val, sources, errors,
                                                        );
                                                    }
                                                }
                                                Err(err) => {
                                                    errors.push(attach_span(
                                                        err,
                                                        v.location(),
                                                        sources,
                                                    ));
                                                }
                                            }
                                        } else {
                                            let _ = reject_if_contains_var(
                                                k.as_str(),
                                                v,
                                                sources,
                                                errors,
                                            );
                                        }
                                    }
                                }
                                _ => {
                                    errors.push(attach_span(
                                        GapError::new(
                                            ErrorCode::ValidationError,
                                            "submitTask `input` must be an inline object literal, not a variable (`FLOW-004`)",
                                        ),
                                        input_arg.value.location(),
                                        sources,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            Selection::InlineFragment(inline) => {
                let next_ctx = match inline.type_condition.as_ref().map(Name::as_str) {
                    Some("GapQuery") => AstContext::GapNamespace(OperationType::Query),
                    Some("GapMutation") => AstContext::GapNamespace(OperationType::Mutation),
                    Some("Mutation") => AstContext::RootOp(OperationType::Mutation),
                    Some("Query") => AstContext::RootOp(OperationType::Query),
                    _ => ctx,
                };
                scan_ast_selections_for_pipeline_vars(
                    next_ctx,
                    &inline.selection_set,
                    sources,
                    errors,
                );
            }
            Selection::FragmentSpread(_) => {}
        }
    }
}

/// Enforces `FLOW-004`'s inline AST literal mandate across an unvalidated [`ast::Document`],
/// rejecting any GraphQL `$var` parameterization of structural `PipelineInput` /
/// `MutatingPipelineInput` / `PipelineStepInput` / `StepBindingInput` fields (`GAP_VALIDATION_ERROR`).
pub fn validate_no_structural_pipeline_vars(ast_doc: &ast::Document) -> Result<(), Vec<GapError>> {
    let mut errors = Vec::new();
    for def in &ast_doc.definitions {
        match def {
            Definition::OperationDefinition(op) => {
                scan_ast_selections_for_pipeline_vars(
                    AstContext::RootOp(op.operation_type),
                    &op.selection_set,
                    &ast_doc.sources,
                    &mut errors,
                );
            }
            Definition::FragmentDefinition(frag) => {
                let ctx = match frag.type_condition.as_str() {
                    "GapQuery" => Some(AstContext::GapNamespace(OperationType::Query)),
                    "GapMutation" => Some(AstContext::GapNamespace(OperationType::Mutation)),
                    "Query" => Some(AstContext::RootOp(OperationType::Query)),
                    "Mutation" => Some(AstContext::RootOp(OperationType::Mutation)),
                    _ => None,
                };
                if let Some(frag_ctx) = ctx {
                    scan_ast_selections_for_pipeline_vars(
                        frag_ctx,
                        &frag.selection_set,
                        &ast_doc.sources,
                        &mut errors,
                    );
                }
            }
            _ => {}
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn scan_ast_for_nested_pipeline_or_task(
    ctx: AstContext,
    selections: &[Selection],
    sources: &SourceMap,
) -> GapResult<()> {
    for sel in selections {
        match sel {
            Selection::Field(field) => {
                let fname = field.name.as_str();
                match ctx {
                    AstContext::RootOp(op_ty) => {
                        if fname == "gap" {
                            scan_ast_for_nested_pipeline_or_task(
                                AstContext::GapNamespace(op_ty),
                                &field.selection_set,
                                sources,
                            )?;
                        }
                    }
                    AstContext::GapNamespace(_) => {
                        if matches!(fname, "pipeline" | "runPipeline" | "submitTask") {
                            return Err(attach_span(
                                GapError::new(
                                    ErrorCode::OperationNotAllowed,
                                    format!(
                                        "nested `gap.{fname}` inside a pipeline step is forbidden (FLOW-002, FLOW-004)"
                                    ),
                                ),
                                field.location(),
                                sources,
                            ));
                        }
                    }
                }
            }
            Selection::InlineFragment(inline) => {
                let next_ctx = match inline.type_condition.as_ref().map(Name::as_str) {
                    Some("GapQuery") => AstContext::GapNamespace(OperationType::Query),
                    Some("GapMutation") => AstContext::GapNamespace(OperationType::Mutation),
                    Some("Mutation") => AstContext::RootOp(OperationType::Mutation),
                    Some("Query") => AstContext::RootOp(OperationType::Query),
                    _ => ctx,
                };
                scan_ast_for_nested_pipeline_or_task(next_ctx, &inline.selection_set, sources)?;
            }
            Selection::FragmentSpread(_) => {}
        }
    }
    Ok(())
}

/// Rejects any nested `gap.pipeline`, `gap.runPipeline`, or `gap.submitTask` inside an AST
/// document (`FLOW-002`, `FLOW-004`, `GAP_OPERATION_NOT_ALLOWED`).
pub fn check_ast_for_nested_pipeline_or_task(ast_doc: &ast::Document) -> GapResult<()> {
    for def in &ast_doc.definitions {
        match def {
            Definition::OperationDefinition(op) => {
                scan_ast_for_nested_pipeline_or_task(
                    AstContext::RootOp(op.operation_type),
                    &op.selection_set,
                    &ast_doc.sources,
                )?;
            }
            Definition::FragmentDefinition(frag) => {
                let ctx = match frag.type_condition.as_str() {
                    "GapQuery" => Some(AstContext::GapNamespace(OperationType::Query)),
                    "GapMutation" => Some(AstContext::GapNamespace(OperationType::Mutation)),
                    "Query" => Some(AstContext::RootOp(OperationType::Query)),
                    "Mutation" => Some(AstContext::RootOp(OperationType::Mutation)),
                    _ => None,
                };
                if let Some(frag_ctx) = ctx {
                    scan_ast_for_nested_pipeline_or_task(
                        frag_ctx,
                        &frag.selection_set,
                        &ast_doc.sources,
                    )?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn is_forbidden_nested_operation_name(op_name: &str) -> bool {
    let op_name = op_name.trim();
    matches!(
        op_name,
        "gap.pipeline"
            | "gap.runPipeline"
            | "gap.submitTask"
            | "pipeline"
            | "runPipeline"
            | "submitTask"
    ) || op_name.ends_with(".pipeline")
        || op_name.ends_with(".runPipeline")
        || op_name.ends_with(".submitTask")
}

fn parse_raw_step_binding(val: &apollo_compiler::Node<Value>) -> GapResult<RawStepBinding> {
    let Value::Object(entries) = &**val else {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "StepBindingInput entry must be an input object literal (FLOW-003)",
        ));
    };

    let mut from_step: Option<String> = None;
    let mut path_raw: Option<String> = None;
    let mut to_var: Option<String> = None;
    let mut mode = BindingMode::Value;
    let mut on_missing = MissingBindingPolicy::Skip;

    for (k, v) in entries {
        match k.as_str() {
            "fromStep" => {
                let Some(s) = value_as_string(v) else {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "StepBindingInput.fromStep must be an inline string literal (FLOW-004)",
                    ));
                };
                from_step = Some(s);
            }
            "path" => {
                let Some(s) = value_as_string(v) else {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "StepBindingInput.path must be an inline string literal (FLOW-004)",
                    ));
                };
                path_raw = Some(s);
            }
            "toVar" => {
                let Some(s) = value_as_string(v) else {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "StepBindingInput.toVar must be an inline string literal (FLOW-004)",
                    ));
                };
                to_var = Some(s);
            }
            "mode" => match &**v {
                Value::Enum(e) => {
                    mode = match e.as_str() {
                        "VALUE" => BindingMode::Value,
                        "FOREACH_ITEM" => BindingMode::ForeachItem,
                        other => {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!("invalid BindingMode `{other}`"),
                            ));
                        }
                    };
                }
                Value::Variable(var) => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("StepBindingInput.mode cannot be `$var` (`${var}`) (FLOW-004)"),
                    ));
                }
                _ => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "StepBindingInput.mode must be `VALUE` or `FOREACH_ITEM`",
                    ));
                }
            },
            "onMissing" => match &**v {
                Value::Enum(e) => {
                    on_missing = match e.as_str() {
                        "SKIP" => MissingBindingPolicy::Skip,
                        "FAIL" => MissingBindingPolicy::Fail,
                        "PASS_NULL" => MissingBindingPolicy::PassNull,
                        other => {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!("invalid MissingBindingPolicy `{other}`"),
                            ));
                        }
                    };
                }
                Value::Variable(var) => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "StepBindingInput.onMissing cannot be `$var` (`${var}`) (FLOW-004)"
                        ),
                    ));
                }
                _ => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "StepBindingInput.onMissing must be `SKIP`, `FAIL`, or `PASS_NULL`",
                    ));
                }
            },
            _ => {}
        }
    }

    let from_step = from_step.ok_or_else(|| {
        GapError::new(
            ErrorCode::MissingArgument,
            "StepBindingInput.fromStep is required",
        )
    })?;
    let path_str = path_raw.ok_or_else(|| {
        GapError::new(
            ErrorCode::MissingArgument,
            "StepBindingInput.path is required",
        )
    })?;
    let to_var = to_var.ok_or_else(|| {
        GapError::new(
            ErrorCode::MissingArgument,
            "StepBindingInput.toVar is required",
        )
    })?;
    if !is_valid_graphql_identifier(&to_var) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "StepBindingInput.toVar `{to_var}` must be a valid GraphQL variable name without `$` (FLOW-003)"
            ),
        ));
    }

    let path = SafeJsonPointer::parse(&path_str)?;

    Ok(RawStepBinding {
        from_step,
        path,
        to_var,
        mode,
        on_missing,
    })
}

fn value_as_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn parse_raw_pipeline_step(
    val: &apollo_compiler::Node<Value>,
    allow_delegate: bool,
) -> GapResult<Option<RawPipelineStep>> {
    let Value::Object(entries) = &**val else {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "PipelineStepInput must be an input object literal (FLOW-004)",
        ));
    };

    let mut id: Option<String> = None;
    let mut depends_on = Vec::new();
    let mut gapql: Option<String> = None;
    let mut persisted_id: Option<String> = None;
    let mut operation: Option<String> = None;
    let mut has_delegate = false;
    let mut variables = StepVarValue::default();
    let mut bindings = Vec::new();

    for (k, v) in entries {
        match k.as_str() {
            "id" => {
                if value_contains_variable(v) {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "PipelineStepInput.id cannot use `$var` (FLOW-004)",
                    ));
                }
                let Some(s) = value_as_string(v) else {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "PipelineStepInput.id must be a string literal",
                    ));
                };
                id = Some(s);
            }
            "dependsOn" => {
                for dep_val in as_ast_list_elements(v)? {
                    if value_contains_variable(dep_val) {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "PipelineStepInput.dependsOn cannot use `$var` (FLOW-004)",
                        ));
                    }
                    let Some(dep_s) = value_as_string(dep_val) else {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "PipelineStepInput.dependsOn entries must be string literals",
                        ));
                    };
                    depends_on.push(dep_s);
                }
            }
            "gapql" => {
                if value_contains_variable(v) {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "PipelineStepInput.gapql cannot use `$var` (FLOW-004)",
                    ));
                }
                if !matches!(&**v, Value::Null) {
                    let Some(s) = value_as_string(v) else {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "PipelineStepInput.gapql must be a string literal",
                        ));
                    };
                    gapql = Some(s);
                }
            }
            "persistedOperationId" => {
                if value_contains_variable(v) {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "PipelineStepInput.persistedOperationId cannot use `$var` (FLOW-004)",
                    ));
                }
                if !matches!(&**v, Value::Null) {
                    let Some(s) = value_as_string(v) else {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "PipelineStepInput.persistedOperationId must be a string literal",
                        ));
                    };
                    persisted_id = Some(s);
                }
            }
            "operation" => {
                if value_contains_variable(v) {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "PipelineStepInput.operation cannot use `$var` (FLOW-004)",
                    ));
                }
                if !matches!(&**v, Value::Null) {
                    let Some(s) = value_as_string(v) else {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "PipelineStepInput.operation must be a string literal",
                        ));
                    };
                    operation = Some(s);
                }
            }
            "delegate" => {
                if !matches!(&**v, Value::Null) {
                    has_delegate = true;
                }
            }
            "variables" => {
                variables = StepVarValue::from_ast_value(v)?;
            }
            "bindings" => {
                for b_val in as_ast_list_elements(v)? {
                    bindings.push(parse_raw_step_binding(b_val)?);
                }
            }
            _ => {}
        }
    }

    let id = id.ok_or_else(|| {
        GapError::new(
            ErrorCode::MissingArgument,
            "PipelineStepInput.id is required",
        )
    })?;
    if id.trim().is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "PipelineStepInput.id must be non-empty (FLOW-002)",
        ));
    }

    let target_count = usize::from(gapql.is_some())
        + usize::from(persisted_id.is_some())
        + usize::from(operation.is_some())
        + usize::from(allow_delegate && has_delegate);

    if target_count != 1 {
        let allowed = if allow_delegate {
            "`gapql`, `persistedOperationId`, `operation`, or `delegate`"
        } else {
            "`gapql`, `persistedOperationId`, or `operation`"
        };
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "step `{id}` must specify exactly one of {allowed}, found {target_count} (FLOW-003)"
            ),
        ));
    }

    if allow_delegate && has_delegate {
        return Ok(None);
    }

    let target = if let Some(q) = gapql {
        if q.trim().is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("step `{id}` `gapql` must be non-empty (FLOW-003)"),
            ));
        }
        StepTargetAst::Gapql(q)
    } else if let Some(raw_pid) = persisted_id {
        let pid = PersistedOperationId::parse(&raw_pid).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "step `{id}` has invalid persistedOperationId `{raw_pid}`: expected 64 hex characters (GQL-061)"
                ),
            )
        })?;
        StepTargetAst::PersistedOperationId(pid)
    } else if let Some(op) = operation {
        let op = op.trim().to_owned();
        if op.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("step `{id}` `operation` must be non-empty (FLOW-003)"),
            ));
        }
        if is_forbidden_nested_operation_name(&op) {
            return Err(GapError::new(
                ErrorCode::OperationNotAllowed,
                format!(
                    "step `{id}` cannot invoke nested `{op}` inside a pipeline (FLOW-002, FLOW-004)"
                ),
            ));
        }
        StepTargetAst::Operation(op)
    } else {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!("step `{id}` has no valid target (FLOW-003)"),
        ));
    };

    Ok(Some(RawPipelineStep {
        id,
        depends_on,
        target,
        variables,
        bindings,
    }))
}

fn parse_raw_pipeline_invocation(
    field_name: &str,
    response_key: String,
    input_val: &apollo_compiler::Node<Value>,
) -> GapResult<RawPipelineInvocation> {
    let Value::Object(entries) = &**input_val else {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "PipelineInput must be an inline input object literal (FLOW-004)",
        ));
    };

    let mut context_id: Option<String> = None;
    let mut fail_fast = false;
    let mut saga = false;
    let mut idempotency_key: Option<String> = None;
    let mut steps_node: Option<&apollo_compiler::Node<Value>> = None;

    for (k, v) in entries {
        if value_contains_variable(v) && k.as_str() != "steps" {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "pipeline structural field `{}` cannot use `$var` (FLOW-004)",
                    k.as_str()
                ),
            ));
        }
        match k.as_str() {
            "contextId" => {
                if !matches!(&**v, Value::Null) {
                    context_id = value_as_string(v);
                }
            }
            "failFast" => {
                if let Value::Boolean(b) = &**v {
                    fail_fast = *b;
                }
            }
            "saga" => {
                if let Value::Boolean(b) = &**v {
                    saga = *b;
                }
            }
            "idempotencyKey" => {
                if !matches!(&**v, Value::Null) {
                    let Some(raw) = value_as_string(v) else {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "MutatingPipelineInput.idempotencyKey must be a string",
                        ));
                    };
                    gap_core::ids::IdempotencyKey::new(&raw).map_err(|_| {
                        GapError::new(
                            ErrorCode::ValidationError,
                            "MutatingPipelineInput.idempotencyKey must be 1..=128 ASCII `[A-Za-z0-9._:-]` chars",
                        )
                    })?;
                    idempotency_key = Some(raw);
                }
            }
            "steps" => {
                steps_node = Some(v);
            }
            _ => {}
        }
    }

    let Some(steps_val) = steps_node else {
        return Err(GapError::new(
            ErrorCode::MissingArgument,
            "PipelineInput.steps is required (FLOW-002)",
        ));
    };

    let step_items = as_ast_list_elements(steps_val)?;
    if step_items.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "PipelineInput.steps must contain at least one step (FLOW-002)",
        ));
    }

    let mut steps = Vec::with_capacity(step_items.len());
    for item in step_items {
        if let Some(step) = parse_raw_pipeline_step(item, false)? {
            steps.push(step);
        }
    }

    let kind = if field_name == "runPipeline" {
        PipelineKind::Mutating {
            saga,
            idempotency_key,
        }
    } else {
        PipelineKind::ReadOnly
    };

    Ok(RawPipelineInvocation {
        kind,
        context_id,
        fail_fast,
        response_key,
        steps,
    })
}

fn validate_dag_topological_waves_raw(
    steps: &[RawPipelineStep],
    max_steps: Option<u32>,
) -> GapResult<Vec<Vec<usize>>> {
    if steps.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "PipelineInput.steps must contain at least one step (FLOW-002)",
        ));
    }
    if let Some(limit) = max_steps
        && steps.len() > limit as usize
    {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!(
                "pipeline step count {} exceeds maximum {limit} (FLOW-002)",
                steps.len()
            ),
        ));
    }

    let mut id_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, step) in steps.iter().enumerate() {
        if id_to_idx.insert(step.id.as_str(), idx).is_some() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("duplicate pipeline step id `{}` (FLOW-002)", step.id),
            ));
        }
    }

    let n = steps.len();
    let mut deps_of: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut explicit_deps_of: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];

    for (idx, step) in steps.iter().enumerate() {
        for dep in &step.depends_on {
            let Some(&dep_idx) = id_to_idx.get(dep.as_str()) else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "step `{}` references unknown dependsOn step `{dep}` (FLOW-002)",
                        step.id
                    ),
                ));
            };
            if dep_idx == idx {
                return Err(GapError::new(
                    ErrorCode::CycleUnbounded,
                    format!("step `{}` cannot depend on itself (FLOW-002)", step.id),
                ));
            }
            explicit_deps_of[idx].insert(dep_idx);
            deps_of[idx].insert(dep_idx);
        }

        let mut seen_to_vars = BTreeSet::new();
        for b in &step.bindings {
            if !seen_to_vars.insert(b.to_var.as_str()) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "step `{}` binds duplicate target variable `${}` (FLOW-003)",
                        step.id, b.to_var
                    ),
                ));
            }
            let Some(&from_idx) = id_to_idx.get(b.from_step.as_str()) else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "step `{}` binding references unknown fromStep `{}` (FLOW-003)",
                        step.id, b.from_step
                    ),
                ));
            };
            if from_idx == idx {
                return Err(GapError::new(
                    ErrorCode::CycleUnbounded,
                    format!(
                        "step `{}` binding cannot reference itself (FLOW-002)",
                        step.id
                    ),
                ));
            }
            deps_of[idx].insert(from_idx);
        }
    }

    // Kahn's algorithm for cycle detection + wave assignment over `deps_of`.
    let mut in_degree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, dep_set) in deps_of.iter().enumerate() {
        in_degree[idx] = dep_set.len();
        for &dep_idx in dep_set {
            dependents[dep_idx].push(idx);
        }
    }

    let mut current_wave: Vec<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
    current_wave.sort_by(|&a, &b| steps[a].id.cmp(&steps[b].id));

    let mut waves: Vec<Vec<usize>> = Vec::new();
    let mut visited_count = 0usize;

    while !current_wave.is_empty() {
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
        waves.push(current_wave);
        next_wave.sort_by(|&a, &b| steps[a].id.cmp(&steps[b].id));
        current_wave = next_wave;
    }

    if visited_count != n {
        return Err(GapError::new(
            ErrorCode::CycleUnbounded,
            "pipeline steps contain a dependency cycle (FLOW-002)",
        ));
    }

    // Verify every binding's `fromStep` is a strict ancestor in explicit `dependsOn` (FLOW-003).
    let mut ancestors: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for wave in &waves {
        for &u in wave {
            let mut anc = BTreeSet::new();
            for &dep in &explicit_deps_of[u] {
                anc.insert(dep);
                let dep_anc = ancestors[dep].clone();
                anc.extend(dep_anc);
            }
            ancestors[u] = anc;
            for b in &steps[u].bindings {
                if let Some(&from_idx) = id_to_idx.get(b.from_step.as_str())
                    && !ancestors[u].contains(&from_idx)
                {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "step `{}` binding fromStep `{}` must be listed in `dependsOn` or its transitive ancestors (FLOW-003)",
                            steps[u].id, b.from_step
                        ),
                    ));
                }
            }
        }
    }

    Ok(waves)
}

/// Validates inline `TaskStepInput` items from `SubmitTaskInput.steps` (`FLOW-001`..`FLOW-004`).
pub fn validate_inline_submit_task_steps(
    steps_val: &apollo_compiler::Node<Value>,
    max_steps: Option<u32>,
) -> GapResult<()> {
    validate_inline_submit_task_steps_with_store(steps_val, max_steps, None, None, None, true, None)
}

/// Promotes variable definitions in `ast_doc` whose names appear in `bound_set` from nullable
/// `T` / `[T]` to non-null `T!` / `[T]!`, clearing any `= null` default value (`FLOW-003`).
pub fn promote_bound_vars_non_null_in_ast(
    ast_doc: &ast::Document,
    bound_set: &BTreeSet<&str>,
) -> ast::Document {
    if bound_set.is_empty() {
        return ast_doc.clone();
    }
    let mut doc = ast_doc.clone();
    for def in &mut doc.definitions {
        if let Definition::OperationDefinition(op_node) = def {
            let op = op_node.make_mut();
            for vd_node in &mut op.variables {
                if bound_set.contains(vd_node.name.as_str()) {
                    let vd = vd_node.make_mut();
                    let promoted_ty = match &*vd.ty {
                        Type::Named(name) => Some(Type::NonNullNamed(name.clone())),
                        Type::List(inner) => Some(Type::NonNullList(inner.clone())),
                        Type::NonNullNamed(_) | Type::NonNullList(_) => None,
                    };
                    if let Some(new_ty) = promoted_ty {
                        vd.ty = new_ty.into();
                        if let Some(ref def_val) = vd.default_value
                            && matches!(&**def_val, Value::Null)
                        {
                            vd.default_value = None;
                        }
                    }
                }
            }
        }
    }
    doc
}

fn validate_ast_doc_allowing_bound_nullability(
    schema: &Valid<Schema>,
    ast: &ast::Document,
    bound_set: &BTreeSet<&str>,
) -> Result<Valid<ExecutableDocument>, Vec<GapError>> {
    let first_err = match ast.to_executable_validate(schema) {
        Ok(valid_doc) => return Ok(valid_doc),
        Err(with_errs) => with_errs,
    };
    if !bound_set.is_empty() {
        let promoted = promote_bound_vars_non_null_in_ast(ast, bound_set);
        match promoted.to_executable_validate(schema) {
            Ok(valid_doc) => return Ok(valid_doc),
            Err(promoted_errs) => {
                let mut errs = Vec::new();
                for diag in promoted_errs.errors.iter() {
                    let json_err = diag.to_json();
                    let code = classify_validation_message(&json_err.message);
                    errs.push(graphql_error_to_gap(code, json_err));
                }
                return Err(errs);
            }
        }
    }
    let mut errs = Vec::new();
    for diag in first_err.errors.iter() {
        let json_err = diag.to_json();
        let code = classify_validation_message(&json_err.message);
        errs.push(graphql_error_to_gap(code, json_err));
    }
    Err(errs)
}

fn check_ast_declared_bindings(
    step_id: &str,
    ast: &ast::Document,
    bindings: &[RawStepBinding],
) -> GapResult<()> {
    if bindings.is_empty() {
        return Ok(());
    }
    let op_vars: BTreeSet<&str> = ast
        .definitions
        .iter()
        .find_map(|d| match d {
            ast::Definition::OperationDefinition(op) => Some(op),
            _ => None,
        })
        .map(|op| op.variables.iter().map(|v| v.name.as_str()).collect())
        .unwrap_or_default();
    for b in bindings {
        if !op_vars.contains(b.to_var.as_str()) {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "submitTask step `{step_id}` binding `toVar: \"{}\"` is not declared in the step operation (FLOW-003, FLOW-004)",
                    b.to_var
                ),
            ));
        }
    }
    Ok(())
}

fn build_submit_task_gapql_validated_step(
    schema: &Valid<Schema>,
    raw: &RawPipelineStep,
    ast: &ast::Document,
    query: &str,
    persisted_id: Option<&PersistedOperationId>,
    bound_set: &BTreeSet<&str>,
) -> GapResult<Option<(ValidatedPipelineStep, BTreeMap<String, Type>)>> {
    let valid_doc = match validate_ast_doc_allowing_bound_nullability(schema, ast, bound_set) {
        Ok(doc) => doc,
        Err(mut errs) => {
            if errs.iter().any(|e| e.code() == ErrorCode::UnknownField) {
                return Ok(None);
            }
            if !errs.is_empty() && errs.iter().all(|e| e.code() == ErrorCode::TypeMismatch) {
                return Err(errs.drain(..).next().unwrap_or_else(|| {
                    GapError::new(ErrorCode::TypeMismatch, "invalid step query variable types")
                }));
            }
            return Ok(None);
        }
    };
    let Some(op) = valid_doc.operations.get(None).ok() else {
        return Ok(None);
    };
    let mut declared_vars: BTreeMap<String, Type> = BTreeMap::new();
    if let Some(ast_op) = ast.definitions.iter().find_map(|d| match d {
        Definition::OperationDefinition(op_def) => Some(op_def),
        _ => None,
    }) {
        for vd in &ast_op.variables {
            declared_vars.insert(vd.name.as_str().to_owned(), (*vd.ty).clone());
        }
    } else {
        for vd in &op.variables {
            declared_vars.insert(vd.name.as_str().to_owned(), (*vd.ty).clone());
        }
    }
    let is_mutation = op.operation_type == OperationType::Mutation;
    let operation_name = op.name.as_ref().map(|n| n.as_str().to_owned());
    let validated = ValidatedOperation {
        document: valid_doc,
        operation_name,
        coerced_variables: Valid::assume_valid(JsonMap::new()),
    };
    let target = match persisted_id {
        Some(pid) => ValidatedStepTarget::Persisted {
            id: pid.clone(),
            query: query.to_owned(),
            validated,
        },
        None => ValidatedStepTarget::Gapql {
            query: query.to_owned(),
            validated,
        },
    };
    let bindings = raw
        .bindings
        .iter()
        .map(|b| ValidatedStepBinding {
            from_step: b.from_step.clone(),
            path: b.path.clone(),
            to_var: b.to_var.clone(),
            to_var_type: declared_vars
                .get(b.to_var.as_str())
                .map(ToString::to_string),
            mode: b.mode,
            on_missing: b.on_missing,
        })
        .collect();
    Ok(Some((
        ValidatedPipelineStep {
            id: raw.id.clone(),
            depends_on: raw.depends_on.clone(),
            target,
            variables: raw.variables.clone(),
            bindings,
            is_mutation,
        },
        declared_vars,
    )))
}

#[allow(clippy::too_many_arguments)]
fn validate_inline_submit_task_steps_with_store(
    steps_val: &apollo_compiler::Node<Value>,
    max_steps: Option<u32>,
    persisted_store: Option<&dyn PersistedOperationStore>,
    projected_schema: Option<&Valid<Schema>>,
    outer_coerced_vars: Option<&JsonMap>,
    validate_step_semantics: bool,
    limits: Option<&LimitsConfig>,
) -> GapResult<()> {
    let items = as_ast_list_elements(steps_val)?;
    if items.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "SubmitTaskInput.steps must contain at least one step",
        ));
    }
    if let Some(limit) = max_steps
        && items.len() > limit as usize
    {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!("task step count {} exceeds maximum {limit}", items.len()),
        ));
    }

    let mut id_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    let mut parsed_steps = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        // Extract id even if target is `delegate` so DAG checks cover all task steps.
        let Value::Object(entries) = &***item else {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "TaskStepInput must be an input object literal",
            ));
        };
        let mut step_id = String::new();
        for (k, v) in entries {
            if k.as_str() == "id"
                && let Some(s) = value_as_string(v)
            {
                step_id = s;
            }
        }
        if step_id.trim().is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "TaskStepInput.id must be non-empty",
            ));
        }
        if id_to_idx.insert(step_id.clone(), idx).is_some() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("duplicate TaskStepInput.id `{step_id}`"),
            ));
        }
        let maybe_raw = parse_raw_pipeline_step(item, true)?;
        parsed_steps.push((step_id, entries, maybe_raw));
    }

    let n = parsed_steps.len();
    let mut in_degree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, (step_id, entries, maybe_raw)) in parsed_steps.iter().enumerate() {
        let mut deps = BTreeSet::new();
        if let Some(raw) = maybe_raw {
            for dep in &raw.depends_on {
                let Some(&dep_idx) = id_to_idx.get(dep) else {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("task step `{step_id}` references unknown dependsOn `{dep}`"),
                    ));
                };
                if dep_idx == idx {
                    return Err(GapError::new(
                        ErrorCode::CycleUnbounded,
                        format!("task step `{step_id}` cannot depend on itself"),
                    ));
                }
                deps.insert(dep_idx);
            }
            for b in &raw.bindings {
                let Some(&from_idx) = id_to_idx.get(&b.from_step) else {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "task step `{step_id}` binding references unknown fromStep `{}`",
                            b.from_step
                        ),
                    ));
                };
                if from_idx == idx {
                    return Err(GapError::new(
                        ErrorCode::CycleUnbounded,
                        format!("task step `{step_id}` binding cannot reference itself"),
                    ));
                }
                deps.insert(from_idx);
            }
        } else {
            // `delegate` step: still inspect dependsOn / bindings.
            for (k, v) in *entries {
                if k.as_str() == "dependsOn" {
                    for dep_val in as_ast_list_elements(v)? {
                        if let Some(dep) = value_as_string(dep_val) {
                            let Some(&dep_idx) = id_to_idx.get(&dep) else {
                                return Err(GapError::new(
                                    ErrorCode::ValidationError,
                                    format!(
                                        "task step `{step_id}` references unknown dependsOn `{dep}`"
                                    ),
                                ));
                            };
                            if dep_idx == idx {
                                return Err(GapError::new(
                                    ErrorCode::CycleUnbounded,
                                    format!("task step `{step_id}` cannot depend on itself"),
                                ));
                            }
                            deps.insert(dep_idx);
                        }
                    }
                } else if k.as_str() == "bindings" {
                    for b_val in as_ast_list_elements(v)? {
                        let b = parse_raw_step_binding(b_val)?;
                        let Some(&from_idx) = id_to_idx.get(&b.from_step) else {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "task step `{step_id}` binding references unknown fromStep `{}`",
                                    b.from_step
                                ),
                            ));
                        };
                        deps.insert(from_idx);
                    }
                }
            }
        }

        in_degree[idx] = deps.len();
        for dep_idx in deps {
            dependents[dep_idx].push(idx);
        }
    }

    let mut q: VecDeque<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
    let mut topo_order: Vec<usize> = Vec::with_capacity(n);
    while let Some(u) = q.pop_front() {
        topo_order.push(u);
        for &v in &dependents[u] {
            in_degree[v] = in_degree[v].saturating_sub(1);
            if in_degree[v] == 0 {
                q.push_back(v);
            }
        }
    }
    if topo_order.len() != n {
        return Err(GapError::new(
            ErrorCode::CycleUnbounded,
            "task steps contain a dependency cycle",
        ));
    }

    let mut validated_steps: Vec<Option<ValidatedPipelineStep>> = vec![None; n];
    for idx in topo_order {
        let (_step_id, _entries, maybe_raw) = &parsed_steps[idx];
        let Some(raw) = maybe_raw else {
            continue;
        };
        let mut declared_vars: BTreeMap<String, Type> = BTreeMap::new();
        let mut validated_step_opt: Option<ValidatedPipelineStep> = None;
        match &raw.target {
            StepTargetAst::Gapql(q_doc) => {
                if let Some(lim) = limits {
                    crate::limits::check_request_body_size(q_doc.as_bytes(), lim)?;
                }
                let ast =
                    parse_executable_ast(q_doc, "task_step.graphql").map_err(|mut errs| {
                        errs.pop().unwrap_or_else(|| {
                            GapError::new(ErrorCode::ParseError, "invalid task step gapql")
                        })
                    })?;
                if let Some(lim) = limits {
                    let empty = JsonMap::new();
                    let resolved_v = raw
                        .variables
                        .resolve(outer_coerced_vars.unwrap_or(&empty))?;
                    crate::limits::check_ast_with_vars_pre_validation_limits_at_depth_opts(
                        &ast,
                        resolved_v.as_object(),
                        lim,
                        1,
                        false,
                    )?;
                }
                check_ast_for_nested_pipeline_or_task(&ast)?;
                if validate_step_semantics {
                    let bound_set: BTreeSet<&str> =
                        raw.bindings.iter().map(|b| b.to_var.as_str()).collect();
                    check_dynamic_space_binding_ast(&ast, &bound_set)?;
                    check_ast_declared_bindings(&raw.id, &ast, &raw.bindings)?;
                    if let Some(schema) = projected_schema
                        && let Some((vstep, decls)) = build_submit_task_gapql_validated_step(
                            schema, raw, &ast, q_doc, None, &bound_set,
                        )?
                    {
                        if let Some(outer_vars) = outer_coerced_vars
                            && let ValidatedStepTarget::Gapql { ref validated, .. } = vstep.target
                        {
                            let resolved_vars = raw.variables.resolve(outer_vars)?;
                            validate_executable_step_variables_json(
                                schema,
                                &raw.id,
                                &validated.document,
                                &bound_set,
                                &resolved_vars,
                            )
                            .map_err(|mut errs| {
                                errs.drain(..).next().unwrap_or_else(|| {
                                    GapError::new(ErrorCode::TypeMismatch, "invalid step variables")
                                })
                            })?;
                        }
                        declared_vars = decls;
                        validated_step_opt = Some(vstep);
                    }
                }
            }
            StepTargetAst::PersistedOperationId(pid) => {
                if let Some(store) = persisted_store
                    && let Some(doc_text) = store.get_document(pid)
                {
                    if let Some(lim) = limits {
                        crate::limits::check_request_body_size(doc_text.as_bytes(), lim)?;
                        let ast = parse_executable_ast(&doc_text, "task_step_persisted.graphql")
                            .map_err(|mut errs| {
                                errs.pop().unwrap_or_else(|| {
                                    GapError::new(
                                        ErrorCode::ParseError,
                                        "invalid persisted task step document",
                                    )
                                })
                            })?;
                        check_executable_incremental_directives(&ast, false)?;
                        let empty = JsonMap::new();
                        let resolved_v = raw
                            .variables
                            .resolve(outer_coerced_vars.unwrap_or(&empty))?;
                        crate::limits::check_ast_with_vars_pre_validation_limits_at_depth_opts(
                            &ast,
                            resolved_v.as_object(),
                            lim,
                            1,
                            false,
                        )?;
                    }
                    if validate_step_semantics {
                        let ast = parse_executable_ast(&doc_text, "task_step_persisted.graphql")
                            .map_err(|mut errs| {
                                errs.pop().unwrap_or_else(|| {
                                    GapError::new(
                                        ErrorCode::ParseError,
                                        "invalid persisted task step document",
                                    )
                                })
                            })?;
                        let bound_set: BTreeSet<&str> =
                            raw.bindings.iter().map(|b| b.to_var.as_str()).collect();
                        if let Some(schema) = projected_schema {
                            if let Some((vstep, decls)) = build_submit_task_gapql_validated_step(
                                schema,
                                raw,
                                &ast,
                                &doc_text,
                                Some(pid),
                                &bound_set,
                            )? {
                                check_ast_for_nested_pipeline_or_task(&ast)?;
                                check_dynamic_space_binding_ast(&ast, &bound_set)?;
                                check_ast_declared_bindings(&raw.id, &ast, &raw.bindings)?;
                                if let Some(outer_vars) = outer_coerced_vars
                                    && let ValidatedStepTarget::Persisted { ref validated, .. } =
                                        vstep.target
                                {
                                    let resolved_vars = raw.variables.resolve(outer_vars)?;
                                    validate_executable_step_variables_json(
                                        schema,
                                        &raw.id,
                                        &validated.document,
                                        &bound_set,
                                        &resolved_vars,
                                    )
                                    .map_err(|mut errs| {
                                        errs.drain(..).next().unwrap_or_else(|| {
                                            GapError::new(
                                                ErrorCode::TypeMismatch,
                                                "invalid step variables",
                                            )
                                        })
                                    })?;
                                }
                                declared_vars = decls;
                                validated_step_opt = Some(vstep);
                            }
                        } else {
                            check_ast_for_nested_pipeline_or_task(&ast)?;
                            check_dynamic_space_binding_ast(&ast, &bound_set)?;
                            check_ast_declared_bindings(&raw.id, &ast, &raw.bindings)?;
                        }
                    }
                }
            }
            StepTargetAst::Operation(op_name) => {
                let op_name = op_name.trim();
                if is_forbidden_nested_operation_name(op_name) {
                    return Err(GapError::new(
                        ErrorCode::OperationNotAllowed,
                        format!(
                            "nested `{op_name}` inside a submitTask step is forbidden (FLOW-002, FLOW-004)"
                        ),
                    ));
                }
                if validate_step_semantics {
                    if is_vector_routing_op_name(op_name)
                        && let Some(b) = raw
                            .bindings
                            .iter()
                            .find(|b| matches!(b.to_var.as_str(), "space" | "input"))
                    {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "dynamic step output binding into `{op_name}.{}` via `${}` is forbidden (FLOW-002, VEC-008)",
                                b.to_var, b.to_var
                            ),
                        ));
                    }
                    if let Some(schema) = projected_schema {
                        let Some((root_field, is_mut, field_def)) =
                            resolve_named_operation_field(schema, op_name)
                        else {
                            return Err(GapError::new(
                                ErrorCode::UnknownField,
                                format!(
                                    "submitTask step `{}` references unknown or hidden operation `{op_name}`",
                                    raw.id
                                ),
                            ));
                        };
                        for arg_def in &field_def.arguments {
                            declared_vars
                                .insert(arg_def.name.as_str().to_owned(), (*arg_def.ty).clone());
                        }
                        let mut bound_set = BTreeSet::new();
                        for b in &raw.bindings {
                            if !declared_vars.contains_key(b.to_var.as_str()) {
                                return Err(GapError::new(
                                    ErrorCode::ValidationError,
                                    format!(
                                        "submitTask step `{}` binding references undeclared argument `${}` on operation `{op_name}` (FLOW-003, FLOW-004)",
                                        raw.id, b.to_var
                                    ),
                                ));
                            }
                            bound_set.insert(b.to_var.as_str());
                        }
                        if let Some(outer_vars) = outer_coerced_vars {
                            validate_operation_step_variables(
                                schema,
                                &raw.id,
                                op_name,
                                is_mut,
                                field_def,
                                &declared_vars,
                                &bound_set,
                                &raw.variables,
                                outer_vars,
                            )
                            .map_err(|mut errs| {
                                errs.drain(..).next().unwrap_or_else(|| {
                                    GapError::new(
                                        ErrorCode::ValidationError,
                                        "invalid step variables",
                                    )
                                })
                            })?;
                        }
                        let validated_bindings = raw
                            .bindings
                            .iter()
                            .map(|b| ValidatedStepBinding {
                                from_step: b.from_step.clone(),
                                path: b.path.clone(),
                                to_var: b.to_var.clone(),
                                to_var_type: declared_vars
                                    .get(b.to_var.as_str())
                                    .map(ToString::to_string),
                                mode: b.mode,
                                on_missing: b.on_missing,
                            })
                            .collect();
                        validated_step_opt = Some(ValidatedPipelineStep {
                            id: raw.id.clone(),
                            depends_on: raw.depends_on.clone(),
                            target: ValidatedStepTarget::Operation {
                                name: op_name.to_owned(),
                                root_field,
                                is_mutation: is_mut,
                                output_type: field_def.ty.to_string(),
                            },
                            variables: raw.variables.clone(),
                            bindings: validated_bindings,
                            is_mutation: is_mut,
                        });
                    }
                }
            }
        }

        if validate_step_semantics && let Some(schema) = projected_schema {
            for b in &raw.bindings {
                if let Some(to_var_ty) = declared_vars.get(b.to_var.as_str())
                    && let Some(&prod_idx) = id_to_idx.get(&b.from_step)
                    && let Some(Some(producer)) = validated_steps.get(prod_idx)
                {
                    check_static_binding_compatibility(schema, &raw.id, b, producer, to_var_ty)?;
                }
            }
        }

        validated_steps[idx] = validated_step_opt;
    }

    Ok(())
}

/// Validates a `StepBindingInput` tuple supplied dynamically (e.g., via `$in: SubmitTaskInput!`
/// in `gap-exec`) (`FLOW-003`).
pub fn validate_task_step_bindings(
    step_id: &str,
    from_step: &str,
    path: &str,
    to_var: &str,
) -> GapResult<SafeJsonPointer> {
    if step_id.trim().is_empty() || from_step.trim().is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "task step binding requires non-empty step and fromStep identifiers",
        ));
    }
    if step_id == from_step {
        return Err(GapError::new(
            ErrorCode::CycleUnbounded,
            format!("task step `{step_id}` binding cannot reference itself"),
        ));
    }
    if !is_valid_graphql_identifier(to_var) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!("invalid binding target variable `{to_var}` (FLOW-003)"),
        ));
    }
    SafeJsonPointer::parse(path)
}

/// Checks `OperationMode::Hybrid` pipeline rules on an unregistered AST document (`GQL-060`,
/// `FLOW-004`).
///
/// Returns:
/// - `Ok(true)` if the document uses only `gap.pipeline` and/or `gap.runPipeline` (no `submitTask`,
///   `cancelTask`, or other mutations) and has no inline `gapql` mutations inside `runPipeline` steps
///   (allowing downstream `PersistedOperationStore` step lookup to emit
///   `GAP_PERSISTED_OPERATION_NOT_FOUND` for unregistered step hashes).
/// - `Ok(false)` if the document contains non-pipeline mutations or `submitTask` (which caller
///   rejects with `GAP_OPERATION_NOT_ALLOWED`).
/// - `Err(GapError)` if `runPipeline` contains an inline `gapql` mutation (`GAP_OPERATION_NOT_ALLOWED`)
///   or invalid pipeline AST.
pub(crate) fn check_hybrid_pipeline_operation_mode(ast_doc: &ast::Document) -> GapResult<bool> {
    let mut saw_run_pipeline = false;
    let mut saw_other_mutation_or_task = false;
    let mut inline_gapqls: Vec<(String, bool)> = Vec::new();

    for def in &ast_doc.definitions {
        match def {
            Definition::OperationDefinition(op) => {
                inspect_selections_for_hybrid(
                    AstContext::RootOp(op.operation_type),
                    &op.selection_set,
                    &mut saw_run_pipeline,
                    &mut saw_other_mutation_or_task,
                    &mut inline_gapqls,
                )?;
            }
            Definition::FragmentDefinition(frag) => {
                let ctx = match frag.type_condition.as_str() {
                    "GapQuery" => Some(AstContext::GapNamespace(OperationType::Query)),
                    "GapMutation" => Some(AstContext::GapNamespace(OperationType::Mutation)),
                    "Query" => Some(AstContext::RootOp(OperationType::Query)),
                    "Mutation" => Some(AstContext::RootOp(OperationType::Mutation)),
                    _ => None,
                };
                if let Some(frag_ctx) = ctx {
                    inspect_selections_for_hybrid(
                        frag_ctx,
                        &frag.selection_set,
                        &mut saw_run_pipeline,
                        &mut saw_other_mutation_or_task,
                        &mut inline_gapqls,
                    )?;
                }
            }
            _ => {}
        }
    }

    if saw_other_mutation_or_task || !saw_run_pipeline {
        return Ok(false);
    }

    for (raw_gapql, is_run_pipeline) in inline_gapqls {
        if is_run_pipeline
            && let Ok(step_ast) = parse_executable_ast(&raw_gapql, "hybrid_step.graphql")
            && crate::persisted::ast_contains_mutation_or_task_submission_pub(&step_ast)
        {
            return Err(GapError::new(
                ErrorCode::OperationNotAllowed,
                "operation rejected: `hybrid` mode forbids inline mutation `gapql` in `runPipeline`; use a registered `persistedOperationId` (GQL-060, FLOW-004)",
            ));
        }
    }

    Ok(true)
}

fn inspect_selections_for_hybrid(
    ctx: AstContext,
    selections: &[Selection],
    saw_run_pipeline: &mut bool,
    saw_other_mutation_or_task: &mut bool,
    inline_gapqls: &mut Vec<(String, bool)>,
) -> GapResult<()> {
    for sel in selections {
        match sel {
            Selection::Field(field) => {
                let fname = field.name.as_str();
                match ctx {
                    AstContext::RootOp(OperationType::Mutation) => {
                        if fname == "gap" {
                            inspect_selections_for_hybrid(
                                AstContext::GapNamespace(OperationType::Mutation),
                                &field.selection_set,
                                saw_run_pipeline,
                                saw_other_mutation_or_task,
                                inline_gapqls,
                            )?;
                        } else {
                            *saw_other_mutation_or_task = true;
                        }
                    }
                    AstContext::RootOp(op_ty) => {
                        if fname == "gap" {
                            inspect_selections_for_hybrid(
                                AstContext::GapNamespace(op_ty),
                                &field.selection_set,
                                saw_run_pipeline,
                                saw_other_mutation_or_task,
                                inline_gapqls,
                            )?;
                        }
                    }
                    AstContext::GapNamespace(OperationType::Mutation) => {
                        if fname == "runPipeline" {
                            *saw_run_pipeline = true;
                            if let Some(input_arg) =
                                field.arguments.iter().find(|a| a.name.as_str() == "input")
                            {
                                // Ensure structural fields are inline; collect inline `gapql` strings.
                                if value_contains_variable(&input_arg.value) {
                                    // Structural `$var` check will reject with ValidationError, or check steps:
                                    if let Value::Object(entries) = &*input_arg.value
                                        && let Some((_, steps_val)) =
                                            entries.iter().find(|(k, _)| k.as_str() == "steps")
                                        && let Ok(step_items) = as_ast_list_elements(steps_val)
                                    {
                                        collect_step_gapqls(&step_items, true, inline_gapqls);
                                    }
                                } else if let Ok(inv) = parse_raw_pipeline_invocation(
                                    fname,
                                    fname.to_owned(),
                                    &input_arg.value,
                                ) {
                                    for step in inv.steps {
                                        if let StepTargetAst::Gapql(q) = step.target {
                                            inline_gapqls.push((q, true));
                                        }
                                    }
                                }
                            }
                        } else {
                            *saw_other_mutation_or_task = true;
                        }
                    }
                    AstContext::GapNamespace(OperationType::Query) => {
                        if fname == "submitTask" {
                            *saw_other_mutation_or_task = true;
                        }
                    }
                    AstContext::GapNamespace(OperationType::Subscription) => {
                        *saw_other_mutation_or_task = true;
                    }
                }
            }
            Selection::InlineFragment(inline) => {
                let next_ctx = match inline.type_condition.as_ref().map(Name::as_str) {
                    Some("GapQuery") => AstContext::GapNamespace(OperationType::Query),
                    Some("GapMutation") => AstContext::GapNamespace(OperationType::Mutation),
                    Some("Mutation") => AstContext::RootOp(OperationType::Mutation),
                    Some("Query") => AstContext::RootOp(OperationType::Query),
                    _ => ctx,
                };
                inspect_selections_for_hybrid(
                    next_ctx,
                    &inline.selection_set,
                    saw_run_pipeline,
                    saw_other_mutation_or_task,
                    inline_gapqls,
                )?;
            }
            Selection::FragmentSpread(_) => {}
        }
    }
    Ok(())
}

fn collect_step_gapqls(
    step_items: &[&apollo_compiler::Node<Value>],
    is_run_pipeline: bool,
    out: &mut Vec<(String, bool)>,
) {
    for item in step_items {
        if let Value::Object(entries) = &***item {
            for (k, v) in entries {
                if k.as_str() == "gapql"
                    && let Some(q) = value_as_string(v)
                {
                    out.push((q, is_run_pipeline));
                }
            }
        }
    }
}

/// Checks `limits.max_pipeline_steps` and inner `gapql` / `persistedOperationId` pre-validation
/// limits for `GapQuery.pipeline`, `GapMutation.runPipeline`, and `GapMutation.submitTask` inside
/// `op` using `coerced_vars` and optional `persisted_store` (`FLOW-002`, `GQL-040`).
pub(crate) fn check_pipeline_ast_limits_in_op_with_vars(
    doc: &ExecutableDocument,
    op: &executable::Operation,
    coerced_vars: Option<&JsonMap>,
    persisted_store: Option<&dyn PersistedOperationStore>,
    limits: &LimitsConfig,
) -> GapResult<()> {
    let mut visited_tasks = BTreeSet::new();
    validate_inline_submit_tasks_in_exec(
        doc,
        op.object_type().as_str(),
        &op.selection_set.selections,
        &mut visited_tasks,
        Some(limits.max_pipeline_steps),
        persisted_store,
        None,
        coerced_vars,
        false,
        Some(limits),
    )?;
    let raw_pipelines = extract_raw_pipelines_from_exec(doc, op, coerced_vars)?;
    let empty_vars = JsonMap::new();
    for raw in raw_pipelines {
        if raw.steps.len() > limits.max_pipeline_steps as usize {
            return Err(GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "pipeline step count {} exceeds maximum {} (FLOW-002)",
                    raw.steps.len(),
                    limits.max_pipeline_steps
                ),
            ));
        }
        for step in &raw.steps {
            let doc_text_owned = match &step.target {
                StepTargetAst::Gapql(query) => Some(query.clone()),
                StepTargetAst::PersistedOperationId(pid) => {
                    persisted_store.and_then(|store| store.get_document(pid))
                }
                StepTargetAst::Operation(_) => None,
            };
            if let Some(ref query) = doc_text_owned {
                crate::limits::check_request_body_size(query.as_bytes(), limits)?;
                let ast =
                    parse_executable_ast(query, "pipeline_step.graphql").map_err(|mut e| {
                        e.pop().unwrap_or_else(|| {
                            GapError::new(ErrorCode::ParseError, "invalid step gapql")
                        })
                    })?;
                check_executable_incremental_directives(&ast, false)?;
                let step_vars_val = step
                    .variables
                    .resolve(coerced_vars.unwrap_or(&empty_vars))?;
                crate::limits::check_ast_with_vars_pre_validation_limits_at_depth_opts(
                    &ast,
                    step_vars_val.as_object(),
                    limits,
                    1,
                    false,
                )?;
            }
        }
    }
    Ok(())
}

pub(crate) fn exec_selection_directives_included(
    directives: &executable::DirectiveList,
    vars: &JsonMap,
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
            .and_then(|a| match &*a.value {
                Value::Boolean(b) => Some(*b),
                Value::Variable(v) => vars.get(v.as_str()).and_then(JsonValue::as_bool),
                _ => None,
            });
        match (name, cond) {
            ("include", Some(false)) => return false,
            ("skip", Some(true)) => return false,
            _ => {}
        }
    }
    true
}

fn extract_raw_pipelines_from_exec(
    doc: &ExecutableDocument,
    op: &executable::Operation,
    coerced_vars: Option<&JsonMap>,
) -> GapResult<Vec<RawPipelineInvocation>> {
    let mut out = Vec::new();
    let mut visited = BTreeSet::new();
    let mut expanded = 0_u64;
    collect_exec_pipelines(
        doc,
        op.object_type().as_str(),
        &op.selection_set.selections,
        coerced_vars,
        &mut visited,
        &mut expanded,
        &mut out,
    )?;
    Ok(out)
}

fn collect_exec_pipelines(
    doc: &ExecutableDocument,
    parent_type: &str,
    selections: &[executable::Selection],
    coerced_vars: Option<&JsonMap>,
    visited_frags: &mut BTreeSet<String>,
    expanded: &mut u64,
    out: &mut Vec<RawPipelineInvocation>,
) -> GapResult<()> {
    for sel in selections {
        match sel {
            executable::Selection::Field(field) => {
                if !visited_frags.is_empty() {
                    *expanded = expanded.saturating_add(1);
                    if *expanded > crate::limits::MAX_EXPANDED_FIELDS {
                        return Err(GapError::new(
                            ErrorCode::ComplexityExceeded,
                            format!(
                                "expanded field count exceeds maximum {}",
                                crate::limits::MAX_EXPANDED_FIELDS
                            ),
                        ));
                    }
                }
                if let Some(vars) = coerced_vars
                    && !exec_selection_directives_included(&field.directives, vars)
                {
                    continue;
                }
                let fname = field.name.as_str();
                if (parent_type == "GapQuery" && fname == "pipeline")
                    || (parent_type == "GapMutation" && fname == "runPipeline")
                {
                    let input_arg = field
                        .arguments
                        .iter()
                        .find(|a| a.name.as_str() == "input")
                        .ok_or_else(|| {
                            GapError::new(
                                ErrorCode::MissingArgument,
                                format!("`{parent_type}.{fname}` requires `input`"),
                            )
                        })?;
                    let response_key = field
                        .alias
                        .as_ref()
                        .map_or_else(|| fname.to_owned(), |a| a.as_str().to_owned());
                    out.push(parse_raw_pipeline_invocation(
                        fname,
                        response_key,
                        &input_arg.value,
                    )?);
                } else {
                    let next_parent = field.definition.ty.inner_named_type().as_str();
                    if matches!(next_parent, "GapQuery" | "GapMutation") {
                        collect_exec_pipelines(
                            doc,
                            next_parent,
                            &field.selection_set.selections,
                            coerced_vars,
                            visited_frags,
                            expanded,
                            out,
                        )?;
                    }
                }
            }
            executable::Selection::InlineFragment(inline) => {
                if let Some(vars) = coerced_vars
                    && !exec_selection_directives_included(&inline.directives, vars)
                {
                    continue;
                }
                let next_parent = inline
                    .type_condition
                    .as_ref()
                    .map_or(parent_type, Name::as_str);
                collect_exec_pipelines(
                    doc,
                    next_parent,
                    &inline.selection_set.selections,
                    coerced_vars,
                    visited_frags,
                    expanded,
                    out,
                )?;
            }
            executable::Selection::FragmentSpread(spread) => {
                if let Some(vars) = coerced_vars
                    && !exec_selection_directives_included(&spread.directives, vars)
                {
                    continue;
                }
                let key = spread.fragment_name.as_str().to_owned();
                if visited_frags.insert(key)
                    && let Some(frag) = doc.fragments.get(&spread.fragment_name)
                    && coerced_vars.is_none_or(|vars| {
                        exec_selection_directives_included(&frag.directives, vars)
                    })
                {
                    collect_exec_pipelines(
                        doc,
                        frag.type_condition().as_str(),
                        &frag.selection_set.selections,
                        coerced_vars,
                        visited_frags,
                        expanded,
                        out,
                    )?;
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_inline_submit_tasks_in_exec(
    doc: &ExecutableDocument,
    parent_type: &str,
    selections: &[executable::Selection],
    visited_frags: &mut BTreeSet<String>,
    max_steps: Option<u32>,
    persisted_store: Option<&dyn PersistedOperationStore>,
    projected_schema: Option<&Valid<Schema>>,
    outer_coerced_vars: Option<&JsonMap>,
    validate_step_semantics: bool,
    limits: Option<&LimitsConfig>,
) -> GapResult<()> {
    for sel in selections {
        match sel {
            executable::Selection::Field(field) => {
                if let Some(vars) = outer_coerced_vars
                    && !exec_selection_directives_included(&field.directives, vars)
                {
                    continue;
                }
                let fname = field.name.as_str();
                if parent_type == "GapMutation"
                    && fname == "submitTask"
                    && let Some(input_arg) =
                        field.arguments.iter().find(|a| a.name.as_str() == "input")
                {
                    let Value::Object(entries) = &*input_arg.value else {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "submitTask `input` must be an inline object literal, not a variable (`FLOW-004`)",
                        ));
                    };
                    for (k, v) in entries {
                        if k.as_str() == "steps" {
                            validate_inline_submit_task_steps_with_store(
                                v,
                                max_steps,
                                persisted_store,
                                projected_schema,
                                outer_coerced_vars,
                                validate_step_semantics,
                                limits,
                            )?;
                        }
                    }
                } else {
                    let next_parent = field.definition.ty.inner_named_type().as_str();
                    if matches!(next_parent, "GapMutation") {
                        validate_inline_submit_tasks_in_exec(
                            doc,
                            next_parent,
                            &field.selection_set.selections,
                            visited_frags,
                            max_steps,
                            persisted_store,
                            projected_schema,
                            outer_coerced_vars,
                            validate_step_semantics,
                            limits,
                        )?;
                    }
                }
            }
            executable::Selection::InlineFragment(inline) => {
                if let Some(vars) = outer_coerced_vars
                    && !exec_selection_directives_included(&inline.directives, vars)
                {
                    continue;
                }
                let next_parent = inline
                    .type_condition
                    .as_ref()
                    .map_or(parent_type, Name::as_str);
                validate_inline_submit_tasks_in_exec(
                    doc,
                    next_parent,
                    &inline.selection_set.selections,
                    visited_frags,
                    max_steps,
                    persisted_store,
                    projected_schema,
                    outer_coerced_vars,
                    validate_step_semantics,
                    limits,
                )?;
            }
            executable::Selection::FragmentSpread(spread) => {
                if let Some(vars) = outer_coerced_vars
                    && !exec_selection_directives_included(&spread.directives, vars)
                {
                    continue;
                }
                let key = spread.fragment_name.as_str().to_owned();
                if visited_frags.insert(key)
                    && let Some(frag) = doc.fragments.get(&spread.fragment_name)
                    && outer_coerced_vars.is_none_or(|vars| {
                        exec_selection_directives_included(&frag.directives, vars)
                    })
                {
                    validate_inline_submit_tasks_in_exec(
                        doc,
                        frag.type_condition().as_str(),
                        &frag.selection_set.selections,
                        visited_frags,
                        max_steps,
                        persisted_store,
                        projected_schema,
                        outer_coerced_vars,
                        validate_step_semantics,
                        limits,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn is_vector_routing_field(name: &str) -> bool {
    matches!(
        name,
        "searchVectors" | "searchByText" | "getPoints" | "upsertPoints" | "deletePoints"
    ) || name.ends_with("_searchVectors")
        || name.ends_with("_searchByText")
        || name.ends_with("_getPoints")
        || name.ends_with("_upsertPoints")
        || name.ends_with("_deletePoints")
}

/// Returns `true` when `op_name` (qualified `branch.op`, underscored `branch_op`, or bare field)
/// targets a vector routing operation whose `space` / `input.space` must be statically bound
/// (`FLOW-002`, `VEC-008`).
#[must_use]
pub fn is_vector_routing_op_name(op_name: &str) -> bool {
    let trimmed = op_name.trim();
    is_vector_routing_field(trimmed)
        || trimmed
            .split_once('.')
            .is_some_and(|(_, suffix)| is_vector_routing_field(suffix))
}

/// Rejects dynamic step-output variable bindings into vector `space` or `input` arguments in an
/// unvalidated GraphQL AST document (`FLOW-002`, `VEC-008`).
///
/// # Errors
///
/// Returns [`GapError`] (`ErrorCode::ValidationError`) if any variable in `bound_vars` is bound
/// into `space`, `input`, or `input.space` on a vector routing field.
pub fn check_dynamic_space_binding_ast(
    doc: &ast::Document,
    bound_vars: &BTreeSet<&str>,
) -> GapResult<()> {
    if bound_vars.is_empty() {
        return Ok(());
    }
    let mut fragments: BTreeMap<&str, &ast::FragmentDefinition> = BTreeMap::new();
    for def in &doc.definitions {
        if let Definition::FragmentDefinition(frag) = def {
            fragments.insert(frag.name.as_str(), frag);
        }
    }
    let mut visited_frags = BTreeSet::new();
    for def in &doc.definitions {
        if let Definition::OperationDefinition(op) = def {
            check_dynamic_space_binding_ast_selections(
                &fragments,
                &op.selection_set,
                bound_vars,
                &mut visited_frags,
            )?;
        }
    }
    Ok(())
}

fn check_dynamic_space_binding_ast_selections(
    fragments: &BTreeMap<&str, &ast::FragmentDefinition>,
    selections: &[Selection],
    bound_vars: &BTreeSet<&str>,
    visited_frags: &mut BTreeSet<String>,
) -> GapResult<()> {
    for sel in selections {
        match sel {
            Selection::Field(field) => {
                let fname = field.name.as_str();
                if is_vector_routing_field(fname) {
                    for arg in &field.arguments {
                        let aname = arg.name.as_str();
                        if aname == "space"
                            && let Value::Variable(v) = &*arg.value
                            && bound_vars.contains(v.as_str())
                        {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "dynamic step output binding into `{fname}.space` via `${v}` is forbidden (FLOW-002, VEC-008)"
                                ),
                            ));
                        }
                        if aname == "input" {
                            match &*arg.value {
                                Value::Variable(v) if bound_vars.contains(v.as_str()) => {
                                    return Err(GapError::new(
                                        ErrorCode::ValidationError,
                                        format!(
                                            "dynamic step output binding into `{fname}.input` via `${v}` is forbidden (FLOW-002, VEC-008)"
                                        ),
                                    ));
                                }
                                Value::Object(entries) => {
                                    for (fk, fv) in entries {
                                        if fk.as_str() == "space"
                                            && value_contains_variable(fv)
                                            && let Value::Variable(v) = &**fv
                                            && bound_vars.contains(v.as_str())
                                        {
                                            return Err(GapError::new(
                                                ErrorCode::ValidationError,
                                                format!(
                                                    "dynamic step output binding into `{fname}.input.space` via `${v}` is forbidden (FLOW-002, VEC-008)"
                                                ),
                                            ));
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                check_dynamic_space_binding_ast_selections(
                    fragments,
                    &field.selection_set,
                    bound_vars,
                    visited_frags,
                )?;
            }
            Selection::InlineFragment(inline) => {
                check_dynamic_space_binding_ast_selections(
                    fragments,
                    &inline.selection_set,
                    bound_vars,
                    visited_frags,
                )?;
            }
            Selection::FragmentSpread(spread) => {
                let key = spread.fragment_name.as_str().to_owned();
                if visited_frags.insert(key)
                    && let Some(frag) = fragments.get(spread.fragment_name.as_str())
                {
                    check_dynamic_space_binding_ast_selections(
                        fragments,
                        &frag.selection_set,
                        bound_vars,
                        visited_frags,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn check_dynamic_space_binding(
    doc: &ExecutableDocument,
    selections: &[executable::Selection],
    bound_vars: &BTreeSet<&str>,
    visited_frags: &mut BTreeSet<String>,
) -> GapResult<()> {
    for sel in selections {
        match sel {
            executable::Selection::Field(field) => {
                let fname = field.name.as_str();
                if is_vector_routing_field(fname) {
                    for arg in &field.arguments {
                        let aname = arg.name.as_str();
                        if aname == "space"
                            && let Value::Variable(v) = &*arg.value
                            && bound_vars.contains(v.as_str())
                        {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "dynamic step output binding into `{fname}.space` via `${v}` is forbidden (FLOW-002, VEC-008)"
                                ),
                            ));
                        }
                        if aname == "input" {
                            match &*arg.value {
                                Value::Variable(v) if bound_vars.contains(v.as_str()) => {
                                    return Err(GapError::new(
                                        ErrorCode::ValidationError,
                                        format!(
                                            "dynamic step output binding into `{fname}.input` via `${v}` is forbidden (FLOW-002, VEC-008)"
                                        ),
                                    ));
                                }
                                Value::Object(entries) => {
                                    for (fk, fv) in entries {
                                        if fk.as_str() == "space"
                                            && value_contains_variable(fv)
                                            && let Value::Variable(v) = &**fv
                                            && bound_vars.contains(v.as_str())
                                        {
                                            return Err(GapError::new(
                                                ErrorCode::ValidationError,
                                                format!(
                                                    "dynamic step output binding into `{fname}.input.space` via `${v}` is forbidden (FLOW-002, VEC-008)"
                                                ),
                                            ));
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                check_dynamic_space_binding(
                    doc,
                    &field.selection_set.selections,
                    bound_vars,
                    visited_frags,
                )?;
            }
            executable::Selection::InlineFragment(inline) => {
                check_dynamic_space_binding(
                    doc,
                    &inline.selection_set.selections,
                    bound_vars,
                    visited_frags,
                )?;
            }
            executable::Selection::FragmentSpread(spread) => {
                let key = spread.fragment_name.as_str().to_owned();
                if visited_frags.insert(key)
                    && let Some(frag) = doc.fragments.get(&spread.fragment_name)
                {
                    check_dynamic_space_binding(
                        doc,
                        &frag.selection_set.selections,
                        bound_vars,
                        visited_frags,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn field_branch_id<'a>(
    schema: &'a Schema,
    parent_type: &str,
    field_def: &'a FieldDefinition,
) -> Option<&'a str> {
    if let Some(dir) = field_def.directives.get("branch")
        && let Some(arg) = dir.arguments.iter().find(|a| a.name.as_str() == "id")
        && let Value::String(s) = &*arg.value
    {
        return Some(s.as_str());
    }
    if let Some(ExtendedType::Object(obj)) = schema.types.get(parent_type)
        && let Some(dir) = obj.directives.get("branch")
        && let Some(arg) = dir.arguments.iter().find(|a| a.name.as_str() == "id")
        && let Value::String(s) = &*arg.value
    {
        return Some(s.as_str());
    }
    None
}

fn resolve_named_operation_field<'a>(
    schema: &'a Schema,
    raw_name: &str,
) -> Option<(String, bool, &'a FieldDefinition)> {
    let op = raw_name.trim();
    if op.is_empty() {
        return None;
    }
    let query_obj = schema.get_object("Query");
    let mutation_obj = schema.get_object("Mutation");

    if let Some(q) = query_obj
        && let Some(f) = q.fields.get(op)
    {
        return Some((op.to_owned(), false, f));
    }
    if let Some(m) = mutation_obj
        && let Some(f) = m.fields.get(op)
    {
        return Some((op.to_owned(), true, f));
    }

    if let Some((prefix, suffix)) = op.split_once('.') {
        if prefix.is_empty() || suffix.is_empty() {
            return None;
        }
        let underscored = format!("{prefix}_{suffix}");
        if let Some(q) = query_obj {
            if let Some(f) = q.fields.get(underscored.as_str())
                && field_branch_id(schema, "Query", f) == Some(prefix)
            {
                return Some((underscored, false, f));
            }
            if let Some(f) = q.fields.get(suffix)
                && field_branch_id(schema, "Query", f) == Some(prefix)
            {
                return Some((suffix.to_owned(), false, f));
            }
        }
        if let Some(m) = mutation_obj {
            if let Some(f) = m.fields.get(underscored.as_str())
                && field_branch_id(schema, "Mutation", f) == Some(prefix)
            {
                return Some((underscored, true, f));
            }
            if let Some(f) = m.fields.get(suffix)
                && field_branch_id(schema, "Mutation", f) == Some(prefix)
            {
                return Some((suffix.to_owned(), true, f));
            }
        }
    }

    None
}

enum StepDocValidationErr {
    SchemaValidation(Vec<GapError>),
    Other(Vec<GapError>),
}

fn validate_step_graphql_document_inner(
    projected_schema: &Valid<Schema>,
    step: &RawPipelineStep,
    query: &str,
    is_read_only_pipeline: bool,
    outer_coerced_vars: &JsonMap,
    visibility: &dyn Visibility,
) -> Result<(ValidatedOperation, BTreeMap<String, Type>, bool), StepDocValidationErr> {
    let step_id = step.id.as_str();
    let step_vars = &step.variables;
    let bindings = &step.bindings;
    let ast_doc = parse_executable_ast(query, "pipeline_step.graphql")
        .map_err(StepDocValidationErr::Other)?;
    validate_executable_reserved_names(&ast_doc).map_err(StepDocValidationErr::Other)?;
    check_executable_incremental_directives(&ast_doc, false)
        .map_err(|e| StepDocValidationErr::Other(vec![e]))?;
    check_ast_for_nested_pipeline_or_task(&ast_doc)
        .map_err(|e| StepDocValidationErr::Other(vec![e]))?;
    validate_unique_input_object_fields(&ast_doc).map_err(StepDocValidationErr::Other)?;

    let valid_doc = ast_doc
        .to_executable_validate(projected_schema)
        .map_err(|with_errs| {
            let mut errs = Vec::new();
            for diag in with_errs.errors.iter() {
                let json_err = diag.to_json();
                let code = classify_validation_message(&json_err.message);
                let gap_err = graphql_error_to_gap(code, json_err);
                errs.push(attach_validation_suggestion(
                    gap_err,
                    projected_schema,
                    Some(&ast_doc),
                    visibility,
                ));
            }
            if errs.is_empty() {
                errs.push(GapError::new(
                    ErrorCode::ValidationError,
                    format!("pipeline step `{step_id}` validation failed"),
                ));
            }
            StepDocValidationErr::SchemaValidation(errs)
        })?;

    let op = valid_doc.operations.get(None).map_err(|op_err| {
        let gql_err = op_err.to_graphql_error(&valid_doc.sources);
        StepDocValidationErr::Other(vec![graphql_error_to_gap(
            ErrorCode::ValidationError,
            gql_err,
        )])
    })?;

    match op.operation_type {
        OperationType::Query => {}
        OperationType::Mutation => {
            if is_read_only_pipeline {
                return Err(StepDocValidationErr::Other(vec![GapError::new(
                    ErrorCode::OperationNotAllowed,
                    format!(
                        "pipeline step `{step_id}` contains a Mutation inside read-only `Query.gap.pipeline` (FLOW-004)"
                    ),
                )]));
            }
        }
        OperationType::Subscription => {
            return Err(StepDocValidationErr::Other(vec![GapError::new(
                ErrorCode::UnsupportedFeature,
                format!("pipeline step `{step_id}` cannot execute a Subscription"),
            )]));
        }
    }

    let is_mutation = op.operation_type == OperationType::Mutation;

    // Collect declared step variables & validate bindings/variables against them.
    let mut declared_vars: BTreeMap<String, Type> = BTreeMap::new();
    for var_def in &op.variables {
        declared_vars.insert(var_def.name.as_str().to_owned(), (*var_def.ty).clone());
    }

    let bound_set: BTreeSet<&str> = bindings.iter().map(|b| b.to_var.as_str()).collect();
    for b in bindings {
        if !declared_vars.contains_key(b.to_var.as_str()) {
            return Err(StepDocValidationErr::Other(vec![GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "step `{step_id}` binding `toVar: \"{}\"` is not declared in the step operation (FLOW-003)",
                    b.to_var
                ),
            )]));
        }
    }

    // Check dynamic `space` routing ban (FLOW-002 / VEC-008).
    let mut visited_frags = BTreeSet::new();
    check_dynamic_space_binding(
        &valid_doc,
        &op.selection_set.selections,
        &bound_set,
        &mut visited_frags,
    )
    .map_err(|e| StepDocValidationErr::Other(vec![e]))?;

    let resolved_vars_json = step_vars
        .resolve(outer_coerced_vars)
        .map_err(|e| StepDocValidationErr::Other(vec![e]))?;
    let coerced_step_vars = validate_executable_step_variables_json(
        projected_schema,
        step_id,
        &valid_doc,
        &bound_set,
        &resolved_vars_json,
    )
    .map_err(StepDocValidationErr::Other)?;

    let selected_op_name = op.name.as_ref().map(|n| n.as_str().to_owned());
    let validated = ValidatedOperation {
        document: valid_doc,
        operation_name: selected_op_name,
        coerced_variables: coerced_step_vars,
    };

    Ok((validated, declared_vars, is_mutation))
}

#[derive(Debug, Clone)]
enum PathTypeResolution {
    /// Traversed into `scalar JSON` — runtime type checking in `gap-exec`.
    DynamicJsonBoundary,
    /// Path segment was absent in `fromStep`'s selection set — runtime `onMissing` handles it.
    UnselectedOrMissing,
    /// Statically resolved GraphQL type + whether `[*]` projection produced a list wrapper.
    Known { ty: Type, list_projected: bool },
}

fn find_selected_field<'a>(
    doc: &'a ExecutableDocument,
    selections: &'a [executable::Selection],
    response_key: &str,
    visited: &mut BTreeSet<String>,
) -> Option<&'a executable::Field> {
    let mut expanded = 0_u64;
    find_selected_field_inner(doc, selections, response_key, visited, &mut expanded)
}

fn find_selected_field_inner<'a>(
    doc: &'a ExecutableDocument,
    selections: &'a [executable::Selection],
    response_key: &str,
    visited: &mut BTreeSet<String>,
    expanded: &mut u64,
) -> Option<&'a executable::Field> {
    for sel in selections {
        if *expanded >= crate::limits::MAX_EXPANDED_FIELDS {
            return None;
        }
        match sel {
            executable::Selection::Field(field) => {
                *expanded = expanded.saturating_add(1);
                let key = field
                    .alias
                    .as_ref()
                    .map_or(field.name.as_str(), Name::as_str);
                if key == response_key {
                    return Some(field);
                }
            }
            executable::Selection::InlineFragment(inline) => {
                if let Some(found) = find_selected_field_inner(
                    doc,
                    &inline.selection_set.selections,
                    response_key,
                    visited,
                    expanded,
                ) {
                    return Some(found);
                }
            }
            executable::Selection::FragmentSpread(spread) => {
                let name = spread.fragment_name.as_str().to_owned();
                if visited.insert(name)
                    && let Some(frag) = doc.fragments.get(&spread.fragment_name)
                    && let Some(found) = find_selected_field_inner(
                        doc,
                        &frag.selection_set.selections,
                        response_key,
                        visited,
                        expanded,
                    )
                {
                    return Some(found);
                }
            }
        }
    }
    None
}

fn unwrap_list_type(ty: &Type) -> Option<&Type> {
    match ty {
        Type::List(inner) | Type::NonNullList(inner) => Some(inner),
        Type::Named(_) | Type::NonNullNamed(_) => None,
    }
}

fn is_list_gql_type(ty: &Type) -> bool {
    matches!(ty, Type::List(_) | Type::NonNullList(_))
}

fn type_list_depth(mut ty: &Type) -> (usize, &str) {
    let mut depth = 0usize;
    while let Some(inner) = unwrap_list_type(ty) {
        depth += 1;
        ty = inner;
    }
    (depth, ty.inner_named_type().as_str())
}

fn resolve_binding_path_type(
    schema: &Schema,
    producer: &ValidatedPipelineStep,
    binding: &RawStepBinding,
) -> PathTypeResolution {
    let producer_is_foreach = producer
        .bindings
        .iter()
        .any(|b| b.mode == BindingMode::ForeachItem);
    let segments = binding.path.segments();

    let (doc, root_selections) = match &producer.target {
        ValidatedStepTarget::Gapql { validated, .. }
        | ValidatedStepTarget::Persisted { validated, .. } => {
            let Some(op) = validated.operation() else {
                return PathTypeResolution::UnselectedOrMissing;
            };
            (&validated.document, &op.selection_set.selections)
        }
        ValidatedStepTarget::Operation {
            root_field,
            is_mutation,
            ..
        } => {
            if root_field.is_empty() {
                // Deferred persisted step placeholder during schema-only validation.
                return PathTypeResolution::UnselectedOrMissing;
            }
            let mut op_seg_idx = 0usize;
            let mut op_list_projected = false;
            if producer_is_foreach {
                match segments.first() {
                    Some(PointerSegment::Wildcard) => {
                        op_list_projected = true;
                        op_seg_idx = 1;
                    }
                    Some(PointerSegment::Key(k)) if k.bytes().all(|b| b.is_ascii_digit()) => {
                        op_seg_idx = 1;
                    }
                    _ => return PathTypeResolution::UnselectedOrMissing,
                }
            }
            let Some(PointerSegment::Key(root_key)) = segments.get(op_seg_idx) else {
                return PathTypeResolution::UnselectedOrMissing;
            };
            if root_key != root_field {
                return PathTypeResolution::UnselectedOrMissing;
            }
            let op_type = if *is_mutation {
                OperationType::Mutation
            } else {
                OperationType::Query
            };
            let Some(root_type_name) = schema.root_operation(op_type) else {
                return PathTypeResolution::UnselectedOrMissing;
            };
            let Some(ExtendedType::Object(root_obj)) = schema.types.get(root_type_name) else {
                return PathTypeResolution::UnselectedOrMissing;
            };
            let Some(field_def) = root_obj.fields.get(root_field.as_str()) else {
                return PathTypeResolution::UnselectedOrMissing;
            };
            let mut cur_ty: &Type = &field_def.ty;
            op_seg_idx += 1;

            while op_seg_idx < segments.len() {
                match &segments[op_seg_idx] {
                    PointerSegment::Wildcard => {
                        let Some(inner) = unwrap_list_type(cur_ty) else {
                            if cur_ty.inner_named_type().as_str() == "JSON" {
                                return PathTypeResolution::DynamicJsonBoundary;
                            }
                            return PathTypeResolution::UnselectedOrMissing;
                        };
                        op_list_projected = true;
                        cur_ty = inner;
                        op_seg_idx += 1;
                    }
                    PointerSegment::Key(k)
                        if k.bytes().all(|b| b.is_ascii_digit()) && is_list_gql_type(cur_ty) =>
                    {
                        let Some(inner) = unwrap_list_type(cur_ty) else {
                            return PathTypeResolution::UnselectedOrMissing;
                        };
                        cur_ty = inner;
                        op_seg_idx += 1;
                    }
                    PointerSegment::Key(k) => {
                        if cur_ty.inner_named_type().as_str() == "JSON" && !is_list_gql_type(cur_ty)
                        {
                            return PathTypeResolution::DynamicJsonBoundary;
                        }
                        if is_list_gql_type(cur_ty) {
                            return PathTypeResolution::UnselectedOrMissing;
                        }
                        let named = cur_ty.inner_named_type();
                        let next_ty = match schema.types.get(named) {
                            Some(ExtendedType::Object(obj)) => {
                                obj.fields.get(k.as_str()).map(|f| &f.ty)
                            }
                            Some(ExtendedType::Interface(iface)) => {
                                iface.fields.get(k.as_str()).map(|f| &f.ty)
                            }
                            _ => None,
                        };
                        let Some(next_ty) = next_ty else {
                            return PathTypeResolution::UnselectedOrMissing;
                        };
                        cur_ty = next_ty;
                        op_seg_idx += 1;
                    }
                }
            }

            let (op_depth, op_named) = type_list_depth(cur_ty);
            if op_named == "JSON" && op_depth == 0 {
                return PathTypeResolution::DynamicJsonBoundary;
            }
            return PathTypeResolution::Known {
                ty: cur_ty.clone(),
                list_projected: op_list_projected,
            };
        }
    };

    let mut seg_idx = 0usize;
    let mut list_projected = false;

    if producer_is_foreach {
        match segments.first() {
            Some(PointerSegment::Wildcard) => {
                list_projected = true;
                seg_idx = 1;
            }
            Some(PointerSegment::Key(k)) if k.bytes().all(|b| b.is_ascii_digit()) => {
                seg_idx = 1;
            }
            _ => return PathTypeResolution::UnselectedOrMissing,
        }
    }

    // At root of producer's GraphQL selection set, segment `seg_idx` must be a field response key.
    let Some(PointerSegment::Key(root_key)) = segments.get(seg_idx) else {
        return PathTypeResolution::UnselectedOrMissing;
    };
    let mut visited = BTreeSet::new();
    let Some(mut cur_field) = find_selected_field(doc, root_selections, root_key, &mut visited)
    else {
        return PathTypeResolution::UnselectedOrMissing;
    };
    let mut cur_ty: &Type = &cur_field.definition.ty;
    seg_idx += 1;

    while seg_idx < segments.len() {
        match &segments[seg_idx] {
            PointerSegment::Wildcard => {
                let Some(inner) = unwrap_list_type(cur_ty) else {
                    if cur_ty.inner_named_type().as_str() == "JSON" {
                        return PathTypeResolution::DynamicJsonBoundary;
                    }
                    return PathTypeResolution::UnselectedOrMissing;
                };
                list_projected = true;
                cur_ty = inner;
                seg_idx += 1;
            }
            PointerSegment::Key(k)
                if k.bytes().all(|b| b.is_ascii_digit()) && is_list_gql_type(cur_ty) =>
            {
                let Some(inner) = unwrap_list_type(cur_ty) else {
                    return PathTypeResolution::UnselectedOrMissing;
                };
                cur_ty = inner;
                seg_idx += 1;
            }
            PointerSegment::Key(k) => {
                if cur_ty.inner_named_type().as_str() == "JSON" && !is_list_gql_type(cur_ty) {
                    return PathTypeResolution::DynamicJsonBoundary;
                }
                if is_list_gql_type(cur_ty) {
                    return PathTypeResolution::UnselectedOrMissing;
                }
                let mut f_visited = BTreeSet::new();
                let Some(next_field) = find_selected_field(
                    doc,
                    &cur_field.selection_set.selections,
                    k,
                    &mut f_visited,
                ) else {
                    return PathTypeResolution::UnselectedOrMissing;
                };
                cur_field = next_field;
                cur_ty = &cur_field.definition.ty;
                seg_idx += 1;
            }
        }
    }

    let (final_depth, final_named) = type_list_depth(cur_ty);
    if final_named == "JSON" && final_depth == 0 {
        return PathTypeResolution::DynamicJsonBoundary;
    }

    PathTypeResolution::Known {
        ty: cur_ty.clone(),
        list_projected,
    }
}

fn check_static_binding_compatibility(
    schema: &Schema,
    consumer_id: &str,
    binding: &RawStepBinding,
    producer: &ValidatedPipelineStep,
    to_var_ty: &Type,
) -> GapResult<()> {
    if binding.on_missing == MissingBindingPolicy::PassNull && to_var_ty.is_non_null() {
        return Err(GapError::new(
            ErrorCode::TypeMismatch,
            format!(
                "step `{consumer_id}` binding to `${}` with `onMissing: PASS_NULL` requires a nullable variable, found `{to_var_ty}` (FLOW-003)",
                binding.to_var
            ),
        ));
    }

    let (target_depth, target_inner) = type_list_depth(to_var_ty);

    match resolve_binding_path_type(schema, producer, binding) {
        PathTypeResolution::DynamicJsonBoundary | PathTypeResolution::UnselectedOrMissing => Ok(()),
        PathTypeResolution::Known { ty, list_projected } => {
            let (ty_depth, src_named) = type_list_depth(&ty);
            let effective_src_depth = match binding.mode {
                BindingMode::ForeachItem => {
                    if list_projected {
                        ty_depth
                    } else if let Some(inner_depth) = ty_depth.checked_sub(1) {
                        inner_depth
                    } else {
                        return Err(GapError::new(
                            ErrorCode::TypeMismatch,
                            format!(
                                "step `{consumer_id}` `FOREACH_ITEM` binding `{}` resolves to non-list type `{ty}` (FLOW-003)",
                                binding.path.as_str()
                            ),
                        ));
                    }
                }
                BindingMode::Value => {
                    if list_projected {
                        ty_depth + 1
                    } else {
                        ty_depth
                    }
                }
            };

            if target_inner == "JSON" {
                if effective_src_depth < target_depth {
                    return Err(GapError::new(
                        ErrorCode::TypeMismatch,
                        format!(
                            "step `{consumer_id}` binding `{}` list cardinality mismatch for `${}: {to_var_ty}` (FLOW-003)",
                            binding.path.as_str(),
                            binding.to_var
                        ),
                    ));
                }
                return Ok(());
            }

            if effective_src_depth != target_depth {
                return Err(GapError::new(
                    ErrorCode::TypeMismatch,
                    format!(
                        "step `{consumer_id}` binding `{}` list cardinality mismatch for `${}: {to_var_ty}` (FLOW-003)",
                        binding.path.as_str(),
                        binding.to_var
                    ),
                ));
            }

            if !types_statically_compatible(schema, src_named, target_inner) {
                return Err(GapError::new(
                    ErrorCode::TypeMismatch,
                    format!(
                        "step `{consumer_id}` binding `{}` produces `{src_named}` which is incompatible with `${}: {to_var_ty}` (FLOW-003)",
                        binding.path.as_str(),
                        binding.to_var
                    ),
                ));
            }
            Ok(())
        }
    }
}

fn types_statically_compatible(schema: &Schema, src: &str, dst: &str) -> bool {
    if src == dst || dst == "JSON" || src == "JSON" {
        return true;
    }
    match (src, dst) {
        ("Int", "Float" | "ID") => true,
        ("String", "ID") => true,
        ("ID", "String") => true,
        _ => {
            // If `src` is an Object/Interface/Union, it serializes as a JSON object:
            // compatible with InputObject targets (runtime validates fields), never scalar/enum.
            if matches!(
                schema.types.get(src),
                Some(ExtendedType::Object(_) | ExtendedType::Interface(_) | ExtendedType::Union(_))
            ) {
                return matches!(schema.types.get(dst), Some(ExtendedType::InputObject(_)));
            }
            false
        }
    }
}

struct PipelineValidationCtx<'a> {
    projected_schema: &'a Valid<Schema>,
    outer_coerced_vars: &'a JsonMap,
    max_pipeline_steps: Option<u32>,
    mode: OperationMode,
    is_outer_registered: bool,
    persisted_store: Option<&'a dyn PersistedOperationStore>,
    visibility: &'a dyn Visibility,
}

/// Validates resolved `step.variables` JSON against an already schema-validated
/// [`ExecutableDocument`] for `gapql` / `persistedOperationId` pipeline or task steps
/// (`FLOW-003`, `FLOW-004`, `GQL-002`).
pub fn validate_executable_step_variables_json(
    projected_schema: &Valid<Schema>,
    step_id: &str,
    valid_doc: &Valid<ExecutableDocument>,
    bound_set: &BTreeSet<&str>,
    resolved_vars_json: &serde_json::Value,
) -> Result<Valid<JsonMap>, Vec<GapError>> {
    let op = valid_doc.operations.get(None).map_err(|op_err| {
        let gql_err = op_err.to_graphql_error(&valid_doc.sources);
        vec![graphql_error_to_gap(ErrorCode::ValidationError, gql_err)]
    })?;
    let provided_map = match resolved_vars_json {
        serde_json::Value::Object(m) => m.clone(),
        serde_json::Value::Null => serde_json::Map::new(),
        _ => {
            return Err(vec![GapError::new(
                ErrorCode::TypeMismatch,
                format!("step `{step_id}` `variables` must resolve to a JSON object"),
            )]);
        }
    };

    for var_def in &op.variables {
        let vname = var_def.name.as_str();
        if !bound_set.contains(vname)
            && !provided_map.contains_key(vname)
            && var_def.default_value.is_none()
            && var_def.ty.is_non_null()
        {
            return Err(vec![GapError::new(
                ErrorCode::TypeMismatch,
                format!(
                    "step `{step_id}` missing required variable `${vname}` of type `{}`",
                    var_def.ty
                ),
            )]);
        }
    }

    let mut non_bound_op = (**op).clone();
    non_bound_op
        .variables
        .retain(|var_def| !bound_set.contains(var_def.name.as_str()));
    let raw_apollo = crate::validate::serde_to_apollo_json_map(&provided_map);
    let coerced_step_vars = coerce_variable_values(projected_schema, &non_bound_op, &raw_apollo)
        .map_err(|req_err| {
            let gql_err = req_err.to_graphql_error(&valid_doc.sources);
            vec![graphql_error_to_gap(ErrorCode::TypeMismatch, gql_err)]
        })?;
    let mut errs = Vec::new();
    for var_def in &non_bound_op.variables {
        if let Some(jv) = coerced_step_vars.get(var_def.name.as_str()) {
            validate_json_input_rules_pub(
                projected_schema,
                &var_def.ty,
                jv,
                var_def.location(),
                &valid_doc.sources,
                &mut errs,
            );
        }
    }
    validate_selection_set_input_rules_pub(
        projected_schema,
        valid_doc,
        &op.selection_set,
        &coerced_step_vars,
        bound_set,
        &mut errs,
    );
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(coerced_step_vars)
}

/// Validates resolved `step.variables` JSON against an AST document's declared variables for
/// `gapql` or `persistedOperationId` steps (`FLOW-003`, `FLOW-004`, `GQL-002`).
///
/// Unlike [`validate_step_document_variables_json`], this does not reject when a bound variable
/// (such as nullable `$fetch: Boolean` with `onMissing: PASS_NULL`) fails full AST
/// variable-to-argument nullability checks; it still strictly rejects non-object `variables`,
/// missing required non-bound variables, type coercion failures, and input rule violations.
pub fn validate_ast_step_variables_json(
    schema: &Valid<Schema>,
    step_id: &str,
    ast_doc: &ast::Document,
    bound_set: &BTreeSet<&str>,
    resolved_vars_json: &serde_json::Value,
) -> Result<(), Vec<GapError>> {
    let valid_doc = validate_ast_doc_allowing_bound_nullability(schema, ast_doc, bound_set)?;
    let _ = validate_executable_step_variables_json(
        schema,
        step_id,
        &valid_doc,
        bound_set,
        resolved_vars_json,
    )?;
    Ok(())
}

/// Validates a raw GraphQL document string and resolved `step.variables` JSON for `gapql` or
/// `persistedOperationId` steps (`FLOW-003`, `FLOW-004`, `GQL-002`).
pub fn validate_step_document_variables_json(
    schema: &Valid<Schema>,
    step_id: &str,
    document: &str,
    bound_set: &BTreeSet<&str>,
    resolved_vars_json: &serde_json::Value,
) -> Result<(), Vec<GapError>> {
    let ast_doc = parse_executable_ast(document, "task_step.graphql")?;
    let valid_doc = ast_doc
        .to_executable_validate(schema)
        .map_err(|with_errs| {
            let mut errs = Vec::new();
            for diag in with_errs.errors.iter() {
                let json_err = diag.to_json();
                let code = classify_validation_message(&json_err.message);
                errs.push(graphql_error_to_gap(code, json_err));
            }
            if errs.is_empty() {
                errs.push(GapError::new(
                    ErrorCode::ValidationError,
                    format!("submitTask step `{step_id}` validation failed"),
                ));
            }
            errs
        })?;
    let _ = validate_executable_step_variables_json(
        schema,
        step_id,
        &valid_doc,
        bound_set,
        resolved_vars_json,
    )?;
    Ok(())
}

/// Validates resolved `step.variables` JSON against a schema `FieldDefinition` for a bare
/// `StepTargetAst::Operation` step (`FLOW-003`, `FLOW-004`, `GQL-002`).
pub fn validate_operation_step_variables_json(
    projected_schema: &Valid<Schema>,
    step_id: &str,
    op_name: &str,
    is_mutation: bool,
    field_def: &FieldDefinition,
    bound_set: &BTreeSet<&str>,
    resolved_vars_json: &serde_json::Value,
) -> Result<(), Vec<GapError>> {
    let mut declared = BTreeMap::new();
    for arg_def in &field_def.arguments {
        declared.insert(arg_def.name.as_str().to_owned(), (*arg_def.ty).clone());
    }
    validate_resolved_operation_step_variables(
        projected_schema,
        step_id,
        op_name,
        is_mutation,
        field_def,
        &declared,
        bound_set,
        resolved_vars_json,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_operation_step_variables(
    projected_schema: &Valid<Schema>,
    step_id: &str,
    op_name: &str,
    is_mutation: bool,
    field_def: &FieldDefinition,
    declared: &BTreeMap<String, Type>,
    bound_set: &BTreeSet<&str>,
    step_vars: &StepVarValue,
    outer_coerced_vars: &JsonMap,
) -> Result<(), Vec<GapError>> {
    let resolved_vars_json = step_vars.resolve(outer_coerced_vars).map_err(|e| vec![e])?;
    validate_resolved_operation_step_variables(
        projected_schema,
        step_id,
        op_name,
        is_mutation,
        field_def,
        declared,
        bound_set,
        &resolved_vars_json,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_resolved_operation_step_variables(
    projected_schema: &Valid<Schema>,
    step_id: &str,
    op_name: &str,
    is_mutation: bool,
    field_def: &FieldDefinition,
    declared: &BTreeMap<String, Type>,
    bound_set: &BTreeSet<&str>,
    resolved_vars_json: &serde_json::Value,
) -> Result<(), Vec<GapError>> {
    let provided_map = match resolved_vars_json {
        serde_json::Value::Object(m) => m.clone(),
        serde_json::Value::Null => serde_json::Map::new(),
        _ => {
            return Err(vec![GapError::new(
                ErrorCode::TypeMismatch,
                format!("step `{step_id}` `variables` must resolve to a JSON object"),
            )]);
        }
    };

    for key in provided_map.keys() {
        if !declared.contains_key(key.as_str()) {
            return Err(vec![GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "step `{step_id}` variable `{key}` is not declared on operation `{op_name}` (FLOW-003, FLOW-004, GQL-002)"
                ),
            )]);
        }
    }

    for arg_def in &field_def.arguments {
        let arg_name = arg_def.name.as_str();
        if !bound_set.contains(arg_name)
            && !provided_map.contains_key(arg_name)
            && arg_def.default_value.is_none()
            && arg_def.ty.is_non_null()
        {
            return Err(vec![GapError::new(
                ErrorCode::TypeMismatch,
                format!("step `{step_id}` is missing required variable `${arg_name}`"),
            )]);
        }
    }

    let synthetic_vars: Vec<apollo_compiler::Node<ast::VariableDefinition>> = field_def
        .arguments
        .iter()
        .filter(|arg_def| {
            let name = arg_def.name.as_str();
            !bound_set.contains(name) || provided_map.contains_key(name)
        })
        .map(|arg_def| {
            apollo_compiler::Node::new(ast::VariableDefinition {
                name: arg_def.name.clone(),
                ty: arg_def.ty.clone(),
                default_value: arg_def.default_value.clone(),
                directives: Default::default(),
            })
        })
        .collect();

    let op_type = if is_mutation {
        OperationType::Mutation
    } else {
        OperationType::Query
    };
    let root_ty = projected_schema
        .root_operation(op_type)
        .cloned()
        .unwrap_or_else(|| {
            if is_mutation {
                apollo_compiler::name!("Mutation")
            } else {
                apollo_compiler::name!("Query")
            }
        });
    let synthetic_op = executable::Operation {
        operation_type: op_type,
        name: None,
        variables: synthetic_vars,
        directives: Default::default(),
        selection_set: executable::SelectionSet {
            ty: root_ty,
            selections: Vec::new(),
        },
    };
    let empty_sources = SourceMap::default();
    let raw_apollo = crate::validate::serde_to_apollo_json_map(&provided_map);
    let coerced_step_vars = coerce_variable_values(projected_schema, &synthetic_op, &raw_apollo)
        .map_err(|req_err| {
            let gql_err = req_err.to_graphql_error(&empty_sources);
            vec![graphql_error_to_gap(ErrorCode::TypeMismatch, gql_err)]
        })?;
    let mut errs = Vec::new();
    for var_def in &synthetic_op.variables {
        if let Some(jv) = coerced_step_vars.get(var_def.name.as_str()) {
            validate_json_input_rules_pub(
                projected_schema,
                &var_def.ty,
                jv,
                var_def.location(),
                &empty_sources,
                &mut errs,
            );
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(())
}

fn validate_raw_pipeline(
    ctx: &PipelineValidationCtx<'_>,
    raw: RawPipelineInvocation,
) -> Result<ValidatedPipeline, Vec<GapError>> {
    let projected_schema = ctx.projected_schema;
    let outer_coerced_vars = ctx.outer_coerced_vars;
    let max_pipeline_steps = ctx.max_pipeline_steps;
    let mode = ctx.mode;
    let is_outer_registered = ctx.is_outer_registered;
    let persisted_store = ctx.persisted_store;
    let visibility = ctx.visibility;
    let waves =
        validate_dag_topological_waves_raw(&raw.steps, max_pipeline_steps).map_err(|e| vec![e])?;
    let is_read_only_pipeline = matches!(raw.kind, PipelineKind::ReadOnly);

    let mut validated_steps: Vec<Option<ValidatedPipelineStep>> = vec![None; raw.steps.len()];
    let mut step_var_types: Vec<BTreeMap<String, Type>> = vec![BTreeMap::new(); raw.steps.len()];
    let mut id_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    for (i, s) in raw.steps.iter().enumerate() {
        id_to_idx.insert(s.id.clone(), i);
    }

    // Validate steps in wave order so producers are available before consumers.
    for wave in &waves {
        for &idx in wave {
            let step = &raw.steps[idx];
            let (target, declared_vars, is_mutation) = match &step.target {
                StepTargetAst::Gapql(query) => {
                    let (validated, vars, is_mut) = validate_step_graphql_document_inner(
                        projected_schema,
                        step,
                        query,
                        is_read_only_pipeline,
                        outer_coerced_vars,
                        visibility,
                    )
                    .map_err(|e| match e {
                        StepDocValidationErr::SchemaValidation(errs)
                        | StepDocValidationErr::Other(errs) => errs,
                    })?;
                    (
                        ValidatedStepTarget::Gapql {
                            query: query.clone(),
                            validated,
                        },
                        vars,
                        is_mut,
                    )
                }
                StepTargetAst::PersistedOperationId(pid) => {
                    if let Some(store) = persisted_store {
                        let Some(doc_text) = store.get_document(pid) else {
                            return Err(vec![GapError::new(
                                ErrorCode::PersistedOperationNotFound,
                                format!(
                                    "pipeline step `{}` persistedOperationId `{pid}` was not found (GQL-061)",
                                    step.id
                                ),
                            )]);
                        };
                        let (validated, vars, is_mut) = validate_step_graphql_document_inner(
                            projected_schema,
                            step,
                            &doc_text,
                            is_read_only_pipeline,
                            outer_coerced_vars,
                            visibility,
                        )
                        .map_err(|e| match e {
                            StepDocValidationErr::SchemaValidation(_) => {
                                vec![GapError::new(
                                    ErrorCode::PersistedOperationNotFound,
                                    format!(
                                        "pipeline step `{}` persistedOperationId `{pid}` was not found (GQL-061)",
                                        step.id
                                    ),
                                )]
                            }
                            StepDocValidationErr::Other(errs) => errs,
                        })?;
                        (
                            ValidatedStepTarget::Persisted {
                                id: pid.clone(),
                                query: doc_text,
                                validated,
                            },
                            vars,
                            is_mut,
                        )
                    } else {
                        // Schema-only validation pass without store: defer lookup to `resolve_and_validate_pipelines`.
                        (
                            ValidatedStepTarget::Operation {
                                name: format!("persisted:{pid}"),
                                root_field: String::new(),
                                is_mutation: false,
                                output_type: "JSON".to_owned(),
                            },
                            BTreeMap::new(),
                            false,
                        )
                    }
                }
                StepTargetAst::Operation(op_name) => {
                    let Some((root_field, is_mut, field_def)) =
                        resolve_named_operation_field(projected_schema, op_name)
                    else {
                        return Err(vec![GapError::new(
                            ErrorCode::UnknownField,
                            format!(
                                "pipeline step `{}` references unknown or hidden operation `{op_name}`",
                                step.id
                            ),
                        )]);
                    };
                    if is_mut && is_read_only_pipeline {
                        return Err(vec![GapError::new(
                            ErrorCode::OperationNotAllowed,
                            format!(
                                "pipeline step `{}` cannot invoke mutating operation `{op_name}` inside `Query.gap.pipeline` (FLOW-004)",
                                step.id
                            ),
                        )]);
                    }
                    if is_mut && mode == OperationMode::Hybrid && !is_outer_registered {
                        return Err(vec![GapError::new(
                            ErrorCode::OperationNotAllowed,
                            format!(
                                "pipeline step `{}` mutating operation `{op_name}` requires a registered `persistedOperationId` in `hybrid` mode (GQL-060)",
                                step.id
                            ),
                        )]);
                    }
                    let inner_type_name = field_def.ty.inner_named_type().as_str();
                    if matches!(
                        projected_schema.types.get(inner_type_name),
                        Some(
                            ExtendedType::Object(_)
                                | ExtendedType::Interface(_)
                                | ExtendedType::Union(_)
                        )
                    ) {
                        return Err(vec![GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "pipeline step `{}` bare `operation: \"{op_name}\"` returns composite type `{inner_type_name}`; an explicit selection set via `gapql` or `persistedOperationId` is required (FLOW-003, SEC-021)",
                                step.id
                            ),
                        )]);
                    }
                    if is_vector_routing_field(&root_field)
                        && let Some(b) = step
                            .bindings
                            .iter()
                            .find(|b| matches!(b.to_var.as_str(), "space" | "input"))
                    {
                        return Err(vec![GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "dynamic step output binding into `{root_field}.{}` is forbidden (FLOW-002, VEC-008)",
                                b.to_var
                            ),
                        )]);
                    }
                    let mut declared = BTreeMap::new();
                    for arg_def in &field_def.arguments {
                        declared.insert(arg_def.name.as_str().to_owned(), (*arg_def.ty).clone());
                    }
                    let mut bound_set = BTreeSet::new();
                    for b in &step.bindings {
                        if !declared.contains_key(b.to_var.as_str()) {
                            return Err(vec![GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "pipeline step `{}` binding references undeclared argument `${}` on operation `{op_name}` (FLOW-003, FLOW-004, GQL-002)",
                                    step.id, b.to_var
                                ),
                            )]);
                        }
                        bound_set.insert(b.to_var.as_str());
                    }
                    validate_operation_step_variables(
                        projected_schema,
                        &step.id,
                        op_name,
                        is_mut,
                        field_def,
                        &declared,
                        &bound_set,
                        &step.variables,
                        outer_coerced_vars,
                    )?;
                    (
                        ValidatedStepTarget::Operation {
                            name: op_name.clone(),
                            root_field,
                            is_mutation: is_mut,
                            output_type: field_def.ty.to_string(),
                        },
                        declared,
                        is_mut,
                    )
                }
            };

            let mut validated_bindings = Vec::with_capacity(step.bindings.len());
            for b in &step.bindings {
                let to_var_ty = declared_vars.get(b.to_var.as_str());
                if let Some(ty) = to_var_ty
                    && let Some(&prod_idx) = id_to_idx.get(&b.from_step)
                    && let Some(Some(producer)) = validated_steps.get(prod_idx)
                {
                    check_static_binding_compatibility(projected_schema, &step.id, b, producer, ty)
                        .map_err(|e| vec![e])?;
                }
                validated_bindings.push(ValidatedStepBinding {
                    from_step: b.from_step.clone(),
                    path: b.path.clone(),
                    to_var: b.to_var.clone(),
                    to_var_type: to_var_ty.map(ToString::to_string),
                    mode: b.mode,
                    on_missing: b.on_missing,
                });
            }

            let mut deps: Vec<String> = step.depends_on.clone();
            deps.sort();
            deps.dedup();

            step_var_types[idx] = declared_vars;
            validated_steps[idx] = Some(ValidatedPipelineStep {
                id: step.id.clone(),
                depends_on: deps,
                target,
                variables: step.variables.clone(),
                bindings: validated_bindings,
                is_mutation,
            });
        }
    }

    let steps = validated_steps
        .into_iter()
        .map(|s| {
            s.ok_or_else(|| {
                vec![GapError::new(
                    ErrorCode::Internal,
                    "pipeline validation invariant violated: missing validated step",
                )]
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ValidatedPipeline {
        kind: raw.kind,
        context_id: raw.context_id,
        fail_fast: raw.fail_fast,
        response_key: raw.response_key,
        steps,
        waves,
    })
}

/// Validates all pipeline and inline `submitTask` invocations inside an already schema-validated
/// [`ExecutableDocument`] without requiring a [`PersistedOperationStore`] (`FLOW-001`..`FLOW-004`).
pub(crate) fn validate_pipelines_in_operation(
    projected_schema: &Valid<Schema>,
    valid_doc: &ExecutableDocument,
    op: &executable::Operation,
    coerced_variables: &JsonMap,
    visibility: &dyn Visibility,
    validate_submit_task_semantics: bool,
) -> Result<(), Vec<GapError>> {
    let mut visited_tasks = BTreeSet::new();
    validate_inline_submit_tasks_in_exec(
        valid_doc,
        op.object_type().as_str(),
        &op.selection_set.selections,
        &mut visited_tasks,
        None,
        None,
        Some(projected_schema),
        Some(coerced_variables),
        validate_submit_task_semantics,
        None,
    )
    .map_err(|e| vec![e])?;

    let raw_pipelines = extract_raw_pipelines_from_exec(valid_doc, op, Some(coerced_variables))
        .map_err(|e| vec![e])?;
    let ctx = PipelineValidationCtx {
        projected_schema,
        outer_coerced_vars: coerced_variables,
        max_pipeline_steps: None,
        mode: OperationMode::Open,
        is_outer_registered: false,
        persisted_store: None,
        visibility,
    };
    for raw in raw_pipelines {
        let _ = validate_raw_pipeline(&ctx, raw)?;
    }
    Ok(())
}

/// Resolves step `persistedOperationId` entries against `persisted_store`, validates all inner
/// step operations and bindings against `projected_schema`, and returns all compiled
/// [`ValidatedPipeline`]s in `validated` (`FLOW-001`..`FLOW-004`, `GQL-060`, `GQL-061`).
pub fn resolve_and_validate_pipelines(
    projected_schema: &Valid<Schema>,
    validated: &ValidatedOperation,
    limits: &LimitsConfig,
    mode: OperationMode,
    is_outer_registered: bool,
    persisted_store: &dyn PersistedOperationStore,
    visibility: &dyn Visibility,
) -> Result<Vec<ValidatedPipeline>, Vec<GapError>> {
    let Some(op) = validated.operation() else {
        return Err(vec![GapError::new(
            ErrorCode::ValidationError,
            "validated operation handle is missing target operation",
        )]);
    };

    let mut visited_tasks = BTreeSet::new();
    validate_inline_submit_tasks_in_exec(
        &validated.document,
        op.object_type().as_str(),
        &op.selection_set.selections,
        &mut visited_tasks,
        Some(limits.max_pipeline_steps),
        Some(persisted_store),
        Some(projected_schema),
        Some(&validated.coerced_variables),
        true,
        Some(limits),
    )
    .map_err(|e| vec![e])?;

    let raw_pipelines = extract_raw_pipelines_from_exec(
        &validated.document,
        op,
        Some(&validated.coerced_variables),
    )
    .map_err(|e| vec![e])?;
    let ctx = PipelineValidationCtx {
        projected_schema,
        outer_coerced_vars: &validated.coerced_variables,
        max_pipeline_steps: Some(limits.max_pipeline_steps),
        mode,
        is_outer_registered,
        persisted_store: Some(persisted_store),
        visibility,
    };
    let mut out = Vec::with_capacity(raw_pipelines.len());
    for raw in raw_pipelines {
        let compiled = validate_raw_pipeline(&ctx, raw)?;
        for step in &compiled.steps {
            match &step.target {
                ValidatedStepTarget::Gapql {
                    query,
                    validated: step_val,
                }
                | ValidatedStepTarget::Persisted {
                    query,
                    validated: step_val,
                    ..
                } => {
                    crate::limits::enforce_operation_limits_with_store(
                        step_val,
                        query.len(),
                        0,
                        limits,
                        Some(persisted_store),
                    )
                    .map_err(|e| vec![e])?;
                }
                ValidatedStepTarget::Operation { .. } => {}
            }
        }
        out.push(compiled);
    }
    Ok(out)
}

/// Extracts and validates the sole pipeline (`Query.gap.pipeline` or `Mutation.gap.runPipeline`)
/// inside `outer`, returning `Ok(None)` if `outer` is not a pipeline operation (`FLOW-001`..`FLOW-005`).
pub fn extract_and_validate_pipeline(
    schema: &Valid<Schema>,
    outer: &ValidatedOperation,
    limits: &LimitsConfig,
    mode: OperationMode,
    is_outer_registered: bool,
    persisted_store: &dyn PersistedOperationStore,
    visibility: &dyn Visibility,
) -> Result<Option<ValidatedPipeline>, Vec<GapError>> {
    let mut pipelines = resolve_and_validate_pipelines(
        schema,
        outer,
        limits,
        mode,
        is_outer_registered,
        persisted_store,
        visibility,
    )?;
    if pipelines.is_empty() {
        return Ok(None);
    }
    if pipelines.len() > 1 {
        return Err(vec![GapError::new(
            ErrorCode::ValidationError,
            "at most one `gap.pipeline` or `gap.runPipeline` root selection per operation is supported",
        )]);
    }
    Ok(pipelines.pop())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::schema::with_gap_builtins;
    use crate::validate::validate_query;

    fn pipeline_test_schema() -> Valid<Schema> {
        with_gap_builtins(
            r#"
            type Query {
                ping: String!
                customers(limit: Int): [Customer!]!
                customer(id: Int!): Customer
                orders(customer_id: Int, limit: Int): [Order!]!
                order(id: Int!): Order
                searchVectors(input: VectorSearchInput!): [VectorSearchHit!]!
            }
            type Mutation {
                createTicket(input: TicketInput!): Ticket!
            }
            type Customer {
                id: Int!
                name: String!
            }
            type Order {
                id: Int!
                customer_id: Int!
                status: String!
            }
            input VectorSearchInput {
                space: String!
                vector: [Float!]!
                topK: Int!
            }
            type VectorSearchHit {
                id: ID!
                score: Float!
                payload: JSON
            }
            input TicketInput {
                title: String!
                customerName: String
            }
            type Ticket {
                id: ID!
                status: String!
            }
            "#,
        )
        .expect("compose pipeline test schema")
    }

    // spec: FLOW-003
    #[test]
    fn safe_json_pointer_accepts_restricted_rfc6901_and_rejects_jsonpath() {
        for valid in [
            "/customers/0/id",
            "/hits/[*]/id",
            "/[*]/orders/[*]/id",
            "/searchVectors/[*]/payload/ticketId",
            "/a.b_c-1",
        ] {
            let ptr = SafeJsonPointer::parse(valid).expect(valid);
            assert_eq!(ptr.as_str(), valid);
        }

        for invalid in [
            "",
            "/",
            "/a/",
            "/a//b",
            "customers/0/id",
            "$.hits..id",
            "/~0",
            "/a[0]",
            "/a b",
            "/a/*",
        ] {
            let err = SafeJsonPointer::parse(invalid).expect_err(invalid);
            assert_eq!(err.code(), ErrorCode::ValidationError, "{invalid}");
        }
    }

    // spec: FLOW-003
    proptest! {
        #[test]
        fn prop_safe_json_pointer_rejects_arbitrary_non_matching_strings(
            seg in "[A-Za-z0-9_.-]{1,12}",
        ) {
            let ok = format!("/{seg}/[*]/id");
            prop_assert!(SafeJsonPointer::parse(&ok).is_ok());
            let bad = format!("/{seg}/~/id");
            prop_assert_eq!(SafeJsonPointer::parse(&bad).unwrap_err().code(), ErrorCode::ValidationError);
        }
    }

    // spec: FLOW-002, FLOW-004
    #[test]
    fn structural_vars_cycles_and_nested_pipelines_are_rejected() {
        let schema = pipeline_test_schema();

        let err_steps = validate_query(
            &schema,
            r#"query($steps: [PipelineStepInput!]!) { gap { pipeline(input: { steps: $steps }) { state } } }"#,
        )
        .expect_err("$steps must fail");
        assert_eq!(err_steps.code(), ErrorCode::ValidationError);

        let err_cycle = validate_query(
            &schema,
            r#"{ gap { pipeline(input: { steps: [
                { id: "a", dependsOn: ["b"], gapql: "{ customers { id } }" },
                { id: "b", dependsOn: ["a"], gapql: "{ orders { id } }" }
            ] }) { state } } }"#,
        )
        .expect_err("2-node cycle must fail");
        assert_eq!(err_cycle.code(), ErrorCode::CycleUnbounded);

        let err_self = validate_query(
            &schema,
            r#"{ gap { pipeline(input: { steps: [
                { id: "a", dependsOn: ["a"], gapql: "{ customers { id } }" }
            ] }) { state } } }"#,
        )
        .expect_err("self-loop must fail");
        assert_eq!(err_self.code(), ErrorCode::CycleUnbounded);

        let err_nested = validate_query(
            &schema,
            r#"{ gap { pipeline(input: { steps: [
                { id: "n", gapql: "{ gap { pipeline(input: { steps: [] }) { state } } }" }
            ] }) { state } } }"#,
        )
        .expect_err("nested pipeline must fail");
        assert_eq!(err_nested.code(), ErrorCode::OperationNotAllowed);
    }

    // spec: FLOW-002
    proptest! {
        #[test]
        fn prop_dag_waves_invariant_to_step_declaration_order(perm in prop::sample::subsequence(vec![0usize, 1, 2, 3], 4)) {
            let base = [
                RawPipelineStep {
                    id: "a".to_owned(),
                    depends_on: vec![],
                    target: StepTargetAst::Gapql("{ ping }".to_owned()),
                    variables: StepVarValue::default(),
                    bindings: vec![],
                },
                RawPipelineStep {
                    id: "b".to_owned(),
                    depends_on: vec![],
                    target: StepTargetAst::Gapql("{ ping }".to_owned()),
                    variables: StepVarValue::default(),
                    bindings: vec![],
                },
                RawPipelineStep {
                    id: "c".to_owned(),
                    depends_on: vec!["a".to_owned(), "b".to_owned()],
                    target: StepTargetAst::Gapql("{ ping }".to_owned()),
                    variables: StepVarValue::default(),
                    bindings: vec![],
                },
                RawPipelineStep {
                    id: "d".to_owned(),
                    depends_on: vec!["c".to_owned()],
                    target: StepTargetAst::Gapql("{ ping }".to_owned()),
                    variables: StepVarValue::default(),
                    bindings: vec![],
                },
            ];
            let shuffled: Vec<RawPipelineStep> = perm.iter().map(|&i| base[i].clone()).collect();
            let waves = validate_dag_topological_waves_raw(&shuffled, Some(16)).unwrap();
            let wave_ids: Vec<Vec<&str>> = waves
                .iter()
                .map(|w| w.iter().map(|&idx| shuffled[idx].id.as_str()).collect())
                .collect();
            prop_assert_eq!(wave_ids, vec![vec!["a", "b"], vec!["c"], vec!["d"]]);
        }
    }
}
