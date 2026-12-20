//! NDC v0.2 `/capabilities` & `/schema` wire models, compatibility checks, GAP GraphQL SDL &
//! `OperationDescriptor` generation, BLAKE3 digests, and bottom-k BLAKE3 `Sketch` computation
//! (`NDC-001`, `NDC-006`, `NGC-012`, `NGC-050`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::{
    is_allowed_graphql_identifier, is_reserved_builtin_type, is_reserved_root_field,
};
use gap_ngc_sdk::connector::NgcResult;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_proto::ngc::v1::{
    MetaSummary, OpKind, OperationDescriptor, PaginationKind, SideEffectHint, SketchResponse,
};
use gap_sec::crypto::{blake3_hash, hex_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::config::{NdcConfig, NdcSideEffectLevel};

/// Default bottom-k bound for BLAKE3 `Sketch` fingerprints (`NGC-050`, `NDC-006`).
pub const DEFAULT_SKETCH_K: u32 = 1024;

/// Maximum bottom-k bound accepted by `Sketch` (`NGC-050`).
pub const MAX_SKETCH_K: u32 = 4096;

/// Maximum `sample_size` rows inspected by `Sketch` (`NGC-050`), clamped further by `config.max_rows`.
pub const MAX_SKETCH_SAMPLE: u32 = 100_000;

const MAX_EXACT_F64_INT: f64 = 9_007_199_254_740_992.0;

// ---------------------------------------------------------------------------
// NDC v0.2 `/capabilities` & `/schema` wire types
// ---------------------------------------------------------------------------

/// Upstream NDC v0.2 `GET /capabilities` response (`NDC-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcCapabilitiesResponse {
    /// NDC specification semver string (must be `0.2` / `0.2.x`).
    pub version: String,
    /// Advertised connector capabilities.
    #[serde(default)]
    pub capabilities: NdcCapabilities,
}

/// Top-level `capabilities` object in NDC v0.2 `GET /capabilities`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcCapabilities {
    /// Query capabilities (`variables`, `explain`, `aggregates`, `exists`, `nested_fields`).
    #[serde(default)]
    pub query: NdcQueryCapabilities,
    /// Mutation capabilities (`Some(...)` when `POST /mutation` is supported).
    #[serde(default)]
    pub mutation: Option<NdcMutationCapabilities>,
    /// Relationship capabilities.
    #[serde(default)]
    pub relationships: Option<NdcRelationshipCapabilities>,
    /// Optional top-level `explain` capability marker.
    #[serde(default)]
    pub explain: Option<Value>,
}

/// Query capability flags in NDC v0.2.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcQueryCapabilities {
    /// Supports aggregate queries.
    #[serde(default)]
    pub aggregates: Option<Value>,
    /// Supports `variables: [...]` batched execution (`NDC-003`).
    #[serde(default)]
    pub variables: Option<Value>,
    /// Supports `POST /explain` (`NDC-007`).
    #[serde(default)]
    pub explain: Option<Value>,
    /// Supports `exists` predicates.
    #[serde(default)]
    pub exists: Option<Value>,
    /// Supports nested field selection/filtering.
    #[serde(default)]
    pub nested_fields: Option<Value>,
}

/// Mutation capability flags in NDC v0.2.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcMutationCapabilities {
    /// Supports transactional mutation batches.
    #[serde(default)]
    pub transactional: Option<Value>,
    /// Supports mutation explain.
    #[serde(default)]
    pub explain: Option<Value>,
}

/// Relationship capability flags in NDC v0.2.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcRelationshipCapabilities {
    /// Supports predicates across relationships.
    #[serde(default)]
    pub relation_comparisons: Option<Value>,
    /// Supports ordering by relationship aggregates.
    #[serde(default)]
    pub order_by_aggregate: Option<Value>,
}

/// Validated NDC v0.2 capability summary (`NDC-001`, `NDC-003`, `NDC-007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NdcParsedCapabilities {
    /// Validated NDC protocol version string (`0.2.x`).
    pub version: String,
    /// Whether `query.variables` is supported for batched `foreach` (`NDC-003`).
    pub supports_variables: bool,
    /// Whether `POST /explain` is supported (`NDC-007`).
    pub supports_explain: bool,
    /// Whether `query.aggregates` is supported.
    pub supports_aggregates: bool,
    /// Whether `query.nested_fields` is supported.
    pub supports_nested_fields: bool,
    /// Whether `query.exists` is supported.
    pub supports_exists: bool,
    /// Whether `POST /mutation` is supported.
    pub supports_mutations: bool,
    /// Whether relationships are supported.
    pub supports_relationships: bool,
}

/// Upstream NDC v0.2 `GET /schema` response (`NDC-001`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcSchemaResponse {
    /// Scalar type definitions keyed by scalar name.
    #[serde(default)]
    pub scalar_types: BTreeMap<String, NdcScalarType>,
    /// Object type definitions keyed by object type name.
    #[serde(default)]
    pub object_types: BTreeMap<String, NdcObjectType>,
    /// Queryable collections (tables/views).
    #[serde(default)]
    pub collections: Vec<NdcCollectionInfo>,
    /// Read-only functions invoked via `POST /query`.
    #[serde(default)]
    pub functions: Vec<NdcFunctionInfo>,
    /// Side-effecting procedures invoked via `POST /mutation`.
    #[serde(default)]
    pub procedures: Vec<NdcProcedureInfo>,
}

/// NDC v0.2 scalar type descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcScalarType {
    /// Optional type representation (`boolean`, `int64`, `string`, `uuid`, `enum`, ...).
    #[serde(default)]
    pub representation: Option<NdcTypeRepresentation>,
    /// Aggregate functions supported on this scalar type.
    #[serde(default)]
    pub aggregate_functions: BTreeMap<String, Value>,
    /// Comparison operators declared on this scalar type (`equal`, `in`, `custom`, ...).
    #[serde(default)]
    pub comparison_operators: BTreeMap<String, NdcComparisonOperatorDefinition>,
}

/// NDC v0.2 scalar type representation (`{"type": "string"}`, `{"type": "enum", "one_of": [...]}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcTypeRepresentation {
    /// Representation kind (`boolean`, `int32`, `int64`, `float64`, `string`, `uuid`, `enum`, ...).
    #[serde(rename = "type")]
    pub kind: String,
    /// Allowed enum variants when `kind == "enum"`.
    #[serde(default)]
    pub one_of: Vec<String>,
}

/// NDC v0.2 comparison operator definition (`{"type": "equal"}`, `{"type": "in"}`, `{"type": "custom", ...}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcComparisonOperatorDefinition {
    /// Operator classification (`equal`, `in`, `custom`, ...).
    #[serde(rename = "type")]
    pub kind: String,
    /// Optional argument type for `custom` comparison operators.
    #[serde(default)]
    pub argument_type: Option<NdcType>,
}

/// NDC v0.2 object type definition.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcObjectType {
    /// Optional human-readable description (untrusted data).
    #[serde(default)]
    pub description: Option<String>,
    /// Fields keyed by column/field name.
    #[serde(default)]
    pub fields: BTreeMap<String, NdcObjectField>,
    /// Foreign keys declared on the object type (optional in NDC v0.2).
    #[serde(default)]
    pub foreign_keys: BTreeMap<String, NdcForeignKeyConstraint>,
}

/// Field inside an [`NdcObjectType`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcObjectField {
    /// Optional field description (untrusted data).
    #[serde(default)]
    pub description: Option<String>,
    /// NDC field type.
    #[serde(rename = "type")]
    pub field_type: NdcType,
    /// Optional field arguments.
    #[serde(default)]
    pub arguments: BTreeMap<String, NdcArgumentInfo>,
}

/// NDC v0.2 collection descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcCollectionInfo {
    /// Physical NDC collection name.
    pub name: String,
    /// Optional description (untrusted data).
    #[serde(default)]
    pub description: Option<String>,
    /// Optional collection-level arguments.
    #[serde(default)]
    pub arguments: BTreeMap<String, NdcArgumentInfo>,
    /// Name of the row [`NdcObjectType`] in `schema.object_types`.
    #[serde(rename = "type")]
    pub collection_type: String,
    /// Uniqueness constraints (primary/unique key columns).
    #[serde(default)]
    pub uniqueness_constraints: BTreeMap<String, NdcUniquenessConstraint>,
    /// Foreign key constraints to other collections.
    #[serde(default)]
    pub foreign_keys: BTreeMap<String, NdcForeignKeyConstraint>,
}

/// Uniqueness constraint on an NDC collection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcUniquenessConstraint {
    /// Ordered unique column names.
    #[serde(default)]
    pub unique_columns: Vec<String>,
}

/// Foreign key constraint linking a collection/object to another collection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcForeignKeyConstraint {
    /// Target foreign collection name.
    pub foreign_collection: String,
    /// Map of local column -> foreign column.
    #[serde(default)]
    pub column_mapping: BTreeMap<String, String>,
}

/// Argument definition for NDC collections, object fields, functions, and procedures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcArgumentInfo {
    /// Optional description (untrusted data).
    #[serde(default)]
    pub description: Option<String>,
    /// Argument NDC type.
    #[serde(rename = "type")]
    pub arg_type: NdcType,
}

/// NDC v0.2 read-only function descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcFunctionInfo {
    /// Function name.
    pub name: String,
    /// Optional description (untrusted data).
    #[serde(default)]
    pub description: Option<String>,
    /// Function arguments.
    #[serde(default)]
    pub arguments: BTreeMap<String, NdcArgumentInfo>,
    /// Return NDC type.
    pub result_type: NdcType,
}

/// NDC v0.2 side-effecting procedure descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdcProcedureInfo {
    /// Procedure name.
    pub name: String,
    /// Optional description (untrusted data).
    #[serde(default)]
    pub description: Option<String>,
    /// Procedure arguments.
    #[serde(default)]
    pub arguments: BTreeMap<String, NdcArgumentInfo>,
    /// Return NDC type.
    pub result_type: NdcType,
}

/// Recursive NDC v0.2 type reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NdcType {
    /// Scalar or object type by name.
    Named {
        /// Referenced scalar or object type name.
        name: String,
    },
    /// Nullable wrapper around an underlying type.
    Nullable {
        /// Inner non-null type.
        underlying_type: Box<NdcType>,
    },
    /// Array/list wrapper.
    Array {
        /// Element type.
        element_type: Box<NdcType>,
    },
    /// Boolean predicate expression over an object type.
    Predicate {
        /// Target object type name.
        object_type_name: String,
    },
}

impl NdcType {
    /// Returns the innermost named type identifier if this is `Named`, `Nullable`, or `Array`.
    #[must_use]
    pub fn innermost_named(&self) -> Option<&str> {
        match self {
            Self::Named { name } => Some(name.as_str()),
            Self::Nullable { underlying_type } => underlying_type.innermost_named(),
            Self::Array { element_type } => element_type.innermost_named(),
            Self::Predicate { object_type_name } => Some(object_type_name.as_str()),
        }
    }

    /// Returns `true` if the outermost type is `Nullable`.
    #[must_use]
    pub const fn is_nullable(&self) -> bool {
        matches!(self, Self::Nullable { .. })
    }

    /// Strips outermost `Nullable` / `Array` wrappers to test whether the type is an array.
    #[must_use]
    pub fn is_array(&self) -> bool {
        match self {
            Self::Array { .. } => true,
            Self::Nullable { underlying_type } => underlying_type.is_array(),
            Self::Named { .. } | Self::Predicate { .. } => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Compiled GAP `NdcSchema` model
// ---------------------------------------------------------------------------

/// Compiled metadata for one NDC collection mapped to a GAP Query operation (`NDC-001`, `NDC-002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NdcCollectionDescriptor {
    /// GAP GraphQL operation name.
    pub operation_name: String,
    /// Physical NDC collection name sent in `POST /query`.
    pub ndc_name: String,
    /// Row object type name in `object_types`.
    pub object_type_name: String,
    /// Declared object fields keyed by physical column name.
    pub fields: BTreeMap<String, NdcObjectField>,
    /// Declared collection arguments.
    pub arguments: BTreeMap<String, NdcArgumentInfo>,
    /// Mandatory key columns derived from uniqueness constraints.
    pub key_columns: Vec<String>,
    /// `true` iff `config.tenant_column` is present in `fields`.
    pub has_tenant_column: bool,
    /// `true` iff listed in `config.global_read_only_collections`.
    pub global_read_only: bool,
    /// Equality operator name (`"_eq"`, `"=="`, etc.) resolved for `config.tenant_column`.
    pub tenant_eq_operator: String,
    /// Foreign keys declared on the collection or its row object type.
    pub foreign_keys: BTreeMap<String, NdcForeignKeyConstraint>,
}

/// Compiled metadata for one NDC function mapped to a GAP Query operation (`NDC-001`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NdcFunctionDescriptor {
    /// GAP GraphQL operation name.
    pub operation_name: String,
    /// Physical NDC function name sent in `POST /query`.
    pub ndc_name: String,
    /// Declared function arguments.
    pub arguments: BTreeMap<String, NdcArgumentInfo>,
    /// Function return type.
    pub result_type: NdcType,
    /// Returned object fields when `result_type` references an `NdcObjectType`.
    pub result_fields: BTreeMap<String, NdcObjectField>,
    /// `true` if `tenant_column` is accepted directly as an argument.
    pub has_tenant_arg: bool,
    /// `true` if `result_fields` contains `tenant_column`.
    pub result_has_tenant_column: bool,
    /// Equality operator for `tenant_column` when `result_has_tenant_column` is `true`.
    pub tenant_eq_operator: String,
    /// `true` iff listed in `config.global_read_only_collections`.
    pub global_read_only: bool,
}

/// Compiled metadata for one NDC procedure mapped to a GAP Mutation operation (`NDC-001`, `NDC-004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NdcProcedureDescriptor {
    /// GAP GraphQL operation name.
    pub operation_name: String,
    /// Physical NDC procedure name sent in `POST /mutation`.
    pub ndc_name: String,
    /// Declared procedure arguments.
    pub arguments: BTreeMap<String, NdcArgumentInfo>,
    /// Procedure return type.
    pub result_type: NdcType,
    /// Returned object fields when `result_type` references an `NdcObjectType`.
    pub result_fields: BTreeMap<String, NdcObjectField>,
    /// Explicit `@sideEffect` level (`Reversible` or `Irreversible`).
    pub side_effect: NdcSideEffectLevel,
    /// Optional compensation operation name.
    pub compensation_operation: Option<String>,
    /// `true` if `tenant_column` is a top-level procedure argument.
    pub has_top_level_tenant_arg: bool,
    /// Names of object-typed arguments whose `NdcObjectType` declares `tenant_column`.
    pub object_args_with_tenant: Vec<String>,
}

/// Complete discovered and compiled NDC v0.2 branch schema (`NDC-001`, `NDC-006`).
#[derive(Debug, Clone)]
pub struct NdcSchema {
    /// Validated NDC v0.2 capabilities.
    pub capabilities: NdcParsedCapabilities,
    /// Raw NDC `/capabilities` payload.
    pub raw_capabilities: NdcCapabilitiesResponse,
    /// Raw NDC `/schema` payload.
    pub raw_schema: NdcSchemaResponse,
    /// Normalized GAP GraphQL SDL (branch-local, no GAP built-ins, `GQL-004`, `NGC-012`).
    pub schema_sdl: String,
    /// Ordered GAP `OperationDescriptor`s matching `schema_sdl`.
    pub operations: Vec<OperationDescriptor>,
    /// `MetaSummary` for `ConnectorDescription`.
    pub meta: MetaSummary,
    /// Deterministic 64-hex BLAKE3 digest of canonical `/capabilities` (`NDC-006`).
    pub capabilities_digest: String,
    /// Deterministic 64-hex BLAKE3 digest of canonical `/schema` (`NDC-006`).
    pub schema_digest: String,
    /// Deterministic 64-hex BLAKE3 `spec_hash` over config + digests + SDL (`NDC-006`, `NGC-011`).
    pub spec_hash: String,
    /// Bounded bottom-k 64-bit BLAKE3 `Sketch` over visible collection identifiers (`NDC-006`, `NGC-050`).
    pub collection_sketch: SketchResponse,
    /// Collections keyed by GAP `operation_name` (also indexed by `ndc_name` via lookup helper).
    pub collections: BTreeMap<String, NdcCollectionDescriptor>,
    /// Functions keyed by GAP `operation_name`.
    pub functions: BTreeMap<String, NdcFunctionDescriptor>,
    /// Procedures keyed by GAP `operation_name`.
    pub procedures: BTreeMap<String, NdcProcedureDescriptor>,
    /// Scalar type catalog from `/schema`.
    pub scalar_types: BTreeMap<String, NdcScalarType>,
    /// Object type catalog from `/schema`.
    pub object_types: BTreeMap<String, NdcObjectType>,
}

impl NdcSchema {
    /// Looks up a collection descriptor by GAP operation name or physical NDC collection name.
    #[must_use]
    pub fn find_collection(&self, name: &str) -> Option<&NdcCollectionDescriptor> {
        self.collections
            .get(name)
            .or_else(|| self.collections.values().find(|c| c.ndc_name == name))
    }

    /// Looks up a function descriptor by GAP operation name or physical NDC function name.
    #[must_use]
    pub fn find_function(&self, name: &str) -> Option<&NdcFunctionDescriptor> {
        self.functions
            .get(name)
            .or_else(|| self.functions.values().find(|f| f.ndc_name == name))
    }

    /// Looks up a procedure descriptor by GAP operation name or physical NDC procedure name.
    #[must_use]
    pub fn find_procedure(&self, name: &str) -> Option<&NdcProcedureDescriptor> {
        self.procedures
            .get(name)
            .or_else(|| self.procedures.values().find(|p| p.ndc_name == name))
    }
}

/// Validates NDC v0.2 `GET /capabilities` version compatibility (`NDC-001`).
///
/// Requires major `0` and minor `2` (`0.2` or `0.2.<patch>`).
pub fn validate_ndc_capabilities(
    caps: &NdcCapabilitiesResponse,
) -> NgcResult<NdcParsedCapabilities> {
    let ver = caps.version.trim();
    if !is_compatible_ndc_v02_version(ver) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::FailedPrecondition,
            format!("incompatible NDC version `{ver}`: gap-ngc-ndc requires NDC v0.2.x (NDC-001)"),
        ));
    }
    Ok(NdcParsedCapabilities {
        version: ver.to_owned(),
        supports_variables: caps.capabilities.query.variables.is_some(),
        supports_explain: caps.capabilities.query.explain.is_some()
            || caps.capabilities.explain.is_some(),
        supports_aggregates: caps.capabilities.query.aggregates.is_some(),
        supports_nested_fields: caps.capabilities.query.nested_fields.is_some(),
        supports_exists: caps.capabilities.query.exists.is_some(),
        supports_mutations: caps.capabilities.mutation.is_some(),
        supports_relationships: caps.capabilities.relationships.is_some(),
    })
}

fn is_compatible_ndc_v02_version(ver: &str) -> bool {
    if ver.is_empty() {
        return false;
    }
    let core = ver.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    if major != "0" || minor != "2" {
        return false;
    }
    match parts.next() {
        None => parts.next().is_none(),
        Some(patch) => {
            !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit()) && parts.next().is_none()
        }
    }
}

/// Builds a complete [`NdcSchema`] from validated `/capabilities` and `/schema` responses
/// (`NDC-001`, `NDC-006`).
pub fn build_ndc_schema(
    config: &NdcConfig,
    raw_capabilities: NdcCapabilitiesResponse,
    raw_schema: NdcSchemaResponse,
) -> NgcResult<NdcSchema> {
    let capabilities = validate_ndc_capabilities(&raw_capabilities)?;

    let capabilities_digest = compute_canonical_json_digest(&raw_capabilities)?;
    let canonical_schema_val = canonicalize_ndc_schema(&raw_schema)?;
    let schema_digest = compute_canonical_value_digest(&canonical_schema_val);

    let mut used_query_ops: BTreeSet<String> = BTreeSet::new();
    let mut used_mutation_ops: BTreeSet<String> = BTreeSet::new();
    let mut collections = BTreeMap::new();
    let mut functions = BTreeMap::new();
    let mut procedures = BTreeMap::new();

    // Map collections.
    for col in &raw_schema.collections {
        let Some(obj_type) = raw_schema.object_types.get(&col.collection_type) else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                format!(
                    "NDC collection `{}` references unknown object type `{}`",
                    col.name, col.collection_type
                ),
            ));
        };
        let op_name = allocate_unique_op_name(&col.name, &mut used_query_ops, "");
        let key_columns = extract_key_columns(col);
        let has_tenant_column = obj_type.fields.contains_key(&config.tenant_column);
        let global_read_only = config.global_read_only_collections.contains(&col.name);
        let tenant_eq_operator = obj_type
            .fields
            .get(&config.tenant_column)
            .map(|f| resolve_equal_operator(&raw_schema.scalar_types, &f.field_type))
            .unwrap_or_else(|| "_eq".to_owned());

        let mut foreign_keys = obj_type.foreign_keys.clone();
        for (fk_name, fk) in &col.foreign_keys {
            foreign_keys.insert(fk_name.clone(), fk.clone());
        }

        collections.insert(
            op_name.clone(),
            NdcCollectionDescriptor {
                operation_name: op_name,
                ndc_name: col.name.clone(),
                object_type_name: col.collection_type.clone(),
                fields: obj_type.fields.clone(),
                arguments: col.arguments.clone(),
                key_columns,
                has_tenant_column,
                global_read_only,
                tenant_eq_operator,
                foreign_keys,
            },
        );
    }

    // Map functions.
    for func in &raw_schema.functions {
        let op_name = allocate_unique_op_name(&func.name, &mut used_query_ops, "fn_");
        let result_fields = func
            .result_type
            .innermost_named()
            .and_then(|name| raw_schema.object_types.get(name))
            .map(|ot| ot.fields.clone())
            .unwrap_or_default();
        let has_tenant_arg = func.arguments.contains_key(&config.tenant_column);
        let result_has_tenant_column = result_fields.contains_key(&config.tenant_column);
        let tenant_eq_operator = result_fields
            .get(&config.tenant_column)
            .map(|f| resolve_equal_operator(&raw_schema.scalar_types, &f.field_type))
            .unwrap_or_else(|| "_eq".to_owned());
        let global_read_only = config.global_read_only_collections.contains(&func.name);

        functions.insert(
            op_name.clone(),
            NdcFunctionDescriptor {
                operation_name: op_name,
                ndc_name: func.name.clone(),
                arguments: func.arguments.clone(),
                result_type: func.result_type.clone(),
                result_fields,
                has_tenant_arg,
                result_has_tenant_column,
                tenant_eq_operator,
                global_read_only,
            },
        );
    }

    // Map procedures.
    for proc_info in &raw_schema.procedures {
        let op_name = allocate_unique_op_name(&proc_info.name, &mut used_mutation_ops, "proc_");
        let side_effect = config
            .side_effect_overrides
            .get(&proc_info.name)
            .or_else(|| config.side_effect_overrides.get(&op_name))
            .copied()
            .unwrap_or(NdcSideEffectLevel::Irreversible);
        let compensation_operation = match config
            .compensations
            .get(&proc_info.name)
            .or_else(|| config.compensations.get(&op_name))
        {
            None => None,
            Some(c) => {
                if !is_allowed_graphql_identifier(c) || c.starts_with("__") {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!(
                            "compensation identifier on NDC procedure `{}` must be a valid non-dunder GraphQL identifier",
                            proc_info.name
                        ),
                    ));
                }
                Some(c.clone())
            }
        };
        let result_fields = proc_info
            .result_type
            .innermost_named()
            .and_then(|name| raw_schema.object_types.get(name))
            .map(|ot| ot.fields.clone())
            .unwrap_or_default();
        let has_top_level_tenant_arg = proc_info.arguments.contains_key(&config.tenant_column);
        let mut object_args_with_tenant = Vec::new();
        for (arg_name, arg_info) in &proc_info.arguments {
            if let Some(type_name) = arg_info.arg_type.innermost_named()
                && let Some(obj_ty) = raw_schema.object_types.get(type_name)
                && obj_ty.fields.contains_key(&config.tenant_column)
            {
                object_args_with_tenant.push(arg_name.clone());
            }
        }

        procedures.insert(
            op_name.clone(),
            NdcProcedureDescriptor {
                operation_name: op_name,
                ndc_name: proc_info.name.clone(),
                arguments: proc_info.arguments.clone(),
                result_type: proc_info.result_type.clone(),
                result_fields,
                side_effect,
                compensation_operation,
                has_top_level_tenant_arg,
                object_args_with_tenant,
            },
        );
    }

    let visible_collection_names: Vec<String> = raw_schema
        .collections
        .iter()
        .map(|c| c.name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let collection_salt = format!("{}:ndc-collections-v1", config.branch_id);
    let collection_sketch = compute_collection_identifier_sketch(
        &visible_collection_names,
        collection_salt.as_bytes(),
        DEFAULT_SKETCH_K,
    )?;

    let type_names = map_graphql_type_names(&raw_schema);
    let schema_sdl = build_ndc_sdl(
        config,
        &raw_schema,
        &collections,
        &functions,
        &procedures,
        &type_names,
    );

    let spec_hash = compute_ndc_spec_hash(
        config,
        &capabilities_digest,
        &schema_digest,
        &schema_sdl,
        &collection_sketch,
    );

    let operations = build_operation_descriptors(
        config,
        &raw_schema,
        &collections,
        &functions,
        &procedures,
        &capabilities_digest,
        &schema_digest,
        &collection_sketch,
    );

    let meta = build_meta_summary(&collections, &functions, &procedures);

    Ok(NdcSchema {
        capabilities,
        raw_capabilities,
        raw_schema,
        schema_sdl,
        operations,
        meta,
        capabilities_digest,
        schema_digest,
        spec_hash,
        collection_sketch,
        collections,
        functions,
        procedures,
        scalar_types: BTreeMap::new(), // populated below
        object_types: BTreeMap::new(), // populated below
    })
    .map(|mut s| {
        s.scalar_types = s.raw_schema.scalar_types.clone();
        s.object_types = s.raw_schema.object_types.clone();
        s
    })
}

/// Resolves the NDC equality comparison operator (`"_eq"`, `"=="`, etc.) for a column scalar type.
#[must_use]
pub fn resolve_equal_operator(
    scalar_types: &BTreeMap<String, NdcScalarType>,
    field_type: &NdcType,
) -> String {
    let Some(type_name) = field_type.innermost_named() else {
        return "_eq".to_owned();
    };
    let Some(scalar) = scalar_types.get(type_name) else {
        return "_eq".to_owned();
    };
    if let Some(def) = scalar.comparison_operators.get("_eq")
        && def.kind == "equal"
    {
        return "_eq".to_owned();
    }
    if let Some(def) = scalar.comparison_operators.get("==")
        && def.kind == "equal"
    {
        return "==".to_owned();
    }
    for (op_name, def) in &scalar.comparison_operators {
        if def.kind == "equal" {
            return op_name.clone();
        }
    }
    "_eq".to_owned()
}

fn extract_key_columns(col: &NdcCollectionInfo) -> Vec<String> {
    let mut keys = Vec::new();
    for constraint in col.uniqueness_constraints.values() {
        for c in &constraint.unique_columns {
            if !keys.contains(c) {
                keys.push(c.clone());
            }
        }
    }
    keys
}

/// Sanitizes an arbitrary NDC identifier into a valid GAP GraphQL identifier (`GQL-004`, `NGC-012`).
#[must_use]
pub fn sanitize_graphql_ident(raw: &str, reserved_prefix: &str) -> String {
    let mut buf = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            buf.push(ch);
        } else {
            buf.push('_');
        }
    }
    if buf.is_empty() {
        buf.push_str("ndc_item");
    }
    if buf.starts_with("__") || buf.as_bytes()[0].is_ascii_digit() {
        buf = format!("{reserved_prefix}{buf}");
    }
    if !is_allowed_graphql_identifier(&buf)
        || is_reserved_builtin_type(&buf)
        || is_reserved_root_field(&buf)
        || matches!(buf.as_str(), "Query" | "Mutation" | "Subscription")
    {
        buf = format!("{reserved_prefix}{buf}");
    }
    buf
}

fn allocate_unique_op_name(
    raw: &str,
    used: &mut BTreeSet<String>,
    collision_prefix: &str,
) -> String {
    let base = sanitize_graphql_ident(
        raw,
        if collision_prefix.is_empty() {
            "ndc_"
        } else {
            collision_prefix
        },
    );
    if used.insert(base.clone()) {
        return base;
    }
    let with_prefix = if collision_prefix.is_empty() {
        format!("ndc_{base}")
    } else {
        format!("{collision_prefix}{base}")
    };
    if used.insert(with_prefix.clone()) {
        return with_prefix;
    }
    for idx in 2_u32.. {
        let candidate = format!("{with_prefix}_{idx}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    with_prefix
}

struct GraphqlTypeNameMap {
    scalar_map: BTreeMap<String, String>,
    object_map: BTreeMap<String, String>,
    custom_scalars: BTreeSet<String>,
    enum_types: BTreeMap<String, Vec<String>>,
}

fn map_graphql_type_names(schema: &NdcSchemaResponse) -> GraphqlTypeNameMap {
    let mut scalar_map = BTreeMap::new();
    let mut object_map = BTreeMap::new();
    let mut custom_scalars = BTreeSet::new();
    let mut enum_types = BTreeMap::new();
    let mut used_types: BTreeSet<String> = [
        "Int",
        "Float",
        "String",
        "Boolean",
        "ID",
        "JSON",
        "DateTime",
        "Cursor",
        "Query",
        "Mutation",
        "Subscription",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();

    for (name, scalar) in &schema.scalar_types {
        if let Some(repr) = &scalar.representation {
            match repr.kind.as_str() {
                "boolean" => {
                    scalar_map.insert(name.clone(), "Boolean".to_owned());
                    continue;
                }
                "int8" | "int16" | "int32" | "uint8" | "uint16" => {
                    scalar_map.insert(name.clone(), "Int".to_owned());
                    continue;
                }
                "int64" | "uint32" | "uint64" => {
                    scalar_map.insert(name.clone(), "String".to_owned());
                    continue;
                }
                "float32" | "float64" => {
                    scalar_map.insert(name.clone(), "Float".to_owned());
                    continue;
                }
                "string" | "uuid" | "date" | "biginteger" | "bigdecimal" | "bytes" => {
                    scalar_map.insert(name.clone(), "String".to_owned());
                    continue;
                }
                "timestamp" | "timestamptz" => {
                    scalar_map.insert(name.clone(), "DateTime".to_owned());
                    continue;
                }
                "json" => {
                    scalar_map.insert(name.clone(), "JSON".to_owned());
                    continue;
                }
                "enum" if !repr.one_of.is_empty() => {
                    let enum_name = allocate_unique_type_name(name, &mut used_types);
                    let variants: Vec<String> = repr
                        .one_of
                        .iter()
                        .map(|v| sanitize_graphql_ident(v, "V_"))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    if !variants.is_empty() {
                        enum_types.insert(enum_name.clone(), variants);
                        scalar_map.insert(name.clone(), enum_name);
                        continue;
                    }
                }
                _ => {}
            }
        }
        if matches!(
            name.as_str(),
            "Boolean" | "Int" | "Float" | "String" | "ID" | "JSON" | "DateTime"
        ) {
            scalar_map.insert(name.clone(), name.clone());
        } else {
            let custom = allocate_unique_type_name(name, &mut used_types);
            custom_scalars.insert(custom.clone());
            scalar_map.insert(name.clone(), custom);
        }
    }

    for obj_name in schema.object_types.keys() {
        let gql_name = allocate_unique_type_name(obj_name, &mut used_types);
        object_map.insert(obj_name.clone(), gql_name);
    }

    GraphqlTypeNameMap {
        scalar_map,
        object_map,
        custom_scalars,
        enum_types,
    }
}

fn allocate_unique_type_name(raw: &str, used: &mut BTreeSet<String>) -> String {
    let base = sanitize_graphql_ident(raw, "Ndc_");
    if used.insert(base.clone()) {
        return base;
    }
    let prefixed = format!("Ndc_{base}");
    if used.insert(prefixed.clone()) {
        return prefixed;
    }
    for idx in 2_u32.. {
        let cand = format!("{prefixed}_{idx}");
        if used.insert(cand.clone()) {
            return cand;
        }
    }
    prefixed
}

fn render_ndc_type_to_graphql(
    ndc_type: &NdcType,
    names: &GraphqlTypeNameMap,
    input_mode: bool,
) -> String {
    render_ndc_type_inner(ndc_type, names, input_mode, false)
}

fn render_ndc_type_inner(
    ndc_type: &NdcType,
    names: &GraphqlTypeNameMap,
    input_mode: bool,
    nullable: bool,
) -> String {
    let base = match ndc_type {
        NdcType::Nullable { underlying_type } => {
            return render_ndc_type_inner(underlying_type, names, input_mode, true);
        }
        NdcType::Array { element_type } => {
            let inner = render_ndc_type_inner(element_type, names, input_mode, false);
            format!("[{inner}]")
        }
        NdcType::Predicate { .. } => "JSON".to_owned(),
        NdcType::Named { name } => {
            if let Some(mapped) = names.scalar_map.get(name) {
                mapped.clone()
            } else if let Some(obj) = names.object_map.get(name) {
                if input_mode {
                    format!("{obj}Input")
                } else {
                    obj.clone()
                }
            } else {
                match name.as_str() {
                    "Int" | "Int8" | "Int16" | "Int32" => "Int".to_owned(),
                    "Int64" | "UInt32" | "UInt64" => "String".to_owned(),
                    "Float" | "Float32" | "Float64" => "Float".to_owned(),
                    "Boolean" | "Bool" => "Boolean".to_owned(),
                    "ID" => "ID".to_owned(),
                    "DateTime" => "DateTime".to_owned(),
                    "JSON" => "JSON".to_owned(),
                    _ => "String".to_owned(),
                }
            }
        }
    };
    if nullable { base } else { format!("{base}!") }
}

fn lookup_pii_kind<'a>(
    config: &'a NdcConfig,
    object_type_name: &str,
    collections_for_type: &[&NdcCollectionDescriptor],
    field_name: &str,
) -> Option<&'a str> {
    for col in collections_for_type {
        let col_key = format!("{}.{field_name}", col.ndc_name);
        if let Some(kind) = config.pii_fields.get(&col_key) {
            return Some(kind.as_str());
        }
    }
    let type_key = format!("{object_type_name}.{field_name}");
    if let Some(kind) = config.pii_fields.get(&type_key) {
        return Some(kind.as_str());
    }
    config.pii_fields.get(field_name).map(String::as_str)
}

fn build_ndc_sdl(
    config: &NdcConfig,
    schema: &NdcSchemaResponse,
    collections: &BTreeMap<String, NdcCollectionDescriptor>,
    functions: &BTreeMap<String, NdcFunctionDescriptor>,
    procedures: &BTreeMap<String, NdcProcedureDescriptor>,
    names: &GraphqlTypeNameMap,
) -> String {
    let mut sdl = String::new();

    for scalar in &names.custom_scalars {
        sdl.push_str(&format!("scalar {scalar}\n"));
    }
    for (enum_name, variants) in &names.enum_types {
        sdl.push_str(&format!("enum {enum_name} {{\n"));
        for v in variants {
            sdl.push_str(&format!("  {v}\n"));
        }
        sdl.push_str("}\n");
    }

    // Track object types referenced as inputs so we only emit needed `input <T>Input` types.
    let mut input_object_types: BTreeSet<String> = BTreeSet::new();
    for func in functions.values() {
        for arg in func.arguments.values() {
            collect_referenced_objects(&arg.arg_type, schema, &mut input_object_types);
        }
    }
    for proc_info in procedures.values() {
        for arg in proc_info.arguments.values() {
            collect_referenced_objects(&arg.arg_type, schema, &mut input_object_types);
        }
    }
    for col in collections.values() {
        for arg in col.arguments.values() {
            collect_referenced_objects(&arg.arg_type, schema, &mut input_object_types);
        }
    }

    // Emit GraphQL Object types.
    for (raw_obj_name, obj_type) in &schema.object_types {
        let gql_obj_name = names
            .object_map
            .get(raw_obj_name)
            .cloned()
            .unwrap_or_else(|| sanitize_graphql_ident(raw_obj_name, "Ndc_"));
        let matching_cols: Vec<&NdcCollectionDescriptor> = collections
            .values()
            .filter(|c| c.object_type_name == *raw_obj_name)
            .collect();

        let mut key_directives = String::new();
        let mut seen_keys: BTreeSet<String> = BTreeSet::new();
        for col in &matching_cols {
            if !col.key_columns.is_empty() {
                let joined = col
                    .key_columns
                    .iter()
                    .map(|k| sanitize_graphql_ident(k, "f_"))
                    .collect::<Vec<_>>()
                    .join(" ");
                if seen_keys.insert(joined.clone()) {
                    key_directives.push_str(&format!(" @key(fields: \"{joined}\")"));
                }
            }
        }

        sdl.push_str(&format!("type {gql_obj_name}{key_directives} {{\n"));
        if obj_type.fields.is_empty() {
            sdl.push_str("  _empty: Boolean\n");
        } else {
            for (field_name, field_def) in &obj_type.fields {
                let gql_field = sanitize_graphql_ident(field_name, "f_");
                let gql_ty = render_ndc_type_to_graphql(&field_def.field_type, names, false);
                let pii_suffix =
                    match lookup_pii_kind(config, raw_obj_name, &matching_cols, field_name) {
                        Some(kind) => format!(" @pii(kind: \"{kind}\")"),
                        None => String::new(),
                    };
                sdl.push_str(&format!("  {gql_field}: {gql_ty}{pii_suffix}\n"));
            }
        }
        sdl.push_str("}\n");
    }

    // Emit InputObject types used in procedure/function arguments.
    for raw_obj_name in &input_object_types {
        if let Some(obj_type) = schema.object_types.get(raw_obj_name) {
            let gql_obj_name = names
                .object_map
                .get(raw_obj_name)
                .cloned()
                .unwrap_or_else(|| sanitize_graphql_ident(raw_obj_name, "Ndc_"));
            sdl.push_str(&format!("input {gql_obj_name}Input {{\n"));
            if obj_type.fields.is_empty() {
                sdl.push_str("  _empty: Boolean\n");
            } else {
                for (field_name, field_def) in &obj_type.fields {
                    let gql_field = sanitize_graphql_ident(field_name, "f_");
                    let gql_ty = render_ndc_type_to_graphql(&field_def.field_type, names, true);
                    sdl.push_str(&format!("  {gql_field}: {gql_ty}\n"));
                }
            }
            sdl.push_str("}\n");
        }
    }

    // Emit `type Query`.
    sdl.push_str("type Query {\n");
    if collections.is_empty() && functions.is_empty() {
        sdl.push_str("  _ndcPing: Boolean! @sideEffect(level: NONE) @cost(weight: 1)\n");
    } else {
        for col in collections.values() {
            let obj_gql = names
                .object_map
                .get(&col.object_type_name)
                .cloned()
                .unwrap_or_else(|| sanitize_graphql_ident(&col.object_type_name, "Ndc_"));
            let mut args_parts = Vec::new();
            for (arg_name, arg_info) in &col.arguments {
                let g_arg = sanitize_graphql_ident(arg_name, "a_");
                let g_ty = render_ndc_type_to_graphql(&arg_info.arg_type, names, true);
                args_parts.push(format!("{g_arg}: {g_ty}"));
            }
            args_parts.push(format!("limit: Int = {}", config.max_rows));
            args_parts.push("offset: Int = 0".to_owned());
            let args_str = format!("({})", args_parts.join(", "));
            let weight = if col.key_columns.is_empty() { 5 } else { 2 };
            sdl.push_str(&format!(
                "  {}{args_str}: [{obj_gql}!]! @sideEffect(level: NONE) @cost(weight: {weight}, listSize: 20)\n",
                col.operation_name
            ));
        }

        for func in functions.values() {
            let ret_gql = render_ndc_type_to_graphql(&func.result_type, names, false);
            let args_str = format_graphql_args(&func.arguments, names);
            sdl.push_str(&format!(
                "  {}{args_str}: {ret_gql} @sideEffect(level: NONE) @cost(weight: 3, listSize: 20)\n",
                func.operation_name
            ));
        }
    }
    sdl.push_str("}\n");

    // Emit `type Mutation` when procedures exist.
    if !procedures.is_empty() {
        sdl.push_str("type Mutation {\n");
        for proc_desc in procedures.values() {
            let ret_gql = render_ndc_type_to_graphql(&proc_desc.result_type, names, false);
            let args_str = format_graphql_args(&proc_desc.arguments, names);
            let comp_str = match &proc_desc.compensation_operation {
                Some(c) if is_allowed_graphql_identifier(c) && !c.starts_with("__") => {
                    format!(" @compensate(with: \"{c}\")")
                }
                _ => String::new(),
            };
            sdl.push_str(&format!(
                "  {}{args_str}: {ret_gql} @sideEffect(level: {}, idempotent: false, dryRun: true){comp_str} @cost(weight: 5)\n",
                proc_desc.operation_name,
                proc_desc.side_effect.as_sdl_level()
            ));
        }
        sdl.push_str("}\n");
    }

    sdl
}

fn collect_referenced_objects(
    ty: &NdcType,
    schema: &NdcSchemaResponse,
    out: &mut BTreeSet<String>,
) {
    match ty {
        NdcType::Nullable { underlying_type } => {
            collect_referenced_objects(underlying_type, schema, out);
        }
        NdcType::Array { element_type } => {
            collect_referenced_objects(element_type, schema, out);
        }
        NdcType::Predicate { object_type_name } => {
            if schema.object_types.contains_key(object_type_name) {
                out.insert(object_type_name.clone());
            }
        }
        NdcType::Named { name } => {
            if schema.object_types.contains_key(name)
                && out.insert(name.clone())
                && let Some(obj) = schema.object_types.get(name)
            {
                for field in obj.fields.values() {
                    collect_referenced_objects(&field.field_type, schema, out);
                }
            }
        }
    }
}

fn format_graphql_args(
    args: &BTreeMap<String, NdcArgumentInfo>,
    names: &GraphqlTypeNameMap,
) -> String {
    if args.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = args
        .iter()
        .map(|(k, info)| {
            let g_k = sanitize_graphql_ident(k, "a_");
            let g_ty = render_ndc_type_to_graphql(&info.arg_type, names, true);
            format!("{g_k}: {g_ty}")
        })
        .collect();
    format!("({})", parts.join(", "))
}

#[allow(clippy::too_many_arguments)]
fn build_operation_descriptors(
    config: &NdcConfig,
    schema: &NdcSchemaResponse,
    collections: &BTreeMap<String, NdcCollectionDescriptor>,
    functions: &BTreeMap<String, NdcFunctionDescriptor>,
    procedures: &BTreeMap<String, NdcProcedureDescriptor>,
    capabilities_digest: &str,
    schema_digest: &str,
    collection_sketch: &SketchResponse,
) -> Vec<OperationDescriptor> {
    let mut ops = Vec::with_capacity(collections.len() + functions.len() + procedures.len());
    let sketch_summary: String = collection_sketch
        .bottom_k_hashes
        .iter()
        .take(64)
        .map(|h| format!("{h:016x}"))
        .collect::<Vec<_>>()
        .join(",");

    for col in collections.values() {
        let mut input_props = Map::new();
        let mut required = Vec::new();
        for (arg_name, arg_info) in &col.arguments {
            input_props.insert(
                arg_name.clone(),
                ndc_type_to_json_schema(&arg_info.arg_type, schema),
            );
            if !arg_info.arg_type.is_nullable() {
                required.push(arg_name.clone());
            }
        }
        input_props.insert(
            "limit".to_owned(),
            json!({ "type": "integer", "minimum": 1, "maximum": config.max_rows }),
        );
        input_props.insert(
            "offset".to_owned(),
            json!({ "type": "integer", "minimum": 0 }),
        );

        let mut output_props = Map::new();
        let mut pii_list = Vec::new();
        for (field_name, field_def) in &col.fields {
            output_props.insert(
                field_name.clone(),
                ndc_type_to_json_schema(&field_def.field_type, schema),
            );
            if let Some(kind) = lookup_pii_kind(config, &col.object_type_name, &[col], field_name) {
                pii_list.push(format!("{field_name}:{kind}"));
            }
        }

        let mut annotations = HashMap::new();
        annotations.insert("ndc_kind".to_owned(), "collection".to_owned());
        annotations.insert("ndc_collection".to_owned(), col.ndc_name.clone());
        annotations.insert("ndc_object_type".to_owned(), col.object_type_name.clone());
        annotations.insert(
            "ndc_tenant_isolated".to_owned(),
            col.has_tenant_column.to_string(),
        );
        annotations.insert(
            "ndc_global_read_only".to_owned(),
            col.global_read_only.to_string(),
        );
        annotations.insert(
            "ndc_capabilities_digest".to_owned(),
            capabilities_digest.to_owned(),
        );
        annotations.insert("ndc_schema_digest".to_owned(), schema_digest.to_owned());
        if !sketch_summary.is_empty() {
            annotations.insert("ndc_collection_sketch".to_owned(), sketch_summary.clone());
        }
        if !pii_list.is_empty() {
            annotations.insert("ndc_pii_fields".to_owned(), pii_list.join(","));
        }
        if !col.foreign_keys.is_empty() {
            let fk_str = col
                .foreign_keys
                .iter()
                .map(|(fk_name, fk)| format!("{fk_name}:{}", fk.foreign_collection))
                .collect::<Vec<_>>()
                .join(",");
            annotations.insert("ndc_foreign_keys".to_owned(), fk_str);
        }

        ops.push(OperationDescriptor {
            name: col.operation_name.clone(),
            kind: OpKind::Query as i32,
            description: format!("NDC v0.2 collection `{}`", col.ndc_name),
            input_schema: Some(json_map_to_prost_struct(&json_schema_object(
                input_props,
                &required,
            ))),
            output_schema: Some(json_map_to_prost_struct(&json_schema_object(
                output_props,
                &[],
            ))),
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: if col.key_columns.is_empty() { 5 } else { 2 },
            pagination: PaginationKind::PaginationOffset as i32,
            key_fields: col.key_columns.clone(),
            annotations,
        });
    }

    for func in functions.values() {
        let (input_schema, output_schema) =
            build_callable_schemas(&func.arguments, &func.result_type, schema);
        let mut annotations = HashMap::new();
        annotations.insert("ndc_kind".to_owned(), "function".to_owned());
        annotations.insert("ndc_function".to_owned(), func.ndc_name.clone());
        annotations.insert(
            "ndc_capabilities_digest".to_owned(),
            capabilities_digest.to_owned(),
        );
        annotations.insert("ndc_schema_digest".to_owned(), schema_digest.to_owned());

        ops.push(OperationDescriptor {
            name: func.operation_name.clone(),
            kind: OpKind::Query as i32,
            description: format!("NDC v0.2 read-only function `{}`", func.ndc_name),
            input_schema: Some(json_map_to_prost_struct(&input_schema)),
            output_schema: Some(json_map_to_prost_struct(&output_schema)),
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 3,
            pagination: PaginationKind::PaginationNone as i32,
            key_fields: Vec::new(),
            annotations,
        });
    }

    for proc_desc in procedures.values() {
        let (input_schema, output_schema) =
            build_callable_schemas(&proc_desc.arguments, &proc_desc.result_type, schema);
        let mut annotations = HashMap::new();
        annotations.insert("ndc_kind".to_owned(), "procedure".to_owned());
        annotations.insert("ndc_procedure".to_owned(), proc_desc.ndc_name.clone());
        annotations.insert(
            "ndc_side_effect".to_owned(),
            proc_desc.side_effect.as_sdl_level().to_owned(),
        );
        annotations.insert(
            "ndc_capabilities_digest".to_owned(),
            capabilities_digest.to_owned(),
        );
        annotations.insert("ndc_schema_digest".to_owned(), schema_digest.to_owned());

        ops.push(OperationDescriptor {
            name: proc_desc.operation_name.clone(),
            kind: OpKind::Mutation as i32,
            description: format!("NDC v0.2 mutation procedure `{}`", proc_desc.ndc_name),
            input_schema: Some(json_map_to_prost_struct(&input_schema)),
            output_schema: Some(json_map_to_prost_struct(&output_schema)),
            side_effect_hint: proc_desc.side_effect.to_proto_hint() as i32,
            idempotent_hint: false,
            supports_dry_run: true,
            compensation_operation: proc_desc.compensation_operation.clone().unwrap_or_default(),
            examples: Vec::new(),
            cost_weight: 5,
            pagination: PaginationKind::PaginationNone as i32,
            key_fields: Vec::new(),
            annotations,
        });
    }

    ops
}

fn build_callable_schemas(
    arguments: &BTreeMap<String, NdcArgumentInfo>,
    result_type: &NdcType,
    schema: &NdcSchemaResponse,
) -> (Map<String, Value>, Map<String, Value>) {
    let mut input_props = Map::new();
    let mut required = Vec::new();
    for (name, arg) in arguments {
        input_props.insert(name.clone(), ndc_type_to_json_schema(&arg.arg_type, schema));
        if !arg.arg_type.is_nullable() {
            required.push(name.clone());
        }
    }
    let output_schema = match result_type.innermost_named() {
        Some(obj_name) if schema.object_types.contains_key(obj_name) => {
            let mut props = Map::new();
            if let Some(obj) = schema.object_types.get(obj_name) {
                for (fname, fdef) in &obj.fields {
                    props.insert(
                        fname.clone(),
                        ndc_type_to_json_schema(&fdef.field_type, schema),
                    );
                }
            }
            json_schema_object(props, &[])
        }
        _ => {
            let mut props = Map::new();
            props.insert(
                "__value".to_owned(),
                ndc_type_to_json_schema(result_type, schema),
            );
            json_schema_object(props, &[])
        }
    };
    (json_schema_object(input_props, &required), output_schema)
}

fn ndc_type_to_json_schema(ndc_type: &NdcType, schema: &NdcSchemaResponse) -> Value {
    match ndc_type {
        NdcType::Nullable { underlying_type } => {
            let mut inner = ndc_type_to_json_schema(underlying_type, schema);
            if let Some(obj) = inner.as_object_mut()
                && let Some(Value::String(ty)) = obj.get("type").cloned()
            {
                obj.insert("type".to_owned(), json!([ty, "null"]));
            }
            inner
        }
        NdcType::Array { element_type } => json!({
            "type": "array",
            "items": ndc_type_to_json_schema(element_type, schema),
        }),
        NdcType::Predicate { .. } => json!({
            "type": "object",
            "additionalProperties": true,
        }),
        NdcType::Named { name } => {
            if let Some(obj) = schema.object_types.get(name) {
                let mut props = Map::new();
                for (fname, fdef) in &obj.fields {
                    props.insert(
                        fname.clone(),
                        ndc_type_to_json_schema(&fdef.field_type, schema),
                    );
                }
                return json!({
                    "type": "object",
                    "properties": props,
                });
            }
            if let Some(scalar) = schema.scalar_types.get(name)
                && let Some(repr) = &scalar.representation
            {
                return match repr.kind.as_str() {
                    "boolean" => json!({ "type": "boolean" }),
                    "int8" | "int16" | "int32" | "uint8" | "uint16" => {
                        json!({ "type": "integer" })
                    }
                    "int64" | "uint32" | "uint64" => json!({ "type": "string" }),
                    "float32" | "float64" => json!({ "type": "number" }),
                    "json" => {
                        json!({ "type": ["object", "array", "string", "number", "boolean", "null"] })
                    }
                    "enum" if !repr.one_of.is_empty() => {
                        json!({ "type": "string", "enum": repr.one_of })
                    }
                    _ => json!({ "type": "string" }),
                };
            }
            match name.as_str() {
                "Int" | "Int8" | "Int16" | "Int32" => json!({ "type": "integer" }),
                "Int64" | "UInt32" | "UInt64" => json!({ "type": "string" }),
                "Float" | "Float32" | "Float64" => json!({ "type": "number" }),
                "Boolean" | "Bool" => json!({ "type": "boolean" }),
                "JSON" => {
                    json!({ "type": ["object", "array", "string", "number", "boolean", "null"] })
                }
                _ => json!({ "type": "string" }),
            }
        }
    }
}

fn json_schema_object(properties: Map<String, Value>, required: &[String]) -> Map<String, Value> {
    let mut root = Map::new();
    root.insert(
        "$schema".to_owned(),
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned()),
    );
    root.insert("type".to_owned(), Value::String("object".to_owned()));
    root.insert("properties".to_owned(), Value::Object(properties));
    if !required.is_empty() {
        root.insert(
            "required".to_owned(),
            Value::Array(required.iter().cloned().map(Value::String).collect()),
        );
    }
    root.insert("additionalProperties".to_owned(), Value::Bool(false));
    root
}

fn build_meta_summary(
    collections: &BTreeMap<String, NdcCollectionDescriptor>,
    functions: &BTreeMap<String, NdcFunctionDescriptor>,
    procedures: &BTreeMap<String, NdcProcedureDescriptor>,
) -> MetaSummary {
    let mut node_categories = vec!["ndc".to_owned(), "ndc:v0.2".to_owned()];
    let mut edge_predicates = Vec::new();

    for col in collections.values() {
        node_categories.push(format!("collection:{}", col.ndc_name));
        for (fk_name, fk) in &col.foreign_keys {
            edge_predicates.push(format!(
                "{}->{}:{}",
                col.ndc_name, fk.foreign_collection, fk_name
            ));
        }
    }

    let synopsis_hint = format!(
        "NDC v0.2 bridge ({} collections, {} functions, {} procedures)",
        collections.len(),
        functions.len(),
        procedures.len()
    );

    MetaSummary {
        node_categories,
        edge_predicates,
        synopsis_hint,
    }
}

// ---------------------------------------------------------------------------
// Canonicalization, BLAKE3 Digests & Bottom-k BLAKE3 Sketches (`NDC-006`, `NGC-050`)
// ---------------------------------------------------------------------------

/// Recursively canonicalizes a JSON value (sorted object keys, normalized `-0.0` / integral `f64`).
#[must_use]
pub fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Null | Value::Bool(_) | Value::String(_) => val.clone(),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                Value::Number(i.into())
            } else if let Some(u) = num.as_u64() {
                Value::Number(u.into())
            } else if let Some(f) = num.as_f64() {
                let norm = if f == 0.0 { 0.0 } else { f };
                if norm.is_finite()
                    && norm.fract() == 0.0
                    && (-MAX_EXACT_F64_INT..=MAX_EXACT_F64_INT).contains(&norm)
                {
                    #[allow(clippy::cast_possible_truncation)]
                    return Value::Number((norm as i64).into());
                }
                serde_json::Number::from_f64(norm).map_or(Value::Null, Value::Number)
            } else {
                val.clone()
            }
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_json(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
    }
}

fn canonicalize_ndc_schema(raw: &NdcSchemaResponse) -> NgcResult<Value> {
    let mut normalized = raw.clone();
    normalized.collections.sort_by(|a, b| a.name.cmp(&b.name));
    normalized.functions.sort_by(|a, b| a.name.cmp(&b.name));
    normalized.procedures.sort_by(|a, b| a.name.cmp(&b.name));
    let val = serde_json::to_value(&normalized).map_err(|e| {
        NgcErrorInfo::new(
            NgcErrorCode::Internal,
            format!("failed to serialize canonical NDC schema: {e}"),
        )
    })?;
    Ok(canonicalize_json(&val))
}

fn compute_canonical_json_digest<T: Serialize>(value: &T) -> NgcResult<String> {
    let raw = serde_json::to_value(value).map_err(|e| {
        NgcErrorInfo::new(
            NgcErrorCode::Internal,
            format!("failed to serialize canonical NDC document: {e}"),
        )
    })?;
    Ok(compute_canonical_value_digest(&canonicalize_json(&raw)))
}

fn compute_canonical_value_digest(canonical: &Value) -> String {
    let bytes = canonical.to_string();
    let digest = blake3_hash(bytes.as_bytes());
    hex_encode(&digest)
}

fn compute_ndc_spec_hash(
    config: &NdcConfig,
    capabilities_digest: &str,
    schema_digest: &str,
    schema_sdl: &str,
    collection_sketch: &SketchResponse,
) -> String {
    let mut parts = vec![
        config.branch_id.clone(),
        config.connector_version.clone(),
        config.tenant_column.clone(),
        config.read_only.to_string(),
        config.max_rows.to_string(),
        config.max_batch_size.to_string(),
        config.max_response_bytes.to_string(),
        capabilities_digest.to_owned(),
        schema_digest.to_owned(),
        schema_sdl.to_owned(),
        collection_sketch.distinct_estimate.to_string(),
    ];
    for col in &config.global_read_only_collections {
        parts.push(format!("gro:{col}"));
    }
    for (k, v) in &config.pii_fields {
        parts.push(format!("pii:{k}={v}"));
    }
    for (k, v) in &config.side_effect_overrides {
        parts.push(format!("se:{k}={}", v.as_sdl_level()));
    }
    for h in &collection_sketch.bottom_k_hashes {
        parts.push(format!("sk:{h:016x}"));
    }
    let joined = parts.join("\x00");
    let digest = blake3_hash(joined.as_bytes());
    hex_encode(&digest)
}

/// Computes a salted 64-bit truncated BLAKE3 hash `blake3(salt || value)` (`NGC-050`).
#[must_use]
pub fn blake3_truncated_u64(salt: &[u8], value: &[u8]) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(salt);
    hasher.update(value);
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Computes a bounded ascending bottom-k BLAKE3 [`SketchResponse`] over collection identifiers
/// (`NDC-006`, `NGC-050`). Raw identifier values are never returned.
pub fn compute_collection_identifier_sketch(
    collection_names: &[String],
    salt: &[u8],
    bottom_k: u32,
) -> NgcResult<SketchResponse> {
    if bottom_k == 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "bottom_k must be >= 1 (NGC-050)",
        ));
    }
    let k = (bottom_k.min(MAX_SKETCH_K)) as usize;
    let mut hashes = BTreeSet::new();
    let mut sample_count = 0_u32;
    for name in collection_names {
        sample_count = sample_count.saturating_add(1);
        hashes.insert(blake3_truncated_u64(salt, name.as_bytes()));
    }
    let distinct_estimate = hashes.len() as u64;
    let uniqueness_ratio = if sample_count == 0 {
        0.0
    } else {
        distinct_estimate as f64 / f64::from(sample_count)
    };
    let bottom_k_hashes: Vec<u64> = hashes.into_iter().take(k).collect();
    let exact = distinct_estimate <= u64::try_from(k).unwrap_or(u64::MAX);
    Ok(SketchResponse {
        distinct_estimate,
        null_ratio: 0.0,
        uniqueness_ratio,
        bottom_k_hashes,
        sample_count,
        value_kind: "string".to_owned(),
        exact,
    })
}

/// Computes a salted bottom-k 64-bit BLAKE3 column [`SketchResponse`] over NDC JSON rows (`NGC-050`, `NDC-006`).
///
/// Raw values are NEVER included in the output.
pub fn compute_json_column_sketch(
    rows: &[Map<String, Value>],
    field_path: &str,
    salt: &[u8],
    bottom_k: u32,
    sample_cap: usize,
    exact: bool,
) -> NgcResult<SketchResponse> {
    if bottom_k == 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "bottom_k must be >= 1 (NGC-050)",
        ));
    }
    let k = (bottom_k.min(MAX_SKETCH_K)) as usize;
    let mut sample_count = 0_u32;
    let mut null_count = 0_u32;
    let mut all_hashes = BTreeSet::new();
    let mut value_kind = "other".to_owned();

    for row in rows.iter().take(sample_cap) {
        sample_count = sample_count.saturating_add(1);
        let Some(val) = lookup_json_field_path(row, field_path) else {
            null_count = null_count.saturating_add(1);
            continue;
        };

        let canonical = match val {
            Value::Null => {
                null_count = null_count.saturating_add(1);
                continue;
            }
            Value::Bool(b) => {
                value_kind = "other".to_owned();
                b.to_string()
            }
            Value::Number(num) => {
                if let Some(i) = num.as_i64() {
                    value_kind = "integer".to_owned();
                    i.to_string()
                } else if let Some(u) = num.as_u64() {
                    value_kind = "integer".to_owned();
                    u.to_string()
                } else if let Some(f) = num.as_f64() {
                    let norm = if f == 0.0 { 0.0 } else { f };
                    if norm.is_finite()
                        && norm.fract() == 0.0
                        && (-MAX_EXACT_F64_INT..=MAX_EXACT_F64_INT).contains(&norm)
                    {
                        value_kind = "integer".to_owned();
                        #[allow(clippy::cast_possible_truncation)]
                        (norm as i64).to_string()
                    } else {
                        value_kind = "float".to_owned();
                        format!("{norm}")
                    }
                } else {
                    value_kind = "other".to_owned();
                    num.to_string()
                }
            }
            Value::String(s) => {
                value_kind = if looks_like_uuid(s) {
                    "uuid".to_owned()
                } else {
                    "string".to_owned()
                };
                s.clone()
            }
            Value::Array(_) | Value::Object(_) => {
                value_kind = "other".to_owned();
                canonicalize_json(val).to_string()
            }
        };

        all_hashes.insert(blake3_truncated_u64(salt, canonical.as_bytes()));
    }

    let distinct_estimate = all_hashes.len() as u64;
    let non_null = sample_count.saturating_sub(null_count);
    let null_ratio = if sample_count == 0 {
        0.0
    } else {
        f64::from(null_count) / f64::from(sample_count)
    };
    let uniqueness_ratio = if non_null == 0 {
        0.0
    } else {
        distinct_estimate as f64 / f64::from(non_null)
    };
    let bottom_k_hashes: Vec<u64> = all_hashes.into_iter().take(k).collect();

    Ok(SketchResponse {
        distinct_estimate,
        null_ratio,
        uniqueness_ratio,
        bottom_k_hashes,
        sample_count,
        value_kind,
        exact,
    })
}

fn lookup_json_field_path<'a>(row: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    if let Some(direct) = row.get(path) {
        return Some(direct);
    }
    let mut parts = path.split('.');
    let first = parts.next()?;
    let mut current = row.get(first)?;
    for segment in parts {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

fn looks_like_uuid(s: &str) -> bool {
    s.len() == 36
        && s.chars().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}
