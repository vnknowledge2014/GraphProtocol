//! Hasura v3 OpenDD / Native Data Connector (NDC v0.2) `NativeGraphConnector` adapter (`L4`, `NDC-001`..`NDC-008`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod config;
pub mod connector;
pub mod error;
pub mod query;
pub mod schema;
pub mod transport;

#[cfg(test)]
mod tests;

pub use config::{
    DEFAULT_MAX_BATCH_SIZE, DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_ROWS,
    DEFAULT_MAX_UPSTREAM_BODY_BYTES, DEFAULT_TENANT_COLUMN, DEFAULT_TIMEOUT, MAX_NDC_ROWS,
    NdcAuthConfig, NdcConfig, NdcConfigError, NdcSideEffectLevel, resolve_vault_secret,
};
pub use connector::{
    NdcConnector, compute_approval_args_hash_canonical, compute_approval_args_hash_raw,
};
pub use error::{
    NDC_ACCESS_DENIED_MSG, map_http_status_error, sanitize_message, sanitize_upstream_error,
    scrub_untrusted_diagnostic, scrub_untrusted_json,
};
pub use query::{
    ADVERTISED_NDC_PREDICATE_OPS, CompiledNdcForeachBatch, CompiledNdcQuery, NdcArgument,
    NdcComparisonTarget, NdcComparisonValue, NdcExplainResponse, NdcExpression, NdcField,
    NdcMutationOperation, NdcMutationOperationResult, NdcMutationRequest, NdcMutationResponse,
    NdcNestedField, NdcOrderBy, NdcOrderByElement, NdcOrderByTarget, NdcOrderDirection, NdcQuery,
    NdcQueryRequest, NdcRelationship, NdcRowSet, ResolvedReadTarget, compile_foreach_batch,
    compile_procedure_mutation, compile_single_query, validate_tenant_scope,
};
pub use schema::{
    DEFAULT_SKETCH_K, MAX_SKETCH_K, MAX_SKETCH_SAMPLE, NdcArgumentInfo, NdcCapabilities,
    NdcCapabilitiesResponse, NdcCollectionDescriptor, NdcCollectionInfo,
    NdcComparisonOperatorDefinition, NdcForeignKeyConstraint, NdcFunctionDescriptor,
    NdcFunctionInfo, NdcMutationCapabilities, NdcObjectField, NdcObjectType, NdcParsedCapabilities,
    NdcProcedureDescriptor, NdcProcedureInfo, NdcQueryCapabilities, NdcRelationshipCapabilities,
    NdcScalarType, NdcSchema, NdcSchemaResponse, NdcType, NdcTypeRepresentation,
    NdcUniquenessConstraint, blake3_truncated_u64, build_ndc_schema,
    compute_collection_identifier_sketch, compute_json_column_sketch, validate_ndc_capabilities,
};
pub use transport::{GapNetNdcTransport, NdcDnsResolver, NdcTransport, StaticPinnedResolver};

/// Canonical custom protocol identifier emitted on `gap.toml` `ndc` branches (`DATA-012`).
pub const NDC_CUSTOM_PROTOCOL_NAME: &str = "ndc";

/// Returns the canonical custom protocol identifier for `gap-ngc-ndc` (`DATA-012`).
#[must_use]
pub fn ndc_adapter_protocol_name() -> &'static str {
    NDC_CUSTOM_PROTOCOL_NAME
}
