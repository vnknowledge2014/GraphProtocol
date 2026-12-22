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
    CostSummary, GapExtensions, GraphqlError, ResponseProvenance, ResponseRedactor,
    map_ngc_error_with_redactor,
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

mod authz;
mod classify;
mod direct_mutation;
mod pipeline_stage;
mod receipts;
mod standard_exec;
mod submit_task_authz;
mod subscribe_exec;
mod surface;
#[cfg(test)]
mod tests;
mod visibility;

pub use authz::{CedarSubscriptionAuthorizer, evaluate_authz};
pub use classify::{classify_operation, delegation_principals};
pub use direct_mutation::{RuntimeExecAttribution, execute_direct_mutation};
pub use pipeline_stage::{
    execute_pipeline_stage, extract_approval_proofs, finalize_pipeline_receipt,
    finalize_pipeline_receipt_with_redactor, graphql_errors_to_task_errors,
    normalize_pipeline_step_errors,
};
pub use receipts::{
    apply_authz_outcome_to_response, apply_authz_report_to_response, attach_standard_receipt,
    map_peer_receipts_to_sub_receipts,
};
pub use standard_exec::execute_standard_plan;
pub use submit_task_authz::{
    authorize_submit_task_steps_step_zero, authorize_submit_task_steps_step_zero_with_limits,
};
pub use surface::{
    CollectedGraphqlField, coerced_vars_map, collect_active_graphql_fields,
    eval_ast_directives_included, project_graphql_json_value, schema_field_inner_type,
    serde_to_gap_json,
};
pub use visibility::RequestPolicyVisibility;

pub(crate) use classify::{
    check_operation_branches_usable, check_plan_branches_usable, check_touched_branches_usable,
    has_active_builtin_operation, mix_active_root_directive_hash,
    strip_builtin_and_skipped_root_selections,
};
pub(crate) use direct_mutation::{
    execute_direct_mutation_with_attribution, execute_direct_mutation_with_root_merge,
    standard_query_runtime_attribution,
};
pub(crate) use receipts::{attach_standard_receipt_with_extra, executed_plan_touches_sensitive};
pub(crate) use standard_exec::{
    build_transport_redactor, execute_standard_plan_with_executed_branches,
};
pub(crate) use submit_task_authz::authorize_submit_task_precheck;
pub(crate) use subscribe_exec::spawn_branch_subscription_sse;
pub(crate) use visibility::{
    collect_executed_branches_from_plan, fold_active_joins_in_plan,
    validated_uses_only_visible_elements,
};

#[allow(unused_imports)]
use authz::*;
#[allow(unused_imports)]
use classify::*;
#[allow(unused_imports)]
use direct_mutation::*;
#[allow(unused_imports)]
use pipeline_stage::*;
#[allow(unused_imports)]
use receipts::*;
#[allow(unused_imports)]
use standard_exec::*;
#[allow(unused_imports)]
use submit_task_authz::*;
#[allow(unused_imports)]
use surface::*;
#[allow(unused_imports)]
use visibility::*;

/// High-level dispatch category for a validated GAP-QL operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationDispatchKind {
    /// Standard GraphQL query (`Fetch`, `Parallel`, `Sequence`, `Join`).
    StandardQuery,
    /// `GapQuery.pipeline` or `GapMutation.runPipeline`.
    Pipeline,
    /// Direct branch mutation (`mutation { createTicket(...) }`, `upsertPoints(...)`, etc.).
    DirectMutation,
    /// Hardened branch GraphQL subscription streamed over `graphql-sse` (`GQLX-009`, `GQLX-010`).
    BranchSubscription,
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
