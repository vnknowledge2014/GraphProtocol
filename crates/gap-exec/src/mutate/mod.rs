//! Mutation pipeline: side-effect policy, approval gate, Ed25519 `ApprovalProof`, idempotency,
//! dry-run, and mutation audit persistence (`RUN-070`..`RUN-075`, `NGC-030`..`NGC-033`, `INV-11`).

pub mod approval;
pub mod pipeline;

#[cfg(test)]
mod tests;

pub use approval::{
    ApprovalDecisionOutcome, ApprovalGate, ApprovalRejectionPrep, ApprovalReplayGuard,
    BoundStepApprovalGrant, DEFAULT_MAX_APPROVAL_TTL_MS, PendingApproval, PendingBoundStep,
    bound_idempotency_key, canonical_args_hash, deterministic_approval_summary,
    is_sensitive_arg_key, redact_sensitive_json, sign_approval_proof, sign_approval_proof_v2,
    verify_approval_proof, verify_approval_proof_v2,
};
pub use pipeline::{
    DEFAULT_MUTATION_COST_UNITS, IDEMPOTENCY_POLL_INTERVAL_MS, MutationExecutionRequest,
    MutationExecutionResult, MutationPipeline, MutationPipelineConfig, MutationTarget,
    SdkMutationTarget, json_to_prost_struct, prost_struct_to_json,
};
