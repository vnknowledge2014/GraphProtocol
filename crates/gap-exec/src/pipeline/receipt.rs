//! `REC-009` & `FLOW-012` pipeline execution receipt composition via `gap_sec::audit::receipt`.

use std::collections::{BTreeMap, BTreeSet};

use gap_core::clock::Timestamp;
use gap_core::context::PrincipalKind;
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::snapshot::TrustTier;
use gap_plan::{PipelineStepPlan, PlanNode, plan_hash};
use gap_proto::ngc::v1::ApprovalProof;
use gap_sec::audit::receipt::{
    ActorPrincipalKind, ApprovalProofRef, PendingReceipt, ReceiptBranchBinding,
    ReceiptCredentialSubject, ReceiptDecision, SubReceiptRef, TaintSummary,
    UnsignedExecutionReceipt, canonical_receipt_args_hash, canonical_receipt_result_hash,
    pseudonymize_actor_id, sign_execution_receipt,
};
use gap_sec::audit::{compute_chain_commitment, is_lower_hex_64};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_store::audit::{AuditChain, AuditEntry, chain_storage_key};

use super::bindings::serde_to_gap_json;
use super::executor::{
    collect_step_bound_var_names, eval_directives_included_with_bound_vars,
    resolve_step_base_variables,
};
use super::{PipelineExecContext, PipelineExecResult, PipelineRuntimeDeps};

/// Aggregated pipeline receipt inputs assembled during execution (`REC-009`, `FLOW-012`).
#[derive(Debug, Clone)]
pub struct PipelineReceiptInput {
    /// Deterministic decision (`ALLOW`, `PARTIAL_ALLOW`, `DENY`).
    pub decision: ReceiptDecision,
    /// Rule-of-Two taint summary (`untrustedInput`, `sensitiveAccess`, `sideEffect`).
    pub taint_summary: TaintSummary,
    /// Optional verified `ApprovalProof` used to authorize gated mutations.
    pub approval_proof: Option<ApprovalProof>,
    /// Executed or planned branch/operation pairs (if empty, falls back to all planned steps).
    pub touched_ops: Vec<ReceiptBranchBinding>,
    /// Optional peer receipts collected from federated peer steps (`FED-011`).
    pub peer_receipts: Vec<gap_ngc_sdk::peer::GapPeerReceipt>,
    /// `true` when per-key fallback executed for an unbatchable `FOREACH_ITEM` step (`FLOW-006`).
    pub per_key_fallback_used: bool,
}

/// Collects deterministic, sorted, deduplicated [`ReceiptBranchBinding`] entries from a
/// [`PipelineStepPlan`] across every active leaf `Fetch`, `Mutate`, and `Traverse` node (`REC-009`).
pub(crate) fn collect_step_receipt_bindings(
    step: &PipelineStepPlan,
    ctx: &PipelineExecContext,
    out: &mut BTreeMap<(String, String), ReceiptBranchBinding>,
) {
    let step_vars = resolve_step_base_variables(step, &ctx.variables).unwrap_or_default();
    let bound_vars = collect_step_bound_var_names(&step.node);
    collect_node_bindings(&step.node, step, ctx, &step_vars, &bound_vars, out);
}

/// Collects deterministic, sorted, deduplicated [`ReceiptBranchBinding`] entries from a
/// [`PipelineStepPlan`] using resolved runtime step variables (`REC-009`).
pub(crate) fn collect_step_receipt_bindings_with_vars(
    step: &PipelineStepPlan,
    ctx: &PipelineExecContext,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    out: &mut BTreeMap<(String, String), ReceiptBranchBinding>,
) {
    let resolved_empty_bound = BTreeSet::new();
    collect_node_bindings(&step.node, step, ctx, step_vars, &resolved_empty_bound, out);
}

fn collect_node_bindings(
    node: &PlanNode,
    step: &PipelineStepPlan,
    ctx: &PipelineExecContext,
    step_vars: &serde_json::Map<String, serde_json::Value>,
    bound_vars: &BTreeSet<&str>,
    out: &mut BTreeMap<(String, String), ReceiptBranchBinding>,
) {
    match node {
        PlanNode::Fetch(fetch) => {
            if !eval_directives_included_with_bound_vars(&fetch.directives, step_vars, bound_vars)
                .unwrap_or(true)
            {
                return;
            }
            let binding = build_binding_for_op(
                fetch.branch_uid,
                fetch.branch.as_str(),
                &fetch.operation,
                step,
                ctx,
            );
            out.entry((binding.branch_uid.clone(), binding.operation_id.clone()))
                .or_insert(binding);
        }
        PlanNode::Mutate(m) => {
            if !eval_directives_included_with_bound_vars(&m.directives, step_vars, bound_vars)
                .unwrap_or(true)
            {
                return;
            }
            let binding =
                build_binding_for_op(m.branch_uid, m.branch.as_str(), &m.operation, step, ctx);
            out.entry((binding.branch_uid.clone(), binding.operation_id.clone()))
                .or_insert(binding);
        }
        PlanNode::Traverse(t) => {
            if !eval_directives_included_with_bound_vars(&t.directives, step_vars, bound_vars)
                .unwrap_or(true)
            {
                return;
            }
            let binding = build_traverse_binding(step);
            out.entry((binding.branch_uid.clone(), binding.operation_id.clone()))
                .or_insert(binding);
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            for child in nodes {
                collect_node_bindings(child, step, ctx, step_vars, bound_vars, out);
            }
        }
        PlanNode::DataflowBind(b) => {
            collect_node_bindings(&b.child, step, ctx, step_vars, bound_vars, out);
        }
        PlanNode::BatchBind(b) => {
            collect_node_bindings(&b.child, step, ctx, step_vars, bound_vars, out);
        }
        PlanNode::Flatten { child, .. } => {
            collect_node_bindings(child, step, ctx, step_vars, bound_vars, out);
        }
        PlanNode::Gate(g) => {
            collect_node_bindings(&g.child, step, ctx, step_vars, bound_vars, out);
        }
        PlanNode::Join(_) | PlanNode::DataflowPipeline(_) => {}
    }
}

pub(crate) fn build_traverse_binding(step: &PipelineStepPlan) -> ReceiptBranchBinding {
    ReceiptBranchBinding {
        branch_uid: step.branch_uid.to_string(),
        branch_id: "gap".to_owned(),
        trust_tier: "T0".to_owned(),
        spec_hash: step.spec_hash_hex.clone(),
        pinned_desc_hash: step.pinned_desc_hash_hex.clone(),
        operation_id: "gap.traverse".to_owned(),
        operation_desc_hash: step.operation_desc_hash_hex.clone(),
    }
}

pub(crate) fn build_binding_for_op(
    branch_uid: gap_core::ids::BranchUid,
    branch_slug: &str,
    op_name: &str,
    step: &PipelineStepPlan,
    ctx: &PipelineExecContext,
) -> ReceiptBranchBinding {
    if let Some(branch_desc) = ctx.snapshot.branches.get(&branch_uid) {
        let op_desc = branch_desc
            .operations
            .iter()
            .find(|op| op.id.name() == op_name);
        let operation_id = op_desc
            .map(|op| op.id.as_str().to_owned())
            .unwrap_or_else(|| format!("{branch_slug}.{op_name}"));
        let operation_desc_hash = op_desc
            .map(|op| hex_encode(&op.desc_hash))
            .unwrap_or_else(|| step.operation_desc_hash_hex.clone());
        return ReceiptBranchBinding {
            branch_uid: branch_uid.to_string(),
            branch_id: branch_desc.id.as_str().to_owned(),
            trust_tier: trust_label(branch_desc.trust).to_owned(),
            spec_hash: hex_encode(&branch_desc.spec_hash),
            pinned_desc_hash: hex_encode(&branch_desc.pinned_desc_hash),
            operation_id,
            operation_desc_hash,
        };
    }

    ReceiptBranchBinding {
        branch_uid: branch_uid.to_string(),
        branch_id: branch_slug.to_owned(),
        trust_tier: trust_label(step.trust_tier).to_owned(),
        spec_hash: step.spec_hash_hex.clone(),
        pinned_desc_hash: step.pinned_desc_hash_hex.clone(),
        operation_id: format!("{branch_slug}.{op_name}"),
        operation_desc_hash: step.operation_desc_hash_hex.clone(),
    }
}

const fn trust_label(t: TrustTier) -> &'static str {
    match t {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    }
}

fn map_peer_sub_receipts(
    peer_receipts: &[gap_ngc_sdk::peer::GapPeerReceipt],
) -> Option<Vec<SubReceiptRef>> {
    let mut refs: Vec<SubReceiptRef> = peer_receipts
        .iter()
        .filter(|r| {
            !r.peer_node_id.trim().is_empty()
                && is_lower_hex_64(&r.peer_spec_hash)
                && is_lower_hex_64(&r.peer_result_hash)
        })
        .map(|r| SubReceiptRef {
            peer_node_id: r.peer_node_id.clone(),
            peer_spec_hash: r.peer_spec_hash.clone(),
            peer_result_hash: r.peer_result_hash.clone(),
        })
        .collect();
    if refs.is_empty() {
        return None;
    }
    refs.sort_by(|a, b| {
        a.peer_node_id
            .cmp(&b.peer_node_id)
            .then_with(|| a.peer_spec_hash.cmp(&b.peer_spec_hash))
            .then_with(|| a.peer_result_hash.cmp(&b.peer_result_hash))
    });
    refs.dedup();
    Some(refs)
}

/// Composes and signs a `REC-009` / `FLOW-012` `ExecutionReceipt` (or `PendingReceipt` under
/// `BATCHED_ASYNC` read mode) for a pipeline execution.
///
/// Never includes Cedar `determining_policies` (`SEC-023`, `REC-005`).
///
/// # Errors
///
/// Returns [`GapError`] if audit logging, canonical JSON hashing, or Ed25519 signing fails.
pub fn compose_pipeline_receipt(
    ctx: &PipelineExecContext,
    deps: &PipelineRuntimeDeps,
    result: &PipelineExecResult,
    input: PipelineReceiptInput,
) -> GapResult<Option<serde_json::Value>> {
    compose_pipeline_receipt_with_template(ctx, deps, result, input).map(|(val, _)| val)
}

/// Composes a `REC-009` / `FLOW-012` `ExecutionReceipt` or `PendingReceipt`, returning an
/// optional [`ReceiptCredentialSubject`] template when executing in `BATCHED_ASYNC` read mode
/// (`!is_mutation && !sync_read_receipts`) so the transport layer can register
/// `AsyncReceiptSpec` on `AuditSequencerHook` (`REC-007`, `FLOW-001`).
///
/// # Errors
///
/// Returns [`GapError`] if audit logging, canonical JSON hashing, or Ed25519 signing fails.
pub fn compose_pipeline_receipt_with_template(
    ctx: &PipelineExecContext,
    deps: &PipelineRuntimeDeps,
    result: &PipelineExecResult,
    input: PipelineReceiptInput,
) -> GapResult<(Option<serde_json::Value>, Option<ReceiptCredentialSubject>)> {
    if !ctx.request_receipt {
        return Ok((None, None));
    }

    let computed_plan_hash = plan_hash(&ctx.plan);
    let is_batched_async_read = !ctx.pipeline.is_mutation && !ctx.sync_read_receipts;

    if !is_batched_async_read && deps.receipt_signing_key.is_none() {
        return Ok((None, None));
    }

    let now = deps.clock.now_timestamp();
    let tenant_scope = ctx.snapshot.tenant_id.scope();
    let storage_key = chain_storage_key(&AuditChain::Tenant(tenant_scope.clone()));
    let audit_chain_commitment = if is_batched_async_read {
        String::new()
    } else {
        hex_encode(&compute_chain_commitment(&ctx.tenant_salt, &storage_key))
    };

    // Pseudonymize actor chain outermost-first (`REC-005`).
    let mut actor_chain =
        Vec::with_capacity(1 + ctx.delegators.len().max(ctx.principal.delegation.len()));
    if !ctx.delegators.is_empty() {
        for d in &ctx.delegators {
            actor_chain.push(pseudonymize_actor_id(
                map_actor_kind(d.kind),
                &d.id,
                &ctx.tenant_salt,
            ));
        }
    } else {
        for d in &ctx.principal.delegation {
            actor_chain.push(pseudonymize_actor_id(
                map_actor_kind(d.kind),
                &d.id,
                &ctx.tenant_salt,
            ));
        }
    }
    actor_chain.push(pseudonymize_actor_id(
        map_actor_kind(ctx.principal.kind),
        &ctx.principal.id,
        &ctx.tenant_salt,
    ));

    let op_label = if ctx.pipeline.is_mutation {
        "gap.runPipeline"
    } else {
        "gap.pipeline"
    };
    let args_gap = serde_to_gap_json(&serde_json::Value::Object(ctx.variables.clone()), 0)
        .map_err(GapError::from)?;
    let args_hash = hex_encode(&canonical_receipt_args_hash(op_label, &args_gap)?);

    // Hash sanitized step statuses + results + errors via JCS (never raw PII/secrets in receipt).
    let result_summary = serde_json::json!({
        "state": result.state,
        "partial": result.partial,
        "steps": result.steps.iter().map(|s| serde_json::json!({
            "id": s.id,
            "status": s.status,
            "data": s.data,
        })).collect::<Vec<_>>(),
    });
    let errors_summary = serde_json::to_value(&result.errors).unwrap_or(serde_json::Value::Null);
    let result_gap = serde_to_gap_json(&result_summary, 0).map_err(GapError::from)?;
    let errors_gap = serde_to_gap_json(&errors_summary, 0).map_err(GapError::from)?;
    let result_hash = hex_encode(&canonical_receipt_result_hash(
        &result_gap,
        Some(&errors_gap),
    )?);

    // Ensure branches[] is non-empty (`gap-sec` invariant) and sorted by `(branch_id, operation_id)`.
    // Never fall back to unexecuted static step bindings when `input.touched_ops` is empty (`REC-003`, `REC-009`, `FLOW-012`).
    let mut branches = input.touched_ops;
    if branches.is_empty() {
        branches.push(ReceiptBranchBinding {
            branch_uid: gap_core::ids::BranchUid::from_unix_ms(0, [0; 10]).to_string(),
            branch_id: "gap".to_owned(),
            trust_tier: "T0".to_owned(),
            spec_hash: "0".repeat(64),
            pinned_desc_hash: "0".repeat(64),
            operation_id: op_label.to_owned(),
            operation_desc_hash: "0".repeat(64),
        });
    }
    branches.sort_by(|a, b| {
        a.branch_id
            .cmp(&b.branch_id)
            .then_with(|| a.operation_id.cmp(&b.operation_id))
    });

    let approval_proof_ref = input.approval_proof.as_ref().map(|proof| {
        let decided_at = proof
            .decided_at
            .as_ref()
            .and_then(|ts| {
                let total_nanos = (i128::from(ts.seconds) * 1_000_000_000) + i128::from(ts.nanos);
                Timestamp::from_unix_nanos(total_nanos).ok()
            })
            .unwrap_or(now)
            .to_string();
        ApprovalProofRef {
            approval_id: proof.approval_id.clone(),
            decided_by: pseudonymize_actor_id(
                ActorPrincipalKind::Human,
                &proof.decided_by,
                &ctx.tenant_salt,
            ),
            decided_at,
            approval_signature_hash: hex_encode(&blake3_hash(proof.signature.as_bytes())),
        }
    });

    let policy_version_hex = deps
        .policy
        .as_ref()
        .map_or_else(|| "0".repeat(64), |p| p.policy_version_hex().to_owned());
    let policy_version_u64 = deps
        .policy
        .as_ref()
        .map_or(ctx.plan.policy_version, |p| p.policy_version_u64());

    let sub_receipts = map_peer_sub_receipts(&input.peer_receipts);

    if is_batched_async_read {
        let receipt_id = format!("urn:uuid:{}", gap_core::ids::TaskId::new_v7());
        let pending = PendingReceipt::new_with_redactor(
            receipt_id.clone(),
            ctx.request_id.clone(),
            computed_plan_hash.clone(),
            format!("gap://receipts/{receipt_id}"),
            ctx.task_id.map(|id| id.to_string()),
            &deps.secret_redactor,
        )?;
        let json_str = pending.to_json_string_with_redactor(&deps.secret_redactor)?;
        let val: serde_json::Value = serde_json::from_str(&json_str).map_err(|e| {
            GapError::new(
                ErrorCode::Internal,
                format!("parse pending receipt JSON: {e}"),
            )
        })?;
        let subject_template = ReceiptCredentialSubject {
            id: format!("urn:gap:exec:{}", ctx.request_id),
            audit_chain_commitment,
            request_id: ctx.request_id.clone(),
            snapshot_generation: ctx.snapshot.generation,
            branch_set_hash: hex_encode(&ctx.snapshot.branch_set_hash),
            plan_hash: computed_plan_hash,
            policy_version_u64,
            policy_version_hex,
            decision: input.decision,
            actor_chain,
            approval_proof_ref,
            branches,
            args_hash,
            result_hash,
            taint_summary: Some(input.taint_summary),
            audit_seq: 0,
            audit_prev_hash: String::new(),
            audit_record_hash: String::new(),
            anchor_proof: None,
            sub_receipts,
        };
        return Ok((Some(val), Some(subject_template)));
    }

    let Some(ref signing_key) = deps.receipt_signing_key else {
        return Ok((None, None));
    };

    // Record audit entry synchronously to obtain `(audit_seq, audit_prev_hash, audit_record_hash)`.
    let (audit_seq, audit_prev_hash, audit_record_hash) = if let Some(ref audit_log) = deps.audit {
        let mut details_val = serde_json::json!({
            "plan_hash": computed_plan_hash,
            "args_hash": args_hash,
            "result_hash": result_hash,
            "taint": {
                "untrusted": input.taint_summary.untrusted_input,
                "sensitive": input.taint_summary.sensitive_access,
                "side_effect": input.taint_summary.side_effect,
            },
        });
        if input.per_key_fallback_used
            && let Some(obj) = details_val.as_object_mut()
        {
            obj.insert(
                "per_key_fallback_used".to_owned(),
                serde_json::Value::Bool(true),
            );
        }
        let entry = AuditEntry {
            ts: now,
            actor_chain: actor_chain.clone(),
            action: op_label.to_owned(),
            resource: format!("pipeline:{}", computed_plan_hash),
            decision: input.decision.as_str().to_owned(),
            details_json: details_val.to_string(),
        };
        let rec = audit_log
            .append_chain(&AuditChain::Tenant(tenant_scope), &entry)
            .map_err(|e| GapError::new(ErrorCode::Internal, format!("audit append failed: {e}")))?;
        (rec.seq, hex_encode(&rec.prev_hash), hex_encode(&rec.hash))
    } else {
        (0_u64, "0".repeat(64), "0".repeat(64))
    };

    let subject = ReceiptCredentialSubject {
        id: format!("urn:gap:exec:{}", ctx.request_id),
        audit_chain_commitment,
        request_id: ctx.request_id.clone(),
        snapshot_generation: ctx.snapshot.generation,
        branch_set_hash: hex_encode(&ctx.snapshot.branch_set_hash),
        plan_hash: computed_plan_hash,
        policy_version_u64,
        policy_version_hex,
        decision: input.decision,
        actor_chain,
        approval_proof_ref,
        branches,
        args_hash,
        result_hash,
        taint_summary: Some(input.taint_summary),
        audit_seq,
        audit_prev_hash,
        audit_record_hash,
        anchor_proof: None,
        sub_receipts,
    };

    let unsigned = UnsignedExecutionReceipt {
        id: None,
        issuer: ctx.issuer.clone(),
        valid_from: now,
        credential_subject: subject,
    };
    let signed = sign_execution_receipt(
        unsigned,
        signing_key,
        &ctx.verification_method,
        now,
        Some(deps.secret_redactor.as_ref()),
    )?;
    let json_str = signed.to_json_string()?;
    let val: serde_json::Value = serde_json::from_str(&json_str).map_err(|e| {
        GapError::new(
            ErrorCode::Internal,
            format!("parse signed receipt JSON: {e}"),
        )
    })?;
    Ok((Some(val), None))
}

/// Records an audit entry with `"per_key_fallback_used": true` when an unbatchable `FOREACH_ITEM`
/// step executed per-key fallback and no receipt/audit entry was already recorded (`FLOW-006`).
pub(crate) fn record_per_key_fallback_audit_if_needed(
    ctx: &PipelineExecContext,
    deps: &PipelineRuntimeDeps,
    result: &PipelineExecResult,
    decision: ReceiptDecision,
    taint_summary: TaintSummary,
) -> GapResult<()> {
    if !result.per_key_fallback_used {
        return Ok(());
    }
    if result.receipt.is_some() || result.pending_receipt_subject.is_some() {
        return Ok(());
    }
    let Some(ref audit_log) = deps.audit else {
        return Ok(());
    };
    let computed_plan_hash = plan_hash(&ctx.plan);
    let now = deps.clock.now_timestamp();
    let tenant_scope = ctx.snapshot.tenant_id.scope();
    let mut actor_chain =
        Vec::with_capacity(1 + ctx.delegators.len().max(ctx.principal.delegation.len()));
    if !ctx.delegators.is_empty() {
        for d in &ctx.delegators {
            actor_chain.push(pseudonymize_actor_id(
                map_actor_kind(d.kind),
                &d.id,
                &ctx.tenant_salt,
            ));
        }
    } else {
        for d in &ctx.principal.delegation {
            actor_chain.push(pseudonymize_actor_id(
                map_actor_kind(d.kind),
                &d.id,
                &ctx.tenant_salt,
            ));
        }
    }
    actor_chain.push(pseudonymize_actor_id(
        map_actor_kind(ctx.principal.kind),
        &ctx.principal.id,
        &ctx.tenant_salt,
    ));

    let op_label = if ctx.pipeline.is_mutation {
        "gap.runPipeline"
    } else {
        "gap.pipeline"
    };
    let args_gap = serde_to_gap_json(&serde_json::Value::Object(ctx.variables.clone()), 0)
        .map_err(GapError::from)?;
    let args_hash = hex_encode(&canonical_receipt_args_hash(op_label, &args_gap)?);
    let sanitized_result = serde_json::json!({
        "state": result.state,
        "partial": result.partial,
        "steps": result.steps.iter().map(|s| serde_json::json!({
            "id": s.id,
            "status": s.status,
            "errorCount": s.errors.len(),
        })).collect::<Vec<_>>(),
    });
    let result_gap = serde_to_gap_json(&sanitized_result, 0).map_err(GapError::from)?;
    let errs_gap = serde_to_gap_json(
        &serde_json::to_value(&result.errors)
            .unwrap_or_else(|_| serde_json::Value::Array(Vec::new())),
        0,
    )
    .map_err(GapError::from)?;
    let result_hash = hex_encode(&canonical_receipt_result_hash(
        &result_gap,
        Some(&errs_gap),
    )?);

    let entry = AuditEntry {
        ts: now,
        actor_chain,
        action: op_label.to_owned(),
        resource: format!("pipeline:{computed_plan_hash}"),
        decision: decision.as_str().to_owned(),
        details_json: serde_json::json!({
            "request_id": ctx.request_id,
            "plan_hash": computed_plan_hash,
            "args_hash": args_hash,
            "result_hash": result_hash,
            "per_key_fallback_used": true,
            "taint": {
                "untrusted": taint_summary.untrusted_input,
                "sensitive": taint_summary.sensitive_access,
                "side_effect": taint_summary.side_effect,
            },
        })
        .to_string(),
    };
    let _ = audit_log
        .append_chain(&AuditChain::Tenant(tenant_scope), &entry)
        .map_err(|e| GapError::new(ErrorCode::Internal, format!("audit append failed: {e}")))?;
    Ok(())
}

/// Records an audit entry with `"per_key_fallback_used": true` when a `submitTask` `FOREACH_ITEM`
/// step executes per-key fallback (`FLOW-006`).
pub(crate) fn record_foreach_step_fallback_audit(
    ctx: &PipelineExecContext,
    deps: &PipelineRuntimeDeps,
    step_id: &str,
    failed: bool,
) {
    let Some(ref audit_log) = deps.audit else {
        return;
    };
    let computed_plan_hash = plan_hash(&ctx.plan);
    let now = deps.clock.now_timestamp();
    let tenant_scope = ctx.snapshot.tenant_id.scope();
    let mut actor_chain =
        Vec::with_capacity(1 + ctx.delegators.len().max(ctx.principal.delegation.len()));
    if !ctx.delegators.is_empty() {
        for d in &ctx.delegators {
            actor_chain.push(pseudonymize_actor_id(
                map_actor_kind(d.kind),
                &d.id,
                &ctx.tenant_salt,
            ));
        }
    } else {
        for d in &ctx.principal.delegation {
            actor_chain.push(pseudonymize_actor_id(
                map_actor_kind(d.kind),
                &d.id,
                &ctx.tenant_salt,
            ));
        }
    }
    actor_chain.push(pseudonymize_actor_id(
        map_actor_kind(ctx.principal.kind),
        &ctx.principal.id,
        &ctx.tenant_salt,
    ));

    let decision = if failed {
        ReceiptDecision::Deny
    } else {
        ReceiptDecision::Allow
    };
    let entry = AuditEntry {
        ts: now,
        actor_chain,
        action: "gap.submitTask".to_owned(),
        resource: format!("task_step:{step_id}"),
        decision: decision.as_str().to_owned(),
        details_json: serde_json::json!({
            "request_id": ctx.request_id,
            "step_id": step_id,
            "plan_hash": computed_plan_hash,
            "per_key_fallback_used": true,
        })
        .to_string(),
    };
    let _ = audit_log.append_chain(&AuditChain::Tenant(tenant_scope), &entry);
}

const fn map_actor_kind(kind: PrincipalKind) -> ActorPrincipalKind {
    match kind {
        PrincipalKind::Human => ActorPrincipalKind::Human,
        PrincipalKind::Agent => ActorPrincipalKind::Agent,
        PrincipalKind::Service => ActorPrincipalKind::Service,
    }
}
