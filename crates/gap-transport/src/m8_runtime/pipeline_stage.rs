//! Dataflow pipeline stage execution, approval-proof parsing, and pipeline receipt finalization.

use super::*;

/// Parses `extensions.gap.approval` into step-keyed [`ApprovalProof`]s for mutation/pipeline resumption.
#[must_use]
pub fn extract_approval_proofs(val: &Value) -> BTreeMap<String, ApprovalProof> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.get("approvalProofs").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(proof) = parse_approval_proof_json(v) {
                out.insert(k.clone(), proof);
            }
        }
        return out;
    }
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            if let Some(proof) = parse_approval_proof_json(v) {
                out.insert(k.clone(), proof);
            }
        }
    }
    out
}

pub(super) fn parse_decided_at_timestamp(val: &Value) -> Option<prost_types::Timestamp> {
    match val {
        Value::String(s) => {
            let ts: Timestamp = s.trim().parse().ok()?;
            let nanos_total = ts.unix_nanos();
            let seconds = i64::try_from(nanos_total.div_euclid(1_000_000_000)).ok()?;
            let nanos = i32::try_from(nanos_total.rem_euclid(1_000_000_000)).ok()?;
            Some(prost_types::Timestamp { seconds, nanos })
        }
        Value::Object(obj) => {
            let seconds = obj.get("seconds").and_then(Value::as_i64)?;
            let nanos = obj
                .get("nanos")
                .and_then(Value::as_i64)
                .map(i32::try_from)
                .transpose()
                .ok()?
                .unwrap_or(0);
            if !(0..1_000_000_000).contains(&nanos) {
                return None;
            }
            Some(prost_types::Timestamp { seconds, nanos })
        }
        _ => None,
    }
}

pub(super) fn parse_approval_proof_json(val: &Value) -> Option<ApprovalProof> {
    let obj = val.get("approvalProof").unwrap_or(val).as_object()?;
    let approval_id = obj
        .get("approvalId")
        .or_else(|| obj.get("approval_id"))
        .and_then(Value::as_str)?
        .to_owned();
    let decided_by = obj
        .get("decidedBy")
        .or_else(|| obj.get("decided_by"))
        .and_then(Value::as_str)?
        .to_owned();
    let signature = obj.get("signature").and_then(Value::as_str)?.to_owned();
    let decided_at_val = obj.get("decidedAt").or_else(|| obj.get("decided_at"))?;
    let decided_at = parse_decided_at_timestamp(decided_at_val)?;
    Some(ApprovalProof {
        approval_id,
        decided_by,
        decided_at: Some(decided_at),
        signature,
    })
}

pub(super) struct PipelineReceiptExtraMerge<'a> {
    pub(super) branches: &'a [ReceiptBranchBinding],
    pub(super) taint: TaintSummary,
    pub(super) peer_receipts: &'a [GapPeerReceipt],
    pub(super) decision_and_result_hash: Option<(ReceiptDecision, Option<String>)>,
}

pub(super) fn merge_extra_into_receipt_subject(
    cs: &mut ReceiptCredentialSubject,
    extra: &PipelineReceiptExtraMerge<'_>,
) -> bool {
    let mut modified = false;
    if !extra.branches.is_empty() {
        cs.branches.extend(extra.branches.iter().cloned());
        cs.branches.sort_by(|a, b| {
            a.branch_id
                .cmp(&b.branch_id)
                .then_with(|| a.operation_id.cmp(&b.operation_id))
        });
        cs.branches
            .dedup_by(|a, b| a.branch_id == b.branch_id && a.operation_id == b.operation_id);
        modified = true;
    }
    if extra.taint.untrusted_input || extra.taint.sensitive_access || extra.taint.side_effect {
        let ts = cs.taint_summary.get_or_insert_with(TaintSummary::default);
        if extra.taint.untrusted_input && !ts.untrusted_input {
            ts.untrusted_input = true;
            modified = true;
        }
        if extra.taint.sensitive_access && !ts.sensitive_access {
            ts.sensitive_access = true;
            modified = true;
        }
        if extra.taint.side_effect && !ts.side_effect {
            ts.side_effect = true;
            modified = true;
        }
    }
    if let Some(new_subs) = map_peer_receipts_to_sub_receipts(extra.peer_receipts) {
        let dst = cs.sub_receipts.get_or_insert_with(Vec::new);
        dst.extend(new_subs);
        dst.sort_by(|a, b| {
            a.peer_node_id
                .cmp(&b.peer_node_id)
                .then_with(|| a.peer_spec_hash.cmp(&b.peer_spec_hash))
                .then_with(|| a.peer_result_hash.cmp(&b.peer_result_hash))
        });
        dst.dedup();
        modified = true;
    }
    if let Some((decision, ref result_hash_opt)) = extra.decision_and_result_hash {
        if cs.decision != decision {
            cs.decision = decision;
            modified = true;
        }
        if let Some(rh) = result_hash_opt
            && cs.result_hash != *rh
        {
            cs.result_hash = rh.clone();
            modified = true;
        }
    }
    modified
}

/// Aligns a pipeline W3C VC receipt's `auditChainCommitment` with the SQLite audit store,
/// attaches any fallback `ApprovalProofRef` and `AuditAnchorV2` Merkle proof (`REC-004`, `REC-008`),
/// re-signs, and verifies the final receipt fail-closed (`REC-001`, `REC-010`).
///
/// # Errors
///
/// Returns [`GapError`] if signing, verification, or audit chain commitment lookup fails.
pub fn finalize_pipeline_receipt(
    receipt_slot: &mut Option<Value>,
    receipt_config: &crate::config::ReceiptRuntimeConfig,
    sequencer: Option<&dyn AuditSequencerHook>,
    tenant: &TenantId,
    now: Timestamp,
    approval_proof_fallback: Option<(&ApprovalProof, &str)>,
) -> GapResult<()> {
    finalize_pipeline_receipt_with_extra(
        receipt_slot,
        receipt_config,
        sequencer,
        tenant,
        now,
        approval_proof_fallback,
        None,
        None,
    )
}

/// Aligns, re-signs, and verifies a pipeline W3C VC receipt while enforcing `SEC-041` redaction
/// with the shared gateway [`gap_sec::vault::Redactor`] (`ADR-034`, `REC-004`, `REC-008`).
///
/// # Errors
///
/// Returns [`GapError`] if signing, verification, or audit chain commitment lookup fails.
pub fn finalize_pipeline_receipt_with_redactor(
    receipt_slot: &mut Option<Value>,
    receipt_config: &crate::config::ReceiptRuntimeConfig,
    sequencer: Option<&dyn AuditSequencerHook>,
    tenant: &TenantId,
    now: Timestamp,
    approval_proof_fallback: Option<(&ApprovalProof, &str)>,
    secret_redactor: Option<&gap_sec::vault::Redactor>,
) -> GapResult<()> {
    finalize_pipeline_receipt_with_extra(
        receipt_slot,
        receipt_config,
        sequencer,
        tenant,
        now,
        approval_proof_fallback,
        None,
        secret_redactor,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_pipeline_receipt_with_extra(
    receipt_slot: &mut Option<Value>,
    receipt_config: &crate::config::ReceiptRuntimeConfig,
    sequencer: Option<&dyn AuditSequencerHook>,
    tenant: &TenantId,
    now: Timestamp,
    approval_proof_fallback: Option<(&ApprovalProof, &str)>,
    extra: Option<&PipelineReceiptExtraMerge<'_>>,
    secret_redactor: Option<&gap_sec::vault::Redactor>,
) -> GapResult<()> {
    let Some(receipt_val) = receipt_slot.as_ref() else {
        return Ok(());
    };
    if receipt_val.get("credentialSubject").is_none() {
        return Ok(());
    }
    let Some(ref sk) = receipt_config.signing_key else {
        return Err(GapError::new(
            ErrorCode::UnsupportedFeature,
            "receipt signing key is not configured",
        ));
    };
    let vk = sk.verifying_key()?;
    let raw_json = serde_json::to_string(receipt_val)
        .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
    let info = verify_execution_receipt_json(&raw_json, &vk, &ReceiptVerifyOptions::default())
        .map_err(GapError::from)?;
    let mut cs = info.receipt.credential_subject;
    let mut modified = false;

    if let Some(extra_merge) = extra
        && merge_extra_into_receipt_subject(&mut cs, extra_merge)
    {
        modified = true;
    }

    if let Some(seq_hook) = sequencer {
        let expected_commitment = seq_hook.ensure_chain_commitment(tenant)?;
        if cs.audit_chain_commitment != expected_commitment {
            cs.audit_chain_commitment = expected_commitment;
            modified = true;
        }
    }

    if cs.approval_proof_ref.is_none()
        && let Some((proof, decided_at_str)) = approval_proof_fallback
    {
        cs.approval_proof_ref = Some(ApprovalProofRef {
            approval_id: proof.approval_id.clone(),
            decided_by: pseudonymize_actor_id(
                ActorPrincipalKind::Human,
                &proof.decided_by,
                &receipt_config.tenant_salt,
            ),
            decided_at: decided_at_str.to_owned(),
            approval_signature_hash: hex_encode(&blake3_hash(proof.signature.as_bytes())),
        });
        modified = true;
    }

    if receipt_config.anchor_v2_enabled
        && cs.anchor_proof.is_none()
        && cs.audit_seq > 0
        && let Some(seq_hook) = sequencer
        && let Some(anchor_proof) = seq_hook.maybe_anchor_and_inclusion_proof(
            tenant,
            cs.audit_seq,
            sk,
            &receipt_config.key_id,
            receipt_config.pseudonymous_chain_id,
        )?
    {
        cs.anchor_proof = Some(anchor_proof);
        modified = true;
    }

    if modified {
        let re_signed = sign_execution_receipt(
            UnsignedExecutionReceipt {
                id: Some(info.receipt.id),
                issuer: info.receipt.issuer,
                valid_from: now,
                credential_subject: cs,
            },
            sk,
            &receipt_config.verification_method,
            now,
            secret_redactor,
        )?;
        let jcs = re_signed.to_json_string()?;
        let _ = verify_execution_receipt_json(&jcs, &vk, &ReceiptVerifyOptions::default())
            .map_err(GapError::from)?;
        let val = serde_json::from_str::<Value>(&jcs)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        *receipt_slot = Some(val);
    }

    Ok(())
}

/// Converts [`GraphqlError`] entries into GraphQL `TaskError` JSON objects
/// (`{ code, message, retryable }`) matching `builtin.graphql` (`FLOW-003`).
#[must_use]
pub fn graphql_errors_to_task_errors(errors: &[GraphqlError]) -> Vec<Value> {
    errors
        .iter()
        .map(|e| {
            json!({
                "code": e.extensions.code.to_string(),
                "message": e.message,
                "retryable": e.extensions.retry.is_some_and(|r| r.retryable),
            })
        })
        .collect()
}

/// Rewrites `steps[*].errors` inside a serialized [`gap_exec::pipeline::PipelineExecResult`]
/// JSON value from `GraphqlError` objects into GraphQL `TaskError` objects
/// (`{ code, message, retryable }`) matching `builtin.graphql` (`FLOW-003`).
pub fn normalize_pipeline_step_errors(
    pipe_val: &mut Value,
    steps: &[gap_exec::pipeline::PipelineStepOutcome],
) {
    if let Some(Value::Array(step_vals)) = pipe_val.get_mut("steps") {
        for (step_val, step) in step_vals.iter_mut().zip(steps.iter()) {
            if let Value::Object(step_obj) = step_val {
                step_obj.insert(
                    "errors".to_owned(),
                    Value::Array(graphql_errors_to_task_errors(&step.errors)),
                );
            }
        }
    }
}

pub(super) fn effective_vars_for_exec_req(req: &ExecStageRequest) -> Map<String, Value> {
    let mut merged = coerced_vars_map(&*req.validated.coerced_variables);
    for (k, v) in &req.variables {
        merged.entry(k.clone()).or_insert_with(|| v.clone());
    }
    merged
}

/// Executes a `PlanNode::DataflowPipeline` through `ExecLayer::execute_pipeline` with full caller
/// `Principal`, `SessionRiskTracker`, `PolicyStore`, `AuditLog`, `ApprovalGate`, and receipt wiring
/// (`FLOW-007`..`FLOW-012`, `REC-009`, `ADR-035 §3`).
#[allow(clippy::too_many_lines)]
pub async fn execute_pipeline_stage(state: &AppState, req: &ExecStageRequest) -> ExecResponse {
    let generation = req.snapshot.generation;
    let planned_cost = req.cached_plan.request_cost.planned_cost;
    let reject_before_exec = |errors: Vec<GraphqlError>| ExecResponse {
        data: None,
        errors,
        extensions: GapExtensions {
            generation,
            cost: CostSummary {
                planned: planned_cost,
                actual: 0,
            },
            partial: false,
            receipt: None,
            provenance: Vec::new(),
        },
    };

    let PlanNode::DataflowPipeline(ref pipe) = req.cached_plan.plan.root else {
        return reject_before_exec(vec![GraphqlError::new(
            ErrorCode::Internal,
            "expected DataflowPipeline plan node",
        )]);
    };

    let root_type = if pipe.is_mutation {
        req.snapshot
            .schema
            .schema_definition
            .mutation
            .as_ref()
            .map_or("Mutation", |n| n.as_str())
    } else {
        req.snapshot
            .schema
            .schema_definition
            .query
            .as_ref()
            .map_or("Query", |n| n.as_str())
    };
    let gap_type = if pipe.is_mutation {
        "GapMutation"
    } else {
        "GapQuery"
    };
    let pipe_field_name = if pipe.is_mutation {
        "runPipeline"
    } else {
        "pipeline"
    };

    let effective_vars = effective_vars_for_exec_req(req);

    let active_root_fields = if let Some(op) = req.validated.operation() {
        let op_sels: Vec<&Selection> = op.selection_set.selections.iter().collect();
        match collect_active_graphql_fields(
            &req.snapshot.schema,
            &req.validated.document,
            root_type,
            &op_sels,
            &effective_vars,
        ) {
            Ok(fields) => fields,
            Err(err) => {
                return reject_before_exec(vec![GraphqlError::from(err)]);
            }
        }
    } else {
        Vec::new()
    };

    let mut gap_subfields_by_key: Vec<(String, Vec<CollectedGraphqlField<'_>>)> = Vec::new();
    let mut pipeline_active = false;
    for rf in &active_root_fields {
        if rf.name == "gap" {
            match collect_active_graphql_fields(
                &req.snapshot.schema,
                &req.validated.document,
                gap_type,
                &rf.child_selections,
                &effective_vars,
            ) {
                Ok(subs) => {
                    if subs.iter().any(|sf| sf.name == pipe_field_name) {
                        pipeline_active = true;
                    }
                    gap_subfields_by_key.push((rf.response_key.clone(), subs));
                }
                Err(err) => {
                    return reject_before_exec(vec![GraphqlError::from(err)]);
                }
            }
        }
    }

    // Complete ALL request-shape validation BEFORE any mutation or pipeline step executes
    // (`ADR-035 §3`).
    let has_other_gap_subfields = gap_subfields_by_key.iter().any(|(_, subs)| {
        subs.iter()
            .any(|sf| sf.name != "__typename" && sf.name != pipe_field_name)
    });
    let has_search_or_metagraph = active_root_fields
        .iter()
        .any(|rf| matches!(rf.name.as_str(), "__search" | "__metaGraph"));
    let branch_val =
        strip_builtin_and_skipped_root_selections(&req.validated, &effective_vars, true);

    if pipe.is_mutation
        && branch_val.is_some()
        && (pipeline_active || has_other_gap_subfields || has_search_or_metagraph)
    {
        let msg = if pipeline_active {
            "mixing direct branch mutations with `gap.runPipeline` in a single Mutation operation is unsupported"
        } else {
            "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported"
        };
        return reject_before_exec(vec![GraphqlError::new(ErrorCode::UnsupportedFeature, msg)]);
    }

    if pipe.is_mutation
        && (has_other_gap_subfields || has_search_or_metagraph)
        && state.builtin_dispatcher.is_none()
    {
        return reject_before_exec(vec![GraphqlError::new(
            ErrorCode::UnsupportedFeature,
            "built-in GAP dispatcher is not configured",
        )]);
    }

    let header_or_ext_idem = req.idempotency_key.clone().or_else(|| {
        req.approval.as_ref().and_then(|a| {
            a.get("idempotencyKey")
                .or_else(|| a.get("idempotency_key"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        })
    });
    if pipeline_active
        && let (Some(req_key), Some(input_key)) = (
            header_or_ext_idem.as_deref(),
            pipe.idempotency_key.as_deref(),
        )
        && req_key != input_key
    {
        return reject_before_exec(vec![GraphqlError::new(
            ErrorCode::IdempotencyConflict,
            "request Idempotency-Key conflicts with MutatingPipelineInput.idempotencyKey",
        )]);
    }

    if !pipeline_active {
        if pipe.is_mutation
            && let Some(branch_val) = branch_val
        {
            let mut branch_req = req.clone();
            branch_req.validated = branch_val;
            branch_req.dispatch_kind = OperationDispatchKind::DirectMutation;
            let (mut_resp, _) =
                execute_direct_mutation_with_root_merge(state, &branch_req, |mut_resp| {
                    let mut root = Map::new();
                    let mut gap_iter = gap_subfields_by_key.into_iter();
                    let mut branch_map = match mut_resp.data.take() {
                        Some(Value::Object(m)) => m,
                        _ => Map::new(),
                    };
                    for rf in &active_root_fields {
                        if rf.name == "__typename" {
                            root.insert(
                                rf.response_key.clone(),
                                Value::String(root_type.to_owned()),
                            );
                        } else if rf.name == "gap"
                            && let Some((gap_key, subs)) = gap_iter.next()
                        {
                            let mut gap_wrapper = Map::new();
                            for sf in subs {
                                if sf.name == "__typename" {
                                    gap_wrapper.insert(
                                        sf.response_key,
                                        Value::String(gap_type.to_owned()),
                                    );
                                }
                            }
                            root.insert(gap_key, Value::Object(gap_wrapper));
                        } else if let Some(v) = branch_map.remove(&rf.response_key) {
                            root.insert(rf.response_key.clone(), v);
                        }
                    }
                    if root.is_empty() && !branch_map.is_empty() {
                        root = branch_map;
                    }
                    mut_resp.data = if root.is_empty() && !mut_resp.errors.is_empty() {
                        None
                    } else {
                        Some(Value::Object(root))
                    };
                })
                .await;
            return mut_resp;
        }
        if pipe.is_mutation
            && (has_other_gap_subfields || has_search_or_metagraph)
            && let Some(ref hook) = state.builtin_dispatcher
            && let Some(non_pipe_val) = strip_pipeline_subfield_for_builtin(
                &req.validated,
                pipe_field_name,
                &effective_vars,
            )
        {
            let approval_proofs = req
                .approval
                .as_ref()
                .map(extract_approval_proofs)
                .unwrap_or_default();
            if let Some(mut builtin_resp) = hook
                .execute_builtin(crate::app::BuiltinExecRequest {
                    request_id: &req.request_id,
                    principal: &req.principal,
                    snapshot: &req.snapshot,
                    validated: &non_pipe_val,
                    raw_variables: &effective_vars,
                    persisted_store: state.persisted_store.as_ref(),
                    request_receipt: req.request_receipt && state.receipt_config.receipts_enabled,
                    sync_read_receipts: state.receipt_config.sync_read_receipts,
                    deadline: req.deadline,
                    cancel: req.cancel.clone(),
                    limits: state.config.exec,
                    approval_proofs,
                    idempotency_key: req.idempotency_key.as_deref(),
                    context_id: req.context_id.as_deref(),
                })
                .await
            {
                if builtin_resp.extensions.cost.actual > 0 {
                    attach_standard_receipt_with_extra(
                        state,
                        req,
                        &mut builtin_resp,
                        true,
                        &[],
                        None,
                        &[],
                        TaintSummary::default(),
                        &[],
                    );
                }
                return builtin_resp;
            }
        }
        let mut root = Map::new();
        let mut gap_iter = gap_subfields_by_key.into_iter();
        for rf in &active_root_fields {
            if rf.name == "__typename" {
                root.insert(rf.response_key.clone(), Value::String(root_type.to_owned()));
            } else if rf.name == "gap"
                && let Some((gap_key, subs)) = gap_iter.next()
            {
                let mut gap_wrapper = Map::new();
                for sf in subs {
                    if sf.name == "__typename" {
                        gap_wrapper.insert(sf.response_key, Value::String(gap_type.to_owned()));
                    }
                }
                root.insert(gap_key, Value::Object(gap_wrapper));
            }
        }
        return ExecResponse {
            data: Some(Value::Object(root)),
            errors: Vec::new(),
            extensions: GapExtensions {
                generation,
                cost: CostSummary {
                    planned: planned_cost,
                    actual: 0,
                },
                partial: false,
                receipt: None,
                provenance: Vec::new(),
            },
        };
    }

    let current_registry = state.current_registry();
    let mut deps = state
        .pipeline_deps
        .clone()
        .unwrap_or_else(|| PipelineRuntimeDeps::new(Arc::clone(&current_registry)));
    deps.registry = Arc::clone(&current_registry);
    deps.clock = Arc::clone(&state.clock);
    deps.redactor = Arc::clone(&state.redactor);
    deps.secret_redactor = Arc::clone(&state.secret_redactor);
    deps.policy = req.policy.clone().or(deps.policy);
    deps.session_risk = Some(Arc::clone(&state.session_risk));
    if deps.decision_logger.is_none() {
        deps.decision_logger = state.decision_logger.clone();
    }
    if deps.receipt_signing_key.is_none() {
        deps.receipt_signing_key = state.receipt_config.signing_key.clone();
    }

    let exec_layer = ExecLayer::new(current_registry)
        .with_clock(Arc::clone(&state.clock))
        .with_redactor(Arc::clone(&state.redactor))
        .with_pipeline_deps(deps)
        .with_secret_redactor(Arc::clone(&state.secret_redactor));

    let mut pipe_plan = (**pipe).clone();
    if pipe_plan.idempotency_key.is_none() {
        pipe_plan.idempotency_key = header_or_ext_idem.or_else(|| Some(req.request_id.clone()));
    }
    let mut exec_snapshot = Arc::clone(&req.snapshot);
    if exec_snapshot.tenant_id != req.principal.tenant {
        let mut tenant_scoped = (*exec_snapshot).clone();
        tenant_scoped.tenant_id = req.principal.tenant.clone();
        exec_snapshot = Arc::new(tenant_scoped);
    }
    let mut pctx = PipelineExecContext::new(
        exec_snapshot,
        Arc::clone(&req.cached_plan.plan),
        pipe_plan,
        req.principal.clone(),
        req.deadline,
    );
    pctx.variables = effective_vars.clone();
    pctx.cancel = req.cancel.clone();
    pctx.limits = state.config.exec;
    pctx.max_pipeline_fanout = usize::try_from(state.config.limits.max_pipeline_fanout)
        .unwrap_or(1000)
        .max(1);
    pctx.allow_per_key_fallback = state.config.limits.allow_per_key_fallback;
    pctx.request_id = req.request_id.clone();
    pctx.delegators = delegation_principals(&req.principal);
    pctx.auth_session_id = req.auth_session_id.clone();
    if let Some(ref approval_val) = req.approval {
        pctx.approval_proofs = extract_approval_proofs(approval_val);
    }
    pctx.four_eyes = state.receipt_config.four_eyes_mutations;
    pctx.request_receipt = req.request_receipt && state.receipt_config.receipts_enabled;
    pctx.sync_read_receipts = state.receipt_config.sync_read_receipts;
    pctx.tenant_salt = state.receipt_config.tenant_salt;
    pctx.issuer = state.receipt_config.issuer.clone();
    pctx.verification_method = state.receipt_config.verification_method.clone();
    pctx.pseudonymous_chain_id = state.receipt_config.pseudonymous_chain_id;

    let mut pipe_res = exec_layer.execute_pipeline(pctx.clone()).await;

    // Suspend `INPUT_REQUIRED` pipeline for `Mutation.gap.decideApproval` resumption (`FLOW-008`).
    if pipe_res.state == gap_exec::tasks::TaskStatus::InputRequired
        && let (Some(task_id), Some(pending)) = (&pipe_res.task_id, &pipe_res.pending_approval)
        && let Some(ref dispatcher) = state.builtin_dispatcher
    {
        for s in &pipe_res.steps {
            if pipe_res.settled_step_ids.contains(&s.id)
                && matches!(
                    s.status,
                    gap_ql::PipelineStepStatus::Completed
                        | gap_ql::PipelineStepStatus::Failed
                        | gap_ql::PipelineStepStatus::Skipped
                )
            {
                pctx.prior_completed_steps.insert(s.id.clone(), s.clone());
            }
        }
        pctx.prior_completed_leaves
            .extend(pipe_res.completed_leaf_outcomes.clone());
        pctx.prior_completed_mutations = pipe_res.completed_mutations.clone();
        pctx.prior_step_runtime_records = std::mem::take(&mut pipe_res.step_runtime_records);
        let step_id = pipe_res.suspended_step_id.clone().unwrap_or_else(|| {
            pipe_res
                .steps
                .iter()
                .find(|s| s.status == gap_ql::PipelineStepStatus::InputRequired)
                .map_or_else(|| "step".to_owned(), |s| s.id.clone())
        });
        dispatcher.register_suspended_pipeline_with_proof_key(
            &req.principal.tenant,
            task_id,
            &step_id,
            pipe_res.suspended_proof_key.as_deref(),
            &pending.id,
            pctx,
        );
    }

    let pending_subject = pipe_res.pending_receipt_subject.take();
    let mut receipt = pipe_res.receipt.take();
    let mut actual_cost = pipe_res.actual_cost;
    let mut errors = pipe_res.errors.clone();
    let step_provenance = std::mem::take(&mut pipe_res.step_provenance);
    let mut provenance: Vec<ResponseProvenance> = step_provenance
        .into_iter()
        .map(|sp| ResponseProvenance {
            step_id: Some(sp.step_id),
            field: None,
            branch: sp.branch,
            operation: Some(sp.operation),
            trust: sp.trust,
        })
        .collect();

    let mut inner_pipe_val = serde_json::to_value(&pipe_res).unwrap_or(Value::Null);
    normalize_pipeline_step_errors(&mut inner_pipe_val, &pipe_res.steps);
    if let Value::Object(ref mut obj) = inner_pipe_val {
        obj.remove("receipt");
        obj.remove("errors");
        obj.remove("actualCost");
        obj.remove("stepProvenance");
    }

    let mut extra_gap_entries_by_root: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut extra_builtin_root_entries: Map<String, Value> = Map::new();
    let mut builtin_untrusted = false;
    let mut builtin_partial = false;
    if (has_other_gap_subfields || has_search_or_metagraph)
        && let Some(ref hook) = state.builtin_dispatcher
        && let Some(non_pipe_val) =
            strip_pipeline_subfield_for_builtin(&req.validated, pipe_field_name, &effective_vars)
    {
        let approval_proofs = req
            .approval
            .as_ref()
            .map(extract_approval_proofs)
            .unwrap_or_default();
        if let Some(builtin_resp) = hook
            .execute_builtin(crate::app::BuiltinExecRequest {
                request_id: &req.request_id,
                principal: &req.principal,
                snapshot: &req.snapshot,
                validated: &non_pipe_val,
                raw_variables: &effective_vars,
                persisted_store: state.persisted_store.as_ref(),
                request_receipt: false,
                sync_read_receipts: state.receipt_config.sync_read_receipts,
                deadline: req.deadline,
                cancel: req.cancel.clone(),
                limits: state.config.exec,
                approval_proofs,
                idempotency_key: req.idempotency_key.as_deref(),
                context_id: req.context_id.as_deref(),
            })
            .await
        {
            builtin_partial |= builtin_resp.extensions.partial;
            errors.extend(builtin_resp.errors);
            if builtin_resp
                .extensions
                .provenance
                .iter()
                .any(|p| p.trust == "T1" || p.trust == "T2")
            {
                builtin_untrusted = true;
            }
            provenance.extend(builtin_resp.extensions.provenance);
            actual_cost = actual_cost.saturating_add(builtin_resp.extensions.cost.actual);
            if let Some(Value::Object(root_obj)) = builtin_resp.data {
                for (k, v) in root_obj {
                    let is_gap_key = active_root_fields
                        .iter()
                        .any(|rf| rf.name == "gap" && rf.response_key == k);
                    if is_gap_key {
                        if let Value::Object(gap_m) = v {
                            extra_gap_entries_by_root.insert(k, gap_m);
                        }
                    } else {
                        extra_builtin_root_entries.insert(k, v);
                    }
                }
            }
        }
    } else if (has_other_gap_subfields || has_search_or_metagraph)
        && state.builtin_dispatcher.is_none()
    {
        errors.push(GraphqlError::new(
            ErrorCode::UnsupportedFeature,
            "built-in GAP dispatcher is not configured",
        ));
    }

    let mut intro_map = if active_root_fields
        .iter()
        .any(|rf| matches!(rf.name.as_str(), "__schema" | "__type"))
    {
        let has_admin = req.principal.scopes.contains("admin:schema");
        let intro_res = if let Some(ref policy) = req.policy {
            let vis = RequestPolicyVisibility::new(
                &req.snapshot,
                policy,
                &req.principal,
                &req.authz_context,
            );
            gap_ql::execute_introspection_selections(&req.snapshot.schema, &req.validated, &vis)
        } else {
            let vis = gap_ql::AllowAllVisibility::with_admin_schema(has_admin);
            gap_ql::execute_introspection_selections(&req.snapshot.schema, &req.validated, &vis)
        };
        match intro_res {
            Ok(m) => m,
            Err(err) => {
                errors.push(GraphqlError::from(err));
                Map::new()
            }
        }
    } else {
        Map::new()
    };

    let mut branch_root_map = Map::new();
    let mut branch_bindings: Vec<ReceiptBranchBinding> = Vec::new();
    let mut branch_sensitive = false;
    let mut branch_untrusted = false;
    let mut branch_peer_receipts: Vec<GapPeerReceipt> = Vec::new();
    // Mixed direct + pipeline mutations were already rejected before any execution (`ADR-035 §3`);
    // only read queries execute sibling branch root selections alongside `gap.pipeline`.
    if !pipe.is_mutation
        && let Some(branch_val) = branch_val
    {
        let plan_cfg = gap_plan::planner::PlanConfig {
            limits: state.config.limits.clone(),
            cost_model: gap_ql::CostModelConfig::default(),
            request_budget_cost_units: None,
        };
        match gap_plan::planner::plan(&req.snapshot, &branch_val, &plan_cfg).and_then(|mut p| {
            if req.snapshot.joins.active_edge_count() > 0 {
                p.root = fold_active_joins_in_plan(p.root, &req.snapshot)?;
            }
            Ok(p)
        }) {
            Ok(branch_plan) => {
                let redactor = build_transport_redactor(state, req);
                let branch_exec = ExecLayer::new(state.current_registry())
                    .with_clock(Arc::clone(&state.clock))
                    .with_redactor(redactor)
                    .with_secret_redactor(Arc::clone(&state.secret_redactor));
                let mut branch_req = req.clone();
                branch_req.validated = branch_val;
                branch_req.cached_plan.plan = Arc::new(branch_plan);
                let (mut branch_resp, prs, executed_branch_bindings) =
                    if req.request_receipt && state.receipt_config.receipts_enabled {
                        let collector = gap_ngc_sdk::peer::PeerReceiptCollector::new();
                        let collector_inner = collector.clone();
                        let (bresp, bindings) = gap_ngc_sdk::peer::scope_peer_receipt_collection(
                            collector,
                            execute_standard_plan_with_executed_branches(
                                state,
                                &branch_exec,
                                &branch_req,
                            ),
                        )
                        .await;
                        (bresp, collector_inner.drain(), bindings)
                    } else {
                        let (bresp, bindings) = execute_standard_plan_with_executed_branches(
                            state,
                            &branch_exec,
                            &branch_req,
                        )
                        .await;
                        (bresp, Vec::new(), bindings)
                    };
                branch_bindings = executed_branch_bindings;
                branch_untrusted = branch_bindings
                    .iter()
                    .any(|b| b.trust_tier == "T1" || b.trust_tier == "T2");
                branch_peer_receipts = prs;
                apply_authz_outcome_to_response(
                    &req.authz_outcome,
                    &req.snapshot.schema,
                    &mut branch_resp,
                );
                branch_sensitive = executed_plan_touches_sensitive(
                    &req.snapshot,
                    &branch_req.cached_plan.plan.root,
                    &branch_bindings,
                    &effective_vars,
                    &req.authz_outcome,
                    branch_resp.data.as_ref(),
                );
                errors.extend(branch_resp.errors);
                provenance.extend(branch_resp.extensions.provenance);
                for b in &branch_bindings {
                    if !provenance.iter().any(|p| {
                        p.step_id.is_none()
                            && p.branch == b.branch_id
                            && p.operation.as_deref() == Some(b.operation_id.as_str())
                    }) {
                        provenance.push(ResponseProvenance {
                            step_id: None,
                            field: None,
                            branch: b.branch_id.clone(),
                            operation: Some(b.operation_id.clone()),
                            trust: b.trust_tier.clone(),
                        });
                    }
                }
                actual_cost = actual_cost.saturating_add(branch_resp.extensions.cost.actual);
                if let Some(Value::Object(m)) = branch_resp.data {
                    branch_root_map = m;
                }
            }
            Err(err) => {
                errors.push(GraphqlError::from(err));
            }
        }
    }

    let has_intro_roots = !intro_map.is_empty();
    let mut root = Map::new();
    let mut non_pipeline_populated = builtin_partial;
    let mut gap_iter = gap_subfields_by_key.into_iter();
    for rf in &active_root_fields {
        if rf.name == "__typename" {
            non_pipeline_populated = true;
            root.insert(rf.response_key.clone(), Value::String(root_type.to_owned()));
        } else if matches!(rf.name.as_str(), "__schema" | "__type") {
            let val = intro_map.remove(&rf.response_key).unwrap_or(Value::Null);
            if has_populated_data(Some(&val)) {
                non_pipeline_populated = true;
            }
            root.insert(rf.response_key.clone(), val);
        } else if matches!(rf.name.as_str(), "__search" | "__metaGraph") {
            let val = extra_builtin_root_entries
                .remove(&rf.response_key)
                .unwrap_or(Value::Null);
            if has_populated_data(Some(&val)) {
                non_pipeline_populated = true;
            }
            root.insert(rf.response_key.clone(), val);
        } else if rf.name == "gap"
            && let Some((gap_key, subs)) = gap_iter.next()
        {
            let mut gap_extra = extra_gap_entries_by_root
                .remove(&gap_key)
                .unwrap_or_default();
            let mut gap_wrapper = Map::new();
            for sf in subs {
                if sf.name == "__typename" {
                    non_pipeline_populated = true;
                    gap_wrapper.insert(sf.response_key, Value::String(gap_type.to_owned()));
                } else if sf.name == pipe_field_name {
                    match project_graphql_json_value(
                        &req.snapshot.schema,
                        &req.validated.document,
                        "PipelineResult",
                        &sf.child_selections,
                        &inner_pipe_val,
                        &effective_vars,
                    ) {
                        Ok(projected) => {
                            gap_wrapper.insert(sf.response_key, projected);
                        }
                        Err(err) => {
                            gap_wrapper.insert(sf.response_key, Value::Null);
                            errors.push(GraphqlError::from(err));
                        }
                    }
                } else if let Some(v) = gap_extra.remove(&sf.response_key) {
                    if has_populated_data(Some(&v)) {
                        non_pipeline_populated = true;
                    }
                    gap_wrapper.insert(sf.response_key, v);
                }
            }
            root.insert(gap_key, Value::Object(gap_wrapper));
        } else if let Some(v) = branch_root_map.remove(&rf.response_key) {
            if has_populated_data(Some(&v)) {
                non_pipeline_populated = true;
            }
            root.insert(rf.response_key.clone(), v);
        }
    }

    let mut partial =
        pipeline_result_partial(&pipe_res, non_pipeline_populated, !errors.is_empty());

    let has_mixed_root = !branch_bindings.is_empty()
        || has_other_gap_subfields
        || has_search_or_metagraph
        || has_intro_roots;
    let mixed_decision_and_result_hash = if has_mixed_root {
        let all_null_data = root.values().all(Value::is_null);
        let decision = if all_null_data && !errors.is_empty() {
            ReceiptDecision::Deny
        } else if partial || !errors.is_empty() {
            ReceiptDecision::PartialAllow
        } else {
            ReceiptDecision::Allow
        };
        let result_hash_opt = serde_to_gap_json(&Value::Object(root.clone()), 0)
            .ok()
            .and_then(|data_gap| {
                let errs_val = if errors.is_empty() {
                    Value::Null
                } else {
                    serde_json::to_value(&errors).unwrap_or(Value::Null)
                };
                serde_to_gap_json(&errs_val, 0)
                    .ok()
                    .and_then(|errs_gap| {
                        canonical_receipt_result_hash(&data_gap, Some(&errs_gap)).ok()
                    })
                    .map(|bytes| hex_encode(&bytes))
            });
        Some((decision, result_hash_opt))
    } else {
        None
    };
    let extra_merge = PipelineReceiptExtraMerge {
        branches: &branch_bindings,
        taint: TaintSummary {
            untrusted_input: branch_untrusted || builtin_untrusted,
            sensitive_access: branch_sensitive,
            side_effect: false,
        },
        peer_receipts: &branch_peer_receipts,
        decision_and_result_hash: mixed_decision_and_result_hash,
    };

    if !pipe.is_mutation
        && !state.receipt_config.sync_read_receipts
        && req.request_receipt
        && state.receipt_config.receipts_enabled
    {
        if let Some(seq_hook) = state.audit_sequencer.as_deref()
            && let Some(mut subject_template) = pending_subject
        {
            if has_mixed_root {
                let _ = merge_extra_into_receipt_subject(&mut subject_template, &extra_merge);
            }
            let receipt_id = receipt
                .as_ref()
                .and_then(|r| r.get("receiptId").and_then(Value::as_str))
                .map_or_else(
                    || format!("urn:uuid:{}", uuid::Uuid::now_v7()),
                    str::to_owned,
                );
            let pending_uri = format!("gap://receipts/{receipt_id}");
            let mut details_val = json!({
                "requestId": req.request_id,
                "planHash": subject_template.plan_hash,
                "argsHash": subject_template.args_hash,
                "resultHash": subject_template.result_hash,
            });
            if pipe_res.per_key_fallback_used
                && let Some(obj) = details_val.as_object_mut()
            {
                obj.insert("per_key_fallback_used".to_owned(), Value::Bool(true));
            }
            let details_json = details_val.to_string();
            match seq_hook.append_standard_async(
                &req.principal.tenant,
                subject_template.actor_chain.clone(),
                "gap.pipeline",
                "gap.pipeline",
                subject_template.decision.as_str(),
                &details_json,
                &req.request_id,
                &subject_template.plan_hash,
                &pending_uri,
                pipe_res.task_id.clone(),
            ) {
                Ok(pending) => {
                    if let Some(signing_key) = state.receipt_config.signing_key.as_ref() {
                        seq_hook.register_async_receipt_spec(
                            &req.principal.tenant,
                            &pending.receipt_id,
                            crate::app::AsyncReceiptSpec {
                                issuer: state.receipt_config.issuer.clone(),
                                verification_method: state
                                    .receipt_config
                                    .verification_method
                                    .clone(),
                                key_id: state.receipt_config.key_id.clone(),
                                pseudonymous_chain_id: state.receipt_config.pseudonymous_chain_id,
                                anchor_v2_enabled: state.receipt_config.anchor_v2_enabled,
                                signing_key: signing_key.clone(),
                                subject_template,
                            },
                        );
                    }
                    match pending.to_json_string().and_then(|jcs| {
                        serde_json::from_str::<Value>(&jcs)
                            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))
                    }) {
                        Ok(val) => {
                            receipt = Some(val);
                        }
                        Err(err) => {
                            receipt = None;
                            errors.push(GraphqlError::from(err));
                        }
                    }
                }
                Err(err) => {
                    receipt = None;
                    errors.push(GraphqlError::from(err));
                }
            }
        } else {
            receipt = None;
        }
    }

    // Align `auditChainCommitment`, attach `AuditAnchorV2` if enabled, re-sign, and verify fail-closed (`REC-004`, `REC-008`).
    if let Err(err) = finalize_pipeline_receipt_with_extra(
        &mut receipt,
        &state.receipt_config,
        state.audit_sequencer.as_deref(),
        &req.principal.tenant,
        state.clock.now_timestamp(),
        None,
        has_mixed_root.then_some(&extra_merge),
        Some(state.secret_redactor.as_ref()),
    ) {
        receipt = None;
        errors.push(GraphqlError::from(err));
    }
    partial = pipeline_result_partial(&pipe_res, non_pipeline_populated, !errors.is_empty());

    if pipe.is_mutation
        && !matches!(req.dry_run, Some(true))
        && (!pipe_res.completed_mutations.is_empty()
            || pipe_res
                .steps
                .iter()
                .any(|s| s.status == gap_ql::PipelineStepStatus::Completed))
    {
        for prov in &provenance {
            if let Ok(branch_id) = gap_core::ids::BranchId::new(&prov.branch) {
                state
                    .response_cache
                    .invalidate_branch(&req.principal.tenant, &branch_id);
            }
        }
    }

    ExecResponse {
        data: Some(Value::Object(root)),
        errors,
        extensions: GapExtensions {
            generation,
            cost: CostSummary {
                planned: planned_cost,
                actual: actual_cost,
            },
            partial,
            receipt,
            provenance,
        },
    }
}

pub(super) fn strip_pipeline_from_gap_subselections_rec(
    selections: &mut Vec<Selection>,
    pipe_field_name: &str,
    vars: &Map<String, Value>,
    fragments_to_clean: &mut BTreeSet<String>,
    empty_fragments: &BTreeSet<String>,
) {
    let mut kept = Vec::with_capacity(selections.len());
    for mut sel in std::mem::take(selections) {
        match &mut sel {
            Selection::Field(f) => {
                if !selection_directives_included(&f.directives, vars) {
                    continue;
                }
                if f.name.as_str() != pipe_field_name {
                    kept.push(sel);
                }
            }
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                let inline_mut = inline.make_mut();
                strip_pipeline_from_gap_subselections_rec(
                    &mut inline_mut.selection_set.selections,
                    pipe_field_name,
                    vars,
                    fragments_to_clean,
                    empty_fragments,
                );
                if !inline_mut.selection_set.selections.is_empty() {
                    kept.push(sel);
                }
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let fname = spread.fragment_name.as_str();
                if empty_fragments.contains(fname) {
                    continue;
                }
                fragments_to_clean.insert(fname.to_owned());
                kept.push(sel);
            }
        }
    }
    *selections = kept;
}

pub(super) fn filter_builtin_non_pipeline_selections_rec(
    selections: &mut Vec<Selection>,
    pipe_field_name: &str,
    vars: &Map<String, Value>,
    fragments_to_clean: &mut BTreeSet<String>,
    gap_fragments_to_clean: &mut BTreeSet<String>,
    empty_fragments: &BTreeSet<String>,
) {
    let mut kept = Vec::with_capacity(selections.len());
    for mut sel in std::mem::take(selections) {
        match &mut sel {
            Selection::Field(f) => {
                if !selection_directives_included(&f.directives, vars) {
                    continue;
                }
                let fname = f.name.as_str();
                if fname == "gap" {
                    let f_mut = f.make_mut();
                    strip_pipeline_from_gap_subselections_rec(
                        &mut f_mut.selection_set.selections,
                        pipe_field_name,
                        vars,
                        gap_fragments_to_clean,
                        empty_fragments,
                    );
                    if !f_mut.selection_set.selections.is_empty() {
                        kept.push(sel);
                    }
                } else if matches!(fname, "__search" | "__metaGraph") {
                    kept.push(sel);
                }
            }
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                let inline_mut = inline.make_mut();
                filter_builtin_non_pipeline_selections_rec(
                    &mut inline_mut.selection_set.selections,
                    pipe_field_name,
                    vars,
                    fragments_to_clean,
                    gap_fragments_to_clean,
                    empty_fragments,
                );
                if !inline_mut.selection_set.selections.is_empty() {
                    kept.push(sel);
                }
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let fname = spread.fragment_name.as_str();
                if empty_fragments.contains(fname) {
                    continue;
                }
                fragments_to_clean.insert(fname.to_owned());
                kept.push(sel);
            }
        }
    }
    *selections = kept;
}

pub(super) fn strip_pipeline_subfield_for_builtin(
    validated: &ValidatedOperation,
    pipe_field_name: &str,
    vars: &Map<String, Value>,
) -> Option<ValidatedOperation> {
    let mut doc = (*validated.document).clone();
    let op_name = validated.operation_name.as_deref();
    let mut frags_to_clean = BTreeSet::new();
    let mut gap_frags_to_clean = BTreeSet::new();
    let mut empty_frags = BTreeSet::new();
    {
        let op_node = match op_name {
            None => doc.operations.anonymous.as_mut(),
            Some(name) => doc.operations.named.get_mut(name),
        }?;
        filter_builtin_non_pipeline_selections_rec(
            &mut op_node.make_mut().selection_set.selections,
            pipe_field_name,
            vars,
            &mut frags_to_clean,
            &mut gap_frags_to_clean,
            &empty_frags,
        );
    }
    if !frags_to_clean.is_empty() || !gap_frags_to_clean.is_empty() {
        let mut visited_root = BTreeSet::new();
        let mut visited_gap = BTreeSet::new();
        let mut root_pending: std::collections::VecDeque<String> =
            frags_to_clean.into_iter().collect();
        let mut gap_pending: std::collections::VecDeque<String> =
            gap_frags_to_clean.into_iter().collect();

        while !root_pending.is_empty() || !gap_pending.is_empty() {
            while let Some(fname) = root_pending.pop_front() {
                if !visited_root.insert(fname.clone()) {
                    continue;
                }
                if let Some(frag_node) = doc.fragments.get_mut(fname.as_str()) {
                    let frag = frag_node.make_mut();
                    if !selection_directives_included(&frag.directives, vars) {
                        empty_frags.insert(fname);
                        continue;
                    }
                    let mut nested_root = BTreeSet::new();
                    let mut nested_gap = BTreeSet::new();
                    filter_builtin_non_pipeline_selections_rec(
                        &mut frag.selection_set.selections,
                        pipe_field_name,
                        vars,
                        &mut nested_root,
                        &mut nested_gap,
                        &empty_frags,
                    );
                    if frag.selection_set.selections.is_empty() {
                        empty_frags.insert(fname);
                    }
                    for next_root in nested_root {
                        if !visited_root.contains(&next_root) {
                            root_pending.push_back(next_root);
                        }
                    }
                    for next_gap in nested_gap {
                        if !visited_gap.contains(&next_gap) {
                            gap_pending.push_back(next_gap);
                        }
                    }
                }
            }
            while let Some(fname) = gap_pending.pop_front() {
                if !visited_gap.insert(fname.clone()) {
                    continue;
                }
                if let Some(frag_node) = doc.fragments.get_mut(fname.as_str()) {
                    let frag = frag_node.make_mut();
                    if !selection_directives_included(&frag.directives, vars) {
                        empty_frags.insert(fname);
                        continue;
                    }
                    let mut nested_gap = BTreeSet::new();
                    strip_pipeline_from_gap_subselections_rec(
                        &mut frag.selection_set.selections,
                        pipe_field_name,
                        vars,
                        &mut nested_gap,
                        &empty_frags,
                    );
                    if frag.selection_set.selections.is_empty() {
                        empty_frags.insert(fname);
                    }
                    for next_gap in nested_gap {
                        if !visited_gap.contains(&next_gap) {
                            gap_pending.push_back(next_gap);
                        }
                    }
                }
            }
        }

        let mut emptiness_changed = !empty_frags.is_empty();
        while emptiness_changed {
            emptiness_changed = false;
            for fname in &visited_gap {
                if empty_frags.contains(fname) {
                    continue;
                }
                if let Some(frag_node) = doc.fragments.get_mut(fname.as_str()) {
                    let frag = frag_node.make_mut();
                    let mut ignored_gap = BTreeSet::new();
                    strip_pipeline_from_gap_subselections_rec(
                        &mut frag.selection_set.selections,
                        pipe_field_name,
                        vars,
                        &mut ignored_gap,
                        &empty_frags,
                    );
                    if frag.selection_set.selections.is_empty() && empty_frags.insert(fname.clone())
                    {
                        emptiness_changed = true;
                    }
                }
            }
            for fname in &visited_root {
                if empty_frags.contains(fname) {
                    continue;
                }
                if let Some(frag_node) = doc.fragments.get_mut(fname.as_str()) {
                    let frag = frag_node.make_mut();
                    let mut ignored_root = BTreeSet::new();
                    let mut ignored_gap = BTreeSet::new();
                    filter_builtin_non_pipeline_selections_rec(
                        &mut frag.selection_set.selections,
                        pipe_field_name,
                        vars,
                        &mut ignored_root,
                        &mut ignored_gap,
                        &empty_frags,
                    );
                    if frag.selection_set.selections.is_empty() && empty_frags.insert(fname.clone())
                    {
                        emptiness_changed = true;
                    }
                }
            }
        }

        if !empty_frags.is_empty()
            && let Some(op_node) = match op_name {
                None => doc.operations.anonymous.as_mut(),
                Some(name) => doc.operations.named.get_mut(name),
            }
        {
            filter_builtin_non_pipeline_selections_rec(
                &mut op_node.make_mut().selection_set.selections,
                pipe_field_name,
                vars,
                &mut BTreeSet::new(),
                &mut BTreeSet::new(),
                &empty_frags,
            );
        }
    }
    let op_ref = match op_name {
        None => doc.operations.anonymous.as_ref(),
        Some(name) => doc.operations.named.get(name),
    }?;
    if op_ref.selection_set.selections.is_empty() {
        return None;
    }
    Some(ValidatedOperation {
        document: Valid::assume_valid(doc),
        operation_name: validated.operation_name.clone(),
        coerced_variables: validated.coerced_variables.clone(),
    })
}
