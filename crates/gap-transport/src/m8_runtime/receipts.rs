//! Authz response redaction/nulling, standard execution receipt signing, sensitivity checks, and peer sub-receipt mapping.

use super::*;

/// Applies field-level `PlanAuthzReport` nulling/PII masking (`SEC-023`, `RUN-061`) to a standard
/// query [`ExecResponse`] without leaking Cedar determining policy IDs.
pub fn apply_authz_report_to_response(report: Option<&PlanAuthzReport>, resp: &mut ExecResponse) {
    let Some(report) = report else {
        return;
    };
    if report.redaction_map.is_empty()
        && report
            .field_decisions
            .iter()
            .all(|d| d.outcome == FieldDecisionOutcome::Allowed)
    {
        return;
    }

    if let Some(fail_fd) = report
        .field_decisions
        .iter()
        .find(|fd| fd.outcome == FieldDecisionOutcome::FailWhole)
    {
        resp.data = None;
        if let Some(ref err) = fail_fd.client_error {
            resp.errors.push(GraphqlError::from(err.clone()));
        }
        refresh_response_partial(resp, false);
        return;
    }

    if let Some(ref mut data) = resp.data {
        for fd in &report.field_decisions {
            if fd.outcome == FieldDecisionOutcome::RedactedPii {
                let _ = set_path_value(data, &fd.path, Value::String("***".to_owned()));
            }
        }
        for fd in &report.field_decisions {
            if fd.outcome == FieldDecisionOutcome::NullWithError {
                let _ = set_path_value(data, &fd.path, Value::Null);
                if let Some(ref err) = fd.client_error {
                    resp.errors.push(GraphqlError::from(err.clone()));
                }
            }
        }
    } else {
        for fd in &report.field_decisions {
            if fd.outcome == FieldDecisionOutcome::NullWithError
                && let Some(ref err) = fd.client_error
            {
                resp.errors.push(GraphqlError::from(err.clone()));
            }
        }
    }
    refresh_response_partial(resp, false);
}

/// Applies field-level `AuthzOutcome` nulling/PII masking (`SEC-021`, `SEC-023`, `SEC-111`, `RUN-061`)
/// using alias-aware `response_path` and polymorphic runtime `__typename` matching when available.
pub fn apply_authz_outcome_to_response(
    outcome: &AuthzOutcome,
    schema: &apollo_compiler::Schema,
    resp: &mut ExecResponse,
) {
    apply_authz_outcome_to_response_with_raw(outcome, schema, None, resp);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SegmentNullOutcome {
    Changed,
    MismatchedTypename,
    Missing,
}

pub(super) fn apply_authz_outcome_to_response_with_raw(
    outcome: &AuthzOutcome,
    schema: &apollo_compiler::Schema,
    raw_data: Option<&Value>,
    resp: &mut ExecResponse,
) {
    let Some(ref report) = outcome.report else {
        return;
    };
    if outcome.surface_fields.len() != report.field_decisions.len() {
        apply_authz_report_to_response(Some(report), resp);
        return;
    }
    if report.redaction_map.is_empty()
        && report
            .field_decisions
            .iter()
            .all(|d| d.outcome == FieldDecisionOutcome::Allowed)
    {
        return;
    }

    if let Some(fail_fd) = report
        .field_decisions
        .iter()
        .find(|fd| fd.outcome == FieldDecisionOutcome::FailWhole)
    {
        resp.data = None;
        if let Some(ref err) = fail_fd.client_error {
            resp.errors.push(GraphqlError::from(err.clone()));
        }
        refresh_response_partial(resp, false);
        return;
    }

    if let Some(ref mut data) = resp.data {
        // Apply RedactedPii before NullWithError so a less-strict PII mask can never overwrite
        // a NullWithError decision on a polymorphic selection lacking `__typename`.
        for (fd, meta) in report
            .field_decisions
            .iter()
            .zip(outcome.surface_fields.iter())
        {
            if !meta.included {
                continue;
            }
            if fd.outcome == FieldDecisionOutcome::RedactedPii {
                let _ = set_surface_path_segments(
                    data,
                    raw_data,
                    &meta.segments,
                    schema,
                    &Value::String("***".to_owned()),
                );
            }
        }
        let mut emitted_null_err_keys: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
        for (fd, meta) in report
            .field_decisions
            .iter()
            .zip(outcome.surface_fields.iter())
        {
            if !meta.included {
                continue;
            }
            if fd.outcome == FieldDecisionOutcome::NullWithError {
                let seg_outcome =
                    set_surface_path_segments(data, raw_data, &meta.segments, schema, &Value::Null);
                if seg_outcome != SegmentNullOutcome::MismatchedTypename
                    && let Some(ref err) = fd.client_error
                    && emitted_null_err_keys.insert((
                        meta.response_path.as_str(),
                        meta.type_name.as_str(),
                        meta.field_name.as_str(),
                    ))
                {
                    resp.errors.push(GraphqlError::from(err.clone()));
                }
            }
        }
    } else {
        let mut emitted_null_err_keys: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
        for (fd, meta) in report
            .field_decisions
            .iter()
            .zip(outcome.surface_fields.iter())
        {
            if meta.included
                && fd.outcome == FieldDecisionOutcome::NullWithError
                && let Some(ref err) = fd.client_error
                && emitted_null_err_keys.insert((
                    meta.response_path.as_str(),
                    meta.type_name.as_str(),
                    meta.field_name.as_str(),
                ))
            {
                resp.errors.push(GraphqlError::from(err.clone()));
            }
        }
    }
    refresh_response_partial(resp, false);
}

pub(super) fn set_surface_path_segments(
    cur: &mut Value,
    raw_cur: Option<&Value>,
    segments: &[SurfacePathSegment],
    schema: &apollo_compiler::Schema,
    new_val: &Value,
) -> SegmentNullOutcome {
    let Some((head, tail)) = segments.split_first() else {
        return SegmentNullOutcome::Missing;
    };
    match cur {
        Value::Array(items) => {
            let raw_items = raw_cur.and_then(Value::as_array);
            let mut saw_changed = false;
            let mut saw_mismatch = false;
            for (idx, item) in items.iter_mut().enumerate() {
                match set_surface_path_segments(
                    item,
                    raw_items.and_then(|arr| arr.get(idx)),
                    segments,
                    schema,
                    new_val,
                ) {
                    SegmentNullOutcome::Changed => saw_changed = true,
                    SegmentNullOutcome::MismatchedTypename => saw_mismatch = true,
                    SegmentNullOutcome::Missing => {}
                }
            }
            if saw_changed {
                SegmentNullOutcome::Changed
            } else if saw_mismatch {
                SegmentNullOutcome::MismatchedTypename
            } else {
                SegmentNullOutcome::Missing
            }
        }
        Value::Object(map) => {
            let raw_map = raw_cur.and_then(Value::as_object);
            if let Some(Value::String(rt_typename)) = raw_map
                .and_then(|rm| rm.get("__typename"))
                .or_else(|| map.get("__typename"))
                && matches!(
                    schema.types.get(rt_typename.as_str()),
                    Some(ExtendedType::Object(_))
                )
                && !schema_type_matches(schema, &head.parent_type, rt_typename)
            {
                return SegmentNullOutcome::MismatchedTypename;
            }
            if tail.is_empty() {
                if map.contains_key(&head.response_key) {
                    map.insert(head.response_key.clone(), new_val.clone());
                    return SegmentNullOutcome::Changed;
                }
                SegmentNullOutcome::Missing
            } else if let Some(child) = map.get_mut(&head.response_key) {
                set_surface_path_segments(
                    child,
                    raw_map.and_then(|rm| rm.get(&head.response_key)),
                    tail,
                    schema,
                    new_val,
                )
            } else {
                SegmentNullOutcome::Missing
            }
        }
        _ => SegmentNullOutcome::Missing,
    }
}

pub(super) fn set_path_value(root: &mut Value, path: &str, new_val: Value) -> bool {
    let segments: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return false;
    }
    set_path_segments(root, &segments, &new_val)
}

pub(super) fn set_path_segments(cur: &mut Value, segments: &[&str], new_val: &Value) -> bool {
    let Some((head, tail)) = segments.split_first() else {
        return false;
    };
    match cur {
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                if set_path_segments(item, segments, new_val) {
                    changed = true;
                }
            }
            changed
        }
        Value::Object(map) => {
            if tail.is_empty() {
                if map.contains_key(*head) {
                    map.insert((*head).to_owned(), new_val.clone());
                    return true;
                }
                false
            } else if let Some(child) = map.get_mut(*head) {
                set_path_segments(child, tail, new_val)
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Attaches a signed W3C VC v2.0 `GapExecutionReceipt` or `PendingReceipt` (`REC-001`..`REC-008`)
/// onto a standard query / direct mutation [`ExecResponse`] when requested.
pub fn attach_standard_receipt(
    state: &AppState,
    req: &ExecStageRequest,
    resp: &mut ExecResponse,
    is_mutation: bool,
    peer_receipts: &[GapPeerReceipt],
) {
    attach_standard_receipt_with_extra(
        state,
        req,
        resp,
        is_mutation,
        peer_receipts,
        None,
        &[],
        TaintSummary::default(),
        &[],
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn attach_standard_receipt_with_extra(
    state: &AppState,
    req: &ExecStageRequest,
    resp: &mut ExecResponse,
    is_mutation: bool,
    peer_receipts: &[GapPeerReceipt],
    executed_branches: Option<&[ReceiptBranchBinding]>,
    extra_branches: &[ReceiptBranchBinding],
    extra_taint: TaintSummary,
    extra_sub_receipts: &[SubReceiptRef],
) {
    if !req.request_receipt
        || !state.receipt_config.receipts_enabled
        || resp.extensions.receipt.is_some()
    {
        return;
    }
    let mut branches = match executed_branches {
        Some(exec_branches) => exec_branches.to_vec(),
        None => Vec::new(),
    };
    if !extra_branches.is_empty() {
        branches.extend(extra_branches.iter().cloned());
    }
    if branches.is_empty() {
        let bsh = hex_encode(&req.snapshot.branch_set_hash);
        branches.push(ReceiptBranchBinding {
            branch_uid: "00000000-0000-0000-0000-000000000000".to_owned(),
            branch_id: "gap".to_owned(),
            trust_tier: "T0".to_owned(),
            spec_hash: bsh.clone(),
            pinned_desc_hash: bsh.clone(),
            operation_id: req
                .operation_name
                .clone()
                .unwrap_or_else(|| "gap.builtin".to_owned()),
            operation_desc_hash: bsh,
        });
    }
    let branch_sensitive = executed_branches.is_some_and(|exec_branches| {
        executed_plan_touches_sensitive(
            &req.snapshot,
            &req.cached_plan.plan.root,
            exec_branches,
            &req.variables,
            &req.authz_outcome,
            resp.data.as_ref(),
        )
    });
    let sensitive_access = extra_taint.sensitive_access
        || branch_sensitive
        || redaction_present_in_data(&req.authz_outcome, &req.snapshot.schema, resp.data.as_ref());
    let taint_summary = TaintSummary {
        untrusted_input: extra_taint.untrusted_input
            || branches
                .iter()
                .any(|b| b.trust_tier == "T1" || b.trust_tier == "T2")
            || resp
                .extensions
                .provenance
                .iter()
                .any(|p| p.trust == "T1" || p.trust == "T2"),
        sensitive_access,
        side_effect: is_mutation || extra_taint.side_effect,
    };
    match build_and_sign_receipt(
        state,
        req,
        resp,
        ReceiptInputs {
            is_mutation,
            branches,
            taint_summary,
            approval_proof_ref: None,
            peer_receipts,
            extra_sub_receipts,
        },
    ) {
        Ok(receipt) => resp.extensions.receipt = receipt,
        Err(err) => {
            resp.extensions.receipt = None;
            resp.errors.push(GraphqlError::from(err));
            refresh_response_partial(resp, resp.extensions.partial);
        }
    }
}

pub(super) struct ReceiptInputs<'a> {
    pub(super) is_mutation: bool,
    pub(super) branches: Vec<ReceiptBranchBinding>,
    pub(super) taint_summary: TaintSummary,
    pub(super) approval_proof_ref: Option<ApprovalProofRef>,
    pub(super) peer_receipts: &'a [GapPeerReceipt],
    pub(super) extra_sub_receipts: &'a [SubReceiptRef],
}

pub(super) fn build_and_sign_receipt(
    state: &AppState,
    req: &ExecStageRequest,
    resp: &ExecResponse,
    inputs: ReceiptInputs<'_>,
) -> GapResult<Option<Value>> {
    let ReceiptInputs {
        is_mutation,
        mut branches,
        taint_summary,
        approval_proof_ref,
        peer_receipts,
        extra_sub_receipts,
    } = inputs;
    if !state.receipt_config.receipts_enabled {
        return Ok(None);
    }
    let plan_hash_hex = plan_hash(&req.cached_plan.plan);
    let tenant = &req.principal.tenant;
    let actor_chain =
        build_pseudonymous_actor_chain(&req.principal, &state.receipt_config.tenant_salt);
    let op_label =
        req.operation_name
            .as_deref()
            .unwrap_or(if is_mutation { "mutation" } else { "query" });

    let all_null_data = resp.data.as_ref().is_none_or(|d| {
        d.is_null()
            || d.as_object()
                .is_some_and(|m| m.values().all(Value::is_null))
    });
    let decision = if all_null_data && !resp.errors.is_empty() {
        ReceiptDecision::Deny
    } else if resp.extensions.partial || !resp.errors.is_empty() {
        ReceiptDecision::PartialAllow
    } else {
        ReceiptDecision::Allow
    };

    let Ok(args_gap) = serde_to_gap_json(&Value::Object(req.variables.clone()), 0) else {
        return Ok(None);
    };
    let Ok(args_hash_bytes) = canonical_receipt_args_hash(op_label, &args_gap) else {
        return Ok(None);
    };
    let args_hash = hex_encode(&args_hash_bytes);
    let Ok(data_gap) = serde_to_gap_json(resp.data.as_ref().unwrap_or(&Value::Null), 0) else {
        return Ok(None);
    };
    let errs_val = if resp.errors.is_empty() {
        Value::Null
    } else {
        serde_json::to_value(&resp.errors).unwrap_or(Value::Null)
    };
    let Ok(errs_gap) = serde_to_gap_json(&errs_val, 0) else {
        return Ok(None);
    };
    let Ok(result_hash_bytes) = canonical_receipt_result_hash(&data_gap, Some(&errs_gap)) else {
        return Ok(None);
    };
    let result_hash = hex_encode(&result_hash_bytes);

    let details_json = json!({
        "requestId": req.request_id,
        "planHash": plan_hash_hex,
        "argsHash": args_hash,
        "resultHash": result_hash,
    })
    .to_string();

    branches.sort_by(|a, b| {
        a.branch_id
            .cmp(&b.branch_id)
            .then_with(|| a.operation_id.cmp(&b.operation_id))
    });
    branches.dedup_by(|a, b| a.branch_id == b.branch_id && a.operation_id == b.operation_id);

    let policy_version_hex = req.policy.as_ref().map_or_else(
        || hex_encode(&[0_u8; 32]),
        |p| p.policy_version_hex().to_owned(),
    );
    let policy_version_u64 = req
        .policy
        .as_ref()
        .map_or(req.snapshot.policy_version, |p| p.policy_version_u64());
    let branch_set_hash = hex_encode(&req.snapshot.branch_set_hash);
    let mut merged_subs = map_peer_receipts_to_sub_receipts(peer_receipts).unwrap_or_default();
    if !extra_sub_receipts.is_empty() {
        merged_subs.extend(extra_sub_receipts.iter().cloned());
        merged_subs.sort_by(|a, b| {
            a.peer_node_id
                .cmp(&b.peer_node_id)
                .then_with(|| a.peer_spec_hash.cmp(&b.peer_spec_hash))
                .then_with(|| a.peer_result_hash.cmp(&b.peer_result_hash))
        });
        merged_subs.dedup();
    }
    let sub_receipts = (!merged_subs.is_empty()).then_some(merged_subs);

    // `REC-007`: Standard reads with `!sync_read_receipts` emit `PendingReceipt` immediately
    // on the `BATCHED_ASYNC` lane only after the sequencer accepts the record (`StoreError::Busy`
    // must propagate rather than synthesizing a dangling unpersisted `gap://receipts/...` URI).
    if !is_mutation && !state.receipt_config.sync_read_receipts {
        let Some(ref seq_hook) = state.audit_sequencer else {
            return Ok(None);
        };
        let receipt_id = format!("urn:uuid:{}", uuid::Uuid::now_v7());
        let pending_uri = format!("gap://receipts/{receipt_id}");
        let pending = seq_hook.append_standard_async(
            tenant,
            actor_chain.clone(),
            op_label,
            op_label,
            decision.as_str(),
            &details_json,
            &req.request_id,
            &plan_hash_hex,
            &pending_uri,
            None,
        )?;
        if let Some(signing_key) = state.receipt_config.signing_key.as_ref() {
            let subject_template = ReceiptCredentialSubject {
                id: format!("urn:gap:exec:{}", req.request_id),
                audit_chain_commitment: String::new(),
                request_id: req.request_id.clone(),
                snapshot_generation: req.snapshot.generation,
                branch_set_hash,
                plan_hash: plan_hash_hex,
                policy_version_u64,
                policy_version_hex,
                decision,
                actor_chain,
                approval_proof_ref,
                branches,
                args_hash,
                result_hash,
                taint_summary: Some(taint_summary),
                audit_seq: 0,
                audit_prev_hash: String::new(),
                audit_record_hash: String::new(),
                anchor_proof: None,
                sub_receipts,
            };
            seq_hook.register_async_receipt_spec(
                tenant,
                &pending.receipt_id,
                crate::app::AsyncReceiptSpec {
                    issuer: state.receipt_config.issuer.clone(),
                    verification_method: state.receipt_config.verification_method.clone(),
                    key_id: state.receipt_config.key_id.clone(),
                    pseudonymous_chain_id: state.receipt_config.pseudonymous_chain_id,
                    anchor_v2_enabled: state.receipt_config.anchor_v2_enabled,
                    signing_key: signing_key.clone(),
                    subject_template,
                },
            );
        }
        let jcs = pending.to_json_string_with_redactor(state.secret_redactor.as_ref())?;
        let val = serde_json::from_str(&jcs)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        return Ok(Some(val));
    }

    let Some(signing_key) = state.receipt_config.signing_key.as_ref() else {
        return Ok(None);
    };
    let Some(seq_hook) = state.audit_sequencer.as_deref() else {
        return Ok(None);
    };

    let audit_meta = if is_mutation {
        seq_hook.append_privileged(
            tenant,
            actor_chain.clone(),
            op_label,
            op_label,
            decision.as_str(),
            &details_json,
        )?
    } else {
        seq_hook.append_sync_read_receipt(
            tenant,
            actor_chain.clone(),
            op_label,
            op_label,
            decision.as_str(),
            &details_json,
        )?
    };

    let anchor_proof = if state.receipt_config.anchor_v2_enabled {
        match seq_hook.maybe_anchor_and_inclusion_proof(
            tenant,
            audit_meta.seq,
            signing_key,
            &state.receipt_config.key_id,
            state.receipt_config.pseudonymous_chain_id,
        ) {
            Ok(proof) => proof,
            Err(err) => {
                tracing::warn!(
                    seq = audit_meta.seq,
                    error = %err,
                    "failed to attach AuditAnchorV2 proof to standard receipt"
                );
                None
            }
        }
    } else {
        None
    };

    let subject = ReceiptCredentialSubject {
        id: format!("urn:gap:exec:{}", req.request_id),
        audit_chain_commitment: audit_meta.chain_commitment_hex,
        request_id: req.request_id.clone(),
        snapshot_generation: req.snapshot.generation,
        branch_set_hash,
        plan_hash: plan_hash_hex,
        policy_version_u64,
        policy_version_hex,
        decision,
        actor_chain,
        approval_proof_ref,
        branches,
        args_hash,
        result_hash,
        taint_summary: Some(taint_summary),
        audit_seq: audit_meta.seq,
        audit_prev_hash: audit_meta.prev_hash_hex,
        audit_record_hash: audit_meta.record_hash_hex,
        anchor_proof,
        sub_receipts,
    };

    let signed = sign_execution_receipt(
        UnsignedExecutionReceipt {
            id: None,
            issuer: state.receipt_config.issuer.clone(),
            valid_from: state.clock.now_timestamp(),
            credential_subject: subject,
        },
        signing_key,
        &state.receipt_config.verification_method,
        state.clock.now_timestamp(),
        Some(state.secret_redactor.as_ref()),
    )?;
    let jcs = signed.to_json_string()?;
    let val = serde_json::from_str(&jcs)
        .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
    Ok(Some(val))
}

pub(super) fn type_classification(
    schema: &apollo_compiler::Schema,
    type_name: &str,
) -> FieldClassification {
    let directives = match schema.types.get(type_name) {
        Some(ExtendedType::Object(obj)) => &obj.directives,
        Some(ExtendedType::Interface(iface)) => &iface.directives,
        Some(ExtendedType::Union(u)) => &u.directives,
        _ => return FieldClassification::Normal,
    };
    if directives.iter().any(|d| d.name.as_str() == "pii") {
        return FieldClassification::Pii;
    }
    if directives.iter().any(|d| d.name.as_str() == "auth") {
        return FieldClassification::Confidential;
    }
    FieldClassification::Normal
}

pub(super) fn field_and_return_type_is_sensitive(
    schema: &apollo_compiler::Schema,
    fd: &apollo_compiler::Node<FieldDefinition>,
) -> bool {
    field_classification(fd) != FieldClassification::Normal
        || type_classification(schema, fd.ty.inner_named_type().as_str())
            != FieldClassification::Normal
}

pub(super) fn branch_op_identity(
    snapshot: &Snapshot,
    branch_uid: BranchUid,
    branch_slug: &gap_core::ids::BranchId,
    op_name: &str,
) -> (String, String) {
    if let Some(bd) = snapshot.branches.get(&branch_uid) {
        let op_id = bd
            .operations
            .iter()
            .find(|o| o.id.name() == op_name || o.id.as_str() == op_name)
            .map_or_else(
                || format!("{}.{op_name}", branch_slug.as_str()),
                |o| o.id.as_str().to_owned(),
            );
        (bd.id.as_str().to_owned(), op_id)
    } else {
        (
            branch_slug.as_str().to_owned(),
            format!("{}.{op_name}", branch_slug.as_str()),
        )
    }
}

pub(super) fn extract_values_at_response_path<'a>(
    root: Option<&'a Value>,
    path_keys: &[String],
) -> Vec<&'a Value> {
    let Some(r) = root else {
        return Vec::new();
    };
    let mut cur = vec![r];
    for key in path_keys {
        let mut next = Vec::new();
        for v in cur {
            match v {
                Value::Object(map) => {
                    if let Some(child) = map.get(key) {
                        match child {
                            Value::Array(items) => {
                                for item in items {
                                    if !item.is_null() {
                                        next.push(item);
                                    }
                                }
                            }
                            other if !other.is_null() => next.push(other),
                            _ => {}
                        }
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        if let Value::Object(map) = item
                            && let Some(child) = map.get(key)
                        {
                            match child {
                                Value::Array(sub) => {
                                    for s in sub {
                                        if !s.is_null() {
                                            next.push(s);
                                        }
                                    }
                                }
                                other if !other.is_null() => next.push(other),
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        cur = next;
        if cur.is_empty() {
            break;
        }
    }
    cur
}

pub(super) fn values_match_schema_type(
    schema: &apollo_compiler::Schema,
    values: &[&Value],
    candidate_ty: &str,
) -> bool {
    let mut saw_typed_obj = false;
    for v in values {
        if let Value::Object(map) = v {
            if let Some(Value::String(rt)) = map.get("__typename")
                && matches!(schema.types.get(rt.as_str()), Some(ExtendedType::Object(_)))
            {
                saw_typed_obj = true;
                if schema_type_matches(schema, candidate_ty, rt) {
                    return true;
                }
            } else {
                // Object without `__typename` cannot be ruled out by runtime type tag.
                return true;
            }
        }
    }
    !saw_typed_obj
}

pub(super) fn schema_type_field_matches<'a>(
    schema: &'a apollo_compiler::Schema,
    parent_type: &'a str,
    field_name: &str,
) -> Vec<(&'a str, &'a apollo_compiler::Node<FieldDefinition>)> {
    let mut out = Vec::new();
    match schema.types.get(parent_type) {
        Some(ExtendedType::Object(obj)) => {
            if let Some(fd) = obj.fields.get(field_name) {
                out.push((parent_type, &**fd));
            }
        }
        Some(ExtendedType::Interface(iface)) => {
            if let Some(fd) = iface.fields.get(field_name) {
                out.push((parent_type, &**fd));
            }
            for (tname, ext) in &schema.types {
                if let ExtendedType::Object(obj) = ext
                    && obj
                        .implements_interfaces
                        .iter()
                        .any(|i| i.as_str() == parent_type)
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    out.push((tname.as_str(), &**fd));
                }
            }
        }
        Some(ExtendedType::Union(u)) => {
            for member in &u.members {
                if let Some(ExtendedType::Object(obj)) = schema.types.get(member.name.as_str())
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    out.push((member.name.as_str(), &**fd));
                }
            }
        }
        _ => {}
    }
    out
}

pub(super) fn is_surface_field_denied(
    authz_outcome: &AuthzOutcome,
    path_keys: &[String],
    owner_type: &str,
    field_name: &str,
) -> bool {
    let Some(ref report) = authz_outcome.report else {
        return false;
    };
    if authz_outcome.surface_fields.len() != report.field_decisions.len() {
        return false;
    }
    for (fd, meta) in report
        .field_decisions
        .iter()
        .zip(authz_outcome.surface_fields.iter())
    {
        if !meta.included
            || meta.type_name != owner_type
            || meta.field_name != field_name
            || meta.segments.len() != path_keys.len()
        {
            continue;
        }
        let path_matches = meta
            .segments
            .iter()
            .zip(path_keys.iter())
            .all(|(seg, key)| seg.response_key == *key);
        if path_matches
            && matches!(
                fd.outcome,
                FieldDecisionOutcome::NullWithError | FieldDecisionOutcome::FailWhole
            )
        {
            return true;
        }
    }
    false
}

pub(super) fn surface_path_present_in_data(
    cur: Option<&Value>,
    segments: &[SurfacePathSegment],
    schema: &apollo_compiler::Schema,
) -> bool {
    let Some(val) = cur else {
        return false;
    };
    let Some((head, tail)) = segments.split_first() else {
        return false;
    };
    match val {
        Value::Array(items) => items
            .iter()
            .any(|item| surface_path_present_in_data(Some(item), segments, schema)),
        Value::Object(map) => {
            if let Some(Value::String(rt_typename)) = map.get("__typename")
                && matches!(
                    schema.types.get(rt_typename.as_str()),
                    Some(ExtendedType::Object(_))
                )
                && !schema_type_matches(schema, &head.parent_type, rt_typename)
            {
                return false;
            }
            let Some(child) = map.get(&head.response_key) else {
                return false;
            };
            if tail.is_empty() {
                !child.is_null()
            } else {
                surface_path_present_in_data(Some(child), tail, schema)
            }
        }
        _ => false,
    }
}

pub(super) fn redaction_present_in_data(
    authz_outcome: &AuthzOutcome,
    schema: &apollo_compiler::Schema,
    resp_data: Option<&Value>,
) -> bool {
    let Some(ref report) = authz_outcome.report else {
        return false;
    };
    if authz_outcome.surface_fields.len() != report.field_decisions.len() {
        return resp_data.is_some()
            && report
                .field_decisions
                .iter()
                .any(|d| d.outcome == FieldDecisionOutcome::RedactedPii);
    }
    report
        .field_decisions
        .iter()
        .zip(authz_outcome.surface_fields.iter())
        .any(|(fd, meta)| {
            meta.included
                && fd.outcome == FieldDecisionOutcome::RedactedPii
                && surface_path_present_in_data(resp_data, &meta.segments, schema)
        })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn selection_fields_executed_touch_sensitive(
    snapshot: &Snapshot,
    parent_type: &str,
    selections: &[SelectionField],
    executed_ops: &BTreeSet<(String, String)>,
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
    path_keys: &[String],
    resp_data: Option<&Value>,
) -> bool {
    let cur_values = extract_values_at_response_path(resp_data, path_keys);
    for sel in selections {
        if sel.name == "__typename" {
            continue;
        }
        if !eval_directives_included(&sel.directives, vars).unwrap_or(true) {
            continue;
        }
        let lookup_parent = sel.type_condition.as_deref().unwrap_or(parent_type);
        if let Some(ref tc) = sel.type_condition
            && !cur_values.is_empty()
            && !values_match_schema_type(&snapshot.schema, &cur_values, tc)
        {
            continue;
        }
        let mut child_path = path_keys.to_vec();
        child_path.push(sel.response_key().to_owned());

        let matches = schema_type_field_matches(&snapshot.schema, lookup_parent, &sel.name);
        for (owner_ty, fd) in matches {
            if !cur_values.is_empty()
                && !values_match_schema_type(&snapshot.schema, &cur_values, owner_ty)
            {
                continue;
            }
            if is_surface_field_denied(authz_outcome, &child_path, owner_ty, &sel.name) {
                continue;
            }
            if let Some(edge) = snapshot.joins.lookup(owner_ty, &sel.name)
                && !executed_ops.contains(&(
                    edge.target_operation.branch().as_str().to_owned(),
                    edge.target_operation.as_str().to_owned(),
                ))
            {
                continue;
            }
            if type_classification(&snapshot.schema, owner_ty) != FieldClassification::Normal
                || field_and_return_type_is_sensitive(&snapshot.schema, fd)
            {
                return true;
            }
            if !sel.children.is_empty()
                && selection_fields_executed_touch_sensitive(
                    snapshot,
                    fd.ty.inner_named_type().as_str(),
                    &sel.children,
                    executed_ops,
                    vars,
                    authz_outcome,
                    &child_path,
                    resp_data,
                )
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn plan_node_executed_touches_sensitive(
    snapshot: &Snapshot,
    node: &PlanNode,
    executed_ops: &BTreeSet<(String, String)>,
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
    path_keys: &[String],
    resp_data: Option<&Value>,
) -> bool {
    match node {
        PlanNode::Fetch(f) => {
            if !eval_directives_included(&f.directives, vars).unwrap_or(true)
                || is_plan_target_denied(authz_outcome, path_keys, &f.response_key)
            {
                return false;
            }
            let identity = branch_op_identity(snapshot, f.branch_uid, &f.branch, &f.operation);
            if !executed_ops.contains(&identity) {
                return false;
            }
            let query_root = snapshot
                .schema
                .schema_definition
                .query
                .as_ref()
                .map_or("Query", |n| n.as_str());
            let root_fd =
                lookup_schema_field(&snapshot.schema, query_root, &f.operation).or_else(|| {
                    let prefixed = format!("{}_{}", f.branch.as_str(), f.operation.as_str());
                    lookup_schema_field(&snapshot.schema, query_root, &prefixed)
                });
            let Some(fd) = root_fd else {
                return false;
            };
            if field_and_return_type_is_sensitive(&snapshot.schema, fd) {
                return true;
            }
            let mut child_path = path_keys.to_vec();
            child_path.push(f.response_key.clone());
            selection_fields_executed_touch_sensitive(
                snapshot,
                fd.ty.inner_named_type().as_str(),
                &f.selection,
                executed_ops,
                vars,
                authz_outcome,
                &child_path,
                resp_data,
            )
        }
        PlanNode::Join(j) => {
            if plan_node_executed_touches_sensitive(
                snapshot,
                &j.lhs,
                executed_ops,
                vars,
                authz_outcome,
                path_keys,
                resp_data,
            ) {
                return true;
            }
            let rhs_executed = base_rhs_fetch(&j.rhs).is_some_and(|rhs_fetch| {
                let id = branch_op_identity(
                    snapshot,
                    rhs_fetch.branch_uid,
                    &rhs_fetch.branch,
                    &rhs_fetch.operation,
                );
                executed_ops.contains(&id)
            });
            if !rhs_executed {
                return false;
            }
            let mut rhs_path = path_keys.to_vec();
            if let Some(lhs_key) = base_lhs_response_key(&j.lhs) {
                rhs_path.push(lhs_key.to_owned());
            }
            plan_node_executed_touches_sensitive(
                snapshot,
                &j.rhs,
                executed_ops,
                vars,
                authz_outcome,
                &rhs_path,
                resp_data,
            )
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => nodes.iter().any(|child| {
            plan_node_executed_touches_sensitive(
                snapshot,
                child,
                executed_ops,
                vars,
                authz_outcome,
                path_keys,
                resp_data,
            )
        }),
        PlanNode::Flatten { child, .. } => plan_node_executed_touches_sensitive(
            snapshot,
            child,
            executed_ops,
            vars,
            authz_outcome,
            path_keys,
            resp_data,
        ),
        PlanNode::Gate(g) => plan_node_executed_touches_sensitive(
            snapshot,
            &g.child,
            executed_ops,
            vars,
            authz_outcome,
            path_keys,
            resp_data,
        ),
        PlanNode::DataflowBind(b) => plan_node_executed_touches_sensitive(
            snapshot,
            &b.child,
            executed_ops,
            vars,
            authz_outcome,
            path_keys,
            resp_data,
        ),
        PlanNode::BatchBind(b) => plan_node_executed_touches_sensitive(
            snapshot,
            &b.child,
            executed_ops,
            vars,
            authz_outcome,
            path_keys,
            resp_data,
        ),
        PlanNode::Mutate(_) | PlanNode::Traverse(_) | PlanNode::DataflowPipeline(_) => false,
    }
}

pub(crate) fn executed_plan_touches_sensitive(
    snapshot: &Snapshot,
    plan_root: &PlanNode,
    executed_branches: &[ReceiptBranchBinding],
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
    resp_data: Option<&Value>,
) -> bool {
    let executed_ops: BTreeSet<(String, String)> = executed_branches
        .iter()
        .map(|b| (b.branch_id.clone(), b.operation_id.clone()))
        .collect();
    plan_node_executed_touches_sensitive(
        snapshot,
        plan_root,
        &executed_ops,
        vars,
        authz_outcome,
        &[],
        resp_data,
    ) || redaction_present_in_data(authz_outcome, &snapshot.schema, resp_data)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn selections_executed_touch_sensitive_rec(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    cur_ty: &str,
    selections: &[Selection],
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
    path_keys: &[String],
    resp_data: Option<&Value>,
    visited_frags: &mut BTreeSet<String>,
) -> bool {
    let cur_values = extract_values_at_response_path(resp_data, path_keys);
    if resp_data.is_some() && cur_values.is_empty() {
        return false;
    }
    for sel in selections {
        match sel {
            Selection::Field(sub) => {
                if sub.name.as_str() == "__typename"
                    || !selection_directives_included(&sub.directives, vars)
                {
                    continue;
                }
                let sub_key = sub.alias.as_ref().map_or(sub.name.as_str(), |a| a.as_str());
                let mut child_path = path_keys.to_vec();
                child_path.push(sub_key.to_owned());
                for (owner_ty, fd) in schema_type_field_matches(schema, cur_ty, sub.name.as_str()) {
                    if !cur_values.is_empty()
                        && !values_match_schema_type(schema, &cur_values, owner_ty)
                    {
                        continue;
                    }
                    if is_surface_field_denied(
                        authz_outcome,
                        &child_path,
                        owner_ty,
                        sub.name.as_str(),
                    ) {
                        continue;
                    }
                    if type_classification(schema, owner_ty) != FieldClassification::Normal
                        || field_and_return_type_is_sensitive(schema, fd)
                    {
                        return true;
                    }
                    if !sub.selection_set.selections.is_empty()
                        && selections_executed_touch_sensitive_rec(
                            schema,
                            validated,
                            fd.ty.inner_named_type().as_str(),
                            &sub.selection_set.selections,
                            vars,
                            authz_outcome,
                            &child_path,
                            resp_data,
                            visited_frags,
                        )
                    {
                        return true;
                    }
                }
            }
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                if let Some(ref tc) = inline.type_condition
                    && !cur_values.is_empty()
                    && !values_match_schema_type(schema, &cur_values, tc.as_str())
                {
                    continue;
                }
                let next_ty = inline
                    .type_condition
                    .as_ref()
                    .map_or(cur_ty, |tc| tc.as_str());
                if selections_executed_touch_sensitive_rec(
                    schema,
                    validated,
                    next_ty,
                    &inline.selection_set.selections,
                    vars,
                    authz_outcome,
                    path_keys,
                    resp_data,
                    visited_frags,
                ) {
                    return true;
                }
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let fname = spread.fragment_name.as_str();
                if visited_frags.insert(fname.to_owned()) {
                    let hit = validated
                        .document
                        .fragments
                        .get(&spread.fragment_name)
                        .is_some_and(|frag| {
                            selection_directives_included(&frag.directives, vars)
                                && (cur_values.is_empty()
                                    || values_match_schema_type(
                                        schema,
                                        &cur_values,
                                        frag.type_condition().as_str(),
                                    ))
                                && selections_executed_touch_sensitive_rec(
                                    schema,
                                    validated,
                                    frag.type_condition().as_str(),
                                    &frag.selection_set.selections,
                                    vars,
                                    authz_outcome,
                                    path_keys,
                                    resp_data,
                                    visited_frags,
                                )
                        });
                    visited_frags.remove(fname);
                    if hit {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Maps collected peer receipts (`GapPeerReceipt`) into deterministic, digest-validated
/// [`SubReceiptRef`] entries (`FED-011`). Returns `None` when no valid peer receipts exist.
#[must_use]
pub fn map_peer_receipts_to_sub_receipts(
    peer_receipts: &[GapPeerReceipt],
) -> Option<Vec<SubReceiptRef>> {
    let is_hex64 =
        |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let mut refs: Vec<SubReceiptRef> = peer_receipts
        .iter()
        .filter(|r| {
            !r.peer_node_id.trim().is_empty()
                && is_hex64(&r.peer_spec_hash)
                && is_hex64(&r.peer_result_hash)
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
