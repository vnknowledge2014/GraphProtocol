//! Direct mutation execution, result projection, typename sanitization, PII redaction, and runtime attribution.

use super::*;

pub(super) struct RegistryMutationTarget {
    pub(super) registry: Arc<ConnectorRegistry>,
    pub(super) branch_uid: BranchUid,
    pub(super) invoked: Arc<AtomicBool>,
}

impl MutationTarget for RegistryMutationTarget {
    fn mutate(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> Pin<Box<dyn std::future::Future<Output = NgcResult<MutateResponse>> + Send + '_>> {
        self.invoked.store(true, Ordering::Release);
        let uid = self.branch_uid;
        Box::pin(async move {
            match self.registry.call_mutate(&uid, request, scope).await {
                Ok(resp) => Ok(resp),
                Err(BranchQueryError::Connector(info)) => Err(info),
                Err(BranchQueryError::Registry(ge)) => Err(NgcErrorInfo::new(
                    NgcErrorCode::Unavailable,
                    ge.message().to_owned(),
                )),
            }
        })
    }
}

/// Runtime execution attribution captured from `TransportExecService` for step-level provenance
/// and VC receipt construction (`REC-003`, `REC-009`, `SEC-021`, `SEC-023`).
#[derive(Debug, Clone, Default)]
pub struct RuntimeExecAttribution {
    /// Actually executed branch/operation bindings.
    pub branches: Vec<ReceiptBranchBinding>,
    /// Runtime taint summary reflecting actual execution and Cedar denials.
    pub taint: TaintSummary,
    /// Whether at least one mutation operation actually executed/applied.
    pub has_mutation_op: bool,
}

/// Executes direct GraphQL mutations (`mutation { createTicket(...) }`, `upsertPoints(...)`, etc.)
/// through [`MutationPipeline`].
pub async fn execute_direct_mutation(state: &AppState, req: &ExecStageRequest) -> ExecResponse {
    execute_direct_mutation_with_attribution(state, req).await.0
}

/// Executes direct GraphQL mutations and returns runtime attribution for task-step tracking.
pub(crate) async fn execute_direct_mutation_with_attribution(
    state: &AppState,
    req: &ExecStageRequest,
) -> (ExecResponse, RuntimeExecAttribution) {
    execute_direct_mutation_with_root_merge(state, req, |_| {}).await
}

/// Executes direct GraphQL mutations, applies `merge_root` to the assembled response (e.g.
/// merging active `gap { __typename }` or root `__typename` selections in `MixedBuiltin` mode),
/// and signs any `ExecutionReceipt` VC over the final merged `data` (`REC-003`).
pub(crate) async fn execute_direct_mutation_with_root_merge<F>(
    state: &AppState,
    req: &ExecStageRequest,
    merge_root: F,
) -> (ExecResponse, RuntimeExecAttribution)
where
    F: FnOnce(&mut ExecResponse),
{
    let generation = req.snapshot.generation;
    let planned_cost = req.cached_plan.request_cost.planned_cost;

    let Some(ref deps) = state.pipeline_deps else {
        return (
            ExecResponse {
                data: None,
                errors: vec![GraphqlError::new(
                    ErrorCode::UnsupportedFeature,
                    "mutation pipeline dependencies are not configured",
                )],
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
            },
            RuntimeExecAttribution::default(),
        );
    };

    let Some(ref audit) = deps.audit else {
        return (
            ExecResponse {
                data: None,
                errors: vec![GraphqlError::new(
                    ErrorCode::Internal,
                    "audit log is not configured for mutations",
                )],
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
            },
            RuntimeExecAttribution::default(),
        );
    };

    let Some(ref idempotency) = deps.idempotency else {
        return (
            ExecResponse {
                data: None,
                errors: vec![GraphqlError::new(
                    ErrorCode::Internal,
                    "idempotency store is not configured for mutations",
                )],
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
            },
            RuntimeExecAttribution::default(),
        );
    };

    let policy = match req.policy.clone().or_else(|| deps.policy.clone()) {
        Some(p) => p,
        None => match CompiledPolicySet::default_builtin() {
            Ok(p) => Arc::new(p),
            Err(err) => {
                return (
                    ExecResponse {
                        data: None,
                        errors: vec![GraphqlError::from(err)],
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
                    },
                    RuntimeExecAttribution::default(),
                );
            }
        },
    };

    let verifying_key = deps
        .approval_gate
        .as_ref()
        .and_then(|g| g.verifying_key().ok());

    let pipeline = MutationPipeline::new(MutationPipelineConfig {
        clock: Arc::clone(&state.clock),
        policy,
        idempotency: Arc::clone(idempotency),
        audit: Arc::clone(audit),
        approval_gate: deps.approval_gate.clone(),
        approval_verifying_key: verifying_key,
        approval_replay_guard: Arc::clone(&deps.approval_replay_guard),
    });

    let Some(_op) = req.validated.operation() else {
        return (
            ExecResponse {
                data: None,
                errors: vec![GraphqlError::new(
                    ErrorCode::ValidationError,
                    "missing validated mutation operation",
                )],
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
            },
            RuntimeExecAttribution::default(),
        );
    };

    let mut data_map = Map::new();
    let mut raw_data_map = Map::new();
    let mut errors = Vec::new();
    let mut touched_bindings = Vec::new();
    let mut peer_receipts = Vec::new();
    let mut applied_mutation_fields = Vec::new();
    let mut applied_with_approval = false;
    let approval_proof = req.approval.as_ref().and_then(parse_approval_proof_json);

    let coerced_vars = effective_vars_for_exec_req(req);
    let mutation_fields =
        collect_direct_mutation_fields(&req.snapshot, &req.validated, &coerced_vars);
    // Validate every active direct-mutation root selection BEFORE executing any side effect
    // (`ADR-035 §3`).
    let mut pre_errors = Vec::new();
    for field in &mutation_fields {
        let fname = field.name.as_str();
        if fname.starts_with("__") {
            continue;
        }
        if fname == "gap" {
            pre_errors.push(GraphqlError::new(
                ErrorCode::UnsupportedFeature,
                "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported",
            ));
            continue;
        }
        let coord = FieldCoordinate::new("Mutation", fname);
        let Some(branch_uid) = req.snapshot.ownership.owner(&coord) else {
            pre_errors.push(GraphqlError::new(
                ErrorCode::UnknownField,
                format!("mutation field `{fname}` has no owning branch"),
            ));
            continue;
        };
        if !req.snapshot.branches.contains_key(&branch_uid) {
            pre_errors.push(GraphqlError::new(
                ErrorCode::BranchError,
                "owning branch missing from snapshot",
            ));
            continue;
        }
        if let Err(err) = check_branch_uid_usable(&req.snapshot, branch_uid) {
            pre_errors.push(GraphqlError::from(err));
        }
    }
    if !pre_errors.is_empty() {
        return (
            ExecResponse {
                data: None,
                errors: pre_errors,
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
            },
            RuntimeExecAttribution {
                branches: Vec::new(),
                taint: TaintSummary::default(),
                has_mutation_op: false,
            },
        );
    }

    let total_mutation_fields = mutation_fields
        .iter()
        .filter(|f| !f.name.as_str().starts_with("__"))
        .count();
    let mut mut_idx: usize = 0;
    let mut executed_count: usize = 0;
    let mut has_side_effect = false;
    let mut mutated_branch_ids: BTreeSet<gap_core::ids::BranchId> = BTreeSet::new();

    let deadline_ms = u64::try_from(
        req.deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .max(1),
    )
    .unwrap_or(30_000);

    for field in mutation_fields {
        let fname = field.name.as_str();
        let response_key = field
            .alias
            .as_ref()
            .map_or(fname, |a| a.as_str())
            .to_owned();
        if fname == "__typename" {
            data_map.insert(response_key, Value::String("Mutation".to_owned()));
            continue;
        }
        if fname.starts_with("__") {
            continue;
        }
        let field_idx = mut_idx;
        mut_idx += 1;
        let field_idem_key = if total_mutation_fields > 1 {
            req.idempotency_key.as_ref().map(|base| {
                gap_exec::mutate::bound_idempotency_key(
                    base,
                    &format!("{field_idx}:{response_key}"),
                )
            })
        } else {
            req.idempotency_key
                .as_ref()
                .map(|base| gap_exec::mutate::bound_idempotency_key(base, ""))
        };

        let coord = FieldCoordinate::new("Mutation", fname);
        let Some(branch_uid) = req.snapshot.ownership.owner(&coord) else {
            errors.push(GraphqlError::new(
                ErrorCode::UnknownField,
                format!("mutation field `{fname}` has no owning branch"),
            ));
            data_map.insert(response_key, Value::Null);
            continue;
        };
        let Some(bd) = req.snapshot.branches.get(&branch_uid) else {
            errors.push(GraphqlError::new(
                ErrorCode::BranchError,
                "owning branch missing from snapshot",
            ));
            data_map.insert(response_key, Value::Null);
            continue;
        };
        let op_desc = bd
            .operations
            .iter()
            .find(|o| o.id.name() == fname || o.id.as_str() == fname);
        let side_effect = op_desc.map_or(SideEffectLevel::Irreversible, |o| o.side_effect.level);
        let op_id = op_desc.map_or_else(
            || format!("{}.{fname}", bd.id.as_str()),
            |o| o.id.as_str().to_owned(),
        );

        let mut args_map = Map::new();
        for arg in &field.arguments {
            if let Some(jv) = ast_value_to_json(&arg.value, &coerced_vars) {
                args_map.insert(arg.name.as_str().to_owned(), jv);
            }
        }
        let arguments = Value::Object(args_map);

        let mut resource =
            if let Some(space) = extract_vector_space_from_field(field, &coerced_vars) {
                ResourceAttributes::embedding_space(
                    space,
                    req.principal.tenant.clone(),
                    bd.id.as_str(),
                    bd.trust,
                    side_effect,
                )
            } else {
                ResourceAttributes::operation(
                    op_id.clone(),
                    req.principal.tenant.clone(),
                    bd.id.as_str(),
                    bd.trust,
                    side_effect,
                )
            };
        resource.status = bd.status;
        if let Some(od) = op_desc {
            resource.group = od.group.to_string();
        }
        let mutation_ty = req
            .snapshot
            .schema
            .schema_definition
            .mutation
            .as_ref()
            .map_or("Mutation", |n| n.as_str());
        if let Some(fd) = lookup_schema_field(&req.snapshot.schema, mutation_ty, fname) {
            resource.classification =
                field_and_return_type_classification_str(&req.snapshot.schema, fd);
        }

        let target_invoked = Arc::new(AtomicBool::new(false));
        let target = RegistryMutationTarget {
            registry: state.current_registry(),
            branch_uid,
            invoked: Arc::clone(&target_invoked),
        };
        let remaining_cost_units = match req.cached_plan.request_cost.effective_budget.or(req
            .cached_plan
            .plan
            .cost
            .effective_budget)
        {
            Some(budget) => Some(u32::try_from(budget).unwrap_or(u32::MAX)),
            None => {
                let planned = req
                    .cached_plan
                    .request_cost
                    .planned_cost
                    .max(req.cached_plan.plan.cost.planned_cost);
                (planned > 0).then(|| u32::try_from(planned).unwrap_or(u32::MAX))
            }
        };
        let mut_req = MutationExecutionRequest {
            tenant_scope: req.principal.tenant.scope(),
            request_id: req.request_id.clone(),
            principal: req.principal.clone(),
            delegators: delegation_principals(&req.principal),
            resource,
            authz_context: req.authz_context.clone(),
            target_branch: bd.id.as_str().to_owned(),
            operation: op_id.clone(),
            arguments,
            side_effect,
            compensate_operation: extract_direct_compensate_op(
                &req.snapshot.schema,
                fname,
                bd.id.as_str(),
            ),
            connector_supports_idempotency: bd.capabilities.idempotency,
            connector_supports_dry_run: bd.capabilities.dry_run,
            dry_run: req.directives.dry_run || req.dry_run.unwrap_or(false),
            four_eyes: state.receipt_config.four_eyes_mutations,
            idempotency_key: field_idem_key,
            approval_proof: approval_proof.clone(),
            auto_approve_policies: deps.auto_approve_policies.clone(),
            deadline_ms,
            remaining_cost_units,
            is_compensation: false,
            approval_claim: None,
            cancel: req.cancel.clone(),
        };

        let collector = (req.request_receipt && state.receipt_config.receipts_enabled)
            .then(gap_ngc_sdk::peer::PeerReceiptCollector::new);
        let outcome = if let Some(ref coll) = collector {
            gap_ngc_sdk::peer::scope_peer_receipt_collection(
                coll.clone(),
                pipeline.execute(mut_req, &target),
            )
            .await
        } else {
            pipeline.execute(mut_req, &target).await
        };
        let collected_for_step = collector.map(|c| c.drain()).unwrap_or_default();
        peer_receipts.extend(collected_for_step);
        match outcome {
            Ok(MutationExecutionResult::Applied {
                mut result,
                approval_verified,
                ..
            }) => {
                let mut bmap = BTreeMap::new();
                insert_branch_binding(&req.snapshot, branch_uid, &bd.id, fname, &mut bmap);
                touched_bindings.extend(bmap.into_values());
                executed_count += 1;
                if !matches!(side_effect, SideEffectLevel::None) {
                    has_side_effect = true;
                }
                mutated_branch_ids.insert(bd.id.clone());
                if approval_verified && approval_proof.is_some() {
                    applied_with_approval = true;
                }
                applied_mutation_fields.push(field);
                sanitize_direct_mutation_typenames(&req.snapshot.schema, fname, &mut result);
                let has_pii_scope = principal_has_pii_read(&req.principal);
                if !has_pii_scope {
                    redact_direct_mutation_pii(&req.snapshot.schema, fname, &mut result);
                }
                let projected = project_direct_mutation_field_result(
                    &req.snapshot.schema,
                    &req.validated,
                    &coerced_vars,
                    fname,
                    &field.selection_set.selections,
                    &result,
                );
                raw_data_map.insert(response_key.clone(), result);
                data_map.insert(response_key, projected);
            }
            Ok(MutationExecutionResult::DryRun { dry_run_report, .. }) => {
                let mut bmap = BTreeMap::new();
                insert_branch_binding(&req.snapshot, branch_uid, &bd.id, fname, &mut bmap);
                touched_bindings.extend(bmap.into_values());
                executed_count += 1;
                data_map.insert(response_key, dry_run_report);
            }
            Ok(MutationExecutionResult::ApprovalRequired { pending }) => {
                data_map.insert(response_key, Value::Null);
                let mut err = GraphqlError::new(
                    ErrorCode::ApprovalRequired,
                    format!(
                        "approval required for `{}` (taskId={}, approvalId={})",
                        pending.operation, pending.task_id, pending.approval_id
                    ),
                );
                err.extensions.retry = None;
                errors.push(err);
            }
            Ok(MutationExecutionResult::ApprovalDeferred) => {
                data_map.insert(response_key, Value::Null);
                let mut err = GraphqlError::new(
                    ErrorCode::ApprovalRequired,
                    "mutation requires human approval",
                );
                err.extensions.retry = None;
                errors.push(err);
            }
            Err(gap_err) => {
                if target_invoked.load(Ordering::Acquire) {
                    mutated_branch_ids.insert(bd.id.clone());
                    let mut bmap = BTreeMap::new();
                    insert_branch_binding(&req.snapshot, branch_uid, &bd.id, fname, &mut bmap);
                    touched_bindings.extend(bmap.into_values());
                    executed_count += 1;
                }
                data_map.insert(response_key, Value::Null);
                errors.push(GraphqlError::from(gap_err));
            }
        }
    }

    let data = if data_map.is_empty() && !errors.is_empty() {
        None
    } else {
        Some(Value::Object(data_map))
    };
    let partial = gql051_partial(data.as_ref(), &errors, false);
    let mut resp = ExecResponse {
        data,
        errors,
        extensions: GapExtensions {
            generation,
            cost: CostSummary {
                planned: planned_cost,
                actual: if executed_count == 0 { 0 } else { planned_cost },
            },
            partial,
            receipt: None,
            provenance: Vec::new(),
        },
    };
    let raw_data_val = (!raw_data_map.is_empty()).then_some(Value::Object(raw_data_map));
    apply_authz_outcome_to_response_with_raw(
        &req.authz_outcome,
        &req.snapshot.schema,
        raw_data_val.as_ref(),
        &mut resp,
    );

    let mut_ty = req
        .snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let sensitive_access = (resp.data.is_some()
        && applied_mutation_fields.iter().any(|field| {
            direct_mutation_field_executed_touches_sensitive(
                &req.snapshot.schema,
                &req.validated,
                mut_ty,
                field,
                &coerced_vars,
                &req.authz_outcome,
                resp.data.as_ref(),
            )
        }))
        || redaction_present_in_data(&req.authz_outcome, &req.snapshot.schema, resp.data.as_ref());
    let untrusted_input = req.authz_context.tainted_dataflow
        || touched_bindings
            .iter()
            .any(|b| b.trust_tier == "T1" || b.trust_tier == "T2");
    let taint_summary = TaintSummary {
        untrusted_input,
        sensitive_access,
        side_effect: has_side_effect,
    };
    let attribution = RuntimeExecAttribution {
        branches: touched_bindings.clone(),
        taint: taint_summary,
        has_mutation_op: has_side_effect,
    };

    merge_root(&mut resp);
    refresh_response_partial(&mut resp, false);

    for branch_id in &mutated_branch_ids {
        state
            .response_cache
            .invalidate_branch(&req.principal.tenant, branch_id);
    }

    if req.request_receipt
        && state.receipt_config.receipts_enabled
        && (executed_count > 0 || !touched_bindings.is_empty() || !resp.errors.is_empty())
    {
        let receipt_branches = if touched_bindings.is_empty() {
            let bsh = hex_encode(&req.snapshot.branch_set_hash);
            vec![ReceiptBranchBinding {
                branch_uid: "00000000-0000-0000-0000-000000000000".to_owned(),
                branch_id: "gap".to_owned(),
                trust_tier: "T0".to_owned(),
                spec_hash: bsh.clone(),
                pinned_desc_hash: bsh.clone(),
                operation_id: req
                    .operation_name
                    .clone()
                    .unwrap_or_else(|| "gap.mutation".to_owned()),
                operation_desc_hash: bsh,
            }]
        } else {
            touched_bindings
        };
        let approval_proof_ref = if applied_with_approval {
            approval_proof.as_ref().map(|proof| {
                let decided_at = proof
                    .decided_at
                    .as_ref()
                    .and_then(|ts| {
                        let total_nanos =
                            (i128::from(ts.seconds) * 1_000_000_000) + i128::from(ts.nanos);
                        Timestamp::from_unix_nanos(total_nanos).ok()
                    })
                    .unwrap_or_else(|| state.clock.now_timestamp())
                    .to_string();
                ApprovalProofRef {
                    approval_id: proof.approval_id.clone(),
                    decided_by: pseudonymize_actor_id(
                        ActorPrincipalKind::Human,
                        &proof.decided_by,
                        &state.receipt_config.tenant_salt,
                    ),
                    decided_at,
                    approval_signature_hash: hex_encode(&blake3_hash(proof.signature.as_bytes())),
                }
            })
        } else {
            None
        };
        match build_and_sign_receipt(
            state,
            req,
            &resp,
            ReceiptInputs {
                is_mutation: true,
                branches: receipt_branches,
                taint_summary: TaintSummary {
                    untrusted_input,
                    sensitive_access,
                    side_effect: has_side_effect,
                },
                approval_proof_ref,
                peer_receipts: &peer_receipts,
                extra_sub_receipts: &[],
            },
        ) {
            Ok(receipt) => resp.extensions.receipt = receipt,
            Err(err) => {
                resp.extensions.receipt = None;
                resp.errors.push(GraphqlError::from(err));
                refresh_response_partial(&mut resp, false);
            }
        }
    }

    (resp, attribution)
}

pub(super) fn validated_runtime_typename<'a>(
    schema: &'a apollo_compiler::Schema,
    expected_type: &'a str,
    map: &Map<String, Value>,
) -> Option<&'a str> {
    if let Some(Value::String(rt)) = map.get("__typename")
        && let Some((key, ExtendedType::Object(_))) = schema.types.get_key_value(rt.as_str())
        && schema_type_matches(schema, expected_type, key.as_str())
    {
        return Some(key.as_str());
    }
    None
}

pub(super) fn collect_field_child_types<'a>(
    schema: &'a apollo_compiler::Schema,
    type_name: &str,
    field_name: &str,
) -> Vec<&'a str> {
    let mut out = Vec::new();
    match schema.types.get(type_name) {
        Some(ExtendedType::Object(obj)) => {
            if let Some(fd) = obj.fields.get(field_name) {
                out.push(fd.ty.inner_named_type().as_str());
            }
        }
        Some(ExtendedType::Interface(iface)) => {
            if let Some(fd) = iface.fields.get(field_name) {
                out.push(fd.ty.inner_named_type().as_str());
            }
            for ext in schema.types.values() {
                if let ExtendedType::Object(obj) = ext
                    && schema_type_matches(schema, type_name, obj.name.as_str())
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    let ty = fd.ty.inner_named_type().as_str();
                    if !out.contains(&ty) {
                        out.push(ty);
                    }
                }
            }
        }
        Some(ExtendedType::Union(u)) => {
            for m in &u.members {
                if let Some(ExtendedType::Object(obj)) = schema.types.get(m.name.as_str())
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    let ty = fd.ty.inner_named_type().as_str();
                    if !out.contains(&ty) {
                        out.push(ty);
                    }
                }
            }
        }
        _ => {}
    }
    out
}

pub(super) fn mutation_type_condition_matches(
    schema: &apollo_compiler::Schema,
    effective_type: &str,
    type_cond: &str,
) -> bool {
    if effective_type == type_cond || schema_type_matches(schema, type_cond, effective_type) {
        return true;
    }
    matches!(
        schema.types.get(effective_type),
        Some(ExtendedType::Interface(_) | ExtendedType::Union(_))
    ) && schema_type_matches(schema, effective_type, type_cond)
}

pub(super) fn flatten_direct_mutation_selections<'a>(
    schema: &apollo_compiler::Schema,
    validated: &'a ValidatedOperation,
    vars: &Map<String, Value>,
    effective_types: &[&str],
    selections: &[&'a Selection],
    visited_frags: &mut BTreeSet<String>,
    merged: &mut Vec<(String, &'a str, Vec<&'a Selection>)>,
) {
    for &sel in selections {
        match sel {
            Selection::InlineFragment(inline) => {
                if !selection_directives_included(&inline.directives, vars) {
                    continue;
                }
                if let Some(ref tc) = inline.type_condition
                    && !effective_types
                        .iter()
                        .any(|et| mutation_type_condition_matches(schema, et, tc.as_str()))
                {
                    continue;
                }
                let child_refs: Vec<&Selection> = inline.selection_set.selections.iter().collect();
                flatten_direct_mutation_selections(
                    schema,
                    validated,
                    vars,
                    effective_types,
                    &child_refs,
                    visited_frags,
                    merged,
                );
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                if visited_frags.insert(name.to_owned()) {
                    if let Some(frag) = validated.document.fragments.get(&spread.fragment_name)
                        && selection_directives_included(&frag.directives, vars)
                        && effective_types.iter().any(|et| {
                            mutation_type_condition_matches(
                                schema,
                                et,
                                frag.type_condition().as_str(),
                            )
                        })
                    {
                        let child_refs: Vec<&Selection> =
                            frag.selection_set.selections.iter().collect();
                        flatten_direct_mutation_selections(
                            schema,
                            validated,
                            vars,
                            effective_types,
                            &child_refs,
                            visited_frags,
                            merged,
                        );
                    }
                    visited_frags.remove(name);
                }
            }
            Selection::Field(sub) => {
                if !selection_directives_included(&sub.directives, vars) {
                    continue;
                }
                let fname = sub.name.as_str();
                if fname != "__typename" {
                    let field_matches =
                        effective_types
                            .iter()
                            .any(|et| match schema.types.get(*et) {
                                Some(ExtendedType::Object(obj)) => obj.fields.contains_key(fname),
                                _ => true,
                            });
                    if !field_matches {
                        continue;
                    }
                }
                let rkey = sub.alias.as_ref().map_or(fname, |a| a.as_str());
                if let Some(existing) = merged.iter_mut().find(|(ek, _, _)| ek == rkey) {
                    existing.2.extend(sub.selection_set.selections.iter());
                } else {
                    merged.push((
                        rkey.to_owned(),
                        fname,
                        sub.selection_set.selections.iter().collect(),
                    ));
                }
            }
        }
    }
}

pub(super) fn project_direct_mutation_value_refs(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    vars: &Map<String, Value>,
    candidate_types: &[&str],
    selections: &[&Selection],
    raw_val: &Value,
    depth: usize,
) -> Value {
    if selections.is_empty() || depth > 32 {
        return raw_val.clone();
    }
    match raw_val {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| {
                    project_direct_mutation_value_refs(
                        schema,
                        validated,
                        vars,
                        candidate_types,
                        selections,
                        item,
                        depth + 1,
                    )
                })
                .collect(),
        ),
        Value::Object(map) => {
            let effective_types: Vec<&str> = if let Some(valid_rt) = candidate_types
                .iter()
                .find_map(|ct| validated_runtime_typename(schema, ct, map))
            {
                vec![valid_rt]
            } else {
                candidate_types.to_vec()
            };
            let mut merged = Vec::new();
            flatten_direct_mutation_selections(
                schema,
                validated,
                vars,
                &effective_types,
                selections,
                &mut BTreeSet::new(),
                &mut merged,
            );
            let mut out = Map::with_capacity(merged.len());
            for (rkey, fname, sub_sels) in merged {
                if fname == "__typename" {
                    if effective_types.len() == 1
                        && matches!(
                            schema.types.get(effective_types[0]),
                            Some(ExtendedType::Object(_))
                        )
                    {
                        out.insert(rkey, Value::String(effective_types[0].to_owned()));
                    } else if let Some(Value::String(rt)) = map.get("__typename")
                        && let Some((key, ExtendedType::Object(_))) =
                            schema.types.get_key_value(rt.as_str())
                        && effective_types
                            .iter()
                            .any(|et| schema_type_matches(schema, et, key.as_str()))
                    {
                        out.insert(rkey, Value::String(key.as_str().to_owned()));
                    }
                    continue;
                }
                let val = map.get(fname).unwrap_or(&Value::Null);
                if sub_sels.is_empty() {
                    out.insert(rkey, val.clone());
                } else {
                    let mut child_tys: Vec<&str> = Vec::new();
                    for &et in &effective_types {
                        for cty in collect_field_child_types(schema, et, fname) {
                            if !child_tys.contains(&cty) {
                                child_tys.push(cty);
                            }
                        }
                    }
                    let projected = if child_tys.is_empty() {
                        project_direct_mutation_value_refs(
                            schema,
                            validated,
                            vars,
                            &effective_types,
                            &sub_sels,
                            val,
                            depth + 1,
                        )
                    } else {
                        project_direct_mutation_value_refs(
                            schema,
                            validated,
                            vars,
                            &child_tys,
                            &sub_sels,
                            val,
                            depth + 1,
                        )
                    };
                    out.insert(rkey, projected);
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub(super) fn project_direct_mutation_field_result(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    vars: &Map<String, Value>,
    op_name: &str,
    selections: &[Selection],
    raw_val: &Value,
) -> Value {
    if selections.is_empty() {
        return raw_val.clone();
    }
    let mut_ty = schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let Some(fd) = lookup_schema_field(schema, mut_ty, op_name) else {
        return raw_val.clone();
    };
    let ret_ty = fd.ty.inner_named_type().as_str();
    let sel_refs: Vec<&Selection> = selections.iter().collect();
    project_direct_mutation_value_refs(schema, validated, vars, &[ret_ty], &sel_refs, raw_val, 0)
}

pub(super) fn sanitize_direct_mutation_typenames(
    schema: &apollo_compiler::Schema,
    op_name: &str,
    value: &mut Value,
) {
    let mut_ty = schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let Some(fd) = lookup_schema_field(schema, mut_ty, op_name) else {
        return;
    };
    let ret_ty = fd.ty.inner_named_type().as_str();
    sanitize_value_typenames_by_schema(schema, ret_ty, value, 0);
}

pub(super) fn sanitize_value_typenames_by_schema(
    schema: &apollo_compiler::Schema,
    type_name: &str,
    value: &mut Value,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    match value {
        Value::Array(items) => {
            for item in items {
                sanitize_value_typenames_by_schema(schema, type_name, item, depth + 1);
            }
        }
        Value::Object(map) => {
            let effective_type = if let Some(valid_rt) =
                validated_runtime_typename(schema, type_name, map)
            {
                valid_rt
            } else {
                if map.contains_key("__typename") {
                    if matches!(schema.types.get(type_name), Some(ExtendedType::Object(_))) {
                        map.insert("__typename".to_owned(), Value::String(type_name.to_owned()));
                    } else {
                        map.remove("__typename");
                    }
                }
                type_name
            };
            for (k, v) in map.iter_mut() {
                if k == "__typename" {
                    continue;
                }
                for child_ty in collect_field_child_types(schema, effective_type, k) {
                    sanitize_value_typenames_by_schema(schema, child_ty, v, depth + 1);
                }
            }
        }
        _ => {}
    }
}

pub(super) fn redact_direct_mutation_pii(
    schema: &apollo_compiler::Schema,
    op_name: &str,
    value: &mut Value,
) {
    let mut_ty = schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let Some(fd) = lookup_schema_field(schema, mut_ty, op_name) else {
        return;
    };
    if field_classification(fd) == FieldClassification::Pii {
        *value = Value::String("***".to_owned());
        return;
    }
    let ret_ty = fd.ty.inner_named_type().as_str();
    redact_value_pii_by_schema(schema, ret_ty, value, 0);
}

pub(super) fn redact_value_pii_by_schema(
    schema: &apollo_compiler::Schema,
    type_name: &str,
    value: &mut Value,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    match value {
        Value::Array(items) => {
            for item in items {
                redact_value_pii_by_schema(schema, type_name, item, depth + 1);
            }
        }
        Value::Object(map) => {
            let effective_type = validated_runtime_typename(schema, type_name, map)
                .unwrap_or(type_name)
                .to_owned();
            for (k, v) in map.iter_mut() {
                if k == "__typename" {
                    continue;
                }
                if schema_type_field_is_pii(schema, effective_type.as_str(), k) {
                    *v = Value::String("***".to_owned());
                } else {
                    for child_ty in collect_field_child_types(schema, effective_type.as_str(), k) {
                        redact_value_pii_by_schema(schema, child_ty, v, depth + 1);
                    }
                }
            }
        }
        _ => {}
    }
}

pub(super) fn schema_type_field_is_pii(
    schema: &apollo_compiler::Schema,
    type_name: &str,
    field_name: &str,
) -> bool {
    match schema.types.get(type_name) {
        Some(ExtendedType::Object(obj)) => obj
            .fields
            .get(field_name)
            .is_some_and(|fd| field_classification(&fd.node) == FieldClassification::Pii),
        Some(ExtendedType::Interface(iface)) => {
            if iface
                .fields
                .get(field_name)
                .is_some_and(|fd| field_classification(&fd.node) == FieldClassification::Pii)
            {
                return true;
            }
            schema.types.values().any(|ext| match ext {
                ExtendedType::Object(obj) => {
                    schema_type_matches(schema, type_name, obj.name.as_str())
                        && obj.fields.get(field_name).is_some_and(|fd| {
                            field_classification(&fd.node) == FieldClassification::Pii
                        })
                }
                _ => false,
            })
        }
        Some(ExtendedType::Union(u)) => u.members.iter().any(|m| {
            schema.types.get(m.name.as_str()).is_some_and(|ext| {
                if let ExtendedType::Object(obj) = ext {
                    obj.fields.get(field_name).is_some_and(|fd| {
                        field_classification(&fd.node) == FieldClassification::Pii
                    })
                } else {
                    false
                }
            })
        }),
        _ => false,
    }
}

pub(super) fn direct_mutation_field_executed_touches_sensitive(
    schema: &apollo_compiler::Schema,
    validated: &ValidatedOperation,
    parent_type: &str,
    field: &apollo_compiler::Node<apollo_compiler::executable::Field>,
    vars: &Map<String, Value>,
    authz_outcome: &AuthzOutcome,
    resp_data: Option<&Value>,
) -> bool {
    let fname = field.name.as_str();
    let response_key = field.alias.as_ref().map_or(fname, |a| a.as_str());
    let path = vec![response_key.to_owned()];
    if is_surface_field_denied(authz_outcome, &path, parent_type, fname) {
        return false;
    }
    if let Some(fd) = lookup_schema_field(schema, parent_type, fname) {
        if field_and_return_type_is_sensitive(schema, fd) {
            return true;
        }
        if !field.selection_set.selections.is_empty() {
            let mut visited_frags = BTreeSet::new();
            return selections_executed_touch_sensitive_rec(
                schema,
                validated,
                fd.ty.inner_named_type().as_str(),
                &field.selection_set.selections,
                vars,
                authz_outcome,
                &path,
                resp_data,
                &mut visited_frags,
            );
        }
    }
    false
}

pub(crate) fn standard_query_runtime_attribution(
    req: &ExecStageRequest,
    resp: &ExecResponse,
    executed_branches: &[ReceiptBranchBinding],
) -> RuntimeExecAttribution {
    let sensitive_access = executed_plan_touches_sensitive(
        &req.snapshot,
        &req.cached_plan.plan.root,
        executed_branches,
        &req.variables,
        &req.authz_outcome,
        resp.data.as_ref(),
    ) || redaction_present_in_data(
        &req.authz_outcome,
        &req.snapshot.schema,
        resp.data.as_ref(),
    );
    let untrusted_input = executed_branches
        .iter()
        .any(|b| b.trust_tier == "T1" || b.trust_tier == "T2")
        || resp
            .extensions
            .provenance
            .iter()
            .any(|p| p.trust == "T1" || p.trust == "T2");
    RuntimeExecAttribution {
        branches: executed_branches.to_vec(),
        taint: TaintSummary {
            untrusted_input,
            sensitive_access,
            side_effect: false,
        },
        has_mutation_op: false,
    }
}

/// Extracts `@compensate(with: "...")` from the composed Mutation root field if declared.
pub(super) fn extract_direct_compensate_op(
    schema: &apollo_compiler::Schema,
    field_name: &str,
    branch_slug: &str,
) -> Option<String> {
    let mut_type = schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let apollo_compiler::schema::ExtendedType::Object(obj) = schema.types.get(mut_type)? else {
        return None;
    };
    let field_def = obj.fields.get(field_name)?;
    let comp_dir = field_def.directives.get("compensate")?;
    for arg in &comp_dir.arguments {
        if arg.name.as_str() == "with"
            && let apollo_compiler::ast::Value::String(s) = &*arg.value
        {
            return Some(if s.contains('.') {
                s.clone()
            } else {
                format!("{branch_slug}.{s}")
            });
        }
    }
    None
}
