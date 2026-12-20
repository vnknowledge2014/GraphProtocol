//! Built-in resolve/search/metaGraph executors and GraphQL input argument parsers.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_op_visible_and_eligible(
    bd: &BranchDescriptor,
    op_entry: Option<&OperationDescriptor>,
    field_name: &str,
    allowed_branches: Option<&BTreeSet<String>>,
    max_se: SideEffectLevel,
    policy: Option<&CompiledPolicySet>,
    principal: &Principal,
    delegators: &[Principal],
    authz_ctx: &AuthzContext,
) -> bool {
    if bd.status != BranchStatus::Active {
        return false;
    }
    if allowed_branches.is_some_and(|allow| !allow.contains(bd.id.as_str())) {
        return false;
    }
    let op_se = op_entry.map_or(SideEffectLevel::None, |o| o.side_effect.level);
    if side_effect_rank(op_se) > side_effect_rank(max_se) {
        return false;
    }
    if let Some(pol) = policy {
        can_discover_branch_op(
            pol, principal, delegators, authz_ctx, bd, op_entry, field_name,
        )
    } else {
        true
    }
}

pub(super) fn execute_resolve(
    ctx: &RequestContext,
    args: &Map<String, Value>,
    principal: &Principal,
    policy: Option<&CompiledPolicySet>,
    authz_ctx: &AuthzContext,
) -> GapResult<Value> {
    let intent = args
        .get("intent")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let constraints = args.get("constraints").and_then(Value::as_object);
    let allowed_branches: Option<BTreeSet<String>> = constraints
        .and_then(|c| c.get("branches"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        });
    let max_se = match constraints
        .and_then(|c| c.get("maxSideEffect"))
        .and_then(Value::as_str)
    {
        Some("REVERSIBLE") => SideEffectLevel::Reversible,
        Some("IRREVERSIBLE") => SideEffectLevel::Irreversible,
        Some("UNKNOWN") => SideEffectLevel::Unknown,
        _ => SideEffectLevel::None,
    };
    let max_candidates = constraints
        .and_then(|c| c.get("maxCandidates"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(5)
        .clamp(1, 50);

    let delegators = builtin_delegators(principal);
    let has_visible_eligible = ctx.snapshot.branches.values().any(|bd| {
        bd.operations.iter().any(|op| {
            resolve_op_visible_and_eligible(
                bd,
                Some(op.as_ref()),
                op.id.name(),
                allowed_branches.as_ref(),
                max_se,
                policy,
                principal,
                &delegators,
                authz_ctx,
            )
        })
    });
    if !has_visible_eligible {
        return Ok(json!({
            "outcome": "ABSTAINED",
            "candidates": [],
            "abstentionReason": "EMPTY_VISIBLE_SET",
            "calibrationId": Value::Null,
            "router": "baseline",
            "tokensEstimate": 0,
        }));
    }

    let hits = ctx.snapshot.index.search_visible(
        &ctx.tenant_scope(),
        &intent,
        None,
        50,
        &|uid_opt, op_id_opt, _root_type, field_name| {
            let Some(uid) = uid_opt else {
                return false;
            };
            let Some(bd) = ctx.snapshot.branches.get(&uid) else {
                return false;
            };
            let op_entry = op_id_opt
                .and_then(|oid| bd.operations.iter().find(|o| &o.id == oid))
                .or_else(|| {
                    bd.operations
                        .iter()
                        .find(|o| o.id.name() == field_name || o.id.as_str() == field_name)
                });
            resolve_op_visible_and_eligible(
                bd,
                op_entry.map(|v| &**v),
                field_name,
                allowed_branches.as_ref(),
                max_se,
                policy,
                principal,
                &delegators,
                authz_ctx,
            )
        },
    )?;

    let mut candidates = Vec::new();
    let mut seen_ops = BTreeSet::new();
    for h in hits {
        if candidates.len() >= max_candidates {
            break;
        }
        let Some(uid) = h.branch_uid else {
            continue;
        };
        let Some(bd) = ctx.snapshot.branches.get(&uid) else {
            continue;
        };
        let op_entry = h
            .operation_id
            .as_ref()
            .and_then(|oid| bd.operations.iter().find(|o| &o.id == oid));
        let field_name = h
            .operation_id
            .as_ref()
            .map_or_else(|| h.element_id.as_str(), |o| o.name());
        if !resolve_op_visible_and_eligible(
            bd,
            op_entry.map(|v| &**v),
            field_name,
            allowed_branches.as_ref(),
            max_se,
            policy,
            principal,
            &delegators,
            authz_ctx,
        ) {
            continue;
        }
        let op_se = op_entry.map_or(SideEffectLevel::None, |o| o.side_effect.level);
        let op_id_str = h
            .operation_id
            .as_ref()
            .map_or_else(|| h.element_id.clone(), |o| o.as_str().to_owned());
        if !seen_ops.insert(op_id_str.clone()) {
            continue;
        }
        let op_name = h
            .operation_id
            .as_ref()
            .map_or_else(|| h.element_id.clone(), |o| o.name().to_owned());
        let kind_str = match op_entry.map(|o| o.kind) {
            Some(gap_core::snapshot::OpKind::Mutation) => "MUTATION",
            Some(gap_core::snapshot::OpKind::Subscription) => "SUBSCRIPTION",
            _ => "QUERY",
        };
        let skeleton = if kind_str == "MUTATION" {
            format!("mutation {{ {op_name} }}")
        } else {
            format!("query {{ {op_name} }}")
        };
        let sdl_str = op_entry
            .map(|o| o.sdl.to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| skeleton.clone());
        let trust_str = match bd.trust {
            TrustTier::T0 => "T0",
            TrustTier::T1 => "T1",
            TrustTier::T2 => "T2",
        };
        candidates.push(json!({
            "groupId": op_id_str,
            "score": h.fused_score,
            "probability": Value::Null,
            "operation": {
                "id": op_id_str,
                "branch": bd.id.as_str(),
                "kind": kind_str,
            },
            "skeleton": skeleton,
            "variablesSchema": {},
            "sdl": sdl_str,
            "sideEffect": side_effect_wire(op_se),
            "trust": trust_str,
            "why": op_entry.map_or_else(|| bd.synopsis.clone(), |o| o.id.as_str().to_owned()),
        }));
    }

    let (outcome, abstention_reason): (&str, Option<&str>) = if candidates.is_empty() {
        ("ABSTAINED", Some("NO_MATCH"))
    } else if candidates.len() == 1 {
        ("CONFIDENT", None)
    } else {
        ("AMBIGUOUS", None)
    };
    let tokens_estimate =
        serde_json::to_vec(&candidates).map_or(0_u64, |v| (v.len() as u64).saturating_add(3) / 4);

    Ok(json!({
        "outcome": outcome,
        "candidates": candidates,
        "abstentionReason": abstention_reason,
        "calibrationId": Value::Null,
        "router": "baseline",
        "tokensEstimate": tokens_estimate,
    }))
}

pub(super) fn execute_search(
    ctx: &RequestContext,
    args: &Map<String, Value>,
    principal: &Principal,
    policy: Option<&CompiledPolicySet>,
    authz_ctx: &AuthzContext,
) -> GapResult<Value> {
    let query_text = args
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let limit = args
        .get("limit")
        .or_else(|| args.get("first"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(5)
        .clamp(1, 50);

    let delegators = builtin_delegators(principal);
    let hits = if let Some(pol) = policy {
        ctx.snapshot.index.search_visible(
            &ctx.tenant_scope(),
            &query_text,
            None,
            limit,
            &|uid_opt, op_id_opt, _root_type, field_name| {
                let Some(uid) = uid_opt else {
                    return false;
                };
                let Some(bd) = ctx.snapshot.branches.get(&uid) else {
                    return false;
                };
                if bd.status != BranchStatus::Active {
                    return false;
                }
                let op_entry = op_id_opt
                    .and_then(|oid| bd.operations.iter().find(|o| &o.id == oid))
                    .or_else(|| {
                        bd.operations
                            .iter()
                            .find(|o| o.id.name() == field_name || o.id.as_str() == field_name)
                    });
                can_discover_branch_op(
                    pol,
                    principal,
                    &delegators,
                    authz_ctx,
                    bd,
                    op_entry.map(|v| &**v),
                    field_name,
                )
            },
        )?
    } else {
        ctx.snapshot
            .index
            .search(&ctx.tenant_scope(), &query_text, None, limit)?
    };

    let hit_items: Vec<Value> = hits
        .into_iter()
        .filter_map(|h| {
            let branch = h
                .branch_uid
                .and_then(|uid| ctx.snapshot.branches.get(&uid));
            if let Some(pol) = policy {
                let bd = branch?;
                if bd.status != BranchStatus::Active {
                    return None;
                }
                let op_entry = h
                    .operation_id
                    .as_ref()
                    .and_then(|oid| bd.operations.iter().find(|o| &o.id == oid));
                let fname = h
                    .operation_id
                    .as_ref()
                    .map_or_else(|| h.element_id.as_str(), |o| o.name());
                if !can_discover_branch_op(
                    pol,
                    principal,
                    &delegators,
                    authz_ctx,
                    bd,
                    op_entry.map(|v| &**v),
                    fname,
                ) {
                    return None;
                }
            }
            let branch_id = branch.map(|b| b.id.as_str().to_owned());
            let synopsis = branch.map(|b| b.synopsis.clone());
            let op_name = h
                .operation_id
                .as_ref()
                .map_or_else(|| h.element_id.clone(), |o| o.name().to_owned());
            Some(json!({
                "elementId": h.element_id,
                "kind": h.kind,
                "name": op_name,
                "path": h.operation_id.as_ref().map_or_else(|| h.element_id.clone(), |o| o.as_str().to_owned()),
                "branch": branch_id,
                "branchId": branch_id,
                "operationId": h.operation_id.as_ref().map(|o| o.as_str()),
                "synopsis": synopsis,
                "score": h.fused_score,
                "lexicalScore": h.lexical_score,
                "denseScore": h.dense_score,
            }))
        })
        .collect();
    let total = hit_items.len();
    Ok(json!({
        "hits": hit_items,
        "matches": hit_items,
        "total": total,
        "generation": ctx.snapshot.generation,
    }))
}

pub(super) fn execute_meta_graph(
    ctx: &RequestContext,
    principal: &Principal,
    policy: Option<&CompiledPolicySet>,
    authz_ctx: &AuthzContext,
) -> Value {
    let delegators = builtin_delegators(principal);
    let mut branches = Vec::with_capacity(ctx.snapshot.branches.len());
    let mut visible_groups: BTreeSet<String> = BTreeSet::new();

    for (_, bd) in ctx.snapshot.branches.iter() {
        let (total_ops, ro) = if let Some(pol) = policy {
            let admin_inspect =
                can_admin_inspect_branch(pol, principal, &delegators, authz_ctx, bd);
            if bd.operations.is_empty() {
                if !admin_inspect
                    && !can_discover_branch_summary(pol, principal, &delegators, authz_ctx, bd)
                {
                    continue;
                }
                (0_usize, 0_usize)
            } else if admin_inspect {
                let mut vis_ro = 0_usize;
                for od in &bd.operations {
                    if od.side_effect.level == SideEffectLevel::None {
                        vis_ro = vis_ro.saturating_add(1);
                    }
                    visible_groups.insert(od.group.to_string());
                }
                (bd.operations.len(), vis_ro)
            } else {
                let mut vis_count = 0_usize;
                let mut vis_ro = 0_usize;
                for od in &bd.operations {
                    if can_discover_branch_op(
                        pol,
                        principal,
                        &delegators,
                        authz_ctx,
                        bd,
                        Some(od),
                        od.id.name(),
                    ) {
                        vis_count = vis_count.saturating_add(1);
                        if od.side_effect.level == SideEffectLevel::None {
                            vis_ro = vis_ro.saturating_add(1);
                        }
                        visible_groups.insert(od.group.to_string());
                    }
                }
                if vis_count == 0 {
                    continue;
                }
                (vis_count, vis_ro)
            }
        } else {
            let ro = bd
                .operations
                .iter()
                .filter(|o| o.side_effect.level == SideEffectLevel::None)
                .count();
            (bd.operations.len(), ro)
        };
        let mut_cnt = total_ops.saturating_sub(ro);
        branches.push(json!({
            "id": bd.id.as_str(),
            "protocol": format!("{:?}", bd.protocol).to_ascii_uppercase(),
            "trust": format!("{:?}", bd.trust).to_ascii_uppercase(),
            "status": format!("{:?}", bd.status).to_ascii_uppercase(),
            "synopsis": bd.synopsis,
            "nodeCategories": bd.node_categories,
            "edgePredicates": bd.edge_predicates,
            "operationCount": total_ops,
            "readOnlyCount": ro,
            "mutatingCount": mut_cnt,
        }));
    }
    let group_count = if policy.is_some() {
        visible_groups.len()
    } else {
        ctx.snapshot.groups.len()
    };
    json!({
        "generation": ctx.snapshot.generation,
        "branches": branches,
        "groupCount": group_count,
        "tokensEstimate": 100,
    })
}

pub(super) fn parse_task_filter(args: &Map<String, Value>) -> TaskListFilter {
    let fobj = args
        .get("filter")
        .and_then(Value::as_object)
        .unwrap_or(args);
    let states = fobj
        .get("state")
        .or_else(|| fobj.get("states"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter_map(|s| match s.to_ascii_uppercase().as_str() {
                    "SUBMITTED" => Some(TaskStatus::Submitted),
                    "WORKING" => Some(TaskStatus::Working),
                    "INPUT_REQUIRED" => Some(TaskStatus::InputRequired),
                    "COMPLETED" => Some(TaskStatus::Completed),
                    "FAILED" => Some(TaskStatus::Failed),
                    "CANCELED" => Some(TaskStatus::Canceled),
                    "REJECTED" => Some(TaskStatus::Rejected),
                    _ => None,
                })
                .collect()
        });
    TaskListFilter {
        states,
        context_id: fobj
            .get("contextId")
            .or_else(|| fobj.get("context_id"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        first: args
            .get("first")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok()),
        after: args.get("after").and_then(Value::as_str).map(str::to_owned),
    }
}

pub(super) fn parse_submit_task_input(val: &Value) -> GapResult<SubmitTaskInput> {
    let obj = val
        .as_object()
        .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "`input` must be an object"))?;
    let strategy = match obj.get("strategy").and_then(Value::as_str) {
        Some("PARALLEL") => TaskStrategy::Parallel,
        Some("SEQUENTIAL") => TaskStrategy::Sequential,
        Some("DAG") => TaskStrategy::Dag,
        _ => TaskStrategy::Single,
    };
    let steps_arr: Vec<&Value> = match obj.get("steps") {
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(single @ Value::Object(_)) => vec![single],
        _ => {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "missing `input.steps`",
            ));
        }
    };
    let mut steps = Vec::with_capacity(steps_arr.len());
    for s in steps_arr {
        let sobj = s
            .as_object()
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "step must be an object"))?;
        let id = sobj
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "step missing `id`"))?;
        let vars = sobj.get("variables").cloned().unwrap_or(Value::Null);
        let mut step = if let Some(doc) = sobj.get("gapql").and_then(Value::as_str) {
            TaskStepSpec::gapql(id, doc, vars)
        } else if let Some(pid) = sobj.get("persistedOperationId").and_then(Value::as_str) {
            TaskStepSpec::persisted_operation(id, pid, vars)
        } else if let Some(op) = sobj.get("operation").and_then(Value::as_str) {
            TaskStepSpec::operation(id, op, vars)
        } else if let Some(del) = sobj.get("delegate").and_then(Value::as_object) {
            let branch = del.get("branch").and_then(Value::as_str).ok_or_else(|| {
                GapError::new(ErrorCode::ValidationError, "delegate missing `branch`")
            })?;
            let op = del
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or("run");
            let msg = del.get("message").cloned().unwrap_or(Value::Null);
            TaskStepSpec::delegate(id, branch, op, msg)
        } else {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "step must specify gapql, operation, persistedOperationId, or delegate",
            ));
        };
        match sobj.get("dependsOn") {
            Some(Value::Array(deps)) => {
                step = step.with_depends_on(deps.iter().filter_map(Value::as_str));
            }
            Some(Value::String(dep)) => {
                step = step.with_depends_on([dep.as_str()]);
            }
            _ => {}
        }
        let bindings_arr: Option<Vec<&Value>> = match sobj.get("bindings") {
            None | Some(Value::Null) => None,
            Some(Value::Array(arr)) => Some(arr.iter().collect()),
            Some(single @ Value::Object(_)) => Some(vec![single]),
            Some(_) => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "binding must be an object",
                ));
            }
        };
        if let Some(bindings_arr) = bindings_arr {
            let mut bindings = Vec::with_capacity(bindings_arr.len());
            for b in bindings_arr {
                let Some(bobj) = b.as_object() else {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "binding must be an object",
                    ));
                };
                let from_step = bobj
                    .get("fromStep")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        GapError::new(ErrorCode::ValidationError, "binding missing `fromStep`")
                    })?
                    .to_owned();
                let path = bobj
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        GapError::new(ErrorCode::ValidationError, "binding missing `path`")
                    })?
                    .to_owned();
                let to_var = bobj
                    .get("toVar")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        GapError::new(ErrorCode::ValidationError, "binding missing `toVar`")
                    })?
                    .to_owned();
                let mode = match bobj.get("mode").and_then(Value::as_str) {
                    Some("FOREACH_ITEM") => gap_ql::BindingMode::ForeachItem,
                    _ => gap_ql::BindingMode::Value,
                };
                let on_missing = match bobj.get("onMissing").and_then(Value::as_str) {
                    Some("FAIL") => gap_ql::MissingBindingPolicy::Fail,
                    Some("PASS_NULL") => gap_ql::MissingBindingPolicy::PassNull,
                    _ => gap_ql::MissingBindingPolicy::Skip,
                };
                bindings.push(gap_exec::tasks::TaskBindingSpec {
                    from_step,
                    path,
                    to_var,
                    mode,
                    on_missing,
                });
            }
            step = step.with_bindings(bindings);
        }
        if let Some(comp) = sobj.get("compensateOperation").and_then(Value::as_str) {
            step = step.with_compensate(comp);
        }
        steps.push(step);
    }
    let idempotency_key = match obj.get("idempotencyKey") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            gap_core::ids::IdempotencyKey::new(raw).map_err(|e| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("invalid `idempotencyKey`: {e}"),
                )
            })?;
            Some(raw.clone())
        }
        Some(_) => {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "`idempotencyKey` must be a string",
            ));
        }
    };
    Ok(SubmitTaskInput {
        context_id: obj
            .get("contextId")
            .or_else(|| obj.get("context_id"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        goal: obj.get("goal").and_then(Value::as_str).map(str::to_owned),
        strategy,
        steps,
        deadline_ms: obj.get("deadlineMs").and_then(Value::as_u64),
        idempotency_key,
        saga: obj.get("saga").and_then(Value::as_bool).unwrap_or(false),
    })
}

pub(super) fn admin_caller(principal: &Principal) -> AdminCaller {
    AdminCaller::new(principal.id.clone(), principal.scopes.iter().cloned())
}

pub(super) fn parse_proposal_filter(args: &Map<String, Value>) -> GapResult<ProposalFilter> {
    let status = match args.get("status").and_then(Value::as_str) {
        Some(raw) => Some(match raw.to_ascii_uppercase().as_str() {
            "PROPOSED" => ProposalStatus::Proposed,
            "EXTRACTING" => ProposalStatus::Extracting,
            "ENRICHING" => ProposalStatus::Enriching,
            "VERIFYING" => ProposalStatus::Verifying,
            "STAGED" => ProposalStatus::Staged,
            "AWAITING_APPROVAL" => ProposalStatus::AwaitingApproval,
            "PROMOTING" => ProposalStatus::Promoting,
            "ACTIVE" => ProposalStatus::Active,
            "WATCHING" => ProposalStatus::Watching,
            "STABLE" => ProposalStatus::Stable,
            "REJECTED" => ProposalStatus::Rejected,
            "FAILED" => ProposalStatus::Failed,
            "ROLLED_BACK" => ProposalStatus::RolledBack,
            other => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("unknown proposal status `{other}`"),
                ));
            }
        }),
        None => None,
    };
    Ok(ProposalFilter {
        statuses: status.map(|s| vec![s]),
        first: args
            .get("first")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(20),
        after: args.get("after").and_then(Value::as_str).map(str::to_owned),
    })
}

pub(super) fn parse_propose_source_input(val: &Value) -> GapResult<ProposeSourceInput> {
    let obj = val
        .as_object()
        .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "`input` must be an object"))?;
    let kind_raw = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `input.kind`"))?;
    let kind = parse_protocol(kind_raw)
        .map_err(|e| GapError::new(ErrorCode::ValidationError, e.to_string()))?;
    let location = obj
        .get("location")
        .and_then(Value::as_str)
        .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `input.location`"))?
        .to_owned();
    if location.trim().is_empty() || location.chars().any(|c| c.is_control()) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "`input.location` must be non-empty without control characters",
        ));
    }
    let trust = match obj.get("trust").and_then(Value::as_str) {
        Some(raw) => parse_trust_tier(raw)
            .map_err(|e| GapError::new(ErrorCode::ValidationError, e.to_string()))?,
        None => TrustTier::T2,
    };
    let branch = match obj
        .get("branch")
        .or_else(|| obj.get("name"))
        .and_then(Value::as_str)
    {
        Some(raw) => Some(
            BranchId::new(raw)
                .map_err(|e| GapError::new(ErrorCode::ValidationError, e.to_string()))?,
        ),
        None => None,
    };
    Ok(ProposeSourceInput {
        kind,
        location,
        branch,
        trust,
        notes: obj.get("notes").and_then(Value::as_str).map(str::to_owned),
    })
}

pub(super) fn parse_decide_proposal_input(
    args: &Map<String, Value>,
) -> GapResult<DecideProposalInput> {
    let raw_id = args
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `id`"))?;
    let id = ProposalId::parse(raw_id)
        .map_err(|e| GapError::new(ErrorCode::ValidationError, e.to_string()))?;
    let dec_raw = args
        .get("decision")
        .and_then(Value::as_str)
        .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `decision`"))?;
    let decision = match dec_raw.to_ascii_uppercase().as_str() {
        "APPROVE" | "APPROVED" => ApprovalDecision::Approve,
        "DENY" | "REJECT" | "REJECTED" => ApprovalDecision::Deny,
        other => {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("invalid proposal decision `{other}`"),
            ));
        }
    };
    Ok(DecideProposalInput {
        id,
        decision,
        breaking_change_ack: args
            .get("breakingChangeAck")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        reason: args
            .get("reason")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

pub(super) fn cisg_to_serde(c: &gap_ingest::cisg::CisgValue) -> Value {
    match c {
        gap_ingest::cisg::CisgValue::Null => Value::Null,
        gap_ingest::cisg::CisgValue::Bool(b) => Value::Bool(*b),
        gap_ingest::cisg::CisgValue::Int(i) => Value::from(*i),
        gap_ingest::cisg::CisgValue::Float(f) => Value::from(*f),
        gap_ingest::cisg::CisgValue::String(s) => Value::String(s.clone()),
        gap_ingest::cisg::CisgValue::Array(items) => {
            Value::Array(items.iter().map(cisg_to_serde).collect())
        }
        gap_ingest::cisg::CisgValue::Object(map) => {
            let mut m = Map::new();
            for (k, v) in map {
                m.insert(k.clone(), cisg_to_serde(v));
            }
            Value::Object(m)
        }
    }
}
