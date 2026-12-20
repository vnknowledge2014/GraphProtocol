//! Fail-closed inbound `/gap/ngc/v1/*` and gRPC `NgcPeerService` backend and policy authorizer.

use super::*;

tokio::task_local! {
    static PEER_RECEIPT_SLOT: Arc<Mutex<Option<GapPeerReceipt>>>;
}

/// Fail-closed `/gap/ngc/v1/*` and `/gap.ngc.v1.Connector/*` [`PeerInboundHandler`] backed by [`NgcPeerService`] (`FED-002`).
pub struct ServerPeerInboundHandler {
    pub(super) router: axum::Router,
    pub(super) grpc_router: Option<axum::Router>,
    pub(super) inbound_enabled: bool,
}

impl fmt::Debug for ServerPeerInboundHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerPeerInboundHandler")
            .field("inbound_enabled", &self.inbound_enabled)
            .field("has_grpc_router", &self.grpc_router.is_some())
            .finish()
    }
}

impl ServerPeerInboundHandler {
    /// Creates an inbound HTTP RPC handler wrapping [`NgcPeerService`].
    #[must_use]
    pub fn new(router: axum::Router, inbound_enabled: bool) -> Self {
        Self {
            router,
            grpc_router: None,
            inbound_enabled,
        }
    }

    /// Attaches an inbound gRPC (`gap.ngc.v1.Connector`) `axum::Router` (`FED-002`, `OPS-002`).
    #[must_use]
    pub fn with_grpc_router(mut self, grpc_router: axum::Router) -> Self {
        self.grpc_router = Some(grpc_router);
        self
    }
}

impl PeerInboundHandler for ServerPeerInboundHandler {
    fn handle<'a>(&'a self, req: Request<Body>) -> BoxFuture<'a, Response<Body>> {
        let is_grpc = req.uri().path().starts_with("/gap.ngc.v1.Connector/");
        let router = if is_grpc {
            self.grpc_router
                .clone()
                .unwrap_or_else(|| self.router.clone())
        } else {
            self.router.clone()
        };
        let enabled = self.inbound_enabled;
        let receipt_requested = req
            .headers()
            .get(HDR_REQUEST_PEER_RECEIPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                let t = v.trim();
                t.eq_ignore_ascii_case("true") || t == "1"
            });
        Box::pin(async move {
            if !enabled {
                return build_transport_error_response(
                    StatusCode::FORBIDDEN,
                    None,
                    GapError::new(
                        ErrorCode::Forbidden,
                        "federation inbound peer RPCs are disabled (`federation.inbound_enabled = false`)",
                    ),
                    "peer-inbound-disabled",
                );
            }
            let slot = Arc::new(Mutex::new(None));
            let slot_inner = Arc::clone(&slot);
            let mut resp = PEER_RECEIPT_SLOT
                .scope(slot_inner, async move {
                    match router.oneshot(req).await {
                        Ok(r) => r,
                        Err(never) => match never {},
                    }
                })
                .await;
            if receipt_requested
                && resp.status().is_success()
                && !resp.headers().contains_key(HDR_PEER_RECEIPT)
                && let Ok(guard) = slot.lock()
                && let Some(ref receipt) = *guard
                && let Ok(json_str) = serde_json::to_string(receipt)
                && let Ok(hdr_name) = HeaderName::from_bytes(HDR_PEER_RECEIPT.as_bytes())
                && let Ok(hdr_val) = HeaderValue::from_str(&json_str)
            {
                resp.headers_mut().insert(hdr_name, hdr_val);
            }
            resp
        })
    }
}

pub(super) struct ServerPeerIdentityVerifier {
    pub(super) cfg: GapConfig,
}

impl PeerIdentityVerifier for ServerPeerIdentityVerifier {
    fn verify<'a>(
        &'a self,
        input: PeerAuthInput<'a>,
    ) -> BoxFuture<'a, NgcResult<AuthenticatedPeer>> {
        let mtls_required = self.cfg.federation.mtls.require_client_cert;
        let has_mtls = input.tls_evidence.is_some_and(|e| e.chain_verified);
        let claimed_tenant = input.claimed_tenant_id.to_owned();
        let claimed_delegation = input
            .claimed_principal
            .map(|p| p.delegation_chain.clone())
            .unwrap_or_default();
        let bearer = input.bearer_token.map(str::to_owned);
        let api_keys = self.cfg.api_keys.clone();
        let verified_spiffe = input
            .tls_evidence
            .filter(|e| e.chain_verified)
            .and_then(|e| {
                e.san_uris
                    .iter()
                    .find(|u| u.starts_with("spiffe://"))
                    .cloned()
            });

        Box::pin(async move {
            if mtls_required && !has_mtls {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unauthenticated,
                    "verified mTLS client certificate is required",
                ));
            }
            let Some(token) = bearer else {
                if has_mtls && let Some(spiffe) = verified_spiffe {
                    let Some(bound) = api_keys.iter().find(|k| k.id == spiffe) else {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::Unauthenticated,
                            "mTLS SPIFFE identity is not bound to an authorized peer credential",
                        ));
                    };
                    if !claimed_tenant.trim().is_empty()
                        && bound.tenant.as_str() != claimed_tenant.trim()
                    {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::PermissionDenied,
                            "tenant mismatch between mTLS SPIFFE identity and CallContext",
                        ));
                    }
                    return Ok(AuthenticatedPeer {
                        subject: spiffe.clone(),
                        tenant_id: bound.tenant.as_str().to_owned(),
                        spiffe_id: Some(spiffe),
                        scopes: bound.scopes.clone(),
                        delegation_chain: claimed_delegation,
                        verified_via_mtls: true,
                        verified_via_token: false,
                    });
                }
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unauthenticated,
                    "missing peer bearer token or verified mTLS SPIFFE certificate",
                ));
            };

            let digest = hex_encode(&blake3_hash(token.as_bytes()));
            let mut matched_idx: Option<usize> = None;
            for (idx, k) in api_keys.iter().enumerate() {
                let stored = k.key_hash.to_ascii_lowercase();
                if ct_eq(stored.as_bytes(), digest.as_bytes()) && matched_idx.is_none() {
                    matched_idx = Some(idx);
                }
            }
            let Some(matched) = matched_idx.and_then(|i| api_keys.get(i)) else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unauthenticated,
                    "invalid peer bearer credentials",
                ));
            };
            if !claimed_tenant.trim().is_empty() && matched.tenant.as_str() != claimed_tenant.trim()
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "tenant mismatch between token and CallContext",
                ));
            }
            if let Some(ref spiffe) = verified_spiffe
                && let Some(bound) = api_keys.iter().find(|k| k.id == *spiffe)
                && bound.tenant != matched.tenant
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "tenant mismatch between mTLS SPIFFE identity and bearer credential",
                ));
            }
            Ok(AuthenticatedPeer {
                subject: matched.id.clone(),
                tenant_id: matched.tenant.as_str().to_owned(),
                spiffe_id: verified_spiffe,
                scopes: matched.scopes.clone(),
                delegation_chain: claimed_delegation,
                verified_via_mtls: has_mtls,
                verified_via_token: true,
            })
        })
    }
}

pub(super) struct ServerPeerPolicyAuthorizer {
    pub(super) snapshot_handle: Arc<SnapshotHandle>,
    pub(super) policy_store: Option<Arc<PolicyStore>>,
    pub(super) profile: Profile,
    pub(super) decision_logger: Option<Arc<dyn DecisionLogger>>,
    pub(super) verifying_key: Option<gap_sec::crypto::Ed25519VerifyingKey>,
    pub(super) replay_guard: Arc<ApprovalReplayGuard>,
}

impl PeerPolicyAuthorizer for ServerPeerPolicyAuthorizer {
    fn authorize<'a>(
        &'a self,
        peer: &'a AuthenticatedPeer,
        action: PeerAction,
        operation: &'a str,
        ctx: &'a InboundPeerContext,
    ) -> BoxFuture<'a, NgcResult<PeerAuthzDecision>> {
        let snap = pinned_snapshot_from_ctx(ctx, &self.snapshot_handle);
        let store_opt = self.policy_store.clone();
        let profile = self.profile;
        let logger = self.decision_logger.clone();
        let peer_clone = peer.clone();
        let op_str = operation.to_owned();
        let ctx_clone = ctx.clone();

        Box::pin(async move {
            let Some(store) = store_opt else {
                let allowed = profile == Profile::Dev;
                return Ok(PeerAuthzDecision {
                    allowed,
                    tainted_dataflow: ctx_clone.tainted_dataflow,
                    embedding_space: ctx_clone.embedding_space,
                    effective_scopes: peer_clone.scopes,
                });
            };
            let policy = store.pin();
            let tenant =
                TenantId::new(&peer_clone.tenant_id).unwrap_or_else(|_| TenantId::default_tenant());
            let mut principal = Principal::new(
                peer_clone.subject.clone(),
                PrincipalKind::Service,
                tenant.clone(),
            );
            principal.scopes = peer_clone.scopes.iter().cloned().collect();
            let authz_action = match action {
                PeerAction::Mutate => AuthzAction::Mutate,
                PeerAction::Describe | PeerAction::Explain | PeerAction::Sketch => {
                    AuthzAction::Discover
                }
                PeerAction::StartTask => AuthzAction::SubmitTask,
                PeerAction::CancelTask => AuthzAction::CancelTask,
                PeerAction::GetTask | PeerAction::WatchTask => AuthzAction::Discover,
                PeerAction::Query | PeerAction::Subscribe => AuthzAction::Execute,
            };
            let resolved = resolve_peer_operation(&snap, &op_str);
            let matched_branch = resolved.map(|(_, bd, _)| bd);
            let matched_op = resolved.map(|(_, _, od)| od);
            let schema_field =
                resolve_peer_schema_field(&snap, &op_str, matched_branch, matched_op);
            let derived_classification = schema_field.as_ref().map_or_else(
                || "normal".to_owned(),
                |(_, _, fd)| mutation_field_classification(&snap.schema, fd),
            );
            let branch_slug = matched_branch.map_or("peer", |bd| bd.id.as_str());
            let resource_trust = match action {
                PeerAction::Describe
                | PeerAction::Explain
                | PeerAction::GetTask
                | PeerAction::WatchTask => matched_branch.map_or(TrustTier::T0, |bd| bd.trust),
                PeerAction::Sketch
                | PeerAction::Query
                | PeerAction::Subscribe
                | PeerAction::Mutate
                | PeerAction::StartTask
                | PeerAction::CancelTask => matched_branch.map_or(TrustTier::T2, |bd| bd.trust),
            };
            let mutate_side_effect =
                matched_op.map_or(SideEffectLevel::Unknown, |op| op.side_effect.level);
            let effective_side_effect = if matches!(action, PeerAction::Mutate) {
                mutate_side_effect
            } else {
                SideEffectLevel::None
            };
            let canonical_op_id =
                matched_op.map_or_else(|| op_str.clone(), |od| od.id.as_str().to_owned());
            let mut op_res = ResourceAttributes::operation(
                canonical_op_id,
                tenant.clone(),
                branch_slug,
                resource_trust,
                effective_side_effect,
            );
            if let Some(bd) = matched_branch {
                op_res.status = bd.status;
            }
            if let Some(od) = matched_op {
                op_res.group = od.group.to_string();
            }
            op_res.classification = derived_classification.clone();
            let mut spaces_to_check: Vec<String> = Vec::new();
            if let Some(ref s) = ctx_clone.embedding_space {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    spaces_to_check.push(trimmed.to_owned());
                }
            }
            for s in &ctx_clone.candidate_embedding_spaces {
                let trimmed = s.trim();
                if !trimmed.is_empty()
                    && !spaces_to_check.iter().any(|existing| existing == trimmed)
                {
                    spaces_to_check.push(trimmed.to_owned());
                }
            }
            op_res.space = ctx_clone
                .embedding_space
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| (spaces_to_check.len() == 1).then(|| spaces_to_check[0].clone()));

            let delegators: Vec<Principal> = peer_clone
                .delegation_chain
                .iter()
                .map(|actor_id| {
                    let kind = if actor_id.starts_with("agent:") {
                        PrincipalKind::Agent
                    } else if actor_id.starts_with("svc:") || actor_id.starts_with("spiffe://") {
                        PrincipalKind::Service
                    } else {
                        PrincipalKind::Human
                    };
                    let mut d = Principal::new(actor_id.clone(), kind, tenant.clone());
                    d.scopes = principal.scopes.clone();
                    d
                })
                .collect();

            let mut authz_ctx = gap_sec::authz::AuthzContext::minimal(tenant.clone());
            authz_ctx.tainted_dataflow = ctx_clone.tainted_dataflow;
            authz_ctx.hop =
                i64::from(u8::try_from(ctx_clone.forwarded_ctx.hop_count).unwrap_or(u8::MAX));
            authz_ctx.scopes = principal.scopes.clone();
            if matches!(action, PeerAction::Mutate) {
                // `NgcPeerService::mutate` unconditionally enforces `verify_approval` immediately
                // after `authorize_action`, so Cedar approves RBAC/trust/tenant here while
                // cryptographic `ApprovalProof` & four-eyes checks execute in `verify_approval`.
                authz_ctx.approved = true;
                authz_ctx.approver_is_different = true;
            }
            let mut eval_candidates: Vec<ResourceAttributes> = Vec::with_capacity(5);
            let mut primary_op = op_res.clone();
            primary_op.kind = ResourceKind::Operation;
            eval_candidates.push(primary_op);
            let mut primary_el = op_res.clone();
            primary_el.kind = ResourceKind::Element;
            eval_candidates.push(primary_el);
            let coord_id = schema_field
                .as_ref()
                .map(|(root_ty, field_name, _)| format!("{root_ty}.{field_name}"));
            if let Some(ref cid) = coord_id
                && *cid != op_res.id
            {
                let mut coord_el = op_res.clone();
                coord_el.kind = ResourceKind::Element;
                coord_el.id = cid.clone();
                eval_candidates.push(coord_el);
                let mut coord_op = op_res.clone();
                coord_op.kind = ResourceKind::Operation;
                coord_op.id = cid.clone();
                eval_candidates.push(coord_op);
            }
            if let Some((_, _, fd)) = schema_field {
                let ret_ty = fd.ty.inner_named_type().as_str();
                if !matches!(ret_ty, "Query" | "Mutation" | "Subscription")
                    && matches!(
                        snap.schema.types.get(ret_ty),
                        Some(
                            apollo_compiler::schema::ExtendedType::Object(_)
                                | apollo_compiler::schema::ExtendedType::Interface(_)
                                | apollo_compiler::schema::ExtendedType::Union(_)
                        )
                    )
                    && ret_ty != op_res.id
                {
                    let mut ret_el = op_res.clone();
                    ret_el.kind = ResourceKind::Element;
                    ret_el.id = ret_ty.to_owned();
                    eval_candidates.push(ret_el);
                }
            }
            let mut explicit_forbid_hit: Option<(String, gap_sec::authz::EvalDecision)> = None;
            let mut any_allowed_hit: Option<(String, gap_sec::authz::EvalDecision)> = None;
            let mut fallback_hit: Option<(String, gap_sec::authz::EvalDecision)> = None;
            for cand in &eval_candidates {
                let eval = policy.evaluate_with_delegators(
                    &principal,
                    &delegators,
                    authz_action,
                    cand,
                    &authz_ctx,
                );
                if fallback_hit.is_none() {
                    fallback_hit = Some((cand.id.clone(), eval.clone()));
                }
                if eval.decision == DecisionKind::Deny && !eval.determining_policies.is_empty() {
                    explicit_forbid_hit = Some((cand.id.clone(), eval));
                    break;
                }
                if eval.decision == DecisionKind::Allow
                    && any_allowed_hit.is_none()
                    && (cand.id == op_res.id || coord_id.as_deref() == Some(cand.id.as_str()))
                {
                    any_allowed_hit = Some((cand.id.clone(), eval));
                }
            }
            let (mut allowed, logged_res_id, logged_eval) =
                if let Some((id, eval)) = explicit_forbid_hit {
                    (false, id, eval)
                } else if let Some((id, eval)) = any_allowed_hit {
                    (true, id, eval)
                } else if let Some((id, eval)) = fallback_hit {
                    (false, id, eval)
                } else {
                    (
                        false,
                        op_res.id.clone(),
                        policy.evaluate_with_delegators(
                            &principal,
                            &delegators,
                            authz_action,
                            &op_res,
                            &authz_ctx,
                        ),
                    )
                };
            if let Some(ref dl) = logger
                && gap_sec::authz::should_log_decision(
                    logged_eval.decision,
                    authz_action,
                    &ctx_clone.request_id,
                    &logged_res_id,
                )
            {
                dl.record(DecisionLogEntry {
                    request_id: ctx_clone.request_id.clone(),
                    principal_chain: logged_eval.evaluated_actors.clone(),
                    action: authz_action,
                    resource_id: logged_res_id,
                    decision: logged_eval.decision,
                    policy_version_hex: policy.policy_version_hex().to_owned(),
                    determining_policy_ids: logged_eval.determining_policies.clone(),
                });
            }
            if allowed {
                for space in &spaces_to_check {
                    let mut space_res = ResourceAttributes::embedding_space(
                        space.clone(),
                        tenant.clone(),
                        branch_slug,
                        resource_trust,
                        effective_side_effect,
                    );
                    if let Some(bd) = matched_branch {
                        space_res.status = bd.status;
                    }
                    if let Some(od) = matched_op {
                        space_res.group = od.group.to_string();
                    }
                    space_res.classification = derived_classification.clone();
                    let space_eval = policy.evaluate_with_delegators(
                        &principal,
                        &delegators,
                        authz_action,
                        &space_res,
                        &authz_ctx,
                    );
                    if let Some(ref dl) = logger
                        && gap_sec::authz::should_log_decision(
                            space_eval.decision,
                            authz_action,
                            &ctx_clone.request_id,
                            &space_res.id,
                        )
                    {
                        dl.record(DecisionLogEntry {
                            request_id: ctx_clone.request_id.clone(),
                            principal_chain: space_eval.evaluated_actors.clone(),
                            action: authz_action,
                            resource_id: space_res.id.clone(),
                            decision: space_eval.decision,
                            policy_version_hex: policy.policy_version_hex().to_owned(),
                            determining_policy_ids: space_eval.determining_policies.clone(),
                        });
                    }
                    if space_eval.decision != DecisionKind::Allow {
                        allowed = false;
                        break;
                    }
                }
            }
            Ok(PeerAuthzDecision {
                allowed,
                tainted_dataflow: ctx_clone.tainted_dataflow,
                embedding_space: ctx_clone.embedding_space,
                effective_scopes: peer_clone.scopes,
            })
        })
    }

    fn verify_approval<'a>(
        &'a self,
        peer: &'a AuthenticatedPeer,
        req: &'a MutateRequest,
        ctx: &'a InboundPeerContext,
    ) -> BoxFuture<'a, NgcResult<()>> {
        let Some(ref proof) = req.approval else {
            if req.dry_run {
                return Box::pin(async { Ok(()) });
            }
            return Box::pin(async {
                Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "missing required ApprovalProof",
                ))
            });
        };
        let Some(ref vk) = self.verifying_key else {
            return Box::pin(async {
                Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "missing approval verifying key",
                ))
            });
        };
        if ctx.idempotency_key.trim().is_empty() {
            return Box::pin(async {
                Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "idempotency_key is required for approved peer mutations",
                ))
            });
        }
        let is_self_or_delegator = (!peer.subject.is_empty() && proof.decided_by == peer.subject)
            || peer
                .delegation_chain
                .iter()
                .any(|actor| actor == &proof.decided_by);
        if is_self_or_delegator {
            return Box::pin(async {
                Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "self-approval forbidden (INV-04)",
                ))
            });
        }
        let args_map = match req
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()
        {
            Ok(Some(m)) => m,
            Ok(None) => Map::new(),
            Err(info) => return Box::pin(async move { Err(info) }),
        };
        let args_val = Value::Object(args_map);
        let args_hash = canonical_args_hash(&req.operation, &args_val);
        let snap = self.snapshot_handle.pin();
        let target_branch = snap
            .branches
            .values()
            .find(|bd| {
                bd.operations
                    .iter()
                    .any(|o| o.id.as_str() == req.operation || o.id.name() == req.operation)
            })
            .map(|bd| bd.id.as_str().to_owned())
            .or_else(|| req.operation.split_once('.').map(|(b, _)| b.to_owned()))
            .unwrap_or_else(|| "peer".to_owned());
        let expected_tenant = if !ctx.tenant_id.is_empty() {
            ctx.tenant_id.as_str()
        } else {
            peer.tenant_id.as_str()
        };
        let replay_guard = (!req.dry_run).then_some(&*self.replay_guard);
        let verified = gap_exec::mutate::verify_approval_proof_v2(
            vk,
            proof,
            expected_tenant,
            &target_branch,
            &req.operation,
            args_hash,
            &ctx.idempotency_key,
            SystemClock.now_timestamp(),
            gap_exec::mutate::DEFAULT_MAX_APPROVAL_TTL_MS,
            replay_guard,
        );

        Box::pin(async move {
            verified.map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "invalid, expired, mismatched, or replayed ApprovalProof",
                )
            })
        })
    }
}

pub(super) struct ServerPeerReceiptHook {
    pub(super) sequencer: Option<Arc<dyn AuditSequencerHook>>,
}

impl PeerReceiptHook for ServerPeerReceiptHook {
    fn record_receipt<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        receipt: GapPeerReceipt,
    ) -> BoxFuture<'a, NgcResult<()>> {
        let _ = PEER_RECEIPT_SLOT.try_with(|slot| {
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(receipt.clone());
            }
        });
        gap_ngc_sdk::peer::capture_outbound_peer_receipt(&receipt);
        let seq = self.sequencer.clone();
        let tenant = TenantId::new(&ctx.tenant_id).unwrap_or_else(|_| TenantId::default_tenant());
        let details = serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned());
        let peer_id = ctx
            .peer
            .as_ref()
            .map_or_else(|| "peer".to_owned(), |p| p.subject.clone());

        Box::pin(async move {
            if let Some(hook) = seq {
                let _ = hook.append_privileged(
                    &tenant,
                    vec![peer_id],
                    "peer.rpc",
                    &receipt.peer_spec_hash,
                    "ALLOW",
                    &details,
                );
            }
            Ok(())
        })
    }
}

pub(super) fn build_peer_connector_parts_map(
    server_file: &ServerFile,
    snapshot: &Snapshot,
) -> BTreeMap<BranchId, PeerConnectorParts> {
    let mut out = BTreeMap::new();
    for (idx, b) in server_file.config().branches.iter().enumerate() {
        if b.protocol != BranchProtocol::Peer {
            continue;
        }
        let Some(ref spec) = b.peer else {
            continue;
        };
        let branch_id = b.id.clone();
        let trust_tier = snapshot
            .branches
            .values()
            .find(|bd| bd.id == branch_id)
            .map_or(b.trust.unwrap_or(TrustTier::T2), |bd| bd.trust);
        if let Ok(parts) =
            build_peer_connector_parts(server_file, idx, &branch_id, trust_tier, spec)
        {
            out.insert(branch_id, parts);
        }
    }
    out
}

pub(super) struct ServerPeerBackend {
    pub(super) node_id: String,
    pub(super) snapshot_handle: Arc<SnapshotHandle>,
    pub(super) registry_handle: Arc<ConnectorRegistryHandle>,
    pub(super) signing_key: Option<Ed25519SigningKey>,
    pub(super) policy_store: Option<Arc<PolicyStore>>,
    pub(super) receipts_enabled: bool,
    pub(super) profile: Profile,
    pub(super) branch_inputs: Vec<BranchInput>,
    pub(super) peer_parts: BTreeMap<BranchId, PeerConnectorParts>,
    pub(super) secret_redactor: Arc<gap_sec::vault::Redactor>,
}

pub(super) fn find_operation_compensate(
    snap: &Snapshot,
    branch_inputs: &[BranchInput],
    op_id_str: &str,
    op_name: &str,
) -> String {
    if let Some(mut_ty) = snap
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map(|n| n.as_str())
        && let Some(apollo_compiler::schema::ExtendedType::Object(obj)) =
            snap.schema.types.get(mut_ty)
        && let Some(fdef) = obj.fields.get(op_name)
        && let Some(dir) = fdef.directives.get("compensate")
    {
        for arg in &dir.arguments {
            if arg.name.as_str() == "with"
                && let AstValue::String(s) = &*arg.value
            {
                return s.to_string();
            }
        }
    }
    for bi in branch_inputs {
        if let Some(od) = bi
            .description
            .operations
            .iter()
            .find(|o| o.name == op_id_str || o.name == op_name)
            && !od.compensation_operation.is_empty()
        {
            return od.compensation_operation.clone();
        }
    }
    String::new()
}

pub(super) fn build_peer_describe_sdl(snap: &Snapshot, branch_inputs: &[BranchInput]) -> String {
    let parts: Vec<&str> = branch_inputs
        .iter()
        .map(|bi| bi.description.schema_sdl.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() == 1 {
        return parts[0].to_owned();
    }
    if !parts.is_empty() {
        let mut combined = String::new();
        for (idx, part) in parts.iter().enumerate() {
            if idx == 0 {
                combined.push_str(part);
            } else {
                let rewritten = part
                    .replace("type Query {", "extend type Query {")
                    .replace("type Query{", "extend type Query{")
                    .replace("type Mutation {", "extend type Mutation {")
                    .replace("type Mutation{", "extend type Mutation{")
                    .replace("type Subscription {", "extend type Subscription {")
                    .replace("type Subscription{", "extend type Subscription{");
                combined.push('\n');
                combined.push_str(&rewritten);
            }
        }
        return combined;
    }
    snap.schema.to_string()
}

impl NgcPeerBackend for ServerPeerBackend {
    fn prepare_rpc_context(&self, ctx: &mut InboundPeerContext) {
        if ctx.pinned_snapshot.is_none() {
            ctx.pinned_snapshot = Some(Arc::new(self.snapshot_handle.pin()));
        }
    }

    fn current_snapshot_generation(&self) -> Option<u64> {
        Some(self.snapshot_handle.generation())
    }

    fn pinned_snapshot_generation_for_ctx(&self, ctx: &InboundPeerContext) -> Option<u64> {
        Some(pinned_snapshot_from_ctx(ctx, &self.snapshot_handle).generation)
    }

    fn operation_desc_hash(&self, operation: &str) -> Option<String> {
        let snap = self.snapshot_handle.pin();
        resolve_peer_operation(&snap, operation).map(|(_, _, od)| hex_encode(&od.desc_hash))
    }

    fn operation_desc_hash_for_ctx(
        &self,
        ctx: &InboundPeerContext,
        operation: &str,
    ) -> Option<String> {
        let snap = pinned_snapshot_from_ctx(ctx, &self.snapshot_handle);
        resolve_peer_operation(&snap, operation).map(|(_, _, od)| hex_encode(&od.desc_hash))
    }

    fn canonical_operation_id_for_ctx(
        &self,
        ctx: &InboundPeerContext,
        operation: &str,
    ) -> Option<String> {
        let snap = pinned_snapshot_from_ctx(ctx, &self.snapshot_handle);
        resolve_peer_operation(&snap, operation).map(|(_, _, od)| od.id.as_str().to_owned())
    }

    fn describe<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        _req: DescribeRequest,
    ) -> BoxFuture<'a, NgcResult<DescribeResponse>> {
        let snap = pinned_snapshot_from_ctx(ctx, &self.snapshot_handle);
        let node_id = self.node_id.clone();
        let schema_sdl = build_peer_describe_sdl(&snap, &self.branch_inputs);
        let branch_inputs = self.branch_inputs.clone();
        Box::pin(async move {
            let mut ops = Vec::new();
            for (_, bd) in snap.branches.iter() {
                for op in &bd.operations {
                    let comp = find_operation_compensate(
                        &snap,
                        &branch_inputs,
                        op.id.as_str(),
                        op.id.name(),
                    );
                    ops.push(gap_proto::ngc::v1::OperationDescriptor {
                        name: op.id.as_str().to_owned(),
                        kind: match op.kind {
                            gap_core::snapshot::OpKind::Query => {
                                gap_proto::ngc::v1::OpKind::Query as i32
                            }
                            gap_core::snapshot::OpKind::Mutation => {
                                gap_proto::ngc::v1::OpKind::Mutation as i32
                            }
                            gap_core::snapshot::OpKind::Subscription => {
                                gap_proto::ngc::v1::OpKind::Subscription as i32
                            }
                            gap_core::snapshot::OpKind::Task => {
                                gap_proto::ngc::v1::OpKind::Task as i32
                            }
                        },
                        side_effect_hint: match op.side_effect.level {
                            SideEffectLevel::None => 1,
                            SideEffectLevel::Reversible => 2,
                            SideEffectLevel::Irreversible => 3,
                            SideEffectLevel::Unknown => 0,
                        },
                        idempotent_hint: op.idempotent,
                        supports_dry_run: bd.capabilities.dry_run,
                        compensation_operation: comp,
                        cost_weight: op.cost.weight,
                        ..gap_proto::ngc::v1::OperationDescriptor::default()
                    });
                }
            }
            Ok(DescribeResponse {
                not_modified: false,
                description: Some(gap_proto::ngc::v1::ConnectorDescription {
                    connector_id: node_id,
                    connector_version: env!("CARGO_PKG_VERSION").to_owned(),
                    ngc_version: gap_proto::NGC_WIRE_VERSION.to_owned(),
                    protocol: gap_proto::ngc::v1::Protocol::Custom as i32,
                    spec_hash: hex_encode(&snap.branch_set_hash),
                    capabilities: Some(gap_proto::ngc::v1::Capabilities {
                        foreach_batch: true,
                        idempotency: true,
                        dry_run: true,
                        tasks: false,
                        sketch: true,
                        explain: false,
                        ..gap_proto::ngc::v1::Capabilities::default()
                    }),
                    limits: None,
                    schema_sdl,
                    operations: ops,
                    meta: None,
                    auth: None,
                }),
            })
        })
    }

    fn execute_query_single<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        mut req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<gap_ngc_sdk::connector::BoxStream<QueryResponse>>> {
        let snap = pinned_snapshot_from_ctx(ctx, &self.snapshot_handle);
        let registry = self.registry_handle.current();
        let op = req.operation.clone();
        let ctx_clone = ctx.clone();

        Box::pin(async move {
            validate_embedding_space_struct(
                ctx_clone.embedding_space.as_deref(),
                req.arguments.as_ref(),
            )?;
            let Some((uid, canonical_op)) = find_operation_branch(&snap, &op) else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    format!("peer operation `{op}` not found"),
                ));
            };
            check_peer_branch_usable(&snap, uid)?;
            let op_name = canonical_op
                .split_once('.')
                .map_or(canonical_op.as_str(), |(_, n)| n);
            req.operation = op_name.to_owned();
            req.ctx = Some(ctx_clone.forwarded_ctx.clone());
            let scope = CallScope {
                cancel: CancellationToken::new(),
                deadline: deadline_from_forwarded_ctx(ctx_clone.forwarded_ctx.deadline_unix_ms),
                request_id: ctx_clone.request_id,
                tenant_id: ctx_clone.tenant_id,
                traceparent: ctx_clone.traceparent,
                metadata: BTreeMap::new(),
            };
            registry
                .open_query(&uid, req, scope)
                .await
                .map_err(|e| match e {
                    gap_exec::connector_layer::BranchQueryError::Connector(info) => info,
                    gap_exec::connector_layer::BranchQueryError::Registry(ge) => {
                        NgcErrorInfo::new(NgcErrorCode::Unavailable, ge.message().to_owned())
                    }
                })
        })
    }

    fn execute_query_batch<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        operation: &'a str,
        base_req: &'a QueryRequest,
        inputs: Vec<Map<String, Value>>,
    ) -> BoxFuture<'a, NgcResult<PeerBatchQueryResult>> {
        let snap = pinned_snapshot_from_ctx(ctx, &self.snapshot_handle);
        let registry = self.registry_handle.current();
        let op = operation.to_owned();
        let mut req = base_req.clone();
        let ctx_clone = ctx.clone();

        Box::pin(async move {
            if inputs.is_empty() {
                validate_embedding_space_struct(
                    ctx_clone.embedding_space.as_deref(),
                    req.arguments.as_ref(),
                )?;
            } else {
                let base_args_map = req
                    .arguments
                    .as_ref()
                    .map(gap_ngc_sdk::error::prost_struct_to_json_map_strict)
                    .transpose()?
                    .unwrap_or_default();
                for item in &inputs {
                    if let Value::Object(resolved_map) = resolve_peer_placeholders_with_vars(
                        &Value::Object(base_args_map.clone()),
                        item,
                    ) {
                        validate_embedding_space_args_map(
                            ctx_clone.embedding_space.as_deref(),
                            &resolved_map,
                        )?;
                    }
                    validate_embedding_space_args_map(ctx_clone.embedding_space.as_deref(), item)?;
                }
            }
            let Some((uid, canonical_op)) = find_operation_branch(&snap, &op) else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    format!("peer operation `{op}` not found"),
                ));
            };
            check_peer_branch_usable(&snap, uid)?;
            let op_name = canonical_op
                .split_once('.')
                .map_or(canonical_op.as_str(), |(_, n)| n);
            req.operation = op_name.to_owned();
            req.ctx = Some(ctx_clone.forwarded_ctx.clone());
            req.foreach = inputs
                .iter()
                .enumerate()
                .map(|(i, m)| gap_proto::ngc::v1::VariableSet {
                    index: u32::try_from(i).unwrap_or(u32::MAX),
                    values: Some(gap_ngc_sdk::error::json_map_to_prost_struct(m)),
                })
                .collect();

            let scope = CallScope {
                cancel: CancellationToken::new(),
                deadline: deadline_from_forwarded_ctx(ctx_clone.forwarded_ctx.deadline_unix_ms),
                request_id: ctx_clone.request_id,
                tenant_id: ctx_clone.tenant_id,
                traceparent: ctx_clone.traceparent,
                metadata: BTreeMap::new(),
            };
            let stream = registry
                .open_query(&uid, req, scope)
                .await
                .map_err(|e| match e {
                    gap_exec::connector_layer::BranchQueryError::Connector(info) => info,
                    gap_exec::connector_layer::BranchQueryError::Registry(ge) => {
                        NgcErrorInfo::new(NgcErrorCode::Unavailable, ge.message().to_owned())
                    }
                })?;

            let collected = ForeachCollector::new(inputs.len())
                .collect_stream(stream)
                .await?;
            let truncated = collected.is_truncated();
            let upstream_calls = collected.complete.upstream_calls.max(1);
            Ok(PeerBatchQueryResult {
                per_input_rows: collected.slots,
                upstream_calls,
                truncated,
            })
        })
    }

    fn execute_subgraph_query<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<gap_ngc_sdk::connector::BoxStream<QueryResponse>>> {
        let snap = pinned_snapshot_from_ctx(ctx, &self.snapshot_handle);
        let registry = self.registry_handle.current();
        let ctx_clone = ctx.clone();

        Box::pin(async move {
            let Some(ref raw_args) = req.arguments else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "gap.peer.subgraph_query requires arguments.subqueries",
                ));
            };
            let args_map = gap_ngc_sdk::error::prost_struct_to_json_map_strict(raw_args)?;
            let Some(Value::Array(raw_subqueries)) = args_map.get("subqueries") else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "gap.peer.subgraph_query `subqueries` must be a non-empty array",
                ));
            };
            if raw_subqueries.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "gap.peer.subgraph_query `subqueries` must not be empty",
                ));
            }

            let mut parsed_subqueries: Vec<(String, Map<String, Value>)> =
                Vec::with_capacity(raw_subqueries.len());
            for (idx, item) in raw_subqueries.iter().enumerate() {
                let Some(obj) = item.as_object() else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("subqueries[{idx}] must be an object"),
                    ));
                };
                let Some(op_str) = obj
                    .get("operation")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("subqueries[{idx}].operation must be a non-empty string"),
                    ));
                };
                if op_str == gap_ngc_sdk::peer::ANN_PEER_SUBGRAPH_QUERY {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "nested gap.peer.subgraph_query is not allowed",
                    ));
                }
                let sub_args = match obj.get("arguments") {
                    None | Some(Value::Null) => Map::new(),
                    Some(Value::Object(m)) => m.clone(),
                    Some(_) => {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("subqueries[{idx}].arguments must be an object"),
                        ));
                    }
                };
                validate_embedding_space_args_map(ctx_clone.embedding_space.as_deref(), &sub_args)?;
                parsed_subqueries.push((op_str.to_owned(), sub_args));
            }

            let started = Instant::now();
            let futs =
                parsed_subqueries
                    .into_iter()
                    .enumerate()
                    .map(|(idx, (op_str, sub_args))| {
                        let snap_c = Arc::clone(&snap);
                        let reg_c = Arc::clone(&registry);
                        let base_ctx = Some(ctx_clone.forwarded_ctx.clone());
                        let deadline_unix_ms = ctx_clone.forwarded_ctx.deadline_unix_ms;
                        let as_of = req.as_of.clone();
                        let tenant_id = ctx_clone.tenant_id.clone();
                        let request_id = ctx_clone.request_id.clone();
                        let traceparent = ctx_clone.traceparent.clone();
                        async move {
                            let foreach_index = u32::try_from(idx).unwrap_or(u32::MAX);
                            let make_err_chunk = |info: &NgcErrorInfo| -> QueryResponse {
                                QueryResponse {
                                    chunk: Some(gap_proto::ngc::v1::query_response::Chunk::Rows(
                                        gap_proto::ngc::v1::RowSetChunk {
                                            foreach_index,
                                            rows: Vec::new(),
                                            last_for_index: true,
                                            error: Some(gap_ngc_sdk::error::ngc_error_to_proto(
                                                info,
                                            )),
                                        },
                                    )),
                                }
                            };

                            let Some((uid, canonical_op)) = find_operation_branch(&snap_c, &op_str)
                            else {
                                return (
                                    vec![make_err_chunk(&NgcErrorInfo::new(
                                        NgcErrorCode::NotFound,
                                        format!("peer operation `{op_str}` not found"),
                                    ))],
                                    false,
                                    0_u64,
                                    0_u32,
                                );
                            };
                            if let Err(info) = check_peer_branch_usable(&snap_c, uid) {
                                return (vec![make_err_chunk(&info)], false, 0_u64, 0_u32);
                            }
                            let op_name = canonical_op
                                .split_once('.')
                                .map_or(canonical_op.as_str(), |(_, n)| n);
                            let sub_req = QueryRequest {
                                ctx: base_ctx,
                                operation: op_name.to_owned(),
                                arguments: Some(gap_ngc_sdk::error::json_map_to_prost_struct(
                                    &sub_args,
                                )),
                                selection: None,
                                predicate: None,
                                order_by: Vec::new(),
                                page: None,
                                foreach: Vec::new(),
                                as_of,
                            };
                            let scope = CallScope {
                                cancel: CancellationToken::new(),
                                deadline: deadline_from_forwarded_ctx(deadline_unix_ms),
                                request_id,
                                tenant_id,
                                traceparent,
                                metadata: BTreeMap::new(),
                            };
                            let sub_stream = match reg_c.open_query(&uid, sub_req, scope).await {
                                Ok(s) => s,
                                Err(gap_exec::connector_layer::BranchQueryError::Connector(
                                    info,
                                )) => {
                                    return (vec![make_err_chunk(&info)], false, 0_u64, 1_u32);
                                }
                                Err(gap_exec::connector_layer::BranchQueryError::Registry(ge)) => {
                                    let info = NgcErrorInfo::new(
                                        NgcErrorCode::Unavailable,
                                        ge.message().to_owned(),
                                    );
                                    return (vec![make_err_chunk(&info)], false, 0_u64, 0_u32);
                                }
                            };

                            match ForeachCollector::new(1).collect_stream(sub_stream).await {
                                Ok(collected) => {
                                    let truncated = collected.is_truncated();
                                    let upstream_calls = collected.complete.upstream_calls.max(1);
                                    match collected.slots.into_iter().next() {
                                        Some(Ok(rows)) => {
                                            let rows_total =
                                                u64::try_from(rows.len()).unwrap_or(u64::MAX);
                                            let out_chunk = QueryResponse {
                                                chunk: Some(
                                                    gap_proto::ngc::v1::query_response::Chunk::Rows(
                                                        gap_proto::ngc::v1::RowSetChunk {
                                                            foreach_index,
                                                            rows,
                                                            last_for_index: true,
                                                            error: None,
                                                        },
                                                    ),
                                                ),
                                            };
                                            (vec![out_chunk], truncated, rows_total, upstream_calls)
                                        }
                                        Some(Err(info)) => (
                                            vec![make_err_chunk(&info)],
                                            truncated,
                                            0_u64,
                                            upstream_calls,
                                        ),
                                        None => (
                                            vec![make_err_chunk(&NgcErrorInfo::new(
                                                NgcErrorCode::Internal,
                                                "subgraph query collector produced no slot",
                                            ))],
                                            true,
                                            0_u64,
                                            upstream_calls,
                                        ),
                                    }
                                }
                                Err(info) => (vec![make_err_chunk(&info)], false, 0_u64, 1_u32),
                            }
                        }
                    });

            let per_sub = futures_util::future::join_all(futs).await;
            let mut items: Vec<NgcResult<QueryResponse>> = Vec::new();
            let mut any_truncated = false;
            let mut total_rows = 0_u64;
            let mut total_calls = 0_u32;
            for (chunks, trunc, rcount, ucalls) in per_sub {
                if trunc {
                    any_truncated = true;
                }
                total_rows = total_rows.saturating_add(rcount);
                total_calls = total_calls.saturating_add(ucalls);
                for ch in chunks {
                    items.push(Ok(ch));
                }
            }
            items.push(Ok(QueryResponse {
                chunk: Some(gap_proto::ngc::v1::query_response::Chunk::Complete(
                    gap_proto::ngc::v1::Complete {
                        truncated: any_truncated,
                        rows_total: total_rows,
                        upstream_calls: total_calls,
                        latency_us: u32::try_from(started.elapsed().as_micros())
                            .unwrap_or(u32::MAX),
                        next_cursor: String::new(),
                    },
                )),
            }));
            Ok(Box::pin(futures_util::stream::iter(items))
                as gap_ngc_sdk::connector::BoxStream<QueryResponse>)
        })
    }

    fn mutate<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        mut req: MutateRequest,
    ) -> BoxFuture<'a, NgcResult<MutateResponse>> {
        let snap = pinned_snapshot_from_ctx(ctx, &self.snapshot_handle);
        let registry = self.registry_handle.current();
        let op = req.operation.clone();
        let ctx_clone = ctx.clone();

        Box::pin(async move {
            validate_embedding_space_struct(
                ctx_clone.embedding_space.as_deref(),
                req.arguments.as_ref(),
            )?;
            let Some((uid, canonical_op)) = find_operation_branch(&snap, &op) else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    format!("peer mutation `{op}` not found"),
                ));
            };
            check_peer_branch_usable(&snap, uid)?;
            let op_name = canonical_op
                .split_once('.')
                .map_or(canonical_op.as_str(), |(_, n)| n);
            req.operation = op_name.to_owned();
            req.ctx = Some(ctx_clone.forwarded_ctx.clone());
            let scope = CallScope {
                cancel: CancellationToken::new(),
                deadline: deadline_from_forwarded_ctx(ctx_clone.forwarded_ctx.deadline_unix_ms),
                request_id: ctx_clone.request_id,
                tenant_id: ctx_clone.tenant_id,
                traceparent: ctx_clone.traceparent,
                metadata: BTreeMap::new(),
            };
            registry
                .call_mutate(&uid, req, scope)
                .await
                .map_err(|e| match e {
                    gap_exec::connector_layer::BranchQueryError::Connector(info) => info,
                    gap_exec::connector_layer::BranchQueryError::Registry(ge) => {
                        NgcErrorInfo::new(NgcErrorCode::Unavailable, ge.message().to_owned())
                    }
                })
        })
    }

    fn sketch<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        req: SketchRequest,
    ) -> BoxFuture<'a, NgcResult<SketchResponse>> {
        let snap = pinned_snapshot_from_ctx(ctx, &self.snapshot_handle);
        let registry = self.registry_handle.current();
        let profile = self.profile;
        let branch_inputs = self.branch_inputs.clone();
        let peer_parts = self.peer_parts.clone();
        let secret_redactor = Arc::clone(&self.secret_redactor);
        let tenant_id = ctx.tenant_id.clone();
        let request_id = ctx.request_id.clone();
        let deadline_unix_ms = SystemClock.now_timestamp().unix_millis() + 10_000;

        Box::pin(async move {
            if req.bottom_k == 0 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "bottom_k must be >= 1",
                ));
            }
            if req.salt.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "salt must be non-empty",
                ));
            }
            let Some((uid, canonical_op)) = find_operation_branch(&snap, &req.operation) else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    format!("sketch operation `{}` not found", req.operation),
                ));
            };
            check_peer_branch_usable(&snap, uid)?;
            let Some(bd) = snap.branches.get(&uid) else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    "target branch missing from snapshot",
                ));
            };
            let op_name = canonical_op
                .split_once('.')
                .map_or(canonical_op.as_str(), |(_, n)| n);

            let is_peer_branch = bd.protocol == gap_core::snapshot::Protocol::Custom
                && !matches!(
                    bd.endpoint.transport.as_str(),
                    "vector" | "ndc" | "olap" | "surreal"
                )
                && (bd.endpoint.uri.starts_with("http://")
                    || bd.endpoint.uri.starts_with("https://"))
                && bd.capabilities.sketch;
            if is_peer_branch {
                let mut forwarded = req;
                forwarded.operation = remote_op_name(&branch_inputs, uid, op_name);
                return fetch_remote_sketch(
                    &bd.id,
                    &bd.endpoint,
                    forwarded,
                    profile,
                    peer_parts.get(&bd.id),
                    Some(&secret_redactor),
                )
                .await
                .map_err(|e| {
                    NgcErrorInfo::new(
                        NgcErrorCode::Unavailable,
                        secret_redactor.redact_error_message(&e.to_string()),
                    )
                });
            }

            let field_path = if req.field_path.trim().is_empty() {
                "id"
            } else {
                req.field_path.trim()
            };
            let sketch_ctx = JoinSketchContext {
                tenant_id,
                salt: req.salt,
                request_id,
                principal_id: "peer-sketch".to_owned(),
                read_only_scopes: vec!["read:all".to_owned()],
                bottom_k: req.bottom_k,
                sample_size: req.sample_size.max(1),
                deadline_unix_ms,
            };
            compute_local_branch_sketch(&registry, uid, op_name, field_path, &sketch_ctx)
                .await
                .map_err(|e| {
                    NgcErrorInfo::new(
                        NgcErrorCode::Unavailable,
                        secret_redactor.redact_error_message(&e.to_string()),
                    )
                })
        })
    }

    fn build_receipt(
        &self,
        ctx: &InboundPeerContext,
        operation: &str,
        result_hash: &str,
    ) -> Option<GapPeerReceipt> {
        if !self.receipts_enabled {
            return None;
        }
        let snap = pinned_snapshot_from_ctx(ctx, &self.snapshot_handle);
        let peer_spec_hash = hex_encode(&snap.branch_set_hash);
        let peer_policy_version_hex = self.policy_store.as_ref().map_or_else(
            || "0".repeat(64),
            |p| p.pin().policy_version_hex().to_owned(),
        );
        let is_hex64 =
            |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let peer_result_hash = if is_hex64(result_hash) {
            result_hash.to_owned()
        } else {
            hex_encode(&blake3_hash(
                format!("{}:{}:{}", ctx.request_id, operation, result_hash).as_bytes(),
            ))
        };
        let peer_audit_record_hash = hex_encode(&blake3_hash(
            format!(
                "{}:{}:{}:{}",
                ctx.tenant_id, ctx.request_id, operation, peer_result_hash
            )
            .as_bytes(),
        ));
        let unsigned = json!({
            "peer_node_id": self.node_id,
            "peer_spec_hash": peer_spec_hash,
            "peer_policy_version_hex": peer_policy_version_hex,
            "peer_audit_record_hash": peer_audit_record_hash,
            "peer_result_hash": peer_result_hash,
        });
        let signature = self
            .signing_key
            .as_ref()
            .and_then(|sk| sk.sign(unsigned.to_string().as_bytes()).ok())
            .map(|sig| base64_encode(&sig));
        Some(GapPeerReceipt {
            peer_node_id: self.node_id.clone(),
            peer_spec_hash,
            peer_policy_version_hex,
            peer_audit_record_hash,
            peer_result_hash,
            signature,
        })
    }
}

pub(super) fn deadline_from_forwarded_ctx(deadline_unix_ms: i64) -> Instant {
    if deadline_unix_ms <= 0 {
        return Instant::now() + Duration::from_secs(30);
    }
    let now_ms = SystemClock.now_timestamp().unix_millis();
    let rem_ms = deadline_unix_ms.saturating_sub(now_ms);
    if rem_ms <= 0 {
        Instant::now()
    } else {
        Instant::now() + Duration::from_millis(u64::try_from(rem_ms).unwrap_or(30_000))
    }
}

pub(super) fn resolve_peer_placeholders_with_vars(val: &Value, vars: &Map<String, Value>) -> Value {
    match val {
        Value::String(s) if s.starts_with('$') => {
            let var_name = &s[1..];
            vars.get(var_name).cloned().unwrap_or_else(|| val.clone())
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|i| resolve_peer_placeholders_with_vars(i, vars))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), resolve_peer_placeholders_with_vars(v, vars));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub(super) fn check_embedding_space_field(
    val: &Value,
    label: &str,
    expected: Option<&str>,
) -> NgcResult<()> {
    match val {
        Value::Null => Ok(()),
        Value::String(s) => {
            let actual = s.trim();
            if actual.starts_with('$') {
                return Err(NgcErrorInfo::new(
                    if expected.is_some() {
                        NgcErrorCode::PermissionDenied
                    } else {
                        NgcErrorCode::InvalidArgument
                    },
                    format!("unresolved placeholder in {label}"),
                ));
            }
            if let Some(exp) = expected
                && actual != exp
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    format!("embedding space mismatch between header and {label}"),
                ));
            }
            Ok(())
        }
        _ => Err(NgcErrorInfo::new(
            if expected.is_some() {
                NgcErrorCode::PermissionDenied
            } else {
                NgcErrorCode::InvalidArgument
            },
            format!("invalid non-string embedding space in {label}"),
        )),
    }
}

pub(super) fn validate_embedding_space_args_map(
    ctx_space: Option<&str>,
    args: &Map<String, Value>,
) -> NgcResult<()> {
    let expected = ctx_space.map(str::trim).filter(|s| !s.is_empty());
    if let Some(arg_space) = args.get("space") {
        check_embedding_space_field(arg_space, "arguments.space", expected)?;
    }
    if let Some(Value::Object(input_obj)) = args.get("input") {
        if let Some(input_space) = input_obj.get("space") {
            check_embedding_space_field(input_space, "arguments.input.space", expected)?;
        }
        if let Some(Value::Object(orig_obj)) = input_obj.get("originalArguments") {
            if let Some(space_val) = orig_obj.get("space") {
                check_embedding_space_field(
                    space_val,
                    "arguments.input.originalArguments.space",
                    expected,
                )?;
            }
            if let Some(Value::Object(orig_in)) = orig_obj.get("input")
                && let Some(space_val) = orig_in.get("space")
            {
                check_embedding_space_field(
                    space_val,
                    "arguments.input.originalArguments.input.space",
                    expected,
                )?;
            }
        }
        if let Some(tok_val) = input_obj.get("compensationToken") {
            validate_compensation_token_space(
                tok_val,
                "arguments.input.compensationToken",
                expected,
            )?;
        }
    }
    if let Some(Value::Object(orig_obj)) = args.get("originalArguments") {
        if let Some(space_val) = orig_obj.get("space") {
            check_embedding_space_field(space_val, "arguments.originalArguments.space", expected)?;
        }
        if let Some(Value::Object(orig_in)) = orig_obj.get("input")
            && let Some(space_val) = orig_in.get("space")
        {
            check_embedding_space_field(
                space_val,
                "arguments.originalArguments.input.space",
                expected,
            )?;
        }
    }
    if let Some(tok_val) = args.get("compensationToken") {
        validate_compensation_token_space(tok_val, "arguments.compensationToken", expected)?;
    }
    Ok(())
}

pub(super) fn validate_compensation_token_space(
    tok_val: &Value,
    label: &str,
    expected: Option<&str>,
) -> NgcResult<()> {
    match tok_val {
        Value::String(tok) => {
            if let Ok(Value::Object(tok_map)) = serde_json::from_str::<Value>(tok) {
                if let Some(space_val) = tok_map.get("space") {
                    check_embedding_space_field(space_val, &format!("{label}.space"), expected)?;
                }
                if let Some(Value::Object(tok_in)) = tok_map.get("input")
                    && let Some(space_val) = tok_in.get("space")
                {
                    check_embedding_space_field(
                        space_val,
                        &format!("{label}.input.space"),
                        expected,
                    )?;
                }
            }
        }
        Value::Object(tok_map) => {
            if let Some(space_val) = tok_map.get("space") {
                check_embedding_space_field(space_val, &format!("{label}.space"), expected)?;
            }
            if let Some(Value::Object(tok_in)) = tok_map.get("input")
                && let Some(space_val) = tok_in.get("space")
            {
                check_embedding_space_field(space_val, &format!("{label}.input.space"), expected)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn validate_embedding_space_struct(
    ctx_space: Option<&str>,
    raw: Option<&prost_types::Struct>,
) -> NgcResult<()> {
    let Some(st) = raw else {
        return Ok(());
    };
    let map = gap_ngc_sdk::error::prost_struct_to_json_map_strict(st)?;
    validate_embedding_space_args_map(ctx_space, &map)
}

pub(super) fn check_peer_branch_usable(snap: &Snapshot, uid: BranchUid) -> NgcResult<()> {
    let Some(bd) = snap.branches.get(&uid) else {
        return Ok(());
    };
    match bd.status {
        BranchStatus::Quarantined => Err(NgcErrorInfo::new(
            NgcErrorCode::FailedPrecondition,
            format!("branch `{}` is quarantined", bd.id),
        )),
        BranchStatus::Disabled => Err(NgcErrorInfo::new(
            NgcErrorCode::Unavailable,
            format!("branch `{}` is disabled", bd.id),
        )),
        BranchStatus::Active | BranchStatus::Drift => Ok(()),
    }
}

pub(super) fn pinned_snapshot_from_ctx(
    ctx: &InboundPeerContext,
    fallback: &SnapshotHandle,
) -> Arc<Snapshot> {
    ctx.pinned_snapshot
        .as_ref()
        .and_then(|any| any.downcast_ref::<Arc<Snapshot>>().cloned())
        .unwrap_or_else(|| fallback.pin())
}

pub(super) fn resolve_peer_operation<'a>(
    snap: &'a Snapshot,
    op: &str,
) -> Option<(BranchUid, &'a BranchDescriptor, &'a OperationDescriptor)> {
    let mut exact_qualified: Option<(BranchUid, &'a BranchDescriptor, &'a OperationDescriptor)> =
        None;
    let mut exact_name_matches: Vec<(BranchUid, &'a BranchDescriptor, &'a OperationDescriptor)> =
        Vec::new();
    for (&uid, bd) in &snap.branches {
        for od in &bd.operations {
            if od.id.as_str() == op {
                if exact_qualified.is_some() {
                    return None;
                }
                exact_qualified = Some((uid, bd, od));
            } else if od.id.name() == op {
                exact_name_matches.push((uid, bd, od));
            }
        }
    }
    if let Some(hit) = exact_qualified {
        return Some(hit);
    }
    if exact_name_matches.len() == 1 {
        return Some(exact_name_matches[0]);
    }
    if exact_name_matches.len() > 1 {
        return None;
    }

    let mut sanitized_matches: Vec<(BranchUid, &'a BranchDescriptor, &'a OperationDescriptor)> =
        Vec::new();
    for (&uid, bd) in &snap.branches {
        for od in &bd.operations {
            if od.id.as_str().replace('.', "_") == op {
                sanitized_matches.push((uid, bd, od));
            }
        }
    }
    if sanitized_matches.len() == 1 {
        return Some(sanitized_matches[0]);
    }
    None
}

pub(super) fn find_operation_branch(snap: &Snapshot, op: &str) -> Option<(BranchUid, String)> {
    resolve_peer_operation(snap, op).map(|(uid, _, od)| (uid, od.id.as_str().to_owned()))
}

pub(super) fn lookup_branch_op_field<'a>(
    snapshot: &'a Snapshot,
    bd: &BranchDescriptor,
    od: &OperationDescriptor,
) -> Option<&'a apollo_compiler::ast::FieldDefinition> {
    let root_ty = match od.kind {
        OpKind::Query => snapshot
            .schema
            .schema_definition
            .query
            .as_ref()
            .map_or("Query", |n| n.as_str()),
        OpKind::Mutation => snapshot
            .schema
            .schema_definition
            .mutation
            .as_ref()
            .map_or("Mutation", |n| n.as_str()),
        OpKind::Subscription => snapshot
            .schema
            .schema_definition
            .subscription
            .as_ref()
            .map_or("Subscription", |n| n.as_str()),
        OpKind::Task => return None,
    };
    let obj = snapshot.schema.get_object(root_ty)?;
    let underscored = format!("{}_{}", bd.id.as_str(), od.id.name());
    if let Some(fd) = obj.fields.get(underscored.as_str())
        && snapshot
            .ownership
            .owner(&FieldCoordinate::new(root_ty, underscored.as_str()))
            .is_none_or(|uid| uid == bd.uid)
    {
        return Some(fd);
    }
    if let Some(fd) = obj.fields.get(od.id.name())
        && snapshot
            .ownership
            .owner(&FieldCoordinate::new(root_ty, od.id.name()))
            .is_none_or(|uid| uid == bd.uid)
    {
        return Some(fd);
    }
    None
}

pub(super) fn resolve_peer_schema_field<'a>(
    snap: &'a Snapshot,
    op_str: &str,
    matched_branch: Option<&BranchDescriptor>,
    matched_op: Option<&OperationDescriptor>,
) -> Option<(&'a str, String, &'a apollo_compiler::ast::FieldDefinition)> {
    let query_ty = snap
        .schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |n| n.as_str());
    let mutation_ty = snap
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());
    let subscription_ty = snap
        .schema
        .schema_definition
        .subscription
        .as_ref()
        .map_or("Subscription", |n| n.as_str());
    if let (Some(bd), Some(od)) = (matched_branch, matched_op) {
        let root_ty = match od.kind {
            OpKind::Query => query_ty,
            OpKind::Mutation => mutation_ty,
            OpKind::Subscription => subscription_ty,
            OpKind::Task => return None,
        };
        if let Some(obj) = snap.schema.get_object(root_ty) {
            let underscored = format!("{}_{}", bd.id.as_str(), od.id.name());
            if let Some(fd) = obj.fields.get(underscored.as_str())
                && snap
                    .ownership
                    .owner(&FieldCoordinate::new(root_ty, underscored.as_str()))
                    .is_none_or(|uid| uid == bd.uid)
            {
                return Some((root_ty, underscored, fd));
            }
            if let Some(fd) = obj.fields.get(od.id.name())
                && snap
                    .ownership
                    .owner(&FieldCoordinate::new(root_ty, od.id.name()))
                    .is_none_or(|uid| uid == bd.uid)
            {
                return Some((root_ty, od.id.name().to_owned(), fd));
            }
        }
    }
    let trimmed = op_str.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ty_part, field_part)) = trimmed.split_once('.') {
        for root_ty in [query_ty, mutation_ty, subscription_ty] {
            if ty_part == root_ty
                && let Some(obj) = snap.schema.get_object(root_ty)
                && let Some(fd) = obj.fields.get(field_part)
            {
                return Some((root_ty, field_part.to_owned(), fd));
            }
        }
    }
    for root_ty in [query_ty, mutation_ty, subscription_ty] {
        if let Some(obj) = snap.schema.get_object(root_ty)
            && let Some(fd) = obj.fields.get(trimmed)
        {
            return Some((root_ty, trimmed.to_owned(), fd));
        }
    }
    None
}

/// Builds the inbound `/gap/ngc/v1/*` handler wired to local [`NgcPeerService`] (`FED-002`, `FED-008`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_peer_inbound_handler(
    cfg: &GapConfig,
    snapshot_handle: Arc<SnapshotHandle>,
    registry: Arc<ConnectorRegistry>,
    policy_store: Option<Arc<PolicyStore>>,
    signing_key: Option<Ed25519SigningKey>,
    verifying_key: Option<gap_sec::crypto::Ed25519VerifyingKey>,
    replay_guard: Arc<ApprovalReplayGuard>,
    audit_sequencer: Option<Arc<dyn AuditSequencerHook>>,
    decision_logger: Option<Arc<dyn DecisionLogger>>,
    branch_inputs: Vec<BranchInput>,
) -> Arc<dyn PeerInboundHandler> {
    build_peer_inbound_handler_with_parts(
        cfg,
        snapshot_handle,
        Arc::new(ConnectorRegistryHandle::new(registry)),
        policy_store,
        signing_key,
        verifying_key,
        replay_guard,
        audit_sequencer,
        decision_logger,
        branch_inputs,
        BTreeMap::new(),
        Arc::new(gap_sec::vault::Redactor::new()),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_peer_inbound_handler_with_parts(
    cfg: &GapConfig,
    snapshot_handle: Arc<SnapshotHandle>,
    registry_handle: Arc<ConnectorRegistryHandle>,
    policy_store: Option<Arc<PolicyStore>>,
    signing_key: Option<Ed25519SigningKey>,
    verifying_key: Option<gap_sec::crypto::Ed25519VerifyingKey>,
    replay_guard: Arc<ApprovalReplayGuard>,
    audit_sequencer: Option<Arc<dyn AuditSequencerHook>>,
    decision_logger: Option<Arc<dyn DecisionLogger>>,
    branch_inputs: Vec<BranchInput>,
    peer_parts: BTreeMap<BranchId, PeerConnectorParts>,
    secret_redactor: Arc<gap_sec::vault::Redactor>,
) -> Arc<dyn PeerInboundHandler> {
    let mut peer_cfg = NgcPeerConfig::from_core(&cfg.federation, &cfg.limits);
    peer_cfg.allow_insecure_no_auth = cfg.profile == Profile::Dev
        && cfg.auth.allow_anonymous
        && !cfg.federation.mtls.require_client_cert;
    let backend = Arc::new(ServerPeerBackend {
        node_id: cfg.federation.node_id.clone(),
        snapshot_handle: Arc::clone(&snapshot_handle),
        registry_handle,
        signing_key,
        policy_store: policy_store.clone(),
        receipts_enabled: cfg.audit.receipts_enabled,
        profile: cfg.profile,
        branch_inputs,
        peer_parts,
        secret_redactor,
    });
    let verifier = Arc::new(ServerPeerIdentityVerifier { cfg: cfg.clone() });
    let authorizer = Arc::new(ServerPeerPolicyAuthorizer {
        snapshot_handle,
        policy_store,
        profile: cfg.profile,
        decision_logger,
        verifying_key,
        replay_guard,
    });
    let receipt_hook = Arc::new(ServerPeerReceiptHook {
        sequencer: audit_sequencer,
    });
    let service =
        NgcPeerService::with_components(peer_cfg, backend, verifier, authorizer, receipt_hook);
    let core = service.into_server_core(SdkServerConfig::default());
    let router = NgcPeerService::http_router(Arc::clone(&core));
    let mut handler = ServerPeerInboundHandler::new(router, cfg.federation.inbound_enabled);
    if cfg.federation.inbound_enabled {
        let grpc_svc = NgcPeerService::grpc_service(core).into_server();
        let grpc_router = axum::Router::new().route(
            "/gap.ngc.v1.Connector/{*rpc}",
            axum::routing::any(move |req: Request<Body>| {
                let svc = grpc_svc.clone();
                async move {
                    match svc.oneshot(req).await {
                        Ok(resp) => resp.map(Body::new),
                        Err(never) => match never {},
                    }
                }
            }),
        );
        handler = handler.with_grpc_router(grpc_router);
    }
    Arc::new(handler)
}
