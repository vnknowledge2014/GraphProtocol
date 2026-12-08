//! Startup join sketch verification and background branch drift monitoring.

use super::*;

pub(super) struct CachedSketchClient {
    pub(super) responses: BTreeMap<
        (BranchUid, String, String),
        Result<SketchResponse, gap_ingest::gates::join_verify::JoinVerifyError>,
    >,
}

impl SketchClient for CachedSketchClient {
    fn sketch(
        &self,
        branch_uid: BranchUid,
        request: SketchRequest,
    ) -> Result<SketchResponse, gap_ingest::gates::join_verify::JoinVerifyError> {
        let key = (branch_uid, request.operation, request.field_path);
        self.responses.get(&key).cloned().unwrap_or_else(|| {
            Err(
                gap_ingest::gates::join_verify::JoinVerifyError::SketchTransport(
                    "branch sketch response not cached".to_owned(),
                ),
            )
        })
    }
}

#[cfg(not(feature = "adapter-peer"))]
#[allow(clippy::unused_async)]
pub(super) async fn fetch_remote_sketch(
    _branch_id: &BranchId,
    _ep: &gap_core::snapshot::Endpoint,
    _request: SketchRequest,
    _profile: Profile,
    _peer_parts: Option<&PeerConnectorParts>,
    _default_redactor: Option<&Arc<gap_sec::vault::Redactor>>,
) -> Result<SketchResponse, gap_ingest::gates::join_verify::JoinVerifyError> {
    Err(
        gap_ingest::gates::join_verify::JoinVerifyError::SketchTransport(
            "remote peer sketch requires `gap-server` feature `adapter-peer` (`FED-014`)"
                .to_owned(),
        ),
    )
}

#[cfg(feature = "adapter-peer")]
pub(super) async fn fetch_remote_sketch(
    branch_id: &BranchId,
    ep: &gap_core::snapshot::Endpoint,
    request: SketchRequest,
    profile: Profile,
    peer_parts: Option<&PeerConnectorParts>,
    default_redactor: Option<&Arc<gap_sec::vault::Redactor>>,
) -> Result<SketchResponse, gap_ingest::gates::join_verify::JoinVerifyError> {
    use gap_ingest::gates::join_verify::JoinVerifyError;
    if !ep.uri.starts_with("http://") && !ep.uri.starts_with("https://") {
        return Err(JoinVerifyError::SketchTransport(
            "non-network branch endpoint cannot serve Sketch".to_owned(),
        ));
    }
    let (pcfg, redactor, token_exchanger, tls_cfg) = match peer_parts {
        Some((cfg, red, ex, tls)) => (cfg.clone(), Arc::clone(red), ex.clone(), tls.clone()),
        None => {
            let mut fallback =
                PeerConnectorConfig::new(branch_id.as_str(), "gap-server", ep.uri.clone());
            fallback.allow_insecure = profile != Profile::Prod;
            (
                fallback,
                default_redactor
                    .cloned()
                    .unwrap_or_else(|| Arc::new(gap_sec::vault::Redactor::new())),
                None,
                None,
            )
        }
    };
    let timeout = pcfg.request_timeout.min(Duration::from_secs(10));
    let scope = CallScope::for_test(Instant::now() + timeout);
    let mut metadata = BTreeMap::new();
    if let Some(ref ctx) = request.ctx {
        if !ctx.tenant_id.trim().is_empty() {
            metadata.insert("x-gap-tenant".to_owned(), ctx.tenant_id.clone());
        }
        if !ctx.request_id.trim().is_empty() {
            metadata.insert("x-request-id".to_owned(), ctx.request_id.clone());
        }
    }
    if pcfg.needs_end_user_delegation
        && let (Some(exchanger), Some(resource)) =
            (token_exchanger.as_ref(), pcfg.resource_indicator.as_deref())
    {
        let tenant = request
            .ctx
            .as_ref()
            .and_then(|c| TenantId::new(&c.tenant_id).ok())
            .unwrap_or_else(TenantId::default_tenant);
        let service_principal = Principal::new("gap-sketch-client", PrincipalKind::Service, tenant);
        let exchanged = exchanger
            .exchange_for_peer(&service_principal, resource, &pcfg.delegated_scopes, &scope)
            .await
            .map_err(|e| {
                JoinVerifyError::SketchTransport(redactor.redact_error_message(e.message()))
            })?;
        metadata.insert(
            "authorization".to_owned(),
            format!("Bearer {}", exchanged.access_token.expose_secret()),
        );
    }

    if ep.transport.eq_ignore_ascii_case("grpc") {
        let channel =
            connect_pinned_grpc_channel(&pcfg, &ep.uri, tls_cfg.as_ref(), &redactor, timeout)
                .await
                .map_err(JoinVerifyError::SketchTransport)?;
        let client = GrpcClient::from_channel(channel);
        return tokio::time::timeout(timeout, client.sketch_with_metadata(request, &metadata))
            .await
            .map_err(|_| JoinVerifyError::SketchTransport("gRPC sketch call timed out".to_owned()))?
            .map_err(|e| {
                JoinVerifyError::SketchTransport(redactor.redact_error_message(e.message()))
            });
    }
    let mut transport = HttpPeerTransport::from_config_with_redactor(&pcfg, Arc::clone(&redactor))
        .map_err(|e| {
            JoinVerifyError::SketchTransport(redactor.redact_error_message(e.message()))
        })?;
    if let Some(ref tls) = tls_cfg {
        transport = transport.with_tls_config(tls.clone());
    }
    transport
        .sketch(request, metadata, &scope)
        .await
        .map_err(|e| JoinVerifyError::SketchTransport(redactor.redact_error_message(e.message())))
}

pub(super) async fn compute_local_branch_sketch(
    registry: &ConnectorRegistry,
    branch_uid: BranchUid,
    operation: &str,
    field_path: &str,
    sketch_ctx: &JoinSketchContext,
) -> Result<SketchResponse, gap_ingest::gates::join_verify::JoinVerifyError> {
    use gap_ingest::gates::join_verify::JoinVerifyError;

    let cap = sketch_ctx.sample_size.clamp(1, 100_000) as usize;
    let k = sketch_ctx.bottom_k.max(1) as usize;
    let query_req = QueryRequest {
        ctx: Some(gap_proto::ngc::v1::CallContext {
            request_id: "startup-sketch".to_owned(),
            tenant_id: sketch_ctx.tenant_id.clone(),
            remaining_cost_units: 1000,
            ..gap_proto::ngc::v1::CallContext::default()
        }),
        operation: operation.to_owned(),
        arguments: None,
        foreach: Vec::new(),
        selection: None,
        predicate: None,
        order_by: Vec::new(),
        page: Some(gap_proto::ngc::v1::Page {
            limit: u32::try_from(cap.saturating_add(1)).unwrap_or(u32::MAX),
            cursor: String::new(),
            offset: 0,
        }),
        as_of: String::new(),
    };
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    scope.tenant_id = sketch_ctx.tenant_id.clone();
    scope.request_id = "startup-sketch".to_owned();

    let mut stream = match registry
        .open_query(&branch_uid, query_req.clone(), scope.clone())
        .await
    {
        Ok(s) => s,
        Err(gap_exec::connector_layer::BranchQueryError::Connector(err))
            if err.code == NgcErrorCode::InvalidArgument
                && err.message().contains("pagination") =>
        {
            let mut unpaginated_req = query_req;
            unpaginated_req.page = None;
            registry
                .open_query(&branch_uid, unpaginated_req, scope)
                .await
                .map_err(|e| {
                    JoinVerifyError::SketchTransport(format!(
                        "local sketch open_query failed: {e:?}"
                    ))
                })?
        }
        Err(err) => {
            return Err(JoinVerifyError::SketchTransport(format!(
                "local sketch open_query failed: {err:?}"
            )));
        }
    };

    let mut raw_rows: Vec<prost_types::Struct> = Vec::new();
    let mut collector = ForeachCollector::new(1);
    let mut saw_rows_chunk = false;
    let mut hit_cap = false;
    let mut complete_truncated = false;
    while let Some(item) = stream.next().await {
        let resp = item.map_err(|e| JoinVerifyError::SketchTransport(e.message().to_owned()))?;
        match resp.chunk {
            Some(gap_proto::ngc::v1::query_response::Chunk::Rows(chunk)) => {
                saw_rows_chunk = true;
                collector
                    .observe_chunk(&chunk)
                    .map_err(|e| JoinVerifyError::SketchTransport(e.to_string()))?;
                if let Some(ref proto_err) = chunk.error {
                    return Err(JoinVerifyError::SketchTransport(proto_err.message.clone()));
                }
                raw_rows.extend(chunk.rows);
                if raw_rows.len() > cap {
                    hit_cap = true;
                    break;
                }
            }
            Some(gap_proto::ngc::v1::query_response::Chunk::Complete(comp)) => {
                if comp.truncated {
                    complete_truncated = true;
                }
                collector
                    .observe_complete(comp)
                    .map_err(|e| JoinVerifyError::SketchTransport(e.to_string()))?;
            }
            None => {}
        }
    }
    let stream_truncated = if hit_cap {
        true
    } else if saw_rows_chunk {
        let (comp, saw_complete) = collector
            .finish_validation()
            .map_err(|e| JoinVerifyError::SketchTransport(e.to_string()))?;
        comp.truncated || !saw_complete
    } else {
        complete_truncated || !collector.saw_complete()
    };

    let exact = !stream_truncated && raw_rows.len() <= cap;
    let mut sample_count: u32 = 0;
    let mut null_count: u32 = 0;
    let mut all_hashes: BTreeSet<u64> = BTreeSet::new();
    let mut value_kind = "other".to_owned();

    for row in raw_rows.iter().take(cap) {
        sample_count = sample_count.saturating_add(1);
        let Some(val) = lookup_prost_field(row, field_path) else {
            null_count = null_count.saturating_add(1);
            continue;
        };
        use prost_types::value::Kind;
        let canonical = match &val.kind {
            None | Some(Kind::NullValue(_)) => {
                null_count = null_count.saturating_add(1);
                continue;
            }
            Some(Kind::BoolValue(b)) => {
                value_kind = "other".to_owned();
                b.to_string()
            }
            Some(Kind::NumberValue(f)) => {
                if f.fract() == 0.0 && *f >= i64::MIN as f64 && *f <= i64::MAX as f64 {
                    value_kind = "integer".to_owned();
                    format!("{}", *f as i64)
                } else {
                    value_kind = "float".to_owned();
                    let norm = if *f == 0.0 { 0.0 } else { *f };
                    format!("{norm}")
                }
            }
            Some(Kind::StringValue(s)) => {
                value_kind = "string".to_owned();
                s.clone()
            }
            Some(Kind::StructValue(_)) | Some(Kind::ListValue(_)) => {
                value_kind = "other".to_owned();
                format!("{val:?}")
            }
        };
        let mut h = blake3::Hasher::new();
        h.update(&sketch_ctx.salt);
        h.update(canonical.as_bytes());
        let b = h.finalize();
        let bytes = b.as_bytes();
        let hash_u64 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        all_hashes.insert(hash_u64);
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

pub(super) fn lookup_prost_field<'a>(
    st: &'a prost_types::Struct,
    field_path: &str,
) -> Option<&'a prost_types::Value> {
    let mut parts = field_path.split('.');
    let first = parts.next()?;
    let mut cur = st.fields.get(first)?;
    for seg in parts {
        match &cur.kind {
            Some(prost_types::value::Kind::StructValue(inner)) => {
                cur = inner.fields.get(seg)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

pub(super) fn operation_matches_join_target(
    op: &gap_core::snapshot::OperationDescriptor,
    branch_id: &BranchId,
    target_op: &str,
) -> bool {
    op.id.as_str() == target_op
        || op.id.name() == target_op
        || format!("{}_{}", branch_id.as_str(), op.id.name()) == target_op
        || op.id.as_str().replace('.', "_") == target_op
}

pub(super) fn resolve_join_target_op_id(snap: &Snapshot, target_op: &str) -> Option<OperationId> {
    for bd in snap.branches.values() {
        if let Some(op) = bd
            .operations
            .iter()
            .find(|o| operation_matches_join_target(o, &bd.id, target_op))
        {
            return Some(op.id.clone());
        }
    }
    OperationId::new(target_op).ok()
}

pub(super) fn remote_op_name(
    branch_inputs: &[BranchInput],
    uid: BranchUid,
    local_name: &str,
) -> String {
    for bi in branch_inputs {
        if bi.uid == uid {
            for op in &bi.description.operations {
                if op.name == local_name || local_name.ends_with(&format!("_{}", op.name)) {
                    if let Some(remote) = op.annotations.get("gap.peer.remote_operation") {
                        return remote.clone();
                    }
                    return op.name.clone();
                }
            }
        }
    }
    local_name.to_owned()
}

pub(super) fn resolve_lhs_root_op(
    snap: &Snapshot,
    lhs: &gap_core::snapshot::BranchDescriptor,
    source_type: &str,
    fallback_field: &str,
) -> String {
    let query_name = snap
        .schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |n| n.as_str());
    if let Some(apollo_compiler::schema::ExtendedType::Object(qobj)) =
        snap.schema.types.get(query_name)
    {
        for (fname, fdef) in &qobj.fields {
            let coord = gap_core::snapshot::FieldCoordinate::new(query_name, fname.as_str());
            if snap.ownership.owner(&coord) == Some(lhs.uid)
                && fdef.ty.inner_named_type().as_str() == source_type
            {
                return fname.as_str().to_owned();
            }
        }
    }
    lhs.operations
        .iter()
        .find(|o| o.kind == gap_core::snapshot::OpKind::Query)
        .map_or_else(|| fallback_field.to_owned(), |o| o.id.name().to_owned())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn fetch_branch_sketch(
    bd: &gap_core::snapshot::BranchDescriptor,
    registry: &ConnectorRegistry,
    branch_inputs: &[BranchInput],
    local_op: &str,
    field_path: &str,
    sketch_ctx: &JoinSketchContext,
    profile: Profile,
    peer_parts: Option<&PeerConnectorParts>,
    default_redactor: Option<&Arc<gap_sec::vault::Redactor>>,
) -> Result<SketchResponse, gap_ingest::gates::join_verify::JoinVerifyError> {
    let is_peer_branch = bd.protocol == gap_core::snapshot::Protocol::Custom
        && !matches!(
            bd.endpoint.transport.as_str(),
            "vector" | "ndc" | "olap" | "surreal"
        )
        && (bd.endpoint.uri.starts_with("http://") || bd.endpoint.uri.starts_with("https://"))
        && bd.capabilities.sketch;
    if is_peer_branch {
        let req_id = if sketch_ctx.request_id.trim().is_empty() {
            "startup-sketch".to_owned()
        } else {
            sketch_ctx.request_id.clone()
        };
        let req = SketchRequest {
            ctx: Some(gap_proto::ngc::v1::CallContext {
                request_id: req_id,
                tenant_id: sketch_ctx.tenant_id.clone(),
                remaining_cost_units: 1,
                ..gap_proto::ngc::v1::CallContext::default()
            }),
            operation: remote_op_name(branch_inputs, bd.uid, local_op),
            field_path: field_path.to_owned(),
            arguments: None,
            bottom_k: sketch_ctx.bottom_k,
            sample_size: sketch_ctx.sample_size,
            salt: sketch_ctx.salt.clone(),
        };
        fetch_remote_sketch(
            &bd.id,
            &bd.endpoint,
            req,
            profile,
            peer_parts,
            default_redactor,
        )
        .await
    } else {
        compute_local_branch_sketch(registry, bd.uid, local_op, field_path, sketch_ctx).await
    }
}

/// Runs startup `Sketch` `G4` verification for any `@join(..., status: PROPOSED)` directives on peer
/// branches (`FED-006`). Failures log warnings without blocking server startup.
pub async fn verify_proposed_peer_joins_at_startup(
    snapshot: &Snapshot,
    registry: &Arc<ConnectorRegistry>,
    proposal_service: &Arc<ProposalService>,
    branch_inputs: &[BranchInput],
    pending_joins: &[ComposedJoinDirective],
    tenant_salt: [u8; 32],
    profile: Profile,
) {
    verify_proposed_peer_joins_at_startup_with_config(
        None,
        snapshot,
        registry,
        proposal_service,
        branch_inputs,
        pending_joins,
        tenant_salt,
        profile,
    )
    .await;
}

/// Runs startup `Sketch` `G4` verification with optional [`ServerFile`] peer config (`FED-006`, `FED-008`, `SEC-075`).
#[allow(clippy::too_many_arguments)]
pub async fn verify_proposed_peer_joins_at_startup_with_config(
    server_file: Option<&ServerFile>,
    snapshot: &Snapshot,
    registry: &Arc<ConnectorRegistry>,
    proposal_service: &Arc<ProposalService>,
    branch_inputs: &[BranchInput],
    pending_joins: &[ComposedJoinDirective],
    tenant_salt: [u8; 32],
    profile: Profile,
) {
    let default_redactor = server_file.map(|sf| Arc::clone(sf.secret_redactor()));
    let peer_parts = server_file
        .map(|sf| build_peer_connector_parts_map(sf, snapshot))
        .unwrap_or_default();
    let sketch_ctx = JoinSketchContext {
        tenant_id: snapshot.tenant_id.as_str().to_owned(),
        salt: tenant_salt.to_vec(),
        ..JoinSketchContext::default()
    };
    let thresholds = G4Thresholds::default();
    let tenant_scope = snapshot.tenant_id.scope();
    let shadow_id = format!("shadow-{}", snapshot.generation);

    for pending in pending_joins {
        let Some(lhs) = snapshot.branches.get(&pending.source_branch) else {
            continue;
        };
        let rhs_match = snapshot.branches.values().find_map(|bd| {
            bd.operations
                .iter()
                .find(|op| operation_matches_join_target(op, &bd.id, &pending.target_op))
                .map(|op| (bd, op))
        });
        let Some((rhs, rhs_op)) = rhs_match else {
            continue;
        };
        if !rhs.capabilities.sketch && rhs.protocol == gap_core::snapshot::Protocol::Custom {
            continue;
        }
        let lhs_op = resolve_lhs_root_op(snapshot, lhs, &pending.source_type, &pending.field_name);
        let rhs_op_name = rhs_op.id.name().to_owned();
        let keys_pairs: Vec<(String, String)> = pending
            .keys
            .iter()
            .map(|kp| (kp.source_field.clone(), kp.target_argument.clone()))
            .collect();
        let cardinality = match pending.cardinality {
            gap_core::joingraph::JoinCardinality::OneToOne => {
                gap_ingest::cisg::JoinCardinality::OneToOne
            }
            gap_core::joingraph::JoinCardinality::OneToMany => {
                gap_ingest::cisg::JoinCardinality::OneToMany
            }
            gap_core::joingraph::JoinCardinality::ManyToOne => {
                gap_ingest::cisg::JoinCardinality::ManyToOne
            }
            gap_core::joingraph::JoinCardinality::ManyToMany => {
                gap_ingest::cisg::JoinCardinality::OneToMany
            }
        };
        let req = PeerJoinVerificationRequest {
            lhs_branch_uid: lhs.uid,
            lhs_branch_id: lhs.id.clone(),
            lhs_operation: lhs_op.clone(),
            lhs_trust: lhs.trust,
            rhs_branch_uid: rhs.uid,
            rhs_branch_id: rhs.id.clone(),
            rhs_operation: rhs_op_name.clone(),
            rhs_trust: rhs.trust,
            rhs_location: rhs.endpoint.uri.clone(),
            lhs_declared_unique: true,
            rhs_declared_unique: true,
            rhs_supports_batch: rhs.capabilities.foreach_batch,
            candidate_sdl: gap_ingest::extractors::graphql::ExtractedSdlJoin {
                source_type: pending.source_type.clone(),
                field_name: pending.field_name.clone(),
                target_op: rhs_op.id.as_str().to_owned(),
                keys: keys_pairs.clone(),
                cardinality,
                declared_status: pending.declared_status.clone(),
                forced_status: "PROPOSED",
                evidence: gap_ingest::cisg::JoinEvidence::Declared,
            },
        };

        let mut responses = BTreeMap::new();
        for (lhs_key, rhs_key) in &keys_pairs {
            let lhs_res = fetch_branch_sketch(
                lhs,
                registry,
                branch_inputs,
                &lhs_op,
                lhs_key,
                &sketch_ctx,
                profile,
                peer_parts.get(&lhs.id),
                default_redactor.as_ref(),
            )
            .await;
            responses.insert((lhs.uid, lhs_op.clone(), lhs_key.clone()), lhs_res);

            let rhs_res = fetch_branch_sketch(
                rhs,
                registry,
                branch_inputs,
                &rhs_op_name,
                rhs_key,
                &sketch_ctx,
                profile,
                peer_parts.get(&rhs.id),
                default_redactor.as_ref(),
            )
            .await;
            responses.insert((rhs.uid, rhs_op_name.clone(), rhs_key.clone()), rhs_res);
        }

        let client = CachedSketchClient { responses };
        let rhs_spec_hex = hex_encode(&rhs.spec_hash);
        // `ING-003`: T2 sources must not transition `PROPOSED -> EXTRACTING` without an explicit
        // `admin:ingest` caller, so startup staging stops at `PROPOSED` for `T2` RHS branches.
        let pctx = (rhs.trust != TrustTier::T2).then_some(PeerJoinProposalContext {
            service: proposal_service,
            tenant: &tenant_scope,
            actor: "system:startup-join-verifier",
            admin_caller: None,
            shadow_snapshot_id: &shadow_id,
            spec_hash: &rhs_spec_hex,
        });

        match verify_peer_join_with_sketch(&sketch_ctx, &req, &thresholds, &client, pctx) {
            Ok(outcome) => {
                if outcome.proposal_id.is_none() {
                    let loc_digest = blake3_hash(rhs.endpoint.uri.as_bytes());
                    let loc_hex = hex_encode(&loc_digest[..8]);
                    let join_location = format!(
                        "join://federated-join/{}/{}/{}/{}/{}?loc={loc_hex}",
                        lhs.id, pending.source_type, pending.field_name, rhs.id, rhs_op_name
                    );
                    let containment = outcome.g4.containment.map_or(0.0, |c| c.containment);
                    let g4_label = match outcome.g4.status {
                        JoinVerificationStatus::Verified => "verified",
                        JoinVerificationStatus::Proposed => "proposed",
                        JoinVerificationStatus::Rejected => "rejected",
                        JoinVerificationStatus::Canary => "canary",
                        JoinVerificationStatus::Active => "active",
                        JoinVerificationStatus::Quarantined => "quarantined",
                        JoinVerificationStatus::Deprecated => "deprecated",
                    };
                    let notes = format!(
                        "federated @join {}.{} -> {} (g4={g4_label}, containment={containment:.4})",
                        pending.source_type, pending.field_name, rhs_op.id
                    );
                    let propose_res = proposal_service.propose_source(
                        &tenant_scope,
                        "system:startup-join-verifier",
                        ProposeSourceInput {
                            kind: gap_core::snapshot::Protocol::Custom,
                            location: join_location,
                            branch: Some(rhs.id.clone()),
                            trust: rhs.trust,
                            notes: Some(notes),
                        },
                    );
                    match propose_res {
                        Ok(prop) => {
                            if outcome.g4.status == JoinVerificationStatus::Rejected
                                && rhs.trust != TrustTier::T2
                            {
                                let reason = format!(
                                    "sketch G4 rejected federated @join {}.{} -> {} ({})",
                                    pending.source_type,
                                    pending.field_name,
                                    rhs_op.id,
                                    outcome
                                        .g4
                                        .reasons
                                        .first()
                                        .map_or("verification failed", String::as_str)
                                );
                                if let Err(err) =
                                    proposal_service.begin_extracting(&tenant_scope, None, prop.id)
                                {
                                    tracing::warn!(
                                        proposal_id = %prop.id,
                                        error = %err,
                                        "failed to transition rejected startup @join proposal to EXTRACTING"
                                    );
                                } else if let Err(err) = proposal_service.fail_proposal(
                                    &tenant_scope,
                                    "system:startup-join-verifier",
                                    prop.id,
                                    &reason,
                                    None,
                                ) {
                                    tracing::warn!(
                                        proposal_id = %prop.id,
                                        error = %err,
                                        "failed to record FAILED status for rejected startup @join proposal"
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                lhs = %lhs.id,
                                rhs = %rhs.id,
                                error = %err,
                                "failed to stage startup @join proposal in ProposalService"
                            );
                        }
                    }
                }
                tracing::info!(
                    lhs = %lhs.id,
                    rhs = %rhs.id,
                    g4_status = ?outcome.g4.status,
                    "startup peer @join Sketch G4 verification completed"
                );
            }
            Err(err) => {
                tracing::warn!(
                    lhs = %lhs.id,
                    rhs = %rhs.id,
                    error = %err,
                    "startup peer @join Sketch G4 verification failed closed (`FED-006`)"
                );
            }
        }
    }
}

pub(super) struct CachedDriftPoller {
    pub(super) responses: BTreeMap<BranchUid, Result<DescribeResponse, DriftError>>,
}

impl DescribePoller for CachedDriftPoller {
    fn describe(
        &self,
        branch_uid: BranchUid,
        _request: DescribeRequest,
    ) -> Result<DescribeResponse, DriftError> {
        self.responses.get(&branch_uid).cloned().unwrap_or_else(|| {
            Err(DriftError::PollTransport(
                "branch not polled in cycle".to_owned(),
            ))
        })
    }
}

#[cfg(feature = "adapter-peer")]
pub(super) fn normalize_polled_peer_description(
    desc: &mut gap_proto::ngc::v1::ConnectorDescription,
    pcfg: &PeerConnectorConfig,
    clear_remote_op: bool,
) -> Result<(), DriftError> {
    for op in &mut desc.operations {
        let raw_name = op.name.clone();
        op.annotations.remove(gap_ngc_peer::ANN_PEER_NODE_ID);
        op.annotations.remove(gap_ngc_peer::ANN_PEER_BRANCH_ID);
        op.annotations.remove(gap_ngc_peer::ANN_PEER_SPEC_HASH);
        op.annotations.remove(gap_ngc_peer::ANN_PEER_DESC_HASH);
        if clear_remote_op {
            op.annotations.remove(gap_ngc_peer::ANN_PEER_REMOTE_OP);
        }
        if raw_name.contains('.') {
            if raw_name.split('.').any(|seg| {
                seg.is_empty()
                    || seg.starts_with("__")
                    || !seg.bytes().enumerate().all(|(idx, b)| {
                        if idx == 0 {
                            b.is_ascii_alphabetic() || b == b'_'
                        } else {
                            b.is_ascii_alphanumeric() || b == b'_'
                        }
                    })
            }) {
                return Err(DriftError::PollTransport(format!(
                    "peer operation `{raw_name}` is not a valid identifier"
                )));
            }
            op.annotations.insert(
                gap_ngc_peer::ANN_PEER_REMOTE_OP.to_owned(),
                raw_name.clone(),
            );
            op.name = raw_name.replace('.', "_");
        }
    }
    let remote_node_id = pcfg
        .remote_node_id
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| (!desc.connector_id.is_empty()).then(|| desc.connector_id.clone()))
        .unwrap_or_else(|| pcfg.connector_id.clone());
    let peer_branch = pcfg.peer_branch_prefix.as_deref().unwrap_or("default");
    let subgraph_supported = desc.operations.iter().any(|o| {
        o.annotations
            .get(gap_ngc_peer::ANN_PEER_SUBGRAPH_QUERY)
            .is_some_and(|v| v == "true")
    });
    gap_ngc_peer::enrich_and_validate_description(
        desc,
        &remote_node_id,
        peer_branch,
        subgraph_supported,
    )
    .map_err(|e| DriftError::PollTransport(e.message().to_owned()))?;
    desc.connector_id = pcfg.connector_id.clone();
    if desc.ngc_version.is_empty() {
        desc.ngc_version = gap_proto::NGC_WIRE_VERSION.to_owned();
    }
    desc.protocol = gap_proto::ngc::v1::Protocol::Custom as i32;
    if desc.limits.is_none() {
        desc.limits = Some(gap_proto::ngc::v1::Limits {
            max_batch_size: pcfg.max_batch_size,
            max_in_flight: pcfg.max_in_flight,
            max_page_size: 256,
            default_timeout_ms: u32::try_from(pcfg.request_timeout.as_millis()).unwrap_or(30_000),
            max_response_bytes: pcfg.max_response_bytes,
        });
    }
    Ok(())
}

#[cfg(not(feature = "adapter-peer"))]
#[allow(clippy::unused_async)]
pub(super) async fn fetch_remote_describe(
    _branch_id: &BranchId,
    _ep: &gap_core::snapshot::Endpoint,
    _known_spec_hash: String,
    _profile: Profile,
    _peer_parts: Option<&PeerConnectorParts>,
    _default_redactor: Option<&Arc<gap_sec::vault::Redactor>>,
) -> Result<DescribeResponse, DriftError> {
    Err(DriftError::PollTransport(
        "remote peer describe polling requires `gap-server` feature `adapter-peer` (`FED-014`)"
            .to_owned(),
    ))
}

#[cfg(feature = "adapter-peer")]
pub(super) async fn fetch_remote_describe(
    branch_id: &BranchId,
    ep: &gap_core::snapshot::Endpoint,
    known_spec_hash: String,
    profile: Profile,
    peer_parts: Option<&PeerConnectorParts>,
    default_redactor: Option<&Arc<gap_sec::vault::Redactor>>,
) -> Result<DescribeResponse, DriftError> {
    if !ep.uri.starts_with("http://") && !ep.uri.starts_with("https://") {
        return Err(DriftError::PollTransport(
            "non-network branch endpoint".to_owned(),
        ));
    }
    let (pcfg, redactor, token_exchanger, tls_cfg) = match peer_parts {
        Some((cfg, red, ex, tls)) => (cfg.clone(), Arc::clone(red), ex.clone(), tls.clone()),
        None => {
            let mut fallback =
                PeerConnectorConfig::new(branch_id.as_str(), "gap-server", ep.uri.clone());
            fallback.allow_insecure = profile != Profile::Prod;
            (
                fallback,
                default_redactor
                    .cloned()
                    .unwrap_or_else(|| Arc::new(gap_sec::vault::Redactor::new())),
                None,
                None,
            )
        }
    };
    let scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    let mut metadata = BTreeMap::new();
    if pcfg.needs_end_user_delegation
        && let (Some(exchanger), Some(resource)) =
            (token_exchanger.as_ref(), pcfg.resource_indicator.as_deref())
    {
        let service_principal = Principal::new(
            "gap-drift-monitor",
            PrincipalKind::Service,
            TenantId::default_tenant(),
        );
        let exchanged = exchanger
            .exchange_for_peer(&service_principal, resource, &pcfg.delegated_scopes, &scope)
            .await
            .map_err(|e| DriftError::PollTransport(redactor.redact_error_message(e.message())))?;
        metadata.insert(
            "authorization".to_owned(),
            format!("Bearer {}", exchanged.access_token.expose_secret()),
        );
    }

    let has_known_hash = !known_spec_hash.is_empty();
    let request = DescribeRequest { known_spec_hash };
    let is_grpc = ep.transport.eq_ignore_ascii_case("grpc");
    let mut resp = if is_grpc {
        let timeout = pcfg.request_timeout.min(Duration::from_secs(10));
        let channel =
            connect_pinned_grpc_channel(&pcfg, &ep.uri, tls_cfg.as_ref(), &redactor, timeout)
                .await
                .map_err(DriftError::PollTransport)?;
        let client = GrpcClient::from_channel(channel);
        tokio::time::timeout(timeout, client.describe_with_metadata(request, &metadata))
            .await
            .map_err(|_| DriftError::PollTransport("gRPC describe call timed out".to_owned()))?
            .map_err(|e| DriftError::PollTransport(redactor.redact_error_message(e.message())))?
    } else {
        let redactor_for_err = Arc::clone(&redactor);
        let mut transport =
            HttpPeerTransport::from_config_with_redactor(&pcfg, redactor).map_err(|e| {
                DriftError::PollTransport(redactor_for_err.redact_error_message(e.message()))
            })?;
        if let Some(ref tls) = tls_cfg {
            transport = transport.with_tls_config(tls.clone());
        }
        transport
            .describe(request, metadata, &scope)
            .await
            .map_err(|e| {
                DriftError::PollTransport(redactor_for_err.redact_error_message(e.message()))
            })?
    };

    if resp.not_modified && resp.description.is_none() && has_known_hash {
        return Ok(resp);
    }
    if let Some(ref mut desc) = resp.description {
        normalize_polled_peer_description(desc, &pcfg, is_grpc)?;
    }
    Ok(resp)
}

pub(super) fn compute_branch_set_digest(
    branches: &gap_core::snapshot::OrdMap<BranchUid, Arc<gap_core::snapshot::BranchDescriptor>>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for (uid, desc) in branches {
        hasher.update(uid.as_uuid().as_bytes());
        hasher.update(&desc.spec_hash);
        hasher.update(&[match desc.status {
            BranchStatus::Active => 0,
            BranchStatus::Drift => 1,
            BranchStatus::Quarantined => 2,
            BranchStatus::Disabled => 3,
        }]);
    }
    *hasher.finalize().as_bytes()
}

pub(super) struct PinnedSignatureProber {
    pub(super) latest_descriptions:
        Arc<Mutex<BTreeMap<BranchUid, gap_proto::ngc::v1::ConnectorDescription>>>,
}

impl SignatureProber for PinnedSignatureProber {
    fn probe_operation_signature(
        &self,
        branch_uid: BranchUid,
        op_name: &str,
        pinned_signature_hash: [u8; 32],
    ) -> Result<SignatureProbeResult, DriftError> {
        let desc_opt = self
            .latest_descriptions
            .lock()
            .map_err(|_| DriftError::ProbeFailed("latest_descriptions lock poisoned".to_owned()))?
            .get(&branch_uid)
            .cloned();
        let Some(desc) = desc_opt else {
            return Ok(SignatureProbeResult::incompatible(
                "missing latest ConnectorDescription during signature probe",
            ));
        };
        let candidate = pin_connector_description(&desc).map_err(DriftError::Classification)?;
        let Some(op) = candidate.operations.get(op_name) else {
            return Ok(SignatureProbeResult::incompatible(format!(
                "operation `{op_name}` disappeared from ConnectorDescription"
            )));
        };
        if op.signature_hash == pinned_signature_hash {
            Ok(SignatureProbeResult::ok())
        } else {
            Ok(SignatureProbeResult::incompatible(format!(
                "operation `{op_name}` signature hash diverged from pinned baseline"
            )))
        }
    }
}

/// Spawns the background [`DriftMonitor`] polling loop driven by `DriftPollConfig::from_env_or_default`,
/// returning a cancel-on-drop guard (`ING-052`, `FED-005`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn spawn_drift_monitor(
    snapshot: &Snapshot,
    branch_inputs: &[BranchInput],
    registry: Arc<ConnectorRegistry>,
    publisher: Arc<PublisherActor>,
    proposal_service: Arc<ProposalService>,
    tenant_scope: TenantScope,
    profile: Profile,
    env_overrides: Option<&BTreeMap<String, String>>,
    clock: Arc<dyn Clock>,
) -> Box<dyn Send + Sync + 'static> {
    spawn_drift_monitor_with_config(
        None,
        snapshot,
        branch_inputs,
        registry,
        publisher,
        proposal_service,
        tenant_scope,
        profile,
        env_overrides,
        clock,
    )
}

/// Spawns the background [`DriftMonitor`] polling loop with optional [`ServerFile`] peer config
/// (normalizing polled `Describe` payloads identically to `PeerConnector::describe` and polling
/// exclusively `Peer` branches) (`ING-052`, `FED-005`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn spawn_drift_monitor_with_config(
    server_file: Option<&ServerFile>,
    snapshot: &Snapshot,
    branch_inputs: &[BranchInput],
    registry: Arc<ConnectorRegistry>,
    publisher: Arc<PublisherActor>,
    proposal_service: Arc<ProposalService>,
    tenant_scope: TenantScope,
    profile: Profile,
    env_overrides: Option<&BTreeMap<String, String>>,
    clock: Arc<dyn Clock>,
) -> Box<dyn Send + Sync + 'static> {
    let _ = registry;
    let cfg = env_overrides
        .and_then(|m| m.get(gap_ingest::drift::monitor::GAP_DRIFT_POLL_INTERVAL_MS_ENV))
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map_or_else(DriftPollConfig::from_env_or_default, |ms| {
            DriftPollConfig::with_base_interval(Duration::from_millis(ms))
        });
    let default_redactor = server_file.map(|sf| Arc::clone(sf.secret_redactor()));
    let interval = cfg.base_interval.max(Duration::from_millis(25));
    let mut monitor = DriftMonitor::new(cfg);
    let now = clock.now_timestamp();
    let mut targets: Vec<(
        BranchUid,
        BranchId,
        gap_core::snapshot::Endpoint,
        String,
        Option<PeerConnectorParts>,
    )> = Vec::new();
    let input_by_uid: BTreeMap<BranchUid, &BranchInput> =
        branch_inputs.iter().map(|bi| (bi.uid, bi)).collect();

    let peer_spec_by_id: BTreeMap<&str, (usize, &PeerBranchSpec)> = server_file
        .map(|sf| {
            sf.config()
                .branches
                .iter()
                .enumerate()
                .filter(|(_, b)| b.protocol == BranchProtocol::Peer)
                .filter_map(|(idx, b)| b.peer.as_ref().map(|spec| (b.id.as_str(), (idx, spec))))
                .collect()
        })
        .unwrap_or_default();

    for (&uid, bd) in snapshot.branches.iter() {
        let is_http_or_https =
            bd.endpoint.uri.starts_with("http://") || bd.endpoint.uri.starts_with("https://");
        if !is_http_or_https {
            continue;
        }
        let is_pollable_peer = if server_file.is_some() {
            peer_spec_by_id.contains_key(bd.id.as_str())
        } else {
            matches!(bd.protocol, gap_core::snapshot::Protocol::Grpc)
                || (bd.protocol == gap_core::snapshot::Protocol::Custom
                    && matches!(bd.endpoint.transport.as_str(), "http" | "grpc"))
        };
        if !is_pollable_peer {
            continue;
        }

        let peer_parts = if let (Some(sf), Some((idx, spec))) =
            (server_file, peer_spec_by_id.get(bd.id.as_str()))
        {
            build_peer_connector_parts(sf, *idx, &bd.id, bd.trust, spec).ok()
        } else {
            None
        };

        let spec_hash_hex = hex_encode(&bd.spec_hash);
        let mon_cfg = MonitoredBranchConfig {
            uid,
            id: bd.id.clone(),
            protocol: bd.protocol,
            trust: bd.trust,
            location: bd.endpoint.uri.clone(),
        };
        let baseline_desc = input_by_uid.get(&uid).map_or_else(
            || gap_proto::ngc::v1::ConnectorDescription {
                connector_id: bd.id.as_str().to_owned(),
                spec_hash: spec_hash_hex,
                schema_sdl: String::new(),
                ..gap_proto::ngc::v1::ConnectorDescription::default()
            },
            |bi| bi.description.clone(),
        );
        let known_spec_hash = baseline_desc.spec_hash.clone();
        if monitor
            .register_branch(mon_cfg, &baseline_desc, now)
            .is_ok()
        {
            targets.push((
                uid,
                bd.id.clone(),
                bd.endpoint.clone(),
                known_spec_hash,
                peer_parts,
            ));
        }
    }

    let cancel = CancellationToken::new();
    let bg_cancel = cancel.clone();
    if !targets.is_empty() && tokio::runtime::Handle::try_current().is_ok() {
        let latest_descriptions = Arc::new(Mutex::new(BTreeMap::new()));
        let prober = PinnedSignatureProber {
            latest_descriptions: Arc::clone(&latest_descriptions),
        };
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate t=0 tick so startup does not stall or block short-lived test runtimes.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = bg_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let cur_snapshot = publisher.pin();
                        let mut responses = BTreeMap::new();
                        let mut polled_uids = Vec::new();
                        for (uid, bid, ep, hash, peer_parts) in &targets {
                            if cur_snapshot
                                .branches
                                .get(uid)
                                .is_some_and(|b| b.status == BranchStatus::Quarantined)
                            {
                                continue;
                            }
                            let res = fetch_remote_describe(
                                bid,
                                ep,
                                hash.clone(),
                                profile,
                                peer_parts.as_ref(),
                                default_redactor.as_ref(),
                            )
                            .await;
                            if let Ok(ref desc_resp) = res
                                && let Some(ref desc) = desc_resp.description
                                && let Ok(mut guard) = latest_descriptions.lock()
                            {
                                guard.insert(*uid, desc.clone());
                            }
                            responses.insert(*uid, res);
                            polled_uids.push(*uid);
                        }
                        let poller = CachedDriftPoller { responses };
                        let ts = clock.now_timestamp();
                        let pctx = ProposalEmissionContext {
                            service: &proposal_service,
                            tenant: &tenant_scope,
                            actor: "system:drift-monitor",
                        };
                        for uid in polled_uids {
                            let out = match monitor.trigger_poll_now(uid, &poller, &prober, ts, Some(pctx)) {
                                Ok(o) => o,
                                Err(err) => {
                                    tracing::warn!(
                                        branch = %uid,
                                        error = %err,
                                        "drift poll failed for peer branch; continuing"
                                    );
                                    continue;
                                }
                            };
                            if out.status != BranchStatus::Drift {
                                continue;
                            }
                            let should_quarantine = out.classification.kind == DriftKind::SchemaBreaking
                                || monitor
                                    .branch_state(out.branch_uid)
                                    .is_some_and(|st| st.probe_results.values().any(|r| !r.compatible));
                            let cur = publisher.pin();
                            let cur_status = cur.branches.get(&out.branch_uid).map(|b| b.status);
                            if should_quarantine {
                                if cur_status != Some(BranchStatus::Quarantined) {
                                    let reason = format!(
                                        "connector schema/description DRIFT detected ({})",
                                        out.classification.kind
                                    );
                                    tracing::warn!(
                                        branch = %out.branch_uid,
                                        kind = %out.classification.kind,
                                        "{reason} (`ING-052`)"
                                    );
                                    let bad_gen = cur.generation;
                                    let fallback_clean_gen = bad_gen.saturating_sub(1);
                                    if let Err(err) = publisher.quarantine_branch_and_publish(
                                        out.branch_uid,
                                        fallback_clean_gen,
                                        bad_gen,
                                        &reason,
                                    ) {
                                        tracing::warn!(
                                            branch = %out.branch_uid,
                                            error = %err,
                                            "failed to quarantine drifted branch in snapshot"
                                        );
                                    } else {
                                        let _ = monitor.quarantine_branch(out.branch_uid, &reason);
                                    }
                                }
                            } else if cur_status == Some(BranchStatus::Active) {
                                let mut next = cur.next_generation(
                                    cur.generation.saturating_add(1),
                                    ts,
                                    "drift-monitor",
                                    out.emitted_proposal_id,
                                );
                                if let Some(existing) = next.branches.get(&out.branch_uid).cloned() {
                                    let mut updated = (*existing).clone();
                                    updated.status = BranchStatus::Drift;
                                    next.branches.insert(out.branch_uid, Arc::new(updated));
                                }
                                next.branch_set_hash = compute_branch_set_digest(&next.branches);
                                let proposals = out.emitted_proposal_id.into_iter().collect();
                                if let Err(err) =
                                    publisher.publish(next, &PublishOptions::default(), proposals)
                                {
                                    tracing::warn!(
                                        branch = %out.branch_uid,
                                        error = %err,
                                        "failed to publish DRIFT branch status in snapshot"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    struct CancelGuard(CancellationToken);
    impl Drop for CancelGuard {
        fn drop(&mut self) {
            self.0.cancel();
        }
    }
    Box::new(CancelGuard(cancel))
}
