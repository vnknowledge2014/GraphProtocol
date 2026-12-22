use super::*;
use gap_sec::audit::receipt::PendingReceipt;
use gap_sec::crypto::Ed25519SigningKey;

// spec: NGC-032, RUN-071, REC-003
#[test]
fn parse_approval_proof_json_requires_valid_decided_at_and_parses_both_wire_formats() {
    let sk = Ed25519SigningKey::from_seed([0x33; 32]).expect("signing key");
    let args_hash = [0x44; 32];
    let idem = "idem-parse-test-1";
    let proof = gap_exec::mutate::sign_approval_proof(
        &sk,
        "appr-1",
        "reviewer-bob",
        Timestamp::from_unix_nanos(1_700_000_000_123_000_000).expect("timestamp"),
        "op.mutate",
        args_hash,
        idem,
    )
    .expect("signed proof");

    let missing_ts = serde_json::json!({
        "approvalId": proof.approval_id,
        "decidedBy": proof.decided_by,
        "signature": proof.signature,
        "idempotencyKey": idem,
    });
    assert!(
        parse_approval_proof_json(&missing_ts).is_none(),
        "missing decidedAt must fail closed"
    );

    let rfc3339 = serde_json::json!({
        "approvalId": proof.approval_id,
        "decidedBy": proof.decided_by,
        "decidedAt": "2023-11-14T22:13:20.123Z",
        "signature": proof.signature,
        "idempotencyKey": idem,
    });
    let parsed_rfc = parse_approval_proof_json(&rfc3339).expect("RFC3339 must parse");
    let ts_rfc = parsed_rfc.decided_at.expect("decided_at");
    assert_eq!(ts_rfc.seconds, 1_700_000_000);
    assert_eq!(ts_rfc.nanos, 123_000_000);

    let proto_obj = serde_json::json!({
        "approvalId": proof.approval_id,
        "decidedBy": proof.decided_by,
        "decidedAt": { "seconds": 1_700_000_000_i64, "nanos": 123_000_000_i64 },
        "signature": proof.signature,
        "idempotencyKey": idem,
    });
    let parsed_proto = parse_approval_proof_json(&proto_obj).expect("seconds/nanos must parse");
    let ts_proto = parsed_proto.decided_at.expect("decided_at");
    assert_eq!(ts_proto.seconds, 1_700_000_000);
    assert_eq!(ts_proto.nanos, 123_000_000);
}

// spec: FED-011
#[test]
fn map_peer_receipts_to_sub_receipts_filters_invalid_digests_and_deduplicates() {
    let valid_hash_a = "a".repeat(64);
    let valid_hash_b = "b".repeat(64);
    let invalid_hash = "not-hex".to_owned();
    let receipts = vec![
        GapPeerReceipt {
            peer_node_id: "peer-b".to_owned(),
            peer_spec_hash: valid_hash_a.clone(),
            peer_policy_version_hex: "0".repeat(64),
            peer_audit_record_hash: valid_hash_b.clone(),
            peer_result_hash: valid_hash_b.clone(),
            signature: Some("sig".to_owned()),
        },
        GapPeerReceipt {
            peer_node_id: "peer-a".to_owned(),
            peer_spec_hash: valid_hash_a.clone(),
            peer_policy_version_hex: "0".repeat(64),
            peer_audit_record_hash: valid_hash_b.clone(),
            peer_result_hash: valid_hash_a.clone(),
            signature: Some("sig".to_owned()),
        },
        GapPeerReceipt {
            peer_node_id: "peer-a".to_owned(),
            peer_spec_hash: valid_hash_a.clone(),
            peer_policy_version_hex: "0".repeat(64),
            peer_audit_record_hash: valid_hash_b.clone(),
            peer_result_hash: valid_hash_a.clone(),
            signature: Some("sig".to_owned()),
        },
        GapPeerReceipt {
            peer_node_id: "peer-bad".to_owned(),
            peer_spec_hash: invalid_hash,
            peer_policy_version_hex: "0".repeat(64),
            peer_audit_record_hash: valid_hash_b.clone(),
            peer_result_hash: valid_hash_b.clone(),
            signature: Some("sig".to_owned()),
        },
    ];
    let mapped = map_peer_receipts_to_sub_receipts(&receipts).expect("valid receipts mapped");
    assert_eq!(mapped.len(), 2);
    assert_eq!(mapped[0].peer_node_id, "peer-a");
    assert_eq!(mapped[1].peer_node_id, "peer-b");
    assert!(map_peer_receipts_to_sub_receipts(&[]).is_none());
}

#[derive(Debug)]
struct MockSeqHook {
    expected_commitment: String,
    anchor_proof: Option<gap_sec::audit::anchor::AnchorProof>,
}

impl crate::app::AuditSequencerHook for MockSeqHook {
    fn append_standard_async(
        &self,
        _tenant: &TenantId,
        _actor_chain: Vec<String>,
        _operation: &str,
        _resource: &str,
        _decision: &str,
        _details_json: &str,
        request_id: &str,
        plan_hash_hex: &str,
        pending_anchor_uri: &str,
        task_id: Option<String>,
    ) -> GapResult<PendingReceipt> {
        PendingReceipt::new(
            "urn:uuid:018bcfe5-6c00-7000-8000-000000000001",
            request_id,
            plan_hash_hex,
            pending_anchor_uri,
            task_id,
        )
    }

    fn append_sync_read_receipt(
        &self,
        _tenant: &TenantId,
        _actor_chain: Vec<String>,
        _operation: &str,
        _resource: &str,
        _decision: &str,
        _details_json: &str,
    ) -> GapResult<crate::app::AuditRecordMeta> {
        Ok(crate::app::AuditRecordMeta {
            seq: 1,
            prev_hash_hex: "0".repeat(64),
            record_hash_hex: "1".repeat(64),
            chain_commitment_hex: self.expected_commitment.clone(),
        })
    }

    fn append_privileged(
        &self,
        _tenant: &TenantId,
        _actor_chain: Vec<String>,
        _operation: &str,
        _resource: &str,
        _decision: &str,
        _details_json: &str,
    ) -> GapResult<crate::app::AuditRecordMeta> {
        Ok(crate::app::AuditRecordMeta {
            seq: 1,
            prev_hash_hex: "0".repeat(64),
            record_hash_hex: "1".repeat(64),
            chain_commitment_hex: self.expected_commitment.clone(),
        })
    }

    fn maybe_anchor_and_inclusion_proof(
        &self,
        _tenant: &TenantId,
        _seq: u64,
        _signing_key: &Ed25519SigningKey,
        _key_id: &str,
        _pseudonymous_chain_id: bool,
    ) -> GapResult<Option<gap_sec::audit::anchor::AnchorProof>> {
        Ok(self.anchor_proof.clone())
    }

    fn ensure_chain_commitment(&self, _tenant: &TenantId) -> GapResult<String> {
        Ok(self.expected_commitment.clone())
    }
}

// spec: ING-052, SEC-021, INV-04
#[tokio::test]
async fn evaluate_authz_rejects_quarantined_branch_for_read_all_and_admin_allowing_metagraph() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use gap_core::ids::{BranchId, BranchUid};
    use gap_core::snapshot::{BranchStatus, Endpoint, Protocol, Snapshot, TrustTier};
    use gap_exec::ConnectorRegistry;
    use gap_plan::PlanCache;
    use gap_proto::ngc::v1::{
        Capabilities as ProtoCapabilities, ConnectorDescription, Limits as ProtoLimits,
        OpKind as ProtoOpKind, OperationDescriptor as ProtoOp, SideEffectHint,
    };
    use gap_snapshot::{BranchInput, SnapshotBuilder, SnapshotHandle, compose};
    use gap_testkit::clock::test_clock;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    let shop_uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").expect("uid");
    let sdl = "type Query { ping: String! }";
    let branch_in = BranchInput {
        id: BranchId::new("shop").expect("id"),
        uid: shop_uid,
        protocol: Protocol::Grpc,
        trust: TrustTier::T1,
        endpoint: Endpoint {
            uri: "https://shop.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: "shop".to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
            spec_hash: "11".repeat(32),
            capabilities: Some(ProtoCapabilities::default()),
            limits: Some(ProtoLimits {
                max_batch_size: 64,
                max_in_flight: 64,
                max_page_size: 200,
                default_timeout_ms: 120_000,
                max_response_bytes: 4_194_304,
            }),
            schema_sdl: sdl.to_owned(),
            operations: vec![ProtoOp {
                name: "ping".to_owned(),
                kind: ProtoOpKind::Query as i32,
                description: "ping".to_owned(),
                input_schema: None,
                output_schema: None,
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                supports_dry_run: false,
                compensation_operation: String::new(),
                examples: Vec::new(),
                cost_weight: 1,
                pagination: 0,
                key_fields: Vec::new(),
                annotations: std::collections::HashMap::new(),
            }],
            meta: None,
            auth: None,
        },
        status: BranchStatus::Active,
    };
    let comp = compose(&[branch_in]).expect("compose");
    let tenant = TenantId::default_tenant();
    let base = Snapshot::empty_for_tenant(0, tenant.clone());
    let clock = test_clock();
    let built_at = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
    let mut snap = SnapshotBuilder::new(&base, comp)
        .built_at(built_at)
        .builder("test")
        .build();
    let mut quarantined_desc = (**snap.branches.get(&shop_uid).expect("shop branch")).clone();
    quarantined_desc.status = BranchStatus::Quarantined;
    snap.branches.insert(shop_uid, Arc::new(quarantined_desc));
    assert_eq!(
        snap.branches.get(&shop_uid).expect("shop branch").status,
        BranchStatus::Quarantined
    );
    let handle = Arc::new(SnapshotHandle::new(snap));

    let mut cfg = crate::config::TransportConfig::for_profile(crate::config::Profile::Prod);
    cfg.operation_mode = Some(gap_core::config::OperationMode::Open);
    cfg.api_keys = vec![
        crate::config::ApiKeyRecord::from_raw_key(
            "k-read",
            "tok-read-quar",
            tenant.clone(),
            BTreeSet::from(["read:all".to_owned()]),
        ),
        crate::config::ApiKeyRecord::from_raw_key(
            "k-admin",
            "tok-admin-quar",
            tenant,
            BTreeSet::from(["admin".to_owned(), "read:all".to_owned()]),
        ),
    ];
    let policy = Arc::new(gap_sec::authz::PolicyStore::new(
        gap_sec::authz::CompiledPolicySet::default_builtin().expect("builtin policy"),
    ));
    let state = Arc::new(
        AppState::new(
            handle,
            Arc::new(ConnectorRegistry::empty()),
            Arc::new(PlanCache::default()),
            cfg,
            Arc::new(crate::metrics::TransportMetrics::new()),
        )
        .with_clock(clock)
        .with_policy_store(policy),
    );
    let app = crate::app::router(state);

    for token in ["tok-read-quar", "tok-admin-quar"] {
        let req = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(
                serde_json::json!({ "query": "{ ping }" }).to_string(),
            ))
            .expect("request");
        let resp = app.clone().oneshot(req).await.expect("oneshot");
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            body["errors"][0]["extensions"]["code"],
            "GAP_BRANCH_QUARANTINED"
        );
    }

    let meta_req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header("content-type", "application/json")
        .header("authorization", "Bearer tok-read-quar")
        .body(Body::from(
            serde_json::json!({ "query": "{ __metaGraph { generation } }" }).to_string(),
        ))
        .expect("meta request");
    let meta_resp = app.oneshot(meta_req).await.expect("meta oneshot");
    let status = meta_resp.status();
    let bytes = meta_resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(status, StatusCode::OK, "unexpected status with body={body}");
    assert_eq!(body["extensions"]["gap"]["generation"], 1);
    assert_eq!(
        body["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
        "__metaGraph must bypass branch quarantine at Authz+Plan and reach Builtin Exec, got: {body}"
    );
}

// spec: REC-004, REC-008, FLOW-012
#[test]
fn finalize_pipeline_receipt_aligns_chain_commitment_and_verifies_anchor_v2() {
    use gap_sec::audit::anchor::{AnchorProof, AuditAnchorV2};
    use gap_sec::audit::merkle::build_merkle_inclusion;
    use gap_sec::audit::receipt::{
        ReceiptDecision, ReceiptVerifyOptions, UnsignedExecutionReceipt, sign_execution_receipt,
        verify_execution_receipt_json,
    };
    use gap_sec::crypto::blake3_hash;

    let sk = Ed25519SigningKey::from_seed([0x42; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let now = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
    let tenant = TenantId::new("acme").expect("tenant");

    let record_hash = [0xab_u8; 32];
    let (epoch_root, merkle_proof) = build_merkle_inclusion(&[record_hash], 0).expect("merkle");
    let aligned_commitment = [0xcd_u8; 32];
    let aligned_commitment_hex = hex_encode(&aligned_commitment);
    let anchor_v2 = AuditAnchorV2::sign(
        now,
        aligned_commitment,
        None,
        epoch_root,
        1,
        record_hash,
        1,
        "gw-ed25519-test",
        &sk,
    )
    .expect("sign anchor");

    let anchor_proof = AnchorProof {
        anchor_format: gap_sec::audit::anchor::ANCHOR_V2_FORMAT.to_owned(),
        anchor: anchor_v2.clone(),
        inclusion: merkle_proof,
    };

    // Initial VC receipt signed with mismatched commitment and no anchorProof.
    let initial = sign_execution_receipt(
        UnsignedExecutionReceipt {
            id: Some("urn:uuid:018bcfe5-6c00-7000-8000-000000000099".to_owned()),
            issuer: "did:web:gateway.local".to_owned(),
            valid_from: now,
            credential_subject: ReceiptCredentialSubject {
                id: "urn:gap:exec:req-fin-1".to_owned(),
                audit_chain_commitment: "0".repeat(64),
                request_id: "req-fin-1".to_owned(),
                snapshot_generation: 1,
                branch_set_hash: "1".repeat(64),
                plan_hash: "2".repeat(64),
                policy_version_u64: 1,
                policy_version_hex: "3".repeat(64),
                decision: ReceiptDecision::Allow,
                actor_chain: vec!["agent:tester".to_owned()],
                approval_proof_ref: None,
                branches: vec![gap_sec::audit::receipt::ReceiptBranchBinding {
                    branch_uid: "018bcfe5-6c01-7010-8101-010101010101".to_owned(),
                    branch_id: "shop".to_owned(),
                    trust_tier: "T1".to_owned(),
                    spec_hash: "1".repeat(64),
                    pinned_desc_hash: "2".repeat(64),
                    operation_id: "shop.ping".to_owned(),
                    operation_desc_hash: "3".repeat(64),
                }],
                args_hash: "4".repeat(64),
                result_hash: "5".repeat(64),
                taint_summary: None,
                audit_seq: 1,
                audit_prev_hash: "0".repeat(64),
                audit_record_hash: hex_encode(&record_hash),
                anchor_proof: None,
                sub_receipts: None,
            },
        },
        &sk,
        "did:web:gateway.local#gw-ed25519-test",
        now,
        None,
    )
    .expect("initial sign");
    let mut slot =
        Some(serde_json::from_str(&initial.to_json_string().expect("jcs")).expect("json"));

    let cfg = crate::config::ReceiptRuntimeConfig {
        signing_key: Some(sk),
        key_id: "gw-ed25519-test".to_owned(),
        verification_method: "did:web:gateway.local#gw-ed25519-test".to_owned(),
        anchor_v2_enabled: true,
        ..Default::default()
    };

    let seq_hook = MockSeqHook {
        expected_commitment: aligned_commitment_hex.clone(),
        anchor_proof: Some(anchor_proof),
    };
    let proof = gap_exec::mutate::sign_approval_proof(
        cfg.signing_key.as_ref().expect("sk"),
        "appr-fin-1",
        "reviewer-alice",
        now,
        "op.mutate",
        blake3_hash(b"args"),
        "idem-fin-1",
    )
    .expect("approval proof");

    finalize_pipeline_receipt(
        &mut slot,
        &cfg,
        Some(&seq_hook),
        &tenant,
        now,
        Some((&proof, "2023-11-14T22:13:20Z")),
    )
    .expect("finalize must succeed");

    let updated_json = serde_json::to_string(slot.as_ref().expect("updated receipt")).expect("ser");
    let verified = verify_execution_receipt_json(
        &updated_json,
        &vk,
        &ReceiptVerifyOptions {
            require_anchor: true,
            anchor: Some(anchor_v2),
            ..ReceiptVerifyOptions::default()
        },
    )
    .expect("finalized receipt + anchor v2 must verify");
    assert_eq!(
        verified.receipt.credential_subject.audit_chain_commitment,
        aligned_commitment_hex
    );
    assert!(verified.anchor_verified);
    assert!(
        verified
            .receipt
            .credential_subject
            .approval_proof_ref
            .is_some()
    );

    // PendingReceipt (no credentialSubject) must be passed through untouched.
    let pending = PendingReceipt::new(
        "urn:uuid:018bcfe5-6c00-7000-8000-0000000000aa",
        "req-pending-1",
        "6".repeat(64),
        "/v1/audit/pending",
        None,
    )
    .expect("pending");
    let pending_val: Value =
        serde_json::from_str(&pending.to_json_string().expect("jcs")).expect("json");
    let mut pending_slot = Some(pending_val.clone());
    finalize_pipeline_receipt(&mut pending_slot, &cfg, Some(&seq_hook), &tenant, now, None)
        .expect("pending pass-through");
    assert_eq!(pending_slot, Some(pending_val));
}

// spec: FLOW-003
#[tokio::test]
async fn execute_pipeline_stage_serializes_step_errors_as_task_error_schema() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use gap_core::clock::SystemClock;
    use gap_core::error::RetryInfo;
    use gap_core::ids::{BranchId, BranchUid};
    use gap_core::snapshot::{BranchStatus, Endpoint, Protocol, Snapshot, TrustTier};
    use gap_exec::ConnectorRegistry;
    use gap_ngc_sdk::core::{ServerConfig as SdkServerConfig, ServerCore};
    use gap_ngc_sdk::mock::MockConnector;
    use gap_ngc_sdk::testing::in_memory_grpc;
    use gap_plan::PlanCache;
    use gap_proto::ngc::v1::{
        Capabilities as ProtoCapabilities, Complete, ConnectorDescription, Limits as ProtoLimits,
        OpKind as ProtoOpKind, OperationDescriptor as ProtoOp, QueryResponse, RowSetChunk,
        SideEffectHint, query_response,
    };
    use gap_snapshot::{BranchInput, SnapshotBuilder, SnapshotHandle, compose};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    // 1. Direct helper check for retryable & non-retryable TaskError projection.
    let mut synthetic = json!({
        "state": "FAILED",
        "steps": [
            {
                "id": "s1",
                "status": "FAILED",
                "data": null,
                "errors": [{ "message": "stale" }]
            }
        ],
        "partial": true
    });
    let outcomes = vec![gap_exec::pipeline::PipelineStepOutcome {
        id: "s1".to_owned(),
        status: gap_ql::PipelineStepStatus::Failed,
        data: None,
        errors: vec![
            GraphqlError::new(ErrorCode::TypeMismatch, "cannot bind object to Int!"),
            GraphqlError::new(ErrorCode::BranchError, "transient upstream timeout").with_retry(
                RetryInfo {
                    retryable: true,
                    after_ms: Some(250),
                },
            ),
        ],
    }];
    normalize_pipeline_step_errors(&mut synthetic, &outcomes);
    assert_eq!(
        synthetic["steps"][0]["errors"],
        json!([
            {
                "code": "GAP_TYPE_MISMATCH",
                "message": "cannot bind object to Int!",
                "retryable": false
            },
            {
                "code": "GAP_BRANCH_ERROR",
                "message": "transient upstream timeout",
                "retryable": true
            }
        ])
    );

    // 2. End-to-end `/graphql` pipeline execution returning `steps[*].errors` (`TaskError`).
    let shop_uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").expect("uid");
    let sdl = r#"
        type Customer { id: Int! meta: JSON }
        type Query {
            customers: [Customer!]!
            customer(id: Int!): Customer
        }
    "#;
    let make_op = |name: &str| ProtoOp {
        name: name.to_owned(),
        kind: ProtoOpKind::Query as i32,
        description: name.to_owned(),
        input_schema: None,
        output_schema: None,
        side_effect_hint: SideEffectHint::SeNone as i32,
        idempotent_hint: true,
        supports_dry_run: false,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 1,
        pagination: 0,
        key_fields: Vec::new(),
        annotations: std::collections::HashMap::new(),
    };
    let branch_in = BranchInput {
        id: BranchId::new("shop").expect("id"),
        uid: shop_uid,
        protocol: Protocol::Rest,
        trust: TrustTier::T1,
        endpoint: Endpoint {
            uri: "https://shop.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: "shop".to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Rest as i32,
            spec_hash: "11".repeat(32),
            capabilities: Some(ProtoCapabilities::default()),
            limits: Some(ProtoLimits {
                max_batch_size: 64,
                max_in_flight: 64,
                max_page_size: 200,
                default_timeout_ms: 120_000,
                max_response_bytes: 4_194_304,
            }),
            schema_sdl: sdl.to_owned(),
            operations: vec![make_op("customers"), make_op("customer")],
            meta: None,
            auth: None,
        },
        status: BranchStatus::Active,
    };
    let comp = compose(&[branch_in]).expect("compose");
    let tenant = TenantId::default_tenant();
    let base = Snapshot::empty_for_tenant(0, tenant.clone());
    let clock = Arc::new(SystemClock);
    let built_at = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
    let snap = SnapshotBuilder::new(&base, comp)
        .built_at(built_at)
        .builder("test")
        .build();
    let handle = Arc::new(SnapshotHandle::new(snap));

    let mock = MockConnector::new().on_query(|req, _scope| {
        let mut row = Map::new();
        if req.operation == "customers" {
            row.insert("id".to_owned(), Value::from(1));
            row.insert("meta".to_owned(), json!({"nested": true}));
        } else {
            row.insert("id".to_owned(), Value::from(1));
            row.insert("meta".to_owned(), Value::Null);
        }
        let st = json_map_to_prost_struct(&row);
        let stream: gap_ngc_sdk::connector::BoxStream<QueryResponse> =
            Box::pin(futures_util::stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![st],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        upstream_calls: 1,
                        ..Complete::default()
                    })),
                }),
            ]));
        Ok(stream)
    });
    let core = Arc::new(ServerCore::new(mock, SdkServerConfig::default()));
    let (grpc_client, _grpc_handle) = in_memory_grpc(core);
    let registry = Arc::new(
        ConnectorRegistry::builder()
            .register(shop_uid, Arc::new(grpc_client), 64)
            .build(),
    );

    let mut cfg = crate::config::TransportConfig::for_profile(crate::config::Profile::Dev);
    cfg.operation_mode = Some(gap_core::config::OperationMode::Open);
    cfg.api_keys = vec![crate::config::ApiKeyRecord::from_raw_key(
        "k-read",
        "tok-flow003",
        tenant,
        BTreeSet::from(["read:all".to_owned()]),
    )];
    let policy = Arc::new(gap_sec::authz::PolicyStore::new(
        gap_sec::authz::CompiledPolicySet::default_builtin().expect("builtin policy"),
    ));
    let state = Arc::new(
        AppState::new(
            handle,
            registry,
            Arc::new(PlanCache::default()),
            cfg,
            Arc::new(crate::metrics::TransportMetrics::new()),
        )
        .with_clock(clock)
        .with_policy_store(policy),
    );
    let app = crate::app::router(state);

    let query = r#"
        query {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id meta } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id } }",
                  bindings: [{ fromStep: "s1", path: "/customers/0/meta", toVar: "cid", mode: VALUE }]
                }
              ]
            }) { partial steps { id status errors { code message retryable } } }
          }
        }
    "#;
    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header("content-type", "application/json")
        .header("authorization", "Bearer tok-flow003")
        .body(Body::from(
            serde_json::json!({ "query": query }).to_string(),
        ))
        .expect("request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    let steps = body["data"]["gap"]["pipeline"]["steps"]
        .as_array()
        .expect("steps array");
    let s2 = steps
        .iter()
        .find(|s| s["id"] == "s2")
        .expect("s2 step result");
    assert_eq!(
        s2["status"], "FAILED",
        "unexpected s2 status, full body={body}"
    );
    let s2_errors = s2["errors"].as_array().expect("s2 errors array");
    assert_eq!(s2_errors.len(), 1, "expected 1 TaskError, got: {s2}");
    assert_eq!(s2_errors[0]["code"], "GAP_TYPE_MISMATCH");
    assert_eq!(s2_errors[0]["retryable"], false);
    assert!(
        s2_errors[0]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "TaskError.message must be non-empty: {s2}"
    );
    assert!(
        s2_errors[0].get("extensions").is_none(),
        "PipelineStepResult.errors must use TaskError shape, not GraphqlError: {s2}"
    );
}

// spec: FLOW-011, FED-010
#[test]
fn extract_approval_proofs_rejects_wildcard_and_preserves_step_map() {
    let unbound_single = serde_json::json!({
        "approvalId": "01930000-0000-7000-8000-000000000001",
        "decidedBy": "admin",
        "decidedAt": "2025-01-01T00:00:00Z",
        "signature": "sig-unbound"
    });
    let empty = extract_approval_proofs(&unbound_single);
    assert!(
        empty.is_empty() && !empty.contains_key("*"),
        "unbound single approval proof must never synthesize '*' wildcard: {empty:?}"
    );

    let mixed = serde_json::json!({
        "approvalId": "01930000-0000-7000-8000-000000000001",
        "decidedBy": "admin",
        "decidedAt": "2025-01-01T00:00:00Z",
        "signature": "sig-unbound",
        "approvalProofs": {
            "s1": {
                "approvalId": "01930000-0000-7000-8000-000000000002",
                "decidedBy": "reviewer-a",
                "decidedAt": "2025-01-01T00:00:00Z",
                "signature": "sig-s1"
            },
            "s2": {
                "approvalId": "01930000-0000-7000-8000-000000000003",
                "decidedBy": "reviewer-b",
                "decidedAt": "2025-01-01T00:00:00Z",
                "signature": "sig-s2"
            }
        }
    });
    let extracted = extract_approval_proofs(&mixed);
    assert!(!extracted.contains_key("*"));
    assert_eq!(extracted.len(), 2);
    assert_eq!(
        extracted.get("s1").map(|p| p.approval_id.as_str()),
        Some("01930000-0000-7000-8000-000000000002")
    );
    assert_eq!(
        extracted.get("s2").map(|p| p.approval_id.as_str()),
        Some("01930000-0000-7000-8000-000000000003")
    );
}

// spec: SEC-021, SEC-023, SEC-111, RUN-061
#[test]
fn apply_authz_outcome_respects_typename_and_directive_inclusion_without_overwriting() {
    use gap_sec::authz::{FieldDecision, FieldDecisionOutcome, PlanAuthzReport};

    let sdl = r#"
        interface Node { id: ID! }
        type User implements Node { id: ID! secret: String note: String }
        type Order implements Node { id: ID! secret: String note: String }
        union EntityUnion = User | Order
        type Query {
            search: [EntityUnion!]!
        }
    "#;
    let schema = gap_ql::with_gap_builtins(sdl).expect("schema");
    let report = PlanAuthzReport {
        allowed_execution: true,
        policy_version_matches: true,
        policy_version_u64: 1,
        field_decisions: vec![
            FieldDecision {
                path: "search.x".to_owned(),
                outcome: FieldDecisionOutcome::NullWithError,
                client_error: Some(GapError::new(
                    ErrorCode::Forbidden,
                    GENERIC_FORBIDDEN_MESSAGE,
                )),
            },
            FieldDecision {
                path: "search.x".to_owned(),
                outcome: FieldDecisionOutcome::RedactedPii,
                client_error: None,
            },
            FieldDecision {
                path: "search.y".to_owned(),
                outcome: FieldDecisionOutcome::RedactedPii,
                client_error: None,
            },
        ],
        redaction_map: BTreeMap::new(),
        document_error: None,
    };
    let outcome = AuthzOutcome {
        report: Some(report),
        surface_fields: vec![
            SurfaceFieldMeta {
                response_path: "search.x".to_owned(),
                schema_path: "search.note".to_owned(),
                segments: vec![
                    SurfacePathSegment {
                        response_key: "search".to_owned(),
                        parent_type: "Query".to_owned(),
                    },
                    SurfacePathSegment {
                        response_key: "x".to_owned(),
                        parent_type: "User".to_owned(),
                    },
                ],
                type_name: "User".to_owned(),
                field_name: "note".to_owned(),
                included: true,
            },
            SurfaceFieldMeta {
                response_path: "search.x".to_owned(),
                schema_path: "search.secret".to_owned(),
                segments: vec![
                    SurfacePathSegment {
                        response_key: "search".to_owned(),
                        parent_type: "Query".to_owned(),
                    },
                    SurfacePathSegment {
                        response_key: "x".to_owned(),
                        parent_type: "Order".to_owned(),
                    },
                ],
                type_name: "Order".to_owned(),
                field_name: "secret".to_owned(),
                included: true,
            },
            SurfaceFieldMeta {
                response_path: "search.y".to_owned(),
                schema_path: "search.secret".to_owned(),
                segments: vec![
                    SurfacePathSegment {
                        response_key: "search".to_owned(),
                        parent_type: "Query".to_owned(),
                    },
                    SurfacePathSegment {
                        response_key: "y".to_owned(),
                        parent_type: "Order".to_owned(),
                    },
                ],
                type_name: "Order".to_owned(),
                field_name: "secret".to_owned(),
                included: false,
            },
        ],
        authz_context: AuthzContext::minimal(TenantId::default_tenant()),
        policy: None,
        dispatch_kind: OperationDispatchKind::StandardQuery,
    };

    let mut resp = ExecResponse {
        data: Some(json!({
            "search": [
                { "__typename": "User", "x": "secret-user-note", "y": "public-y" },
                { "__typename": "Order", "x": "order-ssn", "y": "public-y" },
                { "x": "unknown-type-val", "y": "public-y" }
            ]
        })),
        errors: Vec::new(),
        extensions: GapExtensions {
            generation: 1,
            cost: CostSummary {
                planned: 1,
                actual: 1,
            },
            partial: false,
            receipt: None,
            provenance: Vec::new(),
        },
    };
    apply_authz_outcome_to_response(&outcome, &schema, &mut resp);
    let arr = resp.data.as_ref().expect("data")["search"]
        .as_array()
        .expect("array");
    assert!(arr[0]["x"].is_null(), "User.x must be nulled: {arr:?}");
    assert_eq!(arr[1]["x"], "***", "Order.x must be redacted: {arr:?}");
    assert!(
        arr[2]["x"].is_null(),
        "missing __typename must fail closed with NullWithError winning over RedactedPii: {arr:?}"
    );
    assert_eq!(
        arr[1]["y"], "public-y",
        "excluded @skip/@include selection must not clobber y: {arr:?}"
    );
    assert!(resp.extensions.partial);
}

// spec: SEC-111, RUN-061
#[test]
fn direct_mutation_pii_and_surface_redaction_ignore_spoofed_typename() {
    let sdl = r#"
        type shop_OrderResult {
            id: ID!
            customerSsn: String @pii(kind: "SSN")
            ok: Boolean!
        }
        type shop_PublicNote {
            id: ID!
            customerSsn: String
            ok: Boolean!
        }
        type Mutation {
            createPiiOrder(sku: String!): shop_OrderResult!
        }
        type Query { ping: String }
    "#;
    let schema = gap_ql::with_gap_builtins(sdl).expect("schema");
    let mut raw = json!({
        "__typename": "shop_PublicNote",
        "id": "ord-mut-1",
        "customerSsn": "123-45-6789",
        "ok": true
    });
    sanitize_direct_mutation_typenames(&schema, "createPiiOrder", &mut raw);
    redact_direct_mutation_pii(&schema, "createPiiOrder", &mut raw);
    assert_eq!(raw["__typename"], "shop_OrderResult");
    assert_eq!(raw["customerSsn"], "***");
}

// spec: SEC-021, SEC-023, SEC-111, RUN-061
#[test]
fn direct_mutation_projection_handles_aliases_fragments_directives_and_omissions() {
    let sdl = r#"
        type shop_OrderResult {
            id: ID!
            customerSsn: String @pii(kind: "SSN")
            internalSecret: String
            ok: Boolean!
        }
        type Mutation {
            createPiiOrder(sku: String!): shop_OrderResult!
        }
        type Query { ping: String }
    "#;
    let schema = gap_ql::with_gap_builtins(sdl).expect("schema");
    let valid_schema = apollo_compiler::validation::Valid::assume_valid_ref(&schema);
    let doc = r#"
        mutation ($showOk: Boolean!) {
            createPiiOrder(sku: "s1") {
                id
                ...OrderFrag
                internalSecret @skip(if: true)
                ok @include(if: $showOk)
            }
        }
        fragment OrderFrag on shop_OrderResult {
            maskedSsn: customerSsn
        }
    "#;
    let vars = json!({ "showOk": false });
    let vars_map = vars.as_object().expect("vars obj").clone();
    let validated =
        gap_ql::validate_document(valid_schema, doc, None, &vars_map).expect("validated");
    let op = validated.operation().expect("op");
    let Selection::Field(mut_field) = &op.selection_set.selections[0] else {
        panic!("expected field");
    };
    let mut raw = json!({
        "id": "ord-mut-1",
        "customerSsn": "123-45-6789",
        "internalSecret": "INTERNAL_NOT_SELECTED",
        "ok": true
    });
    sanitize_direct_mutation_typenames(&schema, "createPiiOrder", &mut raw);
    redact_direct_mutation_pii(&schema, "createPiiOrder", &mut raw);
    let projected = project_direct_mutation_field_result(
        &schema,
        &validated,
        &vars_map,
        "createPiiOrder",
        &mut_field.selection_set.selections,
        &raw,
    );
    assert_eq!(projected, json!({ "id": "ord-mut-1", "maskedSsn": "***" }));
}

// spec: GQL-002, FLOW-001, FLOW-005
#[test]
fn graphql_selection_collector_and_projector_honor_directives_aliases_fragments_and_typename() {
    let sdl = r#"
        type Query { ping: String }
    "#;
    let schema = gap_ql::with_gap_builtins(sdl).expect("schema");
    let valid_schema = apollo_compiler::validation::Valid::assume_valid_ref(&schema);
    let doc = r#"
        fragment PipeFields on PipelineResult {
            myState: state
            steps {
                stepId: id
                stepData: data @include(if: $withData)
            }
        }
        query($skipGap: Boolean!, $skipPipe: Boolean!, $withData: Boolean!) {
            __typename
            myGap: gap @skip(if: $skipGap) {
                __typename
                myPipe: pipeline(input: { steps: [{ id: "s0", gapql: "{ ping }" }] }) @skip(if: $skipPipe) {
                    __typename
                    ...PipeFields
                }
            }
        }
    "#;

    let raw_pipe = json!({
        "taskId": null,
        "state": "COMPLETED",
        "partial": false,
        "steps": [
            {
                "id": "s0",
                "status": "COMPLETED",
                "data": { "ping": "pong" },
                "errors": []
            }
        ]
    });

    let vars_skip_gap = json!({ "skipGap": true, "skipPipe": false, "withData": true })
        .as_object()
        .expect("obj")
        .clone();
    let val_skip_gap =
        gap_ql::validate_document(valid_schema, doc, None, &vars_skip_gap).expect("valid");
    let op1 = val_skip_gap.operation().expect("op1");
    let sels1: Vec<&Selection> = op1.selection_set.selections.iter().collect();
    let active1 = collect_active_graphql_fields(
        &schema,
        &val_skip_gap.document,
        "Query",
        &sels1,
        &vars_skip_gap,
    )
    .expect("active1");
    assert_eq!(active1.len(), 1);
    assert_eq!(active1[0].name, "__typename");

    let vars_run = json!({ "skipGap": false, "skipPipe": false, "withData": false })
        .as_object()
        .expect("obj")
        .clone();
    let val_run = gap_ql::validate_document(valid_schema, doc, None, &vars_run).expect("valid");
    let op2 = val_run.operation().expect("op2");
    let sels2: Vec<&Selection> = op2.selection_set.selections.iter().collect();
    let active2 =
        collect_active_graphql_fields(&schema, &val_run.document, "Query", &sels2, &vars_run)
            .expect("active2");
    let gap_field = active2.iter().find(|f| f.name == "gap").expect("gap");
    let gap_subs = collect_active_graphql_fields(
        &schema,
        &val_run.document,
        "GapQuery",
        &gap_field.child_selections,
        &vars_run,
    )
    .expect("gap_subs");
    let pipe_field = gap_subs
        .iter()
        .find(|f| f.name == "pipeline")
        .expect("pipe");
    let projected = project_graphql_json_value(
        &schema,
        &val_run.document,
        "PipelineResult",
        &pipe_field.child_selections,
        &raw_pipe,
        &vars_run,
    )
    .expect("projected");
    assert_eq!(
        projected,
        json!({
            "__typename": "PipelineResult",
            "myState": "COMPLETED",
            "steps": [{ "stepId": "s0" }]
        })
    );
}

// spec: GQL-062, SEC-023
#[test]
fn fast_path_visibility_checks_all_operations_fragments_and_union_members() {
    let sdl = r#"
        type Order { id: ID! sku: String! }
        type SecretBox { secretVal: String! }
        type SecretVault { vaultCode: String! }
        union SecretUnion = SecretBox | SecretVault
        union MixedUnion = Order | SecretBox
        type Query {
            orders: [Order!]!
            secretOp: SecretBox
            secretSearch: [SecretUnion!]!
            mixedSearch: [MixedUnion!]!
        }
    "#;
    let schema = gap_ql::with_gap_builtins(sdl).expect("schema");
    let valid_schema = apollo_compiler::validation::Valid::assume_valid_ref(&schema);
    let vis = gap_ql::HiddenSetVisibility::new()
        .hide_type("SecretBox")
        .hide_type("SecretVault")
        .hide_field("Query", "secretOp");
    let empty_vars = serde_json::Map::new();

    // 1. Multi-op: selected Op1 is visible, unselected Op2 touches hidden `secretOp` -> must reject fast path.
    let multi_hidden_op = gap_ql::validate_document(
        valid_schema,
        "query Op1 { orders { id } } query Op2 { secretOp { secretVal } }",
        Some("Op1"),
        &empty_vars,
    )
    .expect("valid against unprojected schema");
    assert!(
        !validated_uses_only_visible_elements(&schema, &multi_hidden_op, &vis),
        "unselected operation touching hidden field must disable fast path"
    );

    // 2. Multi-op: selected Op1 is visible, unselected Op2 spreads fragment on hidden type -> must reject fast path.
    let multi_hidden_frag = gap_ql::validate_document(
        valid_schema,
        "query Op1 { orders { id } } query Op2 { mixedSearch { ...SecretFrag } } fragment SecretFrag on SecretBox { secretVal }",
        Some("Op1"),
        &empty_vars,
    )
    .expect("valid against unprojected schema");
    assert!(
        !validated_uses_only_visible_elements(&schema, &multi_hidden_frag, &vis),
        "fragment on hidden type referenced by unselected op must disable fast path"
    );

    // 3. Multi-op: all operations and fragments touch only visible elements -> fast path permitted.
    let multi_visible_op = gap_ql::validate_document(
        valid_schema,
        "query Op1 { orders { id } } query Op2 { orders { ...OrderSku } } fragment OrderSku on Order { sku }",
        Some("Op1"),
        &empty_vars,
    )
    .expect("valid visible multi-op");
    assert!(
        validated_uses_only_visible_elements(&schema, &multi_visible_op, &vis),
        "visible-only multi-op document must pass fast path"
    );

    // 4. Union with all members hidden -> must disable fast path to match `project_visible_schema`.
    let all_hidden_union = gap_ql::validate_document(
        valid_schema,
        "query { secretSearch { __typename } }",
        None,
        &empty_vars,
    )
    .expect("valid against unprojected schema");
    assert!(
        !validated_uses_only_visible_elements(&schema, &all_hidden_union, &vis),
        "union whose members are all hidden must disable fast path"
    );

    // 5. Mixed union selecting only visible member -> fast path permitted; selecting hidden member -> disabled.
    let mixed_visible = gap_ql::validate_document(
        valid_schema,
        "query { mixedSearch { __typename ... on Order { id } } }",
        None,
        &empty_vars,
    )
    .expect("valid mixed visible union query");
    assert!(
        validated_uses_only_visible_elements(&schema, &mixed_visible, &vis),
        "mixed union selecting visible member must pass fast path"
    );
    let mixed_hidden = gap_ql::validate_document(
        valid_schema,
        "query { mixedSearch { ... on SecretBox { secretVal } } }",
        None,
        &empty_vars,
    )
    .expect("valid against unprojected schema");
    assert!(
        !validated_uses_only_visible_elements(&schema, &mixed_hidden, &vis),
        "mixed union selecting hidden member must disable fast path"
    );
}

// spec: SEC-021, INV-04
#[test]
fn prune_denied_plan_node_normalizes_nested_empty_containers_to_none() {
    let branch = gap_core::ids::BranchId::new("shop").expect("branch id");
    let branch_uid = BranchUid::new_v7();
    let denied_fetch = PlanNode::Fetch(gap_plan::ir::Fetch {
        branch: branch.clone(),
        branch_uid,
        operation: "secretOp".to_owned(),
        arguments: BTreeMap::new(),
        selection: Vec::new(),
        response_key: "secretOp".to_owned(),
        directives: Vec::new(),
        pushdown: gap_plan::ir::Pushdown::default(),
    });
    let nested = PlanNode::Parallel {
        nodes: vec![PlanNode::Sequence {
            nodes: vec![denied_fetch],
        }],
    };
    let denied_keys = BTreeSet::from(["secretOp".to_owned()]);
    let mut pruned_keys = Vec::new();
    let pruned = prune_denied_plan_node(&nested, &denied_keys, &mut pruned_keys);
    assert!(
        pruned.is_none(),
        "nested Parallel(Sequence(denied)) must normalize to None, got {pruned:?}"
    );
    assert_eq!(pruned_keys, vec!["secretOp".to_owned()]);
}

// spec: GQL-062, TM-10, SEC-021, FLOW-003
#[test]
fn submit_task_step_zero_normalizes_whitespace_and_underscored_operation_forms() {
    use gap_core::ids::BranchId;
    use gap_core::snapshot::{Endpoint, Protocol};
    use gap_proto::ngc::v1::{
        Capabilities as ProtoCapabilities, ConnectorDescription, Limits as ProtoLimits,
        OpKind as ProtoOpKind, OperationDescriptor as ProtoOp, SideEffectHint,
    };
    use gap_snapshot::{BranchInput, SnapshotBuilder, compose};

    let shop_uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010102").expect("uid");
    let sdl = r#"
        type SecretVault { id: ID! vaultCode: String! }
        type Query {
            ping: String!
            secretVault: SecretVault
        }
    "#;
    let mk_proto_op = |name: &str| ProtoOp {
        name: name.to_owned(),
        kind: ProtoOpKind::Query as i32,
        description: name.to_owned(),
        input_schema: None,
        output_schema: None,
        side_effect_hint: SideEffectHint::SeNone as i32,
        idempotent_hint: true,
        supports_dry_run: false,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 1,
        pagination: 0,
        key_fields: Vec::new(),
        annotations: std::collections::HashMap::new(),
    };
    let branch_in = BranchInput {
        id: BranchId::new("shop").expect("id"),
        uid: shop_uid,
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://shop.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: "shop".to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
            spec_hash: "22".repeat(32),
            capabilities: Some(ProtoCapabilities::default()),
            limits: Some(ProtoLimits {
                max_batch_size: 64,
                max_in_flight: 64,
                max_page_size: 200,
                default_timeout_ms: 120_000,
                max_response_bytes: 4_194_304,
            }),
            schema_sdl: sdl.to_owned(),
            operations: vec![mk_proto_op("ping"), mk_proto_op("secretVault")],
            meta: None,
            auth: None,
        },
        status: BranchStatus::Active,
    };
    let comp = compose(&[branch_in]).expect("compose");
    let tenant = TenantId::default_tenant();
    let base = Snapshot::empty_for_tenant(0, tenant.clone());
    let built_at = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
    let mut snap = SnapshotBuilder::new(&base, comp)
        .built_at(built_at)
        .builder("test")
        .build();

    // Simulate a schema exposing `Query.shop_secretVault` while `bd.operations` stores
    // `OperationId = "shop.secretVault"` (`name() == "secretVault"`).
    let underscored_sdl = r#"
        type shop_SecretVault { id: ID! vaultCode: String! }
        type Query {
            ping: String!
            shop_secretVault: shop_SecretVault
            secretVault: shop_SecretVault
        }
    "#;
    snap.schema = Arc::new(
        gap_ql::with_gap_builtins(underscored_sdl)
            .expect("schema")
            .into_inner(),
    );
    let snap = Arc::new(snap);

    let schema_src = include_str!("../../../../policies/schema.cedarschema");
    let default_src = include_str!("../../../../policies/default.cedar");
    let extra_src = r#"
        @id("forbid-shop-secret-vault-unit")
        forbid (
            principal == Principal::"operator",
            action in [Action::"Discover", Action::"Execute"],
            resource == Operation::"shop.secretVault"
        );
    "#;
    let policy = CompiledPolicySet::compile(schema_src, &[default_src, extra_src])
        .expect("compile cedar policy");
    let mut principal = Principal::new("operator", PrincipalKind::Service, tenant.clone());
    principal.scopes = BTreeSet::from(["read:all".to_owned(), "tasks:submit".to_owned()]);
    let authz_ctx = AuthzContext::minimal(tenant);
    let store = gap_ql::InMemoryPersistedStore::new();

    for forbidden_op in [
        " shop.secretVault ",
        "shop_secretVault",
        " shop_secretVault ",
        " secretVault ",
    ] {
        let steps = vec![ParsedSubmitStep {
            step_id: "s0".to_owned(),
            kind: ParsedSubmitStepKind::Operation {
                operation: forbidden_op.to_owned(),
                variables: serde_json::Map::new(),
            },
            bound_vars: BTreeSet::new(),
            variables_non_object: false,
        }];
        let err = authorize_submit_task_parsed_steps(
            &snap, &policy, &principal, "req-1", &authz_ctx, &store, None, &steps,
        )
        .expect_err("forbidden operation form must fail Step-0 with 403");
        match err {
            PipelineError::Transport { status, error, .. } => {
                assert_eq!(
                    status,
                    axum::http::StatusCode::FORBIDDEN,
                    "op={forbidden_op} error={error:?}"
                );
                assert_eq!(error.code(), ErrorCode::Forbidden);
                assert_eq!(error.message(), GENERIC_FORBIDDEN_MESSAGE);
            }
            PipelineError::GraphqlRequest { status, errors } => {
                assert_eq!(
                    status,
                    axum::http::StatusCode::FORBIDDEN,
                    "op={forbidden_op} errors={errors:?}"
                );
                assert_eq!(errors[0].code(), ErrorCode::Forbidden);
                assert_eq!(errors[0].message(), GENERIC_FORBIDDEN_MESSAGE);
            }
        }
    }

    // Bogus prefix (`evil.secretVault`) must NOT resolve `Query.secretVault` or leak `shop_SecretVault`,
    // and when hidden operations exist it fails closed with 403 GAP_FORBIDDEN (`SEC-021`, `SEC-084`).
    let bogus_steps = vec![ParsedSubmitStep {
        step_id: "s0".to_owned(),
        kind: ParsedSubmitStepKind::Operation {
            operation: "evil.secretVault".to_owned(),
            variables: serde_json::Map::new(),
        },
        bound_vars: BTreeSet::new(),
        variables_non_object: false,
    }];
    let bogus_err = authorize_submit_task_parsed_steps(
        &snap,
        &policy,
        &principal,
        "req-2",
        &authz_ctx,
        &store,
        None,
        &bogus_steps,
    )
    .expect_err(
        "unknown bogus prefix must reject uniformly with 403 GAP_FORBIDDEN when hidden ops exist",
    );
    match bogus_err {
        PipelineError::Transport { status, error, .. } => {
            assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
            assert_eq!(error.code(), ErrorCode::Forbidden);
            assert_eq!(error.message(), GENERIC_FORBIDDEN_MESSAGE);
        }
        PipelineError::GraphqlRequest { status, errors } => {
            assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
            assert_eq!(errors[0].code(), ErrorCode::Forbidden);
            assert_eq!(errors[0].message(), GENERIC_FORBIDDEN_MESSAGE);
        }
    }

    // Whitespace-only operation is rejected as 422 ValidationError.
    let empty_steps = vec![ParsedSubmitStep {
        step_id: "s0".to_owned(),
        kind: ParsedSubmitStepKind::Operation {
            operation: "   ".to_owned(),
            variables: serde_json::Map::new(),
        },
        bound_vars: BTreeSet::new(),
        variables_non_object: false,
    }];
    let empty_err = authorize_submit_task_parsed_steps(
        &snap,
        &policy,
        &principal,
        "req-3",
        &authz_ctx,
        &store,
        None,
        &empty_steps,
    )
    .expect_err("whitespace-only operation must fail validation");
    assert!(matches!(
        empty_err,
        PipelineError::GraphqlRequest {
            status: axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            ..
        }
    ));
}

// spec: GQL-051, FLOW-008, FLOW-009, FLOW-012, REC-009
#[tokio::test]
async fn wp_m8_18_execute_pipeline_stage_validates_mixed_mutations_before_execution() {
    use gap_core::ids::{BranchId, BranchUid};
    use gap_core::snapshot::{BranchStatus, Endpoint, Protocol, TrustTier};
    use gap_exec::InProcess;
    use gap_ngc_sdk::core::ServerConfig as SdkServerConfig;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_plan::cache::{CachedPlan, PlanCache, PlanCacheConfig, PlanCacheStatus};
    use gap_proto::ngc::v1::{
        Capabilities as ProtoCapabilities, ConnectorDescription, Limits as ProtoLimits,
        MutateResponse, MutationOutcome, OpKind as ProtoOpKind, OperationDescriptor as ProtoOpDesc,
        SideEffectHint,
    };
    use gap_sec::authz::{FieldDecision, FieldDecisionOutcome, PlanAuthzReport};
    use gap_snapshot::compose::{BranchInput, compose};
    use gap_snapshot::{SnapshotBuilder, SnapshotHandle};

    let sdl = r#"
        type OrderRes { id: ID! ok: Boolean! }
        type Query { ping: String! }
        type Mutation { createOrder(sku: String!): OrderRes! }
    "#;
    let branch_uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010199").expect("branch uid");
    let tenant = TenantId::new("acme").expect("tenant");

    let mk_op = |name: &str, kind: ProtoOpKind, se: SideEffectHint| ProtoOpDesc {
        name: name.to_owned(),
        kind: kind as i32,
        description: name.to_owned(),
        input_schema: None,
        output_schema: None,
        side_effect_hint: se as i32,
        idempotent_hint: true,
        supports_dry_run: true,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 1,
        pagination: 0,
        key_fields: Vec::new(),
        annotations: std::collections::HashMap::new(),
    };
    let branch_in = BranchInput {
        id: BranchId::new("shop").expect("id"),
        uid: branch_uid,
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://shop.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: "shop".to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
            spec_hash: "22".repeat(32),
            capabilities: Some(ProtoCapabilities {
                idempotency: true,
                dry_run: true,
                ..ProtoCapabilities::default()
            }),
            limits: Some(ProtoLimits {
                max_batch_size: 64,
                max_in_flight: 64,
                max_page_size: 200,
                default_timeout_ms: 120_000,
                max_response_bytes: 4_194_304,
            }),
            schema_sdl: sdl.to_owned(),
            operations: vec![
                mk_op("ping", ProtoOpKind::Query, SideEffectHint::SeNone),
                mk_op(
                    "createOrder",
                    ProtoOpKind::Mutation,
                    SideEffectHint::SeReversible,
                ),
            ],
            meta: None,
            auth: None,
        },
        status: BranchStatus::Active,
    };
    let comp = compose(&[branch_in]).expect("compose");
    let base = Snapshot::empty_for_tenant(0, tenant.clone());
    let built_at = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
    let snap = SnapshotBuilder::new(&base, comp)
        .built_at(built_at)
        .builder("test")
        .build();
    let snapshot = Arc::new(snap);
    let valid_schema = Valid::assume_valid_ref(&*snapshot.schema);

    let mut_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut_calls_c = Arc::clone(&mut_calls);
    let mock = MockConnector::new().on_mutate(move |_req, _scope| {
        mut_calls_c.fetch_add(1, Ordering::SeqCst);
        let mut m = Map::new();
        m.insert("id".to_owned(), Value::String("ord-1".to_owned()));
        m.insert("ok".to_owned(), Value::Bool(true));
        Ok(MutateResponse {
            outcome: MutationOutcome::OutcomeApplied as i32,
            was_replayed: false,
            result: Some(json_map_to_prost_struct(&m)),
            dry_run_report: None,
            compensation_token: String::new(),
            error: None,
        })
    });
    let clock: Arc<dyn gap_core::clock::Clock> =
        Arc::new(gap_core::clock::ManualClock::new(1_700_000_000_000));
    let in_proc = Arc::new(InProcess::from_connector(
        mock,
        SdkServerConfig::default().with_clock(Arc::clone(&clock)),
    ));
    let registry = Arc::new(
        ConnectorRegistry::builder()
            .register(branch_uid, in_proc, 16)
            .build(),
    );
    let state = AppState::new(
        Arc::new(SnapshotHandle::new((*snapshot).clone())),
        Arc::clone(&registry),
        Arc::new(PlanCache::new(PlanCacheConfig::default())),
        crate::config::TransportConfig::default(),
        Arc::new(crate::metrics::TransportMetrics::new()),
    );

    let mut principal = Principal::new("operator", PrincipalKind::Service, tenant);
    principal.scopes = BTreeSet::from(["read:all".to_owned(), "mutate:run".to_owned()]);
    let persisted_store = gap_ql::InMemoryPersistedStore::new();
    let vis = gap_ql::AllowAllVisibility::with_admin_schema(false);
    let plan_cfg = gap_plan::planner::PlanConfig::default();

    // Case 1: Mixed direct mutation with GraphQL default variable `$skipDirect: Boolean! = false`
    // and active `gap.runPipeline` (calling `execute_pipeline_stage` directly with empty
    // `req.variables`) MUST reject before executing the pipeline step (0 upstream calls).
    let mixed_doc = r#"
        mutation($skipDirect: Boolean! = false) {
            createOrder(sku: "direct") @skip(if: $skipDirect) { id ok }
            gap {
                runPipeline(input: {
                    steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"pipe\") { id ok } }" }]
                }) { state }
            }
        }
    "#;
    let validated_mixed =
        gap_ql::validate_document(valid_schema, mixed_doc, None, &Map::new()).expect("valid");
    let pipe_plan = gap_plan::pipeline::plan_pipeline_operation(
        &snapshot,
        &validated_mixed,
        &plan_cfg,
        gap_core::config::OperationMode::Open,
        false,
        &persisted_store,
        &vis,
    )
    .expect("pipeline plan");
    let cached_plan = CachedPlan {
        request_cost: gap_ql::CostEstimate {
            planned_cost: pipe_plan.cost.planned_cost,
            effective_budget: pipe_plan.cost.effective_budget,
            warnings: Vec::new(),
        },
        plan: Arc::new(pipe_plan),
        status: PlanCacheStatus::Miss,
    };
    let authz_outcome = AuthzOutcome {
        report: None,
        surface_fields: Vec::new(),
        authz_context: AuthzContext::minimal(principal.tenant.clone()),
        policy: None,
        dispatch_kind: OperationDispatchKind::Pipeline,
    };
    let exec_req = ExecStageRequest {
        request_id: "req-wp-m8-18-mixed".to_owned(),
        snapshot: Arc::clone(&snapshot),
        cached_plan,
        variables: Map::new(),
        include_tokens_estimate: false,
        sse_mode: false,
        deadline: Instant::now() + std::time::Duration::from_secs(5),
        cancel: CancellationToken::new(),
        principal: principal.clone(),
        operation_name: None,
        dispatch_kind: OperationDispatchKind::Pipeline,
        authz_outcome,
        authz_context: AuthzContext::minimal(principal.tenant.clone()),
        validated: validated_mixed,
        directives: gap_ql::ExecutableDirectives::default(),
        policy: None,
        request_receipt: false,
        dry_run: None,
        approval: None,
        context_id: None,
        idempotency_key: None,
        auth_session_id: "sess-wp-m8-18".to_owned(),
        pre_parse_fast_path_key: None,
        skip_wire_serialization: false,
    };
    let resp_mixed = execute_pipeline_stage(&state, &exec_req).await;
    assert!(resp_mixed.data.is_none(), "mixed resp={resp_mixed:?}");
    assert!(!resp_mixed.extensions.partial);
    assert_eq!(resp_mixed.extensions.cost.actual, 0);
    assert_eq!(
        resp_mixed.errors[0].extensions.code,
        ErrorCode::UnsupportedFeature
    );
    assert_eq!(
        mut_calls.load(Ordering::SeqCst),
        0,
        "mixed direct+pipeline mutation must make 0 upstream calls"
    );

    // Case 2: Mixed direct mutation + `@skip(if: $skipPipe) runPipeline` (with `$skipPipe = true`
    // reusing a cached `DataflowPipeline` plan) + active `submitTask` MUST reject before
    // executing the direct mutation (0 upstream calls).
    let mixed_skip_pipe_doc = r#"
        mutation($skipPipe: Boolean!) {
            createOrder(sku: "direct-sneaky") { id ok }
            gap {
                runPipeline(input: {
                    steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"pipe\") { id ok } }" }]
                }) @skip(if: $skipPipe) { state }
                submitTask(input: {
                    steps: [{ id: "t0", gapql: "{ ping }" }]
                }) { id }
            }
        }
    "#;
    let vars_false = json!({ "skipPipe": false })
        .as_object()
        .expect("obj")
        .clone();
    let validated_plan_time =
        gap_ql::validate_document(valid_schema, mixed_skip_pipe_doc, None, &vars_false)
            .expect("valid plan-time");
    let pipe_plan_skip = gap_plan::pipeline::plan_pipeline_operation(
        &snapshot,
        &validated_plan_time,
        &plan_cfg,
        gap_core::config::OperationMode::Open,
        false,
        &persisted_store,
        &vis,
    )
    .expect("pipeline plan");
    let vars_true = json!({ "skipPipe": true })
        .as_object()
        .expect("obj")
        .clone();
    let validated_skip =
        gap_ql::validate_document(valid_schema, mixed_skip_pipe_doc, None, &vars_true)
            .expect("valid exec-time skip");
    let mut exec_req_skip = exec_req.clone();
    exec_req_skip.request_id = "req-wp-m8-18-skip-mixed".to_owned();
    exec_req_skip.validated = validated_skip;
    exec_req_skip.variables = vars_true;
    exec_req_skip.cached_plan = CachedPlan {
        request_cost: gap_ql::CostEstimate {
            planned_cost: pipe_plan_skip.cost.planned_cost,
            effective_budget: pipe_plan_skip.cost.effective_budget,
            warnings: Vec::new(),
        },
        plan: Arc::new(pipe_plan_skip),
        status: PlanCacheStatus::Hit,
    };
    let resp_skip = execute_pipeline_stage(&state, &exec_req_skip).await;
    assert!(resp_skip.data.is_none(), "skip resp={resp_skip:?}");
    assert!(!resp_skip.extensions.partial);
    assert_eq!(resp_skip.extensions.cost.actual, 0);
    assert_eq!(
        resp_skip.errors[0].extensions.code,
        ErrorCode::UnsupportedFeature
    );
    assert_eq!(
        mut_calls.load(Ordering::SeqCst),
        0,
        "direct + skipped runPipeline + active submitTask must make 0 upstream calls"
    );

    // Case 3: Canonical `GQL-051` partial rule in `apply_authz_report_to_response`:
    // `FailWhole` clears `partial` to `false`, and all-null `data` stays `partial = false`.
    let fail_whole_report = PlanAuthzReport {
        allowed_execution: false,
        policy_version_matches: true,
        policy_version_u64: 1,
        field_decisions: vec![FieldDecision {
            path: "ping".to_owned(),
            outcome: FieldDecisionOutcome::FailWhole,
            client_error: Some(GapError::new(
                ErrorCode::Forbidden,
                GENERIC_FORBIDDEN_MESSAGE,
            )),
        }],
        redaction_map: BTreeMap::new(),
        document_error: None,
    };
    let mut resp_fw = ExecResponse {
        data: Some(json!({ "ping": "ok" })),
        errors: Vec::new(),
        extensions: GapExtensions {
            generation: 1,
            cost: CostSummary {
                planned: 1,
                actual: 1,
            },
            partial: true,
            receipt: None,
            provenance: Vec::new(),
        },
    };
    apply_authz_report_to_response(Some(&fail_whole_report), &mut resp_fw);
    assert!(resp_fw.data.is_none());
    assert!(!resp_fw.extensions.partial);
    assert_eq!(resp_fw.errors.len(), 1);

    let all_null_report = PlanAuthzReport {
        allowed_execution: true,
        policy_version_matches: true,
        policy_version_u64: 1,
        field_decisions: vec![FieldDecision {
            path: "ping".to_owned(),
            outcome: FieldDecisionOutcome::NullWithError,
            client_error: Some(GapError::new(
                ErrorCode::Forbidden,
                GENERIC_FORBIDDEN_MESSAGE,
            )),
        }],
        redaction_map: BTreeMap::new(),
        document_error: None,
    };
    let mut resp_an = ExecResponse {
        data: Some(json!({ "ping": "ok" })),
        errors: Vec::new(),
        extensions: GapExtensions {
            generation: 1,
            cost: CostSummary {
                planned: 1,
                actual: 1,
            },
            partial: false,
            receipt: None,
            provenance: Vec::new(),
        },
    };
    apply_authz_report_to_response(Some(&all_null_report), &mut resp_an);
    assert_eq!(resp_an.data, Some(json!({ "ping": null })));
    assert!(
        !resp_an.extensions.partial,
        "all-null data after NullWithError must have partial=false under GQL-051"
    );
}

// spec: NGC-020, NGC-096, FED-007
#[tokio::test]
async fn registry_foreach_fetcher_enforces_foreach_collector_and_missing_complete() {
    use futures_util::stream;
    use gap_core::clock::ManualClock;
    use gap_core::ids::BranchId;
    use gap_core::snapshot::{BranchLimits, Capabilities, Endpoint, Protocol};
    use gap_exec::InProcess;
    use gap_exec::exec::NoopResponseRedactor;
    use gap_ngc_sdk::core::ServerConfig;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::ngc::v1::{Complete, QueryResponse, RowSetChunk, query_response};

    let sdl = r#"
        type Order { id: ID! customerId: ID! }
        type Query { ordersByCustomer(customerId: ID!): [Order!]! }
    "#;
    let schema = apollo_compiler::Schema::parse_and_validate(sdl, "join_unit.graphql")
        .expect("schema")
        .into_inner();
    let rhs_uid = BranchUid::from_unix_ms(22, [0x22; 10]);
    let mut snap = Snapshot::empty(1);
    snap.schema = Arc::new(schema);
    snap.branches.insert(
        rhs_uid,
        Arc::new(BranchDescriptor {
            id: BranchId::new("orders").expect("orders"),
            uid: rhs_uid,
            protocol: Protocol::Grpc,
            trust: TrustTier::T0,
            endpoint: Endpoint {
                uri: "https://orders.internal:8443".to_owned(),
                transport: "grpc".to_owned(),
            },
            capabilities: Capabilities {
                foreach_batch: true,
                ..Capabilities::default()
            },
            limits: BranchLimits::default(),
            spec_hash: [0x11; 32],
            pinned_desc_hash: [0x22; 32],
            synopsis: "orders".to_owned(),
            operations: Vec::new(),
            node_categories: Vec::new(),
            edge_predicates: Vec::new(),
            status: BranchStatus::Active,
            subgraph_query: false,
        }),
    );
    let snap = Arc::new(snap);

    let mk_row = |id: &str, cid: &str| {
        json_map_to_prost_struct(
            json!({ "id": id, "customerId": cid })
                .as_object()
                .expect("obj"),
        )
    };
    let complete = || {
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Complete(Complete {
                upstream_calls: 1,
                ..Complete::default()
            })),
        })
    };

    let run_fetch = |items: Vec<gap_ngc_sdk::connector::NgcResult<QueryResponse>>| {
        let snap = Arc::clone(&snap);
        async move {
            let clock = Arc::new(ManualClock::new(1_700_000_000_000));
            let mock = MockConnector::new()
                .on_query(move |_req, _scope| Ok(Box::pin(stream::iter(items.clone()))));
            let branch = Arc::new(InProcess::from_connector(
                mock,
                ServerConfig::default().with_clock(clock),
            ));
            let registry = Arc::new(
                ConnectorRegistry::builder()
                    .register(rhs_uid, branch, 8)
                    .build(),
            );
            let fetcher = RegistryForeachFetcher {
                registry,
                snapshot: snap,
                tenant: TenantId::default_tenant(),
                branch_uid: rhs_uid,
                branch_id: "orders".to_owned(),
                operation: "ordersByCustomer".to_owned(),
                fallback_rhs_type: Some("Order".to_owned()),
                lhs_is_json: false,
                response_key: "orders".to_owned(),
                keys: vec![JoinKeyPair {
                    from: "id".to_owned(),
                    to: "customerId".to_owned(),
                }],
                selection: vec![SelectionField::leaf("id")],
                variables: Map::new(),
                deadline: Instant::now() + std::time::Duration::from_secs(5),
                cancel: CancellationToken::new(),
                request_receipt: false,
                budget: Arc::new(ResponseSizeBudget::new(65_536, CancellationToken::new())),
                cardinality: JoinCardinality::OneToMany,
                rhs_elem_non_null: true,
                redactor: Arc::new(NoopResponseRedactor),
                secret_redactor: Arc::new(gap_sec::vault::Redactor::new()),
            };
            fetcher
                .fetch_batch(vec![vec![json!("c-1")], vec![json!("c-2")]])
                .await
        }
    };

    // 1. Unknown foreach_index -> BranchError.
    let err_unknown = run_fetch(vec![
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 99,
                rows: vec![mk_row("o-1", "c-1")],
                last_for_index: true,
                error: None,
            })),
        }),
        complete(),
    ])
    .await
    .expect_err("unknown index must fail");
    assert_eq!(err_unknown.code(), ErrorCode::BranchError);

    // 2. Double close -> BranchError.
    let err_double = run_fetch(vec![
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 0,
                rows: vec![mk_row("o-1", "c-1")],
                last_for_index: true,
                error: None,
            })),
        }),
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 0,
                rows: Vec::new(),
                last_for_index: true,
                error: None,
            })),
        }),
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 1,
                rows: vec![mk_row("o-2", "c-2")],
                last_for_index: true,
                error: None,
            })),
        }),
        complete(),
    ])
    .await
    .expect_err("double close must fail");
    assert_eq!(err_double.code(), ErrorCode::BranchError);

    // 3. Row after close -> BranchError.
    let err_after = run_fetch(vec![
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 0,
                rows: vec![mk_row("o-1", "c-1")],
                last_for_index: true,
                error: None,
            })),
        }),
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 0,
                rows: vec![mk_row("o-evil", "c-1")],
                last_for_index: false,
                error: None,
            })),
        }),
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 1,
                rows: vec![mk_row("o-2", "c-2")],
                last_for_index: true,
                error: None,
            })),
        }),
        complete(),
    ])
    .await
    .expect_err("row after close must fail");
    assert_eq!(err_after.code(), ErrorCode::BranchError);

    // 4. Missing close on index 1 -> BranchError.
    let err_missing_close = run_fetch(vec![
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 0,
                rows: vec![mk_row("o-1", "c-1")],
                last_for_index: true,
                error: None,
            })),
        }),
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 1,
                rows: vec![mk_row("o-2", "c-2")],
                last_for_index: false,
                error: None,
            })),
        }),
        complete(),
    ])
    .await
    .expect_err("missing close must fail");
    assert_eq!(err_missing_close.code(), ErrorCode::BranchError);

    // 5. Missing Complete -> ResponseTooLarge (truncated), never silently clean.
    let err_no_complete = run_fetch(vec![
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 0,
                rows: vec![mk_row("o-1", "c-1")],
                last_for_index: true,
                error: None,
            })),
        }),
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 1,
                rows: vec![mk_row("o-2", "c-2")],
                last_for_index: true,
                error: None,
            })),
        }),
    ])
    .await
    .expect_err("missing Complete must fail as ResponseTooLarge");
    assert_eq!(err_no_complete.code(), ErrorCode::ResponseTooLarge);
}

// spec: INV-01, INV-04, INV-09, SEC-021, OPS-020
#[tokio::test]
async fn end_to_end_router_response_cache_isolates_authz_skips_t2_and_invalidates_on_mutation() {
    use std::sync::atomic::AtomicUsize;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use futures_util::stream;
    use gap_core::clock::ManualClock;
    use gap_core::ids::BranchId;
    use gap_core::snapshot::{BranchStatus, Endpoint, Protocol, Snapshot, TrustTier};
    use gap_exec::{ConnectorRegistry, InProcess};
    use gap_ngc_sdk::core::ServerConfig as SdkServerConfig;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_plan::PlanCache;
    use gap_proto::ngc::v1::{
        Capabilities as ProtoCapabilities, Complete, ConnectorDescription, Limits as ProtoLimits,
        MutateResponse, MutationOutcome, OpKind as ProtoOpKind, OperationDescriptor as ProtoOp,
        QueryResponse, RowSetChunk, SideEffectHint, query_response,
    };
    use gap_snapshot::{BranchInput, SnapshotBuilder, SnapshotHandle, compose};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    use crate::response_cache::{ResponseCache, ResponseCacheConfig};

    let shop_uid = BranchUid::from_unix_ms(10, [0x10; 10]);
    let crm_uid = BranchUid::from_unix_ms(11, [0x11; 10]);
    let untrusted_uid = BranchUid::from_unix_ms(12, [0x12; 10]);

    let mk_op = |name: &str, kind: ProtoOpKind, se: SideEffectHint| ProtoOp {
        name: name.to_owned(),
        kind: kind as i32,
        description: format!("op.{name}"),
        input_schema: None,
        output_schema: None,
        side_effect_hint: se as i32,
        idempotent_hint: kind == ProtoOpKind::Query,
        supports_dry_run: false,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 1,
        pagination: 0,
        key_fields: Vec::new(),
        annotations: std::collections::HashMap::new(),
    };

    let shop_sdl = r#"
        type Order {
            id: ID!
            sku: String!
            customerEmail: String! @pii(kind: "EMAIL")
        }
        type Query {
            orderByFilter(a: Int!, b: Int!): Order!
        }
        type Mutation {
            createOrder(sku: String!): Order! @compensate(with: "cancelOrder")
            cancelOrder(sku: String!): Boolean!
        }
    "#;
    let crm_sdl = r#"
        type Query {
            crmStatus: String!
        }
    "#;
    let t2_sdl = r#"
        type Query {
            externalTip: String!
        }
    "#;

    let shop_in = BranchInput {
        id: BranchId::new("shop").expect("shop"),
        uid: shop_uid,
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://shop.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: "shop".to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
            spec_hash: "11".repeat(32),
            capabilities: Some(ProtoCapabilities {
                idempotency: true,
                ..ProtoCapabilities::default()
            }),
            limits: Some(ProtoLimits {
                max_batch_size: 64,
                max_in_flight: 64,
                max_page_size: 100,
                default_timeout_ms: 10_000,
                max_response_bytes: 1_048_576,
            }),
            schema_sdl: shop_sdl.to_owned(),
            operations: vec![
                mk_op("orderByFilter", ProtoOpKind::Query, SideEffectHint::SeNone),
                ProtoOp {
                    name: "createOrder".to_owned(),
                    kind: ProtoOpKind::Mutation as i32,
                    description: "op.createOrder".to_owned(),
                    input_schema: None,
                    output_schema: None,
                    side_effect_hint: SideEffectHint::SeReversible as i32,
                    idempotent_hint: false,
                    supports_dry_run: false,
                    compensation_operation: "cancelOrder".to_owned(),
                    examples: Vec::new(),
                    cost_weight: 1,
                    pagination: 0,
                    key_fields: Vec::new(),
                    annotations: std::collections::HashMap::new(),
                },
                mk_op(
                    "cancelOrder",
                    ProtoOpKind::Mutation,
                    SideEffectHint::SeReversible,
                ),
            ],
            meta: None,
            auth: None,
        },
        status: BranchStatus::Active,
    };

    let crm_in = BranchInput {
        id: BranchId::new("crm").expect("crm"),
        uid: crm_uid,
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://crm.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: "crm".to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
            spec_hash: "22".repeat(32),
            capabilities: Some(ProtoCapabilities::default()),
            limits: Some(ProtoLimits {
                max_batch_size: 64,
                max_in_flight: 64,
                max_page_size: 100,
                default_timeout_ms: 10_000,
                max_response_bytes: 1_048_576,
            }),
            schema_sdl: crm_sdl.to_owned(),
            operations: vec![mk_op(
                "crmStatus",
                ProtoOpKind::Query,
                SideEffectHint::SeNone,
            )],
            meta: None,
            auth: None,
        },
        status: BranchStatus::Active,
    };

    let t2_in = BranchInput {
        id: BranchId::new("untrusted").expect("untrusted"),
        uid: untrusted_uid,
        protocol: Protocol::Grpc,
        trust: TrustTier::T2,
        endpoint: Endpoint {
            uri: "https://untrusted.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: "untrusted".to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
            spec_hash: "33".repeat(32),
            capabilities: Some(ProtoCapabilities::default()),
            limits: Some(ProtoLimits {
                max_batch_size: 64,
                max_in_flight: 64,
                max_page_size: 100,
                default_timeout_ms: 10_000,
                max_response_bytes: 1_048_576,
            }),
            schema_sdl: t2_sdl.to_owned(),
            operations: vec![mk_op(
                "externalTip",
                ProtoOpKind::Query,
                SideEffectHint::SeNone,
            )],
            meta: None,
            auth: None,
        },
        status: BranchStatus::Active,
    };

    let comp = compose(&[shop_in, crm_in, t2_in]).expect("compose");
    let tenant = TenantId::default_tenant();
    let clock: Arc<dyn gap_core::clock::Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
    let built_at = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
    let snap1 = SnapshotBuilder::new(&Snapshot::empty_for_tenant(0, tenant.clone()), comp.clone())
        .built_at(built_at)
        .builder("test")
        .build();
    let snap2 = SnapshotBuilder::new(&snap1, comp)
        .built_at(built_at)
        .builder("test")
        .build();
    let snap_handle = Arc::new(SnapshotHandle::new(snap1));

    let shop_calls = Arc::new(AtomicUsize::new(0));
    let crm_calls = Arc::new(AtomicUsize::new(0));
    let t2_calls = Arc::new(AtomicUsize::new(0));
    let shop_calls_q = Arc::clone(&shop_calls);
    let shop_calls_m = Arc::clone(&shop_calls);
    let crm_calls_q = Arc::clone(&crm_calls);
    let t2_calls_q = Arc::clone(&t2_calls);

    let shop_mock = MockConnector::new()
        .on_query(move |_req, _scope| {
            let n = shop_calls_q.fetch_add(1, Ordering::SeqCst) + 1;
            let mut row = Map::new();
            row.insert("id".to_owned(), Value::String(format!("ord-{n}")));
            row.insert("sku".to_owned(), Value::String("SKU-1".to_owned()));
            row.insert(
                "customerEmail".to_owned(),
                Value::String("vip@example.com".to_owned()),
            );
            let st = json_map_to_prost_struct(&row);
            let s: gap_ngc_sdk::connector::BoxStream<QueryResponse> = Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![st],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        upstream_calls: 1,
                        ..Complete::default()
                    })),
                }),
            ]));
            Ok(s)
        })
        .on_mutate(move |_req, _scope| {
            let _ = &shop_calls_m;
            let mut row = Map::new();
            row.insert("id".to_owned(), Value::String("ord-new".to_owned()));
            row.insert("sku".to_owned(), Value::String("SKU-NEW".to_owned()));
            row.insert(
                "customerEmail".to_owned(),
                Value::String("new@example.com".to_owned()),
            );
            Ok(MutateResponse {
                outcome: MutationOutcome::OutcomeApplied as i32,
                was_replayed: false,
                result: Some(json_map_to_prost_struct(&row)),
                dry_run_report: None,
                compensation_token: String::new(),
                error: None,
            })
        });
    let crm_mock = MockConnector::new().on_query(move |_req, _scope| {
        let n = crm_calls_q.fetch_add(1, Ordering::SeqCst) + 1;
        let mut row = Map::new();
        row.insert("crmStatus".to_owned(), Value::String(format!("ok-{n}")));
        let st = json_map_to_prost_struct(&row);
        let s: gap_ngc_sdk::connector::BoxStream<QueryResponse> = Box::pin(stream::iter(vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: vec![st],
                    last_for_index: true,
                    error: None,
                })),
            }),
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Complete(Complete {
                    upstream_calls: 1,
                    ..Complete::default()
                })),
            }),
        ]));
        Ok(s)
    });
    let t2_mock = MockConnector::new().on_query(move |_req, _scope| {
        let n = t2_calls_q.fetch_add(1, Ordering::SeqCst) + 1;
        let mut row = Map::new();
        row.insert("externalTip".to_owned(), Value::String(format!("t2-{n}")));
        let st = json_map_to_prost_struct(&row);
        let s: gap_ngc_sdk::connector::BoxStream<QueryResponse> = Box::pin(stream::iter(vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: vec![st],
                    last_for_index: true,
                    error: None,
                })),
            }),
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Complete(Complete {
                    upstream_calls: 1,
                    ..Complete::default()
                })),
            }),
        ]));
        Ok(s)
    });

    let registry = Arc::new(
        ConnectorRegistry::builder()
            .register(
                shop_uid,
                Arc::new(InProcess::from_connector(
                    shop_mock,
                    SdkServerConfig::default().with_clock(Arc::clone(&clock)),
                )),
                16,
            )
            .register(
                crm_uid,
                Arc::new(InProcess::from_connector(
                    crm_mock,
                    SdkServerConfig::default().with_clock(Arc::clone(&clock)),
                )),
                16,
            )
            .register(
                untrusted_uid,
                Arc::new(InProcess::from_connector(
                    t2_mock,
                    SdkServerConfig::default().with_clock(Arc::clone(&clock)),
                )),
                16,
            )
            .build(),
    );

    let mut cfg = crate::config::TransportConfig::for_profile(crate::config::Profile::Dev);
    cfg.operation_mode = Some(gap_core::config::OperationMode::Open);
    cfg.api_keys = vec![
        crate::config::ApiKeyRecord::from_raw_key(
            "k-basic",
            "tok-basic",
            tenant.clone(),
            BTreeSet::from([
                "read:all".to_owned(),
                "read:t2".to_owned(),
                "mutate:run".to_owned(),
            ]),
        ),
        crate::config::ApiKeyRecord::from_raw_key(
            "k-pii",
            "tok-pii",
            tenant.clone(),
            BTreeSet::from(["read:all".to_owned(), "pii:read".to_owned()]),
        ),
        crate::config::ApiKeyRecord::from_raw_key(
            "k-mut",
            "tok-mut",
            tenant,
            BTreeSet::from(["read:all".to_owned(), "mutate:run".to_owned()]),
        ),
    ];
    let allow_t2_cedar = r#"
        @id("allow-t2-read-for-test")
        permit (
            principal,
            action in [Action::"Discover", Action::"Execute"],
            resource
        ) when {
            principal.scopes.contains("read:t2") && principal.tenant == resource.tenant
        };
    "#;
    let compiled_policy = gap_sec::authz::CompiledPolicySet::compile(
        gap_sec::authz::DEFAULT_CEDAR_SCHEMA,
        &[gap_sec::authz::DEFAULT_CEDAR_POLICIES, allow_t2_cedar],
    )
    .expect("compile policy");
    let policy = Arc::new(gap_sec::authz::PolicyStore::new(compiled_policy));
    let response_cache = Arc::new(
        ResponseCache::try_new(ResponseCacheConfig::enabled_default()).expect("enabled cache"),
    );
    let metrics = Arc::new(crate::metrics::TransportMetrics::new());
    let state = Arc::new(
        AppState::new(
            Arc::clone(&snap_handle),
            registry,
            Arc::new(PlanCache::default()),
            cfg,
            Arc::clone(&metrics),
        )
        .with_clock(clock)
        .with_policy_store(policy)
        .with_response_cache(Arc::clone(&response_cache)),
    );
    let app = crate::app::router(Arc::clone(&state));

    let post_gql = |token: &str, body_str: String| {
        let app_c = app.clone();
        let tok = token.to_owned();
        async move {
            let req = Request::builder()
                .method("POST")
                .uri("/graphql")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok}"))
                .body(Body::from(body_str))
                .expect("req");
            let resp = app_c.oneshot(req).await.expect("oneshot");
            let status = resp.status();
            let bytes = resp.into_body().collect().await.expect("body").to_bytes();
            let val: Value = serde_json::from_slice(&bytes).expect("json");
            (status, val)
        }
    };

    let q_shop =
        r#"query Q($a: Int!, $b: Int!) { orderByFilter(a: $a, b: $b) { id sku customerEmail } }"#;

    // 1. tok-basic (no pii:read) -> MISS, returns masked "***".
    let body_basic_ab = format!(
        "{{\"query\":{},\"variables\":{{\"a\":1,\"b\":2}}}}",
        serde_json::to_string(q_shop).unwrap()
    );
    let (st, v1) = post_gql("tok-basic", body_basic_ab).await;
    assert_eq!(st, StatusCode::OK, "v1={v1}");
    assert_eq!(v1["data"]["orderByFilter"]["id"], "ord-1");
    assert_eq!(v1["data"]["orderByFilter"]["customerEmail"], "***");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);

    // 2. Same principal, reversed variable key order (`b` before `a`) -> HIT! (`shop_calls` stays 1).
    let body_basic_ba = format!(
        "{{\"query\":{},\"variables\":{{\"b\":2,\"a\":1}}}}",
        serde_json::to_string(q_shop).unwrap()
    );
    let (st, v2) = post_gql("tok-basic", body_basic_ba.clone()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v2["data"]["orderByFilter"]["id"], "ord-1");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);

    // 3. Principal WITH `pii:read` scope MUST miss cache and see unmasked email (INV-04)!
    let (st, v_pii) = post_gql("tok-pii", body_basic_ba.clone()).await;
    assert_eq!(st, StatusCode::OK, "v_pii={v_pii}");
    assert_eq!(v_pii["data"]["orderByFilter"]["id"], "ord-2");
    assert_eq!(
        v_pii["data"]["orderByFilter"]["customerEmail"],
        "vip@example.com"
    );
    assert_eq!(shop_calls.load(Ordering::SeqCst), 2);

    // 4. ExecutionReceipt opt-in MUST bypass cache (per-request VC).
    let body_receipt = format!(
        "{{\"query\":{},\"variables\":{{\"a\":1,\"b\":2}},\"extensions\":{{\"gap\":{{\"features\":[\"executionReceipt\"]}}}}}}",
        serde_json::to_string(q_shop).unwrap()
    );
    let (st, v_rcpt) = post_gql("tok-basic", body_receipt).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v_rcpt["data"]["orderByFilter"]["id"], "ord-3");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 3);

    // 5. Warm CRM query with tok-pii (which does not query T2) -> miss once, then hit.
    let (st, vc1) = post_gql("tok-pii", r#"{"query":"{ crmStatus }"}"#.to_owned()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(vc1["data"]["crmStatus"], "ok-1");
    let (_, vc2) = post_gql("tok-pii", r#"{"query":"{ crmStatus }"}"#.to_owned()).await;
    assert_eq!(vc2["data"]["crmStatus"], "ok-1");
    assert_eq!(crm_calls.load(Ordering::SeqCst), 1);

    // 6. T2 untrusted branch NEVER caches across repeated calls (even when authorized via policy).
    let (st, vt1) = post_gql("tok-basic", r#"{"query":"{ externalTip }"}"#.to_owned()).await;
    assert_eq!(st, StatusCode::OK, "vt1={vt1}");
    let (_, vt2) = post_gql("tok-basic", r#"{"query":"{ externalTip }"}"#.to_owned()).await;
    assert_eq!(vt1["data"]["externalTip"], "t2-1", "vt1={vt1}");
    assert_eq!(vt2["data"]["externalTip"], "t2-2", "vt2={vt2}");
    assert_eq!(t2_calls.load(Ordering::SeqCst), 2);

    // 7. Mutation targeting `shop` via `gap.runPipeline` (using a non-T2-tainted mutator principal)
    // invalidates `shop` entries while leaving `crm` cached!
    let pipe_mut = r#"mutation { gap { runPipeline(input: { saga: false, steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"SKU-NEW\") { id } }" }] }) { state steps { id status errors { code message } } } } }"#;
    let mut_body = format!("{{\"query\":{}}}", serde_json::to_string(pipe_mut).unwrap());
    let (st, vm) = post_gql("tok-mut", mut_body).await;
    assert_eq!(st, StatusCode::OK, "vm={vm}");
    assert_eq!(
        vm["data"]["gap"]["runPipeline"]["state"], "COMPLETED",
        "vm={vm}"
    );

    // Shop query now misses and hits connector again (`ord-4`); tok-pii CRM query STILL hits (`ok-1`, `crm_calls == 1`).
    let (_, v_after_mut) = post_gql("tok-pii", body_basic_ba.clone()).await;
    assert_eq!(v_after_mut["data"]["orderByFilter"]["id"], "ord-4");
    assert_eq!(
        v_after_mut["data"]["orderByFilter"]["customerEmail"],
        "vip@example.com"
    );
    assert_eq!(shop_calls.load(Ordering::SeqCst), 4);
    let (_, vc_after_mut) = post_gql("tok-pii", r#"{"query":"{ crmStatus }"}"#.to_owned()).await;
    assert_eq!(vc_after_mut["data"]["crmStatus"], "ok-1");
    assert_eq!(crm_calls.load(Ordering::SeqCst), 1);

    // 8. Snapshot generation swap invalidates `crm` (`snapshot_gen` = 2) cleanly (`INV-01`).
    snap_handle.publish(snap2).expect("publish snap2");
    let (_, vc_gen2) = post_gql("tok-pii", r#"{"query":"{ crmStatus }"}"#.to_owned()).await;
    assert_eq!(vc_gen2["data"]["crmStatus"], "ok-2");
    assert_eq!(crm_calls.load(Ordering::SeqCst), 2);

    // 9. Verify Prometheus exposition emits `gap_response_cache_total` counters.
    let m_req = Request::builder()
        .method("GET")
        .uri("/metrics")
        .body(Body::empty())
        .expect("metrics req");
    let m_resp = app.oneshot(m_req).await.expect("metrics");
    assert_eq!(m_resp.status(), StatusCode::OK);
    let m_bytes = m_resp.into_body().collect().await.expect("body").to_bytes();
    let m_text = String::from_utf8(m_bytes.to_vec()).expect("utf8");
    assert!(m_text.contains(r#"gap_response_cache_total{result="hit"}"#));
    assert!(m_text.contains(r#"gap_response_cache_total{result="miss"}"#));
}

#[test]
fn r8_collect_operation_branch_uids_tracks_join_remapped_fragment() {
    use gap_core::ids::BranchId;
    use gap_core::snapshot::{Endpoint, Protocol};
    use gap_proto::ngc::v1::{
        Capabilities as ProtoCapabilities, ConnectorDescription, Limits as ProtoLimits,
        OpKind as ProtoOpKind, OperationDescriptor as ProtoOp, SideEffectHint,
    };
    use gap_snapshot::{BranchInput, SnapshotBuilder, compose};

    let uid_a = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010201").expect("uid_a");
    let uid_b = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010202").expect("uid_b");
    let mk_op = |name: &str| ProtoOp {
        name: name.to_owned(),
        kind: ProtoOpKind::Query as i32,
        description: name.to_owned(),
        input_schema: None,
        output_schema: None,
        side_effect_hint: SideEffectHint::SeNone as i32,
        idempotent_hint: true,
        supports_dry_run: false,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 1,
        pagination: 0,
        key_fields: Vec::new(),
        annotations: std::collections::HashMap::new(),
    };
    let mk_branch = |id: &str, uid: BranchUid, sdl: &str, op: &str| BranchInput {
        id: BranchId::new(id).expect("id"),
        uid,
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: format!("https://{id}.internal:8443"),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: id.to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
            spec_hash: "33".repeat(32),
            capabilities: Some(ProtoCapabilities::default()),
            limits: Some(ProtoLimits {
                max_batch_size: 16,
                max_in_flight: 16,
                max_page_size: 50,
                default_timeout_ms: 10_000,
                max_response_bytes: 1_048_576,
            }),
            schema_sdl: sdl.to_owned(),
            operations: vec![mk_op(op)],
            meta: None,
            auth: None,
        },
        status: BranchStatus::Active,
    };
    let branch_a = mk_branch(
        "branch_a",
        uid_a,
        "type TypeA { id: ID! val: String! }\ntype Query { getA: TypeA! }",
        "getA",
    );
    let branch_b = mk_branch(
        "branch_b",
        uid_b,
        "type TypeB { id: ID! val: String! }\ntype Query { getB: TypeB! }",
        "getB",
    );
    let comp = compose(&[branch_a, branch_b]).expect("compose");
    let tenant = TenantId::default_tenant();
    let base = Snapshot::empty_for_tenant(0, tenant);
    let built_at = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
    let mut snap = SnapshotBuilder::new(&base, comp)
        .built_at(built_at)
        .builder("test")
        .build();
    snap.schema = Arc::new(
        gap_ql::with_gap_builtins(
            "type TypeA { id: ID! val: String! }\ntype TypeB { id: ID! val: String! }\ntype Query { getA: TypeA! getB: TypeB! }",
        )
        .expect("schema")
        .into_inner(),
    );
    let mut owners = BTreeMap::new();
    owners.insert(FieldCoordinate::new("TypeA", "val"), uid_a);
    owners.insert(FieldCoordinate::new("TypeB", "val"), uid_b);
    snap.ownership = Arc::new(gap_core::snapshot::FieldOwnership::new(owners));

    let valid_schema = apollo_compiler::validation::Valid::assume_valid_ref(snap.schema.as_ref());
    let doc = "query { getA { ...F } } fragment F on TypeA { val }";
    let validated =
        gap_ql::validate_document(valid_schema, doc, None, &Map::new()).expect("validate");
    let op = validated.operation().expect("op");
    let vars = Map::new();
    let scan_ctx = BranchUidScanCtx {
        snapshot: &snap,
        validated: &validated,
        vars: &vars,
    };
    let mut visited = BTreeSet::new();
    let mut out = BTreeSet::new();
    let empty_remap = BTreeMap::new();
    let mut join_remap = BTreeMap::new();
    join_remap.insert("TypeA".to_owned(), "TypeB".to_owned());

    // First visit un-remapped (`TypeA` -> `uid_a`), then `@join`-remapped (`TypeB` -> `uid_b`).
    let a_sels = match &op.selection_set.selections[0] {
        Selection::Field(f) => &f.selection_set.selections,
        _ => panic!("expected getA field"),
    };
    collect_operation_branch_uids(
        &scan_ctx,
        a_sels,
        "TypeA",
        &empty_remap,
        &mut visited,
        &mut out,
    );
    collect_operation_branch_uids(
        &scan_ctx,
        a_sels,
        "TypeB",
        &join_remap,
        &mut visited,
        &mut out,
    );
    assert!(out.contains(&uid_a), "expected uid_a in {out:?}");
    assert!(out.contains(&uid_b), "expected uid_b in {out:?}");
}

#[test]
fn r8_selections_executed_touch_sensitive_rec_ignores_unmatched_sibling() {
    let sdl = r#"
        interface Box { id: ID! }
        type SafeBox implements Box { id: ID! }
        type SecretBox implements Box { id: ID! ssn: String! @pii(kind: "ssn") }
        type Query {
            first: Box
            second: Box
        }
    "#;
    let schema = gap_ql::with_gap_builtins(sdl).expect("schema").into_inner();
    let valid_schema = apollo_compiler::validation::Valid::assume_valid_ref(&schema);
    let doc = r#"
        query {
            first { ...Frag }
            second { ...Frag }
        }
        fragment Frag on SecretBox { ssn }
    "#;
    let validated =
        gap_ql::validate_document(valid_schema, doc, None, &Map::new()).expect("validate");
    let op = validated.operation().expect("op");
    let resp_data = serde_json::json!({
        "first": { "__typename": "SafeBox", "id": "1" },
        "second": { "__typename": "SecretBox", "id": "2", "ssn": "123-45-6789" }
    });
    let tenant = TenantId::default_tenant();
    let authz_outcome = AuthzOutcome {
        report: None,
        surface_fields: Vec::new(),
        authz_context: AuthzContext::minimal(tenant),
        policy: None,
        dispatch_kind: OperationDispatchKind::DirectMutation,
    };
    let mut visited = BTreeSet::new();
    let touched = selections_executed_touch_sensitive_rec(
        &schema,
        &validated,
        "Query",
        &op.selection_set.selections,
        &Map::new(),
        &authz_outcome,
        &[],
        Some(&resp_data),
        &mut visited,
    );
    assert!(
        touched,
        "sensitive fragment skipped on SafeBox sibling must still match SecretBox sibling"
    );
}
