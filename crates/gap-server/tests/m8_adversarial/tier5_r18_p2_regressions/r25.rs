//! `tier5_r18_p2_regressions::r25` adversarial regression tests.

use super::*;

// spec: FLOW-007, VEC-008, REC-003, REC-009, SEC-021, SEC-023, INV-04
#[tokio::test]
async fn r25_p2_bug1_to_3_mutate_embedding_space_direct_mutation_taint_and_submit_task_fragments() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct R25P2Factory {
        shop_calls: Arc<AtomicUsize>,
        vec_calls: Arc<AtomicUsize>,
        mut_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R25P2Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let shop_calls = Arc::clone(&self.shop_calls);
            let vec_calls = Arc::clone(&self.vec_calls);
            let mut_calls = Arc::clone(&self.mut_calls);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type SpaceInfo { space: String! }
type NestedDetail { ssn: String @pii(kind: "SSN") }
type OrderResult {
id: ID!
ok: Boolean!
secretNote: String @pii(kind: "NOTE")
otherSecret: String @pii(kind: "OTHER")
detail: NestedDetail
}
type Order { id: ID! }
type Query {
getSpace(name: String!): SpaceInfo! @cost(weight: 1)
orders: [Order!]! @cost(weight: 1)
publicPing: String! @cost(weight: 1)
}
type Mutation {
createAllowedSecretOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "a1".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
                            idempotency: true,
                            ..Capabilities::default()
                        }),
                        limits: Some(Limits {
                            max_batch_size: 64,
                            max_in_flight: 64,
                            max_page_size: 100,
                            default_timeout_ms: 10_000,
                            max_response_bytes: 1_048_576,
                        }),
                        schema_sdl: sdl.to_owned(),
                        operations: vec![
                            OperationDescriptor {
                                name: "getSpace".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "getSpace".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "orders".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "orders".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "publicPing".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "publicPing".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "createAllowedSecretOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "createAllowedSecretOrder".to_owned(),
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                idempotent_hint: true,
                                compensation_operation: "cancelOrder".to_owned(),
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "cancelOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "cancelOrder".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                        ],
                        ..ConnectorDescription::default()
                    };
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |req, _| {
                            shop_calls.fetch_add(1, Ordering::SeqCst);
                            let rows = if req.operation == "getSpace" {
                                let name = req
                                    .arguments
                                    .as_ref()
                                    .and_then(|s| s.fields.get("name"))
                                    .and_then(|v| match &v.kind {
                                        Some(prost_types::value::Kind::StringValue(s)) => {
                                            Some(s.clone())
                                        }
                                        _ => None,
                                    })
                                    .unwrap_or_else(|| "secret_space".to_owned());
                                vec![json_map_to_prost_struct(
                                    json!({ "space": name }).as_object().unwrap(),
                                )]
                            } else if req.operation == "publicPing" {
                                vec![json_map_to_prost_struct(
                                    json!({ "publicPing": "pong" }).as_object().unwrap(),
                                )]
                            } else {
                                vec![json_map_to_prost_struct(
                                    json!({ "id": "ord-1" }).as_object().unwrap(),
                                )]
                            };
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows,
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
                            ])))
                        })
                        .on_mutate(move |_, _| {
                            mut_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                result: Some(json_map_to_prost_struct(
                                    json!({
                                        "id": "m-1",
                                        "ok": true,
                                        "secretNote": "secret-note",
                                        "otherSecret": "other-secret",
                                        "detail": { "ssn": "123-45-6789" }
                                    })
                                    .as_object()
                                    .unwrap(),
                                )),
                                was_replayed: false,
                                compensation_token: "tok-1".to_owned(),
                                dry_run_report: None,
                                error: None,
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                } else {
                    let sdl = r#"
type WriteOut { id: ID! ok: Boolean! }
type Mutation {
writeSpace(space: String!, val: String!): WriteOut! @sideEffect(level: REVERSIBLE) @compensate(with: "undoWriteSpace")
undoWriteSpace(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "a2".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
                            idempotency: true,
                            ..Capabilities::default()
                        }),
                        limits: Some(Limits {
                            max_batch_size: 64,
                            max_in_flight: 64,
                            max_page_size: 100,
                            default_timeout_ms: 10_000,
                            max_response_bytes: 1_048_576,
                        }),
                        schema_sdl: sdl.to_owned(),
                        operations: vec![
                            OperationDescriptor {
                                name: "writeSpace".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "writeSpace".to_owned(),
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                idempotent_hint: true,
                                compensation_operation: "undoWriteSpace".to_owned(),
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "undoWriteSpace".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "undoWriteSpace".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                        ],
                        ..ConnectorDescription::default()
                    };
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_mutate(move |_, _| {
                            vec_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                result: Some(json_map_to_prost_struct(
                                    json!({ "id": "v1", "ok": true }).as_object().unwrap(),
                                )),
                                was_replayed: false,
                                compensation_token: "tok-v".to_owned(),
                                dry_run_report: None,
                                error: None,
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                }
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R25 P2", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-all")
permit (
principal,
action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask"],
resource
) when {
principal.tenant == resource.tenant
};
@id("forbid-secret-embedding-space-r25")
forbid (
principal,
action in [Action::"Execute", Action::"Mutate"],
resource == EmbeddingSpace::"secret_space"
) when {
principal == Principal::"operator" || principal == Principal::"operator-pii"
};
@id("forbid-secret-note-r25")
forbid (
principal,
action == Action::"Execute",
resource == Element::"shop_OrderResult.secretNote"
) when {
principal == Principal::"operator" || principal == Principal::"operator-pii"
};
@id("forbid-nested-ssn-r25")
forbid (
principal,
action == Action::"Execute",
resource == Element::"shop_NestedDetail.ssn"
) when {
principal == Principal::"operator" || principal == Principal::"operator-pii"
};
@id("forbid-orders-r25")
forbid (
principal,
action == Action::"Execute",
resource == Operation::"shop.orders"
) when {
principal == Principal::"operator" || principal == Principal::"operator-pii"
};
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_op_pii = hex_encode(&blake3_hash(b"key-operator-pii"));
    let toml = format!(
        r#"
profile = "dev"
[gateway]
default_tenant = "acme"
[storage]
sqlite_path = "{}"
[audit]
sync_read_receipts = true
[limits]
max_cost_units = 50000
[auth]
allow_anonymous = false
[security]
policy_dir = "{}"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[api_keys]]
id = "operator-pii"
key_hash = "{hash_op_pii}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit", "pii:read"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
[[branches]]
id = "vec"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://vec.mock.local"
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();
    let shop_calls = Arc::new(AtomicUsize::new(0));
    let vec_calls = Arc::new(AtomicUsize::new(0));
    let mut_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble(
        &sf,
        &R25P2Factory {
            shop_calls: Arc::clone(&shop_calls),
            vec_calls: Arc::clone(&vec_calls),
            mut_calls: Arc::clone(&mut_calls),
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));
    let vk = asm
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    // 1. BUG-R25-P2-1: `gap.runPipeline` Mutate step with colliding `sp: "public_space"` bound to `secret_space` MUST fail GAP_FORBIDDEN with 0 vec calls.
    let pipe_query = r#"
        mutation ($target: String!) {
          gap {
            runPipeline(input: {
              failFast: true,
              steps: [
                {
                  id: "s0",
                  gapql: "query ($n: String!) { getSpace(name: $n) { space } }",
                  variables: { n: $target }
                },
                {
                  id: "s1",
                  dependsOn: ["s0"],
                  gapql: "mutation ($sp: String!) { writeSpace(space: $sp, val: \"v\") { id ok } }",
                  variables: { sp: "public_space" },
                  bindings: [{ fromStep: "s0", path: "/getSpace/space", toVar: "sp", mode: VALUE }]
                }
              ]
            }) {
              state
              steps { id status data errors { code message } }
            }
          }
        }
    "#;
    let (st_p1, body_p1, raw_p1) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": pipe_query, "variables": { "target": "secret_space" } }),
    )
    .await;
    assert_eq!(st_p1, StatusCode::OK, "raw={raw_p1}");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        vec_calls.load(Ordering::SeqCst),
        0,
        "forbidden EmbeddingSpace mutation must NOT execute: {raw_p1}"
    );
    assert_eq!(body_p1["data"]["gap"]["runPipeline"]["state"], "FAILED");
    assert_eq!(
        body_p1["data"]["gap"]["runPipeline"]["steps"][1]["status"],
        "FAILED"
    );
    assert_eq!(
        body_p1["data"]["gap"]["runPipeline"]["steps"][1]["errors"][0]["code"],
        "GAP_FORBIDDEN"
    );

    // Positive control for BUG-R25-P2-1: `public_space` succeeds.
    let (st_p1_ok, body_p1_ok, raw_p1_ok) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": pipe_query, "variables": { "target": "public_space" } }),
    )
    .await;
    assert_eq!(st_p1_ok, StatusCode::OK, "raw={raw_p1_ok}");
    assert_eq!(vec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        body_p1_ok["data"]["gap"]["runPipeline"]["state"],
        "COMPLETED"
    );

    // 2. BUG-R25-P2-2: DirectMutation where ONLY `@pii` subfield (`secretNote` / nested `detail.ssn`) is denied (`NullWithError`) -> `sensitiveAccess: false`.
    for (label, key, q) in [
        (
            "direct_denied_secretNote",
            "key-operator",
            "mutation { createAllowedSecretOrder(sku: \"s1\") { id ok secretNote } }",
        ),
        (
            "aliased_frag_denied_secretNote",
            "key-operator-pii",
            "fragment R on shop_OrderResult { ... on shop_OrderResult { noteAlias: secretNote } } mutation { createAllowedSecretOrder(sku: \"s2\") { id ...R } }",
        ),
        (
            "nested_denied_ssn",
            "key-operator-pii",
            "mutation { createAllowedSecretOrder(sku: \"s3\") { id detail { ssn } } }",
        ),
    ] {
        let (st_dm, body_dm, raw_dm) = post_graphql(
            &app,
            key,
            json!({
                "query": q,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_dm, StatusCode::OK, "{label}: {raw_dm}");
        assert_eq!(
            body_dm["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "{label}: {raw_dm}"
        );
        let ver_dm = verify_execution_receipt_json(
            &serde_json::to_string(&body_dm["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("direct mutation receipt verify");
        let ts_dm = ver_dm
            .receipt
            .credential_subject
            .taint_summary
            .expect("taintSummary");
        assert!(
            !ts_dm.sensitive_access && ts_dm.side_effect,
            "{label}: denied @pii subfield must NOT set sensitiveAccess=true: {ts_dm:?}, raw={raw_dm}"
        );
    }

    // Positive control for BUG-R25-P2-2: when allowed `otherSecret @pii` is also selected, `sensitiveAccess == true` (both with and without `pii:read`).
    for key in ["key-operator", "key-operator-pii"] {
        let (st_dm_ok, body_dm_ok, raw_dm_ok) = post_graphql(
            &app,
            key,
            json!({
                "query": "mutation { createAllowedSecretOrder(sku: \"s4\") { id secretNote otherSecret } }",
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_dm_ok, StatusCode::OK, "key={key}: {raw_dm_ok}");
        let ver_ok = verify_execution_receipt_json(
            &serde_json::to_string(&body_dm_ok["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("positive direct mutation receipt verify");
        let ts_ok = ver_ok
            .receipt
            .credential_subject
            .taint_summary
            .expect("taintSummary");
        assert!(
            ts_ok.sensitive_access && ts_ok.side_effect,
            "key={key}: allowed otherSecret @pii must set sensitiveAccess=true: {ts_ok:?}"
        );
    }

    // 3. BUG-R25-P2-3: `submitTask` inside inline or named fragments on `GapMutation` targeting forbidden `shop.orders` MUST reject synchronously at Step 0 with HTTP 403 and 0 branch calls.
    shop_calls.store(0, Ordering::SeqCst);
    let frag_queries = [
        (
            "typed_inline_frag",
            r#"mutation { gap { ... on GapMutation { submitTask(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { id state } } } }"#,
        ),
        (
            "untyped_inline_frag",
            r#"mutation { gap { ... { submitTask(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { id state } } } }"#,
        ),
        (
            "named_frag_on_gap_mut",
            r#"fragment G on GapMutation { submitTask(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { id state } } mutation { gap { ...G } }"#,
        ),
        (
            "nested_frag_on_gap_mut",
            r#"fragment InnerG on GapMutation { submitTask(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { id state } } fragment OuterG on GapMutation { ...InnerG } mutation { gap { ...OuterG } }"#,
        ),
    ];
    for (label, q) in frag_queries {
        let (st_frag, body_frag, raw_frag) =
            post_graphql(&app, "key-operator", json!({ "query": q })).await;
        assert_eq!(
            st_frag,
            StatusCode::FORBIDDEN,
            "{label} must reject synchronously with HTTP 403 at Step 0: {raw_frag}"
        );
        assert_eq!(
            body_frag["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "{label}: {raw_frag}"
        );
        assert_eq!(
            shop_calls.load(Ordering::SeqCst),
            0,
            "{label} must issue 0 branch calls"
        );
    }

    // Positive control for BUG-R25-P2-3: allowed `submitTask` inside inline & named fragments executes cleanly.
    let (st_frag_ok, body_frag_ok, raw_frag_ok) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"fragment OkG on GapMutation { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "{ publicPing }" }] }) { id state } } mutation { gap { ...OkG } }"#
        }),
    )
    .await;
    assert_eq!(st_frag_ok, StatusCode::OK, "raw={raw_frag_ok}");
    assert_eq!(
        body_frag_ok["data"]["gap"]["submitTask"]["state"],
        "COMPLETED"
    );
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
}

// spec: REC-003, REC-009, SEC-021, SEC-023
#[tokio::test]
async fn r25_p2_bug4_submit_task_empty_lhs_join_excludes_unexecuted_branches_and_taint() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct R25Bug4Factory {
        shop_calls: Arc<AtomicUsize>,
        crm_calls: Arc<AtomicUsize>,
        return_rows: Arc<AtomicUsize>, // 0 = [], 1 = 1 order row
        branch_inputs: Arc<std::sync::Mutex<Vec<gap_snapshot::BranchInput>>>,
    }

    impl BranchFactory for R25Bug4Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let branch_id = branch.id.clone();
            let trust = branch.trust.unwrap_or(gap_core::snapshot::TrustTier::T0);
            let shop_calls = Arc::clone(&self.shop_calls);
            let crm_calls = Arc::clone(&self.crm_calls);
            let return_rows = Arc::clone(&self.return_rows);
            let branch_inputs = Arc::clone(&self.branch_inputs);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type Customer { id: ID! name: String! note: String! @pii(kind: "NOTE") }
type Order {
id: ID!
customerId: ID!
customer: Customer @join(to: "crm.custById", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type AuditOut { ok: Boolean! }
type Query {
orders: [Order!]! @cost(weight: 1)
}
type Mutation {
recordSummary(cnt: Int!): AuditOut! @sideEffect(level: REVERSIBLE) @compensate(with: "undoSummary")
undoSummary(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "b1".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
                            idempotency: true,
                            ..Capabilities::default()
                        }),
                        limits: Some(Limits {
                            max_batch_size: 64,
                            max_in_flight: 64,
                            max_page_size: 100,
                            default_timeout_ms: 10_000,
                            max_response_bytes: 1_048_576,
                        }),
                        schema_sdl: sdl.to_owned(),
                        operations: vec![
                            OperationDescriptor {
                                name: "orders".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "orders".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                key_fields: vec!["id".to_owned()],
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "recordSummary".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "recordSummary".to_owned(),
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                idempotent_hint: true,
                                compensation_operation: "undoSummary".to_owned(),
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "undoSummary".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "undoSummary".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                        ],
                        ..ConnectorDescription::default()
                    };
                    branch_inputs
                        .lock()
                        .unwrap()
                        .push(gap_snapshot::BranchInput {
                            id: branch_id.clone(),
                            uid: branch_uid,
                            protocol: gap_core::snapshot::Protocol::Grpc,
                            trust,
                            endpoint: gap_core::snapshot::Endpoint {
                                uri: "https://shop.mock.local".to_owned(),
                                transport: "http".to_owned(),
                            },
                            description: desc.clone(),
                            status: gap_core::snapshot::BranchStatus::Active,
                        });
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |_, _| {
                            shop_calls.fetch_add(1, Ordering::SeqCst);
                            let rows = if return_rows.load(Ordering::SeqCst) == 0 {
                                Vec::new()
                            } else {
                                vec![json_map_to_prost_struct(
                                    json!({ "id": "ord-1", "customerId": "cust-1" })
                                        .as_object()
                                        .unwrap(),
                                )]
                            };
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows,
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
                            ])))
                        })
                        .on_mutate(move |_, _| {
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                result: Some(json_map_to_prost_struct(
                                    json!({ "ok": true }).as_object().unwrap(),
                                )),
                                was_replayed: false,
                                compensation_token: "tok-s".to_owned(),
                                dry_run_report: None,
                                error: None,
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                } else {
                    let sdl = r#"
type Customer { id: ID! name: String! note: String! @pii(kind: "NOTE") }
type Query {
custById(id: ID!): Customer @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "b2".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
                            ..Capabilities::default()
                        }),
                        limits: Some(Limits {
                            max_batch_size: 64,
                            max_in_flight: 64,
                            max_page_size: 100,
                            default_timeout_ms: 10_000,
                            max_response_bytes: 1_048_576,
                        }),
                        schema_sdl: sdl.to_owned(),
                        operations: vec![OperationDescriptor {
                            name: "custById".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "custById".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            key_fields: vec!["id".to_owned()],
                            ..OperationDescriptor::default()
                        }],
                        ..ConnectorDescription::default()
                    };
                    branch_inputs
                        .lock()
                        .unwrap()
                        .push(gap_snapshot::BranchInput {
                            id: branch_id.clone(),
                            uid: branch_uid,
                            protocol: gap_core::snapshot::Protocol::Grpc,
                            trust,
                            endpoint: gap_core::snapshot::Endpoint {
                                uri: "https://crm.mock.local".to_owned(),
                                transport: "http".to_owned(),
                            },
                            description: desc.clone(),
                            status: gap_core::snapshot::BranchStatus::Active,
                        });
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |_, _| {
                            crm_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({
                                "id": "cust-1",
                                "name": "Alice",
                                "note": "pii-note"
                            });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
                                        )],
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
                            ])))
                        });
                    wrap_connector(&branch.id, conn).await
                }
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R25 P2 Bug4", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-all-r25-bug4")
permit (
principal,
action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask", Action::"ProposeSource", Action::"DecideProposal", Action::"AdminSchema", Action::"AdminIngest"],
resource
) when {
principal.tenant == resource.tenant
};
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_adm1 = hex_encode(&blake3_hash(b"key-adm1"));
    let hash_adm2 = hex_encode(&blake3_hash(b"key-adm2"));
    let toml = format!(
        r#"
profile = "dev"
[gateway]
default_tenant = "acme"
[storage]
sqlite_path = "{}"
[audit]
sync_read_receipts = true
[limits]
max_cost_units = 50000
[auth]
allow_anonymous = false
[security]
policy_dir = "{}"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[api_keys]]
id = "adm1"
key_hash = "{hash_adm1}"
tenant = "acme"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema", "tasks:decide"]
[[api_keys]]
id = "adm2"
key_hash = "{hash_adm2}"
tenant = "acme"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema", "tasks:decide"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
[[branches]]
id = "crm"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://crm.mock.local"
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();
    let shop_calls = Arc::new(AtomicUsize::new(0));
    let crm_calls = Arc::new(AtomicUsize::new(0));
    let return_rows = Arc::new(AtomicUsize::new(0));
    let branch_inputs = Arc::new(std::sync::Mutex::new(Vec::new()));
    let asm = assemble(
        &sf,
        &R25Bug4Factory {
            shop_calls: Arc::clone(&shop_calls),
            crm_calls: Arc::clone(&crm_calls),
            return_rows: Arc::clone(&return_rows),
            branch_inputs: Arc::clone(&branch_inputs),
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));
    let vk = asm
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    // Publish active Snapshot with `@join` `shop_Order.customer -> crm.custById` (`T1`).
    {
        let cur_snap = asm.snapshot_handle.pin();
        let inputs = branch_inputs.lock().unwrap().clone();
        let shop_uid = inputs.iter().find(|b| b.id.as_str() == "shop").unwrap().uid;
        let active_graph =
            gap_core::joingraph::JoinGraph::from_active_only(vec![gap_core::joingraph::JoinEdge {
                id: "shop_Order.customer->crm.custById".to_owned(),
                source_branch: shop_uid,
                source_type: "shop_Order".to_owned(),
                field_name: "customer".to_owned(),
                target_operation: "crm.custById".parse().unwrap(),
                keys: vec![gap_core::joingraph::JoinKeyPair {
                    source_field: "customerId".to_owned(),
                    target_argument: "id".to_owned(),
                }],
                cardinality: gap_core::joingraph::JoinCardinality::ManyToOne,
                strategy: gap_core::joingraph::JoinStrategy::ForeachBatch,
                allow_per_key_fallback: false,
                max_depth: None,
                status: gap_core::joingraph::JoinStatus::Active,
            }]);
        let fed_comp = gap_snapshot::compose_with_active_joins(&inputs, &active_graph).unwrap();
        let next_snap = gap_server::runtime_m8::build_indexed_snapshot(
            &cur_snap,
            fed_comp.composition,
            fed_comp.joins,
            &inputs,
            &asm.config,
        );
        asm.snapshot_handle.publish(next_snap).unwrap();
        assert_eq!(asm.app_state.snapshot.pin().joins.active_edge_count(), 1);
    }

    // 1A. Empty LHS (`shop.orders` returns `[]`) with `strategy: SINGLE` -> `crm_calls == 0`, immediate `submitTask` provenance & VC receipt exclude `crm.custById`, `taintSummary` clean!
    return_rows.store(0, Ordering::SeqCst);
    shop_calls.store(0, Ordering::SeqCst);
    crm_calls.store(0, Ordering::SeqCst);
    let (st_sub, body_sub, raw_sub) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [
                            { id: "s0", gapql: "{ orders { id customer { id name note } } }" }
                        ]
                    }) { id state }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK, "raw={raw_sub}");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
    let tid = body_sub["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("task id");
    let prov_sub = body_sub["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("submitTask provenance");
    assert!(
        prov_sub.iter().any(|p| p["operation"] == "shop.orders")
            && !prov_sub.iter().any(|p| p["operation"] == "crm.custById"),
        "submitTask provenance must exclude unexecuted crm.custById: {raw_sub}"
    );
    let ver_sub = verify_execution_receipt_json(
        &serde_json::to_string(&body_sub["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("submitTask receipt verify");
    let cs_sub = &ver_sub.receipt.credential_subject;
    assert!(
        cs_sub
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orders")
            && !cs_sub
                .branches
                .iter()
                .any(|b| b.operation_id == "crm.custById"),
        "submitTask VC branches must exclude unexecuted crm.custById: {raw_sub}"
    );
    let ts_sub = cs_sub.taint_summary.expect("submitTask taintSummary");
    assert!(
        !ts_sub.untrusted_input && !ts_sub.sensitive_access && !ts_sub.side_effect,
        "submitTask taintSummary must be clean on empty LHS: {ts_sub:?}"
    );

    // Also verify `gap.task(id)` polling on that task returns matching runtime provenance & VC receipt!
    let (st_poll, body_poll, raw_poll) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": format!(r#"query {{ gap {{ task(id: "{tid}") {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_poll, StatusCode::OK, "raw={raw_poll}");
    let prov_poll = body_poll["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("poll provenance");
    assert!(
        prov_poll.iter().any(|p| p["operation"] == "shop.orders")
            && !prov_poll.iter().any(|p| p["operation"] == "crm.custById"),
        "gap.task provenance must exclude unexecuted crm.custById: {raw_poll}"
    );
    let ver_poll = verify_execution_receipt_json(
        &serde_json::to_string(&body_poll["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("gap.task receipt verify");
    let cs_poll = &ver_poll.receipt.credential_subject;
    assert!(
        !cs_poll
            .branches
            .iter()
            .any(|b| b.operation_id == "crm.custById"),
        "gap.task VC branches must exclude unexecuted crm.custById: {raw_poll}"
    );
    let ts_poll = cs_poll.taint_summary.expect("gap.task taintSummary");
    assert!(
        !ts_poll.untrusted_input && !ts_poll.sensitive_access && !ts_poll.side_effect,
        "gap.task taintSummary must be clean on empty LHS: {ts_poll:?}"
    );

    // 1B. Async `strategy: DAG` + polling `gap.task`: empty LHS excludes unexecuted `crm.custById` from polled provenance & VC receipt.
    shop_calls.store(0, Ordering::SeqCst);
    crm_calls.store(0, Ordering::SeqCst);
    let (st_dag, body_dag, raw_dag) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "{ orders { id customer { id name note } } }" }
                        ]
                    }) { id state }
                }
            }"#,
        }),
    )
    .await;
    assert_eq!(st_dag, StatusCode::OK, "raw={raw_dag}");
    let dag_tid = body_dag["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("dag task id");
    let mut dag_poll_body = Value::Null;
    let mut dag_poll_raw = String::new();
    for _ in 0..80 {
        let (st_p, b_p, r_p) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"query {{ gap {{ task(id: "{dag_tid}") {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_p, StatusCode::OK, "dag poll={r_p}");
        if b_p["data"]["gap"]["task"]["state"] == "COMPLETED" {
            dag_poll_body = b_p;
            dag_poll_raw = r_p;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(
        dag_poll_body["data"]["gap"]["task"]["state"], "COMPLETED",
        "dag task must complete: {dag_poll_raw}"
    );
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
    let dag_prov = dag_poll_body["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("dag poll provenance");
    assert!(
        dag_prov.iter().any(|p| p["operation"] == "shop.orders")
            && !dag_prov.iter().any(|p| p["operation"] == "crm.custById"),
        "DAG gap.task provenance must exclude unexecuted crm.custById: {dag_poll_raw}"
    );
    let ver_dag = verify_execution_receipt_json(
        &serde_json::to_string(&dag_poll_body["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("dag gap.task receipt verify");
    assert!(
        !ver_dag
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "crm.custById"),
        "DAG gap.task VC branches must exclude unexecuted crm.custById: {dag_poll_raw}"
    );
    let ts_dag = ver_dag
        .receipt
        .credential_subject
        .taint_summary
        .expect("dag taintSummary");
    assert!(
        !ts_dag.untrusted_input && !ts_dag.sensitive_access && !ts_dag.side_effect,
        "DAG gap.task taintSummary must be clean on empty LHS: {ts_dag:?}"
    );

    // 2. Multi-step `s0` (empty LHS join) -> `s1` mutation: `s1` must NOT inherit `T1`/`@pii` taint from unexecuted `crm.custById`!
    let (st_mut_sub, body_mut_sub, raw_mut_sub) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "{ orders { id customer { id name note } } }" },
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { recordSummary(cnt: 0) { ok } }" }
                        ]
                    }) { id state }
                }
            }"#,
        }),
    )
    .await;
    assert_eq!(st_mut_sub, StatusCode::OK, "raw={raw_mut_sub}");
    let mut_tid = body_mut_sub["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("multi-step task id");
    let mut mut_poll_body = Value::Null;
    let mut mut_poll_raw = String::new();
    for _ in 0..80 {
        let (st_p, b_p, r_p) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"query {{ gap {{ task(id: "{mut_tid}") {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_p, StatusCode::OK, "multi-step poll={r_p}");
        if b_p["data"]["gap"]["task"]["state"] == "COMPLETED" {
            mut_poll_body = b_p;
            mut_poll_raw = r_p;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(
        mut_poll_body["data"]["gap"]["task"]["state"], "COMPLETED",
        "multi-step task must complete: {mut_poll_raw}"
    );
    let ver_mut_sub = verify_execution_receipt_json(
        &serde_json::to_string(&mut_poll_body["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("multi-step submitTask receipt verify");
    let ts_mut_sub = ver_mut_sub
        .receipt
        .credential_subject
        .taint_summary
        .expect("multi-step taintSummary");
    assert!(
        !ts_mut_sub.untrusted_input && !ts_mut_sub.sensitive_access && ts_mut_sub.side_effect,
        "s1 mutation must NOT inherit T1/@pii taint from unexecuted crm.custById: {ts_mut_sub:?}"
    );

    // 3. Positive control: non-empty LHS (`orders` returns 1 row, `crm_calls == 1`) -> `crm.custById` included and `untrustedInput == true, sensitiveAccess == true`!
    return_rows.store(1, Ordering::SeqCst);
    shop_calls.store(0, Ordering::SeqCst);
    crm_calls.store(0, Ordering::SeqCst);
    let (st_pos, body_pos, raw_pos) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [
                            { id: "s0", gapql: "{ orders { id customer { id name note } } }" }
                        ]
                    }) { id state }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_pos, StatusCode::OK, "raw={raw_pos}");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(crm_calls.load(Ordering::SeqCst), 1);
    let ver_pos = verify_execution_receipt_json(
        &serde_json::to_string(&body_pos["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("positive submitTask receipt verify");
    let cs_pos = &ver_pos.receipt.credential_subject;
    assert!(
        cs_pos
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orders")
            && cs_pos
                .branches
                .iter()
                .any(|b| b.operation_id == "crm.custById"),
        "positive submitTask VC branches must include executed crm.custById: {raw_pos}"
    );
    let ts_pos = cs_pos.taint_summary.expect("positive taintSummary");
    assert!(
        ts_pos.untrusted_input && ts_pos.sensitive_access && !ts_pos.side_effect,
        "positive submitTask taintSummary must mark untrustedInput=true and sensitiveAccess=true: {ts_pos:?}"
    );
}
