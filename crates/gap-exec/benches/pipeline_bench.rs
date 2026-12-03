//! Criterion benchmarks for `gap-exec` Dataflow Pipelines (`FLOW-006`, `FLOW-008`, `INV-18`, `REC-009`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use futures_util::stream;
use gap_core::clock::ManualClock;
use gap_core::context::{AttrValue, Principal, PrincipalKind};
use gap_core::ids::{BranchId, BranchUid, GroupId, TenantId};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint,
    FieldCoordinate, FieldOwnership, OpKind, OperationDescriptor, Protocol, SideEffect,
    SideEffectLevel, Snapshot, TrustTier,
};
use gap_exec::mutate::{ApprovalDecisionOutcome, ApprovalGate};
use gap_exec::pipeline::{PipelineExecContext, PipelineExecutor, PipelineRuntimeDeps};
use gap_exec::{ConnectorRegistry, InProcess};
use gap_ngc_sdk::core::ServerConfig;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_plan::{DataflowPipelineNode, Plan, PlanConfig, PlanNode, plan_query};
use gap_proto::ngc::v1::{
    Complete, MutateResponse, MutationOutcome, QueryResponse, RowSetChunk, query_response,
};
use gap_ql::with_gap_builtins;
use gap_sec::authz::{CompiledPolicySet, DEFAULT_CEDAR_POLICIES, DEFAULT_CEDAR_SCHEMA};
use gap_sec::crypto::Ed25519SigningKey;
use gap_sec::session_risk::{SessionRiskConfig, SessionRiskTracker};
use gap_store::audit::InMemoryAuditLog;
use gap_store::idempotency::InMemoryIdempotencyStore;
use gap_store::tasks::{InMemoryTaskStore, TaskStatus};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

fn shop_uid() -> Result<BranchUid, String> {
    BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").map_err(|e| e.to_string())
}

fn ext_uid() -> Result<BranchUid, String> {
    BranchUid::parse("018bcfe5-6c03-7030-8303-030303030303").map_err(|e| e.to_string())
}

fn make_op(
    branch: &str,
    name: &str,
    kind: OpKind,
    side_effect: SideEffectLevel,
    sdl: &str,
    byte: u8,
) -> Result<Arc<OperationDescriptor>, String> {
    let group: GroupId = format!("{byte:02x}")
        .repeat(16)
        .parse()
        .map_err(|e: gap_core::ids::IdValidationError| e.to_string())?;
    let id = format!("{branch}.{name}")
        .parse()
        .map_err(|e: gap_core::ids::IdValidationError| e.to_string())?;
    Ok(Arc::new(OperationDescriptor {
        id,
        group,
        kind,
        side_effect: SideEffect {
            level: side_effect,
            verified: true,
            requires_approval: matches!(
                side_effect,
                SideEffectLevel::Irreversible | SideEffectLevel::Unknown
            ),
        },
        idempotent: true,
        cost: CostHint {
            weight: 1,
            default_list_size: Some(10),
            per_key_weight: 1,
        },
        desc_hash: [byte; 32],
        sdl: Arc::from(sdl),
        examples: Vec::new(),
    }))
}

const BENCH_SDL: &str = r#"
type shop_Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
    id: ID!
    name: String!
}
type shop_Ticket @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
    id: ID!
    title: String!
    compensation_token: String
}
type shop_VectorHit @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
    id: ID!
    payload: JSON
}
type ext_FeedItem @branch(id: "ext", uid: "018bcfe5-6c03-7030-8303-030303030303", protocol: REST, trust: T2) {
    id: ID!
    payload: JSON
}
type Query {
    customer(id: Int!): shop_Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
    searchVectors(space: String!, topK: Int = 5): [shop_VectorHit!]! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
    untrustedFeed: [ext_FeedItem!]! @branch(id: "ext", uid: "018bcfe5-6c03-7030-8303-030303030303", protocol: REST, trust: T2)
}
type Mutation {
    createTicket(title: String!): shop_Ticket! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @sideEffect(level: REVERSIBLE) @compensate(with: "cancelTicket")
    cancelTicket(compensationToken: String): Boolean! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @sideEffect(level: NONE)
}
"#;

fn build_snapshot(policy_version: u64, shop_max_batch: u32) -> Result<Arc<Snapshot>, String> {
    let valid_schema = with_gap_builtins(BENCH_SDL).map_err(|e| e.to_string())?;
    let s_uid = shop_uid()?;
    let e_uid = ext_uid()?;

    let shop = Arc::new(BranchDescriptor {
        uid: s_uid,
        id: "shop".parse::<BranchId>().map_err(|e| e.to_string())?,
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://shop.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        spec_hash: [0x11; 32],
        pinned_desc_hash: [0x12; 32],
        capabilities: Capabilities {
            foreach_batch: shop_max_batch > 0,
            idempotency: true,
            ..Capabilities::default()
        },
        limits: BranchLimits {
            max_batch_size: shop_max_batch,
            ..BranchLimits::default()
        },
        synopsis: "Shop".to_owned(),
        operations: vec![
            make_op(
                "shop",
                "customer",
                OpKind::Query,
                SideEffectLevel::None,
                "customer(id: Int!): shop_Customer",
                0x02,
            )?,
            make_op(
                "shop",
                "searchVectors",
                OpKind::Query,
                SideEffectLevel::None,
                "searchVectors(space: String!, topK: Int): [shop_VectorHit!]!",
                0x04,
            )?,
            make_op(
                "shop",
                "createTicket",
                OpKind::Mutation,
                SideEffectLevel::Reversible,
                "createTicket(title: String!): shop_Ticket!",
                0x05,
            )?,
            make_op(
                "shop",
                "cancelTicket",
                OpKind::Mutation,
                SideEffectLevel::None,
                "cancelTicket(compensationToken: String): Boolean!",
                0x06,
            )?,
        ],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });

    let ext = Arc::new(BranchDescriptor {
        uid: e_uid,
        id: "ext".parse::<BranchId>().map_err(|e| e.to_string())?,
        protocol: Protocol::Rest,
        trust: TrustTier::T2,
        endpoint: Endpoint {
            uri: "https://ext.untrusted:8443".to_owned(),
            transport: "rest".to_owned(),
        },
        spec_hash: [0x31; 32],
        pinned_desc_hash: [0x32; 32],
        capabilities: Capabilities::default(),
        limits: BranchLimits::default(),
        synopsis: "Untrusted Feed".to_owned(),
        operations: vec![make_op(
            "ext",
            "untrustedFeed",
            OpKind::Query,
            SideEffectLevel::None,
            "untrustedFeed: [ext_FeedItem!]!",
            0x21,
        )?],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });

    let mut owners = BTreeMap::new();
    for f in ["customer", "searchVectors"] {
        owners.insert(FieldCoordinate::new("Query", f), s_uid);
    }
    for f in ["createTicket", "cancelTicket"] {
        owners.insert(FieldCoordinate::new("Mutation", f), s_uid);
    }
    owners.insert(FieldCoordinate::new("Query", "untrustedFeed"), e_uid);

    let tenant = TenantId::new("acme").map_err(|e| e.to_string())?;
    let mut snap = Snapshot::empty_for_tenant(1, tenant);
    snap.branches.insert(s_uid, shop);
    snap.branches.insert(e_uid, ext);
    snap.schema = Arc::new(valid_schema.into_inner());
    snap.ownership = Arc::new(FieldOwnership::new(owners));
    snap.policy_version = policy_version;
    snap.branch_set_hash = [0xAA; 32];
    Ok(Arc::new(snap))
}

fn compile_pipe(snap: &Snapshot, doc: &str) -> Result<(Arc<Plan>, DataflowPipelineNode), String> {
    let p = plan_query(snap, doc, None, &Map::new(), &PlanConfig::default())
        .map_err(|e| format!("{e:?}"))?;
    let PlanNode::DataflowPipeline(ref pipe) = p.root else {
        return Err("expected DataflowPipeline plan node".to_owned());
    };
    let pipe_owned = (**pipe).clone();
    Ok((Arc::new(p), pipe_owned))
}

fn operator_principal(tenant: &str, id: &str) -> Result<Principal, String> {
    let tid = TenantId::new(tenant).map_err(|e| e.to_string())?;
    let mut p = Principal::new(id, PrincipalKind::Agent, tid);
    p.attrs.insert(
        "groups".to_owned(),
        AttrValue::List(vec!["operators".to_owned()]),
    );
    p.scopes.insert("read:customers".to_owned());
    p.scopes.insert("read:all".to_owned());
    p.scopes.insert("mutate:run".to_owned());
    Ok(p)
}

fn json_obj_to_prost_struct(val: &Value) -> prost_types::Struct {
    val.as_object()
        .map(json_map_to_prost_struct)
        .unwrap_or_default()
}

fn bench_pipeline(c: &mut Criterion) {
    // spec: FLOW-006, FLOW-008, INV-18, REC-009
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };

    let t2_read_policy = r#"
@id("permit-t2-untrusted-reads")
permit (
    principal in Group::"operators",
    action == Action::"Execute",
    resource
) when {
    principal.tenant == resource.tenant
        && resource.sideEffect == "NONE"
        && resource.trust == "T2"
};
"#;
    let Ok(policy) = CompiledPolicySet::compile(
        DEFAULT_CEDAR_SCHEMA,
        &[DEFAULT_CEDAR_POLICIES, t2_read_policy],
    ) else {
        return;
    };
    let policy = Arc::new(policy);
    let Ok(snap) = build_snapshot(policy.policy_version_u64(), 25) else {
        return;
    };
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let Ok(s_uid) = shop_uid() else {
        return;
    };
    let Ok(e_uid) = ext_uid() else {
        return;
    };
    let Ok(signing_key) = Ed25519SigningKey::from_seed([0x77; 32]) else {
        return;
    };
    let Ok(principal) = operator_principal("acme", "agent-bench") else {
        return;
    };

    let mut group = c.benchmark_group("pipeline");

    for n in [10_usize, 50, 200] {
        let customer_calls = Arc::new(AtomicUsize::new(0));
        let cc = Arc::clone(&customer_calls);
        let ids: Vec<usize> = (1..=n).collect();
        let shop_mock = MockConnector::new()
            .on_query(move |req, _scope| {
                if req.operation.contains("searchVectors") {
                    let row = json!({
                        "id": "hit-0",
                        "payload": { "ids": ids }
                    });
                    return Ok(Box::pin(stream::iter(vec![
                        Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                foreach_index: 0,
                                rows: vec![json_obj_to_prost_struct(&row)],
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
                    ])));
                }
                cc.fetch_add(1, Ordering::SeqCst);
                let mut chunks = Vec::with_capacity(req.foreach.len() + 1);
                for (idx, vs) in req.foreach.iter().enumerate() {
                    let cid = vs
                        .values
                        .as_ref()
                        .and_then(|s| s.fields.get("cid"))
                        .and_then(|v| match &v.kind {
                            Some(prost_types::value::Kind::NumberValue(x)) => Some(*x as i64),
                            _ => None,
                        })
                        .unwrap_or(0);
                    let row = json!({ "id": cid, "name": format!("Cust-{cid}") });
                    chunks.push(Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: u32::try_from(idx).unwrap_or(0),
                            rows: vec![json_obj_to_prost_struct(&row)],
                            last_for_index: true,
                            error: None,
                        })),
                    }));
                }
                chunks.push(Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        upstream_calls: 1,
                        ..Complete::default()
                    })),
                }));
                Ok(Box::pin(stream::iter(chunks)))
            })
            .on_mutate(|_req, _scope| {
                let mut out = Map::new();
                out.insert("id".to_owned(), json!("t-1"));
                out.insert("title".to_owned(), json!("ok"));
                out.insert("compensation_token".to_owned(), json!("tok-1"));
                Ok(MutateResponse {
                    outcome: MutationOutcome::OutcomeApplied as i32,
                    result: Some(json_map_to_prost_struct(&out)),
                    was_replayed: false,
                    compensation_token: "tok-1".to_owned(),
                    dry_run_report: None,
                    error: None,
                })
            });

        let ext_mock = MockConnector::new().on_query(|_req, _scope| {
            let row = json!({ "id": "ext-1", "payload": { "summary": "Untrusted text" } });
            Ok(Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![json_obj_to_prost_struct(&row)],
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

        let registry = Arc::new(
            ConnectorRegistry::builder()
                .register(
                    s_uid,
                    Arc::new(InProcess::from_connector(
                        shop_mock,
                        ServerConfig::default().with_clock(clock.clone()),
                    )),
                    32,
                )
                .register(
                    e_uid,
                    Arc::new(InProcess::from_connector(
                        ext_mock,
                        ServerConfig::default().with_clock(clock.clone()),
                    )),
                    32,
                )
                .build(),
        );

        let mut deps = PipelineRuntimeDeps::new(registry);
        deps.clock = clock.clone();
        deps.policy = Some(Arc::clone(&policy));
        deps.session_risk = Some(Arc::new(SessionRiskTracker::with_clock(
            SessionRiskConfig::default(),
            clock.clone(),
        )));
        deps.audit = Some(Arc::new(InMemoryAuditLog::new()));
        deps.idempotency = Some(Arc::new(InMemoryIdempotencyStore::with_clock(
            clock.clone(),
        )));
        deps.receipt_signing_key = Some(signing_key.clone());
        let executor = PipelineExecutor::new(deps);

        let foreach_doc = r#"
            query {
              gap {
                pipeline(input: {
                  steps: [
                    { id: "s1", gapql: "{ searchVectors(space: \"public\") { id payload } }" },
                    {
                      id: "s2", dependsOn: ["s1"],
                      gapql: "query ($cid: Int!) { customer(id: $cid) { id name } }",
                      bindings: [{ fromStep: "s1", path: "/searchVectors/0/payload/ids", toVar: "cid", mode: FOREACH_ITEM, onMissing: SKIP }]
                    }
                  ]
                }) { state steps { id status data } }
              }
            }
        "#;
        let Ok((plan, pipe)) = compile_pipe(&snap, foreach_doc) else {
            return;
        };

        group.bench_with_input(
            BenchmarkId::new("pipeline_foreach_item_batched", n),
            &n,
            |b, &items| {
                let expected_calls = items.div_ceil(25);
                b.iter(|| {
                    customer_calls.store(0, Ordering::SeqCst);
                    let ctx = PipelineExecContext::new(
                        Arc::clone(&snap),
                        Arc::clone(&plan),
                        pipe.clone(),
                        principal.clone(),
                        Instant::now() + Duration::from_secs(5),
                    );
                    let res = rt.block_on(executor.execute(black_box(&ctx)));
                    let calls = customer_calls.load(Ordering::SeqCst);
                    debug_assert!(calls <= expected_calls);
                    debug_assert_eq!(res.state, TaskStatus::Completed);
                    let _ = black_box((calls, res.state));
                });
            },
        );
    }

    // Rule-of-Two T2 -> REVERSIBLE mutation with pre-issued ApprovalProof + REC-009 receipt.
    let task_store = Arc::new(InMemoryTaskStore::new());
    let approval_gate = Arc::new(ApprovalGate::new(
        task_store,
        clock.clone(),
        signing_key.clone(),
    ));
    let mut_registry = Arc::new(
        ConnectorRegistry::builder()
            .register(
                s_uid,
                Arc::new(InProcess::from_connector(
                    MockConnector::new().on_mutate(|_req, _scope| {
                        let mut out = Map::new();
                        out.insert("id".to_owned(), json!("t-1"));
                        out.insert("title".to_owned(), json!("Untrusted text"));
                        out.insert("compensation_token".to_owned(), json!("tok-1"));
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            result: Some(json_map_to_prost_struct(&out)),
                            was_replayed: false,
                            compensation_token: "tok-1".to_owned(),
                            dry_run_report: None,
                            error: None,
                        })
                    }),
                    ServerConfig::default().with_clock(clock.clone()),
                )),
                16,
            )
            .register(
                e_uid,
                Arc::new(InProcess::from_connector(
                    MockConnector::new().on_query(|_req, _scope| {
                        let row =
                            json!({ "id": "ext-1", "payload": { "summary": "Untrusted text" } });
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![json_obj_to_prost_struct(&row)],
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
                    }),
                    ServerConfig::default().with_clock(clock.clone()),
                )),
                16,
            )
            .build(),
    );
    let mut taint_deps = PipelineRuntimeDeps::new(mut_registry);
    taint_deps.clock = clock.clone();
    taint_deps.policy = Some(Arc::clone(&policy));
    taint_deps.session_risk = Some(Arc::new(SessionRiskTracker::with_clock(
        SessionRiskConfig::default(),
        clock.clone(),
    )));
    taint_deps.audit = Some(Arc::new(InMemoryAuditLog::new()));
    taint_deps.idempotency = Some(Arc::new(InMemoryIdempotencyStore::with_clock(clock)));
    taint_deps.approval_gate = Some(Arc::clone(&approval_gate));
    taint_deps.receipt_signing_key = Some(signing_key);
    let taint_executor = PipelineExecutor::new(taint_deps);

    let mut_doc = r#"
        mutation {
          gap {
            runPipeline(input: {
              contextId: "ctx-bench-1"
              idempotencyKey: "idem-bench-1"
              steps: [
                { id: "s1", gapql: "{ untrustedFeed { id payload } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "mutation ($t: String!) { createTicket(title: $t) { id title } }",
                  bindings: [{ fromStep: "s1", path: "/untrustedFeed/0/payload/summary", toVar: "t", mode: VALUE }]
                }
              ]
            }) { taskId state steps { id status data } pendingApproval { id } }
          }
        }
    "#;
    let Ok((mplan, mpipe)) = compile_pipe(&snap, mut_doc) else {
        return;
    };

    group.bench_function("pipeline_tainted_rule_of_two_and_receipt", |b| {
        b.iter(|| {
            let mut ctx = PipelineExecContext::new(
                Arc::clone(&snap),
                Arc::clone(&mplan),
                mpipe.clone(),
                principal.clone(),
                Instant::now() + Duration::from_secs(5),
            );
            ctx.request_receipt = true;
            ctx.sync_read_receipts = true;
            let paused = rt.block_on(taint_executor.execute(&ctx));
            if let Some(tid_str) = paused.task_id.as_deref()
                && let Ok(tid) = tid_str.parse()
                && let Ok(ApprovalDecisionOutcome::Approved { proof, .. }) = approval_gate
                    .decide_approval(&snap.tenant_id.scope(), tid, "human-rev", true, None)
            {
                ctx.approval_proofs.insert("s2".to_owned(), proof);
                let completed = rt.block_on(taint_executor.execute(&ctx));
                let _ = black_box((completed.state, completed.receipt.is_some()));
            }
        });
    });

    group.finish();
}

criterion_group!(benches, bench_pipeline);
criterion_main!(benches);
