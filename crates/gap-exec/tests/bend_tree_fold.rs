//! Confluent binary tree-fold integration & property tests (`FLOW-013`, `INV-02`, `ADR-044`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::{StreamExt as _, stream};
use gap_core::clock::ManualClock;
use gap_core::context::{AttrValue, Principal, PrincipalKind};
use gap_core::ids::{BranchId, GroupId, TenantId};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint,
    FieldCoordinate, FieldOwnership, OpKind, OperationDescriptor, Protocol, SideEffect,
    SideEffectLevel, Snapshot, TrustTier,
};
use gap_exec::pipeline::{PipelineExecContext, PipelineExecutor, PipelineRuntimeDeps};
use gap_exec::{
    BendFoldError, ConfluentMonoid, ConnectorRegistry, InProcess, bend_tree_map_reduce,
};
use gap_ngc_sdk::core::ServerConfig;
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_ngc_sdk::mock::MockConnector;
use gap_plan::{Plan, PlanConfig, PlanNode, plan_query};
use gap_proto::ngc::v1::{QueryResponse, RowSetChunk, query_response};
use gap_ql::{PipelineStepStatus, with_gap_builtins};
use proptest::prelude::*;
use serde_json::json;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct OrderedLogMonoid {
    entries: Vec<(usize, u64)>,
    total_cost: u64,
}

impl ConfluentMonoid for OrderedLogMonoid {
    fn empty() -> Self {
        Self::default()
    }

    fn combine(mut self, mut right: Self) -> Self {
        self.entries.append(&mut right.entries);
        self.total_cost = self.total_cost.saturating_add(right.total_cost);
        self
    }
}

// spec: INV-02, FLOW-013
#[tokio::test(start_paused = true)]
async fn inv_02_flow_013_confluent_tree_fold_deterministic_under_adversarial_delays() {
    let cancel = CancellationToken::new();
    let mut reference: Option<OrderedLogMonoid> = None;

    for max_concurrency in [1_usize, 2, 4, 16] {
        let items: Vec<u64> = (0_u64..16).map(|i| i * 7 + 3).collect();
        let (merged, stats) = bend_tree_map_reduce(
            items,
            max_concurrency,
            64,
            &cancel,
            |idx, val, _tok| async move {
                // Deliberately invert completion timing across leaves so later indices finish first.
                let adversarial_delay_ms = u64::try_from(16 - ((idx * 5) % 13)).unwrap_or(1);
                tokio::time::sleep(Duration::from_millis(adversarial_delay_ms)).await;
                Ok::<_, (OrderedLogMonoid, &'static str)>(OrderedLogMonoid {
                    entries: vec![(idx, val)],
                    total_cost: val,
                })
            },
        )
        .await
        .expect("tree fold must succeed");

        assert_eq!(stats.leaf_count, 16);
        assert_eq!(stats.tree_depth, 4);
        assert_eq!(stats.max_concurrency, max_concurrency);
        assert_eq!(merged.entries.len(), 16);

        if let Some(ref expected) = reference {
            assert_eq!(
                &merged, expected,
                "confluent output diverged at max_concurrency={max_concurrency}"
            );
        } else {
            reference = Some(merged);
        }
    }
}

proptest! {
    // spec: FLOW-013, INV-02
    #[test]
    fn prop_flow_013_bend_tree_fold_invariant_across_concurrency_and_delays(
        delays in prop::collection::vec(0_u64..25, 1..24),
        high_conc in 2_usize..=12,
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async move {
            let cancel = CancellationToken::new();
            let seq = bend_tree_map_reduce(
                delays.clone(),
                1,
                64,
                &cancel,
                |idx, d, _| async move {
                    tokio::time::sleep(Duration::from_millis(d)).await;
                    Ok::<_, (OrderedLogMonoid, ())>(OrderedLogMonoid {
                        entries: vec![(idx, d)],
                        total_cost: d + 1,
                    })
                },
            )
            .await
            .unwrap()
            .0;

            let par = bend_tree_map_reduce(
                delays,
                high_conc,
                64,
                &cancel,
                |idx, d, _| async move {
                    tokio::time::sleep(Duration::from_millis(d)).await;
                    Ok::<_, (OrderedLogMonoid, ())>(OrderedLogMonoid {
                        entries: vec![(idx, d)],
                        total_cost: d + 1,
                    })
                },
            )
            .await
            .unwrap()
            .0;

            prop_assert_eq!(seq, par);
            Ok(())
        })?;
    }
}

// spec: FLOW-013, INV-02
#[tokio::test(start_paused = true)]
async fn flow_013_parallel_tree_fold_achieves_bounded_concurrency_speedup() {
    let cancel = CancellationToken::new();

    // Sequential bound (max_concurrency = 1): 8 * 50ms = 400ms virtual elapsed.
    let seq_start = Instant::now();
    let seq_active = Arc::new(AtomicUsize::new(0));
    let seq_peak = Arc::new(AtomicUsize::new(0));
    let items_seq: Vec<u64> = (0..8).collect();
    let (seq_res, _) = bend_tree_map_reduce(items_seq, 1, 32, &cancel, |idx, item, _| {
        let active = Arc::clone(&seq_active);
        let peak = Arc::clone(&seq_peak);
        async move {
            let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
            peak.fetch_max(cur, Ordering::AcqRel);
            tokio::time::sleep(Duration::from_millis(50)).await;
            active.fetch_sub(1, Ordering::AcqRel);
            Ok::<_, (OrderedLogMonoid, ())>(OrderedLogMonoid {
                entries: vec![(idx, item)],
                total_cost: 1,
            })
        }
    })
    .await
    .unwrap();
    let seq_elapsed = seq_start.elapsed();
    assert_eq!(seq_peak.load(Ordering::Acquire), 1);
    assert_eq!(seq_elapsed, Duration::from_millis(400));

    // Bounded parallel (max_concurrency = 4): 2 waves * 50ms = 100ms virtual elapsed (4x speedup).
    let par_start = Instant::now();
    let par_active = Arc::new(AtomicUsize::new(0));
    let par_peak = Arc::new(AtomicUsize::new(0));
    let items_par: Vec<u64> = (0..8).collect();
    let (par_res, stats) = bend_tree_map_reduce(items_par, 4, 32, &cancel, |idx, item, _| {
        let active = Arc::clone(&par_active);
        let peak = Arc::clone(&par_peak);
        async move {
            let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
            peak.fetch_max(cur, Ordering::AcqRel);
            tokio::time::sleep(Duration::from_millis(50)).await;
            active.fetch_sub(1, Ordering::AcqRel);
            Ok::<_, (OrderedLogMonoid, ())>(OrderedLogMonoid {
                entries: vec![(idx, item)],
                total_cost: 1,
            })
        }
    })
    .await
    .unwrap();
    let par_elapsed = par_start.elapsed();

    assert_eq!(stats.tree_depth, 3);
    assert_eq!(par_peak.load(Ordering::Acquire), 4);
    assert_eq!(par_elapsed, Duration::from_millis(100));
    assert!(par_elapsed < seq_elapsed);
    assert_eq!(par_res, seq_res);
}

// spec: FLOW-013, INV-02
#[tokio::test(start_paused = true)]
async fn flow_013_gas_exhaustion_and_fail_fast_cooperative_abort() {
    let cancel = CancellationToken::new();

    // 1. Gas exhaustion rejects upfront before launching any leaf.
    let invoked = Arc::new(AtomicUsize::new(0));
    let inv_clone = Arc::clone(&invoked);
    let gas_err = bend_tree_map_reduce(vec![1_u64, 2, 3, 4, 5], 2, 4, &cancel, move |_, _, _| {
        let inv = Arc::clone(&inv_clone);
        async move {
            inv.fetch_add(1, Ordering::SeqCst);
            Ok::<_, (OrderedLogMonoid, &'static str)>(OrderedLogMonoid::empty())
        }
    })
    .await
    .unwrap_err();
    assert_eq!(
        gas_err,
        BendFoldError::GasExhausted {
            leaves: 5,
            max_leaves: 4
        }
    );
    assert_eq!(invoked.load(Ordering::SeqCst), 0);

    // 2. Cooperative peer abort cancels queued leaves cleanly and preserves leftmost prefix.
    let executed = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let abort_res =
        bend_tree_map_reduce(vec![0_u64, 1, 2, 3, 4, 5], 2, 16, &cancel, |idx, _, _| {
            let ex = Arc::clone(&executed);
            let cmp = Arc::clone(&completed);
            async move {
                ex.fetch_add(1, Ordering::SeqCst);
                match idx {
                    0 => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        cmp.fetch_add(1, Ordering::SeqCst);
                        Ok(OrderedLogMonoid {
                            entries: vec![(0, 10)],
                            total_cost: 10,
                        })
                    }
                    1 => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Err((
                            OrderedLogMonoid {
                                entries: vec![(1, 99)],
                                total_cost: 5,
                            },
                            "boom-1",
                        ))
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        cmp.fetch_add(1, Ordering::SeqCst);
                        Ok(OrderedLogMonoid {
                            entries: vec![(idx, 50)],
                            total_cost: 50,
                        })
                    }
                }
            }
        })
        .await;

    let Err(BendFoldError::Aborted { prefix, error }) = abort_res else {
        panic!("expected Aborted outcome");
    };
    assert_eq!(error, "boom-1");
    assert_eq!(prefix.entries, vec![(0, 10), (1, 99)]);
    assert_eq!(prefix.total_cost, 15);
    assert_eq!(
        completed.load(Ordering::SeqCst),
        1,
        "only leaf 0 must finish"
    );
    assert!(
        executed.load(Ordering::SeqCst) <= 3,
        "queued leaves 3..5 must never invoke map_leaf once peer_abort triggers"
    );
}

fn make_query_op(name: &str, sdl: &str, byte: u8) -> Arc<OperationDescriptor> {
    let group: GroupId = format!("{byte:02x}").repeat(16).parse().unwrap();
    Arc::new(OperationDescriptor {
        id: format!("shop.{name}").parse().unwrap(),
        group,
        kind: OpKind::Query,
        side_effect: SideEffect {
            level: SideEffectLevel::None,
            verified: true,
            requires_approval: false,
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
    })
}

fn build_batch_snapshot() -> Arc<Snapshot> {
    let sdl = r#"
type shop_Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
    id: ID!
    name: String!
}
type shop_VectorHit @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
    id: ID!
    payload: JSON
}
type Query {
    customer(id: Int!): shop_Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
    searchVectors(space: String!, topK: Int = 5): [shop_VectorHit!]! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
}
"#;
    let valid_schema = with_gap_builtins(sdl).unwrap();
    let s_uid = common::shop_uid();
    let shop = Arc::new(BranchDescriptor {
        uid: s_uid,
        id: "shop".parse::<BranchId>().unwrap(),
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://shop.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        spec_hash: [0x11; 32],
        pinned_desc_hash: [0x12; 32],
        capabilities: Capabilities {
            foreach_batch: true,
            idempotency: true,
            ..Capabilities::default()
        },
        limits: BranchLimits {
            max_batch_size: 2,
            ..BranchLimits::default()
        },
        synopsis: "Shop".to_owned(),
        operations: vec![
            make_query_op("customer", "customer(id: Int!): shop_Customer", 0x01),
            make_query_op(
                "searchVectors",
                "searchVectors(space: String!, topK: Int): [shop_VectorHit!]!",
                0x02,
            ),
        ],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });

    let mut owners = BTreeMap::new();
    owners.insert(FieldCoordinate::new("Query", "customer"), s_uid);
    owners.insert(FieldCoordinate::new("Query", "searchVectors"), s_uid);
    owners.insert(FieldCoordinate::new("shop_Customer", "id"), s_uid);
    owners.insert(FieldCoordinate::new("shop_Customer", "name"), s_uid);
    owners.insert(FieldCoordinate::new("shop_VectorHit", "id"), s_uid);
    owners.insert(FieldCoordinate::new("shop_VectorHit", "payload"), s_uid);

    let mut snap = Snapshot::empty_for_tenant(1, TenantId::new("acme").unwrap());
    snap.branches.insert(s_uid, shop);
    snap.schema = Arc::new(valid_schema.into_inner());
    snap.ownership = Arc::new(FieldOwnership::new(owners));
    snap.policy_version = 1;
    snap.branch_set_hash = [0xAA; 32];
    Arc::new(snap)
}

fn compile_pipe(snap: &Snapshot, doc: &str) -> (Arc<Plan>, gap_plan::DataflowPipelineNode) {
    let empty_vars = serde_json::Map::new();
    let p = plan_query(snap, doc, None, &empty_vars, &PlanConfig::default())
        .expect("pipeline must plan");
    let PlanNode::DataflowPipeline(ref pipe) = p.root else {
        panic!("expected DataflowPipeline");
    };
    let pipe_owned = (**pipe).clone();
    (Arc::new(p), pipe_owned)
}

// spec: FLOW-013, INV-02
#[tokio::test]
async fn flow_013_batched_pipeline_step_executes_chunks_via_bend_tree_fold() {
    let snap = build_batch_snapshot();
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
            }) { state partial steps { id status data errors { code message } } }
          }
        }
    "#;
    let (plan, pipe) = compile_pipe(&snap, foreach_doc);
    let mut principal = Principal::new(
        "agent-1",
        PrincipalKind::Agent,
        TenantId::new("acme").unwrap(),
    );
    principal.attrs.insert(
        "groups".to_owned(),
        AttrValue::List(vec!["operators".to_owned()]),
    );
    principal.scopes.insert("read:all".to_owned());

    let mut outputs = Vec::new();
    let mut peaks = Vec::new();
    for max_parallel_fetches in [1_usize, 3] {
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_calls = Arc::new(AtomicUsize::new(0));
        let chunk_count = Arc::new(AtomicUsize::new(0));

        let in_fl = Arc::clone(&in_flight);
        let pk = Arc::clone(&peak_calls);
        let cc = Arc::clone(&chunk_count);
        let shop_mock = MockConnector::new().on_query(move |req, _scope| {
            if req.operation == "searchVectors" {
                return Ok(common::stream_rows(vec![json!({
                    "id": "v1",
                    "payload": { "ids": [1, 2, 3, 4, 5, 6] }
                })]));
            }
            if req.operation == "customer" {
                cc.fetch_add(1, Ordering::SeqCst);
                let now = in_fl.fetch_add(1, Ordering::AcqRel) + 1;
                pk.fetch_max(now, Ordering::AcqRel);
                let foreach = req.foreach.clone();
                let in_fl_stream = Arc::clone(&in_fl);
                return Ok(Box::pin(async_stream_rows(foreach, in_fl_stream)));
            }
            Ok(common::stream_rows(vec![]))
        });

        let registry = Arc::new(
            ConnectorRegistry::builder()
                .register(
                    common::shop_uid(),
                    Arc::new(InProcess::from_connector(
                        shop_mock,
                        ServerConfig::default().with_clock(clock.clone()),
                    )),
                    16,
                )
                .build(),
        );
        let mut deps = PipelineRuntimeDeps::new(registry);
        deps.clock = clock;
        let executor = PipelineExecutor::new(deps);

        let mut ctx = PipelineExecContext::new(
            Arc::clone(&snap),
            Arc::clone(&plan),
            pipe.clone(),
            principal.clone(),
            Instant::now() + Duration::from_secs(5),
        );
        ctx.limits.max_parallel_fetches = max_parallel_fetches;

        let res = executor.execute(&ctx).await;
        assert_eq!(chunk_count.load(Ordering::SeqCst), 3);
        assert_eq!(res.steps[1].status, PipelineStepStatus::Completed);
        assert!(!res.partial);
        outputs.push(res.steps[1].data.clone());
        peaks.push(peak_calls.load(Ordering::Acquire));
    }

    assert_eq!(
        outputs[0], outputs[1],
        "confluent output must match regardless of parallelism"
    );
    let arr = outputs[1].as_ref().unwrap().as_array().unwrap();
    assert_eq!(arr.len(), 6);
    assert_eq!(arr[0]["customer"]["name"], "Cust-1");
    assert_eq!(arr[5]["customer"]["name"], "Cust-6");
    assert_eq!(peaks[0], 1);
    assert!(
        peaks[1] >= 2,
        "expected concurrent chunk execution, peak={}",
        peaks[1]
    );
}

fn async_stream_rows(
    foreach: Vec<gap_proto::ngc::v1::VariableSet>,
    in_flight: Arc<AtomicUsize>,
) -> impl futures_util::Stream<Item = gap_ngc_sdk::connector::NgcResult<QueryResponse>> + Send {
    let stream_fut = async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        in_flight.fetch_sub(1, Ordering::AcqRel);
        let mut items = Vec::with_capacity(foreach.len() + 1);
        for (i, vs) in foreach.iter().enumerate() {
            let cid = vs
                .values
                .as_ref()
                .map(prost_struct_to_json_map)
                .and_then(|m| {
                    m.get("id")
                        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
                })
                .unwrap_or(0);
            let mut row_map = serde_json::Map::new();
            row_map.insert("id".to_owned(), json!(cid.to_string()));
            row_map.insert("name".to_owned(), json!(format!("Cust-{cid}")));
            items.push(Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: u32::try_from(i).unwrap_or(0),
                    rows: vec![json_map_to_prost_struct(&row_map)],
                    last_for_index: true,
                    error: None,
                })),
            }));
        }
        items.push(Ok(common::complete_response()));
        stream::iter(items)
    };
    futures_util::stream::once(stream_fut).flatten()
}
