//! Criterion benchmarks for `gap-ngc-peer` (`FED-003`, `FED-005`, `FED-006`, `FED-007`, `FED-009`, `INV-18`, `INV-20`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use std::collections::HashMap;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use futures_util::{StreamExt, stream};
use gap_core::clock::ManualClock;
use gap_ngc_peer::context::prepare_peer_call_context;
use gap_ngc_peer::namespace::{compute_description_desc_hash, normalize_describe_payload};
use gap_ngc_peer::transport::GrpcPeerTransport;
use gap_ngc_peer::{PeerConnector, PeerConnectorConfig};
use gap_ngc_sdk::connector::{CallScope, Connector};
use gap_ngc_sdk::core::{ServerConfig, ServerCore};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_ngc_sdk::testing::in_memory_grpc;
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    CallContext, Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, OpKind,
    OperationDescriptor, Protocol, QueryRequest, QueryResponse, RowSetChunk, SideEffectHint,
    SketchRequest, SketchResponse, VariableSet, query_response,
};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

fn bench_peer(c: &mut Criterion) {
    // spec: FED-003, FED-005, FED-006, FED-007, FED-009, INV-18, INV-20
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };

    let clock = ManualClock::new(1_763_730_000_000);
    let query_calls = Arc::new(AtomicU32::new(0));
    let qc = Arc::clone(&query_calls);

    let flat_describe = serde_json::to_vec(&json!({
        "connector_id": "peer-alpha",
        "connector_version": "1.1.0",
        "operations": [
            { "name": "orders.list", "kind": "query", "description": "List EU orders" },
            { "name": "orders.byId", "kind": "query", "description": "Fetch order by id" }
        ]
    }))
    .unwrap_or_default();

    let mock_desc = ConnectorDescription {
        connector_id: "peer-alpha".to_owned(),
        connector_version: "1.1.0".to_owned(),
        ngc_version: NGC_WIRE_VERSION.to_owned(),
        protocol: Protocol::Custom as i32,
        spec_hash: "aa".repeat(32),
        capabilities: Some(Capabilities {
            foreach_batch: true,
            sketch: true,
            ..Capabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 25,
            max_in_flight: 32,
            max_page_size: 100,
            default_timeout_ms: 10_000,
            max_response_bytes: 4_194_304,
        }),
        schema_sdl: "type Query { orders_list: String }".to_owned(),
        operations: vec![OperationDescriptor {
            name: "orders.list".to_owned(),
            kind: OpKind::Query as i32,
            description: "List EU orders".to_owned(),
            input_schema: None,
            output_schema: None,
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 1,
            pagination: 0,
            key_fields: vec!["id".to_owned()],
            annotations: HashMap::new(),
        }],
        meta: None,
        auth: None,
    };

    let mock = MockConnector::new()
        .on_describe(move |_, _| {
            Ok(DescribeResponse {
                not_modified: false,
                description: Some(mock_desc.clone()),
            })
        })
        .on_query(move |req, _scope| {
            qc.fetch_add(1, Ordering::AcqRel);
            let mut chunks = Vec::with_capacity(req.foreach.len() + 1);
            for (idx, _) in req.foreach.iter().enumerate() {
                let mut m = Map::new();
                m.insert("id".to_owned(), Value::String(format!("ord-{idx}")));
                chunks.push(Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: u32::try_from(idx).unwrap_or(0),
                        rows: vec![json_map_to_prost_struct(&m)],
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
        .on_sketch(|req, _scope| {
            let count = req.sample_size.clamp(1, 32);
            let hashes: Vec<u64> = (1..=u64::from(count)).map(|v| v * 0x9E37_79B9).collect();
            Ok(SketchResponse {
                distinct_estimate: 128,
                null_ratio: 0.0,
                uniqueness_ratio: 1.0,
                bottom_k_hashes: hashes,
                sample_count: count,
                value_kind: "string".to_owned(),
                exact: false,
            })
        });

    let core = Arc::new(ServerCore::new(mock, ServerConfig::default()));
    let (grpc_client, _handle) = {
        let _guard = rt.enter();
        in_memory_grpc(core)
    };
    let mut cfg = PeerConnectorConfig::new("peer-alpha", "agg-node", "http://127.0.0.1:50051");
    cfg.allow_insecure = true;
    cfg.max_batch_size = 25;
    cfg.max_hops = 4;
    let Ok(connector) = PeerConnector::new(cfg, GrpcPeerTransport::new(grpc_client)) else {
        return;
    };

    let incoming_ctx = CallContext {
        tenant_id: "acme".to_owned(),
        hop_count: 1,
        trace_path: vec!["edge-gw".to_owned()],
        deadline_unix_ms: 1_763_730_060_000,
        remaining_cost_units: 100,
        ..CallContext::default()
    };

    let mut group = c.benchmark_group("peer");

    group.bench_function("peer_inv20_context_guard", |b| {
        b.iter(|| {
            let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
            scope.tenant_id = "acme".to_owned();
            let res = prepare_peer_call_context(
                black_box(Some(&incoming_ctx)),
                black_box(&scope),
                black_box("agg-node"),
                black_box(Some("peer-alpha")),
                4,
                Duration::from_millis(50),
                10,
                &clock,
            );
            let _ = black_box(res.is_ok());
        });
    });

    group.bench_function("peer_describe_normalize_and_hash", |b| {
        b.iter(|| {
            if let Ok(resp) = normalize_describe_payload(
                black_box(&flat_describe),
                black_box("peer_orders"),
                black_box("eu"),
                black_box("peer-alpha"),
            ) && let Some(ref desc) = resp.description
            {
                let h = compute_description_desc_hash(desc);
                let _ = black_box(h.is_ok());
            }
        });
    });

    for n in [10_usize, 50, 200] {
        let mut foreach = Vec::with_capacity(n);
        for i in 0..n {
            let mut vars = Map::new();
            vars.insert("id".to_owned(), json!(format!("ord-{i}")));
            foreach.push(VariableSet {
                index: u32::try_from(i).unwrap_or(0),
                values: Some(json_map_to_prost_struct(&vars)),
            });
        }
        let req = QueryRequest {
            operation: "orders.list".to_owned(),
            foreach,
            ..QueryRequest::default()
        };

        group.bench_with_input(
            BenchmarkId::new("peer_foreach_batch_query", n),
            &n,
            |b, &items| {
                let expected_calls = u32::try_from(items.div_ceil(25)).unwrap_or(u32::MAX);
                b.iter(|| {
                    query_calls.store(0, Ordering::Release);
                    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
                    scope.tenant_id = "acme".to_owned();
                    let req_c = req.clone();
                    rt.block_on(async {
                        if let Ok(mut stream) = connector.query(black_box(req_c), scope).await {
                            let mut complete_calls = 0_u32;
                            while let Some(item) = stream.next().await {
                                if let Ok(resp) = item
                                    && let Some(query_response::Chunk::Complete(c)) = resp.chunk
                                {
                                    complete_calls = c.upstream_calls;
                                }
                            }
                            let recorded = query_calls.load(Ordering::Acquire);
                            debug_assert!(recorded <= expected_calls);
                            let _ = black_box((recorded, complete_calls));
                        }
                    });
                });
            },
        );
    }

    let sketch_req = SketchRequest {
        operation: "orders.list".to_owned(),
        field_path: "customerId".to_owned(),
        sample_size: 16,
        salt: vec![0xA5_u8; 32],
        bottom_k: 32,
        ..SketchRequest::default()
    };
    group.bench_function("peer_sketch_validation_roundtrip", |b| {
        b.iter(|| {
            let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
            scope.tenant_id = "acme".to_owned();
            let req_c = sketch_req.clone();
            rt.block_on(async {
                let res = connector.sketch(black_box(req_c), scope).await;
                let _ = black_box(res.is_ok());
            });
        });
    });

    group.finish();
}

criterion_group!(benches, bench_peer);
criterion_main!(benches);
