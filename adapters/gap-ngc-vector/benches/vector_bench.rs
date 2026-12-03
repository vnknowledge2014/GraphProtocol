//! Criterion benchmarks for `gap-ngc-vector` (`VEC-005`, `VEC-007`, `VEC-008`, `VEC-009`, `INV-09`, `INV-18`).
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
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use futures_util::StreamExt;
use gap_core::error::NgcErrorCode;
use gap_ngc_sdk::connector::{CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, json_to_prost_value};
use gap_ngc_vector::backend::{
    BackendHit, BackendPoint, BatchSearchReq, DeleteOutcome, DeletePointsReq, GetPointsReq,
    SpaceIntrospection, TextSearchReq, UpsertOutcome, UpsertPointsReq, VectorBackend,
};
use gap_ngc_vector::config::{
    BackendKind, DistanceMetric, MetadataFieldType, SpaceConfig, VectorConfig,
};
use gap_ngc_vector::connector::VectorConnector;
use gap_ngc_vector::filter::{
    compile_combined_filter, to_chroma_where, to_pg_where, to_qdrant_filter,
};
use gap_ngc_vector::validate::{prost_struct_to_json_map_strict, validate_f32_vector};
use gap_proto::ngc::v1::{Cmp, Expr, PredicateOp, QueryRequest, VariableSet, expr, query_response};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

struct BenchVectorBackend {
    batch_calls: Arc<AtomicU32>,
}

impl VectorBackend for BenchVectorBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Qdrant
    }

    async fn health_check(&self, _scope: &CallScope) -> NgcResult<()> {
        Ok(())
    }

    async fn list_spaces(&self, _scope: &CallScope) -> NgcResult<Vec<SpaceIntrospection>> {
        Ok(vec![SpaceIntrospection {
            name: "docs".to_owned(),
            collection: "docs".to_owned(),
            dimension: Some(384),
            metric: DistanceMetric::Cosine,
            supports_text_search: false,
            metadata_schema: std::collections::BTreeMap::new(),
        }])
    }

    async fn introspect_space(
        &self,
        space: &str,
        _scope: &CallScope,
    ) -> NgcResult<SpaceIntrospection> {
        Ok(SpaceIntrospection {
            name: space.to_owned(),
            collection: space.to_owned(),
            dimension: Some(384),
            metric: DistanceMetric::Cosine,
            supports_text_search: false,
            metadata_schema: std::collections::BTreeMap::new(),
        })
    }

    async fn search_batch(
        &self,
        req: BatchSearchReq,
        _scope: &CallScope,
    ) -> NgcResult<(Vec<NgcResult<Vec<BackendHit>>>, u32)> {
        self.batch_calls.fetch_add(1, Ordering::AcqRel);
        let mut results = Vec::with_capacity(req.queries.len());
        for q in &req.queries {
            let mut payload = Map::new();
            payload.insert("tenant_id".to_owned(), Value::String(q.tenant_id.clone()));
            payload.insert("category".to_owned(), Value::String("kb".to_owned()));
            results.push(Ok(vec![BackendHit {
                id: "doc-1".to_owned(),
                score: 0.97,
                payload: Some(Value::Object(payload)),
                vector: None,
            }]));
        }
        Ok((results, 1))
    }

    async fn search_by_text(
        &self,
        _req: TextSearchReq,
        _scope: &CallScope,
    ) -> NgcResult<Vec<BackendHit>> {
        Ok(Vec::new())
    }

    async fn get_points(
        &self,
        _req: GetPointsReq,
        _scope: &CallScope,
    ) -> NgcResult<(Vec<BackendPoint>, u32)> {
        Ok((Vec::new(), 0))
    }

    async fn upsert_points(
        &self,
        req: UpsertPointsReq,
        _dry_run: bool,
        _scope: &CallScope,
    ) -> NgcResult<UpsertOutcome> {
        Ok(UpsertOutcome {
            upserted: u64::try_from(req.points.len()).unwrap_or(0),
            ids: Vec::new(),
            upstream_calls: 1,
        })
    }

    async fn delete_points(
        &self,
        _req: DeletePointsReq,
        _dry_run: bool,
        _scope: &CallScope,
    ) -> NgcResult<DeleteOutcome> {
        Ok(DeleteOutcome {
            deleted: 0,
            upstream_calls: 1,
        })
    }
}

fn docs_space(dim: usize) -> SpaceConfig {
    let mut schema = BTreeMap::new();
    schema.insert("category".to_owned(), MetadataFieldType::String);
    schema.insert("year".to_owned(), MetadataFieldType::Integer);
    schema.insert("active".to_owned(), MetadataFieldType::Boolean);
    SpaceConfig::new("docs", dim, DistanceMetric::Cosine).with_metadata_schema(schema)
}

fn make_vec(dim: usize, seed: f32) -> Vec<Value> {
    (0..dim)
        .map(|i| {
            let v = ((i as f32) * 0.001 + seed).sin();
            json!(v)
        })
        .collect()
}

fn bench_vector(c: &mut Criterion) {
    // spec: VEC-005, VEC-007, VEC-008, VEC-009, INV-09, INV-18
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };

    let space = docs_space(384);
    let proto_pred = Expr {
        node: Some(expr::Node::Cmp(Cmp {
            path: "category".to_owned(),
            op: PredicateOp::PEq as i32,
            value: Some(json_to_prost_value(&json!("kb"))),
        })),
    };
    let gql_filter = json!({
        "and": [
            { "gte": { "field": "year", "value": 2024 } },
            { "eq": { "field": "active", "value": true } }
        ]
    });

    let query_vec = make_vec(384, 0.25);
    let mut raw_args = Map::new();
    raw_args.insert(
        "input".to_owned(),
        json!({
            "space": "docs",
            "vector": query_vec,
            "topK": 5,
            "filter": gql_filter
        }),
    );
    let prost_args = json_map_to_prost_struct(&raw_args);

    let batch_calls = Arc::new(AtomicU32::new(0));
    let cfg = VectorConfig::new("kb_vec", BackendKind::Qdrant, "http://127.0.0.1:6333")
        .with_allow_insecure(true)
        .with_space(space.clone())
        .with_max_batch_size(25);
    let connector = VectorConnector::new(
        cfg,
        BenchVectorBackend {
            batch_calls: Arc::clone(&batch_calls),
        },
    );

    let mut group = c.benchmark_group("vector");

    group.bench_function("vector_prefilter_compile_and_translate", |b| {
        b.iter(|| {
            if let Ok(ast) = compile_combined_filter(
                black_box(&space),
                black_box("tenantA"),
                black_box(Some(&proto_pred)),
                black_box(Some(&gql_filter)),
            ) {
                let qdrant = to_qdrant_filter(&ast);
                let pg = to_pg_where(&ast, 2);
                let chroma = to_chroma_where(&ast);
                let _ = black_box((qdrant, pg.is_ok(), chroma.is_ok()));
            }
        });
    });

    group.bench_function("vector_validate_384d_input", |b| {
        b.iter(|| {
            if let Ok(decoded) = prost_struct_to_json_map_strict(black_box(&prost_args))
                && let Some(vec_arr) = decoded
                    .get("input")
                    .and_then(|v| v.get("vector"))
                    .and_then(Value::as_array)
            {
                let res = validate_f32_vector(black_box(vec_arr), 384);
                let _ = black_box(res.is_ok());
            }
        });
    });

    for n in [10_usize, 50, 200] {
        let mut foreach = Vec::with_capacity(n);
        for idx in 0..n {
            let mut vars = Map::new();
            let v_json = make_vec(384, (idx as f32) * 0.01);
            vars.insert("vector".to_owned(), Value::Array(v_json));
            foreach.push(VariableSet {
                index: u32::try_from(idx).unwrap_or(0),
                values: Some(json_map_to_prost_struct(&vars)),
            });
        }
        let mut base_args = Map::new();
        base_args.insert(
            "input".to_owned(),
            json!({ "space": "docs", "vector": make_vec(384, 0.1), "topK": 5 }),
        );
        let req = QueryRequest {
            operation: "searchVectors".to_owned(),
            arguments: Some(json_map_to_prost_struct(&base_args)),
            foreach,
            ..QueryRequest::default()
        };

        group.bench_with_input(
            BenchmarkId::new("vector_foreach_batch_search", n),
            &n,
            |b, &items| {
                let expected_calls = u32::try_from(items.div_ceil(25)).unwrap_or(u32::MAX);
                b.iter(|| {
                    batch_calls.store(0, Ordering::Release);
                    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
                    scope.tenant_id = "tenantA".to_owned();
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
                            let recorded = batch_calls.load(Ordering::Acquire);
                            debug_assert!(recorded <= expected_calls);
                            debug_assert_ne!(complete_calls, u32::MAX);
                            let _ =
                                black_box((recorded, complete_calls, NgcErrorCode::Unspecified));
                        }
                    });
                });
            },
        );
    }

    group.finish();
}

criterion_group!(benches, bench_vector);
criterion_main!(benches);
