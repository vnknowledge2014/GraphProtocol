//! Integration tests covering cluster-wide replica quota division (`RUN-096`) and
//! Cedar-scoped `ResponseCache` caching, bypass, Prometheus metrics, and branch-level mutation
//! invalidation (`RUN-097`, `RUN-098`, `RUN-099`, `INV-09`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{
    SHOP_UID_STR, TestHarness, crm_branch_input, make_api_key, send_oneshot,
    shop_branch_input_with_uid, spawn_grpc_branch, stream_rows,
};
use gap_core::clock::{Clock, ManualClock};
use gap_core::snapshot::Snapshot;
use gap_core::transport_mode::ClusterQuotaConfig;
use gap_exec::ConnectorRegistry;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_plan::PlanCache;
use gap_proto::ngc::v1::{MutateResponse, MutationOutcome, OpKind, SideEffectHint};
use gap_sec::authz::{CompiledPolicySet, DEFAULT_CEDAR_SCHEMA, PolicyStore};
use gap_snapshot::{SnapshotHandle, compose};
use gap_transport::ratelimit::RateLimitConfig;
use gap_transport::response_cache::{ResponseCache, ResponseCacheConfig};
use gap_transport::shed::LimiterConfig;
use gap_transport::{
    AppState, GatewayAdmission, Profile, TransportConfig, TransportMetrics, router,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

fn gql_post(key: &str, query: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/graphql")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {key}"))
        .body(Body::from(
            serde_json::to_vec(&json!({ "query": query })).unwrap(),
        ))
        .unwrap()
}

// spec: RUN-096
#[tokio::test]
async fn run_096_cluster_quota_divides_per_replica_rate_and_cost_budgets() {
    let cluster_quota = ClusterQuotaConfig {
        cluster_replicas: 4,
    };
    cluster_quota.validate().expect("cluster_replicas=4 valid");
    assert_eq!(cluster_quota.effective_per_replica_u32(8), 2);
    assert_eq!(cluster_quota.effective_per_replica_u64(40), 10);
    assert_eq!(cluster_quota.effective_per_replica_u32(1), 1);

    let limiter = LimiterConfig {
        initial_limit: 16,
        min_limit: 16,
        max_limit: 16,
        ..LimiterConfig::default()
    };
    let rate = RateLimitConfig {
        rate_per_sec: 8,
        burst: 2,
        cost_units_per_min: 40,
        cluster_replicas: cluster_quota.cluster_replicas,
        ..RateLimitConfig::default()
    };
    let mut cfg = TransportConfig::for_profile(Profile::Dev);
    cfg.api_keys
        .push(make_api_key("agent-a", "key-a", "default", &["read"]));
    cfg.api_keys
        .push(make_api_key("agent-b", "key-b", "default", &["read"]));

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let admission = Arc::new(
        GatewayAdmission::new(limiter, rate, Arc::clone(&clock) as Arc<dyn Clock>)
            .expect("valid admission"),
    );
    let harness = TestHarness::with_mocks(
        cfg,
        common::default_shop_mock(),
        common::default_crm_mock(),
        None,
        Some(admission),
    );

    // Effective per-replica rate is 8 / 4 = 2 req/s with burst 2.
    let r1 = send_oneshot(&harness.router, gql_post("key-a", "{ shopVersion }")).await;
    let r2 = send_oneshot(&harness.router, gql_post("key-a", "{ shopVersion }")).await;
    let r3 = send_oneshot(&harness.router, gql_post("key-a", "{ shopVersion }")).await;
    assert_eq!(r1.status, StatusCode::OK);
    assert_eq!(r2.status, StatusCode::OK);
    assert_eq!(
        r3.status,
        StatusCode::TOO_MANY_REQUESTS,
        "3rd burst request exceeding effective replica quota must shed 429"
    );

    // Independent subject keeps its own quota bucket.
    let r_b = send_oneshot(&harness.router, gql_post("key-b", "{ shopVersion }")).await;
    assert_eq!(r_b.status, StatusCode::OK);
}

// spec: RUN-097, RUN-098, RUN-099, INV-09
#[tokio::test]
async fn run_097_098_099_response_cache_metrics_bypass_and_mutation_invalidation() {
    let shop_read_calls = Arc::new(AtomicUsize::new(0));
    let shop_mut_calls = Arc::new(AtomicUsize::new(0));
    let reads_c = Arc::clone(&shop_read_calls);
    let muts_c = Arc::clone(&shop_mut_calls);

    let shop_mock = MockConnector::new()
        .on_query(move |req, _scope| match req.operation.as_str() {
            "shopVersion" => {
                let n = reads_c.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(stream_rows(vec![
                    json!({ "value": format!("shop-rev-{n}") }),
                ]))
            }
            "order" => {
                let padding = "x".repeat(600);
                Ok(stream_rows(vec![json!({
                    "id": "ord-big",
                    "sku": padding,
                    "totalCents": 100
                })]))
            }
            other => panic!("unexpected shop query `{other}`"),
        })
        .on_mutate(move |_req, _scope| {
            muts_c.fetch_add(1, Ordering::SeqCst);
            let mut row = Map::new();
            row.insert("id".to_owned(), Value::String("ord-new".to_owned()));
            row.insert("sku".to_owned(), Value::String("SKU-99".to_owned()));
            row.insert("totalCents".to_owned(), json!(999));
            Ok(MutateResponse {
                outcome: MutationOutcome::OutcomeApplied as i32,
                was_replayed: false,
                result: Some(json_map_to_prost_struct(&row)),
                dry_run_report: None,
                compensation_token: String::new(),
                error: None,
            })
        });

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let mut cfg = TransportConfig::for_profile(Profile::Dev);
    cfg.api_keys
        .push(make_api_key("op", "key-op", "default", &["read", "write"]));

    let base = Snapshot::empty_for_tenant(0, cfg.default_tenant.clone());
    let shop_uid = common::shop_uid();
    let mut shop_in = shop_branch_input_with_uid("v1", shop_uid);
    shop_in.description.schema_sdl = shop_in.description.schema_sdl.replace(
        "createOrder(sku: String!): Order! @cost(weight: 5)",
        "createOrder(sku: String!): Order! @cost(weight: 5) @compensate(with: \"cancelOrder\")\n    cancelOrder(sku: String!): Boolean! @cost(weight: 1)",
    );
    if let Some(op) = shop_in
        .description
        .operations
        .iter_mut()
        .find(|o| o.name == "createOrder")
    {
        op.compensation_operation = "cancelOrder".to_owned();
    }
    let mut cancel_op = shop_in.description.operations[0].clone();
    cancel_op.name = "cancelOrder".to_owned();
    cancel_op.kind = OpKind::Mutation as i32;
    cancel_op.side_effect_hint = SideEffectHint::SeReversible as i32;
    cancel_op.idempotent_hint = false;
    shop_in.description.operations.push(cancel_op);

    let comp = compose(&[shop_in, crm_branch_input(false)]).expect("compose");
    let snap = gap_snapshot::SnapshotBuilder::new(&base, comp)
        .built_at(common::ts(1_700_000_000_000))
        .builder("test")
        .build();
    let snap_handle = Arc::new(SnapshotHandle::new(snap));

    let (shop_client, _shop_h) = spawn_grpc_branch(shop_mock, Arc::clone(&clock_dyn));
    let (crm_client, _crm_h) =
        spawn_grpc_branch(common::default_crm_mock(), Arc::clone(&clock_dyn));
    let registry = Arc::new(
        ConnectorRegistry::builder()
            .register(shop_uid, shop_client, 64)
            .register(common::crm_uid(), crm_client, 64)
            .build(),
    );

    let policy_src = r#"
        permit(
            principal,
            action in [Action::"Discover", Action::"Execute", Action::"Mutate"],
            resource
        ) when {
            principal.tenant == resource.tenant
        };
    "#;
    let compiled = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_src]).unwrap();
    let policy = Arc::new(PolicyStore::new(compiled));
    cfg.api_keys = vec![make_api_key(
        "op",
        "key-op",
        "default",
        &["read", "read:all", "write", "mutate:run"],
    )];

    // Bound `max_entry_bytes` to 512 so `{ shopVersion }` caches while large `{ order }` bypasses (`RUN-098`).
    let response_cache = Arc::new(ResponseCache::new(ResponseCacheConfig {
        enabled: true,
        max_entries: 128,
        max_entry_bytes: 512,
        max_weight_bytes: 64 * 1024,
        ttl: Duration::from_secs(60),
    }));
    let metrics = Arc::new(TransportMetrics::new());
    let state = Arc::new(
        AppState::new(
            Arc::clone(&snap_handle),
            registry,
            Arc::new(PlanCache::default()),
            cfg,
            Arc::clone(&metrics),
        )
        .with_clock(clock_dyn)
        .with_policy_store(policy)
        .with_response_cache(Arc::clone(&response_cache)),
    );
    let app = router(Arc::clone(&state));
    let _uid_str = SHOP_UID_STR;

    // 1. First read misses ResponseCache and hits upstream (`calls == 1`).
    let r1 = send_oneshot(&app, gql_post("key-op", "{ shopVersion }")).await;
    assert_eq!(r1.status, StatusCode::OK);
    assert_eq!(r1.json()["data"]["shopVersion"], "shop-rev-1");
    assert_eq!(shop_read_calls.load(Ordering::SeqCst), 1);

    // 2. Second identical read hits ResponseCache without calling upstream (`calls == 1`).
    let r2 = send_oneshot(&app, gql_post("key-op", "{ shopVersion }")).await;
    assert_eq!(r2.status, StatusCode::OK);
    assert_eq!(r2.json()["data"]["shopVersion"], "shop-rev-1");
    assert_eq!(shop_read_calls.load(Ordering::SeqCst), 1);

    // 3. Large response (> 512 bytes) bypasses ResponseCache safely without failing (`RUN-098`).
    let big_r = send_oneshot(
        &app,
        gql_post("key-op", r#"{ order(id: "ord-big") { id sku } }"#),
    )
    .await;
    assert_eq!(big_r.status, StatusCode::OK);
    assert_eq!(big_r.json()["data"]["order"]["id"], "ord-big");
    assert!(response_cache.stats().skipped_uncacheable >= 1);

    // 4. Executing a mutating pipeline on `shop` invalidates cached entries for `(tenant, shop)` (`RUN-099`).
    let m_r = send_oneshot(
        &app,
        gql_post(
            "key-op",
            r#"mutation { gap { runPipeline(input: { saga: false, steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"SKU-99\") { id } }" }] }) { state } } }"#,
        ),
    )
    .await;
    assert_eq!(m_r.status, StatusCode::OK, "m_r={}", m_r.json());
    assert_eq!(
        m_r.json()["data"]["gap"]["runPipeline"]["state"],
        "COMPLETED",
        "m_r={}",
        m_r.json()
    );
    assert_eq!(shop_mut_calls.load(Ordering::SeqCst), 1);
    assert!(
        response_cache.stats().invalidations >= 1,
        "mutation on `shop` must invalidate ResponseCache entries (`RUN-099`)"
    );

    // 5. Read after mutation misses stale cache and fetches fresh `shop-rev-2` (`calls == 2`).
    let r3 = send_oneshot(&app, gql_post("key-op", "{ shopVersion }")).await;
    assert_eq!(r3.status, StatusCode::OK);
    assert_eq!(r3.json()["data"]["shopVersion"], "shop-rev-2");
    assert_eq!(shop_read_calls.load(Ordering::SeqCst), 2);

    // 6. Prometheus `/metrics` emits `gap_response_cache_total{result="hit|miss"}` (`RUN-099`).
    let m_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m_resp.status(), StatusCode::OK);
    let m_text = String::from_utf8(
        axum::body::to_bytes(m_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(m_text.contains(r#"gap_response_cache_total{result="hit"}"#));
    assert!(m_text.contains(r#"gap_response_cache_total{result="miss"}"#));

    let stats: Value = serde_json::to_value(format!("{:?}", response_cache.stats())).unwrap();
    assert!(!stats.is_null());
}
