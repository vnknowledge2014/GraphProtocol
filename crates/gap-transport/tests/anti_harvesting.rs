//! Defensive GraphQL anti-harvesting integration tests (`GQL-063`, `GQL-064`, `SEC-114`, `ADR-043`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{
    TestHarness, build_gen1_snapshot_for_tenant, crm_uid, default_crm_mock, default_shop_mock,
    make_api_key, send_oneshot, shop_uid, spawn_grpc_branch,
};
use gap_core::clock::Clock;
use gap_exec::ConnectorRegistry;
use gap_plan::PlanCache;
use gap_sec::authz::{CompiledPolicySet, PolicyStore};
use gap_snapshot::SnapshotHandle;
use gap_testkit::clock::test_clock;
use gap_transport::{AppState, Profile, TransportConfig, TransportMetrics, router};
use serde_json::{Value, json};

struct ProdRouterGuard {
    router: Router,
    _shop_grpc: gap_ngc_sdk::testing::InMemoryGrpcHandle,
    _crm_grpc: gap_ngc_sdk::testing::InMemoryGrpcHandle,
}

fn build_prod_router(cfg: TransportConfig) -> ProdRouterGuard {
    let clock = test_clock();
    let clock_dyn: Arc<dyn Clock> = clock;
    let snap = build_gen1_snapshot_for_tenant(cfg.default_tenant.clone());
    let snapshot_handle = Arc::new(SnapshotHandle::new(snap));

    let (shop_client, shop_grpc) = spawn_grpc_branch(default_shop_mock(), Arc::clone(&clock_dyn));
    let (crm_client, crm_grpc) = spawn_grpc_branch(default_crm_mock(), Arc::clone(&clock_dyn));

    let registry = Arc::new(
        ConnectorRegistry::builder()
            .register(shop_uid(), shop_client, 64)
            .register(crm_uid(), crm_client, 64)
            .build(),
    );
    let policy_store = Arc::new(PolicyStore::new(
        CompiledPolicySet::default_builtin().expect("builtin cedar policy"),
    ));
    let app_state = AppState::new(
        snapshot_handle,
        registry,
        Arc::new(PlanCache::default()),
        cfg,
        Arc::new(TransportMetrics::new()),
    )
    .with_clock(clock_dyn)
    .with_policy_store(policy_store);

    ProdRouterGuard {
        router: router(Arc::new(app_state)),
        _shop_grpc: shop_grpc,
        _crm_grpc: crm_grpc,
    }
}

// spec: GQL-063
#[tokio::test(start_paused = true)]
async fn prod_profile_strips_did_you_mean_and_suggestion_template_oracles() {
    let mut prod_cfg = TransportConfig::for_profile(Profile::Prod);
    prod_cfg.api_keys = vec![make_api_key(
        "reader",
        "prod-secret",
        "default",
        &["read:all"],
    )];
    let prod_harness = build_prod_router(prod_cfg);

    let prod_resp = send_oneshot(
        &prod_harness.router,
        Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("authorization", "Bearer prod-secret")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "query": "{ ordr(id: \"1\") { id } }" })).unwrap(),
            ))
            .unwrap(),
    )
    .await;

    assert_eq!(prod_resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    let body: Value = prod_resp.json();
    let msg = body["errors"][0]["message"].as_str().unwrap_or("");
    assert!(
        !msg.to_ascii_lowercase().contains("did you mean"),
        "prod response leaked suggestion text: {body}"
    );
    assert!(
        body["errors"][0]["extensions"].get("suggestion").is_none(),
        "prod response must strip extensions.suggestion hints: {body}"
    );

    // Explicit dev profile preserves GQL-070 suggestions for agent self-repair.
    let dev_harness = TestHarness::new(TransportConfig::for_profile(Profile::Dev));
    let dev_resp = send_oneshot(
        &dev_harness.router,
        Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "query": "{ ordr(id: \"1\") { id } }" })).unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(dev_resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    let dev_body: Value = dev_resp.json();
    assert!(
        dev_body["errors"][0]["extensions"]["suggestion"]["didYouMean"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v == "order")),
        "dev profile should preserve didYouMean: {dev_body}"
    );
}

// spec: GQL-064, SEC-114
#[tokio::test(start_paused = true)]
async fn batch_json_arrays_rejected_and_optional_prod_introspection_lockdown() {
    let mut cfg = TransportConfig::for_profile(Profile::Prod);
    cfg.graphql_disable_introspection = true;
    cfg.api_keys = vec![
        make_api_key("reader", "reader-tok", "default", &["read:all"]),
        make_api_key(
            "schema-admin",
            "admin-tok",
            "default",
            &["read:all", "admin:schema"],
        ),
    ];
    let harness = build_prod_router(cfg);

    // 1. Top-level JSON array batching is rejected (prevents proxy/Caido amplification probes).
    let batch_resp = send_oneshot(
        &harness.router,
        Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("authorization", "Bearer reader-tok")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!([
                    { "query": "{ __typename }" },
                    { "query": "{ __typename }" }
                ]))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(batch_resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        batch_resp.json()["errors"][0]["extensions"]["code"],
        "GAP_VALIDATION_ERROR"
    );

    // 2. __schema is blocked with 403 for callers without admin:schema when disabled.
    let schema_resp = send_oneshot(
        &harness.router,
        Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("authorization", "Bearer reader-tok")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "query": "{ __schema { queryType { name } } }" }))
                    .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(schema_resp.status, StatusCode::FORBIDDEN);
    assert_eq!(
        schema_resp.json()["errors"][0]["extensions"]["code"],
        "GAP_FORBIDDEN"
    );

    // 3. __type is also blocked with 403 for non-admin callers.
    let type_resp = send_oneshot(
        &harness.router,
        Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("authorization", "Bearer reader-tok")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "query": "{ __type(name: \"Order\") { name } }" }))
                    .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(type_resp.status, StatusCode::FORBIDDEN);

    // 4. __typename remains permitted for regular authenticated callers.
    let typename_resp = send_oneshot(
        &harness.router,
        Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("authorization", "Bearer reader-tok")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "query": "{ __typename }" })).unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(typename_resp.status, StatusCode::OK);
    assert_eq!(typename_resp.json()["data"]["__typename"], "Query");

    // 5. admin:schema principal can still run introspection.
    let admin_resp = send_oneshot(
        &harness.router,
        Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("authorization", "Bearer admin-tok")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "query": "{ __schema { queryType { name } } }" }))
                    .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(admin_resp.status, StatusCode::OK);
    assert_eq!(
        admin_resp.json()["data"]["__schema"]["queryType"]["name"],
        "Query"
    );
}
