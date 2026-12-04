//! End-to-end HTTP `graphql-sse` tests for hardened branch `Subscription` streaming
//! (`GQLX-009`, `GQLX-010`, `RUN-051`, `INV-12`, `SEC-050`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{
    crm_branch_input, default_crm_mock, make_api_key, send_oneshot, spawn_grpc_branch, ts,
};
use futures_util::stream;
use gap_core::ids::{BranchId, BranchUid};
use gap_core::snapshot::{BranchStatus, Endpoint, Protocol, Snapshot, TrustTier};
use gap_exec::ConnectorRegistry;
use gap_ngc_sdk::connector::BoxStream;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_plan::PlanCache;
use gap_proto::ngc::v1::{
    Capabilities as ProtoCapabilities, ConnectorDescription, Event, Limits as ProtoLimits,
    MetaSummary, OpKind as ProtoOpKind, OperationDescriptor as ProtoOp, SideEffectHint,
};
use gap_sec::authz::{
    CompiledPolicySet, DEFAULT_CEDAR_POLICIES, DEFAULT_CEDAR_SCHEMA, PolicyStore,
};
use gap_snapshot::{BranchInput, SnapshotBuilder, SnapshotHandle, compose};
use gap_testkit::clock::test_clock;
use gap_transport::{AppState, Profile, TransportConfig, TransportMetrics, router};
use http_body_util::BodyExt as _;
use serde_json::{Map, Value, json};
use tokio::sync::{Notify, mpsc};
use tower::ServiceExt as _;

fn sub_uid() -> BranchUid {
    BranchUid::parse("018bcfe5-6c01-7010-8101-010101010222").unwrap()
}

fn sub_branch_input() -> BranchInput {
    let sdl = r#"
type PriceUpdate {
    ticker: String!
    cents: Int!
    traderAccount: String! @pii(kind: "ACCOUNT")
}

type Query {
    shopVersion: String! @cost(weight: 1)
}

type Subscription {
    priceUpdates(ticker: String!): PriceUpdate! @cost(weight: 2)
}
"#;
    let make_op = |name: &str, kind: ProtoOpKind| ProtoOp {
        name: name.to_owned(),
        kind: kind as i32,
        description: format!("sub.{name}"),
        input_schema: None,
        output_schema: None,
        side_effect_hint: SideEffectHint::SeNone as i32,
        idempotent_hint: true,
        supports_dry_run: false,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 2,
        pagination: 0,
        key_fields: Vec::new(),
        annotations: HashMap::new(),
    };
    BranchInput {
        id: BranchId::new("shop").unwrap(),
        uid: sub_uid(),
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
            spec_hash: "33".repeat(32),
            capabilities: Some(ProtoCapabilities {
                subscribe: true,
                ..ProtoCapabilities::default()
            }),
            limits: Some(ProtoLimits {
                max_batch_size: 16,
                max_in_flight: 16,
                max_page_size: 100,
                default_timeout_ms: 30_000,
                max_response_bytes: 4_194_304,
            }),
            schema_sdl: sdl.to_owned(),
            operations: vec![
                make_op("shopVersion", ProtoOpKind::Query),
                make_op("priceUpdates", ProtoOpKind::Subscription),
            ],
            meta: Some(MetaSummary {
                node_categories: Vec::new(),
                edge_predicates: Vec::new(),
                synopsis_hint: "shop-sub".to_owned(),
            }),
            auth: None,
        },
        status: BranchStatus::Active,
    }
}

fn event_json(id: &str, val: Value) -> Event {
    let map: Map<String, Value> = val.as_object().cloned().unwrap();
    Event {
        id: id.to_owned(),
        at: None,
        payload: Some(json_map_to_prost_struct(&map)),
        resume_token: format!("rt-{id}"),
    }
}

fn parse_sse_events(raw: &str) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for block in raw.split("\n\n") {
        if block.trim().is_empty() {
            continue;
        }
        let mut ev = String::new();
        let mut data_lines = Vec::new();
        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("event:") {
                ev = rest.trim().to_owned();
            } else if let Some(rest) = line.strip_prefix("data:") {
                let d = rest.strip_prefix(' ').unwrap_or(rest);
                if !d.is_empty() {
                    data_lines.push(d);
                }
            }
        }
        let parsed = if data_lines.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&data_lines.join("\n")).unwrap_or(Value::Null)
        };
        out.push((ev, parsed));
    }
    out
}

// spec: GQLX-009, GQLX-010, RUN-051, INV-12, SEC-050
#[tokio::test]
async fn http_branch_subscription_sse_masks_pii_tags_untrusted_revokes_midstream_and_cancels_on_drop()
 {
    let base = Snapshot::empty(0);
    let comp = compose(&[sub_branch_input(), crm_branch_input(false)]).expect("compose");
    let snap = SnapshotBuilder::new(&base, comp)
        .built_at(ts(1_761_900_001_000))
        .builder("sub-test")
        .build();
    let snapshot_handle = Arc::new(SnapshotHandle::new(snap));

    let (ev_tx, ev_rx) = mpsc::channel::<gap_ngc_sdk::connector::NgcResult<Event>>(8);
    let rx_slot = Arc::new(Mutex::new(Some(ev_rx)));
    let started = Arc::new(Notify::new());
    let started_clone = Arc::clone(&started);

    let sub_mock = MockConnector::new().on_subscribe(move |_req, _scope| {
        started_clone.notify_one();
        let rx = rx_slot.lock().unwrap().take().unwrap();
        let s: BoxStream<Event> = Box::pin(stream::unfold(rx, |mut r| async move {
            r.recv().await.map(|item| (item, r))
        }));
        Ok(s)
    });

    let clock = test_clock();
    let clock_dyn: Arc<dyn gap_core::clock::Clock> = clock;
    let (shop_client, _shop_grpc) = spawn_grpc_branch(sub_mock.clone(), Arc::clone(&clock_dyn));
    let (crm_client, _crm_grpc) = spawn_grpc_branch(default_crm_mock(), Arc::clone(&clock_dyn));

    let registry = Arc::new(
        ConnectorRegistry::builder()
            .register(sub_uid(), shop_client, 16)
            .register(common::crm_uid(), crm_client, 16)
            .build(),
    );
    let policy_store = Arc::new(PolicyStore::new(
        CompiledPolicySet::default_builtin().expect("builtin cedar policy"),
    ));
    let mut cfg = TransportConfig::for_profile(Profile::Dev);
    cfg.api_keys.push(make_api_key(
        "k-sub-read",
        "tok-sub-read",
        "default",
        &["read:all"],
    ));
    let app_state = AppState::new(
        snapshot_handle,
        registry,
        Arc::new(PlanCache::default()),
        cfg,
        Arc::new(TransportMetrics::new()),
    )
    .with_clock(clock_dyn)
    .with_policy_store(Arc::clone(&policy_store));
    let app = router(Arc::new(app_state));

    // 1. Plain JSON POST (without Accept: text/event-stream) MUST refuse Subscriptions with 422 GAP_UNSUPPORTED_FEATURE.
    let json_req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header("content-type", "application/json")
        .header("authorization", "Bearer tok-sub-read")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": "subscription { priceUpdates(ticker: \"NVDA\") { ticker cents traderAccount } }"
            }))
            .unwrap(),
        ))
        .unwrap();
    let json_resp = send_oneshot(&app, json_req).await;
    assert_eq!(json_resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        json_resp.json()["errors"][0]["extensions"]["code"],
        json!("GAP_UNSUPPORTED_FEATURE")
    );

    // 2. Live graphql-sse stream receives Event 1 with PII mask + `<gap:untrusted>`, then mid-stream Cedar denial stops Event 2!
    let sse_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/graphql/stream")
                .header("content-type", "application/json")
                .header("accept", "text/event-stream")
                .header("authorization", "Bearer tok-sub-read")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "query": "subscription { priceUpdates(ticker: \"NVDA\") { ticker cents traderAccount } }"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("upstream subscription must start");

    ev_tx
        .send(Ok(event_json(
            "m1",
            json!({ "ticker": "NVDA", "cents": 12000, "traderAccount": "ACC-SECRET-1" }),
        )))
        .await
        .unwrap();

    let mut body = sse_resp.into_body();
    let frame1 = tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let parsed1 = parse_sse_events(std::str::from_utf8(&frame1).unwrap());
    assert_eq!(parsed1[0].0, "next");
    assert_eq!(
        parsed1[0].1["data"]["priceUpdates"]["traderAccount"],
        json!("***")
    );
    assert_eq!(
        parsed1[0].1["extensions"]["gap"]["taint"]["tag"],
        json!("<gap:untrusted>")
    );

    // Dynamically revoke Cedar Execute permission mid-stream!
    let forbid_policy = r#"
forbid(principal, action == Action::"Execute", resource);
forbid(principal, action == Action::"Discover", resource);
"#;
    policy_store
        .reload(
            DEFAULT_CEDAR_SCHEMA,
            &[DEFAULT_CEDAR_POLICIES, forbid_policy],
        )
        .expect("reload forbid policy");

    ev_tx
        .send(Ok(event_json(
            "m2",
            json!({ "ticker": "NVDA", "cents": 99999, "traderAccount": "ACC-SECRET-1" }),
        )))
        .await
        .unwrap();

    let mut rest_bytes = Vec::new();
    while let Some(fr) = tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .unwrap()
    {
        if let Ok(d) = fr.unwrap().into_data() {
            rest_bytes.extend_from_slice(&d);
        }
    }
    let parsed_rest = parse_sse_events(std::str::from_utf8(&rest_bytes).unwrap());
    assert!(
        parsed_rest.iter().any(|(ev, val)| {
            ev == "next" && val["errors"][0]["extensions"]["code"] == json!("GAP_FORBIDDEN")
        }),
        "expected GAP_FORBIDDEN error frame on mid-stream revocation, got {parsed_rest:?}"
    );
    assert!(
        !String::from_utf8_lossy(&rest_bytes).contains("99999"),
        "revoked event payload must never be forwarded!"
    );
    assert_eq!(
        parsed_rest.last().map(|(e, _)| e.as_str()),
        Some("complete")
    );
    tokio::time::timeout(Duration::from_millis(200), sub_mock.wait_for_drops(1))
        .await
        .expect("mid-stream revocation must cancel upstream gRPC subscription");
}

// spec: INV-12, GQLX-010
#[tokio::test]
async fn http_branch_subscription_drop_cancels_upstream_connector_immediately() {
    let base = Snapshot::empty(0);
    let comp = compose(&[sub_branch_input(), crm_branch_input(false)]).expect("compose");
    let snap = SnapshotBuilder::new(&base, comp)
        .built_at(ts(1_761_900_002_000))
        .builder("sub-drop-test")
        .build();
    let snapshot_handle = Arc::new(SnapshotHandle::new(snap));

    let started = Arc::new(Notify::new());
    let started_clone = Arc::clone(&started);
    let sub_mock = MockConnector::new().on_subscribe(move |_req, _scope| {
        started_clone.notify_one();
        Ok(Box::pin(stream::pending()))
    });

    let clock = test_clock();
    let clock_dyn: Arc<dyn gap_core::clock::Clock> = clock;
    let (shop_client, _shop_grpc) = spawn_grpc_branch(sub_mock.clone(), Arc::clone(&clock_dyn));
    let (crm_client, _crm_grpc) = spawn_grpc_branch(default_crm_mock(), Arc::clone(&clock_dyn));

    let registry = Arc::new(
        ConnectorRegistry::builder()
            .register(sub_uid(), shop_client, 16)
            .register(common::crm_uid(), crm_client, 16)
            .build(),
    );
    let app_state = AppState::new(
        snapshot_handle,
        registry,
        Arc::new(PlanCache::default()),
        TransportConfig::for_profile(Profile::Dev),
        Arc::new(TransportMetrics::new()),
    )
    .with_clock(clock_dyn);
    let app = router(Arc::new(app_state));

    let sse_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/graphql/stream")
                .header("content-type", "application/json")
                .header("accept", "text/event-stream")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "query": "subscription { priceUpdates(ticker: \"NVDA\") { ticker cents } }"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();
    assert_eq!(sub_mock.in_flight(), 1);

    drop(sse_resp);
    tokio::time::timeout(Duration::from_millis(100), sub_mock.wait_for_drops(1))
        .await
        .expect("dropping SSE response must cancel upstream subscription immediately");
    assert_eq!(sub_mock.in_flight(), 0);
}
