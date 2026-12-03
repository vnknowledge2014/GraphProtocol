//! Hardened branch `Subscription` tests in `gap-exec` (`GQLX-009`, `GQLX-010`, `RUN-051`, `INV-12`, `SEC-050`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use apollo_compiler::Schema;
use futures_util::stream;
use gap_core::error::{ErrorCode, GapError};
use gap_core::ids::{BranchId, BranchUid, GroupId, OperationId};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint,
    FieldCoordinate, FieldOwnership, OpKind, OperationDescriptor, Protocol, SideEffect,
    SideEffectLevel, Snapshot, TrustTier,
};
use gap_exec::connector_layer::{BranchClient, ConnectorRegistry, InProcess};
use gap_exec::subscribe::{
    AllowAllEventAuthorizer, BranchSubscriptionItem, BranchSubscriptionSpec,
    SUBSCRIPTION_CHANNEL_CAPACITY, SubscriptionEventAuthorizer, UNTRUSTED_TAINT_TAG,
    resolve_branch_subscription_owner, start_branch_subscription,
};
use gap_ngc_sdk::connector::{BoxStream, CallScope};
use gap_ngc_sdk::core::ServerConfig;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_proto::ngc::v1::Event;
use gap_sec::vault::{Redactor, SecretString};
use serde_json::{Map, Value, json};
use tokio::sync::Notify;
use tokio::time::Instant;

fn mkt_uid() -> BranchUid {
    BranchUid::parse("018bcfe5-6c01-7010-8101-010101010199").unwrap()
}

fn compose_sub_snapshot() -> Snapshot {
    let sdl = r#"
directive @pii(kind: String) on FIELD_DEFINITION

type PriceUpdate {
    ticker: String!
    cents: Int!
    traderAccount: String! @pii(kind: "ACCOUNT")
}

type Query {
    ping: String!
}

type Subscription {
    priceUpdates(ticker: String!): PriceUpdate!
}
"#;
    let schema = Schema::parse_and_validate(sdl, "sub.graphql")
        .expect("parse subscription SDL")
        .into_inner();
    let uid = mkt_uid();
    let op = Arc::new(OperationDescriptor {
        id: OperationId::new("mkt.priceUpdates").unwrap(),
        group: GroupId::new("0123456789abcdef0123456789abcdef").unwrap(),
        kind: OpKind::Subscription,
        side_effect: SideEffect {
            level: SideEffectLevel::None,
            verified: true,
            requires_approval: false,
        },
        idempotent: true,
        cost: CostHint::default(),
        desc_hash: [0_u8; 32],
        sdl: Arc::from("priceUpdates(ticker: String!): PriceUpdate!"),
        examples: Vec::new(),
    });
    let branch = Arc::new(BranchDescriptor {
        uid,
        id: BranchId::new("mkt").unwrap(),
        protocol: Protocol::Grpc,
        trust: TrustTier::T1,
        endpoint: Endpoint {
            uri: "https://mkt.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        spec_hash: [1_u8; 32],
        pinned_desc_hash: [2_u8; 32],
        capabilities: Capabilities {
            subscriptions: true,
            ..Capabilities::default()
        },
        limits: BranchLimits::default(),
        synopsis: "mkt".to_owned(),
        operations: vec![op],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });
    let mut snap = Snapshot::empty(1);
    snap.schema = Arc::new(schema);
    snap.branches.insert(uid, branch);
    snap.ownership = Arc::new(FieldOwnership::new(BTreeMap::from([(
        FieldCoordinate::new("Subscription", "priceUpdates"),
        uid,
    )])));
    assert_eq!(
        resolve_branch_subscription_owner(&snap, "Subscription", "priceUpdates"),
        Some(uid)
    );
    assert_eq!(
        resolve_branch_subscription_owner(&snap, "Subscription", "gapTaskEvents"),
        None
    );
    snap
}

fn event_with_json(id: &str, payload: Value) -> Event {
    let map: Map<String, Value> = payload.as_object().cloned().unwrap();
    Event {
        id: id.to_owned(),
        at: None,
        payload: Some(json_map_to_prost_struct(&map)),
        resume_token: format!("tok-{id}"),
    }
}

struct ToggleAuthorizer {
    allow: Arc<AtomicBool>,
}

impl SubscriptionEventAuthorizer for ToggleAuthorizer {
    fn authorize_event(&self) -> Result<(), GapError> {
        if self.allow.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(GapError::new(ErrorCode::Forbidden, "access denied"))
        }
    }
}

// spec: GQLX-009, GQLX-010, RUN-051, INV-12, SEC-050
#[tokio::test(start_paused = true)]
async fn branch_subscription_enforces_per_event_authz_pii_mask_taint_and_drop_cancel() {
    let snap = Arc::new(compose_sub_snapshot());
    let uid = mkt_uid();

    let (ev_tx, ev_rx) = tokio::sync::mpsc::channel::<gap_ngc_sdk::connector::NgcResult<Event>>(16);
    let rx_slot = Arc::new(std::sync::Mutex::new(Some(ev_rx)));
    let mock = MockConnector::new().on_subscribe(move |_req, _scope| {
        let rx = rx_slot.lock().unwrap().take().unwrap();
        let s: BoxStream<Event> = Box::pin(stream::unfold(rx, |mut r| async move {
            r.recv().await.map(|item| (item, r))
        }));
        Ok(s)
    });

    let client: Arc<dyn BranchClient> = Arc::new(InProcess::from_connector(
        mock.clone(),
        ServerConfig::default(),
    ));
    let reg = ConnectorRegistry::builder()
        .register(uid, client, 16)
        .build();

    let redactor = Arc::new(Redactor::new());
    redactor.register_secret(&SecretString::from_slice("sub_secret_canary_99"));

    let allow = Arc::new(AtomicBool::new(true));
    let authz = Arc::new(ToggleAuthorizer {
        allow: Arc::clone(&allow),
    });
    let spec = BranchSubscriptionSpec {
        branch_uid: uid,
        operation: "priceUpdates".to_owned(),
        response_key: "priceUpdates".to_owned(),
        return_type: Some("PriceUpdate".to_owned()),
        arguments: None,
        selection: None,
        has_pii_scope: false,
        resume_token: String::new(),
        snapshot_generation: snap.generation,
        request_id: "req-sub-1".to_owned(),
    };

    let scope = CallScope::for_test(Instant::now() + Duration::from_secs(30));
    let mut handle =
        start_branch_subscription(&reg, Arc::clone(&snap), spec, scope, authz, redactor)
            .await
            .expect("subscription starts");

    // Event 1: permitted, PII masked, secret scrubbed, `<gap:untrusted>` taint attached.
    ev_tx
        .send(Ok(event_with_json(
            "e1",
            json!({
                "ticker": "NVDA-sub_secret_canary_99",
                "cents": 15000,
                "traderAccount": "ACCT-9988"
            }),
        )))
        .await
        .unwrap();

    match handle.recv().await {
        Some(BranchSubscriptionItem::Next(env)) => {
            assert_eq!(env["data"]["priceUpdates"]["cents"].as_f64(), Some(15000.0));
            assert_eq!(env["data"]["priceUpdates"]["traderAccount"], json!("***"));
            assert!(
                !env["data"]["priceUpdates"]["ticker"]
                    .as_str()
                    .unwrap()
                    .contains("sub_secret_canary_99")
            );
            assert_eq!(
                env["extensions"]["gap"]["taint"]["untrustedInput"],
                json!(true)
            );
            assert_eq!(
                env["extensions"]["gap"]["taint"]["tag"],
                json!(UNTRUSTED_TAINT_TAG)
            );
            assert_eq!(env["extensions"]["gap"]["eventId"], json!("e1"));
            assert_eq!(env["extensions"]["gap"]["resumeToken"], json!("tok-e1"));
        }
        other => panic!("unexpected item: {other:?}"),
    }

    // Revoke authorization mid-stream BEFORE Event 2 arrives -> Event 2 must NEVER be forwarded!
    allow.store(false, Ordering::Release);
    ev_tx
        .send(Ok(event_with_json(
            "e2",
            json!({ "ticker": "NVDA", "cents": 99999, "traderAccount": "ACCT-9988" }),
        )))
        .await
        .unwrap();

    match handle.recv().await {
        Some(BranchSubscriptionItem::Error(err)) => {
            assert_eq!(err.extensions.code, ErrorCode::Forbidden);
        }
        other => panic!("expected Forbidden error on mid-stream revocation, got {other:?}"),
    }
    assert!(handle.recv().await.is_none());

    tokio::time::timeout(Duration::from_millis(50), mock.wait_for_drops(1))
        .await
        .expect("mid-stream revocation must cancel upstream connector");
}

// spec: GQLX-010, RUN-051, INV-12
#[tokio::test(start_paused = true)]
async fn branch_subscription_bounded_64_backpressure_and_drop_cancels_upstream() {
    assert_eq!(SUBSCRIPTION_CHANNEL_CAPACITY, 64);
    let snap = Arc::new(compose_sub_snapshot());
    let uid = mkt_uid();

    let produced = Arc::new(AtomicUsize::new(0));
    let produced_clone = Arc::clone(&produced);
    let started = Arc::new(Notify::new());
    let started_clone = Arc::clone(&started);

    let mock = MockConnector::new().on_subscribe(move |_req, _scope| {
        started_clone.notify_one();
        let produced_clone = Arc::clone(&produced_clone);
        let s: BoxStream<Event> = Box::pin(stream::unfold(0_usize, move |idx| {
            let produced_clone = Arc::clone(&produced_clone);
            async move {
                if idx < 100 {
                    produced_clone.fetch_add(1, Ordering::AcqRel);
                    Some((
                        Ok(event_with_json(
                            &format!("ev-{idx}"),
                            json!({ "ticker": "T", "cents": idx, "traderAccount": "A" }),
                        )),
                        idx + 1,
                    ))
                } else {
                    std::future::pending().await
                }
            }
        }));
        Ok(s)
    });

    let client: Arc<dyn BranchClient> = Arc::new(InProcess::from_connector(
        mock.clone(),
        ServerConfig::default(),
    ));
    let reg = ConnectorRegistry::builder()
        .register(uid, client, 16)
        .build();

    let spec = BranchSubscriptionSpec {
        branch_uid: uid,
        operation: "priceUpdates".to_owned(),
        response_key: "priceUpdates".to_owned(),
        return_type: Some("PriceUpdate".to_owned()),
        arguments: None,
        selection: None,
        has_pii_scope: true,
        resume_token: String::new(),
        snapshot_generation: snap.generation,
        request_id: "req-sub-bp".to_owned(),
    };

    let scope = CallScope::for_test(Instant::now() + Duration::from_secs(30));
    let handle = start_branch_subscription(
        &reg,
        snap,
        spec,
        scope,
        Arc::new(AllowAllEventAuthorizer),
        Arc::new(Redactor::new()),
    )
    .await
    .expect("subscription opens");

    started.notified().await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    let count = produced.load(Ordering::Acquire);
    assert!(
        count <= SUBSCRIPTION_CHANNEL_CAPACITY + 2,
        "bounded 64 channel must backpressure producer at <= 66 pulled events, pulled {count}"
    );

    // Dropping the handle cancels upstream immediately (`INV-12`).
    drop(handle);
    tokio::time::timeout(Duration::from_millis(50), mock.wait_for_drops(1))
        .await
        .expect("dropping handle must cancel upstream stream");
}
