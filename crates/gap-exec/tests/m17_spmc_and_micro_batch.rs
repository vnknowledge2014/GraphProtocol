//! M17 SPMC Disruptor subscription fan-out (`RUN-104`, `INV-12`, `SEC-083`) and
//! tenant-isolated `MicroBatchCoalescer` (`RUN-105`, `INV-09`, `INV-18`) integration tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use apollo_compiler::Schema;
use futures_util::future::{BoxFuture, join_all};
use gap_core::error::{ErrorCode, GapError};
use gap_core::ids::{BranchId, BranchUid, GroupId, OperationId, TenantId};
use gap_core::ring::{RingConfigError, WaitStrategy};
use gap_core::runtime_profile::MicroBatchConfig;
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint,
    FieldCoordinate, FieldOwnership, OpKind, OperationDescriptor, Protocol, SideEffect,
    SideEffectLevel, Snapshot, TrustTier,
};
use gap_exec::subscribe::{
    AllowAllEventAuthorizer, BranchSubscriptionItem, BranchSubscriptionSpec,
    DisruptorSubscriptionHub, SubscriptionEventAuthorizer, UNTRUSTED_TAINT_TAG,
};
use gap_exec::{MicroBatchCoalescer, MicroBatchExecutor, MicroBatchKey, selection_hash_for};
use gap_proto::ngc::v1::{Selection, SelectionField};
use gap_sec::vault::{Redactor, SecretString};
use serde_json::{Value, json};
use tokio::sync::Notify;

fn mkt_uid() -> BranchUid {
    BranchUid::parse("018bcfe5-6c01-7010-8101-010101010199").unwrap()
}

fn other_uid() -> BranchUid {
    BranchUid::parse("018bcfe5-6c01-7010-8101-010101010200").unwrap()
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
    let mut snap = Snapshot::empty(7);
    snap.schema = Arc::new(schema);
    snap.branches.insert(uid, branch);
    snap.ownership = Arc::new(FieldOwnership::new(BTreeMap::from([(
        FieldCoordinate::new("Subscription", "priceUpdates"),
        uid,
    )])));
    snap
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

fn make_arg_struct(id: &str) -> prost_types::Struct {
    let mut fields = BTreeMap::new();
    fields.insert(
        "id".to_owned(),
        prost_types::Value {
            kind: Some(prost_types::value::Kind::StringValue(id.to_owned())),
        },
    );
    prost_types::Struct { fields }
}

fn extract_arg_id(st: Option<&prost_types::Struct>) -> String {
    st.and_then(|s| s.fields.get("id"))
        .and_then(|v| match &v.kind {
            Some(prost_types::value::Kind::StringValue(s)) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

struct RecordingBatchExecutor {
    calls: Mutex<Vec<(MicroBatchKey, usize)>>,
}

impl RecordingBatchExecutor {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }

    fn recorded(&self) -> Vec<(MicroBatchKey, usize)> {
        self.calls.lock().unwrap().clone()
    }
}

impl MicroBatchExecutor for RecordingBatchExecutor {
    fn execute_batch<'a>(
        &'a self,
        key: &'a MicroBatchKey,
        args: Vec<Option<prost_types::Struct>>,
    ) -> BoxFuture<'a, Result<Vec<Result<Value, GapError>>, GapError>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push((key.clone(), args.len()));
            let out = args
                .into_iter()
                .map(|arg| {
                    Ok(json!({
                        "tenant": key.tenant.as_str(),
                        "snapshotGen": key.snapshot_gen,
                        "branchUid": key.branch_uid.to_string(),
                        "operation": key.operation,
                        "id": extract_arg_id(arg.as_ref()),
                    }))
                })
                .collect();
            Ok(out)
        })
    }
}

// spec: RUN-105, INV-09, INV-18
#[tokio::test]
async fn micro_batch_coalescer_64_concurrent_calls_partition_by_tenant_and_op() {
    let executor = Arc::new(RecordingBatchExecutor::new());
    let cfg = MicroBatchConfig {
        enabled: true,
        window_us: 20_000,
        max_batch: 64,
        ring_capacity: 128,
        wait_strategy: WaitStrategy::Adaptive,
    };
    let coalescer = Arc::new(MicroBatchCoalescer::new(cfg, executor.clone()).expect("coalescer"));

    let t_acme = TenantId::new("acme").unwrap();
    let t_beta = TenantId::new("beta").unwrap();
    let branch = mkt_uid();
    let sel_hash = selection_hash_for(Some(&Selection {
        fields: vec![SelectionField {
            name: "id".to_owned(),
            alias: String::new(),
            args: None,
            children: None,
        }],
    }));

    let mut tasks = Vec::with_capacity(64);
    for tenant in [&t_acme, &t_beta] {
        for op in ["getOrder", "getCustomer"] {
            for idx in 0..16_usize {
                let c = Arc::clone(&coalescer);
                let key = MicroBatchKey {
                    tenant: tenant.clone(),
                    snapshot_gen: 42,
                    branch_uid: branch,
                    operation: op.to_owned(),
                    selection_hash: sel_hash,
                };
                let expected_id = format!("{}-{op}-{idx}", tenant.as_str());
                let expected_tenant = tenant.as_str().to_owned();
                let expected_op = op.to_owned();
                let arg = make_arg_struct(&expected_id);
                tasks.push(tokio::spawn(async move {
                    let val = c.submit(key, Some(arg)).await.expect("coalesced result");
                    assert_eq!(val["tenant"], json!(expected_tenant));
                    assert_eq!(val["operation"], json!(expected_op));
                    assert_eq!(val["id"], json!(expected_id));
                }));
            }
        }
    }

    for res in join_all(tasks).await {
        res.expect("task joins cleanly");
    }

    let calls = executor.recorded();
    assert_eq!(
        calls.len(),
        4,
        "expected exactly 4 coalesced foreach calls (2 tenants x 2 ops), got {calls:?}"
    );
    for (_, batch_len) in &calls {
        assert_eq!(*batch_len, 16);
    }

    let metrics = coalescer.metrics();
    assert_eq!(metrics.submitted, 64);
    assert_eq!(metrics.dispatched_batches, 4);
    assert_eq!(metrics.coalesced_calls_saved, 60);
    assert_eq!(metrics.rejected_full, 0);
}

// spec: RUN-105, INV-09, INV-18
#[tokio::test]
async fn micro_batch_coalescer_isolates_snapshot_branch_selection_handles_disabled_mismatch_and_full()
 {
    // 1. Deterministic `selection_hash_for` sensitivity.
    let sel_a = Selection {
        fields: vec![SelectionField {
            name: "id".to_owned(),
            alias: String::new(),
            args: Some(make_arg_struct("a")),
            children: None,
        }],
    };
    let sel_b = Selection {
        fields: vec![SelectionField {
            name: "id".to_owned(),
            alias: "itemId".to_owned(),
            args: Some(make_arg_struct("a")),
            children: None,
        }],
    };
    assert_eq!(
        selection_hash_for(Some(&sel_a)),
        selection_hash_for(Some(&sel_a))
    );
    assert_ne!(selection_hash_for(None), selection_hash_for(Some(&sel_a)));
    assert_ne!(
        selection_hash_for(Some(&sel_a)),
        selection_hash_for(Some(&sel_b))
    );

    // 2. Partitioning across snapshot_gen, branch_uid, and selection_hash.
    let executor = Arc::new(RecordingBatchExecutor::new());
    let coalescer = Arc::new(
        MicroBatchCoalescer::new(
            MicroBatchConfig {
                enabled: true,
                window_us: 15_000,
                max_batch: 16,
                ring_capacity: 32,
                wait_strategy: WaitStrategy::Adaptive,
            },
            executor.clone(),
        )
        .expect("coalescer"),
    );

    let tenant = TenantId::new("acme").unwrap();
    let k1 = MicroBatchKey {
        tenant: tenant.clone(),
        snapshot_gen: 1,
        branch_uid: mkt_uid(),
        operation: "read".to_owned(),
        selection_hash: selection_hash_for(Some(&sel_a)),
    };
    let k2 = MicroBatchKey {
        snapshot_gen: 2,
        ..k1.clone()
    };
    let k3 = MicroBatchKey {
        branch_uid: other_uid(),
        ..k1.clone()
    };
    let k4 = MicroBatchKey {
        selection_hash: selection_hash_for(Some(&sel_b)),
        ..k1.clone()
    };

    let (r1, r2, r3, r4) = tokio::join!(
        coalescer.submit(k1, Some(make_arg_struct("1"))),
        coalescer.submit(k2, Some(make_arg_struct("2"))),
        coalescer.submit(k3, Some(make_arg_struct("3"))),
        coalescer.submit(k4, Some(make_arg_struct("4"))),
    );
    assert_eq!(r1.unwrap()["id"], json!("1"));
    assert_eq!(r2.unwrap()["id"], json!("2"));
    assert_eq!(r3.unwrap()["id"], json!("3"));
    assert_eq!(r4.unwrap()["id"], json!("4"));
    assert_eq!(executor.recorded().len(), 4);

    // 3. Disabled mode bypasses coalescing directly.
    let disabled_exec = Arc::new(RecordingBatchExecutor::new());
    let disabled = MicroBatchCoalescer::new(MicroBatchConfig::default(), disabled_exec.clone())
        .expect("disabled coalescer");
    let key_dis = MicroBatchKey {
        tenant: tenant.clone(),
        snapshot_gen: 1,
        branch_uid: mkt_uid(),
        operation: "ping".to_owned(),
        selection_hash: [0u8; 32],
    };
    let res = disabled
        .submit(key_dis, Some(make_arg_struct("direct")))
        .await
        .expect("direct call ok");
    assert_eq!(res["id"], json!("direct"));
    assert_eq!(disabled_exec.recorded().len(), 1);
    assert_eq!(disabled.metrics().coalesced_calls_saved, 0);

    // 4. Response length mismatch fails closed for all callers in bucket without leakage.
    struct BadLenExecutor;
    impl MicroBatchExecutor for BadLenExecutor {
        fn execute_batch<'a>(
            &'a self,
            _key: &'a MicroBatchKey,
            _args: Vec<Option<prost_types::Struct>>,
        ) -> BoxFuture<'a, Result<Vec<Result<Value, GapError>>, GapError>> {
            Box::pin(async { Ok(vec![Ok(json!({ "wrong": true }))]) })
        }
    }
    let bad_coalescer = MicroBatchCoalescer::new(
        MicroBatchConfig {
            enabled: true,
            window_us: 10_000,
            max_batch: 8,
            ring_capacity: 16,
            wait_strategy: WaitStrategy::Adaptive,
        },
        Arc::new(BadLenExecutor),
    )
    .expect("bad_coalescer");
    let bad_key = MicroBatchKey {
        tenant: tenant.clone(),
        snapshot_gen: 1,
        branch_uid: mkt_uid(),
        operation: "badLen".to_owned(),
        selection_hash: [1u8; 32],
    };
    let (e1, e2) = tokio::join!(
        bad_coalescer.submit(bad_key.clone(), Some(make_arg_struct("x"))),
        bad_coalescer.submit(bad_key, Some(make_arg_struct("y"))),
    );
    assert_eq!(e1.unwrap_err().code(), ErrorCode::BranchError);
    assert_eq!(e2.unwrap_err().code(), ErrorCode::BranchError);

    // 5. Full ring sheds fail-fast with `GAP_OVERLOADED` (`INV-02`).
    struct ParkedExecutor {
        started: Arc<Notify>,
        release: Arc<Notify>,
    }
    impl MicroBatchExecutor for ParkedExecutor {
        fn execute_batch<'a>(
            &'a self,
            _key: &'a MicroBatchKey,
            args: Vec<Option<prost_types::Struct>>,
        ) -> BoxFuture<'a, Result<Vec<Result<Value, GapError>>, GapError>> {
            Box::pin(async move {
                self.started.notify_one();
                self.release.notified().await;
                Ok(args.into_iter().map(|_| Ok(json!({"ok": true}))).collect())
            })
        }
    }
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let tiny = Arc::new(
        MicroBatchCoalescer::new(
            MicroBatchConfig {
                enabled: true,
                window_us: 50_000,
                max_batch: 4,
                ring_capacity: 2,
                wait_strategy: WaitStrategy::Adaptive,
            },
            Arc::new(ParkedExecutor {
                started: Arc::clone(&started),
                release: Arc::clone(&release),
            }),
        )
        .expect("tiny coalescer"),
    );
    let tiny_key = MicroBatchKey {
        tenant,
        snapshot_gen: 1,
        branch_uid: mkt_uid(),
        operation: "saturate".to_owned(),
        selection_hash: [2u8; 32],
    };

    // Pause worker indirectly or flood ring capacity 2 simultaneously before worker drains:
    // Submit 16 concurrent futures synchronously up to first poll by spawning in a burst.
    let mut burst = Vec::with_capacity(16);
    for _ in 0..16 {
        let c = Arc::clone(&tiny);
        let k = tiny_key.clone();
        burst.push(tokio::spawn(async move { c.submit(k, None).await }));
    }
    // Wait briefly so tasks run and either enter ring or get shed, then release any dispatched.
    tokio::time::sleep(Duration::from_millis(70)).await;
    release.notify_waiters();
    let outcomes = join_all(burst).await;
    let overloaded_count = outcomes
        .into_iter()
        .filter(|r| matches!(r, Ok(Err(err)) if err.code() == ErrorCode::Overloaded))
        .count();
    assert!(
        overloaded_count >= 1,
        "expected full ring of capacity 2 to shed excess with GAP_OVERLOADED"
    );
    assert_eq!(
        tiny.metrics().rejected_full,
        u64::try_from(overloaded_count).unwrap()
    );
}

// spec: RUN-104, INV-12, SEC-083
#[tokio::test]
async fn disruptor_subscription_hub_spmc_4_subscribers_lag_authz_pii_taint_and_drop_cancel() {
    let snap = Arc::new(compose_sub_snapshot());
    let uid = mkt_uid();

    let redactor = Arc::new(Redactor::new());
    redactor.register_secret(&SecretString::from_slice("spmc_canary_secret_42"));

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
        request_id: "req-spmc-1".to_owned(),
    };

    assert_eq!(
        DisruptorSubscriptionHub::with_capacity(
            3,
            Arc::clone(&snap),
            spec.clone(),
            Arc::clone(&redactor),
        )
        .unwrap_err(),
        RingConfigError { capacity: 3 }
    );

    let hub = DisruptorSubscriptionHub::with_capacity(8, snap, spec, redactor).expect("hub cap 8");
    assert_eq!(hub.capacity(), 8);

    let allow_revoked = Arc::new(AtomicBool::new(true));
    let mut fast_no_pii = hub
        .subscribe(Arc::new(AllowAllEventAuthorizer), false)
        .expect("sub 1");
    let mut fast_with_pii = hub
        .subscribe(Arc::new(AllowAllEventAuthorizer), true)
        .expect("sub 2");
    let mut fast_revoked = hub
        .subscribe(
            Arc::new(ToggleAuthorizer {
                allow: Arc::clone(&allow_revoked),
            }),
            false,
        )
        .expect("sub 3");
    let mut slow_lagged = hub
        .subscribe(Arc::new(AllowAllEventAuthorizer), false)
        .expect("sub 4");
    assert_eq!(hub.active_subscribers(), 4);

    // Publish 12 events (> ring capacity 8) in 3 waves while the 3 fast subscribers drain every wave
    // and `slow_lagged` reads nothing.
    let mut count_no_pii = 0usize;
    let mut count_with_pii = 0usize;
    let mut count_revoked = 0usize;

    for idx in 0..12_u64 {
        hub.publish_event(
            json!({
                "ticker": format!("NVDA-{idx}-spmc_canary_secret_42"),
                "cents": 10_000 + idx,
                "traderAccount": "ACCT-9988"
            }),
            format!("ev-{idx}"),
            format!("tok-{idx}"),
        );
        if (idx + 1) % 4 == 0 {
            let b1 = fast_no_pii.try_recv_batch(8);
            let b2 = fast_with_pii.try_recv_batch(8);
            let b3 = fast_revoked.try_recv_batch(8);
            assert_eq!(b1.len(), 4);
            assert_eq!(b2.len(), 4);
            assert_eq!(b3.len(), 4);
            for item in b1 {
                match item {
                    BranchSubscriptionItem::Next(env) => {
                        assert_eq!(env["data"]["priceUpdates"]["traderAccount"], json!("***"));
                        assert!(
                            !env["data"]["priceUpdates"]["ticker"]
                                .as_str()
                                .unwrap()
                                .contains("spmc_canary_secret_42")
                        );
                        assert_eq!(
                            env["extensions"]["gap"]["taint"]["untrustedInput"],
                            json!(true)
                        );
                        assert_eq!(
                            env["extensions"]["gap"]["taint"]["tag"],
                            json!(UNTRUSTED_TAINT_TAG)
                        );
                        count_no_pii += 1;
                    }
                    other => panic!("unexpected fast_no_pii item: {other:?}"),
                }
            }
            for item in b2 {
                match item {
                    BranchSubscriptionItem::Next(env) => {
                        assert_eq!(
                            env["data"]["priceUpdates"]["traderAccount"],
                            json!("ACCT-9988")
                        );
                        assert_eq!(
                            env["extensions"]["gap"]["taint"]["tag"],
                            json!(UNTRUSTED_TAINT_TAG)
                        );
                        count_with_pii += 1;
                    }
                    other => panic!("unexpected fast_with_pii item: {other:?}"),
                }
            }
            for item in b3 {
                assert!(matches!(item, BranchSubscriptionItem::Next(_)));
                count_revoked += 1;
            }
        }
    }
    assert_eq!(count_no_pii, 12);
    assert_eq!(count_with_pii, 12);
    assert_eq!(count_revoked, 12);

    // Slow subscriber detects lag (`12 - 8 = 4` missed) without impacting fast subscribers,
    // and recovers cleanly at the live window (`4..12`).
    let slow_lag = slow_lagged.try_recv_batch(16);
    assert_eq!(slow_lag.len(), 1);
    match &slow_lag[0] {
        BranchSubscriptionItem::Error(err) => {
            assert_eq!(err.extensions.code, ErrorCode::Overloaded);
        }
        other => panic!("expected Overloaded lag error, got {other:?}"),
    }
    let slow_recovered = slow_lagged.try_recv_batch(16);
    assert_eq!(slow_recovered.len(), 8);

    // Mid-stream per-subscriber authorization revocation terminates ONLY `fast_revoked`.
    allow_revoked.store(false, Ordering::Release);
    hub.publish_event(
        json!({
            "ticker": "NVDA-12",
            "cents": 10_012,
            "traderAccount": "ACCT-9988"
        }),
        "ev-12",
        "tok-12",
    );
    match fast_revoked.recv().await {
        Some(BranchSubscriptionItem::Error(err)) => {
            assert_eq!(err.extensions.code, ErrorCode::Forbidden);
        }
        other => panic!("expected Forbidden for revoked subscriber, got {other:?}"),
    }
    assert!(fast_revoked.recv().await.is_none());
    assert!(fast_revoked.is_cancelled());

    // Fast siblings still receive event 12 cleanly!
    assert!(matches!(
        fast_no_pii.recv().await,
        Some(BranchSubscriptionItem::Next(_))
    ));
    assert!(matches!(
        fast_with_pii.recv().await,
        Some(BranchSubscriptionItem::Next(_))
    ));

    // Dropping subscribers cancels their tokens and updates `active_subscribers` (`INV-12`).
    let tok_revoked = fast_revoked.cancellation_token();
    let tok_slow = slow_lagged.cancellation_token();
    drop(fast_revoked);
    drop(slow_lagged);
    assert!(tok_revoked.is_cancelled());
    assert!(tok_slow.is_cancelled());
    assert_eq!(hub.active_subscribers(), 2);

    // Dropping the hub cancels remaining subscribers and wakes any blocked `recv().await` (`INV-12`).
    let tok_fast1 = fast_no_pii.cancellation_token();
    let tok_fast2 = fast_with_pii.cancellation_token();
    let reader_task = tokio::spawn(async move { fast_no_pii.recv().await });
    tokio::task::yield_now().await;
    drop(hub);

    assert!(
        tokio::time::timeout(Duration::from_secs(2), reader_task)
            .await
            .expect("reader exits promptly on hub drop")
            .expect("task joins")
            .is_none()
    );
    assert!(tok_fast1.is_cancelled());
    assert!(tok_fast2.is_cancelled());
    assert!(fast_with_pii.recv().await.is_none());
}
