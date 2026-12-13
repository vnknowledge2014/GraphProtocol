#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use gap_core::clock::{Clock, ManualClock, Timestamp};
use gap_core::ids::{TaskId, TenantId};

use super::{DistributedStore, DistributedStoreConfig, InMemoryClusterEngine};
use crate::audit::{AuditChain, AuditEntry, AuditLog, AuditVerifyReport};
use crate::conformance::run_context_store_suite;
use crate::error::StoreError;
use crate::idempotency::{
    DEFAULT_IDEMPOTENCY_TTL_MS, IdempotencyOutcome, IdempotencyStatus, IdempotencyStore,
    request_fingerprint,
};
use crate::tasks::{
    TaskEventRecord, TaskQueryFilter, TaskRecord, TaskStatus, TaskStore, TaskTransitionRequest,
};

fn ts_after(clock: &ManualClock, ms: i64) -> Timestamp {
    Timestamp::from_unix_millis(clock.now_timestamp().unix_millis() + ms).expect("valid timestamp")
}

// spec: INV-09, RUN-092
#[test]
fn distributed_context_store_passes_full_conformance_suite() {
    let report = run_context_store_suite(|clock| {
        let engine = Arc::new(InMemoryClusterEngine::new());
        DistributedStore::try_new(
            engine,
            clock,
            DistributedStoreConfig::for_replica("conformance-replica"),
        )
    });
    assert!(
        report.is_ok(),
        "distributed context conformance failures: {:?}",
        report.failed
    );
    assert_eq!(report.passed, 6);
}

// spec: INV-09, RUN-072, RUN-094
#[test]
fn multi_replica_concurrent_idempotency_dedups_and_rejects_payload_mismatch() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let engine = Arc::new(InMemoryClusterEngine::new());
    let tenant = TenantId::new("acme").expect("tenant").scope();
    let other_tenant = TenantId::new("beta").expect("tenant").scope();
    let payload_a = br#"{"op":"createBranch","name":"main"}"#;
    let payload_b = br#"{"op":"createBranch","name":"tampered"}"#;
    let hash_a = request_fingerprint(payload_a);
    let hash_b = request_fingerprint(payload_b);
    let exp = ts_after(&clock, DEFAULT_IDEMPOTENCY_TTL_MS);

    let replica_count = 4usize;
    let barrier = Arc::new(Barrier::new(replica_count));
    let mut reserved_owners = Vec::new();
    let mut in_progress_count = 0usize;

    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(replica_count);
        for idx in 0..replica_count {
            let eng = Arc::clone(&engine);
            let clk = Arc::clone(&clock);
            let bar = Arc::clone(&barrier);
            let t = tenant.clone();
            handles.push(scope.spawn(move || {
                let store = DistributedStore::try_new(
                    eng,
                    clk,
                    DistributedStoreConfig::for_replica(format!("gw-{idx}")),
                )
                .expect("store");
                bar.wait();
                let outcome = store
                    .check_or_reserve(&t, "idem-race-1", hash_a, exp)
                    .expect("reserve");
                (format!("gw-{idx}"), store, outcome)
            }));
        }
        for h in handles {
            let (id, _store, outcome) = h.join().expect("thread join");
            match outcome {
                IdempotencyOutcome::Reserved => reserved_owners.push(id),
                IdempotencyOutcome::InProgress => in_progress_count += 1,
                other => panic!("unexpected concurrent outcome: {other:?}"),
            }
        }
    });

    assert_eq!(
        reserved_owners.len(),
        1,
        "exactly one replica must win initial reservation"
    );
    assert_eq!(in_progress_count, replica_count - 1);

    let winner = DistributedStore::try_new(
        Arc::clone(&engine),
        Arc::clone(&clock) as Arc<dyn Clock>,
        DistributedStoreConfig::for_replica(reserved_owners[0].clone()),
    )
    .expect("winner store");
    let peer = DistributedStore::try_new(
        Arc::clone(&engine),
        Arc::clone(&clock) as Arc<dyn Clock>,
        DistributedStoreConfig::for_replica("gw-peer"),
    )
    .expect("peer store");

    // Payload mismatch from another replica rejects cleanly.
    assert_eq!(
        peer.check_or_reserve(&tenant, "idem-race-1", hash_b, exp)
            .expect("mismatch check"),
        IdempotencyOutcome::Conflict
    );

    // Other tenant stays isolated even with same key and different payload (INV-09).
    assert_eq!(
        peer.check_or_reserve(&other_tenant, "idem-race-1", hash_b, exp)
            .expect("other tenant reserve"),
        IdempotencyOutcome::Reserved
    );

    // Winner completes; peer replays cached result_ref without re-executing.
    winner
        .complete(&tenant, "idem-race-1", hash_a, Some("tx://ord-99"))
        .expect("winner complete");
    assert_eq!(
        peer.check_or_reserve(&tenant, "idem-race-1", hash_a, exp)
            .expect("peer replay"),
        IdempotencyOutcome::Replay {
            result_ref: Some("tx://ord-99".to_owned()),
        }
    );

    let stats = engine.stats_snapshot();
    assert!(stats.idempotency_dedup_hits >= 5);
}

// spec: RUN-072, RUN-094, INV-09
#[test]
fn idempotency_stuck_lease_ttl_takeover_fences_stale_replica_and_supports_failed_retry() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let engine = Arc::new(InMemoryClusterEngine::new());
    let tenant = TenantId::new("acme").expect("tenant").scope();
    let cfg_a = DistributedStoreConfig {
        replica_id: "replica-a".to_owned(),
        idempotency_lease_ttl: Duration::from_secs(10),
        ..DistributedStoreConfig::default()
    };
    let cfg_b = DistributedStoreConfig {
        replica_id: "replica-b".to_owned(),
        idempotency_lease_ttl: Duration::from_secs(10),
        ..DistributedStoreConfig::default()
    };
    let rep_a = DistributedStore::try_new(
        Arc::clone(&engine),
        Arc::clone(&clock) as Arc<dyn Clock>,
        cfg_a,
    )
    .expect("rep a");
    let rep_b = DistributedStore::try_new(
        Arc::clone(&engine),
        Arc::clone(&clock) as Arc<dyn Clock>,
        cfg_b,
    )
    .expect("rep b");

    let hash = request_fingerprint(br#"{"mutation":"applyPatch"}"#);
    let wrong_hash = request_fingerprint(br#"{"mutation":"otherPatch"}"#);
    let exp = ts_after(&clock, DEFAULT_IDEMPOTENCY_TTL_MS);

    assert_eq!(
        rep_a
            .check_or_reserve(&tenant, "idem-stuck", hash, exp)
            .expect("a reserve"),
        IdempotencyOutcome::Reserved
    );
    assert_eq!(
        engine
            .inspect_idempotency_owner_for_test(&tenant, "idem-stuck")
            .as_deref(),
        Some("replica-a")
    );

    // Before stuck lease expires, replica B observes InProgress.
    clock.advance(Duration::from_secs(5));
    assert_eq!(
        rep_b
            .check_or_reserve(&tenant, "idem-stuck", hash, exp)
            .expect("b before lease expiry"),
        IdempotencyOutcome::InProgress
    );

    // Advance past 10s lease TTL -> replica B atomically takes over the stuck lease.
    clock.advance(Duration::from_secs(6));
    assert_eq!(
        rep_b
            .check_or_reserve(&tenant, "idem-stuck", hash, exp)
            .expect("b lease takeover"),
        IdempotencyOutcome::Reserved
    );
    assert_eq!(
        engine
            .inspect_idempotency_owner_for_test(&tenant, "idem-stuck")
            .as_deref(),
        Some("replica-b")
    );
    assert_eq!(engine.stats_snapshot().idempotency_lease_takeovers, 1);

    // Stale replica A waking up must be fenced with Conflict when trying to complete or fail!
    assert_eq!(
        rep_a.complete(&tenant, "idem-stuck", hash, Some("stale")),
        Err(StoreError::Conflict)
    );
    assert_eq!(
        rep_a.mark_failed(&tenant, "idem-stuck", hash, Some("stale-fail")),
        Err(StoreError::Conflict)
    );

    // Replica B marks execution Failed -> next retry (same hash) re-reserves, mismatch -> Conflict.
    rep_b
        .mark_failed(&tenant, "idem-stuck", hash, Some("err://transient"))
        .expect("b mark_failed");
    assert_eq!(
        rep_b
            .get(&tenant, "idem-stuck")
            .expect("get")
            .expect("row")
            .status,
        IdempotencyStatus::Failed
    );
    assert_eq!(
        rep_a
            .check_or_reserve(&tenant, "idem-stuck", wrong_hash, exp)
            .expect("mismatch after failed"),
        IdempotencyOutcome::Conflict
    );
    assert_eq!(
        rep_a
            .check_or_reserve(&tenant, "idem-stuck", hash, exp)
            .expect("retry after failed"),
        IdempotencyOutcome::Reserved
    );
    rep_a
        .complete(&tenant, "idem-stuck", hash, Some("ok://recovered"))
        .expect("rep a completes retry");
    assert_eq!(
        rep_b
            .check_or_reserve(&tenant, "idem-stuck", hash, exp)
            .expect("replay after recovery"),
        IdempotencyOutcome::Replay {
            result_ref: Some("ok://recovered".to_owned()),
        }
    );
}

// spec: INV-09, INV-13, RUN-080, RUN-081, RUN-093
#[test]
fn multi_replica_task_store_cas_lease_claim_renew_and_reclaim() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let engine = Arc::new(InMemoryClusterEngine::new());
    let tenant = TenantId::new("acme").expect("tenant").scope();
    let rep_a = DistributedStore::try_new(
        Arc::clone(&engine),
        Arc::clone(&clock) as Arc<dyn Clock>,
        DistributedStoreConfig::for_replica("worker-rep-a"),
    )
    .expect("rep a");
    let rep_b = DistributedStore::try_new(
        Arc::clone(&engine),
        Arc::clone(&clock) as Arc<dyn Clock>,
        DistributedStoreConfig::for_replica("worker-rep-b"),
    )
    .expect("rep b");

    let task_id = TaskId::from_unix_ms(1_700_000_000_000, [0x33; 10]);
    let t0 = clock.now_timestamp();
    let rec = TaskRecord {
        task_id,
        status: TaskStatus::Submitted,
        payload_json: r#"{"step":0}"#.to_owned(),
        lease_owner: None,
        lease_expires_at: None,
        updated_at: t0,
    };
    let ev1 = TaskEventRecord {
        task_id,
        seq: 1,
        status: TaskStatus::Submitted,
        payload_json: r#"{"init":true}"#.to_owned(),
        emitted_at: t0,
    };
    rep_a.put_task(&tenant, &rec, &ev1).expect("put_task");

    // Transition Submitted -> Working with lease on worker-1.
    let lease_exp1 = ts_after(&clock, 5_000);
    let (_working, ev2) = rep_a
        .transition_task(
            &tenant,
            &TaskTransitionRequest {
                task_id,
                to_status: TaskStatus::Working,
                payload_json: None,
                lease_owner: Some(Some("worker-1".to_owned())),
                lease_expires_at: Some(Some(lease_exp1)),
                event_payload_json: r#"{"started":"worker-1"}"#.to_owned(),
                now: t0,
            },
        )
        .expect("transition to working");
    assert_eq!(ev2.seq, 2);

    // Concurrent replica trying to steal active lease is rejected before expiry.
    assert!(
        !rep_b
            .claim_lease(&tenant, task_id, "worker-2", t0, ts_after(&clock, 10_000))
            .expect("claim active")
    );

    // Worker 1 renews its active lease.
    let lease_exp2 = ts_after(&clock, 8_000);
    assert!(
        rep_a
            .renew_lease(&tenant, task_id, "worker-1", lease_exp2)
            .expect("renew worker-1")
    );
    assert!(
        !rep_b
            .renew_lease(&tenant, task_id, "worker-2", lease_exp2)
            .expect("renew non-owner")
    );

    // Advance clock past lease_exp2 -> replica B reclaims expired lease via CAS.
    clock.advance(Duration::from_secs(9));
    let t1 = clock.now_timestamp();
    let lease_exp3 = ts_after(&clock, 15_000);
    assert!(
        rep_b
            .claim_lease(&tenant, task_id, "worker-2", t1, lease_exp3)
            .expect("reclaim expired")
    );
    assert_eq!(engine.stats_snapshot().task_lease_reclaims, 1);

    // Stale worker-1 checkpoint must conflict; worker-2 checkpoint succeeds and increments seq.
    assert_eq!(
        rep_a.checkpoint_progress(
            &tenant,
            task_id,
            "worker-1",
            r#"{"step":99}"#,
            r#"{"stale":true}"#,
            t1
        ),
        Err(StoreError::Conflict)
    );
    let (ckpt_rec, ckpt_ev) = rep_b
        .checkpoint_progress(
            &tenant,
            task_id,
            "worker-2",
            r#"{"step":2}"#,
            r#"{"progress":"50%"}"#,
            t1,
        )
        .expect("worker-2 checkpoint");
    assert_eq!(ckpt_ev.seq, 3);
    assert_eq!(ckpt_rec.lease_owner.as_deref(), Some("worker-2"));

    assert_eq!(
        rep_b
            .list_tasks(&tenant, &TaskQueryFilter::default())
            .expect("list")
            .len(),
        1
    );
    assert_eq!(
        rep_b
            .events_from(&tenant, task_id, 1)
            .expect("events")
            .len(),
        3
    );
}

// spec: INV-09, INV-14, RUN-095
#[test]
fn multi_replica_concurrent_audit_log_preserves_monotonic_blake3_chain_and_detects_tamper() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let engine = Arc::new(InMemoryClusterEngine::new());
    let tenant = TenantId::new("acme").expect("tenant").scope();
    let other_tenant = TenantId::new("beta").expect("tenant").scope();

    let threads = 4usize;
    let per_thread = 15usize;
    let barrier = Arc::new(Barrier::new(threads));

    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let eng = Arc::clone(&engine);
            let clk = Arc::clone(&clock);
            let bar = Arc::clone(&barrier);
            let t = tenant.clone();
            handles.push(scope.spawn(move || {
                let store = DistributedStore::try_new(
                    eng,
                    clk.clone(),
                    DistributedStoreConfig::for_replica(format!("audit-rep-{tid}")),
                )
                .expect("audit store");
                bar.wait();
                let mut seqs = Vec::with_capacity(per_thread);
                for idx in 0..per_thread {
                    let rec = store
                        .append(
                            &t,
                            &AuditEntry {
                                ts: clk.now_timestamp(),
                                actor_chain: vec![format!("rep-{tid}")],
                                action: format!("mutation_{idx}"),
                                resource: format!("branch:b-{tid}"),
                                decision: "ALLOW".to_owned(),
                                details_json: format!(r#"{{"tid":{tid},"idx":{idx}}}"#),
                            },
                        )
                        .expect("append");
                    seqs.push(rec.seq);
                }
                seqs
            }));
        }
        let mut all_seqs = Vec::new();
        for h in handles {
            all_seqs.extend(h.join().expect("join"));
        }
        all_seqs.sort_unstable();
        let expected: Vec<u64> = (1..=u64::try_from(threads * per_thread).unwrap()).collect();
        assert_eq!(all_seqs, expected, "every seq 1..=N assigned once cleanly");
    });

    let verifier = DistributedStore::try_new(
        Arc::clone(&engine),
        Arc::clone(&clock) as Arc<dyn Clock>,
        DistributedStoreConfig::for_replica("verifier"),
    )
    .expect("verifier");

    let report = verifier.verify(&tenant, None).expect("verify tenant chain");
    match report {
        AuditVerifyReport::Intact { head_seq, .. } => {
            assert_eq!(head_seq, u64::try_from(threads * per_thread).unwrap());
        }
        AuditVerifyReport::Inconsistent { seq, reason } => {
            panic!("unexpected broken chain at seq {seq}: {reason}");
        }
    }

    // Beta tenant chain remains independently anchored at genesis.
    assert!(verifier.head(&other_tenant).expect("beta head").is_none());

    // Tampering seq 17 causes verify_chain to pinpoint seq 17 cleanly.
    let chain = AuditChain::Tenant(tenant.clone());
    engine
        .tamper_audit_action_for_test(&chain, 17, "tampered_action")
        .expect("tamper");
    match verifier.verify(&tenant, None).expect("verify tampered") {
        AuditVerifyReport::Inconsistent { seq, .. } => assert_eq!(seq, 17),
        AuditVerifyReport::Intact { .. } => panic!("tamper at seq 17 must be detected"),
    }
}

// spec: RUN-092, RUN-093, RUN-094, RUN-095, INV-09
#[test]
fn run_092_095_trait_object_parity_and_tenant_isolation() {
    use crate::store::ContextStore;
    use crate::types::{Caller, NewNode, NodeId, NodeType, Provenance, ScopeSpec};

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let engine = Arc::new(InMemoryClusterEngine::new());
    let store = Arc::new(
        DistributedStore::try_new(
            Arc::clone(&engine),
            Arc::clone(&clock) as Arc<dyn Clock>,
            DistributedStoreConfig::for_replica("parity-replica"),
        )
        .expect("distributed store"),
    );

    // Verify all 4 traits (`ContextStore`, `TaskStore`, `IdempotencyStore`, `AuditLog`) work via
    // trait objects cleanly with strict tenant isolation (`INV-09`, `RUN-092`..`RUN-095`).
    let ctx_dyn: Arc<dyn ContextStore> = Arc::clone(&store) as Arc<dyn ContextStore>;
    let task_dyn: Arc<dyn TaskStore> = Arc::clone(&store) as Arc<dyn TaskStore>;
    let idem_dyn: Arc<dyn IdempotencyStore> = Arc::clone(&store) as Arc<dyn IdempotencyStore>;
    let audit_dyn: Arc<dyn AuditLog> = Arc::clone(&store) as Arc<dyn AuditLog>;

    let t_a = TenantId::new("tenant-alpha").unwrap();
    let t_b = TenantId::new("tenant-beta").unwrap();
    let scope_a = t_a.scope();
    let scope_b = t_b.scope();

    let caller = Caller::new("user-1");
    let node_id = NodeId::new("node-1").unwrap();
    let node = NewNode {
        id: Some(node_id.clone()),
        node_type: NodeType::new("Entity").unwrap(),
        label: "hello".to_owned(),
        summary: None,
        props: serde_json::Map::new(),
        scope: ScopeSpec::Global,
        provenance: Provenance::new("test"),
    };
    ctx_dyn
        .put_node(&scope_a, &caller, node)
        .expect("put_node a");
    assert!(
        ctx_dyn
            .get_node(&scope_a, &caller, &node_id, Some(clock.now_timestamp()))
            .expect("get a")
            .is_some()
    );
    assert!(
        ctx_dyn
            .get_node(&scope_b, &caller, &node_id, Some(clock.now_timestamp()))
            .expect("get b")
            .is_none()
    );

    let task_id = TaskId::from_unix_ms(1_700_000_000_000, [0x44; 10]);
    let t0 = clock.now_timestamp();
    let rec = TaskRecord {
        task_id,
        status: TaskStatus::Submitted,
        payload_json: "{}".to_owned(),
        lease_owner: None,
        lease_expires_at: None,
        updated_at: t0,
    };
    let ev1 = TaskEventRecord {
        task_id,
        seq: 1,
        status: TaskStatus::Submitted,
        payload_json: "{}".to_owned(),
        emitted_at: t0,
    };
    task_dyn.put_task(&scope_a, &rec, &ev1).expect("put_task a");
    task_dyn
        .transition_task(
            &scope_a,
            &TaskTransitionRequest {
                task_id,
                to_status: TaskStatus::Working,
                payload_json: None,
                lease_owner: Some(None),
                lease_expires_at: Some(Some(t0)),
                event_payload_json: "{}".to_owned(),
                now: t0,
            },
        )
        .expect("transition to working");
    assert!(
        task_dyn
            .claim_lease(
                &scope_a,
                task_id,
                "worker-1",
                ts_after(&clock, 1),
                ts_after(&clock, 5_000)
            )
            .expect("claim a")
    );
    assert!(
        task_dyn
            .get_task(&scope_b, task_id)
            .expect("cross-tenant task lookup")
            .is_none()
    );

    let fp = request_fingerprint(b"{query}");
    let acq = idem_dyn
        .check_or_reserve(&scope_a, "idem-1", fp, ts_after(&clock, 60_000))
        .expect("reserve a");
    assert_eq!(acq, IdempotencyOutcome::Reserved);
    assert!(matches!(
        idem_dyn
            .check_or_reserve(&scope_b, "idem-1", fp, ts_after(&clock, 60_000))
            .expect("reserve b"),
        IdempotencyOutcome::Reserved
    ));

    let audit_rec = audit_dyn
        .append(
            &scope_a,
            &AuditEntry {
                ts: t0,
                actor_chain: vec!["agent-a".to_owned()],
                action: "execute".to_owned(),
                resource: "branch:shop".to_owned(),
                decision: "ALLOW".to_owned(),
                details_json: "{}".to_owned(),
            },
        )
        .expect("audit a");
    assert_eq!(audit_rec.seq, 1);
    assert!(audit_dyn.head(&scope_b).expect("head b").is_none());
}
