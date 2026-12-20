#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use gap_core::clock::{Clock, ManualClock};
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::error::{ErrorCode, GapError};
use gap_core::ids::{TaskId, TenantId};
use gap_core::snapshot::Snapshot;
use gap_store::tasks::{FsArtifactBlobStore, InMemoryTaskStore, TaskStatus};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::{
    DelegateStartResult, DelegatedStepClient, GapqlStepRunner, SubmitTaskInput, TaskEngine,
    TaskEngineConfig, TaskFuture, TaskListFilter, TaskStepSpec, TaskStrategy,
};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("gap-{prefix}-{}", TaskId::new_v7()));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn make_ctx(tenant_slug: &str, principal_id: &str, clock: &dyn Clock) -> RequestContext {
    let tenant: TenantId = tenant_slug.parse().unwrap();
    RequestContext::try_new(
        TaskId::new_v7().as_uuid(),
        tenant.clone(),
        Principal::new(principal_id, PrincipalKind::Agent, tenant.clone()),
        clock.now_instant() + Duration::from_secs(60),
        Budget::new(10_000),
        TraceCtx::generate_root(true),
        0,
        None,
        Arc::new(Snapshot::empty_for_tenant(1, tenant)),
    )
    .unwrap()
}

struct RecordingGapqlRunner {
    calls: Arc<crate::lockfree::LockFreeLog<(String, String)>>,
    gate: Option<Arc<Notify>>,
    barrier_count: Option<(Arc<AtomicUsize>, usize, Arc<Notify>)>,
    large_output_bytes: Option<usize>,
}

impl RecordingGapqlRunner {
    fn simple() -> Self {
        Self {
            calls: Arc::new(crate::lockfree::LockFreeLog::new()),
            gate: None,
            barrier_count: None,
            large_output_bytes: None,
        }
    }
}

impl GapqlStepRunner for RecordingGapqlRunner {
    fn run_gapql<'a>(
        &'a self,
        ctx: &'a RequestContext,
        document: &'a str,
        _variables: &'a serde_json::Value,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, serde_json::Value> {
        let doc = document.to_owned();
        let principal = ctx.principal.id.clone();
        Box::pin(async move {
            if let Some((ref count, target, ref barrier)) = self.barrier_count {
                let prev = count.fetch_add(1, Ordering::SeqCst);
                if prev + 1 >= target {
                    barrier.notify_waiters();
                } else {
                    tokio::select! {
                        () = barrier.notified() => {}
                        () = cancel.cancelled() => {
                            return Err(GapError::new(ErrorCode::Cancelled, "cancelled at barrier"));
                        }
                    }
                }
            }
            if let Some(ref gate) = self.gate {
                tokio::select! {
                    () = gate.notified() => {}
                    () = cancel.cancelled() => {
                        return Err(GapError::new(ErrorCode::Cancelled, "cancelled while waiting"));
                    }
                }
            }
            self.calls.push((principal.clone(), doc.clone()));
            if let Some(bytes) = self.large_output_bytes {
                let payload = "x".repeat(bytes);
                return Ok(serde_json::json!({ "blob": payload }));
            }
            Ok(serde_json::json!({ "doc": doc, "principal": principal }))
        })
    }
}

type StartedRecord = (String, u8, Vec<String>, Option<String>);
type CanceledRecord = (String, String, Option<String>);

struct MockDelegatedClient {
    started: Arc<crate::lockfree::LockFreeLog<StartedRecord>>,
    polls: Arc<crate::lockfree::LockFreeLog<DelegateStartResult>>,
    poll_idx: AtomicUsize,
    canceled: Arc<crate::lockfree::LockFreeLog<CanceledRecord>>,
    remote_id: String,
    initial_status: TaskStatus,
}

impl Default for MockDelegatedClient {
    fn default() -> Self {
        Self {
            started: Arc::new(crate::lockfree::LockFreeLog::new()),
            polls: Arc::new(crate::lockfree::LockFreeLog::new()),
            poll_idx: AtomicUsize::new(0),
            canceled: Arc::new(crate::lockfree::LockFreeLog::new()),
            remote_id: String::new(),
            initial_status: TaskStatus::Submitted,
        }
    }
}

impl DelegatedStepClient for MockDelegatedClient {
    fn start_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        branch: &'a str,
        operation: &'a str,
        context_id: Option<&'a str>,
        _message: &'a serde_json::Value,
        _expect_artifacts: &'a [String],
        _cancel: CancellationToken,
    ) -> TaskFuture<'a, DelegateStartResult> {
        let trace_path = ctx.trace.path.clone();
        let hop = ctx.hop;
        let branch_s = branch.to_owned();
        let op_s = operation.to_owned();
        let ctx_id = context_id.map(str::to_owned);
        Box::pin(async move {
            self.started
                .push((format!("{branch_s}/{op_s}"), hop, trace_path, ctx_id));
            Ok(DelegateStartResult {
                remote_task_id: self.remote_id.clone(),
                status: self.initial_status,
                result: if self.initial_status == TaskStatus::Completed {
                    Some(serde_json::json!({ "delegated": true }))
                } else {
                    None
                },
                error: None,
                artifacts: Vec::new(),
            })
        })
    }

    fn get_remote_task<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _branch: &'a str,
        _remote_task_id: &'a str,
    ) -> TaskFuture<'a, DelegateStartResult> {
        Box::pin(async move {
            let idx = self.poll_idx.fetch_add(1, Ordering::SeqCst);
            let next = self.polls.nth(idx).cloned().unwrap_or(DelegateStartResult {
                remote_task_id: self.remote_id.clone(),
                status: TaskStatus::Working,
                result: None,
                error: None,
                artifacts: Vec::new(),
            });
            Ok(next)
        })
    }

    fn cancel_remote_task<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        branch: &'a str,
        remote_task_id: &'a str,
        reason: Option<&'a str>,
    ) -> TaskFuture<'a, TaskStatus> {
        let branch_s = branch.to_owned();
        let remote_s = remote_task_id.to_owned();
        let reason_s = reason.map(str::to_owned);
        Box::pin(async move {
            self.canceled.push((branch_s, remote_s, reason_s));
            Ok(TaskStatus::Canceled)
        })
    }
}

// spec: RUN-082
#[tokio::test]
async fn task_strategies_parallel_sequential_dag_and_cycle_rejection() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let store = Arc::new(InMemoryTaskStore::new());
    let ctx = make_ctx("acme", "agent-alpha", clock.as_ref());

    // 1. PARALLEL runs concurrently (enforced by 2-party barrier) and merges array result.
    let barrier = Arc::new(Notify::new());
    let counter = Arc::new(AtomicUsize::new(0));
    let par_runner = Arc::new(RecordingGapqlRunner {
        calls: Arc::new(crate::lockfree::LockFreeLog::new()),
        gate: None,
        barrier_count: Some((counter, 2, barrier)),
        large_output_bytes: None,
    });
    let engine = TaskEngine::new(store.clone(), TaskEngineConfig::default())
        .with_clock(clock.clone())
        .with_gapql_runner(par_runner.clone());

    let view = engine
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: Some("ctx-par".to_owned()),
                goal: Some("parallel queries".to_owned()),
                strategy: TaskStrategy::Parallel,
                steps: vec![
                    TaskStepSpec::gapql("s1", "{ a }", serde_json::Value::Null),
                    TaskStepSpec::gapql("s2", "{ b }", serde_json::Value::Null),
                ],
                deadline_ms: Some(10_000),
                idempotency_key: None,
                saga: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(view.state, TaskStatus::Completed);
    assert_eq!(view.artifacts.len(), 1);
    let arr = view.artifacts[0].data.as_ref().unwrap().as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["principal"], "agent-alpha");

    // 2. SEQUENTIAL executes in strict order 0 -> 1 -> 2.
    let seq_runner = Arc::new(RecordingGapqlRunner::simple());
    let seq_engine = TaskEngine::new(store.clone(), TaskEngineConfig::default())
        .with_clock(clock.clone())
        .with_gapql_runner(seq_runner.clone());
    let seq_view = seq_engine
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Sequential,
                steps: vec![
                    TaskStepSpec::gapql("one", "q1", serde_json::Value::Null),
                    TaskStepSpec::gapql("two", "q2", serde_json::Value::Null),
                    TaskStepSpec::gapql("three", "q3", serde_json::Value::Null),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(seq_view.state, TaskStatus::Completed);
    let recorded_docs: Vec<String> = seq_runner.calls.iter().map(|(_, d)| d.clone()).collect();
    assert_eq!(recorded_docs, vec!["q1", "q2", "q3"]);

    // 3. Cyclic DAG is rejected at submit time with CycleUnbounded.
    let err = seq_engine
        .gap_submit_task(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::gapql("a", "qa", serde_json::Value::Null).with_depends_on(["b"]),
                    TaskStepSpec::gapql("b", "qb", serde_json::Value::Null).with_depends_on(["a"]),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CycleUnbounded);

    // 4. Acyclic diamond DAG: root -> [left, right] -> join.
    let dag_runner = Arc::new(RecordingGapqlRunner::simple());
    let dag_engine = TaskEngine::new(store, TaskEngineConfig::default())
        .with_clock(clock)
        .with_gapql_runner(dag_runner.clone());
    let dag_view = dag_engine
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: Some("diamond".to_owned()),
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::gapql("root", "r", serde_json::Value::Null),
                    TaskStepSpec::gapql("left", "l", serde_json::Value::Null)
                        .with_depends_on(["root"]),
                    TaskStepSpec::gapql("right", "rg", serde_json::Value::Null)
                        .with_depends_on(["root"]),
                    TaskStepSpec::gapql("join", "j", serde_json::Value::Null)
                        .with_depends_on(["left", "right"]),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(dag_view.state, TaskStatus::Completed);
    let dag_order: Vec<String> = dag_runner.calls.iter().map(|(_, d)| d.clone()).collect();
    assert_eq!(dag_order[0], "r");
    assert_eq!(dag_order[3], "j");
}

// spec: RUN-080, INV-13
#[tokio::test]
async fn task_events_replay_follow_and_sse_last_event_id() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let store = Arc::new(InMemoryTaskStore::new());
    let gate = Arc::new(Notify::new());
    let runner = Arc::new(RecordingGapqlRunner {
        calls: Arc::new(crate::lockfree::LockFreeLog::new()),
        gate: Some(gate.clone()),
        barrier_count: None,
        large_output_bytes: None,
    });
    let engine = TaskEngine::new(store, TaskEngineConfig::default())
        .with_clock(clock.clone())
        .with_gapql_runner(runner);
    let ctx = make_ctx("acme", "agent-stream", clock.as_ref());

    let submitted = engine
        .gap_submit_task(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Single,
                steps: vec![TaskStepSpec::gapql(
                    "step-1",
                    "{ ok }",
                    serde_json::Value::Null,
                )],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .unwrap();

    let mut live_stream = engine.gap_task_events(&ctx, submitted.id, 1, None).unwrap();
    // Unblock execution after live subscriber is registered.
    tokio::task::yield_now().await;
    gate.notify_waiters();

    let mut seen_seqs = Vec::new();
    let mut final_state = None;
    while let Some(evt) = tokio::time::timeout(Duration::from_secs(2), live_stream.recv())
        .await
        .unwrap()
    {
        seen_seqs.push(evt.seq);
        final_state = Some(evt.state);
    }
    assert_eq!(final_state, Some(TaskStatus::Completed));
    assert!(seen_seqs.windows(2).all(|w| w[1] > w[0]));
    assert!(seen_seqs.len() >= 3);

    // SSE Last-Event-ID = 2 resumes strictly at seq >= 3.
    let mut replay_only = engine
        .gap_task_events(&ctx, submitted.id, 1, Some("2"))
        .unwrap();
    let mut replayed_seqs = Vec::new();
    while let Some(evt) = replay_only.recv().await {
        replayed_seqs.push(evt.seq);
    }
    assert_eq!(replayed_seqs.first().copied(), Some(3));
    assert_eq!(replayed_seqs.last().copied(), seen_seqs.last().copied());

    let bad = engine.gap_task_events(&ctx, submitted.id, 1, Some("not-a-num"));
    assert_eq!(bad.unwrap_err().code(), ErrorCode::ValidationError);
}

// spec: RUN-083, INV-20
#[tokio::test]
async fn task_deadline_hop_limit_and_trace_loop_detection() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let store = Arc::new(InMemoryTaskStore::new());
    let delegated = Arc::new(MockDelegatedClient {
        remote_id: "remote-1".to_owned(),
        initial_status: TaskStatus::Completed,
        ..Default::default()
    });
    let engine = TaskEngine::new(
        store,
        TaskEngineConfig {
            max_hops: 2,
            ..Default::default()
        },
    )
    .with_clock(clock.clone())
    .with_delegated_client(delegated.clone());

    // Valid hop advances hop + 1 and appends target branch to trace_path.
    let ctx = make_ctx("acme", "agent-peer", clock.as_ref());
    let view = engine
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: Some("conv-42".to_owned()),
                goal: None,
                strategy: TaskStrategy::Single,
                steps: vec![TaskStepSpec::delegate(
                    "d1",
                    "peer-b",
                    "search",
                    serde_json::json!({"q":"hi"}),
                )],
                deadline_ms: Some(5_000),
                idempotency_key: None,
                saga: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(view.state, TaskStatus::Completed);
    {
        let recorded = delegated.started.to_vec();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].1, 1);
        assert_eq!(recorded[0].2, vec!["peer-b".to_owned()]);
        assert_eq!(recorded[0].3.as_deref(), Some("conv-42"));
    }

    // Re-visiting peer-b in trace.path triggers LoopDetected (INV-20).
    let mut looped_ctx = ctx.clone();
    looped_ctx.trace.path.push("peer-b".to_owned());
    let loop_view = engine
        .submit_and_run(
            &looped_ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Single,
                steps: vec![TaskStepSpec::delegate(
                    "d1",
                    "peer-b",
                    "search",
                    serde_json::json!({}),
                )],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(loop_view.state, TaskStatus::Failed);
    assert_eq!(loop_view.error.as_ref().unwrap().code, "GAP_LOOP_DETECTED");

    // Exceeding max_hops triggers HopLimit (INV-20).
    let mut max_hop_ctx = ctx.clone();
    max_hop_ctx.hop = 2;
    let hop_view = engine
        .submit_and_run(
            &max_hop_ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Single,
                steps: vec![TaskStepSpec::delegate(
                    "d1",
                    "peer-c",
                    "search",
                    serde_json::json!({}),
                )],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(hop_view.state, TaskStatus::Failed);
    assert_eq!(hop_view.error.as_ref().unwrap().code, "GAP_HOP_LIMIT");

    // Expired ctx deadline -> DEADLINE_EXCEEDED.
    let mut expired_ctx = ctx;
    expired_ctx.deadline = Instant::now() - Duration::from_secs(1);
    let dl_view = engine
        .submit_and_run(
            &expired_ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Single,
                steps: vec![TaskStepSpec::delegate(
                    "d1",
                    "peer-d",
                    "search",
                    serde_json::json!({}),
                )],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(dl_view.state, TaskStatus::Failed);
    assert_eq!(
        dl_view.error.as_ref().unwrap().code,
        "GAP_DEADLINE_EXCEEDED"
    );
}

// spec: RUN-084
#[tokio::test]
async fn task_cancel_propagates_to_delegated_branch_and_is_idempotent() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let store = Arc::new(InMemoryTaskStore::new());
    let delegated = Arc::new(MockDelegatedClient {
        remote_id: "remote-working-9".to_owned(),
        initial_status: TaskStatus::Working,
        ..Default::default()
    });
    let engine = TaskEngine::new(
        store,
        TaskEngineConfig {
            delegate_poll_interval: Duration::from_millis(20),
            ..Default::default()
        },
    )
    .with_clock(clock.clone())
    .with_delegated_client(delegated.clone());

    let ctx = make_ctx("acme", "agent-cancel", clock.as_ref());
    let submitted = engine
        .gap_submit_task(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Single,
                steps: vec![TaskStepSpec::delegate(
                    "d1",
                    "peer-slow",
                    "longOp",
                    serde_json::json!({}),
                )],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .unwrap();

    // Wait until start_task registered the remote task id.
    for _ in 0..50 {
        if !delegated.started.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let canceled1 = engine
        .gap_cancel_task(&ctx, submitted.id, Some("caller aborted"))
        .await
        .unwrap();
    assert_eq!(canceled1.state, TaskStatus::Canceled);

    let canceled_targets = delegated.canceled.to_vec();
    assert!(
        canceled_targets
            .iter()
            .any(|(b, r, _)| b == "peer-slow" && r == "remote-working-9")
    );

    // Second cancel is idempotent.
    let canceled2 = engine
        .gap_cancel_task(&ctx, submitted.id, Some("repeat"))
        .await
        .unwrap();
    assert_eq!(canceled2.state, TaskStatus::Canceled);
}

// spec: RUN-085, RUN-086, INV-09
#[tokio::test]
async fn task_approval_expiry_retention_and_large_artifact_blob_spill() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let dir = TempTestDir::new("exec-blobs");
    let blobs = Arc::new(FsArtifactBlobStore::new(dir.path.join("blobs")).unwrap());
    let store = Arc::new(InMemoryTaskStore::new());

    // 1. Artifact > 1 MiB spills to FsArtifactBlobStore with uri + sha256.
    let large_runner = Arc::new(RecordingGapqlRunner {
        calls: Arc::new(crate::lockfree::LockFreeLog::new()),
        gate: None,
        barrier_count: None,
        large_output_bytes: Some(gap_store::tasks::INLINE_ARTIFACT_MAX_BYTES + 256),
    });
    let engine = TaskEngine::new(store, TaskEngineConfig::default())
        .with_clock(clock.clone())
        .with_blob_store(blobs)
        .with_gapql_runner(large_runner);
    let ctx_a = make_ctx("tenant-a", "user-1", clock.as_ref());
    let ctx_b = make_ctx("tenant-b", "user-2", clock.as_ref());

    let done = engine
        .submit_and_run(
            &ctx_a,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Single,
                steps: vec![TaskStepSpec::gapql(
                    "big",
                    "{ large }",
                    serde_json::Value::Null,
                )],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(done.state, TaskStatus::Completed);
    let art = &done.artifacts[0];
    assert!(art.data.is_none());
    assert!(art.uri.as_deref().unwrap().starts_with("file://"));
    assert_eq!(art.sha256.as_deref().unwrap().len(), 64);

    // Tenant B cannot view or list Tenant A's task (INV-09).
    assert!(engine.gap_task(&ctx_b, done.id).unwrap().is_none());
    assert!(
        engine
            .gap_tasks(&ctx_b, &TaskListFilter::default())
            .unwrap()
            .nodes
            .is_empty()
    );

    // 2. Approval expiry -> REJECTED(reason=approval_expired) after 24 h.
    let gate = Arc::new(Notify::new());
    let paused_engine = TaskEngine::new(
        Arc::new(InMemoryTaskStore::new()),
        TaskEngineConfig::default(),
    )
    .with_clock(clock.clone())
    .with_gapql_runner(Arc::new(RecordingGapqlRunner {
        calls: Arc::new(crate::lockfree::LockFreeLog::new()),
        gate: Some(gate),
        barrier_count: None,
        large_output_bytes: None,
    }));
    let pending = paused_engine
        .gap_submit_task(
            &ctx_a,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Single,
                steps: vec![TaskStepSpec::gapql(
                    "mut",
                    "mutation { x }",
                    serde_json::Value::Null,
                )],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .unwrap();
    for _ in 0..50 {
        if paused_engine
            .gap_task(&ctx_a, pending.id)
            .unwrap()
            .unwrap()
            .state
            == TaskStatus::Working
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    paused_engine
        .pause_for_approval(
            &ctx_a,
            pending.id,
            super::PendingApprovalView {
                id: "appr-1".to_owned(),
                action: "deleteCustomer".to_owned(),
                summary: "deleteCustomer(id=42)".to_owned(),
                side_effect: "IRREVERSIBLE".to_owned(),
                expires_at: gap_core::clock::Timestamp::from_unix_millis(
                    clock.now_timestamp().unix_millis() + gap_store::tasks::DEFAULT_APPROVAL_TTL_MS,
                )
                .unwrap(),
            },
        )
        .unwrap();
    assert!(
        paused_engine
            .expire_stale_approvals(&ctx_a.tenant_scope())
            .unwrap()
            .is_empty()
    );

    clock.advance(Duration::from_millis(
        u64::try_from(gap_store::tasks::DEFAULT_APPROVAL_TTL_MS).unwrap() + 1,
    ));
    let expired = paused_engine
        .expire_stale_approvals(&ctx_a.tenant_scope())
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].state, TaskStatus::Rejected);
    assert_eq!(
        expired[0].error.as_ref().and_then(|e| e.reason.as_deref()),
        Some("approval_expired")
    );

    // 3. Retention pruning removes terminal task after 30 d (RUN-086).
    clock.advance(Duration::from_millis(
        u64::try_from(gap_store::tasks::DEFAULT_TASK_RETENTION_MS).unwrap() + 1,
    ));
    assert_eq!(
        engine.prune_retained_tasks(&ctx_a.tenant_scope()).unwrap(),
        1
    );
    assert!(engine.gap_task(&ctx_a, done.id).unwrap().is_none());
}

// spec: FLOW-001, FLOW-003, FLOW-011
#[tokio::test]
async fn task_step_bindings_operations_and_saga_reverse_compensation() {
    struct BindingAwareRunner {
        log: Arc<crate::lockfree::LockFreeLog<(String, serde_json::Value)>>,
        fail_doc: Option<String>,
    }
    impl GapqlStepRunner for BindingAwareRunner {
        fn run_gapql<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            document: &'a str,
            variables: &'a serde_json::Value,
            _cancel: CancellationToken,
        ) -> TaskFuture<'a, serde_json::Value> {
            let doc = document.to_owned();
            let vars = variables.clone();
            Box::pin(async move {
                self.log.push((doc.clone(), vars.clone()));
                if self.fail_doc.as_deref() == Some(doc.as_str()) {
                    return Err(GapError::new(ErrorCode::BranchError, "step3 exploded"));
                }
                if doc == "{ customers { id } }" {
                    Ok(serde_json::json!({ "customers": [{ "id": 42 }] }))
                } else {
                    Ok(serde_json::json!({ "ok": doc, "vars": vars }))
                }
            })
        }
    }

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let ctx = make_ctx("acme", "agent-task-bind", clock.as_ref());

    // 1. Bindings + Operation + PersistedOperationId
    let log1 = Arc::new(crate::lockfree::LockFreeLog::new());
    let engine1 = TaskEngine::new(
        Arc::new(InMemoryTaskStore::new()),
        TaskEngineConfig::default(),
    )
    .with_clock(clock.clone())
    .with_gapql_runner(Arc::new(BindingAwareRunner {
        log: log1.clone(),
        fail_doc: None,
    }));
    let view1 = engine1
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: Some("ctx-bind".to_owned()),
                goal: None,
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::gapql("s1", "{ customers { id } }", serde_json::Value::Null),
                    TaskStepSpec::operation("s2", "orders_byCustomer", serde_json::json!({}))
                        .with_depends_on(["s1"])
                        .with_bindings(vec![super::TaskBindingSpec {
                            from_step: "s1".to_owned(),
                            path: "/customers/0/id".to_owned(),
                            to_var: "cid".to_owned(),
                            mode: gap_ql::BindingMode::Value,
                            on_missing: gap_ql::MissingBindingPolicy::Fail,
                        }]),
                    TaskStepSpec::persisted_operation(
                        "s3",
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        serde_json::json!({}),
                    )
                    .with_depends_on(["s2"]),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(view1.state, TaskStatus::Completed);
    let calls1 = log1.to_vec();
    assert_eq!(calls1[1].0, "op:orders_byCustomer");
    assert_eq!(calls1[1].1["cid"], 42);
    assert!(calls1[2].0.starts_with("persisted:0123"));

    // 2. Saga: true reverse compensation when step 3 fails
    let log2 = Arc::new(crate::lockfree::LockFreeLog::new());
    let engine2 = TaskEngine::new(
        Arc::new(InMemoryTaskStore::new()),
        TaskEngineConfig::default(),
    )
    .with_clock(clock)
    .with_gapql_runner(Arc::new(BindingAwareRunner {
        log: log2.clone(),
        fail_doc: Some("op:step3".to_owned()),
    }));
    let view2 = engine2
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Sequential,
                steps: vec![
                    TaskStepSpec::operation("s1", "step1", serde_json::json!({}))
                        .with_compensate("comp1"),
                    TaskStepSpec::operation("s2", "step2", serde_json::json!({}))
                        .with_compensate("comp2"),
                    TaskStepSpec::operation("s3", "step3", serde_json::json!({}))
                        .with_compensate("comp3"),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(view2.state, TaskStatus::Failed);
    let docs2: Vec<String> = log2.to_vec().into_iter().map(|(d, _)| d).collect();
    assert_eq!(
        docs2,
        vec![
            "op:step1",
            "op:step2",
            "op:step3",
            "compensate:comp2",
            "compensate:comp1",
        ]
    );
}

// spec: FLOW-001, FLOW-003, FLOW-011, RUN-074
#[tokio::test]
async fn task_saga_binding_failure_reverse_execution_order_and_manual_intervention() {
    struct SagaTestRunner {
        log: Arc<crate::lockfree::LockFreeLog<String>>,
        fail_doc: Option<String>,
        fail_comp_prefix: Option<String>,
    }
    impl GapqlStepRunner for SagaTestRunner {
        fn run_gapql<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            document: &'a str,
            _variables: &'a serde_json::Value,
            _cancel: CancellationToken,
        ) -> TaskFuture<'a, serde_json::Value> {
            let doc = document.to_owned();
            Box::pin(async move {
                self.log.push(doc.clone());
                if self.fail_doc.as_deref() == Some(doc.as_str()) {
                    return Err(GapError::new(ErrorCode::BranchError, "step failed"));
                }
                if let Some(ref prefix) = self.fail_comp_prefix
                    && doc.starts_with(prefix)
                {
                    return Err(GapError::new(ErrorCode::BranchError, "x".repeat(350)));
                }
                Ok(serde_json::json!({ "ok": doc }))
            })
        }
    }

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let ctx = make_ctx("acme", "agent-task-saga-r2", clock.as_ref());

    // 1. Single-step binding failure (`onMissing: FAIL`) MUST trigger saga compensation.
    let log1 = Arc::new(crate::lockfree::LockFreeLog::new());
    let engine1 = TaskEngine::new(
        Arc::new(InMemoryTaskStore::new()),
        TaskEngineConfig::default(),
    )
    .with_clock(clock.clone())
    .with_gapql_runner(Arc::new(SagaTestRunner {
        log: log1.clone(),
        fail_doc: None,
        fail_comp_prefix: None,
    }));
    let view1 = engine1
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::operation("s1", "step1", serde_json::json!({}))
                        .with_compensate("comp1"),
                    TaskStepSpec::operation("s2", "step2", serde_json::json!({}))
                        .with_depends_on(["s1"])
                        .with_bindings(vec![super::TaskBindingSpec {
                            from_step: "s1".to_owned(),
                            path: "/missing/field".to_owned(),
                            to_var: "v".to_owned(),
                            mode: gap_ql::BindingMode::Value,
                            on_missing: gap_ql::MissingBindingPolicy::Fail,
                        }]),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(view1.state, TaskStatus::Failed);
    assert_eq!(view1.steps[1].state, TaskStatus::Failed);
    assert!(view1.steps[1].error.is_some());
    assert_eq!(
        log1.to_vec(),
        vec!["op:step1".to_owned(), "compensate:comp1".to_owned()]
    );

    // 2. Parallel-wave binding failure (`onMissing: FAIL`) MUST trigger saga compensation.
    let log2 = Arc::new(crate::lockfree::LockFreeLog::new());
    let engine2 = TaskEngine::new(
        Arc::new(InMemoryTaskStore::new()),
        TaskEngineConfig::default(),
    )
    .with_clock(clock.clone())
    .with_gapql_runner(Arc::new(SagaTestRunner {
        log: log2.clone(),
        fail_doc: None,
        fail_comp_prefix: None,
    }));
    let view2 = engine2
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::operation("s1", "step1", serde_json::json!({}))
                        .with_compensate("comp1"),
                    TaskStepSpec::operation("s2a", "step2a", serde_json::json!({}))
                        .with_depends_on(["s1"]),
                    TaskStepSpec::operation("s2b", "step2b", serde_json::json!({}))
                        .with_depends_on(["s1"])
                        .with_bindings(vec![super::TaskBindingSpec {
                            from_step: "s1".to_owned(),
                            path: "/missing/field".to_owned(),
                            to_var: "v".to_owned(),
                            mode: gap_ql::BindingMode::Value,
                            on_missing: gap_ql::MissingBindingPolicy::Fail,
                        }]),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(view2.state, TaskStatus::Failed);
    assert_ne!(view2.steps[1].state, TaskStatus::Working);
    assert_eq!(view2.steps[1].state, TaskStatus::Canceled);
    assert_eq!(view2.steps[2].state, TaskStatus::Failed);
    assert_eq!(
        log2.to_vec(),
        vec!["op:step1".to_owned(), "compensate:comp1".to_owned()]
    );

    // 3. DAG declared out-of-order (`b` at index 0 depends on `a` at index 1):
    //    compensation MUST run in strict reverse execution order (`comp_b` BEFORE `comp_a`),
    //    AND compensation error MUST surface `needs_manual_intervention` <= 300 chars in `view.error`.
    let log3 = Arc::new(crate::lockfree::LockFreeLog::new());
    let engine3 = TaskEngine::new(
        Arc::new(InMemoryTaskStore::new()),
        TaskEngineConfig::default(),
    )
    .with_clock(clock)
    .with_gapql_runner(Arc::new(SagaTestRunner {
        log: log3.clone(),
        fail_doc: Some("op:step_c".to_owned()),
        fail_comp_prefix: Some("compensate:comp_a".to_owned()),
    }));
    let view3 = engine3
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::operation("b", "step_b", serde_json::json!({}))
                        .with_depends_on(["a"])
                        .with_compensate("comp_b"),
                    TaskStepSpec::operation("a", "step_a", serde_json::json!({}))
                        .with_compensate("comp_a"),
                    TaskStepSpec::operation("c", "step_c", serde_json::json!({}))
                        .with_depends_on(["b"]),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(view3.state, TaskStatus::Failed);
    assert_eq!(
        log3.to_vec(),
        vec![
            "op:step_a".to_owned(),
            "op:step_b".to_owned(),
            "op:step_c".to_owned(),
            "compensate:comp_b".to_owned(),
            "compensate:comp_a".to_owned(),
        ]
    );
    let err_msg = view3
        .error
        .as_ref()
        .expect("manual intervention error")
        .message
        .as_str();
    assert!(
        err_msg.contains("needs_manual_intervention"),
        "got: {err_msg}"
    );
    assert!(
        err_msg.chars().count() <= 300,
        "len={} > 300",
        err_msg.chars().count()
    );
}

// spec: FLOW-001, FLOW-003, FLOW-011, RUN-074
#[tokio::test]
async fn task_parallel_wave_binding_failure_clears_sibling_working_state_and_compensates() {
    struct NoopRunner {
        log: Arc<crate::lockfree::LockFreeLog<String>>,
    }
    impl GapqlStepRunner for NoopRunner {
        fn run_gapql<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            document: &'a str,
            _variables: &'a serde_json::Value,
            _cancel: CancellationToken,
        ) -> TaskFuture<'a, serde_json::Value> {
            let doc = document.to_owned();
            Box::pin(async move {
                self.log.push(doc.clone());
                Ok(serde_json::json!({ "ok": doc }))
            })
        }
    }

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let ctx = make_ctx("acme", "agent-par-bind-fail", clock.as_ref());
    let log = Arc::new(crate::lockfree::LockFreeLog::new());
    let engine = TaskEngine::new(
        Arc::new(InMemoryTaskStore::new()),
        TaskEngineConfig::default(),
    )
    .with_clock(clock)
    .with_gapql_runner(Arc::new(NoopRunner { log: log.clone() }));

    let view = engine
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::operation("s1", "step1", serde_json::json!({}))
                        .with_compensate("comp1"),
                    TaskStepSpec::operation("s2a", "step2a", serde_json::json!({}))
                        .with_depends_on(["s1"]),
                    TaskStepSpec::operation("s2b", "step2b", serde_json::json!({}))
                        .with_depends_on(["s1"])
                        .with_bindings(vec![super::TaskBindingSpec {
                            from_step: "s1".to_owned(),
                            path: "/missing/field".to_owned(),
                            to_var: "v".to_owned(),
                            mode: gap_ql::BindingMode::Value,
                            on_missing: gap_ql::MissingBindingPolicy::Fail,
                        }]),
                    TaskStepSpec::operation("s2c", "step2c", serde_json::json!({}))
                        .with_depends_on(["s1"]),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: true,
            },
        )
        .await
        .unwrap();

    assert_eq!(view.state, TaskStatus::Failed);
    assert_eq!(view.steps[0].state, TaskStatus::Completed);
    assert_ne!(view.steps[1].state, TaskStatus::Working);
    assert_eq!(view.steps[1].state, TaskStatus::Canceled);
    assert_eq!(view.steps[2].state, TaskStatus::Failed);
    assert_ne!(view.steps[3].state, TaskStatus::Working);
    assert_eq!(view.steps[3].state, TaskStatus::Canceled);
    assert_eq!(
        log.to_vec(),
        vec!["op:step1".to_owned(), "compensate:comp1".to_owned()]
    );
}

// spec: FLOW-011, RUN-074, RUN-084
#[tokio::test]
async fn cancel_task_on_saga_surfaces_needs_manual_intervention_and_alert_when_compensation_fails()
{
    use super::{TaskStepApprovalRequest, TaskStepExecutionOutcome};
    use crate::saga::SagaAlertSink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CancelSagaRunner {
        fail_comp: bool,
        log: Arc<crate::lockfree::LockFreeLog<String>>,
    }
    impl GapqlStepRunner for CancelSagaRunner {
        fn run_gapql<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            document: &'a str,
            _variables: &'a serde_json::Value,
            _cancel: CancellationToken,
        ) -> TaskFuture<'a, serde_json::Value> {
            let doc = document.to_owned();
            Box::pin(async move {
                self.log.push(doc.clone());
                if doc.starts_with("compensate:") && self.fail_comp {
                    return Err(GapError::new(
                        ErrorCode::BranchUnavailable,
                        "downstream compensation unavailable",
                    ));
                }
                Ok(serde_json::json!({ "ok": doc }))
            })
        }

        fn run_gapql_for_task_step<'a>(
            &'a self,
            ctx: &'a RequestContext,
            _task_id: TaskId,
            _step_id: &'a str,
            document: &'a str,
            variables: &'a serde_json::Value,
            context_id: Option<&'a str>,
            _approval_proof: Option<&'a gap_proto::ngc::v1::ApprovalProof>,
            cancel: CancellationToken,
        ) -> TaskFuture<'a, TaskStepExecutionOutcome> {
            if document == "op:step2_gated" {
                return Box::pin(async {
                    Ok(TaskStepExecutionOutcome::ApprovalRequired(
                        TaskStepApprovalRequest {
                            target_branch: "shop".to_owned(),
                            operation: "shop.step2_gated".to_owned(),
                            side_effect: gap_core::snapshot::SideEffectLevel::Irreversible,
                            arguments: serde_json::json!({}),
                            idempotency_key: "idem-step2".to_owned(),
                            four_eyes: false,
                        },
                    ))
                });
            }
            let fut = self.run_gapql_with_context(ctx, document, variables, context_id, cancel);
            Box::pin(async move { Ok(TaskStepExecutionOutcome::Completed(fut.await?)) })
        }
    }

    struct RecordingAlerts(Arc<AtomicUsize>);
    impl SagaAlertSink for RecordingAlerts {
        fn alert_manual_intervention(
            &self,
            _tenant: &str,
            _saga_id: &str,
            _step_id: &str,
            _reason: &str,
        ) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let ctx = make_ctx("acme", "agent-cancel-saga", clock.as_ref());

    // 1. Failing @compensate during cancelTask -> FAILED(needs_manual_intervention) + alert.
    let log1 = Arc::new(crate::lockfree::LockFreeLog::new());
    let alerts1 = Arc::new(AtomicUsize::new(0));
    let engine1 = TaskEngine::new(
        Arc::new(InMemoryTaskStore::new()),
        TaskEngineConfig::default(),
    )
    .with_clock(clock.clone())
    .with_alert_sink(Arc::new(RecordingAlerts(alerts1.clone())))
    .with_gapql_runner(Arc::new(CancelSagaRunner {
        fail_comp: true,
        log: log1.clone(),
    }));

    let paused = engine1
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::operation("s1", "step1", serde_json::json!({}))
                        .with_compensate("comp1"),
                    TaskStepSpec::operation("s2", "step2_gated", serde_json::json!({}))
                        .with_depends_on(["s1"]),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: true,
            },
        )
        .await
        .expect("submit paused");
    assert_eq!(paused.state, TaskStatus::InputRequired);

    let canceled = engine1
        .gap_cancel_task(&ctx, paused.id, Some("user abort"))
        .await
        .expect("cancelTask returns Failed view on compensation failure");
    assert_eq!(canceled.state, TaskStatus::Failed);
    let err = canceled.error.as_ref().expect("manual intervention error");
    assert_eq!(err.reason.as_deref(), Some("needs_manual_intervention"));
    assert!(
        err.message.contains("needs_manual_intervention"),
        "got: {}",
        err.message
    );
    assert_eq!(alerts1.load(Ordering::SeqCst), 1);
    assert_eq!(
        log1.to_vec(),
        vec!["op:step1".to_owned(), "compensate:comp1".to_owned()]
    );

    // 2. Succeeding @compensate during cancelTask -> CANCELED cleanly, zero alerts.
    let log2 = Arc::new(crate::lockfree::LockFreeLog::new());
    let alerts2 = Arc::new(AtomicUsize::new(0));
    let engine2 = TaskEngine::new(
        Arc::new(InMemoryTaskStore::new()),
        TaskEngineConfig::default(),
    )
    .with_clock(clock)
    .with_alert_sink(Arc::new(RecordingAlerts(alerts2.clone())))
    .with_gapql_runner(Arc::new(CancelSagaRunner {
        fail_comp: false,
        log: log2.clone(),
    }));
    let paused2 = engine2
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::operation("s1", "step1", serde_json::json!({}))
                        .with_compensate("comp1"),
                    TaskStepSpec::operation("s2", "step2_gated", serde_json::json!({}))
                        .with_depends_on(["s1"]),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: true,
            },
        )
        .await
        .expect("submit paused2");
    assert_eq!(paused2.state, TaskStatus::InputRequired);
    let canceled2 = engine2
        .gap_cancel_task(&ctx, paused2.id, Some("user abort"))
        .await
        .expect("cancelTask succeeds");
    assert_eq!(canceled2.state, TaskStatus::Canceled);
    assert_eq!(alerts2.load(Ordering::SeqCst), 0);
    assert_eq!(
        log2.to_vec(),
        vec!["op:step1".to_owned(), "compensate:comp1".to_owned()]
    );
}

// spec: FLOW-011, RUN-085
#[tokio::test]
async fn expire_stale_approvals_with_compensation_rolls_back_saga_and_handles_comp_failure() {
    use super::{TaskStepApprovalRequest, TaskStepExecutionOutcome};
    use crate::saga::SagaAlertSink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ExpireSagaRunner {
        fail_comp: bool,
        log: Arc<crate::lockfree::LockFreeLog<String>>,
    }
    impl GapqlStepRunner for ExpireSagaRunner {
        fn run_gapql<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            document: &'a str,
            _variables: &'a serde_json::Value,
            _cancel: CancellationToken,
        ) -> TaskFuture<'a, serde_json::Value> {
            let doc = document.to_owned();
            Box::pin(async move {
                self.log.push(doc.clone());
                if doc.starts_with("compensate:") && self.fail_comp {
                    return Err(GapError::new(
                        ErrorCode::BranchError,
                        "comp endpoint unreachable",
                    ));
                }
                Ok(serde_json::json!({"ok": true}))
            })
        }

        fn run_gapql_for_task_step<'a>(
            &'a self,
            ctx: &'a RequestContext,
            _task_id: TaskId,
            _step_id: &'a str,
            document: &'a str,
            variables: &'a serde_json::Value,
            context_id: Option<&'a str>,
            _approval_proof: Option<&'a gap_proto::ngc::v1::ApprovalProof>,
            cancel: CancellationToken,
        ) -> TaskFuture<'a, TaskStepExecutionOutcome> {
            if document == "op:step2_gated" {
                return Box::pin(async {
                    Ok(TaskStepExecutionOutcome::ApprovalRequired(
                        TaskStepApprovalRequest {
                            target_branch: "shop".to_owned(),
                            operation: "shop.step2_gated".to_owned(),
                            side_effect: gap_core::snapshot::SideEffectLevel::Irreversible,
                            arguments: serde_json::json!({}),
                            idempotency_key: "idem-expire-step2".to_owned(),
                            four_eyes: false,
                        },
                    ))
                });
            }
            let fut = self.run_gapql_with_context(ctx, document, variables, context_id, cancel);
            Box::pin(async move { Ok(TaskStepExecutionOutcome::Completed(fut.await?)) })
        }
    }

    struct RecordingAlerts(Arc<AtomicUsize>);
    impl SagaAlertSink for RecordingAlerts {
        fn alert_manual_intervention(
            &self,
            _tenant: &str,
            _saga_id: &str,
            _step_id: &str,
            _reason: &str,
        ) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    // 1. Successful @compensate during expiry -> REJECTED(reason=approval_expired).
    let clock1 = Arc::new(ManualClock::new(1_700_000_000_000));
    let ctx1 = make_ctx("acme", "agent-expire-saga", clock1.as_ref());
    let log1 = Arc::new(crate::lockfree::LockFreeLog::new());
    let alerts1 = Arc::new(AtomicUsize::new(0));
    let engine1 = TaskEngine::new(
        Arc::new(InMemoryTaskStore::new()),
        TaskEngineConfig::default(),
    )
    .with_clock(clock1.clone())
    .with_alert_sink(Arc::new(RecordingAlerts(alerts1.clone())))
    .with_gapql_runner(Arc::new(ExpireSagaRunner {
        fail_comp: false,
        log: log1.clone(),
    }));
    let paused1 = engine1
        .submit_and_run(
            &ctx1,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::operation("s1", "step1", serde_json::json!({}))
                        .with_compensate("comp1"),
                    TaskStepSpec::operation("s2", "step2_gated", serde_json::json!({}))
                        .with_depends_on(["s1"]),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: true,
            },
        )
        .await
        .expect("submit paused1");
    assert_eq!(paused1.state, TaskStatus::InputRequired);
    clock1.advance(Duration::from_millis(
        u64::try_from(gap_store::tasks::DEFAULT_APPROVAL_TTL_MS).unwrap() + 1,
    ));
    let expired1 = engine1
        .expire_stale_approvals_with_compensation(&ctx1)
        .await
        .expect("expire saga 1");
    assert_eq!(expired1.len(), 1);
    assert_eq!(expired1[0].state, TaskStatus::Rejected);
    assert_eq!(
        expired1[0].error.as_ref().and_then(|e| e.reason.as_deref()),
        Some("approval_expired")
    );
    assert_eq!(expired1[0].steps[0].state, TaskStatus::Completed);
    assert_eq!(expired1[0].steps[1].state, TaskStatus::Rejected);
    assert_eq!(alerts1.load(Ordering::SeqCst), 0);
    assert_eq!(
        log1.to_vec(),
        vec!["op:step1".to_owned(), "compensate:comp1".to_owned()]
    );

    // 2. Failing @compensate during expiry -> FAILED(reason=needs_manual_intervention) + alert.
    let clock2 = Arc::new(ManualClock::new(1_700_000_000_000));
    let ctx2 = make_ctx("acme", "agent-expire-saga-fail", clock2.as_ref());
    let log2 = Arc::new(crate::lockfree::LockFreeLog::new());
    let alerts2 = Arc::new(AtomicUsize::new(0));
    let engine2 = TaskEngine::new(
        Arc::new(InMemoryTaskStore::new()),
        TaskEngineConfig::default(),
    )
    .with_clock(clock2.clone())
    .with_alert_sink(Arc::new(RecordingAlerts(alerts2.clone())))
    .with_gapql_runner(Arc::new(ExpireSagaRunner {
        fail_comp: true,
        log: log2.clone(),
    }));
    let paused2 = engine2
        .submit_and_run(
            &ctx2,
            SubmitTaskInput {
                context_id: None,
                goal: None,
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::operation("s1", "step1", serde_json::json!({}))
                        .with_compensate("comp1"),
                    TaskStepSpec::operation("s2", "step2_gated", serde_json::json!({}))
                        .with_depends_on(["s1"]),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: true,
            },
        )
        .await
        .expect("submit paused2");
    assert_eq!(paused2.state, TaskStatus::InputRequired);
    clock2.advance(Duration::from_millis(
        u64::try_from(gap_store::tasks::DEFAULT_APPROVAL_TTL_MS).unwrap() + 1,
    ));
    let expired2 = engine2
        .expire_stale_approvals_with_compensation(&ctx2)
        .await
        .expect("expire saga 2");
    assert_eq!(expired2.len(), 1);
    assert_eq!(expired2[0].state, TaskStatus::Failed);
    assert_eq!(
        expired2[0].error.as_ref().and_then(|e| e.reason.as_deref()),
        Some("needs_manual_intervention")
    );
    assert_eq!(alerts2.load(Ordering::SeqCst), 1);
    assert_eq!(
        log2.to_vec(),
        vec!["op:step1".to_owned(), "compensate:comp1".to_owned()]
    );
}

// spec: RUN-082, RUN-086, FLOW-002
#[tokio::test]
async fn dag_out_of_order_emits_terminal_sink_artifact_and_multi_sink_map() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let store = Arc::new(InMemoryTaskStore::new());
    let runner = Arc::new(RecordingGapqlRunner::simple());
    let engine = TaskEngine::new(store, TaskEngineConfig::default())
        .with_clock(clock.clone())
        .with_gapql_runner(runner.clone());
    let ctx = make_ctx("acme", "agent-dag-sink", clock.as_ref());

    // 1. Single terminal sink declared BEFORE its upstream producer (`[sink(dependsOn: ["src"]), src]`).
    let single_sink = engine
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: Some("out-of-order single sink".to_owned()),
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::gapql("sink", "sink-doc", serde_json::Value::Null)
                        .with_depends_on(["src"]),
                    TaskStepSpec::gapql("src", "src-doc", serde_json::Value::Null),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .await
        .expect("out-of-order DAG succeeds");
    assert_eq!(single_sink.state, TaskStatus::Completed);
    assert_eq!(single_sink.artifacts.len(), 1);
    assert_eq!(
        single_sink.artifacts[0].data,
        Some(serde_json::json!({ "doc": "sink-doc", "principal": "agent-dag-sink" })),
        "out-of-order DAG must emit terminal sink artifact, not last-declared producer"
    );
    let recorded: Vec<String> = runner.calls.iter().map(|(_, d)| d.clone()).collect();
    assert_eq!(recorded, vec!["src-doc", "sink-doc"]);

    // 2. Multiple terminal sinks declared out-of-order emit an order-independent map by step ID.
    let multi_sink = engine
        .submit_and_run(
            &ctx,
            SubmitTaskInput {
                context_id: None,
                goal: Some("out-of-order multi sink".to_owned()),
                strategy: TaskStrategy::Dag,
                steps: vec![
                    TaskStepSpec::gapql("leaf_b", "leaf-b-doc", serde_json::Value::Null)
                        .with_depends_on(["root"]),
                    TaskStepSpec::gapql("leaf_a", "leaf-a-doc", serde_json::Value::Null)
                        .with_depends_on(["root"]),
                    TaskStepSpec::gapql("root", "root-doc", serde_json::Value::Null),
                ],
                deadline_ms: None,
                idempotency_key: None,
                saga: false,
            },
        )
        .await
        .expect("multi-sink DAG succeeds");
    assert_eq!(multi_sink.state, TaskStatus::Completed);
    assert_eq!(multi_sink.artifacts.len(), 1);
    assert_eq!(
        multi_sink.artifacts[0].data,
        Some(serde_json::json!({
            "leaf_a": { "doc": "leaf-a-doc", "principal": "agent-dag-sink" },
            "leaf_b": { "doc": "leaf-b-doc", "principal": "agent-dag-sink" }
        })),
        "multi-sink DAG must emit map of terminal sinks without intermediate root"
    );
}
