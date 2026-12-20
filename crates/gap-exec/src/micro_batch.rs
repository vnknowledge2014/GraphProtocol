//! Opt-in tenant-isolated cross-request read `foreach` micro-batch coalescer
//! (`RUN-105`, `INV-02`, `INV-09`, `INV-18`, `ADR-051`).
//!
//! Coalesces concurrent read calls arriving within `MicroBatchConfig::window_us` (up to
//! `MicroBatchConfig::max_batch`) over a bounded lock-free [`MpscRing`], strictly partitioned by
//! `(tenant, snapshot_gen, branch_uid, operation, selection_hash)` (`INV-09`), and dispatches ONE
//! batched upstream `foreach` call per distinct partition (`INV-18`).

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::future::BoxFuture;
use gap_core::error::{ErrorCode, GapError};
use gap_core::ids::{BranchUid, TenantId};
use gap_core::ring::{MpscRing, TryPushError};
use gap_core::runtime_profile::MicroBatchConfig;
use gap_proto::ngc::v1::Selection;
use gap_sec::crypto::blake3_hash;
use serde_json::Value;
use tokio::sync::{Notify, Semaphore, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant as TokioInstant, sleep_until};
use tokio_util::sync::CancellationToken;

const MAX_SELECTION_HASH_DEPTH: usize = 128;
const MAX_IN_FLIGHT_MICRO_BATCHES: usize = 64;

/// Partition key strictly isolating coalesced read batches (`RUN-105`, `INV-09`).
///
/// Entries NEVER merge across differing tenants (`INV-09`), snapshot generations (`INV-01`),
/// branch UIDs, operation names, or projected `Selection` trees.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MicroBatchKey {
    /// Tenant owning this read request (`INV-09`).
    pub tenant: TenantId,
    /// Pinned supergraph snapshot generation (`INV-01`).
    pub snapshot_gen: u64,
    /// Target branch UID (`INV-09`).
    pub branch_uid: BranchUid,
    /// Upstream NGC operation name.
    pub operation: String,
    /// Deterministic BLAKE3 digest of the projected [`Selection`] tree.
    pub selection_hash: [u8; 32],
}

/// Computes a deterministic 32-byte BLAKE3 digest over an optional NGC [`Selection`] tree (`RUN-105`).
#[must_use]
pub fn selection_hash_for(selection: Option<&Selection>) -> [u8; 32] {
    let mut buf = Vec::with_capacity(128);
    match selection {
        None => buf.push(0),
        Some(sel) => {
            buf.push(1);
            encode_selection(sel, &mut buf, 0);
        }
    }
    blake3_hash(&buf)
}

fn encode_len(len: usize, out: &mut Vec<u8>) {
    let n = u64::try_from(len).unwrap_or(u64::MAX);
    out.extend_from_slice(&n.to_le_bytes());
}

fn encode_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    encode_len(bytes.len(), out);
    out.extend_from_slice(bytes);
}

fn encode_selection(selection: &Selection, out: &mut Vec<u8>, depth: usize) {
    if depth >= MAX_SELECTION_HASH_DEPTH {
        out.push(0xFF);
        return;
    }
    encode_len(selection.fields.len(), out);
    for field in &selection.fields {
        encode_bytes(field.name.as_bytes(), out);
        encode_bytes(field.alias.as_bytes(), out);
        match field.args.as_ref() {
            None => out.push(0),
            Some(st) => {
                out.push(1);
                encode_prost_struct(st, out, depth + 1);
            }
        }
        match field.children.as_ref() {
            None => out.push(0),
            Some(children) => {
                out.push(1);
                encode_selection(children, out, depth + 1);
            }
        }
    }
}

fn encode_prost_struct(st: &prost_types::Struct, out: &mut Vec<u8>, depth: usize) {
    if depth >= MAX_SELECTION_HASH_DEPTH {
        out.push(0xFF);
        return;
    }
    // `prost_types::Struct::fields` is a `BTreeMap`, so iteration order is canonical.
    encode_len(st.fields.len(), out);
    for (key, val) in &st.fields {
        encode_bytes(key.as_bytes(), out);
        encode_prost_value(val, out, depth + 1);
    }
}

fn encode_prost_value(val: &prost_types::Value, out: &mut Vec<u8>, depth: usize) {
    use prost_types::value::Kind;

    if depth >= MAX_SELECTION_HASH_DEPTH {
        out.push(0xFF);
        return;
    }
    match &val.kind {
        None => out.push(0),
        Some(Kind::NullValue(_)) => out.push(1),
        Some(Kind::BoolValue(b)) => {
            out.push(2);
            out.push(u8::from(*b));
        }
        Some(Kind::NumberValue(n)) => {
            out.push(3);
            let canonical = if *n == 0.0 { 0.0_f64 } else { *n };
            out.extend_from_slice(&canonical.to_bits().to_le_bytes());
        }
        Some(Kind::StringValue(s)) => {
            out.push(4);
            encode_bytes(s.as_bytes(), out);
        }
        Some(Kind::StructValue(st)) => {
            out.push(5);
            encode_prost_struct(st, out, depth + 1);
        }
        Some(Kind::ListValue(lv)) => {
            out.push(6);
            encode_len(lv.values.len(), out);
            for item in &lv.values {
                encode_prost_value(item, out, depth + 1);
            }
        }
    }
}

/// Backend executor invoked once per coalesced [`MicroBatchKey`] bucket (`RUN-105`, `INV-18`).
pub trait MicroBatchExecutor: Send + Sync {
    /// Executes a coalesced batch of read `args` for `key`, returning one `Result<Value, GapError>`
    /// per element in `args` at the matching index.
    fn execute_batch<'a>(
        &'a self,
        key: &'a MicroBatchKey,
        args: Vec<Option<prost_types::Struct>>,
    ) -> BoxFuture<'a, Result<Vec<Result<Value, GapError>>, GapError>>;
}

/// Telemetry counters observed on [`MicroBatchCoalescer`] (`RUN-105`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MicroBatchMetrics {
    /// Total read invocations accepted by the coalescer.
    pub submitted: u64,
    /// Total upstream `execute_batch` invocations dispatched.
    pub dispatched_batches: u64,
    /// Total upstream calls saved via coalescing (`sum(batch_len - 1)`).
    pub coalesced_calls_saved: u64,
    /// Total read invocations rejected fail-fast with `GAP_OVERLOADED` when the ring was full.
    pub rejected_full: u64,
}

#[derive(Debug, Default)]
struct MicroBatchCounters {
    submitted: AtomicU64,
    dispatched_batches: AtomicU64,
    coalesced_calls_saved: AtomicU64,
    rejected_full: AtomicU64,
}

struct PendingMicroItem {
    key: MicroBatchKey,
    arguments: Option<prost_types::Struct>,
    reply: oneshot::Sender<Result<Value, GapError>>,
}

/// Opt-in tenant-isolated read micro-batch coalescer backed by [`MpscRing`] (`RUN-105`, `INV-02`, `INV-09`, `INV-18`).
pub struct MicroBatchCoalescer {
    config: MicroBatchConfig,
    executor: Arc<dyn MicroBatchExecutor>,
    ring: Arc<MpscRing<PendingMicroItem>>,
    wake_notify: Arc<Notify>,
    counters: Arc<MicroBatchCounters>,
    cancel: CancellationToken,
    worker: Option<JoinHandle<()>>,
}

impl fmt::Debug for MicroBatchCoalescer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MicroBatchCoalescer")
            .field("enabled", &self.config.enabled)
            .field("window_us", &self.config.window_us)
            .field("max_batch", &self.config.max_batch)
            .field("ring_capacity", &self.ring.capacity())
            .field("metrics", &self.metrics())
            .finish_non_exhaustive()
    }
}

impl Drop for MicroBatchCoalescer {
    fn drop(&mut self) {
        self.close();
    }
}

impl MicroBatchCoalescer {
    /// Constructs a [`MicroBatchCoalescer`] from `config` and `executor` (`RUN-105`).
    ///
    /// When `config.enabled` is `false`, no background worker task is spawned and [`Self::submit`]
    /// bypasses directly to `executor.execute_batch` with a single-element argument list.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] with [`ErrorCode::ValidationError`] if `config` fails validation, or
    /// [`ErrorCode::Internal`] if enabled outside an active Tokio runtime.
    pub fn new(
        config: MicroBatchConfig,
        executor: Arc<dyn MicroBatchExecutor>,
    ) -> Result<Self, GapError> {
        config
            .validate()
            .map_err(|err| GapError::new(ErrorCode::ValidationError, err.to_string()))?;

        let ring_cap = if config.enabled {
            config.ring_capacity
        } else {
            2
        };
        let ring = Arc::new(
            MpscRing::with_capacity(ring_cap)
                .map_err(|err| GapError::new(ErrorCode::ValidationError, err.to_string()))?,
        );
        let wake_notify = Arc::new(Notify::new());
        let counters = Arc::new(MicroBatchCounters::default());
        let cancel = CancellationToken::new();

        let worker = if config.enabled {
            let handle = tokio::runtime::Handle::try_current().map_err(|_| {
                GapError::internal("MicroBatchCoalescer requires an active Tokio runtime")
            })?;
            let worker_cfg = config.clone();
            let worker_exec = Arc::clone(&executor);
            let worker_ring = Arc::clone(&ring);
            let worker_notify = Arc::clone(&wake_notify);
            let worker_counters = Arc::clone(&counters);
            let worker_cancel = cancel.clone();
            Some(handle.spawn(async move {
                run_worker(
                    worker_cfg,
                    worker_exec,
                    worker_ring,
                    worker_notify,
                    worker_counters,
                    worker_cancel,
                )
                .await;
            }))
        } else {
            None
        };

        Ok(Self {
            config,
            executor,
            ring,
            wake_notify,
            counters,
            cancel,
            worker,
        })
    }

    /// Returns the coalescer configuration.
    #[must_use]
    pub const fn config(&self) -> &MicroBatchConfig {
        &self.config
    }

    /// Returns an atomic snapshot of coalescing counters (`RUN-105`).
    #[must_use]
    pub fn metrics(&self) -> MicroBatchMetrics {
        MicroBatchMetrics {
            submitted: self.counters.submitted.load(Ordering::Acquire),
            dispatched_batches: self.counters.dispatched_batches.load(Ordering::Acquire),
            coalesced_calls_saved: self.counters.coalesced_calls_saved.load(Ordering::Acquire),
            rejected_full: self.counters.rejected_full.load(Ordering::Acquire),
        }
    }

    /// Closes the coalescer ring and signals the background worker to stop (`INV-12`).
    pub fn close(&self) {
        self.cancel.cancel();
        self.ring.close();
        self.wake_notify.notify_waiters();
    }

    /// Aborts the background worker handle if running (useful in deterministic shutdown tests).
    pub async fn shutdown(mut self) {
        self.close();
        if let Some(handle) = self.worker.take() {
            let _ = handle.await;
        }
    }

    /// Submits a read call under `key` with optional coerced `arguments` (`RUN-105`, `INV-02`, `INV-09`, `INV-18`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] with [`ErrorCode::Overloaded`] immediately when the bounded ring is full,
    /// [`ErrorCode::Cancelled`] if closed, or the upstream [`GapError`] returned for this caller.
    pub async fn submit(
        &self,
        key: MicroBatchKey,
        arguments: Option<prost_types::Struct>,
    ) -> Result<Value, GapError> {
        if !self.config.enabled {
            self.counters.submitted.fetch_add(1, Ordering::Relaxed);
            let outcome = self.executor.execute_batch(&key, vec![arguments]).await;
            self.counters
                .dispatched_batches
                .fetch_add(1, Ordering::AcqRel);
            return match outcome {
                Ok(mut results) => {
                    if results.len() != 1 {
                        return Err(GapError::new(
                            ErrorCode::BranchError,
                            format!(
                                "micro-batch executor returned {} results for 1 request",
                                results.len()
                            ),
                        ));
                    }
                    results.pop().unwrap_or_else(|| {
                        Err(GapError::new(
                            ErrorCode::BranchError,
                            "micro-batch executor returned empty response",
                        ))
                    })
                }
                Err(err) => Err(err),
            };
        }

        if self.cancel.is_cancelled() || self.ring.is_closed() {
            return Err(GapError::new(
                ErrorCode::Cancelled,
                "micro-batch coalescer is closed",
            ));
        }

        let (tx, rx) = oneshot::channel();
        let item = PendingMicroItem {
            key,
            arguments,
            reply: tx,
        };
        match self.ring.try_push(item) {
            Ok(()) => {
                self.counters.submitted.fetch_add(1, Ordering::Relaxed);
                self.wake_notify.notify_one();
            }
            Err(TryPushError::Full(_)) => {
                self.counters.rejected_full.fetch_add(1, Ordering::Relaxed);
                self.wake_notify.notify_one();
                return Err(GapError::new(
                    ErrorCode::Overloaded,
                    "micro-batch coalescer ring buffer is full",
                )
                .with_retry(true, None));
            }
            Err(TryPushError::Closed(_)) => {
                return Err(GapError::new(
                    ErrorCode::Cancelled,
                    "micro-batch coalescer is closed",
                ));
            }
        }

        rx.await.map_err(|_| {
            GapError::new(
                ErrorCode::Cancelled,
                "micro-batch worker terminated before completing request",
            )
        })?
    }
}

fn deliver_batch_results(
    replies: Vec<oneshot::Sender<Result<Value, GapError>>>,
    outcome: Result<Vec<Result<Value, GapError>>, GapError>,
    counters: &MicroBatchCounters,
) {
    let expected_len = replies.len();
    let saved = u64::try_from(expected_len.saturating_sub(1)).unwrap_or(0);
    counters.dispatched_batches.fetch_add(1, Ordering::AcqRel);
    counters
        .coalesced_calls_saved
        .fetch_add(saved, Ordering::AcqRel);

    match outcome {
        Ok(results) if results.len() == expected_len => {
            for (tx, item_res) in replies.into_iter().zip(results) {
                let _ = tx.send(item_res);
            }
        }
        Ok(results) => {
            let err = GapError::new(
                ErrorCode::BranchError,
                format!(
                    "micro-batch executor returned {} results for {} requests",
                    results.len(),
                    expected_len
                ),
            );
            for tx in replies {
                let _ = tx.send(Err(err.clone()));
            }
        }
        Err(batch_err) => {
            for tx in replies {
                let _ = tx.send(Err(batch_err.clone()));
            }
        }
    }
}

fn dispatch_bucket_chunks(
    key: &MicroBatchKey,
    bucket: &mut Vec<PendingMicroItem>,
    max_batch: usize,
    only_full_chunks: bool,
    executor: &Arc<dyn MicroBatchExecutor>,
    counters: &Arc<MicroBatchCounters>,
    in_flight: &Arc<Semaphore>,
) where
    Arc<dyn MicroBatchExecutor>: 'static,
{
    bucket.retain(|item| !item.reply.is_closed());
    while (!only_full_chunks && !bucket.is_empty()) || bucket.len() >= max_batch {
        let take = bucket.len().min(max_batch);
        let chunk: Vec<PendingMicroItem> = bucket.drain(..take).collect();
        let mut args = Vec::with_capacity(chunk.len());
        let mut replies = Vec::with_capacity(chunk.len());
        for item in chunk {
            if item.reply.is_closed() {
                continue;
            }
            args.push(item.arguments);
            replies.push(item.reply);
        }
        if replies.is_empty() {
            continue;
        }
        let Ok(permit) = Arc::clone(in_flight).try_acquire_owned() else {
            let err = GapError::new(
                ErrorCode::Overloaded,
                "micro-batch coalescer in-flight batch limit reached",
            )
            .with_retry(true, None);
            for tx in replies {
                let _ = tx.send(Err(err.clone()));
            }
            continue;
        };
        let exec = Arc::clone(executor);
        let cnt = Arc::clone(counters);
        let bucket_key = key.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let outcome = exec.execute_batch(&bucket_key, args).await;
            deliver_batch_results(replies, outcome, &cnt);
        });
    }
}

fn fold_drained(
    drained: &mut Vec<PendingMicroItem>,
    buckets: &mut HashMap<MicroBatchKey, Vec<PendingMicroItem>>,
) {
    for item in drained.drain(..) {
        if item.reply.is_closed() {
            continue;
        }
        buckets.entry(item.key.clone()).or_default().push(item);
    }
}

async fn run_worker(
    config: MicroBatchConfig,
    executor: Arc<dyn MicroBatchExecutor>,
    ring: Arc<MpscRing<PendingMicroItem>>,
    wake_notify: Arc<Notify>,
    counters: Arc<MicroBatchCounters>,
    cancel: CancellationToken,
) {
    let window = Duration::from_micros(config.window_us.max(1));
    let max_batch = config.max_batch.max(1);
    let drain_cap = ring.capacity().min(max_batch.saturating_mul(16).max(64));
    let in_flight = Arc::new(Semaphore::new(MAX_IN_FLIGHT_MICRO_BATCHES));
    let mut drained = Vec::with_capacity(drain_cap);
    let mut buckets: HashMap<MicroBatchKey, Vec<PendingMicroItem>> = HashMap::new();

    loop {
        drained.clear();
        if ring.drain_batch(&mut drained, drain_cap) == 0 {
            if cancel.is_cancelled() || ring.is_closed() {
                break;
            }
            let notified = wake_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if ring.drain_batch(&mut drained, drain_cap) == 0 {
                if cancel.is_cancelled() || ring.is_closed() {
                    break;
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = &mut notified => {}
                }
                continue;
            }
        }

        let deadline = TokioInstant::now() + window;
        fold_drained(&mut drained, &mut buckets);

        loop {
            buckets.retain(|key, bucket| {
                if bucket.len() >= max_batch {
                    dispatch_bucket_chunks(
                        key, bucket, max_batch, true, &executor, &counters, &in_flight,
                    );
                }
                !bucket.is_empty()
            });
            if buckets.is_empty() || cancel.is_cancelled() || ring.is_closed() {
                break;
            }
            if TokioInstant::now() >= deadline {
                break;
            }

            if ring.drain_batch(&mut drained, drain_cap) > 0 {
                fold_drained(&mut drained, &mut buckets);
                continue;
            }

            let notified = wake_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if ring.drain_batch(&mut drained, drain_cap) > 0 {
                fold_drained(&mut drained, &mut buckets);
                continue;
            }

            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = sleep_until(deadline) => break,
                () = &mut notified => {}
            }
        }

        if cancel.is_cancelled() || ring.is_closed() {
            break;
        }

        // Sweep any items pushed right as the coalescing window elapsed before flushing buckets.
        let mut buffered: usize = buckets.values().map(Vec::len).sum();
        while buffered < ring.capacity() {
            let n = ring.drain_batch(&mut drained, drain_cap);
            if n == 0 {
                break;
            }
            buffered = buffered.saturating_add(n);
            fold_drained(&mut drained, &mut buckets);
        }

        for (key, mut bucket) in buckets.drain() {
            dispatch_bucket_chunks(
                &key,
                &mut bucket,
                max_batch,
                false,
                &executor,
                &counters,
                &in_flight,
            );
        }
    }

    // Fail closed any un-dispatched items when cancelled/closed so callers never hang.
    let cancel_err = GapError::new(ErrorCode::Cancelled, "micro-batch coalescer closed");
    for (_, bucket) in buckets.drain() {
        for item in bucket {
            let _ = item.reply.send(Err(cancel_err.clone()));
        }
    }
    while ring.drain_batch(&mut drained, drain_cap) > 0 {
        for item in drained.drain(..) {
            let _ = item.reply.send(Err(cancel_err.clone()));
        }
    }
}
