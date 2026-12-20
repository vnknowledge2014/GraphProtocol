//! Resilient discovery-plane embedder wrapper with bounded LRU+TTL query cache, bounded FIFO
//! concurrency semaphore, wall-clock timeout preemption, and rolling failure circuit breaker
//! (`RTE-009`, `INV-17`, `WP-M13-02`).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use gap_core::clock::{Clock, SystemClock};
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::TenantId;
use gap_core::traits::{BoxFuture, Embedder};

use crate::{normalize_query_text, tenant_model_query_key};

/// Default maximum cached query embeddings (`RTE-009`).
pub const DEFAULT_CACHE_ENTRIES: usize = 4_096;
/// Default query cache TTL (`10 minutes`, `RTE-009`).
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(600);
/// Default maximum concurrent discovery embedding calls (`RTE-009`).
pub const DEFAULT_MAX_CONCURRENCY: usize = 4;
/// Default discovery embedding timeout budget (`150 ms`, `RTE-009`).
pub const DEFAULT_DISCOVERY_TIMEOUT: Duration = Duration::from_millis(150);
/// Default rolling failure-rate observation window (`60 s`, `RTE-009`).
pub const DEFAULT_BREAKER_WINDOW: Duration = Duration::from_secs(60);
/// Default minimum completed attempts in window before tripping the circuit (`5`, `RTE-009`).
pub const DEFAULT_BREAKER_MIN_ATTEMPTS: usize = 5;
/// Default rolling failure-rate threshold strictly exceeded to trip open (`> 20%`, `RTE-009`).
pub const DEFAULT_BREAKER_FAILURE_RATE: f32 = 0.20;
/// Default open-circuit cooldown duration (`60 s`, `RTE-009`).
pub const DEFAULT_BREAKER_COOLDOWN: Duration = Duration::from_secs(60);

/// Configuration governing [`CachedResilientEmbedder`] (`RTE-009`, `INV-17`).
#[derive(Debug, Clone, PartialEq)]
pub struct ResilientEmbedderConfig {
    /// Maximum cached normalized query embeddings (`0` disables caching).
    pub cache_entries: usize,
    /// Time-to-live for cached query embeddings (`Duration::ZERO` disables caching).
    pub cache_ttl: Duration,
    /// Maximum concurrent in-flight calls to the wrapped [`Embedder`] (`>= 1`).
    pub max_concurrency: usize,
    /// Maximum queued callers waiting for a concurrency slot (`None` => `2 * max_concurrency`).
    pub max_queue_depth: Option<usize>,
    /// Per-call wall-clock timeout budget during discovery (`RTE-009`).
    pub discovery_timeout: Duration,
    /// Rolling window for failure-rate calculation (`60s` default).
    pub breaker_window: Duration,
    /// Minimum attempts in `breaker_window` required before evaluating failure rate (`5` default).
    pub breaker_min_attempts: usize,
    /// Strict failure-rate threshold (`> 0.20` default) that trips the circuit open.
    pub breaker_failure_rate: f32,
    /// Cooldown duration while circuit stays open (`60s` default).
    pub breaker_cooldown: Duration,
}

impl Default for ResilientEmbedderConfig {
    fn default() -> Self {
        Self {
            cache_entries: DEFAULT_CACHE_ENTRIES,
            cache_ttl: DEFAULT_CACHE_TTL,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            max_queue_depth: None,
            discovery_timeout: DEFAULT_DISCOVERY_TIMEOUT,
            breaker_window: DEFAULT_BREAKER_WINDOW,
            breaker_min_attempts: DEFAULT_BREAKER_MIN_ATTEMPTS,
            breaker_failure_rate: DEFAULT_BREAKER_FAILURE_RATE,
            breaker_cooldown: DEFAULT_BREAKER_COOLDOWN,
        }
    }
}

/// Runtime telemetry snapshot exported by [`CachedResilientEmbedder::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResilientEmbedderStats {
    /// Total normalized query cache hits.
    pub cache_hits: u64,
    /// Total normalized query cache misses.
    pub cache_misses: u64,
    /// Total calls fast-failed in O(1) while the circuit breaker was open.
    pub breaker_rejects: u64,
    /// Total calls failed due to exceeding `discovery_timeout`.
    pub timeout_failures: u64,
    /// Total calls failed due to inner backend errors or invalid vectors.
    pub backend_failures: u64,
    /// Whether the circuit breaker is currently open at the current clock instant.
    pub circuit_open: bool,
}

#[derive(Debug, Clone)]
struct CachedVector {
    vector: Vec<f32>,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct ResilientState {
    cache: HashMap<String, CachedVector>,
    lru_order: VecDeque<String>,
    recent_outcomes: VecDeque<(Instant, bool)>,
    open_until: Option<Instant>,
    cache_hits: u64,
    cache_misses: u64,
    breaker_rejects: u64,
    timeout_failures: u64,
    backend_failures: u64,
}

/// Discovery-plane [`Embedder`] wrapper enforcing LRU+TTL query caching, bounded concurrency,
/// timeout preemption, and rolling failure circuit breaking (`RTE-009`, `INV-17`).
pub struct CachedResilientEmbedder {
    inner: Arc<dyn Embedder>,
    config: ResilientEmbedderConfig,
    clock: Arc<dyn Clock>,
    semaphore: BoundedSemaphore,
    state: Mutex<ResilientState>,
}

impl fmt::Debug for CachedResilientEmbedder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedResilientEmbedder")
            .field("model_id", &self.inner.model_id())
            .field("dimension", &self.inner.dimension())
            .field("config", &self.config)
            .field("in_flight", &self.semaphore.in_flight())
            .finish()
    }
}

impl CachedResilientEmbedder {
    /// Wraps `inner` using [`SystemClock`] and `config`.
    #[must_use]
    pub fn new(inner: Arc<dyn Embedder>, config: ResilientEmbedderConfig) -> Self {
        Self::with_clock(inner, config, Arc::new(SystemClock))
    }

    /// Wraps `inner` using an explicit [`Clock`] for deterministic TTL & breaker tests.
    #[must_use]
    pub fn with_clock(
        inner: Arc<dyn Embedder>,
        config: ResilientEmbedderConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let max_permits = config.max_concurrency.max(1);
        let max_waiters = config
            .max_queue_depth
            .unwrap_or_else(|| max_permits.saturating_mul(2));
        Self {
            inner,
            semaphore: BoundedSemaphore::new(max_permits, max_waiters),
            config,
            clock,
            state: Mutex::new(ResilientState::default()),
        }
    }

    /// Borrows the wrapped [`Embedder`].
    #[must_use]
    pub const fn inner(&self) -> &Arc<dyn Embedder> {
        &self.inner
    }

    /// Borrows the active [`ResilientEmbedderConfig`].
    #[must_use]
    pub const fn config(&self) -> &ResilientEmbedderConfig {
        &self.config
    }

    /// Returns a point-in-time [`ResilientEmbedderStats`] snapshot.
    #[must_use]
    pub fn stats(&self) -> ResilientEmbedderStats {
        let now = self.clock.now_instant();
        let st = self.lock_state();
        ResilientEmbedderStats {
            cache_hits: st.cache_hits,
            cache_misses: st.cache_misses,
            breaker_rejects: st.breaker_rejects,
            timeout_failures: st.timeout_failures,
            backend_failures: st.backend_failures,
            circuit_open: st.open_until.is_some_and(|until| now < until),
        }
    }

    /// Returns `true` when the rolling failure circuit breaker is currently open (`RTE-009`).
    #[must_use]
    pub fn is_circuit_open(&self) -> bool {
        let now = self.clock.now_instant();
        self.lock_state()
            .open_until
            .is_some_and(|until| now < until)
    }

    fn lock_state(&self) -> MutexGuard<'_, ResilientState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn check_breaker_open(&self, now: Instant) -> GapResult<()> {
        let mut st = self.lock_state();
        if let Some(until) = st.open_until {
            if now < until {
                st.breaker_rejects = st.breaker_rejects.saturating_add(1);
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    "embedding circuit breaker open; degrading to BM25 (RTE-009)",
                ));
            }
            st.open_until = None;
            st.recent_outcomes.clear();
        }
        Ok(())
    }

    fn record_outcome(&self, now: Instant, ok: bool, is_timeout: bool) {
        let mut st = self.lock_state();
        if !ok {
            if is_timeout {
                st.timeout_failures = st.timeout_failures.saturating_add(1);
            } else {
                st.backend_failures = st.backend_failures.saturating_add(1);
            }
        }
        st.recent_outcomes.push_back((now, ok));
        let window = self.config.breaker_window;
        while let Some(&(ts, _)) = st.recent_outcomes.front() {
            if now.saturating_duration_since(ts) > window {
                st.recent_outcomes.pop_front();
            } else {
                break;
            }
        }
        let total = st.recent_outcomes.len();
        if total >= self.config.breaker_min_attempts.max(1) {
            let failures = st.recent_outcomes.iter().filter(|&&(_, s)| !s).count();
            let rate = (failures as f32) / (total as f32);
            if rate > self.config.breaker_failure_rate {
                st.open_until = now.checked_add(self.config.breaker_cooldown);
            }
        }
    }

    fn validate_vectors(&self, vectors: &[Vec<f32>], expected_count: usize) -> GapResult<()> {
        if vectors.len() != expected_count {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!(
                    "embedder returned {} vectors for {expected_count} inputs",
                    vectors.len()
                ),
            ));
        }
        let expected_dim = self.inner.dimension();
        for vec in vectors {
            if vec.len() != expected_dim || !vec.iter().all(|v| v.is_finite()) {
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!(
                        "embedder returned invalid or non-finite vector (expected dim {expected_dim}, got {})",
                        vec.len()
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Query-embedding entry point scoped to the default tenant, backed by LRU+TTL cache,
    /// concurrency semaphore, timeout preemption, and rolling failure breaker (`RTE-009`, `INV-17`).
    pub fn embed_queries_cached<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move {
            let default_tenant = TenantId::default_tenant();
            self.embed_queries_cached_for_tenant(&default_tenant, queries)
                .await
        })
    }

    /// Tenant-isolated query-embedding entry point backed by LRU+TTL cache, concurrency semaphore,
    /// timeout preemption, and rolling failure breaker (`RTE-009`, `INV-09`, `INV-17`).
    pub fn embed_queries_cached_for_tenant<'a>(
        &'a self,
        tenant: &'a TenantId,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move {
            if queries.is_empty() {
                return Ok(Vec::new());
            }
            let started = self.clock.now_instant();
            self.check_breaker_open(started)?;

            let cache_enabled = self.config.cache_entries > 0 && !self.config.cache_ttl.is_zero();
            let model_id = self.inner.model_id();

            let mut results: Vec<Option<Vec<f32>>> = vec![None; queries.len()];
            let mut missed_indices: Vec<usize> = Vec::new();
            let mut missed_keys: Vec<String> = Vec::new();
            let mut missed_texts: Vec<&'a str> = Vec::new();

            if cache_enabled {
                let mut st = self.lock_state();
                for (idx, &q) in queries.iter().enumerate() {
                    let key = tenant_model_query_key(tenant, model_id, &normalize_query_text(q));
                    if let Some(entry) = st.cache.get(&key).cloned() {
                        if started < entry.expires_at {
                            st.cache_hits = st.cache_hits.saturating_add(1);
                            touch_lru(&mut st.lru_order, &key);
                            results[idx] = Some(entry.vector);
                            continue;
                        }
                        st.cache.remove(&key);
                        remove_lru(&mut st.lru_order, &key);
                    }
                    st.cache_misses = st.cache_misses.saturating_add(1);
                    missed_indices.push(idx);
                    missed_keys.push(key);
                    missed_texts.push(q);
                }
            } else {
                for (idx, &q) in queries.iter().enumerate() {
                    missed_indices.push(idx);
                    missed_texts.push(q);
                }
            }

            if missed_texts.is_empty() {
                return results
                    .into_iter()
                    .map(|slot| {
                        slot.ok_or_else(|| {
                            GapError::new(
                                ErrorCode::Internal,
                                "unexpected missing cached query embedding slot",
                            )
                        })
                    })
                    .collect();
            }

            let timeout_budget = self.config.discovery_timeout.max(Duration::from_millis(1));
            let _permit = match self.semaphore.acquire().await {
                Ok(p) => p,
                Err(err) => {
                    self.record_outcome(self.clock.now_instant(), false, false);
                    return Err(err);
                }
            };

            let after_queue = self.clock.now_instant().saturating_duration_since(started);
            if after_queue >= timeout_budget {
                self.record_outcome(self.clock.now_instant(), false, true);
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    "embedding queue wait exceeded discovery timeout (RTE-009)",
                ));
            }
            let remaining = timeout_budget.saturating_sub(after_queue);

            let inner_fut = self.inner.embed_queries(&missed_texts);
            let outcome = run_with_timeout(inner_fut, remaining, Arc::clone(&self.clock)).await;

            let computed = match outcome {
                Err(TimeoutElapsed) => {
                    self.record_outcome(self.clock.now_instant(), false, true);
                    return Err(GapError::new(
                        ErrorCode::DiscoveryDegraded,
                        format!(
                            "embedding query timed out after {}ms (RTE-009)",
                            timeout_budget.as_millis()
                        ),
                    ));
                }
                Ok(Err(err)) => {
                    self.record_outcome(self.clock.now_instant(), false, false);
                    return Err(err);
                }
                Ok(Ok(vecs)) => {
                    let finished = self.clock.now_instant();
                    if finished.saturating_duration_since(started) > timeout_budget {
                        self.record_outcome(finished, false, true);
                        return Err(GapError::new(
                            ErrorCode::DiscoveryDegraded,
                            format!(
                                "embedding query exceeded {}ms timeout budget (RTE-009)",
                                timeout_budget.as_millis()
                            ),
                        ));
                    }
                    if let Err(err) = self.validate_vectors(&vecs, missed_texts.len()) {
                        self.record_outcome(finished, false, false);
                        return Err(err);
                    }
                    self.record_outcome(finished, true, false);
                    vecs
                }
            };

            if cache_enabled {
                let now = self.clock.now_instant();
                let expires_at = now.checked_add(self.config.cache_ttl).unwrap_or(now);
                let mut st = self.lock_state();
                for (key, vec) in missed_keys.into_iter().zip(computed.iter()) {
                    insert_lru_entry(
                        &mut st,
                        key,
                        CachedVector {
                            vector: vec.clone(),
                            expires_at,
                        },
                        self.config.cache_entries,
                    );
                }
            }

            for (idx, vec) in missed_indices.into_iter().zip(computed) {
                results[idx] = Some(vec);
            }

            results
                .into_iter()
                .map(|slot| {
                    slot.ok_or_else(|| {
                        GapError::new(
                            ErrorCode::Internal,
                            "unexpected missing computed query embedding slot",
                        )
                    })
                })
                .collect()
        })
    }
}

impl Embedder for CachedResilientEmbedder {
    fn model_id(&self) -> &str {
        self.inner.model_id()
    }

    fn dimension(&self) -> usize {
        self.inner.dimension()
    }

    fn embed<'a>(&'a self, texts: &'a [&'a str]) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move {
            if texts.is_empty() {
                return Ok(Vec::new());
            }
            let started = self.clock.now_instant();
            self.check_breaker_open(started)?;

            let timeout_budget = self.config.discovery_timeout.max(Duration::from_millis(1));
            let _permit = match self.semaphore.acquire().await {
                Ok(p) => p,
                Err(err) => {
                    self.record_outcome(self.clock.now_instant(), false, false);
                    return Err(err);
                }
            };

            let after_queue = self.clock.now_instant().saturating_duration_since(started);
            if after_queue >= timeout_budget {
                self.record_outcome(self.clock.now_instant(), false, true);
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    "embedding queue wait exceeded timeout budget",
                ));
            }
            let remaining = timeout_budget.saturating_sub(after_queue);
            let outcome =
                run_with_timeout(self.inner.embed(texts), remaining, Arc::clone(&self.clock)).await;

            match outcome {
                Err(TimeoutElapsed) => {
                    self.record_outcome(self.clock.now_instant(), false, true);
                    Err(GapError::new(
                        ErrorCode::DiscoveryDegraded,
                        format!(
                            "embedding call timed out after {}ms",
                            timeout_budget.as_millis()
                        ),
                    ))
                }
                Ok(Err(err)) => {
                    self.record_outcome(self.clock.now_instant(), false, false);
                    Err(err)
                }
                Ok(Ok(vecs)) => {
                    let finished = self.clock.now_instant();
                    if finished.saturating_duration_since(started) > timeout_budget {
                        self.record_outcome(finished, false, true);
                        return Err(GapError::new(
                            ErrorCode::DiscoveryDegraded,
                            format!(
                                "embedding call exceeded {}ms timeout budget",
                                timeout_budget.as_millis()
                            ),
                        ));
                    }
                    if let Err(err) = self.validate_vectors(&vecs, texts.len()) {
                        self.record_outcome(finished, false, false);
                        return Err(err);
                    }
                    self.record_outcome(finished, true, false);
                    Ok(vecs)
                }
            }
        })
    }

    fn embed_queries<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.embed_queries_cached(queries)
    }
}

fn touch_lru(order: &mut VecDeque<String>, key: &str) {
    if let Some(pos) = order.iter().position(|k| k == key) {
        order.remove(pos);
    }
    order.push_back(key.to_owned());
}

fn remove_lru(order: &mut VecDeque<String>, key: &str) {
    if let Some(pos) = order.iter().position(|k| k == key) {
        order.remove(pos);
    }
}

fn insert_lru_entry(st: &mut ResilientState, key: String, value: CachedVector, max_entries: usize) {
    if st.cache.contains_key(&key) {
        remove_lru(&mut st.lru_order, &key);
    } else {
        while st.cache.len() >= max_entries {
            if let Some(oldest) = st.lru_order.pop_front() {
                st.cache.remove(&oldest);
            } else {
                break;
            }
        }
    }
    st.cache.insert(key.clone(), value);
    st.lru_order.push_back(key);
}

// ---------------------------------------------------------------------------
// Pure-std cancel-safe bounded FIFO semaphore
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Waiter {
    id: u64,
    waker: Option<Waker>,
    granted: bool,
}

#[derive(Debug, Default)]
struct SemaphoreState {
    in_flight: usize,
    next_id: u64,
    waiters: VecDeque<Waiter>,
}

#[derive(Debug)]
struct BoundedSemaphore {
    max_permits: usize,
    max_waiters: usize,
    state: Mutex<SemaphoreState>,
}

impl BoundedSemaphore {
    fn new(max_permits: usize, max_waiters: usize) -> Self {
        Self {
            max_permits: max_permits.max(1),
            max_waiters,
            state: Mutex::new(SemaphoreState::default()),
        }
    }

    fn in_flight(&self) -> usize {
        self.lock_state().in_flight
    }

    fn acquire(&self) -> AcquireFuture<'_> {
        AcquireFuture {
            sem: self,
            waiter_id: None,
            completed: false,
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, SemaphoreState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn release_slot(&self) {
        let mut st = self.lock_state();
        let wake = Self::release_slot_locked(&mut st);
        drop(st);
        if let Some(waker) = wake {
            waker.wake();
        }
    }

    fn release_slot_locked(st: &mut SemaphoreState) -> Option<Waker> {
        if let Some(waiter) = st.waiters.iter_mut().find(|w| !w.granted) {
            waiter.granted = true;
            return waiter.waker.take();
        }
        st.in_flight = st.in_flight.saturating_sub(1);
        None
    }
}

struct SemaphorePermit<'a> {
    sem: &'a BoundedSemaphore,
}

impl Drop for SemaphorePermit<'_> {
    fn drop(&mut self) {
        self.sem.release_slot();
    }
}

struct AcquireFuture<'a> {
    sem: &'a BoundedSemaphore,
    waiter_id: Option<u64>,
    completed: bool,
}

impl<'a> Future for AcquireFuture<'a> {
    type Output = GapResult<SemaphorePermit<'a>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.completed {
            return Poll::Ready(Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                "embedding semaphore polled after completion",
            )));
        }

        let mut st = self.sem.lock_state();
        if let Some(wid) = self.waiter_id {
            if let Some(pos) = st.waiters.iter().position(|w| w.id == wid) {
                if st.waiters[pos].granted {
                    st.waiters.remove(pos);
                    drop(st);
                    self.waiter_id = None;
                    self.completed = true;
                    return Poll::Ready(Ok(SemaphorePermit { sem: self.sem }));
                }
                st.waiters[pos].waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            drop(st);
            self.waiter_id = None;
            self.completed = true;
            return Poll::Ready(Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                "embedding semaphore waiter missing",
            )));
        }

        let has_ungranted = st.waiters.iter().any(|w| !w.granted);
        if st.in_flight < self.sem.max_permits && !has_ungranted {
            st.in_flight += 1;
            drop(st);
            self.completed = true;
            return Poll::Ready(Ok(SemaphorePermit { sem: self.sem }));
        }

        let ungranted = st.waiters.iter().filter(|w| !w.granted).count();
        if ungranted >= self.sem.max_waiters {
            drop(st);
            self.completed = true;
            return Poll::Ready(Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                "embedding concurrency queue depth exceeded (RTE-009)",
            )));
        }

        let wid = st.next_id;
        st.next_id = st.next_id.wrapping_add(1);
        st.waiters.push_back(Waiter {
            id: wid,
            waker: Some(cx.waker().clone()),
            granted: false,
        });
        drop(st);
        self.waiter_id = Some(wid);
        Poll::Pending
    }
}

impl Drop for AcquireFuture<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let Some(wid) = self.waiter_id.take() else {
            return;
        };
        let mut st = self.sem.lock_state();
        let wake = st
            .waiters
            .iter()
            .position(|w| w.id == wid)
            .and_then(|pos| st.waiters.remove(pos))
            .filter(|removed| removed.granted)
            .and_then(|_| BoundedSemaphore::release_slot_locked(&mut st));
        drop(st);
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

// ---------------------------------------------------------------------------
// Pure-std runtime-agnostic async timeout backed by a single lazy Condvar timer thread
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct TimeoutElapsed;

#[derive(Default)]
struct TimerWheelState {
    next_id: u64,
    deadlines: BinaryHeap<Reverse<(Instant, u64)>>,
    wakers: HashMap<u64, Waker>,
}

struct TimerWheel {
    state: Mutex<TimerWheelState>,
    condvar: Condvar,
}

impl TimerWheel {
    fn global() -> &'static Arc<Self> {
        static WHEEL: OnceLock<Arc<TimerWheel>> = OnceLock::new();
        WHEEL.get_or_init(|| {
            let wheel = Arc::new(Self {
                state: Mutex::new(TimerWheelState::default()),
                condvar: Condvar::new(),
            });
            let bg = Arc::clone(&wheel);
            let _ = std::thread::Builder::new()
                .name("gap-models-timer".to_owned())
                .spawn(move || bg.run_loop());
            wheel
        })
    }

    fn register(&self, deadline: Instant, existing_id: Option<u64>, waker: Waker) -> u64 {
        let mut st = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let id = match existing_id {
            Some(id) => id,
            None => {
                let id = st.next_id;
                st.next_id = st.next_id.wrapping_add(1);
                st.deadlines.push(Reverse((deadline, id)));
                id
            }
        };
        st.wakers.insert(id, waker);
        self.condvar.notify_one();
        id
    }

    fn cancel(&self, id: u64) {
        let mut st = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        st.wakers.remove(&id);
        let max_stale = st.wakers.len().saturating_mul(2).max(64);
        if st.deadlines.len() > max_stale {
            let live = st
                .wakers
                .keys()
                .copied()
                .collect::<std::collections::HashSet<u64>>();
            st.deadlines.retain(|entry| live.contains(&entry.0.1));
        }
    }

    fn run_loop(&self) {
        let mut st = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        loop {
            while let Some(&Reverse((when, id))) = st.deadlines.peek() {
                if !st.wakers.contains_key(&id) {
                    st.deadlines.pop();
                    continue;
                }
                let now = Instant::now();
                if now >= when {
                    st.deadlines.pop();
                    if let Some(waker) = st.wakers.remove(&id) {
                        drop(st);
                        waker.wake();
                        st = match self.state.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                    }
                } else {
                    let wait_for = when.saturating_duration_since(now);
                    st = match self.condvar.wait_timeout(st, wait_for) {
                        Ok((guard, _)) => guard,
                        Err(poisoned) => poisoned.into_inner().0,
                    };
                }
            }
            st = match self.condvar.wait(st) {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }
}

struct TimeoutFuture<'a, T> {
    inner: BoxFuture<'a, T>,
    real_deadline: Instant,
    clock_deadline: Instant,
    clock: Arc<dyn Clock>,
    timer_id: Option<u64>,
}

fn run_with_timeout<'a, T>(
    inner: BoxFuture<'a, T>,
    duration: Duration,
    clock: Arc<dyn Clock>,
) -> TimeoutFuture<'a, T> {
    let real_now = Instant::now();
    let clock_now = clock.now_instant();
    TimeoutFuture {
        inner,
        real_deadline: real_now.checked_add(duration).unwrap_or(real_now),
        clock_deadline: clock_now.checked_add(duration).unwrap_or(clock_now),
        clock,
        timer_id: None,
    }
}

impl<T> Future for TimeoutFuture<'_, T> {
    type Output = Result<T, TimeoutElapsed>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Poll::Ready(val) = self.inner.as_mut().poll(cx) {
            if let Some(id) = self.timer_id.take() {
                TimerWheel::global().cancel(id);
            }
            return Poll::Ready(Ok(val));
        }

        if Instant::now() >= self.real_deadline || self.clock.now_instant() >= self.clock_deadline {
            if let Some(id) = self.timer_id.take() {
                TimerWheel::global().cancel(id);
            }
            return Poll::Ready(Err(TimeoutElapsed));
        }

        let id =
            TimerWheel::global().register(self.real_deadline, self.timer_id, cx.waker().clone());
        self.timer_id = Some(id);
        Poll::Pending
    }
}

impl<T> Drop for TimeoutFuture<'_, T> {
    fn drop(&mut self) {
        if let Some(id) = self.timer_id.take() {
            TimerWheel::global().cancel(id);
        }
    }
}
