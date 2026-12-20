//! Wait strategies and low-contention park/unpark notification (`RUN-101`, `INV-02`).

use std::sync::atomic::{AtomicUsize, Ordering, fence};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Configurable wait strategy for bounded lock-free ring buffers (`RUN-101`).
///
/// Defaults to [`WaitStrategy::Adaptive`] so local desktop apps (`Omni Music`, `InfiTrans`,
/// `Re-Arc`, `Colima-UI`) achieve sub-microsecond bursts without pinning CPU cores at 100%,
/// while server low-latency deployments can opt into [`WaitStrategy::Yield`] or
/// [`WaitStrategy::BusySpin`].
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WaitStrategy {
    /// Sleep immediately on an edge-triggered condition variable until signaled.
    Blocking,
    /// Brief CPU pause spin (`32` steps), brief yield (`8` steps), then bounded park (`Default`).
    #[default]
    Adaptive,
    /// Spin briefly then yield the OS thread slice (`std::thread::yield_now`).
    Yield,
    /// Pure CPU `spin_loop` busy-wait (lowest tail latency; opt-in only for pinned cores).
    BusySpin,
}

/// Low-overhead edge-triggered condition wakeup signal (`RUN-101`).
///
/// Uncontended producers execute a `SeqCst` StoreLoad fence and check an [`AtomicUsize`] waiter
/// count, acquiring the internal mutex only when at least one waiter is genuinely parked.
#[derive(Debug, Default)]
pub struct ParkSignal {
    waiters: AtomicUsize,
    lock: Mutex<()>,
    cv: Condvar,
}

struct WaiterGuard<'a>(&'a AtomicUsize);

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ParkSignal {
    /// Creates a new [`ParkSignal`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if at least one waiter is currently parked or preparing to park.
    #[must_use]
    pub fn has_waiters(&self) -> bool {
        self.waiters.load(Ordering::SeqCst) > 0
    }

    /// Wakes a single parked waiter if any waiter is active (`INV-02`: no lock when uncontended).
    pub fn notify_one(&self) {
        // StoreLoad barrier prevents lost wakeups between prior state publication and waiter check.
        fence(Ordering::SeqCst);
        if self.waiters.load(Ordering::SeqCst) > 0
            && let Ok(_guard) = self.lock.lock()
        {
            self.cv.notify_one();
        }
    }

    /// Wakes all parked waiters if any waiter is active.
    pub fn notify_all(&self) {
        // StoreLoad barrier prevents lost wakeups between prior state publication and waiter check.
        fence(Ordering::SeqCst);
        if self.waiters.load(Ordering::SeqCst) > 0
            && let Ok(_guard) = self.lock.lock()
        {
            self.cv.notify_all();
        }
    }

    /// Parks the caller for up to `max_wait` until signaled or `should_wake()` returns `true`.
    pub fn park_while(&self, max_wait: Duration, mut should_wake: impl FnMut() -> bool) {
        if should_wake() {
            return;
        }
        self.waiters.fetch_add(1, Ordering::SeqCst);
        let _waiter_guard = WaiterGuard(&self.waiters);
        if should_wake() {
            return;
        }
        if let Ok(guard) = self.lock.lock()
            && !should_wake()
        {
            let _ = self.cv.wait_timeout(guard, max_wait);
        }
    }
}

/// Stateful progressive backoff helper implementing [`WaitStrategy`] (`RUN-101`).
#[derive(Debug, Clone, Copy)]
pub struct Waiter {
    strategy: WaitStrategy,
    step: u32,
}

impl Waiter {
    const ADAPTIVE_SPIN_STEPS: u32 = 32;
    const ADAPTIVE_YIELD_STEPS: u32 = 40;
    const DEFAULT_PARK_SLICE: Duration = Duration::from_micros(200);

    /// Creates a new [`Waiter`] using `strategy`.
    #[must_use]
    pub const fn new(strategy: WaitStrategy) -> Self {
        Self { strategy, step: 0 }
    }

    /// Resets the progressive backoff step counter after observing progress.
    pub const fn reset(&mut self) {
        self.step = 0;
    }

    /// Executes one wait step without exceeding `deadline` if provided.
    pub fn wait_step(
        &mut self,
        signal: &ParkSignal,
        deadline: Option<Instant>,
        mut should_wake: impl FnMut() -> bool,
    ) {
        self.step = self.step.saturating_add(1);
        match self.strategy {
            WaitStrategy::BusySpin => {
                std::hint::spin_loop();
            }
            WaitStrategy::Yield => {
                if self.step <= 8 {
                    std::hint::spin_loop();
                } else {
                    std::thread::yield_now();
                }
            }
            WaitStrategy::Blocking => {
                let slice = remaining_slice(deadline, Self::DEFAULT_PARK_SLICE);
                if !slice.is_zero() {
                    signal.park_while(slice, should_wake);
                }
            }
            WaitStrategy::Adaptive => {
                if self.step <= Self::ADAPTIVE_SPIN_STEPS {
                    std::hint::spin_loop();
                } else if self.step <= Self::ADAPTIVE_YIELD_STEPS {
                    std::thread::yield_now();
                } else if !should_wake() {
                    let slice = remaining_slice(deadline, Self::DEFAULT_PARK_SLICE);
                    if !slice.is_zero() {
                        signal.park_while(slice, should_wake);
                    }
                }
            }
        }
    }
}

fn remaining_slice(deadline: Option<Instant>, cap: Duration) -> Duration {
    match deadline {
        Some(dl) => dl.saturating_duration_since(Instant::now()).min(cap),
        None => cap,
    }
}
