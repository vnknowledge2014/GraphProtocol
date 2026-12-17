//! Staged diamond sequence cursors and barriers (`RUN-102`, `INV-02`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crossbeam_utils::CachePadded;

use super::wait::{ParkSignal, WaitStrategy, Waiter};

/// Cache-line-padded monotonic sequence cursor shared across pipeline stages (`RUN-102`).
#[derive(Debug, Clone)]
pub struct SequenceCursor {
    seq: Arc<CachePadded<AtomicU64>>,
    signal: Arc<ParkSignal>,
}

impl Default for SequenceCursor {
    fn default() -> Self {
        Self::new(0)
    }
}

impl SequenceCursor {
    /// Creates a new [`SequenceCursor`] initialized at `initial`.
    #[must_use]
    pub fn new(initial: u64) -> Self {
        Self {
            seq: Arc::new(CachePadded::new(AtomicU64::new(initial))),
            signal: Arc::new(ParkSignal::new()),
        }
    }

    /// Reads the current published sequence (`Acquire`).
    #[must_use]
    pub fn get(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    /// Publishes a new monotonic sequence (`Release`) and notifies downstream barriers.
    pub fn publish(&self, next: u64) {
        self.seq.store(next, Ordering::Release);
        self.signal.notify_all();
    }

    /// Advances the cursor monotonically via `fetch_max` (`AcqRel`).
    pub fn advance_to(&self, next: u64) {
        let prev = self.seq.fetch_max(next, Ordering::AcqRel);
        if next > prev {
            self.signal.notify_all();
        }
    }

    /// Returns the shared notification signal attached to this cursor.
    #[must_use]
    pub fn signal(&self) -> &ParkSignal {
        &self.signal
    }
}

/// Barrier gating a downstream stage behind one or more upstream [`SequenceCursor`]s (`RUN-102`).
#[derive(Debug, Clone)]
pub struct SequenceBarrier {
    dependencies: Vec<SequenceCursor>,
    signal: Arc<ParkSignal>,
}

impl SequenceBarrier {
    /// Creates a [`SequenceBarrier`] tracking `dependencies`.
    #[must_use]
    pub fn new(dependencies: Vec<SequenceCursor>) -> Self {
        let signal = dependencies
            .first()
            .map_or_else(|| Arc::new(ParkSignal::new()), |c| Arc::clone(&c.signal));
        Self {
            dependencies,
            signal,
        }
    }

    /// Returns the minimum sequence published across all dependencies (`u64::MAX` when empty).
    #[must_use]
    pub fn minimum_sequence(&self) -> u64 {
        self.dependencies
            .iter()
            .map(SequenceCursor::get)
            .min()
            .unwrap_or(u64::MAX)
    }

    /// Waits until `minimum_sequence() >= target` or `timeout` expires, returning the observed
    /// minimum sequence on readiness or `None` on timeout (`RUN-101`, `RUN-102`).
    #[must_use]
    pub fn wait_for(
        &self,
        target: u64,
        strategy: WaitStrategy,
        timeout: Option<Duration>,
    ) -> Option<u64> {
        let current = self.minimum_sequence();
        if current >= target {
            return Some(current);
        }
        let deadline = timeout.map(|d| Instant::now() + d);
        let mut waiter = Waiter::new(strategy);
        loop {
            let cur = self.minimum_sequence();
            if cur >= target {
                return Some(cur);
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                return None;
            }
            waiter.wait_step(&self.signal, deadline, || self.minimum_sequence() >= target);
        }
    }
}
