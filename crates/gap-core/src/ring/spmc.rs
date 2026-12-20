//! Broadcast SPMC Disruptor ring buffer with sequence-tagged slots and lag detection (`RUN-100`, `RUN-104`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use arc_swap::ArcSwapOption;
use crossbeam_utils::CachePadded;
use thiserror::Error;

use super::mpsc::RingConfigError;
use super::wait::ParkSignal;

/// Receive error from an [`SpmcSubscriber`] (`RUN-104`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RecvError {
    /// Producer lapped this subscriber by `missed` events; cursor fast-forwarded to live window.
    #[error("subscription ring lagged by {missed} events")]
    Lagged {
        /// Number of skipped events that exceeded ring capacity.
        missed: u64,
    },
    /// Broadcast ring has been closed and all remaining in-window events were drained.
    #[error("subscription ring closed")]
    Closed,
}

#[derive(Debug)]
struct SpmcEntry<T> {
    seq: u64,
    value: Arc<T>,
}

struct PublishGuard<'a>(&'a AtomicBool);

impl Drop for PublishGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Broadcast Disruptor ring supporting safe concurrent `publish` calls and wait-free multi-consumer
/// readers (`RUN-100`, `RUN-104`).
///
/// Each slot holds `Arc<SpmcEntry<T>>` pairing sequence number + payload immutably inside one
/// `ArcSwapOption`, eliminating any sequence-vs-payload tear across ARM64/x86_64 memory models.
/// Slow subscribers never stall the producer or fast subscribers; instead `try_recv_batch`
/// surfaces [`RecvError::Lagged`] with exact missed count.
#[derive(Debug)]
pub struct SpmcBroadcastRing<T> {
    slots: Box<[ArcSwapOption<SpmcEntry<T>>]>,
    mask: u64,
    capacity: usize,
    tail: CachePadded<AtomicU64>,
    publishing: CachePadded<AtomicBool>,
    closed: AtomicBool,
    signal: ParkSignal,
}

impl<T> SpmcBroadcastRing<T> {
    /// Creates a new [`SpmcBroadcastRing`] with power-of-two `capacity >= 2`.
    ///
    /// # Errors
    ///
    /// Returns [`RingConfigError`] if `capacity < 2` or `!capacity.is_power_of_two()`.
    pub fn with_capacity(capacity: usize) -> Result<Self, RingConfigError> {
        if capacity < 2 || !capacity.is_power_of_two() {
            return Err(RingConfigError { capacity });
        }
        let slots: Vec<ArcSwapOption<SpmcEntry<T>>> = (0..capacity)
            .map(|_| ArcSwapOption::const_empty())
            .collect();
        Ok(Self {
            slots: slots.into_boxed_slice(),
            mask: (capacity - 1) as u64,
            capacity,
            tail: CachePadded::new(AtomicU64::new(0)),
            publishing: CachePadded::new(AtomicBool::new(false)),
            closed: AtomicBool::new(false),
            signal: ParkSignal::new(),
        })
    }

    /// Fixed ring capacity (always a power of two `>= 2`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Total events published so far (`tail`).
    #[must_use]
    pub fn published_count(&self) -> u64 {
        self.tail.load(Ordering::Acquire)
    }

    /// Returns `true` if `close()` was called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Closes the ring and wakes waiting subscribers.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.signal.notify_all();
    }

    /// Publishes an event (`Arc<T>`) to slot `seq & mask`, returning the assigned zero-based
    /// sequence number.
    ///
    /// Serializes concurrent `publish(&Arc<Self>, ...)` callers via a lightweight atomic claim flag
    /// (zero mutex, zero blocking of readers) so concurrent publishers cannot overwrite or duplicate
    /// sequence numbers, and readers only observe completely written slots.
    pub fn publish(self: &Arc<Self>, value: Arc<T>) -> u64 {
        let mut spin = 0u32;
        while self
            .publishing
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin = spin.saturating_add(1);
            if spin <= 32 {
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
        let guard = PublishGuard(&self.publishing);
        let seq = self.tail.load(Ordering::Relaxed);
        let entry = Arc::new(SpmcEntry { seq, value });
        self.slots[(seq & self.mask) as usize].store(Some(entry));
        self.tail.store(seq.wrapping_add(1), Ordering::Release);
        drop(guard);
        self.signal.notify_all();
        seq
    }

    /// Creates a new [`SpmcSubscriber`] starting from the current tail (future events only).
    #[must_use]
    pub fn subscribe(self: &Arc<Self>) -> SpmcSubscriber<T> {
        let cursor = self.tail.load(Ordering::Acquire);
        SpmcSubscriber {
            ring: Arc::clone(self),
            cursor: CachePadded::new(AtomicU64::new(cursor)),
        }
    }

    /// Creates a new [`SpmcSubscriber`] positioned at the earliest still-retained sequence.
    #[must_use]
    pub fn subscribe_from_earliest(self: &Arc<Self>) -> SpmcSubscriber<T> {
        let tail = self.tail.load(Ordering::Acquire);
        let cursor = tail.saturating_sub(self.capacity as u64);
        SpmcSubscriber {
            ring: Arc::clone(self),
            cursor: CachePadded::new(AtomicU64::new(cursor)),
        }
    }

    /// Shared park notification signal for event waiters.
    #[must_use]
    pub fn signal(&self) -> &ParkSignal {
        &self.signal
    }
}

/// Independent lock-free reader cursor on [`SpmcBroadcastRing`] (`RUN-104`).
#[derive(Debug)]
pub struct SpmcSubscriber<T> {
    ring: Arc<SpmcBroadcastRing<T>>,
    cursor: CachePadded<AtomicU64>,
}

impl<T> SpmcSubscriber<T> {
    /// Current read cursor sequence.
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.cursor.load(Ordering::Acquire)
    }

    /// Receives up to `max` available items in one Smart Batching pass (`RUN-102`, `RUN-104`).
    ///
    /// # Errors
    ///
    /// Returns [`RecvError::Lagged`] (having already fast-forwarded the cursor to the oldest still
    /// available entry) if the producer overwrote unread slots, or [`RecvError::Closed`] when the
    /// ring is closed and no unread items remain.
    pub fn try_recv_batch(
        &mut self,
        out: &mut Vec<Arc<T>>,
        max: usize,
    ) -> Result<usize, RecvError> {
        let mut pos = self.cursor.load(Ordering::Relaxed);
        let tail = self.ring.tail.load(Ordering::Acquire);
        let cap = self.ring.capacity as u64;

        if tail <= pos {
            return if self.ring.is_closed() {
                Err(RecvError::Closed)
            } else {
                Ok(0)
            };
        }

        let backlog = tail.saturating_sub(pos);
        if backlog > cap {
            let live_start = tail.saturating_sub(cap);
            let missed = live_start.saturating_sub(pos);
            self.cursor.store(live_start, Ordering::Release);
            return Err(RecvError::Lagged { missed });
        }

        let limit = max.min(usize::try_from(backlog).unwrap_or(max));
        let mut count = 0usize;
        while count < limit {
            let guard = self.ring.slots[(pos & self.ring.mask) as usize].load();
            let Some(entry) = guard.as_ref() else {
                break;
            };
            if entry.seq == pos {
                out.push(Arc::clone(&entry.value));
                pos = pos.wrapping_add(1);
                count += 1;
            } else if entry.seq > pos {
                // Producer overwrote this slot while reading: snap to oldest retained entry.
                let new_tail = self.ring.tail.load(Ordering::Acquire);
                let live_start = new_tail.saturating_sub(cap).max(entry.seq);
                let missed = live_start.saturating_sub(pos);
                self.cursor.store(live_start, Ordering::Release);
                if count > 0 {
                    // Return what was cleanly collected first; next call will observe Lagged if still behind.
                    break;
                }
                return Err(RecvError::Lagged {
                    missed: missed.max(1),
                });
            } else {
                break;
            }
        }
        self.cursor.store(pos, Ordering::Release);
        Ok(count)
    }

    /// Receives a single next event without blocking (`RUN-104`).
    ///
    /// # Errors
    ///
    /// Returns [`RecvError::Lagged`] or [`RecvError::Closed`] identically to `try_recv_batch`.
    pub fn try_recv(&mut self) -> Result<Option<Arc<T>>, RecvError> {
        let mut buf = Vec::with_capacity(1);
        match self.try_recv_batch(&mut buf, 1)? {
            0 => Ok(None),
            _ => Ok(buf.pop()),
        }
    }

    /// Returns the parent ring's notification signal.
    #[must_use]
    pub fn signal(&self) -> &ParkSignal {
        self.ring.signal()
    }
}

impl<T> Drop for SpmcBroadcastRing<T> {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        for slot in &self.slots {
            let _ = slot.swap(None);
        }
    }
}
