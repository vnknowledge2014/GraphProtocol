//! Bounded, cache-line-padded, 100%-safe-Rust lock-free MPSC ring buffer (`RUN-100`, `INV-02`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use crossbeam_utils::CachePadded;
use thiserror::Error;

use super::wait::{ParkSignal, WaitStrategy, Waiter};

/// Error constructing a ring buffer with invalid capacity (`RUN-100`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("ring buffer capacity `{capacity}` must be a power of two >= 2")]
pub struct RingConfigError {
    /// Rejected capacity value.
    pub capacity: usize,
}

/// Error returned by [`MpscRing::try_push`] (`RUN-100`).
#[derive(Debug, PartialEq, Eq, Error)]
pub enum TryPushError<T> {
    /// Ring buffer is full at this instant.
    #[error("ring buffer is full")]
    Full(T),
    /// Ring buffer has been closed.
    #[error("ring buffer is closed")]
    Closed(T),
}

impl<T> TryPushError<T> {
    /// Consumes the error and returns the un-enqueued value.
    #[must_use]
    pub fn into_inner(self) -> T {
        match self {
            Self::Full(v) | Self::Closed(v) => v,
        }
    }
}

/// Error returned by [`MpscRing::push_wait`].
#[derive(Debug, PartialEq, Eq, Error)]
pub enum PushWaitError<T> {
    /// Ring remained full until `timeout` expired.
    #[error("ring buffer push timed out while full")]
    TimedOut(T),
    /// Ring buffer was closed before capacity became available.
    #[error("ring buffer is closed")]
    Closed(T),
}

#[derive(Debug)]
struct MpscSlot<T> {
    sequence: CachePadded<AtomicU64>,
    value: ArcSwapOption<T>,
}

/// Multi-producer, single-consumer bounded lock-free ring buffer (`RUN-100`, `RUN-102`, `INV-02`).
///
/// Uses Vyukov-style per-slot sequence counters paired with `crossbeam_utils::CachePadded`
/// cursors and `arc_swap::ArcSwapOption` storage so zero `unsafe` code and zero blocking locks
/// exist on enqueue or dequeue hot paths.
#[derive(Debug)]
pub struct MpscRing<T> {
    slots: Box<[MpscSlot<T>]>,
    mask: u64,
    capacity: usize,
    enqueue_pos: CachePadded<AtomicU64>,
    dequeue_pos: CachePadded<AtomicU64>,
    closed: AtomicBool,
    consumer_signal: ParkSignal,
    producer_signal: ParkSignal,
}

impl<T> MpscRing<T> {
    /// Creates a new [`MpscRing`] with power-of-two `capacity >= 2`.
    ///
    /// # Errors
    ///
    /// Returns [`RingConfigError`] when `capacity < 2` or `!capacity.is_power_of_two()`.
    pub fn with_capacity(capacity: usize) -> Result<Self, RingConfigError> {
        if capacity < 2 || !capacity.is_power_of_two() {
            return Err(RingConfigError { capacity });
        }
        let slots: Vec<MpscSlot<T>> = (0..capacity)
            .map(|idx| MpscSlot {
                sequence: CachePadded::new(AtomicU64::new(idx as u64)),
                value: ArcSwapOption::const_empty(),
            })
            .collect();
        Ok(Self {
            slots: slots.into_boxed_slice(),
            mask: (capacity - 1) as u64,
            capacity,
            enqueue_pos: CachePadded::new(AtomicU64::new(0)),
            dequeue_pos: CachePadded::new(AtomicU64::new(0)),
            closed: AtomicBool::new(false),
            consumer_signal: ParkSignal::new(),
            producer_signal: ParkSignal::new(),
        })
    }

    /// Fixed ring capacity (always a power of two `>= 2`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Approximate number of buffered items (eventually consistent across concurrent threads).
    #[must_use]
    pub fn len_approx(&self) -> usize {
        let head = self.dequeue_pos.load(Ordering::Acquire);
        let tail = self.enqueue_pos.load(Ordering::Acquire);
        usize::try_from(tail.saturating_sub(head)).unwrap_or(self.capacity)
    }

    /// Returns `true` if `close()` has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Closes the ring and wakes any parked producers or consumer.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.consumer_signal.notify_all();
        self.producer_signal.notify_all();
    }

    /// Enqueues `value` without blocking, returning `Err(TryPushError::Full(value))` when full.
    ///
    /// # Errors
    ///
    /// Returns [`TryPushError::Full`] if the ring is full or [`TryPushError::Closed`] if closed.
    pub fn try_push(&self, value: T) -> Result<(), TryPushError<T>> {
        if self.is_closed() {
            return Err(TryPushError::Closed(value));
        }

        let mut pos = self.enqueue_pos.load(Ordering::Relaxed);
        loop {
            if self.is_closed() {
                return Err(TryPushError::Closed(value));
            }
            let slot = &self.slots[(pos & self.mask) as usize];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = (seq as i64).wrapping_sub(pos as i64);

            if diff == 0 {
                match self.enqueue_pos.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        slot.value.store(Some(Arc::new(value)));
                        slot.sequence.store(pos.wrapping_add(1), Ordering::Release);
                        self.consumer_signal.notify_one();
                        return Ok(());
                    }
                    Err(observed) => pos = observed,
                }
            } else if diff < 0 {
                return Err(TryPushError::Full(value));
            } else {
                pos = self.enqueue_pos.load(Ordering::Relaxed);
            }
        }
    }

    /// Pushes `value`, waiting according to `strategy` until capacity frees up or `timeout` elapses.
    ///
    /// # Errors
    ///
    /// Returns [`PushWaitError`] on timeout or ring closure.
    pub fn push_wait(
        &self,
        mut value: T,
        strategy: WaitStrategy,
        timeout: Option<Duration>,
    ) -> Result<(), PushWaitError<T>> {
        let deadline = timeout.and_then(|d| Instant::now().checked_add(d));
        let mut waiter = Waiter::new(strategy);
        loop {
            match self.try_push(value) {
                Ok(()) => return Ok(()),
                Err(TryPushError::Closed(v)) => return Err(PushWaitError::Closed(v)),
                Err(TryPushError::Full(v)) => value = v,
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                return Err(PushWaitError::TimedOut(value));
            }
            waiter.wait_step(&self.producer_signal, deadline, || {
                self.is_closed() || self.has_free_slot_hint()
            });
        }
    }

    /// Pops one item if ready at the head of the ring without blocking (`INV-02`).
    #[must_use]
    pub fn try_pop(&self) -> Option<T> {
        let mut pos = self.dequeue_pos.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[(pos & self.mask) as usize];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = (seq as i64).wrapping_sub(pos.wrapping_add(1) as i64);

            if diff == 0 {
                match self.dequeue_pos.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        let arc = slot.value.swap(None);
                        slot.sequence
                            .store(pos.wrapping_add(self.capacity as u64), Ordering::Release);
                        self.producer_signal.notify_all();
                        return arc.and_then(Arc::into_inner);
                    }
                    Err(observed) => pos = observed,
                }
            } else if diff < 0 {
                return None;
            } else {
                pos = self.dequeue_pos.load(Ordering::Relaxed);
            }
        }
    }

    /// Consumer Smart Batching (`RUN-102`): pops up to `max` consecutive ready items in one pass
    /// and notifies blocked producers once per batch.
    pub fn drain_batch(&self, out: &mut Vec<T>, max: usize) -> usize {
        if max == 0 {
            return 0;
        }
        let mut drained = 0usize;
        while drained < max {
            let Some(item) = self.try_pop() else {
                break;
            };
            out.push(item);
            drained += 1;
        }
        drained
    }

    /// Waits according to `strategy` until at least one item is popped or `timeout` / closure hits.
    #[must_use]
    pub fn pop_wait(&self, strategy: WaitStrategy, timeout: Option<Duration>) -> Option<T> {
        let deadline = timeout.and_then(|d| Instant::now().checked_add(d));
        let mut waiter = Waiter::new(strategy);
        loop {
            if let Some(item) = self.try_pop() {
                return Some(item);
            }
            if self.is_closed() && !self.has_ready_item_hint() {
                return None;
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                return self.try_pop();
            }
            waiter.wait_step(&self.consumer_signal, deadline, || {
                self.has_ready_item_hint() || self.is_closed()
            });
        }
    }

    /// Exposes the consumer notification signal for callers multiplexing multiple rings (`RUN-103`).
    #[must_use]
    pub fn consumer_signal(&self) -> &ParkSignal {
        &self.consumer_signal
    }

    /// Returns `true` when the next consumer slot sequence indicates a committed item is ready.
    #[must_use]
    pub fn has_ready_item_hint(&self) -> bool {
        let pos = self.dequeue_pos.load(Ordering::Acquire);
        let slot = &self.slots[(pos & self.mask) as usize];
        slot.sequence.load(Ordering::Acquire) == pos.wrapping_add(1)
    }

    fn has_free_slot_hint(&self) -> bool {
        let pos = self.enqueue_pos.load(Ordering::Acquire);
        let slot = &self.slots[(pos & self.mask) as usize];
        slot.sequence.load(Ordering::Acquire) == pos
    }
}

impl<T> Drop for MpscRing<T> {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        for slot in &self.slots {
            let _ = slot.value.swap(None);
        }
    }
}
