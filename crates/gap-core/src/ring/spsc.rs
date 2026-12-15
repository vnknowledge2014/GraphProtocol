//! Single-producer, single-consumer safe-Rust lock-free ring buffer (`RUN-100`, `INV-02`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use arc_swap::ArcSwapOption;
use crossbeam_utils::CachePadded;

use super::mpsc::{RingConfigError, TryPushError};
use super::wait::ParkSignal;

/// Cache-line-padded bounded single-producer, single-consumer lock-free ring buffer (`RUN-100`).
///
/// Specializes the 1P-1C case by avoiding enqueue-side CAS loops when used via `&self` or paired
/// endpoints while keeping 100% `#![forbid(unsafe_code)]`.
#[derive(Debug)]
pub struct SpscRing<T> {
    slots: Box<[ArcSwapOption<T>]>,
    mask: u64,
    capacity: usize,
    head: CachePadded<AtomicU64>,
    tail: CachePadded<AtomicU64>,
    closed: AtomicBool,
    consumer_signal: ParkSignal,
    producer_signal: ParkSignal,
}

impl<T> SpscRing<T> {
    /// Creates a new [`SpscRing`] with power-of-two `capacity >= 2`.
    ///
    /// # Errors
    ///
    /// Returns [`RingConfigError`] when `capacity < 2` or `!capacity.is_power_of_two()`.
    pub fn with_capacity(capacity: usize) -> Result<Self, RingConfigError> {
        if capacity < 2 || !capacity.is_power_of_two() {
            return Err(RingConfigError { capacity });
        }
        let slots: Vec<ArcSwapOption<T>> = (0..capacity)
            .map(|_| ArcSwapOption::const_empty())
            .collect();
        Ok(Self {
            slots: slots.into_boxed_slice(),
            mask: (capacity - 1) as u64,
            capacity,
            head: CachePadded::new(AtomicU64::new(0)),
            tail: CachePadded::new(AtomicU64::new(0)),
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

    /// Returns `true` if `close()` has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Closes the ring and wakes any parked waiter.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.consumer_signal.notify_all();
        self.producer_signal.notify_all();
    }

    /// Splits the [`SpscRing`] into a single [`SpscProducer`] and single [`SpscConsumer`].
    ///
    /// Using the split endpoints enforces the 1P-1C contract at the type level (unique `&mut`
    /// ownership on push/pop) and maintains thread-local cached head/tail hints to eliminate
    /// cross-core cache-line bounces on every item.
    #[must_use]
    pub fn split(self) -> (SpscProducer<T>, SpscConsumer<T>) {
        let shared = Arc::new(self);
        (
            SpscProducer {
                ring: Arc::clone(&shared),
                cached_head: 0,
            },
            SpscConsumer {
                ring: shared,
                cached_tail: 0,
            },
        )
    }

    /// Current buffered count snapshot.
    #[must_use]
    pub fn len(&self) -> usize {
        let h = self.head.load(Ordering::Acquire);
        let t = self.tail.load(Ordering::Acquire);
        usize::try_from(t.saturating_sub(h)).unwrap_or(self.capacity)
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.head.load(Ordering::Acquire) == self.tail.load(Ordering::Acquire)
    }
}

/// Exclusive producer half of [`SpscRing`].
#[derive(Debug)]
pub struct SpscProducer<T> {
    ring: Arc<SpscRing<T>>,
    cached_head: u64,
}

impl<T> SpscProducer<T> {
    /// Pushes `value` without locks or CAS, failing with [`TryPushError::Full`] when full.
    ///
    /// # Errors
    ///
    /// Returns [`TryPushError::Full`] when full or [`TryPushError::Closed`] when closed.
    pub fn try_push(&mut self, value: T) -> Result<(), TryPushError<T>> {
        if self.ring.is_closed() {
            return Err(TryPushError::Closed(value));
        }
        let tail = self.ring.tail.load(Ordering::Relaxed);
        let cap = self.ring.capacity as u64;
        if tail.wrapping_sub(self.cached_head) >= cap {
            self.cached_head = self.ring.head.load(Ordering::Acquire);
            if tail.wrapping_sub(self.cached_head) >= cap {
                return Err(TryPushError::Full(value));
            }
        }
        let idx = (tail & self.ring.mask) as usize;
        self.ring.slots[idx].store(Some(Arc::new(value)));
        self.ring
            .tail
            .store(tail.wrapping_add(1), Ordering::Release);
        self.ring.consumer_signal.notify_one();
        Ok(())
    }

    /// Closes the ring.
    pub fn close(&self) {
        self.ring.close();
    }
}

/// Exclusive consumer half of [`SpscRing`].
#[derive(Debug)]
pub struct SpscConsumer<T> {
    ring: Arc<SpscRing<T>>,
    cached_tail: u64,
}

impl<T> SpscConsumer<T> {
    /// Pops a single ready item without locks or CAS.
    #[must_use]
    pub fn try_pop(&mut self) -> Option<T> {
        let head = self.ring.head.load(Ordering::Relaxed);
        if head == self.cached_tail {
            self.cached_tail = self.ring.tail.load(Ordering::Acquire);
            if head == self.cached_tail {
                return None;
            }
        }
        let idx = (head & self.ring.mask) as usize;
        let arc = self.ring.slots[idx].swap(None);
        self.ring
            .head
            .store(head.wrapping_add(1), Ordering::Release);
        self.ring.producer_signal.notify_one();
        arc.and_then(Arc::into_inner)
    }

    /// Drains up to `max` consecutive ready items in a single consumer batch (`RUN-102`).
    pub fn drain_batch(&mut self, out: &mut Vec<T>, max: usize) -> usize {
        if max == 0 {
            return 0;
        }
        let head = self.ring.head.load(Ordering::Relaxed);
        if self.cached_tail.saturating_sub(head) < (max as u64) {
            self.cached_tail = self.ring.tail.load(Ordering::Acquire);
        }
        let avail = usize::try_from(self.cached_tail.saturating_sub(head)).unwrap_or(max);
        let take = avail.min(max);
        for offset in 0..take {
            let seq = head.wrapping_add(offset as u64);
            let idx = (seq & self.ring.mask) as usize;
            if let Some(arc) = self.ring.slots[idx].swap(None)
                && let Some(item) = Arc::into_inner(arc)
            {
                out.push(item);
            }
        }
        if take > 0 {
            self.ring
                .head
                .store(head.wrapping_add(take as u64), Ordering::Release);
            self.ring.producer_signal.notify_one();
        }
        take
    }

    /// Returns the consumer park signal for event-driven waiters.
    #[must_use]
    pub fn consumer_signal(&self) -> &ParkSignal {
        &self.ring.consumer_signal
    }
}

impl<T> Drop for SpscRing<T> {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        for slot in &self.slots {
            let _ = slot.swap(None);
        }
    }
}
