//! Zero-allocation lock-free reusable slot pool ring (`spec/20-adaptive-engine.md`, `ADR-058`,
//! `OPT-007`, `INV-02`, `RUN-100`).
//!
//! Pre-allocates `capacity` `Arc<T>` slots once and recycles them via Vyukov sequence counters,
//! `arc_swap::ArcSwapOption`, and `Arc::get_mut` reset under `#![forbid(unsafe_code)]`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwapOption;
use crossbeam_utils::CachePadded;

use super::mpsc::RingConfigError;

/// Types that can be cleared in-place and reused without reallocating backing buffers (`OPT-007`).
pub trait Resettable {
    /// Resets internal state while preserving reusable heap capacity.
    fn reset(&mut self);
}

impl Resettable for Vec<u8> {
    fn reset(&mut self) {
        self.clear();
    }
}

impl Resettable for String {
    fn reset(&mut self) {
        self.clear();
    }
}

#[derive(Debug)]
struct PoolSlot<T> {
    sequence: CachePadded<AtomicU64>,
    value: ArcSwapOption<T>,
}

/// Bounded lock-free pool ring of pre-allocated `Arc<T>` slots (`OPT-007`, `INV-02`).
///
/// Steady-state [`try_acquire`](Self::try_acquire) / [`release`](Self::release) cycles perform
/// zero heap allocations as long as callers release uniquely owned `Arc<T>` handles (`strong_count == 1`).
#[derive(Debug)]
pub struct SlotPoolRing<T: Resettable + Send + Sync> {
    slots: Box<[PoolSlot<T>]>,
    mask: u64,
    capacity: usize,
    enqueue_pos: CachePadded<AtomicU64>,
    dequeue_pos: CachePadded<AtomicU64>,
}

impl<T: Resettable + Send + Sync> SlotPoolRing<T> {
    /// Creates a new [`SlotPoolRing`] with power-of-two `capacity >= 2`, eagerly populating every
    /// slot via `factory`.
    ///
    /// # Errors
    ///
    /// Returns [`RingConfigError`] when `capacity < 2` or `!capacity.is_power_of_two()`.
    pub fn with_capacity(
        capacity: usize,
        mut factory: impl FnMut() -> T,
    ) -> Result<Self, RingConfigError> {
        if capacity < 2 || !capacity.is_power_of_two() {
            return Err(RingConfigError { capacity });
        }
        let slots: Vec<PoolSlot<T>> = (0..capacity)
            .map(|idx| PoolSlot {
                // Marked ready (`idx + 1`) for immediate lock-free dequeue.
                sequence: CachePadded::new(AtomicU64::new((idx as u64).wrapping_add(1))),
                value: ArcSwapOption::new(Some(Arc::new(factory()))),
            })
            .collect();
        Ok(Self {
            slots: slots.into_boxed_slice(),
            mask: (capacity - 1) as u64,
            capacity,
            enqueue_pos: CachePadded::new(AtomicU64::new(capacity as u64)),
            dequeue_pos: CachePadded::new(AtomicU64::new(0)),
        })
    }

    /// Fixed pool capacity (always a power of two `>= 2`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Approximate number of currently available slots.
    #[must_use]
    pub fn available(&self) -> usize {
        let deq = self.dequeue_pos.load(Ordering::Acquire);
        let enq = self.enqueue_pos.load(Ordering::Acquire);
        usize::try_from(enq.saturating_sub(deq)).unwrap_or(self.capacity)
    }

    /// Pops a pre-allocated slot without allocating or locking, returning `None` if exhausted.
    #[must_use]
    pub fn try_acquire(&self) -> Option<Arc<T>> {
        let mut pos = self.dequeue_pos.load(Ordering::Relaxed);
        let mut spins = 0_u32;
        loop {
            let slot = self.slots.get((pos & self.mask) as usize)?;
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos.wrapping_add(1)) as i64;
            if diff == 0 {
                match self.dequeue_pos.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        let item = slot.value.swap(None);
                        slot.sequence
                            .store(pos.wrapping_add(self.capacity as u64), Ordering::Release);
                        return item;
                    }
                    Err(actual) => pos = actual,
                }
            } else if diff < 0 {
                let enq = self.enqueue_pos.load(Ordering::Acquire);
                if (enq.wrapping_sub(pos) as i64) <= 0 {
                    return None;
                }
                spins = spins.saturating_add(1);
                if spins <= 32 {
                    std::hint::spin_loop();
                } else {
                    std::thread::yield_now();
                }
                pos = self.dequeue_pos.load(Ordering::Relaxed);
            } else {
                pos = self.dequeue_pos.load(Ordering::Relaxed);
            }
        }
    }

    /// Acquires an RAII [`SlotLease`] that automatically calls [`Resettable::reset`] and returns
    /// the slot to the pool on drop.
    #[must_use]
    pub fn try_acquire_lease(&self) -> Option<SlotLease<'_, T>> {
        let slot = self.try_acquire()?;
        Some(SlotLease {
            pool: self,
            slot: Some(slot),
        })
    }

    /// Resets `slot` via [`Arc::get_mut`] and returns it to the pool without allocating.
    ///
    /// # Errors
    ///
    /// Returns `Err(slot)` if another clone of the `Arc` is still alive (`Arc::get_mut` returned
    /// `None`) or if the ring is already full.
    pub fn release(&self, mut slot: Arc<T>) -> Result<(), Arc<T>> {
        let Some(inner) = Arc::get_mut(&mut slot) else {
            return Err(slot);
        };
        inner.reset();

        let mut pos = self.enqueue_pos.load(Ordering::Relaxed);
        let mut spins = 0_u32;
        loop {
            let Some(cell) = self.slots.get((pos & self.mask) as usize) else {
                return Err(slot);
            };
            let seq = cell.sequence.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos) as i64;
            if diff == 0 {
                match self.enqueue_pos.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        cell.value.store(Some(slot));
                        cell.sequence.store(pos.wrapping_add(1), Ordering::Release);
                        return Ok(());
                    }
                    Err(actual) => pos = actual,
                }
            } else if diff < 0 {
                let deq = self.dequeue_pos.load(Ordering::Acquire);
                if pos.wrapping_sub(deq) >= self.capacity as u64 {
                    return Err(slot);
                }
                spins = spins.saturating_add(1);
                if spins <= 32 {
                    std::hint::spin_loop();
                } else {
                    std::thread::yield_now();
                }
                pos = self.enqueue_pos.load(Ordering::Relaxed);
            } else {
                pos = self.enqueue_pos.load(Ordering::Relaxed);
            }
        }
    }
}

impl<T: Resettable + Send + Sync> Drop for SlotPoolRing<T> {
    fn drop(&mut self) {
        for slot in &self.slots {
            let _ = slot.value.swap(None);
        }
    }
}

/// RAII lease over a pooled `Arc<T>` slot that resets and returns it on drop (`OPT-007`).
#[derive(Debug)]
pub struct SlotLease<'a, T: Resettable + Send + Sync> {
    pool: &'a SlotPoolRing<T>,
    slot: Option<Arc<T>>,
}

impl<T: Resettable + Send + Sync> SlotLease<'_, T> {
    /// Returns a shared reference to the leased value.
    #[must_use]
    pub fn get(&self) -> Option<&T> {
        self.slot.as_deref()
    }

    /// Returns a mutable reference to the leased value when uniquely owned (always true while
    /// kept inside [`SlotLease`]).
    #[must_use]
    pub fn get_mut(&mut self) -> Option<&mut T> {
        self.slot.as_mut().and_then(Arc::get_mut)
    }

    /// Returns the raw backing allocation pointer for identity/address-stability checks.
    #[must_use]
    pub fn as_ptr(&self) -> Option<*const T> {
        self.slot.as_ref().map(Arc::as_ptr)
    }

    /// Consumes the lease and returns the underlying `Arc<T>` without returning it to the pool.
    #[must_use]
    pub fn into_arc(mut self) -> Option<Arc<T>> {
        self.slot.take()
    }
}

impl<T: Resettable + Send + Sync> Drop for SlotLease<'_, T> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            let _ = self.pool.release(slot);
        }
    }
}
