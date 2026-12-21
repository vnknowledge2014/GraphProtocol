//! 100%-safe-Rust LMAX Disruptor ring buffer engine (`# ![forbid(unsafe_code)]`, `ADR-051`,
//! `RUN-100`..`RUN-102`, `INV-02`).

pub mod barrier;
pub mod mpsc;
pub mod pool;
pub mod spmc;
pub mod spsc;
pub mod wait;

pub use barrier::{SequenceBarrier, SequenceCursor};
pub use mpsc::{MpscRing, PushWaitError, RingConfigError, TryPushError};
pub use pool::{Resettable, SlotLease, SlotPoolRing};
pub use spmc::{RecvError, SpmcBroadcastRing, SpmcSubscriber};
pub use spsc::{SpscConsumer, SpscProducer, SpscRing};
pub use wait::{ParkSignal, WaitStrategy, Waiter};

#[cfg(test)]
mod tests;
