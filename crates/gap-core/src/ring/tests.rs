//! Tests for safe-Rust LMAX Disruptor rings, wait strategies, Smart Batching, and barriers (`RUN-100`..`RUN-102`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use proptest::prelude::*;

use super::{
    MpscRing, PushWaitError, RecvError, RingConfigError, SequenceBarrier, SequenceCursor,
    SpmcBroadcastRing, SpscRing, TryPushError, WaitStrategy,
};

// spec: RUN-100
#[test]
fn ring_constructors_reject_invalid_capacities() {
    for bad in [0, 1, 3, 5, 6, 7, 12] {
        assert_eq!(
            MpscRing::<u64>::with_capacity(bad).unwrap_err(),
            RingConfigError { capacity: bad }
        );
        assert_eq!(
            SpscRing::<u64>::with_capacity(bad).unwrap_err(),
            RingConfigError { capacity: bad }
        );
        assert_eq!(
            SpmcBroadcastRing::<u64>::with_capacity(bad).unwrap_err(),
            RingConfigError { capacity: bad }
        );
    }
}

// spec: RUN-100, RUN-101, INV-02
#[test]
fn mpsc_ring_multi_producer_completeness_and_smart_batching() {
    let ring = Arc::new(MpscRing::with_capacity(1024).expect("power of two capacity"));
    let producers = 4;
    let per_producer = 2_000usize;
    let total = producers * per_producer;

    let mut handles = Vec::with_capacity(producers);
    for pid in 0..producers {
        let ring_p = Arc::clone(&ring);
        handles.push(thread::spawn(move || {
            for seq in 0..per_producer {
                let item = (pid * 100_000) + seq;
                ring_p
                    .push_wait(item, WaitStrategy::Adaptive, Some(Duration::from_secs(5)))
                    .expect("push succeeds");
            }
        }));
    }

    let mut received = Vec::with_capacity(total);
    let mut batch = Vec::with_capacity(64);
    while received.len() < total {
        let got = ring.drain_batch(&mut batch, 64);
        if got == 0 {
            if let Some(one) =
                ring.pop_wait(WaitStrategy::Adaptive, Some(Duration::from_millis(50)))
            {
                received.push(one);
            }
        } else {
            received.append(&mut batch);
        }
    }
    for h in handles {
        h.join().expect("producer thread joins");
    }

    received.sort_unstable();
    let mut expected = Vec::with_capacity(total);
    for pid in 0..producers {
        for seq in 0..per_producer {
            expected.push((pid * 100_000) + seq);
        }
    }
    expected.sort_unstable();
    assert_eq!(received, expected);
}

// spec: RUN-100, RUN-101
#[test]
fn mpsc_ring_full_and_closed_semantics() {
    let ring = MpscRing::with_capacity(4).expect("cap 4");
    for i in 0..4 {
        ring.try_push(i).expect("fills slot");
    }
    assert_eq!(ring.try_push(99), Err(TryPushError::Full(99)));
    assert_eq!(
        ring.push_wait(100, WaitStrategy::Blocking, Some(Duration::from_millis(10))),
        Err(PushWaitError::TimedOut(100))
    );
    assert_eq!(ring.try_pop(), Some(0));
    ring.try_push(4).expect("freed slot accepts push");
    ring.close();
    assert_eq!(ring.try_push(5), Err(TryPushError::Closed(5)));
    assert_eq!(
        ring.push_wait(6, WaitStrategy::Adaptive, None),
        Err(PushWaitError::Closed(6))
    );
}

// spec: RUN-100, RUN-102
#[test]
fn spsc_ring_split_batching_roundtrip() {
    let ring = SpscRing::with_capacity(8).expect("cap 8");
    let (mut tx, mut rx) = ring.split();

    for i in 0..8 {
        tx.try_push(i).expect("push within cap");
    }
    assert_eq!(tx.try_push(99), Err(TryPushError::Full(99)));

    let mut out = Vec::new();
    let drained = rx.drain_batch(&mut out, 6);
    assert_eq!(drained, 6);
    assert_eq!(out, vec![0, 1, 2, 3, 4, 5]);

    tx.try_push(10).expect("free");
    tx.try_push(11).expect("free");
    out.clear();
    let rest = rx.drain_batch(&mut out, 8);
    assert_eq!(rest, 4);
    assert_eq!(out, vec![6, 7, 10, 11]);
    assert_eq!(rx.try_pop(), None);
}

// spec: RUN-100, RUN-102
#[test]
fn spmc_broadcast_ring_multi_consumer_and_lag_isolation() {
    let ring = Arc::new(SpmcBroadcastRing::with_capacity(8).expect("cap 8"));
    let mut fast = ring.subscribe();
    let mut slow = ring.subscribe();

    for i in 0..5u64 {
        ring.publish(Arc::new(i));
    }
    let mut fast_items = Vec::new();
    let n = fast.try_recv_batch(&mut fast_items, 16).expect("no lag");
    assert_eq!(n, 5);
    let fast_vals: Vec<u64> = fast_items.into_iter().map(|v| *v).collect();
    assert_eq!(fast_vals, vec![0, 1, 2, 3, 4]);

    // Push 10 more events -> total 15; fast only misses 2? No, fast cursor is at 5, 15 - 5 = 10 > 8 -> wait, let's test slow lag without lagging fast:
    for i in 5..8u64 {
        ring.publish(Arc::new(i));
    }
    // fast drains 5..8 cleanly, slow hasn't read 0..8 (backlog = 8, still within cap)
    let mut fast_more = Vec::new();
    assert_eq!(fast.try_recv_batch(&mut fast_more, 8).expect("ok"), 3);

    // Publish 4 more (8..12) -> fast drains 8..12 cleanly; slow cursor=0, tail=12, backlog=12 > 8!
    for i in 8..12u64 {
        ring.publish(Arc::new(i));
    }
    let mut fast_tail = Vec::new();
    assert_eq!(fast.try_recv_batch(&mut fast_tail, 8).expect("ok"), 4);

    let mut slow_items = Vec::new();
    let slow_err = slow
        .try_recv_batch(&mut slow_items, 16)
        .expect_err("slow consumer must detect lag");
    assert_eq!(slow_err, RecvError::Lagged { missed: 4 });

    // After fast-forward, slow reads live window 4..12 cleanly.
    let recovered = slow
        .try_recv_batch(&mut slow_items, 16)
        .expect("live window reads cleanly");
    assert_eq!(recovered, 8);
    let slow_vals: Vec<u64> = slow_items.into_iter().map(|v| *v).collect();
    assert_eq!(slow_vals, (4..12).collect::<Vec<_>>());
}

// spec: RUN-102
#[test]
fn sequence_barrier_tracks_minimum_dependency_stage() {
    let s1 = SequenceCursor::new(0);
    let s2 = SequenceCursor::new(0);
    let barrier = SequenceBarrier::new(vec![s1.clone(), s2.clone()]);

    s1.publish(10);
    assert_eq!(barrier.minimum_sequence(), 0);
    assert_eq!(
        barrier.wait_for(5, WaitStrategy::Blocking, Some(Duration::from_millis(10))),
        None
    );

    let s2_bg = s2.clone();
    let flag = Arc::new(AtomicUsize::new(0));
    let flag_bg = Arc::clone(&flag);
    let jh = thread::spawn(move || {
        thread::sleep(Duration::from_millis(10));
        flag_bg.store(1, Ordering::Release);
        s2_bg.publish(8);
    });
    let observed = barrier
        .wait_for(6, WaitStrategy::Adaptive, Some(Duration::from_secs(2)))
        .expect("barrier releases once s2 reaches 8");
    assert_eq!(observed, 8);
    assert_eq!(flag.load(Ordering::Acquire), 1);
    jh.join().expect("join");
}

// spec: RUN-100, RUN-102
proptest! {
    #[test]
    fn proptest_spsc_preserves_fifo_order(items in proptest::collection::vec(any::<u32>(), 0..200)) {
        let ring = SpscRing::with_capacity(64).expect("cap 64");
        let (mut tx, mut rx) = ring.split();
        let mut expected = Vec::with_capacity(items.len());
        let mut actual = Vec::with_capacity(items.len());
        for item in items {
            if tx.try_push(item).is_ok() {
                expected.push(item);
            }
            if let Some(popped) = rx.try_pop() {
                actual.push(popped);
            }
        }
        while let Some(popped) = rx.try_pop() {
            actual.push(popped);
        }
        prop_assert_eq!(actual, expected);
    }
}

// spec: RUN-101, INV-02
#[test]
fn park_signal_tracks_multiple_waiters_without_clobbering() {
    use std::sync::atomic::AtomicBool;

    let signal = Arc::new(super::ParkSignal::new());
    let ready = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..2 {
        let sig = Arc::clone(&signal);
        let rdy = Arc::clone(&ready);
        let ent = Arc::clone(&entered);
        handles.push(thread::spawn(move || {
            let mut counted = false;
            sig.park_while(Duration::from_secs(2), || {
                if !counted {
                    counted = true;
                    ent.fetch_add(1, Ordering::SeqCst);
                }
                rdy.load(Ordering::Acquire)
            });
        }));
    }

    let start = std::time::Instant::now();
    while entered.load(Ordering::SeqCst) < 2 && start.elapsed() < Duration::from_secs(1) {
        thread::yield_now();
    }
    thread::sleep(Duration::from_millis(20));
    assert!(signal.has_waiters());

    // First waiter exits without clearing the second waiter's registration.
    ready.store(true, Ordering::Release);
    signal.notify_all();
    for h in handles {
        h.join().expect("waiter exits cleanly");
    }
    assert!(!signal.has_waiters());
}

// spec: RUN-100, RUN-104
#[test]
fn spmc_broadcast_ring_concurrent_publish_assigns_unique_monotonic_sequences() {
    use std::collections::BTreeSet;

    let ring = Arc::new(SpmcBroadcastRing::with_capacity(64).expect("cap 64"));
    let mut sub = ring.subscribe();
    let producers = 4usize;
    let per_producer = 500usize;
    let total = producers * per_producer;

    let mut handles = Vec::with_capacity(producers);
    for pid in 0..producers {
        let r = Arc::clone(&ring);
        handles.push(thread::spawn(move || {
            let mut seqs = Vec::with_capacity(per_producer);
            for i in 0..per_producer {
                let seq = r.publish(Arc::new((pid, i)));
                seqs.push(seq);
            }
            seqs
        }));
    }

    let mut all_seqs = BTreeSet::new();
    for h in handles {
        for seq in h.join().expect("producer join") {
            assert!(all_seqs.insert(seq), "duplicate sequence {seq} assigned");
        }
    }
    assert_eq!(all_seqs.len(), total);
    assert_eq!(*all_seqs.first().expect("non-empty"), 0);
    assert_eq!(*all_seqs.last().expect("non-empty"), (total - 1) as u64);
    assert_eq!(ring.published_count(), total as u64);

    // Reader observes valid lag or live window entries with zero tears.
    let mut out = Vec::new();
    match sub.try_recv_batch(&mut out, 64) {
        Ok(n) => assert_eq!(n, out.len()),
        Err(RecvError::Lagged { .. }) => {
            let n = sub.try_recv_batch(&mut out, 64).expect("live window ok");
            assert_eq!(n, 64);
        }
        Err(RecvError::Closed) => panic!("unexpected close"),
    }
}

// spec: RUN-102
#[test]
fn sequence_barrier_wakes_immediately_on_non_first_dependency_progress() {
    let s1 = SequenceCursor::new(10);
    let s2 = SequenceCursor::new(0);
    let barrier = SequenceBarrier::new(vec![s1, s2.clone()]);

    let s2_bg = s2;
    let jh = thread::spawn(move || {
        thread::sleep(Duration::from_millis(15));
        s2_bg.publish(5);
    });
    let observed = barrier
        .wait_for(5, WaitStrategy::Blocking, Some(Duration::from_secs(2)))
        .expect("non-first dependency wakes barrier");
    assert_eq!(observed, 5);
    jh.join().expect("join");
}

// spec: RUN-101
#[test]
fn mpsc_and_barrier_duration_max_do_not_panic() {
    let ring = MpscRing::with_capacity(4).expect("cap 4");
    ring.push_wait(42u64, WaitStrategy::Blocking, Some(Duration::MAX))
        .expect("push succeeds with Duration::MAX");
    assert_eq!(
        ring.pop_wait(WaitStrategy::Blocking, Some(Duration::MAX)),
        Some(42)
    );
    let c = SequenceCursor::new(7);
    let b = SequenceBarrier::new(vec![c]);
    assert_eq!(
        b.wait_for(7, WaitStrategy::Blocking, Some(Duration::MAX)),
        Some(7)
    );
}
