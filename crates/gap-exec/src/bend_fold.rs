//! Bend-inspired confluent binary tree-fold combinator (`FLOW-013`, `INV-02`, `ADR-044`).
//!
//! Instead of executing independent `FOREACH_ITEM` chunks sequentially (`for chunk in chunks`),
//! this module splits work into a balanced binary tree, evaluates leaves in parallel up to a
//! lock-free [`Semaphore`] bound, and combines partial outputs via an associative
//! [`ConfluentMonoid`] so the merged result is independent of task completion order.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// Associative, identity-bearing accumulator merged bottom-up across the binary fold tree
/// (`FLOW-013`).
///
/// Implementations MUST satisfy associativity (`(a.combine(b)).combine(c) == a.combine(b.combine(c))`)
/// and identity (`M::empty().combine(x) == x == x.combine(M::empty())`). Order-independent
/// slot keyed maps or index-tagged vectors guarantee confluence even when leaves complete out of
/// chronological order.
pub trait ConfluentMonoid: Send + Sized {
    /// Additive identity element.
    #[must_use]
    fn empty() -> Self;

    /// Associatively combines `self` (left subtree) with `right` (right subtree).
    #[must_use]
    fn combine(self, right: Self) -> Self;
}

/// Execution telemetry recorded by [`bend_tree_map_reduce`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeFoldStats {
    /// Total leaf count supplied to the fold.
    pub leaf_count: usize,
    /// Depth of the balanced binary split tree (`ceil(log2(leaf_count.max(1)))`).
    pub tree_depth: usize,
    /// Effective concurrency semaphore bound (`max_concurrency.max(1)`).
    pub max_concurrency: usize,
}

/// Failure outcome returned by [`bend_tree_map_reduce`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BendFoldError<M, E> {
    /// Upfront gas limit rejected execution before any leaf ran (`FLOW-013`, `ADR-044`).
    GasExhausted {
        /// Number of leaves submitted.
        leaves: usize,
        /// Configured gas limit (`max_leaves`).
        max_leaves: usize,
    },
    /// At least one leaf aborted; `prefix` carries the deterministic left-to-right monoid prefix
    /// accumulated up to the leftmost failing leaf (`FLOW-013`).
    Aborted {
        /// Merged monoid prefix strictly up to and including the leftmost aborted leaf's partial
        /// state.
        prefix: M,
        /// Terminal error from the leftmost aborted leaf.
        error: E,
    },
}

enum IndexedTree<I> {
    Leaf(usize, I),
    Branch { left: Box<Self>, right: Box<Self> },
}

enum SubtreeOutcome<M, E> {
    Value(M),
    Aborted { prefix: M, err: E },
    PeerStopped,
}

struct FoldShared<'a, F> {
    sem: Arc<Semaphore>,
    peer_abort: CancellationToken,
    external_cancel: &'a CancellationToken,
    map_leaf: &'a F,
}

fn build_tree<I>(items: Vec<I>, offset: usize) -> Option<IndexedTree<I>> {
    let len = items.len();
    if len == 0 {
        return None;
    }
    if len == 1 {
        return items
            .into_iter()
            .next()
            .map(|item| IndexedTree::Leaf(offset, item));
    }
    let mid = len / 2;
    let mut left_items = items;
    let right_items = left_items.split_off(mid);
    let left = build_tree(left_items, offset)?;
    let right = build_tree(right_items, offset + mid)?;
    Some(IndexedTree::Branch {
        left: Box::new(left),
        right: Box::new(right),
    })
}

fn merge_outcomes<M: ConfluentMonoid, E>(
    left: SubtreeOutcome<M, E>,
    right: SubtreeOutcome<M, E>,
) -> SubtreeOutcome<M, E> {
    match (left, right) {
        (SubtreeOutcome::Value(l), SubtreeOutcome::Value(r)) => SubtreeOutcome::Value(l.combine(r)),
        (SubtreeOutcome::Value(l), SubtreeOutcome::Aborted { prefix, err }) => {
            SubtreeOutcome::Aborted {
                prefix: l.combine(prefix),
                err,
            }
        }
        (SubtreeOutcome::Aborted { prefix, err }, _)
        | (SubtreeOutcome::PeerStopped, SubtreeOutcome::Aborted { prefix, err }) => {
            SubtreeOutcome::Aborted { prefix, err }
        }
        (SubtreeOutcome::Value(l), SubtreeOutcome::PeerStopped) => SubtreeOutcome::Value(l),
        (SubtreeOutcome::PeerStopped, SubtreeOutcome::Value(r)) => SubtreeOutcome::Value(r),
        (SubtreeOutcome::PeerStopped, SubtreeOutcome::PeerStopped) => SubtreeOutcome::PeerStopped,
    }
}

fn eval_tree<'a, I, M, E, F, Fut>(
    node: IndexedTree<I>,
    ctx: &'a FoldShared<'a, F>,
) -> Pin<Box<dyn Future<Output = SubtreeOutcome<M, E>> + Send + 'a>>
where
    I: Send + 'a,
    M: ConfluentMonoid + 'a,
    E: Send + 'a,
    F: Fn(usize, I, CancellationToken) -> Fut + Sync,
    Fut: Future<Output = Result<M, (M, E)>> + Send + 'a,
{
    match node {
        IndexedTree::Leaf(idx, item) => Box::pin(async move {
            tokio::select! {
                biased;
                () = ctx.peer_abort.cancelled() => SubtreeOutcome::PeerStopped,
                permit_res = ctx.sem.acquire() => {
                    let Ok(_permit) = permit_res else {
                        return SubtreeOutcome::PeerStopped;
                    };
                    tokio::select! {
                        biased;
                        () = ctx.peer_abort.cancelled() => SubtreeOutcome::PeerStopped,
                        res = (ctx.map_leaf)(idx, item, ctx.external_cancel.clone()) => match res {
                            Ok(val) => SubtreeOutcome::Value(val),
                            Err((prefix, err)) => {
                                ctx.peer_abort.cancel();
                                SubtreeOutcome::Aborted { prefix, err }
                            }
                        }
                    }
                }
            }
        }),
        IndexedTree::Branch { left, right } => Box::pin(async move {
            let (l_out, r_out) =
                futures_util::future::join(eval_tree(*left, ctx), eval_tree(*right, ctx)).await;
            merge_outcomes(l_out, r_out)
        }),
    }
}

/// Evaluates `items` using a bounded-concurrency, lock-free (`INV-02`) balanced binary tree
/// map-reduce (`FLOW-013`, `ADR-044`).
///
/// Leaves execute in parallel up to `max_concurrency.max(1)` semaphore permits and merge their
/// [`ConfluentMonoid`] values bottom-up without blocking or locks. On the first leaf `Err((prefix, err))`,
/// an internal cooperative cancellation token stops queued/in-flight siblings cleanly while
/// preserving deterministic left-to-right abort precedence.
///
/// # Errors
///
/// Returns [`BendFoldError::GasExhausted`] if `items.len() > max_leaves` before any leaf runs,
/// or [`BendFoldError::Aborted`] if a leaf fails or observes external cancellation.
pub async fn bend_tree_map_reduce<I, M, E, F, Fut>(
    items: Vec<I>,
    max_concurrency: usize,
    max_leaves: usize,
    cancel: &CancellationToken,
    map_leaf: F,
) -> Result<(M, TreeFoldStats), BendFoldError<M, E>>
where
    I: Send,
    M: ConfluentMonoid,
    E: Send,
    F: Fn(usize, I, CancellationToken) -> Fut + Sync,
    Fut: Future<Output = Result<M, (M, E)>> + Send,
{
    let effective_concurrency = max_concurrency.max(1);
    let leaf_count = items.len();
    if leaf_count > max_leaves {
        return Err(BendFoldError::GasExhausted {
            leaves: leaf_count,
            max_leaves,
        });
    }

    let Some(tree) = build_tree(items, 0) else {
        return Ok((
            M::empty(),
            TreeFoldStats {
                leaf_count: 0,
                tree_depth: 0,
                max_concurrency: effective_concurrency,
            },
        ));
    };

    let tree_depth = usize::try_from(leaf_count.next_power_of_two().ilog2()).unwrap_or(0);
    let stats = TreeFoldStats {
        leaf_count,
        tree_depth,
        max_concurrency: effective_concurrency,
    };

    let shared = FoldShared {
        sem: Arc::new(Semaphore::new(effective_concurrency)),
        peer_abort: CancellationToken::new(),
        external_cancel: cancel,
        map_leaf: &map_leaf,
    };

    match eval_tree(tree, &shared).await {
        SubtreeOutcome::Value(merged) => Ok((merged, stats)),
        SubtreeOutcome::PeerStopped => Ok((M::empty(), stats)),
        SubtreeOutcome::Aborted { prefix, err } => {
            Err(BendFoldError::Aborted { prefix, error: err })
        }
    }
}
