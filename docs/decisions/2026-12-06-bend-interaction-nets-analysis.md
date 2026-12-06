# Architectural Evaluation: `bendlang/bend` (Interaction Nets / HVM2) vs. GAP Runtime (`ADR-044`)

**Date:** 2026-12-06  
**Status:** Accepted (`WP-M12-03`, `FLOW-013`, `INV-02`, `ARC-002`)  
**Subject:** Evaluating [`HigherOrderCO/bend`](https://github.com/bendlang/bend) (Interaction Combinators / HVM2) for potential architectural adoption in Graph Agent Protocol (GAP).

---

## 1. What Bend / HVM2 Does

Bend compiles high-level functional programs into Yves Lafont's symmetric **Interaction Combinators** (HVM2 runtime). Every independent active redex pair in the interaction graph can reduce simultaneously across thousands of threads/GPU warps without mutexes or barriers, using two signature control structures:
1. **`bend` (recursive tree generator):** Expands a seed state into a balanced binary tree until a termination condition is met.
2. **`fold` (recursive tree consumer):** Collapses tree branches back together using associative operations with $O(\log N)$ critical-path depth instead of $O(N)$ linear folds.

Because Interaction Combinators satisfy **Church-Rosser strong confluence**, reduction order never alters the normal form, and immutable bindings behave as **closed supercombinators** (no ambient mutable closure state).

---

## 2. What GAP Deliberately Rejects (Non-Negotiable Boundaries)

| Bend / HVM2 Feature | Why GAP Rejects It on the Gateway Path | Spec / ADR Guardrail |
|---|---|---|
| **CUDA / GPU HVM2 Runtime** | Gateway query planning/execution must stay pure-Rust, CPU-deterministic, zero-FFI (`#![forbid(unsafe_code)]`), and sub-10 ms on standard server CPUs without GPU cold-start or IPC marshaling overhead. | `ARC-002`, `ARC-003` |
| **Unbounded General `bend` Recursion** | GAP requires static compile-time depth, fan-out, and cost ceilings (`max_selection_depth <= 32`, `max_pipeline_fanout <= 1,000`, `GQL-041`) computed *before* touching any branch connector. Arbitrary `bend` trees violate `G6` boundedness. | `FLOW-002`, `GQL-041`, `RUN-005` |
| **Raw Arena Pointer-Tagging (`unsafe`)** | GAP prohibits `unsafe` outside `gap-s1` candle mmap loading (`#![forbid(unsafe_code)]` across `gap-exec`, `gap-plan`, `gap-ql`). | `ARC-003` |
| **Heuristic / Probabilistic Scheduling** | Speculative work stealing across mutating side effects could reorder compensation logs or replay non-idempotent operations (`INV-11`, `SEC-084`). | `INV-04`, `RUN-074` |

---

## 3. What GAP Adopts Immediately (`FLOW-013`, `ADR-044`)

Audit of `crates/gap-exec/src/pipeline/executor/fetch.rs` (`WP-M12-03`) revealed a concrete bottleneck matching Bend's sweet spot:

> Previously, `PipelineExecutor::execute_batched_step` executed multi-chunk `@gap_foreach` (`FOREACH_ITEM`, `FLOW-006`) read batches inside a **sequential** `for chunk in included_items.chunks(chunk_size)` loop—even though every chunk executes a pure read (`SideEffectLevel::None`), shares immutable supercombinator context (`&Snapshot`, `&base_variables`, `&PolymorphicDenyRules`, `&ResponseSizeBudget`), and writes to disjoint key indices (`global_idx`).

### Implemented Pattern (`crates/gap-exec/src/bend_fold.rs`)

1. **Confluent Supercombinator Leaves:** Each chunk `(0..C)` is evaluated concurrently against immutable shared references, capped by an explicit lock-free `Arc<Semaphore>` (`ctx.limits.max_parallel_fetches`, `RUN-015`) — **zero `Mutex` or `RwLock` (`INV-02`)**.
2. **Upfront Deterministic Gas Budget:** Before launching any task, `bend_tree_map_reduce` checks `gas_per_leaf * len <= gas_limit` (`BendFoldError::GasExhausted`), honoring GAP's static cost guarantees.
3. **Associative Balanced Binary Tree-Fold (`ConfluentMonoid`):** Chunk outcomes (`ForeachChunkMonoid`: item values `(global_idx, Value)`, errors, `actual_cost`, `dispatched_step_vars`) are combined pairwise in a balanced binary tree ($\lceil \log_2 C \rceil$ reduction depth).
4. **Deterministic Abort Precedence & Bit-Identical Parity:** A cooperative child `CancellationToken` halts in-flight sibling chunks immediately on `fail_fast` or `ResponseTooLarge`, while left-to-right binary reduction guarantees that `max_parallel_fetches = 8` produces **bit-identical** JSON arrays, error vectors, cost totals, and receipts to sequential `max_parallel_fetches = 1` regardless of async network arrival jitter.
