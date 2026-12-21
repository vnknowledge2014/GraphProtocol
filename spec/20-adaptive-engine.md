# GAP Specification — 20 Adaptive Engine, Probabilistic Filters & Hardware-Symbiotic Runtime

Normative IDs `OPT-001`..`OPT-016`. Rationale: `ADR-057`, `ADR-058`, `ADR-059`. Related: `ADR-002`, `ADR-021`, `ADR-024`, `ADR-050`, `ADR-051`, `ADR-052`, `ADR-053`, `ARC-002`, `ARC-003`, `INV-01`, `INV-02`, `INV-04`, `INV-09`, `INV-15`, `INV-18`, `OPS-003`, `OPS-020`, `OPS-044`, `OPS-061`, `RUN-100`, `RUN-101`, `SEC-042`, `VEC-001`, `VEC-002`.

---

## 1. Zero-Trust Probabilistic Filter Discipline (`OPT-001`..`OPT-005`)

- **OPT-001 (Negative-Only Zero-Trust Filter Discipline — `INV-04`, `INV-09`, `ARC-002`).**
  - Every probabilistic filter in GAP (`SplitBlockBloomFilter`, `BinaryFuse8Filter`, `RotatingNegativeShield`, and any semi-join or idempotency shield) MUST operate strictly under a **negative-only zero-trust discipline**: a negative answer (`false`) proves definite absence (0% false negatives) and may skip redundant work or bypass a negative store lookup; a positive answer (`true`) means "maybe present" and MUST always be verified authoritatively.
  - Probabilistic filters MUST NEVER produce an `Allow` authorization decision, bypass deterministic Cedar evaluation (`INV-04`), or suppress security/redaction checks. All filter keys and serialized filter payloads MUST be scoped by `TenantId` (`INV-09`).

- **OPT-002 (Register-Blocked `SplitBlockBloomFilter` — `INV-02`, `ARC-003`).**
  - `gap-core::filters::SplitBlockBloomFilter` MUST store 256-bit cache-friendly blocks (`[u32; 8]`), use deterministic splitmix64/salt mixing, support `new`, `insert_bytes`, `contains_bytes`, `insert_hash`, `contains_hash`, `merge_or`, `estimated_fpr`, `memory_bytes`, and `block_count`, and guarantee 0% false negatives across all inserted keys.
  - Wire serialization (`to_bytes` / `from_bytes`) MUST enforce a hard maximum payload cap of `4 MiB` (`MAX_FILTER_BYTES`), validate magic/version/exact byte length, and reject malformed or oversized payloads without panicking.

- **OPT-003 (Immutable `BinaryFuse8Filter` with Safe Fallback — `INV-02`, `ARC-003`).**
  - `gap-core::filters::BinaryFuse8Filter` MUST implement immutable 8-bit fingerprint construction using 3-wise peeling across multiple deterministic seeds with automatic key deduplication prior to peeling.
  - If peeling stalls on any keyset (including duplicate-heavy or adversarial inputs), construction MUST fall back automatically to an internal `SplitBlockBloomFilter` so 0% false negatives is preserved unconditionally for every keyset.

- **OPT-004 (CSPRNG-Salted `CountMinSketch` — `INV-15`, `OPS-020`).**
  - `gap-core::filters::CountMinSketch` MUST maintain 4 rows of power-of-two width saturating `u32` counters keyed by per-instance OS entropy from `csprng_bytes_32()` (preventing adversarial hash-collision flooding); a deterministic `with_seed` constructor is permitted strictly for tests.
  - `estimate_bytes` MUST never underestimate the true insertion count prior to `u32::MAX` saturation, and `memory_bytes` MUST remain strictly bounded.

- **OPT-005 (`HyperLogLog` Cardinality Estimator — `OPS-020`).**
  - `gap-core::filters::HyperLogLog` MUST use 10-bit precision (`1024` byte registers) with linear-counting correction for low cardinalities, constant bounded memory, `insert_bytes`, `insert_hash`, `estimate_cardinality`, `merge_from`, and `reset`.

---

## 2. Hardware-Symbiotic Dispatch, Zero-Alloc Pooling & Config (`OPT-006`..`OPT-007`)

- **OPT-006 (Startup `HardwareProfile` & Deterministic `AdaptiveSelector` — `ARC-002`, `INV-02`).**
  - `gap-core::hw_profile::HardwareProfile::detect()` MUST detect `SimdTier` (`Scalar`, `Neon`, `NeonDotProd`, `Avx2`, `Avx512Vnni`), logical core count, cache-line size (`128` bytes on `aarch64` macOS, `64` bytes elsewhere), `recommended_hot_shards`, and `recommended_bg_threads` in 100% safe Rust.
  - `AdaptiveSelector` MUST expose pure, deterministic static selectors (`select_vector_strategy`, `select_join_strategy`, `select_wait_strategy`, `select_s1_accelerator`) with zero ML inference and zero locks on the execution path (`ARC-002`, `INV-02`).

- **OPT-007 (Zero-Alloc `SlotPoolRing` & `[engine]` Configuration — `INV-02`, `RUN-100`, `ARC-003`).**
  - `gap-core::ring::pool::SlotPoolRing<T: Resettable + Send + Sync>` MUST pre-allocate `capacity` `Arc<T>` slots once, recycle slots lock-free through `ArcSwapOption` and `Arc::get_mut` reuse under `#![forbid(unsafe_code)]`, and perform zero heap allocations during steady-state acquire/reset/release cycles.
  - `gap.toml` MUST expose an optional validated `[engine]` section (`AdaptiveEngineConfig`) covering `bloom_semi_join`, `idempotency_shield`, `quantized_vector_mode`, `redactor_automaton`, `cedar_bitset_eval`, `slot_pool_ring`, `semi_join_selectivity_threshold`, `bloom_fpr`, and `max_bloom_bytes`, mirrored in `docs/config.schema.json`.

---

## 3. Execution, Security, Retrieval & Verification (`OPT-008`..`OPT-012`, `OPT-016`)

- **OPT-008 (Lock-Free Aho-Corasick `Redactor` Automaton — `SEC-042`, `INV-02`, `INV-15`).**
  - Secret and PII literal redaction MUST support an immutable precompiled Aho-Corasick automaton evaluated lock-free without regex backtracking blowup or lock guards held across `.await`.

- **OPT-009 (Cedar Equivalence-Class Bitset Partial Evaluation — `INV-01`, `INV-04`).**
  - Snapshot-pinned Cedar policy indexes MUST support equivalence-class bitset partial evaluation to reject definitely-denied or non-matching candidates in O(1) bitset operations; every candidate that is not definitely denied MUST pass full deterministic Cedar evaluation before any `Allow` decision (`OPT-001`, `INV-04`).

- **OPT-010 (Quantized Vectors, CSR-HNSW & Block-Max WAND — `VEC-001`, `VEC-002`, `ARC-002`).**
  - Vector and hybrid retrieval MUST support `Float32`, `Sq8`, and `Binary1Bit` representations selected via `AdaptiveSelector::select_vector_strategy`, cache-friendly CSR-layout HNSW graph traversal, and Block-Max WAND upper-bound pruning for lexical BM25 retrieval with deterministic tie-breaking.

- **OPT-011 (Snapshot MPHF Symbol Table — `INV-01`, `INV-02`).**
  - Each immutable snapshot generation MUST support an immutable minimal perfect hash function (MPHF) symbol table for wait-free O(1) schema/symbol lookup without hash-table resizing or locks on the request path.

- **OPT-012 (Bloom Semi-Join Pushdown & SQLite `IdempotencyStore` `RotatingNegativeShield` — `INV-09`, `INV-18`, `OPS-003`).**
  - Cross-branch joins MUST push a bounded tenant-scoped `SplitBlockBloomFilter` semi-join predicate when `AdaptiveSelector::select_join_strategy` selects `BloomSemiJoinPushdown`, respecting `max_bloom_bytes` and `semi_join_selectivity_threshold` and always verifying candidate rows authoritatively.
  - SQLite `IdempotencyStore` lookups MUST support a dual-window (`current` + `previous`) `RotatingNegativeShield` with poison-safe synchronization and 0% false negatives across window rotation: definite misses skip redundant SQLite point lookups, while positive hits are always checked authoritatively in SQLite.

- **OPT-016 (`gap doctor` Diagnostics & `gapbench --m21-out` Release Gate — `OPS-044`, `OPS-061`, `ADR-021`).**
  - `gap doctor` MUST validate `[engine]` configuration bounds, report detected `HardwareProfile`, and verify negative-only filter invariants.
  - `gapbench --m21-out` MUST emit reproducible release-mode benchmark artifacts (`ADR-021`) measuring filters, adaptive dispatch, redactor automaton, Cedar bitset evaluation, quantized search/WAND, MPHF lookup, semi-join pushdown, and `IdempotencyStore` shield latency/throughput before claiming performance improvements.

---

## 4. Columnar Encoding, Adaptive Backoff & Hygiene (`OPT-013`..`OPT-015`)

- **OPT-013 (SoA Typed Columnar Codec — `INV-18`, SHOULD).**
  - Homogeneous join, vector, and OLAP batches SHOULD support a Structure-of-Arrays (SoA) typed columnar codec to improve cache locality and SIMD auto-vectorization while preserving existing wire compatibility (`ADR-024`).

- **OPT-014 (Adaptive Backoff & `WaitStrategy` Tuning — `RUN-101`, SHOULD).**
  - Background rings and coalescers SHOULD derive runtime `WaitStrategy` hints from `AdaptiveSelector::select_wait_strategy(hot_load_pct, profile)` to preserve low tail latency under saturation without pinning CPU cores at 100% on single-core or low-load laptop/desktop hosts.

- **OPT-015 (Zero-Crate & Strict Safety Hygiene — `ADR-002`, `ARC-003`, SHOULD).**
  - All M21 adaptive-engine components SHOULD add zero new external crates to `Cargo.lock` (`ADR-002`) and maintain `#![forbid(unsafe_code)]` (`ARC-003`) plus `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]` in all production crates outside `gap-s1`.
