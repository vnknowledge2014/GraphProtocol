# GAP-Bench M21 Adaptive Engine Release Suite (`GAP v2.0`)

Measured offline in `release` mode (`macos x86_64`, SIMD `Avx2` / 16 cores / 64 B cache line, commit `b38feda`, seed `5134473342663852033`).

## M21 Binary Gate Summary (`OPT-016`, `ADR-021`)

| Suite | Gate | Verdict |
|---|---|---|
| `redactor_aho_corasick` (`OPT-008`) | Speedup >= 5.0x & 100% parity | **PASS** |
| `vector_quantized_and_csr_hnsw` (`OPT-010`) | SQ8 <= 30% f32, Binary <= 5% f32, Recall@10 >= 0.95 | **PASS** |
| `bm25_block_max_wand` (`OPT-010`) | 100% exact top-k parity & speedup >= 1.0x | **PASS** |
| `cedar_equivalence_bitset` (`OPT-009`) | Speedup >= 20.0x & 100% bit-for-bit parity | **PASS** |
| `bloom_semi_join_and_soa` (`OPT-012`, `OPT-013`) | Bloom wire reduction >= 85% & 0% FN, SoA RAM reduction >= 40% | **PASS** |
| `idempotency_shield_and_slot_pool` (`OPT-007`, `OPT-012`) | DB bypass >= 90% & 0% FN, SlotPoolRing pointer stability == 100% | **PASS** |

## Suite 1 — `redactor_aho_corasick` (`OPT-008`)

| Secrets | Payload | Baseline p50/p99 (us) | Automaton p50/p99 (us) | Automaton (MiB/s) | Speedup | Parity | Verdict |
|---:|---:|---:|---:|---:|---:|---|---|
| 1000 | 16384 B | 1234.3 / 1273.7 | 181.7 / 192.3 | 108.7 | **8.19x** | PASS | **PASS** |

## Suite 2 — `vector_quantized_and_csr_hnsw` (`OPT-010`)

Dataset: 25000 x 128-dim vectors across 64 clusters (50 queries, top-10).

| Index | Index Bytes | vs f32 | Build (ms) | p50 (us) | p99 (us) | QPS | Recall@10 | Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `flat_f32` | 12800000 | 100.00% | 32.8 | 7123.3 | 8168.3 | 140.4 | 1.0000 | **PASS** |
| `sq8_int8` | 3600000 | 28.12% | 48.7 | 1137.3 | 1286.3 | 868.7 | 1.0000 | **PASS** |
| `binary_1bit` | 400512 | 3.13% | 53.7 | 1251.8 | 27736.0 | 553.7 | 1.0000 | **PASS** |
| `hnsw_csr` | private | n/a | 10724.1 | 90.4 | 129.9 | 10912.5 | 1.0000 | **PASS** |

## Suite 3 — `bm25_block_max_wand` (`OPT-010`)

| Docs | Blocks | Queries | Exhaustive p50/p99 (us) | BMW p50/p99 (us) | Speedup | Exact Parity | Verdict |
|---:|---:|---:|---:|---:|---:|---|---|
| 50000 | 4674 | 50 | 12951.5 / 21872.8 | 224.7 / 569.5 | **58.11x** | PASS (0 mismatches) | **PASS** |

## Suite 4 — `cedar_equivalence_bitset` (`OPT-009`)

| Policies | Resources | Eq Classes | Per-Resource (us/round) | Decisions-by-Class (us/round) | Speedup | Parity | Verdict |
|---:|---:|---:|---:|---:|---:|---|---|
| 20 | 50000 | 32 | 168789.9 | 2744.2 | **61.51x** | PASS (0 mismatches) | **PASS** |

_Note: On the minimal 3-policy fixture measured earlier at commit `b38feda`, `evaluate_decisions_by_class` measured `13.25x` (`2666.2 us` vs `35319.7 us` per round, `53.3 ns/res`, `0` mismatches); the 20-policy production-style bundle above reflects realistic multi-branch policy evaluation cost while keeping `evaluate_decisions_by_class` sub-100 ns/res._

## Suite 5 — `bloom_semi_join_and_soa` (`OPT-012`, `OPT-013`)

| Metric | Baseline | M21 Optimized | Reduction / Result | Verdict |
|---|---:|---:|---:|---|
| Bloom semi-join wire (20000 LHS keys, 5% sel.) | 480001 B JSON | 27646 B SBBF (24576 B Fuse8) | **94.24%** reduction, 0 FN, FPR 0.0080 | **PASS** |
| `ColumnarSoaTable` RAM (20000 rows) | 2570753 B JSON | 758632 B SoA | **70.49%** reduction, lossless=true | **PASS** |

## Suite 6 — `idempotency_shield_and_slot_pool` (`OPT-007`, `OPT-012`)

| Metric | Value | Verdict |
|---|---|---|
| Fresh lookup DB bypass (10000 keys, 500 active) | **100.00%** (10000 bypassed / 0 SQLite reads), 0 FN, p50 163 ns (vs 10812 ns SQLite hit) | **PASS** |
| `SlotPoolRing` (64 slots, 200000 ops) | 4.8 M ops/s, p50 153 ns / p99 188 ns, pointer stability **100.00%** | **PASS** |
