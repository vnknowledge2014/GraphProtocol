# GAP-Bench M22 Release Suite (`GAP v2.1.0`)

Measured offline in `release` mode (`Darwin 25.6.0 x86_64`, `Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz`, `16` cores, `rustc 1.100.1 (20ddd0171 2026-11-25) (Homebrew)`, base commit `e5e0e87`, `v2.1.0` working tree, `schema_version = "gapbench-m22/v1"`).

## Aggregate Verdict (`--verify-m22`)

| Suite | File | Threshold / Gate | Verdict |
|---|---|---|---|
| `G-M22-1` Vectorless Code AST & Delta | `g_m22_1_code_vectorless.json` | `token_reduction_pct >= 85.0`, `p99_ms < 15.0`, `max_dirty == 0` | **PASS** |
| `G-M22-2` A2A Profiles & Fleet Introspection | `g_m22_2_a2a_profiles.json` | `denial_rate_pct == 100.0`, `public_cards_clean == true`, `0` leaks | **PASS** |
| `G-M22-3` Obsidian/Docs Privacy & Incremental | `g_m22_3_docs_obsidian.json` | `total_leaks == 0` (outline/search/backlink/task/canvas) | **PASS** |
| `G-M22-4` Media `ArtifactRef` & Cost-Cap | `g_m22_4_media_cost_guard.json` | `byte_reduction_pct >= 99.0`, `matrix_pass_rate_pct == 100.0` | **PASS** |

- `summary.json`: `g_m22_1_pass=true`, `g_m22_2_pass=true`, `g_m22_3_pass=true`, `g_m22_4_pass=true`, **`all_m22_gates_pass=true`**.

## Measured Numbers

- **`g_m22_1_code_vectorless.json`:** `repo_files=48`, `full_scan_bytes=230870` (`57718` tokens), `outline_bytes=15316`, `search_bytes=3948`, `slice_bytes=883`, `vectorless_total_bytes=20147` (`5037` tokens), **`token_reduction_pct=91.27308638552964`**, `max_dirty_dependents_recomputed=0`, `incremental_delta_latency: { samples: 21, p50_ms: 9.786051, p95_ms: 10.518547, p99_ms: 10.753381, max_ms: 10.753381 }`.
- **`g_m22_2_a2a_profiles.json`:** `public_cards_clean=true`, `adversarial_cases=59/59` (`100.0%`), `denial_scenarios=4/4` (**`100.0%`**), `permitted_t1_ok=true`, `t2_leaked_count=0`, `cross_tenant_leaked_count=0`, `secret_leaked_count=0`, `access_control_latency: { samples: 100, p50_ms: 0.015131, p95_ms: 0.037037, p99_ms: 0.05438, max_ms: 0.05438 }`.
- **`g_m22_3_docs_obsidian.json`:** `public_notes_count=20`, `private_files_count=5`, `visible_document_count=21`, `full_index_ms=5.595357`, `incremental_reindex_latency: { samples: 21, p50_ms: 2.1961060000000003, p95_ms: 2.59056, p99_ms: 2.724729, max_ms: 2.724729 }`, `outline_leaks=0`, `search_leaks=0`, `backlink_leaks=0`, `task_leaks=0`, `canvas_leaks=0`, `total_leaks=0`.
- **`g_m22_4_media_cost_guard.json`:** `raw_media_bytes=262144`, `artifact_ref_json_bytes=284`, `simulated_inline_base64_json_bytes=349592`, **`byte_reduction_pct=99.9187624430765`**, `artifact_ref_hash_latency: { samples: 20, p50_ms: 1.2945389999999999, p95_ms: 1.711682, p99_ms: 1.711682, max_ms: 1.711682 }`, `matrix=6/6` (`100.0%`).
