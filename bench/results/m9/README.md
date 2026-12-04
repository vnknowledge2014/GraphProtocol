# GAP-Bench M9 Capability Results (`GAP v1.2a`, `ADR-021`, `WP-M9-10`)

- **Git commit:** `c7b26d2`
- **Platform:** `macos/x86_64` (`release` profile)
- **Deterministic seed:** `0x4741504D39000001`

## M9 Gate Verdicts

| Gate | Criterion | Verdict |
|---|---|---|
| `columnar_analytics` (`GQL-073`, `DATA-005`) | Lossless encode/decode & compact JSON reduction `>= 20%` | **PASS** |
| `batched_foreach_adapters` (`INV-18`) | 1-RT coalesced batching across Hasura `_in`, NDC `variables[]`, OLAP `IN`, Surreal `INSIDE $ids` | **PASS** |
| `subscription_sse_relay` (`GQLX-009`, `SEC-050`, `INV-12`) | Per-event authorizer + `@pii` mask + `<gap:untrusted>` taint + drop cancel | **PASS** |

## Measured M9 Cells

| Suite | `N` | Workload | Ops | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Batched / Unbatched Calls | Columnar Savings | Verdict |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---|
| `columnar_analytics` | 50 | `columnar_encode_decode_savings` | 1250 | 0.068 | 0.071 | 0.161 | 450025.1 | 1 / 1 | 51.5% | **PASS** |
| `columnar_analytics` | 200 | `columnar_encode_decode_savings` | 5000 | 0.277 | 0.425 | 0.446 | 431489.0 | 1 / 1 | 52.1% | **PASS** |
| `columnar_analytics` | 1000 | `columnar_encode_decode_savings` | 25000 | 1.398 | 1.839 | 1.966 | 417214.9 | 1 / 1 | 52.2% | **PASS** |
| `batched_foreach_adapters` | 10 | `hasura_in_foreach` | 100 | 0.052 | 0.297 | 0.297 | 125923.2 | 1 / 10 | n/a | **PASS** |
| `batched_foreach_adapters` | 10 | `ndc_variables_foreach` | 100 | 0.062 | 0.155 | 0.155 | 136929.7 | 1 / 10 | n/a | **PASS** |
| `batched_foreach_adapters` | 10 | `olap_in_foreach` | 100 | 0.201 | 0.300 | 0.300 | 45472.6 | 1 / 10 | n/a | **PASS** |
| `batched_foreach_adapters` | 10 | `surreal_inside_foreach` | 100 | 0.079 | 0.158 | 0.158 | 113115.4 | 1 / 10 | n/a | **PASS** |
| `batched_foreach_adapters` | 50 | `hasura_in_foreach` | 500 | 0.217 | 0.311 | 0.311 | 218081.5 | 1 / 50 | n/a | **PASS** |
| `batched_foreach_adapters` | 50 | `ndc_variables_foreach` | 500 | 0.288 | 0.374 | 0.374 | 167513.3 | 1 / 50 | n/a | **PASS** |
| `batched_foreach_adapters` | 50 | `olap_in_foreach` | 500 | 3.855 | 4.486 | 4.486 | 12752.7 | 1 / 50 | n/a | **PASS** |
| `batched_foreach_adapters` | 50 | `surreal_inside_foreach` | 500 | 0.299 | 0.334 | 0.334 | 163759.2 | 1 / 50 | n/a | **PASS** |
| `batched_foreach_adapters` | 200 | `hasura_in_foreach` | 2000 | 0.758 | 0.808 | 0.808 | 261193.6 | 4 / 200 | n/a | **PASS** |
| `batched_foreach_adapters` | 200 | `ndc_variables_foreach` | 2000 | 1.085 | 1.145 | 1.145 | 183033.2 | 4 / 200 | n/a | **PASS** |
| `batched_foreach_adapters` | 200 | `olap_in_foreach` | 2000 | 97.828 | 105.616 | 105.616 | 2132.7 | 1 / 200 | n/a | **PASS** |
| `batched_foreach_adapters` | 200 | `surreal_inside_foreach` | 2000 | 1.095 | 1.847 | 1.847 | 161032.9 | 4 / 200 | n/a | **PASS** |
| `subscription_sse_relay` | 10 | `sub_authz_pii_taint_cancel` | 50 | 0.247 | 0.467 | 0.467 | 33196.3 | 1 / 1 | n/a | **PASS** |
| `subscription_sse_relay` | 50 | `sub_authz_pii_taint_cancel` | 250 | 0.810 | 0.827 | 0.827 | 62545.0 | 1 / 1 | n/a | **PASS** |
| `subscription_sse_relay` | 200 | `sub_authz_pii_taint_cancel` | 1000 | 2.626 | 3.078 | 3.078 | 72373.6 | 1 / 1 | n/a | **PASS** |
