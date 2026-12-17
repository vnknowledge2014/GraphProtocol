# Spec-to-Test Traceability Matrix (`VER-001`..`VER-003`)

Generated mechanically by [`dist/generate-traceability.py`](../dist/generate-traceability.py) from `tools/spec_trace.py --strict`.

## Summary Metrics

| Metric | Value |
|---|---:|
| Total normative requirements | 502 |
| `MUST` / `MUST NOT` requirements | 209 |
| Non-`MUST` requirements (`SHOULD`/`MAY`) | 293 |
| Total test/conformance `spec:` markers | 5298 |
| Uncovered `MUST` requirements | 0 |
| Unknown `spec:` test markers | 0 |

## Coverage Breakdown by Specification File

| Specification File | Requirements | `MUST` | Tested | Uncovered `MUST` | Markers |
|---|---:|---:|---:|---:|---:|
| `spec/01-architecture.md` | 30 | 4 | 29 | 0 | 754 |
| `spec/02-gap-ql.md` | 31 | 19 | 31 | 0 | 499 |
| `spec/03-ngc.md` | 46 | 30 | 43 | 0 | 561 |
| `spec/04-routing.md` | 69 | 16 | 61 | 0 | 294 |
| `spec/05-ingestion.md` | 45 | 19 | 45 | 0 | 408 |
| `spec/06-runtime.md` | 47 | 2 | 46 | 0 | 331 |
| `spec/07-security.md` | 65 | 6 | 51 | 0 | 641 |
| `spec/08-operations.md` | 14 | 2 | 11 | 0 | 118 |
| `spec/09-compat.md` | 33 | 9 | 31 | 0 | 430 |
| `spec/10-receipts.md` | 11 | 7 | 11 | 0 | 210 |
| `spec/11-vector.md` | 12 | 5 | 12 | 0 | 147 |
| `spec/12-pipeline.md` | 13 | 8 | 13 | 0 | 336 |
| `spec/13-federation.md` | 14 | 10 | 14 | 0 | 249 |
| `spec/14-graphql-ecosystem.md` | 10 | 10 | 10 | 0 | 60 |
| `spec/15-ndc-bridge.md` | 8 | 8 | 8 | 0 | 37 |
| `spec/16-data-adapters.md` | 15 | 15 | 15 | 0 | 71 |
| `spec/17-local-lan-and-scale.md` | 23 | 23 | 23 | 0 | 94 |
| `spec/18-lmax-high-throughput.md` | 16 | 16 | 16 | 0 | 58 |

## Requirement-to-Test Mapping

### `spec/01-architecture.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `ARC-001` | 52 | `MUST` | 7 | `adapters/gap-ngc-peer/src/lib.rs:74`, `adapters/gap-ngc-peer/tests/peer_connector.rs:108`, `adapters/gap-ngc-vector/src/lib.rs:47`, `adapters/gap-ngc-vector/tests/vector_connector.rs:112` (+3 more) |
| `ARC-002` | 53 | `MUST` | 6 | `adapters/gap-ngc-peer/src/lib.rs:74`, `adapters/gap-ngc-peer/tests/peer_connector.rs:108`, `adapters/gap-ngc-vector/src/lib.rs:47`, `adapters/gap-ngc-vector/tests/vector_connector.rs:112` (+2 more) |
| `ARC-007` | 54 | `MUST` | 18 | `adapters/gap-mcp/tests/inbound/wire.rs:20`, `crates/gap-conformance/src/driver.rs:805`, `crates/gap-core/src/net.rs:193`, `crates/gap-core/src/traits.rs:471` (+14 more) |
| `ARC-003` | 55 | non-MUST | 5 | `crates/gap-s1/src/candle/mmap.rs:251`, `crates/gap-s1/src/candle/mmap.rs:271`, `crates/gap-s1/tests/golden/main.rs:187`, `crates/gap-s1/tests/golden/main.rs:435` (+1 more) |
| `ARC-004` | 56 | non-MUST | 0 | _none_ |
| `ARC-005` | 98 | non-MUST | 14 | `crates/gap-core/src/ids.rs:918`, `crates/gap-core/src/ids.rs:1014`, `crates/gap-core/src/ids.rs:1035`, `crates/gap-core/src/ord_map.rs:485` (+10 more) |
| `ARC-006` | 99 | `MUST` | 3 | `crates/gap-balance/tests/alloc_free.rs:93`, `crates/gap-core/src/snapshot/mod.rs:629`, `crates/gap-core/src/snapshot/mod.rs:731` |
| `INV-01` | 109 | non-MUST | 31 | `adapters/gap-mcp/tests/inbound/wire.rs:924`, `adapters/gap-ngc-peer/tests/peer_connector.rs:3299`, `crates/gap-exec/tests/e2e_and_tower.rs:584`, `crates/gap-plan/tests/cache_and_hostile.rs:27` (+27 more) |
| `INV-02` | 110 | non-MUST | 52 | `adapters/gap-ngc-peer/tests/peer_connector.rs:4782`, `crates/gap-balance/src/registry.rs:488`, `crates/gap-balance/src/time.rs:31`, `crates/gap-conformance/src/report.rs:294` (+48 more) |
| `INV-03` | 111 | non-MUST | 1 | `crates/gap-transport/tests/engine_and_modules.rs:49` |
| `INV-04` | 112 | non-MUST | 44 | `adapters/gap-ngc-graphql/src/auth.rs:1481`, `crates/gap-exec/src/mutate/tests.rs:777`, `crates/gap-exec/src/subscribe.rs:949`, `crates/gap-exec/tests/pipeline_execution.rs:507` (+40 more) |
| `INV-05` | 113 | non-MUST | 14 | `adapters/gap-mcp/tests/inbound/discovery.rs:199`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:105`, `adapters/gap-ngc-vector/tests/vector_connector.rs:263`, `adapters/gap-ngc-vector/tests/vector_connector.rs:946` (+10 more) |
| `INV-06` | 114 | non-MUST | 18 | `crates/gap-core/src/joingraph/mod.rs:344`, `crates/gap-core/src/joingraph/mod.rs:364`, `crates/gap-core/src/joingraph/mod.rs:408`, `crates/gap-exec/src/shadow/mod.rs:376` (+14 more) |
| `INV-07` | 115 | non-MUST | 1 | `adapters/gap-a2a/src/tests.rs:157` |
| `INV-08` | 116 | non-MUST | 16 | `adapters/gap-ngc-peer/src/stdio_transport.rs:1910`, `adapters/gap-ngc-peer/tests/peer_connector.rs:172`, `adapters/gap-ngc-peer/tests/peer_connector.rs:2024`, `adapters/gap-ngc-peer/tests/peer_connector.rs:5596` (+12 more) |
| `INV-09` | 117 | non-MUST | 136 | `adapters/gap-a2a/src/tests.rs:292`, `adapters/gap-ngc-graphql/src/auth.rs:1481`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:340`, `adapters/gap-ngc-ndc/src/tests.rs:564` (+132 more) |
| `INV-10` | 118 | non-MUST | 3 | `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:177`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:329`, `crates/gap-balance/src/registry.rs:433` |
| `INV-11` | 119 | non-MUST | 14 | `adapters/gap-agui/tests/agui_wire.rs:6514`, `adapters/gap-agui/tests/agui_wire.rs:6808`, `adapters/gap-mcp/tests/inbound/spotlight.rs:3695`, `adapters/gap-mcp/tests/inbound/spotlight.rs:3870` (+10 more) |
| `INV-12` | 120 | non-MUST | 44 | `adapters/gap-mcp/tests/outbound/connector.rs:272`, `adapters/gap-mcp/tests/outbound/connector.rs:337`, `adapters/gap-ngc-graphql/src/auth.rs:1553`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:902` (+40 more) |
| `INV-13` | 121 | non-MUST | 5 | `crates/gap-exec/src/tasks/tests.rs:336`, `crates/gap-exec/tests/task_crash_recovery.rs:93`, `crates/gap-store/src/distributed/tests.rs:262`, `crates/gap-store/src/tasks/tests.rs:24` (+1 more) |
| `INV-14` | 122 | non-MUST | 11 | `crates/gap-ingest/src/proposals/tests.rs:102`, `crates/gap-sec/src/audit/tests.rs:33`, `crates/gap-server/tests/m8_runtime/tasks_and_direct_mutations.rs:494`, `crates/gap-store/src/audit/sequencer.rs:1477` (+7 more) |
| `INV-15` | 123 | non-MUST | 184 | `adapters/gap-a2a/src/tests.rs:550`, `adapters/gap-mcp/src/outbound/config.rs:127`, `adapters/gap-mcp/src/outbound/error.rs:165`, `adapters/gap-mcp/src/outbound/error.rs:215` (+180 more) |
| `INV-16` | 124 | non-MUST | 7 | `crates/gap-snapshot/src/publisher/mod.rs:1221`, `crates/gap-snapshot/src/publisher/mod.rs:1324`, `crates/gap-snapshot/src/rollback/mod.rs:511`, `crates/gap-snapshot/src/rollback/mod.rs:632` (+3 more) |
| `INV-17` | 125 | non-MUST | 20 | `crates/gap-cli/tests/cli.rs:1237`, `crates/gap-core/src/traits.rs:471`, `crates/gap-models/tests/embedding_codecs.rs:530`, `crates/gap-models/tests/embedding_codecs.rs:570` (+16 more) |
| `INV-18` | 126 | non-MUST | 41 | `adapters/gap-mcp/tests/outbound/connector.rs:373`, `adapters/gap-ngc-graphql/src/rewrite.rs:1279`, `adapters/gap-ngc-graphql/src/rewrite.rs:1360`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:728` (+37 more) |
| `INV-19` | 127 | non-MUST | 23 | `adapters/gap-ngc-peer/tests/peer_connector.rs:455`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1294`, `crates/gap-ngc-sdk/tests/peer_service.rs:1701`, `crates/gap-server/tests/m8_runtime/facades_and_tainted_sagas.rs:1274` (+19 more) |
| `INV-20` | 128 | non-MUST | 23 | `adapters/gap-a2a/src/tests.rs:966`, `adapters/gap-a2a/tests/loop_and_wire.rs:291`, `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/src/stdio_transport.rs:1910` (+19 more) |
| `ARC-010` | 131 | non-MUST | 7 | `crates/gap-core/src/clock.rs:396`, `crates/gap-core/src/clock.rs:415`, `crates/gap-core/src/clock.rs:443`, `crates/gap-core/src/ids.rs:1052` (+3 more) |
| `ARC-011` | 132 | non-MUST | 4 | `crates/gap-core/src/traits.rs:494`, `crates/gap-transport/src/shed/mod.rs:599`, `crates/gap-transport/tests/admission.rs:145`, `crates/gap-transport/tests/deadlines_and_sse.rs:295` |
| `ARC-012` | 133 | non-MUST | 2 | `crates/gap-core/src/traits.rs:494`, `crates/gap-transport/tests/deadlines_and_sse.rs:295` |

### `spec/02-gap-ql.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `GQL-001` | 6 | `MUST` | 23 | `conformance/a2a/003_data_task_query.json:8`, `conformance/gql/001_valid_list.json:7`, `conformance/gql/002_valid_variables.json:7`, `conformance/gql/003_valid_variable_supplied.json:7` (+19 more) |
| `GQL-002` | 7 | `MUST` | 139 | `conformance/a2a/002_text_resolve_typename.json:8`, `conformance/a2a/004_task_state_surface.json:8`, `conformance/gql/002_valid_variables.json:8`, `conformance/gql/003_valid_variable_supplied.json:8` (+135 more) |
| `GQL-003` | 8 | non-MUST | 52 | `adapters/gap-ngc-graphql/tests/graphql_connector.rs:908`, `conformance/gql/001_valid_list.json:8`, `conformance/gql/010_parse_unterminated.json:8`, `conformance/gql/011_parse_empty.json:8` (+48 more) |
| `GQL-004` | 9 | `MUST` | 27 | `adapters/gap-ngc-graphql/tests/graphql_connector.rs:433`, `adapters/gap-ngc-openapi/src/extract.rs:1363`, `adapters/gap-ngc-openapi/src/schema.rs:659`, `adapters/gap-ngc-openapi/src/schema.rs:716` (+23 more) |
| `GQL-010` | 248 | `MUST` | 11 | `conformance/gql/057_discovery_metagraph.json:7`, `crates/gap-exec/src/traverse/mod.rs:1312`, `crates/gap-plan/src/traverse/mod.rs:1262`, `crates/gap-plan/src/traverse/mod.rs:1303` (+7 more) |
| `GQL-011` | 249 | `MUST` | 3 | `adapters/gap-mcp/tests/inbound/discovery.rs:199`, `adapters/gap-mcp/tests/inbound/discovery.rs:272`, `crates/gap-server/tests/m8_runtime/discovery_and_federation.rs:5` |
| `GQL-012` | 250 | `MUST` | 1 | `crates/gap-route/tests/discovery_and_conformal.rs:477` |
| `GQL-020` | 262 | non-MUST | 7 | `adapters/gap-mcp/tests/inbound/discovery.rs:272`, `adapters/gap-mcp/tests/inbound/discovery.rs:344`, `conformance/mcp/08-gap-search-and-describe.json:4`, `crates/gap-route/tests/discovery_and_conformal.rs:619` (+3 more) |
| `GQL-021` | 263 | `MUST` | 3 | `adapters/gap-mcp/tests/inbound/discovery.rs:272`, `adapters/gap-mcp/tests/inbound/discovery.rs:344`, `crates/gap-route/tests/discovery_and_conformal.rs:619` |
| `GQL-022` | 264 | `MUST` | 9 | `adapters/gap-mcp/src/inbound/result.rs:735`, `adapters/gap-mcp/src/inbound/result.rs:759`, `adapters/gap-mcp/tests/inbound/discovery.rs:272`, `adapters/gap-mcp/tests/inbound/discovery.rs:344` (+5 more) |
| `GQL-023` | 265 | `MUST` | 4 | `adapters/gap-mcp/tests/inbound/discovery.rs:19`, `conformance/gql/057_discovery_metagraph.json:8`, `conformance/mcp/08-gap-search-and-describe.json:4`, `crates/gap-route/tests/discovery_and_conformal.rs:619` |
| `GQL-024` | 266 | non-MUST | 6 | `adapters/gap-mcp/tests/inbound/discovery.rs:84`, `conformance/gql/055_discovery_typename.json:8`, `conformance/gql/056_discovery_schema_introspection.json:7`, `crates/gap-ql/src/visibility.rs:969` (+2 more) |
| `GQL-025` | 267 | `MUST` | 5 | `crates/gap-server/src/wiring_s1.rs:1779`, `crates/gap-server/tests/m18_s1_decision_v2.rs:283`, `crates/gap-server/tests/m18_s1_decision_v2.rs:488`, `crates/gap-server/tests/m18_s1_decision_v2.rs:680` (+1 more) |
| `GQL-030` | 299 | `MUST` | 7 | `crates/gap-core/src/error.rs:1067`, `crates/gap-ingest/tests/federation_ingest.rs:661`, `crates/gap-ql/src/directives.rs:782`, `crates/gap-server/tests/m8_adversarial/tier5_r14_p2_regressions/r14_r15.rs:1529` (+3 more) |
| `GQL-031` | 300 | non-MUST | 4 | `crates/gap-core/src/joingraph/mod.rs:364`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2307`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2524`, `crates/gap-ql/src/directives.rs:867` |
| `GQL-032` | 301 | non-MUST | 3 | `crates/gap-exec/tests/pipeline_execution.rs:4632`, `crates/gap-ql/src/directives.rs:974`, `crates/gap-snapshot/tests/compose.rs:1095` |
| `GQL-050` | 318 | `MUST` | 23 | `conformance/a2a/001_agent_card_metagraph.json:8`, `conformance/a2a/005_trace_context_surface.json:8`, `conformance/gql/043_cost_scalar_root.json:8`, `conformance/gql/044_cost_object_field.json:8` (+19 more) |
| `GQL-051` | 319 | non-MUST | 15 | `crates/gap-exec/src/response.rs:731`, `crates/gap-exec/src/response.rs:780`, `crates/gap-exec/src/response.rs:906`, `crates/gap-exec/src/response.rs:1003` (+11 more) |
| `GQL-060` | 323 | non-MUST | 5 | `crates/gap-core/src/config.rs:1976`, `crates/gap-ql/src/lib.rs:343`, `crates/gap-ql/src/persisted.rs:513`, `crates/gap-ql/tests/pipeline_validation.rs:545` (+1 more) |
| `GQL-061` | 324 | non-MUST | 10 | `adapters/gap-mcp/tests/inbound/discovery.rs:147`, `conformance/gql/051_persisted_hash_matches.json:7`, `conformance/gql/052_persisted_hash_mismatch.json:7`, `conformance/gql/053_persisted_hash_malformed.json:7` (+6 more) |
| `GQL-062` | 325 | `MUST` | 27 | `adapters/gap-mcp/tests/inbound/discovery.rs:84`, `adapters/gap-mcp/tests/inbound/discovery.rs:147`, `adapters/gap-mcp/tests/inbound/discovery.rs:199`, `adapters/gap-mcp/tests/inbound/discovery.rs:392` (+23 more) |
| `GQL-063` | 326 | `MUST` | 4 | `crates/gap-cli/tests/cli.rs:612`, `crates/gap-core/src/config.rs:2733`, `crates/gap-ql/src/validate.rs:1561`, `crates/gap-transport/tests/anti_harvesting.rs:66` |
| `GQL-064` | 327 | `MUST` | 3 | `crates/gap-cli/tests/cli.rs:612`, `crates/gap-core/src/config.rs:2733`, `crates/gap-transport/tests/anti_harvesting.rs:128` |
| `GQL-040` | 343 | `MUST` | 26 | `adapters/gap-ngc-ndc/src/tests.rs:959`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:671`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:974`, `conformance/gql/037_limits_depth_at_maximum.json:7` (+22 more) |
| `GQL-041` | 344 | non-MUST | 27 | `conformance/gql/043_cost_scalar_root.json:7`, `conformance/gql/044_cost_object_field.json:7`, `conformance/gql/045_cost_object_fields.json:7`, `conformance/gql/046_cost_list_first_below_list_size.json:7` (+23 more) |
| `GQL-042` | 345 | non-MUST | 4 | `crates/gap-core/src/joingraph/mod.rs:408`, `crates/gap-ingest/src/gates/mod.rs:2220`, `crates/gap-plan/src/join/mod.rs:619`, `crates/gap-ql/src/cost.rs:700` |
| `GQL-043` | 346 | non-MUST | 7 | `crates/gap-exec/src/traverse/mod.rs:1171`, `crates/gap-plan/src/traverse/mod.rs:1262`, `crates/gap-plan/tests/pipeline_plan.rs:904`, `crates/gap-ql/src/validate.rs:1505` (+3 more) |
| `GQL-070` | 349 | `MUST` | 19 | `adapters/gap-mcp/tests/inbound/discovery.rs:84`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:119`, `conformance/gql/012_validation_unknown_field.json:8`, `conformance/gql/013_validation_unknown_nested_field.json:8` (+15 more) |
| `GQL-071` | 350 | non-MUST | 3 | `crates/gap-core/src/error.rs:1038`, `crates/gap-core/src/error.rs:1090`, `crates/gap-ingest/src/proposals/tests.rs:770` |
| `GQL-072` | 351 | `MUST` | 14 | `adapters/gap-ngc-ndc/src/tests.rs:1363`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:683`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:119`, `crates/gap-conformance/tests/conformance_gql.rs:93` (+10 more) |
| `GQL-073` | 398 | `MUST` | 8 | `conformance/data_adapters/01_olap_columnar_and_partition_gate.json:4`, `conformance/graphql_ecosystem/01_columnar_and_subscription_gate.json:4`, `crates/gap-conformance/tests/conformance_m9.rs:128`, `crates/gap-conformance/tests/conformance_m9.rs:143` (+4 more) |

### `spec/03-ngc.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `NGC-001` | 7 | non-MUST | 16 | `crates/gap-conformance/src/ngc_kit/selftest.rs:154`, `crates/gap-ngc-sdk/tests/json_mapping.rs:813`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:358`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:985` (+12 more) |
| `NGC-002` | 8 | `MUST` | 8 | `adapters/gap-ngc-peer/tests/peer_connector.rs:2530`, `crates/gap-ngc-sdk/tests/json_mapping.rs:38`, `crates/gap-ngc-sdk/tests/json_mapping.rs:208`, `crates/gap-ngc-sdk/tests/json_mapping.rs:813` (+4 more) |
| `NGC-003` | 9 | non-MUST | 10 | `crates/gap-ngc-sdk/tests/json_mapping.rs:38`, `crates/gap-ngc-sdk/tests/json_mapping.rs:813`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:358`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:985` (+6 more) |
| `NGC-004` | 10 | `MUST` | 2 | `crates/gap-proto/src/lib.rs:61`, `crates/gap-proto/tests/service_shape.rs:239` |
| `NGC-010` | 13 | `MUST` | 17 | `adapters/gap-mcp/src/outbound/map.rs:788`, `adapters/gap-mcp/tests/outbound/connector.rs:82`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:5`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:808` (+13 more) |
| `NGC-011` | 14 | `MUST` | 8 | `crates/gap-snapshot/src/canonical.rs:272`, `crates/gap-snapshot/src/canonical.rs:349`, `crates/gap-snapshot/src/canonical.rs:370`, `crates/gap-snapshot/src/canonical.rs:411` (+4 more) |
| `NGC-012` | 15 | `MUST` | 12 | `adapters/gap-mcp/src/outbound/map.rs:698`, `adapters/gap-mcp/tests/outbound/connector.rs:82`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:5`, `adapters/gap-ngc-openapi/src/extract.rs:1363` (+8 more) |
| `NGC-013` | 16 | `MUST` | 9 | `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:5`, `adapters/gap-ngc-openapi/src/document.rs:616`, `adapters/gap-ngc-openapi/src/document.rs:670`, `adapters/gap-ngc-openapi/src/schema.rs:659` (+5 more) |
| `NGC-014` | 17 | non-MUST | 1 | `adapters/gap-ngc-grpc/tests/grpc_connector.rs:623` |
| `NGC-015` | 18 | non-MUST | 5 | `adapters/gap-ngc-openapi/src/connector/tests/retry_and_auth_tests.rs:354`, `crates/gap-conformance/src/ngc_kit/selftest.rs:71`, `crates/gap-core/src/joingraph/mod.rs:344`, `crates/gap-core/src/joingraph/mod.rs:384` (+1 more) |
| `NGC-016` | 19 | non-MUST | 0 | _none_ |
| `NGC-020` | 22 | `MUST` | 57 | `adapters/gap-mcp/tests/outbound/connector.rs:373`, `adapters/gap-mcp/tests/outbound/connector.rs:431`, `adapters/gap-ngc-graphql/src/connector.rs:1274`, `adapters/gap-ngc-graphql/src/rewrite.rs:1279` (+53 more) |
| `NGC-021` | 23 | `MUST` | 16 | `adapters/gap-mcp/tests/outbound/connector.rs:496`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:771`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:5`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:332` (+12 more) |
| `NGC-022` | 24 | `MUST` | 15 | `adapters/gap-mcp/tests/outbound/connector.rs:496`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:771`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:5`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:149` (+11 more) |
| `NGC-023` | 25 | `MUST` | 15 | `adapters/gap-mcp/tests/outbound/connector.rs:496`, `adapters/gap-mcp/tests/outbound/connector.rs:674`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:433`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:5` (+11 more) |
| `NGC-024` | 26 | `MUST` | 1 | `adapters/gap-ngc-sql/tests/sql_connector.rs:424` |
| `NGC-025` | 27 | `MUST` | 36 | `adapters/gap-mcp/tests/outbound/connector.rs:272`, `adapters/gap-mcp/tests/outbound/connector.rs:306`, `adapters/gap-mcp/tests/outbound/connector.rs:431`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:908` (+32 more) |
| `NGC-026` | 28 | `MUST` | 28 | `adapters/gap-mcp/tests/outbound/connector.rs:373`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:595`, `adapters/gap-ngc-grpc/tests/grpc_connector.rs:824`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:660` (+24 more) |
| `NGC-027` | 29 | `MUST` | 38 | `adapters/gap-mcp/tests/outbound/connector.rs:471`, `adapters/gap-mcp/tests/outbound/connector.rs:692`, `adapters/gap-ngc-graphql/src/connector.rs:1274`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:728` (+34 more) |
| `NGC-030` | 32 | `MUST` | 16 | `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:177`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:329`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:412`, `adapters/gap-ngc-peer/tests/peer_connector.rs:953` (+12 more) |
| `NGC-031` | 33 | `MUST` | 17 | `adapters/gap-ngc-peer/tests/peer_connector.rs:953`, `crates/gap-conformance/src/ngc_kit/selftest.rs:30`, `crates/gap-conformance/src/ngc_kit/selftest.rs:42`, `crates/gap-conformance/src/ngc_kit/selftest.rs:71` (+13 more) |
| `NGC-032` | 34 | `MUST` | 11 | `adapters/gap-ngc-ndc/src/tests.rs:1076`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:258`, `adapters/gap-ngc-peer/tests/peer_connector.rs:953`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1187` (+7 more) |
| `NGC-033` | 35 | non-MUST | 2 | `crates/gap-exec/src/mutate/tests.rs:526`, `crates/gap-exec/src/saga/mod.rs:711` |
| `NGC-040` | 38 | non-MUST | 0 | _none_ |
| `NGC-041` | 39 | non-MUST | 1 | `adapters/gap-a2a/tests/loop_and_wire.rs:381` |
| `NGC-042` | 40 | `MUST` | 6 | `adapters/gap-a2a/tests/loop_and_wire.rs:291`, `adapters/gap-ngc-peer/tests/peer_connector.rs:277`, `adapters/gap-ngc-peer/tests/peer_connector.rs:407`, `adapters/gap-ngc-peer/tests/peer_proptest.rs:25` (+2 more) |
| `NGC-050` | 43 | `MUST` | 10 | `adapters/gap-ngc-ndc/src/tests.rs:415`, `adapters/gap-ngc-ndc/src/tests.rs:1294`, `adapters/gap-ngc-peer/tests/peer_connector.rs:831`, `adapters/gap-ngc-sql/src/sketch.rs:139` (+6 more) |
| `NGC-051` | 44 | `MUST` | 3 | `crates/gap-ingest/src/gates/join_verify/mod.rs:1275`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1321`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1377` |
| `NGC-052` | 45 | non-MUST | 2 | `adapters/gap-ngc-peer/tests/peer_connector.rs:2530`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1275` |
| `NGC-060` | 48 | `MUST` | 23 | `adapters/gap-mcp/src/outbound/error.rs:185`, `adapters/gap-mcp/src/outbound/map.rs:804`, `adapters/gap-mcp/tests/outbound/connector.rs:496`, `adapters/gap-mcp/tests/outbound/connector.rs:674` (+19 more) |
| `NGC-061` | 49 | `MUST` | 20 | `adapters/gap-mcp/src/outbound/error.rs:165`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:148`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:433`, `adapters/gap-ngc-openapi/src/connector/tests/retry_and_auth_tests.rs:861` (+16 more) |
| `NGC-062` | 50 | non-MUST | 6 | `crates/gap-ngc-sdk/tests/error_and_scope.rs:129`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:694`, `crates/gap-ngc-sdk/tests/transports.rs:736`, `crates/gap-ngc-sdk/tests/transports.rs:1006` (+2 more) |
| `NGC-063` | 53 | non-MUST | 13 | `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:412`, `adapters/gap-ngc-peer/tests/peer_connector.rs:5192`, `adapters/gap-ngc-vector/tests/vector_connector.rs:6054`, `crates/gap-exec/src/exec/error.rs:318` (+9 more) |
| `NGC-070` | 54 | `MUST` | 14 | `adapters/gap-mcp/tests/outbound/connector.rs:628`, `adapters/gap-ngc-sql/tests/sql_connector.rs:220`, `crates/gap-balance/src/slot.rs:417`, `crates/gap-conformance/src/ngc_kit/selftest.rs:30` (+10 more) |
| `NGC-071` | 55 | `MUST` | 9 | `adapters/gap-mcp/tests/outbound/connector.rs:337`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:1150`, `adapters/gap-ngc-vector/tests/vector_connector.rs:818`, `crates/gap-exec/src/connector_layer/mod.rs:1615` (+5 more) |
| `NGC-072` | 56 | `MUST` | 3 | `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:1150`, `adapters/gap-ngc-openapi/src/fixture.rs:669`, `crates/gap-balance/src/slot.rs:417` |
| `NGC-080` | 59 | non-MUST | 3 | `crates/gap-ngc-sdk/tests/error_and_scope.rs:281`, `crates/gap-ngc-sdk/tests/transports.rs:36`, `crates/gap-ngc-sdk/tests/transports.rs:736` |
| `NGC-081` | 60 | non-MUST | 1 | `crates/gap-sec/src/authn/tests.rs:687` |
| `NGC-082` | 61 | `MUST` | 2 | `adapters/gap-ngc-cli/src/tests.rs:153`, `tests/security/sandbox/sandbox_smoke.rs:282` |
| `NGC-090` | 64 | non-MUST | 6 | `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:1150`, `adapters/gap-ngc-peer/tests/peer_connector.rs:6088`, `crates/gap-ngc-sdk/tests/error_and_scope.rs:360`, `crates/gap-ngc-sdk/tests/foreach_props.rs:661` (+2 more) |
| `NGC-091` | 65 | non-MUST | 34 | `adapters/gap-ngc-openapi/src/connector/tests/retry_and_auth_tests.rs:5`, `adapters/gap-ngc-openapi/src/fixture.rs:669`, `adapters/gap-ngc-openapi/src/upstream.rs:582`, `crates/gap-conformance/src/cli.rs:431` (+30 more) |
| `NGC-092` | 66 | non-MUST | 0 | _none_ |
| `NGC-093` | 67 | `MUST` | 23 | `crates/gap-ngc-sdk/tests/error_and_scope.rs:245`, `crates/gap-ngc-sdk/tests/error_and_scope.rs:438`, `crates/gap-ngc-sdk/tests/error_and_scope.rs:488`, `crates/gap-ngc-sdk/tests/error_and_scope.rs:534` (+19 more) |
| `NGC-094` | 68 | `MUST` | 7 | `crates/gap-ngc-sdk/src/core.rs:808`, `crates/gap-ngc-sdk/tests/error_and_scope.rs:201`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:358`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:694` (+3 more) |
| `NGC-095` | 69 | `MUST` | 11 | `crates/gap-ngc-sdk/tests/transport_matrix.rs:358`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:694`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:985`, `crates/gap-ngc-sdk/tests/transports.rs:383` (+7 more) |
| `NGC-096` | 70 | `MUST` | 24 | `adapters/gap-ngc-graphql/src/connector.rs:1274`, `adapters/gap-ngc-grpc/src/connector.rs:782`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:1297`, `adapters/gap-ngc-peer/src/connector.rs:2005` (+20 more) |

### `spec/04-routing.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `RTE-001` | 14 | non-MUST | 2 | `crates/gap-index/src/lib.rs:1975`, `crates/gap-index/src/lib.rs:2046` |
| `RTE-002` | 15 | non-MUST | 5 | `crates/gap-models/src/lib.rs:1306`, `crates/gap-route/tests/embedding_model_lock.rs:350`, `crates/gap-snapshot/src/cache/tests.rs:487`, `crates/gap-snapshot/tests/handle.rs:605` (+1 more) |
| `RTE-003` | 16 | non-MUST | 1 | `crates/gap-index/src/lib.rs:1858` |
| `RTE-004` | 17 | non-MUST | 1 | `crates/gap-index/src/lib.rs:1875` |
| `RTE-005` | 18 | non-MUST | 2 | `crates/gap-index/src/lib.rs:1904`, `crates/gap-index/src/lib.rs:2046` |
| `RTE-006` | 19 | non-MUST | 2 | `crates/gap-index/src/lib.rs:1952`, `crates/gap-index/src/lib.rs:1975` |
| `RTE-007` | 20 | `MUST` | 21 | `crates/gap-cli/tests/cli.rs:695`, `crates/gap-cli/tests/cli.rs:1237`, `crates/gap-core/src/config.rs:2053`, `crates/gap-core/src/config/embeddings.rs:418` (+17 more) |
| `RTE-008` | 21 | `MUST` | 27 | `crates/gap-cli/tests/cli.rs:695`, `crates/gap-cli/tests/cli.rs:1237`, `crates/gap-core/src/config/embeddings.rs:418`, `crates/gap-core/src/config/embeddings.rs:541` (+23 more) |
| `RTE-009` | 22 | `MUST` | 8 | `crates/gap-core/src/config/embeddings.rs:418`, `crates/gap-core/src/config/embeddings.rs:541`, `crates/gap-models/tests/embedding_codecs.rs:530`, `crates/gap-models/tests/embedding_codecs.rs:570` (+4 more) |
| `RTE-010` | 25 | non-MUST | 4 | `crates/gap-index/src/lib.rs:2085`, `crates/gap-sec/src/authz/tests.rs:483`, `crates/gap-server/tests/m8_runtime/discovery_and_federation.rs:5`, `crates/gap-server/tests/m8_runtime/discovery_and_federation.rs:562` |
| `RTE-011` | 26 | non-MUST | 1 | `crates/gap-server/tests/m8_runtime/discovery_and_federation.rs:5` |
| `RTE-020` | 29 | `MUST` | 3 | `crates/gap-route/tests/discovery_and_conformal.rs:163`, `crates/gap-s1/src/candle/sequence.rs:217`, `crates/gap-s1/tests/golden/main.rs:397` |
| `RTE-021` | 30 | non-MUST | 1 | `crates/gap-route/tests/discovery_and_conformal.rs:163` |
| `RTE-022` | 31 | non-MUST | 1 | `crates/gap-route/tests/discovery_and_conformal.rs:163` |
| `RTE-030` | 46 | non-MUST | 11 | `crates/gap-route/src/groups/mod.rs:904`, `crates/gap-route/src/groups/mod.rs:956`, `crates/gap-route/src/groups/mod.rs:1065`, `crates/gap-route/src/groups/mod.rs:1135` (+7 more) |
| `RTE-031` | 47 | `MUST` | 1 | `crates/gap-route/tests/discovery_and_conformal.rs:477` |
| `RTE-032` | 48 | non-MUST | 2 | `crates/gap-route/tests/discovery_and_conformal.rs:264`, `crates/gap-server/tests/m8_runtime/discovery_and_federation.rs:562` |
| `RTE-033` | 49 | non-MUST | 4 | `crates/gap-route/src/groups/mod.rs:904`, `crates/gap-route/src/groups/mod.rs:956`, `crates/gap-route/src/groups/mod.rs:1065`, `crates/gap-route/src/groups/mod.rs:1135` |
| `RTE-034` | 50 | non-MUST | 1 | `crates/gap-route/tests/discovery_and_conformal.rs:619` |
| `RTE-040` | 61 | non-MUST | 0 | _none_ |
| `RTE-041` | 62 | `MUST` | 9 | `crates/gap-route/tests/discovery_and_conformal.rs:890`, `crates/gap-s1/src/ort/tests.rs:26`, `crates/gap-s1/src/ort/tests.rs:104`, `crates/gap-s1/src/sidecar/tests.rs:51` (+5 more) |
| `RTE-042` | 63 | non-MUST | 8 | `crates/gap-route/src/s1_adapter/tests.rs:229`, `crates/gap-route/src/s1_adapter/tests.rs:424`, `crates/gap-route/tests/discovery_and_conformal.rs:264`, `crates/gap-s1/src/candle/sequence.rs:217` (+4 more) |
| `RTE-043` | 64 | non-MUST | 2 | `crates/gap-route/src/debias/tests.rs:35`, `crates/gap-route/src/debias/tests.rs:61` |
| `RTE-044` | 65 | non-MUST | 7 | `crates/gap-route/src/s1_adapter/tests.rs:622`, `crates/gap-s1/src/ort/tests.rs:104`, `crates/gap-s1/src/sidecar/tests.rs:51`, `crates/gap-s1/src/sidecar/tests.rs:145` (+3 more) |
| `RTE-045` | 66 | non-MUST | 2 | `crates/gap-route/src/s1_adapter/tests.rs:553`, `crates/gap-server/src/wiring_s1.rs:1639` |
| `RTE-046` | 67 | non-MUST | 1 | `crates/gap-route/src/s1_adapter/tests.rs:501` |
| `RTE-047` | 68 | non-MUST | 5 | `crates/gap-s1/src/candle/model.rs:1708`, `crates/gap-s1/tests/decision_providers.rs:113`, `crates/gap-s1/tests/decision_providers.rs:201`, `crates/gap-s1/tests/decision_providers.rs:453` (+1 more) |
| `RTE-048` | 69 | `MUST` | 4 | `crates/gap-core/src/config.rs:2237`, `crates/gap-s1/tests/decision_providers.rs:245`, `crates/gap-s1/tests/decision_providers.rs:318`, `crates/gap-server/tests/m18_s1_decision_v2.rs:283` |
| `RTE-049` | 70 | `MUST` | 14 | `crates/gap-cli/src/commands/doctor_full.rs:1501`, `crates/gap-cli/tests/cli.rs:889`, `crates/gap-core/src/config.rs:2205`, `crates/gap-core/src/config.rs:2237` (+10 more) |
| `RTE-050` | 71 | `MUST` | 5 | `crates/gap-s1/src/candle/model.rs:1708`, `crates/gap-server/src/wiring_s1.rs:1779`, `crates/gap-server/tests/m18_s1_decision_v2.rs:283`, `crates/gap-server/tests/m18_s1_decision_v2.rs:488` (+1 more) |
| `RTE-051` | 72 | `MUST` | 6 | `crates/gap-cli/src/commands/doctor_full.rs:1501`, `crates/gap-cli/tests/cli.rs:889`, `crates/gap-core/src/config.rs:2237`, `crates/gap-core/src/config.rs:2293` (+2 more) |
| `RTE-060` | 76 | non-MUST | 0 | _none_ |
| `RTE-061` | 77 | non-MUST | 0 | _none_ |
| `RTE-062` | 80 | non-MUST | 4 | `crates/gap-cli/src/calibrate/mod.rs:431`, `crates/gap-cli/src/calibrate/mod.rs:490`, `crates/gap-route/src/calibration_job/tests.rs:89`, `crates/gap-route/tests/discovery_and_conformal.rs:890` |
| `RTE-063` | 81 | non-MUST | 0 | _none_ |
| `RTE-064` | 84 | non-MUST | 4 | `crates/gap-cli/src/calibrate/mod.rs:431`, `crates/gap-route/src/calibration_job/tests.rs:89`, `crates/gap-route/src/calibration_job/tests.rs:168`, `crates/gap-route/tests/discovery_and_conformal.rs:890` |
| `RTE-065` | 85 | non-MUST | 2 | `crates/gap-route/src/calibration_job/tests.rs:89`, `crates/gap-route/tests/discovery_and_conformal.rs:890` |
| `RTE-066` | 86 | non-MUST | 1 | `crates/gap-route/src/calibration_job/tests.rs:89` |
| `RTE-067` | 87 | `MUST` | 8 | `crates/gap-cli/src/calibrate/mod.rs:431`, `crates/gap-cli/src/calibrate/mod.rs:490`, `crates/gap-route/src/calibration_job/tests.rs:89`, `crates/gap-route/src/calibration_job/tests.rs:168` (+4 more) |
| `RTE-068` | 88 | non-MUST | 2 | `crates/gap-cli/src/calibrate/mod.rs:431`, `crates/gap-route/src/calibration_job/tests.rs:220` |
| `RTE-069` | 91 | non-MUST | 0 | _none_ |
| `RTE-070` | 120 | `MUST` | 9 | `crates/gap-balance/src/ewma.rs:217`, `crates/gap-balance/src/ewma.rs:236`, `crates/gap-balance/src/ewma.rs:263`, `crates/gap-balance/src/ewma.rs:344` (+5 more) |
| `RTE-071` | 121 | non-MUST | 3 | `crates/gap-balance/src/slot.rs:238`, `crates/gap-balance/src/slot.rs:276`, `crates/gap-balance/tests/shuttle_balance.rs:440` |
| `RTE-072` | 122 | non-MUST | 1 | `crates/gap-balance/src/registry.rs:433` |
| `RTE-077` | 124 | `MUST` | 10 | `crates/gap-balance/src/ewma.rs:217`, `crates/gap-balance/src/ewma.rs:236`, `crates/gap-balance/src/ewma.rs:263`, `crates/gap-balance/src/ewma.rs:292` (+6 more) |
| `RTE-078` | 125 | non-MUST | 6 | `crates/gap-balance/src/registry.rs:318`, `crates/gap-balance/src/registry.rs:388`, `crates/gap-balance/src/registry.rs:433`, `crates/gap-balance/src/registry.rs:488` (+2 more) |
| `RTE-073` | 128 | non-MUST | 3 | `crates/gap-balance/src/p2c.rs:384`, `crates/gap-balance/src/p2c.rs:742`, `crates/gap-balance/src/p2c.rs:1143` |
| `RTE-074` | 129 | non-MUST | 7 | `crates/gap-balance/src/p2c.rs:384`, `crates/gap-balance/src/p2c.rs:516`, `crates/gap-balance/src/p2c.rs:829`, `crates/gap-balance/src/p2c.rs:1008` (+3 more) |
| `RTE-075` | 130 | non-MUST | 1 | `crates/gap-balance/src/p2c.rs:384` |
| `RTE-076` | 131 | non-MUST | 0 | _none_ |
| `RTE-079` | 133 | `MUST` | 10 | `crates/gap-balance/src/p2c.rs:384`, `crates/gap-balance/src/p2c.rs:516`, `crates/gap-balance/src/p2c.rs:742`, `crates/gap-balance/src/p2c.rs:829` (+6 more) |
| `RTE-080` | 144 | non-MUST | 8 | `crates/gap-balance/src/breaker.rs:1326`, `crates/gap-balance/src/breaker.rs:2446`, `crates/gap-balance/src/breaker.rs:2583`, `crates/gap-balance/src/breaker.rs:2608` (+4 more) |
| `RTE-081` | 145 | non-MUST | 3 | `crates/gap-balance/src/breaker.rs:1326`, `tests/chaos/chaos.rs:171`, `tests/chaos/chaos.rs:386` |
| `RTE-082` | 146 | non-MUST | 4 | `crates/gap-balance/src/breaker.rs:1326`, `crates/gap-balance/src/breaker.rs:2854`, `crates/gap-balance/src/breaker.rs:2978`, `crates/gap-balance/tests/shuttle_balance.rs:264` |
| `RTE-083` | 147 | non-MUST | 4 | `crates/gap-balance/src/breaker.rs:1326`, `crates/gap-balance/src/breaker.rs:2686`, `crates/gap-balance/src/slot.rs:417`, `crates/gap-balance/tests/shuttle_balance.rs:323` |
| `RTE-084` | 149 | `MUST` | 12 | `crates/gap-balance/src/breaker.rs:1326`, `crates/gap-balance/src/breaker.rs:2446`, `crates/gap-balance/src/breaker.rs:2559`, `crates/gap-balance/src/breaker.rs:2583` (+8 more) |
| `RTE-085` | 150 | non-MUST | 12 | `crates/gap-balance/src/breaker.rs:1326`, `crates/gap-balance/src/breaker.rs:2446`, `crates/gap-balance/src/breaker.rs:2686`, `crates/gap-balance/src/breaker.rs:2728` (+8 more) |
| `RTE-086` | 151 | non-MUST | 1 | `crates/gap-balance/src/slot.rs:417` |
| `RTE-090` | 154 | non-MUST | 0 | _none_ |
| `RTE-091` | 155 | non-MUST | 3 | `crates/gap-balance/src/retry.rs:93`, `crates/gap-balance/src/retry.rs:142`, `crates/gap-balance/tests/shuttle_balance.rs:467` |
| `RTE-092` | 156 | non-MUST | 0 | _none_ |
| `RTE-093` | 157 | non-MUST | 3 | `crates/gap-balance/src/retry.rs:93`, `crates/gap-balance/src/retry.rs:142`, `crates/gap-balance/tests/shuttle_balance.rs:467` |
| `RTE-100` | 171 | non-MUST | 2 | `crates/gap-ingest/src/proposals/tests.rs:770`, `crates/gap-route/src/feedback/tests.rs:115` |
| `RTE-101` | 172 | non-MUST | 2 | `crates/gap-ingest/src/proposals/tests.rs:770`, `crates/gap-route/src/feedback/tests.rs:115` |
| `RTE-102` | 173 | `MUST` | 1 | `crates/gap-ingest/src/proposals/tests.rs:770` |
| `RTE-103` | 174 | non-MUST | 1 | `crates/gap-ingest/src/proposals/tests.rs:770` |
| `RTE-110` | 177 | non-MUST | 3 | `crates/gap-route/src/feedback/tests.rs:76`, `crates/gap-store/src/feedback/tests.rs:83`, `crates/gap-store/src/feedback/tests.rs:204` |
| `RTE-111` | 178 | non-MUST | 2 | `crates/gap-route/src/calibration_job/tests.rs:220`, `crates/gap-route/src/feedback/tests.rs:27` |
| `RTE-112` | 179 | non-MUST | 1 | `crates/gap-store/src/feedback/tests.rs:83` |

### `spec/05-ingestion.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `ING-001` | 24 | non-MUST | 9 | `crates/gap-cli/src/proposals/mod.rs:431`, `crates/gap-cli/src/proposals/mod.rs:561`, `crates/gap-ingest/src/gates/mod.rs:2021`, `crates/gap-ingest/src/gates/mod.rs:2066` (+5 more) |
| `ING-002` | 25 | non-MUST | 1 | `crates/gap-ingest/src/proposals/tests.rs:303` |
| `ING-003` | 26 | non-MUST | 1 | `crates/gap-ingest/src/proposals/tests.rs:411` |
| `ING-010` | 42 | `MUST` | 24 | `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:461`, `adapters/gap-ngc-openapi/src/document.rs:586`, `adapters/gap-ngc-openapi/src/extract.rs:1285`, `adapters/gap-ngc-openapi/src/extract.rs:1363` (+20 more) |
| `ING-011` | 43 | `MUST` | 2 | `crates/gap-ingest/src/cisg/mod.rs:1354`, `crates/gap-ingest/src/fetch/mod.rs:152` |
| `ING-012` | 44 | `MUST` | 21 | `adapters/gap-ngc-openapi/src/document.rs:616`, `adapters/gap-ngc-openapi/src/document.rs:670`, `adapters/gap-ngc-openapi/src/document.rs:846`, `adapters/gap-ngc-peer/tests/peer_connector.rs:6028` (+17 more) |
| `ING-020` | 67 | non-MUST | 11 | `crates/gap-ingest/src/cisg/mod.rs:1329`, `crates/gap-ingest/src/extractors/graphql/mod.rs:1979`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2064`, `crates/gap-ingest/src/extractors/grpc/mod.rs:2263` (+7 more) |
| `ING-021` | 68 | non-MUST | 4 | `crates/gap-ingest/src/cisg/mod.rs:1290`, `crates/gap-ingest/src/extractors/openapi/mod.rs:905`, `crates/gap-ingest/src/extractors/sql/mod.rs:1519`, `crates/gap-ingest/src/extractors/sql/mod.rs:1601` |
| `ING-030` | 71 | non-MUST | 6 | `crates/gap-cli/src/commands/tests.rs:1250`, `crates/gap-ingest/src/enrich/mod.rs:1584`, `crates/gap-ingest/src/enrich/mod.rs:1781`, `crates/gap-ingest/src/enrich/providers.rs:1105` (+2 more) |
| `ING-031` | 72 | non-MUST | 3 | `crates/gap-ingest/src/enrich/mod.rs:1600`, `crates/gap-ingest/src/enrich/providers.rs:1105`, `crates/gap-ingest/src/enrich/providers.rs:1182` |
| `ING-032` | 73 | non-MUST | 4 | `crates/gap-ingest/src/enrich/mod.rs:1644`, `crates/gap-ingest/src/enrich/mod.rs:1859`, `crates/gap-ingest/src/enrich/providers.rs:1029`, `crates/gap-server/tests/enrich_providers.rs:242` |
| `ING-033` | 74 | non-MUST | 6 | `crates/gap-core/src/config.rs:2443`, `crates/gap-core/src/config.rs:2540`, `crates/gap-ingest/src/enrich/mod.rs:1673`, `crates/gap-ingest/src/enrich/providers.rs:1003` (+2 more) |
| `ING-034` | 75 | non-MUST | 1 | `crates/gap-ingest/src/enrich/mod.rs:1709` |
| `ING-035` | 76 | `MUST` | 4 | `crates/gap-ingest/src/enrich/mod.rs:1734`, `crates/gap-ingest/src/enrich/providers.rs:1301`, `crates/gap-ingest/src/proposals/tests.rs:411`, `crates/gap-server/tests/enrich_providers.rs:806` |
| `ING-036` | 77 | `MUST` | 10 | `crates/gap-cli/src/commands/tests.rs:1041`, `crates/gap-cli/src/commands/tests.rs:1250`, `crates/gap-core/src/config.rs:2443`, `crates/gap-core/src/config.rs:2540` (+6 more) |
| `ING-037` | 78 | `MUST` | 11 | `crates/gap-cli/src/commands/tests.rs:1041`, `crates/gap-core/src/config.rs:2540`, `crates/gap-ingest/src/enrich/providers.rs:1003`, `crates/gap-ingest/src/enrich/providers.rs:1258` (+7 more) |
| `ING-038` | 79 | `MUST` | 5 | `crates/gap-ingest/src/enrich/providers.rs:1258`, `crates/gap-ingest/src/enrich/providers.rs:1301`, `crates/gap-ingest/src/enrich/providers.rs:1354`, `crates/gap-server/tests/enrich_providers.rs:628` (+1 more) |
| `ING-039` | 80 | `MUST` | 8 | `crates/gap-cli/tests/cli.rs:695`, `crates/gap-cli/tests/cli.rs:1237`, `crates/gap-core/src/config/embeddings.rs:418`, `crates/gap-core/src/config/embeddings.rs:541` (+4 more) |
| `ING-040` | 98 | non-MUST | 11 | `crates/gap-exec/src/shadow/mod.rs:376`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1377`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1413`, `crates/gap-ingest/src/gates/mod.rs:2066` (+7 more) |
| `ING-041` | 99 | non-MUST | 6 | `crates/gap-exec/src/shadow/mod.rs:376`, `crates/gap-exec/src/shadow/mod.rs:431`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1413`, `crates/gap-ingest/src/gates/replay/mod.rs:539` (+2 more) |
| `ING-050` | 102 | non-MUST | 2 | `crates/gap-ingest/src/proposals/tests.rs:411`, `crates/gap-snapshot/src/publisher/mod.rs:1324` |
| `ING-051` | 103 | non-MUST | 4 | `crates/gap-cli/src/proposals/mod.rs:431`, `crates/gap-cli/src/proposals/mod.rs:561`, `crates/gap-ingest/src/proposals/tests.rs:529`, `crates/gap-server/tests/m8_runtime/quarantine_and_peer_sub_receipts.rs:439` |
| `ING-052` | 104 | non-MUST | 27 | `adapters/gap-ngc-peer/tests/peer_connector.rs:4342`, `crates/gap-cli/src/commands/tests.rs:250`, `crates/gap-ingest/src/drift/tests.rs:180`, `crates/gap-ingest/src/drift/tests.rs:215` (+23 more) |
| `ING-053` | 105 | non-MUST | 6 | `crates/gap-ingest/src/drift/tests.rs:380`, `crates/gap-ingest/src/drift/tests.rs:462`, `crates/gap-ingest/src/drift/tests.rs:541`, `crates/gap-ingest/tests/federation_ingest.rs:128` (+2 more) |
| `ING-054` | 106 | non-MUST | 2 | `tests/security/rugpull/rug_pull.rs:2`, `tests/security/rugpull/rug_pull.rs:138` |
| `ING-055` | 107 | non-MUST | 1 | `crates/gap-snapshot/src/incremental/tests.rs:269` |
| `ING-060` | 113 | non-MUST | 2 | `adapters/gap-ngc-code/tests/code_indexer.rs:90`, `crates/gap-store/src/types.rs:1222` |
| `ING-061` | 114 | non-MUST | 1 | `adapters/gap-ngc-code/tests/code_indexer.rs:187` |
| `ING-062` | 115 | non-MUST | 10 | `adapters/gap-ngc-code/tests/code_indexer.rs:256`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/sqlite/mod.rs:550`, `crates/gap-store/tests/conformance_sqlite.rs:14` (+6 more) |
| `ING-063` | 116 | non-MUST | 3 | `adapters/gap-ngc-code/tests/code_indexer.rs:378`, `crates/gap-exec/src/traverse/mod.rs:962`, `crates/gap-store/tests/search.rs:30` |
| `ING-064` | 117 | non-MUST | 42 | `adapters/gap-ngc-code/tests/code_indexer.rs:534`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/sqlite/mod.rs:510`, `crates/gap-store/src/sqlite/mod.rs:550` (+38 more) |
| `ING-065` | 118 | `MUST` | 28 | `crates/gap-exec/src/traverse/mod.rs:1171`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/surreal/tests.rs:29`, `crates/gap-store/src/types.rs:1174` (+24 more) |
| `ING-066` | 119 | `MUST` | 18 | `crates/gap-cli/src/commands/tests.rs:390`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/surreal/tests.rs:29`, `crates/gap-store/src/types.rs:1256` (+14 more) |
| `ING-067` | 120 | `MUST` | 16 | `crates/gap-exec/src/traverse/mod.rs:1312`, `crates/gap-plan/src/traverse/mod.rs:1303`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/surreal/tests.rs:29` (+12 more) |
| `ING-070` | 123 | non-MUST | 2 | `crates/gap-ingest/src/worker/mod.rs:636`, `crates/gap-ingest/src/worker/mod.rs:684` |
| `ING-071` | 124 | non-MUST | 1 | `crates/gap-ingest/src/worker/mod.rs:712` |
| `ING-080` | 131 | non-MUST | 5 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14`, `crates/gap-store/tests/crud_temporal_batch.rs:229`, `crates/gap-store/tests/crud_temporal_batch.rs:1008` (+1 more) |
| `ING-081` | 132 | `MUST` | 5 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14`, `crates/gap-store/tests/crud_temporal_batch.rs:1008`, `crates/gap-store/tests/crud_temporal_batch.rs:1083` (+1 more) |
| `ING-082` | 133 | `MUST` | 12 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14`, `crates/gap-store/tests/crud_temporal_batch.rs:42`, `crates/gap-store/tests/crud_temporal_batch.rs:477` (+8 more) |
| `ING-083` | 134 | `MUST` | 10 | `crates/gap-exec/src/traverse/mod.rs:1171`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14`, `crates/gap-store/tests/maintenance.rs:255` (+6 more) |
| `ING-084` | 135 | `MUST` | 15 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14`, `crates/gap-store/tests/tenant_same_ids.rs:595`, `crates/gap-store/tests/traversal.rs:73` (+11 more) |
| `ING-085` | 136 | `MUST` | 11 | `crates/gap-core/src/cursor/mod.rs:613`, `crates/gap-exec/src/traverse/mod.rs:1060`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14` (+7 more) |
| `ING-086` | 137 | `MUST` | 10 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/sqlite/mod.rs:680`, `crates/gap-store/tests/backup_restore.rs:637`, `crates/gap-store/tests/conformance_sqlite.rs:14` (+6 more) |
| `ING-087` | 138 | `MUST` | 18 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/sqlite/mod.rs:510`, `crates/gap-store/src/sqlite/mod.rs:680`, `crates/gap-store/src/sqlite/mod.rs:836` (+14 more) |
| `ING-088` | 139 | `MUST` | 9 | `crates/gap-store/src/sqlite/mod.rs:1216`, `crates/gap-store/src/sqlite/plan_tests.rs:799`, `crates/gap-store/src/sqlite/plan_tests.rs:817`, `crates/gap-store/src/sqlite/plan_tests.rs:1085` (+5 more) |

### `spec/06-runtime.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `RUN-001` | 17 | `MUST` | 6 | `crates/gap-exec/tests/e2e_and_tower.rs:37`, `crates/gap-exec/tests/e2e_and_tower.rs:315`, `crates/gap-exec/tests/e2e_and_tower.rs:538`, `crates/gap-exec/tests/e2e_and_tower.rs:584` (+2 more) |
| `RUN-002` | 18 | non-MUST | 4 | `crates/gap-transport/src/gateway.rs:476`, `crates/gap-transport/tests/e2e_and_pinning.rs:25`, `crates/gap-transport/tests/gateway_and_security.rs:201`, `crates/gap-transport/tests/status_matrix.rs:485` |
| `RUN-003` | 28 | non-MUST | 8 | `crates/gap-snapshot/src/publisher/mod.rs:1221`, `crates/gap-snapshot/src/publisher/mod.rs:1274`, `crates/gap-snapshot/src/publisher/mod.rs:1324`, `crates/gap-snapshot/tests/handle.rs:111` (+4 more) |
| `RUN-004` | 29 | non-MUST | 3 | `crates/gap-snapshot/src/publisher/mod.rs:1221`, `crates/gap-snapshot/src/publisher/mod.rs:1274`, `crates/gap-snapshot/tests/handle.rs:432` |
| `RUN-005` | 30 | non-MUST | 7 | `crates/gap-plan/tests/cache_and_hostile.rs:27`, `crates/gap-plan/tests/federation_plan.rs:501`, `crates/gap-plan/tests/pipeline_plan.rs:161`, `crates/gap-plan/tests/pipeline_plan.rs:230` (+3 more) |
| `RUN-006` | 31 | non-MUST | 1 | `crates/gap-snapshot/src/publisher/mod.rs:1274` |
| `RUN-007` | 32 | non-MUST | 4 | `crates/gap-cli/src/commands/tests.rs:250`, `crates/gap-snapshot/src/rollback/mod.rs:511`, `crates/gap-snapshot/src/rollback/mod.rs:632`, `tests/swap_stress/swap_stress.rs:398` |
| `RUN-008` | 33 | non-MUST | 4 | `crates/gap-snapshot/src/rollback/mod.rs:511`, `tests/swap_stress/swap_stress.rs:115`, `tests/swap_stress/swap_stress.rs:234`, `tests/swap_stress/swap_stress.rs:398` |
| `RUN-009` | 34 | non-MUST | 23 | `crates/gap-core/src/error.rs:1067`, `crates/gap-core/src/snapshot/mod.rs:694`, `crates/gap-snapshot/src/diff/tests.rs:88`, `crates/gap-snapshot/src/diff/tests.rs:108` (+19 more) |
| `RUN-010` | 37 | non-MUST | 11 | `crates/gap-plan/src/ir.rs:517`, `crates/gap-plan/src/ir.rs:550`, `crates/gap-plan/src/join/mod.rs:689`, `crates/gap-plan/src/pushdown/mod.rs:599` (+7 more) |
| `RUN-011` | 38 | non-MUST | 13 | `crates/gap-core/src/error.rs:1067`, `crates/gap-core/src/snapshot/mod.rs:694`, `crates/gap-plan/tests/planner_and_ir.rs:131`, `crates/gap-plan/tests/planner_and_ir.rs:155` (+9 more) |
| `RUN-012` | 39 | non-MUST | 6 | `crates/gap-exec/tests/e2e_and_tower.rs:720`, `crates/gap-plan/src/join/mod.rs:689`, `crates/gap-plan/src/pushdown/mod.rs:520`, `crates/gap-plan/src/pushdown/mod.rs:550` (+2 more) |
| `RUN-013` | 40 | non-MUST | 19 | `crates/gap-core/src/joingraph/mod.rs:364`, `crates/gap-plan/src/ir.rs:517`, `crates/gap-plan/src/join/mod.rs:492`, `crates/gap-plan/src/join/mod.rs:689` (+15 more) |
| `RUN-014` | 41 | non-MUST | 9 | `crates/gap-plan/tests/cache_and_hostile.rs:27`, `crates/gap-plan/tests/cache_and_hostile.rs:121`, `crates/gap-plan/tests/cache_and_hostile.rs:160`, `crates/gap-plan/tests/cache_and_hostile.rs:199` (+5 more) |
| `RUN-015` | 42 | non-MUST | 5 | `crates/gap-exec/tests/bounds_and_hostile.rs:28`, `crates/gap-exec/tests/bounds_and_hostile.rs:75`, `crates/gap-exec/tests/e2e_and_tower.rs:37`, `crates/gap-exec/tests/e2e_and_tower.rs:246` (+1 more) |
| `RUN-020` | 45 | non-MUST | 4 | `crates/gap-exec/src/join/mod.rs:1492`, `crates/gap-exec/src/join/mod.rs:1830`, `crates/gap-plan/tests/federation_plan.rs:488`, `crates/gap-server/tests/m8_adversarial/tier5_r12_p2_regressions.rs:2022` |
| `RUN-021` | 46 | non-MUST | 3 | `crates/gap-core/src/joingraph/mod.rs:384`, `crates/gap-exec/src/join/mod.rs:1556`, `crates/gap-plan/src/join/mod.rs:603` |
| `RUN-022` | 47 | non-MUST | 1 | `crates/gap-exec/src/join/mod.rs:1613` |
| `RUN-023` | 48 | non-MUST | 3 | `crates/gap-exec/src/join/mod.rs:1643`, `crates/gap-plan/src/join/mod.rs:580`, `crates/gap-plan/src/pushdown/mod.rs:599` |
| `RUN-024` | 49 | non-MUST | 4 | `crates/gap-exec/src/join/mod.rs:1713`, `crates/gap-exec/tests/e2e_and_tower.rs:436`, `crates/gap-exec/tests/errors_and_null_matrix.rs:31`, `tests/chaos/chaos.rs:263` |
| `RUN-025` | 50 | non-MUST | 6 | `crates/gap-core/src/cursor/mod.rs:588`, `crates/gap-core/src/cursor/mod.rs:613`, `crates/gap-core/src/cursor/mod.rs:647`, `crates/gap-exec/src/join/mod.rs:1757` (+2 more) |
| `RUN-026` | 51 | non-MUST | 1 | `crates/gap-exec/src/join/mod.rs:1757` |
| `RUN-027` | 52 | non-MUST | 4 | `crates/gap-core/src/joingraph/mod.rs:384`, `crates/gap-plan/src/join/mod.rs:492`, `crates/gap-plan/src/join/mod.rs:580`, `crates/gap-plan/tests/federation_plan.rs:259` |
| `RUN-030` | 55 | non-MUST | 8 | `crates/gap-exec/tests/deadlines_and_cancel.rs:51`, `crates/gap-exec/tests/deadlines_and_cancel.rs:141`, `crates/gap-exec/tests/pipeline_execution.rs:1278`, `crates/gap-transport/tests/deadlines_and_sse.rs:59` (+4 more) |
| `RUN-031` | 56 | non-MUST | 8 | `crates/gap-exec/tests/bounds_and_hostile.rs:518`, `crates/gap-exec/tests/deadlines_and_cancel.rs:192`, `crates/gap-exec/tests/deadlines_and_cancel.rs:267`, `crates/gap-exec/tests/deadlines_and_cancel.rs:341` (+4 more) |
| `RUN-032` | 57 | non-MUST | 2 | `crates/gap-exec/src/bulkhead/mod.rs:215`, `crates/gap-exec/src/bulkhead/mod.rs:252` |
| `RUN-040` | 58 | non-MUST | 16 | `crates/gap-transport/src/shed/mod.rs:539`, `crates/gap-transport/src/shed/mod.rs:582`, `crates/gap-transport/src/shed/mod.rs:599`, `crates/gap-transport/src/shed/mod.rs:671` (+12 more) |
| `RUN-050` | 59 | non-MUST | 9 | `crates/gap-sec/src/quota/tests.rs:12`, `crates/gap-transport/src/ratelimit/mod.rs:370`, `crates/gap-transport/src/ratelimit/mod.rs:414`, `crates/gap-transport/src/ratelimit/mod.rs:441` (+5 more) |
| `RUN-051` | 60 | non-MUST | 4 | `crates/gap-exec/tests/branch_subscription.rs:140`, `crates/gap-exec/tests/branch_subscription.rs:250`, `crates/gap-transport/tests/admission.rs:273`, `crates/gap-transport/tests/branch_subscription_sse.rs:155` |
| `RUN-060` | 63 | `MUST` | 12 | `crates/gap-exec/src/exec/assembly.rs:1859`, `crates/gap-exec/tests/bounds_and_hostile.rs:193`, `crates/gap-exec/tests/bounds_and_hostile.rs:340`, `crates/gap-exec/tests/bounds_and_hostile.rs:426` (+8 more) |
| `RUN-061` | 64 | non-MUST | 20 | `crates/gap-exec/src/exec/assembly.rs:1894`, `crates/gap-exec/src/pipeline/executor/tests.rs:5`, `crates/gap-exec/src/pipeline/executor/tests.rs:67`, `crates/gap-exec/tests/pipeline_execution.rs:6504` (+16 more) |
| `RUN-062` | 65 | non-MUST | 0 | _none_ |
| `RUN-070` | 69 | non-MUST | 5 | `crates/gap-exec/src/mutate/tests.rs:283`, `crates/gap-exec/tests/pipeline_execution.rs:6781`, `crates/gap-server/tests/m8_adversarial/tier5_r17_p2_regressions.rs:283`, `crates/gap-server/tests/m8_adversarial/tier5_r18_p2_regressions/r18_to_r20.rs:160` (+1 more) |
| `RUN-071` | 70 | non-MUST | 14 | `adapters/gap-ngc-ndc/src/tests.rs:1076`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:258`, `crates/gap-exec/src/mutate/tests.rs:336`, `crates/gap-exec/src/mutate/tests.rs:777` (+10 more) |
| `RUN-072` | 71 | non-MUST | 14 | `crates/gap-exec/src/mutate/tests.rs:526`, `crates/gap-exec/tests/pipeline_execution.rs:3832`, `crates/gap-server/tests/m8_runtime/approvals_and_r5_r6.rs:160`, `crates/gap-server/tests/m8_runtime/pipelines_and_sagas.rs:355` (+10 more) |
| `RUN-073` | 72 | non-MUST | 1 | `crates/gap-exec/src/mutate/tests.rs:526` |
| `RUN-074` | 73 | non-MUST | 14 | `crates/gap-exec/src/mutate/tests.rs:723`, `crates/gap-exec/src/saga/mod.rs:711`, `crates/gap-exec/src/tasks/tests.rs:886`, `crates/gap-exec/src/tasks/tests.rs:1083` (+10 more) |
| `RUN-075` | 74 | non-MUST | 2 | `crates/gap-exec/src/mutate/tests.rs:283`, `crates/gap-exec/src/mutate/tests.rs:526` |
| `RUN-080` | 84 | non-MUST | 8 | `crates/gap-cli/src/commands/tests.rs:390`, `crates/gap-exec/src/tasks/tests.rs:336`, `crates/gap-exec/tests/task_crash_recovery.rs:93`, `crates/gap-exec/tests/task_crash_recovery.rs:349` (+4 more) |
| `RUN-081` | 85 | non-MUST | 7 | `crates/gap-exec/tests/task_crash_recovery.rs:93`, `crates/gap-exec/tests/task_crash_recovery.rs:282`, `crates/gap-server/tests/m8_runtime/peer_cedar_and_expiry.rs:1920`, `crates/gap-server/tests/m8_runtime/pipelines_and_sagas.rs:1504` (+3 more) |
| `RUN-082` | 86 | non-MUST | 2 | `crates/gap-exec/src/tasks/tests.rs:210`, `crates/gap-exec/src/tasks/tests.rs:1527` |
| `RUN-083` | 87 | non-MUST | 1 | `crates/gap-exec/src/tasks/tests.rs:405` |
| `RUN-084` | 88 | non-MUST | 4 | `crates/gap-exec/src/tasks/tests.rs:538`, `crates/gap-exec/src/tasks/tests.rs:1160`, `crates/gap-server/tests/m8_runtime/approvals_and_r5_r6.rs:1344`, `crates/gap-server/tests/m8_runtime/r7_and_peer_headers.rs:515` |
| `RUN-085` | 89 | non-MUST | 8 | `crates/gap-conformance/src/offline.rs:1844`, `crates/gap-exec/src/mutate/tests.rs:336`, `crates/gap-exec/src/tasks/tests.rs:608`, `crates/gap-exec/src/tasks/tests.rs:1339` (+4 more) |
| `RUN-086` | 90 | non-MUST | 6 | `crates/gap-exec/src/tasks/tests.rs:608`, `crates/gap-exec/src/tasks/tests.rs:1527`, `crates/gap-server/tests/m8_runtime/core_and_drift.rs:195`, `crates/gap-server/tests/m8_runtime/core_and_drift.rs:1176` (+2 more) |
| `RUN-090` | 100 | non-MUST | 13 | `crates/gap-cli/src/commands/tests_ops053.rs:261`, `crates/gap-core/src/telemetry.rs:1052`, `crates/gap-server/src/run.rs:1052`, `crates/gap-server/tests/e2e.rs:617` (+9 more) |
| `RUN-091` | 101 | non-MUST | 4 | `crates/gap-exec/tests/task_crash_recovery.rs:93`, `tests/soak/soak.rs:489`, `tests/soak/soak.rs:648`, `tests/upgrade/upgrade.rs:305` |

### `spec/07-security.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `TM-01` | 13 | non-MUST | 0 | _none_ |
| `TM-02` | 14 | non-MUST | 2 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:546`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1553` |
| `TM-03` | 15 | non-MUST | 0 | _none_ |
| `TM-04` | 16 | non-MUST | 0 | _none_ |
| `TM-05` | 17 | non-MUST | 1 | `crates/gap-sec/src/session_risk/tests.rs:19` |
| `TM-06` | 18 | non-MUST | 6 | `adapters/gap-mcp/tests/outbound_connector.rs:5`, `adapters/gap-mcp/tests/outbound_connector.rs:67`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:1100`, `adapters/gap-ngc-grpc/tests/grpc_connector.rs:1157` (+2 more) |
| `TM-07` | 19 | non-MUST | 0 | _none_ |
| `TM-08` | 20 | non-MUST | 1 | `crates/gap-core/src/transport_mode.rs:1146` |
| `TM-09` | 21 | non-MUST | 2 | `adapters/gap-ngc-vector/tests/vector_connector.rs:4625`, `adapters/gap-ngc-vector/tests/vector_connector.rs:4887` |
| `TM-10` | 22 | non-MUST | 9 | `crates/gap-ql/tests/pipeline_validation.rs:2247`, `crates/gap-server/tests/m8_adversarial/r28_p2.rs:310`, `crates/gap-server/tests/m8_adversarial/r28_p2.rs:726`, `crates/gap-server/tests/m8_adversarial/tier5_r14_p2_regressions/r16.rs:536` (+5 more) |
| `TM-11` | 23 | non-MUST | 1 | `crates/gap-sec/src/quota/tests.rs:12` |
| `TM-12` | 24 | non-MUST | 0 | _none_ |
| `TM-13` | 25 | non-MUST | 0 | _none_ |
| `TM-14` | 26 | non-MUST | 4 | `crates/gap-route/src/calibration_job/tests.rs:168`, `crates/gap-route/src/feedback/tests.rs:76`, `crates/gap-store/src/feedback/tests.rs:83`, `crates/gap-store/src/feedback/tests.rs:204` |
| `TM-15` | 27 | non-MUST | 0 | _none_ |
| `TM-16` | 28 | non-MUST | 0 | _none_ |
| `TM-17` | 29 | non-MUST | 2 | `crates/gap-sec/src/audit/tests.rs:33`, `crates/gap-store/src/audit/tests.rs:112` |
| `TM-18` | 30 | non-MUST | 3 | `crates/gap-sec/src/audit/tests.rs:1839`, `crates/gap-sec/src/vault/tests.rs:252`, `crates/gap-sec/src/vault/tests.rs:661` |
| `TM-19` | 31 | non-MUST | 0 | _none_ |
| `TM-20` | 32 | non-MUST | 0 | _none_ |
| `TM-21` | 33 | non-MUST | 1 | `crates/gap-server/tests/m8_adversarial/tier5_r18_p2_regressions/r22_r23.rs:1600` |
| `TM-22` | 34 | non-MUST | 0 | _none_ |
| `SEC-001` | 37 | non-MUST | 21 | `adapters/gap-ngc-peer/tests/peer_connector.rs:2530`, `crates/gap-core/src/config.rs:1976`, `crates/gap-ngc-sdk/tests/peer_service.rs:1680`, `crates/gap-ngc-sdk/tests/peer_service.rs:1701` (+17 more) |
| `SEC-002` | 38 | non-MUST | 7 | `crates/gap-cli/tests/cli.rs:407`, `crates/gap-core/src/config.rs:1976`, `crates/gap-sec/src/authn/tests.rs:442`, `crates/gap-server/tests/e2e.rs:708` (+3 more) |
| `SEC-003` | 39 | `MUST` | 1 | `crates/gap-sec/src/authn/tests.rs:443` |
| `SEC-004` | 40 | non-MUST | 6 | `crates/gap-sec/src/authn/tests.rs:103`, `crates/gap-sec/src/authn/tests.rs:444`, `crates/gap-server/src/run.rs:1067`, `crates/gap-server/tests/e2e.rs:473` (+2 more) |
| `SEC-010` | 48 | `MUST` | 20 | `adapters/gap-a2a/src/tests.rs:292`, `crates/gap-conformance/src/offline.rs:1699`, `crates/gap-conformance/tests/spawn.rs:123`, `crates/gap-core/src/context.rs:479` (+16 more) |
| `SEC-011` | 49 | `MUST` | 29 | `adapters/gap-a2a/src/tests.rs:550`, `adapters/gap-ngc-graphql/src/auth.rs:1271`, `adapters/gap-ngc-graphql/src/auth.rs:1481`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:61` (+25 more) |
| `SEC-012` | 50 | non-MUST | 11 | `adapters/gap-ngc-peer/tests/peer_connector.rs:455`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1294`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1543`, `crates/gap-exec/src/mutate/tests.rs:777` (+7 more) |
| `SEC-020` | 53 | non-MUST | 8 | `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/src/commands/tests.rs:311`, `crates/gap-sec/src/authz/tests.rs:40`, `crates/gap-sec/src/authz/tests.rs:170` (+4 more) |
| `SEC-021` | 54 | non-MUST | 65 | `conformance/data_adapters/02_olap_readonly_and_insert_guard.json:4`, `conformance/graphql_ecosystem/03_ndc_tenant_and_batch.json:4`, `conformance/pipeline/02_readonly_mutation_pipeline_forbidden.json:4`, `conformance/vector/02_readonly_denied_mutation.json:4` (+61 more) |
| `SEC-022` | 55 | non-MUST | 14 | `crates/gap-exec/tests/pipeline_execution.rs:3442`, `crates/gap-exec/tests/pipeline_execution.rs:3537`, `crates/gap-exec/tests/pipeline_execution.rs:4204`, `crates/gap-exec/tests/pipeline_execution.rs:4390` (+10 more) |
| `SEC-023` | 56 | non-MUST | 39 | `adapters/gap-ngc-peer/tests/peer_connector.rs:2488`, `conformance/pipeline/02_readonly_mutation_pipeline_forbidden.json:4`, `crates/gap-exec/src/exec/assembly.rs:1894`, `crates/gap-exec/tests/pipeline_execution.rs:507` (+35 more) |
| `SEC-024` | 57 | non-MUST | 1 | `crates/gap-sec/src/authz/tests.rs:542` |
| `SEC-040` | 72 | non-MUST | 33 | `adapters/gap-mcp/tests/inbound/spotlight.rs:3695`, `adapters/gap-ngc-peer/tests/peer_connector.rs:6230`, `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/src/commands/tests.rs:731` (+29 more) |
| `SEC-041` | 73 | non-MUST | 60 | `adapters/gap-mcp/src/outbound/error.rs:282`, `adapters/gap-ngc-graphql/src/auth.rs:1407`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:61`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:340` (+56 more) |
| `SEC-042` | 74 | non-MUST | 10 | `crates/gap-ingest/src/enrich/mod.rs:1644`, `crates/gap-ingest/src/enrich/mod.rs:1673`, `crates/gap-ingest/src/enrich/mod.rs:1810`, `crates/gap-ingest/src/enrich/mod.rs:1859` (+6 more) |
| `SEC-050` | 77 | non-MUST | 5 | `crates/gap-exec/tests/branch_subscription.rs:140`, `crates/gap-sec/src/quota/tests.rs:89`, `crates/gap-transport/src/ratelimit/mod.rs:461`, `crates/gap-transport/tests/admission.rs:88` (+1 more) |
| `SEC-060` | 80 | non-MUST | 2 | `crates/gap-sec/src/manifest/tests.rs:48`, `crates/gap-sec/src/pairing/tests.rs:271` |
| `SEC-061` | 81 | non-MUST | 6 | `adapters/gap-ngc-cli/src/tests.rs:51`, `crates/gap-sec/src/manifest/tests.rs:48`, `crates/gap-sec/src/manifest/tests.rs:185`, `tests/security/rugpull/rug_pull.rs:2` (+2 more) |
| `SEC-062` | 82 | non-MUST | 3 | `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/tests/cli.rs:432`, `crates/gap-sec/src/manifest/tests.rs:48` |
| `SEC-070` | 85 | non-MUST | 9 | `adapters/gap-ngc-cli/src/tests.rs:51`, `crates/gap-cli/tests/cli.rs:210`, `crates/gap-sec/src/sandbox/tests.rs:46`, `crates/gap-sec/src/sandbox/tests.rs:88` (+5 more) |
| `SEC-071` | 86 | non-MUST | 4 | `crates/gap-sec/src/sandbox/tests.rs:88`, `tests/security/rugpull/rug_pull.rs:2`, `tests/security/rugpull/rug_pull.rs:205`, `tests/security/sandbox/sandbox_smoke.rs:85` |
| `SEC-072` | 87 | non-MUST | 7 | `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/tests/cli.rs:262`, `crates/gap-sec/src/egress/tests.rs:328`, `crates/gap-sec/src/sandbox/tests.rs:46` (+3 more) |
| `SEC-075` | 90 | non-MUST | 59 | `adapters/gap-mcp/src/outbound/transport/http.rs:904`, `adapters/gap-mcp/tests/outbound/real_http.rs:10`, `adapters/gap-mcp/tests/outbound_connector.rs:5`, `adapters/gap-mcp/tests/outbound_connector.rs:67` (+55 more) |
| `SEC-076` | 91 | non-MUST | 23 | `adapters/gap-mcp/tests/outbound_connector.rs:67`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:1227`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:1100`, `adapters/gap-ngc-grpc/tests/grpc_connector.rs:1157` (+19 more) |
| `SEC-080` | 94 | non-MUST | 4 | `adapters/gap-mcp/tests/inbound/tools.rs:15`, `adapters/gap-mcp/tests/inbound/tools.rs:541`, `crates/gap-ingest/src/lint/tests.rs:70`, `tests/security/injection/injection_corpus.rs:223` |
| `SEC-081` | 95 | non-MUST | 3 | `crates/gap-ingest/src/lint/tests.rs:70`, `crates/gap-ingest/src/lint/tests.rs:132`, `tests/security/injection/injection_corpus.rs:223` |
| `SEC-082` | 96 | non-MUST | 11 | `crates/gap-ingest/src/drift/classify.rs:1990`, `crates/gap-ingest/src/drift/tests.rs:462`, `crates/gap-ingest/src/drift/tests.rs:541`, `crates/gap-ingest/tests/federation_ingest.rs:128` (+7 more) |
| `SEC-083` | 97 | non-MUST | 65 | `adapters/gap-agui/tests/agui_wire.rs:827`, `adapters/gap-agui/tests/agui_wire.rs:1033`, `adapters/gap-agui/tests/agui_wire.rs:1199`, `adapters/gap-agui/tests/agui_wire.rs:1331` (+61 more) |
| `SEC-084` | 98 | non-MUST | 19 | `adapters/gap-ngc-peer/tests/peer_connector.rs:1055`, `crates/gap-exec/tests/pipeline_execution.rs:2683`, `crates/gap-exec/tests/pipeline_execution.rs:3537`, `crates/gap-exec/tests/pipeline_execution.rs:4204` (+15 more) |
| `SEC-085` | 99 | non-MUST | 2 | `crates/gap-ingest/src/lint/tests.rs:132`, `tests/security/injection/injection_corpus.rs:306` |
| `SEC-090` | 102 | non-MUST | 6 | `crates/gap-ingest/src/proposals/tests.rs:102`, `crates/gap-store/src/audit/anchor_v2.rs:570`, `crates/gap-store/src/audit/sequencer.rs:1477`, `crates/gap-store/src/audit/tests.rs:23` (+2 more) |
| `SEC-091` | 103 | non-MUST | 2 | `crates/gap-sec/src/audit/tests.rs:33`, `crates/gap-store/src/audit/tests.rs:23` |
| `SEC-092` | 104 | non-MUST | 5 | `crates/gap-cli/src/commands/tests.rs:345`, `crates/gap-sec/src/audit/tests.rs:132`, `crates/gap-store/src/audit/tests.rs:23`, `crates/gap-store/src/audit/tests.rs:112` (+1 more) |
| `SEC-093` | 105 | non-MUST | 2 | `crates/gap-cli/src/commands/tests.rs:345`, `crates/gap-sec/src/audit/tests.rs:132` |
| `SEC-100` | 110 | non-MUST | 0 | _none_ |
| `SEC-101` | 111 | non-MUST | 0 | _none_ |
| `SEC-102` | 112 | non-MUST | 7 | `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/src/commands/tests.rs:174`, `crates/gap-models/src/lib.rs:1210`, `crates/gap-models/src/lib.rs:1236` (+3 more) |
| `SEC-103` | 113 | non-MUST | 0 | _none_ |
| `SEC-114` | 114 | `MUST` | 1 | `crates/gap-transport/tests/anti_harvesting.rs:128` |
| `SEC-110` | 117 | non-MUST | 2 | `crates/gap-route/src/feedback/tests.rs:115`, `crates/gap-store/src/feedback/tests.rs:204` |
| `SEC-111` | 118 | non-MUST | 21 | `crates/gap-exec/src/exec/assembly.rs:1894`, `crates/gap-exec/src/exec/assembly.rs:1960`, `crates/gap-exec/src/pipeline/executor/tests.rs:5`, `crates/gap-exec/src/pipeline/executor/tests.rs:67` (+17 more) |
| `SEC-112` | 119 | `MUST` | 9 | `crates/gap-core/src/config.rs:2293`, `crates/gap-net/src/lan_peer.rs:2299`, `crates/gap-net/src/tls.rs:577`, `crates/gap-net/tests/pqc_tls.rs:97` (+5 more) |
| `SEC-113` | 120 | `MUST` | 7 | `adapters/gap-a2a/src/tests.rs:690`, `crates/gap-net/src/lan_peer.rs:2299`, `crates/gap-sec/src/authn/tests.rs:104`, `crates/gap-sec/src/pairing/tests.rs:52` (+3 more) |

### `spec/08-operations.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `OPS-001` | 6 | non-MUST | 35 | `crates/gap-cli/tests/cli.rs:81`, `crates/gap-cli/tests/cli.rs:99`, `crates/gap-cli/tests/cli.rs:159`, `crates/gap-cli/tests/cli.rs:262` (+31 more) |
| `OPS-002` | 7 | non-MUST | 19 | `crates/gap-cli/tests/cli.rs:345`, `crates/gap-cli/tests/cli.rs:369`, `crates/gap-server/tests/e2e.rs:237`, `crates/gap-server/tests/e2e.rs:285` (+15 more) |
| `OPS-005` | 8 | `MUST` | 7 | `crates/gap-core/src/config.rs:2143`, `crates/gap-server/tests/http3_dual_stack.rs:211`, `crates/gap-server/tests/http3_dual_stack.rs:384`, `crates/gap-transport/tests/http3.rs:27` (+3 more) |
| `OPS-003` | 9 | non-MUST | 0 | _none_ |
| `OPS-004` | 10 | non-MUST | 0 | _none_ |
| `OPS-010` | 30 | non-MUST | 10 | `crates/gap-core/src/config.rs:2003`, `crates/gap-core/src/context.rs:518`, `crates/gap-core/src/telemetry.rs:1016`, `crates/gap-core/src/telemetry.rs:1052` (+6 more) |
| `OPS-011` | 31 | `MUST` | 4 | `crates/gap-core/src/telemetry.rs:887`, `crates/gap-core/src/telemetry.rs:1052`, `crates/gap-server/tests/shutdown_and_stdio.rs:355`, `crates/gap-transport/tests/health_metrics_and_spans.rs:275` |
| `OPS-020` | 54 | non-MUST | 8 | `crates/gap-balance/src/breaker.rs:1326`, `crates/gap-balance/src/breaker.rs:2978`, `crates/gap-balance/src/registry.rs:388`, `crates/gap-core/src/telemetry.rs:887` (+4 more) |
| `OPS-030` | 85 | non-MUST | 5 | `tests/chaos/chaos.rs:386`, `tests/soak/soak.rs:295`, `tests/soak/soak.rs:371`, `tests/soak/soak.rs:489` (+1 more) |
| `OPS-040` | 88 | non-MUST | 0 | _none_ |
| `OPS-041` | 89 | non-MUST | 2 | `tests/upgrade/upgrade.rs:181`, `tests/upgrade/upgrade.rs:263` |
| `OPS-042` | 90 | non-MUST | 3 | `crates/gap-store/src/surreal/mod.rs:57`, `crates/gap-store/src/surreal/tests.rs:185`, `crates/gap-store/src/surreal/tests.rs:302` |
| `OPS-043` | 91 | non-MUST | 1 | `tests/upgrade/upgrade.rs:305` |
| `OPS-044` | 92 | non-MUST | 24 | `crates/gap-cli/src/commands/tests.rs:43`, `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/src/commands/tests.rs:174`, `crates/gap-cli/src/commands/tests.rs:250` (+20 more) |

### `spec/09-compat.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `CMP-001` | 7 | `MUST` | 28 | `adapters/gap-mcp/tests/inbound/conformance.rs:145`, `adapters/gap-mcp/tests/inbound/tools.rs:36`, `adapters/gap-mcp/tests/inbound/wire.rs:28`, `adapters/gap-mcp/tests/inbound/wire.rs:86` (+24 more) |
| `CMP-002` | 8 | non-MUST | 20 | `adapters/gap-mcp/tests/inbound/conformance.rs:145`, `adapters/gap-mcp/tests/inbound/discovery.rs:19`, `adapters/gap-mcp/tests/inbound/discovery.rs:84`, `adapters/gap-mcp/tests/inbound/discovery.rs:147` (+16 more) |
| `CMP-003` | 17 | non-MUST | 6 | `adapters/gap-mcp/tests/inbound/conformance.rs:145`, `adapters/gap-mcp/tests/inbound/size_gate.rs:37`, `adapters/gap-mcp/tests/inbound/size_gate.rs:77`, `adapters/gap-mcp/tests/inbound/tools.rs:15` (+2 more) |
| `CMP-004` | 18 | `MUST` | 31 | `adapters/gap-agui/tests/agui_wire.rs:2256`, `adapters/gap-agui/tests/agui_wire.rs:2424`, `adapters/gap-agui/tests/agui_wire.rs:2684`, `adapters/gap-agui/tests/agui_wire.rs:3102` (+27 more) |
| `CMP-005` | 19 | `MUST` | 3 | `adapters/gap-mcp/tests/inbound/conformance.rs:145`, `adapters/gap-mcp/tests/inbound/discovery.rs:392`, `conformance/mcp/15-resources-list-templates-read.json:4` |
| `CMP-006` | 20 | non-MUST | 0 | _none_ |
| `CMP-007` | 21 | non-MUST | 53 | `adapters/gap-agui/tests/agui_wire.rs:1033`, `adapters/gap-agui/tests/agui_wire.rs:2121`, `adapters/gap-agui/tests/agui_wire.rs:2957`, `adapters/gap-agui/tests/agui_wire.rs:3263` (+49 more) |
| `CMP-008` | 22 | non-MUST | 5 | `adapters/gap-mcp/tests/inbound/conformance.rs:145`, `adapters/gap-mcp/tests/inbound/size_gate.rs:37`, `adapters/gap-mcp/tests/inbound/size_gate.rs:77`, `conformance/mcp/07-tools-list-static-and-size.json:4` (+1 more) |
| `CMP-009` | 23 | non-MUST | 0 | _none_ |
| `CMP-010` | 26 | non-MUST | 38 | `adapters/gap-mcp/src/outbound/config.rs:127`, `adapters/gap-mcp/src/outbound/error.rs:215`, `adapters/gap-mcp/src/outbound/jsonrpc.rs:130`, `adapters/gap-mcp/src/outbound/jsonrpc.rs:181` (+34 more) |
| `CMP-011` | 27 | non-MUST | 12 | `adapters/gap-mcp/src/outbound/map.rs:635`, `adapters/gap-mcp/src/outbound/map.rs:665`, `adapters/gap-mcp/src/outbound/map.rs:698`, `adapters/gap-mcp/src/outbound/map.rs:788` (+8 more) |
| `CMP-012` | 28 | non-MUST | 18 | `adapters/gap-mcp/src/outbound/error.rs:215`, `adapters/gap-mcp/src/outbound/map.rs:741`, `adapters/gap-mcp/src/outbound/map.rs:772`, `adapters/gap-mcp/src/outbound/map.rs:804` (+14 more) |
| `CMP-013` | 29 | non-MUST | 4 | `adapters/gap-mcp/src/outbound/map.rs:772`, `adapters/gap-mcp/src/outbound/session.rs:330`, `adapters/gap-mcp/src/outbound/transport/stdio.rs:523`, `adapters/gap-mcp/tests/outbound/wire.rs:168` |
| `CMP-014` | 30 | non-MUST | 2 | `adapters/gap-mcp/tests/outbound/connector.rs:602`, `crates/gap-ingest/src/extractors/mcp/mod.rs:1570` |
| `CMP-015` | 31 | non-MUST | 2 | `adapters/gap-mcp/tests/outbound/connector.rs:373`, `crates/gap-conformance/tests/ngc_kit_mcp.rs:88` |
| `CMP-020` | 34 | non-MUST | 13 | `adapters/gap-a2a/src/tests.rs:157`, `adapters/gap-a2a/src/tests.rs:203`, `conformance/a2a/001_agent_card_metagraph.json:7`, `crates/gap-ingest/src/extractors/a2a/mod.rs:1177` (+9 more) |
| `CMP-021` | 35 | non-MUST | 13 | `adapters/gap-a2a/src/tests.rs:233`, `adapters/gap-a2a/src/tests.rs:292`, `adapters/gap-a2a/src/tests.rs:710`, `adapters/gap-a2a/src/tests.rs:966` (+9 more) |
| `CMP-022` | 36 | non-MUST | 8 | `adapters/gap-a2a/src/tests.rs:550`, `adapters/gap-a2a/tests/loop_and_wire.rs:291`, `adapters/gap-a2a/tests/loop_and_wire.rs:381`, `conformance/a2a/004_task_state_surface.json:7` (+4 more) |
| `CMP-023` | 37 | non-MUST | 2 | `adapters/gap-a2a/tests/loop_and_wire.rs:291`, `conformance/a2a/005_trace_context_surface.json:7` |
| `CMP-024` | 38 | `MUST` | 5 | `adapters/gap-a2a/src/tests.rs:710`, `crates/gap-core/src/config/branches.rs:1428`, `crates/gap-server/tests/assemble.rs:219`, `crates/gap-server/tests/master_child_e2e.rs:207` (+1 more) |
| `CMP-029` | 41 | `MUST` | 3 | `adapters/gap-a2a/src/tests.rs:966`, `crates/gap-server/tests/embed_mesh_v2.rs:501`, `crates/gap-server/tests/master_child_e2e.rs:770` |
| `CMP-025` | 46 | `MUST` | 7 | `adapters/gap-agui/tests/agui_wire.rs:141`, `adapters/gap-agui/tests/agui_wire.rs:390`, `adapters/gap-agui/tests/agui_wire.rs:1461`, `conformance/agui/01_lifecycle_and_interrupt.json:7` (+3 more) |
| `CMP-026` | 47 | `MUST` | 9 | `adapters/gap-agui/tests/agui_wire.rs:203`, `adapters/gap-agui/tests/agui_wire.rs:1849`, `adapters/gap-agui/tests/agui_wire.rs:2015`, `adapters/gap-agui/tests/agui_wire.rs:2256` (+5 more) |
| `CMP-027` | 48 | `MUST` | 8 | `adapters/gap-agui/tests/agui_wire.rs:243`, `adapters/gap-agui/tests/agui_wire.rs:458`, `adapters/gap-agui/tests/agui_wire.rs:1461`, `adapters/gap-agui/tests/agui_wire.rs:6302` (+4 more) |
| `CMP-028` | 49 | `MUST` | 50 | `adapters/gap-agui/tests/agui_wire.rs:346`, `adapters/gap-agui/tests/agui_wire.rs:667`, `adapters/gap-agui/tests/agui_wire.rs:827`, `adapters/gap-agui/tests/agui_wire.rs:1199` (+46 more) |
| `CMP-030` | 56 | non-MUST | 24 | `adapters/gap-ngc-openapi/src/auth.rs:568`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:5`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:148`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:307` (+20 more) |
| `CMP-031` | 57 | non-MUST | 9 | `adapters/gap-ngc-openapi/src/auth.rs:467`, `adapters/gap-ngc-openapi/src/auth.rs:568`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:5`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:148` (+5 more) |
| `CMP-032` | 58 | non-MUST | 17 | `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:970`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:801`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:1039`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:80` (+13 more) |
| `CMP-033` | 59 | non-MUST | 12 | `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:433`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:660`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:412`, `adapters/gap-ngc-openapi/src/connector/tests/retry_and_auth_tests.rs:861` (+8 more) |
| `CMP-050` | 61 | non-MUST | 19 | `adapters/gap-ngc-graphql/tests/graphql_connector.rs:433`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:551`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:595`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:764` (+15 more) |
| `CMP-051` | 62 | non-MUST | 2 | `adapters/gap-ngc-sql/tests/sql_connector.rs:617`, `crates/gap-conformance/tests/ngc_kit_sql.rs:121` |
| `CMP-052` | 63 | non-MUST | 4 | `adapters/gap-ngc-sql/src/template.rs:727`, `adapters/gap-ngc-sql/tests/sql_connector.rs:263`, `adapters/gap-ngc-sql/tests/sql_connector.rs:368`, `crates/gap-conformance/tests/ngc_kit_sql.rs:121` |
| `CMP-060` | 69 | non-MUST | 3 | `adapters/gap-ngc-cli/src/tests.rs:51`, `crates/gap-sec/src/manifest/tests.rs:185`, `tests/security/sandbox/sandbox_smoke.rs:282` |

### `spec/10-receipts.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `REC-001` | 17 | `MUST` | 15 | `crates/gap-sec/benches/receipts_bench.rs:91`, `crates/gap-sec/src/audit/jcs.rs:416`, `crates/gap-sec/src/audit/tests.rs:309`, `crates/gap-sec/src/audit/tests.rs:1548` (+11 more) |
| `REC-002` | 18 | `MUST` | 7 | `crates/gap-cli/src/commands/tests.rs:517`, `crates/gap-sec/benches/receipts_bench.rs:91`, `crates/gap-sec/src/audit/jcs.rs:367`, `crates/gap-sec/src/audit/tests.rs:309` (+3 more) |
| `REC-003` | 19 | `MUST` | 22 | `crates/gap-ngc-sdk/tests/peer_service.rs:2624`, `crates/gap-sec/src/audit/jcs.rs:391`, `crates/gap-sec/src/audit/tests.rs:309`, `crates/gap-sec/src/audit/tests.rs:1548` (+18 more) |
| `REC-004` | 25 | non-MUST | 15 | `crates/gap-cli/src/commands/tests.rs:517`, `crates/gap-sec/benches/receipts_bench.rs:91`, `crates/gap-sec/src/audit/merkle.rs:221`, `crates/gap-sec/src/audit/tests.rs:262` (+11 more) |
| `REC-005` | 32 | `MUST` | 20 | `adapters/gap-agui/tests/agui_wire.rs:2957`, `adapters/gap-mcp/tests/inbound/spotlight.rs:1877`, `conformance/receipts/02_mutation_anchor_proof.json:4`, `crates/gap-sec/src/audit/tests.rs:431` (+16 more) |
| `REC-006` | 37 | non-MUST | 37 | `adapters/gap-agui/tests/agui_wire.rs:1849`, `adapters/gap-agui/tests/agui_wire.rs:2015`, `adapters/gap-agui/tests/agui_wire.rs:2256`, `adapters/gap-agui/tests/agui_wire.rs:2424` (+33 more) |
| `REC-007` | 41 | `MUST` | 26 | `conformance/receipts/01_sync_receipt_on_read.json:4`, `conformance/receipts/02_mutation_anchor_proof.json:4`, `crates/gap-core/src/config.rs:2338`, `crates/gap-sec/benches/receipts_bench.rs:91` (+22 more) |
| `REC-008` | 49 | `MUST` | 8 | `crates/gap-sec/src/audit/merkle.rs:257`, `crates/gap-sec/src/audit/tests.rs:262`, `crates/gap-server/tests/m8_runtime/core_and_drift.rs:1328`, `crates/gap-server/tests/m8_runtime/core_and_drift.rs:1578` (+4 more) |
| `REC-009` | 50 | non-MUST | 42 | `adapters/gap-agui/tests/agui_wire.rs:2957`, `adapters/gap-mcp/tests/inbound/spotlight.rs:1877`, `crates/gap-exec/benches/pipeline_bench.rs:267`, `crates/gap-exec/src/response.rs:780` (+38 more) |
| `REC-010` | 51 | non-MUST | 16 | `crates/gap-cli/src/commands/tests.rs:517`, `crates/gap-cli/src/commands/tests.rs:731`, `crates/gap-sec/src/audit/jcs.rs:416`, `crates/gap-sec/src/audit/tests.rs:309` (+12 more) |
| `REC-011` | 52 | `MUST` | 2 | `crates/gap-cli/src/commands/tests.rs:928`, `crates/gap-sec/tests/pqc_crypto.rs:220` |

### `spec/11-vector.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `VEC-001` | 15 | `MUST` | 7 | `adapters/gap-ngc-vector/src/lib.rs:47`, `adapters/gap-ngc-vector/tests/vector_connector.rs:112`, `adapters/gap-ngc-vector/tests/vector_connector.rs:818`, `crates/gap-conformance/tests/ngc_kit_vector.rs:236` (+3 more) |
| `VEC-002` | 19 | non-MUST | 11 | `adapters/gap-ngc-vector/tests/vector_connector.rs:263`, `adapters/gap-ngc-vector/tests/vector_connector.rs:617`, `adapters/gap-ngc-vector/tests/vector_connector.rs:702`, `adapters/gap-ngc-vector/tests/vector_connector.rs:818` (+7 more) |
| `VEC-003` | 23 | non-MUST | 3 | `adapters/gap-ngc-vector/src/lib.rs:47`, `adapters/gap-ngc-vector/tests/vector_connector.rs:112`, `adapters/gap-ngc-vector/tests/vector_connector.rs:263` |
| `VEC-004` | 26 | non-MUST | 15 | `adapters/gap-ngc-vector/tests/vector_connector.rs:112`, `adapters/gap-ngc-vector/tests/vector_connector.rs:263`, `adapters/gap-ngc-vector/tests/vector_connector.rs:702`, `adapters/gap-ngc-vector/tests/vector_connector.rs:946` (+11 more) |
| `VEC-005` | 35 | `MUST` | 10 | `adapters/gap-ngc-vector/benches/vector_bench.rs:158`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:235`, `adapters/gap-ngc-vector/tests/vector_connector.rs:145`, `adapters/gap-ngc-vector/tests/vector_connector.rs:1154` (+6 more) |
| `VEC-006` | 40 | non-MUST | 4 | `adapters/gap-ngc-vector/tests/vector_connector.rs:112`, `adapters/gap-ngc-vector/tests/vector_connector.rs:263`, `adapters/gap-ngc-vector/tests/vector_connector.rs:1544`, `crates/gap-ql/tests/m8_builtin_sdl.rs:8` |
| `VEC-007` | 43 | non-MUST | 16 | `adapters/gap-ngc-vector/benches/vector_bench.rs:158`, `adapters/gap-ngc-vector/tests/vector_connector.rs:263`, `adapters/gap-ngc-vector/tests/vector_connector.rs:617`, `adapters/gap-ngc-vector/tests/vector_connector.rs:946` (+12 more) |
| `VEC-008` | 47 | `MUST` | 41 | `adapters/gap-ngc-vector/benches/vector_bench.rs:158`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:105`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:177`, `adapters/gap-ngc-vector/tests/vector_connector.rs:263` (+37 more) |
| `VEC-009` | 54 | non-MUST | 15 | `adapters/gap-ngc-vector/benches/vector_bench.rs:158`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:105`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:177`, `adapters/gap-ngc-vector/tests/vector_connector.rs:263` (+11 more) |
| `VEC-010` | 56 | `MUST` | 6 | `adapters/gap-ngc-vector/tests/vector_connector.rs:198`, `adapters/gap-ngc-vector/tests/vector_connector.rs:263`, `adapters/gap-ngc-vector/tests/vector_connector.rs:617`, `adapters/gap-ngc-vector/tests/vector_connector.rs:702` (+2 more) |
| `VEC-011` | 59 | non-MUST | 6 | `adapters/gap-ngc-vector/tests/vector_connector.rs:263`, `adapters/gap-ngc-vector/tests/vector_connector.rs:927`, `crates/gap-exec/tests/pipeline_execution.rs:6264`, `crates/gap-server/tests/m8_runtime/core_and_drift.rs:351` (+2 more) |
| `VEC-012` | 62 | `MUST` | 13 | `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:267`, `adapters/gap-ngc-vector/tests/vector_connector.rs:263`, `adapters/gap-ngc-vector/tests/vector_connector.rs:702`, `adapters/gap-ngc-vector/tests/vector_connector.rs:818` (+9 more) |

### `spec/12-pipeline.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `FLOW-001` | 15 | `MUST` | 20 | `conformance/pipeline/01_pipeline_steps_and_receipt.json:4`, `crates/gap-core/src/ids.rs:939`, `crates/gap-exec/src/tasks/tests.rs:756`, `crates/gap-exec/src/tasks/tests.rs:886` (+16 more) |
| `FLOW-002` | 20 | `MUST` | 22 | `adapters/gap-agui/tests/agui_wire.rs:6514`, `adapters/gap-mcp/tests/inbound/spotlight.rs:3695`, `adapters/gap-mcp/tests/inbound/spotlight.rs:3870`, `crates/gap-exec/src/tasks/tests.rs:1527` (+18 more) |
| `FLOW-003` | 27 | `MUST` | 43 | `crates/gap-exec/src/tasks/tests.rs:756`, `crates/gap-exec/src/tasks/tests.rs:886`, `crates/gap-exec/src/tasks/tests.rs:1083`, `crates/gap-exec/tests/pipeline_execution.rs:630` (+39 more) |
| `FLOW-004` | 36 | `MUST` | 23 | `crates/gap-exec/tests/pipeline_execution.rs:1778`, `crates/gap-plan/tests/pipeline_plan.rs:904`, `crates/gap-ql/src/pipeline.rs:4280`, `crates/gap-ql/tests/pipeline_validation.rs:216` (+19 more) |
| `FLOW-005` | 40 | non-MUST | 23 | `crates/gap-exec/tests/pipeline_execution.rs:5672`, `crates/gap-exec/tests/pipeline_execution.rs:7737`, `crates/gap-plan/src/ir.rs:550`, `crates/gap-plan/tests/pipeline_plan.rs:21` (+19 more) |
| `FLOW-006` | 44 | `MUST` | 24 | `crates/gap-exec/benches/pipeline_bench.rs:267`, `crates/gap-exec/tests/pipeline_execution.rs:630`, `crates/gap-exec/tests/pipeline_execution.rs:2537`, `crates/gap-exec/tests/pipeline_execution.rs:5672` (+20 more) |
| `FLOW-007` | 53 | non-MUST | 47 | `conformance/pipeline/01_pipeline_steps_and_receipt.json:4`, `conformance/pipeline/02_readonly_mutation_pipeline_forbidden.json:4`, `crates/gap-exec/src/pipeline/executor/tests.rs:5`, `crates/gap-exec/src/pipeline/executor/tests.rs:67` (+43 more) |
| `FLOW-008` | 56 | `MUST` | 49 | `adapters/gap-agui/tests/agui_wire.rs:458`, `crates/gap-conformance/src/offline.rs:1844`, `crates/gap-exec/benches/pipeline_bench.rs:267`, `crates/gap-exec/src/response.rs:780` (+45 more) |
| `FLOW-009` | 66 | non-MUST | 21 | `crates/gap-exec/src/pipeline/executor/tests.rs:190`, `crates/gap-exec/src/response.rs:780`, `crates/gap-exec/src/response.rs:906`, `crates/gap-exec/src/response.rs:1003` (+17 more) |
| `FLOW-010` | 69 | non-MUST | 4 | `crates/gap-exec/tests/pipeline_execution.rs:1278`, `crates/gap-exec/tests/pipeline_execution.rs:1461`, `crates/gap-exec/tests/pipeline_execution.rs:1704`, `crates/gap-exec/tests/pipeline_execution.rs:6341` |
| `FLOW-011` | 72 | `MUST` | 38 | `adapters/gap-ngc-peer/tests/peer_connector.rs:3651`, `crates/gap-exec/src/mutate/tests.rs:723`, `crates/gap-exec/src/tasks/tests.rs:756`, `crates/gap-exec/src/tasks/tests.rs:886` (+34 more) |
| `FLOW-012` | 74 | non-MUST | 17 | `conformance/pipeline/01_pipeline_steps_and_receipt.json:4`, `crates/gap-exec/src/response.rs:780`, `crates/gap-exec/tests/pipeline_execution.rs:854`, `crates/gap-exec/tests/pipeline_execution.rs:2537` (+13 more) |
| `FLOW-013` | 76 | `MUST` | 5 | `crates/gap-exec/tests/bend_tree_fold.rs:54`, `crates/gap-exec/tests/bend_tree_fold.rs:97`, `crates/gap-exec/tests/bend_tree_fold.rs:150`, `crates/gap-exec/tests/bend_tree_fold.rs:210` (+1 more) |

### `spec/13-federation.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `FED-001` | 16 | `MUST` | 4 | `adapters/gap-ngc-peer/tests/peer_connector.rs:108`, `adapters/gap-ngc-peer/tests/peer_connector.rs:172`, `crates/gap-ngc-sdk/tests/peer_service.rs:2947`, `crates/gap-server/tests/m8_runtime/r35_and_mtls_federation.rs:1462` |
| `FED-002` | 19 | non-MUST | 26 | `adapters/gap-ngc-peer/src/lib.rs:74`, `adapters/gap-ngc-peer/tests/peer_connector.rs:108`, `adapters/gap-ngc-peer/tests/peer_connector.rs:172`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1138` (+22 more) |
| `FED-003` | 22 | non-MUST | 18 | `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/tests/peer_connector.rs:172`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1392`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1840` (+14 more) |
| `FED-004` | 26 | `MUST` | 2 | `conformance/federation/01_peer_and_discovery.json:4`, `crates/gap-snapshot/tests/federation_snapshot.rs:253` |
| `FED-005` | 31 | `MUST` | 45 | `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/tests/peer_connector.rs:108`, `adapters/gap-ngc-peer/tests/peer_connector.rs:172`, `adapters/gap-ngc-peer/tests/peer_connector.rs:953` (+41 more) |
| `FED-006` | 36 | `MUST` | 18 | `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/tests/peer_connector.rs:831`, `crates/gap-ingest/tests/federation_ingest.rs:243`, `crates/gap-ingest/tests/federation_ingest.rs:538` (+14 more) |
| `FED-007` | 41 | `MUST` | 29 | `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/src/connector.rs:2005`, `adapters/gap-ngc-peer/src/connector.rs:2122`, `adapters/gap-ngc-peer/tests/peer_connector.rs:726` (+25 more) |
| `FED-008` | 46 | `MUST` | 45 | `adapters/gap-ngc-peer/src/security.rs:1000`, `adapters/gap-ngc-peer/src/security.rs:1020`, `adapters/gap-ngc-peer/tests/peer_connector.rs:455`, `adapters/gap-ngc-peer/tests/peer_connector.rs:658` (+41 more) |
| `FED-009` | 50 | `MUST` | 16 | `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/tests/peer_connector.rs:277`, `adapters/gap-ngc-peer/tests/peer_connector.rs:407`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1138` (+12 more) |
| `FED-010` | 54 | `MUST` | 16 | `adapters/gap-agui/tests/agui_wire.rs:1033`, `adapters/gap-mcp/tests/inbound/spotlight.rs:664`, `adapters/gap-ngc-peer/tests/peer_connector.rs:953`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1055` (+12 more) |
| `FED-011` | 58 | non-MUST | 15 | `crates/gap-ngc-sdk/tests/peer_service.rs:1102`, `crates/gap-ngc-sdk/tests/peer_service.rs:1359`, `crates/gap-ngc-sdk/tests/peer_service.rs:1560`, `crates/gap-ngc-sdk/tests/peer_service.rs:2013` (+11 more) |
| `FED-012` | 62 | non-MUST | 7 | `crates/gap-exec/tests/e2e_and_tower.rs:720`, `crates/gap-ngc-sdk/tests/peer_service.rs:1102`, `crates/gap-plan/tests/federation_plan.rs:142`, `crates/gap-plan/tests/federation_plan.rs:259` (+3 more) |
| `FED-013` | 64 | `MUST` | 2 | `crates/gap-server/tests/master_child_e2e.rs:604`, `crates/gap-server/tests/master_child_e2e.rs:655` |
| `FED-014` | 67 | `MUST` | 6 | `crates/gap-server/src/wiring_s1.rs:1077`, `crates/gap-server/src/wiring_s1.rs:1087`, `crates/gap-server/tests/embed_mesh_v2.rs:317`, `crates/gap-server/tests/master_child_e2e.rs:770` (+2 more) |

### `spec/14-graphql-ecosystem.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `GQLX-001` | 6 | `MUST` | 10 | `adapters/gap-ngc-graphql/src/auth.rs:1271`, `adapters/gap-ngc-graphql/src/auth.rs:1407`, `adapters/gap-ngc-graphql/src/auth.rs:1481`, `adapters/gap-ngc-graphql/src/auth.rs:1553` (+6 more) |
| `GQLX-002` | 7 | `MUST` | 6 | `adapters/gap-ngc-graphql/src/auth.rs:1167`, `adapters/gap-ngc-graphql/src/auth.rs:1271`, `adapters/gap-ngc-graphql/src/auth.rs:1407`, `adapters/gap-ngc-graphql/src/auth.rs:1481` (+2 more) |
| `GQLX-003` | 10 | `MUST` | 4 | `adapters/gap-ngc-graphql/src/rewrite.rs:1224`, `adapters/gap-ngc-graphql/src/schema.rs:1827`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:573`, `crates/gap-conformance/tests/conformance_m9.rs:154` |
| `GQLX-004` | 11 | `MUST` | 9 | `adapters/gap-ngc-graphql/src/rewrite.rs:1279`, `adapters/gap-ngc-graphql/src/rewrite.rs:1360`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:728`, `conformance/graphql_ecosystem/02_federation_and_hasura_schema.json:4` (+5 more) |
| `GQLX-005` | 12 | `MUST` | 7 | `adapters/gap-ngc-graphql/src/transport.rs:957`, `adapters/gap-ngc-graphql/src/transport.rs:1032`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:902`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:1096` (+3 more) |
| `GQLX-006` | 15 | `MUST` | 4 | `crates/gap-ingest/src/extractors/graphql/mod.rs:2306`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2402`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2652`, `crates/gap-ingest/tests/federation_ingest.rs:785` |
| `GQLX-007` | 16 | `MUST` | 3 | `crates/gap-ingest/src/extractors/graphql/mod.rs:2523`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2653`, `crates/gap-ingest/tests/federation_ingest.rs:785` |
| `GQLX-008` | 17 | `MUST` | 5 | `crates/gap-cli/src/commands/tests.rs:809`, `crates/gap-cli/tests/cli.rs:546`, `crates/gap-ingest/src/extractors/prisma/tests.rs:67`, `crates/gap-ingest/src/extractors/prisma/tests.rs:225` (+1 more) |
| `GQLX-009` | 20 | `MUST` | 6 | `conformance/graphql_ecosystem/01_columnar_and_subscription_gate.json:4`, `crates/gap-conformance/tests/conformance_m9.rs:128`, `crates/gap-exec/src/subscribe.rs:949`, `crates/gap-exec/tests/branch_subscription.rs:140` (+2 more) |
| `GQLX-010` | 21 | `MUST` | 6 | `crates/gap-exec/src/subscribe.rs:949`, `crates/gap-exec/tests/branch_subscription.rs:140`, `crates/gap-exec/tests/branch_subscription.rs:250`, `crates/gap-server/tests/v12_protocols_and_redactor.rs:431` (+2 more) |

### `spec/15-ndc-bridge.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `NDC-001` | 6 | `MUST` | 4 | `adapters/gap-ngc-ndc/src/tests.rs:415`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:379`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:700`, `crates/gap-conformance/tests/conformance_m9.rs:501` |
| `NDC-002` | 9 | `MUST` | 8 | `adapters/gap-ngc-ndc/src/tests.rs:564`, `adapters/gap-ngc-ndc/src/tests.rs:1592`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:379`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:700` (+4 more) |
| `NDC-003` | 10 | `MUST` | 8 | `adapters/gap-ngc-ndc/src/tests.rs:754`, `adapters/gap-ngc-ndc/src/tests.rs:1639`, `adapters/gap-ngc-ndc/src/tests.rs:1674`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:379` (+4 more) |
| `NDC-004` | 13 | `MUST` | 3 | `adapters/gap-ngc-ndc/src/tests.rs:1076`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:379`, `crates/gap-conformance/tests/conformance_m9.rs:501` |
| `NDC-005` | 14 | `MUST` | 4 | `adapters/gap-ngc-ndc/src/tests.rs:959`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:379`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:671`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:759` |
| `NDC-006` | 15 | `MUST` | 4 | `adapters/gap-ngc-ndc/src/tests.rs:415`, `adapters/gap-ngc-ndc/src/tests.rs:541`, `adapters/gap-ngc-ndc/src/tests.rs:1294`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:379` |
| `NDC-007` | 16 | `MUST` | 2 | `adapters/gap-ngc-ndc/src/tests.rs:1363`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:379` |
| `NDC-008` | 17 | `MUST` | 4 | `adapters/gap-ngc-ndc/src/tests.rs:1467`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:379`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:683`, `crates/gap-conformance/tests/conformance_m9.rs:501` |

### `spec/16-data-adapters.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `DATA-001` | 6 | `MUST` | 6 | `adapters/gap-ngc-olap/tests/olap_adapter.rs:402`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:530`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:632`, `conformance/data_adapters/01_olap_columnar_and_partition_gate.json:4` (+2 more) |
| `DATA-002` | 7 | `MUST` | 7 | `adapters/gap-ngc-olap/tests/olap_adapter.rs:119`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:402`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:530`, `conformance/data_adapters/02_olap_readonly_and_insert_guard.json:4` (+3 more) |
| `DATA-003` | 8 | `MUST` | 8 | `adapters/gap-ngc-olap/tests/olap_adapter.rs:119`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:530`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:568`, `conformance/data_adapters/01_olap_columnar_and_partition_gate.json:4` (+4 more) |
| `DATA-004` | 9 | `MUST` | 1 | `adapters/gap-ngc-olap/tests/olap_adapter.rs:258` |
| `DATA-005` | 10 | `MUST` | 3 | `adapters/gap-ngc-olap/tests/olap_adapter.rs:402`, `crates/gap-conformance/tests/conformance_m9.rs:643`, `crates/gap-transport/tests/columnar_and_partition_key.rs:15` |
| `DATA-006` | 11 | `MUST` | 8 | `adapters/gap-ngc-olap/src/connector.rs:811`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:258`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:530`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:568` (+4 more) |
| `DATA-007` | 14 | `MUST` | 7 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:172`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:205`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:344`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1607` (+3 more) |
| `DATA-008` | 15 | `MUST` | 4 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:205`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:438`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1607`, `crates/gap-conformance/tests/conformance_m9.rs:775` |
| `DATA-009` | 16 | `MUST` | 10 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:546`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1187`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1490`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1553` (+6 more) |
| `DATA-010` | 17 | `MUST` | 5 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:828`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1894`, `conformance/data_adapters/03_surreal_param_foreach_relate.json:4`, `crates/gap-conformance/tests/conformance_m9.rs:143` (+1 more) |
| `DATA-011` | 18 | `MUST` | 3 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:974`, `crates/gap-conformance/tests/conformance_m9.rs:775`, `crates/gap-core/src/config/branches.rs:1236` |
| `DATA-015` | 19 | `MUST` | 2 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:2110`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:2294` |
| `DATA-012` | 22 | `MUST` | 3 | `crates/gap-core/src/config/branches.rs:1236`, `crates/gap-server/src/runtime_m8/branches_v12.rs:1283`, `crates/gap-server/tests/v12_protocols_and_redactor.rs:255` |
| `DATA-013` | 23 | `MUST` | 2 | `crates/gap-server/tests/v12_protocols_and_redactor.rs:147`, `crates/gap-server/tests/v12_protocols_and_redactor.rs:255` |
| `DATA-014` | 24 | `MUST` | 2 | `crates/gap-core/src/config.rs:2053`, `crates/gap-server/tests/v12_protocols_and_redactor.rs:255` |

### `spec/17-local-lan-and-scale.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `OPS-050` | 9 | `MUST` | 3 | `crates/gap-core/src/config.rs:2755`, `crates/gap-core/src/transport_mode.rs:1279`, `crates/gap-server/tests/multimode_transport.rs:265` |
| `OPS-051` | 14 | `MUST` | 4 | `crates/gap-core/src/config.rs:2755`, `crates/gap-server/tests/multimode_transport.rs:265`, `crates/gap-transport/src/local_ipc/tests.rs:260`, `crates/gap-transport/src/local_ipc/tests.rs:609` |
| `OPS-052` | 18 | `MUST` | 2 | `crates/gap-cli/src/commands/tests_ops053.rs:261`, `crates/gap-core/src/transport_mode.rs:1146` |
| `OPS-053` | 22 | `MUST` | 3 | `crates/gap-cli/src/commands/tests_ops053.rs:33`, `crates/gap-cli/src/commands/tests_ops053.rs:261`, `crates/gap-cli/src/commands/tests_ops053.rs:418` |
| `OPS-054` | 26 | `MUST` | 11 | `crates/gap-cli/src/commands/tests_ops053.rs:33`, `crates/gap-server/tests/multimode_transport.rs:896`, `crates/gap-snapshot/src/cache/tests.rs:262`, `crates/gap-snapshot/src/cache/tests.rs:328` (+7 more) |
| `OPS-055` | 30 | `MUST` | 3 | `crates/gap-server/tests/multimode_transport.rs:560`, `crates/gap-transport/src/local_ipc/tests.rs:260`, `crates/gap-transport/src/local_ipc/tests.rs:609` |
| `OPS-056` | 34 | `MUST` | 5 | `crates/gap-core/src/context.rs:594`, `crates/gap-server/tests/m17_lmax_e2e.rs:390`, `crates/gap-server/tests/multimode_transport.rs:560`, `crates/gap-transport/src/local_ipc/tests.rs:339` (+1 more) |
| `FED-020` | 42 | `MUST` | 10 | `adapters/gap-ngc-peer/src/stdio_transport.rs:1910`, `crates/gap-core/src/context.rs:594`, `crates/gap-core/src/transport_mode.rs:1279`, `crates/gap-ngc-sdk/src/uds.rs:980` (+6 more) |
| `FED-021` | 47 | `MUST` | 1 | `adapters/gap-ngc-peer/src/stdio_transport.rs:1591` |
| `FED-022` | 51 | `MUST` | 2 | `adapters/gap-ngc-peer/src/stdio_transport.rs:1778`, `adapters/gap-ngc-peer/src/stdio_transport.rs:1834` |
| `FED-023` | 55 | `MUST` | 4 | `crates/gap-core/src/context.rs:594`, `crates/gap-net/src/lan_peer.rs:2299`, `crates/gap-sec/src/pairing/tests.rs:52`, `crates/gap-server/tests/multimode_transport.rs:744` |
| `FED-024` | 58 | `MUST` | 9 | `crates/gap-cli/src/commands/tests_ops053.rs:418`, `crates/gap-net/src/lan_peer.rs:2299`, `crates/gap-net/src/lan_peer.rs:2413`, `crates/gap-sec/src/pairing/tests.rs:52` (+5 more) |
| `FED-025` | 62 | `MUST` | 4 | `crates/gap-cli/src/commands/tests_ops053.rs:418`, `crates/gap-core/src/transport_mode.rs:1279`, `crates/gap-sec/src/pairing/tests.rs:271`, `crates/gap-server/tests/multimode_transport.rs:744` |
| `FED-026` | 65 | `MUST` | 7 | `crates/gap-core/src/transport_mode.rs:1279`, `crates/gap-net/src/lan_peer.rs:2299`, `crates/gap-net/src/lan_peer.rs:2476`, `crates/gap-sec/src/egress/lan_tests.rs:21` (+3 more) |
| `FED-027` | 69 | `MUST` | 8 | `adapters/gap-ngc-peer/src/stdio_transport.rs:1591`, `adapters/gap-ngc-peer/src/stdio_transport.rs:1834`, `adapters/gap-ngc-peer/src/stdio_transport.rs:1910`, `crates/gap-net/src/lan_peer.rs:2299` (+4 more) |
| `RUN-092` | 76 | `MUST` | 2 | `crates/gap-store/src/distributed/tests.rs:26`, `crates/gap-store/src/distributed/tests.rs:477` |
| `RUN-093` | 80 | `MUST` | 2 | `crates/gap-store/src/distributed/tests.rs:262`, `crates/gap-store/src/distributed/tests.rs:477` |
| `RUN-094` | 83 | `MUST` | 3 | `crates/gap-store/src/distributed/tests.rs:45`, `crates/gap-store/src/distributed/tests.rs:144`, `crates/gap-store/src/distributed/tests.rs:477` |
| `RUN-095` | 86 | `MUST` | 2 | `crates/gap-store/src/distributed/tests.rs:390`, `crates/gap-store/src/distributed/tests.rs:477` |
| `RUN-096` | 89 | `MUST` | 3 | `crates/gap-core/src/config.rs:2755`, `crates/gap-core/src/transport_mode.rs:1392`, `crates/gap-transport/tests/response_cache_and_quota.rs:50` |
| `RUN-097` | 92 | `MUST` | 3 | `crates/gap-core/src/config.rs:2755`, `crates/gap-core/src/transport_mode.rs:1392`, `crates/gap-transport/tests/response_cache_and_quota.rs:110` |
| `RUN-098` | 95 | `MUST` | 2 | `crates/gap-core/src/transport_mode.rs:1392`, `crates/gap-transport/tests/response_cache_and_quota.rs:110` |
| `RUN-099` | 98 | `MUST` | 1 | `crates/gap-transport/tests/response_cache_and_quota.rs:110` |

### `spec/18-lmax-high-throughput.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `RUN-100` | 9 | `MUST` | 6 | `crates/gap-core/src/ring/tests.rs:15`, `crates/gap-core/src/ring/tests.rs:34`, `crates/gap-core/src/ring/tests.rs:84`, `crates/gap-core/src/ring/tests.rs:106` (+2 more) |
| `RUN-101` | 13 | `MUST` | 5 | `crates/gap-core/src/config.rs:2771`, `crates/gap-core/src/ring/tests.rs:34`, `crates/gap-core/src/ring/tests.rs:84`, `crates/gap-store/src/audit/tests.rs:310` (+1 more) |
| `RUN-102` | 17 | `MUST` | 6 | `crates/gap-core/src/ring/tests.rs:106`, `crates/gap-core/src/ring/tests.rs:131`, `crates/gap-core/src/ring/tests.rs:177`, `crates/gap-core/src/ring/tests.rs:207` (+2 more) |
| `RUN-103` | 24 | `MUST` | 2 | `crates/gap-store/src/audit/tests.rs:310`, `crates/gap-store/src/audit/tests.rs:391` |
| `RUN-104` | 27 | `MUST` | 1 | `crates/gap-exec/tests/m17_spmc_and_micro_batch.rs:461` |
| `RUN-105` | 30 | `MUST` | 3 | `crates/gap-core/src/config.rs:2771`, `crates/gap-exec/tests/m17_spmc_and_micro_batch.rs:184`, `crates/gap-exec/tests/m17_spmc_and_micro_batch.rs:256` |
| `RUN-106` | 37 | `MUST` | 1 | `crates/gap-server/tests/m17_lmax_e2e.rs:684` |
| `RUN-107` | 40 | `MUST` | 3 | `crates/gap-core/src/config.rs:2771`, `crates/gap-server/tests/m17_lmax_e2e.rs:684`, `crates/gap-transport/src/operation.rs:2543` |
| `RUN-108` | 44 | `MUST` | 3 | `crates/gap-core/src/config.rs:2771`, `crates/gap-server/tests/m17_lmax_e2e.rs:684`, `crates/gap-transport/src/response_cache.rs:965` |
| `OPS-057` | 52 | `MUST` | 5 | `crates/gap-proto/tests/wire_framing.rs:47`, `crates/gap-proto/tests/wire_framing.rs:59`, `crates/gap-proto/tests/wire_framing.rs:141`, `crates/gap-proto/tests/wire_framing.rs:171` (+1 more) |
| `OPS-058` | 56 | `MUST` | 4 | `crates/gap-cli/src/commands/tests_ops053.rs:576`, `crates/gap-ngc-sdk/tests/transports.rs:2354`, `crates/gap-server/tests/m17_lmax_e2e.rs:684`, `crates/gap-transport/src/local_ipc/tests.rs:661` |
| `OPS-059` | 59 | `MUST` | 3 | `crates/gap-cli/src/commands/tests_ops053.rs:576`, `crates/gap-core/src/config.rs:2771`, `crates/gap-server/tests/m17_lmax_e2e.rs:278` |
| `OPS-060` | 63 | `MUST` | 3 | `crates/gap-net/tests/m17_listener_and_binary_lan.rs:162`, `crates/gap-net/tests/m17_listener_and_binary_lan.rs:303`, `crates/gap-server/tests/m17_lmax_e2e.rs:278` |
| `OPS-061` | 67 | `MUST` | 1 | `crates/gap-server/tests/m17_lmax_e2e.rs:840` |
| `FED-028` | 70 | `MUST` | 4 | `crates/gap-net/tests/m17_listener_and_binary_lan.rs:227`, `crates/gap-net/tests/m17_listener_and_binary_lan.rs:303`, `crates/gap-net/tests/m17_listener_and_binary_lan.rs:578`, `crates/gap-server/tests/m17_lmax_e2e.rs:390` |
| `FED-029` | 73 | `MUST` | 8 | `crates/gap-net/tests/m17_listener_and_binary_lan.rs:303`, `crates/gap-net/tests/m17_listener_and_binary_lan.rs:578`, `crates/gap-ngc-sdk/tests/transports.rs:2354`, `crates/gap-proto/tests/wire_framing.rs:59` (+4 more) |
