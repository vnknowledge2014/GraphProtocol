# Spec-to-Test Traceability Matrix (`VER-001`..`VER-003`)

Generated mechanically by [`dist/generate-traceability.py`](../dist/generate-traceability.py) from `tools/spec_trace.py --strict`.

## Summary Metrics

| Metric | Value |
|---|---:|
| Total normative requirements | 596 |
| `MUST` / `MUST NOT` requirements | 297 |
| Non-`MUST` requirements (`SHOULD`/`MAY`) | 299 |
| Total test/conformance `spec:` markers | 5878 |
| Uncovered `MUST` requirements | 0 |
| Unknown `spec:` test markers | 0 |

## Coverage Breakdown by Specification File

| Specification File | Requirements | `MUST` | Tested | Uncovered `MUST` | Markers |
|---|---:|---:|---:|---:|---:|
| `spec/01-architecture.md` | 30 | 4 | 29 | 0 | 820 |
| `spec/02-gap-ql.md` | 31 | 19 | 31 | 0 | 512 |
| `spec/03-ngc.md` | 46 | 30 | 43 | 0 | 576 |
| `spec/04-routing.md` | 69 | 17 | 61 | 0 | 329 |
| `spec/05-ingestion.md` | 45 | 19 | 45 | 0 | 419 |
| `spec/06-runtime.md` | 47 | 2 | 46 | 0 | 345 |
| `spec/07-security.md` | 65 | 6 | 51 | 0 | 691 |
| `spec/08-operations.md` | 14 | 2 | 11 | 0 | 122 |
| `spec/09-compat.md` | 33 | 9 | 31 | 0 | 434 |
| `spec/10-receipts.md` | 11 | 7 | 11 | 0 | 212 |
| `spec/11-vector.md` | 12 | 5 | 12 | 0 | 147 |
| `spec/12-pipeline.md` | 13 | 8 | 13 | 0 | 336 |
| `spec/13-federation.md` | 14 | 10 | 14 | 0 | 257 |
| `spec/14-graphql-ecosystem.md` | 10 | 10 | 10 | 0 | 62 |
| `spec/15-ndc-bridge.md` | 8 | 8 | 8 | 0 | 39 |
| `spec/16-data-adapters.md` | 15 | 15 | 15 | 0 | 71 |
| `spec/17-local-lan-and-scale.md` | 23 | 23 | 23 | 0 | 127 |
| `spec/18-lmax-high-throughput.md` | 16 | 16 | 16 | 0 | 64 |
| `spec/19-computer-use.md` | 16 | 12 | 16 | 0 | 62 |
| `spec/20-adaptive-engine.md` | 16 | 13 | 16 | 0 | 77 |
| `spec/21-agent-profiles.md` | 8 | 8 | 8 | 0 | 33 |
| `spec/22-knowledge-graph.md` | 40 | 40 | 40 | 0 | 96 |
| `spec/23-media-artifacts.md` | 14 | 14 | 14 | 0 | 47 |

## Requirement-to-Test Mapping

### `spec/01-architecture.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `ARC-001` | 52 | `MUST` | 7 | `adapters/gap-ngc-peer/src/lib.rs:74`, `adapters/gap-ngc-peer/tests/peer_connector.rs:108`, `adapters/gap-ngc-vector/src/lib.rs:47`, `adapters/gap-ngc-vector/tests/vector_connector.rs:220` (+3 more) |
| `ARC-002` | 53 | `MUST` | 6 | `adapters/gap-ngc-peer/src/lib.rs:74`, `adapters/gap-ngc-peer/tests/peer_connector.rs:108`, `adapters/gap-ngc-vector/src/lib.rs:47`, `adapters/gap-ngc-vector/tests/vector_connector.rs:220` (+2 more) |
| `ARC-007` | 54 | `MUST` | 18 | `adapters/gap-mcp/tests/inbound/wire.rs:20`, `crates/gap-conformance/src/driver.rs:805`, `crates/gap-core/src/net.rs:193`, `crates/gap-core/src/traits.rs:471` (+14 more) |
| `ARC-003` | 55 | non-MUST | 6 | `crates/gap-s1/src/candle/mmap.rs:213`, `crates/gap-s1/src/candle/mmap.rs:233`, `crates/gap-s1/src/candle/mmap.rs:248`, `crates/gap-s1/tests/golden/main.rs:187` (+2 more) |
| `ARC-004` | 56 | non-MUST | 0 | _none_ |
| `ARC-005` | 98 | non-MUST | 14 | `crates/gap-core/src/ids.rs:918`, `crates/gap-core/src/ids.rs:1014`, `crates/gap-core/src/ids.rs:1035`, `crates/gap-core/src/ord_map.rs:485` (+10 more) |
| `ARC-006` | 99 | `MUST` | 3 | `crates/gap-balance/tests/alloc_free.rs:93`, `crates/gap-core/src/snapshot/mod.rs:629`, `crates/gap-core/src/snapshot/mod.rs:731` |
| `INV-01` | 109 | non-MUST | 32 | `adapters/gap-mcp/tests/inbound/wire.rs:924`, `adapters/gap-ngc-peer/tests/peer_connector.rs:3371`, `crates/gap-exec/tests/e2e_and_tower.rs:584`, `crates/gap-plan/tests/cache_and_hostile.rs:27` (+28 more) |
| `INV-02` | 110 | non-MUST | 56 | `adapters/gap-ngc-peer/tests/peer_connector.rs:4892`, `crates/gap-balance/src/registry.rs:556`, `crates/gap-balance/src/time.rs:31`, `crates/gap-conformance/src/report.rs:294` (+52 more) |
| `INV-03` | 111 | non-MUST | 1 | `crates/gap-transport/tests/engine_and_modules.rs:49` |
| `INV-04` | 112 | non-MUST | 56 | `adapters/gap-ngc-graphql/src/auth.rs:1483`, `crates/gap-exec/src/exec/assembly.rs:2583`, `crates/gap-exec/src/exec/mod.rs:2045`, `crates/gap-exec/src/mutate/tests.rs:842` (+52 more) |
| `INV-05` | 113 | non-MUST | 15 | `adapters/gap-mcp/tests/inbound/discovery.rs:199`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:105`, `adapters/gap-ngc-vector/tests/vector_connector.rs:371`, `adapters/gap-ngc-vector/tests/vector_connector.rs:1082` (+11 more) |
| `INV-06` | 114 | non-MUST | 18 | `crates/gap-core/src/joingraph/mod.rs:344`, `crates/gap-core/src/joingraph/mod.rs:364`, `crates/gap-core/src/joingraph/mod.rs:408`, `crates/gap-exec/src/shadow/mod.rs:376` (+14 more) |
| `INV-07` | 115 | non-MUST | 1 | `adapters/gap-a2a/src/tests.rs:160` |
| `INV-08` | 116 | non-MUST | 18 | `adapters/gap-ngc-peer/src/stdio_transport.rs:1996`, `adapters/gap-ngc-peer/tests/peer_connector.rs:182`, `adapters/gap-ngc-peer/tests/peer_connector.rs:2037`, `adapters/gap-ngc-peer/tests/peer_connector.rs:5706` (+14 more) |
| `INV-09` | 117 | non-MUST | 160 | `adapters/gap-a2a/src/tests.rs:295`, `adapters/gap-mcp/src/inbound/session.rs:151`, `adapters/gap-ngc-docs/tests/docs_adapter.rs:1409`, `adapters/gap-ngc-graphql/src/auth.rs:1483` (+156 more) |
| `INV-10` | 118 | non-MUST | 3 | `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:178`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:331`, `crates/gap-balance/src/registry.rs:501` |
| `INV-11` | 119 | non-MUST | 14 | `adapters/gap-agui/tests/agui_wire.rs:6514`, `adapters/gap-agui/tests/agui_wire.rs:6808`, `adapters/gap-mcp/tests/inbound/spotlight.rs:3695`, `adapters/gap-mcp/tests/inbound/spotlight.rs:3870` (+10 more) |
| `INV-12` | 120 | non-MUST | 44 | `adapters/gap-mcp/tests/outbound/connector.rs:272`, `adapters/gap-mcp/tests/outbound/connector.rs:337`, `adapters/gap-ngc-graphql/src/auth.rs:1555`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:910` (+40 more) |
| `INV-13` | 121 | non-MUST | 5 | `crates/gap-exec/src/tasks/tests.rs:336`, `crates/gap-exec/tests/task_crash_recovery.rs:93`, `crates/gap-store/src/distributed/tests.rs:262`, `crates/gap-store/src/tasks/tests.rs:24` (+1 more) |
| `INV-14` | 122 | non-MUST | 11 | `crates/gap-ingest/src/proposals/tests.rs:102`, `crates/gap-sec/src/audit/tests.rs:33`, `crates/gap-server/tests/m8_runtime/tasks_and_direct_mutations.rs:498`, `crates/gap-store/src/audit/sequencer.rs:1495` (+7 more) |
| `INV-15` | 123 | non-MUST | 201 | `adapters/gap-a2a/src/tests.rs:553`, `adapters/gap-mcp/src/outbound/config.rs:127`, `adapters/gap-mcp/src/outbound/error.rs:165`, `adapters/gap-mcp/src/outbound/error.rs:215` (+197 more) |
| `INV-16` | 124 | non-MUST | 7 | `crates/gap-snapshot/src/publisher/mod.rs:1294`, `crates/gap-snapshot/src/publisher/mod.rs:1397`, `crates/gap-snapshot/src/rollback/mod.rs:511`, `crates/gap-snapshot/src/rollback/mod.rs:632` (+3 more) |
| `INV-17` | 125 | non-MUST | 21 | `crates/gap-cli/tests/cli.rs:1387`, `crates/gap-core/src/traits.rs:471`, `crates/gap-models/tests/embedding_codecs.rs:530`, `crates/gap-models/tests/embedding_codecs.rs:570` (+17 more) |
| `INV-18` | 126 | non-MUST | 42 | `adapters/gap-mcp/tests/outbound/connector.rs:373`, `adapters/gap-ngc-graphql/src/rewrite.rs:1307`, `adapters/gap-ngc-graphql/src/rewrite.rs:1388`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:736` (+38 more) |
| `INV-19` | 127 | non-MUST | 23 | `adapters/gap-ngc-peer/tests/peer_connector.rs:465`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1306`, `crates/gap-ngc-sdk/tests/peer_service.rs:1732`, `crates/gap-server/tests/m8_runtime/facades_and_tainted_sagas.rs:1295` (+19 more) |
| `INV-20` | 128 | non-MUST | 25 | `adapters/gap-a2a/src/tests.rs:980`, `adapters/gap-a2a/tests/loop_and_wire.rs:291`, `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/src/stdio_transport.rs:1996` (+21 more) |
| `ARC-010` | 131 | non-MUST | 7 | `crates/gap-core/src/clock.rs:396`, `crates/gap-core/src/clock.rs:415`, `crates/gap-core/src/clock.rs:443`, `crates/gap-core/src/ids.rs:1052` (+3 more) |
| `ARC-011` | 132 | non-MUST | 4 | `crates/gap-core/src/traits.rs:494`, `crates/gap-transport/src/shed/mod.rs:599`, `crates/gap-transport/tests/admission.rs:145`, `crates/gap-transport/tests/deadlines_and_sse.rs:295` |
| `ARC-012` | 133 | non-MUST | 2 | `crates/gap-core/src/traits.rs:494`, `crates/gap-transport/tests/deadlines_and_sse.rs:295` |

### `spec/02-gap-ql.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `GQL-001` | 6 | `MUST` | 23 | `conformance/a2a/003_data_task_query.json:8`, `conformance/gql/001_valid_list.json:7`, `conformance/gql/002_valid_variables.json:7`, `conformance/gql/003_valid_variable_supplied.json:7` (+19 more) |
| `GQL-002` | 7 | `MUST` | 139 | `conformance/a2a/002_text_resolve_typename.json:8`, `conformance/a2a/004_task_state_surface.json:8`, `conformance/gql/002_valid_variables.json:8`, `conformance/gql/003_valid_variable_supplied.json:8` (+135 more) |
| `GQL-003` | 8 | non-MUST | 52 | `adapters/gap-ngc-graphql/tests/graphql_connector.rs:908`, `conformance/gql/001_valid_list.json:8`, `conformance/gql/010_parse_unterminated.json:8`, `conformance/gql/011_parse_empty.json:8` (+48 more) |
| `GQL-004` | 9 | `MUST` | 30 | `adapters/gap-ngc-graphql/tests/graphql_connector.rs:433`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:1542`, `adapters/gap-ngc-openapi/src/extract.rs:1375`, `adapters/gap-ngc-openapi/src/schema.rs:668` (+26 more) |
| `GQL-010` | 248 | `MUST` | 12 | `conformance/gql/057_discovery_metagraph.json:7`, `crates/gap-exec/src/traverse/mod.rs:1312`, `crates/gap-plan/src/traverse/mod.rs:1262`, `crates/gap-plan/src/traverse/mod.rs:1303` (+8 more) |
| `GQL-011` | 249 | `MUST` | 3 | `adapters/gap-mcp/tests/inbound/discovery.rs:199`, `adapters/gap-mcp/tests/inbound/discovery.rs:272`, `crates/gap-server/tests/m8_runtime/discovery_and_federation.rs:5` |
| `GQL-012` | 250 | `MUST` | 1 | `crates/gap-route/tests/discovery_and_conformal.rs:504` |
| `GQL-020` | 262 | non-MUST | 8 | `adapters/gap-mcp/tests/inbound/discovery.rs:272`, `adapters/gap-mcp/tests/inbound/discovery.rs:344`, `conformance/mcp/08-gap-search-and-describe.json:4`, `crates/gap-route/tests/discovery_and_conformal.rs:646` (+4 more) |
| `GQL-021` | 263 | `MUST` | 3 | `adapters/gap-mcp/tests/inbound/discovery.rs:272`, `adapters/gap-mcp/tests/inbound/discovery.rs:344`, `crates/gap-route/tests/discovery_and_conformal.rs:646` |
| `GQL-022` | 264 | `MUST` | 9 | `adapters/gap-mcp/src/inbound/result.rs:759`, `adapters/gap-mcp/src/inbound/result.rs:783`, `adapters/gap-mcp/tests/inbound/discovery.rs:272`, `adapters/gap-mcp/tests/inbound/discovery.rs:344` (+5 more) |
| `GQL-023` | 265 | `MUST` | 4 | `adapters/gap-mcp/tests/inbound/discovery.rs:19`, `conformance/gql/057_discovery_metagraph.json:8`, `conformance/mcp/08-gap-search-and-describe.json:4`, `crates/gap-route/tests/discovery_and_conformal.rs:646` |
| `GQL-024` | 266 | non-MUST | 7 | `adapters/gap-mcp/tests/inbound/discovery.rs:84`, `conformance/gql/055_discovery_typename.json:8`, `conformance/gql/056_discovery_schema_introspection.json:7`, `crates/gap-ql/src/visibility.rs:1153` (+3 more) |
| `GQL-025` | 267 | `MUST` | 6 | `crates/gap-server/src/wiring_s1.rs:1927`, `crates/gap-server/tests/m18_s1_decision_v2.rs:286`, `crates/gap-server/tests/m18_s1_decision_v2.rs:491`, `crates/gap-server/tests/m18_s1_decision_v2.rs:683` (+2 more) |
| `GQL-030` | 299 | `MUST` | 8 | `crates/gap-core/src/error.rs:1067`, `crates/gap-ingest/tests/federation_ingest.rs:661`, `crates/gap-ql/src/directives.rs:984`, `crates/gap-server/tests/m20_security_hardening.rs:762` (+4 more) |
| `GQL-031` | 300 | non-MUST | 4 | `crates/gap-core/src/joingraph/mod.rs:364`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2307`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2524`, `crates/gap-ql/src/directives.rs:1069` |
| `GQL-032` | 301 | non-MUST | 4 | `crates/gap-exec/tests/pipeline_execution.rs:4633`, `crates/gap-ql/src/directives.rs:1176`, `crates/gap-server/tests/m20_security_hardening.rs:762`, `crates/gap-snapshot/tests/compose.rs:1151` |
| `GQL-050` | 318 | `MUST` | 23 | `conformance/a2a/001_agent_card_metagraph.json:8`, `conformance/a2a/005_trace_context_surface.json:8`, `conformance/gql/043_cost_scalar_root.json:8`, `conformance/gql/044_cost_object_field.json:8` (+19 more) |
| `GQL-051` | 319 | non-MUST | 16 | `crates/gap-exec/src/exec/assembly.rs:2583`, `crates/gap-exec/src/response.rs:731`, `crates/gap-exec/src/response.rs:780`, `crates/gap-exec/src/response.rs:906` (+12 more) |
| `GQL-060` | 323 | non-MUST | 5 | `crates/gap-core/src/config.rs:2387`, `crates/gap-ql/src/lib.rs:424`, `crates/gap-ql/src/persisted.rs:513`, `crates/gap-ql/tests/pipeline_validation.rs:545` (+1 more) |
| `GQL-061` | 324 | non-MUST | 10 | `adapters/gap-mcp/tests/inbound/discovery.rs:147`, `conformance/gql/051_persisted_hash_matches.json:7`, `conformance/gql/052_persisted_hash_mismatch.json:7`, `conformance/gql/053_persisted_hash_malformed.json:7` (+6 more) |
| `GQL-062` | 325 | `MUST` | 28 | `adapters/gap-mcp/tests/inbound/discovery.rs:84`, `adapters/gap-mcp/tests/inbound/discovery.rs:147`, `adapters/gap-mcp/tests/inbound/discovery.rs:199`, `adapters/gap-mcp/tests/inbound/discovery.rs:392` (+24 more) |
| `GQL-063` | 326 | `MUST` | 4 | `crates/gap-cli/tests/cli.rs:612`, `crates/gap-core/src/config.rs:3303`, `crates/gap-ql/src/validate.rs:1642`, `crates/gap-transport/tests/anti_harvesting.rs:66` |
| `GQL-064` | 327 | `MUST` | 3 | `crates/gap-cli/tests/cli.rs:612`, `crates/gap-core/src/config.rs:3303`, `crates/gap-transport/tests/anti_harvesting.rs:128` |
| `GQL-040` | 343 | `MUST` | 27 | `adapters/gap-ngc-ndc/src/tests.rs:962`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:674`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:977`, `conformance/gql/037_limits_depth_at_maximum.json:7` (+23 more) |
| `GQL-041` | 344 | non-MUST | 28 | `conformance/gql/043_cost_scalar_root.json:7`, `conformance/gql/044_cost_object_field.json:7`, `conformance/gql/045_cost_object_fields.json:7`, `conformance/gql/046_cost_list_first_below_list_size.json:7` (+24 more) |
| `GQL-042` | 345 | non-MUST | 4 | `crates/gap-core/src/joingraph/mod.rs:408`, `crates/gap-ingest/src/gates/mod.rs:2220`, `crates/gap-plan/src/join/mod.rs:658`, `crates/gap-ql/src/cost.rs:823` |
| `GQL-043` | 346 | non-MUST | 7 | `crates/gap-exec/src/traverse/mod.rs:1171`, `crates/gap-plan/src/traverse/mod.rs:1262`, `crates/gap-plan/tests/pipeline_plan.rs:931`, `crates/gap-ql/src/validate.rs:1586` (+3 more) |
| `GQL-070` | 349 | `MUST` | 19 | `adapters/gap-mcp/tests/inbound/discovery.rs:84`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:125`, `conformance/gql/012_validation_unknown_field.json:8`, `conformance/gql/013_validation_unknown_nested_field.json:8` (+15 more) |
| `GQL-071` | 350 | non-MUST | 3 | `crates/gap-core/src/error.rs:1038`, `crates/gap-core/src/error.rs:1090`, `crates/gap-ingest/src/proposals/tests.rs:770` |
| `GQL-072` | 351 | `MUST` | 14 | `adapters/gap-ngc-ndc/src/tests.rs:1366`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:686`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:125`, `crates/gap-conformance/tests/conformance_gql.rs:93` (+10 more) |
| `GQL-073` | 398 | `MUST` | 8 | `conformance/data_adapters/01_olap_columnar_and_partition_gate.json:4`, `conformance/graphql_ecosystem/01_columnar_and_subscription_gate.json:4`, `crates/gap-conformance/tests/conformance_m9.rs:132`, `crates/gap-conformance/tests/conformance_m9.rs:147` (+4 more) |

### `spec/03-ngc.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `NGC-001` | 7 | non-MUST | 16 | `crates/gap-conformance/src/ngc_kit/selftest.rs:154`, `crates/gap-ngc-sdk/tests/json_mapping.rs:813`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:358`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:985` (+12 more) |
| `NGC-002` | 8 | `MUST` | 8 | `adapters/gap-ngc-peer/tests/peer_connector.rs:2602`, `crates/gap-ngc-sdk/tests/json_mapping.rs:38`, `crates/gap-ngc-sdk/tests/json_mapping.rs:208`, `crates/gap-ngc-sdk/tests/json_mapping.rs:813` (+4 more) |
| `NGC-003` | 9 | non-MUST | 10 | `crates/gap-ngc-sdk/tests/json_mapping.rs:38`, `crates/gap-ngc-sdk/tests/json_mapping.rs:813`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:358`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:985` (+6 more) |
| `NGC-004` | 10 | `MUST` | 2 | `crates/gap-proto/src/lib.rs:61`, `crates/gap-proto/tests/service_shape.rs:239` |
| `NGC-010` | 13 | `MUST` | 17 | `adapters/gap-mcp/src/outbound/map.rs:788`, `adapters/gap-mcp/tests/outbound/connector.rs:82`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:5`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:812` (+13 more) |
| `NGC-011` | 14 | `MUST` | 8 | `crates/gap-snapshot/src/canonical.rs:272`, `crates/gap-snapshot/src/canonical.rs:349`, `crates/gap-snapshot/src/canonical.rs:370`, `crates/gap-snapshot/src/canonical.rs:411` (+4 more) |
| `NGC-012` | 15 | `MUST` | 14 | `adapters/gap-mcp/src/outbound/map.rs:698`, `adapters/gap-mcp/tests/outbound/connector.rs:82`, `adapters/gap-ngc-grpc/src/connector.rs:1306`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:5` (+10 more) |
| `NGC-013` | 16 | `MUST` | 9 | `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:5`, `adapters/gap-ngc-openapi/src/document.rs:616`, `adapters/gap-ngc-openapi/src/document.rs:670`, `adapters/gap-ngc-openapi/src/schema.rs:668` (+5 more) |
| `NGC-014` | 17 | non-MUST | 1 | `adapters/gap-ngc-grpc/tests/grpc_connector.rs:623` |
| `NGC-015` | 18 | non-MUST | 5 | `adapters/gap-ngc-openapi/src/connector/tests/retry_and_auth_tests.rs:354`, `crates/gap-conformance/src/ngc_kit/selftest.rs:71`, `crates/gap-core/src/joingraph/mod.rs:344`, `crates/gap-core/src/joingraph/mod.rs:384` (+1 more) |
| `NGC-016` | 19 | non-MUST | 0 | _none_ |
| `NGC-020` | 22 | `MUST` | 59 | `adapters/gap-mcp/tests/outbound/connector.rs:373`, `adapters/gap-mcp/tests/outbound/connector.rs:431`, `adapters/gap-ngc-graphql/src/connector.rs:1846`, `adapters/gap-ngc-graphql/src/connector.rs:1900` (+55 more) |
| `NGC-021` | 23 | `MUST` | 16 | `adapters/gap-mcp/tests/outbound/connector.rs:496`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:771`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:5`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:332` (+12 more) |
| `NGC-022` | 24 | `MUST` | 15 | `adapters/gap-mcp/tests/outbound/connector.rs:496`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:771`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:5`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:149` (+11 more) |
| `NGC-023` | 25 | `MUST` | 15 | `adapters/gap-mcp/tests/outbound/connector.rs:496`, `adapters/gap-mcp/tests/outbound/connector.rs:674`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:433`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:5` (+11 more) |
| `NGC-024` | 26 | `MUST` | 2 | `adapters/gap-ngc-grpc/src/connector.rs:1306`, `adapters/gap-ngc-sql/tests/sql_connector.rs:424` |
| `NGC-025` | 27 | `MUST` | 36 | `adapters/gap-mcp/tests/outbound/connector.rs:272`, `adapters/gap-mcp/tests/outbound/connector.rs:306`, `adapters/gap-mcp/tests/outbound/connector.rs:431`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:908` (+32 more) |
| `NGC-026` | 28 | `MUST` | 29 | `adapters/gap-mcp/tests/outbound/connector.rs:373`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:595`, `adapters/gap-ngc-grpc/tests/grpc_connector.rs:824`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:660` (+25 more) |
| `NGC-027` | 29 | `MUST` | 39 | `adapters/gap-mcp/tests/outbound/connector.rs:471`, `adapters/gap-mcp/tests/outbound/connector.rs:692`, `adapters/gap-ngc-graphql/src/connector.rs:1846`, `adapters/gap-ngc-graphql/src/connector.rs:1900` (+35 more) |
| `NGC-030` | 32 | `MUST` | 16 | `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:178`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:331`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:414`, `adapters/gap-ngc-peer/tests/peer_connector.rs:963` (+12 more) |
| `NGC-031` | 33 | `MUST` | 17 | `adapters/gap-ngc-peer/tests/peer_connector.rs:963`, `crates/gap-conformance/src/ngc_kit/selftest.rs:30`, `crates/gap-conformance/src/ngc_kit/selftest.rs:42`, `crates/gap-conformance/src/ngc_kit/selftest.rs:71` (+13 more) |
| `NGC-032` | 34 | `MUST` | 16 | `adapters/gap-ngc-graphql/src/connector.rs:1986`, `adapters/gap-ngc-grpc/src/connector.rs:1306`, `adapters/gap-ngc-ndc/src/tests.rs:1079`, `adapters/gap-ngc-ndc/src/tests.rs:1715` (+12 more) |
| `NGC-033` | 35 | non-MUST | 2 | `crates/gap-exec/src/mutate/tests.rs:591`, `crates/gap-exec/src/saga/mod.rs:711` |
| `NGC-040` | 38 | non-MUST | 0 | _none_ |
| `NGC-041` | 39 | non-MUST | 1 | `adapters/gap-a2a/tests/loop_and_wire.rs:397` |
| `NGC-042` | 40 | `MUST` | 6 | `adapters/gap-a2a/tests/loop_and_wire.rs:291`, `adapters/gap-ngc-peer/tests/peer_connector.rs:287`, `adapters/gap-ngc-peer/tests/peer_connector.rs:417`, `adapters/gap-ngc-peer/tests/peer_proptest.rs:25` (+2 more) |
| `NGC-050` | 43 | `MUST` | 10 | `adapters/gap-ngc-ndc/src/tests.rs:418`, `adapters/gap-ngc-ndc/src/tests.rs:1297`, `adapters/gap-ngc-peer/tests/peer_connector.rs:841`, `adapters/gap-ngc-sql/src/sketch.rs:139` (+6 more) |
| `NGC-051` | 44 | `MUST` | 3 | `crates/gap-ingest/src/gates/join_verify/mod.rs:1275`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1321`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1377` |
| `NGC-052` | 45 | non-MUST | 3 | `adapters/gap-ngc-peer/tests/peer_connector.rs:2602`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1275`, `crates/gap-ngc-sdk/tests/m20_hardening.rs:110` |
| `NGC-060` | 48 | `MUST` | 23 | `adapters/gap-mcp/src/outbound/error.rs:185`, `adapters/gap-mcp/src/outbound/map.rs:804`, `adapters/gap-mcp/tests/outbound/connector.rs:496`, `adapters/gap-mcp/tests/outbound/connector.rs:674` (+19 more) |
| `NGC-061` | 49 | `MUST` | 20 | `adapters/gap-mcp/src/outbound/error.rs:165`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:148`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:433`, `adapters/gap-ngc-openapi/src/connector/tests/retry_and_auth_tests.rs:889` (+16 more) |
| `NGC-062` | 50 | non-MUST | 6 | `crates/gap-ngc-sdk/tests/error_and_scope.rs:129`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:694`, `crates/gap-ngc-sdk/tests/transports.rs:736`, `crates/gap-ngc-sdk/tests/transports.rs:1006` (+2 more) |
| `NGC-063` | 53 | non-MUST | 13 | `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:414`, `adapters/gap-ngc-peer/tests/peer_connector.rs:5302`, `adapters/gap-ngc-vector/tests/vector_connector.rs:6299`, `crates/gap-exec/src/exec/error.rs:318` (+9 more) |
| `NGC-070` | 54 | `MUST` | 14 | `adapters/gap-mcp/tests/outbound/connector.rs:628`, `adapters/gap-ngc-sql/tests/sql_connector.rs:220`, `crates/gap-balance/src/slot.rs:455`, `crates/gap-conformance/src/ngc_kit/selftest.rs:30` (+10 more) |
| `NGC-071` | 55 | `MUST` | 9 | `adapters/gap-mcp/tests/outbound/connector.rs:337`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:1150`, `adapters/gap-ngc-vector/tests/vector_connector.rs:954`, `crates/gap-exec/src/connector_layer/mod.rs:1755` (+5 more) |
| `NGC-072` | 56 | `MUST` | 3 | `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:1150`, `adapters/gap-ngc-openapi/src/fixture.rs:669`, `crates/gap-balance/src/slot.rs:455` |
| `NGC-080` | 59 | non-MUST | 3 | `crates/gap-ngc-sdk/tests/error_and_scope.rs:281`, `crates/gap-ngc-sdk/tests/transports.rs:36`, `crates/gap-ngc-sdk/tests/transports.rs:736` |
| `NGC-081` | 60 | non-MUST | 1 | `crates/gap-sec/src/authn/tests.rs:687` |
| `NGC-082` | 61 | `MUST` | 2 | `adapters/gap-ngc-cli/src/tests.rs:153`, `tests/security/sandbox/sandbox_smoke.rs:282` |
| `NGC-090` | 64 | non-MUST | 6 | `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:1150`, `adapters/gap-ngc-peer/tests/peer_connector.rs:6198`, `crates/gap-ngc-sdk/tests/error_and_scope.rs:360`, `crates/gap-ngc-sdk/tests/foreach_props.rs:661` (+2 more) |
| `NGC-091` | 65 | non-MUST | 34 | `adapters/gap-ngc-openapi/src/connector/tests/retry_and_auth_tests.rs:5`, `adapters/gap-ngc-openapi/src/fixture.rs:669`, `adapters/gap-ngc-openapi/src/upstream.rs:582`, `crates/gap-conformance/src/cli.rs:431` (+30 more) |
| `NGC-092` | 66 | non-MUST | 0 | _none_ |
| `NGC-093` | 67 | `MUST` | 25 | `crates/gap-ngc-sdk/tests/error_and_scope.rs:245`, `crates/gap-ngc-sdk/tests/error_and_scope.rs:438`, `crates/gap-ngc-sdk/tests/error_and_scope.rs:488`, `crates/gap-ngc-sdk/tests/error_and_scope.rs:534` (+21 more) |
| `NGC-094` | 68 | `MUST` | 7 | `crates/gap-ngc-sdk/src/core.rs:839`, `crates/gap-ngc-sdk/tests/error_and_scope.rs:201`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:358`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:694` (+3 more) |
| `NGC-095` | 69 | `MUST` | 11 | `crates/gap-ngc-sdk/tests/transport_matrix.rs:358`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:694`, `crates/gap-ngc-sdk/tests/transport_matrix.rs:985`, `crates/gap-ngc-sdk/tests/transports.rs:383` (+7 more) |
| `NGC-096` | 70 | `MUST` | 24 | `adapters/gap-ngc-graphql/src/connector.rs:1846`, `adapters/gap-ngc-grpc/src/connector.rs:1225`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:1301`, `adapters/gap-ngc-peer/src/connector.rs:2173` (+20 more) |

### `spec/04-routing.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `RTE-001` | 14 | non-MUST | 2 | `crates/gap-index/src/lib.rs:2949`, `crates/gap-index/src/lib.rs:3020` |
| `RTE-002` | 15 | non-MUST | 5 | `crates/gap-models/src/lib.rs:1611`, `crates/gap-route/tests/embedding_model_lock.rs:350`, `crates/gap-snapshot/src/cache/tests.rs:487`, `crates/gap-snapshot/tests/handle.rs:605` (+1 more) |
| `RTE-003` | 16 | non-MUST | 1 | `crates/gap-index/src/lib.rs:2832` |
| `RTE-004` | 17 | non-MUST | 2 | `crates/gap-index/src/lib.rs:2849`, `crates/gap-index/src/lib.rs:3092` |
| `RTE-005` | 18 | non-MUST | 2 | `crates/gap-index/src/lib.rs:2878`, `crates/gap-index/src/lib.rs:3020` |
| `RTE-006` | 19 | non-MUST | 2 | `crates/gap-index/src/lib.rs:2926`, `crates/gap-index/src/lib.rs:2949` |
| `RTE-007` | 20 | `MUST` | 22 | `crates/gap-cli/tests/cli.rs:695`, `crates/gap-cli/tests/cli.rs:1387`, `crates/gap-core/src/config.rs:2464`, `crates/gap-core/src/config/embeddings.rs:430` (+18 more) |
| `RTE-008` | 21 | `MUST` | 27 | `crates/gap-cli/tests/cli.rs:695`, `crates/gap-cli/tests/cli.rs:1387`, `crates/gap-core/src/config/embeddings.rs:430`, `crates/gap-core/src/config/embeddings.rs:553` (+23 more) |
| `RTE-009` | 22 | `MUST` | 8 | `crates/gap-core/src/config/embeddings.rs:430`, `crates/gap-core/src/config/embeddings.rs:553`, `crates/gap-models/tests/embedding_codecs.rs:530`, `crates/gap-models/tests/embedding_codecs.rs:570` (+4 more) |
| `RTE-010` | 25 | non-MUST | 4 | `crates/gap-index/src/lib.rs:3059`, `crates/gap-sec/src/authz/tests.rs:483`, `crates/gap-server/tests/m8_runtime/discovery_and_federation.rs:5`, `crates/gap-server/tests/m8_runtime/discovery_and_federation.rs:562` |
| `RTE-011` | 26 | non-MUST | 1 | `crates/gap-server/tests/m8_runtime/discovery_and_federation.rs:5` |
| `RTE-020` | 29 | `MUST` | 4 | `crates/gap-route/tests/discovery_and_conformal.rs:163`, `crates/gap-s1/src/candle/sequence.rs:217`, `crates/gap-s1/tests/golden/main.rs:397`, `crates/gap-server/tests/m20_security_hardening.rs:729` |
| `RTE-021` | 30 | non-MUST | 1 | `crates/gap-route/tests/discovery_and_conformal.rs:163` |
| `RTE-022` | 31 | non-MUST | 1 | `crates/gap-route/tests/discovery_and_conformal.rs:163` |
| `RTE-030` | 46 | non-MUST | 11 | `crates/gap-route/src/groups/mod.rs:977`, `crates/gap-route/src/groups/mod.rs:1029`, `crates/gap-route/src/groups/mod.rs:1138`, `crates/gap-route/src/groups/mod.rs:1208` (+7 more) |
| `RTE-031` | 47 | `MUST` | 2 | `crates/gap-route/src/groups/mod.rs:1500`, `crates/gap-route/tests/discovery_and_conformal.rs:504` |
| `RTE-032` | 48 | non-MUST | 2 | `crates/gap-route/tests/discovery_and_conformal.rs:291`, `crates/gap-server/tests/m8_runtime/discovery_and_federation.rs:562` |
| `RTE-033` | 49 | non-MUST | 5 | `crates/gap-route/src/groups/mod.rs:977`, `crates/gap-route/src/groups/mod.rs:1029`, `crates/gap-route/src/groups/mod.rs:1138`, `crates/gap-route/src/groups/mod.rs:1208` (+1 more) |
| `RTE-034` | 50 | non-MUST | 1 | `crates/gap-route/tests/discovery_and_conformal.rs:646` |
| `RTE-040` | 61 | non-MUST | 0 | _none_ |
| `RTE-041` | 62 | `MUST` | 9 | `crates/gap-route/tests/discovery_and_conformal.rs:917`, `crates/gap-s1/src/ort/tests.rs:26`, `crates/gap-s1/src/ort/tests.rs:104`, `crates/gap-s1/src/sidecar/tests.rs:60` (+5 more) |
| `RTE-042` | 63 | non-MUST | 8 | `crates/gap-route/src/s1_adapter/tests.rs:229`, `crates/gap-route/src/s1_adapter/tests.rs:425`, `crates/gap-route/tests/discovery_and_conformal.rs:291`, `crates/gap-s1/src/candle/sequence.rs:217` (+4 more) |
| `RTE-043` | 64 | non-MUST | 3 | `crates/gap-route/src/debias/tests.rs:35`, `crates/gap-route/src/debias/tests.rs:61`, `crates/gap-route/src/s1_adapter/tests.rs:708` |
| `RTE-044` | 65 | non-MUST | 9 | `crates/gap-route/src/s1_adapter/tests.rs:623`, `crates/gap-route/src/s1_adapter/tests.rs:708`, `crates/gap-s1/src/ort/tests.rs:104`, `crates/gap-s1/src/sidecar/tests.rs:60` (+5 more) |
| `RTE-045` | 66 | non-MUST | 2 | `crates/gap-route/src/s1_adapter/tests.rs:554`, `crates/gap-server/src/wiring_s1.rs:1787` |
| `RTE-046` | 67 | non-MUST | 1 | `crates/gap-route/src/s1_adapter/tests.rs:502` |
| `RTE-047` | 68 | `MUST` | 10 | `crates/gap-core/src/config.rs:2777`, `crates/gap-s1/src/candle/model.rs:1786`, `crates/gap-s1/tests/decision_providers.rs:124`, `crates/gap-s1/tests/decision_providers.rs:212` (+6 more) |
| `RTE-048` | 69 | `MUST` | 4 | `crates/gap-core/src/config.rs:2721`, `crates/gap-s1/tests/decision_providers.rs:256`, `crates/gap-s1/tests/decision_providers.rs:329`, `crates/gap-server/tests/m18_s1_decision_v2.rs:286` |
| `RTE-049` | 70 | `MUST` | 18 | `crates/gap-cli/src/commands/doctor_full.rs:2806`, `crates/gap-cli/tests/cli.rs:889`, `crates/gap-core/src/config.rs:2689`, `crates/gap-core/src/config.rs:2721` (+14 more) |
| `RTE-050` | 71 | `MUST` | 7 | `crates/gap-s1/src/candle/model.rs:1786`, `crates/gap-s1/tests/decision_providers.rs:674`, `crates/gap-server/src/wiring_s1.rs:1927`, `crates/gap-server/tests/m18_s1_decision_v2.rs:286` (+3 more) |
| `RTE-051` | 72 | `MUST` | 9 | `crates/gap-cli/src/commands/doctor_full.rs:2806`, `crates/gap-cli/tests/cli.rs:889`, `crates/gap-core/src/config.rs:2721`, `crates/gap-core/src/config.rs:2777` (+5 more) |
| `RTE-060` | 76 | non-MUST | 0 | _none_ |
| `RTE-061` | 77 | non-MUST | 0 | _none_ |
| `RTE-062` | 80 | non-MUST | 4 | `crates/gap-cli/src/calibrate/mod.rs:431`, `crates/gap-cli/src/calibrate/mod.rs:490`, `crates/gap-route/src/calibration_job/tests.rs:89`, `crates/gap-route/tests/discovery_and_conformal.rs:917` |
| `RTE-063` | 81 | non-MUST | 0 | _none_ |
| `RTE-064` | 84 | non-MUST | 4 | `crates/gap-cli/src/calibrate/mod.rs:431`, `crates/gap-route/src/calibration_job/tests.rs:89`, `crates/gap-route/src/calibration_job/tests.rs:168`, `crates/gap-route/tests/discovery_and_conformal.rs:917` |
| `RTE-065` | 85 | non-MUST | 3 | `crates/gap-route/src/calibration_job/tests.rs:89`, `crates/gap-route/src/s1_adapter/tests.rs:708`, `crates/gap-route/tests/discovery_and_conformal.rs:917` |
| `RTE-066` | 86 | non-MUST | 1 | `crates/gap-route/src/calibration_job/tests.rs:89` |
| `RTE-067` | 87 | `MUST` | 10 | `crates/gap-cli/src/calibrate/mod.rs:431`, `crates/gap-cli/src/calibrate/mod.rs:490`, `crates/gap-route/src/calibration_job/tests.rs:89`, `crates/gap-route/src/calibration_job/tests.rs:168` (+6 more) |
| `RTE-068` | 88 | non-MUST | 2 | `crates/gap-cli/src/calibrate/mod.rs:431`, `crates/gap-route/src/calibration_job/tests.rs:220` |
| `RTE-069` | 91 | non-MUST | 0 | _none_ |
| `RTE-070` | 120 | `MUST` | 9 | `crates/gap-balance/src/ewma.rs:220`, `crates/gap-balance/src/ewma.rs:239`, `crates/gap-balance/src/ewma.rs:266`, `crates/gap-balance/src/ewma.rs:347` (+5 more) |
| `RTE-071` | 121 | non-MUST | 3 | `crates/gap-balance/src/slot.rs:275`, `crates/gap-balance/src/slot.rs:313`, `crates/gap-balance/tests/shuttle_balance.rs:440` |
| `RTE-072` | 122 | non-MUST | 1 | `crates/gap-balance/src/registry.rs:501` |
| `RTE-077` | 124 | `MUST` | 10 | `crates/gap-balance/src/ewma.rs:220`, `crates/gap-balance/src/ewma.rs:239`, `crates/gap-balance/src/ewma.rs:266`, `crates/gap-balance/src/ewma.rs:295` (+6 more) |
| `RTE-078` | 125 | non-MUST | 7 | `crates/gap-balance/src/registry.rs:380`, `crates/gap-balance/src/registry.rs:456`, `crates/gap-balance/src/registry.rs:501`, `crates/gap-balance/src/registry.rs:556` (+3 more) |
| `RTE-073` | 128 | non-MUST | 4 | `crates/gap-balance/src/p2c.rs:385`, `crates/gap-balance/src/p2c.rs:763`, `crates/gap-balance/src/p2c.rs:1166`, `crates/gap-exec/src/connector_layer/mod.rs:1779` |
| `RTE-074` | 129 | non-MUST | 7 | `crates/gap-balance/src/p2c.rs:385`, `crates/gap-balance/src/p2c.rs:517`, `crates/gap-balance/src/p2c.rs:852`, `crates/gap-balance/src/p2c.rs:1031` (+3 more) |
| `RTE-075` | 130 | non-MUST | 1 | `crates/gap-balance/src/p2c.rs:385` |
| `RTE-076` | 131 | non-MUST | 0 | _none_ |
| `RTE-079` | 133 | `MUST` | 10 | `crates/gap-balance/src/p2c.rs:385`, `crates/gap-balance/src/p2c.rs:517`, `crates/gap-balance/src/p2c.rs:763`, `crates/gap-balance/src/p2c.rs:852` (+6 more) |
| `RTE-080` | 144 | non-MUST | 9 | `crates/gap-balance/src/breaker.rs:1413`, `crates/gap-balance/src/breaker.rs:2536`, `crates/gap-balance/src/breaker.rs:2673`, `crates/gap-balance/src/breaker.rs:2698` (+5 more) |
| `RTE-081` | 145 | non-MUST | 3 | `crates/gap-balance/src/breaker.rs:1413`, `tests/chaos/chaos.rs:171`, `tests/chaos/chaos.rs:386` |
| `RTE-082` | 146 | non-MUST | 4 | `crates/gap-balance/src/breaker.rs:1413`, `crates/gap-balance/src/breaker.rs:2944`, `crates/gap-balance/src/breaker.rs:3068`, `crates/gap-balance/tests/shuttle_balance.rs:264` |
| `RTE-083` | 147 | non-MUST | 4 | `crates/gap-balance/src/breaker.rs:1413`, `crates/gap-balance/src/breaker.rs:2776`, `crates/gap-balance/src/slot.rs:455`, `crates/gap-balance/tests/shuttle_balance.rs:323` |
| `RTE-084` | 149 | `MUST` | 13 | `crates/gap-balance/src/breaker.rs:1413`, `crates/gap-balance/src/breaker.rs:2536`, `crates/gap-balance/src/breaker.rs:2649`, `crates/gap-balance/src/breaker.rs:2673` (+9 more) |
| `RTE-085` | 150 | non-MUST | 13 | `crates/gap-balance/src/breaker.rs:1413`, `crates/gap-balance/src/breaker.rs:2536`, `crates/gap-balance/src/breaker.rs:2776`, `crates/gap-balance/src/breaker.rs:2818` (+9 more) |
| `RTE-086` | 151 | non-MUST | 1 | `crates/gap-balance/src/slot.rs:455` |
| `RTE-090` | 154 | non-MUST | 0 | _none_ |
| `RTE-091` | 155 | non-MUST | 3 | `crates/gap-balance/src/retry.rs:93`, `crates/gap-balance/src/retry.rs:142`, `crates/gap-balance/tests/shuttle_balance.rs:467` |
| `RTE-092` | 156 | non-MUST | 0 | _none_ |
| `RTE-093` | 157 | non-MUST | 3 | `crates/gap-balance/src/retry.rs:93`, `crates/gap-balance/src/retry.rs:142`, `crates/gap-balance/tests/shuttle_balance.rs:467` |
| `RTE-100` | 171 | non-MUST | 4 | `crates/gap-ingest/src/proposals/tests.rs:770`, `crates/gap-ingest/src/proposals/tests.rs:906`, `crates/gap-route/src/feedback/tests.rs:115`, `crates/gap-route/src/feedback/tests.rs:141` |
| `RTE-101` | 172 | non-MUST | 4 | `crates/gap-ingest/src/proposals/tests.rs:770`, `crates/gap-ingest/src/proposals/tests.rs:906`, `crates/gap-route/src/feedback/tests.rs:115`, `crates/gap-route/src/feedback/tests.rs:141` |
| `RTE-102` | 173 | `MUST` | 2 | `crates/gap-ingest/src/proposals/tests.rs:770`, `crates/gap-ingest/src/proposals/tests.rs:906` |
| `RTE-103` | 174 | non-MUST | 1 | `crates/gap-ingest/src/proposals/tests.rs:770` |
| `RTE-110` | 177 | non-MUST | 3 | `crates/gap-route/src/feedback/tests.rs:76`, `crates/gap-store/src/feedback/tests.rs:83`, `crates/gap-store/src/feedback/tests.rs:204` |
| `RTE-111` | 178 | non-MUST | 2 | `crates/gap-route/src/calibration_job/tests.rs:220`, `crates/gap-route/src/feedback/tests.rs:27` |
| `RTE-112` | 179 | non-MUST | 1 | `crates/gap-store/src/feedback/tests.rs:83` |

### `spec/05-ingestion.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `ING-001` | 24 | non-MUST | 9 | `crates/gap-cli/src/proposals/mod.rs:431`, `crates/gap-cli/src/proposals/mod.rs:561`, `crates/gap-ingest/src/gates/mod.rs:2021`, `crates/gap-ingest/src/gates/mod.rs:2066` (+5 more) |
| `ING-002` | 25 | non-MUST | 2 | `crates/gap-ingest/src/proposals/tests.rs:303`, `crates/gap-ingest/src/proposals/tests.rs:906` |
| `ING-003` | 26 | non-MUST | 2 | `crates/gap-ingest/src/proposals/tests.rs:411`, `crates/gap-ingest/src/proposals/tests.rs:906` |
| `ING-010` | 42 | `MUST` | 24 | `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:462`, `adapters/gap-ngc-openapi/src/document.rs:586`, `adapters/gap-ngc-openapi/src/extract.rs:1297`, `adapters/gap-ngc-openapi/src/extract.rs:1375` (+20 more) |
| `ING-011` | 43 | `MUST` | 2 | `crates/gap-ingest/src/cisg/mod.rs:1311`, `crates/gap-ingest/src/fetch/mod.rs:152` |
| `ING-012` | 44 | `MUST` | 21 | `adapters/gap-ngc-openapi/src/document.rs:616`, `adapters/gap-ngc-openapi/src/document.rs:670`, `adapters/gap-ngc-openapi/src/document.rs:846`, `adapters/gap-ngc-peer/tests/peer_connector.rs:6138` (+17 more) |
| `ING-020` | 67 | non-MUST | 12 | `crates/gap-ingest/src/cisg/mod.rs:1286`, `crates/gap-ingest/src/extractors/graphql/mod.rs:1979`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2064`, `crates/gap-ingest/src/extractors/grpc/mod.rs:2263` (+8 more) |
| `ING-021` | 68 | non-MUST | 4 | `crates/gap-ingest/src/cisg/mod.rs:1247`, `crates/gap-ingest/src/extractors/openapi/mod.rs:905`, `crates/gap-ingest/src/extractors/sql/mod.rs:1519`, `crates/gap-ingest/src/extractors/sql/mod.rs:1601` |
| `ING-030` | 71 | non-MUST | 7 | `crates/gap-cli/src/commands/tests.rs:1248`, `crates/gap-ingest/src/enrich/mod.rs:1802`, `crates/gap-ingest/src/enrich/mod.rs:1999`, `crates/gap-ingest/src/enrich/mod.rs:2090` (+3 more) |
| `ING-031` | 72 | non-MUST | 3 | `crates/gap-ingest/src/enrich/mod.rs:1818`, `crates/gap-ingest/src/enrich/providers.rs:1105`, `crates/gap-ingest/src/enrich/providers.rs:1182` |
| `ING-032` | 73 | non-MUST | 5 | `crates/gap-ingest/src/enrich/mod.rs:1862`, `crates/gap-ingest/src/enrich/mod.rs:2077`, `crates/gap-ingest/src/enrich/mod.rs:2090`, `crates/gap-ingest/src/enrich/providers.rs:1029` (+1 more) |
| `ING-033` | 74 | non-MUST | 7 | `crates/gap-core/src/config.rs:3013`, `crates/gap-core/src/config.rs:3110`, `crates/gap-ingest/src/enrich/mod.rs:1891`, `crates/gap-ingest/src/enrich/mod.rs:2090` (+3 more) |
| `ING-034` | 75 | non-MUST | 1 | `crates/gap-ingest/src/enrich/mod.rs:1927` |
| `ING-035` | 76 | `MUST` | 4 | `crates/gap-ingest/src/enrich/mod.rs:1952`, `crates/gap-ingest/src/enrich/providers.rs:1301`, `crates/gap-ingest/src/proposals/tests.rs:411`, `crates/gap-server/tests/enrich_providers.rs:806` |
| `ING-036` | 77 | `MUST` | 10 | `crates/gap-cli/src/commands/tests.rs:1039`, `crates/gap-cli/src/commands/tests.rs:1248`, `crates/gap-core/src/config.rs:3013`, `crates/gap-core/src/config.rs:3110` (+6 more) |
| `ING-037` | 78 | `MUST` | 11 | `crates/gap-cli/src/commands/tests.rs:1039`, `crates/gap-core/src/config.rs:3110`, `crates/gap-ingest/src/enrich/providers.rs:1003`, `crates/gap-ingest/src/enrich/providers.rs:1258` (+7 more) |
| `ING-038` | 79 | `MUST` | 5 | `crates/gap-ingest/src/enrich/providers.rs:1258`, `crates/gap-ingest/src/enrich/providers.rs:1301`, `crates/gap-ingest/src/enrich/providers.rs:1354`, `crates/gap-server/tests/enrich_providers.rs:628` (+1 more) |
| `ING-039` | 80 | `MUST` | 8 | `crates/gap-cli/tests/cli.rs:695`, `crates/gap-cli/tests/cli.rs:1387`, `crates/gap-core/src/config/embeddings.rs:430`, `crates/gap-core/src/config/embeddings.rs:553` (+4 more) |
| `ING-040` | 98 | non-MUST | 11 | `crates/gap-exec/src/shadow/mod.rs:376`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1377`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1413`, `crates/gap-ingest/src/gates/mod.rs:2066` (+7 more) |
| `ING-041` | 99 | non-MUST | 6 | `crates/gap-exec/src/shadow/mod.rs:376`, `crates/gap-exec/src/shadow/mod.rs:431`, `crates/gap-ingest/src/gates/join_verify/mod.rs:1413`, `crates/gap-ingest/src/gates/replay/mod.rs:539` (+2 more) |
| `ING-050` | 102 | non-MUST | 2 | `crates/gap-ingest/src/proposals/tests.rs:411`, `crates/gap-snapshot/src/publisher/mod.rs:1397` |
| `ING-051` | 103 | non-MUST | 4 | `crates/gap-cli/src/proposals/mod.rs:431`, `crates/gap-cli/src/proposals/mod.rs:561`, `crates/gap-ingest/src/proposals/tests.rs:529`, `crates/gap-server/tests/m8_runtime/quarantine_and_peer_sub_receipts.rs:439` |
| `ING-052` | 104 | non-MUST | 27 | `adapters/gap-ngc-peer/tests/peer_connector.rs:4452`, `crates/gap-cli/src/commands/tests.rs:250`, `crates/gap-ingest/src/drift/tests.rs:180`, `crates/gap-ingest/src/drift/tests.rs:215` (+23 more) |
| `ING-053` | 105 | non-MUST | 6 | `crates/gap-ingest/src/drift/tests.rs:380`, `crates/gap-ingest/src/drift/tests.rs:462`, `crates/gap-ingest/src/drift/tests.rs:541`, `crates/gap-ingest/tests/federation_ingest.rs:128` (+2 more) |
| `ING-054` | 106 | non-MUST | 2 | `tests/security/rugpull/rug_pull.rs:2`, `tests/security/rugpull/rug_pull.rs:138` |
| `ING-055` | 107 | non-MUST | 1 | `crates/gap-snapshot/src/incremental/tests.rs:269` |
| `ING-060` | 113 | non-MUST | 2 | `adapters/gap-ngc-code/tests/code_indexer.rs:90`, `crates/gap-store/src/types.rs:1222` |
| `ING-061` | 114 | non-MUST | 1 | `adapters/gap-ngc-code/tests/code_indexer.rs:187` |
| `ING-062` | 115 | non-MUST | 10 | `adapters/gap-ngc-code/tests/code_indexer.rs:256`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/sqlite/mod.rs:629`, `crates/gap-store/tests/conformance_sqlite.rs:14` (+6 more) |
| `ING-063` | 116 | non-MUST | 3 | `adapters/gap-ngc-code/tests/code_indexer.rs:378`, `crates/gap-exec/src/traverse/mod.rs:962`, `crates/gap-store/tests/search.rs:30` |
| `ING-064` | 117 | non-MUST | 43 | `adapters/gap-ngc-code/tests/code_indexer.rs:534`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/sqlite/mod.rs:589`, `crates/gap-store/src/sqlite/mod.rs:629` (+39 more) |
| `ING-065` | 118 | `MUST` | 29 | `crates/gap-exec/src/traverse/mod.rs:1171`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/sqlite/mod.rs:1474`, `crates/gap-store/src/surreal/tests.rs:29` (+25 more) |
| `ING-066` | 119 | `MUST` | 18 | `crates/gap-cli/src/commands/tests.rs:388`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/surreal/tests.rs:29`, `crates/gap-store/src/types.rs:1256` (+14 more) |
| `ING-067` | 120 | `MUST` | 17 | `crates/gap-exec/src/traverse/mod.rs:1312`, `crates/gap-plan/src/traverse/mod.rs:1303`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/sqlite/mod.rs:1474` (+13 more) |
| `ING-070` | 124 | non-MUST | 3 | `crates/gap-ingest/src/worker/mod.rs:842`, `crates/gap-ingest/src/worker/mod.rs:890`, `crates/gap-ingest/src/worker/mod.rs:980` |
| `ING-071` | 125 | non-MUST | 2 | `crates/gap-ingest/src/worker/mod.rs:918`, `crates/gap-ingest/src/worker/mod.rs:980` |
| `ING-080` | 132 | non-MUST | 5 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14`, `crates/gap-store/tests/crud_temporal_batch.rs:229`, `crates/gap-store/tests/crud_temporal_batch.rs:1008` (+1 more) |
| `ING-081` | 133 | `MUST` | 5 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14`, `crates/gap-store/tests/crud_temporal_batch.rs:1008`, `crates/gap-store/tests/crud_temporal_batch.rs:1083` (+1 more) |
| `ING-082` | 134 | `MUST` | 12 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14`, `crates/gap-store/tests/crud_temporal_batch.rs:42`, `crates/gap-store/tests/crud_temporal_batch.rs:477` (+8 more) |
| `ING-083` | 135 | `MUST` | 10 | `crates/gap-exec/src/traverse/mod.rs:1171`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14`, `crates/gap-store/tests/maintenance.rs:255` (+6 more) |
| `ING-084` | 136 | `MUST` | 15 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14`, `crates/gap-store/tests/tenant_same_ids.rs:595`, `crates/gap-store/tests/traversal.rs:73` (+11 more) |
| `ING-085` | 137 | `MUST` | 11 | `crates/gap-core/src/cursor/mod.rs:613`, `crates/gap-exec/src/traverse/mod.rs:1060`, `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/tests/conformance_sqlite.rs:14` (+7 more) |
| `ING-086` | 138 | `MUST` | 10 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/sqlite/mod.rs:759`, `crates/gap-store/tests/backup_restore.rs:637`, `crates/gap-store/tests/conformance_sqlite.rs:14` (+6 more) |
| `ING-087` | 139 | `MUST` | 18 | `crates/gap-store/src/conformance.rs:900`, `crates/gap-store/src/sqlite/mod.rs:589`, `crates/gap-store/src/sqlite/mod.rs:759`, `crates/gap-store/src/sqlite/mod.rs:915` (+14 more) |
| `ING-088` | 140 | `MUST` | 9 | `crates/gap-store/src/sqlite/mod.rs:1295`, `crates/gap-store/src/sqlite/plan_tests.rs:799`, `crates/gap-store/src/sqlite/plan_tests.rs:817`, `crates/gap-store/src/sqlite/plan_tests.rs:1085` (+5 more) |

### `spec/06-runtime.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `RUN-001` | 17 | `MUST` | 6 | `crates/gap-exec/tests/e2e_and_tower.rs:37`, `crates/gap-exec/tests/e2e_and_tower.rs:315`, `crates/gap-exec/tests/e2e_and_tower.rs:538`, `crates/gap-exec/tests/e2e_and_tower.rs:584` (+2 more) |
| `RUN-002` | 18 | non-MUST | 4 | `crates/gap-transport/src/gateway.rs:476`, `crates/gap-transport/tests/e2e_and_pinning.rs:25`, `crates/gap-transport/tests/gateway_and_security.rs:201`, `crates/gap-transport/tests/status_matrix.rs:485` |
| `RUN-003` | 28 | non-MUST | 9 | `crates/gap-snapshot/src/handle.rs:405`, `crates/gap-snapshot/src/publisher/mod.rs:1294`, `crates/gap-snapshot/src/publisher/mod.rs:1347`, `crates/gap-snapshot/src/publisher/mod.rs:1397` (+5 more) |
| `RUN-004` | 29 | non-MUST | 3 | `crates/gap-snapshot/src/publisher/mod.rs:1294`, `crates/gap-snapshot/src/publisher/mod.rs:1347`, `crates/gap-snapshot/tests/handle.rs:432` |
| `RUN-005` | 30 | non-MUST | 7 | `crates/gap-plan/tests/cache_and_hostile.rs:27`, `crates/gap-plan/tests/federation_plan.rs:501`, `crates/gap-plan/tests/pipeline_plan.rs:161`, `crates/gap-plan/tests/pipeline_plan.rs:230` (+3 more) |
| `RUN-006` | 31 | non-MUST | 1 | `crates/gap-snapshot/src/publisher/mod.rs:1347` |
| `RUN-007` | 32 | non-MUST | 4 | `crates/gap-cli/src/commands/tests.rs:250`, `crates/gap-snapshot/src/rollback/mod.rs:511`, `crates/gap-snapshot/src/rollback/mod.rs:632`, `tests/swap_stress/swap_stress.rs:398` |
| `RUN-008` | 33 | non-MUST | 4 | `crates/gap-snapshot/src/rollback/mod.rs:511`, `tests/swap_stress/swap_stress.rs:115`, `tests/swap_stress/swap_stress.rs:234`, `tests/swap_stress/swap_stress.rs:398` |
| `RUN-009` | 34 | non-MUST | 24 | `crates/gap-core/src/error.rs:1067`, `crates/gap-core/src/snapshot/mod.rs:694`, `crates/gap-snapshot/src/diff/tests.rs:88`, `crates/gap-snapshot/src/diff/tests.rs:108` (+20 more) |
| `RUN-010` | 37 | non-MUST | 12 | `crates/gap-plan/src/ir.rs:517`, `crates/gap-plan/src/ir.rs:550`, `crates/gap-plan/src/join/mod.rs:728`, `crates/gap-plan/src/pushdown/mod.rs:599` (+8 more) |
| `RUN-011` | 38 | non-MUST | 13 | `crates/gap-core/src/error.rs:1067`, `crates/gap-core/src/snapshot/mod.rs:694`, `crates/gap-plan/tests/planner_and_ir.rs:131`, `crates/gap-plan/tests/planner_and_ir.rs:155` (+9 more) |
| `RUN-012` | 39 | non-MUST | 6 | `crates/gap-exec/tests/e2e_and_tower.rs:720`, `crates/gap-plan/src/join/mod.rs:728`, `crates/gap-plan/src/pushdown/mod.rs:520`, `crates/gap-plan/src/pushdown/mod.rs:550` (+2 more) |
| `RUN-013` | 40 | non-MUST | 19 | `crates/gap-core/src/joingraph/mod.rs:364`, `crates/gap-plan/src/ir.rs:517`, `crates/gap-plan/src/join/mod.rs:531`, `crates/gap-plan/src/join/mod.rs:728` (+15 more) |
| `RUN-014` | 41 | non-MUST | 10 | `crates/gap-plan/tests/cache_and_hostile.rs:27`, `crates/gap-plan/tests/cache_and_hostile.rs:121`, `crates/gap-plan/tests/cache_and_hostile.rs:160`, `crates/gap-plan/tests/cache_and_hostile.rs:199` (+6 more) |
| `RUN-015` | 42 | non-MUST | 5 | `crates/gap-exec/tests/bounds_and_hostile.rs:28`, `crates/gap-exec/tests/bounds_and_hostile.rs:75`, `crates/gap-exec/tests/e2e_and_tower.rs:37`, `crates/gap-exec/tests/e2e_and_tower.rs:246` (+1 more) |
| `RUN-020` | 45 | non-MUST | 4 | `crates/gap-exec/src/join/mod.rs:1705`, `crates/gap-exec/src/join/mod.rs:2043`, `crates/gap-plan/tests/federation_plan.rs:488`, `crates/gap-server/tests/m8_adversarial/tier5_r12_p2_regressions.rs:2033` |
| `RUN-021` | 46 | non-MUST | 4 | `crates/gap-core/src/joingraph/mod.rs:384`, `crates/gap-exec/src/join/mod.rs:1769`, `crates/gap-exec/src/join/mod.rs:2099`, `crates/gap-plan/src/join/mod.rs:642` |
| `RUN-022` | 47 | non-MUST | 1 | `crates/gap-exec/src/join/mod.rs:1826` |
| `RUN-023` | 48 | non-MUST | 3 | `crates/gap-exec/src/join/mod.rs:1856`, `crates/gap-plan/src/join/mod.rs:619`, `crates/gap-plan/src/pushdown/mod.rs:599` |
| `RUN-024` | 49 | non-MUST | 4 | `crates/gap-exec/src/join/mod.rs:1926`, `crates/gap-exec/tests/e2e_and_tower.rs:436`, `crates/gap-exec/tests/errors_and_null_matrix.rs:31`, `tests/chaos/chaos.rs:263` |
| `RUN-025` | 50 | non-MUST | 6 | `crates/gap-core/src/cursor/mod.rs:588`, `crates/gap-core/src/cursor/mod.rs:613`, `crates/gap-core/src/cursor/mod.rs:647`, `crates/gap-exec/src/join/mod.rs:1970` (+2 more) |
| `RUN-026` | 51 | non-MUST | 1 | `crates/gap-exec/src/join/mod.rs:1970` |
| `RUN-027` | 52 | non-MUST | 4 | `crates/gap-core/src/joingraph/mod.rs:384`, `crates/gap-plan/src/join/mod.rs:531`, `crates/gap-plan/src/join/mod.rs:619`, `crates/gap-plan/tests/federation_plan.rs:259` |
| `RUN-030` | 55 | non-MUST | 8 | `crates/gap-exec/tests/deadlines_and_cancel.rs:51`, `crates/gap-exec/tests/deadlines_and_cancel.rs:141`, `crates/gap-exec/tests/pipeline_execution.rs:1279`, `crates/gap-transport/tests/deadlines_and_sse.rs:59` (+4 more) |
| `RUN-031` | 56 | non-MUST | 8 | `crates/gap-exec/tests/bounds_and_hostile.rs:518`, `crates/gap-exec/tests/deadlines_and_cancel.rs:192`, `crates/gap-exec/tests/deadlines_and_cancel.rs:267`, `crates/gap-exec/tests/deadlines_and_cancel.rs:341` (+4 more) |
| `RUN-032` | 57 | non-MUST | 2 | `crates/gap-exec/src/bulkhead/mod.rs:215`, `crates/gap-exec/src/bulkhead/mod.rs:252` |
| `RUN-040` | 58 | non-MUST | 16 | `crates/gap-transport/src/shed/mod.rs:539`, `crates/gap-transport/src/shed/mod.rs:582`, `crates/gap-transport/src/shed/mod.rs:599`, `crates/gap-transport/src/shed/mod.rs:671` (+12 more) |
| `RUN-050` | 59 | non-MUST | 9 | `crates/gap-sec/src/quota/tests.rs:12`, `crates/gap-transport/src/ratelimit/mod.rs:370`, `crates/gap-transport/src/ratelimit/mod.rs:414`, `crates/gap-transport/src/ratelimit/mod.rs:441` (+5 more) |
| `RUN-051` | 60 | non-MUST | 4 | `crates/gap-exec/tests/branch_subscription.rs:140`, `crates/gap-exec/tests/branch_subscription.rs:250`, `crates/gap-transport/tests/admission.rs:273`, `crates/gap-transport/tests/branch_subscription_sse.rs:155` |
| `RUN-060` | 63 | `MUST` | 14 | `crates/gap-exec/src/exec/assembly.rs:2025`, `crates/gap-exec/src/exec/assembly.rs:2583`, `crates/gap-exec/src/join/mod.rs:2099`, `crates/gap-exec/tests/bounds_and_hostile.rs:193` (+10 more) |
| `RUN-061` | 64 | non-MUST | 20 | `crates/gap-exec/src/exec/assembly.rs:2060`, `crates/gap-exec/src/pipeline/executor/tests.rs:5`, `crates/gap-exec/src/pipeline/executor/tests.rs:67`, `crates/gap-exec/tests/pipeline_execution.rs:6506` (+16 more) |
| `RUN-062` | 65 | non-MUST | 0 | _none_ |
| `RUN-070` | 69 | non-MUST | 5 | `crates/gap-exec/src/mutate/tests.rs:306`, `crates/gap-exec/tests/pipeline_execution.rs:6783`, `crates/gap-server/tests/m8_adversarial/tier5_r17_p2_regressions.rs:283`, `crates/gap-server/tests/m8_adversarial/tier5_r18_p2_regressions/r18_to_r20.rs:160` (+1 more) |
| `RUN-071` | 70 | non-MUST | 15 | `adapters/gap-ngc-ndc/src/tests.rs:1079`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:264`, `crates/gap-core/src/config.rs:3386`, `crates/gap-exec/src/mutate/tests.rs:359` (+11 more) |
| `RUN-072` | 71 | non-MUST | 18 | `crates/gap-exec/src/mutate/tests.rs:591`, `crates/gap-exec/tests/pipeline_execution.rs:3833`, `crates/gap-server/tests/m20_security_hardening.rs:538`, `crates/gap-server/tests/m8_runtime/approvals_and_r5_r6.rs:160` (+14 more) |
| `RUN-073` | 72 | non-MUST | 1 | `crates/gap-exec/src/mutate/tests.rs:591` |
| `RUN-074` | 73 | non-MUST | 14 | `crates/gap-exec/src/mutate/tests.rs:788`, `crates/gap-exec/src/saga/mod.rs:711`, `crates/gap-exec/src/tasks/tests.rs:886`, `crates/gap-exec/src/tasks/tests.rs:1083` (+10 more) |
| `RUN-075` | 74 | non-MUST | 2 | `crates/gap-exec/src/mutate/tests.rs:306`, `crates/gap-exec/src/mutate/tests.rs:591` |
| `RUN-080` | 84 | non-MUST | 8 | `crates/gap-cli/src/commands/tests.rs:388`, `crates/gap-exec/src/tasks/tests.rs:336`, `crates/gap-exec/tests/task_crash_recovery.rs:93`, `crates/gap-exec/tests/task_crash_recovery.rs:349` (+4 more) |
| `RUN-081` | 85 | non-MUST | 7 | `crates/gap-exec/tests/task_crash_recovery.rs:93`, `crates/gap-exec/tests/task_crash_recovery.rs:282`, `crates/gap-server/tests/m8_runtime/peer_cedar_and_expiry.rs:1934`, `crates/gap-server/tests/m8_runtime/pipelines_and_sagas.rs:1504` (+3 more) |
| `RUN-082` | 86 | non-MUST | 2 | `crates/gap-exec/src/tasks/tests.rs:210`, `crates/gap-exec/src/tasks/tests.rs:1527` |
| `RUN-083` | 87 | non-MUST | 1 | `crates/gap-exec/src/tasks/tests.rs:405` |
| `RUN-084` | 88 | non-MUST | 4 | `crates/gap-exec/src/tasks/tests.rs:538`, `crates/gap-exec/src/tasks/tests.rs:1160`, `crates/gap-server/tests/m8_runtime/approvals_and_r5_r6.rs:1344`, `crates/gap-server/tests/m8_runtime/r7_and_peer_headers.rs:515` |
| `RUN-085` | 89 | non-MUST | 8 | `crates/gap-conformance/src/offline.rs:1847`, `crates/gap-exec/src/mutate/tests.rs:359`, `crates/gap-exec/src/tasks/tests.rs:608`, `crates/gap-exec/src/tasks/tests.rs:1339` (+4 more) |
| `RUN-086` | 90 | non-MUST | 7 | `crates/gap-exec/src/tasks/tests.rs:608`, `crates/gap-exec/src/tasks/tests.rs:1527`, `crates/gap-server/tests/m8_runtime/core_and_drift.rs:195`, `crates/gap-server/tests/m8_runtime/core_and_drift.rs:1179` (+3 more) |
| `RUN-090` | 100 | non-MUST | 14 | `crates/gap-cli/src/commands/tests_ops053.rs:261`, `crates/gap-core/src/telemetry.rs:1095`, `crates/gap-server/src/run.rs:1052`, `crates/gap-server/tests/e2e.rs:617` (+10 more) |
| `RUN-091` | 101 | non-MUST | 4 | `crates/gap-exec/tests/task_crash_recovery.rs:93`, `tests/soak/soak.rs:490`, `tests/soak/soak.rs:649`, `tests/upgrade/upgrade.rs:305` |

### `spec/07-security.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `TM-01` | 13 | non-MUST | 0 | _none_ |
| `TM-02` | 14 | non-MUST | 2 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:549`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1556` |
| `TM-03` | 15 | non-MUST | 0 | _none_ |
| `TM-04` | 16 | non-MUST | 0 | _none_ |
| `TM-05` | 17 | non-MUST | 1 | `crates/gap-sec/src/session_risk/tests.rs:19` |
| `TM-06` | 18 | non-MUST | 6 | `adapters/gap-mcp/tests/outbound_connector.rs:5`, `adapters/gap-mcp/tests/outbound_connector.rs:67`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:1100`, `adapters/gap-ngc-grpc/tests/grpc_connector.rs:1157` (+2 more) |
| `TM-07` | 19 | non-MUST | 0 | _none_ |
| `TM-08` | 20 | non-MUST | 4 | `crates/gap-core/src/config.rs:3537`, `crates/gap-core/src/config/branches.rs:2108`, `crates/gap-core/src/transport_mode.rs:1146`, `crates/gap-server/tests/declarative_local_peer.rs:634` |
| `TM-09` | 21 | non-MUST | 2 | `adapters/gap-ngc-vector/tests/vector_connector.rs:4788`, `adapters/gap-ngc-vector/tests/vector_connector.rs:5109` |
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
| `SEC-001` | 37 | non-MUST | 25 | `adapters/gap-ngc-peer/tests/peer_connector.rs:2602`, `crates/gap-core/src/config.rs:2387`, `crates/gap-core/src/config.rs:3386`, `crates/gap-ngc-sdk/tests/peer_service.rs:1711` (+21 more) |
| `SEC-002` | 38 | non-MUST | 7 | `crates/gap-cli/tests/cli.rs:407`, `crates/gap-core/src/config.rs:2387`, `crates/gap-sec/src/authn/tests.rs:442`, `crates/gap-server/tests/e2e.rs:708` (+3 more) |
| `SEC-003` | 39 | `MUST` | 2 | `crates/gap-sec/src/authn/tests.rs:443`, `crates/gap-sec/tests/m20_hardening.rs:616` |
| `SEC-004` | 40 | non-MUST | 6 | `crates/gap-sec/src/authn/tests.rs:103`, `crates/gap-sec/src/authn/tests.rs:444`, `crates/gap-server/src/run.rs:1067`, `crates/gap-server/tests/e2e.rs:473` (+2 more) |
| `SEC-010` | 48 | `MUST` | 22 | `adapters/gap-a2a/src/tests.rs:295`, `crates/gap-conformance/src/offline.rs:1702`, `crates/gap-conformance/tests/spawn.rs:123`, `crates/gap-core/src/context.rs:485` (+18 more) |
| `SEC-011` | 49 | `MUST` | 31 | `adapters/gap-a2a/src/tests.rs:553`, `adapters/gap-ngc-graphql/src/auth.rs:1273`, `adapters/gap-ngc-graphql/src/auth.rs:1483`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:61` (+27 more) |
| `SEC-012` | 50 | non-MUST | 12 | `adapters/gap-ngc-peer/tests/peer_connector.rs:465`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1306`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1555`, `crates/gap-exec/src/mutate/tests.rs:842` (+8 more) |
| `SEC-020` | 53 | non-MUST | 10 | `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/src/commands/tests.rs:310`, `crates/gap-core/src/config.rs:3386`, `crates/gap-sec/src/authz/tests.rs:40` (+6 more) |
| `SEC-021` | 54 | non-MUST | 66 | `conformance/data_adapters/02_olap_readonly_and_insert_guard.json:4`, `conformance/graphql_ecosystem/03_ndc_tenant_and_batch.json:4`, `conformance/pipeline/02_readonly_mutation_pipeline_forbidden.json:4`, `conformance/vector/02_readonly_denied_mutation.json:4` (+62 more) |
| `SEC-022` | 55 | non-MUST | 14 | `crates/gap-exec/tests/pipeline_execution.rs:3443`, `crates/gap-exec/tests/pipeline_execution.rs:3538`, `crates/gap-exec/tests/pipeline_execution.rs:4205`, `crates/gap-exec/tests/pipeline_execution.rs:4391` (+10 more) |
| `SEC-023` | 56 | non-MUST | 40 | `adapters/gap-ngc-peer/tests/peer_connector.rs:2560`, `conformance/pipeline/02_readonly_mutation_pipeline_forbidden.json:4`, `crates/gap-exec/src/exec/assembly.rs:2060`, `crates/gap-exec/tests/pipeline_execution.rs:507` (+36 more) |
| `SEC-024` | 57 | non-MUST | 1 | `crates/gap-sec/src/authz/tests.rs:542` |
| `SEC-040` | 72 | non-MUST | 33 | `adapters/gap-mcp/tests/inbound/spotlight.rs:3695`, `adapters/gap-ngc-peer/tests/peer_connector.rs:6340`, `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/src/commands/tests.rs:729` (+29 more) |
| `SEC-041` | 73 | non-MUST | 67 | `adapters/gap-mcp/src/outbound/error.rs:282`, `adapters/gap-ngc-graphql/src/auth.rs:1409`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:61`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:340` (+63 more) |
| `SEC-042` | 74 | non-MUST | 12 | `crates/gap-ingest/src/enrich/mod.rs:1862`, `crates/gap-ingest/src/enrich/mod.rs:1891`, `crates/gap-ingest/src/enrich/mod.rs:2028`, `crates/gap-ingest/src/enrich/mod.rs:2077` (+8 more) |
| `SEC-050` | 77 | non-MUST | 5 | `crates/gap-exec/tests/branch_subscription.rs:140`, `crates/gap-sec/src/quota/tests.rs:89`, `crates/gap-transport/src/ratelimit/mod.rs:461`, `crates/gap-transport/tests/admission.rs:88` (+1 more) |
| `SEC-060` | 80 | non-MUST | 3 | `crates/gap-sec/src/manifest/tests.rs:48`, `crates/gap-sec/src/pairing/tests.rs:271`, `crates/gap-sec/tests/m20_hardening.rs:529` |
| `SEC-061` | 81 | non-MUST | 6 | `adapters/gap-ngc-cli/src/tests.rs:51`, `crates/gap-sec/src/manifest/tests.rs:48`, `crates/gap-sec/src/manifest/tests.rs:185`, `tests/security/rugpull/rug_pull.rs:2` (+2 more) |
| `SEC-062` | 82 | non-MUST | 7 | `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/src/commands/tests.rs:1487`, `crates/gap-cli/tests/cli.rs:432`, `crates/gap-core/src/config.rs:3537` (+3 more) |
| `SEC-070` | 85 | non-MUST | 10 | `adapters/gap-ngc-cli/src/tests.rs:51`, `crates/gap-cli/tests/cli.rs:210`, `crates/gap-sec/src/sandbox/tests.rs:46`, `crates/gap-sec/src/sandbox/tests.rs:88` (+6 more) |
| `SEC-071` | 86 | non-MUST | 6 | `crates/gap-core/src/config.rs:3386`, `crates/gap-sec/src/sandbox/tests.rs:88`, `crates/gap-sec/tests/m20_hardening.rs:140`, `tests/security/rugpull/rug_pull.rs:2` (+2 more) |
| `SEC-072` | 87 | non-MUST | 7 | `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/tests/cli.rs:262`, `crates/gap-sec/src/egress/tests.rs:328`, `crates/gap-sec/src/sandbox/tests.rs:46` (+3 more) |
| `SEC-075` | 90 | non-MUST | 63 | `adapters/gap-mcp/src/outbound/transport/http.rs:973`, `adapters/gap-mcp/tests/outbound/real_http.rs:10`, `adapters/gap-mcp/tests/outbound_connector.rs:5`, `adapters/gap-mcp/tests/outbound_connector.rs:67` (+59 more) |
| `SEC-076` | 91 | non-MUST | 24 | `adapters/gap-mcp/tests/outbound_connector.rs:67`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:1235`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:1100`, `adapters/gap-ngc-grpc/tests/grpc_connector.rs:1157` (+20 more) |
| `SEC-080` | 94 | non-MUST | 4 | `adapters/gap-mcp/tests/inbound/tools.rs:15`, `adapters/gap-mcp/tests/inbound/tools.rs:541`, `crates/gap-ingest/src/lint/tests.rs:70`, `tests/security/injection/injection_corpus.rs:223` |
| `SEC-081` | 95 | non-MUST | 5 | `crates/gap-ingest/src/enrich/mod.rs:2090`, `crates/gap-ingest/src/lint/tests.rs:70`, `crates/gap-ingest/src/lint/tests.rs:132`, `crates/gap-ingest/src/lint/tests.rs:192` (+1 more) |
| `SEC-082` | 96 | non-MUST | 11 | `crates/gap-ingest/src/drift/classify.rs:1990`, `crates/gap-ingest/src/drift/tests.rs:462`, `crates/gap-ingest/src/drift/tests.rs:541`, `crates/gap-ingest/tests/federation_ingest.rs:128` (+7 more) |
| `SEC-083` | 97 | non-MUST | 68 | `adapters/gap-agui/tests/agui_wire.rs:827`, `adapters/gap-agui/tests/agui_wire.rs:1033`, `adapters/gap-agui/tests/agui_wire.rs:1199`, `adapters/gap-agui/tests/agui_wire.rs:1331` (+64 more) |
| `SEC-084` | 98 | non-MUST | 20 | `adapters/gap-ngc-peer/tests/peer_connector.rs:1065`, `crates/gap-exec/tests/pipeline_execution.rs:2684`, `crates/gap-exec/tests/pipeline_execution.rs:3538`, `crates/gap-exec/tests/pipeline_execution.rs:4205` (+16 more) |
| `SEC-085` | 99 | non-MUST | 3 | `crates/gap-exec/src/subscribe.rs:1086`, `crates/gap-ingest/src/lint/tests.rs:132`, `tests/security/injection/injection_corpus.rs:306` |
| `SEC-090` | 102 | non-MUST | 6 | `crates/gap-ingest/src/proposals/tests.rs:102`, `crates/gap-store/src/audit/anchor_v2.rs:596`, `crates/gap-store/src/audit/sequencer.rs:1495`, `crates/gap-store/src/audit/tests.rs:23` (+2 more) |
| `SEC-091` | 103 | non-MUST | 3 | `crates/gap-sec/src/audit/tests.rs:33`, `crates/gap-sec/tests/m20_hardening.rs:616`, `crates/gap-store/src/audit/tests.rs:23` |
| `SEC-092` | 104 | non-MUST | 5 | `crates/gap-cli/src/commands/tests.rs:343`, `crates/gap-sec/src/audit/tests.rs:132`, `crates/gap-store/src/audit/tests.rs:23`, `crates/gap-store/src/audit/tests.rs:112` (+1 more) |
| `SEC-093` | 105 | non-MUST | 2 | `crates/gap-cli/src/commands/tests.rs:343`, `crates/gap-sec/src/audit/tests.rs:132` |
| `SEC-100` | 110 | non-MUST | 0 | _none_ |
| `SEC-101` | 111 | non-MUST | 0 | _none_ |
| `SEC-102` | 112 | non-MUST | 8 | `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/src/commands/tests.rs:174`, `crates/gap-models/src/lib.rs:1515`, `crates/gap-models/src/lib.rs:1541` (+4 more) |
| `SEC-103` | 113 | non-MUST | 0 | _none_ |
| `SEC-114` | 114 | `MUST` | 1 | `crates/gap-transport/tests/anti_harvesting.rs:128` |
| `SEC-110` | 117 | non-MUST | 2 | `crates/gap-route/src/feedback/tests.rs:115`, `crates/gap-store/src/feedback/tests.rs:204` |
| `SEC-111` | 118 | non-MUST | 21 | `crates/gap-exec/src/exec/assembly.rs:2060`, `crates/gap-exec/src/exec/assembly.rs:2126`, `crates/gap-exec/src/pipeline/executor/tests.rs:5`, `crates/gap-exec/src/pipeline/executor/tests.rs:67` (+17 more) |
| `SEC-112` | 119 | `MUST` | 9 | `crates/gap-core/src/config.rs:2863`, `crates/gap-net/src/lan_peer.rs:2371`, `crates/gap-net/src/tls.rs:581`, `crates/gap-net/tests/pqc_tls.rs:97` (+5 more) |
| `SEC-113` | 120 | `MUST` | 9 | `adapters/gap-a2a/src/tests.rs:704`, `crates/gap-net/src/lan_peer.rs:2371`, `crates/gap-sec/src/authn/tests.rs:104`, `crates/gap-sec/src/pairing/tests.rs:52` (+5 more) |

### `spec/08-operations.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `OPS-001` | 6 | non-MUST | 35 | `crates/gap-cli/tests/cli.rs:81`, `crates/gap-cli/tests/cli.rs:99`, `crates/gap-cli/tests/cli.rs:159`, `crates/gap-cli/tests/cli.rs:262` (+31 more) |
| `OPS-002` | 7 | non-MUST | 20 | `crates/gap-cli/tests/cli.rs:345`, `crates/gap-cli/tests/cli.rs:369`, `crates/gap-server/tests/e2e.rs:237`, `crates/gap-server/tests/e2e.rs:285` (+16 more) |
| `OPS-005` | 8 | `MUST` | 8 | `crates/gap-core/src/config.rs:2627`, `crates/gap-server/tests/http3_dual_stack.rs:211`, `crates/gap-server/tests/http3_dual_stack.rs:384`, `crates/gap-server/tests/m20_security_hardening.rs:449` (+4 more) |
| `OPS-003` | 9 | non-MUST | 0 | _none_ |
| `OPS-004` | 10 | non-MUST | 0 | _none_ |
| `OPS-010` | 30 | non-MUST | 11 | `crates/gap-core/src/config.rs:2414`, `crates/gap-core/src/config.rs:3386`, `crates/gap-core/src/context.rs:524`, `crates/gap-core/src/telemetry.rs:1059` (+7 more) |
| `OPS-011` | 31 | `MUST` | 4 | `crates/gap-core/src/telemetry.rs:902`, `crates/gap-core/src/telemetry.rs:1095`, `crates/gap-server/tests/shutdown_and_stdio.rs:355`, `crates/gap-transport/tests/health_metrics_and_spans.rs:275` |
| `OPS-020` | 54 | non-MUST | 8 | `crates/gap-balance/src/breaker.rs:1413`, `crates/gap-balance/src/breaker.rs:3068`, `crates/gap-balance/src/registry.rs:456`, `crates/gap-core/src/telemetry.rs:902` (+4 more) |
| `OPS-030` | 85 | non-MUST | 5 | `tests/chaos/chaos.rs:386`, `tests/soak/soak.rs:295`, `tests/soak/soak.rs:372`, `tests/soak/soak.rs:490` (+1 more) |
| `OPS-040` | 88 | non-MUST | 0 | _none_ |
| `OPS-041` | 89 | non-MUST | 2 | `tests/upgrade/upgrade.rs:181`, `tests/upgrade/upgrade.rs:263` |
| `OPS-042` | 90 | non-MUST | 3 | `crates/gap-store/src/surreal/mod.rs:57`, `crates/gap-store/src/surreal/tests.rs:185`, `crates/gap-store/src/surreal/tests.rs:302` |
| `OPS-043` | 91 | non-MUST | 1 | `tests/upgrade/upgrade.rs:305` |
| `OPS-044` | 92 | non-MUST | 25 | `crates/gap-cli/src/commands/mod.rs:2982`, `crates/gap-cli/src/commands/tests.rs:43`, `crates/gap-cli/src/commands/tests.rs:91`, `crates/gap-cli/src/commands/tests.rs:174` (+21 more) |

### `spec/09-compat.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `CMP-001` | 7 | `MUST` | 29 | `adapters/gap-mcp/src/inbound/session.rs:151`, `adapters/gap-mcp/tests/inbound/conformance.rs:145`, `adapters/gap-mcp/tests/inbound/tools.rs:36`, `adapters/gap-mcp/tests/inbound/wire.rs:28` (+25 more) |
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
| `CMP-013` | 29 | non-MUST | 4 | `adapters/gap-mcp/src/outbound/map.rs:772`, `adapters/gap-mcp/src/outbound/session.rs:355`, `adapters/gap-mcp/src/outbound/transport/stdio.rs:529`, `adapters/gap-mcp/tests/outbound/wire.rs:168` |
| `CMP-014` | 30 | non-MUST | 2 | `adapters/gap-mcp/tests/outbound/connector.rs:602`, `crates/gap-ingest/src/extractors/mcp/mod.rs:1570` |
| `CMP-015` | 31 | non-MUST | 2 | `adapters/gap-mcp/tests/outbound/connector.rs:373`, `crates/gap-conformance/tests/ngc_kit_mcp.rs:88` |
| `CMP-020` | 34 | non-MUST | 13 | `adapters/gap-a2a/src/tests.rs:160`, `adapters/gap-a2a/src/tests.rs:206`, `conformance/a2a/001_agent_card_metagraph.json:7`, `crates/gap-ingest/src/extractors/a2a/mod.rs:1177` (+9 more) |
| `CMP-021` | 35 | non-MUST | 13 | `adapters/gap-a2a/src/tests.rs:236`, `adapters/gap-a2a/src/tests.rs:295`, `adapters/gap-a2a/src/tests.rs:724`, `adapters/gap-a2a/src/tests.rs:980` (+9 more) |
| `CMP-022` | 36 | non-MUST | 8 | `adapters/gap-a2a/src/tests.rs:553`, `adapters/gap-a2a/tests/loop_and_wire.rs:291`, `adapters/gap-a2a/tests/loop_and_wire.rs:397`, `conformance/a2a/004_task_state_surface.json:7` (+4 more) |
| `CMP-023` | 37 | non-MUST | 2 | `adapters/gap-a2a/tests/loop_and_wire.rs:291`, `conformance/a2a/005_trace_context_surface.json:7` |
| `CMP-024` | 38 | `MUST` | 5 | `adapters/gap-a2a/src/tests.rs:724`, `crates/gap-core/src/config/branches.rs:1857`, `crates/gap-server/tests/assemble.rs:219`, `crates/gap-server/tests/master_child_e2e.rs:207` (+1 more) |
| `CMP-029` | 41 | `MUST` | 3 | `adapters/gap-a2a/src/tests.rs:980`, `crates/gap-server/tests/embed_mesh_v2.rs:501`, `crates/gap-server/tests/master_child_e2e.rs:770` |
| `CMP-025` | 47 | `MUST` | 7 | `adapters/gap-agui/tests/agui_wire.rs:141`, `adapters/gap-agui/tests/agui_wire.rs:390`, `adapters/gap-agui/tests/agui_wire.rs:1461`, `conformance/agui/01_lifecycle_and_interrupt.json:7` (+3 more) |
| `CMP-026` | 48 | `MUST` | 11 | `adapters/gap-agui/src/compact.rs:390`, `adapters/gap-agui/src/compact.rs:423`, `adapters/gap-agui/tests/agui_wire.rs:203`, `adapters/gap-agui/tests/agui_wire.rs:1849` (+7 more) |
| `CMP-027` | 49 | `MUST` | 8 | `adapters/gap-agui/tests/agui_wire.rs:243`, `adapters/gap-agui/tests/agui_wire.rs:458`, `adapters/gap-agui/tests/agui_wire.rs:1461`, `adapters/gap-agui/tests/agui_wire.rs:6302` (+4 more) |
| `CMP-028` | 50 | `MUST` | 51 | `adapters/gap-agui/src/facade.rs:3786`, `adapters/gap-agui/tests/agui_wire.rs:346`, `adapters/gap-agui/tests/agui_wire.rs:667`, `adapters/gap-agui/tests/agui_wire.rs:827` (+47 more) |
| `CMP-030` | 57 | non-MUST | 24 | `adapters/gap-ngc-openapi/src/auth.rs:568`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:5`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:148`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:307` (+20 more) |
| `CMP-031` | 58 | non-MUST | 9 | `adapters/gap-ngc-openapi/src/auth.rs:467`, `adapters/gap-ngc-openapi/src/auth.rs:568`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:5`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:148` (+5 more) |
| `CMP-032` | 59 | non-MUST | 17 | `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:970`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:805`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:1043`, `adapters/gap-ngc-openapi/src/connector/tests/pagination_tests.rs:80` (+13 more) |
| `CMP-033` | 60 | non-MUST | 12 | `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:433`, `adapters/gap-ngc-openapi/src/connector/tests/core_tests.rs:660`, `adapters/gap-ngc-openapi/src/connector/tests/mutate_and_foreach_tests.rs:414`, `adapters/gap-ngc-openapi/src/connector/tests/retry_and_auth_tests.rs:889` (+8 more) |
| `CMP-050` | 62 | non-MUST | 19 | `adapters/gap-ngc-graphql/tests/graphql_connector.rs:433`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:551`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:595`, `adapters/gap-ngc-graphql/tests/graphql_connector.rs:764` (+15 more) |
| `CMP-051` | 63 | non-MUST | 2 | `adapters/gap-ngc-sql/tests/sql_connector.rs:618`, `crates/gap-conformance/tests/ngc_kit_sql.rs:121` |
| `CMP-052` | 64 | non-MUST | 4 | `adapters/gap-ngc-sql/src/template.rs:745`, `adapters/gap-ngc-sql/tests/sql_connector.rs:263`, `adapters/gap-ngc-sql/tests/sql_connector.rs:368`, `crates/gap-conformance/tests/ngc_kit_sql.rs:121` |
| `CMP-060` | 70 | non-MUST | 3 | `adapters/gap-ngc-cli/src/tests.rs:51`, `crates/gap-sec/src/manifest/tests.rs:185`, `tests/security/sandbox/sandbox_smoke.rs:282` |

### `spec/10-receipts.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `REC-001` | 17 | `MUST` | 15 | `crates/gap-sec/benches/receipts_bench.rs:91`, `crates/gap-sec/src/audit/jcs.rs:416`, `crates/gap-sec/src/audit/tests.rs:309`, `crates/gap-sec/src/audit/tests.rs:1548` (+11 more) |
| `REC-002` | 18 | `MUST` | 7 | `crates/gap-cli/src/commands/tests.rs:515`, `crates/gap-sec/benches/receipts_bench.rs:91`, `crates/gap-sec/src/audit/jcs.rs:367`, `crates/gap-sec/src/audit/tests.rs:309` (+3 more) |
| `REC-003` | 19 | `MUST` | 22 | `crates/gap-ngc-sdk/tests/peer_service.rs:2655`, `crates/gap-sec/src/audit/jcs.rs:391`, `crates/gap-sec/src/audit/tests.rs:309`, `crates/gap-sec/src/audit/tests.rs:1548` (+18 more) |
| `REC-004` | 25 | non-MUST | 16 | `crates/gap-cli/src/commands/tests.rs:515`, `crates/gap-sec/benches/receipts_bench.rs:91`, `crates/gap-sec/src/audit/merkle.rs:221`, `crates/gap-sec/src/audit/tests.rs:262` (+12 more) |
| `REC-005` | 32 | `MUST` | 20 | `adapters/gap-agui/tests/agui_wire.rs:2957`, `adapters/gap-mcp/tests/inbound/spotlight.rs:1877`, `conformance/receipts/02_mutation_anchor_proof.json:4`, `crates/gap-sec/src/audit/tests.rs:431` (+16 more) |
| `REC-006` | 37 | non-MUST | 37 | `adapters/gap-agui/tests/agui_wire.rs:1849`, `adapters/gap-agui/tests/agui_wire.rs:2015`, `adapters/gap-agui/tests/agui_wire.rs:2256`, `adapters/gap-agui/tests/agui_wire.rs:2424` (+33 more) |
| `REC-007` | 41 | `MUST` | 26 | `conformance/receipts/01_sync_receipt_on_read.json:4`, `conformance/receipts/02_mutation_anchor_proof.json:4`, `crates/gap-core/src/config.rs:2908`, `crates/gap-sec/benches/receipts_bench.rs:91` (+22 more) |
| `REC-008` | 49 | `MUST` | 8 | `crates/gap-sec/src/audit/merkle.rs:257`, `crates/gap-sec/src/audit/tests.rs:262`, `crates/gap-server/tests/m8_runtime/core_and_drift.rs:1331`, `crates/gap-server/tests/m8_runtime/core_and_drift.rs:1581` (+4 more) |
| `REC-009` | 50 | non-MUST | 42 | `adapters/gap-agui/tests/agui_wire.rs:2957`, `adapters/gap-mcp/tests/inbound/spotlight.rs:1877`, `crates/gap-exec/benches/pipeline_bench.rs:267`, `crates/gap-exec/src/response.rs:780` (+38 more) |
| `REC-010` | 51 | non-MUST | 16 | `crates/gap-cli/src/commands/tests.rs:515`, `crates/gap-cli/src/commands/tests.rs:729`, `crates/gap-sec/src/audit/jcs.rs:416`, `crates/gap-sec/src/audit/tests.rs:309` (+12 more) |
| `REC-011` | 52 | `MUST` | 3 | `crates/gap-cli/src/commands/tests.rs:926`, `crates/gap-sec/tests/m20_hardening.rs:616`, `crates/gap-sec/tests/pqc_crypto.rs:220` |

### `spec/11-vector.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `VEC-001` | 15 | `MUST` | 7 | `adapters/gap-ngc-vector/src/lib.rs:47`, `adapters/gap-ngc-vector/tests/vector_connector.rs:220`, `adapters/gap-ngc-vector/tests/vector_connector.rs:954`, `crates/gap-conformance/tests/ngc_kit_vector.rs:236` (+3 more) |
| `VEC-002` | 19 | non-MUST | 11 | `adapters/gap-ngc-vector/tests/vector_connector.rs:371`, `adapters/gap-ngc-vector/tests/vector_connector.rs:739`, `adapters/gap-ngc-vector/tests/vector_connector.rs:824`, `adapters/gap-ngc-vector/tests/vector_connector.rs:954` (+7 more) |
| `VEC-003` | 23 | non-MUST | 3 | `adapters/gap-ngc-vector/src/lib.rs:47`, `adapters/gap-ngc-vector/tests/vector_connector.rs:220`, `adapters/gap-ngc-vector/tests/vector_connector.rs:371` |
| `VEC-004` | 26 | non-MUST | 15 | `adapters/gap-ngc-vector/tests/vector_connector.rs:220`, `adapters/gap-ngc-vector/tests/vector_connector.rs:371`, `adapters/gap-ngc-vector/tests/vector_connector.rs:824`, `adapters/gap-ngc-vector/tests/vector_connector.rs:1082` (+11 more) |
| `VEC-005` | 35 | `MUST` | 10 | `adapters/gap-ngc-vector/benches/vector_bench.rs:158`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:235`, `adapters/gap-ngc-vector/tests/vector_connector.rs:253`, `adapters/gap-ngc-vector/tests/vector_connector.rs:1290` (+6 more) |
| `VEC-006` | 40 | non-MUST | 4 | `adapters/gap-ngc-vector/tests/vector_connector.rs:220`, `adapters/gap-ngc-vector/tests/vector_connector.rs:371`, `adapters/gap-ngc-vector/tests/vector_connector.rs:1680`, `crates/gap-ql/tests/m8_builtin_sdl.rs:8` |
| `VEC-007` | 43 | non-MUST | 16 | `adapters/gap-ngc-vector/benches/vector_bench.rs:158`, `adapters/gap-ngc-vector/tests/vector_connector.rs:371`, `adapters/gap-ngc-vector/tests/vector_connector.rs:739`, `adapters/gap-ngc-vector/tests/vector_connector.rs:1082` (+12 more) |
| `VEC-008` | 47 | `MUST` | 41 | `adapters/gap-ngc-vector/benches/vector_bench.rs:158`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:105`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:177`, `adapters/gap-ngc-vector/tests/vector_connector.rs:371` (+37 more) |
| `VEC-009` | 54 | non-MUST | 15 | `adapters/gap-ngc-vector/benches/vector_bench.rs:158`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:105`, `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:177`, `adapters/gap-ngc-vector/tests/vector_connector.rs:371` (+11 more) |
| `VEC-010` | 56 | `MUST` | 6 | `adapters/gap-ngc-vector/tests/vector_connector.rs:306`, `adapters/gap-ngc-vector/tests/vector_connector.rs:371`, `adapters/gap-ngc-vector/tests/vector_connector.rs:739`, `adapters/gap-ngc-vector/tests/vector_connector.rs:824` (+2 more) |
| `VEC-011` | 59 | non-MUST | 6 | `adapters/gap-ngc-vector/tests/vector_connector.rs:371`, `adapters/gap-ngc-vector/tests/vector_connector.rs:1063`, `crates/gap-exec/tests/pipeline_execution.rs:6266`, `crates/gap-server/tests/m8_runtime/core_and_drift.rs:351` (+2 more) |
| `VEC-012` | 62 | `MUST` | 13 | `adapters/gap-ngc-vector/tests/prefilter_proptest.rs:267`, `adapters/gap-ngc-vector/tests/vector_connector.rs:371`, `adapters/gap-ngc-vector/tests/vector_connector.rs:824`, `adapters/gap-ngc-vector/tests/vector_connector.rs:954` (+9 more) |

### `spec/12-pipeline.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `FLOW-001` | 15 | `MUST` | 20 | `conformance/pipeline/01_pipeline_steps_and_receipt.json:4`, `crates/gap-core/src/ids.rs:939`, `crates/gap-exec/src/tasks/tests.rs:756`, `crates/gap-exec/src/tasks/tests.rs:886` (+16 more) |
| `FLOW-002` | 20 | `MUST` | 22 | `adapters/gap-agui/tests/agui_wire.rs:6514`, `adapters/gap-mcp/tests/inbound/spotlight.rs:3695`, `adapters/gap-mcp/tests/inbound/spotlight.rs:3870`, `crates/gap-exec/src/tasks/tests.rs:1527` (+18 more) |
| `FLOW-003` | 27 | `MUST` | 43 | `crates/gap-exec/src/tasks/tests.rs:756`, `crates/gap-exec/src/tasks/tests.rs:886`, `crates/gap-exec/src/tasks/tests.rs:1083`, `crates/gap-exec/tests/pipeline_execution.rs:630` (+39 more) |
| `FLOW-004` | 36 | `MUST` | 23 | `crates/gap-exec/tests/pipeline_execution.rs:1779`, `crates/gap-plan/tests/pipeline_plan.rs:931`, `crates/gap-ql/src/pipeline.rs:4383`, `crates/gap-ql/tests/pipeline_validation.rs:216` (+19 more) |
| `FLOW-005` | 40 | non-MUST | 23 | `crates/gap-exec/tests/pipeline_execution.rs:5673`, `crates/gap-exec/tests/pipeline_execution.rs:7739`, `crates/gap-plan/src/ir.rs:550`, `crates/gap-plan/tests/pipeline_plan.rs:21` (+19 more) |
| `FLOW-006` | 44 | `MUST` | 24 | `crates/gap-exec/benches/pipeline_bench.rs:267`, `crates/gap-exec/tests/pipeline_execution.rs:630`, `crates/gap-exec/tests/pipeline_execution.rs:2538`, `crates/gap-exec/tests/pipeline_execution.rs:5673` (+20 more) |
| `FLOW-007` | 53 | non-MUST | 47 | `conformance/pipeline/01_pipeline_steps_and_receipt.json:4`, `conformance/pipeline/02_readonly_mutation_pipeline_forbidden.json:4`, `crates/gap-exec/src/pipeline/executor/tests.rs:5`, `crates/gap-exec/src/pipeline/executor/tests.rs:67` (+43 more) |
| `FLOW-008` | 56 | `MUST` | 49 | `adapters/gap-agui/tests/agui_wire.rs:458`, `crates/gap-conformance/src/offline.rs:1847`, `crates/gap-exec/benches/pipeline_bench.rs:267`, `crates/gap-exec/src/response.rs:780` (+45 more) |
| `FLOW-009` | 66 | non-MUST | 21 | `crates/gap-exec/src/pipeline/executor/tests.rs:190`, `crates/gap-exec/src/response.rs:780`, `crates/gap-exec/src/response.rs:906`, `crates/gap-exec/src/response.rs:1003` (+17 more) |
| `FLOW-010` | 69 | non-MUST | 4 | `crates/gap-exec/tests/pipeline_execution.rs:1279`, `crates/gap-exec/tests/pipeline_execution.rs:1462`, `crates/gap-exec/tests/pipeline_execution.rs:1705`, `crates/gap-exec/tests/pipeline_execution.rs:6343` |
| `FLOW-011` | 72 | `MUST` | 38 | `adapters/gap-ngc-peer/tests/peer_connector.rs:3732`, `crates/gap-exec/src/mutate/tests.rs:788`, `crates/gap-exec/src/tasks/tests.rs:756`, `crates/gap-exec/src/tasks/tests.rs:886` (+34 more) |
| `FLOW-012` | 74 | non-MUST | 17 | `conformance/pipeline/01_pipeline_steps_and_receipt.json:4`, `crates/gap-exec/src/response.rs:780`, `crates/gap-exec/tests/pipeline_execution.rs:855`, `crates/gap-exec/tests/pipeline_execution.rs:2538` (+13 more) |
| `FLOW-013` | 76 | `MUST` | 5 | `crates/gap-exec/tests/bend_tree_fold.rs:54`, `crates/gap-exec/tests/bend_tree_fold.rs:97`, `crates/gap-exec/tests/bend_tree_fold.rs:150`, `crates/gap-exec/tests/bend_tree_fold.rs:210` (+1 more) |

### `spec/13-federation.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `FED-001` | 16 | `MUST` | 4 | `adapters/gap-ngc-peer/tests/peer_connector.rs:108`, `adapters/gap-ngc-peer/tests/peer_connector.rs:182`, `crates/gap-ngc-sdk/tests/peer_service.rs:2978`, `crates/gap-server/tests/m8_runtime/r35_and_mtls_federation.rs:1462` |
| `FED-002` | 19 | non-MUST | 26 | `adapters/gap-ngc-peer/src/lib.rs:74`, `adapters/gap-ngc-peer/tests/peer_connector.rs:108`, `adapters/gap-ngc-peer/tests/peer_connector.rs:182`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1148` (+22 more) |
| `FED-003` | 22 | non-MUST | 18 | `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/tests/peer_connector.rs:182`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1404`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1853` (+14 more) |
| `FED-004` | 26 | `MUST` | 2 | `conformance/federation/01_peer_and_discovery.json:4`, `crates/gap-snapshot/tests/federation_snapshot.rs:253` |
| `FED-005` | 31 | `MUST` | 47 | `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/src/connector.rs:2449`, `adapters/gap-ngc-peer/tests/peer_connector.rs:108`, `adapters/gap-ngc-peer/tests/peer_connector.rs:182` (+43 more) |
| `FED-006` | 36 | `MUST` | 18 | `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/tests/peer_connector.rs:841`, `crates/gap-ingest/tests/federation_ingest.rs:243`, `crates/gap-ingest/tests/federation_ingest.rs:538` (+14 more) |
| `FED-007` | 41 | `MUST` | 29 | `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/src/connector.rs:2173`, `adapters/gap-ngc-peer/src/connector.rs:2290`, `adapters/gap-ngc-peer/tests/peer_connector.rs:736` (+25 more) |
| `FED-008` | 46 | `MUST` | 49 | `adapters/gap-ngc-peer/src/security.rs:1000`, `adapters/gap-ngc-peer/src/security.rs:1020`, `adapters/gap-ngc-peer/src/stdio_transport.rs:2164`, `adapters/gap-ngc-peer/tests/peer_connector.rs:465` (+45 more) |
| `FED-009` | 50 | `MUST` | 16 | `adapters/gap-ngc-peer/benches/peer_bench.rs:39`, `adapters/gap-ngc-peer/tests/peer_connector.rs:287`, `adapters/gap-ngc-peer/tests/peer_connector.rs:417`, `adapters/gap-ngc-peer/tests/peer_connector.rs:1148` (+12 more) |
| `FED-010` | 54 | `MUST` | 18 | `adapters/gap-agui/tests/agui_wire.rs:1033`, `adapters/gap-mcp/tests/inbound/spotlight.rs:664`, `adapters/gap-ngc-peer/src/connector.rs:2449`, `adapters/gap-ngc-peer/tests/peer_connector.rs:963` (+14 more) |
| `FED-011` | 58 | non-MUST | 15 | `crates/gap-ngc-sdk/tests/peer_service.rs:1125`, `crates/gap-ngc-sdk/tests/peer_service.rs:1390`, `crates/gap-ngc-sdk/tests/peer_service.rs:1591`, `crates/gap-ngc-sdk/tests/peer_service.rs:2044` (+11 more) |
| `FED-012` | 62 | non-MUST | 7 | `crates/gap-exec/tests/e2e_and_tower.rs:720`, `crates/gap-ngc-sdk/tests/peer_service.rs:1125`, `crates/gap-plan/tests/federation_plan.rs:142`, `crates/gap-plan/tests/federation_plan.rs:259` (+3 more) |
| `FED-013` | 64 | `MUST` | 2 | `crates/gap-server/tests/master_child_e2e.rs:604`, `crates/gap-server/tests/master_child_e2e.rs:655` |
| `FED-014` | 67 | `MUST` | 6 | `crates/gap-server/src/wiring_s1.rs:1225`, `crates/gap-server/src/wiring_s1.rs:1235`, `crates/gap-server/tests/embed_mesh_v2.rs:317`, `crates/gap-server/tests/master_child_e2e.rs:770` (+2 more) |

### `spec/14-graphql-ecosystem.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `GQLX-001` | 6 | `MUST` | 10 | `adapters/gap-ngc-graphql/src/auth.rs:1273`, `adapters/gap-ngc-graphql/src/auth.rs:1409`, `adapters/gap-ngc-graphql/src/auth.rs:1483`, `adapters/gap-ngc-graphql/src/auth.rs:1555` (+6 more) |
| `GQLX-002` | 7 | `MUST` | 6 | `adapters/gap-ngc-graphql/src/auth.rs:1169`, `adapters/gap-ngc-graphql/src/auth.rs:1273`, `adapters/gap-ngc-graphql/src/auth.rs:1409`, `adapters/gap-ngc-graphql/src/auth.rs:1483` (+2 more) |
| `GQLX-003` | 10 | `MUST` | 5 | `adapters/gap-ngc-graphql/src/connector.rs:1986`, `adapters/gap-ngc-graphql/src/rewrite.rs:1252`, `adapters/gap-ngc-graphql/src/schema.rs:1827`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:581` (+1 more) |
| `GQLX-004` | 11 | `MUST` | 10 | `adapters/gap-ngc-graphql/src/connector.rs:1900`, `adapters/gap-ngc-graphql/src/rewrite.rs:1307`, `adapters/gap-ngc-graphql/src/rewrite.rs:1388`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:736` (+6 more) |
| `GQLX-005` | 12 | `MUST` | 7 | `adapters/gap-ngc-graphql/src/transport.rs:957`, `adapters/gap-ngc-graphql/src/transport.rs:1032`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:910`, `adapters/gap-ngc-graphql/tests/ecosystem_v2.rs:1104` (+3 more) |
| `GQLX-006` | 15 | `MUST` | 4 | `crates/gap-ingest/src/extractors/graphql/mod.rs:2306`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2402`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2652`, `crates/gap-ingest/tests/federation_ingest.rs:785` |
| `GQLX-007` | 16 | `MUST` | 3 | `crates/gap-ingest/src/extractors/graphql/mod.rs:2523`, `crates/gap-ingest/src/extractors/graphql/mod.rs:2653`, `crates/gap-ingest/tests/federation_ingest.rs:785` |
| `GQLX-008` | 17 | `MUST` | 5 | `crates/gap-cli/src/commands/tests.rs:807`, `crates/gap-cli/tests/cli.rs:546`, `crates/gap-ingest/src/extractors/prisma/tests.rs:67`, `crates/gap-ingest/src/extractors/prisma/tests.rs:225` (+1 more) |
| `GQLX-009` | 20 | `MUST` | 6 | `conformance/graphql_ecosystem/01_columnar_and_subscription_gate.json:4`, `crates/gap-conformance/tests/conformance_m9.rs:132`, `crates/gap-exec/src/subscribe.rs:970`, `crates/gap-exec/tests/branch_subscription.rs:140` (+2 more) |
| `GQLX-010` | 21 | `MUST` | 6 | `crates/gap-exec/src/subscribe.rs:970`, `crates/gap-exec/tests/branch_subscription.rs:140`, `crates/gap-exec/tests/branch_subscription.rs:250`, `crates/gap-server/tests/v12_protocols_and_redactor.rs:436` (+2 more) |

### `spec/15-ndc-bridge.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `NDC-001` | 6 | `MUST` | 5 | `adapters/gap-ngc-ndc/src/tests.rs:418`, `adapters/gap-ngc-ndc/src/tests.rs:1715`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:382`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:703` (+1 more) |
| `NDC-002` | 9 | `MUST` | 8 | `adapters/gap-ngc-ndc/src/tests.rs:567`, `adapters/gap-ngc-ndc/src/tests.rs:1595`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:382`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:703` (+4 more) |
| `NDC-003` | 10 | `MUST` | 8 | `adapters/gap-ngc-ndc/src/tests.rs:757`, `adapters/gap-ngc-ndc/src/tests.rs:1642`, `adapters/gap-ngc-ndc/src/tests.rs:1677`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:382` (+4 more) |
| `NDC-004` | 13 | `MUST` | 4 | `adapters/gap-ngc-ndc/src/tests.rs:1079`, `adapters/gap-ngc-ndc/src/tests.rs:1715`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:382`, `crates/gap-conformance/tests/conformance_m9.rs:505` |
| `NDC-005` | 14 | `MUST` | 4 | `adapters/gap-ngc-ndc/src/tests.rs:962`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:382`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:674`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:762` |
| `NDC-006` | 15 | `MUST` | 4 | `adapters/gap-ngc-ndc/src/tests.rs:418`, `adapters/gap-ngc-ndc/src/tests.rs:544`, `adapters/gap-ngc-ndc/src/tests.rs:1297`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:382` |
| `NDC-007` | 16 | `MUST` | 2 | `adapters/gap-ngc-ndc/src/tests.rs:1366`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:382` |
| `NDC-008` | 17 | `MUST` | 4 | `adapters/gap-ngc-ndc/src/tests.rs:1470`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:382`, `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs:686`, `crates/gap-conformance/tests/conformance_m9.rs:505` |

### `spec/16-data-adapters.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `DATA-001` | 6 | `MUST` | 6 | `adapters/gap-ngc-olap/tests/olap_adapter.rs:408`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:536`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:638`, `conformance/data_adapters/01_olap_columnar_and_partition_gate.json:4` (+2 more) |
| `DATA-002` | 7 | `MUST` | 7 | `adapters/gap-ngc-olap/tests/olap_adapter.rs:125`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:408`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:536`, `conformance/data_adapters/02_olap_readonly_and_insert_guard.json:4` (+3 more) |
| `DATA-003` | 8 | `MUST` | 8 | `adapters/gap-ngc-olap/tests/olap_adapter.rs:125`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:536`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:574`, `conformance/data_adapters/01_olap_columnar_and_partition_gate.json:4` (+4 more) |
| `DATA-004` | 9 | `MUST` | 1 | `adapters/gap-ngc-olap/tests/olap_adapter.rs:264` |
| `DATA-005` | 10 | `MUST` | 3 | `adapters/gap-ngc-olap/tests/olap_adapter.rs:408`, `crates/gap-conformance/tests/conformance_m9.rs:649`, `crates/gap-transport/tests/columnar_and_partition_key.rs:15` |
| `DATA-006` | 11 | `MUST` | 8 | `adapters/gap-ngc-olap/src/connector.rs:924`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:264`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:536`, `adapters/gap-ngc-olap/tests/olap_adapter.rs:574` (+4 more) |
| `DATA-007` | 14 | `MUST` | 7 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:175`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:208`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:347`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1610` (+3 more) |
| `DATA-008` | 15 | `MUST` | 4 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:208`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:441`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1610`, `crates/gap-conformance/tests/conformance_m9.rs:781` |
| `DATA-009` | 16 | `MUST` | 10 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:549`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1190`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1493`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1556` (+6 more) |
| `DATA-010` | 17 | `MUST` | 5 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:831`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:1897`, `conformance/data_adapters/03_surreal_param_foreach_relate.json:4`, `crates/gap-conformance/tests/conformance_m9.rs:147` (+1 more) |
| `DATA-011` | 18 | `MUST` | 3 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:977`, `crates/gap-conformance/tests/conformance_m9.rs:781`, `crates/gap-core/src/config/branches.rs:1665` |
| `DATA-015` | 19 | `MUST` | 2 | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:2113`, `adapters/gap-ngc-surreal/tests/surreal_adapter.rs:2297` |
| `DATA-012` | 22 | `MUST` | 3 | `crates/gap-core/src/config/branches.rs:1665`, `crates/gap-server/src/runtime_m8/branches_v12.rs:1696`, `crates/gap-server/tests/v12_protocols_and_redactor.rs:260` |
| `DATA-013` | 23 | `MUST` | 2 | `crates/gap-server/tests/v12_protocols_and_redactor.rs:147`, `crates/gap-server/tests/v12_protocols_and_redactor.rs:260` |
| `DATA-014` | 24 | `MUST` | 2 | `crates/gap-core/src/config.rs:2464`, `crates/gap-server/tests/v12_protocols_and_redactor.rs:260` |

### `spec/17-local-lan-and-scale.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `OPS-050` | 9 | `MUST` | 3 | `crates/gap-core/src/config.rs:3325`, `crates/gap-core/src/transport_mode.rs:1279`, `crates/gap-server/tests/multimode_transport.rs:265` |
| `OPS-051` | 14 | `MUST` | 5 | `crates/gap-core/src/config.rs:3325`, `crates/gap-server/tests/m20_security_hardening.rs:538`, `crates/gap-server/tests/multimode_transport.rs:265`, `crates/gap-transport/src/local_ipc/tests.rs:260` (+1 more) |
| `OPS-052` | 18 | `MUST` | 5 | `adapters/gap-ngc-peer/src/config.rs:465`, `crates/gap-cli/src/commands/tests_ops053.rs:261`, `crates/gap-core/src/config.rs:3537`, `crates/gap-core/src/config/branches.rs:2108` (+1 more) |
| `OPS-053` | 22 | `MUST` | 3 | `crates/gap-cli/src/commands/tests_ops053.rs:33`, `crates/gap-cli/src/commands/tests_ops053.rs:261`, `crates/gap-cli/src/commands/tests_ops053.rs:418` |
| `OPS-054` | 26 | `MUST` | 11 | `crates/gap-cli/src/commands/tests_ops053.rs:33`, `crates/gap-server/tests/multimode_transport.rs:923`, `crates/gap-snapshot/src/cache/tests.rs:262`, `crates/gap-snapshot/src/cache/tests.rs:328` (+7 more) |
| `OPS-055` | 30 | `MUST` | 3 | `crates/gap-server/tests/multimode_transport.rs:560`, `crates/gap-transport/src/local_ipc/tests.rs:260`, `crates/gap-transport/src/local_ipc/tests.rs:609` |
| `OPS-056` | 34 | `MUST` | 5 | `crates/gap-core/src/context.rs:600`, `crates/gap-server/tests/m17_lmax_e2e.rs:390`, `crates/gap-server/tests/multimode_transport.rs:560`, `crates/gap-transport/src/local_ipc/tests.rs:339` (+1 more) |
| `FED-020` | 42 | `MUST` | 17 | `adapters/gap-ngc-peer/src/config.rs:465`, `adapters/gap-ngc-peer/src/stdio_transport.rs:1996`, `crates/gap-cli/src/commands/tests.rs:1487`, `crates/gap-core/src/config.rs:3537` (+13 more) |
| `FED-021` | 48 | `MUST` | 6 | `adapters/gap-ngc-peer/src/config.rs:465`, `adapters/gap-ngc-peer/src/stdio_transport.rs:1677`, `crates/gap-cli/src/commands/tests.rs:1487`, `crates/gap-core/src/config.rs:3537` (+2 more) |
| `FED-022` | 53 | `MUST` | 7 | `adapters/gap-ngc-peer/src/config.rs:465`, `adapters/gap-ngc-peer/src/stdio_transport.rs:1864`, `adapters/gap-ngc-peer/src/stdio_transport.rs:1920`, `adapters/gap-ngc-peer/src/stdio_transport.rs:2164` (+3 more) |
| `FED-023` | 58 | `MUST` | 4 | `crates/gap-core/src/context.rs:600`, `crates/gap-net/src/lan_peer.rs:2371`, `crates/gap-sec/src/pairing/tests.rs:52`, `crates/gap-server/tests/multimode_transport.rs:744` |
| `FED-024` | 61 | `MUST` | 10 | `crates/gap-cli/src/commands/tests_ops053.rs:418`, `crates/gap-net/src/lan_peer.rs:2371`, `crates/gap-net/src/lan_peer.rs:2485`, `crates/gap-net/src/lan_peer.rs:2652` (+6 more) |
| `FED-025` | 65 | `MUST` | 6 | `crates/gap-cli/src/commands/tests_ops053.rs:418`, `crates/gap-core/src/transport_mode.rs:1279`, `crates/gap-sec/src/pairing/tests.rs:271`, `crates/gap-server/tests/declarative_local_peer.rs:290` (+2 more) |
| `FED-026` | 68 | `MUST` | 9 | `crates/gap-core/src/transport_mode.rs:1279`, `crates/gap-net/src/lan_peer.rs:2371`, `crates/gap-net/src/lan_peer.rs:2548`, `crates/gap-net/src/lan_peer.rs:2710` (+5 more) |
| `FED-027` | 72 | `MUST` | 14 | `adapters/gap-ngc-peer/src/stdio_transport.rs:1677`, `adapters/gap-ngc-peer/src/stdio_transport.rs:1920`, `adapters/gap-ngc-peer/src/stdio_transport.rs:1996`, `adapters/gap-ngc-peer/src/stdio_transport.rs:2164` (+10 more) |
| `RUN-092` | 79 | `MUST` | 3 | `crates/gap-store/src/distributed/tests.rs:26`, `crates/gap-store/src/distributed/tests.rs:477`, `crates/gap-store/src/surreal/tests.rs:838` |
| `RUN-093` | 83 | `MUST` | 2 | `crates/gap-store/src/distributed/tests.rs:262`, `crates/gap-store/src/distributed/tests.rs:477` |
| `RUN-094` | 86 | `MUST` | 3 | `crates/gap-store/src/distributed/tests.rs:45`, `crates/gap-store/src/distributed/tests.rs:144`, `crates/gap-store/src/distributed/tests.rs:477` |
| `RUN-095` | 89 | `MUST` | 2 | `crates/gap-store/src/distributed/tests.rs:390`, `crates/gap-store/src/distributed/tests.rs:477` |
| `RUN-096` | 92 | `MUST` | 3 | `crates/gap-core/src/config.rs:3325`, `crates/gap-core/src/transport_mode.rs:1392`, `crates/gap-transport/tests/response_cache_and_quota.rs:50` |
| `RUN-097` | 95 | `MUST` | 3 | `crates/gap-core/src/config.rs:3325`, `crates/gap-core/src/transport_mode.rs:1392`, `crates/gap-transport/tests/response_cache_and_quota.rs:110` |
| `RUN-098` | 98 | `MUST` | 2 | `crates/gap-core/src/transport_mode.rs:1392`, `crates/gap-transport/tests/response_cache_and_quota.rs:110` |
| `RUN-099` | 101 | `MUST` | 1 | `crates/gap-transport/tests/response_cache_and_quota.rs:110` |

### `spec/18-lmax-high-throughput.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `RUN-100` | 9 | `MUST` | 7 | `crates/gap-core/src/ring/tests.rs:15`, `crates/gap-core/src/ring/tests.rs:34`, `crates/gap-core/src/ring/tests.rs:84`, `crates/gap-core/src/ring/tests.rs:106` (+3 more) |
| `RUN-101` | 13 | `MUST` | 7 | `crates/gap-core/src/config.rs:3341`, `crates/gap-core/src/ring/tests.rs:34`, `crates/gap-core/src/ring/tests.rs:84`, `crates/gap-core/src/ring/tests.rs:230` (+3 more) |
| `RUN-102` | 17 | `MUST` | 7 | `crates/gap-core/src/ring/tests.rs:106`, `crates/gap-core/src/ring/tests.rs:131`, `crates/gap-core/src/ring/tests.rs:177`, `crates/gap-core/src/ring/tests.rs:207` (+3 more) |
| `RUN-103` | 24 | `MUST` | 2 | `crates/gap-store/src/audit/tests.rs:310`, `crates/gap-store/src/audit/tests.rs:391` |
| `RUN-104` | 27 | `MUST` | 2 | `crates/gap-core/src/ring/tests.rs:272`, `crates/gap-exec/tests/m17_spmc_and_micro_batch.rs:461` |
| `RUN-105` | 30 | `MUST` | 3 | `crates/gap-core/src/config.rs:3341`, `crates/gap-exec/tests/m17_spmc_and_micro_batch.rs:184`, `crates/gap-exec/tests/m17_spmc_and_micro_batch.rs:256` |
| `RUN-106` | 37 | `MUST` | 1 | `crates/gap-server/tests/m17_lmax_e2e.rs:684` |
| `RUN-107` | 40 | `MUST` | 3 | `crates/gap-core/src/config.rs:3341`, `crates/gap-server/tests/m17_lmax_e2e.rs:684`, `crates/gap-transport/src/operation.rs:2638` |
| `RUN-108` | 44 | `MUST` | 3 | `crates/gap-core/src/config.rs:3341`, `crates/gap-server/tests/m17_lmax_e2e.rs:684`, `crates/gap-transport/src/response_cache.rs:1015` |
| `OPS-057` | 52 | `MUST` | 6 | `crates/gap-proto/tests/wire_framing.rs:47`, `crates/gap-proto/tests/wire_framing.rs:59`, `crates/gap-proto/tests/wire_framing.rs:141`, `crates/gap-proto/tests/wire_framing.rs:171` (+2 more) |
| `OPS-058` | 56 | `MUST` | 4 | `crates/gap-cli/src/commands/tests_ops053.rs:576`, `crates/gap-ngc-sdk/tests/transports.rs:2354`, `crates/gap-server/tests/m17_lmax_e2e.rs:684`, `crates/gap-transport/src/local_ipc/tests.rs:661` |
| `OPS-059` | 59 | `MUST` | 3 | `crates/gap-cli/src/commands/tests_ops053.rs:576`, `crates/gap-core/src/config.rs:3341`, `crates/gap-server/tests/m17_lmax_e2e.rs:278` |
| `OPS-060` | 63 | `MUST` | 3 | `crates/gap-net/tests/m17_listener_and_binary_lan.rs:162`, `crates/gap-net/tests/m17_listener_and_binary_lan.rs:303`, `crates/gap-server/tests/m17_lmax_e2e.rs:278` |
| `OPS-061` | 67 | `MUST` | 1 | `crates/gap-server/tests/m17_lmax_e2e.rs:840` |
| `FED-028` | 70 | `MUST` | 4 | `crates/gap-net/tests/m17_listener_and_binary_lan.rs:227`, `crates/gap-net/tests/m17_listener_and_binary_lan.rs:303`, `crates/gap-net/tests/m17_listener_and_binary_lan.rs:578`, `crates/gap-server/tests/m17_lmax_e2e.rs:390` |
| `FED-029` | 73 | `MUST` | 8 | `crates/gap-net/tests/m17_listener_and_binary_lan.rs:303`, `crates/gap-net/tests/m17_listener_and_binary_lan.rs:578`, `crates/gap-ngc-sdk/tests/transports.rs:2354`, `crates/gap-proto/tests/wire_framing.rs:59` (+4 more) |

### `spec/19-computer-use.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `CUA-001` | 9 | `MUST` | 5 | `adapters/gap-ngc-browser/tests/browser_connector.rs:289`, `adapters/gap-ngc-browser/tests/browser_connector.rs:860`, `adapters/gap-ngc-computer/tests/computer_connector.rs:233`, `crates/gap-server/tests/m19_computer_use.rs:38` (+1 more) |
| `CUA-002` | 13 | `MUST` | 8 | `adapters/gap-ngc-browser/tests/browser_connector.rs:290`, `adapters/gap-ngc-browser/tests/browser_connector.rs:377`, `adapters/gap-ngc-browser/tests/browser_connector.rs:1026`, `adapters/gap-ngc-computer/tests/computer_connector.rs:233` (+4 more) |
| `CUA-003` | 17 | `MUST` | 6 | `adapters/gap-ngc-browser/tests/browser_connector.rs:338`, `adapters/gap-ngc-browser/tests/browser_connector.rs:845`, `adapters/gap-ngc-browser/tests/browser_connector.rs:859`, `adapters/gap-ngc-browser/tests/browser_connector.rs:1027` (+2 more) |
| `CUA-004` | 21 | `MUST` | 2 | `adapters/gap-ngc-browser/tests/browser_connector.rs:446`, `adapters/gap-ngc-browser/tests/browser_connector.rs:1028` |
| `CUA-005` | 29 | `MUST` | 7 | `adapters/gap-ngc-browser/tests/browser_connector.rs:376`, `adapters/gap-ngc-browser/tests/browser_connector.rs:1029`, `adapters/gap-ngc-computer/tests/computer_connector.rs:423`, `adapters/gap-ngc-computer/tests/computer_connector.rs:589` (+3 more) |
| `CUA-006` | 33 | `MUST` | 5 | `adapters/gap-ngc-browser/tests/browser_connector.rs:538`, `adapters/gap-ngc-browser/tests/browser_connector.rs:1030`, `adapters/gap-ngc-computer/tests/computer_connector.rs:589`, `adapters/gap-ngc-computer/tests/computer_connector.rs:709` (+1 more) |
| `CUA-007` | 37 | `MUST` | 5 | `adapters/gap-ngc-browser/tests/browser_connector.rs:611`, `adapters/gap-ngc-computer/tests/computer_connector.rs:849`, `crates/gap-core/src/config/branches.rs:1916`, `crates/gap-server/tests/m19_computer_use.rs:38` (+1 more) |
| `CUA-008` | 45 | `MUST` | 4 | `adapters/gap-ngc-computer/tests/computer_connector.rs:280`, `adapters/gap-ngc-computer/tests/computer_connector.rs:1094`, `crates/gap-core/src/config/branches.rs:1916`, `crates/gap-server/tests/m19_computer_use.rs:38` |
| `CUA-009` | 50 | `MUST` | 2 | `adapters/gap-ngc-computer/tests/computer_connector.rs:363`, `adapters/gap-ngc-computer/tests/computer_connector.rs:1094` |
| `CUA-010` | 53 | `MUST` | 4 | `adapters/gap-ngc-browser/tests/browser_connector.rs:665`, `adapters/gap-ngc-computer/tests/computer_connector.rs:941`, `adapters/gap-ngc-computer/tests/computer_connector.rs:1094`, `crates/gap-core/src/config/branches.rs:1916` |
| `CUA-011` | 56 | `MUST` | 1 | `crates/gap-server/tests/m19_computer_use.rs:123` |
| `CUA-016` | 60 | `MUST` | 1 | `crates/gap-cli/tests/cli.rs:1487` |
| `CUA-012` | 67 | non-MUST | 2 | `adapters/gap-ngc-browser/tests/browser_connector.rs:721`, `adapters/gap-ngc-computer/tests/computer_connector.rs:999` |
| `CUA-013` | 70 | non-MUST | 3 | `adapters/gap-ngc-browser/tests/browser_connector.rs:778`, `adapters/gap-ngc-computer/tests/computer_connector.rs:423`, `crates/gap-server/tests/m19_computer_use.rs:308` |
| `CUA-014` | 73 | non-MUST | 6 | `adapters/gap-ngc-browser/tests/browser_connector.rs:612`, `adapters/gap-ngc-browser/tests/browser_connector.rs:779`, `adapters/gap-ngc-computer/tests/computer_connector.rs:423`, `adapters/gap-ngc-computer/tests/computer_connector.rs:849` (+2 more) |
| `CUA-015` | 76 | non-MUST | 1 | `crates/gap-route/src/groups/mod.rs:1419` |

### `spec/20-adaptive-engine.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `OPT-001` | 9 | `MUST` | 10 | `crates/gap-core/tests/m21_core.rs:21`, `crates/gap-core/tests/m21_core.rs:115`, `crates/gap-core/tests/m21_core.rs:177`, `crates/gap-core/tests/m21_core.rs:272` (+6 more) |
| `OPT-002` | 13 | `MUST` | 5 | `crates/gap-core/tests/m21_core.rs:21`, `crates/gap-core/tests/m21_core.rs:177`, `crates/gap-exec/src/join/bloom_semi_join.rs:533`, `crates/gap-exec/src/join/bloom_semi_join.rs:655` (+1 more) |
| `OPT-003` | 17 | `MUST` | 5 | `crates/gap-core/tests/m21_core.rs:115`, `crates/gap-core/tests/m21_core.rs:177`, `crates/gap-exec/src/join/bloom_semi_join.rs:613`, `crates/gap-server/tests/m21_adaptive_engine.rs:152` (+1 more) |
| `OPT-004` | 21 | `MUST` | 2 | `crates/gap-core/tests/m21_core.rs:192`, `crates/gap-server/tests/m21_adaptive_engine.rs:152` |
| `OPT-005` | 25 | `MUST` | 2 | `crates/gap-core/tests/m21_core.rs:235`, `crates/gap-server/tests/m21_adaptive_engine.rs:152` |
| `OPT-006` | 32 | `MUST` | 5 | `crates/gap-cli/src/commands/doctor_full.rs:2828`, `crates/gap-cli/tests/cli.rs:1548`, `crates/gap-core/tests/m21_core.rs:329`, `crates/gap-exec/src/join/bloom_semi_join.rs:702` (+1 more) |
| `OPT-007` | 36 | `MUST` | 6 | `crates/gap-cli/src/commands/doctor_full.rs:2828`, `crates/gap-cli/tests/cli.rs:1548`, `crates/gap-core/tests/m21_core.rs:482`, `crates/gap-core/tests/m21_core.rs:553` (+2 more) |
| `OPT-008` | 44 | `MUST` | 5 | `crates/gap-sec/src/vault/tests.rs:745`, `crates/gap-sec/src/vault/tests.rs:854`, `crates/gap-sec/src/vault/tests.rs:933`, `crates/gap-sec/src/vault/tests.rs:1058` (+1 more) |
| `OPT-009` | 47 | `MUST` | 8 | `crates/gap-sec/src/authz/engine.rs:1081`, `crates/gap-sec/src/authz/engine.rs:1227`, `crates/gap-sec/src/authz/tests.rs:1259`, `crates/gap-sec/src/authz/tests.rs:1390` (+4 more) |
| `OPT-010` | 50 | `MUST` | 6 | `crates/gap-index/src/lib.rs:3207`, `crates/gap-index/src/lib.rs:3364`, `crates/gap-index/src/lib.rs:3468`, `crates/gap-index/src/quantize.rs:883` (+2 more) |
| `OPT-011` | 53 | `MUST` | 2 | `crates/gap-server/tests/m21_adaptive_engine.rs:495`, `crates/gap-snapshot/src/symbol_table.rs:294` |
| `OPT-012` | 56 | `MUST` | 12 | `crates/gap-core/tests/m21_core.rs:272`, `crates/gap-exec/src/join/bloom_semi_join.rs:533`, `crates/gap-exec/src/join/bloom_semi_join.rs:613`, `crates/gap-exec/src/join/bloom_semi_join.rs:655` (+8 more) |
| `OPT-016` | 60 | `MUST` | 3 | `crates/gap-cli/src/commands/doctor_full.rs:2828`, `crates/gap-cli/tests/cli.rs:1548`, `crates/gap-server/tests/m21_adaptive_engine.rs:196` |
| `OPT-013` | 68 | non-MUST | 3 | `crates/gap-exec/src/columnar/mod.rs:1039`, `crates/gap-exec/src/columnar/mod.rs:1121`, `crates/gap-server/tests/m21_adaptive_engine.rs:558` |
| `OPT-014` | 71 | non-MUST | 2 | `crates/gap-core/tests/m21_core.rs:329`, `crates/gap-server/tests/m21_adaptive_engine.rs:196` |
| `OPT-015` | 74 | non-MUST | 1 | `crates/gap-server/tests/m21_adaptive_engine.rs:196` |

### `spec/21-agent-profiles.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `PROF-001` | 9 | `MUST` | 4 | `adapters/gap-a2a/tests/profiles_and_media.rs:237`, `crates/gap-cli/src/commands/doctor_full.rs:2893`, `crates/gap-core/src/config/branches.rs:2422`, `crates/gap-server/tests/m22_wiring.rs:484` |
| `PROF-002` | 13 | `MUST` | 4 | `adapters/gap-a2a/tests/profiles_and_media.rs:237`, `adapters/gap-a2a/tests/profiles_and_media.rs:347`, `crates/gap-core/src/config/branches.rs:2422`, `crates/gap-server/tests/m22_wiring.rs:484` |
| `PROF-003` | 17 | `MUST` | 3 | `adapters/gap-a2a/tests/profiles_and_media.rs:237`, `crates/gap-route/src/profile_routing.rs:181`, `crates/gap-server/tests/m22_wiring.rs:484` |
| `PROF-004` | 21 | `MUST` | 5 | `adapters/gap-a2a/tests/profiles_and_media.rs:427`, `crates/gap-balance/src/calibration.rs:211`, `crates/gap-balance/src/calibration.rs:252`, `crates/gap-route/src/profile_routing.rs:181` (+1 more) |
| `PROF-005` | 29 | `MUST` | 7 | `adapters/gap-a2a/tests/profiles_and_media.rs:427`, `adapters/gap-a2a/tests/profiles_and_media.rs:842`, `crates/gap-cli/src/commands/doctor_full.rs:2893`, `crates/gap-core/src/config.rs:3627` (+3 more) |
| `PROF-006` | 33 | `MUST` | 5 | `adapters/gap-a2a/tests/profiles_and_media.rs:427`, `adapters/gap-a2a/tests/profiles_and_media.rs:842`, `crates/gap-cli/src/commands/doctor_full.rs:2893`, `crates/gap-core/src/config/branches.rs:2422` (+1 more) |
| `PROF-007` | 37 | `MUST` | 3 | `adapters/gap-a2a/tests/profiles_and_media.rs:427`, `adapters/gap-a2a/tests/profiles_and_media.rs:842`, `crates/gap-server/tests/m22_wiring.rs:623` |
| `PROF-008` | 41 | `MUST` | 2 | `adapters/gap-a2a/tests/profiles_and_media.rs:427`, `adapters/gap-a2a/tests/profiles_and_media.rs:842` |

### `spec/22-knowledge-graph.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `KGR-001` | 9 | `MUST` | 4 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:113`, `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:222`, `crates/gap-core/src/config/branches.rs:2422`, `crates/gap-server/tests/m22_wiring.rs:274` |
| `KGR-002` | 13 | `MUST` | 6 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:276`, `crates/gap-cli/src/commands/doctor_full.rs:2893`, `crates/gap-core/src/config/branches.rs:2422`, `crates/gap-index/src/tree.rs:1259` (+2 more) |
| `KGR-003` | 17 | `MUST` | 2 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:432`, `crates/gap-index/src/tree.rs:1483` |
| `KGR-004` | 21 | `MUST` | 3 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:276`, `crates/gap-index/src/tree.rs:1259`, `crates/gap-index/src/tree.rs:1483` |
| `KGR-005` | 24 | `MUST` | 1 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:432` |
| `KGR-006` | 27 | `MUST` | 1 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:503` |
| `KGR-007` | 30 | `MUST` | 3 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:276`, `crates/gap-index/src/tree.rs:1259`, `crates/gap-index/src/tree.rs:1449` |
| `KGR-008` | 33 | `MUST` | 1 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:523` |
| `KGR-009` | 36 | `MUST` | 1 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:523` |
| `KGR-010` | 39 | `MUST` | 4 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:600`, `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:730`, `crates/gap-cli/src/commands/doctor_full.rs:2893`, `crates/gap-core/src/config/branches.rs:2422` |
| `KGR-011` | 42 | `MUST` | 1 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:276` |
| `KGR-012` | 45 | `MUST` | 1 | `adapters/gap-ngc-code/tests/kgr_ast_vectorless.rs:503` |
| `KGR-013` | 48 | `MUST` | 1 | `adapters/gap-ngc-code/tests/m23_grammars_wasm.rs:30` |
| `KGR-014` | 52 | `MUST` | 4 | `adapters/gap-ngc-code/tests/m23_grammars_wasm.rs:83`, `adapters/gap-ngc-code/tests/m23_grammars_wasm.rs:103`, `crates/gap-core/src/config/branches.rs:2536`, `crates/gap-server/tests/m23_wiring.rs:238` |
| `KGR-015` | 56 | `MUST` | 5 | `adapters/gap-ngc-code/tests/m23_grammars_wasm.rs:83`, `adapters/gap-ngc-code/tests/m23_grammars_wasm.rs:103`, `crates/gap-cli/src/commands/doctor_full.rs:3075`, `crates/gap-core/src/config/branches.rs:2536` (+1 more) |
| `KGR-016` | 60 | `MUST` | 2 | `adapters/gap-ngc-code/tests/m23_grammars_wasm.rs:83`, `adapters/gap-ngc-code/tests/m23_grammars_wasm.rs:103` |
| `LSP-001` | 67 | `MUST` | 4 | `adapters/gap-ngc-lsp/tests/lsp_bridge.rs:725`, `crates/gap-cli/src/commands/doctor_full.rs:2893`, `crates/gap-core/src/config/branches.rs:2422`, `crates/gap-server/tests/m22_wiring.rs:274` |
| `LSP-002` | 70 | `MUST` | 1 | `adapters/gap-ngc-lsp/tests/lsp_bridge.rs:766` |
| `LSP-003` | 73 | `MUST` | 3 | `adapters/gap-ngc-lsp/tests/lsp_bridge.rs:824`, `crates/gap-cli/src/commands/doctor_full.rs:2893`, `crates/gap-core/src/config/branches.rs:2422` |
| `LSP-004` | 76 | `MUST` | 1 | `adapters/gap-ngc-lsp/tests/lsp_bridge.rs:920` |
| `LSP-005` | 79 | `MUST` | 1 | `adapters/gap-ngc-lsp/tests/lsp_bridge.rs:1002` |
| `LSP-006` | 82 | `MUST` | 1 | `adapters/gap-ngc-lsp/tests/lsp_bridge.rs:1084` |
| `LSP-007` | 85 | `MUST` | 2 | `adapters/gap-ngc-lsp/tests/lsp_bridge.rs:1267`, `adapters/gap-ngc-lsp/tests/lsp_bridge.rs:1682` |
| `LSP-008` | 88 | `MUST` | 1 | `adapters/gap-ngc-lsp/tests/lsp_bridge.rs:1958` |
| `DOC-001` | 95 | `MUST` | 3 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:243`, `crates/gap-core/src/config/branches.rs:2422`, `crates/gap-server/tests/m22_wiring.rs:274` |
| `DOC-002` | 98 | `MUST` | 2 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:243`, `crates/gap-core/src/config/branches.rs:2422` |
| `DOC-003` | 101 | `MUST` | 1 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:350` |
| `DOC-004` | 104 | `MUST` | 1 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:568` |
| `DOC-005` | 108 | `MUST` | 5 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:644`, `adapters/gap-ngc-docs/tests/docs_adapter.rs:928`, `adapters/gap-ngc-docs/tests/docs_adapter.rs:1965`, `crates/gap-cli/src/commands/doctor_full.rs:2893` (+1 more) |
| `DOC-006` | 112 | `MUST` | 4 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:644`, `adapters/gap-ngc-docs/tests/docs_adapter.rs:1110`, `adapters/gap-ngc-docs/tests/docs_adapter.rs:1409`, `adapters/gap-ngc-docs/tests/docs_adapter.rs:1759` |
| `DOC-007` | 115 | `MUST` | 2 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:644`, `crates/gap-core/src/config/branches.rs:2422` |
| `DOC-008` | 118 | `MUST` | 5 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:350`, `adapters/gap-ngc-docs/tests/docs_adapter.rs:1409`, `adapters/gap-ngc-docs/tests/docs_adapter.rs:1656`, `crates/gap-cli/src/commands/doctor_full.rs:2893` (+1 more) |
| `DOC-009` | 121 | `MUST` | 3 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:1110`, `adapters/gap-ngc-docs/tests/docs_adapter.rs:1409`, `adapters/gap-ngc-docs/tests/docs_adapter.rs:1940` |
| `DOC-010` | 124 | `MUST` | 2 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:350`, `adapters/gap-ngc-docs/tests/docs_adapter.rs:568` |
| `DOC-011` | 127 | `MUST` | 1 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:1110` |
| `DOC-012` | 130 | `MUST` | 1 | `adapters/gap-ngc-docs/tests/docs_adapter.rs:1309` |
| `DOC-013` | 133 | `MUST` | 5 | `adapters/gap-ngc-docs/tests/uno_live_bridge.rs:166`, `adapters/gap-ngc-docs/tests/uno_live_bridge.rs:325`, `crates/gap-cli/src/commands/doctor_full.rs:3075`, `crates/gap-core/src/config/branches.rs:2536` (+1 more) |
| `DOC-014` | 137 | `MUST` | 3 | `adapters/gap-ngc-docs/tests/uno_live_bridge.rs:166`, `adapters/gap-ngc-docs/tests/uno_live_bridge.rs:325`, `crates/gap-server/tests/m23_wiring.rs:238` |
| `DOC-015` | 140 | `MUST` | 3 | `adapters/gap-ngc-docs/tests/uno_live_bridge.rs:166`, `adapters/gap-ngc-docs/tests/uno_live_bridge.rs:442`, `crates/gap-server/tests/m23_wiring.rs:238` |
| `DOC-016` | 143 | `MUST` | 1 | `adapters/gap-ngc-docs/tests/uno_live_bridge.rs:325` |

### `spec/23-media-artifacts.md`

| ID | Spec Line | Obligation | Markers | Primary Verification Locations |
|---|---:|---|---:|---|
| `MED-001` | 9 | `MUST` | 3 | `adapters/gap-ngc-media/tests/media_adapter.rs:304`, `crates/gap-core/src/artifact.rs:399`, `crates/gap-core/src/artifact.rs:436` |
| `MED-002` | 13 | `MUST` | 3 | `adapters/gap-a2a/tests/profiles_and_media.rs:927`, `adapters/gap-ngc-media/tests/media_adapter.rs:385`, `crates/gap-core/src/artifact.rs:399` |
| `MED-003` | 17 | `MUST` | 2 | `adapters/gap-ngc-media/tests/media_adapter.rs:430`, `adapters/gap-ngc-media/tests/media_adapter.rs:1662` |
| `MED-004` | 24 | `MUST` | 5 | `adapters/gap-ngc-media/tests/media_adapter.rs:697`, `adapters/gap-ngc-media/tests/media_adapter.rs:1091`, `adapters/gap-ngc-media/tests/media_adapter.rs:1240`, `adapters/gap-ngc-media/tests/media_adapter.rs:1388` (+1 more) |
| `MED-005` | 28 | `MUST` | 7 | `adapters/gap-ngc-media/tests/media_adapter.rs:530`, `adapters/gap-ngc-media/tests/media_adapter.rs:697`, `adapters/gap-ngc-media/tests/media_adapter.rs:1208`, `adapters/gap-ngc-media/tests/media_adapter.rs:1388` (+3 more) |
| `MED-006` | 32 | `MUST` | 3 | `adapters/gap-ngc-media/tests/media_adapter.rs:697`, `crates/gap-core/src/config/branches.rs:2422`, `crates/gap-server/tests/m22_wiring.rs:274` |
| `MED-007` | 39 | `MUST` | 4 | `adapters/gap-ngc-media/tests/media_adapter.rs:697`, `adapters/gap-ngc-media/tests/media_adapter.rs:1091`, `adapters/gap-ngc-media/tests/media_adapter.rs:1240`, `crates/gap-cli/src/commands/doctor_full.rs:2893` |
| `MED-008` | 43 | `MUST` | 2 | `adapters/gap-ngc-media/tests/media_adapter.rs:466`, `adapters/gap-ngc-media/tests/media_adapter.rs:697` |
| `MED-009` | 51 | `MUST` | 5 | `adapters/gap-ngc-media/tests/media_providers.rs:182`, `crates/gap-cli/src/commands/doctor_full.rs:3075`, `crates/gap-core/src/config/branches.rs:2536`, `crates/gap-server/tests/m23_wiring.rs:238` (+1 more) |
| `MED-010` | 54 | `MUST` | 4 | `adapters/gap-ngc-media/tests/media_providers.rs:182`, `crates/gap-core/src/config/branches.rs:2536`, `crates/gap-server/tests/m23_wiring.rs:238`, `crates/gap-server/tests/m23_wiring.rs:545` |
| `MED-011` | 57 | `MUST` | 3 | `adapters/gap-ngc-media/tests/media_providers.rs:182`, `adapters/gap-ngc-media/tests/media_providers.rs:284`, `crates/gap-server/tests/m23_wiring.rs:238` |
| `MED-012` | 60 | `MUST` | 1 | `adapters/gap-ngc-media/tests/media_providers.rs:182` |
| `MED-013` | 63 | `MUST` | 3 | `adapters/gap-ngc-media/tests/media_providers.rs:182`, `adapters/gap-ngc-media/tests/media_providers.rs:284`, `crates/gap-server/tests/m23_wiring.rs:238` |
| `MED-014` | 66 | `MUST` | 2 | `adapters/gap-ngc-media/tests/media_providers.rs:182`, `adapters/gap-ngc-media/tests/media_providers.rs:284` |
