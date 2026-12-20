//! Black-box M9 conformance tests for GraphQL Ecosystem v2, Fed v2 / Prisma PSL,
//! Hasura v3 OpenDD / NDC v0.2, guarded OLAP (`@format(as: COLUMNAR)` + `GAP_PARTITION_KEY_REQUIRED`),
//! and BSL-free SurrealDB 3.x HTTP `/sql` (`WP-M9-10`, `GQL-073`, `GQLX-*`, `NDC-*`, `DATA-*`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::StreamExt;
use gap_conformance::driver::ConformanceDriver;
use gap_conformance::fixture::{FixtureExecution, load_fixtures_dir};
use gap_conformance::matcher::ObservedResponse;
use gap_conformance::offline::{OfflineDriver, group_by_schema};
use gap_core::error::{ErrorCode, GapError, NgcErrorCode};
use gap_exec::columnar::{ColumnarTable, apply_columnar_to_json};
use gap_ingest::{
    ExtractLimits, PrismaExtractOptions, extract_prisma_from_str, import_apollo_supergraph_sdl,
};
use gap_ngc_graphql::{
    BatchStrategy, GraphqlConfig, GraphqlConnector, GraphqlHttpRequest, GraphqlTransport,
    GraphqlWireResponse, UpstreamSchemaSource,
};
use gap_ngc_ndc::{
    NdcCapabilities, NdcCapabilitiesResponse, NdcCollectionInfo, NdcComparisonOperatorDefinition,
    NdcConfig, NdcConnector, NdcExplainResponse, NdcMutationCapabilities,
    NdcMutationOperationResult, NdcMutationRequest, NdcMutationResponse, NdcObjectField,
    NdcObjectType, NdcProcedureInfo, NdcQueryCapabilities, NdcQueryRequest, NdcRowSet,
    NdcScalarType, NdcSchemaResponse, NdcTransport, NdcType, NdcTypeRepresentation,
    compile_foreach_batch, compile_single_query,
};
use gap_ngc_olap::{
    MockOlapTransport, OlapColumnSpec, OlapConfig, OlapConnector, OlapScalarType, OlapTableSpec,
    compile_read_query, enforce_unconditional_sql_ban,
};
use gap_ngc_sdk::connector::{CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::foreach::ForeachCollector;
use gap_ngc_surreal::{
    MockSurrealTransport, SurrealConfig, SurrealConnector, SurrealFieldType, SurrealSchema,
    SurrealTable,
};
use gap_proto::ngc::v1::{
    ApprovalProof, CallContext, DescribeRequest, MutateRequest, Protocol, QueryRequest,
    QueryResponse, Selection, SelectionField, VariableSet, query_response,
};
use gap_sec::crypto::{Ed25519SigningKey, base64url_encode, blake3_hash, hex_encode};
use gap_sec::vault::Redactor;
use http::StatusCode;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

fn scope_for(tenant: &str) -> CallScope {
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope.tenant_id = tenant.to_owned();
    scope.request_id = "conformance-m9-req".to_owned();
    scope
}

fn json_struct(v: &Value) -> prost_types::Struct {
    json_map_to_prost_struct(v.as_object().expect("json object"))
}

async fn run_fixture_dir_offline(
    rel_dir: &str,
    min_fixtures: usize,
) -> Vec<(String, ObservedResponse)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_dir);
    let fixtures = load_fixtures_dir(&dir).expect("fixtures load cleanly");
    assert!(
        fixtures.len() >= min_fixtures,
        "expected >= {min_fixtures} fixtures in `{rel_dir}`, found {}",
        fixtures.len()
    );
    let groups = group_by_schema(&dir, &fixtures).expect("schema group loads");
    let mut observed_all = Vec::new();
    for group in groups.values() {
        let mut principals = BTreeSet::new();
        for f in &group.fixtures {
            if let Some(p) = &f.principal {
                principals.insert(p.clone());
            }
        }
        let driver =
            OfflineDriver::new(&group.name, &group.sdl, &principals).expect("OfflineDriver builds");
        for fixture in &group.fixtures {
            let bearer = fixture
                .principal
                .as_ref()
                .and_then(|p| driver.principal_tokens().get(p));
            match &fixture.execution {
                FixtureExecution::Single { request, expect } => {
                    let obs = driver
                        .execute_for_fixture(fixture, request, bearer)
                        .await
                        .expect("single step executes");
                    assert!(
                        obs.matches(expect).is_ok(),
                        "fixture `{}` mismatch: {:?} (data={}, errors={:?})",
                        fixture.relative_path,
                        obs.matches(expect).err(),
                        obs.data,
                        obs.errors,
                    );
                    observed_all.push((fixture.relative_path.clone(), obs));
                }
                FixtureExecution::Steps(steps) => {
                    for (idx, step) in steps.iter().enumerate() {
                        let obs = driver
                            .execute_for_fixture(fixture, &step.request, bearer)
                            .await
                            .expect("step executes");
                        assert!(
                            obs.matches(&step.expect).is_ok(),
                            "fixture `{}` step {idx} mismatch: {:?} (data={}, errors={:?})",
                            fixture.relative_path,
                            obs.matches(&step.expect).err(),
                            obs.data,
                            obs.errors,
                        );
                        observed_all.push((format!("{}#{idx}", fixture.relative_path), obs));
                    }
                }
            }
        }
    }
    observed_all
}

// spec: GQL-073, GQLX-001, GQLX-004, GQLX-009, NDC-002, NDC-003
#[tokio::test]
async fn conformance_m9_graphql_ecosystem_json_corpus_passes() {
    let results = run_fixture_dir_offline("../../conformance/graphql_ecosystem", 3).await;
    let first = results
        .iter()
        .find(|(k, _)| k.starts_with("01_columnar_and_subscription_gate.json#0"))
        .expect("columnar step recorded");
    let step_fetch = &first.1.data["stepFetch"];
    assert!(
        step_fetch["columns"].is_array() && step_fetch["rows"].is_array(),
        "expected COLUMNAR table object on stepFetch, got: {step_fetch}"
    );
}

// spec: DATA-001, DATA-002, DATA-003, DATA-006, DATA-009, DATA-010, GQL-073
#[tokio::test]
async fn conformance_m9_data_adapters_json_corpus_passes() {
    let results = run_fixture_dir_offline("../../conformance/data_adapters", 3).await;
    let olap_col = results
        .iter()
        .find(|(k, _)| k == "01_olap_columnar_and_partition_gate.json")
        .expect("olap columnar fixture recorded");
    assert!(olap_col.1.data["stepFetch"]["columns"].is_array());
}

// spec: GQLX-003, INV-18
#[tokio::test]
async fn conformance_m9_graphql_v2_hasura_in_batch_collapses_n_plus_one() {
    #[derive(Clone, Default)]
    struct MockGqlTransport {
        calls: Arc<AtomicUsize>,
    }

    impl GraphqlTransport for MockGqlTransport {
        async fn post(&self, req: GraphqlHttpRequest) -> NgcResult<GraphqlWireResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let ids = req
                .variables
                .get("ids")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let rows: Vec<Value> = ids
                .into_iter()
                .map(|id| json!({ "id": id, "name": format!("User-{id}") }))
                .collect();
            Ok(GraphqlWireResponse {
                status: StatusCode::OK,
                is_graphql_body: true,
                data: Some(json!({ "users": rows })),
                errors: Vec::new(),
            })
        }
    }

    let sdl = r#"
        type User { id: ID! name: String! }
        input UserBoolExp { id: StringCmpExp }
        input StringCmpExp { _eq: String _in: [String!] }
        type Query {
            users(where: UserBoolExp): [User!]!
        }
    "#;
    let transport = MockGqlTransport::default();
    let calls_ref = Arc::clone(&transport.calls);
    let cfg = GraphqlConfig {
        connector_id: "hasura".to_owned(),
        branch_namespace: "hasura".to_owned(),
        endpoint: "https://hasura.example.com/v1/graphql".to_owned(),
        schema_source: UpstreamSchemaSource::Sdl(sdl.to_owned()),
        batch_strategy: BatchStrategy::HasuraInFilter {
            query_field: "users".to_owned(),
            filter_arg: "where".to_owned(),
            key_field: "id".to_owned(),
            max_batch_size: 32,
        },
        prefer_federation_entities: false,
        read_only: true,
        ..GraphqlConfig::default()
    };
    let conn = GraphqlConnector::with_transport(cfg, transport)
        .await
        .expect("GraphqlConnector builds with mock transport");

    let vars: Vec<VariableSet> = (0..12_u32)
        .map(|i| VariableSet {
            index: i,
            values: Some(json_struct(&json!({ "id": format!("u-{i}") }))),
        })
        .collect();
    let stream = conn
        .query(
            QueryRequest {
                operation: "users".to_owned(),
                selection: Some(Selection {
                    fields: vec![
                        SelectionField {
                            name: "id".to_owned(),
                            ..SelectionField::default()
                        },
                        SelectionField {
                            name: "name".to_owned(),
                            ..SelectionField::default()
                        },
                    ],
                }),
                foreach: vars,
                ..QueryRequest::default()
            },
            scope_for("acme"),
        )
        .await
        .expect("foreach query succeeds");
    let items: Vec<_> = stream.collect().await;
    assert!(items.iter().any(|it| matches!(
        it,
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Rows(_)),
            ..
        })
    )));
    assert_eq!(
        calls_ref.load(Ordering::SeqCst),
        1,
        "HasuraInFilter foreach MUST coalesce 12 slots into 1 upstream GraphQL POST (INV-18)"
    );
}

// spec: GQLX-004, GQLX-005
#[test]
fn conformance_m9_fed_v2_supergraph_and_prisma_psl_extract_join_and_table_metadata() {
    let supergraph = r#"
        schema @link(url: "https://specs.apollo.dev/federation/v2.3", import: ["@key", "@join__field", "@join__type"]) {
          query: Query
        }
        enum join__Graph {
          ACCOUNTS @join__graph(name: "accounts", url: "https://accounts.example.com/graphql")
          ORDERS @join__graph(name: "orders", url: "https://orders.example.com/graphql")
        }
        type User @join__type(graph: ACCOUNTS, key: "id") @join__type(graph: ORDERS, key: "id") {
          id: ID!
          email: String! @join__field(graph: ACCOUNTS)
          recentOrders: [Order!]! @join__field(graph: ORDERS)
        }
        type Order @join__type(graph: ORDERS, key: "id") {
          id: ID!
        }
        type Query {
          users: [User!]! @join__field(graph: ACCOUNTS)
        }
    "#;
    let imported = import_apollo_supergraph_sdl(supergraph, &ExtractLimits::default())
        .expect("supergraph imports");
    assert!(
        imported
            .cross_subgraph_joins
            .iter()
            .any(|j| j.entity_type == "User" && j.key_fields == vec!["id"]),
        "expected cross-subgraph @key(id) join on User"
    );

    let prisma = r#"
        datasource db { provider = "postgresql" url = env("DATABASE_URL") }
        model OrderItem {
          id       String @id @default(cuid())
          orderId  String @map("order_id")
          sku      String
          @@map("order_items")
        }
    "#;
    let extracted = extract_prisma_from_str(
        "schema.prisma",
        prisma,
        &ExtractLimits::default(),
        &PrismaExtractOptions::default(),
    )
    .expect("prisma PSL extracts");
    assert!(
        extracted
            .tables
            .iter()
            .any(|t| t.table_name == "order_items"),
        "expected @@map(\"order_items\") SQL table metadata"
    );
}

struct MockNdc {
    redactor: Arc<Redactor>,
    query_calls: AtomicUsize,
}

impl NdcTransport for MockNdc {
    fn redactor(&self) -> &Arc<Redactor> {
        &self.redactor
    }

    fn endpoint_hint(&self) -> &str {
        "https://ndc.example.internal"
    }

    async fn get_capabilities(&self, _scope: &CallScope) -> NgcResult<NdcCapabilitiesResponse> {
        Ok(sample_ndc_caps())
    }

    async fn get_schema(&self, _scope: &CallScope) -> NgcResult<NdcSchemaResponse> {
        Ok(sample_ndc_schema())
    }

    async fn post_query(
        &self,
        payload: &NdcQueryRequest,
        _scope: &CallScope,
    ) -> NgcResult<Vec<NdcRowSet>> {
        self.query_calls.fetch_add(1, Ordering::SeqCst);
        let count = payload.variables.as_ref().map_or(1, Vec::len);
        Ok((0..count)
            .map(|i| {
                let mut row = Map::new();
                row.insert("id".to_owned(), json!(i + 1));
                row.insert("tenant_id".to_owned(), json!("acme"));
                NdcRowSet {
                    rows: Some(vec![row]),
                    aggregates: None,
                }
            })
            .collect())
    }

    async fn post_mutation(
        &self,
        payload: &NdcMutationRequest,
        _scope: &CallScope,
    ) -> NgcResult<NdcMutationResponse> {
        Ok(NdcMutationResponse {
            operation_results: payload
                .operations
                .iter()
                .map(|_| NdcMutationOperationResult::Procedure {
                    result: json!({ "ok": true }),
                })
                .collect(),
        })
    }

    async fn post_explain(
        &self,
        _payload: &NdcQueryRequest,
        _scope: &CallScope,
    ) -> NgcResult<NdcExplainResponse> {
        Ok(NdcExplainResponse {
            details: BTreeMap::from([("plan".to_owned(), json!("SeqScan"))]),
        })
    }

    async fn health_check(&self, _scope: &CallScope) -> NgcResult<()> {
        Ok(())
    }
}

fn sample_ndc_caps() -> NdcCapabilitiesResponse {
    NdcCapabilitiesResponse {
        version: "0.2.0".to_owned(),
        capabilities: NdcCapabilities {
            query: NdcQueryCapabilities {
                aggregates: None,
                variables: Some(json!({})),
                explain: None,
                exists: None,
                nested_fields: None,
            },
            mutation: Some(NdcMutationCapabilities {
                transactional: Some(json!({})),
                explain: None,
            }),
            relationships: None,
            explain: None,
        },
    }
}

fn sample_ndc_schema() -> NdcSchemaResponse {
    let eq_op = NdcComparisonOperatorDefinition {
        kind: "equal".to_owned(),
        argument_type: None,
    };
    let in_op = NdcComparisonOperatorDefinition {
        kind: "in".to_owned(),
        argument_type: None,
    };
    let scalar_str = NdcScalarType {
        representation: Some(NdcTypeRepresentation {
            kind: "string".to_owned(),
            one_of: Vec::new(),
        }),
        aggregate_functions: BTreeMap::new(),
        comparison_operators: BTreeMap::from([
            ("_eq".to_owned(), eq_op.clone()),
            ("_in".to_owned(), in_op),
        ]),
    };
    let scalar_int = NdcScalarType {
        representation: Some(NdcTypeRepresentation {
            kind: "int64".to_owned(),
            one_of: Vec::new(),
        }),
        aggregate_functions: BTreeMap::new(),
        comparison_operators: BTreeMap::from([("_eq".to_owned(), eq_op)]),
    };
    let fields = BTreeMap::from([
        (
            "id".to_owned(),
            NdcObjectField {
                description: None,
                field_type: NdcType::Named {
                    name: "Int".to_owned(),
                },
                arguments: BTreeMap::new(),
            },
        ),
        (
            "tenant_id".to_owned(),
            NdcObjectField {
                description: None,
                field_type: NdcType::Named {
                    name: "String".to_owned(),
                },
                arguments: BTreeMap::new(),
            },
        ),
    ]);
    let proc_args = BTreeMap::from([(
        "id".to_owned(),
        gap_ngc_ndc::NdcArgumentInfo {
            description: None,
            arg_type: NdcType::Named {
                name: "Int".to_owned(),
            },
        },
    )]);
    NdcSchemaResponse {
        scalar_types: BTreeMap::from([
            ("String".to_owned(), scalar_str),
            ("Int".to_owned(), scalar_int),
        ]),
        object_types: BTreeMap::from([(
            "Order".to_owned(),
            NdcObjectType {
                description: None,
                fields,
                foreign_keys: BTreeMap::new(),
            },
        )]),
        collections: vec![NdcCollectionInfo {
            name: "orders".to_owned(),
            description: None,
            arguments: BTreeMap::new(),
            collection_type: "Order".to_owned(),
            uniqueness_constraints: BTreeMap::new(),
            foreign_keys: BTreeMap::new(),
        }],
        functions: Vec::new(),
        procedures: vec![NdcProcedureInfo {
            name: "approve_order".to_owned(),
            description: None,
            arguments: proc_args,
            result_type: NdcType::Named {
                name: "String".to_owned(),
            },
        }],
    }
}

// spec: NDC-001, NDC-002, NDC-003, NDC-004, NDC-008
#[tokio::test]
async fn conformance_m9_ndc_enforces_tenant_isolation_batches_variables_and_guards_mutations() {
    let cfg = NdcConfig::new("ndc-sales", "https://ndc.example.internal");
    let conn = NdcConnector::with_preloaded_schema(
        cfg.clone(),
        MockNdc {
            redactor: Arc::new(Redactor::new()),
            query_calls: AtomicUsize::new(0),
        },
        sample_ndc_caps(),
        sample_ndc_schema(),
    )
    .expect("NDC connector initializes");

    // Missing tenant_id MUST fail closed (NDC-002, INV-09).
    let mut empty_scope = scope_for("");
    empty_scope.tenant_id = String::new();
    let err = match conn
        .query(
            QueryRequest {
                operation: "ndc-sales.orders".to_owned(),
                ..QueryRequest::default()
            },
            empty_scope,
        )
        .await
    {
        Ok(_) => panic!("empty tenant MUST be rejected"),
        Err(e) => e,
    };
    assert_eq!(err.code, NgcErrorCode::InvalidArgument);

    // Compiled solo + variable batch queries inject tenant predicate and populate `variables[]`.
    let schema = gap_ngc_ndc::build_ndc_schema(&cfg, sample_ndc_caps(), sample_ndc_schema())
        .expect("compiled schema");
    let single = compile_single_query(
        &schema,
        &cfg,
        &QueryRequest {
            operation: "ndc-sales.orders".to_owned(),
            ..QueryRequest::default()
        },
        &Map::new(),
        &scope_for("acme"),
    )
    .expect("single compiled");
    assert!(
        format!("{:?}", single.payload).contains("acme"),
        "compiled NDC query MUST bind mandatory tenant filter"
    );

    let batch_vars: Vec<NgcResult<Map<String, Value>>> = vec![
        Ok([("id".to_owned(), json!(1))].into_iter().collect()),
        Ok([("id".to_owned(), json!(2))].into_iter().collect()),
    ];
    let batch = compile_foreach_batch(
        &schema,
        &cfg,
        "ndc-sales.orders",
        &Map::new(),
        None,
        None,
        &[],
        None,
        &batch_vars,
        &scope_for("acme"),
    )
    .expect("foreach compiles cleanly");
    assert_eq!(batch.payload.variables.as_ref().map(Vec::len), Some(2));
    let _collector = ForeachCollector::new(2);

    // Read-only default rejects Mutate.
    let mut_err = conn
        .mutate(
            MutateRequest {
                operation: "ndc-sales.approve_order".to_owned(),
                arguments: Some(json_struct(&json!({ "id": 1 }))),
                ..MutateRequest::default()
            },
            scope_for("acme"),
        )
        .await
        .expect_err("read-only NDC rejects mutation");
    assert_eq!(mut_err.code, NgcErrorCode::PermissionDenied);
}

fn sample_olap_table() -> OlapTableSpec {
    OlapTableSpec {
        name: "events".to_owned(),
        database: None,
        tenant_column: "tenant_id".to_owned(),
        global_small_lookup: false,
        partition_keys: vec!["event_date".to_owned()],
        columns: vec![
            OlapColumnSpec::new("tenant_id", OlapScalarType::String),
            OlapColumnSpec::new("event_date", OlapScalarType::Date),
            OlapColumnSpec::new("event_id", OlapScalarType::String),
            OlapColumnSpec::new("latency_ms", OlapScalarType::Int64),
        ],
        description: Some("Partitioned telemetry".to_owned()),
    }
}

fn sign_olap_approval(
    sk: &Ed25519SigningKey,
    approval_id: &str,
    operation: &str,
    args: &Value,
    idem_key: &str,
) -> ApprovalProof {
    let args_hash = blake3_hash(&serde_json::to_vec(args).unwrap());
    let args_hex = hex_encode(&args_hash);
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let nanos = 0_i32;
    let mut msg = Vec::new();
    msg.extend_from_slice(b"gap-approval-v1");
    msg.push(0);
    msg.extend_from_slice(approval_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(b"sec-reviewer");
    msg.push(0);
    msg.extend_from_slice(&secs.to_le_bytes());
    msg.extend_from_slice(&nanos.to_le_bytes());
    msg.push(0);
    msg.extend_from_slice(operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(args_hex.as_bytes());
    msg.push(0);
    msg.extend_from_slice(idem_key.as_bytes());
    let sig = sk.sign(&msg).unwrap();
    ApprovalProof {
        approval_id: approval_id.to_owned(),
        decided_by: "sec-reviewer".to_owned(),
        decided_at: Some(prost_types::Timestamp {
            seconds: secs,
            nanos,
        }),
        signature: base64url_encode(&sig),
    }
}

// spec: DATA-001, DATA-002, DATA-003, DATA-005, DATA-006, GQL-073
#[tokio::test]
async fn conformance_m9_olap_enforces_partition_key_sql_ban_opt_in_insert_and_columnar_lossless() {
    // Unconditional destructive SQL ban MUST reject ALTER/UPDATE/DELETE/DROP even when allow_insert=true.
    for raw in [
        "ALTER TABLE events DELETE WHERE event_date = '2026-12-01'",
        "DROP TABLE events",
        "TRUNCATE TABLE events",
        "OPTIMIZE TABLE events FINAL",
    ] {
        let ban =
            enforce_unconditional_sql_ban(raw, true).expect_err("destructive DDL/DML must fail");
        assert_eq!(ban.code, NgcErrorCode::PermissionDenied);
    }

    let cfg = OlapConfig::new(
        "olap-events",
        "https://clickhouse.internal:8443",
        vec![sample_olap_table()],
    );
    assert!(cfg.read_only);

    // Omitting partition key MUST return GAP_PARTITION_KEY_REQUIRED with missing_arguments suggestion.
    let redactor = Arc::new(Redactor::new());
    let mock = MockOlapTransport::new(Vec::new(), Arc::clone(&redactor));
    let conn = OlapConnector::new(cfg.clone(), mock).expect("OLAP connector builds");
    let pk_err = match conn
        .query(
            QueryRequest {
                operation: "olap-events.query_events".to_owned(),
                arguments: Some(json_struct(&json!({ "where": { "event_id": "e1" } }))),
                ..QueryRequest::default()
            },
            scope_for("acme"),
        )
        .await
    {
        Ok(_) => panic!("missing partition key must fail"),
        Err(e) => e,
    };
    let gap_err = GapError::from(pk_err);
    assert_eq!(gap_err.code(), ErrorCode::PartitionKeyRequired);
    assert_eq!(
        gap_err
            .suggestion()
            .and_then(|s| s.missing_arguments.clone()),
        Some(vec!["event_date".to_owned()])
    );

    // Parameterized compile_read_query works when partition key is supplied.
    let compiled = compile_read_query(
        &cfg,
        "events",
        Some(&json!({ "event_date": "2026-12-01" })),
        Some(&["event_id".to_owned(), "latency_ms".to_owned()]),
        Some(50),
        &scope_for("acme"),
    )
    .expect("partitioned read compiles");
    assert!(compiled.sql.contains("tenant_id"));
    assert!(compiled.sql.contains("event_date"));

    // ColumnarTable round-trip and compression savings >= 20% (`GQL-073`, `DATA-005`).
    let rows: Vec<Value> = (0..32)
        .map(|i| {
            json!({
                "event_id": format!("evt-{i:04}"),
                "event_date": "2026-12-01",
                "latency_ms": 10 + (i % 7),
                "service_region": "us-east-1-production-analytics"
            })
        })
        .collect();
    let (table, savings) =
        ColumnarTable::measure_compact_json_savings(&rows).expect("columnar conversion works");
    assert!(
        savings.reduction_ratio >= 0.20,
        "expected >= 20% byte savings on 32 homogeneous rows, got {:.3}",
        savings.reduction_ratio
    );
    assert_eq!(table.to_objects().expect("lossless decode"), rows);

    let mut data_val = Some(json!({ "events": rows }));
    let count = apply_columnar_to_json(&mut data_val, &BTreeSet::from(["events".to_owned()]));
    assert_eq!(count, 1);

    // Opt-in batched append-only INSERT requires read_only=false + allow_append_insert=true + ApprovalProof.
    let sk = Ed25519SigningKey::from_seed([0x33; 32]).expect("signing key");
    let vk = sk.verifying_key().expect("verifying key");
    let mut insert_cfg = cfg;
    insert_cfg.read_only = false;
    insert_cfg.allow_append_insert = true;
    insert_cfg.writable_tables.insert("events".to_owned());
    insert_cfg.max_insert_batch_rows = 2;
    insert_cfg.approval_verifying_key = Some(vk);
    let insert_conn = OlapConnector::new(
        insert_cfg,
        MockOlapTransport::new(Vec::new(), Arc::clone(&redactor)),
    )
    .expect("append insert connector builds");
    let too_many_args = json!({
        "rows": [
            { "event_date": "2026-12-01", "event_id": "a", "latency_ms": 1 },
            { "event_date": "2026-12-01", "event_id": "b", "latency_ms": 2 },
            { "event_date": "2026-12-01", "event_id": "c", "latency_ms": 3 }
        ]
    });
    let cap_err = insert_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-olap-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "olap-events.insert_events".to_owned(),
                arguments: Some(json_struct(&too_many_args)),
                approval: Some(sign_olap_approval(
                    &sk,
                    "apr-1",
                    "olap-events.insert_events",
                    &too_many_args,
                    "idem-olap-1",
                )),
                ..MutateRequest::default()
            },
            scope_for("acme"),
        )
        .await
        .expect_err("exceeding max_insert_batch_rows must fail");
    assert_eq!(cap_err.code, NgcErrorCode::InvalidArgument);
}

// spec: DATA-007, DATA-008, DATA-009, DATA-010, DATA-011
#[tokio::test]
async fn conformance_m9_surreal_enforces_parameterized_foreach_and_tenant_scoping() {
    let mut schema = SurrealSchema::new();
    schema.insert_table(
        SurrealTable::document("person")
            .with_schemafull(true)
            .with_field("name", SurrealFieldType::String, false),
    );
    schema.insert_table(
        SurrealTable::relation("knows")
            .with_schemafull(true)
            .with_in_tables(["person"])
            .with_out_tables(["person"])
            .with_field("weight", SurrealFieldType::Float, true),
    );

    let cfg = SurrealConfig::new("surreal-kg", "https://surreal.internal:8000", "prod", "kg")
        .with_allowed_tables(["person"]);
    let transport = MockSurrealTransport::new().with_info_db(json!({
        "tables": {
            "person": "DEFINE TABLE person TYPE NORMAL SCHEMAFULL PERMISSIONS NONE",
            "knows": "DEFINE TABLE knows TYPE RELATION IN person OUT person ENFORCED SCHEMAFULL PERMISSIONS NONE"
        }
    }));
    transport.push_result(json!([
        { "id": "person:alice", "name": "Alice", "tenant_id": "acme" },
        { "id": "person:bob", "name": "Bob", "tenant_id": "acme" }
    ]));

    let conn = SurrealConnector::new(cfg, transport)
        .expect("SurrealConnector builds")
        .with_schema(schema);
    let desc = conn
        .describe(DescribeRequest::default(), scope_for("acme"))
        .await
        .expect("describe succeeds");
    assert_eq!(desc.description.unwrap().protocol, Protocol::Custom as i32);

    let stream = conn
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                foreach: vec![
                    VariableSet {
                        index: 0,
                        values: Some(json_struct(&json!({ "id": "person:alice" }))),
                    },
                    VariableSet {
                        index: 1,
                        values: Some(json_struct(&json!({ "id": "person:bob" }))),
                    },
                ],
                ..QueryRequest::default()
            },
            scope_for("acme"),
        )
        .await
        .expect("surreal foreach succeeds");
    let chunks: Vec<_> = stream.collect().await;
    assert!(!chunks.is_empty());
    let recorded = conn.transport().recorded_calls();
    let select_calls: Vec<_> = recorded
        .iter()
        .filter(|c| c.sql.contains("SELECT"))
        .collect();
    assert_eq!(
        select_calls.len(),
        1,
        "SurrealDB foreach MUST issue 1 parameterized INSIDE query rather than N queries (recorded={recorded:?})"
    );
    assert!(
        select_calls[0].sql.contains("INSIDE") && select_calls[0].sql.contains("$tenant_id"),
        "expected parameterized INSIDE and $tenant_id bindings, got: {}",
        select_calls[0].sql
    );
}
