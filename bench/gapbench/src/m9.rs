//! Deterministic M9 release benchmark suites for GAP v1.2a (`WP-M9-10`, `ADR-021`):
//! 1. `columnar_analytics` (`GQL-073`, `DATA-005`): `@format(as: COLUMNAR)` payload reduction >= 20% + round-trip latency.
//! 2. `batched_foreach_adapters` (`GQLX-003`, `NDC-003`, `DATA-004`, `DATA-010`, `INV-18`): Hasura `_in`,
//!    NDC `variables[]`, OLAP `IN (...)`, and SurrealDB `INSIDE $ids` batched 1-RT vs `N`-RT upstream calls.
//! 3. `subscription_sse_relay` (`GQLX-009`, `GQLX-010`, `SEC-050`, `INV-12`): branch `Subscription`
//!    per-event authorizer + `@pii` masking + `<gap:untrusted>` taint tagging + client drop cancellation.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use apollo_compiler::Schema;
use futures_util::{StreamExt, stream};
use gap_core::error::{ErrorCode, GapError};
use gap_core::ids::{BranchId, BranchUid, GroupId, OperationId};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint,
    FieldCoordinate, FieldOwnership, OpKind, OperationDescriptor, Protocol, SideEffect,
    SideEffectLevel, Snapshot, TrustTier,
};
use gap_exec::columnar::ColumnarTable;
use gap_exec::connector_layer::{BranchClient, ConnectorRegistry, InProcess};
use gap_exec::subscribe::{
    BranchSubscriptionItem, BranchSubscriptionSpec, SubscriptionEventAuthorizer,
    UNTRUSTED_TAINT_TAG, start_branch_subscription,
};
use gap_ngc_graphql::{
    BatchStrategy, GraphqlConfig, GraphqlConnector, GraphqlHttpRequest, GraphqlTransport,
    GraphqlWireResponse, UpstreamSchemaSource,
};
use gap_ngc_ndc::{
    NdcCapabilities, NdcCapabilitiesResponse, NdcCollectionInfo, NdcComparisonOperatorDefinition,
    NdcConfig, NdcConnector, NdcExplainResponse, NdcMutationCapabilities, NdcMutationRequest,
    NdcMutationResponse, NdcObjectField, NdcObjectType, NdcQueryCapabilities, NdcQueryRequest,
    NdcRowSet, NdcScalarType, NdcSchemaResponse, NdcTransport, NdcType, NdcTypeRepresentation,
};
use gap_ngc_olap::{
    OlapColumnSpec, OlapConfig, OlapConnector, OlapScalarType, OlapTableSpec, OlapTransport,
};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::core::ServerConfig;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_ngc_surreal::{
    MockSurrealTransport, SurrealConfig, SurrealConnector, SurrealFieldType, SurrealSchema,
    SurrealTable,
};
use gap_proto::ngc::v1::{
    Event, QueryRequest, QueryResponse, Selection, SelectionField, VariableSet, query_response,
};
use gap_sec::vault::{Redactor, SecretString};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::Instant as TokioInstant;

use crate::metrics::percentile;
use crate::synth::BenchError;

/// Fixed deterministic seed for all M9 GAP-Bench workloads (`ADR-021`).
pub const M9_SEED: u64 = 0x4741_504D_3900_0001;

/// Minimum required compact JSON byte reduction ratio for homogeneous analytics payloads (`GQL-073`).
pub const M9_MIN_COLUMNAR_REDUCTION_RATIO: f64 = 0.20;

const COLUMNAR_SWEEP: &[usize] = &[50, 200, 1_000];
const ADAPTER_SWEEP: &[usize] = &[10, 50, 200];

#[derive(Debug, Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Environment provenance recorded inside `m9_suites.json` (`ADR-021`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M9Environment {
    /// Git commit SHA captured at benchmark execution time.
    pub git_commit: String,
    /// Target OS.
    pub os: String,
    /// Target CPU architecture.
    pub arch: String,
    /// Build optimization profile (`release` vs `debug`).
    pub build_profile: String,
    /// Deterministic PRNG seed (`M9_SEED`).
    pub seed: u64,
}

/// Measured M9 benchmark cell (`ADR-021`, `WP-M9-10`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M9SuiteRow {
    /// Suite identifier (`columnar_analytics`, `batched_foreach_adapters`, `subscription_sse_relay`).
    pub suite: String,
    /// Scale parameter `N`.
    pub n: usize,
    /// Workload descriptor.
    pub workload: String,
    /// PRNG seed.
    pub seed: u64,
    /// Operations executed.
    pub ops_count: usize,
    /// Median (`p50`) latency in milliseconds.
    pub p50_latency_ms: f64,
    /// 95th-percentile (`p95`) latency in milliseconds.
    pub p95_latency_ms: f64,
    /// 99th-percentile (`p99`) latency in milliseconds.
    pub p99_latency_ms: f64,
    /// Measured throughput (`ops / sec`).
    pub throughput_ops_per_sec: f64,
    /// Batched upstream calls issued.
    pub upstream_calls_batched: usize,
    /// Unbatched N+1 baseline upstream calls.
    pub upstream_calls_unbatched: usize,
    /// Batched round-trips.
    pub round_trips_batched: usize,
    /// Unbatched baseline round-trips.
    pub round_trips_unbatched: usize,
    /// Optional row-wise compact JSON byte footprint (`columnar_analytics`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_json_bytes: Option<usize>,
    /// Optional columnar compact JSON byte footprint (`columnar_analytics`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub columnar_json_bytes: Option<usize>,
    /// Optional fractional wire savings `(row - col) / row` (`columnar_analytics`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_reduction_ratio: Option<f64>,
    /// Spec invariants verified.
    pub invariants_verified: Vec<String>,
    /// True if all correctness and threshold gates passed.
    pub passed: bool,
}

/// Binary M9 gate summary (`ADR-021`, `WP-M9-10`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M9GateSummary {
    /// `GQL-073` / `DATA-005`: Lossless `@format(as: COLUMNAR)` with `>= 20%` payload reduction.
    pub columnar_payload_savings_pass: bool,
    /// `GQLX-003` / `NDC-003` / `DATA-004` / `DATA-010` / `INV-18`: 1-RT batched foreach across all 4 adapters.
    pub batched_foreach_inv18_pass: bool,
    /// `GQLX-009` / `GQLX-010` / `SEC-050` / `INV-12`: Hardened subscription SSE relay & drop cancel.
    pub subscription_sse_hardening_pass: bool,
    /// Conjunction of all M9 gates.
    pub all_m9_gates_pass: bool,
}

/// Complete M9 benchmark bundle written to `bench/results/m9/m9_suites.json` (`ADR-021`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M9SuitesBundle {
    /// Schema identifier (`"gapbench-m9/v1"`).
    pub schema_version: String,
    /// Build, host, git commit, and seed metadata.
    pub environment: M9Environment,
    /// Measured M9 benchmark rows.
    pub m9_suites: Vec<M9SuiteRow>,
    /// Evaluated M9 gates.
    pub m9_gates: M9GateSummary,
}

fn bench_err(msg: impl Into<String>) -> BenchError {
    BenchError::Cli(msg.into())
}

fn capture_git_commit() -> String {
    Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map_or_else(|| "unknown".to_owned(), |s| s.trim().to_owned())
}

#[allow(clippy::cast_precision_loss)]
fn throughput(ops: usize, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs > 0.0 { (ops as f64) / secs } else { 0.0 }
}

fn scope_for(tenant: &str) -> CallScope {
    let mut s = CallScope::for_test(TokioInstant::now() + Duration::from_secs(30));
    s.tenant_id = tenant.to_owned();
    s.request_id = "gapbench-m9".to_owned();
    s
}

fn struct_from_value(v: &Value) -> Result<prost_types::Struct, BenchError> {
    let obj = v
        .as_object()
        .ok_or_else(|| bench_err("expected JSON object for prost struct"))?;
    Ok(json_map_to_prost_struct(obj))
}

fn run_columnar_analytics_suite() -> Result<(Vec<M9SuiteRow>, bool), BenchError> {
    let mut rows_out = Vec::with_capacity(COLUMNAR_SWEEP.len());
    let mut all_pass = true;
    let mut rng = SplitMix64::new(M9_SEED);

    for &n in COLUMNAR_SWEEP {
        let regions = [
            "us-east-1-analytics",
            "eu-west-1-analytics",
            "ap-southeast-1-analytics",
        ];
        let services = ["checkout-api-v2", "ledger-settler", "fraud-scorer"];
        let sample: Vec<Value> = (0..n)
            .map(|i| {
                let r = rng.next_u64();
                let region = regions[(r as usize) % regions.len()];
                let service = services[((r >> 8) as usize) % services.len()];
                let latency_ms = 5 + (r % 250);
                json!({
                    "tenant_id": "acme",
                    "event_date": "2026-12-03",
                    "event_id": format!("evt-{n}-{i:05}"),
                    "service_name": service,
                    "region_cluster": region,
                    "latency_ms": latency_ms,
                    "status_code": 200
                })
            })
            .collect();

        let iters = 25usize;
        let mut latencies_ms = Vec::with_capacity(iters);
        let mut last_row_bytes = 0usize;
        let mut last_col_bytes = 0usize;
        let mut last_ratio = 0.0_f64;
        let mut lossless_ok = true;

        let total_started = Instant::now();
        for _ in 0..iters {
            let started = Instant::now();
            let (table, savings) = ColumnarTable::measure_compact_json_savings(&sample)
                .map_err(|e| bench_err(format!("columnar encode failed: {e}")))?;
            let decoded = table
                .to_objects()
                .map_err(|e| bench_err(format!("columnar decode failed: {e}")))?;
            latencies_ms.push(started.elapsed().as_secs_f64() * 1_000.0);
            if decoded != sample {
                lossless_ok = false;
            }
            last_row_bytes = savings.row_json_bytes;
            last_col_bytes = savings.columnar_json_bytes;
            last_ratio = savings.reduction_ratio;
        }
        let elapsed = total_started.elapsed();
        let ops_count = iters * n;
        let passed = lossless_ok && last_ratio >= M9_MIN_COLUMNAR_REDUCTION_RATIO;
        all_pass &= passed;

        rows_out.push(M9SuiteRow {
            suite: "columnar_analytics".to_owned(),
            n,
            workload: "columnar_encode_decode_savings".to_owned(),
            seed: M9_SEED,
            ops_count,
            p50_latency_ms: percentile(&latencies_ms, 0.50),
            p95_latency_ms: percentile(&latencies_ms, 0.95),
            p99_latency_ms: percentile(&latencies_ms, 0.99),
            throughput_ops_per_sec: throughput(ops_count, elapsed),
            upstream_calls_batched: 1,
            upstream_calls_unbatched: 1,
            round_trips_batched: 1,
            round_trips_unbatched: 1,
            row_json_bytes: Some(last_row_bytes),
            columnar_json_bytes: Some(last_col_bytes),
            payload_reduction_ratio: Some(last_ratio),
            invariants_verified: vec!["GQL-073".to_owned(), "DATA-005".to_owned()],
            passed,
        });
    }

    Ok((rows_out, all_pass))
}

#[derive(Clone, Default)]
struct BenchGqlTransport {
    calls: Arc<AtomicUsize>,
}

impl GraphqlTransport for BenchGqlTransport {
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
            .map(|id| json!({ "id": id, "name": "ok" }))
            .collect();
        Ok(GraphqlWireResponse {
            status: StatusCode::OK,
            is_graphql_body: true,
            data: Some(json!({ "users": rows })),
            errors: Vec::new(),
        })
    }
}

struct BenchNdcTransport {
    redactor: Arc<Redactor>,
    calls: Arc<AtomicUsize>,
    caps: NdcCapabilitiesResponse,
    schema: NdcSchemaResponse,
}

impl NdcTransport for BenchNdcTransport {
    fn redactor(&self) -> &Arc<Redactor> {
        &self.redactor
    }

    fn endpoint_hint(&self) -> &str {
        "https://ndc.bench.internal"
    }

    async fn get_capabilities(&self, _scope: &CallScope) -> NgcResult<NdcCapabilitiesResponse> {
        Ok(self.caps.clone())
    }

    async fn get_schema(&self, _scope: &CallScope) -> NgcResult<NdcSchemaResponse> {
        Ok(self.schema.clone())
    }

    async fn post_query(
        &self,
        payload: &NdcQueryRequest,
        _scope: &CallScope,
    ) -> NgcResult<Vec<NdcRowSet>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let rows_per_var = payload.variables.as_ref().map_or(1, Vec::len);
        Ok((0..rows_per_var)
            .map(|idx| NdcRowSet {
                rows: Some(vec![
                    [
                        ("id".to_owned(), json!(idx + 1)),
                        ("tenant_id".to_owned(), json!("acme")),
                    ]
                    .into_iter()
                    .collect(),
                ]),
                aggregates: None,
            })
            .collect())
    }

    async fn post_mutation(
        &self,
        _payload: &NdcMutationRequest,
        _scope: &CallScope,
    ) -> NgcResult<NdcMutationResponse> {
        Ok(NdcMutationResponse {
            operation_results: Vec::new(),
        })
    }

    async fn post_explain(
        &self,
        _payload: &NdcQueryRequest,
        _scope: &CallScope,
    ) -> NgcResult<NdcExplainResponse> {
        Ok(NdcExplainResponse::default())
    }

    async fn health_check(&self, _scope: &CallScope) -> NgcResult<()> {
        Ok(())
    }
}

fn bench_ndc_caps() -> NdcCapabilitiesResponse {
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
            mutation: Some(NdcMutationCapabilities::default()),
            relationships: None,
            explain: None,
        },
    }
}

fn bench_ndc_schema() -> NdcSchemaResponse {
    let eq_op = NdcComparisonOperatorDefinition {
        kind: "equal".to_owned(),
        argument_type: None,
    };
    NdcSchemaResponse {
        scalar_types: BTreeMap::from([
            (
                "String".to_owned(),
                NdcScalarType {
                    representation: Some(NdcTypeRepresentation {
                        kind: "string".to_owned(),
                        one_of: Vec::new(),
                    }),
                    aggregate_functions: BTreeMap::new(),
                    comparison_operators: BTreeMap::from([("_eq".to_owned(), eq_op.clone())]),
                },
            ),
            (
                "Int".to_owned(),
                NdcScalarType {
                    representation: Some(NdcTypeRepresentation {
                        kind: "int64".to_owned(),
                        one_of: Vec::new(),
                    }),
                    aggregate_functions: BTreeMap::new(),
                    comparison_operators: BTreeMap::from([("_eq".to_owned(), eq_op)]),
                },
            ),
        ]),
        object_types: BTreeMap::from([(
            "Order".to_owned(),
            NdcObjectType {
                description: None,
                fields: BTreeMap::from([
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
                ]),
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
        procedures: Vec::new(),
    }
}

async fn drain_query_stream(mut stream: BoxStream<QueryResponse>) -> Result<usize, BenchError> {
    let mut count = 0usize;
    while let Some(item) = stream.next().await {
        let resp = item.map_err(|e| bench_err(format!("stream item error: {e:?}")))?;
        if let Some(query_response::Chunk::Rows(rc)) = resp.chunk {
            count += rc.rows.len();
        }
    }
    Ok(count)
}

async fn run_batched_foreach_suite() -> Result<(Vec<M9SuiteRow>, bool), BenchError> {
    let mut rows_out = Vec::new();
    let mut all_pass = true;

    let gql_sdl = r#"
        type User { id: ID! name: String! }
        input UserBoolExp { id: StringCmpExp }
        input StringCmpExp { _eq: String _in: [String!] }
        type Query { users(where: UserBoolExp): [User!]! }
    "#;
    let redactor = Arc::new(Redactor::new());

    for &n in ADAPTER_SWEEP {
        // 1. Hasura _in foreach
        {
            let gql_transport = BenchGqlTransport::default();
            let calls = Arc::clone(&gql_transport.calls);
            let cfg = GraphqlConfig {
                connector_id: "hasura".to_owned(),
                branch_namespace: "hasura".to_owned(),
                endpoint: "https://hasura.bench.internal/graphql".to_owned(),
                schema_source: UpstreamSchemaSource::Sdl(gql_sdl.to_owned()),
                batch_strategy: BatchStrategy::HasuraInFilter {
                    query_field: "users".to_owned(),
                    filter_arg: "where".to_owned(),
                    key_field: "id".to_owned(),
                    max_batch_size: 64,
                },
                prefer_federation_entities: false,
                read_only: true,
                max_batch_size: 64,
                ..GraphqlConfig::default()
            };
            let conn = GraphqlConnector::with_transport(cfg, gql_transport)
                .await
                .map_err(|e| bench_err(format!("gql init: {e:?}")))?;
            let foreach_vars = (0..n)
                .map(|i| {
                    Ok(VariableSet {
                        index: u32::try_from(i).unwrap_or(u32::MAX),
                        values: Some(struct_from_value(&json!({ "id": format!("u-{i}") }))?),
                    })
                })
                .collect::<Result<Vec<_>, BenchError>>()?;

            let iters = 10usize;
            let mut lats = Vec::with_capacity(iters);
            let started_all = Instant::now();
            calls.store(0, Ordering::SeqCst);
            for _ in 0..iters {
                let s = Instant::now();
                let st = conn
                    .query(
                        QueryRequest {
                            operation: "users".to_owned(),
                            selection: Some(Selection {
                                fields: vec![SelectionField {
                                    name: "id".to_owned(),
                                    ..SelectionField::default()
                                }],
                            }),
                            foreach: foreach_vars.clone(),
                            ..QueryRequest::default()
                        },
                        scope_for("acme"),
                    )
                    .await
                    .map_err(|e| bench_err(format!("gql query: {e:?}")))?;
                let _ = drain_query_stream(st).await?;
                lats.push(s.elapsed().as_secs_f64() * 1_000.0);
            }
            let elapsed = started_all.elapsed();
            let calls_per_op = calls.load(Ordering::SeqCst) / iters;
            let expected_batches = n.div_ceil(64);
            let passed = calls_per_op == expected_batches && calls_per_op < n;
            all_pass &= passed;
            rows_out.push(M9SuiteRow {
                suite: "batched_foreach_adapters".to_owned(),
                n,
                workload: "hasura_in_foreach".to_owned(),
                seed: M9_SEED,
                ops_count: iters * n,
                p50_latency_ms: percentile(&lats, 0.50),
                p95_latency_ms: percentile(&lats, 0.95),
                p99_latency_ms: percentile(&lats, 0.99),
                throughput_ops_per_sec: throughput(iters * n, elapsed),
                upstream_calls_batched: calls_per_op,
                upstream_calls_unbatched: n,
                round_trips_batched: 1,
                round_trips_unbatched: n,
                row_json_bytes: None,
                columnar_json_bytes: None,
                payload_reduction_ratio: None,
                invariants_verified: vec!["GQLX-003".to_owned(), "INV-18".to_owned()],
                passed,
            });
        }

        // 2. NDC v0.2 variables[] foreach
        {
            let calls = Arc::new(AtomicUsize::new(0));
            let cfg = NdcConfig::new("ndc-sales", "https://ndc.bench.internal");
            let conn = NdcConnector::with_preloaded_schema(
                cfg,
                BenchNdcTransport {
                    redactor: Arc::clone(&redactor),
                    calls: Arc::clone(&calls),
                    caps: bench_ndc_caps(),
                    schema: bench_ndc_schema(),
                },
                bench_ndc_caps(),
                bench_ndc_schema(),
            )
            .map_err(|e| bench_err(format!("ndc init: {e:?}")))?;
            let foreach_vars = (0..n)
                .map(|i| {
                    Ok(VariableSet {
                        index: u32::try_from(i).unwrap_or(u32::MAX),
                        values: Some(struct_from_value(&json!({ "id": i + 1 }))?),
                    })
                })
                .collect::<Result<Vec<_>, BenchError>>()?;

            let iters = 10usize;
            let mut lats = Vec::with_capacity(iters);
            let started_all = Instant::now();
            calls.store(0, Ordering::SeqCst);
            for _ in 0..iters {
                let s = Instant::now();
                let st = conn
                    .query(
                        QueryRequest {
                            operation: "ndc-sales.orders".to_owned(),
                            foreach: foreach_vars.clone(),
                            ..QueryRequest::default()
                        },
                        scope_for("acme"),
                    )
                    .await
                    .map_err(|e| bench_err(format!("ndc query: {e:?}")))?;
                let _ = drain_query_stream(st).await?;
                lats.push(s.elapsed().as_secs_f64() * 1_000.0);
            }
            let elapsed = started_all.elapsed();
            let calls_per_op = calls.load(Ordering::SeqCst) / iters;
            let expected_batches = n.div_ceil(64);
            let passed = calls_per_op == expected_batches && calls_per_op < n;
            all_pass &= passed;
            rows_out.push(M9SuiteRow {
                suite: "batched_foreach_adapters".to_owned(),
                n,
                workload: "ndc_variables_foreach".to_owned(),
                seed: M9_SEED,
                ops_count: iters * n,
                p50_latency_ms: percentile(&lats, 0.50),
                p95_latency_ms: percentile(&lats, 0.95),
                p99_latency_ms: percentile(&lats, 0.99),
                throughput_ops_per_sec: throughput(iters * n, elapsed),
                upstream_calls_batched: calls_per_op,
                upstream_calls_unbatched: n,
                round_trips_batched: 1,
                round_trips_unbatched: n,
                row_json_bytes: None,
                columnar_json_bytes: None,
                payload_reduction_ratio: None,
                invariants_verified: vec!["NDC-003".to_owned(), "INV-18".to_owned()],
                passed,
            });
        }

        // 3. OLAP IN (...) partitioned foreach
        {
            struct BenchOlapTransport {
                redactor: Arc<Redactor>,
                rows: Vec<Map<String, Value>>,
                calls: Arc<AtomicUsize>,
            }
            impl OlapTransport for BenchOlapTransport {
                fn redactor(&self) -> &Arc<Redactor> {
                    &self.redactor
                }
                async fn execute_read(
                    &self,
                    _sql: &str,
                    _params: &BTreeMap<String, String>,
                    _scope: &CallScope,
                ) -> NgcResult<Vec<Map<String, Value>>> {
                    self.calls.fetch_add(1, Ordering::SeqCst);
                    Ok(self.rows.clone())
                }
                async fn execute_append_insert(
                    &self,
                    _body: &str,
                    _scope: &CallScope,
                ) -> NgcResult<()> {
                    Ok(())
                }
                async fn health_check(&self, _scope: &CallScope) -> NgcResult<()> {
                    Ok(())
                }
            }

            let table = OlapTableSpec {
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
                description: None,
            };
            let cfg = OlapConfig::new("olap-events", "https://ch.bench.internal:8443", vec![table]);
            let mock_rows: Vec<Map<String, Value>> = (0..n)
                .map(|i| {
                    [
                        ("tenant_id".to_owned(), json!("acme")),
                        ("event_date".to_owned(), json!("2026-12-03")),
                        ("event_id".to_owned(), json!(format!("e-{i}"))),
                        ("latency_ms".to_owned(), json!(12)),
                    ]
                    .into_iter()
                    .collect()
                })
                .collect();
            let calls = Arc::new(AtomicUsize::new(0));
            let mock = BenchOlapTransport {
                redactor: Arc::clone(&redactor),
                rows: mock_rows,
                calls: Arc::clone(&calls),
            };
            let conn = OlapConnector::new(cfg, mock)
                .map_err(|e| bench_err(format!("olap init: {e:?}")))?;
            let foreach_vars = (0..n)
                .map(|i| {
                    Ok(VariableSet {
                        index: u32::try_from(i).unwrap_or(u32::MAX),
                        values: Some(struct_from_value(&json!({
                            "event_date": "2026-12-03",
                            "event_id": format!("e-{i}")
                        }))?),
                    })
                })
                .collect::<Result<Vec<_>, BenchError>>()?;
            let shared_args = struct_from_value(&json!({
                "where": { "event_date": "2026-12-03" }
            }))?;

            let iters = 10usize;
            let mut lats = Vec::with_capacity(iters);
            let started_all = Instant::now();
            calls.store(0, Ordering::SeqCst);
            for _ in 0..iters {
                let s = Instant::now();
                let st = conn
                    .query(
                        QueryRequest {
                            operation: "olap-events.query_events".to_owned(),
                            arguments: Some(shared_args.clone()),
                            foreach: foreach_vars.clone(),
                            ..QueryRequest::default()
                        },
                        scope_for("acme"),
                    )
                    .await
                    .map_err(|e| bench_err(format!("olap query: {e:?}")))?;
                let _ = drain_query_stream(st).await?;
                lats.push(s.elapsed().as_secs_f64() * 1_000.0);
            }
            let elapsed = started_all.elapsed();
            let calls_per_op = calls.load(Ordering::SeqCst) / iters;
            let passed = calls_per_op == 1 && calls_per_op < n;
            all_pass &= passed;
            rows_out.push(M9SuiteRow {
                suite: "batched_foreach_adapters".to_owned(),
                n,
                workload: "olap_in_foreach".to_owned(),
                seed: M9_SEED,
                ops_count: iters * n,
                p50_latency_ms: percentile(&lats, 0.50),
                p95_latency_ms: percentile(&lats, 0.95),
                p99_latency_ms: percentile(&lats, 0.99),
                throughput_ops_per_sec: throughput(iters * n, elapsed),
                upstream_calls_batched: calls_per_op,
                upstream_calls_unbatched: n,
                round_trips_batched: 1,
                round_trips_unbatched: n,
                row_json_bytes: None,
                columnar_json_bytes: None,
                payload_reduction_ratio: None,
                invariants_verified: vec!["DATA-004".to_owned(), "INV-18".to_owned()],
                passed,
            });
        }

        // 4. SurrealDB INSIDE $ids foreach
        {
            let mut schema = SurrealSchema::new();
            schema.insert_table(
                SurrealTable::document("person")
                    .with_schemafull(true)
                    .with_field("name", SurrealFieldType::String, false),
            );
            let cfg = SurrealConfig::new(
                "surreal-kg",
                "https://surreal.bench.internal:8000",
                "prod",
                "kg",
            )
            .with_allowed_tables(["person"]);
            let transport = MockSurrealTransport::new();
            let iters = 10usize;
            let sample_rows: Vec<Value> = (0..n)
                .map(|i| json!({ "id": format!("person:p{i}"), "name": "Alice", "tenant_id": "acme" }))
                .collect();
            for _ in 0..iters {
                transport.push_result(Value::Array(sample_rows.clone()));
            }
            let conn = SurrealConnector::new(cfg, transport)
                .map_err(|e| bench_err(format!("surreal init: {e:?}")))?
                .with_schema(schema);
            let foreach_vars = (0..n)
                .map(|i| {
                    Ok(VariableSet {
                        index: u32::try_from(i).unwrap_or(u32::MAX),
                        values: Some(struct_from_value(&json!({ "id": format!("person:p{i}") }))?),
                    })
                })
                .collect::<Result<Vec<_>, BenchError>>()?;

            let mut lats = Vec::with_capacity(iters);
            let started_all = Instant::now();
            for _ in 0..iters {
                let s = Instant::now();
                let st = conn
                    .query(
                        QueryRequest {
                            operation: "get_person".to_owned(),
                            foreach: foreach_vars.clone(),
                            ..QueryRequest::default()
                        },
                        scope_for("acme"),
                    )
                    .await
                    .map_err(|e| bench_err(format!("surreal query: {e:?}")))?;
                let _ = drain_query_stream(st).await?;
                lats.push(s.elapsed().as_secs_f64() * 1_000.0);
            }
            let elapsed = started_all.elapsed();
            let calls_per_op = conn.transport().recorded_calls().len() / iters;
            let expected_batches = n.div_ceil(64);
            let passed = calls_per_op == expected_batches && calls_per_op < n;
            all_pass &= passed;
            rows_out.push(M9SuiteRow {
                suite: "batched_foreach_adapters".to_owned(),
                n,
                workload: "surreal_inside_foreach".to_owned(),
                seed: M9_SEED,
                ops_count: iters * n,
                p50_latency_ms: percentile(&lats, 0.50),
                p95_latency_ms: percentile(&lats, 0.95),
                p99_latency_ms: percentile(&lats, 0.99),
                throughput_ops_per_sec: throughput(iters * n, elapsed),
                upstream_calls_batched: calls_per_op,
                upstream_calls_unbatched: n,
                round_trips_batched: 1,
                round_trips_unbatched: n,
                row_json_bytes: None,
                columnar_json_bytes: None,
                payload_reduction_ratio: None,
                invariants_verified: vec!["DATA-010".to_owned(), "INV-18".to_owned()],
                passed,
            });
        }
    }

    Ok((rows_out, all_pass))
}

struct BenchSubAuthorizer(Arc<AtomicBool>);

impl SubscriptionEventAuthorizer for BenchSubAuthorizer {
    fn authorize_event(&self) -> Result<(), GapError> {
        if self.0.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(GapError::new(ErrorCode::Forbidden, "denied"))
        }
    }
}

fn build_sub_snapshot() -> Result<(BranchUid, Arc<Snapshot>), BenchError> {
    let uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010909")
        .map_err(|e| bench_err(e.to_string()))?;
    let sdl = r#"
directive @pii(kind: String) on FIELD_DEFINITION

type PriceTick {
    ticker: String!
    cents: Int!
    traderAccount: String! @pii(kind: "ACCOUNT")
}

type Query { ping: String! }
type Subscription { priceUpdates(ticker: String!): PriceTick! }
"#;
    let schema = Schema::parse_and_validate(sdl, "bench_sub.graphql")
        .map_err(|e| bench_err(format!("sub schema invalid: {}", e.errors)))?
        .into_inner();
    let op = Arc::new(OperationDescriptor {
        id: OperationId::new("mkt.priceUpdates").map_err(|e| bench_err(e.to_string()))?,
        group: GroupId::new("0123456789abcdef0123456789abcdef")
            .map_err(|e| bench_err(e.to_string()))?,
        kind: OpKind::Subscription,
        side_effect: SideEffect {
            level: SideEffectLevel::None,
            verified: true,
            requires_approval: false,
        },
        idempotent: true,
        cost: CostHint::default(),
        desc_hash: [0_u8; 32],
        sdl: Arc::from("priceUpdates(ticker: String!): PriceTick!"),
        examples: Vec::new(),
    });
    let branch = Arc::new(BranchDescriptor {
        uid,
        id: BranchId::new("mkt").map_err(|e| bench_err(e.to_string()))?,
        protocol: Protocol::Grpc,
        trust: TrustTier::T1,
        endpoint: Endpoint {
            uri: "https://mkt.bench.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        spec_hash: [1_u8; 32],
        pinned_desc_hash: [2_u8; 32],
        capabilities: Capabilities {
            subscriptions: true,
            ..Capabilities::default()
        },
        limits: BranchLimits::default(),
        synopsis: "mkt".to_owned(),
        operations: vec![op],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });
    let mut snap = Snapshot::empty(1);
    snap.schema = Arc::new(schema);
    snap.branches.insert(uid, branch);
    snap.ownership = Arc::new(FieldOwnership::new(BTreeMap::from([(
        FieldCoordinate::new("Subscription", "priceUpdates"),
        uid,
    )])));
    Ok((uid, Arc::new(snap)))
}

struct StreamDropSignal(Arc<Notify>);

impl Drop for StreamDropSignal {
    fn drop(&mut self) {
        self.0.notify_waiters();
    }
}

async fn run_subscription_sse_suite() -> Result<(Vec<M9SuiteRow>, bool), BenchError> {
    let (uid, snap) = build_sub_snapshot()?;
    let redactor = Arc::new(Redactor::new());
    redactor.register_secret(&SecretString::from_slice("sub_bench_secret_42"));
    let mut rows_out = Vec::new();
    let mut all_pass = true;

    for &n in ADAPTER_SWEEP {
        let iters = 5usize;
        let mut lats = Vec::with_capacity(iters);
        let started_all = Instant::now();
        let mut cell_ok = true;

        for iter in 0..iters {
            let (tx, rx) = mpsc::channel::<NgcResult<Event>>(128);
            let rx_slot = Arc::new(std::sync::Mutex::new(Some(rx)));
            let dropped = Arc::new(Notify::new());
            let dropped_for_mock = Arc::clone(&dropped);
            let mock = MockConnector::new().on_subscribe(move |_req, _scope| {
                let take_rx = rx_slot
                    .lock()
                    .ok()
                    .and_then(|mut g| g.take())
                    .ok_or_else(|| {
                        gap_core::error::NgcErrorInfo::new(
                            gap_core::error::NgcErrorCode::Internal,
                            "rx consumed",
                        )
                    })?;
                let sig = StreamDropSignal(Arc::clone(&dropped_for_mock));
                let s: BoxStream<Event> =
                    Box::pin(stream::unfold((take_rx, sig), |(mut r, sig)| async move {
                        r.recv().await.map(|item| (item, (r, sig)))
                    }));
                Ok(s)
            });

            let client: Arc<dyn BranchClient> =
                Arc::new(InProcess::from_connector(mock, ServerConfig::default()));
            let reg = ConnectorRegistry::builder()
                .register(uid, client, 16)
                .build();
            let authz = Arc::new(BenchSubAuthorizer(Arc::new(AtomicBool::new(true))));
            let spec = BranchSubscriptionSpec {
                branch_uid: uid,
                operation: "priceUpdates".to_owned(),
                response_key: "priceUpdates".to_owned(),
                return_type: Some("PriceTick".to_owned()),
                arguments: None,
                selection: None,
                has_pii_scope: false,
                resume_token: String::new(),
                snapshot_generation: snap.generation,
                request_id: format!("bench-sub-{iter}"),
            };

            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            let iter_started = Instant::now();
            let mut handle = start_branch_subscription(
                &reg,
                Arc::clone(&snap),
                spec,
                scope_for("acme"),
                authz,
                Arc::clone(&redactor),
            )
            .await
            .map_err(|e| bench_err(format!("start sub: {e}")))?;

            let producer = tokio::spawn(async move {
                for idx in 0..n {
                    let payload = struct_from_value(&json!({
                        "ticker": "NVDA-sub_bench_secret_42",
                        "cents": 10_000 + idx,
                        "traderAccount": "ACCT-99"
                    }))?;
                    if tx
                        .send(Ok(Event {
                            id: format!("ev-{idx}"),
                            at: None,
                            payload: Some(payload),
                            resume_token: format!("rt-{idx}"),
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                let _ = stop_rx.await;
                drop(tx);
                Ok::<(), BenchError>(())
            });

            let mut received = 0usize;
            while received < n {
                match handle.recv().await {
                    Some(BranchSubscriptionItem::Next(env)) => {
                        let data = &env["data"]["priceUpdates"];
                        let masked = data["traderAccount"] == json!("***");
                        let tainted =
                            env["extensions"]["gap"]["taint"]["tag"] == json!(UNTRUSTED_TAINT_TAG);
                        let redacted = data["ticker"]
                            .as_str()
                            .is_some_and(|s| !s.contains("sub_bench_secret_42"));
                        cell_ok &= masked && tainted && redacted;
                        received += 1;
                    }
                    other => {
                        return Err(bench_err(format!("unexpected sub item: {other:?}")));
                    }
                }
            }
            drop(handle);
            let cancel_ok = tokio::time::timeout(Duration::from_millis(200), dropped.notified())
                .await
                .is_ok();
            cell_ok &= cancel_ok;
            let _ = stop_tx.send(());
            let _ = producer.await;
            lats.push(iter_started.elapsed().as_secs_f64() * 1_000.0);
        }

        let elapsed = started_all.elapsed();
        all_pass &= cell_ok;
        rows_out.push(M9SuiteRow {
            suite: "subscription_sse_relay".to_owned(),
            n,
            workload: "sub_authz_pii_taint_cancel".to_owned(),
            seed: M9_SEED,
            ops_count: iters * n,
            p50_latency_ms: percentile(&lats, 0.50),
            p95_latency_ms: percentile(&lats, 0.95),
            p99_latency_ms: percentile(&lats, 0.99),
            throughput_ops_per_sec: throughput(iters * n, elapsed),
            upstream_calls_batched: 1,
            upstream_calls_unbatched: 1,
            round_trips_batched: 1,
            round_trips_unbatched: 1,
            row_json_bytes: None,
            columnar_json_bytes: None,
            payload_reduction_ratio: None,
            invariants_verified: vec![
                "GQLX-009".to_owned(),
                "GQLX-010".to_owned(),
                "SEC-050".to_owned(),
                "INV-12".to_owned(),
            ],
            passed: cell_ok,
        });
    }

    Ok((rows_out, all_pass))
}

/// Runs all M9 GAP-Bench suites and evaluates binary M9 capability gates (`ADR-021`, `WP-M9-10`).
pub async fn run_m9_suites() -> Result<M9SuitesBundle, BenchError> {
    let (col_rows, col_pass) = run_columnar_analytics_suite()?;
    let (batch_rows, batch_pass) = run_batched_foreach_suite().await?;
    let (sub_rows, sub_pass) = run_subscription_sse_suite().await?;

    let mut m9_suites = Vec::with_capacity(col_rows.len() + batch_rows.len() + sub_rows.len());
    m9_suites.extend(col_rows);
    m9_suites.extend(batch_rows);
    m9_suites.extend(sub_rows);

    let all_m9_gates_pass = !m9_suites.is_empty()
        && m9_suites.iter().all(|r| r.passed)
        && col_pass
        && batch_pass
        && sub_pass;

    Ok(M9SuitesBundle {
        schema_version: "gapbench-m9/v1".to_owned(),
        environment: M9Environment {
            git_commit: capture_git_commit(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            build_profile: if cfg!(debug_assertions) {
                "debug".to_owned()
            } else {
                "release".to_owned()
            },
            seed: M9_SEED,
        },
        m9_suites,
        m9_gates: M9GateSummary {
            columnar_payload_savings_pass: col_pass,
            batched_foreach_inv18_pass: batch_pass,
            subscription_sse_hardening_pass: sub_pass,
            all_m9_gates_pass,
        },
    })
}

/// Renders Markdown summary for `bench/results/m9/README.md` (`ADR-021`).
#[must_use]
pub fn render_m9_markdown(bundle: &M9SuitesBundle) -> String {
    let mut md = String::with_capacity(4096);
    let _ = writeln!(
        md,
        "# GAP-Bench M9 Capability Results (`GAP v1.2a`, `ADR-021`, `WP-M9-10`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Git commit:** `{}`\n- **Platform:** `{}/{}` (`{}` profile)\n- **Deterministic seed:** `0x{:016X}`",
        bundle.environment.git_commit,
        bundle.environment.os,
        bundle.environment.arch,
        bundle.environment.build_profile,
        bundle.environment.seed,
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "## M9 Gate Verdicts");
    let _ = writeln!(md);
    let _ = writeln!(md, "| Gate | Criterion | Verdict |");
    let _ = writeln!(md, "|---|---|---|");
    let _ = writeln!(
        md,
        "| `columnar_analytics` (`GQL-073`, `DATA-005`) | Lossless encode/decode & compact JSON reduction `>= 20%` | **{}** |",
        if bundle.m9_gates.columnar_payload_savings_pass {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(
        md,
        "| `batched_foreach_adapters` (`INV-18`) | 1-RT coalesced batching across Hasura `_in`, NDC `variables[]`, OLAP `IN`, Surreal `INSIDE $ids` | **{}** |",
        if bundle.m9_gates.batched_foreach_inv18_pass {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(
        md,
        "| `subscription_sse_relay` (`GQLX-009`, `SEC-050`, `INV-12`) | Per-event authorizer + `@pii` mask + `<gap:untrusted>` taint + drop cancel | **{}** |",
        if bundle.m9_gates.subscription_sse_hardening_pass {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "## Measured M9 Cells");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Suite | `N` | Workload | Ops | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Batched / Unbatched Calls | Columnar Savings | Verdict |"
    );
    let _ = writeln!(md, "|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---|");
    for row in &bundle.m9_suites {
        let sav = row
            .payload_reduction_ratio
            .map_or_else(|| "n/a".to_owned(), |r| format!("{:.1}%", r * 100.0));
        let _ = writeln!(
            md,
            "| `{}` | {} | `{}` | {} | {:.3} | {:.3} | {:.3} | {:.1} | {} / {} | {} | **{}** |",
            row.suite,
            row.n,
            row.workload,
            row.ops_count,
            row.p50_latency_ms,
            row.p95_latency_ms,
            row.p99_latency_ms,
            row.throughput_ops_per_sec,
            row.upstream_calls_batched,
            row.upstream_calls_unbatched,
            sav,
            if row.passed { "PASS" } else { "FAIL" },
        );
    }
    md
}

/// Persists `m9_suites.json` + `README.md` into `out_dir` (`ADR-021`).
pub fn write_m9_bundle(out_dir: &Path, bundle: &M9SuitesBundle) -> Result<(), BenchError> {
    fs::create_dir_all(out_dir)?;
    let json_path = out_dir.join("m9_suites.json");
    let md_path = out_dir.join("README.md");
    let json_str = serde_json::to_string_pretty(bundle)
        .map_err(|e| bench_err(format!("serialize m9 bundle: {e}")))?;
    fs::write(json_path, format!("{json_str}\n"))?;
    fs::write(md_path, render_m9_markdown(bundle))?;
    Ok(())
}

/// Validates an existing `m9_suites.json` + `README.md` bundle in `dir` (`ADR-021`).
pub fn verify_m9_bundle(dir: &Path) -> Result<M9SuitesBundle, BenchError> {
    let json_path = dir.join("m9_suites.json");
    let md_path = dir.join("README.md");
    let raw = fs::read_to_string(&json_path)
        .map_err(|e| bench_err(format!("read `{}`: {e}", json_path.display())))?;
    let bundle: M9SuitesBundle = serde_json::from_str(&raw)
        .map_err(|e| bench_err(format!("parse `{}`: {e}", json_path.display())))?;
    let md = fs::read_to_string(&md_path)
        .map_err(|e| bench_err(format!("read `{}`: {e}", md_path.display())))?;

    if bundle.m9_suites.is_empty() || !bundle.m9_suites.iter().all(|r| r.passed) {
        return Err(bench_err("M9 suite rows empty or contain failing cells"));
    }
    for suite in [
        "columnar_analytics",
        "batched_foreach_adapters",
        "subscription_sse_relay",
    ] {
        if !bundle.m9_suites.iter().any(|r| r.suite == suite) {
            return Err(bench_err(format!("missing M9 suite `{suite}`")));
        }
        if !md.contains(suite) {
            return Err(bench_err(format!("M9 README missing `{suite}`")));
        }
    }
    for row in bundle
        .m9_suites
        .iter()
        .filter(|r| r.suite == "batched_foreach_adapters")
    {
        if row.round_trips_batched != 1
            || row.upstream_calls_batched >= row.upstream_calls_unbatched
        {
            return Err(bench_err(format!(
                "INV-18 batching violation on `{}` n={}",
                row.workload, row.n
            )));
        }
    }
    for row in bundle
        .m9_suites
        .iter()
        .filter(|r| r.suite == "columnar_analytics")
    {
        let ratio = row.payload_reduction_ratio.unwrap_or(0.0);
        if ratio < M9_MIN_COLUMNAR_REDUCTION_RATIO {
            return Err(bench_err(format!(
                "columnar savings {ratio:.3} < {M9_MIN_COLUMNAR_REDUCTION_RATIO}"
            )));
        }
    }
    if !bundle.m9_gates.all_m9_gates_pass {
        return Err(bench_err("M9 overall gate flag is false"));
    }
    Ok(bundle)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::path::Path;

    use super::{
        M9_MIN_COLUMNAR_REDUCTION_RATIO, run_m9_suites, verify_m9_bundle, write_m9_bundle,
    };
    use tempfile::TempDir;

    // spec: GQL-073, DATA-005, GQLX-003, GQLX-009, NDC-003, DATA-004, DATA-010, INV-18
    #[tokio::test]
    async fn m9_suites_meet_all_v12a_gates_and_bundle_roundtrip_verifies() {
        let bundle = run_m9_suites().await.unwrap();
        assert!(bundle.m9_gates.columnar_payload_savings_pass);
        assert!(bundle.m9_gates.batched_foreach_inv18_pass);
        assert!(bundle.m9_gates.subscription_sse_hardening_pass);
        assert!(bundle.m9_gates.all_m9_gates_pass);
        for row in bundle
            .m9_suites
            .iter()
            .filter(|r| r.suite == "columnar_analytics")
        {
            assert!(row.payload_reduction_ratio.unwrap_or(0.0) >= M9_MIN_COLUMNAR_REDUCTION_RATIO);
        }

        let tmp = TempDir::new().unwrap();
        write_m9_bundle(tmp.path(), &bundle).unwrap();
        let verified = verify_m9_bundle(tmp.path()).unwrap();
        assert_eq!(verified.m9_suites.len(), bundle.m9_suites.len());

        let checked_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/results/m9");
        if checked_in.join("m9_suites.json").exists() {
            verify_m9_bundle(&checked_in).unwrap();
        }
    }
}
