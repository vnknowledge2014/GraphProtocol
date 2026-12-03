//! Adversarial verification scenarios 4–6: Vector NGC Adapter (`VEC-005`..`VEC-012`, `GQL-062`, `INV-05`, `INV-09`, `INV-15`, `INV-18`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use futures_util::StreamExt;
use gap_core::config::BranchProtocol;
use gap_core::error::NgcErrorCode;
use gap_core::ids::BranchUid;
use gap_core::snapshot::TrustTier;
use gap_ngc_sdk::connector::{CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_vector::backend::{
    BackendHit, BackendPoint, BatchSearchReq, ChromaBackend, DeleteOutcome, DeletePointsReq,
    GetPointsReq, SpaceIntrospection, TextSearchReq, UpsertOutcome, UpsertPointsReq, VectorBackend,
};
use gap_ngc_vector::config::{
    BackendKind, DistanceMetric, MetadataFieldType, SpaceConfig, VectorConfig,
};
use gap_ngc_vector::connector::VectorConnector;
use gap_proto::ngc::v1::{QueryRequest, VariableSet, query_response};
use gap_server::assemble::{
    BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, wrap_connector,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::helpers::{
    MockVecHttpState, minimal_openapi_doc, post_mcp_json, setup_policies_dir,
    start_mock_chroma_server,
};

struct CountingFailClosedBackend {
    calls: Arc<AtomicU32>,
}

impl VectorBackend for CountingFailClosedBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Qdrant
    }

    async fn health_check(&self, _scope: &CallScope) -> NgcResult<()> {
        Ok(())
    }

    async fn list_spaces(&self, _scope: &CallScope) -> NgcResult<Vec<SpaceIntrospection>> {
        Ok(vec![SpaceIntrospection {
            name: "docs".to_owned(),
            collection: "docs".to_owned(),
            dimension: Some(4),
            metric: DistanceMetric::Cosine,
            supports_text_search: false,
            metadata_schema: std::collections::BTreeMap::new(),
        }])
    }

    async fn introspect_space(
        &self,
        space: &str,
        _scope: &CallScope,
    ) -> NgcResult<SpaceIntrospection> {
        Ok(SpaceIntrospection {
            name: space.to_owned(),
            collection: space.to_owned(),
            dimension: Some(4),
            metric: DistanceMetric::Cosine,
            supports_text_search: false,
            metadata_schema: std::collections::BTreeMap::new(),
        })
    }

    async fn search_batch(
        &self,
        req: BatchSearchReq,
        _scope: &CallScope,
    ) -> NgcResult<(Vec<NgcResult<Vec<BackendHit>>>, u32)> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let out = req
            .queries
            .iter()
            .map(|q| {
                let mut payload = Map::new();
                payload.insert("tenant_id".to_owned(), json!(q.tenant_id));
                Ok(vec![BackendHit {
                    id: "pt-1".to_owned(),
                    score: 0.95,
                    payload: Some(Value::Object(payload)),
                    vector: None,
                }])
            })
            .collect();
        Ok((out, 1))
    }

    async fn search_by_text(
        &self,
        _req: TextSearchReq,
        _scope: &CallScope,
    ) -> NgcResult<Vec<BackendHit>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(Vec::new())
    }

    async fn get_points(
        &self,
        _req: GetPointsReq,
        _scope: &CallScope,
    ) -> NgcResult<(Vec<BackendPoint>, u32)> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok((Vec::new(), 1))
    }

    async fn upsert_points(
        &self,
        req: UpsertPointsReq,
        _dry_run: bool,
        _scope: &CallScope,
    ) -> NgcResult<UpsertOutcome> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(UpsertOutcome {
            upserted: u64::try_from(req.points.len()).unwrap_or(0),
            ids: Vec::new(),
            upstream_calls: 1,
        })
    }

    async fn delete_points(
        &self,
        _req: DeletePointsReq,
        _dry_run: bool,
        _scope: &CallScope,
    ) -> NgcResult<DeleteOutcome> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(DeleteOutcome {
            deleted: 0,
            upstream_calls: 1,
        })
    }
}

fn docs_space_with_schema() -> SpaceConfig {
    let mut schema = BTreeMap::new();
    schema.insert("category".to_owned(), MetadataFieldType::String);
    schema.insert("year".to_owned(), MetadataFieldType::Integer);
    SpaceConfig::new("docs", 4, DistanceMetric::Cosine).with_metadata_schema(schema)
}

fn test_scope(tenant: &str) -> CallScope {
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    scope.tenant_id = tenant.to_owned();
    scope.request_id = "adv-vec-req".to_owned();
    scope
}

// spec: VEC-005, GQL-062, INV-05
#[tokio::test]
async fn m8_adv_vector_nonfinite_f32_overflow_dimension_and_space_oracle_suppression() {
    let calls = Arc::new(AtomicU32::new(0));
    let cfg = VectorConfig::new("kb", BackendKind::Qdrant, "http://127.0.0.1:6333")
        .with_allow_insecure(true)
        .with_space(docs_space_with_schema());
    let conn = VectorConnector::new(
        cfg,
        CountingFailClosedBackend {
            calls: Arc::clone(&calls),
        },
    );

    // 1. f64-finite 1e40 and -1e40 overflow to f32::INFINITY/-INFINITY -> rejected pre-upstream.
    for bad_vec in [
        json!([1e40_f64, 0.0, 0.0, 0.0]),
        json!([-1e40_f64, 0.0, 0.0, 0.0]),
    ] {
        let mut args = Map::new();
        args.insert(
            "input".to_owned(),
            json!({ "space": "docs", "vector": bad_vec, "topK": 3 }),
        );
        let err = match conn
            .query(
                QueryRequest {
                    operation: "searchVectors".to_owned(),
                    arguments: Some(json_map_to_prost_struct(&args)),
                    ..QueryRequest::default()
                },
                test_scope("acme"),
            )
            .await
        {
            Ok(_) => panic!("non-finite f32 overflow must fail"),
            Err(e) => e,
        };
        assert_eq!(err.code, NgcErrorCode::InvalidArgument);
    }

    // 2. minScore 1e40 overflow rejected pre-upstream.
    let mut bad_score_args = Map::new();
    bad_score_args.insert(
        "input".to_owned(),
        json!({ "space": "docs", "vector": [1.0, 0.0, 0.0, 0.0], "topK": 3, "minScore": 1e40_f64 }),
    );
    let score_err = match conn
        .query(
            QueryRequest {
                operation: "searchVectors".to_owned(),
                arguments: Some(json_map_to_prost_struct(&bad_score_args)),
                ..QueryRequest::default()
            },
            test_scope("acme"),
        )
        .await
    {
        Ok(_) => panic!("minScore overflow must fail"),
        Err(e) => e,
    };
    assert_eq!(score_err.code, NgcErrorCode::InvalidArgument);

    // 3. Dimension mismatch rejected pre-upstream.
    let mut bad_dim_args = Map::new();
    bad_dim_args.insert(
        "input".to_owned(),
        json!({ "space": "docs", "vector": [1.0, 0.0], "topK": 3 }),
    );
    let dim_err = match conn
        .query(
            QueryRequest {
                operation: "searchVectors".to_owned(),
                arguments: Some(json_map_to_prost_struct(&bad_dim_args)),
                ..QueryRequest::default()
            },
            test_scope("acme"),
        )
        .await
    {
        Ok(_) => panic!("dimension mismatch must fail"),
        Err(e) => e,
    };
    assert_eq!(dim_err.code, NgcErrorCode::InvalidArgument);

    // 4. Unknown space vs unauthorized space returns uniform PermissionDenied message (`TM-10`).
    let mut unk_args = Map::new();
    unk_args.insert(
        "input".to_owned(),
        json!({ "space": "secret_nonexistent_space", "vector": [1.0, 0.0, 0.0, 0.0], "topK": 3 }),
    );
    let unk_err = match conn
        .query(
            QueryRequest {
                operation: "searchVectors".to_owned(),
                arguments: Some(json_map_to_prost_struct(&unk_args)),
                ..QueryRequest::default()
            },
            test_scope("acme"),
        )
        .await
    {
        Ok(_) => panic!("unknown space must fail"),
        Err(e) => e,
    };
    assert_eq!(unk_err.code, NgcErrorCode::PermissionDenied);
    assert!(!unk_err.message().contains("secret_nonexistent_space"));

    // Zero upstream backend calls across all invalid queries.
    assert_eq!(calls.load(Ordering::Acquire), 0);
}

// spec: VEC-008, VEC-009, INV-05, INV-09
#[tokio::test]
async fn m8_adv_vector_mandatory_tenant_prefilter_and_filter_injection_rejection() {
    let state = Arc::new(Mutex::new(MockVecHttpState::default()));
    let srv = start_mock_chroma_server(Arc::clone(&state)).await;

    let cfg = VectorConfig::new("kb_chroma", BackendKind::Chroma, srv.url())
        .with_allow_insecure(true)
        .with_space(docs_space_with_schema());
    let backend = ChromaBackend::from_config(&cfg).unwrap();
    let conn = VectorConnector::new(cfg, backend);

    // 1. Live Chroma query captures mandatory tenant_id pre-filter for acme vs beta.
    for tenant in ["acme", "beta"] {
        let mut args = Map::new();
        args.insert(
            "input".to_owned(),
            json!({
                "space": "docs",
                "vector": [1.0, 0.0, 0.0, 0.0],
                "topK": 2,
                "filter": { "eq": { "field": "category", "value": "kb" } }
            }),
        );
        let mut strm = conn
            .query(
                QueryRequest {
                    operation: "searchVectors".to_owned(),
                    arguments: Some(json_map_to_prost_struct(&args)),
                    ..QueryRequest::default()
                },
                test_scope(tenant),
            )
            .await
            .unwrap();
        while let Some(item) = strm.next().await {
            let _ = item.unwrap();
        }
    }

    let query_reqs: Vec<_> = {
        let st = state.lock().await;
        st.requests
            .iter()
            .filter(|r| r.path.ends_with("/query"))
            .cloned()
            .collect()
    };
    assert_eq!(query_reqs.len(), 2);
    let w0 = serde_json::to_string(&query_reqs[0].body["where"]).unwrap();
    let w1 = serde_json::to_string(&query_reqs[1].body["where"]).unwrap();
    assert!(w0.contains("\"tenant_id\"") && w0.contains("\"acme\""));
    assert!(w1.contains("\"tenant_id\"") && w1.contains("\"beta\""));

    // 2. Reject tenant_id override attempt, SQL-injection field, and unallowlisted field pre-upstream.
    let pre_count = state.lock().await.requests.len();
    for bad_filter in [
        json!({ "eq": { "field": "tenant_id", "value": "victim" } }),
        json!({ "eq": { "field": "tag; DROP TABLE points;--", "value": "x" } }),
        json!({ "eq": { "field": "unallowlisted_secret_col", "value": "y" } }),
    ] {
        let mut args = Map::new();
        args.insert(
            "input".to_owned(),
            json!({
                "space": "docs",
                "vector": [1.0, 0.0, 0.0, 0.0],
                "topK": 2,
                "filter": bad_filter
            }),
        );
        let err = match conn
            .query(
                QueryRequest {
                    operation: "searchVectors".to_owned(),
                    arguments: Some(json_map_to_prost_struct(&args)),
                    ..QueryRequest::default()
                },
                test_scope("acme"),
            )
            .await
        {
            Ok(_) => panic!("malicious/unallowlisted filter must fail pre-upstream"),
            Err(e) => e,
        };
        assert_eq!(err.code, NgcErrorCode::InvalidArgument);
    }
    assert_eq!(state.lock().await.requests.len(), pre_count);
    assert!(!state.lock().await.bearer_leak_detected);
}

#[derive(Clone)]
struct ChromaBranchFactory {
    endpoint: String,
}

impl BranchFactory for ChromaBranchFactory {
    fn build_branch<'a>(
        &'a self,
        _server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a gap_core::config::BranchSpec,
        _branch_uid: BranchUid,
    ) -> gap_core::traits::BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let endpoint = self.endpoint.clone();
        let branch_id = branch.id.clone();
        let is_vec = branch.protocol == BranchProtocol::Vector;
        Box::pin(async move {
            if is_vec {
                let cfg = VectorConfig::new(branch_id.as_str(), BackendKind::Chroma, endpoint)
                    .with_allow_insecure(true)
                    .with_trust_tier(TrustTier::T2)
                    .with_space(docs_space_with_schema())
                    .with_max_batch_size(3);
                let backend =
                    ChromaBackend::from_config(&cfg).map_err(|e| BranchBuildError::Describe {
                        branch_id: branch_id.clone(),
                        reason: format!("{e:?}"),
                    })?;
                let conn = VectorConnector::new(cfg, backend);
                wrap_connector(&branch_id, conn).await
            } else {
                let conn = gap_ngc_sdk::mock::MockConnector::new();
                wrap_connector(&branch_id, conn).await
            }
        })
    }
}

// spec: VEC-007, VEC-011, VEC-012, INV-18, INV-15
#[tokio::test]
async fn m8_adv_vector_foreach_batching_error_clamp_and_t2_spotlight() {
    let state = Arc::new(Mutex::new(MockVecHttpState::default()));
    let srv = start_mock_chroma_server(Arc::clone(&state)).await;

    let cfg = VectorConfig::new("kb_vec", BackendKind::Chroma, srv.url())
        .with_allow_insecure(true)
        .with_trust_tier(TrustTier::T2)
        .with_space(docs_space_with_schema())
        .with_max_batch_size(3);
    let backend = ChromaBackend::from_config(&cfg).unwrap();
    let conn = VectorConnector::new(cfg, backend);

    // 1. Batched foreach with 10 queries (5 unique) at max_batch_size=3 -> <= ceil(10/3) = 4 upstream calls.
    let mut foreach = Vec::with_capacity(10);
    for i in 0..10_usize {
        let u = i % 5;
        let mut vars = Map::new();
        vars.insert(
            "vector".to_owned(),
            json!([1.0, (u as f64) * 0.1, 0.0, 0.0]),
        );
        foreach.push(VariableSet {
            index: u32::try_from(i).unwrap(),
            values: Some(json_map_to_prost_struct(&vars)),
        });
    }
    let mut base_args = Map::new();
    base_args.insert(
        "input".to_owned(),
        json!({ "space": "docs", "vector": [1.0, 0.0, 0.0, 0.0], "topK": 1 }),
    );
    let mut strm = conn
        .query(
            QueryRequest {
                operation: "searchVectors".to_owned(),
                arguments: Some(json_map_to_prost_struct(&base_args)),
                foreach,
                ..QueryRequest::default()
            },
            test_scope("acme"),
        )
        .await
        .unwrap();
    let mut upstream_calls = 0_u32;
    while let Some(item) = strm.next().await {
        let resp = item.unwrap();
        if let Some(query_response::Chunk::Complete(c)) = resp.chunk {
            upstream_calls = c.upstream_calls;
        }
    }
    assert!((1..=4).contains(&upstream_calls), "calls={upstream_calls}");
    let query_http_reqs = state
        .lock()
        .await
        .requests
        .iter()
        .filter(|r| r.path.ends_with("/query"))
        .count();
    assert!(query_http_reqs <= 4, "http_reqs={query_http_reqs}");

    // 2. 1200-char upstream error containing canary secret + URL userinfo clamped <= 300 chars & redacted.
    let canary = "chroma_secret_pw_9988";
    state.lock().await.return_500_secret = Some(canary.to_owned());
    let mut single_args = Map::new();
    single_args.insert(
        "input".to_owned(),
        json!({ "space": "docs", "vector": [1.0, 0.0, 0.0, 0.0], "topK": 1 }),
    );
    let err = match conn
        .query(
            QueryRequest {
                operation: "searchVectors".to_owned(),
                arguments: Some(json_map_to_prost_struct(&single_args)),
                ..QueryRequest::default()
            },
            test_scope("acme"),
        )
        .await
    {
        Ok(_) => panic!("500 must fail"),
        Err(e) => e,
    };
    assert!(err.message().len() <= 300, "len={}", err.message().len());
    assert!(!err.message().contains(canary));
    state.lock().await.return_500_secret = None;

    // 3. T2 vector output delivered over /mcp carries `<gap:untrusted>` spotlight provenance.
    let dir = TempDir::new().unwrap();
    let _ = minimal_openapi_doc(dir.path());
    let t2_policy = r#"
@id("permit-t2-vec-adv")
permit (
    principal,
    action == Action::"Execute",
    resource
) when {
    principal.tenant == resource.tenant && resource.trust == "T2"
};
"#;
    let policies_dir = setup_policies_dir(dir.path(), Some(t2_policy));
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_ro = gap_sec::crypto::hex_encode(&gap_sec::crypto::blake3_hash(b"key-readonly"));
    let toml = format!(
        r#"
profile = "dev"

[gateway]
facade_spotlight = true

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

[security]
policy_dir = "{}"

[[api_keys]]
id = "reader"
key_hash = "{hash_ro}"
tenant = "acme"
scopes = ["read:all"]

[[branches]]
id = "kb_vec"
protocol = "vector"
trust = "T2"

[branches.vector]
backend = "chroma"
endpoint = "{}"
allow_insecure = true
"#,
        sqlite_path.display(),
        policies_dir.display(),
        srv.url(),
    );
    let sf = load_vec_server_file(dir.path(), &toml);
    let assembled = assemble(
        &sf,
        &ChromaBranchFactory {
            endpoint: srv.url(),
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&assembled.app_state));
    let (mcp_status, mcp_body) = post_mcp_json(
        &app,
        "key-readonly",
        "tools/call",
        Some("gap_query"),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "gap_query",
                "arguments": {
                    "query": "{ searchVectors(input: { space: \"docs\", vector: [1.0, 0.0, 0.0, 0.0], topK: 1 }) { id score payload } }"
                },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(mcp_status, StatusCode::OK, "mcp={mcp_body}");
    let mcp_text = serde_json::to_string(&mcp_body).unwrap();
    assert!(
        mcp_text.contains("<gap:untrusted") && mcp_text.contains("</gap:untrusted>"),
        "missing spotlight wrapper: {mcp_text}"
    );
    assert!(!state.lock().await.bearer_leak_detected);
}

fn load_vec_server_file(dir: &std::path::Path, toml_str: &str) -> ServerFile {
    let path = dir.join("gap.toml");
    std::fs::write(&path, toml_str).unwrap();
    ServerFile::load(&path).unwrap()
}
