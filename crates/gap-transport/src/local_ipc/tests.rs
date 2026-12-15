use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::stream;
use gap_core::clock::{Clock, Timestamp};
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::error::ErrorCode;
use gap_core::ids::{BranchId, BranchUid, TenantId};
use gap_core::snapshot::{BranchStatus, Endpoint, Protocol, Snapshot, TrustTier};
use gap_core::traits::{GraphqlEngine as _, GraphqlRequest};
use gap_core::transport_mode::TransportOrigin;
use gap_exec::ConnectorRegistry;
use gap_ngc_sdk::core::{ServerConfig, ServerCore};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_ngc_sdk::mock::MockConnector;
use gap_ngc_sdk::testing::{InMemoryGrpcHandle, in_memory_grpc};
use gap_ngc_sdk::uds::{bind_secure_uds, socket_owner_uid};
use gap_plan::PlanCache;
use gap_proto::ngc::v1::{
    Capabilities as ProtoCapabilities, Complete, ConnectorDescription, Limits as ProtoLimits,
    MetaSummary, OpKind as ProtoOpKind, OperationDescriptor as ProtoOp, QueryResponse, RowSetChunk,
    SideEffectHint, query_response,
};
use gap_sec::authz::{
    CompiledPolicySet, DEFAULT_CEDAR_POLICIES, DEFAULT_CEDAR_SCHEMA, PolicyStore,
};
use gap_snapshot::{BranchInput, SnapshotBuilder, SnapshotHandle, compose};
use gap_testkit::clock::test_clock;
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{LocalIpcClient, LocalIpcServeOptions, UdsAuthPolicy, serve_ndjson_stream};
use crate::{
    ApiKeyRecord, AppState, Profile, ResponseCache, ResponseCacheConfig, TransportConfig,
    TransportEngine, TransportMetrics,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

static IPC_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    fn new(prefix: &str) -> std::io::Result<Self> {
        let seq = IPC_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ShortTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct IpcTestHarness {
    state: Arc<AppState>,
    shop_mock: MockConnector,
    _grpc: InMemoryGrpcHandle,
}

fn rows_response(rows: Vec<Value>) -> QueryResponse {
    QueryResponse {
        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
            foreach_index: 0,
            rows: rows
                .iter()
                .filter_map(|v| v.as_object().map(json_map_to_prost_struct))
                .collect(),
            last_for_index: true,
            error: None,
        })),
    }
}

fn complete_response() -> QueryResponse {
    QueryResponse {
        chunk: Some(query_response::Chunk::Complete(Complete {
            upstream_calls: 1,
            ..Complete::default()
        })),
    }
}

fn build_shop_input(uid: BranchUid) -> TestResult<BranchInput> {
    let sdl = r#"
type Order {
    id: ID!
    sku: String!
    totalCents: Int! @cost(weight: 2)
}

type Query {
    order(id: ID!): Order @cost(weight: 2)
    shopVersion: String! @cost(weight: 1)
}
"#;

    let make_op = |name: &str, weight: u32| ProtoOp {
        name: name.to_owned(),
        kind: ProtoOpKind::Query as i32,
        description: format!("shop.{name}"),
        input_schema: None,
        output_schema: None,
        side_effect_hint: SideEffectHint::SeNone as i32,
        idempotent_hint: true,
        supports_dry_run: false,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: weight,
        pagination: 0,
        key_fields: Vec::new(),
        annotations: HashMap::new(),
    };

    Ok(BranchInput {
        id: BranchId::new("shop").map_err(|e| format!("{e:?}"))?,
        uid,
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://shop.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: "shop".to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
            spec_hash: "11".repeat(32),
            capabilities: Some(ProtoCapabilities::default()),
            limits: Some(ProtoLimits {
                max_batch_size: 64,
                max_in_flight: 64,
                max_page_size: 200,
                default_timeout_ms: 120_000,
                max_response_bytes: 4_194_304,
            }),
            schema_sdl: sdl.to_owned(),
            operations: vec![make_op("order", 2), make_op("shopVersion", 1)],
            meta: Some(MetaSummary {
                node_categories: Vec::new(),
                edge_predicates: Vec::new(),
                synopsis_hint: "shop-v1".to_owned(),
            }),
            auth: None,
        },
        status: BranchStatus::Active,
    })
}

fn build_harness(
    config: TransportConfig,
    policy_store: Option<Arc<PolicyStore>>,
    response_cache: Option<Arc<ResponseCache>>,
) -> TestResult<IpcTestHarness> {
    let clock = test_clock();
    let clock_dyn: Arc<dyn Clock> = clock;
    let uid =
        BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").map_err(|e| format!("{e:?}"))?;
    let base = Snapshot::empty_for_tenant(0, config.default_tenant.clone());
    let comp = compose(&[build_shop_input(uid)?]).map_err(|e| format!("{e:?}"))?;
    let ts = Timestamp::from_unix_millis(1_761_900_001_000).map_err(|e| format!("{e:?}"))?;
    let snap = SnapshotBuilder::new(&base, comp)
        .built_at(ts)
        .builder("local-ipc-test")
        .build();
    let snapshot_handle = Arc::new(SnapshotHandle::new(snap));

    let shop_mock = MockConnector::new().on_query(|req, _scope| {
        let rows = match req.operation.as_str() {
            "shopVersion" => vec![json!({ "value": "shop-gen1" })],
            "order" => {
                let args = req.arguments.as_ref().map(prost_struct_to_json_map);
                let id = args
                    .as_ref()
                    .and_then(|m| m.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("ord-1")
                    .to_owned();
                vec![json!({
                    "id": id,
                    "sku": "SKU-IPC",
                    "totalCents": 4200
                })]
            }
            _ => Vec::new(),
        };
        Ok(Box::pin(stream::iter(vec![
            Ok(rows_response(rows)),
            Ok(complete_response()),
        ])))
    });

    let cfg = ServerConfig::default()
        .with_clock(Arc::clone(&clock_dyn))
        .with_max_in_flight(64);
    let core = Arc::new(ServerCore::new(shop_mock.clone(), cfg));
    let (grpc_client, grpc_handle) = in_memory_grpc(core);

    let registry = Arc::new(
        ConnectorRegistry::builder()
            .register(uid, Arc::new(grpc_client), 64)
            .build(),
    );

    let mut state = AppState::new(
        snapshot_handle,
        registry,
        Arc::new(PlanCache::default()),
        config,
        Arc::new(TransportMetrics::new()),
    )
    .with_clock(clock_dyn);

    state.policy_store = policy_store;
    if let Some(cache) = response_cache {
        state = state.with_response_cache(cache);
    }

    Ok(IpcTestHarness {
        state: Arc::new(state),
        shop_mock,
        _grpc: grpc_handle,
    })
}

fn origin_aware_cedar_schema() -> TestResult<String> {
    let needle = "    scopes: Set<String>\n};";
    if !DEFAULT_CEDAR_SCHEMA.contains(needle) {
        return Err("DEFAULT_CEDAR_SCHEMA principal shape changed unexpectedly".into());
    }
    Ok(DEFAULT_CEDAR_SCHEMA.replacen(
        needle,
        "    scopes: Set<String>,\n    transport_origin?: String,\n    transport_uid?: String\n};",
        1,
    ))
}

#[cfg(unix)]
mod unix_tests {
    use std::os::unix::fs::MetadataExt as _;

    use super::*;
    use crate::local_ipc::serve_unix_listener;

    // spec: FED-020, OPS-051, OPS-055
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_ipc_uds_executes_standard_graphql_ndjson_with_0700_0600_and_graceful_shutdown()
    -> TestResult {
        let harness = build_harness(TransportConfig::for_profile(Profile::Dev), None, None)?;
        let tmp = ShortTempDir::new("li0")?;
        let run_dir = tmp.path().join("r");
        let sock_path = run_dir.join("g.sock");

        let listener = bind_secure_uds(&sock_path)?;
        let dir_mode = std::fs::symlink_metadata(&run_dir)?.mode() & 0o777;
        let sock_mode = std::fs::symlink_metadata(&sock_path)?.mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);

        let owner_uid = socket_owner_uid(&sock_path)?;
        let shutdown = CancellationToken::new();
        let srv_handle = tokio::spawn({
            let state = Arc::clone(&harness.state);
            let shutdown = shutdown.clone();
            async move {
                serve_unix_listener(
                    listener,
                    owner_uid,
                    state,
                    LocalIpcServeOptions {
                        shutdown_grace: Duration::from_secs(2),
                        ..LocalIpcServeOptions::default()
                    },
                    shutdown,
                )
                .await
            }
        });

        let mut client = LocalIpcClient::connect_unix(&sock_path).await?;
        let mut vars = Map::new();
        vars.insert("id".to_owned(), Value::String("ord-9".to_owned()));
        let resp = client
            .execute(&GraphqlRequest {
                query: Some(
                    "query GetOrder($id: ID!) { order(id: $id) { id sku totalCents } }".to_owned(),
                ),
                operation_name: Some("GetOrder".to_owned()),
                variables: vars,
                extensions: Map::new(),
            })
            .await?;
        assert!(
            resp.errors.is_empty(),
            "unexpected errors: {:?}",
            resp.errors
        );
        assert_eq!(
            resp.data,
            Some(json!({
                "order": {
                    "id": "ord-9",
                    "sku": "SKU-IPC",
                    "totalCents": 4200
                }
            }))
        );

        // Also accepts raw `{ "query", "variables": null, "operationName": null }` JSON framing.
        let raw_resp = client
            .execute_raw_json(
                r#"{"query":"{ shopVersion }","variables":null,"operationName":null}"#,
            )
            .await?;
        assert!(raw_resp.errors.is_empty(), "{:?}", raw_resp.errors);
        assert_eq!(raw_resp.data, Some(json!({ "shopVersion": "shop-gen1" })));

        drop(client);
        shutdown.cancel();
        srv_handle.await??;
        Ok(())
    }

    // spec: FED-020, OPS-056
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_ipc_rejects_mismatched_peer_uid_and_enforces_origin_cedar_and_cache_isolation()
    -> TestResult {
        let tmp = ShortTempDir::new("li1")?;
        let sock_path = tmp.path().join("r").join("c.sock");
        let schema = origin_aware_cedar_schema()?;

        // 1. Mismatched peer UID must fail closed with GAP_UNAUTHENTICATED.
        let harness1 = build_harness(TransportConfig::for_profile(Profile::Prod), None, None)?;
        let listener1 = bind_secure_uds(&sock_path)?;
        let actual_uid = socket_owner_uid(&sock_path)?;
        let wrong_uid = actual_uid.saturating_add(1);
        let shutdown1 = CancellationToken::new();
        let srv1 = tokio::spawn({
            let state = Arc::clone(&harness1.state);
            let shutdown = shutdown1.clone();
            async move {
                serve_unix_listener(
                    listener1,
                    actual_uid,
                    state,
                    LocalIpcServeOptions::default()
                        .with_auth(UdsAuthPolicy::owner_only().with_expected_owner_uid(wrong_uid)),
                    shutdown,
                )
                .await
            }
        });

        let mut client1 = LocalIpcClient::connect_unix(&sock_path).await?;
        let unauth_resp = client1
            .execute(&GraphqlRequest {
                query: Some("{ shopVersion }".to_owned()),
                ..GraphqlRequest::default()
            })
            .await?;
        assert!(!unauth_resp.errors.is_empty());
        assert_eq!(unauth_resp.errors[0].code(), ErrorCode::Unauthenticated);
        drop(client1);
        shutdown1.cancel();
        srv1.await??;
        let _ = std::fs::remove_file(&sock_path);

        // 2. Cedar forbid referencing `principal.transport_origin == "local_unix_socket"` & `principal.transport_uid`
        // denies local_ipc traffic deterministically.
        let forbid_policy = format!(
            r#"forbid (principal, action, resource) when {{
                principal has transport_origin && principal.transport_origin == "local_unix_socket"
                && principal has transport_uid && principal.transport_uid == "{actual_uid}"
            }};"#
        );
        let compiled_forbid =
            CompiledPolicySet::compile(&schema, &[DEFAULT_CEDAR_POLICIES, &forbid_policy])
                .map_err(|e| format!("{e:?}"))?;
        let policy_store = Arc::new(PolicyStore::new(compiled_forbid));
        let harness2 = build_harness(
            TransportConfig::for_profile(Profile::Prod),
            Some(Arc::clone(&policy_store)),
            None,
        )?;

        let listener2 = bind_secure_uds(&sock_path)?;
        let shutdown2 = CancellationToken::new();
        let srv2 = tokio::spawn({
            let state = Arc::clone(&harness2.state);
            let shutdown = shutdown2.clone();
            async move {
                serve_unix_listener(
                    listener2,
                    wrong_uid,
                    state,
                    LocalIpcServeOptions::default().with_auth(
                        UdsAuthPolicy::owner_only().with_allowed_peer_uids([actual_uid]),
                    ),
                    shutdown,
                )
                .await
            }
        });

        let mut client2 = LocalIpcClient::connect_unix(&sock_path).await?;
        let denied = client2
            .execute(&GraphqlRequest {
                query: Some("{ order(id: \"ord-1\") { id } }".to_owned()),
                ..GraphqlRequest::default()
            })
            .await?;
        assert!(denied.data.is_none());
        assert!(!denied.errors.is_empty());
        assert_eq!(denied.errors[0].code(), ErrorCode::Forbidden);

        // Hot-swap policy to forbid only `http_server`: local_unix_socket now succeeds!
        let allow_local_policy = r#"forbid (principal, action, resource) when {
            principal has transport_origin && principal.transport_origin == "http_server"
        };"#;
        let _ = policy_store
            .reload(&schema, &[DEFAULT_CEDAR_POLICIES, allow_local_policy])
            .map_err(|e| format!("{e:?}"))?;
        let allowed = client2
            .execute(&GraphqlRequest {
                query: Some("{ order(id: \"ord-1\") { id } }".to_owned()),
                ..GraphqlRequest::default()
            })
            .await?;
        assert!(allowed.errors.is_empty(), "{:?}", allowed.errors);
        assert_eq!(allowed.data, Some(json!({ "order": { "id": "ord-1" } })));

        drop(client2);
        shutdown2.cancel();
        srv2.await??;
        let _ = std::fs::remove_file(&sock_path);

        // 3. ResponseCache isolates `LocalUnixSocket` entries from `HttpServer` entries (`OPS-056`).
        let cache = Arc::new(ResponseCache::new(ResponseCacheConfig::enabled_default()));
        let harness3 = build_harness(
            TransportConfig::for_profile(Profile::Dev),
            None,
            Some(Arc::clone(&cache)),
        )?;
        let listener3 = bind_secure_uds(&sock_path)?;
        let shutdown3 = CancellationToken::new();
        let srv3 = tokio::spawn({
            let state = Arc::clone(&harness3.state);
            let shutdown = shutdown3.clone();
            async move {
                serve_unix_listener(
                    listener3,
                    actual_uid,
                    state,
                    LocalIpcServeOptions::default(),
                    shutdown,
                )
                .await
            }
        });

        let mut client3 = LocalIpcClient::connect_unix(&sock_path).await?;
        let req = GraphqlRequest {
            query: Some("{ order(id: \"ord-77\") { id sku } }".to_owned()),
            ..GraphqlRequest::default()
        };
        let first = client3.execute(&req).await?;
        assert!(first.errors.is_empty(), "{:?}", first.errors);
        let after_first = harness3.shop_mock.total_calls();
        assert_eq!(after_first, 1);

        // Repeat over local_ipc -> cache hit (mock call count remains 1).
        let second = client3.execute(&req).await?;
        assert!(second.errors.is_empty());
        assert_eq!(harness3.shop_mock.total_calls(), 1);

        // Execute identical query for same logical principal ID but with `HttpServer` origin:
        // cache key visibility hash must differ and miss cache (mock call count increments to 2).
        let engine = TransportEngine::new(Arc::clone(&harness3.state));
        let mut http_principal = Principal::new(
            format!("local-uid:{actual_uid}"),
            PrincipalKind::Agent,
            TenantId::default_tenant(),
        )
        .with_transport_origin(TransportOrigin::HttpServer, None, None);
        http_principal.scopes.insert("read".to_owned());
        http_principal.scopes.insert("read:all".to_owned());
        let http_ctx = RequestContext::try_new(
            Uuid::now_v7(),
            TenantId::default_tenant(),
            http_principal,
            harness3.state.clock.now_instant() + Duration::from_secs(10),
            Budget::new(10_000),
            TraceCtx::generate_root(true),
            0,
            None,
            harness3.state.snapshot.pin(),
        )
        .map_err(|e| format!("{e:?}"))?;
        let http_resp = engine.execute(&http_ctx, req).await;
        assert!(http_resp.errors.is_empty(), "{:?}", http_resp.errors);
        assert_eq!(harness3.shop_mock.total_calls(), 2);

        drop(client3);
        shutdown3.cancel();
        srv3.await??;
        Ok(())
    }

    // spec: OPS-056
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_ipc_rejects_spoofed_origin_attributes_and_invalid_bearer_credentials()
    -> TestResult {
        let mut cfg = TransportConfig::for_profile(Profile::Prod);
        let secret_hex = blake3::hash(b"valid-local-token").to_hex().to_string();
        cfg.api_keys.push(ApiKeyRecord {
            id: "local-agent".to_owned(),
            blake3_hex: secret_hex,
            tenant: TenantId::default_tenant(),
            scopes: ["read", "read:all"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        });

        let schema = origin_aware_cedar_schema()?;
        // Policy permits ONLY LocalUnixSocket and explicitly forbids HttpServer/InProcess.
        let policy = r#"forbid (principal, action, resource) when {
            !(principal has transport_origin && principal.transport_origin == "local_unix_socket")
        };"#;
        let compiled = CompiledPolicySet::compile(&schema, &[DEFAULT_CEDAR_POLICIES, policy])
            .map_err(|e| format!("{e:?}"))?;
        let harness = build_harness(cfg, Some(Arc::new(PolicyStore::new(compiled))), None)?;

        let tmp = ShortTempDir::new("li2")?;
        let sock_path = tmp.path().join("r").join("sp.sock");
        let listener = bind_secure_uds(&sock_path)?;
        let owner_uid = socket_owner_uid(&sock_path)?;
        let shutdown = CancellationToken::new();
        let srv = tokio::spawn({
            let state = Arc::clone(&harness.state);
            let shutdown = shutdown.clone();
            async move {
                serve_unix_listener(
                    listener,
                    owner_uid,
                    state,
                    LocalIpcServeOptions::default(),
                    shutdown,
                )
                .await
            }
        });

        let mut client = LocalIpcClient::connect_unix(&sock_path).await?;
        for spoof_line in [
            r#"{"query":"{ shopVersion }","transport_origin":"http_server"}"#,
            r#"{"query":"{ shopVersion }","transportOrigin":"in_process"}"#,
            r#"{"query":"{ shopVersion }","extensions":{"gap":{"transport_origin":"grpc_server","transport_uid":"0"}}}"#,
            r#"{"query":"{ shopVersion }","headers":{"x-transport-origin":"http_server"}}"#,
            r#"{"query":"{ shopVersion }","extensions":{"transport_fingerprint":"deadbeef"}}"#,
        ] {
            let resp = client.execute_raw_json(spoof_line).await?;
            assert!(resp.data.is_none());
            assert!(!resp.errors.is_empty(), "spoof `{spoof_line}` must fail");
            assert_eq!(resp.errors[0].code(), ErrorCode::ValidationError);
        }

        // Invalid explicit Bearer token fails closed with Unauthenticated even when UID matches.
        let bad_auth = client
            .execute_raw_json(
                r#"{"query":"{ shopVersion }","authorization":"Bearer invalid-secret"}"#,
            )
            .await?;
        assert!(bad_auth.data.is_none());
        assert_eq!(bad_auth.errors[0].code(), ErrorCode::Unauthenticated);

        // Valid explicit Bearer token succeeds and STILL gets LocalUnixSocket provenance stamped.
        let good_auth = client
            .execute_raw_json(
                r#"{"query":"{ shopVersion }","authorization":"Bearer valid-local-token"}"#,
            )
            .await?;
        assert!(good_auth.errors.is_empty(), "{:?}", good_auth.errors);
        assert_eq!(good_auth.data, Some(json!({ "shopVersion": "shop-gen1" })));
        assert_eq!(harness.shop_mock.total_calls(), 1);

        drop(client);
        shutdown.cancel();
        srv.await??;
        Ok(())
    }
}

// spec: OPS-051, OPS-055
#[tokio::test]
async fn local_ipc_enforces_bounded_lines_malformed_json_and_config_validation() -> TestResult {
    let mut cfg = TransportConfig::for_profile(Profile::Dev);
    cfg.local_ipc.enabled = true;
    cfg.local_ipc.unix_socket = Some("/var/run/gap/local.sock".to_owned());
    cfg.validate()?;

    let mut bad_ttl = cfg.clone();
    bad_ttl.local_ipc.stdio_idle_ttl_ms = 500;
    assert!(bad_ttl.validate().is_err());

    let mut bad_sock = cfg.clone();
    bad_sock.local_ipc.unix_socket = Some("https://wrong-scheme/sock".to_owned());
    assert!(bad_sock.validate().is_err());

    let harness = build_harness(cfg, None, None)?;
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (srv_read, srv_write) = tokio::io::split(server_io);
    let (cli_read, cli_write) = tokio::io::split(client_io);

    let shutdown = CancellationToken::new();
    let srv_handle = tokio::spawn(serve_ndjson_stream(
        srv_read,
        srv_write,
        Arc::clone(&harness.state),
        LocalIpcServeOptions {
            max_request_bytes: Some(1024),
            ..LocalIpcServeOptions::default()
        }
        .with_origin(TransportOrigin::LocalStdio),
        Some(1000),
        shutdown.clone(),
    ));

    let mut client = LocalIpcClient::from_io(cli_read, cli_write);
    let malformed = client.execute_raw_json("{not-json").await?;
    assert_eq!(malformed.errors[0].code(), ErrorCode::ParseError);

    let oversized_query = format!(
        r#"{{"query":"{{ order(id: \"{}\") {{ id }} }}"}}"#,
        "x".repeat(2048)
    );
    let oversized_resp = client.execute_raw_json(&oversized_query).await?;
    assert_eq!(oversized_resp.errors[0].code(), ErrorCode::ValidationError);

    drop(client);
    shutdown.cancel();
    srv_handle.await??;
    Ok(())
}

// spec: OPS-058, FED-029
#[tokio::test]
async fn local_ipc_auto_negotiates_gapb_binary_pipelining_and_batch_authz_isolation()
-> TestResult<()> {
    use gap_proto::wire::GapWireHeader;

    // Seed strict Cedar policy: allow Query on tenant "acme" only;
    // tenant "beta" is denied per item (`INV-04`, `INV-09`, `FED-029`).
    let compiled = CompiledPolicySet::compile(
        DEFAULT_CEDAR_SCHEMA,
        &[r#"
        permit(
            principal,
            action,
            resource
        ) when {
            principal.tenant == "acme"
        };
        "#],
    )
    .expect("compile cedar");
    let policy_store = Arc::new(PolicyStore::new(compiled));

    let mut cfg = TransportConfig::for_profile(Profile::Prod);
    cfg.api_keys = vec![
        crate::ApiKeyRecord::from_raw_key(
            "acme-reader",
            "key-acme",
            TenantId::new("acme")?,
            ["read".to_owned()].into(),
        ),
        crate::ApiKeyRecord::from_raw_key(
            "beta-reader",
            "key-beta",
            TenantId::new("beta")?,
            ["read".to_owned()].into(),
        ),
    ];
    let harness = build_harness(cfg, Some(policy_store), None)?;

    // 1. Binary GAPB single, concurrent pipelined, and mixed-authz batch on one persistent duplex.
    {
        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let (srv_read, srv_write) = tokio::io::split(server_io);
        let (cli_read, cli_write) = tokio::io::split(client_io);

        let shutdown = CancellationToken::new();
        let srv_handle = tokio::spawn(serve_ndjson_stream(
            srv_read,
            srv_write,
            Arc::clone(&harness.state),
            LocalIpcServeOptions::default().with_origin(TransportOrigin::LocalUnixSocket),
            Some(1000),
            shutdown.clone(),
        ));

        let mut client = LocalIpcClient::from_io(cli_read, cli_write);
        let single_req = GraphqlRequest {
            query: Some("{ order(id: \"o-1\") { id } }".to_owned()),
            operation_name: None,
            variables: Map::new(),
            extensions: Map::new(),
        };
        let acme_hdr = vec![GapWireHeader {
            key: "authorization".to_owned(),
            value: "Bearer key-acme".to_owned(),
        }];
        let beta_hdr = vec![GapWireHeader {
            key: "authorization".to_owned(),
            value: "Bearer key-beta".to_owned(),
        }];

        let single_resp = client
            .execute_binary_with_headers(&single_req, acme_hdr.clone(), None)
            .await?;
        assert!(
            single_resp.errors.is_empty(),
            "single binary resp errors: {:?}",
            single_resp.errors
        );

        // Concurrent pipelined requests over one stream.
        let pipe_resps = client
            .execute_binary_pipelined(vec![
                (single_req.clone(), acme_hdr.clone()),
                (single_req.clone(), acme_hdr.clone()),
                (single_req.clone(), acme_hdr.clone()),
            ])
            .await?;
        assert_eq!(pipe_resps.len(), 3);
        for r in &pipe_resps {
            assert!(r.errors.is_empty(), "pipelined error: {:?}", r.errors);
        }

        // Batch containing one authorized item (acme) and one denied item (beta) -> strictly isolated!
        let batch_resps = client
            .execute_binary_batch(vec![
                (single_req.clone(), acme_hdr.clone()),
                (single_req.clone(), beta_hdr),
            ])
            .await?;
        assert_eq!(batch_resps.len(), 2);
        assert!(batch_resps[0].errors.is_empty());
        assert!(
            !batch_resps[1].errors.is_empty(),
            "beta item in batch MUST fail Cedar authz independently (`FED-029`)"
        );

        // Spoofed origin header rejected fail-closed (`OPS-056`).
        let spoof_resp = client
            .execute_binary_with_headers(
                &single_req,
                vec![
                    GapWireHeader {
                        key: "authorization".to_owned(),
                        value: "Bearer key-acme".to_owned(),
                    },
                    GapWireHeader {
                        key: "x-gap-transport-origin".to_owned(),
                        value: "remote_http".to_owned(),
                    },
                ],
                None,
            )
            .await?;
        assert_eq!(spoof_resp.errors[0].code(), ErrorCode::ValidationError);

        drop(client);
        shutdown.cancel();
        srv_handle.await??;
    }

    // 2. Legacy NDJSON continues working on a separate stream cleanly (`OPS-058`).
    {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (srv_read, srv_write) = tokio::io::split(server_io);
        let (cli_read, cli_write) = tokio::io::split(client_io);

        let shutdown = CancellationToken::new();
        let srv_handle = tokio::spawn(serve_ndjson_stream(
            srv_read,
            srv_write,
            Arc::clone(&harness.state),
            LocalIpcServeOptions::default(),
            Some(1000),
            shutdown.clone(),
        ));

        let mut client = LocalIpcClient::from_io(cli_read, cli_write);
        let resp = client
            .execute_raw_json(
                r#"{"query":"{ order(id: \"o-1\") { id } }","authorization":"Bearer key-acme"}"#,
            )
            .await?;
        assert!(
            resp.errors.is_empty(),
            "legacy ndjson err: {:?}",
            resp.errors
        );

        drop(client);
        shutdown.cancel();
        srv_handle.await??;
    }

    Ok(())
}
