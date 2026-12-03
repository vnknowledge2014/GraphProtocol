use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use futures_util::stream;
use gap_core::ids::BranchUid;
use gap_core::snapshot::BranchStatus;
use gap_core::traits::BoxFuture;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_proto::ngc::v1::{
    Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, OpKind,
    OperationDescriptor, Protocol as ProtoProtocol, QueryResponse, RowSetChunk, SideEffectHint,
    query_response,
};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_server::assemble::{
    BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, assemble_default,
    assemble_with_persisted_store, wrap_connector,
};
use gap_server::run::{Shutdown, serve_dual_stack_with_shutdown};
use gap_transport::{Http3TlsConfig, ServeOptions, TcpTlsConfig, serve_tls};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt as _;

fn repo_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonical repo root")
}

fn setup_policies(
    dir: &Path,
    extra_cedar: Option<&str>,
    with_t2_permit: bool,
) -> std::path::PathBuf {
    let dst = dir.join("policies");
    fs::create_dir_all(&dst).unwrap();
    let src = repo_root().join("policies");
    fs::copy(
        src.join("schema.cedarschema"),
        dst.join("schema.cedarschema"),
    )
    .unwrap();
    fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
    if with_t2_permit {
        fs::write(
            dst.join("02_permit_test.cedar"),
            r#"
@id("permit-all-r38-p2")
permit (
principal,
action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask", Action::"DecideApproval"],
resource
) when {
principal.tenant == resource.tenant
};
"#,
        )
        .unwrap();
    }
    if let Some(extra) = extra_cedar {
        fs::write(dst.join("03_extra.cedar"), extra).unwrap();
    }
    dst
}

async fn post_json(
    app: &Router,
    uri: &str,
    bearer: &str,
    body: Value,
) -> (StatusCode, Value, String) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed, raw)
}

#[derive(Clone)]
struct ShopOnlyFactory {
    shop_calls: Arc<AtomicUsize>,
}

impl BranchFactory for ShopOnlyFactory {
    fn build_branch<'a>(
        &'a self,
        _server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a gap_core::config::BranchSpec,
        _branch_uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let bid = branch.id.as_str().to_owned();
        let shop_calls = Arc::clone(&self.shop_calls);
        Box::pin(async move {
            let sdl = r#"
type Order { id: ID! sku: String! }
type Query {
orders: [Order!]! @cost(weight: 1)
}
"#;
            let desc = ConnectorDescription {
                connector_id: bid,
                connector_version: "1.0.0".to_owned(),
                ngc_version: "gap/0.1".to_owned(),
                protocol: ProtoProtocol::Grpc as i32,
                spec_hash: "aa".repeat(32),
                capabilities: Some(Capabilities {
                    foreach_batch: true,
                    ..Capabilities::default()
                }),
                limits: Some(Limits {
                    max_batch_size: 64,
                    max_in_flight: 64,
                    max_page_size: 100,
                    default_timeout_ms: 10_000,
                    max_response_bytes: 1_048_576,
                }),
                schema_sdl: sdl.to_owned(),
                operations: vec![OperationDescriptor {
                    name: "orders".to_owned(),
                    kind: OpKind::Query as i32,
                    description: "orders".to_owned(),
                    side_effect_hint: SideEffectHint::SeNone as i32,
                    idempotent_hint: true,
                    cost_weight: 1,
                    ..OperationDescriptor::default()
                }],
                ..ConnectorDescription::default()
            };
            let conn = MockConnector::new()
                .on_describe(move |_, _| {
                    Ok(DescribeResponse {
                        description: Some(desc.clone()),
                        ..DescribeResponse::default()
                    })
                })
                .on_query(move |_, _| {
                    shop_calls.fetch_add(1, Ordering::SeqCst);
                    let row = json!({ "id": "ord-1", "sku": "restricted_space" });
                    Ok(Box::pin(stream::iter(vec![
                        Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                foreach_index: 0,
                                rows: vec![json_map_to_prost_struct(row.as_object().unwrap())],
                                last_for_index: true,
                                error: None,
                            })),
                        }),
                        Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Complete(Complete {
                                upstream_calls: 1,
                                ..Complete::default()
                            })),
                        }),
                    ])))
                });
            wrap_connector(&branch.id, conn).await
        })
    }
}

// spec: FED-005, ING-052
#[tokio::test]
async fn r38_p2_bug1_fetch_remote_describe_polls_https_http_peer_to_quarantined() {
    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(dir.path(), None, true);
    let (cert_pem, key_pem) = Http3TlsConfig::self_signed_pem_with_spiffe_for_dev(
        &["localhost".to_owned(), "127.0.0.1".to_owned()],
        "spiffe://cluster.local/ns/gap/sa/http-drift-peer",
    )
    .unwrap();
    let peer_tls = TcpTlsConfig::from_pem(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        Some(cert_pem.as_bytes()),
        true,
    )
    .unwrap();

    let describe_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&describe_hits);
    let peer_app = Router::new().route(
        "/gap/ngc/v1/Describe",
        axum::routing::post(move || {
            let hits = Arc::clone(&hits_clone);
            async move {
                let hit = hits.fetch_add(1, Ordering::SeqCst) + 1;
                let (sdl, hash) = if hit == 1 {
                    (
                        "type Order { id: ID! sku: String! }\ntype Query { orders(first: Int): [Order!]! }",
                        "11".repeat(32),
                    )
                } else {
                    (
                        "type Order { id: ID! sku: Int! }\ntype Query { orders(first: Int): [Order!]! }",
                        "22".repeat(32),
                    )
                };
                let resp_json = json!({
                    "notModified": false,
                    "description": {
                        "connectorId": "peer_http",
                        "connectorVersion": format!("1.0.{hit}"),
                        "ngcVersion": "gap/0.1",
                        "protocol": 2,
                        "specHash": hash,
                        "schemaSdl": sdl,
                        "operations": [{
                            "name": "orders",
                            "kind": 1,
                            "description": "orders",
                            "sideEffectHint": 1,
                            "idempotentHint": true,
                            "costWeight": 1,
                            "annotations": {
                                gap_ngc_peer::ANN_PEER_NODE_ID: "http-drift-node"
                            }
                        }]
                    }
                });
                axum::Json(resp_json)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = serve_tls(
            listener,
            peer_app,
            async move {
                let _ = stop_rx.await;
            },
            ServeOptions::default(),
            peer_tls,
        )
        .await;
    });

    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let toml = format!(
        r#"
profile = "dev"
[gateway]
default_tenant = "default"
[storage]
sqlite_path = "{}"
[security]
policy_dir = "{}"
[auth]
allow_anonymous = false
[federation]
inbound_enabled = false
node_id = "agg-node"
[federation.mtls]
require_client_cert = true
ca_cert_secret = "env://R38_PEER_CA"
cert_secret = "env://R38_CLI_CERT"
key_secret = "env://R38_CLI_KEY"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[branches]]
id = "peer_http"
protocol = "peer"
trust = "T2"
[branches.peer]
endpoint = "https://{addr}"
transport = "http"
allow_insecure = true
pinned_spiffe_id = "spiffe://cluster.local/ns/gap/sa/http-drift-peer"
"#,
        dir.path().join("state/gap.db").display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let mut env_map = BTreeMap::new();
    env_map.insert("R38_PEER_CA".to_owned(), cert_pem.clone());
    env_map.insert("R38_CLI_CERT".to_owned(), cert_pem);
    env_map.insert("R38_CLI_KEY".to_owned(), key_pem);
    env_map.insert("GAP_DRIFT_POLL_INTERVAL_MS".to_owned(), "40".to_owned());
    let sf = ServerFile::load_with_env(&toml_path, env_map).unwrap();

    let asm = assemble_default(&sf)
        .await
        .expect("initial https HTTP peer assemble");
    assert_eq!(describe_hits.load(Ordering::SeqCst), 1);

    let mut quarantined = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap = asm.app_state.snapshot.pin();
        if snap
            .branches
            .values()
            .any(|b| b.id.as_str() == "peer_http" && b.status == BranchStatus::Quarantined)
        {
            quarantined = true;
            break;
        }
    }
    let final_hits = describe_hits.load(Ordering::SeqCst);
    assert!(
        final_hits >= 2,
        "https:// HTTP peer drift poll must reach Describe over TLS, hits={final_hits}"
    );
    assert!(
        quarantined,
        "https:// HTTP peer breaking schema change must transition branch to Quarantined"
    );

    let _ = stop_tx.send(());
    let _ = srv_task.await;
}

// spec: FED-008, SEC-001
#[tokio::test]
async fn r38_p2_bug2_pinned_spiffe_id_enforced_for_http_and_grpc_peers() {
    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(dir.path(), None, true);

    let (rogue_cert, rogue_key) = Http3TlsConfig::self_signed_pem_with_spiffe_for_dev(
        &["localhost".to_owned(), "127.0.0.1".to_owned()],
        "spiffe://cluster.local/ns/gap/sa/rogue-peer",
    )
    .unwrap();
    let (no_uri_cert, no_uri_key) =
        Http3TlsConfig::self_signed_pem_for_dev(&["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();

    let start_peer = |sub: &str, cert: String, key: String| {
        let p_dir = dir.path().join(sub);
        fs::create_dir_all(&p_dir).unwrap();
        let oa = p_dir.join("shop.openapi.json");
        fs::write(
            &oa,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "PeerShop", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let ca_p = p_dir.join("ca.pem");
        let crt_p = p_dir.join("srv.crt");
        let key_p = p_dir.join("srv.key");
        fs::write(&ca_p, &cert).unwrap();
        fs::write(&crt_p, &cert).unwrap();
        fs::write(&key_p, &key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for p in [&ca_p, &crt_p, &key_p] {
                fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let toml = format!(
            r#"
profile = "dev"
[gateway]
default_tenant = "default"
[storage]
sqlite_path = "{}"
[security]
policy_dir = "{}"
[auth]
allow_anonymous = false
[server]
tls_cert_secret = "file://{}"
tls_key_secret = "file://{}"
[federation]
inbound_enabled = true
node_id = "peer-{sub}"
[federation.mtls]
require_client_cert = true
ca_cert_secret = "file://{}"
cert_secret = "file://{}"
key_secret = "file://{}"
[[api_keys]]
id = "spiffe://cluster.local/ns/gap/sa/rogue-peer"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
            p_dir.join("state/gap.db").display(),
            pol_dir.display(),
            crt_p.display(),
            key_p.display(),
            ca_p.display(),
            crt_p.display(),
            key_p.display(),
        );
        let toml_p = p_dir.join("gap.toml");
        fs::write(&toml_p, toml).unwrap();
        let sf = ServerFile::load(&toml_p).unwrap();
        (sf, cert, key)
    };

    let (sf_rogue, rogue_ca, rogue_key_pem) = start_peer("rogue", rogue_cert, rogue_key);
    let asm_rogue = assemble(
        &sf_rogue,
        &ShopOnlyFactory {
            shop_calls: Arc::new(AtomicUsize::new(0)),
        },
    )
    .await
    .unwrap();
    assert!(asm_rogue.tcp_tls().is_some());
    let rogue_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rogue_addr = rogue_listener.local_addr().unwrap();
    let (rogue_tx, rogue_rx) = tokio::sync::mpsc::channel(2);
    let rogue_shutdown =
        Shutdown::with_signals(Arc::clone(&asm_rogue.draining), rogue_rx, Arc::new(|_| {}));
    let rogue_task = tokio::spawn(async move {
        let _ =
            serve_dual_stack_with_shutdown(asm_rogue, rogue_listener, None, rogue_shutdown).await;
    });

    let (sf_nouri, nouri_ca, nouri_key_pem) = start_peer("nouri", no_uri_cert, no_uri_key);
    let asm_nouri = assemble(
        &sf_nouri,
        &ShopOnlyFactory {
            shop_calls: Arc::new(AtomicUsize::new(0)),
        },
    )
    .await
    .unwrap();
    assert!(asm_nouri.tcp_tls().is_some());
    let nouri_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nouri_addr = nouri_listener.local_addr().unwrap();
    let (nouri_tx, nouri_rx) = tokio::sync::mpsc::channel(2);
    let nouri_shutdown =
        Shutdown::with_signals(Arc::clone(&asm_nouri.draining), nouri_rx, Arc::new(|_| {}));
    let nouri_task = tokio::spawn(async move {
        let _ =
            serve_dual_stack_with_shutdown(asm_nouri, nouri_listener, None, nouri_shutdown).await;
    });

    for transport_kind in ["http", "grpc"] {
        // 1. Mismatched pinned_spiffe_id must fail closed on both HTTP and gRPC.
        let a_dir = dir.path().join(format!("agg_mismatch_{transport_kind}"));
        fs::create_dir_all(&a_dir).unwrap();
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let a_toml = format!(
            r#"
profile = "dev"
[gateway]
default_tenant = "default"
[storage]
sqlite_path = "{}"
[security]
policy_dir = "{}"
[auth]
allow_anonymous = false
[federation]
inbound_enabled = false
node_id = "agg"
[federation.mtls]
require_client_cert = true
ca_cert_secret = "env://R38_CA"
cert_secret = "env://R38_CLI_CERT"
key_secret = "env://R38_CLI_KEY"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[branches]]
id = "peer_b"
protocol = "peer"
trust = "T1"
[branches.peer]
endpoint = "https://{rogue_addr}"
transport = "{transport_kind}"
allow_insecure = true
pinned_spiffe_id = "spiffe://cluster.local/ns/gap/sa/expected-peer"
"#,
            a_dir.join("state/gap.db").display(),
            pol_dir.display(),
        );
        let a_path = a_dir.join("gap.toml");
        fs::write(&a_path, a_toml).unwrap();
        let mut env_map = BTreeMap::new();
        env_map.insert("R38_CA".to_owned(), rogue_ca.clone());
        env_map.insert("R38_CLI_CERT".to_owned(), rogue_ca.clone());
        env_map.insert("R38_CLI_KEY".to_owned(), rogue_key_pem.clone());
        let sf_a = ServerFile::load_with_env(&a_path, env_map).unwrap();
        let err = assemble_default(&sf_a)
            .await
            .expect_err("mismatched pinned_spiffe_id must reject TLS handshake");
        assert!(
            err.to_string().contains("pinned_spiffe_id")
                || err.to_string().contains("SAN URI")
                || err.to_string().contains("TLS")
                || err.to_string().contains("peer"),
            "unexpected error for {transport_kind} mismatch: {err}"
        );

        // 2. Absent SAN URI on peer certificate must fail closed when pinned_spiffe_id is configured.
        let b_dir = dir.path().join(format!("agg_nouri_{transport_kind}"));
        fs::create_dir_all(&b_dir).unwrap();
        let b_toml = format!(
            r#"
profile = "dev"
[gateway]
default_tenant = "default"
[storage]
sqlite_path = "{}"
[security]
policy_dir = "{}"
[auth]
allow_anonymous = false
[federation]
inbound_enabled = false
node_id = "agg"
[federation.mtls]
require_client_cert = true
ca_cert_secret = "env://R38_CA"
cert_secret = "env://R38_CLI_CERT"
key_secret = "env://R38_CLI_KEY"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[branches]]
id = "peer_b"
protocol = "peer"
trust = "T1"
[branches.peer]
endpoint = "https://{nouri_addr}"
transport = "{transport_kind}"
allow_insecure = true
pinned_spiffe_id = "spiffe://cluster.local/ns/gap/sa/expected-peer"
"#,
            b_dir.join("state/gap.db").display(),
            pol_dir.display(),
        );
        let b_path = b_dir.join("gap.toml");
        fs::write(&b_path, b_toml).unwrap();
        let mut env_nouri = BTreeMap::new();
        env_nouri.insert("R38_CA".to_owned(), nouri_ca.clone());
        env_nouri.insert("R38_CLI_CERT".to_owned(), nouri_ca.clone());
        env_nouri.insert("R38_CLI_KEY".to_owned(), nouri_key_pem.clone());
        let sf_b = ServerFile::load_with_env(&b_path, env_nouri).unwrap();
        assert!(
            assemble_default(&sf_b).await.is_err(),
            "absent SAN URI must reject {transport_kind} handshake when pinned_spiffe_id is set"
        );

        // 3. Exact SPIFFE SAN URI match succeeds on both HTTP and gRPC.
        let c_dir = dir.path().join(format!("agg_match_{transport_kind}"));
        fs::create_dir_all(&c_dir).unwrap();
        let c_toml = format!(
            r#"
profile = "dev"
[gateway]
default_tenant = "default"
[storage]
sqlite_path = "{}"
[security]
policy_dir = "{}"
[auth]
allow_anonymous = false
[federation]
inbound_enabled = false
node_id = "agg"
[federation.mtls]
require_client_cert = true
ca_cert_secret = "env://R38_CA"
cert_secret = "env://R38_CLI_CERT"
key_secret = "env://R38_CLI_KEY"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[branches]]
id = "peer_b"
protocol = "peer"
trust = "T1"
[branches.peer]
endpoint = "https://{rogue_addr}"
transport = "{transport_kind}"
allow_insecure = true
pinned_spiffe_id = "spiffe://cluster.local/ns/gap/sa/rogue-peer"
"#,
            c_dir.join("state/gap.db").display(),
            pol_dir.display(),
        );
        let c_path = c_dir.join("gap.toml");
        fs::write(&c_path, c_toml).unwrap();
        let mut env_ok = BTreeMap::new();
        env_ok.insert("R38_CA".to_owned(), rogue_ca.clone());
        env_ok.insert("R38_CLI_CERT".to_owned(), rogue_ca.clone());
        env_ok.insert("R38_CLI_KEY".to_owned(), rogue_key_pem.clone());
        let sf_c = ServerFile::load_with_env(&c_path, env_ok).unwrap();
        let asm_c = assemble_default(&sf_c).await.unwrap_or_else(|e| {
            panic!("exact pinned_spiffe_id match must succeed ({transport_kind}): {e}")
        });
        let app_c = gap_transport::router(Arc::clone(&asm_c.app_state));
        let (st, body, raw) = post_json(
            &app_c,
            "/graphql",
            "key-operator",
            json!({ "query": "{ peer_b_shop_orders { id sku } }" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(
            body["data"]["peer_b_shop_orders"][0]["id"], "ord-1",
            "raw={raw}"
        );
    }

    let _ = rogue_tx.send(()).await;
    let _ = nouri_tx.send(()).await;
    let _ = rogue_task.await;
    let _ = nouri_task.await;
}

// spec: FLOW-007, SEC-021, VEC-008
#[tokio::test]
async fn r38_p2_bug3_delegate_unknown_branch_enforces_space_element_and_default_deny_in_dag() {
    let write_toml = |dir: &Path, pol_dir: &Path| -> ServerFile {
        let oa = dir.join("shop.openapi.json");
        fs::write(
            &oa,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R38 Bug3", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let toml = format!(
            r#"
profile = "dev"
[gateway]
default_tenant = "acme"
[storage]
sqlite_path = "{}"
[limits]
max_cost_units = 50000
[auth]
allow_anonymous = false
[security]
policy_dir = "{}"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
            dir.join("state/gap.db").display(),
            pol_dir.display(),
        );
        let tp = dir.join("gap.toml");
        fs::write(&tp, toml).unwrap();
        ServerFile::load(&tp).unwrap()
    };

    // Case A: Default-deny under `policies/default.cedar` (no T2 permit for operator)
    // must reject multi-step DAG pre-execution before `s1` (`shop.orders`) runs.
    {
        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(dir.path(), None, false);
        let sf = write_toml(dir.path(), &pol_dir);
        let shop_calls = Arc::new(AtomicUsize::new(0));
        let asm = assemble_with_persisted_store(
            &sf,
            &ShopOnlyFactory {
                shop_calls: Arc::clone(&shop_calls),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));
        let (st, body, raw) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                    { id: "s1", gapql: "{ orders { id sku } }" },
                    { id: "d1", dependsOn: ["s1"], delegate: { branch: "remote_agent", message: { task: "ping" } } }
                ] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "raw={raw}");
        assert_eq!(body["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(
            shop_calls.load(Ordering::SeqCst),
            0,
            "s1 must NOT execute when d1 fails default-deny pre-authz"
        );
    }

    // Case B & C & D: With T2 permit + explicit forbid on EmbeddingSpace and Element::"Query.run".
    let dir = TempDir::new().unwrap();
    let extra = r#"
@id("forbid-space-r38")
forbid (
principal,
action == Action::"Execute",
resource is EmbeddingSpace
) when {
resource.id == "restricted_space"
};
@id("forbid-element-query-run-r38")
forbid (
principal,
action == Action::"Execute",
resource is Element
) when {
resource.id == "Query.run"
};
"#;
    let pol_dir = setup_policies(dir.path(), Some(extra), true);
    let sf = write_toml(dir.path(), &pol_dir);
    let shop_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble_with_persisted_store(
        &sf,
        &ShopOnlyFactory {
            shop_calls: Arc::clone(&shop_calls),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // B. Forbidden EmbeddingSpace on unknown-branch Delegate must reject DAG pre-execution.
    let (st_sp, b_sp, raw_sp) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ orders { id sku } }" },
                { id: "d1", dependsOn: ["s1"], delegate: { branch: "remote_agent", message: { space: "restricted_space" } } }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_sp, StatusCode::FORBIDDEN, "raw={raw_sp}");
    assert_eq!(b_sp["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 0);

    // C. Forbidden Element (`Query.run`) on unknown-branch Delegate must reject DAG pre-execution.
    let (st_el, b_el, raw_el) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ orders { id sku } }" },
                { id: "d1", dependsOn: ["s1"], delegate: { branch: "remote_agent", message: { space: "public_vec" } } }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_el, StatusCode::FORBIDDEN, "raw={raw_el}");
    assert_eq!(b_el["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 0);

    // D. Dynamic `$space` binding into Delegate must fail pre-execution validation with 0 shop calls.
    let (st_dyn, b_dyn, raw_dyn) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ orders { id sku } }" },
                { id: "d1", dependsOn: ["s1"], delegate: { branch: "remote_agent", message: { task: "ping" } }, bindings: [{ fromStep: "s1", path: "/0/sku", toVar: "$space", mode: VALUE }] }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_dyn, StatusCode::UNPROCESSABLE_ENTITY, "raw={raw_dyn}");
    assert_eq!(
        b_dyn["errors"][0]["extensions"]["code"],
        "GAP_VALIDATION_ERROR"
    );
    assert_eq!(shop_calls.load(Ordering::SeqCst), 0);
}
