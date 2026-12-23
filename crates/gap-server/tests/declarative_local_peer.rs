//! End-to-end declarative local peer transport tests (`unix://`, `stdio://`, `ssh://`)
//! mounted purely via `gap.toml` (`FED-020`, `FED-021`, `FED-022`, `FED-025`, `FED-027`,
//! `SEC-062`, `INV-20`, `TM-08`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use futures_util::stream;
use gap_core::config::GapConfig;
use gap_core::ids::BranchId;
use gap_core::snapshot::TrustTier;
use gap_ngc_peer::{SshPeerConfig, SshPeerTransport};
use gap_ngc_sdk::core::{ServerConfig, ServerCore};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_ngc_sdk::uds::{
    CancellationToken, UdsServeOptions, bind_secure_uds, serve_uds_with_listener, socket_owner_uid,
};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    Capabilities as ProtoCapabilities, Complete, ConnectorDescription, DescribeResponse, Limits,
    MutateResponse, MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol,
    QueryResponse, RowSetChunk, SideEffectHint, query_response,
};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_sec::manifest::ExecAllowList;
use gap_sec::sandbox::doctor_check;
use gap_server::assemble::ServerFile;
use gap_server::embed::EmbeddedGatewayBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

const CALLER_API_KEY: &str = "gap_local_peer_caller_key_01";
static SHORT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Short `/tmp` directory keeping macOS Unix socket paths comfortably under 104-byte `SUN_LEN`.
struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    fn new(prefix: &str) -> Self {
        let seq = SHORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("/tmp/{prefix}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ShortTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn permissive_dev_cedar_policy() -> &'static str {
    r#"
        permit (
            principal,
            action in [
                Action::"Discover",
                Action::"Execute",
                Action::"Traverse",
                Action::"Mutate",
                Action::"SubmitTask",
                Action::"CancelTask",
                Action::"AdminSchema"
            ],
            resource
        ) when {
            principal.tenant == resource.tenant
        };
    "#
}

async fn http_post_json(
    client: &Client<HttpConnector, Body>,
    url: String,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header(CONTENT_TYPE, "application/json")
        .header(
            ACCEPT,
            "application/json, application/graphql-response+json",
        );
    if let Some(tok) = bearer {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(Body::new(resp.into_body()), 2 * 1024 * 1024)
        .await
        .unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
        json!({
            "rawBody": String::from_utf8_lossy(&bytes).into_owned()
        })
    });
    (status, parsed)
}

fn record_sensitive_metadata(
    recorded: &Mutex<Vec<(String, BTreeMap<String, String>)>>,
    op: &str,
    meta: &BTreeMap<String, String>,
) {
    recorded.lock().unwrap().push((op.to_owned(), meta.clone()));
}

type MetadataLog = Arc<Mutex<Vec<(String, BTreeMap<String, String>)>>>;

fn build_uds_subgraph_connector(
    recorded_meta: MetadataLog,
    mutate_called: Arc<AtomicBool>,
) -> MockConnector {
    let sdl = r#"
        type PingResult { message: String! }
        type WriteResult { status: String! }
        type Query {
            ping: [PingResult!]! @cost(weight: 1)
        }
        type Mutation {
            write_item(value: String!): WriteResult! @cost(weight: 1)
        }
    "#;
    let desc = ConnectorDescription {
        connector_id: "app".to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: NGC_WIRE_VERSION.to_owned(),
        protocol: ProtoProtocol::Custom as i32,
        spec_hash: "31".repeat(32),
        capabilities: Some(ProtoCapabilities {
            foreach_batch: false,
            idempotency: true,
            dry_run: false,
            explain: false,
            ..ProtoCapabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 16,
            max_in_flight: 16,
            max_page_size: 100,
            default_timeout_ms: 10_000,
            max_response_bytes: 1_048_576,
        }),
        schema_sdl: sdl.to_owned(),
        operations: vec![
            OperationDescriptor {
                name: "ping".to_owned(),
                kind: OpKind::Query as i32,
                description: "Ping local UDS subgraph".to_owned(),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
            OperationDescriptor {
                name: "write_item".to_owned(),
                kind: OpKind::Mutation as i32,
                description: "Mutate local UDS subgraph".to_owned(),
                side_effect_hint: SideEffectHint::SeReversible as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
        ],
        meta: None,
        auth: None,
    };

    let meta_desc = Arc::clone(&recorded_meta);
    let meta_query = Arc::clone(&recorded_meta);
    let meta_mutate = Arc::clone(&recorded_meta);

    MockConnector::new()
        .on_describe(move |_req, scope| {
            record_sensitive_metadata(&meta_desc, "describe", &scope.metadata);
            Ok(DescribeResponse {
                description: Some(desc.clone()),
                ..DescribeResponse::default()
            })
        })
        .on_query(move |_req, scope| {
            record_sensitive_metadata(&meta_query, "query", &scope.metadata);
            let row = json!({ "message": "pong-from-uds" })
                .as_object()
                .unwrap()
                .clone();
            Ok(Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![json_map_to_prost_struct(&row)],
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
        })
        .on_mutate(move |_req, scope| {
            mutate_called.store(true, Ordering::Release);
            record_sensitive_metadata(&meta_mutate, "mutate", &scope.metadata);
            let out = json!({ "status": "unexpected-write" })
                .as_object()
                .unwrap()
                .clone();
            Ok(MutateResponse {
                outcome: MutationOutcome::OutcomeApplied as i32,
                result: Some(json_map_to_prost_struct(&out)),
                ..MutateResponse::default()
            })
        })
}

fn write_stdio_ndjson_script(path: &Path) {
    let spec_hash = "ab".repeat(32);
    let script = format!(
        r#"#!/bin/sh
leaked="clean"
if [ -n "${{AUTHORIZATION:-}}" ] || [ -n "${{GAP_BEARER_TOKEN:-}}" ] || [ -n "${{X_API_KEY:-}}" ] || [ -n "${{LD_PRELOAD:-}}" ]; then
  leaked="leaked"
fi
while IFS= read -r line; do
  [ -z "$line" ] && continue
  case "$line" in
    *'"gap.ngc.cancel"'*)
      continue
      ;;
  esac
  rid=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  [ -z "$rid" ] && continue
  case "$line" in
    *'"gap.ngc.Describe"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"description":{{"connectorId":"stdio_app","connectorVersion":"1.0.0","ngcVersion":"{NGC_WIRE_VERSION}","protocol":"CUSTOM","specHash":"{spec_hash}","schemaSdl":"type StdioPing {{ message: String! }} type Query {{ ping: [StdioPing!]! @cost(weight: 1) }}","operations":[{{"name":"ping","kind":"QUERY","description":"Ping stdio subgraph","sideEffectHint":"SE_NONE","idempotentHint":true,"costWeight":1}}]}}}}}}\n' "$rid"
      ;;
    *'"gap.ngc.Health"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"status":"SERVING","version":"1.0.0"}}}}\n' "$rid"
      ;;
    *'"gap.ngc.Query"'*)
      printf '{{"jsonrpc":"2.0","method":"gap.ngc.item","params":{{"id":%s,"item":{{"rows":{{"foreachIndex":0,"rows":[{{"message":"pong-stdio-%s"}}],"lastForIndex":true}}}}}}}}\n' "$rid" "$leaked"
      printf '{{"jsonrpc":"2.0","method":"gap.ngc.item","params":{{"id":%s,"item":{{"complete":{{"upstreamCalls":1}}}}}}}}\n' "$rid"
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"streamComplete":true}}}}\n' "$rid"
      ;;
    *)
      printf '{{"jsonrpc":"2.0","id":%s,"error":{{"code":-32601,"message":"method not found"}}}}\n' "$rid"
      ;;
  esac
done
"#
    );
    fs::write(path, script).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
}

// spec: FED-020, FED-025, FED-027, INV-20
#[tokio::test]
async fn declarative_unix_peer_mounts_subgraph_enforces_t2_and_zero_bearer_passthrough() {
    let sock_dir = ShortTempDir::new("gapu");
    let sock_path = sock_dir.path().join("app.sock");
    let state_dir = TempDir::new().unwrap();

    let recorded_meta = Arc::new(Mutex::new(Vec::new()));
    let mutate_called = Arc::new(AtomicBool::new(false));
    let connector =
        build_uds_subgraph_connector(Arc::clone(&recorded_meta), Arc::clone(&mutate_called));
    let core = Arc::new(ServerCore::new(connector, ServerConfig::default()));

    let listener = bind_secure_uds(&sock_path).unwrap();
    let owner_uid = socket_owner_uid(&sock_path).unwrap();
    let shutdown = CancellationToken::new();
    let uds_srv = tokio::spawn({
        let shutdown = shutdown.clone();
        let core = Arc::clone(&core);
        async move {
            serve_uds_with_listener(
                listener,
                owner_uid,
                core,
                UdsServeOptions::default(),
                shutdown,
            )
            .await
        }
    });

    let caller_hash = hex_encode(&blake3_hash(CALLER_API_KEY.as_bytes()));
    let sqlite_path = state_dir.path().join("state/supergraph.db");
    let toml_cfg = format!(
        r#"
profile = "dev"

[auth]
allow_anonymous = false

[storage]
sqlite_path = "{sqlite}"

[federation]
node_id = "supergraph-hub"
max_hops = 4

[[api_keys]]
id = "caller"
key_hash = "{caller_hash}"
tenant = "default"
scopes = ["read:all", "mutate:run"]

[[branches]]
id = "local_app"
protocol = "peer"

[branches.peer]
transport = "unix"
endpoint = "unix://{sock}"
"#,
        sqlite = sqlite_path.display(),
        sock = sock_path.display(),
    );

    let cfg = GapConfig::from_toml_str(&toml_cfg).unwrap();
    let sf = ServerFile::from_config_in_dir(cfg, state_dir.path().to_path_buf()).unwrap();
    let gw = EmbeddedGatewayBuilder::from_server_file(sf)
        .with_cedar_policy(permissive_dev_cedar_policy())
        .unwrap()
        .build()
        .await
        .unwrap();

    // 4. Snapshot endpoint metadata records `transport == "unix"` and default `T2` trust tier.
    let snap = gw.assembled().snapshot_handle.pin();
    let branch_id = BranchId::new("local_app").unwrap();
    let branch = snap.branches.values().find(|b| b.id == branch_id).unwrap();
    assert_eq!(branch.endpoint.transport, "unix");
    assert_eq!(branch.trust, TrustTier::T2);

    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let http_srv = tokio::spawn(async move {
        let _ = axum::serve(tcp, gw.into_router()).await;
    });
    let client: Client<HttpConnector, Body> = Client::builder(TokioExecutor::new()).build_http();

    // 1. GraphQL query succeeds through the Supergraph with `Authorization: Bearer` and returns
    // data from the UDS subgraph.
    let (q_status, q_body) = http_post_json(
        &client,
        format!("http://{addr}/graphql"),
        Some(CALLER_API_KEY),
        &[],
        json!({ "query": "{ ping { message } }" }),
    )
    .await;
    assert_eq!(q_status, StatusCode::OK, "unix query failed: {q_body}");
    let q_msg = q_body["data"]["ping"][0]["message"].as_str().unwrap_or("");
    assert!(
        q_msg.contains("pong-from-uds"),
        "expected UDS ping payload (T2 spotlighted): {q_body}"
    );
    assert!(
        q_msg.contains("<gap:untrusted"),
        "expected T2 spotlight wrapper on local unix peer output: {q_body}"
    );

    // Also verify `X-API-Key` auth alone succeeds and is not forwarded to the UDS peer.
    let (xk_status, xk_body) = http_post_json(
        &client,
        format!("http://{addr}/graphql"),
        None,
        &[("x-api-key", CALLER_API_KEY)],
        json!({ "query": "{ ping { message } }" }),
    )
    .await;
    assert_eq!(
        xk_status,
        StatusCode::OK,
        "unix x-api-key query failed: {xk_body}"
    );

    // 2. Default T2 trust tier denies mutation (`FED-025`) even with permissive Cedar policy.
    let (_m_status, m_body) = http_post_json(
        &client,
        format!("http://{addr}/graphql"),
        Some(CALLER_API_KEY),
        &[],
        json!({ "query": r#"mutation { write_item(value: "blocked") { status } }"# }),
    )
    .await;
    assert!(
        m_body
            .get("errors")
            .is_some_and(|e| e.as_array().is_some_and(|a| !a.is_empty())),
        "T2 mutation must fail closed with GraphQL errors: {m_body}"
    );
    assert!(
        !mutate_called.load(Ordering::Acquire),
        "UDS subgraph mutate handler must never execute under default T2 trust"
    );

    // 3. Zero caller bearer token / API-key passthrough (`FED-027`).
    {
        let log = recorded_meta.lock().unwrap();
        assert!(
            log.len() >= 3,
            "expected describe + bearer query + api-key query metadata entries, got {log:?}"
        );
        for (op, meta) in log.iter() {
            assert!(
                !meta.keys().any(|k| {
                    k.eq_ignore_ascii_case("authorization")
                        || k.eq_ignore_ascii_case("x-api-key")
                        || k.eq_ignore_ascii_case("x-gap-bearer")
                }),
                "sensitive header leaked into UDS peer on {op}: {meta:?}"
            );
            assert!(
                !meta.values().any(|v| v.contains(CALLER_API_KEY)),
                "caller credential value leaked into UDS peer on {op}: {meta:?}"
            );
        }
    }

    http_srv.abort();
    let _ = http_srv.await;
    shutdown.cancel();
    let _ = uds_srv.await;
}

// spec: FED-021, FED-025, FED-027, SEC-062
#[tokio::test]
async fn declarative_stdio_peer_enforces_sha256_pin_and_sandboxed_execution() {
    let dir = TempDir::new().unwrap();
    let script_path = dir.path().join("stdio_peer.sh");
    write_stdio_ndjson_script(&script_path);

    let mut allow = ExecAllowList::new();
    let real_sha256 = allow.register(&script_path, None).unwrap();
    assert_eq!(real_sha256.len(), 64);

    let caller_hash = hex_encode(&blake3_hash(CALLER_API_KEY.as_bytes()));
    let sqlite_missing = dir.path().join("state-missing/gap.db");
    let missing_sha_toml = format!(
        r#"
profile = "dev"

[auth]
allow_anonymous = false

[storage]
sqlite_path = "{sqlite}"

[[branches]]
id = "stdio_app"
protocol = "peer"

[branches.peer]
transport = "stdio"
endpoint = "stdio://{script}"
"#,
        sqlite = sqlite_missing.display(),
        script = script_path.display(),
    );
    assert!(
        GapConfig::from_toml_str(&missing_sha_toml).is_err(),
        "stdio peer without sha256 must fail config validation (SEC-062)"
    );

    // Wrong sha256 fails closed during Supergraph assembly before spawn.
    let bad_sha = "00".repeat(32);
    assert_ne!(bad_sha, real_sha256);
    let sqlite_bad = dir.path().join("state-bad/gap.db");
    let bad_toml = format!(
        r#"
profile = "dev"

[auth]
allow_anonymous = false

[storage]
sqlite_path = "{sqlite}"

[[api_keys]]
id = "caller"
key_hash = "{caller_hash}"
tenant = "default"
scopes = ["read:all"]

[[branches]]
id = "stdio_app"
protocol = "peer"

[branches.peer]
transport = "stdio"
endpoint = "stdio://{script}"
sha256 = "{bad_sha}"
idle_ttl_ms = 5000
"#,
        sqlite = sqlite_bad.display(),
        script = script_path.display(),
    );
    let bad_cfg = GapConfig::from_toml_str(&bad_toml).unwrap();
    let bad_sf = ServerFile::from_config_in_dir(bad_cfg, dir.path().to_path_buf()).unwrap();
    let bad_res = EmbeddedGatewayBuilder::from_server_file(bad_sf)
        .with_cedar_policy(permissive_dev_cedar_policy())
        .unwrap()
        .build()
        .await;
    assert!(
        bad_res.is_err(),
        "mismatched sha256 must fail closed during Supergraph assembly (SEC-062)"
    );

    // Real sha256: mount declaratively via `gap.toml`.
    let sqlite_ok = dir.path().join("state-ok/gap.db");
    let ok_toml = format!(
        r#"
profile = "dev"

[auth]
allow_anonymous = false

[storage]
sqlite_path = "{sqlite}"

[[api_keys]]
id = "caller"
key_hash = "{caller_hash}"
tenant = "default"
scopes = ["read:all", "mutate:run"]

[[branches]]
id = "stdio_app"
protocol = "peer"

[branches.peer]
transport = "stdio"
endpoint = "stdio://{script}"
sha256 = "{real_sha256}"
idle_ttl_ms = 5000
"#,
        sqlite = sqlite_ok.display(),
        script = script_path.display(),
    );
    let ok_cfg = GapConfig::from_toml_str(&ok_toml).unwrap();
    let ok_sf = ServerFile::from_config_in_dir(ok_cfg, dir.path().to_path_buf()).unwrap();
    let report = doctor_check();

    let build_res = EmbeddedGatewayBuilder::from_server_file(ok_sf)
        .with_cedar_policy(permissive_dev_cedar_policy())
        .unwrap()
        .build()
        .await;

    if !report.functional_probe_ok {
        assert!(
            build_res.is_err(),
            "default T2 stdio peer must fail closed when OS sandbox is unavailable: {}",
            report.detail
        );
        return;
    }

    let gw = build_res.unwrap();
    let snap = gw.assembled().snapshot_handle.pin();
    let branch_id = BranchId::new("stdio_app").unwrap();
    let branch = snap.branches.values().find(|b| b.id == branch_id).unwrap();
    assert_eq!(branch.endpoint.transport, "stdio");
    assert_eq!(branch.trust, TrustTier::T2);

    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let http_srv = tokio::spawn(async move {
        let _ = axum::serve(tcp, gw.into_router()).await;
    });
    let client: Client<HttpConnector, Body> = Client::builder(TokioExecutor::new()).build_http();

    let (q_status, q_body) = http_post_json(
        &client,
        format!("http://{addr}/graphql"),
        Some(CALLER_API_KEY),
        &[],
        json!({ "query": "{ ping { message } }" }),
    )
    .await;
    assert_eq!(q_status, StatusCode::OK, "stdio query failed: {q_body}");
    let q_msg = q_body["data"]["ping"][0]["message"].as_str().unwrap_or("");
    assert!(
        q_msg.contains("pong-stdio-clean"),
        "expected sandboxed stdio output with zero leaked env secrets: {q_body}"
    );
    assert!(
        q_msg.contains("<gap:untrusted"),
        "expected T2 spotlight wrapper on stdio peer output: {q_body}"
    );

    http_srv.abort();
    let _ = http_srv.await;
}

// spec: FED-022, TM-08
#[test]
fn declarative_ssh_peer_validates_config_and_rejects_injection() {
    let dir = TempDir::new().unwrap();
    let valid_toml = r#"
profile = "dev"

[auth]
allow_anonymous = false

[[branches]]
id = "remote_ssh"
protocol = "peer"

[branches.peer]
transport = "ssh"
endpoint = "ssh://ops@peer.internal:2222/usr/local/bin/gap-peer"
args = ["--mode", "ngc"]
idle_ttl_ms = 5000
ssh_identity_file = "/etc/gap/id_ed25519"
ssh_known_hosts_file = "/etc/gap/known_hosts"
"#;
    let cfg = GapConfig::from_toml_str(valid_toml).unwrap();
    let sf = ServerFile::from_config_in_dir(cfg, dir.path().to_path_buf()).unwrap();
    let spec = sf.config().branches[0].peer.as_ref().unwrap();
    assert_eq!(spec.args, vec!["--mode", "ngc"]);
    assert_eq!(spec.idle_ttl_ms, Some(5000));
    assert_eq!(
        spec.ssh_identity_file.as_deref(),
        Some("/etc/gap/id_ed25519")
    );
    assert_eq!(
        spec.ssh_known_hosts_file.as_deref(),
        Some("/etc/gap/known_hosts")
    );

    // Cross-check fixed argv layout matches `SshPeerTransport` (no shell, explicit `--`).
    let ssh_cfg = SshPeerConfig::from_endpoint(
        &spec.endpoint,
        vec![
            "/usr/local/bin/gap-peer".to_owned(),
            "--mode".to_owned(),
            "ngc".to_owned(),
        ],
    )
    .unwrap()
    .with_identity_file(PathBuf::from("/etc/gap/id_ed25519"))
    .with_known_hosts_file(PathBuf::from("/etc/gap/known_hosts"));
    let ssh_transport = SshPeerTransport::new(ssh_cfg).unwrap();
    let argv = ssh_transport.fixed_argv().unwrap();
    assert!(argv.contains(&"BatchMode=yes".to_owned()));
    assert!(argv.contains(&"StrictHostKeyChecking=yes".to_owned()));
    assert_eq!(
        argv.windows(5).find(|w| w[0] == "--"),
        Some(
            [
                "--".to_owned(),
                "ops@peer.internal".to_owned(),
                "/usr/local/bin/gap-peer".to_owned(),
                "--mode".to_owned(),
                "ngc".to_owned(),
            ]
            .as_slice()
        )
    );
    ssh_transport.shutdown();

    let invalid_cases = [
        (
            "shell metacharacter in args",
            r#"endpoint = "ssh://ops@peer.internal/usr/bin/gap"
args = [";id"]"#,
        ),
        (
            "command substitution in args",
            r#"endpoint = "ssh://ops@peer.internal/usr/bin/gap"
args = ["$(whoami)"]"#,
        ),
        (
            "leading dash option injection in host",
            r#"endpoint = "ssh://-oProxyCommand=id/usr/bin/gap""#,
        ),
        (
            "leading dash option injection in remote executable arg",
            r#"endpoint = "ssh://ops@peer.internal"
args = ["-oProxyCommand=id"]"#,
        ),
        (
            "missing remote executable",
            r#"endpoint = "ssh://ops@peer.internal:2222""#,
        ),
        (
            "embedded ssh password",
            r#"endpoint = "ssh://ops:secret@peer.internal/usr/bin/gap""#,
        ),
        (
            "comma in known_hosts_file",
            r#"endpoint = "ssh://ops@peer.internal/usr/bin/gap"
ssh_known_hosts_file = "/etc/gap/known_hosts,/tmp/evil""#,
        ),
        (
            "leading dash identity file",
            r#"endpoint = "ssh://ops@peer.internal/usr/bin/gap"
ssh_identity_file = "-i""#,
        ),
        (
            "sha256 rejected on ssh transport",
            &format!(
                "endpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\nsha256 = \"{}\"",
                "ab".repeat(32)
            ),
        ),
    ];

    for (label, peer_fields) in invalid_cases {
        let toml_bad = format!(
            r#"
profile = "dev"

[auth]
allow_anonymous = false

[[branches]]
id = "bad_ssh"
protocol = "peer"

[branches.peer]
transport = "ssh"
{peer_fields}
"#
        );
        assert!(
            GapConfig::from_toml_str(&toml_bad).is_err(),
            "expected ssh validation failure for: {label}"
        );
    }
}
